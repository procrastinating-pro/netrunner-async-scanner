//! Silnik skanowania: wykrywanie hostów, rozwiązywanie nazw, MAC/OUI i skan portów TCP.
//! Wspólny dla interfejsu terminalowego (TUI) i okienkowego (GUI).

use crate::oui::OuiDatabase;
use std::collections::{BTreeSet, HashMap};
#[cfg(not(windows))]
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Tworzy proces zewnętrznego narzędzia. Na Windows bez okna konsoli — inaczej GUI
/// migałoby setkami okien przy sweepie `ping`.
pub fn command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Parametry jednego skanu, przygotowane przez front-end.
#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub targets: Vec<Ipv4Addr>,
    pub ports: Vec<u16>,
    pub max_concurrent: usize,
    pub timeout: Duration,
    pub adaptive_timeout: bool,
}

/// Pełny przebieg skanu: discovery → MAC/nazwy → porty. Postęp leci zdarzeniami przez `tx`.
///
/// Wszystkie zadania podrzędne żyją w `JoinSet`-ach należących do tej przyszłości:
/// porzucenie jej (np. `JoinHandle::abort`) natychmiast kasuje cały skan, a procesy
/// zewnętrzne (ping/avahi/getent) są zabijane dzięki `kill_on_drop`.
pub async fn run_scan(
    cfg: ScanConfig,
    oui_db: Arc<OuiDatabase>,
    tx: mpsc::UnboundedSender<ScanEvent>,
) {
    let discovered = find_active_hosts(cfg.targets, tx.clone()).await;
    let active_hosts = enrich_hosts_with_mac_and_vendor(discovered, &oui_db).await;
    let _ = tx.send(ScanEvent::HostsDiscovered(active_hosts.clone()));

    let targets: Vec<(Ipv4Addr, Duration)> = active_hosts
        .iter()
        .map(|h| {
            let t = if cfg.adaptive_timeout {
                adaptive_port_timeout(h.rtt, cfg.timeout)
            } else {
                cfg.timeout
            };
            (h.ip, t)
        })
        .collect();

    scan_ports_interleaved(targets, cfg.ports, cfg.max_concurrent, tx.clone()).await;
    let _ = tx.send(ScanEvent::ScanFinished);
}

#[derive(Clone)]
pub struct InterfaceSubnet {
    pub iface: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

#[derive(Clone, Debug)]
pub struct HostInfo {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: String,
    /// RTT zmierzony podczas host discovery (ping) — podstawa adaptacyjnego timeoutu.
    pub rtt: Option<Duration>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PortRangeMode {
    Fast1024,
    Full65535,
    Custom,
}

impl PortRangeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Fast1024 => "FAST_SWEEP  [1 - 1024]",
            Self::Full65535 => "FULL_MATRIX [1 - 65535]",
            Self::Custom => "CUSTOM_LIST [porty i zakresy]",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Fast1024 => Self::Full65535,
            Self::Full65535 => Self::Custom,
            Self::Custom => Self::Fast1024,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Fast1024 => Self::Custom,
            Self::Full65535 => Self::Fast1024,
            Self::Custom => Self::Full65535,
        }
    }
}

pub enum ScanEvent {
    OuiDbLoaded(OuiDatabase),
    PortDbLoaded(crate::portdb::PortDb),
    DiscoveryProgress {
        checked: usize,
        total: usize,
    },
    HostsDiscovered(Vec<HostInfo>),
    HostStarted {
        host: Ipv4Addr,
    },
    PortScanned {
        host: Ipv4Addr,
        scanned_ports_delta: u64,
        open: Option<(u16, Duration, Option<String>)>,
    },
    HostFinished {
        host: Ipv4Addr,
        elapsed: Duration,
    },
    ScanFinished,
}

pub fn parse_target_ips(spec: &str) -> Result<Vec<Ipv4Addr>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("Lista adresów IP jest pusta (np. 192.168.1.1,192.168.1.25)".to_string());
    }

    let mut set: BTreeSet<Ipv4Addr> = BTreeSet::new();
    for part in trimmed.split(',') {
        let ip_str = part.trim();
        if ip_str.is_empty() {
            return Err("Niepoprawny przecinek na liście IP".to_string());
        }
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("Niepoprawny adres IPv4: '{ip_str}'"))?;
        set.insert(ip);
    }

    Ok(set.into_iter().collect())
}

pub fn parse_custom_ports(spec: &str) -> Result<Vec<u16>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("Własny zakres portów jest pusty (np. 22,80,443,8000-8080)".to_string());
    }

    let mut set: BTreeSet<u16> = BTreeSet::new();

    for token in trimmed.split(',') {
        let item = token.trim();
        if item.is_empty() {
            return Err("Niepoprawny przecinek w liście portów".to_string());
        }

        if let Some((start_s, end_s)) = item.split_once('-') {
            let start: u16 = start_s
                .trim()
                .parse()
                .map_err(|_| format!("Nieprawidłowy początek zakresu: '{start_s}'"))?;
            let end: u16 = end_s
                .trim()
                .parse()
                .map_err(|_| format!("Nieprawidłowy koniec zakresu: '{end_s}'"))?;

            if start == 0 || end == 0 {
                return Err("Numer portu musi być w zakresie 1..=65535".to_string());
            }
            if start > end {
                return Err(format!("Niepoprawny zakres {start}-{end} (start > koniec)"));
            }

            for p in start..=end {
                set.insert(p);
            }
        } else {
            let port: u16 = item
                .parse()
                .map_err(|_| format!("Nieprawidłowy numer portu: '{item}'"))?;
            if port == 0 {
                return Err("Numer portu musi być w zakresie 1..=65535".to_string());
            }
            set.insert(port);
        }
    }

    Ok(set.into_iter().collect())
}

pub fn resolve_ports_list(mode: PortRangeMode, custom_spec: &str) -> Result<Vec<u16>, String> {
    match mode {
        PortRangeMode::Fast1024 => Ok((1..=1024).collect()),
        PortRangeMode::Full65535 => Ok((1..=65535).collect()),
        PortRangeMode::Custom => parse_custom_ports(custom_spec),
    }
}

pub fn format_ports_summary(mode: PortRangeMode, custom_spec: &str) -> String {
    match mode {
        PortRangeMode::Fast1024 => "1..=1024 (1024 portów)".to_string(),
        PortRangeMode::Full65535 => "1..=65535 (65535 portów)".to_string(),
        PortRangeMode::Custom => match parse_custom_ports(custom_spec) {
            Ok(list) => format!("{} portów (własny)", list.len()),
            Err(_) => "błąd składni".to_string(),
        },
    }
}

#[cfg(not(windows))]
pub async fn detect_lan_subnets() -> Vec<InterfaceSubnet> {
    let output = match command("ip")
        .args(["-4", "-o", "addr", "show", "scope", "global"])
        .output()
        .await
    {
        Ok(o) => o,
        Err(_) => return vec![],
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut result = Vec::new();

    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 {
            let iface = parts[1].to_string();
            if let Some((ip_str, prefix_str)) = parts[3].split_once('/') {
                if let (Ok(ip), Ok(prefix)) = (ip_str.parse::<Ipv4Addr>(), prefix_str.parse::<u8>())
                {
                    result.push(InterfaceSubnet { iface, ip, prefix });
                }
            }
        }
    }
    result
}

/// Windows: adresy IPv4 interfejsów z `Get-NetIPAddress` (bez loopbacka i APIPA).
#[cfg(windows)]
pub async fn detect_lan_subnets() -> Vec<InterfaceSubnet> {
    const PS: &str = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; \
        Get-NetIPAddress -AddressFamily IPv4 | \
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | \
        ForEach-Object { \"$($_.InterfaceAlias)|$($_.IPAddress)|$($_.PrefixLength)\" }";
    let output = match command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", PS])
        .kill_on_drop(true)
        .output()
        .await
    {
        Ok(o) => o,
        Err(_) => return vec![],
    };
    parse_windows_subnets(&String::from_utf8_lossy(&output.stdout))
}

/// Parsuje linie `alias|ip|prefiks` (wyjście `detect_lan_subnets` na Windows).
pub fn parse_windows_subnets(stdout: &str) -> Vec<InterfaceSubnet> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut it = line.trim().rsplitn(3, '|');
            let prefix = it.next()?.trim().parse::<u8>().ok()?;
            let ip = it.next()?.trim().parse::<Ipv4Addr>().ok()?;
            let iface = it.next()?.trim().to_string();
            (prefix <= 32).then_some(InterfaceSubnet { iface, ip, prefix })
        })
        .collect()
}

pub fn subnet_ips(ip: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    if prefix >= 31 {
        return vec![ip];
    }
    let ip_u32 = u32::from(ip);
    let mask = !0u32 << (32 - prefix);
    let network = ip_u32 & mask;
    let broadcast = network | !mask;

    ((network + 1)..broadcast).map(Ipv4Addr::from).collect()
}

/// Równoległość sweepu ICMP (każdy ping to osobny proces).
pub const DISCOVERY_CONCURRENCY: usize = 256;

/// Równoległość i limity czasowe rozwiązywania nazw (avahi + getent).
pub const RESOLVE_CONCURRENCY: usize = 32;

pub const AVAHI_TIMEOUT: Duration = Duration::from_millis(1500);

pub const GETENT_TIMEOUT: Duration = Duration::from_millis(1000);

/// Adaptacyjny timeout portu: max(MIN, MULTIPLIER × RTT), ograniczony z góry timeoutem użytkownika.
pub const ADAPTIVE_MIN_TIMEOUT: Duration = Duration::from_millis(50);

pub const ADAPTIVE_RTT_MULTIPLIER: u32 = 10;

/// Co ile przeskanowanych portów wysyłać zdarzenie postępu do UI.
pub const PROGRESS_BATCH: u64 = 256;

/// Wyciąga RTT z wyjścia `ping` (`time=0.412 ms` lub `time<1 ms`).
pub fn parse_ping_rtt(stdout: &str) -> Option<Duration> {
    let idx = stdout
        .find("time=")
        .map(|i| i + 5)
        .or_else(|| stdout.find("time<").map(|i| i + 5))?;
    let num: String = stdout[idx..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let ms: f64 = num.parse().ok()?;
    if !ms.is_finite() || ms < 0.0 {
        return None;
    }
    Some(Duration::from_secs_f64(ms / 1000.0))
}

pub fn adaptive_port_timeout(rtt: Option<Duration>, user_timeout: Duration) -> Duration {
    match rtt {
        Some(rtt) => (rtt * ADAPTIVE_RTT_MULTIPLIER)
            .max(ADAPTIVE_MIN_TIMEOUT)
            .min(user_timeout),
        None => user_timeout,
    }
}

#[cfg(not(windows))]
pub async fn ping_host(ip: Ipv4Addr) -> Option<Duration> {
    let out = command("ping")
        .args(["-n", "-c", "1", "-W", "1", &ip.to_string()])
        .kill_on_drop(true)
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    // Host odpowiedział — nawet jeśli nie da się sparsować czasu, jest aktywny.
    Some(parse_ping_rtt(&String::from_utf8_lossy(&out.stdout)).unwrap_or(Duration::ZERO))
}

/// Windows: `ping` kończy się kodem 0 także przy „Destination host unreachable”,
/// więc o odpowiedzi świadczy dopiero `TTL=` w wyjściu (niezależne od języka systemu).
#[cfg(windows)]
pub async fn ping_host(ip: Ipv4Addr) -> Option<Duration> {
    let out = command("ping")
        .args(["-n", "1", "-w", "1000", &ip.to_string()])
        .kill_on_drop(true)
        .output()
        .await
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let reply = text
        .lines()
        .find(|l| l.to_ascii_uppercase().contains("TTL="))?;
    Some(parse_windows_ping_rtt(reply).unwrap_or(Duration::ZERO))
}

/// RTT z linii odpowiedzi `ping` na Windows, w dowolnym języku: `time=3ms`, `czas<1ms`, …
pub fn parse_windows_ping_rtt(line: &str) -> Option<Duration> {
    let b = line.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c != b'=' && c != b'<' {
            continue;
        }
        let digits: String = line[i + 1..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() && line[i + 1 + digits.len()..].starts_with("ms") {
            let ms: u64 = digits.parse().ok()?;
            return Some(Duration::from_millis(ms));
        }
    }
    None
}

/// Sweep ICMP z ograniczoną równoległością. Wyniki odbierane w kolejności ukończenia,
/// więc postęp nie blokuje się na najwolniejszym adresie.
pub async fn find_active_hosts(
    ips: Vec<Ipv4Addr>,
    tx: mpsc::UnboundedSender<ScanEvent>,
) -> Vec<(Ipv4Addr, Option<Duration>)> {
    let total = ips.len();
    let _ = tx.send(ScanEvent::DiscoveryProgress { checked: 0, total });

    let mut set: JoinSet<(Ipv4Addr, Option<Duration>)> = JoinSet::new();
    let mut active = Vec::new();
    let mut checked = 0usize;

    let mut on_done = |res: Result<(Ipv4Addr, Option<Duration>), tokio::task::JoinError>,
                       active: &mut Vec<(Ipv4Addr, Option<Duration>)>| {
        checked += 1;
        if let Ok((ip, Some(rtt))) = res {
            let rtt = if rtt.is_zero() { None } else { Some(rtt) };
            active.push((ip, rtt));
        }
        if checked.is_multiple_of(16) || checked == total {
            let _ = tx.send(ScanEvent::DiscoveryProgress { checked, total });
        }
    };

    for ip in ips {
        while set.len() >= DISCOVERY_CONCURRENCY {
            if let Some(res) = set.join_next().await {
                on_done(res, &mut active);
            }
        }
        set.spawn(async move { (ip, ping_host(ip).await) });
    }
    while let Some(res) = set.join_next().await {
        on_done(res, &mut active);
    }

    active.sort_by_key(|(ip, _)| *ip);
    active
}

pub async fn run_with_timeout(cmd: &mut Command, limit: Duration) -> Option<std::process::Output> {
    match timeout(limit, cmd.kill_on_drop(true).output()).await {
        Ok(Ok(out)) if out.status.success() => Some(out),
        _ => None,
    }
}

#[cfg(not(windows))]
pub async fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    let ip_s = ip.to_string();

    if let Some(out) = run_with_timeout(
        command("avahi-resolve-address").args(["-4", &ip_s]),
        AVAHI_TIMEOUT,
    )
    .await
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some((_, host_raw)) = text.trim().split_once('\t') {
            let host = host_raw.trim().trim_end_matches('.');
            if !host.is_empty() {
                return Some(host.to_string());
            }
        }
    }

    if let Some(out) =
        run_with_timeout(command("getent").args(["hosts", &ip_s]), GETENT_TIMEOUT).await
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut cols = text.split_whitespace();
        let _addr = cols.next();
        if let Some(name) = cols.next() {
            let clean = name.trim().trim_end_matches('.');
            if !clean.is_empty() && clean != ip_s {
                return Some(clean.to_string());
            }
        }
    }

    None
}

/// Windows: `ping -a` rozwiązuje nazwę przez DNS, LLMNR, mDNS i NetBIOS i wypisuje ją
/// w pierwszej linii jako `nazwa [adres]` (format wspólny dla wszystkich języków).
#[cfg(windows)]
pub async fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    let ip_s = ip.to_string();
    let out = timeout(
        Duration::from_millis(3000),
        command("ping")
            .args(["-a", "-n", "1", "-w", "500", &ip_s])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    parse_windows_ping_name(&String::from_utf8_lossy(&out.stdout), &ip_s)
}

pub fn parse_windows_ping_name(stdout: &str, ip_s: &str) -> Option<String> {
    let marker = format!("[{ip_s}]");
    let line = stdout.lines().find(|l| l.contains(&marker))?;
    let before = line[..line.find(&marker)?].trim_end();
    let name = before
        .rsplit(char::is_whitespace)
        .next()?
        .trim_end_matches('.');
    (!name.is_empty() && name != ip_s).then(|| name.to_string())
}

pub fn normalize_mac(raw: &str) -> Option<String> {
    let clean = raw.trim().to_uppercase().replace('-', ":");
    let parts: Vec<&str> = clean.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    if !parts
        .iter()
        .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    if parts.iter().all(|&p| p == "00") || parts.iter().all(|&p| p == "FF") {
        return None;
    }
    Some(clean)
}

#[cfg(not(windows))]
pub async fn lookup_mac_table() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();

    if let Ok(output) = command("ip")
        .args(["-4", "neigh", "show"])
        .kill_on_drop(true)
        .output()
        .await
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                let Ok(ip) = parts.first().copied().unwrap_or("").parse::<Ipv4Addr>() else {
                    continue;
                };
                if let Some(idx) = parts.iter().position(|&w| w == "lladdr") {
                    if let Some(mac_raw) = parts.get(idx + 1) {
                        if let Some(mac) = normalize_mac(mac_raw) {
                            map.insert(ip, mac);
                        }
                    }
                }
            }
        }
    }

    if map.is_empty() {
        if let Ok(arp_content) = fs::read_to_string("/proc/net/arp") {
            for line in arp_content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 {
                    if let Ok(ip) = cols[0].parse::<Ipv4Addr>() {
                        if let Some(mac) = normalize_mac(cols[3]) {
                            map.entry(ip).or_insert(mac);
                        }
                    }
                }
            }
        }
    }

    map
}

/// Windows: tablica ARP z `arp -a` (kolumny: adres IP, adres fizyczny, typ).
#[cfg(windows)]
pub async fn lookup_mac_table() -> HashMap<Ipv4Addr, String> {
    match command("arp").arg("-a").kill_on_drop(true).output().await {
        Ok(out) => parse_windows_arp(&String::from_utf8_lossy(&out.stdout)),
        Err(_) => HashMap::new(),
    }
}

pub fn parse_windows_arp(stdout: &str) -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let mut cols = line.split_whitespace();
        let (Some(ip), Some(mac)) = (cols.next(), cols.next()) else {
            continue;
        };
        if let (Ok(ip), Some(mac)) = (ip.parse::<Ipv4Addr>(), normalize_mac(mac)) {
            map.entry(ip).or_insert(mac);
        }
    }
    map
}

pub async fn enrich_hosts_with_mac_and_vendor(
    hosts: Vec<(Ipv4Addr, Option<Duration>)>,
    oui_db: &OuiDatabase,
) -> Vec<HostInfo> {
    let mac_map = lookup_mac_table().await;

    let mut hostnames = HashMap::new();
    let mut set: JoinSet<(Ipv4Addr, Option<String>)> = JoinSet::new();
    for &(ip, _) in &hosts {
        while set.len() >= RESOLVE_CONCURRENCY {
            if let Some(Ok((ip, Some(name)))) = set.join_next().await {
                hostnames.insert(ip, name);
            }
        }
        set.spawn(async move { (ip, resolve_hostname(ip).await) });
    }
    while let Some(res) = set.join_next().await {
        if let Ok((ip, Some(name))) = res {
            hostnames.insert(ip, name);
        }
    }

    hosts
        .into_iter()
        .map(|(ip, rtt)| {
            let hostname = hostnames.remove(&ip);
            let mac = mac_map.get(&ip).cloned();
            let vendor = match mac.as_deref() {
                Some(m) => oui_db.lookup_vendor(m),
                None => "NO_MAC".to_string(),
            };
            HostInfo {
                ip,
                hostname,
                mac,
                vendor,
                rtt,
            }
        })
        .collect()
}

pub fn sanitize_banner_line(raw: &str) -> Option<String> {
    let line = raw.lines().find(|l| !l.trim().is_empty())?.trim();
    let clean: String = line
        .chars()
        .filter(|c| !c.is_control() && c.is_ascii())
        .take(48)
        .collect();

    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

pub async fn grab_banner(stream: &mut TcpStream, port: u16) -> Option<String> {
    let io_timeout = Duration::from_millis(220);

    if matches!(
        port,
        80 | 81 | 8000 | 8008 | 8080 | 8081 | 8443 | 8888 | 9000 | 9090
    ) {
        let req = b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let _ = timeout(io_timeout, stream.write_all(req)).await;
    }

    let mut buf = [0u8; 512];
    let n = match timeout(io_timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return None,
    };

    let text = String::from_utf8_lossy(&buf[..n]);

    if text.starts_with("HTTP/") {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("server") {
                    if let Some(s) = sanitize_banner_line(v) {
                        return Some(s);
                    }
                }
            }
        }
    }

    sanitize_banner_line(&text)
}

pub type PortProbeResult = (usize, Option<(u16, Duration, Option<String>)>);

pub async fn probe_port(
    host_idx: usize,
    ip: Ipv4Addr,
    port: u16,
    connect_timeout: Duration,
) -> PortProbeResult {
    let addr = SocketAddr::new(ip.into(), port);
    let start = Instant::now();
    match timeout(connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(mut stream)) => {
            let latency = start.elapsed();
            // Banner zbierany w tym samym slocie — liczba otwartych gniazd nigdy
            // nie przekracza `max_concurrent`.
            let banner = grab_banner(&mut stream, port).await;
            (host_idx, Some((port, latency, banner)))
        }
        _ => (host_idx, None),
    }
}

/// Jedna globalna kolejka (port × host) z oknem `max_concurrent` zadań w locie.
///
/// - porty są przeplatane między hostami (port-major), więc żaden host nie dostaje
///   naraz tysięcy SYN-ów (mniej rate-limitingu RST / ochrony przed SYN flood),
///   a wolny/filtrujący host nie blokuje reszty;
/// - wyniki odbierane w kolejności ukończenia (`JoinSet::join_next`);
/// - porzucenie tej przyszłości (abort skanu) kasuje wszystkie zadania w `JoinSet`.
pub async fn scan_ports_interleaved(
    targets: Vec<(Ipv4Addr, Duration)>,
    ports: Vec<u16>,
    max_concurrent: usize,
    tx: mpsc::UnboundedSender<ScanEvent>,
) {
    if targets.is_empty() || ports.is_empty() {
        return;
    }
    let max_concurrent = max_concurrent.max(1);
    let scan_start = Instant::now();

    let mut remaining: Vec<usize> = vec![ports.len(); targets.len()];
    let mut started_at: Vec<Option<Instant>> = vec![None; targets.len()];
    let mut set: JoinSet<PortProbeResult> = JoinSet::new();
    let mut pending_delta: u64 = 0;

    let handle_result = |res: Result<PortProbeResult, tokio::task::JoinError>,
                         remaining: &mut Vec<usize>,
                         started_at: &[Option<Instant>],
                         pending_delta: &mut u64| {
        let Ok((host_idx, open)) = res else {
            // Zadanie spanikowało — liczymy port jako sprawdzony, żeby pasek postępu
            // się domknął (host zostanie odznaczony przy ScanFinished).
            *pending_delta += 1;
            return;
        };
        let host = targets[host_idx].0;
        *pending_delta += 1;

        if open.is_some() || *pending_delta >= PROGRESS_BATCH {
            let _ = tx.send(ScanEvent::PortScanned {
                host,
                scanned_ports_delta: *pending_delta,
                open,
            });
            *pending_delta = 0;
        }

        remaining[host_idx] -= 1;
        if remaining[host_idx] == 0 {
            if *pending_delta > 0 {
                let _ = tx.send(ScanEvent::PortScanned {
                    host,
                    scanned_ports_delta: *pending_delta,
                    open: None,
                });
                *pending_delta = 0;
            }
            let elapsed = started_at[host_idx]
                .map(|t| t.elapsed())
                .unwrap_or_else(|| scan_start.elapsed());
            let _ = tx.send(ScanEvent::HostFinished { host, elapsed });
        }
    };

    for &port in &ports {
        for (host_idx, &(ip, connect_timeout)) in targets.iter().enumerate() {
            while set.len() >= max_concurrent {
                if let Some(res) = set.join_next().await {
                    handle_result(res, &mut remaining, &started_at, &mut pending_delta);
                }
            }
            if started_at[host_idx].is_none() {
                started_at[host_idx] = Some(Instant::now());
                let _ = tx.send(ScanEvent::HostStarted { host: ip });
            }
            set.spawn(probe_port(host_idx, ip, port, connect_timeout));
        }
    }

    while let Some(res) = set.join_next().await {
        handle_result(res, &mut remaining, &started_at, &mut pending_delta);
    }
}

pub fn identify_service(port: u16) -> &'static str {
    match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        67 | 68 => "DHCP",
        69 => "TFTP",
        80 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        111 => "RPCbind",
        123 => "NTP",
        135 => "MSRPC",
        137..=139 => "NetBIOS",
        143 => "IMAP",
        161 | 162 => "SNMP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        465 => "SMTPS",
        514 => "Syslog",
        515 => "LPD",
        587 => "SMTP (Submission)",
        631 => "IPP / CUPS",
        636 => "LDAPS",
        873 => "rsync",
        993 => "IMAPS",
        995 => "POP3S",
        1080 => "SOCKS Proxy",
        1194 => "OpenVPN",
        1433 => "MSSQL",
        1521 => "Oracle DB",
        1883 => "MQTT",
        2049 => "NFS",
        2375 | 2376 => "Docker API",
        3000 => "Dev / Grafana",
        3306 => "MySQL / MariaDB",
        3389 => "RDP",
        5000 => "UPnP / Flask",
        5353 => "mDNS",
        5432 => "PostgreSQL",
        5900..=5902 => "VNC",
        6379 => "Redis",
        6443 => "Kubernetes API",
        8000 | 8008 | 8080 | 8888 => "HTTP-Alt",
        8081 => "HTTP-Alt / Nexus",
        8443 => "HTTPS-Alt",
        9000 => "Portainer / SonarQube",
        9090 => "Prometheus / Cockpit",
        9100 => "JetDirect / Node Exporter",
        9200 => "Elasticsearch",
        11211 => "Memcached",
        25565 => "Minecraft",
        27017 => "MongoDB",
        51820 => "WireGuard",
        _ => "—",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_rtt_is_parsed() {
        let out = "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=0.412 ms\n";
        assert_eq!(parse_ping_rtt(out), Some(Duration::from_micros(412)));
        assert_eq!(parse_ping_rtt("time<1 ms"), Some(Duration::from_millis(1)));
        assert_eq!(parse_ping_rtt("no reply"), None);
    }

    #[test]
    fn adaptive_timeout_is_clamped() {
        let user = Duration::from_millis(300);
        // LAN: 1 ms RTT -> podłoga 50 ms
        assert_eq!(
            adaptive_port_timeout(Some(Duration::from_millis(1)), user),
            ADAPTIVE_MIN_TIMEOUT
        );
        // 12 ms RTT -> 120 ms
        assert_eq!(
            adaptive_port_timeout(Some(Duration::from_millis(12)), user),
            Duration::from_millis(120)
        );
        // wolny host -> nie więcej niż timeout użytkownika
        assert_eq!(
            adaptive_port_timeout(Some(Duration::from_millis(80)), user),
            user
        );
        // brak RTT -> timeout użytkownika
        assert_eq!(adaptive_port_timeout(None, user), user);
        // timeout użytkownika niższy niż podłoga wygrywa
        let tiny = Duration::from_millis(20);
        assert_eq!(
            adaptive_port_timeout(Some(Duration::from_millis(1)), tiny),
            tiny
        );
    }

    #[tokio::test]
    async fn interleaved_scan_finds_open_port_and_finishes_every_host() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if let Ok((mut s, _)) = listener.accept().await {
                    let _ = s.write_all(b"SSH-2.0-TestServer\r\n").await;
                }
            }
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let hosts = vec![
            (Ipv4Addr::new(127, 0, 0, 1), Duration::from_millis(200)),
            (Ipv4Addr::new(127, 0, 0, 2), Duration::from_millis(200)),
        ];
        // port 1 na loopbacku jest praktycznie zawsze zamknięty
        let ports = vec![1, open_port];
        scan_ports_interleaved(hosts, ports, 3, tx).await;

        let mut scanned = 0u64;
        let mut finished = 0;
        let mut opens = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ScanEvent::PortScanned {
                    host,
                    scanned_ports_delta,
                    open,
                } => {
                    scanned += scanned_ports_delta;
                    if let Some((p, _, banner)) = open {
                        opens.push((host, p, banner));
                    }
                }
                ScanEvent::HostFinished { .. } => finished += 1,
                _ => {}
            }
        }
        assert_eq!(scanned, 4);
        assert_eq!(finished, 2);
        let local = opens
            .iter()
            .find(|(h, p, _)| *h == Ipv4Addr::new(127, 0, 0, 1) && *p == open_port)
            .expect("otwarty port na 127.0.0.1 nie został wykryty");
        assert_eq!(local.2.as_deref(), Some("SSH-2.0-TestServer"));
    }

    #[tokio::test]
    async fn aborting_scan_cancels_in_flight_probes() {
        let (tx, _rx) = mpsc::unbounded_channel();
        // Nieroutowalny adres z długim timeoutem: bez kaskadowego anulowania
        // zadania wisiałyby jeszcze 10 s po abort().
        let hosts = vec![(Ipv4Addr::new(10, 255, 255, 1), Duration::from_secs(10))];
        let handle = tokio::spawn(scan_ports_interleaved(hosts, (1..=50).collect(), 50, tx));
        tokio::time::sleep(Duration::from_millis(100)).await;
        handle.abort();
        let res = timeout(Duration::from_millis(500), handle).await;
        assert!(matches!(res, Ok(Err(e)) if e.is_cancelled()));
    }

    #[test]
    fn windows_parsers() {
        let subnets = parse_windows_subnets(
            "Wi-Fi|192.168.1.23|24\r\nPołączenie | lokalne|10.0.0.5|16\r\nśmieci\r\n",
        );
        assert_eq!(subnets.len(), 2);
        assert_eq!(subnets[0].iface, "Wi-Fi");
        assert_eq!(subnets[1].iface, "Połączenie | lokalne");
        assert_eq!(subnets[1].prefix, 16);

        assert_eq!(
            parse_windows_ping_rtt("Reply from 192.168.1.1: bytes=32 time=3ms TTL=64"),
            Some(Duration::from_millis(3))
        );
        assert_eq!(
            parse_windows_ping_rtt("Odpowiedź z 192.168.1.1: bajtów=32 czas<1ms TTL=64"),
            Some(Duration::from_millis(1))
        );

        let ping_a = "\r\nPinging router.lan [192.168.1.1] with 32 bytes of data:\r\n";
        assert_eq!(
            parse_windows_ping_name(ping_a, "192.168.1.1").as_deref(),
            Some("router.lan")
        );
        assert_eq!(
            parse_windows_ping_name("Pinging 192.168.1.9 with 32 bytes", "192.168.1.9"),
            None
        );

        let arp = "\r\nInterface: 192.168.1.23 --- 0x7\r\n  Internet Address      Physical Address      Type\r\n  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic\r\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\r\n";
        let map = parse_windows_arp(arp);
        assert_eq!(map.len(), 1);
        assert_eq!(map[&"192.168.1.1".parse().unwrap()], "AA:BB:CC:DD:EE:01");
    }
}
