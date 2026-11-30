use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Cell, Gauge, List, ListItem, ListState, Paragraph, Row, Table,
        Tabs,
    },
    Frame, Terminal,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::{self, Stdout};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

// === PALETA CYBERPUNK / NETRUNNER HUD ===
const BG_VOID: Color = Color::Rgb(10, 12, 22);
const BG_PANEL: Color = Color::Rgb(16, 20, 36);
const BG_HIGHLIGHT: Color = Color::Rgb(34, 18, 52);

const NEON_CYAN: Color = Color::Rgb(0, 240, 255);
const NEON_MAGENTA: Color = Color::Rgb(255, 0, 128);
const CYBER_YELLOW: Color = Color::Rgb(252, 238, 9);
const ACID_GREEN: Color = Color::Rgb(0, 255, 156);
const WARN_AMBER: Color = Color::Rgb(255, 165, 0);
const ERR_RED: Color = Color::Rgb(255, 55, 95);
const DIM_VIOLET: Color = Color::Rgb(115, 110, 155);
const TEXT_LIGHT: Color = Color::Rgb(225, 235, 250);

const NMAP_MAC_PREFIXES_URL: &str =
    "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes";
const IEEE_OUI_URL: &str = "https://standards-oui.ieee.org/oui/oui.txt";
const DEFAULT_REPORTS_DIR: &str = "reports";

#[derive(Clone, Debug, PartialEq, Eq)]
enum OuiDbState {
    Loading,
    Ready,
    Missing,
}

#[derive(Clone, Debug)]
struct OuiDatabase {
    state: OuiDbState,
    entries: HashMap<String, String>,
    source: String,
    detail: String,
}

impl OuiDatabase {
    fn loading() -> Self {
        Self {
            state: OuiDbState::Loading,
            entries: HashMap::new(),
            source: "net".to_string(),
            detail: "Pobieranie bazy OUI...".to_string(),
        }
    }

    fn missing(detail: impl Into<String>) -> Self {
        Self {
            state: OuiDbState::Missing,
            entries: HashMap::new(),
            source: "none".to_string(),
            detail: detail.into(),
        }
    }

    fn lookup_vendor(&self, mac: &str) -> String {
        let Some(prefix) = parse_oui_prefix(mac) else {
            return "INVALID_MAC".to_string();
        };

        if self.state != OuiDbState::Ready || self.entries.is_empty() {
            return "NO_OUI_DB".to_string();
        }

        self.entries
            .get(&prefix)
            .cloned()
            .unwrap_or_else(|| format!("UNKNOWN_OUI [{prefix}]"))
    }
}

#[derive(Clone)]
struct InterfaceSubnet {
    iface: String,
    ip: Ipv4Addr,
    prefix: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetMode {
    Subnet,
    CustomIps,
}

impl TargetMode {
    fn label(self) -> &'static str {
        match self {
            Self::Subnet => "LAN_SUBNET [cała podsieć]",
            Self::CustomIps => "TARGET_IPS [wybrane adresy IP]",
        }
    }

    fn toggle(self) -> Self {
        match self {
            Self::Subnet => Self::CustomIps,
            Self::CustomIps => Self::Subnet,
        }
    }
}

#[derive(Clone, Debug)]
struct HostInfo {
    ip: Ipv4Addr,
    hostname: Option<String>,
    mac: Option<String>,
    vendor: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PortRangeMode {
    Fast1024,
    Full65535,
    Custom,
}

impl PortRangeMode {
    fn label(self) -> &'static str {
        match self {
            Self::Fast1024 => "FAST_SWEEP  [1 - 1024]",
            Self::Full65535 => "FULL_MATRIX [1 - 65535]",
            Self::Custom => "CUSTOM_LIST [porty i zakresy]",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Fast1024 => Self::Full65535,
            Self::Full65535 => Self::Custom,
            Self::Custom => Self::Fast1024,
        }
    }

    fn prev(self) -> Self {
        match self {
            Self::Fast1024 => Self::Custom,
            Self::Full65535 => Self::Fast1024,
            Self::Custom => Self::Full65535,
        }
    }
}

fn parse_target_ips(spec: &str) -> Result<Vec<Ipv4Addr>, String> {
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

fn parse_custom_ports(spec: &str) -> Result<Vec<u16>, String> {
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

fn resolve_ports_list(mode: PortRangeMode, custom_spec: &str) -> Result<Vec<u16>, String> {
    match mode {
        PortRangeMode::Fast1024 => Ok((1..=1024).collect()),
        PortRangeMode::Full65535 => Ok((1..=65535).collect()),
        PortRangeMode::Custom => parse_custom_ports(custom_spec),
    }
}

fn format_ports_summary(mode: PortRangeMode, custom_spec: &str) -> String {
    match mode {
        PortRangeMode::Fast1024 => "1..=1024 (1024 portów)".to_string(),
        PortRangeMode::Full65535 => "1..=65535 (65535 portów)".to_string(),
        PortRangeMode::Custom => match parse_custom_ports(custom_spec) {
            Ok(list) => format!("{} portów (własny)", list.len()),
            Err(_) => "błąd składni".to_string(),
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConcurrencyPreset {
    Safe800,
    Wifi2000,
    Ethernet4000,
    Custom,
}

impl ConcurrencyPreset {
    fn label(self) -> &'static str {
        match self {
            Self::Safe800 => "800  // STEALTH (ulimit -n 1024)",
            Self::Wifi2000 => "2000 // OVERDRIVE_WIFI (ulimit -n 65535)",
            Self::Ethernet4000 => "4000 // MAX_THROUGHPUT_ETH (ulimit -n 65535)",
            Self::Custom => "CUSTOM // MANUAL_OVERRIDE",
        }
    }
}

#[derive(Clone)]
struct OpenPortEntry {
    host: Ipv4Addr,
    port: u16,
    latency: Duration,
    banner: Option<String>,
}

enum ScanEvent {
    OuiDbLoaded(OuiDatabase),
    DiscoveryProgress {
        checked: usize,
        total: usize,
    },
    HostsDiscovered(Vec<HostInfo>),
    HostStarted {
        host: Ipv4Addr,
        host_index: usize,
        total_hosts: usize,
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

#[derive(PartialEq, Eq)]
enum AppMode {
    Setup,
    Scanning,
    Finished,
    ReportsBrowser,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanFocus {
    Nodes,
    Ports,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupField {
    TargetMode,
    Subnet,
    CustomTargets,
    PortRange,
    CustomPorts,
    Concurrency,
    CustomConcurrency,
    TimeoutMs,
    ReportsDir,
}

impl SetupField {
    fn all() -> &'static [SetupField] {
        &[
            Self::TargetMode,
            Self::Subnet,
            Self::CustomTargets,
            Self::PortRange,
            Self::CustomPorts,
            Self::Concurrency,
            Self::CustomConcurrency,
            Self::TimeoutMs,
            Self::ReportsDir,
        ]
    }

    fn next(self) -> Self {
        let all = Self::all();
        let idx = all.iter().position(|&f| f == self).unwrap_or(0);
        all[(idx + 1) % all.len()]
    }

    fn prev(self) -> Self {
        let all = Self::all();
        let idx = all.iter().position(|&f| f == self).unwrap_or(0);
        all[(idx + all.len() - 1) % all.len()]
    }
}

#[derive(Clone, Debug)]
struct ReportFileItem {
    name: String,
    path: PathBuf,
    size_bytes: u64,
}

struct App {
    mode: AppMode,
    subnets: Vec<InterfaceSubnet>,
    selected_subnet: usize,
    target_mode: TargetMode,
    custom_targets_str: String,
    port_mode: PortRangeMode,
    custom_ports_str: String,
    concurrency_preset: ConcurrencyPreset,
    custom_concurrency_str: String,
    timeout_str: String,
    reports_dir_str: String,
    active_field: SetupField,
    status_message: Option<String>,

    // Przeglądarka raportów
    report_files: Vec<ReportFileItem>,
    report_list_state: ListState,
    report_preview_lines: Vec<String>,
    report_preview_scroll: usize,

    // Baza OUI
    oui_db: OuiDatabase,
    oui_task: Option<JoinHandle<()>>,
    bg_rx: mpsc::UnboundedReceiver<ScanEvent>,
    bg_tx: mpsc::UnboundedSender<ScanEvent>,

    // Stan skanowania i nawigacja wyników
    scan_worker: Option<JoinHandle<()>>,
    scan_start: Option<Instant>,
    scan_elapsed_frozen: Option<Duration>,
    discovery_checked: usize,
    discovery_total: usize,
    active_hosts: Vec<HostInfo>,
    current_host: Option<Ipv4Addr>,
    current_host_idx: usize,
    ports_per_host: u64,
    total_ports_planned: u64,
    total_ports_scanned: u64,
    open_ports: Vec<OpenPortEntry>,
    ports_scroll: usize,
    scan_focus: ScanFocus,
    selected_node_idx: usize,
    filter_by_selected_node: bool,
}

impl App {
    fn new(subnets: Vec<InterfaceSubnet>) -> Self {
        let (bg_tx, bg_rx) = mpsc::unbounded_channel();
        let default_target_ip = subnets
            .first()
            .map(|s| s.ip.to_string())
            .unwrap_or_else(|| "192.168.1.1".to_string());

        let mut app = Self {
            mode: AppMode::Setup,
            subnets,
            selected_subnet: 0,
            target_mode: TargetMode::Subnet,
            custom_targets_str: default_target_ip,
            port_mode: PortRangeMode::Fast1024,
            custom_ports_str: "22,80,443,8000-8080".to_string(),
            concurrency_preset: ConcurrencyPreset::Safe800,
            custom_concurrency_str: "800".to_string(),
            timeout_str: "100".to_string(),
            reports_dir_str: DEFAULT_REPORTS_DIR.to_string(),
            active_field: SetupField::TargetMode,
            status_message: None,
            report_files: Vec::new(),
            report_list_state: ListState::default(),
            report_preview_lines: Vec::new(),
            report_preview_scroll: 0,
            oui_db: OuiDatabase::loading(),
            oui_task: None,
            bg_rx,
            bg_tx,
            scan_worker: None,
            scan_start: None,
            scan_elapsed_frozen: None,
            discovery_checked: 0,
            discovery_total: 0,
            active_hosts: Vec::new(),
            current_host: None,
            current_host_idx: 0,
            ports_per_host: 0,
            total_ports_planned: 0,
            total_ports_scanned: 0,
            open_ports: Vec::new(),
            ports_scroll: 0,
            scan_focus: ScanFocus::Nodes,
            selected_node_idx: 0,
            filter_by_selected_node: false,
        };
        app.trigger_oui_load(false);
        app
    }

    fn reports_dir_path(&self) -> PathBuf {
        let trimmed = self.reports_dir_str.trim();
        if trimmed.is_empty() {
            PathBuf::from(DEFAULT_REPORTS_DIR)
        } else {
            PathBuf::from(trimmed)
        }
    }

    fn open_reports_browser(&mut self) {
        self.refresh_report_files();
        self.mode = AppMode::ReportsBrowser;
        self.load_selected_report_preview();
    }

    fn refresh_report_files(&mut self) {
        let dir = self.reports_dir_path();
        let mut files = Vec::new();

        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.to_ascii_lowercase());
                if matches!(ext.as_deref(), Some("json") | Some("txt")) {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("report")
                        .to_string();
                    let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    files.push(ReportFileItem {
                        name,
                        path,
                        size_bytes,
                    });
                }
            }
        }

        files.sort_by(|a, b| b.name.cmp(&a.name));
        self.report_files = files;

        if self.report_files.is_empty() {
            self.report_list_state.select(None);
            self.report_preview_lines = vec![format!(
                "Brak zapisanych raportów (.json / .txt) w katalogu: {}",
                dir.display()
            )];
            self.report_preview_scroll = 0;
        } else {
            let idx = self
                .report_list_state
                .selected()
                .unwrap_or(0)
                .min(self.report_files.len() - 1);
            self.report_list_state.select(Some(idx));
        }
    }

    fn select_report_offset(&mut self, delta: isize) {
        if self.report_files.is_empty() {
            return;
        }
        let len = self.report_files.len() as isize;
        let cur = self.report_list_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, len - 1) as usize;
        self.report_list_state.select(Some(next));
        self.load_selected_report_preview();
    }

    fn load_selected_report_preview(&mut self) {
        self.report_preview_scroll = 0;
        let Some(idx) = self.report_list_state.selected() else {
            return;
        };
        let Some(item) = self.report_files.get(idx) else {
            return;
        };

        match fs::read_to_string(&item.path) {
            Ok(content) => {
                let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
                if lines.is_empty() {
                    lines.push("(plik pusty)".to_string());
                }
                self.report_preview_lines = lines;
            }
            Err(err) => {
                self.report_preview_lines = vec![format!("Błąd odczytu pliku: {err}")];
            }
        }
    }

    fn delete_selected_report(&mut self) {
        let Some(idx) = self.report_list_state.selected() else {
            self.status_message = Some("DELETE_WARN // Brak zaznaczonego raportu".to_string());
            return;
        };

        let Some(item) = self.report_files.get(idx).cloned() else {
            return;
        };

        match fs::remove_file(&item.path) {
            Ok(_) => {
                self.status_message = Some(format!("DELETED // {}", item.path.display()));
                self.refresh_report_files();
                self.load_selected_report_preview();
            }
            Err(err) => {
                self.status_message = Some(format!("DELETE_ERR // {err}"));
            }
        }
    }

    fn trigger_oui_load(&mut self, force_download: bool) {
        if let Some(h) = self.oui_task.take() {
            h.abort();
        }
        self.oui_db = OuiDatabase::loading();
        let tx = self.bg_tx.clone();
        self.oui_task = Some(tokio::spawn(async move {
            let db = load_or_download_oui_db(force_download).await;
            let _ = tx.send(ScanEvent::OuiDbLoaded(db));
        }));
    }

    fn effective_concurrency(&self) -> usize {
        match self.concurrency_preset {
            ConcurrencyPreset::Safe800 => 800,
            ConcurrencyPreset::Wifi2000 => 2000,
            ConcurrencyPreset::Ethernet4000 => 4000,
            ConcurrencyPreset::Custom => self
                .custom_concurrency_str
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|&v| v > 0)
                .unwrap_or(800),
        }
    }

    fn effective_timeout_ms(&self) -> u64 {
        self.timeout_str
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .unwrap_or(100)
    }

    fn elapsed(&self) -> Duration {
        if let Some(frozen) = self.scan_elapsed_frozen {
            return frozen;
        }
        self.scan_start.map(|s| s.elapsed()).unwrap_or_default()
    }

    fn host_lookup(&self, ip: Ipv4Addr) -> Option<&HostInfo> {
        self.active_hosts.iter().find(|h| h.ip == ip)
    }

    fn grouped_open_ports(&self) -> BTreeMap<Ipv4Addr, Vec<(u16, Duration, Option<String>)>> {
        let mut grouped: BTreeMap<Ipv4Addr, Vec<(u16, Duration, Option<String>)>> = BTreeMap::new();
        for entry in &self.open_ports {
            grouped.entry(entry.host).or_default().push((
                entry.port,
                entry.latency,
                entry.banner.clone(),
            ));
        }
        for ports in grouped.values_mut() {
            ports.sort_by_key(|&(port, _, _)| port);
        }
        grouped
    }

    fn target_label_summary(&self) -> String {
        match self.target_mode {
            TargetMode::Subnet => self
                .subnets
                .get(self.selected_subnet)
                .map(|s| format!("{}/{} ({})", s.ip, s.prefix, s.iface))
                .unwrap_or_else(|| "unknown".to_string()),
            TargetMode::CustomIps => match parse_target_ips(&self.custom_targets_str) {
                Ok(ips) => format!("{} IP ({})", ips.len(), self.custom_targets_str.trim()),
                Err(_) => format!("błąd listy IP ({})", self.custom_targets_str.trim()),
            },
        }
    }

    fn prepare_report_path(&mut self, prefix: &str, ext: &str) -> Result<PathBuf, String> {
        let dir = self.reports_dir_path();
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Nie można utworzyć katalogu {}: {e}", dir.display()))?;
        let filename = timestamped_filename(prefix, ext);
        Ok(dir.join(filename))
    }

    fn export_json(&mut self) {
        let path = match self.prepare_report_path("scan_report", "json") {
            Ok(p) => p,
            Err(err) => {
                self.status_message = Some(format!("EXPORT_ERR // {err}"));
                return;
            }
        };

        let target_info = self.target_label_summary();
        let elapsed = self.elapsed();
        let secs = elapsed.as_secs_f64();
        let pps = if secs > 0.0 {
            self.total_ports_scanned as f64 / secs
        } else {
            0.0
        };

        let grouped = self.grouped_open_ports();
        let mut hosts_json = Vec::new();

        for (host, ports) in &grouped {
            let info = self.host_lookup(*host);
            let hostname_str = info
                .and_then(|h| h.hostname.as_deref())
                .map(|n| format!("\"{}\"", escape_json(n)))
                .unwrap_or_else(|| "null".to_string());
            let mac_str = info
                .and_then(|h| h.mac.as_deref())
                .map(|m| format!("\"{}\"", escape_json(m)))
                .unwrap_or_else(|| "null".to_string());
            let vendor_str = info.map(|h| h.vendor.as_str()).unwrap_or("NO_OUI_DB");

            let mut ports_json = Vec::new();
            for (port, latency, banner) in ports {
                let svc = identify_service(*port);
                let latency_ms = latency.as_secs_f64() * 1000.0;
                let banner_json = banner
                    .as_deref()
                    .map(|b| format!("\"{}\"", escape_json(b)))
                    .unwrap_or_else(|| "null".to_string());
                ports_json.push(format!(
                    "        {{\n          \"port\": {port},\n          \"service\": \"{}\",\n          \"latency_ms\": {:.3},\n          \"banner\": {banner_json}\n        }}",
                    escape_json(svc),
                    latency_ms
                ));
            }
            hosts_json.push(format!(
                "    {{\n      \"ip\": \"{host}\",\n      \"hostname\": {hostname_str},\n      \"mac\": {mac_str},\n      \"vendor\": \"{}\",\n      \"open_ports_count\": {},\n      \"open_ports\": [\n{}\n      ]\n    }}",
                escape_json(vendor_str),
                ports.len(),
                ports_json.join(",\n")
            ));
        }

        let active_hosts_json: Vec<String> = self
            .active_hosts
            .iter()
            .map(|h| {
                let hn_json = h
                    .hostname
                    .as_deref()
                    .map(|n| format!("\"{}\"", escape_json(n)))
                    .unwrap_or_else(|| "null".to_string());
                let mac_json = h
                    .mac
                    .as_deref()
                    .map(|m| format!("\"{}\"", escape_json(m)))
                    .unwrap_or_else(|| "null".to_string());
                format!(
                    "    {{ \"ip\": \"{}\", \"hostname\": {}, \"mac\": {}, \"vendor\": \"{}\" }}",
                    h.ip,
                    hn_json,
                    mac_json,
                    escape_json(&h.vendor)
                )
            })
            .collect();

        let payload = format!(
            "{{\n  \"target\": \"{}\",\n  \"port_spec\": \"{}\",\n  \"oui_db_entries\": {},\n  \"oui_db_source\": \"{}\",\n  \"concurrency\": {},\n  \"timeout_ms\": {},\n  \"total_ports_scanned\": {},\n  \"elapsed_seconds\": {:.3},\n  \"ports_per_second\": {:.1},\n  \"active_hosts\": [\n{}\n  ],\n  \"hosts\": [\n{}\n  ]\n}}\n",
            escape_json(&target_info),
            escape_json(&format_ports_summary(self.port_mode, &self.custom_ports_str)),
            self.oui_db.entries.len(),
            escape_json(&self.oui_db.source),
            self.effective_concurrency(),
            self.effective_timeout_ms(),
            self.total_ports_scanned,
            secs,
            pps,
            active_hosts_json.join(",\n"),
            hosts_json.join(",\n")
        );

        match fs::write(&path, payload) {
            Ok(_) => {
                self.status_message = Some(format!("SAVED_JSON // {}", path.display()));
            }
            Err(err) => {
                self.status_message = Some(format!("EXPORT_ERR // {err}"));
            }
        }
    }

    fn export_txt(&mut self) {
        let path = match self.prepare_report_path("scan_report", "txt") {
            Ok(p) => p,
            Err(err) => {
                self.status_message = Some(format!("EXPORT_ERR // {err}"));
                return;
            }
        };

        let target_info = self.target_label_summary();
        let elapsed = self.elapsed();
        let secs = elapsed.as_secs_f64();
        let pps = if secs > 0.0 {
            self.total_ports_scanned as f64 / secs
        } else {
            0.0
        };

        let mut out = String::new();
        out.push_str("=== ASYNC-SCANNER REPORT ===\n");
        out.push_str(&format!("Cele               : {target_info}\n"));
        out.push_str(&format!(
            "Zakres portów      : {}\n",
            format_ports_summary(self.port_mode, &self.custom_ports_str)
        ));
        out.push_str(&format!(
            "Baza OUI           : {} ({} wpisów, źródło: {})\n",
            if self.oui_db.state == OuiDbState::Ready {
                "AKTYWNA"
            } else {
                "BRAK"
            },
            self.oui_db.entries.len(),
            self.oui_db.source
        ));
        out.push_str(&format!("Równoległość       : {}\n", self.effective_concurrency()));
        out.push_str(&format!("Timeout            : {} ms\n", self.effective_timeout_ms()));
        out.push_str(&format!("Aktywne hosty      : {}\n", self.active_hosts.len()));
        out.push_str(&format!("Otwarte porty      : {}\n", self.open_ports.len()));
        out.push_str(&format!("Przeskanowano portów: {}\n", self.total_ports_scanned));
        out.push_str(&format!("Całkowity czas     : {elapsed:.2?}\n"));
        out.push_str(&format!("Średnia prędkość   : {pps:.0} portów/s\n\n"));

        if !self.active_hosts.is_empty() {
            out.push_str("--- AKTYWNE HOSTY (IP / NAZWA / MAC / PRODUCENT) ---\n");
            for h in &self.active_hosts {
                let hn = h.hostname.as_deref().unwrap_or("—");
                let mac = h.mac.as_deref().unwrap_or("BRAK MAC");
                out.push_str(&format!(
                    "  {:<15} | {:<24} | {:<17} | {}\n",
                    h.ip, hn, mac, h.vendor
                ));
            }
            out.push('\n');
        }

        let grouped = self.grouped_open_ports();
        if grouped.is_empty() {
            out.push_str("Brak wykrytych otwartych portów.\n");
        } else {
            out.push_str("--- OTWARTE PORTY WG HOSTA ---\n");
            for (host, ports) in grouped {
                let info = self.host_lookup(host);
                let hn = info.and_then(|h| h.hostname.as_deref()).unwrap_or("—");
                let mac = info.and_then(|h| h.mac.as_deref()).unwrap_or("BRAK MAC");
                let vendor = info.map(|h| h.vendor.as_str()).unwrap_or("NO_OUI_DB");
                out.push_str(&format!(
                    "[{host}] Host: {hn} | MAC: {mac} | Producent: {vendor} ({} otwartych)\n",
                    ports.len()
                ));
                for (port, latency, banner) in ports {
                    let svc = identify_service(port);
                    let ban = banner.as_deref().unwrap_or("—");
                    out.push_str(&format!(
                        "  - Port {:<5} | Usługa: {:<22} | Latencja: {:<10} | Banner: {}\n",
                        port,
                        svc,
                        format!("{latency:.2?}"),
                        ban
                    ));
                }
                out.push('\n');
            }
        }

        match fs::write(&path, out) {
            Ok(_) => {
                self.status_message = Some(format!("SAVED_TXT // {}", path.display()));
            }
            Err(err) => {
                self.status_message = Some(format!("EXPORT_ERR // {err}"));
            }
        }
    }

    fn start_scan(&mut self) {
        let ips_to_scan = match self.target_mode {
            TargetMode::Subnet => {
                let Some(subnet) = self.subnets.get(self.selected_subnet).cloned() else {
                    self.status_message = Some("ERR // BRAK_WYBRANEJ_PODSIECI".to_string());
                    return;
                };
                subnet_ips(subnet.ip, subnet.prefix)
            }
            TargetMode::CustomIps => match parse_target_ips(&self.custom_targets_str) {
                Ok(ips) => ips,
                Err(err) => {
                    self.status_message = Some(format!("ERR_TARGETS // {err}"));
                    return;
                }
            },
        };

        let ports_to_scan = match resolve_ports_list(self.port_mode, &self.custom_ports_str) {
            Ok(p) => p,
            Err(err) => {
                self.status_message = Some(format!("ERR_PORTS // {err}"));
                return;
            }
        };

        let max_concurrent = self.effective_concurrency();
        let timeout_ms = self.effective_timeout_ms();
        let oui_db_snapshot = self.oui_db.clone();
        let tx = self.bg_tx.clone();

        self.mode = AppMode::Scanning;
        self.status_message = None;
        self.scan_start = Some(Instant::now());
        self.scan_elapsed_frozen = None;
        self.discovery_checked = 0;
        self.discovery_total = ips_to_scan.len();
        self.active_hosts.clear();
        self.current_host = None;
        self.current_host_idx = 0;
        self.ports_per_host = ports_to_scan.len() as u64;
        self.total_ports_planned = 0;
        self.total_ports_scanned = 0;
        self.open_ports.clear();
        self.ports_scroll = 0;
        self.selected_node_idx = 0;

        let handle = tokio::spawn(async move {
            let active_ips = find_active_hosts(ips_to_scan, tx.clone()).await;
            let active_hosts = enrich_hosts_with_mac_and_vendor(active_ips, &oui_db_snapshot).await;
            let total_hosts = active_hosts.len();
            let _ = tx.send(ScanEvent::HostsDiscovered(active_hosts.clone()));

            let semaphore = Arc::new(Semaphore::new(max_concurrent));
            for (idx, host_info) in active_hosts.into_iter().enumerate() {
                let host_ip = host_info.ip;
                let _ = tx.send(ScanEvent::HostStarted {
                    host: host_ip,
                    host_index: idx + 1,
                    total_hosts,
                });

                let host_start = Instant::now();
                scan_host_ports_streaming(
                    host_ip,
                    &ports_to_scan,
                    timeout_ms,
                    semaphore.clone(),
                    tx.clone(),
                )
                .await;

                let _ = tx.send(ScanEvent::HostFinished {
                    host: host_ip,
                    elapsed: host_start.elapsed(),
                });
            }

            let _ = tx.send(ScanEvent::ScanFinished);
        });

        self.scan_worker = Some(handle);
    }

    fn cancel_scan(&mut self) {
        if let Some(handle) = self.scan_worker.take() {
            handle.abort();
        }
        if self.scan_elapsed_frozen.is_none() {
            self.scan_elapsed_frozen = Some(self.elapsed());
        }
        self.mode = AppMode::Finished;
        self.status_message = Some("ABORTED // PRZERWANO_PRZEZ_OPERATORA".to_string());
    }

    fn poll_events(&mut self) {
        let mut events = Vec::new();
        while let Ok(ev) = self.bg_rx.try_recv() {
            events.push(ev);
        }

        let pph = self.ports_per_host;

        for ev in events {
            match ev {
                ScanEvent::OuiDbLoaded(db) => {
                    self.oui_task = None;
                    let msg = match db.state {
                        OuiDbState::Ready => format!(
                            "OUI_DB_READY // {} wpisów ({})",
                            db.entries.len(),
                            db.source
                        ),
                        OuiDbState::Missing => format!("OUI_DB_WARN // {}", db.detail),
                        OuiDbState::Loading => "OUI_DB_LOADING...".to_string(),
                    };
                    self.oui_db = db;
                    if self.mode == AppMode::Setup {
                        self.status_message = Some(msg);
                    }
                }
                ScanEvent::DiscoveryProgress { checked, total } => {
                    self.discovery_checked = checked;
                    self.discovery_total = total;
                }
                ScanEvent::HostsDiscovered(hosts) => {
                    self.active_hosts = hosts.clone();
                    self.selected_node_idx = 0;
                    self.total_ports_planned = (hosts.len() as u64) * pph;
                }
                ScanEvent::HostStarted {
                    host,
                    host_index,
                    total_hosts,
                } => {
                    self.current_host = Some(host);
                    self.current_host_idx = host_index;
                    if self.total_ports_planned == 0 {
                        self.total_ports_planned = (total_hosts as u64) * pph;
                    }
                }
                ScanEvent::PortScanned {
                    host,
                    scanned_ports_delta,
                    open,
                } => {
                    self.total_ports_scanned += scanned_ports_delta;
                    if let Some((port, latency, banner)) = open {
                        self.open_ports.push(OpenPortEntry {
                            host,
                            port,
                            latency,
                            banner,
                        });
                    }
                }
                ScanEvent::HostFinished { host, elapsed } => {
                    self.current_host = None;
                    self.status_message = Some(format!("NODE_DONE // {host} [{elapsed:.2?}]"));
                }
                ScanEvent::ScanFinished => {
                    self.current_host = None;
                    self.scan_elapsed_frozen = Some(self.elapsed());
                    self.mode = AppMode::Finished;
                    self.scan_worker = None;
                }
            }
        }
    }
}

fn timestamped_filename(prefix: &str, ext: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{prefix}_{ts}.{ext}")
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let subnets = detect_lan_subnets().await;
    if subnets.is_empty() {
        eprintln!("[ERR // NO_LINK] Nie wykryto żadnych aktywnych podsieci IPv4.");
        return Ok(());
    }

    let mut terminal = setup_terminal()?;
    let mut app = App::new(subnets);

    let res = run_app(&mut terminal, &mut app).await;

    restore_terminal(&mut terminal)?;
    if let Err(err) = res {
        eprintln!("[FATAL] {err}");
    }
    Ok(())
}

fn setup_terminal() -> io::Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    Terminal::new(backend)
}

fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> io::Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()
}

async fn run_app(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
) -> io::Result<()> {
    loop {
        app.poll_events();
        terminal.draw(|f| draw_ui(f, app))?;

        if event::poll(Duration::from_millis(80))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    if app.mode == AppMode::Scanning {
                        app.cancel_scan();
                    }
                    break;
                }

                match app.mode {
                    AppMode::Setup => match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Char('u') => app.trigger_oui_load(true),
                        KeyCode::Char('l') => app.open_reports_browser(),
                        KeyCode::Down | KeyCode::Tab => app.active_field = app.active_field.next(),
                        KeyCode::Up | KeyCode::BackTab => {
                            app.active_field = app.active_field.prev()
                        }
                        KeyCode::Left => handle_setup_adjust(app, -1),
                        KeyCode::Right => handle_setup_adjust(app, 1),
                        KeyCode::Char('s') | KeyCode::Enter => app.start_scan(),
                        KeyCode::Backspace => handle_setup_backspace(app),
                        KeyCode::Char(c) if !c.is_control() => handle_setup_char(app, c),
                        _ => {}
                    },
                    AppMode::Scanning => match key.code {
                        KeyCode::Esc | KeyCode::Char('c') => app.cancel_scan(),
                        KeyCode::Char('e') => app.export_json(),
                        KeyCode::Char('t') => app.export_txt(),
                        KeyCode::Tab => {
                            app.scan_focus = match app.scan_focus {
                                ScanFocus::Nodes => ScanFocus::Ports,
                                ScanFocus::Ports => ScanFocus::Nodes,
                            };
                        }
                        KeyCode::Char('f') => {
                            if !app.active_hosts.is_empty() {
                                app.filter_by_selected_node = !app.filter_by_selected_node;
                                app.ports_scroll = 0;
                            }
                        }
                        KeyCode::Down | KeyCode::Char('j') => match app.scan_focus {
                            ScanFocus::Nodes => {
                                if !app.active_hosts.is_empty() {
                                    app.selected_node_idx = (app.selected_node_idx + 1)
                                        .min(app.active_hosts.len() - 1);
                                    app.ports_scroll = 0;
                                }
                            }
                            ScanFocus::Ports => {
                                app.ports_scroll = app.ports_scroll.saturating_add(1);
                            }
                        },
                        KeyCode::Up | KeyCode::Char('k') => match app.scan_focus {
                            ScanFocus::Nodes => {
                                app.selected_node_idx = app.selected_node_idx.saturating_sub(1);
                                app.ports_scroll = 0;
                            }
                            ScanFocus::Ports => {
                                app.ports_scroll = app.ports_scroll.saturating_sub(1);
                            }
                        },
                        _ => {}
                    },
                    AppMode::Finished => match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => break,
                        KeyCode::Char('e') => app.export_json(),
                        KeyCode::Char('t') => app.export_txt(),
                        KeyCode::Char('l') => app.open_reports_browser(),
                        KeyCode::Char('r') => {
                            app.mode = AppMode::Setup;
                            app.status_message = None;
                        }
                        KeyCode::Enter => {
                            if app.scan_focus == ScanFocus::Nodes && !app.active_hosts.is_empty() {
                                app.filter_by_selected_node = !app.filter_by_selected_node;
                                app.ports_scroll = 0;
                            } else {
                                app.mode = AppMode::Setup;
                                app.status_message = None;
                            }
                        }
                        KeyCode::Tab => {
                            app.scan_focus = match app.scan_focus {
                                ScanFocus::Nodes => ScanFocus::Ports,
                                ScanFocus::Ports => ScanFocus::Nodes,
                            };
                        }
                        KeyCode::Char('f') => {
                            if !app.active_hosts.is_empty() {
                                app.filter_by_selected_node = !app.filter_by_selected_node;
                                app.ports_scroll = 0;
                            }
                        }
                        KeyCode::Down | KeyCode::Char('j') => match app.scan_focus {
                            ScanFocus::Nodes => {
                                if !app.active_hosts.is_empty() {
                                    app.selected_node_idx = (app.selected_node_idx + 1)
                                        .min(app.active_hosts.len() - 1);
                                    app.ports_scroll = 0;
                                }
                            }
                            ScanFocus::Ports => {
                                app.ports_scroll = app.ports_scroll.saturating_add(1);
                            }
                        },
                        KeyCode::Up | KeyCode::Char('k') => match app.scan_focus {
                            ScanFocus::Nodes => {
                                app.selected_node_idx = app.selected_node_idx.saturating_sub(1);
                                app.ports_scroll = 0;
                            }
                            ScanFocus::Ports => {
                                app.ports_scroll = app.ports_scroll.saturating_sub(1);
                            }
                        },
                        _ => {}
                    },
                    AppMode::ReportsBrowser => match key.code {
                        KeyCode::Esc | KeyCode::Char('b') | KeyCode::Char('q') => {
                            app.mode = AppMode::Setup;
                        }
                        KeyCode::Char('d') | KeyCode::Delete => app.delete_selected_report(),
                        KeyCode::Up | KeyCode::Char('k') => app.select_report_offset(-1),
                        KeyCode::Down | KeyCode::Char('j') => app.select_report_offset(1),
                        KeyCode::Enter => app.load_selected_report_preview(),
                        KeyCode::PageDown | KeyCode::Right => {
                            app.report_preview_scroll = app.report_preview_scroll.saturating_add(10);
                        }
                        KeyCode::PageUp | KeyCode::Left => {
                            app.report_preview_scroll = app.report_preview_scroll.saturating_sub(10);
                        }
                        _ => {}
                    },
                }
            }
        }
    }
    Ok(())
}

fn handle_setup_adjust(app: &mut App, dir: isize) {
    match app.active_field {
        SetupField::TargetMode => {
            app.target_mode = app.target_mode.toggle();
        }
        SetupField::Subnet => {
            app.target_mode = TargetMode::Subnet;
            if !app.subnets.is_empty() {
                let len = app.subnets.len() as isize;
                app.selected_subnet =
                    ((app.selected_subnet as isize + dir).rem_euclid(len)) as usize;
            }
        }
        SetupField::PortRange => {
            app.port_mode = if dir >= 0 {
                app.port_mode.next()
            } else {
                app.port_mode.prev()
            };
        }
        SetupField::Concurrency => {
            let presets = [
                ConcurrencyPreset::Safe800,
                ConcurrencyPreset::Wifi2000,
                ConcurrencyPreset::Ethernet4000,
                ConcurrencyPreset::Custom,
            ];
            let idx = presets
                .iter()
                .position(|&p| p == app.concurrency_preset)
                .unwrap_or(0) as isize;
            let next_idx = ((idx + dir).rem_euclid(presets.len() as isize)) as usize;
            app.concurrency_preset = presets[next_idx];
        }
        SetupField::CustomTargets
        | SetupField::CustomPorts
        | SetupField::CustomConcurrency
        | SetupField::TimeoutMs
        | SetupField::ReportsDir => {}
    }
}

fn handle_setup_char(app: &mut App, c: char) {
    match app.active_field {
        SetupField::CustomTargets => {
            app.target_mode = TargetMode::CustomIps;
            if (c.is_ascii_digit() || matches!(c, '.' | ',' | ' '))
                && app.custom_targets_str.len() < 160
            {
                app.custom_targets_str.push(c);
            }
        }
        SetupField::CustomPorts => {
            app.port_mode = PortRangeMode::Custom;
            if (c.is_ascii_digit() || matches!(c, ',' | '-' | ' ')) && app.custom_ports_str.len() < 128
            {
                app.custom_ports_str.push(c);
            }
        }
        SetupField::CustomConcurrency => {
            app.concurrency_preset = ConcurrencyPreset::Custom;
            if c.is_ascii_digit() && app.custom_concurrency_str.len() < 6 {
                app.custom_concurrency_str.push(c);
            }
        }
        SetupField::TimeoutMs => {
            if c.is_ascii_digit() && app.timeout_str.len() < 6 {
                app.timeout_str.push(c);
            }
        }
        SetupField::ReportsDir => {
            if !c.is_whitespace() && app.reports_dir_str.len() < 128 {
                app.reports_dir_str.push(c);
            }
        }
        _ => {}
    }
}

fn handle_setup_backspace(app: &mut App) {
    match app.active_field {
        SetupField::CustomTargets => {
            app.target_mode = TargetMode::CustomIps;
            app.custom_targets_str.pop();
        }
        SetupField::CustomPorts => {
            app.port_mode = PortRangeMode::Custom;
            app.custom_ports_str.pop();
        }
        SetupField::CustomConcurrency => {
            app.concurrency_preset = ConcurrencyPreset::Custom;
            app.custom_concurrency_str.pop();
        }
        SetupField::TimeoutMs => {
            app.timeout_str.pop();
        }
        SetupField::ReportsDir => {
            app.reports_dir_str.pop();
        }
        _ => {}
    }
}

fn cyber_block<'a>(title: &'a str, border_color: Color, border_type: BorderType) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(BG_PANEL).fg(TEXT_LIGHT))
        .title(Span::styled(
            title,
            Style::default()
                .fg(NEON_MAGENTA)
                .add_modifier(Modifier::BOLD),
        ))
}

fn oui_badge_spans(db: &OuiDatabase) -> Vec<Span<'static>> {
    match db.state {
        OuiDbState::Ready => vec![
            Span::styled(" [OUI_DB: ", Style::default().fg(DIM_VIOLET)),
            Span::styled(
                format!("ONLINE // {} ({})", db.entries.len(), db.source),
                Style::default()
                    .fg(ACID_GREEN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("] ", Style::default().fg(DIM_VIOLET)),
        ],
        OuiDbState::Loading => vec![
            Span::styled(" [OUI_DB: ", Style::default().fg(DIM_VIOLET)),
            Span::styled(
                "SYNCING...",
                Style::default()
                    .fg(WARN_AMBER)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("] ", Style::default().fg(DIM_VIOLET)),
        ],
        OuiDbState::Missing => vec![
            Span::styled(" [OUI_DB: ", Style::default().fg(DIM_VIOLET)),
            Span::styled(
                "OFFLINE / BRAK",
                Style::default()
                    .fg(ERR_RED)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("] ", Style::default().fg(DIM_VIOLET)),
        ],
    }
}

fn draw_ui(f: &mut Frame, app: &App) {
    f.render_widget(
        Block::default().style(Style::default().bg(BG_VOID)),
        f.area(),
    );

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(16),
            Constraint::Length(3),
        ])
        .split(f.area());

    let selected_tab = match app.mode {
        AppMode::Setup => 0,
        AppMode::Scanning => 1,
        AppMode::Finished => 2,
        AppMode::ReportsBrowser => 3,
    };

    let sys_badge = match app.mode {
        AppMode::Setup => " [SYS: STANDBY] ",
        AppMode::Scanning => " [SYS: BREACHING ⚡] ",
        AppMode::Finished => " [SYS: COMPLETE ✓] ",
        AppMode::ReportsBrowser => " [SYS: ARCHIVE_VIEW] ",
    };

    let mut top_right_spans = oui_badge_spans(&app.oui_db);
    top_right_spans.push(Span::styled(
        sys_badge,
        Style::default()
            .fg(CYBER_YELLOW)
            .add_modifier(Modifier::BOLD),
    ));

    let header = Tabs::new(vec![
        Line::from(" 01 // CONFIG "),
        Line::from(" 02 // NET_SCAN "),
        Line::from(" 03 // DUMP_REPORT "),
        Line::from(" 04 // REPORTS_LOG "),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(Style::default().fg(NEON_CYAN))
            .style(Style::default().bg(BG_PANEL))
            .title(Span::styled(
                " ◈ NETRUNNER // ASYNC-SCANNER v2.85 ",
                Style::default()
                    .fg(CYBER_YELLOW)
                    .add_modifier(Modifier::BOLD),
            ))
            .title_top(Line::from(top_right_spans).right_aligned()),
    )
    .select(selected_tab)
    .style(Style::default().fg(DIM_VIOLET))
    .highlight_style(
        Style::default()
            .fg(BG_VOID)
            .bg(NEON_CYAN)
            .add_modifier(Modifier::BOLD),
    )
    .divider(Span::styled(" │ ", Style::default().fg(NEON_MAGENTA)));
    f.render_widget(header, outer[0]);

    match app.mode {
        AppMode::Setup => draw_setup(f, app, outer[1]),
        AppMode::Scanning | AppMode::Finished => draw_scan_view(f, app, outer[1]),
        AppMode::ReportsBrowser => draw_reports_browser(f, app, outer[1]),
    }

    let help_text = match app.mode {
        AppMode::Setup => {
            " [↑/↓] POLE  │  [←/→] OPCJA  │  [PISZ/BS] EDYCJA  │  [L] RAPORTY  │  [U] OUI  │  [S/ENTER] SKAN  │  [Q] WYJŚCIE"
        }
        AppMode::Scanning => {
            " [TAB] FOKUS  │  [↑/↓ / J/K] WYBÓR/PRZEWIŃ  │  [F] FILTR HOSTA  │  [E] JSON  │  [T] TXT  │  [ESC/C] STOP"
        }
        AppMode::Finished => {
            " [TAB] FOKUS  │  [↑/↓ / J/K] WYBÓR/PRZEWIŃ  │  [F] FILTR HOSTA  │  [E] JSON  │  [T] TXT  │  [R] REKONFIG  │  [Q] WYJŚCIE"
        }
        AppMode::ReportsBrowser => {
            " [↑/↓ / J/K] PLIK  │  [D / DEL] USUŃ  │  [←/→ / PGUP/PGDN] PRZEWIŃ  │  [ESC / B / Q] POWRÓT"
        }
    };

    let footer = Paragraph::new(Span::styled(help_text, Style::default().fg(NEON_CYAN))).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .border_style(Style::default().fg(DIM_VIOLET))
            .style(Style::default().bg(BG_PANEL)),
    );
    f.render_widget(footer, outer[2]);
}

fn draw_setup(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(19),
            Constraint::Length(3),
            Constraint::Length(3),
        ])
        .split(area);

    let field_label_style = |field: SetupField| {
        if app.active_field == field {
            Style::default()
                .fg(CYBER_YELLOW)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(NEON_CYAN)
        }
    };

    let field_value_style = |field: SetupField| {
        if app.active_field == field {
            Style::default()
                .fg(TEXT_LIGHT)
                .bg(BG_HIGHLIGHT)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(TEXT_LIGHT)
        }
    };

    let marker = |field: SetupField| {
        if app.active_field == field {
            " » "
        } else {
            "   "
        }
    };

    let subnet_line = if let Some(s) = app.subnets.get(app.selected_subnet) {
        format!(
            "{}[IFACE: {}]  {}/{}   ({}/{})",
            marker(SetupField::Subnet),
            s.iface,
            s.ip,
            s.prefix,
            app.selected_subnet + 1,
            app.subnets.len()
        )
    } else {
        "   NO_SUBNET_FOUND".to_string()
    };

    let custom_conc_display = if app.custom_concurrency_str.is_empty() {
        "800".to_string()
    } else {
        app.custom_concurrency_str.clone()
    };

    let timeout_display = if app.timeout_str.is_empty() {
        "100".to_string()
    } else {
        app.timeout_str.clone()
    };

    let reports_dir_display = if app.reports_dir_str.trim().is_empty() {
        DEFAULT_REPORTS_DIR.to_string()
    } else {
        app.reports_dir_str.clone()
    };

    let ports_info = format_ports_summary(app.port_mode, &app.custom_ports_str);

    let lines = vec![
        Line::from(Span::styled(
            " ◈ TARGET_MODE // TRYB CELU SKANOWANIA (←/→):",
            field_label_style(SetupField::TargetMode),
        )),
        Line::from(Span::styled(
            format!(
                " {}{} ",
                marker(SetupField::TargetMode),
                app.target_mode.label()
            ),
            field_value_style(SetupField::TargetMode),
        )),
        Line::from(Span::styled(
            " ◈ TARGET_SUBNET // PODSIEĆ LAN (←/→):",
            field_label_style(SetupField::Subnet),
        )),
        Line::from(Span::styled(
            format!(" {subnet_line} "),
            field_value_style(SetupField::Subnet),
        )),
        Line::from(Span::styled(
            " ◈ TARGET_IPS // KONKRETNE IP / LISTA (np. 192.168.1.1,192.168.1.50):",
            field_label_style(SetupField::CustomTargets),
        )),
        Line::from(Span::styled(
            format!(
                " {}{} ",
                marker(SetupField::CustomTargets),
                app.custom_targets_str
            ),
            field_value_style(SetupField::CustomTargets),
        )),
        Line::from(Span::styled(
            " ◈ PORT_SPECTRUM // TRYB ZAKRESU PORTÓW (←/→):",
            field_label_style(SetupField::PortRange),
        )),
        Line::from(Span::styled(
            format!(
                " {}{}  [{}]",
                marker(SetupField::PortRange),
                app.port_mode.label(),
                ports_info
            ),
            field_value_style(SetupField::PortRange),
        )),
        Line::from(Span::styled(
            " ◈ CUSTOM_PORTS // WŁASNE PORTY I ZAKRESY (np. 22,80,443,8000-8080):",
            field_label_style(SetupField::CustomPorts),
        )),
        Line::from(Span::styled(
            format!(" {}{} ", marker(SetupField::CustomPorts), app.custom_ports_str),
            field_value_style(SetupField::CustomPorts),
        )),
        Line::from(Span::styled(
            " ◈ THREAD_SWARM // RÓWNOLEGŁOŚĆ MAX_CONCURRENT (←/→):",
            field_label_style(SetupField::Concurrency),
        )),
        Line::from(Span::styled(
            format!(
                " {}{}  [ACTIVE: {}] ",
                marker(SetupField::Concurrency),
                app.concurrency_preset.label(),
                app.effective_concurrency()
            ),
            field_value_style(SetupField::Concurrency),
        )),
        Line::from(Span::styled(
            " ◈ MANUAL_SWARM // WŁASNA WARTOŚĆ MAX_CONCURRENT (0-9):",
            field_label_style(SetupField::CustomConcurrency),
        )),
        Line::from(Span::styled(
            format!(
                " {}{} sockets ",
                marker(SetupField::CustomConcurrency),
                custom_conc_display
            ),
            field_value_style(SetupField::CustomConcurrency),
        )),
        Line::from(Span::styled(
            " ◈ PACKET_TTL // TIMEOUT NA PORT W MS (0-9):",
            field_label_style(SetupField::TimeoutMs),
        )),
        Line::from(Span::styled(
            format!(" {}{} ms ", marker(SetupField::TimeoutMs), timeout_display),
            field_value_style(SetupField::TimeoutMs),
        )),
        Line::from(Span::styled(
            " ◈ REPORTS_DIR // DEDYKOWANY KATALOG RAPORTÓW (edytowalny, [L] przeglądaj):",
            field_label_style(SetupField::ReportsDir),
        )),
        Line::from(Span::styled(
            format!(" {}{} ", marker(SetupField::ReportsDir), reports_dir_display),
            field_value_style(SetupField::ReportsDir),
        )),
    ];

    let config_box = Paragraph::new(lines).block(cyber_block(
        " ◈ DECK_CONFIGURATION // PARAMETRY SKANOWANIA ",
        NEON_CYAN,
        BorderType::Thick,
    ));
    f.render_widget(config_box, chunks[0]);

    let oui_line = match app.oui_db.state {
        OuiDbState::Ready => Line::from(vec![
            Span::styled(
                " ✔ BAZA OUI ZAŁADOWANA: ",
                Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{} producentów", app.oui_db.entries.len()),
                Style::default().fg(CYBER_YELLOW).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  │  Źródło: {}  │  {}", app.oui_db.source, app.oui_db.detail),
                Style::default().fg(TEXT_LIGHT),
            ),
            Span::styled("  │  [U] odśwież", Style::default().fg(NEON_CYAN)),
        ]),
        OuiDbState::Loading => Line::from(vec![
            Span::styled(
                " ⟳ POBIERANIE / ŁADOWANIE BAZY OUI: ",
                Style::default().fg(WARN_AMBER).add_modifier(Modifier::BOLD),
            ),
            Span::styled(app.oui_db.detail.clone(), Style::default().fg(TEXT_LIGHT)),
        ]),
        OuiDbState::Missing => Line::from(vec![
            Span::styled(
                " ✖ BRAK BAZY OUI: ",
                Style::default().fg(ERR_RED).add_modifier(Modifier::BOLD),
            ),
            Span::styled(app.oui_db.detail.clone(), Style::default().fg(TEXT_LIGHT)),
            Span::styled(
                "  │  Wciśnij [U], aby spróbować pobrać",
                Style::default().fg(CYBER_YELLOW),
            ),
        ]),
    };

    let oui_box = Paragraph::new(oui_line).block(cyber_block(
        " ◈ OUI_DATABASE // STATUS BAZY PRODUCENTÓW MAC ",
        if app.oui_db.state == OuiDbState::Ready {
            ACID_GREEN
        } else {
            WARN_AMBER
        },
        BorderType::Plain,
    ));
    f.render_widget(oui_box, chunks[1]);

    let msg = app.status_message.as_deref().unwrap_or(
        "READY // [S / ENTER] START SKANU  │  [L] PRZEGLĄDAJ ZAPISANE RAPORTY",
    );
    let info_box = Paragraph::new(Span::styled(
        format!(" ⚡ {msg}"),
        Style::default()
            .fg(ACID_GREEN)
            .add_modifier(Modifier::BOLD),
    ))
    .block(cyber_block(" ◈ SYSTEM_LOG ", NEON_MAGENTA, BorderType::Plain));
    f.render_widget(info_box, chunks[2]);
}

fn draw_scan_view(f: &mut Frame, app: &App, area: Rect) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(4),
        ])
        .split(area);

    let (progress_ratio, progress_label) = if app.total_ports_planned == 0 {
        let ratio = if app.discovery_total == 0 {
            0.0
        } else {
            (app.discovery_checked as f64 / app.discovery_total as f64).clamp(0.0, 1.0)
        };
        (
            ratio,
            format!(
                "HOST_SWEEP // {}/{} ADRESÓW ({:.0}%)",
                app.discovery_checked,
                app.discovery_total,
                ratio * 100.0
            ),
        )
    } else {
        let ratio = (app.total_ports_scanned as f64 / app.total_ports_planned as f64).clamp(0.0, 1.0);
        let host_txt = app
            .current_host
            .map(|h| {
                format!(
                    "  ║  TARGET [{}/{}]: {}",
                    app.current_host_idx,
                    app.active_hosts.len(),
                    h
                )
            })
            .unwrap_or_default();
        (
            ratio,
            format!(
                "PORT_PROBE // {}/{} ({:.1}%){}",
                app.total_ports_scanned,
                app.total_ports_planned,
                ratio * 100.0,
                host_txt
            ),
        )
    };

    let gauge = Gauge::default()
        .block(cyber_block(
            " ◈ NEURAL_PROGRESS // POSTĘP ",
            NEON_CYAN,
            BorderType::Thick,
        ))
        .gauge_style(
            Style::default()
                .fg(NEON_MAGENTA)
                .bg(Color::Rgb(28, 22, 48))
                .add_modifier(Modifier::BOLD),
        )
        .ratio(progress_ratio)
        .label(Span::styled(
            progress_label,
            Style::default()
                .fg(CYBER_YELLOW)
                .add_modifier(Modifier::BOLD),
        ));
    f.render_widget(gauge, vertical[0]);

    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
        .split(vertical[1]);

    let selected_host_ip: Option<Ipv4Addr> = app
        .active_hosts
        .get(app.selected_node_idx)
        .map(|h| h.ip);

    let host_items: Vec<ListItem> = if app.active_hosts.is_empty() {
        vec![ListItem::new(Span::styled(
            "  SKANOWANIE CELÓW...",
            Style::default().fg(DIM_VIOLET),
        ))]
    } else {
        app.active_hosts
            .iter()
            .enumerate()
            .map(|(idx, h)| {
                let is_scanning = app.current_host == Some(h.ip);
                let is_selected = idx == app.selected_node_idx;
                let mac_short = h.mac.as_deref().unwrap_or("??:??:??:??:??:??");
                let hn_suffix = h
                    .hostname
                    .as_deref()
                    .map(|n| format!(" [{n}]"))
                    .unwrap_or_default();

                let sel_prefix = if is_selected { "»" } else { " " };
                let scan_tag = if is_scanning { " [SCAN]" } else { "" };
                let line1 = format!(" {sel_prefix} {}{}{scan_tag}", h.ip, hn_suffix);
                let line2 = format!("     {mac_short} │ {}", h.vendor);

                let bg = if is_selected {
                    BG_HIGHLIGHT
                } else {
                    BG_PANEL
                };

                let style1 = if is_selected {
                    Style::default()
                        .fg(CYBER_YELLOW)
                        .bg(bg)
                        .add_modifier(Modifier::BOLD)
                } else if is_scanning {
                    Style::default()
                        .fg(ACID_GREEN)
                        .bg(bg)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                        .fg(NEON_CYAN)
                        .bg(bg)
                        .add_modifier(Modifier::BOLD)
                };

                let style2 = if is_selected {
                    Style::default().fg(ACID_GREEN).bg(bg)
                } else {
                    Style::default().fg(DIM_VIOLET).bg(bg)
                };

                ListItem::new(vec![
                    Line::from(Span::styled(line1, style1)),
                    Line::from(Span::styled(line2, style2)),
                ])
            })
            .collect()
    };

    let nodes_border = if app.scan_focus == ScanFocus::Nodes {
        CYBER_YELLOW
    } else {
        NEON_CYAN
    };
    let hosts_title = format!(" ◈ LIVE_NODES ({}) ", app.active_hosts.len());
    let hosts_list = List::new(host_items).block(cyber_block(
        &hosts_title,
        nodes_border,
        BorderType::Plain,
    ));
    f.render_widget(hosts_list, mid[0]);

    let grouped_ports = app.grouped_open_ports();
    let mut all_rows: Vec<Row> = Vec::new();
    for (host, ports) in grouped_ports {
        if app.filter_by_selected_node && Some(host) != selected_host_ip {
            continue;
        }

        let info = app.host_lookup(host);
        let mac_txt = info.and_then(|h| h.mac.as_deref()).unwrap_or("NO_MAC");
        let vendor_txt = info.map(|h| h.vendor.as_str()).unwrap_or("NO_OUI_DB");
        let hn_txt = info
            .and_then(|h| h.hostname.as_deref())
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();

        all_rows.push(
            Row::new(vec![
                Cell::from(format!("◈ {host}{hn_txt}")),
                Cell::from(format!("[{} OPEN]", ports.len())),
                Cell::from(mac_txt),
                Cell::from(vendor_txt),
            ])
            .style(
                Style::default()
                    .fg(CYBER_YELLOW)
                    .bg(BG_HIGHLIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        );

        for (port, latency, banner) in ports {
            let service = identify_service(port);
            let service_style = if service == "—" {
                Style::default().fg(DIM_VIOLET)
            } else {
                Style::default()
                    .fg(NEON_CYAN)
                    .add_modifier(Modifier::BOLD)
            };

            let banner_display = banner.unwrap_or_else(|| "—".to_string());
            let banner_style = if banner_display != "—" {
                Style::default().fg(CYBER_YELLOW)
            } else {
                Style::default().fg(DIM_VIOLET)
            };

            all_rows.push(
                Row::new(vec![
                    Cell::from(banner_display).style(banner_style),
                    Cell::from(format!("  ├─ {port}")).style(
                        Style::default()
                            .fg(ACID_GREEN)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Cell::from(service).style(service_style),
                    Cell::from(format!("{latency:.2?}")).style(Style::default().fg(TEXT_LIGHT)),
                ])
                .style(Style::default().bg(BG_PANEL)),
            );
        }
    }

    let max_scroll = all_rows.len().saturating_sub(1);
    let scroll_offset = app.ports_scroll.min(max_scroll);
    let visible_rows: Vec<Row> = all_rows.into_iter().skip(scroll_offset).collect();

    let ports_border = if app.scan_focus == ScanFocus::Ports {
        CYBER_YELLOW
    } else {
        NEON_MAGENTA
    };
    let filter_tag = if app.filter_by_selected_node {
        selected_host_ip
            .map(|ip| format!(" [FILTER: {ip}]"))
            .unwrap_or_else(|| " [FILTER: ON]".to_string())
    } else {
        String::new()
    };
    let ports_title = format!(" ◈ EXPOSED_PORTS ({}){} ", app.open_ports.len(), filter_tag);
    let ports_table = Table::new(
        visible_rows,
        [
            Constraint::Length(26),
            Constraint::Length(12),
            Constraint::Length(18),
            Constraint::Min(10),
        ],
    )
    .header(
        Row::new(vec!["NODE / BANNER", "PORT", "PROTOCOL", "RTT / VENDOR"]).style(
            Style::default()
                .fg(NEON_MAGENTA)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(cyber_block(
        &ports_title,
        ports_border,
        BorderType::Double,
    ));
    f.render_widget(ports_table, mid[1]);

    let elapsed = app.elapsed();
    let secs = elapsed.as_secs_f64();
    let pps = if secs > 0.0 {
        app.total_ports_scanned as f64 / secs
    } else {
        0.0
    };

    let oui_short = match app.oui_db.state {
        OuiDbState::Ready => Span::styled(
            format!("OUI:{}k", app.oui_db.entries.len() / 1000),
            Style::default()
                .fg(ACID_GREEN)
                .add_modifier(Modifier::BOLD),
        ),
        OuiDbState::Loading => Span::styled(
            "OUI:SYNC",
            Style::default()
                .fg(WARN_AMBER)
                .add_modifier(Modifier::BOLD),
        ),
        OuiDbState::Missing => Span::styled(
            "OUI:NONE",
            Style::default()
                .fg(ERR_RED)
                .add_modifier(Modifier::BOLD),
        ),
    };

    let mut telemetry_spans = vec![
        Span::styled(" ", Style::default()),
        oui_short,
        Span::styled("  ║  PROBED: ", Style::default().fg(DIM_VIOLET)),
        Span::styled(
            format!("{}", app.total_ports_scanned),
            Style::default()
                .fg(CYBER_YELLOW)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ║  ELAPSED: ", Style::default().fg(DIM_VIOLET)),
        Span::styled(
            format!("{elapsed:.2?}"),
            Style::default()
                .fg(NEON_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ║  SPEED: ", Style::default().fg(DIM_VIOLET)),
        Span::styled(
            format!("{pps:.0} p/s"),
            Style::default()
                .fg(ACID_GREEN)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    if let Some(m) = &app.status_message {
        telemetry_spans.push(Span::styled("  ║  ", Style::default().fg(DIM_VIOLET)));
        telemetry_spans.push(Span::styled(
            m.as_str(),
            Style::default()
                .fg(NEON_MAGENTA)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let stats_box = Paragraph::new(Line::from(telemetry_spans)).block(cyber_block(
        " ◈ TELEMETRY // STATYSTYKI ",
        NEON_CYAN,
        BorderType::Plain,
    ));
    f.render_widget(stats_box, vertical[2]);
}

fn draw_reports_browser(f: &mut Frame, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
        .split(area);

    let items: Vec<ListItem> = if app.report_files.is_empty() {
        vec![ListItem::new(Span::styled(
            "  Brak plików raportów",
            Style::default().fg(DIM_VIOLET),
        ))]
    } else {
        app.report_files
            .iter()
            .map(|rf| {
                ListItem::new(vec![
                    Line::from(Span::styled(
                        format!(" ◈ {}", rf.name),
                        Style::default().fg(NEON_CYAN).add_modifier(Modifier::BOLD),
                    )),
                    Line::from(Span::styled(
                        format!("    {} B", rf.size_bytes),
                        Style::default().fg(DIM_VIOLET),
                    )),
                ])
            })
            .collect()
    };

    let list_title = format!(
        " ◈ REPORTS_DIR: {} ({}) ",
        app.reports_dir_path().display(),
        app.report_files.len()
    );
    let files_list = List::new(items)
        .block(cyber_block(&list_title, NEON_CYAN, BorderType::Thick))
        .highlight_style(
            Style::default()
                .fg(CYBER_YELLOW)
                .bg(BG_HIGHLIGHT)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol(" » ");

    let mut list_state_clone = app.report_list_state.clone();
    f.render_stateful_widget(files_list, panes[0], &mut list_state_clone);

    let max_line = app.report_preview_lines.len().saturating_sub(1);
    let scroll = app.report_preview_scroll.min(max_line);
    let preview_lines: Vec<Line> = app
        .report_preview_lines
        .iter()
        .skip(scroll)
        .map(|l| Line::from(Span::styled(l.clone(), Style::default().fg(TEXT_LIGHT))))
        .collect();

    let selected_name = app
        .report_list_state
        .selected()
        .and_then(|i| app.report_files.get(i))
        .map(|r| r.name.as_str())
        .unwrap_or("BRAK_PLIKU");

    let preview_title = format!(
        " ◈ REPORT_PREVIEW // {selected_name} (linia {}) ",
        scroll + 1
    );
    let preview_box = Paragraph::new(preview_lines)
        .block(cyber_block(&preview_title, NEON_MAGENTA, BorderType::Double));
    f.render_widget(preview_box, panes[1]);
}

fn oui_cache_paths() -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from("oui_cache.txt")];
    if let Ok(home) = env::var("HOME") {
        paths.push(
            PathBuf::from(home)
                .join(".cache")
                .join("async-scanner")
                .join("oui_cache.txt"),
        );
    }
    paths
}

fn save_oui_cache(raw_content: &str) {
    for path in oui_cache_paths() {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if fs::write(&path, raw_content).is_ok() {
            break;
        }
    }
}

fn parse_oui_prefix(raw: &str) -> Option<String> {
    let hex_only: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_uppercase();
    if hex_only.len() < 6 {
        return None;
    }
    let p = &hex_only[..6];
    Some(format!("{}:{}:{}", &p[0..2], &p[2..4], &p[4..6]))
}

fn parse_oui_text(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if trimmed.contains("(hex)") {
            if let Some((left, right)) = trimmed.split_once("(hex)") {
                if let Some(oui) = parse_oui_prefix(left) {
                    let vendor = right.trim();
                    if !vendor.is_empty() {
                        map.entry(oui).or_insert_with(|| vendor.to_string());
                    }
                }
            }
            continue;
        }

        if trimmed.contains('\t') {
            let cols: Vec<&str> = trimmed.split('\t').collect();
            if cols.len() >= 2 {
                if let Some(oui) = parse_oui_prefix(cols[0]) {
                    let vendor = if cols.len() >= 3 && !cols[2].trim().is_empty() {
                        cols[2].trim()
                    } else {
                        cols[1].trim()
                    };
                    if !vendor.is_empty() {
                        map.entry(oui).or_insert_with(|| vendor.to_string());
                    }
                }
            }
            continue;
        }

        if let Some((prefix_raw, vendor_raw)) = trimmed.split_once(char::is_whitespace) {
            if let Some(oui) = parse_oui_prefix(prefix_raw) {
                let vendor = vendor_raw.trim();
                if !vendor.is_empty() {
                    map.entry(oui).or_insert_with(|| vendor.to_string());
                }
            }
        }
    }

    map
}

async fn download_text_from_url(url: &str) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("async-scanner-tui/0.2")
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    resp.text().await.map_err(|e| e.to_string())
}

async fn load_or_download_oui_db(force_download: bool) -> OuiDatabase {
    if !force_download {
        for path in oui_cache_paths() {
            if let Ok(content) = fs::read_to_string(&path) {
                let entries = parse_oui_text(&content);
                if !entries.is_empty() {
                    return OuiDatabase {
                        state: OuiDbState::Ready,
                        entries,
                        source: "cache".to_string(),
                        detail: path.display().to_string(),
                    };
                }
            }
        }
    }

    match download_text_from_url(NMAP_MAC_PREFIXES_URL).await {
        Ok(body) => {
            let entries = parse_oui_text(&body);
            if !entries.is_empty() {
                save_oui_cache(&body);
                return OuiDatabase {
                    state: OuiDbState::Ready,
                    entries,
                    source: "github/nmap".to_string(),
                    detail: "pobrano i zapisano w cache".to_string(),
                };
            }
        }
        Err(err_nmap) => {
            if let Ok(body) = download_text_from_url(IEEE_OUI_URL).await {
                let entries = parse_oui_text(&body);
                if !entries.is_empty() {
                    save_oui_cache(&body);
                    return OuiDatabase {
                        state: OuiDbState::Ready,
                        entries,
                        source: "ieee.org".to_string(),
                        detail: "pobrano i zapisano w cache".to_string(),
                    };
                }
            }

            for sys_path in [
                "/usr/share/nmap/nmap-mac-prefixes",
                "/usr/share/ieee-data/oui.txt",
                "/var/lib/ieee-data/oui.txt",
            ] {
                if let Ok(content) = fs::read_to_string(sys_path) {
                    let entries = parse_oui_text(&content);
                    if !entries.is_empty() {
                        return OuiDatabase {
                            state: OuiDbState::Ready,
                            entries,
                            source: "local-file".to_string(),
                            detail: sys_path.to_string(),
                        };
                    }
                }
            }

            return OuiDatabase::missing(format!("błąd pobierania ({err_nmap})"));
        }
    }

    OuiDatabase::missing("pusta odpowiedź źródła OUI")
}

async fn detect_lan_subnets() -> Vec<InterfaceSubnet> {
    let output = match Command::new("ip")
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

fn subnet_ips(ip: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    if prefix >= 31 {
        return vec![ip];
    }
    let ip_u32 = u32::from(ip);
    let mask = !0u32 << (32 - prefix);
    let network = ip_u32 & mask;
    let broadcast = network | !mask;

    ((network + 1)..broadcast).map(Ipv4Addr::from).collect()
}

async fn find_active_hosts(ips: Vec<Ipv4Addr>, tx: mpsc::UnboundedSender<ScanEvent>) -> Vec<Ipv4Addr> {
    let total = ips.len();
    let _ = tx.send(ScanEvent::DiscoveryProgress { checked: 0, total });

    let sem = Arc::new(Semaphore::new(256));
    let mut tasks = Vec::with_capacity(total);

    for ip in ips {
        let permit = sem.clone().acquire_owned().await.unwrap();
        tasks.push(tokio::spawn(async move {
            let ok = Command::new("ping")
                .args(["-c", "1", "-W", "1", &ip.to_string()])
                .output()
                .await
                .map(|o| o.status.success())
                .unwrap_or(false);

            drop(permit);
            if ok { Some(ip) } else { None }
        }));
    }

    let mut active = Vec::new();
    for (idx, t) in tasks.into_iter().enumerate() {
        if let Ok(Some(ip)) = t.await {
            active.push(ip);
        }
        if (idx + 1) % 16 == 0 || idx + 1 == total {
            let _ = tx.send(ScanEvent::DiscoveryProgress {
                checked: idx + 1,
                total,
            });
        }
    }
    active.sort();
    active
}

async fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    let ip_s = ip.to_string();

    if let Ok(out) = Command::new("avahi-resolve-address")
        .args(["-4", &ip_s])
        .output()
        .await
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some((_, host_raw)) = text.trim().split_once('\t') {
                let host = host_raw.trim().trim_end_matches('.');
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }

    if let Ok(out) = Command::new("getent").args(["hosts", &ip_s]).output().await {
        if out.status.success() {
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
    }

    None
}

fn normalize_mac(raw: &str) -> Option<String> {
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

async fn lookup_mac_table() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();

    if let Ok(output) = Command::new("ip").args(["-4", "neigh", "show"]).output().await {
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

async fn enrich_hosts_with_mac_and_vendor(
    ips: Vec<Ipv4Addr>,
    oui_db: &OuiDatabase,
) -> Vec<HostInfo> {
    let mac_map = lookup_mac_table().await;
    let mut name_tasks = Vec::with_capacity(ips.len());

    for &ip in &ips {
        name_tasks.push(tokio::spawn(async move {
            let hostname = resolve_hostname(ip).await;
            (ip, hostname)
        }));
    }

    let mut hostnames = HashMap::new();
    for t in name_tasks {
        if let Ok((ip, hn)) = t.await {
            if let Some(name) = hn {
                hostnames.insert(ip, name);
            }
        }
    }

    ips.into_iter()
        .map(|ip| {
            let hostname = hostnames.get(&ip).cloned();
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
            }
        })
        .collect()
}

fn sanitize_banner_line(raw: &str) -> Option<String> {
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

async fn grab_banner(stream: &mut TcpStream, port: u16) -> Option<String> {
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

async fn scan_host_ports_streaming(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout_ms: u64,
    semaphore: Arc<Semaphore>,
    tx: mpsc::UnboundedSender<ScanEvent>,
) {
    let mut tasks = Vec::with_capacity(ports.len());

    for &port in ports {
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        tasks.push(tokio::spawn(async move {
            let addr = SocketAddr::new(ip.into(), port);
            let start = Instant::now();
            let res = timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr)).await;
            let latency = start.elapsed();
            drop(permit);

            match res {
                Ok(Ok(mut stream)) => {
                    let banner = grab_banner(&mut stream, port).await;
                    Some((port, latency, banner))
                }
                _ => None,
            }
        }));
    }

    let mut batch_scanned: u64 = 0;
    for t in tasks {
        batch_scanned += 1;
        let open = match t.await {
            Ok(Some(entry)) => Some(entry),
            _ => None,
        };

        if open.is_some() || batch_scanned >= 128 {
            let _ = tx.send(ScanEvent::PortScanned {
                host: ip,
                scanned_ports_delta: batch_scanned,
                open,
            });
            batch_scanned = 0;
        }
    }

    if batch_scanned > 0 {
        let _ = tx.send(ScanEvent::PortScanned {
            host: ip,
            scanned_ports_delta: batch_scanned,
            open: None,
        });
    }
}

fn identify_service(port: u16) -> &'static str {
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
