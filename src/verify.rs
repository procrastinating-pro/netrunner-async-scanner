//! Głęboka weryfikacja usługi na otwartym porcie.
//!
//! Numer portu (i nazwa z IANA) to tylko domysł — np. 6000 to „X11” w rejestrze, ale na
//! modemie LTE może tam działać zupełnie inna usługa. Ten moduł sprawdza, co naprawdę
//! odpowiada na porcie:
//!
//! 1. sondy wbudowane (bez zewnętrznych narzędzi): pasywny banner, żądanie HTTP,
//!    wykrycie TLS, natywny handshake X11 (czy serwer wpuszcza bez autoryzacji),
//!    wykrycie „tcpwrapped” (połączenie przyjęte i od razu zamknięte bez danych);
//! 2. `nmap -sV` (+ `--script x11-access` dla 6000–6063, `ssl-cert` dla TLS), jeśli dostępny;
//! 3. `openssl s_client` — Subject/Issuer/ważność certyfikatu dla usług szyfrowanych;
//!    gdy go brak (np. na Windows) albo zawiedzie — natywny handshake TLS (rustls).
//!
//! Na podstawie wyniku ryzyko jest oceniane ponownie (`reassess`).

use crate::engine::command;
use crate::security::{assess_port, Finding, Severity};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const PASSIVE_WAIT: Duration = Duration::from_millis(1500);
const PROBE_WAIT: Duration = Duration::from_millis(2000);
const NMAP_TIMEOUT: Duration = Duration::from_secs(90);
const OPENSSL_TIMEOUT: Duration = Duration::from_secs(10);
const NATIVE_TLS_TIMEOUT: Duration = Duration::from_secs(8);

/// Porty, na których domyślnie oczekujemy TLS od pierwszego bajtu.
const TLS_PORTS: &[u16] = &[
    443, 465, 636, 853, 990, 992, 993, 995, 5061, 5986, 6697, 8443, 8883, 9443, 10443,
];

#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyOptions {
    pub use_nmap: bool,
    pub use_openssl: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Tools {
    pub nmap: bool,
    pub openssl: bool,
}

/// Sprawdza, które zewnętrzne narzędzia są dostępne w PATH.
pub async fn detect_tools() -> Tools {
    async fn has(cmd: &str, arg: &str) -> bool {
        command(cmd)
            .arg(arg)
            .kill_on_drop(true)
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    let nmap_cmd = nmap_program();
    let (nmap, openssl) = tokio::join!(has(&nmap_cmd, "--version"), has("openssl", "version"));
    Tools { nmap, openssl }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum X11Access {
    /// Serwer X przyjął połączenie bez żadnej autoryzacji.
    Open,
    /// Serwer odrzucił połączenie (zwykle „Authorization required” / „No protocol specified”).
    Denied(String),
    /// Serwer żąda dodatkowego uwierzytelnienia.
    AuthRequired,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsInfo {
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub protocol: String,
    pub self_signed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyStatus {
    /// Usługa rozpoznana.
    Identified,
    /// Połączenie przyjęte i zamknięte bez danych — usługa za filtrem (tcpwrapped).
    TcpWrapped,
    /// Port przyjmuje połączenia, ale usługi nie udało się rozpoznać.
    Unknown,
    /// Port nie przyjmuje już połączeń.
    Closed,
}

#[derive(Clone, Debug)]
pub struct Verification {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub status: VerifyStatus,
    /// Nazwa usługi (np. „ssh”, „http”, „x11”, „mqtt”).
    pub service: Option<String>,
    /// Produkt i wersja (np. „OpenSSH 9.6p1”, „nginx 1.24.0”).
    pub product: Option<String>,
    pub tls: Option<TlsInfo>,
    pub x11: Option<X11Access>,
    pub http_server: Option<String>,
    pub http_status: Option<String>,
    pub banner: Option<String>,
    /// Surowe wyniki poszczególnych sond — do okna szczegółów.
    pub log: Vec<String>,
    pub tools: Vec<&'static str>,
    pub took: Duration,
}

impl Verification {
    /// Jednolinijkowe podsumowanie do tabeli.
    pub fn summary(&self) -> String {
        match self.status {
            VerifyStatus::Closed => {
                return "brak odpowiedzi (zamknięty/filtrowany/host offline)".into()
            }
            VerifyStatus::TcpWrapped => return "tcpwrapped".into(),
            _ => {}
        }
        if let Some(x) = &self.x11 {
            return match x {
                X11Access::Open => "X11 OTWARTY (bez autoryzacji)".into(),
                X11Access::Denied(r) => format!("X11 — odmowa: {r}"),
                X11Access::AuthRequired => "X11 — wymaga uwierzytelnienia".into(),
            };
        }
        let mut parts = Vec::new();
        if let Some(s) = &self.service {
            parts.push(s.clone());
        }
        if let Some(p) = &self.product {
            parts.push(p.clone());
        } else if let Some(h) = &self.http_server {
            parts.push(h.clone());
        }
        if let Some(t) = &self.tls {
            parts.push(format!("TLS CN: {}", short_dn(&t.subject)));
        }
        if parts.is_empty() {
            "nierozpoznana usługa".into()
        } else {
            parts.join(" · ")
        }
    }
}

fn short_dn(dn: &str) -> String {
    dn.split(',')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("CN = ").or_else(|| p.strip_prefix("CN=")))
        .unwrap_or(dn)
        .to_string()
}

fn printable(bytes: &[u8], max: usize) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() && c != '\n' { '.' } else { c })
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

// === SONDY WBUDOWANE ===

enum Read {
    Data(Vec<u8>),
    /// Druga strona zamknęła połączenie bez wysłania danych.
    Eof,
    /// Cisza do upływu czasu.
    Silent,
    Error(String),
}

async fn read_some(stream: &mut TcpStream, wait: Duration) -> Read {
    let mut buf = vec![0u8; 4096];
    match timeout(wait, stream.read(&mut buf)).await {
        Ok(Ok(0)) => Read::Eof,
        Ok(Ok(n)) => {
            buf.truncate(n);
            // dobierz resztę, jeśli właśnie płynie
            let mut more = [0u8; 4096];
            if let Ok(Ok(m)) = timeout(Duration::from_millis(200), stream.read(&mut more)).await {
                buf.extend_from_slice(&more[..m]);
            }
            Read::Data(buf)
        }
        // reset/abort po przyjęciu połączenia = usługa odrzuca klienta bez danych
        Ok(Err(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            Read::Eof
        }
        Ok(Err(e)) => Read::Error(e.to_string()),
        Err(_) => Read::Silent,
    }
}

async fn connect(addr: SocketAddr) -> Result<TcpStream, String> {
    match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timeout".into()),
    }
}

/// Handshake X11 (protokół 11.0, little-endian, bez danych autoryzacji).
/// Odpowiedź: bajt 0 = Failed (+ powód), 1 = Success, 2 = Authenticate.
pub async fn probe_x11(addr: SocketAddr) -> Result<X11Access, String> {
    let mut s = connect(addr).await?;
    let req: [u8; 12] = [b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    timeout(PROBE_WAIT, s.write_all(&req))
        .await
        .map_err(|_| "timeout zapisu".to_string())?
        .map_err(|e| e.to_string())?;
    match read_some(&mut s, PROBE_WAIT).await {
        Read::Data(d) if d.len() >= 8 => match d[0] {
            1 => Ok(X11Access::Open),
            2 => Ok(X11Access::AuthRequired),
            0 => {
                let len = d[1] as usize;
                let reason = d
                    .get(8..8 + len)
                    .map(|r| printable(r, 200))
                    .unwrap_or_default();
                Ok(X11Access::Denied(if reason.is_empty() {
                    "brak powodu".into()
                } else {
                    reason
                }))
            }
            b => Err(format!(
                "to nie jest serwer X11 (pierwszy bajt odpowiedzi 0x{b:02x})"
            )),
        },
        Read::Data(d) => Err(format!(
            "to nie jest serwer X11 (odpowiedź: {:?})",
            printable(&d, 60)
        )),
        Read::Eof => Err("połączenie zamknięte bez odpowiedzi X11".into()),
        Read::Silent => Err("brak odpowiedzi na handshake X11".into()),
        Read::Error(e) => Err(e),
    }
}

struct NativeResult {
    closed: bool,
    passive: Option<String>,
    http_status: Option<String>,
    http_server: Option<String>,
    http_title: Option<String>,
    looks_tls: bool,
    wrapped_votes: u8,
    log: Vec<String>,
}

async fn native_probes(addr: SocketAddr) -> NativeResult {
    let mut r = NativeResult {
        closed: false,
        passive: None,
        http_status: None,
        http_server: None,
        http_title: None,
        looks_tls: false,
        wrapped_votes: 0,
        log: Vec::new(),
    };

    // 1) pasywnie: część usług (SSH, FTP, SMTP, MQTT-banner…) mówi pierwsza
    match connect(addr).await {
        Err(e) => {
            r.closed = true;
            r.log.push(format!("[native] connect: {e}"));
            return r;
        }
        Ok(mut s) => match read_some(&mut s, PASSIVE_WAIT).await {
            Read::Data(d) => {
                let text = printable(&d, 300);
                r.log.push(format!("[native] banner pasywny: {text}"));
                r.passive = Some(text.lines().next().unwrap_or("").to_string());
            }
            Read::Eof => {
                r.wrapped_votes += 1;
                r.log
                    .push("[native] połączenie przyjęte i zamknięte bez danych".into());
            }
            Read::Silent => r
                .log
                .push("[native] brak bannera (usługa czeka na klienta)".into()),
            Read::Error(e) => r.log.push(format!("[native] odczyt: {e}")),
        },
    }

    // 2) aktywnie: żądanie HTTP (rozpozna też TLS po alercie 0x15 0x03)
    if r.passive.is_none() {
        if let Ok(mut s) = connect(addr).await {
            let req = format!(
                "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: async-scanner-verify\r\n\r\n",
                addr.ip()
            );
            let _ = timeout(PROBE_WAIT, s.write_all(req.as_bytes())).await;
            match read_some(&mut s, PROBE_WAIT).await {
                Read::Data(d) => {
                    if d.len() >= 2 && d[0] == 0x15 && d[1] == 0x03 {
                        r.looks_tls = true;
                        r.log
                            .push("[native] odpowiedź to alert TLS — usługa szyfrowana".into());
                    } else {
                        let text = String::from_utf8_lossy(&d).to_string();
                        if text.starts_with("HTTP/") {
                            r.http_status = text.lines().next().map(|l| l.trim().to_string());
                            for line in text.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("server") {
                                        r.http_server = Some(v.trim().to_string());
                                    }
                                }
                            }
                            let lower = text.to_lowercase();
                            if let (Some(a), Some(b)) =
                                (lower.find("<title>"), lower.find("</title>"))
                            {
                                if b > a + 7 {
                                    r.http_title = Some(printable(&text.as_bytes()[a + 7..b], 80));
                                }
                            }
                            r.log.push(format!(
                                "[native] HTTP: {} | Server: {} | title: {}",
                                r.http_status.as_deref().unwrap_or("?"),
                                r.http_server.as_deref().unwrap_or("—"),
                                r.http_title.as_deref().unwrap_or("—")
                            ));
                        } else {
                            let t = printable(&d, 200);
                            r.log
                                .push(format!("[native] odpowiedź na HTTP (nie-HTTP): {t}"));
                            r.passive
                                .get_or_insert(t.lines().next().unwrap_or("").to_string());
                        }
                    }
                }
                Read::Eof => {
                    r.wrapped_votes += 1;
                    r.log
                        .push("[native] żądanie HTTP: połączenie zamknięte bez odpowiedzi".into());
                }
                Read::Silent => r.log.push("[native] żądanie HTTP: brak odpowiedzi".into()),
                Read::Error(e) => r.log.push(format!("[native] żądanie HTTP: {e}")),
            }
        }
    }
    r
}

// === NARZĘDZIA ZEWNĘTRZNE ===

#[derive(Default, Debug)]
struct NmapService {
    name: Option<String>,
    product: Option<String>,
    version: Option<String>,
    extrainfo: Option<String>,
    tunnel_ssl: bool,
    scripts: Vec<(String, String)>,
}

fn xml_attr(tag: &str, name: &str) -> Option<String> {
    let key = format!(" {name}=\"");
    let i = tag.find(&key)? + key.len();
    let j = tag[i..].find('"')? + i;
    Some(
        tag[i..j]
            .replace("&#xa;", "\n")
            .replace("&#10;", "\n")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

fn parse_nmap_xml(xml: &str) -> NmapService {
    let mut s = NmapService::default();
    if let Some(i) = xml.find("<service ") {
        let tag = &xml[i..i + xml[i..].find('>').unwrap_or(0)];
        s.name = xml_attr(tag, "name");
        s.product = xml_attr(tag, "product");
        s.version = xml_attr(tag, "version");
        s.extrainfo = xml_attr(tag, "extrainfo");
        s.tunnel_ssl = xml_attr(tag, "tunnel").as_deref() == Some("ssl");
    }
    let mut rest = xml;
    while let Some(i) = rest.find("<script ") {
        let tag_end = rest[i..].find('>').map(|e| i + e).unwrap_or(rest.len());
        let tag = &rest[i..tag_end];
        if let (Some(id), Some(out)) = (xml_attr(tag, "id"), xml_attr(tag, "output")) {
            s.scripts.push((id, out));
        }
        rest = &rest[tag_end..];
    }
    s
}

/// Ścieżka do nmap. Na Windows instalator Nmap dopisuje się do PATH dopiero w nowych
/// procesach, więc najpierw sprawdzamy jego standardowy katalog.
pub fn nmap_program() -> String {
    #[cfg(windows)]
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(dir) = std::env::var(var) {
            let p = std::path::Path::new(&dir).join("Nmap").join("nmap.exe");
            if p.is_file() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    "nmap".to_string()
}

fn nmap_command(args: &[String]) -> tokio::process::Command {
    let mut cmd = command(&nmap_program());
    cmd.args(args);
    // Osobna grupa procesów = nmap nie jest na pierwszym planie terminala i nie
    // dotyka jego ustawień (zabezpieczenie na wypadek starszych wersji nmap).
    #[cfg(unix)]
    cmd.process_group(0);
    cmd
}

async fn run_nmap(ip: Ipv4Addr, port: u16, log: &mut Vec<String>) -> Option<NmapService> {
    let mut args = vec![
        "-sV".to_string(),
        "-Pn".into(),
        "-n".into(),
        "--version-intensity".into(),
        "7".into(),
        "-p".into(),
        port.to_string(),
        "-oX".into(),
        "-".into(),
        // nmap otwiera /dev/tty bezpośrednio (z pominięciem stdin) i wyłącza echo na czas
        // skanu. Kilka równoległych procesów nadpisuje sobie nawzajem „oryginalne” ustawienia,
        // przez co terminal zostaje bez echa po zamknięciu GUI.
        "--noninteractive".into(),
    ];
    let mut scripts = Vec::new();
    if (6000..=6063).contains(&port) {
        scripts.push("x11-access");
    }
    if TLS_PORTS.contains(&port) {
        scripts.push("ssl-cert");
    }
    if !scripts.is_empty() {
        args.push("--script".into());
        args.push(scripts.join(","));
    }
    args.push(ip.to_string());
    log.push(format!("[nmap] nmap {}", args.join(" ")));
    let out = timeout(
        NMAP_TIMEOUT,
        nmap_command(&args).kill_on_drop(true).output(),
    )
    .await;
    match out {
        Ok(Ok(o)) => {
            let xml = String::from_utf8_lossy(&o.stdout);
            let svc = parse_nmap_xml(&xml);
            log.push(format!(
                "[nmap] usługa: {} | produkt: {} {} | {}",
                svc.name.as_deref().unwrap_or("?"),
                svc.product.as_deref().unwrap_or("—"),
                svc.version.as_deref().unwrap_or(""),
                svc.extrainfo.as_deref().unwrap_or("")
            ));
            for (id, out) in &svc.scripts {
                log.push(format!("[nmap:{id}] {}", out.trim()));
            }
            if !o.status.success() {
                log.push(format!(
                    "[nmap] kod wyjścia {:?}: {}",
                    o.status.code(),
                    printable(&o.stderr, 200)
                ));
            }
            Some(svc)
        }
        Ok(Err(e)) => {
            log.push(format!("[nmap] nie udało się uruchomić: {e}"));
            None
        }
        Err(_) => {
            log.push("[nmap] przekroczono limit czasu".into());
            None
        }
    }
}

pub fn parse_openssl_output(text: &str) -> Option<TlsInfo> {
    let mut t = TlsInfo::default();
    for line in text.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("subject=") {
            t.subject = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("issuer=") {
            t.issuer = v.trim().to_string();
        } else if let (Some(i), true) = (l.find("NotAfter:"), t.not_after.is_empty()) {
            // pierwszy wpis łańcucha (depth 0) to certyfikat serwera, kolejne — CA
            t.not_after = l[i + 9..].trim().to_string();
        } else if let Some(v) = l
            .strip_prefix("Protocol  :")
            .or_else(|| l.strip_prefix("Protocol :"))
        {
            t.protocol = v.trim().to_string();
        } else if l.starts_with("New, ") && t.protocol.is_empty() {
            t.protocol = l.split(',').nth(1).unwrap_or("").trim().to_string();
        }
    }
    if t.subject.is_empty() && t.issuer.is_empty() {
        return None;
    }
    t.self_signed = !t.subject.is_empty() && t.subject == t.issuer;
    Some(t)
}

async fn run_openssl(ip: Ipv4Addr, port: u16, log: &mut Vec<String>) -> Option<TlsInfo> {
    let target = format!("{ip}:{port}");
    log.push(format!("[openssl] openssl s_client -connect {target}"));
    let out = timeout(
        OPENSSL_TIMEOUT,
        command("openssl")
            .args(["s_client", "-connect", &target])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await;
    match out {
        Ok(Ok(o)) => {
            let text = String::from_utf8_lossy(&o.stdout);
            match parse_openssl_output(&text) {
                Some(t) => {
                    log.push(format!(
                        "[openssl] Subject: {} | Issuer: {} | ważny do: {} | {}{}",
                        t.subject,
                        t.issuer,
                        if t.not_after.is_empty() {
                            "?"
                        } else {
                            &t.not_after
                        },
                        t.protocol,
                        if t.self_signed { " | SELF-SIGNED" } else { "" }
                    ));
                    Some(t)
                }
                None => {
                    log.push(format!(
                        "[openssl] brak certyfikatu w odpowiedzi: {}",
                        printable(&o.stderr, 160)
                    ));
                    None
                }
            }
        }
        Ok(Err(e)) => {
            log.push(format!("[openssl] nie udało się uruchomić: {e}"));
            None
        }
        Err(_) => {
            log.push("[openssl] przekroczono limit czasu".into());
            None
        }
    }
}

// === GŁÓWNA FUNKCJA ===

pub async fn verify_port(ip: Ipv4Addr, port: u16, opts: VerifyOptions) -> Verification {
    let start = Instant::now();
    let addr = SocketAddr::new(ip.into(), port);
    let native = native_probes(addr).await;
    let mut v = Verification {
        ip,
        port,
        status: VerifyStatus::Unknown,
        service: None,
        product: None,
        tls: None,
        x11: None,
        http_server: native.http_server.clone(),
        http_status: native.http_status.clone(),
        banner: native.passive.clone(),
        log: native.log,
        tools: vec!["native"],
        took: Duration::ZERO,
    };
    if native.closed {
        v.status = VerifyStatus::Closed;
        v.took = start.elapsed();
        return v;
    }

    // X11: własny handshake — najpewniejsza odpowiedź na pytanie „czy to otwarty X”.
    if (6000..=6063).contains(&port) {
        match probe_x11(addr).await {
            Ok(x) => {
                v.log.push(format!("[native:x11] {x:?}"));
                v.service = Some("x11".into());
                v.x11 = Some(x);
            }
            Err(e) => v.log.push(format!("[native:x11] {e}")),
        }
    }

    if native.http_status.is_some() {
        v.service = Some("http".into());
    }
    if let Some(b) = &native.passive {
        v.service = v.service.clone().or_else(|| guess_from_banner(b));
    }

    let mut nmap_ssl = false;
    if opts.use_nmap {
        v.tools.push("nmap");
        if let Some(n) = run_nmap(ip, port, &mut v.log).await {
            nmap_ssl = n.tunnel_ssl;
            if let Some(name) = &n.name {
                if name == "tcpwrapped" {
                    v.status = VerifyStatus::TcpWrapped;
                } else if name != "unknown" && v.x11.is_none() {
                    v.service = Some(if n.tunnel_ssl {
                        format!("ssl/{name}")
                    } else {
                        name.clone()
                    });
                }
            }
            let prod = [n.product.clone(), n.version.clone()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            if !prod.trim().is_empty() {
                v.product = Some(prod);
            }
            for (id, out) in &n.scripts {
                if id == "x11-access" && v.x11.is_none() {
                    v.service = Some("x11".into());
                    v.x11 = Some(if out.contains("granted") {
                        X11Access::Open
                    } else {
                        X11Access::Denied(out.trim().to_string())
                    });
                }
            }
        }
    }

    let tls_candidate = native.looks_tls || nmap_ssl || TLS_PORTS.contains(&port);
    if tls_candidate && v.status != VerifyStatus::TcpWrapped {
        if opts.use_openssl {
            v.tools.push("openssl");
            v.tls = run_openssl(ip, port, &mut v.log).await;
        }
        if v.tls.is_none() {
            v.tools.push("native:tls");
            v.tls = run_native_tls(ip, port, &mut v.log).await;
        }
        if v.tls.is_some() && v.service.is_none() {
            v.service = Some("ssl/unknown".into());
        }
    }

    if v.status != VerifyStatus::TcpWrapped {
        if native.wrapped_votes >= 2 && v.service.is_none() && v.tls.is_none() {
            v.status = VerifyStatus::TcpWrapped;
        } else if v.service.is_some() || v.product.is_some() || v.tls.is_some() {
            v.status = VerifyStatus::Identified;
        }
    }
    v.took = start.elapsed();
    v
}

/// Weryfikator przyjmujący każdy certyfikat: celem jest odczytanie certyfikatu usługi,
/// a nie ustanowienie zaufanego połączenia (urządzenia w LAN mają zwykle self-signed).
#[derive(Debug)]
struct AcceptAnyCert(Vec<rustls::SignatureScheme>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.clone()
    }
}

fn native_tls_connector() -> tokio_rustls::TlsConnector {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls: domyślne wersje TLS")
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyCert(schemes)))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
}

/// Odczytuje certyfikat serwera własnym handshake'iem TLS 1.2/1.3 — bez zewnętrznych narzędzi.
async fn run_native_tls(ip: Ipv4Addr, port: u16, log: &mut Vec<String>) -> Option<TlsInfo> {
    let connector = native_tls_connector();
    let server = rustls::pki_types::ServerName::from(std::net::IpAddr::V4(ip));
    let res = timeout(NATIVE_TLS_TIMEOUT, async {
        let tcp = TcpStream::connect(SocketAddr::from((ip, port))).await?;
        connector.connect(server, tcp).await
    })
    .await;
    let stream = match res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log.push(format!("[native:tls] handshake nieudany: {e}"));
            return None;
        }
        Err(_) => {
            log.push("[native:tls] przekroczono limit czasu".into());
            return None;
        }
    };
    let (_, conn) = stream.get_ref();
    let protocol = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
        Some(other) => format!("{other:?}"),
        None => String::new(),
    };
    let Some(der) = conn.peer_certificates().and_then(|c| c.first()) else {
        log.push("[native:tls] serwer nie przesłał certyfikatu".into());
        return None;
    };
    let t = match tls_info_from_der(der.as_ref(), protocol) {
        Some(t) => t,
        None => {
            log.push("[native:tls] nie udało się odczytać certyfikatu".into());
            return None;
        }
    };
    log.push(format!(
        "[native:tls] Subject: {} | Issuer: {} | ważny do: {} | {}{}",
        t.subject,
        t.issuer,
        t.not_after,
        t.protocol,
        if t.self_signed { " | SELF-SIGNED" } else { "" }
    ));
    Some(t)
}

/// Subject/Issuer/ważność z certyfikatu X.509 w DER (formatowanie zbliżone do `openssl`).
pub fn tls_info_from_der(der: &[u8], protocol: String) -> Option<TlsInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    Some(TlsInfo {
        self_signed: !subject.is_empty() && subject == issuer,
        not_after: cert.validity().not_after.to_string(),
        subject,
        issuer,
        protocol,
    })
}

fn guess_from_banner(b: &str) -> Option<String> {
    let l = b.to_ascii_lowercase();
    let s = if l.starts_with("ssh-") {
        "ssh"
    } else if l.starts_with("220") && l.contains("ftp") {
        "ftp"
    } else if l.starts_with("220") && (l.contains("smtp") || l.contains("esmtp")) {
        "smtp"
    } else if l.starts_with("rfb ") {
        "vnc"
    } else if l.starts_with("+ok") {
        "pop3"
    } else if l.starts_with("* ok") {
        "imap"
    } else if l.starts_with("-err") || l.contains("redis") {
        "redis"
    } else {
        return None;
    };
    Some(s.into())
}

/// Port kanoniczny dla rozpoznanej nazwy usługi — żeby ocenić ryzyko tego, co naprawdę
/// działa, a nie tego, co sugeruje numer portu.
fn canonical_port(service: &str) -> Option<u16> {
    let s = service.trim_start_matches("ssl/").to_ascii_lowercase();
    Some(match s.as_str() {
        "ssh" => 22,
        "telnet" => 23,
        "ftp" => 21,
        "smtp" => 25,
        "domain" => 53,
        "http" | "http-proxy" | "http-alt" => {
            if service.starts_with("ssl/") {
                443
            } else {
                80
            }
        }
        "https" => 443,
        "microsoft-ds" | "smb" => 445,
        "netbios-ssn" => 139,
        "msrpc" => 135,
        "ms-wbt-server" | "rdp" => 3389,
        "vnc" => 5900,
        "x11" => 6000,
        "mqtt" => {
            if service.starts_with("ssl/") {
                8883
            } else {
                1883
            }
        }
        "rtsp" => 554,
        "redis" => 6379,
        "mongodb" | "mongod" => 27017,
        "mysql" => 3306,
        "postgresql" => 5432,
        "adb" | "android-debug-bridge" => 5555,
        "docker" => 2375,
        "ipp" => 631,
        "upnp" => 1900,
        _ => return None,
    })
}

/// Ponowna ocena ryzyka po weryfikacji.
pub fn reassess(port: u16, banner: Option<&str>, v: &Verification) -> Vec<Finding> {
    let note = |sev: Severity, title: &str, why: String, advice: &str| Finding {
        severity: sev,
        port,
        title: title.to_string(),
        why,
        advice: advice.to_string(),
    };
    let base = assess_port(port, banner);
    let mut out = match v.status {
        VerifyStatus::Closed => vec![note(
            Severity::Info,
            "Zweryfikowano: port nie odpowiada",
            "Przy weryfikacji port nie przyjął połączenia — usługa mogła zostać wyłączona, działa okresowo, ruch jest filtrowany albo host przeszedł w uśpienie.".into(),
            "Powtórz skan, aby potwierdzić.",
        )],
        VerifyStatus::TcpWrapped => vec![note(
            Severity::Low,
            "Zweryfikowano: tcpwrapped",
            "Połączenie jest przyjmowane i natychmiast zamykane bez danych — usługa jest za filtrem (TCP wrappers, firewall aplikacyjny) albo odrzuca nieznanych klientów. Pierwotne zagrożenie przypisane numerowi portu nie zostało potwierdzone.".into(),
            "Zwykle nic do zrobienia; jeśli port nie jest potrzebny — wyłącz usługę.",
        )],
        VerifyStatus::Unknown => base,
        VerifyStatus::Identified => {
            if let Some(x) = &v.x11 {
                match x {
                    X11Access::Open => vec![note(
                        Severity::Critical,
                        "Potwierdzone: X11 otwarty bez autoryzacji",
                        "Serwer X zaakceptował połączenie bez żadnych danych uwierzytelniających — każdy w sieci może podglądać ekran i wstrzykiwać klawisze.".into(),
                        "Natychmiast włącz kontrolę dostępu (`xhost -`) i wyłącz nasłuch TCP (`-nolisten tcp`).",
                    )],
                    X11Access::Denied(reason) => vec![note(
                        Severity::Low,
                        "Zweryfikowano: X11 wymaga autoryzacji",
                        format!("Serwer X odrzucił połączenie bez autoryzacji („{reason}”). Nasłuch TCP nadal zwiększa powierzchnię ataku."),
                        "Jeśli zdalny X nie jest potrzebny — wyłącz nasłuch TCP (`-nolisten tcp`).",
                    )],
                    X11Access::AuthRequired => vec![note(
                        Severity::Low,
                        "Zweryfikowano: X11 żąda uwierzytelnienia",
                        "Serwer X wymaga dodatkowego uwierzytelnienia.".into(),
                        "Wyłącz nasłuch TCP, jeśli nie jest potrzebny.",
                    )],
                }
            } else if let Some(svc) = &v.service {
                let mut f: Vec<Finding> = match canonical_port(svc) {
                    Some(cp) => assess_port(cp, banner)
                        .into_iter()
                        .map(|mut x| {
                            x.port = port;
                            x
                        })
                        .collect(),
                    None => Vec::new(),
                };
                let guessed = base.first().map(|b| b.title.clone()).unwrap_or_default();
                let real = v.summary();
                if f.is_empty() || f.first().map(|x| &x.title) != base.first().map(|x| &x.title) {
                    f.push(note(
                        Severity::Info,
                        "Zweryfikowano usługę",
                        if guessed.is_empty() {
                            format!("Na porcie działa: {real}.")
                        } else {
                            format!("Na porcie działa: {real} — a nie „{guessed}”, jak sugerował numer portu.")
                        },
                        "Ryzyko oceniono ponownie dla rzeczywistej usługi.",
                    ));
                }
                f
            } else {
                base
            }
        }
    };

    // Uwagi dot. TLS (dotyczą każdej rozpoznanej usługi szyfrowanej)
    if let Some(t) = &v.tls {
        if t.self_signed {
            out.push(note(
                Severity::Info,
                "Certyfikat samopodpisany",
                format!("Subject = Issuer ({}). Typowe dla urządzeń w LAN; klient nie zweryfikuje tożsamości serwera.", short_dn(&t.subject)),
                "Akceptowalne w sieci domowej; w firmie użyj certyfikatu z zaufanego CA.",
            ));
        }
        if t.protocol.contains("TLSv1.0")
            || t.protocol.contains("TLSv1.1")
            || t.protocol.contains("SSLv3")
        {
            out.push(note(
                Severity::Medium,
                "Przestarzały protokół TLS",
                format!(
                    "Wynegocjowano {} — wersja bez wsparcia, ze znanymi słabościami.",
                    t.protocol
                ),
                "Włącz TLS 1.2/1.3 i wyłącz starsze wersje.",
            ));
        }
    }
    if let Some(p) = &v.product {
        out.extend(
            crate::security::assess_port(port, Some(p))
                .into_iter()
                .filter(|f| {
                    f.title.contains("OpenSSH")
                        || f.title.contains("EOL")
                        || f.title.contains("vsFTPd")
                }),
        );
    }
    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    out.dedup_by(|a, b| a.title == b.title);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn serve_once(reply: Option<&'static [u8]>) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    if let Some(r) = reply {
                        // jak prawdziwy serwer: odpowiada dopiero po żądaniu klienta
                        let mut buf = [0u8; 256];
                        if let Ok(n) = s.read(&mut buf).await {
                            if n > 0 {
                                let _ = s.write_all(r).await;
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn x11_handshake_is_parsed() {
        // „Failed”: bajt 0 = 0, bajt 1 = długość powodu, powód od bajtu 8
        let mut denied = vec![0u8, 22, 11, 0, 0, 0, 6, 0];
        denied.extend_from_slice(b"No protocol specified\n\0\0");
        let leaked: &'static [u8] = Box::leak(denied.into_boxed_slice());
        let addr = serve_once(Some(leaked)).await;
        assert_eq!(
            probe_x11(addr).await.unwrap(),
            X11Access::Denied("No protocol specified".into())
        );

        let ok: &'static [u8] = &[1, 0, 11, 0, 0, 0, 0, 0, 0, 0];
        let addr = serve_once(Some(ok)).await;
        assert_eq!(probe_x11(addr).await.unwrap(), X11Access::Open);

        let http: &'static [u8] = b"HTTP/1.1 400 Bad Request\r\n\r\n";
        let addr = serve_once(Some(http)).await;
        assert!(probe_x11(addr).await.is_err());
    }

    #[tokio::test]
    async fn tcpwrapped_lowers_risk() {
        let addr = serve_once(None).await; // akceptuje i od razu zamyka
        let v = verify_port(Ipv4Addr::LOCALHOST, addr.port(), VerifyOptions::default()).await;
        assert_eq!(v.status, VerifyStatus::TcpWrapped);
        let f = reassess(5555, None, &v);
        assert_eq!(f[0].severity, Severity::Low);
        assert!(crate::security::worst(5555, None) == Some(Severity::High));
    }

    #[tokio::test]
    async fn http_service_is_identified_and_reassessed() {
        let addr = serve_once(Some(
            b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.69\r\n\r\n<title>Modem</title>",
        ))
        .await;
        let v = verify_port(Ipv4Addr::LOCALHOST, addr.port(), VerifyOptions::default()).await;
        assert_eq!(v.status, VerifyStatus::Identified);
        assert_eq!(v.service.as_deref(), Some("http"));
        assert_eq!(v.http_server.as_deref(), Some("lighttpd/1.4.69"));
        // Port 6000 („X11” wg IANA) z rzeczywistym HTTP → ryzyko dla HTTP, nie X11
        let f = reassess(6000, None, &v);
        assert!(f.iter().all(|x| !x.title.contains("X11")));
        assert!(f.iter().any(|x| x.title == "Zweryfikowano usługę"));
    }

    #[test]
    fn nmap_and_openssl_parsers() {
        let xml = r#"<port protocol="tcp" portid="6000"><state state="open"/><service name="X11" product="X.Org" extrainfo="access denied" method="probed" conf="10"/><script id="x11-access" output="X server access is granted"/></port>"#;
        let n = parse_nmap_xml(xml);
        assert_eq!(n.name.as_deref(), Some("X11"));
        assert_eq!(n.scripts[0].0, "x11-access");
        let ssl = "Certificate chain\n 0 s:CN = modem.local\n   i:CN = modem.local\n   v:NotBefore: Jan  1 00:00:00 2024 GMT; NotAfter: Jan  1 00:00:00 2034 GMT\n 1 s:CN = CA\n   v:NotBefore: x; NotAfter: Apr  1 00:00:00 2032 GMT\n---\nsubject=CN = modem.local\nissuer=CN = modem.local\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n";
        let t = parse_openssl_output(ssl).unwrap();
        assert!(t.self_signed);
        assert_eq!(t.protocol, "TLSv1.3");
        assert!(t.not_after.contains("2034"));
    }

    /// Sieć: natywny odczyt certyfikatu z publicznego serwera (1.1.1.1:443).
    #[tokio::test]
    #[ignore]
    async fn native_tls_live() {
        let mut log = Vec::new();
        let t = run_native_tls(Ipv4Addr::new(1, 1, 1, 1), 443, &mut log).await;
        println!("{log:#?}");
        let t = t.expect("certyfikat");
        assert!(t.subject.contains("CN="));
        assert!(!t.self_signed);
        assert!(t.protocol.starts_with("TLSv1."));
    }
}
