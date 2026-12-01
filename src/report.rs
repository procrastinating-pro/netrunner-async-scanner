//! Raporty skanu (JSON / TXT) — wspólne dla TUI i GUI.
//!
//! Schemat JSON jest zgodny wstecz z wcześniejszymi raportami `scan_report_*.json`
//! (te same pola `active_hosts` / `hosts` / `open_ports`), więc Inventory, Topology
//! i Diff czytają raporty z obu front-endów.

use crate::engine::{identify_service, HostInfo};
use crate::oui::{OuiDatabase, OuiDbState};
use crate::security::{assess_port, Finding, Severity};
use crate::verify::{reassess, Verification};
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct OpenPortEntry {
    pub host: Ipv4Addr,
    pub port: u16,
    pub latency: Duration,
    pub banner: Option<String>,
}

/// Wszystko, czego potrzeba do zapisania raportu z zakończonego (lub przerwanego) skanu.
pub struct ScanSummary<'a> {
    pub target: String,
    pub port_spec: String,
    pub oui_db: &'a OuiDatabase,
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub adaptive_timeout: bool,
    pub total_ports_scanned: u64,
    pub elapsed: Duration,
    pub active_hosts: &'a [HostInfo],
    pub open_ports: &'a [OpenPortEntry],
    /// Wyniki głębokiej weryfikacji (GUI); `None` = ryzyko tylko z numeru portu/bannera.
    pub verifications: Option<&'a HashMap<(Ipv4Addr, u16), Verification>>,
}

impl ScanSummary<'_> {
    pub fn verification(&self, host: Ipv4Addr, port: u16) -> Option<&Verification> {
        self.verifications.and_then(|m| m.get(&(host, port)))
    }

    /// Ustalenia dla portu — po weryfikacji ocenione ponownie.
    pub fn findings_for(&self, host: Ipv4Addr, port: u16, banner: Option<&str>) -> Vec<Finding> {
        match self.verification(host, port) {
            Some(v) => reassess(port, banner, v),
            None => assess_port(port, banner),
        }
    }

    pub fn ports_per_second(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs > 0.0 {
            self.total_ports_scanned as f64 / secs
        } else {
            0.0
        }
    }

    fn host(&self, ip: Ipv4Addr) -> Option<&HostInfo> {
        self.active_hosts.iter().find(|h| h.ip == ip)
    }
}

/// Otwarte porty pogrupowane po hoście i posortowane po numerze portu.
pub fn group_open_ports(open_ports: &[OpenPortEntry]) -> BTreeMap<Ipv4Addr, Vec<&OpenPortEntry>> {
    let mut map: BTreeMap<Ipv4Addr, Vec<&OpenPortEntry>> = BTreeMap::new();
    for e in open_ports {
        map.entry(e.host).or_default().push(e);
    }
    for ports in map.values_mut() {
        ports.sort_by_key(|e| e.port);
    }
    map
}

#[derive(Serialize)]
struct JsonReport<'a> {
    generated_at_unix: u64,
    target: &'a str,
    port_spec: &'a str,
    oui_db_entries: usize,
    oui_db_source: &'a str,
    concurrency: usize,
    timeout_ms: u64,
    adaptive_timeout: bool,
    total_ports_scanned: u64,
    elapsed_seconds: f64,
    ports_per_second: f64,
    active_hosts: Vec<JsonActiveHost<'a>>,
    hosts: Vec<JsonHost<'a>>,
}

#[derive(Serialize)]
struct JsonActiveHost<'a> {
    ip: String,
    hostname: Option<&'a str>,
    mac: Option<&'a str>,
    vendor: &'a str,
    rtt_ms: Option<f64>,
}

#[derive(Serialize)]
struct JsonHost<'a> {
    ip: String,
    hostname: Option<&'a str>,
    mac: Option<&'a str>,
    vendor: &'a str,
    open_ports_count: usize,
    open_ports: Vec<JsonPort<'a>>,
}

#[derive(Serialize)]
struct JsonPort<'a> {
    port: u16,
    service: &'static str,
    latency_ms: f64,
    banner: Option<&'a str>,
    /// Najwyższy poziom ryzyka (CRIT/HIGH/MED/LOW/INFO) lub null.
    risk: Option<&'static str>,
    findings: Vec<JsonFinding>,
    /// Wynik głębokiej weryfikacji usługi (jeśli przeprowadzona).
    #[serde(skip_serializing_if = "Option::is_none")]
    verified: Option<String>,
}

#[derive(Serialize)]
struct JsonFinding {
    severity: &'static str,
    title: String,
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

pub fn render_json(s: &ScanSummary) -> String {
    let hosts = group_open_ports(s.open_ports)
        .into_iter()
        .map(|(ip, ports)| {
            let info = s.host(ip);
            JsonHost {
                ip: ip.to_string(),
                hostname: info.and_then(|h| h.hostname.as_deref()),
                mac: info.and_then(|h| h.mac.as_deref()),
                vendor: info.map(|h| h.vendor.as_str()).unwrap_or("NO_OUI_DB"),
                open_ports_count: ports.len(),
                open_ports: ports
                    .into_iter()
                    .map(|p| JsonPort {
                        port: p.port,
                        service: identify_service(p.port),
                        latency_ms: round3(p.latency.as_secs_f64() * 1000.0),
                        banner: p.banner.as_deref(),
                        risk: None,
                        findings: Vec::new(),
                        verified: s.verification(ip, p.port).map(|v| v.summary()),
                    })
                    .map(|mut jp| {
                        let f = s.findings_for(ip, jp.port, jp.banner);
                        jp.risk = f.first().map(|x| x.severity.short());
                        jp.findings = f
                            .into_iter()
                            .map(|x| JsonFinding {
                                severity: x.severity.short(),
                                title: x.title,
                            })
                            .collect();
                        jp
                    })
                    .collect(),
            }
        })
        .collect();

    let report = JsonReport {
        generated_at_unix: unix_now(),
        target: &s.target,
        port_spec: &s.port_spec,
        oui_db_entries: s.oui_db.len(),
        oui_db_source: &s.oui_db.source,
        concurrency: s.concurrency,
        timeout_ms: s.timeout_ms,
        adaptive_timeout: s.adaptive_timeout,
        total_ports_scanned: s.total_ports_scanned,
        elapsed_seconds: round3(s.elapsed.as_secs_f64()),
        ports_per_second: (s.ports_per_second() * 10.0).round() / 10.0,
        active_hosts: s
            .active_hosts
            .iter()
            .map(|h| JsonActiveHost {
                ip: h.ip.to_string(),
                hostname: h.hostname.as_deref(),
                mac: h.mac.as_deref(),
                vendor: &h.vendor,
                rtt_ms: h.rtt.map(|r| round3(r.as_secs_f64() * 1000.0)),
            })
            .collect(),
        hosts,
    };

    let mut out = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
    out.push('\n');
    out
}

pub fn render_txt(s: &ScanSummary) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "=== ASYNC-SCANNER REPORT ===");
    let _ = writeln!(out, "Cele               : {}", s.target);
    let _ = writeln!(out, "Zakres portów      : {}", s.port_spec);
    let _ = writeln!(
        out,
        "Baza OUI           : {} ({} wpisów, źródło: {})",
        if s.oui_db.state == OuiDbState::Ready {
            "AKTYWNA"
        } else {
            "BRAK"
        },
        s.oui_db.len(),
        s.oui_db.source
    );
    let _ = writeln!(out, "Równoległość       : {}", s.concurrency);
    let _ = writeln!(
        out,
        "Timeout            : {} ms{}",
        s.timeout_ms,
        if s.adaptive_timeout {
            " (limit górny, adaptacyjny wg RTT)"
        } else {
            ""
        }
    );
    let _ = writeln!(out, "Aktywne hosty      : {}", s.active_hosts.len());
    let _ = writeln!(out, "Otwarte porty      : {}", s.open_ports.len());
    let _ = writeln!(out, "Przeskanowano portów: {}", s.total_ports_scanned);
    let _ = writeln!(out, "Całkowity czas     : {:.2?}", s.elapsed);
    let _ = writeln!(
        out,
        "Średnia prędkość   : {:.0} portów/s\n",
        s.ports_per_second()
    );

    if !s.active_hosts.is_empty() {
        let _ = writeln!(out, "--- AKTYWNE HOSTY (IP / NAZWA / MAC / PRODUCENT) ---");
        for h in s.active_hosts {
            let _ = writeln!(
                out,
                "  {:<15} | {:<24} | {:<17} | {}",
                h.ip,
                h.hostname.as_deref().unwrap_or("—"),
                h.mac.as_deref().unwrap_or("BRAK MAC"),
                h.vendor
            );
        }
        out.push('\n');
    }

    let grouped = group_open_ports(s.open_ports);
    if grouped.is_empty() {
        let _ = writeln!(out, "Brak wykrytych otwartych portów.");
    } else {
        let _ = writeln!(out, "--- OTWARTE PORTY WG HOSTA ---");
        for (host, ports) in grouped {
            let info = s.host(host);
            let _ = writeln!(
                out,
                "[{host}] Host: {} | MAC: {} | Producent: {} ({} otwartych)",
                info.and_then(|h| h.hostname.as_deref()).unwrap_or("—"),
                info.and_then(|h| h.mac.as_deref()).unwrap_or("BRAK MAC"),
                info.map(|h| h.vendor.as_str()).unwrap_or("NO_OUI_DB"),
                ports.len()
            );
            for p in ports {
                let findings = s.findings_for(host, p.port, p.banner.as_deref());
                let verified = s
                    .verification(host, p.port)
                    .map(|v| format!(" | ✔ {}", v.summary()))
                    .unwrap_or_default();
                let risk = findings
                    .first()
                    .filter(|f| f.severity > Severity::Info)
                    .map(|f| format!(" | ⚠ {}: {}", f.severity.label(), f.title))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  - Port {:<5} | Usługa: {:<22} | Latencja: {:<10} | Banner: {}{verified}{risk}",
                    p.port,
                    identify_service(p.port),
                    format!("{:.2?}", p.latency),
                    p.banner.as_deref().unwrap_or("—")
                );
            }
            out.push('\n');
        }
    }
    let findings = collect_findings(s, Severity::Low);
    if !findings.is_empty() {
        let _ = writeln!(
            out,
            "--- OSTRZEŻENIA BEZPIECZEŃSTWA ({}) ---",
            findings.len()
        );
        for (ip, f) in &findings {
            let _ = writeln!(
                out,
                "[{}] {ip}:{} — {}\n    Dlaczego: {}\n    Zalecenie: {}",
                f.severity.label(),
                f.port,
                f.title,
                f.why,
                f.advice
            );
        }
        out.push('\n');
    }
    out
}

/// Ustalenia bezpieczeństwa dla wszystkich otwartych portów, od najpoważniejszych.
pub fn collect_findings(s: &ScanSummary, min: Severity) -> Vec<(Ipv4Addr, Finding)> {
    let mut v: Vec<_> = s
        .open_ports
        .iter()
        .flat_map(|e| {
            s.findings_for(e.host, e.port, e.banner.as_deref())
                .into_iter()
                .filter(|f| f.severity >= min)
                .map(move |f| (e.host, f))
        })
        .collect();
    v.sort_by(|a, b| {
        b.1.severity
            .cmp(&a.1.severity)
            .then(a.0.cmp(&b.0))
            .then(a.1.port.cmp(&b.1.port))
    });
    v
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Ścieżka `dir/prefix_<unix>.ext`; przy kolizji (dwa eksporty w tej samej sekundzie)
/// dokleja `_2`, `_3`… — sortowanie leksykograficzne nazw nadal zachowuje kolejność.
pub fn unique_report_path(dir: &Path, prefix: &str, ext: &str) -> PathBuf {
    let ts = unix_now();
    let first = dir.join(format!("{prefix}_{ts}.{ext}"));
    if !first.exists() {
        return first;
    }
    (2..)
        .map(|n| dir.join(format!("{prefix}_{ts}_{n}.{ext}")))
        .find(|p| !p.exists())
        .unwrap_or(first)
}

/// Zapisuje treść raportu w `dir`, tworząc katalog w razie potrzeby.
pub fn write_report(dir: &Path, prefix: &str, ext: &str, content: &str) -> Result<PathBuf, String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("Nie można utworzyć katalogu {}: {e}", dir.display()))?;
    let path = unique_report_path(dir, prefix, ext);
    fs::write(&path, content).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_report_is_valid_and_backward_compatible() {
        let db = OuiDatabase::missing("test");
        let hosts = vec![HostInfo {
            ip: Ipv4Addr::new(192, 168, 1, 10),
            hostname: Some("nas\"weird\u{1}name".into()),
            mac: Some("AA:BB:CC:DD:EE:FF".into()),
            vendor: "Synology".into(),
            rtt: Some(Duration::from_micros(450)),
        }];
        let ports = vec![
            OpenPortEntry {
                host: hosts[0].ip,
                port: 443,
                latency: Duration::from_millis(2),
                banner: None,
            },
            OpenPortEntry {
                host: hosts[0].ip,
                port: 22,
                latency: Duration::from_millis(1),
                banner: Some("SSH-2.0-OpenSSH_9.6".into()),
            },
        ];
        let s = ScanSummary {
            target: "192.168.1.0/24".into(),
            port_spec: "1..=1024".into(),
            oui_db: &db,
            concurrency: 800,
            timeout_ms: 100,
            adaptive_timeout: true,
            total_ports_scanned: 1024,
            elapsed: Duration::from_secs(2),
            active_hosts: &hosts,
            open_ports: &ports,
            verifications: None,
        };
        let json = render_json(&s);
        let v: serde_json::Value = serde_json::from_str(&json).expect("niepoprawny JSON");
        assert_eq!(v["active_hosts"][0]["ip"], "192.168.1.10");
        assert_eq!(v["hosts"][0]["open_ports"][0]["port"], 22);
        assert_eq!(v["hosts"][0]["open_ports"][1]["service"], "HTTPS");
        assert_eq!(v["hosts"][0]["hostname"], "nas\"weird\u{1}name");
    }
}
