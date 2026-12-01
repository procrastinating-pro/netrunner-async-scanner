//! Inventory, topologia i porównywanie raportów — wspólne dla TUI i GUI.
//!
//! Źródłem prawdy są raporty `scan_report_*.json` w katalogu raportów oraz baza
//! metadanych operatora `inventory_db.json` (własne nazwy, role, notatki).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

pub const INVENTORY_DB_FILE: &str = "inventory_db.json";

pub const ROLE_PRESETS: &[&str] = &[
    "",
    "ROUTER / GATEWAY",
    "NET_INFRA",
    "SERVER / SBC",
    "NAS / STORAGE",
    "WORKSTATION",
    "IOT_NODE",
    "PRINTER",
    "MOBILE",
    "OTHER",
];

#[derive(Debug, Deserialize, Clone)]
pub struct ScanReport {
    #[serde(default)]
    pub generated_at_unix: Option<u64>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub port_spec: Option<String>,
    #[serde(default)]
    pub active_hosts: Vec<ReportActiveHost>,
    #[serde(default)]
    pub hosts: Vec<ReportHostPorts>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ReportActiveHost {
    pub ip: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub vendor: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ReportHostPorts {
    pub ip: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub open_ports: Vec<ReportOpenPort>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ReportOpenPort {
    pub port: u16,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub latency_ms: f64,
    #[serde(default)]
    pub banner: Option<String>,
    /// Podsumowanie głębokiej weryfikacji zapisane w raporcie z GUI (jeśli była).
    #[serde(default)]
    pub verified: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct InventoryMetadata {
    #[serde(default)]
    pub custom_name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct InventoryDb {
    #[serde(default)]
    pub assets: BTreeMap<String, InventoryMetadata>,
    /// Zweryfikowane usługi: klucz urządzenia (`MAC:…` / `IP:…`) → port → wynik weryfikacji.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub services: BTreeMap<String, BTreeMap<u16, VerifiedService>>,
}

/// Ustalenie bezpieczeństwa zapisane razem z wynikiem weryfikacji.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct StoredFinding {
    pub severity: String,
    pub title: String,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub advice: String,
}

/// Trwały zapis wyniku głębokiej weryfikacji usługi (sekcja `services` w inventory_db.json).
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct VerifiedService {
    /// Jednolinijkowe podsumowanie, np. „ssl/mqtt · TLS CN: …” albo „tcpwrapped”.
    pub summary: String,
    /// `Identified` / `TcpWrapped` / `Unknown` / `Closed`.
    pub status: String,
    /// Adres IP, pod którym usługa była weryfikowana.
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub http_server: Option<String>,
    #[serde(default)]
    pub x11: Option<String>,
    #[serde(default)]
    pub tls_subject: Option<String>,
    #[serde(default)]
    pub tls_issuer: Option<String>,
    #[serde(default)]
    pub tls_not_after: Option<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    /// Czas weryfikacji, sekundy UNIX.
    #[serde(default)]
    pub verified_at: u64,
    /// Ryzyko ocenione ponownie po weryfikacji (od najpoważniejszego).
    #[serde(default)]
    pub findings: Vec<StoredFinding>,
}

impl VerifiedService {
    pub fn from_verification(
        v: &crate::verify::Verification,
        findings: &[crate::security::Finding],
    ) -> Self {
        Self {
            summary: v.summary(),
            status: format!("{:?}", v.status),
            ip: v.ip.to_string(),
            service: v.service.clone(),
            product: v.product.clone(),
            http_server: v.http_server.clone(),
            x11: v.x11.as_ref().map(|x| format!("{x:?}")),
            tls_subject: v.tls.as_ref().map(|t| t.subject.clone()),
            tls_issuer: v.tls.as_ref().map(|t| t.issuer.clone()),
            tls_not_after: v.tls.as_ref().map(|t| t.not_after.clone()),
            tools: v.tools.iter().map(|t| t.to_string()).collect(),
            verified_at: crate::report::unix_now(),
            findings: findings
                .iter()
                .map(|f| StoredFinding {
                    severity: f.severity.short().to_string(),
                    title: f.title.clone(),
                    why: f.why.clone(),
                    advice: f.advice.clone(),
                })
                .collect(),
        }
    }

    /// Czy wynik jest rozstrzygający (rozpoznana usługa / tcpwrapped), a nie „brak odpowiedzi”.
    pub fn is_conclusive(&self) -> bool {
        matches!(self.status.as_str(), "Identified" | "TcpWrapped")
    }

    /// Zapisane ustalenia jako `security::Finding` (do wskaźników ryzyka).
    pub fn findings(&self, port: u16) -> Vec<crate::security::Finding> {
        self.findings
            .iter()
            .map(|f| crate::security::Finding {
                severity: crate::security::Severity::parse(&f.severity)
                    .unwrap_or(crate::security::Severity::Info),
                port,
                title: f.title.clone(),
                why: f.why.clone(),
                advice: f.advice.clone(),
            })
            .collect()
    }
}

impl InventoryDb {
    /// Zapisuje wynik weryfikacji. Wynik nierozstrzygający („brak odpowiedzi”) nie nadpisuje
    /// wcześniejszego rozpoznania usługi — urządzenie mogło być chwilowo uśpione.
    /// Zwraca `true`, jeśli zapis zmienił bazę.
    pub fn record_verification(
        &mut self,
        device_key: &str,
        port: u16,
        rec: VerifiedService,
    ) -> bool {
        let ports = self.services.entry(device_key.to_string()).or_default();
        if let Some(old) = ports.get(&port) {
            if old.is_conclusive() && !rec.is_conclusive() {
                return false;
            }
        }
        ports.insert(port, rec);
        true
    }
}

#[derive(Debug, Clone)]
pub struct PortSnapshot {
    pub port: u16,
    pub service: String,
    pub latency_ms: f64,
    pub banner: Option<String>,
    pub is_open_in_latest: bool,
    /// Trwały wynik głębokiej weryfikacji (z inventory_db.json).
    pub verified: Option<VerifiedService>,
    /// Podsumowanie weryfikacji z raportu JSON — gdy brak wpisu w bazie.
    pub verified_note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AssetRecord {
    pub key: String,
    pub latest_ip: String,
    pub all_ips: BTreeSet<String>,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub vendor: String,
    pub seen_count: usize,
    pub first_seen_report: String,
    pub last_seen_report: String,
    pub online_in_latest: bool,
    pub ports: BTreeMap<u16, PortSnapshot>,
    pub meta: InventoryMetadata,
}

impl AssetRecord {
    pub fn display_name(&self) -> String {
        if !self.meta.custom_name.trim().is_empty() {
            return self.meta.custom_name.trim().to_string();
        }
        if let Some(hn) = &self.hostname {
            if !hn.trim().is_empty() {
                return hn.trim().to_string();
            }
        }
        self.latest_ip.clone()
    }

    pub fn effective_role(&self) -> String {
        if !self.meta.role.trim().is_empty() {
            return self.meta.role.trim().to_uppercase();
        }
        infer_device_role(self)
    }
}

pub fn infer_device_role(asset: &AssetRecord) -> String {
    let v = asset.vendor.to_ascii_lowercase();
    let ports: BTreeSet<u16> = asset.ports.keys().copied().collect();

    if ports.contains(&62078) {
        return "MOBILE".to_string(); // Apple iOS lockdownd → iPhone/iPad
    }

    if ports.contains(&53) && (ports.contains(&80) || ports.contains(&443)) {
        return "ROUTER / GATEWAY".to_string();
    }
    if v.contains("ubiquiti")
        || v.contains("mikrotik")
        || v.contains("tp-link")
        || v.contains("avm")
    {
        return "NET_INFRA".to_string();
    }
    if ports.contains(&9100) || ports.contains(&631) || v.contains("brother") || v.contains("epson")
    {
        return "PRINTER".to_string();
    }
    if ports.contains(&445) || ports.contains(&2049) || v.contains("synology") || v.contains("qnap")
    {
        return "NAS / STORAGE".to_string();
    }
    if v.contains("espressif") || ports.contains(&1883) {
        return "IOT_NODE".to_string();
    }
    if ports.contains(&22)
        || ports.contains(&3306)
        || ports.contains(&5432)
        || ports.contains(&6379)
    {
        return "SERVER / SBC".to_string();
    }
    if ports.contains(&3389) || ports.contains(&5900) || v.contains("apple") || v.contains("dell") {
        return "WORKSTATION".to_string();
    }
    if crate::oui::is_private_mac_label(&asset.vendor) {
        return "MOBILE".to_string();
    }
    "UNCLASSIFIED".to_string()
}

#[derive(Debug, Clone)]
pub struct LoadedReport {
    pub filename: String,
    /// Czas wygenerowania (z pola JSON, nazwy pliku lub mtime), sekundy UNIX.
    pub ts: Option<u64>,
    pub report: ScanReport,
}

#[derive(Debug, Clone, Default)]
pub struct DiffSummary {
    pub latest_name: String,
    pub prev_name: Option<String>,
    pub new_devices: Vec<String>,
    pub missing_devices: Vec<String>,
    pub new_ports: Vec<String>,
    pub closed_ports: Vec<String>,
}

pub fn load_inventory_db(path: &Path) -> InventoryDb {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<InventoryDb>(&s).ok())
        .unwrap_or_default()
}

pub fn load_all_reports(dir: &Path) -> Vec<LoadedReport> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return files;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".json") || name == INVENTORY_DB_FILE {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(report) = serde_json::from_str::<ScanReport>(&content) {
                let ts = report
                    .generated_at_unix
                    .or_else(|| unix_from_filename(name))
                    .or_else(|| {
                        fs::metadata(&path)
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                    });
                files.push(LoadedReport {
                    filename: name.to_string(),
                    ts,
                    report,
                });
            }
        }
    }

    files.sort_by(|a, b| a.filename.cmp(&b.filename));
    files
}

pub fn normalize_device_key(mac: Option<&str>, ip: &str) -> String {
    if let Some(m) = mac {
        let trimmed = m.trim().to_uppercase();
        if !trimmed.is_empty() && trimmed != "NO_MAC" && trimmed != "NULL" {
            return format!("MAC:{trimmed}");
        }
    }
    format!("IP:{ip}")
}

pub fn build_asset_records(reports: &[LoadedReport], db: &InventoryDb) -> Vec<AssetRecord> {
    let mut map: HashMap<String, AssetRecord> = HashMap::new();
    let latest_filename = reports.last().map(|r| r.filename.as_str());

    for lr in reports {
        let is_latest = Some(lr.filename.as_str()) == latest_filename;

        let mut ports_by_ip: HashMap<String, &ReportHostPorts> = HashMap::new();
        for hp in &lr.report.hosts {
            ports_by_ip.insert(hp.ip.clone(), hp);
        }

        let mut seen_ips_in_report = BTreeSet::new();
        let mut host_entries: Vec<(String, Option<String>, Option<String>, String)> = Vec::new();

        for ah in &lr.report.active_hosts {
            seen_ips_in_report.insert(ah.ip.clone());
            host_entries.push((
                ah.ip.clone(),
                ah.hostname.clone(),
                ah.mac.clone(),
                ah.vendor.clone(),
            ));
        }

        for hp in &lr.report.hosts {
            if !seen_ips_in_report.contains(&hp.ip) {
                host_entries.push((
                    hp.ip.clone(),
                    hp.hostname.clone(),
                    hp.mac.clone(),
                    hp.vendor.clone(),
                ));
            }
        }

        for (ip, hostname, mac, vendor) in host_entries {
            let key = normalize_device_key(mac.as_deref(), &ip);
            let record = map.entry(key.clone()).or_insert_with(|| AssetRecord {
                key: key.clone(),
                latest_ip: ip.clone(),
                all_ips: BTreeSet::new(),
                mac: mac.clone(),
                hostname: hostname.clone(),
                vendor: if vendor.is_empty() {
                    "Unknown".to_string()
                } else {
                    vendor.clone()
                },
                seen_count: 0,
                first_seen_report: lr.filename.clone(),
                last_seen_report: lr.filename.clone(),
                online_in_latest: false,
                ports: BTreeMap::new(),
                meta: db.assets.get(&key).cloned().unwrap_or_default(),
            });

            record.latest_ip = ip.clone();
            record.all_ips.insert(ip.clone());
            record.seen_count += 1;
            record.last_seen_report = lr.filename.clone();
            if is_latest {
                record.online_in_latest = true;
            }
            if let Some(m) = mac {
                if !m.trim().is_empty() {
                    record.mac = Some(m);
                }
            }
            if let Some(hn) = hostname {
                if !hn.trim().is_empty() {
                    record.hostname = Some(hn);
                }
            }
            if !vendor.is_empty() && vendor != "NO_MAC" && vendor != "NO_OUI_DB" {
                record.vendor = vendor;
            }

            if is_latest {
                for p in record.ports.values_mut() {
                    p.is_open_in_latest = false;
                }
            }

            if let Some(hp) = ports_by_ip.get(&ip) {
                for op in &hp.open_ports {
                    record.ports.insert(
                        op.port,
                        PortSnapshot {
                            port: op.port,
                            service: op.service.clone(),
                            latency_ms: op.latency_ms,
                            banner: op.banner.clone(),
                            is_open_in_latest: is_latest,
                            verified: None,
                            verified_note: op.verified.clone(),
                        },
                    );
                }
            }
        }
    }

    // Zweryfikowane usługi z bazy: dołącz do portów (także portów spoza raportów — np.
    // zweryfikowanych przed zapisaniem skanu) i do urządzeń, których nie ma w raportach.
    for (key, ports) in &db.services {
        let record = map.entry(key.clone()).or_insert_with(|| {
            let ip = ports
                .values()
                .next()
                .map(|v| v.ip.clone())
                .unwrap_or_default();
            AssetRecord {
                key: key.clone(),
                latest_ip: ip.clone(),
                all_ips: [ip].into_iter().filter(|i| !i.is_empty()).collect(),
                mac: key.strip_prefix("MAC:").map(str::to_string),
                hostname: None,
                vendor: "Unknown".to_string(),
                seen_count: 0,
                first_seen_report: String::new(),
                last_seen_report: String::new(),
                online_in_latest: false,
                ports: BTreeMap::new(),
                meta: db.assets.get(key).cloned().unwrap_or_default(),
            }
        });
        for (port, v) in ports {
            let snap = record.ports.entry(*port).or_insert_with(|| PortSnapshot {
                port: *port,
                service: v.service.clone().unwrap_or_default(),
                latency_ms: 0.0,
                banner: None,
                is_open_in_latest: false,
                verified: None,
                verified_note: None,
            });
            snap.verified = Some(v.clone());
        }
    }

    let mut list: Vec<AssetRecord> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.online_in_latest
            .cmp(&a.online_in_latest)
            .then_with(|| a.latest_ip.cmp(&b.latest_ip))
    });
    list
}

pub fn compute_diff(reports: &[LoadedReport]) -> DiffSummary {
    let Some(latest) = reports.last() else {
        return DiffSummary::default();
    };

    let prev = if reports.len() >= 2 {
        Some(&reports[reports.len() - 2])
    } else {
        None
    };

    let extract_devices = |r: &ScanReport| -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for h in &r.active_hosts {
            let key = normalize_device_key(h.mac.as_deref(), &h.ip);
            let label = format!(
                "{} ({}) [{}]",
                h.ip,
                h.mac.as_deref().unwrap_or("NO_MAC"),
                h.vendor
            );
            map.insert(key, label);
        }
        map
    };

    let extract_ports = |r: &ScanReport| -> BTreeMap<(String, u16), String> {
        let mut map = BTreeMap::new();
        for h in &r.hosts {
            let dev_key = normalize_device_key(h.mac.as_deref(), &h.ip);
            for p in &h.open_ports {
                let label = format!("{} -> port {} ({})", h.ip, p.port, p.service);
                map.insert((dev_key.clone(), p.port), label);
            }
        }
        map
    };

    let latest_devs = extract_devices(&latest.report);
    let latest_ports = extract_ports(&latest.report);

    let Some(prev_rep) = prev else {
        return DiffSummary {
            latest_name: latest.filename.clone(),
            prev_name: None,
            new_devices: latest_devs.into_values().collect(),
            missing_devices: Vec::new(),
            new_ports: latest_ports.into_values().collect(),
            closed_ports: Vec::new(),
        };
    };

    let prev_devs = extract_devices(&prev_rep.report);
    let prev_ports = extract_ports(&prev_rep.report);

    let new_devices = latest_devs
        .iter()
        .filter(|(k, _)| !prev_devs.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();

    let missing_devices = prev_devs
        .iter()
        .filter(|(k, _)| !latest_devs.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();

    let new_ports = latest_ports
        .iter()
        .filter(|(k, _)| !prev_ports.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();

    let closed_ports = prev_ports
        .iter()
        .filter(|(k, _)| !latest_ports.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();

    DiffSummary {
        latest_name: latest.filename.clone(),
        prev_name: Some(prev_rep.filename.clone()),
        new_devices,
        missing_devices,
        new_ports,
        closed_ports,
    }
}

pub fn csv_escape(val: &str) -> String {
    if val.contains(',') || val.contains('"') || val.contains('\n') {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_string()
    }
}

/// `scan_report_1796133098.json` / `scan_report_1796133098_2.json` → 1796133098
pub fn unix_from_filename(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".json")?;
    let rest = stem.strip_prefix("scan_report_")?;
    rest.split('_').next()?.parse().ok()
}

/// Uzupełnia producentów zapisanych w raportach jako nieznani (np. skan bez bazy OUI
/// albo starsza baza) na podstawie bieżącej bazy OUI.
pub fn refresh_vendors(assets: &mut [AssetRecord], oui: &crate::oui::OuiDatabase) {
    if oui.state != crate::oui::OuiDbState::Ready {
        return;
    }
    for a in assets {
        let unknown = a.vendor.is_empty()
            || a.vendor == "Unknown"
            || a.vendor.starts_with("UNKNOWN_OUI")
            || a.vendor.starts_with("NO_OUI_DB")
            || a.vendor == "INVALID_MAC";
        if let (true, Some(mac)) = (unknown, a.mac.as_deref()) {
            a.vendor = oui.lookup_vendor(mac);
        }
    }
}

pub fn save_inventory_db(path: &Path, db: &InventoryDb) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let json = serde_json::to_string_pretty(db).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())
}

/// Sieć /24 adresu w postaci tekstowej, np. `192.168.1.0/24`.
pub fn subnet24(ip: &str) -> String {
    let o: Vec<&str> = ip.split('.').collect();
    if o.len() == 4 {
        format!("{}.{}.{}.0/24", o[0], o[1], o[2])
    } else {
        "INNE".to_string()
    }
}

fn open_ports_label(a: &AssetRecord, with_service: bool) -> Vec<String> {
    a.ports
        .values()
        .filter(|p| p.is_open_in_latest)
        .map(|p| {
            if with_service && !p.service.is_empty() && p.service != "—" {
                format!("{} ({})", p.port, p.service)
            } else if with_service {
                p.port.to_string()
            } else {
                format!("{}:{}", p.port, p.service)
            }
        })
        .collect()
}

pub fn render_inventory_markdown(assets: &[AssetRecord], report_count: usize) -> String {
    let mut md = String::new();
    md.push_str("# NetRunner LAN Inventory & Topology\n\n");
    md.push_str(&format!("- **Przeanalizowane raporty:** {report_count}\n"));
    md.push_str(&format!("- **Unikalne urządzenia:** {}\n", assets.len()));
    md.push_str(&format!(
        "- **Aktywne w ostatnim skanie:** {}\n\n",
        assets.iter().filter(|a| a.online_in_latest).count()
    ));
    md.push_str("| Status | Nazwa | IP | MAC | Producent | Rola | Otwarte porty | Notatka |\n");
    md.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for a in assets {
        let ports = open_ports_label(a, true);
        let cell = |s: &str| {
            if s.is_empty() {
                "—".to_string()
            } else {
                s.replace('|', "/")
            }
        };
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
            if a.online_in_latest {
                "ONLINE"
            } else {
                "OFFLINE"
            },
            cell(&a.display_name()),
            a.latest_ip,
            a.mac.as_deref().unwrap_or("—"),
            cell(&a.vendor),
            a.effective_role(),
            cell(&ports.join(", ")),
            cell(&a.meta.note),
        ));
    }
    md
}

pub fn render_inventory_csv(assets: &[AssetRecord]) -> String {
    let mut csv =
        String::from("status,name,latest_ip,all_ips,mac,vendor,role,seen_count,open_ports,note\n");
    for a in assets {
        let all_ips = a.all_ips.iter().cloned().collect::<Vec<_>>().join(";");
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            if a.online_in_latest {
                "ONLINE"
            } else {
                "OFFLINE"
            },
            csv_escape(&a.display_name()),
            csv_escape(&a.latest_ip),
            csv_escape(&all_ips),
            csv_escape(a.mac.as_deref().unwrap_or("")),
            csv_escape(&a.vendor),
            csv_escape(&a.effective_role()),
            a.seen_count,
            csv_escape(&open_ports_label(a, false).join(";")),
            csv_escape(&a.meta.note),
        ));
    }
    csv
}

// === PORÓWNYWANIE DOWOLNYCH STANÓW SIECI ===

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PortState {
    pub service: String,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceState {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub vendor: String,
    pub ports: BTreeMap<u16, PortState>,
}

impl DeviceState {
    pub fn label(&self) -> String {
        let name = self
            .hostname
            .as_deref()
            .filter(|h| !h.trim().is_empty())
            .map(|h| format!(" {h}"))
            .unwrap_or_default();
        format!(
            "{}{} [{}] {}",
            self.ip,
            name,
            self.mac.as_deref().unwrap_or("NO_MAC"),
            self.vendor
        )
    }
}

/// Stan sieci: urządzenia (klucz MAC lub IP) z portami.
#[derive(Debug, Clone, Default)]
pub struct NetworkSnapshot {
    pub devices: BTreeMap<String, DeviceState>,
}

impl NetworkSnapshot {
    pub fn from_report(r: &ScanReport) -> Self {
        let mut snap = Self::default();
        snap.merge_report(r);
        snap
    }

    /// Suma kolejnych raportów (późniejsze nadpisują wcześniejsze) — „wszystko, co
    /// kiedykolwiek widzieliśmy”, z ostatnio znanym stanem każdego urządzenia.
    pub fn union<'a>(reports: impl IntoIterator<Item = &'a ScanReport>) -> Self {
        let mut snap = Self::default();
        for r in reports {
            snap.merge_report(r);
        }
        snap
    }

    fn merge_report(&mut self, r: &ScanReport) {
        fn put(
            devices: &mut BTreeMap<String, DeviceState>,
            ip: &str,
            mac: &Option<String>,
            hn: &Option<String>,
            vendor: &str,
        ) -> String {
            let key = normalize_device_key(mac.as_deref(), ip);
            let d = devices.entry(key.clone()).or_default();
            d.ip = ip.to_string();
            if mac.is_some() {
                d.mac = mac.clone();
            }
            if hn.as_deref().is_some_and(|h| !h.trim().is_empty()) {
                d.hostname = hn.clone();
            }
            if !vendor.is_empty() {
                d.vendor = vendor.to_string();
            }
            // porty urządzenia to stan z TEGO raportu (nie suma historyczna)
            d.ports.clear();
            key
        }
        let mut seen = BTreeSet::new();
        for h in &r.active_hosts {
            seen.insert(put(
                &mut self.devices,
                &h.ip,
                &h.mac,
                &h.hostname,
                &h.vendor,
            ));
        }
        for h in &r.hosts {
            let key = normalize_device_key(h.mac.as_deref(), &h.ip);
            if !seen.contains(&key) {
                put(&mut self.devices, &h.ip, &h.mac, &h.hostname, &h.vendor);
                seen.insert(key.clone());
            }
            if let Some(d) = self.devices.get_mut(&key) {
                for p in &h.open_ports {
                    d.ports.insert(
                        p.port,
                        PortState {
                            service: p.service.clone(),
                            banner: p.banner.clone(),
                        },
                    );
                }
            }
        }
    }

    pub fn port_count(&self) -> usize {
        self.devices.values().map(|d| d.ports.len()).sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiffKind {
    DeviceNew,
    DeviceGone,
    PortOpened,
    PortClosed,
    IpChanged,
    HostnameChanged,
    BannerChanged,
}

impl DiffKind {
    pub const ALL: [DiffKind; 7] = [
        DiffKind::DeviceNew,
        DiffKind::DeviceGone,
        DiffKind::PortOpened,
        DiffKind::PortClosed,
        DiffKind::IpChanged,
        DiffKind::HostnameChanged,
        DiffKind::BannerChanged,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DiffKind::DeviceNew => "NOWE URZĄDZENIA",
            DiffKind::DeviceGone => "ZNIKNĘŁY",
            DiffKind::PortOpened => "OTWARTE PORTY",
            DiffKind::PortClosed => "ZAMKNIĘTE PORTY",
            DiffKind::IpChanged => "ZMIANA IP",
            DiffKind::HostnameChanged => "ZMIANA NAZWY",
            DiffKind::BannerChanged => "ZMIANA USŁUGI/BANNERA",
        }
    }

    pub fn sign(self) -> &'static str {
        match self {
            DiffKind::DeviceNew | DiffKind::PortOpened => "+",
            DiffKind::DeviceGone | DiffKind::PortClosed => "−",
            _ => "~",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub device_key: String,
    pub device: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct NetworkDiff {
    pub entries: Vec<DiffEntry>,
    pub base_devices: usize,
    pub target_devices: usize,
    pub base_ports: usize,
    pub target_ports: usize,
}

impl NetworkDiff {
    pub fn count(&self, kind: DiffKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }
}

fn port_txt(port: u16, p: &PortState) -> String {
    let svc = if p.service.is_empty() || p.service == "—" {
        String::new()
    } else {
        format!(" {}", p.service)
    };
    let ban = p
        .banner
        .as_deref()
        .map(|b| format!(" «{b}»"))
        .unwrap_or_default();
    format!("{port}/tcp{svc}{ban}")
}

/// Pełne porównanie dwóch stanów sieci: `base` (A, wcześniej) → `target` (B, później).
pub fn diff_snapshots(base: &NetworkSnapshot, target: &NetworkSnapshot) -> NetworkDiff {
    let mut entries = Vec::new();
    let mut push = |kind, key: &str, dev: &DeviceState, detail: String| {
        entries.push(DiffEntry {
            kind,
            device_key: key.to_string(),
            device: dev.label(),
            detail,
        })
    };

    for (key, t) in &target.devices {
        match base.devices.get(key) {
            None => {
                let ports: Vec<String> = t.ports.iter().map(|(n, p)| port_txt(*n, p)).collect();
                let detail = if ports.is_empty() {
                    "brak otwartych portów".to_string()
                } else {
                    format!("porty: {}", ports.join(", "))
                };
                push(DiffKind::DeviceNew, key, t, detail);
            }
            Some(b) => {
                if b.ip != t.ip {
                    push(DiffKind::IpChanged, key, t, format!("{} → {}", b.ip, t.ip));
                }
                let bh = b.hostname.as_deref().unwrap_or("");
                let th = t.hostname.as_deref().unwrap_or("");
                if !bh.is_empty() && !th.is_empty() && bh != th {
                    push(DiffKind::HostnameChanged, key, t, format!("{bh} → {th}"));
                }
                for (port, tp) in &t.ports {
                    match b.ports.get(port) {
                        None => push(DiffKind::PortOpened, key, t, port_txt(*port, tp)),
                        Some(bp)
                            if bp.banner.is_some()
                                && tp.banner.is_some()
                                && bp.banner != tp.banner =>
                        {
                            push(
                                DiffKind::BannerChanged,
                                key,
                                t,
                                format!(
                                    "{port}/tcp «{}» → «{}»",
                                    bp.banner.as_deref().unwrap_or(""),
                                    tp.banner.as_deref().unwrap_or("")
                                ),
                            )
                        }
                        _ => {}
                    }
                }
                for (port, bp) in &b.ports {
                    if !t.ports.contains_key(port) {
                        push(DiffKind::PortClosed, key, t, port_txt(*port, bp));
                    }
                }
            }
        }
    }
    for (key, b) in &base.devices {
        if !target.devices.contains_key(key) {
            let detail = if b.ports.is_empty() {
                "ostatnio bez otwartych portów".to_string()
            } else {
                format!(
                    "miał porty: {}",
                    b.ports
                        .keys()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            push(DiffKind::DeviceGone, key, b, detail);
        }
    }
    entries.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.device.cmp(&b.device)));

    NetworkDiff {
        entries,
        base_devices: base.devices.len(),
        target_devices: target.devices.len(),
        base_ports: base.port_count(),
        target_ports: target.port_count(),
    }
}

pub fn render_diff_markdown(diff: &NetworkDiff, base_label: &str, target_label: &str) -> String {
    let mut md = format!(
        "# NetRunner Diff Audit\n\n- **A (baza):** {base_label} — {} urządzeń, {} portów\n- **B (cel):** {target_label} — {} urządzeń, {} portów\n\n",
        diff.base_devices, diff.base_ports, diff.target_devices, diff.target_ports
    );
    for kind in DiffKind::ALL {
        let items: Vec<&DiffEntry> = diff.entries.iter().filter(|e| e.kind == kind).collect();
        if items.is_empty() {
            continue;
        }
        md.push_str(&format!(
            "## {} {} ({})\n\n",
            kind.sign(),
            kind.label(),
            items.len()
        ));
        for e in items {
            md.push_str(&format!("- `{}` — {}\n", e.device, e.detail));
        }
        md.push('\n');
    }
    if diff.entries.is_empty() {
        md.push_str("_Brak różnic._\n");
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(json: &str) -> ScanReport {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn diff_detects_every_kind_of_change() {
        let a = report(
            r#"{"active_hosts":[
            {"ip":"10.0.0.1","mac":"AA:AA:AA:AA:AA:01","hostname":"gw","vendor":"X"},
            {"ip":"10.0.0.2","mac":"AA:AA:AA:AA:AA:02","hostname":"nas","vendor":"Y"},
            {"ip":"10.0.0.3","mac":"AA:AA:AA:AA:AA:03","vendor":"Z"}],
          "hosts":[{"ip":"10.0.0.1","mac":"AA:AA:AA:AA:AA:01","open_ports":[
            {"port":22,"service":"SSH","banner":"SSH-2.0-OpenSSH_9.6"},{"port":80,"service":"HTTP"}]}]}"#,
        );
        let b = report(
            r#"{"active_hosts":[
            {"ip":"10.0.0.1","mac":"AA:AA:AA:AA:AA:01","hostname":"gw","vendor":"X"},
            {"ip":"10.0.0.9","mac":"AA:AA:AA:AA:AA:02","hostname":"nas2","vendor":"Y"},
            {"ip":"10.0.0.4","mac":"AA:AA:AA:AA:AA:04","vendor":"Q"}],
          "hosts":[{"ip":"10.0.0.1","mac":"AA:AA:AA:AA:AA:01","open_ports":[
            {"port":22,"service":"SSH","banner":"SSH-2.0-OpenSSH_9.8"},{"port":443,"service":"HTTPS"}]}]}"#,
        );
        let d = diff_snapshots(
            &NetworkSnapshot::from_report(&a),
            &NetworkSnapshot::from_report(&b),
        );
        for (k, n) in [
            (DiffKind::DeviceNew, 1),
            (DiffKind::DeviceGone, 1),
            (DiffKind::PortOpened, 1),
            (DiffKind::PortClosed, 1),
            (DiffKind::IpChanged, 1),
            (DiffKind::HostnameChanged, 1),
            (DiffKind::BannerChanged, 1),
        ] {
            assert_eq!(d.count(k), n, "{k:?}");
        }
        // B porównane z samym sobą — brak różnic
        let same = diff_snapshots(
            &NetworkSnapshot::from_report(&b),
            &NetworkSnapshot::from_report(&b),
        );
        assert!(same.entries.is_empty());
    }

    #[test]
    fn verified_services_persist_and_attach_to_assets() {
        use crate::verify::{Verification, VerifyStatus};
        let mk = |status, service: Option<&str>| Verification {
            ip: "10.0.0.3".parse().unwrap(),
            port: 6000,
            status,
            service: service.map(String::from),
            product: None,
            tls: None,
            x11: None,
            http_server: None,
            http_status: None,
            banner: None,
            log: vec![],
            tools: vec!["native", "nmap"],
            took: std::time::Duration::from_secs(1),
        };
        let mut db = InventoryDb::default();
        let key = "MAC:AA:AA:AA:AA:AA:03";
        let v = mk(VerifyStatus::TcpWrapped, None);
        let f = crate::verify::reassess(6000, None, &v);
        assert!(db.record_verification(key, 6000, VerifiedService::from_verification(&v, &f)));
        // „brak odpowiedzi” nie nadpisuje rozstrzygającego wyniku
        let closed = mk(VerifyStatus::Closed, None);
        assert!(!db.record_verification(
            key,
            6000,
            VerifiedService::from_verification(&closed, &[])
        ));

        // zapis → odczyt JSON (ten sam plik czyta TUI)
        let json = serde_json::to_string(&db).unwrap();
        let back: InventoryDb = serde_json::from_str(&json).unwrap();
        // stary format bez sekcji `services` nadal się wczytuje
        let old: InventoryDb = serde_json::from_str(r#"{"assets":{}}"#).unwrap();
        assert!(old.services.is_empty());

        let r = report(
            r#"{"active_hosts":[{"ip":"10.0.0.3","mac":"AA:AA:AA:AA:AA:03","vendor":"Q"}],
            "hosts":[{"ip":"10.0.0.3","mac":"AA:AA:AA:AA:AA:03","open_ports":[{"port":6000,"service":"X11"},{"port":8883,"service":"","verified":"ssl/mqtt"}]}]}"#,
        );
        let assets = build_asset_records(
            &[LoadedReport {
                filename: "scan_report_1.json".into(),
                ts: Some(1),
                report: r,
            }],
            &back,
        );
        let p = &assets[0].ports[&6000];
        assert_eq!(p.verified.as_ref().unwrap().summary, "tcpwrapped");
        assert_eq!(
            p.verified.as_ref().unwrap().findings(6000)[0].severity,
            crate::security::Severity::Low
        );
        assert_eq!(
            assets[0].ports[&8883].verified_note.as_deref(),
            Some("ssl/mqtt")
        );

        // urządzenie znane tylko z weryfikacji (bez raportu) też trafia do Inventory
        let only = build_asset_records(&[], &back);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].latest_ip, "10.0.0.3");
    }

    #[test]
    fn report_timestamp_from_filename() {
        assert_eq!(
            unix_from_filename("scan_report_1796133098.json"),
            Some(1796133098)
        );
        assert_eq!(
            unix_from_filename("scan_report_1796133098_2.json"),
            Some(1796133098)
        );
        assert_eq!(unix_from_filename("inventory_db.json"), None);
    }
}
