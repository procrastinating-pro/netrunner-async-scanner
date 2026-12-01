use async_scanner::engine::{
    self, detect_lan_subnets, format_ports_summary, identify_service, parse_target_ips,
    resolve_ports_list, subnet_ips, HostInfo, InterfaceSubnet, PortRangeMode, ScanConfig,
    ScanEvent, ADAPTIVE_MIN_TIMEOUT, ADAPTIVE_RTT_MULTIPLIER,
};
use async_scanner::inventory::{
    self, build_asset_records, compute_diff, load_all_reports, load_inventory_db, AssetRecord,
    DiffSummary, InventoryDb, LoadedReport, INVENTORY_DB_FILE, ROLE_PRESETS,
};
use async_scanner::oui::{load_or_download_oui_db, OuiDatabase, OuiDbState};
use async_scanner::portdb::{load_or_download_port_db, PortDb};
use async_scanner::report::{self, OpenPortEntry, ScanSummary};
use async_scanner::security::{self, Severity};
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
        Block, BorderType, Borders, Cell, Gauge, List, ListItem, ListState, Paragraph, Row,
        Sparkline, Table, Tabs,
    },
    Frame, Terminal,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Stdout};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

// === PALETA CYBERPUNK / NETRUNNER HUD ===
// Paleta "Night City": głęboka granatowa czerń, neonowy cyjan/róż, kanarkowy żółty
// (akcent ostrzegawczy) i kwasowa zieleń dla sukcesu. Kontrasty dobrane tak, by tekst
// był czytelny na tle paneli, a neony zarezerwowane dla stanu i akcentów.
const BG_VOID: Color = Color::Rgb(7, 8, 16);
const BG_PANEL: Color = Color::Rgb(13, 15, 30);
const BG_HIGHLIGHT: Color = Color::Rgb(40, 16, 56);
const BG_ROW_ALT: Color = Color::Rgb(17, 20, 38);

const NEON_CYAN: Color = Color::Rgb(0, 240, 255);
const NEON_MAGENTA: Color = Color::Rgb(255, 42, 109);
const NEON_PURPLE: Color = Color::Rgb(185, 103, 255);
const CYBER_YELLOW: Color = Color::Rgb(252, 238, 10);
const ACID_GREEN: Color = Color::Rgb(5, 255, 161);
const WARN_AMBER: Color = Color::Rgb(255, 159, 28);
const ERR_RED: Color = Color::Rgb(255, 56, 96);
const DIM_VIOLET: Color = Color::Rgb(110, 106, 150);
const GRID_DIM: Color = Color::Rgb(52, 56, 92);
const TEXT_LIGHT: Color = Color::Rgb(226, 234, 252);

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
/// Co ile próbkujemy przepustowość do wykresu (ms) i ile próbek trzymamy.
const RATE_SAMPLE_MS: u128 = 500;
const RATE_HISTORY_LEN: usize = 240;
const EVENT_LOG_LEN: usize = 400;

const DEFAULT_REPORTS_DIR: &str = "reports";

// === STRUKTURY SKANERA ===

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

#[derive(PartialEq, Eq, Clone, Copy)]
enum AppMode {
    Setup,
    /// F2 — telemetria skanu na żywo (postęp, przepustowość, log zdarzeń).
    Scan,
    /// F3 — zrzut wyników: węzły i otwarte porty.
    Dump,
    ReportsBrowser,
    Inventory,
    Topology,
    DiffAudit,
}

/// Stan skanu — niezależny od tego, który widok jest aktywny.
#[derive(PartialEq, Eq, Clone, Copy)]
enum ScanState {
    Idle,
    Running,
    Done,
    Aborted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogKind {
    Info,
    Node,
    Breach,
    Done,
    Warn,
}

struct LogLine {
    at: Duration,
    kind: LogKind,
    text: String,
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
    AdaptiveTimeout,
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
            Self::AdaptiveTimeout,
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

// === STRUKTURY RAPORTÓW JSON, INVENTORY I TOPOLOGII ===

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopologyGroupBy {
    Role,
    Vendor,
    Subnet24,
}

impl TopologyGroupBy {
    fn label(self) -> &'static str {
        match self {
            Self::Role => "ROLA SIECIOWA",
            Self::Vendor => "PRODUCENT (OUI)",
            Self::Subnet24 => "PODSIEĆ (/24)",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Role => Self::Vendor,
            Self::Vendor => Self::Subnet24,
            Self::Subnet24 => Self::Role,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditField {
    CustomName,
    Note,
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
    adaptive_timeout: bool,
    reports_dir_str: String,
    active_field: SetupField,
    status_message: Option<String>,

    // Przeglądarka raportów
    report_files: Vec<ReportFileItem>,
    report_list_state: ListState,
    report_preview_lines: Vec<String>,
    report_preview_scroll: usize,

    // Baza OUI
    oui_db: Arc<OuiDatabase>,
    oui_task: Option<JoinHandle<()>>,
    port_db: Arc<PortDb>,
    bg_rx: mpsc::UnboundedReceiver<ScanEvent>,
    bg_tx: mpsc::UnboundedSender<ScanEvent>,

    // Stan skanowania i nawigacja wyników
    scan_state: ScanState,
    tick: u64,
    rate_history: Vec<u64>,
    rate_peak: u64,
    rate_last_sample: Option<(Instant, u64)>,
    event_log: std::collections::VecDeque<LogLine>,
    scan_worker: Option<JoinHandle<()>>,
    scan_start: Option<Instant>,
    scan_elapsed_frozen: Option<Duration>,
    discovery_checked: usize,
    discovery_total: usize,
    active_hosts: Vec<HostInfo>,
    /// Hosty, dla których porty są aktualnie w locie (skan przeplatany host×port).
    scanning_hosts: BTreeSet<Ipv4Addr>,
    hosts_done: usize,
    ports_per_host: u64,
    total_ports_planned: u64,
    total_ports_scanned: u64,
    open_ports: Vec<OpenPortEntry>,
    ports_scroll: usize,
    scan_focus: ScanFocus,
    selected_node_idx: usize,
    filter_by_selected_node: bool,

    // Inventory, Topology & Diff
    inventory_db: InventoryDb,
    loaded_reports: Vec<LoadedReport>,
    assets: Vec<AssetRecord>,
    diff: DiffSummary,
    asset_list_state: ListState,
    only_online_filter: bool,
    search_query: String,
    search_mode: bool,
    topo_group_by: TopologyGroupBy,
    topo_scroll: usize,
    diff_scroll: usize,
    editing: Option<EditField>,
    edit_buffer: String,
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
            adaptive_timeout: true,
            reports_dir_str: DEFAULT_REPORTS_DIR.to_string(),
            active_field: SetupField::TargetMode,
            status_message: None,
            report_files: Vec::new(),
            report_list_state: ListState::default(),
            report_preview_lines: Vec::new(),
            report_preview_scroll: 0,
            oui_db: Arc::new(OuiDatabase::loading()),
            oui_task: None,
            port_db: Arc::new(PortDb::default()),
            bg_rx,
            bg_tx,
            scan_state: ScanState::Idle,
            tick: 0,
            rate_history: Vec::new(),
            rate_peak: 0,
            rate_last_sample: None,
            event_log: std::collections::VecDeque::new(),
            scan_worker: None,
            scan_start: None,
            scan_elapsed_frozen: None,
            discovery_checked: 0,
            discovery_total: 0,
            active_hosts: Vec::new(),
            scanning_hosts: BTreeSet::new(),
            hosts_done: 0,
            ports_per_host: 0,
            total_ports_planned: 0,
            total_ports_scanned: 0,
            open_ports: Vec::new(),
            ports_scroll: 0,
            scan_focus: ScanFocus::Nodes,
            selected_node_idx: 0,
            filter_by_selected_node: false,
            inventory_db: InventoryDb::default(),
            loaded_reports: Vec::new(),
            assets: Vec::new(),
            diff: DiffSummary::default(),
            asset_list_state: ListState::default(),
            only_online_filter: false,
            search_query: String::new(),
            search_mode: false,
            topo_group_by: TopologyGroupBy::Role,
            topo_scroll: 0,
            diff_scroll: 0,
            editing: None,
            edit_buffer: String::new(),
        };
        app.reload_inventory_data(false);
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

    fn inventory_db_path(&self) -> PathBuf {
        self.reports_dir_path().join(INVENTORY_DB_FILE)
    }

    fn reload_inventory_data(&mut self, update_status: bool) {
        let dir = self.reports_dir_path();
        let db_path = self.inventory_db_path();
        self.inventory_db = load_inventory_db(&db_path);
        self.loaded_reports = load_all_reports(&dir);
        self.assets = build_asset_records(&self.loaded_reports, &self.inventory_db);
        inventory::refresh_vendors(&mut self.assets, &self.oui_db);
        self.diff = compute_diff(&self.loaded_reports);

        let visible_len = self.filtered_asset_indices().len();
        if visible_len == 0 {
            self.asset_list_state.select(None);
        } else {
            let idx = self
                .asset_list_state
                .selected()
                .unwrap_or(0)
                .min(visible_len - 1);
            self.asset_list_state.select(Some(idx));
        }

        if update_status {
            self.status_message = Some(format!(
                "INVENTORY_SYNC // {} raportów, {} urządzeń",
                self.loaded_reports.len(),
                self.assets.len()
            ));
        }
    }

    fn open_reports_browser(&mut self) {
        self.refresh_report_files();
        self.mode = AppMode::ReportsBrowser;
        self.load_selected_report_preview();
    }

    fn open_inventory_mode(&mut self, target_mode: AppMode) {
        self.reload_inventory_data(false);
        self.mode = target_mode;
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
                if matches!(
                    ext.as_deref(),
                    Some("json") | Some("txt") | Some("md") | Some("csv")
                ) {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("report")
                        .to_string();
                    if name == INVENTORY_DB_FILE {
                        continue;
                    }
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
                "Brak zapisanych raportów w katalogu: {}",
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
                self.reload_inventory_data(false);
            }
            Err(err) => {
                self.status_message = Some(format!("DELETE_ERR // {err}"));
            }
        }
    }

    // === INVENTORY / TOPOLOGY ACTIONS ===
    fn filtered_asset_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.assets
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                if self.only_online_filter && !a.online_in_latest {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {} {} {} {} {}",
                    a.latest_ip,
                    a.mac.as_deref().unwrap_or(""),
                    a.vendor,
                    a.hostname.as_deref().unwrap_or(""),
                    a.meta.custom_name,
                    a.effective_role(),
                    a.meta.note
                )
                .to_ascii_lowercase();
                hay.contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn selected_asset(&self) -> Option<&AssetRecord> {
        let indices = self.filtered_asset_indices();
        let sel = self.asset_list_state.selected()?;
        let real_idx = *indices.get(sel)?;
        self.assets.get(real_idx)
    }

    fn move_asset_selection(&mut self, delta: isize) {
        let len = self.filtered_asset_indices().len();
        if len == 0 {
            self.asset_list_state.select(None);
            return;
        }
        let cur = self.asset_list_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, (len as isize) - 1) as usize;
        self.asset_list_state.select(Some(next));
    }

    fn start_editing(&mut self, field: EditField) {
        let Some(asset) = self.selected_asset() else {
            self.status_message = Some("WARN // Brak zaznaczonego urządzenia".to_string());
            return;
        };
        self.edit_buffer = match field {
            EditField::CustomName => asset.meta.custom_name.clone(),
            EditField::Note => asset.meta.note.clone(),
        };
        self.editing = Some(field);
    }

    fn commit_editing(&mut self) {
        let Some(field) = self.editing.take() else {
            return;
        };
        let Some(asset_key) = self.selected_asset().map(|a| a.key.clone()) else {
            return;
        };

        let entry = self
            .inventory_db
            .assets
            .entry(asset_key.clone())
            .or_default();
        match field {
            EditField::CustomName => entry.custom_name = self.edit_buffer.trim().to_string(),
            EditField::Note => entry.note = self.edit_buffer.trim().to_string(),
        }

        self.save_inventory_db(&format!("UPDATED // {asset_key}"));
    }

    fn cycle_selected_role(&mut self) {
        let Some(asset) = self.selected_asset() else {
            return;
        };
        let key = asset.key.clone();
        let cur = asset.meta.role.trim().to_uppercase();
        let pos = ROLE_PRESETS.iter().position(|&r| r == cur).unwrap_or(0);
        let next_role = ROLE_PRESETS[(pos + 1) % ROLE_PRESETS.len()].to_string();

        let entry = self.inventory_db.assets.entry(key.clone()).or_default();
        entry.role = next_role.clone();

        let label = if next_role.is_empty() {
            "AUTO".to_string()
        } else {
            next_role
        };
        self.save_inventory_db(&format!("ROLE_SET // {key} -> {label}"));
    }

    fn save_inventory_db(&mut self, ok_msg: &str) {
        match inventory::save_inventory_db(&self.inventory_db_path(), &self.inventory_db) {
            Ok(()) => {
                let prev_sel = self.asset_list_state.selected();
                self.assets = build_asset_records(&self.loaded_reports, &self.inventory_db);
                inventory::refresh_vendors(&mut self.assets, &self.oui_db);
                self.asset_list_state.select(prev_sel);
                self.status_message = Some(ok_msg.to_string());
            }
            Err(e) => self.status_message = Some(format!("DB_WRITE_ERR // {e}")),
        }
    }

    fn export_inventory_file(&mut self, filename: &str, content: String, tag: &str) {
        let dir = self.reports_dir_path();
        let _ = fs::create_dir_all(&dir);
        let out_path = dir.join(filename);
        self.status_message = Some(match fs::write(&out_path, content) {
            Ok(_) => format!("{tag} // {}", out_path.display()),
            Err(e) => format!("EXPORT_ERR // {e}"),
        });
    }

    fn export_markdown_inventory(&mut self) {
        let md = inventory::render_inventory_markdown(&self.assets, self.loaded_reports.len());
        self.export_inventory_file("network_inventory.md", md, "SAVED_INV_MD");
    }

    fn export_csv_inventory(&mut self) {
        let csv = inventory::render_inventory_csv(&self.assets);
        self.export_inventory_file("network_inventory.csv", csv, "SAVED_INV_CSV");
    }

    fn trigger_oui_load(&mut self, force_download: bool) {
        if let Some(h) = self.oui_task.take() {
            h.abort();
        }
        self.oui_db = Arc::new(OuiDatabase::loading());
        let tx = self.bg_tx.clone();
        self.oui_task = Some(tokio::spawn(async move {
            let (db, ports) = tokio::join!(
                load_or_download_oui_db(force_download),
                load_or_download_port_db(force_download)
            );
            let _ = tx.send(ScanEvent::PortDbLoaded(ports));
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

    fn scan_summary(&self) -> ScanSummary<'_> {
        ScanSummary {
            target: self.target_label_summary(),
            port_spec: format_ports_summary(self.port_mode, &self.custom_ports_str),
            oui_db: &self.oui_db,
            concurrency: self.effective_concurrency(),
            timeout_ms: self.effective_timeout_ms(),
            adaptive_timeout: self.adaptive_timeout,
            total_ports_scanned: self.total_ports_scanned,
            elapsed: self.elapsed(),
            active_hosts: &self.active_hosts,
            open_ports: &self.open_ports,
            verifications: None,
        }
    }

    fn export_json(&mut self) {
        let content = report::render_json(&self.scan_summary());
        match report::write_report(&self.reports_dir_path(), "scan_report", "json", &content) {
            Ok(path) => {
                self.reload_inventory_data(false);
                self.status_message = Some(format!(
                    "SAVED_JSON // {} (Inventory zaktualizowane)",
                    path.display()
                ));
            }
            Err(err) => self.status_message = Some(format!("EXPORT_ERR // {err}")),
        }
    }

    fn export_txt(&mut self) {
        let content = report::render_txt(&self.scan_summary());
        match report::write_report(&self.reports_dir_path(), "scan_report", "txt", &content) {
            Ok(path) => self.status_message = Some(format!("SAVED_TXT // {}", path.display())),
            Err(err) => self.status_message = Some(format!("EXPORT_ERR // {err}")),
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

        if self.scan_running() {
            self.status_message = Some("ERR // SKAN JUŻ TRWA — [ESC] aby przerwać".to_string());
            return;
        }

        let max_concurrent = self.effective_concurrency();
        let timeout_ms = self.effective_timeout_ms();
        let adaptive = self.adaptive_timeout;
        let oui_db_snapshot = Arc::clone(&self.oui_db);
        let tx = self.bg_tx.clone();

        self.mode = AppMode::Scan;
        self.scan_state = ScanState::Running;
        self.status_message = None;
        self.rate_history.clear();
        self.rate_peak = 0;
        self.rate_last_sample = None;
        self.event_log.clear();
        self.scan_start = Some(Instant::now());
        self.scan_elapsed_frozen = None;
        self.discovery_checked = 0;
        self.discovery_total = ips_to_scan.len();
        self.active_hosts.clear();
        self.scanning_hosts.clear();
        self.hosts_done = 0;
        self.ports_per_host = ports_to_scan.len() as u64;
        self.total_ports_planned = 0;
        self.total_ports_scanned = 0;
        self.open_ports.clear();
        self.ports_scroll = 0;
        self.selected_node_idx = 0;

        let cfg = ScanConfig {
            targets: ips_to_scan,
            ports: ports_to_scan,
            max_concurrent,
            timeout: Duration::from_millis(timeout_ms),
            adaptive_timeout: adaptive,
        };
        let jack_in = format!(
            "JACK_IN // {} │ {} │ {} gniazd │ timeout {} ms{}",
            self.target_label_summary(),
            format_ports_summary(self.port_mode, &self.custom_ports_str),
            max_concurrent,
            timeout_ms,
            if adaptive { " (adaptive)" } else { "" }
        );
        self.log(LogKind::Info, jack_in);
        let handle = tokio::spawn(engine::run_scan(cfg, oui_db_snapshot, tx));

        self.scan_worker = Some(handle);
    }

    fn scan_running(&self) -> bool {
        self.scan_state == ScanState::Running
    }

    fn log(&mut self, kind: LogKind, text: String) {
        let at = self.elapsed();
        if self.event_log.len() >= EVENT_LOG_LEN {
            self.event_log.pop_front();
        }
        self.event_log.push_back(LogLine { at, kind, text });
    }

    /// Wywoływane w każdej iteracji pętli UI: animacje + próbkowanie przepustowości.
    fn on_tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        if !self.scan_running() {
            return;
        }
        let now = Instant::now();
        match self.rate_last_sample {
            None => self.rate_last_sample = Some((now, self.total_ports_scanned)),
            Some((t, n)) => {
                let dt = now.duration_since(t);
                if dt.as_millis() >= RATE_SAMPLE_MS {
                    let rate =
                        ((self.total_ports_scanned - n) as f64 / dt.as_secs_f64()).round() as u64;
                    self.rate_history.push(rate);
                    if self.rate_history.len() > RATE_HISTORY_LEN {
                        self.rate_history.remove(0);
                    }
                    self.rate_peak = self.rate_peak.max(rate);
                    self.rate_last_sample = Some((now, self.total_ports_scanned));
                }
            }
        }
    }

    fn current_rate(&self) -> u64 {
        self.rate_history.last().copied().unwrap_or(0)
    }

    /// Szacowany czas do końca na podstawie średniej z ostatnich ~5 s.
    fn eta(&self) -> Option<Duration> {
        if !self.scan_running() || self.total_ports_planned == 0 {
            return None;
        }
        let window = &self.rate_history[self.rate_history.len().saturating_sub(10)..];
        if window.is_empty() {
            return None;
        }
        let avg = window.iter().sum::<u64>() as f64 / window.len() as f64;
        if avg < 1.0 {
            return None;
        }
        let left = self
            .total_ports_planned
            .saturating_sub(self.total_ports_scanned) as f64;
        Some(Duration::from_secs_f64(left / avg))
    }

    fn cancel_scan(&mut self) {
        if let Some(handle) = self.scan_worker.take() {
            handle.abort();
        }
        self.scanning_hosts.clear();
        if self.scan_elapsed_frozen.is_none() {
            self.scan_elapsed_frozen = Some(self.elapsed());
        }
        self.scan_state = ScanState::Aborted;
        self.status_message = Some("ABORTED // PRZERWANO_PRZEZ_OPERATORA".to_string());
        self.log(
            LogKind::Warn,
            "ABORT // połączenie zerwane przez operatora".to_string(),
        );
    }

    fn poll_events(&mut self) {
        let mut events = Vec::new();
        while let Ok(ev) = self.bg_rx.try_recv() {
            events.push(ev);
        }

        let pph = self.ports_per_host;

        for ev in events {
            // Zdarzenia skanu, które zdążyły trafić do kanału przed `cancel_scan()`,
            // nie mogą nadpisać stanu przerwanego skanu.
            let is_scan_event =
                !matches!(ev, ScanEvent::OuiDbLoaded(_) | ScanEvent::PortDbLoaded(_));
            if is_scan_event && self.scan_state != ScanState::Running {
                continue;
            }
            match ev {
                ScanEvent::OuiDbLoaded(db) => {
                    self.oui_task = None;
                    let msg = match db.state {
                        OuiDbState::Ready => {
                            format!("OUI_DB_READY // {} wpisów ({})", db.len(), db.source)
                        }
                        OuiDbState::Missing => format!("OUI_DB_WARN // {}", db.detail),
                        OuiDbState::Loading => "OUI_DB_LOADING...".to_string(),
                    };
                    self.oui_db = Arc::new(db);
                    inventory::refresh_vendors(&mut self.assets, &self.oui_db);
                    if self.mode == AppMode::Setup {
                        self.status_message = Some(msg);
                    }
                }
                ScanEvent::PortDbLoaded(db) => {
                    self.port_db = Arc::new(db);
                }
                ScanEvent::DiscoveryProgress { checked, total } => {
                    self.discovery_checked = checked;
                    self.discovery_total = total;
                }
                ScanEvent::HostsDiscovered(hosts) => {
                    self.log(
                        LogKind::Info,
                        format!(
                            "SWEEP_DONE // {} żywych węzłów z {} adresów",
                            hosts.len(),
                            self.discovery_total
                        ),
                    );
                    for h in &hosts {
                        let rtt = h
                            .rtt
                            .map(|r| format!("{:.2} ms", r.as_secs_f64() * 1000.0))
                            .unwrap_or_else(|| "—".into());
                        let name = h.hostname.as_deref().unwrap_or("");
                        self.log(
                            LogKind::Node,
                            format!(
                                "NODE_UP  {:<15} {:<22} {} │ rtt {rtt}",
                                h.ip, name, h.vendor
                            ),
                        );
                    }
                    self.active_hosts = hosts.clone();
                    self.selected_node_idx = 0;
                    self.total_ports_planned = (hosts.len() as u64) * pph;
                }
                ScanEvent::HostStarted { host } => {
                    self.scanning_hosts.insert(host);
                }
                ScanEvent::PortScanned {
                    host,
                    scanned_ports_delta,
                    open,
                } => {
                    self.total_ports_scanned += scanned_ports_delta;
                    if let Some((port, latency, banner)) = open {
                        let svc = self.port_db.service_name(port);
                        let ban = banner
                            .as_deref()
                            .map(|b| format!(" │ {b}"))
                            .unwrap_or_default();
                        self.log(
                            LogKind::Breach,
                            format!("BREACH   {host}:{port} {svc}{ban}"),
                        );
                        if let Some(f) = security::assess_port(port, banner.as_deref())
                            .into_iter()
                            .find(|f| f.severity >= Severity::Medium)
                        {
                            self.log(
                                LogKind::Warn,
                                format!("⚠ {}  {host}:{port} — {}", f.severity.label(), f.title),
                            );
                        }
                        self.open_ports.push(OpenPortEntry {
                            host,
                            port,
                            latency,
                            banner,
                        });
                    }
                }
                ScanEvent::HostFinished { host, elapsed } => {
                    self.scanning_hosts.remove(&host);
                    self.hosts_done += 1;
                    self.status_message = Some(format!("NODE_DONE // {host} [{elapsed:.2?}]"));
                    let open = self.open_ports.iter().filter(|e| e.host == host).count();
                    self.log(
                        LogKind::Done,
                        format!("NODE_DONE {host} │ {open} otwartych │ {elapsed:.2?}"),
                    );
                }
                ScanEvent::ScanFinished => {
                    self.scanning_hosts.clear();
                    self.scan_elapsed_frozen = Some(self.elapsed());
                    self.scan_state = ScanState::Done;
                    self.scan_worker = None;
                    let summary = format!(
                        "SCAN_COMPLETE // {} węzłów │ {} otwartych portów │ {:.2?}",
                        self.active_hosts.len(),
                        self.open_ports.len(),
                        self.elapsed()
                    );
                    self.log(LogKind::Done, summary);
                    self.status_message = Some(
                        "SCAN_DONE // Wciśnij [E] aby zapisać JSON i zaktualizować Inventory"
                            .to_string(),
                    );
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let subnets = detect_lan_subnets().await;
    if subnets.is_empty() {
        eprintln!("[ERR // NO_LINK] Nie wykryto żadnych aktywnych podsieci IPv4.");
        return Ok(());
    }

    install_panic_hook();
    let mut terminal = setup_terminal()?;
    let mut app = App::new(subnets);

    let res = run_app(&mut terminal, &mut app).await;

    restore_terminal(&mut terminal)?;
    if let Err(err) = res {
        eprintln!("[FATAL] {err}");
    }
    Ok(())
}

/// Przy panice przywraca terminal (raw mode + alternate screen) przed wypisaniem
/// komunikatu — inaczej powłoka zostaje w nieużywalnym stanie.
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
        default_hook(info);
    }));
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
        app.on_tick();
        terminal.draw(|f| draw_ui(f, app))?;

        if event::poll(Duration::from_millis(80))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    if app.scan_running() {
                        app.cancel_scan();
                    }
                    break;
                }

                // Modal edycji etykiety lub notatki w Inventory
                if app.editing.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            app.editing = None;
                            app.status_message = Some("EDIT_CANCELLED".to_string());
                        }
                        KeyCode::Enter => app.commit_editing(),
                        KeyCode::Backspace => {
                            app.edit_buffer.pop();
                        }
                        KeyCode::Char(c) if !c.is_control() => {
                            if app.edit_buffer.len() < 80 {
                                app.edit_buffer.push(c);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // Tryb wyszukiwania w Inventory
                if app.search_mode {
                    match key.code {
                        KeyCode::Esc | KeyCode::Enter => {
                            app.search_mode = false;
                        }
                        KeyCode::Backspace => {
                            app.search_query.pop();
                            app.move_asset_selection(0);
                        }
                        KeyCode::Char(c) if !c.is_control() => {
                            app.search_query.push(c);
                            app.move_asset_selection(0);
                        }
                        _ => {}
                    }
                    continue;
                }

                // Globalne skróty F1-F7 — działają zawsze, także w trakcie skanu
                // (skan biegnie w tle, a widoki tylko go obserwują).
                {
                    match key.code {
                        KeyCode::F(1) => {
                            app.mode = AppMode::Setup;
                            continue;
                        }
                        KeyCode::F(2) => {
                            app.mode = AppMode::Scan;
                            continue;
                        }
                        KeyCode::F(3) => {
                            app.mode = AppMode::Dump;
                            continue;
                        }
                        KeyCode::F(4) => {
                            app.open_reports_browser();
                            continue;
                        }
                        KeyCode::F(5) => {
                            app.open_inventory_mode(AppMode::Inventory);
                            continue;
                        }
                        KeyCode::F(6) => {
                            app.open_inventory_mode(AppMode::Topology);
                            continue;
                        }
                        KeyCode::F(7) => {
                            app.open_inventory_mode(AppMode::DiffAudit);
                            continue;
                        }
                        _ => {}
                    }
                }

                match app.mode {
                    AppMode::Setup => match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Char('u') => app.trigger_oui_load(true),
                        KeyCode::Char('l') => app.open_reports_browser(),
                        KeyCode::Char('i') => app.open_inventory_mode(AppMode::Inventory),
                        KeyCode::Char('p') => app.open_inventory_mode(AppMode::Topology),
                        KeyCode::Char('a') => app.open_inventory_mode(AppMode::DiffAudit),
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
                    AppMode::Scan => match key.code {
                        KeyCode::Esc | KeyCode::Char('c') if app.scan_running() => {
                            app.cancel_scan()
                        }
                        KeyCode::Char('q') if !app.scan_running() => break,
                        KeyCode::Esc | KeyCode::Char('r') if !app.scan_running() => {
                            app.mode = AppMode::Setup;
                            app.status_message = None;
                        }
                        KeyCode::Char('s') if !app.scan_running() => app.start_scan(),
                        KeyCode::Enter | KeyCode::Char('d') => app.mode = AppMode::Dump,
                        KeyCode::Char('e') => app.export_json(),
                        KeyCode::Char('t') => app.export_txt(),
                        _ => {}
                    },
                    AppMode::Dump => match key.code {
                        KeyCode::Esc | KeyCode::Char('c') if app.scan_running() => {
                            app.cancel_scan()
                        }
                        KeyCode::Char('q') if !app.scan_running() => break,
                        KeyCode::Esc => app.mode = AppMode::Scan,
                        KeyCode::Char('e') => app.export_json(),
                        KeyCode::Char('t') => app.export_txt(),
                        KeyCode::Char('l') => app.open_reports_browser(),
                        KeyCode::Char('i') => app.open_inventory_mode(AppMode::Inventory),
                        KeyCode::Char('p') => app.open_inventory_mode(AppMode::Topology),
                        KeyCode::Char('a') => app.open_inventory_mode(AppMode::DiffAudit),
                        KeyCode::Char('r') if !app.scan_running() => {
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
                                    app.selected_node_idx =
                                        (app.selected_node_idx + 1).min(app.active_hosts.len() - 1);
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
                            app.report_preview_scroll =
                                app.report_preview_scroll.saturating_add(10);
                        }
                        KeyCode::PageUp | KeyCode::Left => {
                            app.report_preview_scroll =
                                app.report_preview_scroll.saturating_sub(10);
                        }
                        _ => {}
                    },
                    AppMode::Inventory => match key.code {
                        KeyCode::Esc | KeyCode::Char('b') => {
                            if !app.search_query.is_empty() || app.only_online_filter {
                                app.search_query.clear();
                                app.only_online_filter = false;
                                app.move_asset_selection(0);
                            } else {
                                app.mode = AppMode::Setup;
                            }
                        }
                        KeyCode::Char('q') => break,
                        KeyCode::Tab | KeyCode::Char('p') => {
                            app.mode = AppMode::Topology;
                        }
                        KeyCode::Char('a') => {
                            app.mode = AppMode::DiffAudit;
                        }
                        KeyCode::Down | KeyCode::Char('j') => app.move_asset_selection(1),
                        KeyCode::Up | KeyCode::Char('k') => app.move_asset_selection(-1),
                        KeyCode::Char('o') => {
                            app.only_online_filter = !app.only_online_filter;
                            app.move_asset_selection(0);
                        }
                        KeyCode::Char('/') => {
                            app.search_mode = true;
                        }
                        KeyCode::Char('n') => app.start_editing(EditField::CustomName),
                        KeyCode::Char('m') => app.start_editing(EditField::Note),
                        KeyCode::Char('r') => app.cycle_selected_role(),
                        KeyCode::Char('w') => app.export_markdown_inventory(),
                        KeyCode::Char('v') => app.export_csv_inventory(),
                        KeyCode::Char('u') => app.reload_inventory_data(true),
                        _ => {}
                    },
                    AppMode::Topology => match key.code {
                        KeyCode::Esc | KeyCode::Char('b') => {
                            app.mode = AppMode::Setup;
                        }
                        KeyCode::Char('q') => break,
                        KeyCode::Tab | KeyCode::Char('a') => {
                            app.mode = AppMode::DiffAudit;
                        }
                        KeyCode::Char('i') => {
                            app.mode = AppMode::Inventory;
                        }
                        KeyCode::Char('g') => {
                            app.topo_group_by = app.topo_group_by.next();
                            app.topo_scroll = 0;
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            app.topo_scroll = app.topo_scroll.saturating_add(1);
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            app.topo_scroll = app.topo_scroll.saturating_sub(1);
                        }
                        KeyCode::Char('w') => app.export_markdown_inventory(),
                        KeyCode::Char('v') => app.export_csv_inventory(),
                        KeyCode::Char('u') => app.reload_inventory_data(true),
                        _ => {}
                    },
                    AppMode::DiffAudit => match key.code {
                        KeyCode::Esc | KeyCode::Char('b') => {
                            app.mode = AppMode::Setup;
                        }
                        KeyCode::Char('q') => break,
                        KeyCode::Tab | KeyCode::Char('i') => {
                            app.mode = AppMode::Inventory;
                        }
                        KeyCode::Char('p') => {
                            app.mode = AppMode::Topology;
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            app.diff_scroll = app.diff_scroll.saturating_add(1);
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            app.diff_scroll = app.diff_scroll.saturating_sub(1);
                        }
                        KeyCode::Char('u') => app.reload_inventory_data(true),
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
        SetupField::AdaptiveTimeout => {
            app.adaptive_timeout = !app.adaptive_timeout;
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
            if (c.is_ascii_digit() || matches!(c, ',' | '-' | ' '))
                && app.custom_ports_str.len() < 128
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
                app.reload_inventory_data(false);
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
            app.reload_inventory_data(false);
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
            Span::styled(" [OUI: ", Style::default().fg(DIM_VIOLET)),
            Span::styled(
                format!("{}k", db.len() / 1000),
                Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD),
            ),
            Span::styled("] ", Style::default().fg(DIM_VIOLET)),
        ],
        OuiDbState::Loading => vec![
            Span::styled(" [OUI: ", Style::default().fg(DIM_VIOLET)),
            Span::styled(
                "SYNC",
                Style::default().fg(WARN_AMBER).add_modifier(Modifier::BOLD),
            ),
            Span::styled("] ", Style::default().fg(DIM_VIOLET)),
        ],
        OuiDbState::Missing => vec![
            Span::styled(" [OUI: ", Style::default().fg(DIM_VIOLET)),
            Span::styled(
                "NONE",
                Style::default().fg(ERR_RED).add_modifier(Modifier::BOLD),
            ),
            Span::styled("] ", Style::default().fg(DIM_VIOLET)),
        ],
    }
}

// === WSPÓLNE ELEMENTY HUD ===

fn chip(text: impl Into<String>, fg: Color, bg: Color) -> Span<'static> {
    Span::styled(
        format!(" {} ", text.into()),
        Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD),
    )
}

/// Linia podpowiedzi klawiszy: `[KLAWISZ] opis` jako żółte „chipy” na ciemnym tle.
fn hint_line(hints: &[(&str, &str)]) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    for (i, (key, label)) in hints.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" ", Style::default()));
        }
        spans.push(chip(*key, BG_VOID, CYBER_YELLOW));
        spans.push(Span::styled(
            format!(" {label}"),
            Style::default().fg(NEON_CYAN),
        ));
    }
    Line::from(spans)
}

fn fmt_clock(d: Duration) -> String {
    let total = d.as_secs();
    let tenths = d.subsec_millis() / 100;
    let (h, m, s) = (total / 3600, (total / 60) % 60, total % 60);
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}.{tenths}")
    }
}

/// Liczba z separatorem tysięcy (wąska spacja), np. `65 535`.
fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

/// Efekt „glitch”: co jakiś czas na 2 klatki podmienia kilka znaków.
fn glitch(text: &str, tick: u64) -> String {
    if tick % 53 > 1 {
        return text.to_string();
    }
    text.chars()
        .map(|c| match c {
            'E' => '3',
            'A' => '4',
            'I' => '1',
            'O' => '0',
            'S' => '5',
            'T' => '7',
            other => other,
        })
        .collect()
}

fn severity_color(s: Severity) -> Color {
    match s {
        Severity::Critical => ERR_RED,
        Severity::High => NEON_MAGENTA,
        Severity::Medium => WARN_AMBER,
        Severity::Low => CYBER_YELLOW,
        Severity::Info => DIM_VIOLET,
    }
}

/// Krótkie podsumowanie zagrożeń bieżącego skanu, np. „1 KRYT │ 2 WYS │ 3 ŚR”.
fn threat_summary(app: &App) -> (String, Color) {
    let mut counts = [0usize; 5];
    for e in &app.open_ports {
        if let Some(s) = security::worst(e.port, e.banner.as_deref()) {
            counts[s as usize] += 1;
        }
    }
    let [_, low, med, high, crit] = counts;
    if crit + high + med + low == 0 {
        return ("brak ostrzeżeń".into(), ACID_GREEN);
    }
    let txt = format!("{crit} KRYT │ {high} WYS │ {med} ŚR │ {low} NISK");
    let c = if crit > 0 {
        ERR_RED
    } else if high > 0 {
        NEON_MAGENTA
    } else if med > 0 {
        WARN_AMBER
    } else {
        CYBER_YELLOW
    };
    (txt, c)
}

fn state_chip(app: &App) -> Span<'static> {
    match app.scan_state {
        ScanState::Running => chip(
            format!("{} BREACHING", SPINNER[(app.tick as usize) % SPINNER.len()]),
            BG_VOID,
            NEON_MAGENTA,
        ),
        ScanState::Done => chip("✔ COMPLETE", BG_VOID, ACID_GREEN),
        ScanState::Aborted => chip("✖ ABORTED", BG_VOID, ERR_RED),
        ScanState::Idle => chip("◇ STANDBY", TEXT_LIGHT, GRID_DIM),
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
        AppMode::Scan => 1,
        AppMode::Dump => 2,
        AppMode::ReportsBrowser => 3,
        AppMode::Inventory => 4,
        AppMode::Topology => 5,
        AppMode::DiffAudit => 6,
    };

    let mut top_right_spans = oui_badge_spans(&app.oui_db);
    top_right_spans.push(state_chip(app));
    top_right_spans.push(Span::raw(" "));

    let scan_tab = if app.scan_running() {
        format!(" F2 SCAN {} ", SPINNER[(app.tick as usize) % SPINNER.len()])
    } else {
        " F2 SCAN ".to_string()
    };
    let dump_tab = if app.open_ports.is_empty() {
        " F3 DUMP ".to_string()
    } else {
        format!(" F3 DUMP·{} ", app.open_ports.len())
    };

    let title = Line::from(vec![
        Span::styled(" ▓▒░ ", Style::default().fg(NEON_MAGENTA)),
        Span::styled(
            glitch("NETRUNNER", app.tick),
            Style::default()
                .fg(CYBER_YELLOW)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" // ", Style::default().fg(GRID_DIM)),
        Span::styled(
            "SUITE v3.1",
            Style::default().fg(NEON_CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" ░▒▓ ", Style::default().fg(NEON_MAGENTA)),
    ]);

    let header = Tabs::new(vec![
        Line::from(" F1 CFG "),
        Line::from(scan_tab),
        Line::from(dump_tab),
        Line::from(" F4 LOGS "),
        Line::from(" F5 INV "),
        Line::from(" F6 TOPO "),
        Line::from(" F7 DIFF "),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(Style::default().fg(NEON_CYAN))
            .style(Style::default().bg(BG_PANEL))
            .title(title)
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
    .divider(Span::styled("╱", Style::default().fg(NEON_MAGENTA)));
    f.render_widget(header, outer[0]);

    match app.mode {
        AppMode::Setup => draw_setup(f, app, outer[1]),
        AppMode::Scan => draw_telemetry_view(f, app, outer[1]),
        AppMode::Dump => draw_dump_view(f, app, outer[1]),
        AppMode::ReportsBrowser => draw_reports_browser(f, app, outer[1]),
        AppMode::Inventory => draw_inventory_view(f, app, outer[1]),
        AppMode::Topology => draw_topology_view(f, app, outer[1]),
        AppMode::DiffAudit => draw_diff_view(f, app, outer[1]),
    }

    let running = app.scan_running();
    let help = if let Some(field) = app.editing {
        let label = match field {
            EditField::CustomName => "NAZWA",
            EditField::Note => "NOTATKA",
        };
        let mut line = hint_line(&[("ENTER", "zapisz"), ("ESC", "anuluj")]);
        line.spans.insert(
            0,
            Span::styled(
                format!(" {label} ▸ {}▌ ", app.edit_buffer),
                Style::default()
                    .fg(CYBER_YELLOW)
                    .add_modifier(Modifier::BOLD),
            ),
        );
        line
    } else if app.search_mode {
        let mut line = hint_line(&[("ENTER/ESC", "zatwierdź filtr")]);
        line.spans.insert(
            0,
            Span::styled(
                format!(" SZUKAJ ▸ {}▌ ", app.search_query),
                Style::default()
                    .fg(CYBER_YELLOW)
                    .add_modifier(Modifier::BOLD),
            ),
        );
        line
    } else {
        match app.mode {
            AppMode::Setup => hint_line(&[
                ("↑↓", "pole"),
                ("←→", "opcja"),
                ("S/ENTER", "skan"),
                ("U", "OUI"),
                ("L", "raporty"),
                ("I", "inventory"),
                ("Q", "wyjście"),
            ]),
            AppMode::Scan if running => hint_line(&[
                ("ENTER", "wyniki F3"),
                ("E", "JSON"),
                ("T", "TXT"),
                ("ESC/C", "przerwij"),
                ("F1-F7", "widoki"),
            ]),
            AppMode::Scan => hint_line(&[
                ("ENTER", "wyniki F3"),
                ("S", "nowy skan"),
                ("E", "JSON"),
                ("T", "TXT"),
                ("R/ESC", "konfiguracja"),
                ("Q", "wyjście"),
            ]),
            AppMode::Dump if running => hint_line(&[
                ("TAB", "fokus"),
                ("↑↓", "wybór"),
                ("F", "filtr hosta"),
                ("E", "JSON"),
                ("ESC/C", "przerwij"),
                ("F2", "telemetria"),
            ]),
            AppMode::Dump => hint_line(&[
                ("TAB", "fokus"),
                ("↑↓", "wybór"),
                ("F", "filtr"),
                ("E", "JSON"),
                ("T", "TXT"),
                ("I", "inventory"),
                ("R", "rekonfig"),
                ("ESC", "F2"),
                ("Q", "wyjście"),
            ]),
            AppMode::ReportsBrowser => hint_line(&[
                ("↑↓", "plik"),
                ("←→", "przewiń"),
                ("D/DEL", "usuń"),
                ("ESC", "powrót"),
            ]),
            AppMode::Inventory => hint_line(&[
                ("↑↓", "wybór"),
                ("N", "nazwa"),
                ("R", "rola"),
                ("M", "notatka"),
                ("O", "online"),
                ("/", "szukaj"),
                ("W", "MD"),
                ("V", "CSV"),
                ("B", "config"),
            ]),
            AppMode::Topology => hint_line(&[
                ("G", "grupowanie"),
                ("↑↓", "przewiń"),
                ("W", "MD"),
                ("V", "CSV"),
                ("TAB", "diff"),
                ("B", "config"),
            ]),
            AppMode::DiffAudit => hint_line(&[
                ("↑↓", "przewiń"),
                ("U", "przeładuj"),
                ("TAB", "inventory"),
                ("P", "topology"),
                ("B", "config"),
            ]),
        }
    };

    let footer = Paragraph::new(help).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .border_style(Style::default().fg(GRID_DIM))
            .style(Style::default().bg(BG_PANEL)),
    );
    f.render_widget(footer, outer[2]);
}

// === F2: TELEMETRIA SKANU ===

const LOGO: [&str; 5] = [
    r" _   _ _____ _____ ____  _   _ _   _ _   _ _____ ____  ",
    r"| \ | | ____|_   _|  _ \| | | | \ | | \ | | ____|  _ \ ",
    r"|  \| |  _|   | | | |_) | | | |  \| |  \| |  _| | |_) |",
    r"| |\  | |___  | | |  _ <| |_| | |\  | |\  | |___|  _ < ",
    r"|_| \_|_____| |_| |_| \_\\___/|_| \_|_| \_|_____|_| \_\",
];

fn draw_telemetry_view(f: &mut Frame, app: &App, area: Rect) {
    if app.scan_state == ScanState::Idle {
        draw_standby_splash(f, app, area);
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(3),
            Constraint::Length(11),
            Constraint::Min(6),
        ])
        .split(area);

    draw_phase_banner(f, app, rows[0]);
    draw_progress_gauge(f, app, rows[1]);

    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(46), Constraint::Min(20)])
        .split(rows[2]);
    draw_stats_panel(f, app, mid[0]);
    draw_throughput(f, app, mid[1]);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(40), Constraint::Length(42)])
        .split(rows[3]);
    draw_event_log(f, app, bottom[0]);
    draw_service_matrix(f, app, bottom[1]);
}

fn draw_standby_splash(f: &mut Frame, app: &App, area: Rect) {
    // gradient cyjan → fiolet → róż po liniach logo
    let gradient = [
        NEON_CYAN,
        NEON_CYAN,
        NEON_PURPLE,
        NEON_MAGENTA,
        NEON_MAGENTA,
    ];
    let mut lines: Vec<Line> = vec![Line::raw("")];
    for (i, l) in LOGO.iter().enumerate() {
        lines.push(Line::from(Span::styled(
            *l,
            Style::default()
                .fg(gradient[i])
                .add_modifier(Modifier::BOLD),
        )));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "// ASYNC LAN RECON · INVENTORY · TOPOLOGY //",
        Style::default().fg(DIM_VIOLET),
    )));
    lines.push(Line::raw(""));
    let cursor = if app.tick % 10 < 5 { "█" } else { " " };
    lines.push(Line::from(vec![
        Span::styled("> ", Style::default().fg(ACID_GREEN)),
        Span::styled(
            "deck online. brak aktywnego połączenia",
            Style::default().fg(TEXT_LIGHT),
        ),
        Span::styled(cursor, Style::default().fg(ACID_GREEN)),
    ]));
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        chip("S", BG_VOID, CYBER_YELLOW),
        Span::styled(
            " jack-in z bieżącą konfiguracją   ",
            Style::default().fg(NEON_CYAN),
        ),
        chip("F1", BG_VOID, CYBER_YELLOW),
        Span::styled(" konfiguracja decku", Style::default().fg(NEON_CYAN)),
    ]));
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        format!(
            "cel: {}  │  porty: {}  │  gniazda: {}",
            app.target_label_summary(),
            format_ports_summary(app.port_mode, &app.custom_ports_str),
            app.effective_concurrency()
        ),
        Style::default().fg(DIM_VIOLET),
    )));

    let p = Paragraph::new(lines)
        .alignment(ratatui::layout::Alignment::Center)
        .block(cyber_block(
            " ◈ NEURAL_LINK // STANDBY ",
            GRID_DIM,
            BorderType::Double,
        ));
    f.render_widget(p, area);
}

/// 0 = sweep ICMP, 1 = fingerprint (MAC/nazwy), 2 = sondowanie portów, 3 = koniec.
fn scan_phase(app: &App) -> usize {
    match app.scan_state {
        ScanState::Done => 3,
        _ if app.total_ports_planned > 0 || !app.active_hosts.is_empty() => 2,
        _ if app.discovery_total > 0 && app.discovery_checked >= app.discovery_total => 1,
        _ => 0,
    }
}

fn draw_phase_banner(f: &mut Frame, app: &App, area: Rect) {
    let phase = scan_phase(app);
    let names = ["SWEEP", "FINGERPRINT", "PROBE", "EXFIL"];
    let spin = SPINNER[(app.tick as usize) % SPINNER.len()];

    let mut phase_spans = vec![Span::raw(" ")];
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            let c = if i <= phase { NEON_CYAN } else { GRID_DIM };
            phase_spans.push(Span::styled(" ━━▶ ", Style::default().fg(c)));
        }
        let label = format!("{:02} {name}", i + 1);
        let span = if app.scan_state == ScanState::Aborted && i == phase {
            chip(format!("✖ {label}"), BG_VOID, ERR_RED)
        } else if i < phase || app.scan_state == ScanState::Done {
            chip(format!("✔ {label}"), BG_VOID, ACID_GREEN)
        } else if i == phase {
            chip(format!("{spin} {label}"), BG_VOID, CYBER_YELLOW)
        } else {
            chip(label, DIM_VIOLET, BG_ROW_ALT)
        };
        phase_spans.push(span);
    }

    let (headline, color) = match app.scan_state {
        ScanState::Running => (
            match phase {
                0 => "SWEEPING ADDRESS SPACE — szukam żywych węzłów",
                1 => "FINGERPRINTING — MAC, producent, nazwy hostów",
                _ => "BREACHING PORTS — sondowanie TCP w toku",
            },
            NEON_MAGENTA,
        ),
        ScanState::Done => ("RUN COMPLETE — dane gotowe do eksfiltracji [E]", ACID_GREEN),
        ScanState::Aborted => ("CONNECTION SEVERED — skan przerwany", ERR_RED),
        ScanState::Idle => ("STANDBY", DIM_VIOLET),
    };

    let lines = vec![
        Line::from(phase_spans),
        Line::from(vec![
            Span::styled(" ▶ ", Style::default().fg(color)),
            Span::styled(
                glitch(headline, app.tick),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("   ⌖ {}", app.target_label_summary()),
                Style::default().fg(DIM_VIOLET),
            ),
        ]),
    ];
    let p = Paragraph::new(lines).block(cyber_block(" ◈ OPERATION ", color, BorderType::Thick));
    f.render_widget(p, area);
}

fn progress_ratio_and_label(app: &App) -> (f64, String) {
    if app.total_ports_planned == 0 {
        let ratio = if app.discovery_total == 0 {
            0.0
        } else {
            (app.discovery_checked as f64 / app.discovery_total as f64).clamp(0.0, 1.0)
        };
        (
            ratio,
            format!(
                "HOST_SWEEP // {}/{} adresów ({:.0}%)",
                app.discovery_checked,
                app.discovery_total,
                ratio * 100.0
            ),
        )
    } else {
        let ratio =
            (app.total_ports_scanned as f64 / app.total_ports_planned as f64).clamp(0.0, 1.0);
        (
            ratio,
            format!(
                "PORT_PROBE // {} / {} ({:.1}%)  ║  NODES {} w toku │ {}/{} gotowe",
                fmt_num(app.total_ports_scanned),
                fmt_num(app.total_ports_planned),
                ratio * 100.0,
                app.scanning_hosts.len(),
                app.hosts_done,
                app.active_hosts.len()
            ),
        )
    }
}

fn draw_progress_gauge(f: &mut Frame, app: &App, area: Rect) {
    let (ratio, label) = progress_ratio_and_label(app);
    let color = match app.scan_state {
        ScanState::Done => ACID_GREEN,
        ScanState::Aborted => ERR_RED,
        _ => NEON_MAGENTA,
    };
    let gauge = Gauge::default()
        .block(cyber_block(
            " ◈ NEURAL_PROGRESS ",
            NEON_CYAN,
            BorderType::Thick,
        ))
        .gauge_style(
            Style::default()
                .fg(color)
                .bg(BG_ROW_ALT)
                .add_modifier(Modifier::BOLD),
        )
        .use_unicode(true)
        .ratio(ratio)
        .label(Span::styled(
            label,
            Style::default().fg(TEXT_LIGHT).add_modifier(Modifier::BOLD),
        ));
    f.render_widget(gauge, area);
}

fn draw_stats_panel(f: &mut Frame, app: &App, area: Rect) {
    let kv = |k: &str, v: String, c: Color| {
        Line::from(vec![
            Span::styled(format!(" {k:<9}"), Style::default().fg(DIM_VIOLET)),
            Span::styled("▸ ", Style::default().fg(GRID_DIM)),
            Span::styled(v, Style::default().fg(c).add_modifier(Modifier::BOLD)),
        ])
    };
    let eta = match (app.scan_state, app.eta()) {
        (ScanState::Done, _) => "—".to_string(),
        (_, Some(d)) => fmt_clock(d),
        _ => "kalibracja…".to_string(),
    };
    let elapsed = app.elapsed();
    let avg = if elapsed.as_secs_f64() > 0.0 {
        (app.total_ports_scanned as f64 / elapsed.as_secs_f64()) as u64
    } else {
        0
    };
    let timeout_txt = format!(
        "{} ms{}",
        app.effective_timeout_ms(),
        if app.adaptive_timeout {
            " · ADAPTIVE"
        } else {
            ""
        }
    );

    let lines = vec![
        kv("ELAPSED", fmt_clock(elapsed), NEON_CYAN),
        kv("ETA", eta, CYBER_YELLOW),
        kv(
            "RATE",
            format!("{} p/s", fmt_num(app.current_rate())),
            ACID_GREEN,
        ),
        kv(
            "AVG/PEAK",
            format!("{} / {} p/s", fmt_num(avg), fmt_num(app.rate_peak)),
            TEXT_LIGHT,
        ),
        kv(
            "PROBED",
            format!(
                "{} / {}",
                fmt_num(app.total_ports_scanned),
                fmt_num(app.total_ports_planned)
            ),
            TEXT_LIGHT,
        ),
        kv(
            "NODES",
            format!(
                "{} live │ {} w toku",
                app.active_hosts.len(),
                app.scanning_hosts.len()
            ),
            NEON_PURPLE,
        ),
        kv(
            "BREACHES",
            format!("{} otwartych portów", app.open_ports.len()),
            if app.open_ports.is_empty() {
                DIM_VIOLET
            } else {
                NEON_MAGENTA
            },
        ),
        kv(
            "SOCKETS",
            format!("{} │ {}", app.effective_concurrency(), timeout_txt),
            TEXT_LIGHT,
        ),
        {
            let (txt, c) = threat_summary(app);
            kv("THREATS", txt, c)
        },
    ];
    let p = Paragraph::new(lines).block(cyber_block(" ◈ TELEMETRY ", NEON_CYAN, BorderType::Plain));
    f.render_widget(p, area);
}

fn draw_throughput(f: &mut Frame, app: &App, area: Rect) {
    let width = area.width.saturating_sub(2) as usize;
    let data: Vec<u64> = app
        .rate_history
        .iter()
        .skip(app.rate_history.len().saturating_sub(width))
        .copied()
        .collect();
    let title = format!(
        " ◈ THROUGHPUT // {} p/s  ▲ {} ",
        fmt_num(app.current_rate()),
        fmt_num(app.rate_peak)
    );
    let spark = Sparkline::default()
        .block(cyber_block(&title, NEON_PURPLE, BorderType::Plain))
        .data(&data)
        .style(Style::default().fg(NEON_CYAN).bg(BG_PANEL));
    f.render_widget(spark, area);
}

fn draw_event_log(f: &mut Frame, app: &App, area: Rect) {
    let visible = area.height.saturating_sub(2) as usize;
    let lines: Vec<Line> = app
        .event_log
        .iter()
        .skip(app.event_log.len().saturating_sub(visible))
        .map(|l| {
            let (tag_color, text_color) = match l.kind {
                LogKind::Info => (NEON_CYAN, TEXT_LIGHT),
                LogKind::Node => (NEON_PURPLE, TEXT_LIGHT),
                LogKind::Breach => (NEON_MAGENTA, CYBER_YELLOW),
                LogKind::Done => (ACID_GREEN, ACID_GREEN),
                LogKind::Warn => (ERR_RED, ERR_RED),
            };
            let glyph = match l.kind {
                LogKind::Info => "◆",
                LogKind::Node => "◉",
                LogKind::Breach => "⚡",
                LogKind::Done => "✔",
                LogKind::Warn => "✖",
            };
            Line::from(vec![
                Span::styled(
                    format!(" {} ", fmt_clock(l.at)),
                    Style::default().fg(GRID_DIM),
                ),
                Span::styled(format!("{glyph} "), Style::default().fg(tag_color)),
                Span::styled(l.text.clone(), Style::default().fg(text_color)),
            ])
        })
        .collect();
    let title = format!(" ◈ INTRUSION_LOG ({}) ", app.event_log.len());
    let p = Paragraph::new(lines).block(cyber_block(&title, NEON_MAGENTA, BorderType::Plain));
    f.render_widget(p, area);
}

fn draw_service_matrix(f: &mut Frame, app: &App, area: Rect) {
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    for e in &app.open_ports {
        let svc = identify_service(e.port);
        let svc = if svc == "—" { "unknown" } else { svc };
        *counts.entry(svc).or_default() += 1;
    }
    let mut sorted: Vec<(&str, usize)> = counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));

    let max = sorted.first().map(|x| x.1).unwrap_or(1).max(1);
    let bar_w = area.width.saturating_sub(24) as usize;
    let visible = area.height.saturating_sub(2) as usize;

    let lines: Vec<Line> = if sorted.is_empty() {
        vec![Line::from(Span::styled(
            "  brak otwartych portów… jeszcze",
            Style::default().fg(DIM_VIOLET),
        ))]
    } else {
        sorted
            .iter()
            .take(visible)
            .map(|(svc, n)| {
                let filled = ((*n as f64 / max as f64) * bar_w as f64).ceil() as usize;
                let name: String = svc.chars().take(14).collect();
                Line::from(vec![
                    Span::styled(format!(" {name:<14} "), Style::default().fg(NEON_CYAN)),
                    Span::styled("▰".repeat(filled), Style::default().fg(NEON_MAGENTA)),
                    Span::styled(
                        "▱".repeat(bar_w.saturating_sub(filled)),
                        Style::default().fg(GRID_DIM),
                    ),
                    Span::styled(
                        format!(" {n:>3}"),
                        Style::default()
                            .fg(CYBER_YELLOW)
                            .add_modifier(Modifier::BOLD),
                    ),
                ])
            })
            .collect()
    };
    let p = Paragraph::new(lines).block(cyber_block(
        " ◈ SERVICE_MATRIX ",
        NEON_PURPLE,
        BorderType::Plain,
    ));
    f.render_widget(p, area);
}

fn draw_setup(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(22),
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
            format!(
                " {}{} ",
                marker(SetupField::CustomPorts),
                app.custom_ports_str
            ),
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
            " ◈ ADAPTIVE_TTL // TIMEOUT WG ZMIERZONEGO RTT HOSTA (←/→):",
            field_label_style(SetupField::AdaptiveTimeout),
        )),
        Line::from(Span::styled(
            format!(
                " {}{} ",
                marker(SetupField::AdaptiveTimeout),
                if app.adaptive_timeout {
                    format!(
                        "ON  // max({} ms, {}×RTT), nie więcej niż TIMEOUT",
                        ADAPTIVE_MIN_TIMEOUT.as_millis(),
                        ADAPTIVE_RTT_MULTIPLIER
                    )
                } else {
                    "OFF // stały TIMEOUT dla wszystkich hostów".to_string()
                }
            ),
            field_value_style(SetupField::AdaptiveTimeout),
        )),
        Line::from(Span::styled(
            " ◈ REPORTS_DIR // KATALOG RAPORTÓW I BAZY INVENTORY ([L] logi, [I] inventory):",
            field_label_style(SetupField::ReportsDir),
        )),
        Line::from(Span::styled(
            format!(
                " {}{} ",
                marker(SetupField::ReportsDir),
                reports_dir_display
            ),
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
                " ✔ OUI_DB: ",
                Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "{} prefiksów ({})  │  PORT_DB: {} portów ({})",
                    app.oui_db.len(),
                    app.oui_db.source,
                    app.port_db.len(),
                    app.port_db.source
                ),
                Style::default()
                    .fg(CYBER_YELLOW)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  │  INVENTORY: {} urządzeń ({} raportów)",
                    app.assets.len(),
                    app.loaded_reports.len()
                ),
                Style::default().fg(NEON_CYAN),
            ),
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
            Span::styled("  │  [U] pobierz", Style::default().fg(CYBER_YELLOW)),
        ]),
    };

    let oui_box = Paragraph::new(oui_line).block(cyber_block(
        " ◈ DATABASE_TELEMETRY // BAZA OUI & INVENTORY ",
        if app.oui_db.state == OuiDbState::Ready {
            ACID_GREEN
        } else {
            WARN_AMBER
        },
        BorderType::Plain,
    ));
    f.render_widget(oui_box, chunks[1]);

    let msg = app.status_message.as_deref().unwrap_or(
        "READY // [S/ENTER] SKAN │ [I] INVENTORY │ [P] TOPOLOGY │ [A] DIFF │ [L] RAPORTY",
    );
    let info_box = Paragraph::new(Span::styled(
        format!(" ⚡ {msg}"),
        Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD),
    ))
    .block(cyber_block(
        " ◈ SYSTEM_LOG ",
        NEON_MAGENTA,
        BorderType::Plain,
    ));
    f.render_widget(info_box, chunks[2]);
}

fn draw_dump_view(f: &mut Frame, app: &App, area: Rect) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(4),
        ])
        .split(area);

    draw_progress_gauge(f, app, vertical[0]);

    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
        .split(vertical[1]);

    let selected_host_ip: Option<Ipv4Addr> =
        app.active_hosts.get(app.selected_node_idx).map(|h| h.ip);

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
                let is_scanning = app.scanning_hosts.contains(&h.ip);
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

                let bg = if is_selected { BG_HIGHLIGHT } else { BG_PANEL };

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
    let hosts_list =
        List::new(host_items).block(cyber_block(&hosts_title, nodes_border, BorderType::Plain));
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
                Cell::from(format!("◢ {host}{hn_txt}")),
                Cell::from(format!("{} OPEN", ports.len())),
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

        let n_ports = ports.len();
        for (i, (port, latency, banner)) in ports.into_iter().enumerate() {
            let risk = security::worst(port, banner.as_deref());
            let svc_name = app.port_db.service_name(port);
            let service = match risk {
                Some(r) if r >= Severity::Low => format!("{svc_name} ⚠{}", r.short()),
                _ => svc_name.clone(),
            };
            let service_style = match risk {
                Some(r) if r >= Severity::Low => Style::default()
                    .fg(severity_color(r))
                    .add_modifier(Modifier::BOLD),
                _ if svc_name == "—" => Style::default().fg(DIM_VIOLET),
                _ => Style::default().fg(NEON_CYAN).add_modifier(Modifier::BOLD),
            };

            let banner_display = banner.unwrap_or_else(|| "—".to_string());
            let banner_style = if banner_display != "—" {
                Style::default().fg(CYBER_YELLOW)
            } else {
                Style::default().fg(DIM_VIOLET)
            };

            let branch = if i + 1 == n_ports { "└─" } else { "├─" };
            let row_bg = if i % 2 == 0 { BG_PANEL } else { BG_ROW_ALT };
            all_rows.push(
                Row::new(vec![
                    Cell::from(format!("  {branch} {port}/tcp"))
                        .style(Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD)),
                    Cell::from(service).style(service_style),
                    Cell::from(format!("{latency:.2?}")).style(Style::default().fg(DIM_VIOLET)),
                    Cell::from(banner_display).style(banner_style),
                ])
                .style(Style::default().bg(row_bg)),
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
            Constraint::Length(30),
            Constraint::Length(20),
            Constraint::Length(18),
            Constraint::Min(10),
        ],
    )
    .header(
        Row::new(vec![
            "NODE / PORT",
            "OPEN / SERVICE",
            "MAC / RTT",
            "VENDOR / BANNER",
        ])
        .style(
            Style::default()
                .fg(NEON_MAGENTA)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(cyber_block(&ports_title, ports_border, BorderType::Double));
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
            format!("OUI:{}k", app.oui_db.len() / 1000),
            Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD),
        ),
        OuiDbState::Loading => Span::styled(
            "OUI:SYNC",
            Style::default().fg(WARN_AMBER).add_modifier(Modifier::BOLD),
        ),
        OuiDbState::Missing => Span::styled(
            "OUI:NONE",
            Style::default().fg(ERR_RED).add_modifier(Modifier::BOLD),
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
            Style::default().fg(NEON_CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ║  SPEED: ", Style::default().fg(DIM_VIOLET)),
        Span::styled(
            format!("{pps:.0} p/s"),
            Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD),
        ),
    ];

    {
        let (txt, c) = threat_summary(app);
        telemetry_spans.push(Span::styled(
            "  ║  THREATS: ",
            Style::default().fg(DIM_VIOLET),
        ));
        telemetry_spans.push(Span::styled(
            txt,
            Style::default().fg(c).add_modifier(Modifier::BOLD),
        ));
    }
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
    let preview_box = Paragraph::new(preview_lines).block(cyber_block(
        &preview_title,
        NEON_MAGENTA,
        BorderType::Double,
    ));
    f.render_widget(preview_box, panes[1]);
}

fn draw_inventory_view(f: &mut Frame, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
        .split(area);

    let indices = app.filtered_asset_indices();
    let items: Vec<ListItem> = if indices.is_empty() {
        vec![ListItem::new(Span::styled(
            "  Brak urządzeń (zapisz raport JSON klawiszem [E] po skanowaniu)",
            Style::default().fg(DIM_VIOLET),
        ))]
    } else {
        indices
            .iter()
            .map(|&idx| {
                let a = &app.assets[idx];
                let status_dot = if a.online_in_latest { "●" } else { "○" };
                let status_color = if a.online_in_latest {
                    ACID_GREEN
                } else {
                    DIM_VIOLET
                };
                let mac_txt = a.mac.as_deref().unwrap_or("NO_MAC");
                let open_cnt = a.ports.values().filter(|p| p.is_open_in_latest).count();

                ListItem::new(vec![
                    Line::from(vec![
                        Span::styled(
                            format!(" {status_dot} "),
                            Style::default()
                                .fg(status_color)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            a.display_name(),
                            Style::default()
                                .fg(CYBER_YELLOW)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("  [{}]", a.effective_role()),
                            Style::default().fg(NEON_MAGENTA),
                        ),
                    ]),
                    Line::from(Span::styled(
                        format!(
                            "    IP: {:<15} │ MAC: {} │ {} ({} portów)",
                            a.latest_ip, mac_txt, a.vendor, open_cnt
                        ),
                        Style::default().fg(TEXT_LIGHT),
                    )),
                ])
            })
            .collect()
    };

    let mut filter_tags = Vec::new();
    if app.only_online_filter {
        filter_tags.push("ONLINE");
    }
    if !app.search_query.is_empty() {
        filter_tags.push("SEARCH");
    }
    let filter_suffix = if filter_tags.is_empty() {
        String::new()
    } else {
        format!(" [FILTR: {}]", filter_tags.join("+"))
    };

    let list_title = format!(" ◈ ASSET_REGISTRY ({}){} ", indices.len(), filter_suffix);
    let list_widget = List::new(items)
        .block(cyber_block(&list_title, NEON_CYAN, BorderType::Thick))
        .highlight_style(
            Style::default()
                .bg(BG_HIGHLIGHT)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("»");

    let mut state_clone = app.asset_list_state.clone();
    f.render_stateful_widget(list_widget, panes[0], &mut state_clone);

    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(11), Constraint::Min(6)])
        .split(panes[1]);

    if let Some(asset) = app.selected_asset() {
        let all_ips = asset.all_ips.iter().cloned().collect::<Vec<_>>().join(", ");
        let mac = asset.mac.as_deref().unwrap_or("BRAK MAC");
        let hn = asset.hostname.as_deref().unwrap_or("—");
        let note = if asset.meta.note.is_empty() {
            "— (wciśnij [M], aby dodać notatkę)"
        } else {
            asset.meta.note.as_str()
        };

        let meta_lines = vec![
            Line::from(vec![
                Span::styled(" ◈ NAZWA / ETYKIETA : ", Style::default().fg(NEON_CYAN)),
                Span::styled(
                    asset.display_name(),
                    Style::default()
                        .fg(CYBER_YELLOW)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(" ◈ ROLA SIECIOWA    : ", Style::default().fg(NEON_CYAN)),
                Span::styled(
                    asset.effective_role(),
                    Style::default()
                        .fg(NEON_MAGENTA)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(" ◈ ADRES MAC / OUI  : ", Style::default().fg(NEON_CYAN)),
                Span::styled(
                    format!("{mac}  //  {}", asset.vendor),
                    Style::default().fg(TEXT_LIGHT),
                ),
            ]),
            Line::from(vec![
                Span::styled(" ◈ HOSTNAME (DNS)   : ", Style::default().fg(NEON_CYAN)),
                Span::styled(hn, Style::default().fg(TEXT_LIGHT)),
            ]),
            Line::from(vec![
                Span::styled(" ◈ HISTORIA IP      : ", Style::default().fg(NEON_CYAN)),
                Span::styled(all_ips, Style::default().fg(ACID_GREEN)),
            ]),
            Line::from(vec![
                Span::styled(" ◈ WIDZIANY         : ", Style::default().fg(NEON_CYAN)),
                Span::styled(
                    format!(
                        "{}x  ({} -> {})",
                        asset.seen_count, asset.first_seen_report, asset.last_seen_report
                    ),
                    Style::default().fg(DIM_VIOLET),
                ),
            ]),
            Line::from(vec![
                Span::styled(" ◈ NOTATKA          : ", Style::default().fg(NEON_CYAN)),
                Span::styled(note, Style::default().fg(WARN_AMBER)),
            ]),
        ];

        let details_box = Paragraph::new(meta_lines).block(cyber_block(
            " ◈ NODE_DOSSIER // KARTA URZĄDZENIA ",
            NEON_CYAN,
            BorderType::Plain,
        ));
        f.render_widget(details_box, right_chunks[0]);

        let port_rows: Vec<Row> = if asset.ports.is_empty() {
            vec![Row::new(vec![
                Cell::from("—"),
                Cell::from("Brak wykrytych otwartych portów"),
                Cell::from(""),
                Cell::from(""),
            ])]
        } else {
            asset
                .ports
                .values()
                .map(|p| {
                    let state_lbl = if p.is_open_in_latest { "OPEN" } else { "HIST" };
                    let state_style = if p.is_open_in_latest {
                        Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(DIM_VIOLET)
                    };
                    let banner = p.banner.as_deref().unwrap_or("—");
                    // rozpoznana usługa z głębokiej weryfikacji (GUI) — zapisana w inventory_db.json
                    let verified = p
                        .verified
                        .as_ref()
                        .map(|v| {
                            let risk = v
                                .findings
                                .first()
                                .map(|f| format!(" ⚠{}", f.severity))
                                .unwrap_or_default();
                            format!("✔ {}{risk}", v.summary)
                        })
                        .or_else(|| p.verified_note.as_ref().map(|n| format!("✔ {n}")));
                    let service = if p.service.is_empty() || p.service == "—" {
                        app.port_db.service_name(p.port)
                    } else {
                        p.service.clone()
                    };
                    let detail = match &verified {
                        Some(v) => Cell::from(format!("{v} │ {banner}"))
                            .style(Style::default().fg(ACID_GREEN)),
                        None => Cell::from(format!("{:.1}ms │ {}", p.latency_ms, banner))
                            .style(Style::default().fg(TEXT_LIGHT)),
                    };

                    Row::new(vec![
                        Cell::from(format!("{}", p.port)).style(
                            Style::default()
                                .fg(CYBER_YELLOW)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Cell::from(state_lbl).style(state_style),
                        Cell::from(service).style(Style::default().fg(NEON_CYAN)),
                        detail,
                    ])
                })
                .collect()
        };

        let ports_table = Table::new(
            port_rows,
            [
                Constraint::Length(8),
                Constraint::Length(8),
                Constraint::Length(18),
                Constraint::Min(14),
            ],
        )
        .header(
            Row::new(vec![
                "PORT",
                "STAN",
                "USŁUGA",
                "WERYFIKACJA lub RTT │ BANNER",
            ])
            .style(
                Style::default()
                    .fg(NEON_MAGENTA)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(cyber_block(
            " ◈ PORT_HISTORY // USŁUGI URZĄDZENIA ",
            NEON_MAGENTA,
            BorderType::Double,
        ));
        f.render_widget(ports_table, right_chunks[1]);
    } else {
        let empty = Paragraph::new("Wybierz urządzenie z listy po lewej stronie.").block(
            cyber_block(" ◈ NODE_DOSSIER ", NEON_CYAN, BorderType::Plain),
        );
        f.render_widget(empty, panes[1]);
    }
}

fn draw_topology_view(f: &mut Frame, app: &App, area: Rect) {
    let mut groups: BTreeMap<String, Vec<&AssetRecord>> = BTreeMap::new();

    for asset in &app.assets {
        let group_key = match app.topo_group_by {
            TopologyGroupBy::Role => asset.effective_role(),
            TopologyGroupBy::Vendor => asset.vendor.clone(),
            TopologyGroupBy::Subnet24 => {
                let octets: Vec<&str> = asset.latest_ip.split('.').collect();
                if octets.len() == 4 {
                    format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
                } else {
                    "INNE".to_string()
                }
            }
        };
        groups.entry(group_key).or_default().push(asset);
    }

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(
            " ◈ NETRUNNER_TOPOLOGY_MAP  ",
            Style::default()
                .fg(CYBER_YELLOW)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "// GRUPOWANIE: {}  (wciśnij [G], aby zmienić)",
                app.topo_group_by.label()
            ),
            Style::default().fg(NEON_CYAN),
        ),
    ]));
    lines.push(Line::from(""));

    if groups.is_empty() {
        lines.push(Line::from(Span::styled(
            "   Brak danych topologii — zapisz raport JSON klawiszem [E] po skanowaniu.",
            Style::default().fg(DIM_VIOLET),
        )));
    } else {
        for (group_name, members) in groups {
            lines.push(Line::from(vec![
                Span::styled(
                    format!(" ╔══ ◈ {group_name} "),
                    Style::default()
                        .fg(NEON_MAGENTA)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("[{} urządzeń]", members.len()),
                    Style::default().fg(CYBER_YELLOW),
                ),
            ]));

            for (idx, m) in members.iter().enumerate() {
                let branch = if idx + 1 == members.len() {
                    " ╚══"
                } else {
                    " ╠══"
                };
                let status_tag = if m.online_in_latest {
                    Span::styled(
                        "[ONLINE]",
                        Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled("[OFFLINE]", Style::default().fg(DIM_VIOLET))
                };

                let open_ports: Vec<String> = m
                    .ports
                    .values()
                    .filter(|p| p.is_open_in_latest)
                    .map(|p| format!("{}/{}", p.port, p.service))
                    .collect();
                let ports_summary = if open_ports.is_empty() {
                    "brak otwartych portów".to_string()
                } else {
                    open_ports.join(", ")
                };

                lines.push(Line::from(vec![
                    Span::styled(format!("{branch} "), Style::default().fg(NEON_CYAN)),
                    status_tag,
                    Span::styled(
                        format!(" {:<15} ", m.latest_ip),
                        Style::default()
                            .fg(CYBER_YELLOW)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{} ", m.display_name()),
                        Style::default().fg(TEXT_LIGHT).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("({}) ", m.mac.as_deref().unwrap_or("NO_MAC")),
                        Style::default().fg(DIM_VIOLET),
                    ),
                    Span::styled(
                        format!("──▶ {ports_summary}"),
                        Style::default().fg(NEON_CYAN),
                    ),
                ]));
            }
            lines.push(Line::from(""));
        }
    }

    let max_scroll = lines.len().saturating_sub(1);
    let scroll = app.topo_scroll.min(max_scroll);
    let visible: Vec<Line> = lines.into_iter().skip(scroll).collect();

    let title = format!(" ◈ TOPOLOGY_TREE // {} ", app.topo_group_by.label());
    let box_widget =
        Paragraph::new(visible).block(cyber_block(&title, NEON_CYAN, BorderType::Double));
    f.render_widget(box_widget, area);
}

fn draw_diff_view(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();

    if app.loaded_reports.is_empty() {
        lines.push(Line::from(Span::styled(
            " Brak raportów JSON do porównania.",
            Style::default().fg(DIM_VIOLET),
        )));
    } else {
        let prev_label = app
            .diff
            .prev_name
            .as_deref()
            .unwrap_or("(brak wcześniejszego skanu — baseline)");
        lines.push(Line::from(vec![
            Span::styled(" ◈ NAJNOWSZY SKAN : ", Style::default().fg(NEON_CYAN)),
            Span::styled(
                app.diff.latest_name.clone(),
                Style::default()
                    .fg(CYBER_YELLOW)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled(" ◈ POPRZEDNI SKAN : ", Style::default().fg(NEON_CYAN)),
            Span::styled(prev_label, Style::default().fg(TEXT_LIGHT)),
        ]));
        lines.push(Line::from(""));

        lines.push(Line::from(Span::styled(
            format!(" [+] NOWE URZĄDZENIA ({}):", app.diff.new_devices.len()),
            Style::default().fg(ACID_GREEN).add_modifier(Modifier::BOLD),
        )));
        if app.diff.new_devices.is_empty() {
            lines.push(Line::from(Span::styled(
                "     (brak zmian)",
                Style::default().fg(DIM_VIOLET),
            )));
        } else {
            for item in &app.diff.new_devices {
                lines.push(Line::from(Span::styled(
                    format!("     + {item}"),
                    Style::default().fg(ACID_GREEN),
                )));
            }
        }
        lines.push(Line::from(""));

        lines.push(Line::from(Span::styled(
            format!(
                " [-] URZĄDZENIA OFFLINE / ZNIKNĘŁY ({}):",
                app.diff.missing_devices.len()
            ),
            Style::default().fg(ERR_RED).add_modifier(Modifier::BOLD),
        )));
        if app.diff.missing_devices.is_empty() {
            lines.push(Line::from(Span::styled(
                "     (brak zmian)",
                Style::default().fg(DIM_VIOLET),
            )));
        } else {
            for item in &app.diff.missing_devices {
                lines.push(Line::from(Span::styled(
                    format!("     - {item}"),
                    Style::default().fg(ERR_RED),
                )));
            }
        }
        lines.push(Line::from(""));

        lines.push(Line::from(Span::styled(
            format!(" [+] NOWO OTWARTE PORTY ({}):", app.diff.new_ports.len()),
            Style::default()
                .fg(CYBER_YELLOW)
                .add_modifier(Modifier::BOLD),
        )));
        if app.diff.new_ports.is_empty() {
            lines.push(Line::from(Span::styled(
                "     (brak nowych otwartych portów)",
                Style::default().fg(DIM_VIOLET),
            )));
        } else {
            for item in &app.diff.new_ports {
                lines.push(Line::from(Span::styled(
                    format!("     + {item}"),
                    Style::default().fg(CYBER_YELLOW),
                )));
            }
        }
        lines.push(Line::from(""));

        lines.push(Line::from(Span::styled(
            format!(" [-] ZAMKNIĘTE PORTY ({}):", app.diff.closed_ports.len()),
            Style::default().fg(WARN_AMBER).add_modifier(Modifier::BOLD),
        )));
        if app.diff.closed_ports.is_empty() {
            lines.push(Line::from(Span::styled(
                "     (brak zamkniętych portów)",
                Style::default().fg(DIM_VIOLET),
            )));
        } else {
            for item in &app.diff.closed_ports {
                lines.push(Line::from(Span::styled(
                    format!("     - {item}"),
                    Style::default().fg(WARN_AMBER),
                )));
            }
        }
    }

    let max_scroll = lines.len().saturating_sub(1);
    let scroll = app.diff_scroll.min(max_scroll);
    let visible: Vec<Line> = lines.into_iter().skip(scroll).collect();

    let box_widget = Paragraph::new(visible).block(cyber_block(
        " ◈ DELTA_AUDIT // PORÓWNANIE SKANÓW ",
        NEON_MAGENTA,
        BorderType::Double,
    ));
    f.render_widget(box_widget, area);
}

// === FUNKCJE POMOCNICZE INVENTORY & DIFF ===

// === PARSERY CELÓW I PORTÓW ===

// === BAZA OUI (POBIERANIE + CACHE) ===

// === SKANOWANIE SIECIOWE ===

#[cfg(test)]
mod ui_tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn render(app: &App, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw_ui(f, app)).unwrap();
        let buf = term.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..h {
            for x in 0..w {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn demo_app() -> App {
        let mut app = App::new(vec![InterfaceSubnet {
            iface: "wlan0".into(),
            ip: Ipv4Addr::new(192, 168, 1, 23),
            prefix: 24,
        }]);
        app.oui_db = Arc::new(OuiDatabase::missing("test"));
        app
    }

    fn running_app() -> App {
        let mut app = demo_app();
        app.mode = AppMode::Scan;
        app.scan_state = ScanState::Running;
        app.scan_start = Some(Instant::now() - Duration::from_secs(14));
        app.discovery_total = 254;
        app.discovery_checked = 254;
        app.active_hosts = (1..=6)
            .map(|i| HostInfo {
                ip: Ipv4Addr::new(192, 168, 1, i * 10),
                hostname: (i % 2 == 0).then(|| format!("node-{i}.local")),
                mac: Some(format!("AA:BB:CC:00:00:{i:02}")),
                vendor: "Raspberry Pi Trading".into(),
                rtt: Some(Duration::from_micros(400 * i as u64)),
            })
            .collect();
        app.scanning_hosts = app.active_hosts.iter().take(4).map(|h| h.ip).collect();
        app.hosts_done = 2;
        app.total_ports_planned = 6 * 1024;
        app.total_ports_scanned = 4100;
        app.rate_history = (0..120).map(|i| 200 + (i * 37 % 300) as u64).collect();
        app.rate_peak = 499;
        for (h, p, b) in [
            (10, 22, Some("SSH-2.0-OpenSSH_9.6")),
            (10, 80, Some("nginx/1.24.0")),
            (20, 443, None),
            (30, 22, Some("SSH-2.0-dropbear")),
            (30, 53, None),
            (40, 445, None),
        ] {
            let host = Ipv4Addr::new(192, 168, 1, h);
            app.log(LogKind::Breach, format!("BREACH   {host}:{p}"));
            app.open_ports.push(OpenPortEntry {
                host,
                port: p,
                latency: Duration::from_micros(800),
                banner: b.map(String::from),
            });
        }
        app.log(LogKind::Done, "NODE_DONE 192.168.1.10 │ 2 otwartych".into());
        app
    }

    #[tokio::test]
    async fn f2_and_f3_are_distinct_views() {
        let mut app = running_app();
        let f2 = render(&app, 140, 42);
        app.mode = AppMode::Dump;
        let f3 = render(&app, 140, 42);
        assert!(f2.contains("TELEMETRY") && f2.contains("INTRUSION_LOG"));
        assert!(f3.contains("EXPOSED_PORTS") && !f3.contains("INTRUSION_LOG"));
        if std::env::var("SHOW_UI").is_ok() {
            let mut idle = demo_app();
            idle.mode = AppMode::Scan;
            println!("{}\n{f2}\n{f3}", render(&idle, 140, 42));
        }
    }
}
