// Na Windows GUI startuje bez dodatkowego okna konsoli.
#![cfg_attr(windows, windows_subsystem = "windows")]
//! NETRUNNER // SUITE — natywny front-end okienkowy (egui/eframe).
//!
//! Korzysta z tego samego silnika co TUI (`async_scanner::engine`) i zapisuje raporty
//! w tym samym formacie JSON, więc Inventory / Topology / Diff w TUI widzą skany z GUI.

use async_scanner::engine::{
    self, detect_lan_subnets, format_ports_summary, identify_service, parse_target_ips,
    resolve_ports_list, subnet_ips, HostInfo, InterfaceSubnet, PortRangeMode, ScanConfig,
    ScanEvent,
};
use async_scanner::oui::{load_or_download_oui_db, OuiDatabase, OuiDbState};
use async_scanner::report::{self, OpenPortEntry, ScanSummary};
#[path = "../gui/analysis.rs"]
mod analysis;
#[path = "../gui/threats.rs"]
mod threats;
#[path = "../gui/verify_ui.rs"]
mod verify_ui;

use async_scanner::portdb::{load_or_download_port_db, PortDb};
use async_scanner::security::{self, Severity};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontFamily, FontId, Layout, Margin, Pos2, Rect,
    RichText, Sense, Shape, Stroke, StrokeKind, TextStyle, Ui, Vec2,
};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

// === PALETA "NIGHT CITY" (spójna z TUI) ===
const BG_VOID: Color32 = Color32::from_rgb(7, 8, 16);
const BG_PANEL: Color32 = Color32::from_rgb(13, 15, 30);
const BG_RAISED: Color32 = Color32::from_rgb(20, 23, 44);
const BG_HIGHLIGHT: Color32 = Color32::from_rgb(40, 16, 56);
const NEON_CYAN: Color32 = Color32::from_rgb(0, 240, 255);
const NEON_MAGENTA: Color32 = Color32::from_rgb(255, 42, 109);
const NEON_PURPLE: Color32 = Color32::from_rgb(185, 103, 255);
const CYBER_YELLOW: Color32 = Color32::from_rgb(252, 238, 10);
const ACID_GREEN: Color32 = Color32::from_rgb(5, 255, 161);
const WARN_AMBER: Color32 = Color32::from_rgb(255, 159, 28);
const ERR_RED: Color32 = Color32::from_rgb(255, 56, 96);
const DIM_VIOLET: Color32 = Color32::from_rgb(110, 106, 150);
const GRID_DIM: Color32 = Color32::from_rgb(52, 56, 92);
const TEXT_LIGHT: Color32 = Color32::from_rgb(226, 234, 252);

const RATE_SAMPLE: Duration = Duration::from_millis(500);
const RATE_HISTORY_LEN: usize = 240;
const EVENT_LOG_LEN: usize = 600;
const PRESETS: [(usize, &str); 3] = [(800, "STEALTH"), (2000, "OVERDRIVE"), (4000, "MAX_ETH")];

fn main() -> eframe::Result {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let subnets = rt.block_on(detect_lan_subnets());

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("NETRUNNER // SUITE")
            .with_inner_size(
                // NETRUNNER_SCREENSHOT_SIZE=1440x1300 — rozmiar okna w trybie zrzutu ekranu
                std::env::var("NETRUNNER_SCREENSHOT_SIZE")
                    .ok()
                    .and_then(|v| {
                        let (w, h) = v.split_once('x')?;
                        Some([w.parse::<f32>().ok()?, h.parse::<f32>().ok()?])
                    })
                    .unwrap_or([1440.0, 900.0]),
            )
            .with_min_inner_size([1100.0, 700.0]),
        ..Default::default()
    };
    eframe::run_native(
        "netrunner-gui",
        options,
        Box::new(move |cc| Ok(Box::new(GuiApp::new(cc, rt, subnets)))),
    )
}

// === MOTYW ===

/// Kolumna o zadanym rozmiarze z układem pionowym — niezależnie od układu rodzica
/// (np. wewnątrz `ui.horizontal`).
fn column<R>(ui: &mut Ui, size: Vec2, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    ui.allocate_ui_with_layout(size, Layout::top_down(Align::Min), add)
}

/// Dokłada systemowe fonty jako zapas dla symboli (✔ ✖ ⚡ ◆), których brak we wbudowanych
/// fontach egui. Gdy plików nie ma, GUI działa dalej na samych fontach domyślnych.
fn install_fallback_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    #[cfg(windows)]
    let win_fonts = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into()) + r"\Fonts\";
    #[cfg(windows)]
    let system_fonts = [
        ("consolas", win_fonts.clone() + "consola.ttf"),
        ("segoe-symbol", win_fonts.clone() + "seguisym.ttf"),
        ("segoe-ui", win_fonts + "segoeui.ttf"),
    ];
    #[cfg(not(windows))]
    let system_fonts = [
        (
            "dejavu-mono",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ),
        (
            "dejavu-sans",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ),
        (
            "noto-mono",
            "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        ),
    ];
    for (name, path) in system_fonts {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert(name.to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
            for fam in [FontFamily::Monospace, FontFamily::Proportional] {
                fonts.families.entry(fam).or_default().push(name.to_owned());
            }
        }
    }
    ctx.set_fonts(fonts);
}

fn apply_theme(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        let mono = |size: f32| FontId::new(size, FontFamily::Monospace);
        style.text_styles = [
            (TextStyle::Heading, mono(20.0)),
            (TextStyle::Body, mono(13.5)),
            (TextStyle::Monospace, mono(13.5)),
            (TextStyle::Button, mono(13.5)),
            (TextStyle::Small, mono(11.0)),
        ]
        .into();
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.spacing.interact_size.y = 26.0;

        let v = &mut style.visuals;
        v.dark_mode = true;
        v.override_text_color = Some(TEXT_LIGHT);
        v.panel_fill = BG_VOID;
        v.window_fill = BG_PANEL;
        v.window_stroke = Stroke::new(1.0, NEON_CYAN);
        v.window_corner_radius = CornerRadius::ZERO;
        v.menu_corner_radius = CornerRadius::ZERO;
        v.extreme_bg_color = BG_VOID;
        v.faint_bg_color = BG_RAISED;
        v.text_edit_bg_color = Some(BG_VOID);
        v.hyperlink_color = NEON_CYAN;
        v.warn_fg_color = WARN_AMBER;
        v.error_fg_color = ERR_RED;
        v.selection.bg_fill = NEON_MAGENTA.gamma_multiply(0.45);
        v.selection.stroke = Stroke::new(1.0, NEON_MAGENTA);

        let w = &mut v.widgets;
        for wv in [
            &mut w.noninteractive,
            &mut w.inactive,
            &mut w.hovered,
            &mut w.active,
            &mut w.open,
        ] {
            wv.corner_radius = CornerRadius::ZERO;
        }
        w.noninteractive.bg_fill = BG_PANEL;
        w.noninteractive.weak_bg_fill = BG_PANEL;
        w.noninteractive.bg_stroke = Stroke::new(1.0, GRID_DIM);
        w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_LIGHT);
        w.inactive.bg_fill = BG_RAISED;
        w.inactive.weak_bg_fill = BG_RAISED;
        w.inactive.bg_stroke = Stroke::new(1.0, GRID_DIM);
        w.inactive.fg_stroke = Stroke::new(1.0, NEON_CYAN);
        w.hovered.bg_fill = BG_HIGHLIGHT;
        w.hovered.weak_bg_fill = BG_HIGHLIGHT;
        w.hovered.bg_stroke = Stroke::new(1.0, NEON_CYAN);
        w.hovered.fg_stroke = Stroke::new(1.5, CYBER_YELLOW);
        w.active.bg_fill = NEON_MAGENTA.gamma_multiply(0.35);
        w.active.weak_bg_fill = NEON_MAGENTA.gamma_multiply(0.35);
        w.active.bg_stroke = Stroke::new(1.5, NEON_MAGENTA);
        w.active.fg_stroke = Stroke::new(1.5, CYBER_YELLOW);
        w.open = w.hovered;
    });
}

// === STAN APLIKACJI ===

#[derive(PartialEq, Eq, Clone, Copy)]
enum ScanState {
    Idle,
    Running,
    Done,
    Aborted,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Telemetry,
    Dump,
    Inventory,
    Topology,
    Diff,
    Threats,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum TargetMode {
    Subnet,
    Custom,
}

#[derive(Clone, Copy)]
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

struct GuiApp {
    rt: tokio::runtime::Runtime,
    tx: mpsc::UnboundedSender<ScanEvent>,
    rx: mpsc::UnboundedReceiver<ScanEvent>,

    // konfiguracja
    subnets: Vec<InterfaceSubnet>,
    selected_subnet: usize,
    target_mode: TargetMode,
    custom_targets: String,
    port_mode: PortRangeMode,
    custom_ports: String,
    concurrency: usize,
    timeout_ms: u64,
    adaptive: bool,
    reports_dir: String,

    // OUI
    oui_db: Arc<OuiDatabase>,
    oui_task: Option<JoinHandle<()>>,

    // skan
    scan_state: ScanState,
    scan_worker: Option<JoinHandle<()>>,
    scan_start: Option<Instant>,
    scan_frozen: Option<Duration>,
    scan_target_label: String,
    discovery_checked: usize,
    discovery_total: usize,
    active_hosts: Vec<HostInfo>,
    scanning_hosts: BTreeSet<Ipv4Addr>,
    hosts_done: usize,
    total_planned: u64,
    total_scanned: u64,
    ports_per_host: u64,
    open_ports: Vec<OpenPortEntry>,
    rate_history: VecDeque<f32>,
    rate_peak: f32,
    rate_last: Option<(Instant, u64)>,
    log: VecDeque<LogLine>,

    // UI
    tab: Tab,
    selected_host: Option<Ipv4Addr>,
    filter_selected: bool,
    toast: Option<(String, Color32, Instant)>,
    boot: Instant,
    screenshot_path: Option<String>,
    screenshot_requested: bool,
    analysis: analysis::AnalysisState,
    threats: threats::ThreatState,
    port_db: Arc<PortDb>,
    /// Wyniki głębokiej weryfikacji: (host, port) → co naprawdę działa na porcie.
    verify_done: HashMap<(Ipv4Addr, u16), async_scanner::verify::Verification>,
    vui: verify_ui::VerifyUi,
}

impl GuiApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        rt: tokio::runtime::Runtime,
        subnets: Vec<InterfaceSubnet>,
    ) -> Self {
        install_fallback_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx);
        let tools = rt.block_on(async_scanner::verify::detect_tools());
        let (tx, rx) = mpsc::unbounded_channel();
        let custom_targets = subnets
            .first()
            .map(|s| s.ip.to_string())
            .unwrap_or_else(|| "192.168.1.1".into());
        let mut app = Self {
            rt,
            tx,
            rx,
            target_mode: if subnets.is_empty() {
                TargetMode::Custom
            } else {
                TargetMode::Subnet
            },
            subnets,
            selected_subnet: 0,
            custom_targets,
            port_mode: PortRangeMode::Fast1024,
            custom_ports: "22,80,443,8000-8080".into(),
            concurrency: 800,
            timeout_ms: 100,
            adaptive: true,
            reports_dir: "reports".into(),
            oui_db: Arc::new(OuiDatabase::loading()),
            oui_task: None,
            scan_state: ScanState::Idle,
            scan_worker: None,
            scan_start: None,
            scan_frozen: None,
            scan_target_label: String::new(),
            discovery_checked: 0,
            discovery_total: 0,
            active_hosts: Vec::new(),
            scanning_hosts: BTreeSet::new(),
            hosts_done: 0,
            total_planned: 0,
            total_scanned: 0,
            ports_per_host: 0,
            open_ports: Vec::new(),
            rate_history: VecDeque::new(),
            rate_peak: 0.0,
            rate_last: None,
            log: VecDeque::new(),
            tab: Tab::Telemetry,
            selected_host: None,
            filter_selected: false,
            toast: None,
            boot: Instant::now(),
            screenshot_path: std::env::var("NETRUNNER_SCREENSHOT").ok(),
            screenshot_requested: false,
            analysis: analysis::AnalysisState::default(),
            threats: threats::ThreatState::default(),
            port_db: Arc::new(PortDb::default()),
            verify_done: HashMap::new(),
            vui: verify_ui::VerifyUi::new(tools),
        };
        app.reload_analysis();
        app.load_oui(false);
        if app.screenshot_path.is_some() {
            app.fill_demo_data();
        }
        app
    }

    fn running(&self) -> bool {
        self.scan_state == ScanState::Running
    }

    fn elapsed(&self) -> Duration {
        self.scan_frozen
            .or_else(|| self.scan_start.map(|s| s.elapsed()))
            .unwrap_or_default()
    }

    fn notify(&mut self, msg: impl Into<String>, color: Color32) {
        self.toast = Some((msg.into(), color, Instant::now()));
    }

    fn push_log(&mut self, kind: LogKind, text: String) {
        if self.log.len() >= EVENT_LOG_LEN {
            self.log.pop_front();
        }
        self.log.push_back(LogLine {
            at: self.elapsed(),
            kind,
            text,
        });
    }

    fn load_oui(&mut self, force: bool) {
        if let Some(t) = self.oui_task.take() {
            t.abort();
        }
        self.oui_db = Arc::new(OuiDatabase::loading());
        let tx = self.tx.clone();
        self.oui_task = Some(self.rt.spawn(async move {
            let (db, ports) = tokio::join!(
                load_or_download_oui_db(force),
                load_or_download_port_db(force)
            );
            let _ = tx.send(ScanEvent::PortDbLoaded(ports));
            let _ = tx.send(ScanEvent::OuiDbLoaded(db));
        }));
    }

    fn target_label(&self) -> String {
        match self.target_mode {
            TargetMode::Subnet => self
                .subnets
                .get(self.selected_subnet)
                .map(|s| format!("{}/{} ({})", s.ip, s.prefix, s.iface))
                .unwrap_or_else(|| "BRAK PODSIECI".into()),
            TargetMode::Custom => format!("IP: {}", self.custom_targets.trim()),
        }
    }

    fn start_scan(&mut self) {
        if self.running() {
            return;
        }
        let targets = match self.target_mode {
            TargetMode::Subnet => match self.subnets.get(self.selected_subnet) {
                Some(s) => subnet_ips(s.ip, s.prefix),
                None => {
                    self.notify("ERR // brak wybranej podsieci", ERR_RED);
                    return;
                }
            },
            TargetMode::Custom => match parse_target_ips(&self.custom_targets) {
                Ok(v) => v,
                Err(e) => {
                    self.notify(format!("ERR_TARGETS // {e}"), ERR_RED);
                    return;
                }
            },
        };
        let ports = match resolve_ports_list(self.port_mode, &self.custom_ports) {
            Ok(p) => p,
            Err(e) => {
                self.notify(format!("ERR_PORTS // {e}"), ERR_RED);
                return;
            }
        };

        self.scan_state = ScanState::Running;
        self.tab = Tab::Telemetry;
        self.scan_start = Some(Instant::now());
        self.scan_frozen = None;
        self.scan_target_label = self.target_label();
        self.discovery_checked = 0;
        self.discovery_total = targets.len();
        self.active_hosts.clear();
        self.scanning_hosts.clear();
        self.hosts_done = 0;
        self.ports_per_host = ports.len() as u64;
        self.total_planned = 0;
        self.total_scanned = 0;
        self.open_ports.clear();
        self.cancel_verify_queue(false);
        self.verify_done.clear();
        self.vui.prompt = None;
        self.vui.detail = None;
        self.rate_history.clear();
        self.rate_peak = 0.0;
        self.rate_last = None;
        self.log.clear();
        self.selected_host = None;
        self.filter_selected = false;
        self.toast = None;

        let jack = format!(
            "JACK_IN // {} | {} | {} gniazd | timeout {} ms{}",
            self.scan_target_label,
            format_ports_summary(self.port_mode, &self.custom_ports),
            self.concurrency,
            self.timeout_ms,
            if self.adaptive { " (adaptive)" } else { "" }
        );
        self.push_log(LogKind::Info, jack);

        let cfg = ScanConfig {
            targets,
            ports,
            max_concurrent: self.concurrency.max(1),
            timeout: Duration::from_millis(self.timeout_ms.max(1)),
            adaptive_timeout: self.adaptive,
        };
        self.scan_worker = Some(self.rt.spawn(engine::run_scan(
            cfg,
            Arc::clone(&self.oui_db),
            self.tx.clone(),
        )));
    }

    fn abort_scan(&mut self) {
        if let Some(h) = self.scan_worker.take() {
            h.abort();
        }
        if self.running() {
            self.scan_frozen = Some(self.elapsed());
            self.scan_state = ScanState::Aborted;
            self.scanning_hosts.clear();
            self.push_log(
                LogKind::Warn,
                "ABORT // połączenie zerwane przez operatora".into(),
            );
            self.notify("ABORTED // skan przerwany", ERR_RED);
        }
    }

    fn poll_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            if !matches!(ev, ScanEvent::OuiDbLoaded(_) | ScanEvent::PortDbLoaded(_))
                && !self.running()
            {
                continue;
            }
            match ev {
                ScanEvent::OuiDbLoaded(db) => {
                    self.oui_task = None;
                    match db.state {
                        OuiDbState::Ready => self.notify(
                            format!(
                                "DB_READY // OUI {} prefiksów ({}) · PORTY {} ({})",
                                db.len(),
                                db.source,
                                self.port_db.len(),
                                self.port_db.source
                            ),
                            ACID_GREEN,
                        ),
                        _ => self.notify(format!("OUI_DB_WARN // {}", db.detail), WARN_AMBER),
                    }
                    self.oui_db = Arc::new(db);
                    async_scanner::inventory::refresh_vendors(
                        &mut self.analysis.assets,
                        &self.oui_db,
                    );
                }
                ScanEvent::PortDbLoaded(db) => {
                    self.port_db = Arc::new(db);
                }
                ScanEvent::DiscoveryProgress { checked, total } => {
                    self.discovery_checked = checked;
                    self.discovery_total = total;
                }
                ScanEvent::HostsDiscovered(hosts) => {
                    self.push_log(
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
                            .unwrap_or_else(|| "-".into());
                        self.push_log(
                            LogKind::Node,
                            format!(
                                "NODE_UP  {:<15} {:<22} {} | rtt {rtt}",
                                h.ip,
                                h.hostname.as_deref().unwrap_or(""),
                                h.vendor
                            ),
                        );
                    }
                    self.total_planned = hosts.len() as u64 * self.ports_per_host;
                    self.active_hosts = hosts;
                }
                ScanEvent::HostStarted { host } => {
                    self.scanning_hosts.insert(host);
                }
                ScanEvent::PortScanned {
                    host,
                    scanned_ports_delta,
                    open,
                } => {
                    self.total_scanned += scanned_ports_delta;
                    if let Some((port, latency, banner)) = open {
                        let ban = banner
                            .as_deref()
                            .map(|b| format!(" | {b}"))
                            .unwrap_or_default();
                        self.push_log(
                            LogKind::Breach,
                            format!(
                                "BREACH   {host}:{port} {}{ban}",
                                self.port_db.service_name(port)
                            ),
                        );
                        if let Some(f) = security::assess_port(port, banner.as_deref())
                            .into_iter()
                            .find(|f| f.severity >= Severity::Medium)
                        {
                            self.push_log(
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
                    let open = self.open_ports.iter().filter(|e| e.host == host).count();
                    self.push_log(
                        LogKind::Done,
                        format!("NODE_DONE {host} | {open} otwartych | {elapsed:.2?}"),
                    );
                }
                ScanEvent::ScanFinished => {
                    self.scan_frozen = Some(self.elapsed());
                    self.scan_state = ScanState::Done;
                    self.scan_worker = None;
                    self.scanning_hosts.clear();
                    let msg = format!(
                        "SCAN_COMPLETE // {} węzłów | {} otwartych portów | {:.2?}",
                        self.active_hosts.len(),
                        self.open_ports.len(),
                        self.elapsed()
                    );
                    self.push_log(LogKind::Done, msg.clone());
                    self.notify(msg, ACID_GREEN);
                    self.after_scan_risk_check();
                }
            }
        }
    }

    fn sample_rate(&mut self) {
        if !self.running() || self.screenshot_path.is_some() {
            return;
        }
        let now = Instant::now();
        match self.rate_last {
            None => self.rate_last = Some((now, self.total_scanned)),
            Some((t, n)) if now.duration_since(t) >= RATE_SAMPLE => {
                let rate = (self.total_scanned - n) as f32 / now.duration_since(t).as_secs_f32();
                self.rate_history.push_back(rate);
                if self.rate_history.len() > RATE_HISTORY_LEN {
                    self.rate_history.pop_front();
                }
                self.rate_peak = self.rate_peak.max(rate);
                self.rate_last = Some((now, self.total_scanned));
            }
            _ => {}
        }
    }

    fn current_rate(&self) -> f32 {
        self.rate_history.back().copied().unwrap_or(0.0)
    }

    fn eta(&self) -> Option<Duration> {
        if !self.running() || self.total_planned == 0 {
            return None;
        }
        let n = self.rate_history.len().min(10);
        if n == 0 {
            return None;
        }
        let avg = self.rate_history.iter().rev().take(n).sum::<f32>() / n as f32;
        (avg >= 1.0).then(|| {
            Duration::from_secs_f32(
                self.total_planned.saturating_sub(self.total_scanned) as f32 / avg,
            )
        })
    }

    fn progress(&self) -> (f32, String) {
        if self.total_planned == 0 {
            let r = if self.discovery_total == 0 {
                0.0
            } else {
                self.discovery_checked as f32 / self.discovery_total as f32
            };
            (
                r,
                format!(
                    "HOST_SWEEP // {}/{} adresów ({:.0}%)",
                    self.discovery_checked,
                    self.discovery_total,
                    r * 100.0
                ),
            )
        } else {
            let r = (self.total_scanned as f32 / self.total_planned as f32).clamp(0.0, 1.0);
            (
                r,
                format!(
                    "PORT_PROBE // {} / {} ({:.1}%)   NODES {} w toku · {}/{} gotowe",
                    fmt_num(self.total_scanned),
                    fmt_num(self.total_planned),
                    r * 100.0,
                    self.scanning_hosts.len(),
                    self.hosts_done,
                    self.active_hosts.len()
                ),
            )
        }
    }

    fn phase(&self) -> usize {
        match self.scan_state {
            ScanState::Done => 3,
            _ if self.total_planned > 0 || !self.active_hosts.is_empty() => 2,
            _ if self.discovery_total > 0 && self.discovery_checked >= self.discovery_total => 1,
            _ => 0,
        }
    }

    fn export(&mut self, ext: &str) {
        let summary = ScanSummary {
            target: self.scan_target_label.clone(),
            port_spec: format_ports_summary(self.port_mode, &self.custom_ports),
            oui_db: &self.oui_db,
            concurrency: self.concurrency,
            timeout_ms: self.timeout_ms,
            adaptive_timeout: self.adaptive,
            total_ports_scanned: self.total_scanned,
            elapsed: self.elapsed(),
            active_hosts: &self.active_hosts,
            open_ports: &self.open_ports,
            verifications: Some(&self.verify_done),
        };
        let content = if ext == "json" {
            report::render_json(&summary)
        } else {
            report::render_txt(&summary)
        };
        let dir = if self.reports_dir.trim().is_empty() {
            "reports".to_string()
        } else {
            self.reports_dir.trim().to_string()
        };
        match report::write_report(Path::new(&dir), "scan_report", ext, &content) {
            Ok(p) => {
                if ext == "json" {
                    self.reload_analysis();
                }
                self.notify(format!("SAVED // {}", p.display()), ACID_GREEN)
            }
            Err(e) => self.notify(format!("EXPORT_ERR // {e}"), ERR_RED),
        }
    }

    /// Dane przykładowe do zrzutu ekranu (`NETRUNNER_SCREENSHOT=plik.png`) — nic nie skanuje.
    fn fill_demo_data(&mut self) {
        self.scan_state = ScanState::Running;
        self.scan_start = Some(Instant::now() - Duration::from_secs(23));
        self.scan_target_label = "192.168.1.0/24 (wlan0)".into();
        self.discovery_total = 254;
        self.discovery_checked = 254;
        self.active_hosts = (1..=7u8)
            .map(|i| HostInfo {
                ip: Ipv4Addr::new(192, 168, 1, i * 11),
                hostname: (i % 2 == 0).then(|| format!("node-{i}.local")),
                mac: Some(format!("DC:A6:32:00:00:{i:02X}")),
                vendor: ["Raspberry Pi", "Synology", "TP-Link", "Apple"][i as usize % 4].into(),
                rtt: Some(Duration::from_micros(350 * i as u64)),
            })
            .collect();
        self.scanning_hosts = self.active_hosts.iter().skip(3).map(|h| h.ip).collect();
        self.hosts_done = 3;
        self.ports_per_host = 1024;
        self.total_planned = 7 * 1024;
        self.total_scanned = 5310;
        self.rate_history = (0..160)
            .map(|i| 380.0 + 140.0 * ((i as f32) * 0.21).sin() + ((i * 37) % 60) as f32)
            .collect();
        self.rate_peak = 590.0;
        for (h, p, b) in [
            (11u8, 22u16, Some("SSH-2.0-OpenSSH_9.6")),
            (11, 80, Some("nginx/1.24.0")),
            (22, 443, None),
            (22, 5000, Some("Synology DSM")),
            (33, 22, Some("SSH-2.0-dropbear_2022.83")),
            (33, 53, None),
            (44, 445, None),
            (44, 139, None),
            (55, 8080, Some("Jetty(9.4.z)")),
            (33, 6000, None),
            (44, 5555, None),
            (66, 23, None),
        ] {
            let host = Ipv4Addr::new(192, 168, 1, h);
            self.push_log(
                LogKind::Breach,
                format!("BREACH   {host}:{p} {}", identify_service(p)),
            );
            self.open_ports.push(OpenPortEntry {
                host,
                port: p,
                latency: Duration::from_micros(600 + p as u64),
                banner: b.map(String::from),
            });
        }
        self.push_log(
            LogKind::Done,
            "NODE_DONE 192.168.1.11 | 2 otwartych | 4.81s".into(),
        );
        self.selected_host = Some(Ipv4Addr::new(192, 168, 1, 11));
        {
            use async_scanner::verify::{TlsInfo, Verification, VerifyStatus};
            let base = |ip: u8, port: u16| Verification {
                ip: Ipv4Addr::new(192, 168, 1, ip),
                port,
                status: VerifyStatus::Identified,
                service: None,
                product: None,
                tls: None,
                x11: None,
                http_server: None,
                http_status: None,
                banner: None,
                log: vec!["[demo] dane przykładowe".into()],
                tools: vec!["native", "nmap", "openssl"],
                took: Duration::from_millis(4200),
            };
            let mut a = base(33, 6000);
            a.status = VerifyStatus::TcpWrapped;
            let mut b = base(22, 443);
            b.service = Some("ssl/http".into());
            b.product = Some("lighttpd 1.4.69".into());
            b.tls = Some(TlsInfo {
                subject: "CN = nas.local".into(),
                issuer: "CN = nas.local".into(),
                not_after: "Sep 15 13:18:20 2035 GMT".into(),
                protocol: "TLSv1.3".into(),
                self_signed: true,
            });
            for v in [a, b] {
                self.verify_done.insert((v.ip, v.port), v);
            }
            self.vui
                .pending
                .insert((Ipv4Addr::new(192, 168, 1, 44), 5555), Instant::now());
            if std::env::var("NETRUNNER_SCREENSHOT_DETAIL").is_ok() {
                self.vui.detail = Some((Ipv4Addr::new(192, 168, 1, 22), 443));
            }
            if std::env::var("NETRUNNER_SCREENSHOT_PROMPT").is_ok() {
                self.verify_done.clear();
                self.vui.pending.clear();
                self.vui.mode = verify_ui::VerifyMode::Ask;
                if std::env::var("NETRUNNER_SCREENSHOT_SCOPE").as_deref() == Ok("all") {
                    self.vui.scope = verify_ui::VerifyScope::All;
                }
                self.after_scan_risk_check();
            }
        }
        self.tab = match std::env::var("NETRUNNER_SCREENSHOT_TAB").as_deref() {
            Ok("dump") => Tab::Dump,
            Ok("inventory") => Tab::Inventory,
            Ok("topology") => Tab::Topology,
            Ok("diff") => Tab::Diff,
            Ok("threats") => Tab::Threats,
            _ => Tab::Telemetry,
        };
        if let Some(a) = self.analysis.assets.first() {
            self.analysis.inv_selected = Some(a.key.clone());
        }
    }
}

impl Drop for GuiApp {
    fn drop(&mut self) {
        if let Some(h) = self.scan_worker.take() {
            h.abort();
        }
    }
}

// === POMOCNICZE ===

fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

fn fmt_clock(d: Duration) -> String {
    let t = d.as_secs();
    let (h, m, s) = (t / 3600, (t / 60) % 60, t % 60);
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}.{}", d.subsec_millis() / 100)
    }
}

fn glitch(text: &str, t: f64) -> String {
    // krótki "zakłócony" kadr co ~4 s
    if (t % 4.2) > 0.09 {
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
            o => o,
        })
        .collect()
}

/// Narożniki-wsporniki w stylu HUD wokół prostokąta.
fn paint_brackets(p: &egui::Painter, r: Rect, color: Color32, len: f32) {
    let s = Stroke::new(2.0, color);
    for (c, dx, dy) in [
        (r.left_top(), 1.0, 1.0),
        (r.right_top(), -1.0, 1.0),
        (r.left_bottom(), 1.0, -1.0),
        (r.right_bottom(), -1.0, -1.0),
    ] {
        p.line_segment([c, c + Vec2::new(dx * len, 0.0)], s);
        p.line_segment([c, c + Vec2::new(0.0, dy * len)], s);
    }
}

/// Panel z neonową ramką, chipem-tytułem i narożnikami HUD.
fn neon_panel<R>(ui: &mut Ui, title: &str, accent: Color32, add: impl FnOnce(&mut Ui) -> R) -> R {
    let resp = egui::Frame::new()
        .fill(BG_PANEL)
        .stroke(Stroke::new(1.0, accent.gamma_multiply(0.35)))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(" {title} "))
                        .color(BG_VOID)
                        .background_color(accent)
                        .strong(),
                );
                let (r, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 14.0), Sense::hover());
                // ukośne "ząbki" dekoracyjne
                let p = ui.painter();
                let mut x = r.left() + 6.0;
                while x < r.right() - 4.0 {
                    p.line_segment(
                        [
                            Pos2::new(x, r.bottom() - 2.0),
                            Pos2::new(x + 5.0, r.top() + 2.0),
                        ],
                        Stroke::new(1.0, accent.gamma_multiply(0.18)),
                    );
                    x += 7.0;
                }
            });
            ui.add_space(6.0);
            add(ui)
        });
    paint_brackets(ui.painter(), resp.response.rect, accent, 12.0);
    resp.inner
}

fn chip(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    ui.label(
        RichText::new(format!(" {text} "))
            .color(fg)
            .background_color(bg)
            .strong(),
    );
}

/// Duży przycisk ze ściętym narożnikiem (kształt "cyberdeck").
fn deck_button(ui: &mut Ui, text: &str, fill: Color32, fg: Color32, enabled: bool) -> bool {
    let size = Vec2::new(ui.available_width(), 40.0);
    let (rect, resp) = ui.allocate_exact_size(
        size,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let hovered = enabled && resp.hovered();
    let fill = if !enabled {
        GRID_DIM
    } else if hovered {
        fill
    } else {
        fill.gamma_multiply(0.85)
    };
    let cut = 14.0;
    let pts = vec![
        rect.left_top(),
        Pos2::new(rect.right() - cut, rect.top()),
        Pos2::new(rect.right(), rect.top() + cut),
        rect.right_bottom(),
        Pos2::new(rect.left() + cut, rect.bottom()),
        Pos2::new(rect.left(), rect.bottom() - cut),
    ];
    let p = ui.painter();
    if hovered {
        // poświata
        p.add(Shape::convex_polygon(
            pts.iter()
                .map(|q| *q + (*q - rect.center()) * 0.04)
                .collect(),
            fill.gamma_multiply(0.25),
            Stroke::NONE,
        ));
    }
    p.add(Shape::convex_polygon(pts, fill, Stroke::NONE));
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        FontId::new(17.0, FontFamily::Monospace),
        if enabled { fg } else { DIM_VIOLET },
    );
    let clicked = enabled && resp.clicked();
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    clicked
}

fn small_button(ui: &mut Ui, text: &str, color: Color32, enabled: bool) -> bool {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).color(color).strong())
            .stroke(Stroke::new(1.0, color.gamma_multiply(0.7)))
            .fill(BG_RAISED),
    )
    .clicked()
}

fn kv_row(ui: &mut Ui, k: &str, v: String, c: Color32) {
    ui.label(RichText::new(k).color(DIM_VIOLET));
    ui.label(RichText::new(v).color(c).strong());
    ui.end_row();
}

/// Siatka i linie skanowania w tle (subtelne, nie konkurują z danymi).
fn paint_backdrop(p: &egui::Painter, r: Rect, t: f64) {
    p.rect_filled(r, 0.0, BG_VOID);
    let grid = Color32::from_rgba_unmultiplied(0, 240, 255, 7);
    let mut x = r.left();
    while x < r.right() {
        p.line_segment(
            [Pos2::new(x, r.top()), Pos2::new(x, r.bottom())],
            Stroke::new(1.0, grid),
        );
        x += 32.0;
    }
    let mut y = r.top();
    while y < r.bottom() {
        p.line_segment(
            [Pos2::new(r.left(), y), Pos2::new(r.right(), y)],
            Stroke::new(1.0, grid),
        );
        y += 32.0;
    }
    // wolno przesuwająca się linia skanowania
    let sweep = r.top() + ((t * 60.0) % r.height() as f64) as f32;
    for i in 0..18 {
        let a = (18 - i) as u8;
        p.line_segment(
            [
                Pos2::new(r.left(), sweep - i as f32 * 2.0),
                Pos2::new(r.right(), sweep - i as f32 * 2.0),
            ],
            Stroke::new(2.0, Color32::from_rgba_unmultiplied(255, 42, 109, a / 2)),
        );
    }
}

// === RENDER ===

impl eframe::App for GuiApp {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_events();
        self.poll_verifications();
        self.sample_rate();
        let t = self.boot.elapsed().as_secs_f64();

        self.draw_header(ui, t);
        self.draw_statusbar(ui);
        if matches!(self.tab, Tab::Telemetry | Tab::Dump) {
            self.draw_config_panel(ui);
        }
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_VOID)
                    .inner_margin(Margin::same(14)),
            )
            .show(ui, |ui| {
                paint_backdrop(ui.painter(), ui.max_rect().expand(14.0), t);
                self.draw_tabs(ui);
                ui.add_space(8.0);
                match self.tab {
                    Tab::Telemetry => self.draw_telemetry(ui, t),
                    Tab::Dump => self.draw_dump(ui),
                    Tab::Inventory => self.draw_inventory(ui),
                    Tab::Topology => self.draw_topology(ui, t),
                    Tab::Diff => self.draw_diff(ui),
                    Tab::Threats => self.draw_threats(ui),
                }
            });

        self.draw_verify_windows(&ctx);

        if let Some(path) = self.screenshot_path.clone() {
            if !self.screenshot_requested && self.boot.elapsed() > Duration::from_millis(3500) {
                self.screenshot_requested = true;
                let ctx2 = ctx.clone();
                ctx.request_screenshot(move |img| {
                    let [w, h] = img.resolution();
                    let rgba: Vec<u8> = img.pixels().iter().flat_map(|c| c.to_array()).collect();
                    let _ = std::fs::write(&path, encode_png(w as u32, h as u32, &rgba));
                    ctx2.send_viewport_cmd(egui::ViewportCommand::Close);
                });
            }
        }

        // Cały interfejs jest animowany (linia skanowania tła, radar topologii, glitch, kursor).
        // request_repaint_after liczy czas dopiero po swapie (vsync), co daje nierówne klatki,
        // więc odświeżamy ciągle w tempie vsync.
        ctx.request_repaint();
    }
}

impl GuiApp {
    fn draw_header(&mut self, ui: &mut Ui, t: f64) {
        egui::Panel::top("header")
            .exact_size(62.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_PANEL)
                    .inner_margin(Margin::symmetric(18, 10)),
            )
            .show(ui, |ui| {
                let full = ui.max_rect();
                let p = ui.painter();
                // neonowa linia dolna + ukośny akcent
                p.line_segment(
                    [
                        Pos2::new(full.left() - 18.0, full.bottom() + 9.0),
                        Pos2::new(full.right() + 18.0, full.bottom() + 9.0),
                    ],
                    Stroke::new(2.0, NEON_CYAN),
                );
                p.add(Shape::convex_polygon(
                    vec![
                        Pos2::new(full.left() - 18.0, full.top() - 10.0),
                        Pos2::new(full.left() - 6.0, full.top() - 10.0),
                        Pos2::new(full.left() - 18.0, full.bottom() + 8.0),
                    ],
                    NEON_MAGENTA,
                    Stroke::NONE,
                ));

                ui.horizontal_centered(|ui| {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(glitch("NETRUNNER", t))
                            .font(FontId::new(28.0, FontFamily::Monospace))
                            .color(CYBER_YELLOW)
                            .strong()
                            .extra_letter_spacing(3.0),
                    );
                    ui.label(RichText::new("//").size(22.0).color(GRID_DIM));
                    ui.vertical(|ui| {
                        ui.add_space(4.0);
                        ui.label(RichText::new("SUITE v3.1").color(NEON_CYAN).strong());
                        ui.label(
                            RichText::new("ASYNC LAN RECON · INVENTORY · TOPOLOGY")
                                .small()
                                .color(DIM_VIOLET),
                        );
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let pulse = (0.65 + 0.35 * (t * 4.0).sin()) as f32;
                        match self.scan_state {
                            ScanState::Running => chip(
                                ui,
                                "● BREACHING",
                                BG_VOID,
                                NEON_MAGENTA.gamma_multiply(pulse.max(0.6)),
                            ),
                            ScanState::Done => chip(ui, "✔ COMPLETE", BG_VOID, ACID_GREEN),
                            ScanState::Aborted => chip(ui, "✖ ABORTED", BG_VOID, ERR_RED),
                            ScanState::Idle => chip(ui, "◆ STANDBY", TEXT_LIGHT, GRID_DIM),
                        }
                        let (txt, c) = match self.oui_db.state {
                            OuiDbState::Ready => {
                                (format!("OUI {}k", self.oui_db.len() / 1000), ACID_GREEN)
                            }
                            OuiDbState::Loading => ("OUI SYNC".into(), WARN_AMBER),
                            OuiDbState::Missing => ("OUI NONE".into(), ERR_RED),
                        };
                        chip(ui, &txt, c, BG_RAISED);
                        let [_, _, _, high, crit] = self.threat_counts();
                        ui.add_space(4.0);
                        if crit + high > 0 {
                            chip(
                                ui,
                                &format!("⚠ {} ZAGROŻEŃ", crit + high),
                                BG_VOID,
                                if crit > 0 { ERR_RED } else { NEON_MAGENTA },
                            );
                        }
                        if self.running() || self.scan_state == ScanState::Done {
                            chip(
                                ui,
                                &format!("T+ {}", fmt_clock(self.elapsed())),
                                NEON_CYAN,
                                BG_RAISED,
                            );
                        }
                    });
                });
            });
    }

    fn draw_statusbar(&mut self, ui: &mut Ui) {
        egui::Panel::bottom("status")
            .exact_size(30.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_PANEL)
                    .inner_margin(Margin::symmetric(14, 6))
                    .stroke(Stroke::new(1.0, GRID_DIM)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    match &self.toast {
                        Some((msg, c, at)) if at.elapsed() < Duration::from_secs(12) => {
                            ui.label(RichText::new("▶").color(*c));
                            ui.label(RichText::new(msg).color(*c).strong());
                        }
                        _ => {
                            ui.label(RichText::new("▶").color(NEON_CYAN));
                            ui.label(
                                RichText::new(match self.scan_state {
                                    ScanState::Running => "link aktywny — sondowanie w toku",
                                    ScanState::Done => {
                                        "dane gotowe do eksfiltracji: EXPORT JSON / TXT"
                                    }
                                    ScanState::Aborted => "połączenie zerwane",
                                    ScanState::Idle => "deck online — skonfiguruj cel i JACK IN",
                                })
                                .color(DIM_VIOLET),
                            );
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "OUI {} ({})  ·  PORTY {} ({})  ·  raporty → {}/",
                                self.oui_db.len(),
                                self.oui_db.source,
                                self.port_db.len(),
                                self.port_db.source,
                                self.reports_dir.trim()
                            ))
                            .small()
                            .color(GRID_DIM),
                        );
                    });
                });
            });
    }

    fn draw_config_panel(&mut self, ui: &mut Ui) {
        egui::Panel::left("config")
            .exact_size(360.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_VOID)
                    .inner_margin(Margin::same(14))
                    .stroke(Stroke::new(1.0, GRID_DIM)),
            )
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false; 2])
                    .show(ui, |ui| {
                        let locked = self.running();
                        ui.add_enabled_ui(!locked, |ui| {
                            neon_panel(ui, "TARGET", NEON_CYAN, |ui| {
                                ui.horizontal(|ui| {
                                    ui.selectable_value(
                                        &mut self.target_mode,
                                        TargetMode::Subnet,
                                        "LAN_SUBNET",
                                    );
                                    ui.selectable_value(
                                        &mut self.target_mode,
                                        TargetMode::Custom,
                                        "TARGET_IPS",
                                    );
                                });
                                match self.target_mode {
                                    TargetMode::Subnet => {
                                        let label = self
                                            .subnets
                                            .get(self.selected_subnet)
                                            .map(|s| {
                                                format!("{}/{}  [{}]", s.ip, s.prefix, s.iface)
                                            })
                                            .unwrap_or_else(|| "brak podsieci".into());
                                        egui::ComboBox::from_id_salt("subnet")
                                            .width(ui.available_width())
                                            .selected_text(label)
                                            .show_ui(ui, |ui| {
                                                for (i, s) in self.subnets.iter().enumerate() {
                                                    ui.selectable_value(
                                                        &mut self.selected_subnet,
                                                        i,
                                                        format!(
                                                            "{}/{}  [{}]",
                                                            s.ip, s.prefix, s.iface
                                                        ),
                                                    );
                                                }
                                            });
                                    }
                                    TargetMode::Custom => {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.custom_targets)
                                                .hint_text("192.168.1.1, 192.168.1.50")
                                                .desired_width(f32::INFINITY),
                                        );
                                    }
                                }
                            });
                            ui.add_space(8.0);

                            neon_panel(ui, "PORT_SPECTRUM", NEON_PURPLE, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.selectable_value(
                                        &mut self.port_mode,
                                        PortRangeMode::Fast1024,
                                        "FAST 1-1024",
                                    );
                                    ui.selectable_value(
                                        &mut self.port_mode,
                                        PortRangeMode::Full65535,
                                        "FULL 65535",
                                    );
                                    ui.selectable_value(
                                        &mut self.port_mode,
                                        PortRangeMode::Custom,
                                        "CUSTOM",
                                    );
                                });
                                if self.port_mode == PortRangeMode::Custom {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.custom_ports)
                                            .hint_text("22,80,443,8000-8080")
                                            .desired_width(f32::INFINITY),
                                    );
                                }
                                let summary =
                                    format_ports_summary(self.port_mode, &self.custom_ports);
                                let c = if summary.contains("błąd") {
                                    ERR_RED
                                } else {
                                    DIM_VIOLET
                                };
                                ui.label(RichText::new(summary).small().color(c));
                            });
                            ui.add_space(8.0);

                            neon_panel(ui, "THREAD_SWARM", NEON_MAGENTA, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    for (n, name) in PRESETS {
                                        if ui
                                            .selectable_label(
                                                self.concurrency == n,
                                                format!("{n} {name}"),
                                            )
                                            .clicked()
                                        {
                                            self.concurrency = n;
                                        }
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("MAX_CONCURRENT").color(DIM_VIOLET));
                                    ui.add(
                                        egui::DragValue::new(&mut self.concurrency)
                                            .range(1..=20000)
                                            .speed(10)
                                            .suffix(" sockets"),
                                    );
                                });
                                if self.concurrency > 1000 {
                                    ui.label(
                                        RichText::new("⚠ wymaga ulimit -n 65535")
                                            .small()
                                            .color(WARN_AMBER),
                                    );
                                }
                            });
                            ui.add_space(8.0);

                            neon_panel(ui, "PACKET_TTL", CYBER_YELLOW, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("TIMEOUT").color(DIM_VIOLET));
                                    ui.add(
                                        egui::DragValue::new(&mut self.timeout_ms)
                                            .range(5..=10000)
                                            .speed(5)
                                            .suffix(" ms"),
                                    );
                                });
                                ui.checkbox(&mut self.adaptive, "ADAPTIVE_TTL (wg RTT hosta)");
                                ui.label(
                                    RichText::new(if self.adaptive {
                                        format!(
                                            "max({} ms, {}×RTT), nie więcej niż TIMEOUT",
                                            engine::ADAPTIVE_MIN_TIMEOUT.as_millis(),
                                            engine::ADAPTIVE_RTT_MULTIPLIER
                                        )
                                    } else {
                                        "stały TIMEOUT dla wszystkich hostów".into()
                                    })
                                    .small()
                                    .color(DIM_VIOLET),
                                );
                            });
                            ui.add_space(8.0);

                            neon_panel(ui, "REPORTS_DIR", ACID_GREEN, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.reports_dir)
                                        .desired_width(f32::INFINITY),
                                );
                            });
                        });

                        ui.add_space(8.0);
                        self.draw_verify_settings(ui);

                        ui.add_space(16.0);
                        if self.running() {
                            if deck_button(ui, "✖  ABORT RUN", ERR_RED, BG_VOID, true) {
                                self.abort_scan();
                            }
                        } else if deck_button(ui, "▶  JACK IN", CYBER_YELLOW, BG_VOID, true) {
                            self.start_scan();
                        }
                        ui.add_space(10.0);
                        let has_data = !self.active_hosts.is_empty() || !self.open_ports.is_empty();
                        ui.horizontal(|ui| {
                            if small_button(ui, "EXPORT JSON", ACID_GREEN, has_data) {
                                self.export("json");
                            }
                            if small_button(ui, "EXPORT TXT", NEON_CYAN, has_data) {
                                self.export("txt");
                            }
                            if small_button(ui, "SYNC OUI", WARN_AMBER, self.oui_task.is_none()) {
                                self.load_oui(true);
                            }
                        });
                    });
            });
    }

    fn draw_tabs(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            for (tab, label) in [
                (Tab::Telemetry, "01 TELEMETRY".to_string()),
                (Tab::Dump, format!("02 DUMP · {}", self.open_ports.len())),
                (
                    Tab::Inventory,
                    format!("03 INVENTORY · {}", self.analysis.assets.len()),
                ),
                (Tab::Topology, "04 TOPOLOGY".to_string()),
                (
                    Tab::Diff,
                    format!("05 DIFF · {}", self.analysis.reports.len()),
                ),
                (Tab::Threats, {
                    let [_, _, med, high, crit] = self.threat_counts();
                    format!("06 THREATS · {}", crit + high + med)
                }),
            ] {
                let active = self.tab == tab;
                let text = RichText::new(format!(" {label} "))
                    .strong()
                    .color(if active { BG_VOID } else { NEON_CYAN });
                let btn = egui::Button::new(text)
                    .fill(if active { NEON_CYAN } else { BG_PANEL })
                    .stroke(Stroke::new(1.0, if active { NEON_CYAN } else { GRID_DIM }));
                if ui.add(btn).clicked() {
                    self.tab = tab;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !self.scan_target_label.is_empty() && ui.available_width() > 300.0 {
                    ui.label(
                        RichText::new(format!("» {}", self.scan_target_label)).color(DIM_VIOLET),
                    );
                }
            });
        });
    }

    fn draw_telemetry(&mut self, ui: &mut Ui, t: f64) {
        if self.scan_state == ScanState::Idle {
            self.draw_splash(ui, t);
            return;
        }
        self.draw_phases(ui, t);
        ui.add_space(8.0);
        self.draw_progress(ui, t);
        ui.add_space(10.0);

        let avail = ui.available_size();
        let top_h = (avail.y * 0.42).clamp(200.0, 320.0);
        ui.horizontal_top(|ui| {
            column(ui, Vec2::new(380.0, top_h), |ui| {
                ui.set_min_height(top_h);
                neon_panel(ui, "TELEMETRY", NEON_CYAN, |ui| {
                    ui.set_min_height(top_h - 52.0);
                    self.draw_stats(ui);
                });
            });
            column(ui, Vec2::new(ui.available_width() - 10.0, top_h), |ui| {
                neon_panel(ui, "THROUGHPUT // ports/s", NEON_PURPLE, |ui| {
                    let h = top_h - 52.0;
                    self.draw_chart(ui, h, t);
                });
            });
        });
        ui.add_space(10.0);
        let rest = ui.available_height();
        ui.horizontal_top(|ui| {
            let w = ui.available_width();
            column(ui, Vec2::new(w - 400.0, rest), |ui| {
                neon_panel(ui, "INTRUSION_LOG", NEON_MAGENTA, |ui| {
                    self.draw_log(ui, rest - 52.0);
                });
            });
            column(ui, Vec2::new(ui.available_width() - 10.0, rest), |ui| {
                neon_panel(ui, "SERVICE_MATRIX", NEON_PURPLE, |ui| {
                    ui.set_min_height(rest - 52.0);
                    self.draw_services(ui);
                });
            });
        });
    }

    fn draw_splash(&mut self, ui: &mut Ui, t: f64) {
        let r = ui.available_rect_before_wrap();
        let p = ui.painter();
        let c = r.center() - Vec2::new(0.0, 60.0);
        let logo = [
            r" _   _ _____ _____ ____  _   _ _   _ _   _ _____ ____  ",
            r"| \ | | ____|_   _|  _ \| | | | \ | | \ | | ____|  _ \ ",
            r"|  \| |  _|   | | | |_) | | | |  \| |  \| |  _| | |_) |",
            r"| |\  | |___  | | |  _ <| |_| | |\  | |\  | |___|  _ < ",
            r"|_| \_|_____| |_| |_| \_\\___/|_| \_|_| \_|_____|_| \_\",
        ];
        let colors = [
            NEON_CYAN,
            NEON_CYAN,
            NEON_PURPLE,
            NEON_MAGENTA,
            NEON_MAGENTA,
        ];
        let font = FontId::new(17.0, FontFamily::Monospace);
        for (i, line) in logo.iter().enumerate() {
            let pos = c + Vec2::new(0.0, (i as f32 - 2.0) * 21.0);
            // chromatyczna aberracja
            p.text(
                pos + Vec2::new(-2.0, 0.0),
                Align2::CENTER_CENTER,
                line,
                font.clone(),
                NEON_MAGENTA.gamma_multiply(0.25),
            );
            p.text(
                pos + Vec2::new(2.0, 0.0),
                Align2::CENTER_CENTER,
                line,
                font.clone(),
                NEON_CYAN.gamma_multiply(0.25),
            );
            p.text(pos, Align2::CENTER_CENTER, line, font.clone(), colors[i]);
        }
        let cursor = if (t * 2.0) as i64 % 2 == 0 {
            "█"
        } else {
            " "
        };
        p.text(
            c + Vec2::new(0.0, 80.0),
            Align2::CENTER_CENTER,
            format!("> deck online. brak aktywnego połączenia{cursor}"),
            FontId::new(15.0, FontFamily::Monospace),
            ACID_GREEN,
        );
        p.text(
            c + Vec2::new(0.0, 112.0),
            Align2::CENTER_CENTER,
            format!(
                "cel: {}   ·   porty: {}   ·   gniazda: {}",
                self.target_label(),
                format_ports_summary(self.port_mode, &self.custom_ports),
                self.concurrency
            ),
            FontId::new(13.0, FontFamily::Monospace),
            DIM_VIOLET,
        );
        p.text(
            c + Vec2::new(0.0, 140.0),
            Align2::CENTER_CENTER,
            "[ JACK IN ] w panelu po lewej uruchamia skan",
            FontId::new(13.0, FontFamily::Monospace),
            CYBER_YELLOW.gamma_multiply(0.8),
        );
        paint_brackets(p, r.shrink(20.0), GRID_DIM, 26.0);
        ui.allocate_rect(r, Sense::hover());
    }

    fn draw_phases(&self, ui: &mut Ui, t: f64) {
        let phase = self.phase();
        let names = ["SWEEP", "FINGERPRINT", "PROBE", "EXFIL"];
        ui.horizontal(|ui| {
            for (i, name) in names.iter().enumerate() {
                if i > 0 {
                    ui.label(RichText::new("━━▶").color(if i <= phase {
                        NEON_CYAN
                    } else {
                        GRID_DIM
                    }));
                }
                let label = format!("{:02} {name}", i + 1);
                if self.scan_state == ScanState::Aborted && i == phase {
                    chip(ui, &format!("✖ {label}"), BG_VOID, ERR_RED);
                } else if i < phase || self.scan_state == ScanState::Done {
                    chip(ui, &format!("✔ {label}"), BG_VOID, ACID_GREEN);
                } else if i == phase {
                    let pulse = (0.7 + 0.3 * (t * 5.0).sin()) as f32;
                    chip(
                        ui,
                        &format!("● {label}"),
                        BG_VOID,
                        CYBER_YELLOW.gamma_multiply(pulse),
                    );
                } else {
                    chip(ui, &label, DIM_VIOLET, BG_RAISED);
                }
            }
        });
    }

    fn draw_progress(&self, ui: &mut Ui, t: f64) {
        let (ratio, label) = self.progress();
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::hover());
        let p = ui.painter();
        let color = match self.scan_state {
            ScanState::Done => ACID_GREEN,
            ScanState::Aborted => ERR_RED,
            _ => NEON_MAGENTA,
        };
        p.rect_filled(rect, 0.0, BG_PANEL);
        let fill = Rect::from_min_size(rect.min, Vec2::new(rect.width() * ratio, rect.height()));
        // poświata + wypełnienie
        p.rect_filled(fill.expand(3.0), 0.0, color.gamma_multiply(0.12));
        p.rect_filled(fill, 0.0, color.gamma_multiply(0.85));
        // animowane ukośne pasy w wypełnieniu
        if self.running() {
            let off = ((t * 40.0) % 16.0) as f32;
            let mut x = fill.left() - 16.0 + off;
            let painter = p.with_clip_rect(fill);
            while x < fill.right() {
                painter.line_segment(
                    [Pos2::new(x, fill.bottom()), Pos2::new(x + 12.0, fill.top())],
                    Stroke::new(4.0, Color32::from_rgba_unmultiplied(255, 255, 255, 22)),
                );
                x += 16.0;
            }
        }
        // podziałka co 10%
        for i in 1..10 {
            let x = rect.left() + rect.width() * i as f32 / 10.0;
            p.line_segment(
                [
                    Pos2::new(x, rect.bottom() - 5.0),
                    Pos2::new(x, rect.bottom()),
                ],
                Stroke::new(1.0, GRID_DIM),
            );
        }
        p.rect_stroke(rect, 0.0, Stroke::new(1.0, NEON_CYAN), StrokeKind::Inside);
        paint_brackets(p, rect.expand(3.0), NEON_CYAN, 8.0);
        let font = FontId::new(14.0, FontFamily::Monospace);
        p.text(
            rect.center() + Vec2::new(1.0, 1.0),
            Align2::CENTER_CENTER,
            &label,
            font.clone(),
            BG_VOID,
        );
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            &label,
            font,
            TEXT_LIGHT,
        );
    }

    fn draw_stats(&self, ui: &mut Ui) {
        let elapsed = self.elapsed();
        let avg = if elapsed.as_secs_f64() > 0.0 {
            self.total_scanned as f64 / elapsed.as_secs_f64()
        } else {
            0.0
        };
        let eta = match (self.scan_state, self.eta()) {
            (ScanState::Done, _) => "-".into(),
            (_, Some(d)) => fmt_clock(d),
            _ => "kalibracja…".into(),
        };
        egui::Grid::new("stats")
            .num_columns(2)
            .spacing([18.0, 7.0])
            .show(ui, |ui| {
                kv_row(ui, "ELAPSED", fmt_clock(elapsed), NEON_CYAN);
                kv_row(ui, "ETA", eta, CYBER_YELLOW);
                kv_row(
                    ui,
                    "RATE",
                    format!("{} p/s", fmt_num(self.current_rate() as u64)),
                    ACID_GREEN,
                );
                kv_row(
                    ui,
                    "AVG / PEAK",
                    format!(
                        "{} / {} p/s",
                        fmt_num(avg as u64),
                        fmt_num(self.rate_peak as u64)
                    ),
                    TEXT_LIGHT,
                );
                kv_row(
                    ui,
                    "PROBED",
                    format!(
                        "{} / {}",
                        fmt_num(self.total_scanned),
                        fmt_num(self.total_planned)
                    ),
                    TEXT_LIGHT,
                );
                kv_row(
                    ui,
                    "NODES",
                    format!(
                        "{} live · {} w toku",
                        self.active_hosts.len(),
                        self.scanning_hosts.len()
                    ),
                    NEON_PURPLE,
                );
                kv_row(
                    ui,
                    "BREACHES",
                    format!("{} otwartych portów", self.open_ports.len()),
                    if self.open_ports.is_empty() {
                        DIM_VIOLET
                    } else {
                        NEON_MAGENTA
                    },
                );
                kv_row(
                    ui,
                    "SOCKETS",
                    format!(
                        "{} · {} ms{}",
                        self.concurrency,
                        self.timeout_ms,
                        if self.adaptive { " ADAPTIVE" } else { "" }
                    ),
                    TEXT_LIGHT,
                );
                let [_, low, med, high, crit] = self.threat_counts();
                let (txt, c) = if crit + high + med + low == 0 {
                    ("brak ostrzeżeń".to_string(), ACID_GREEN)
                } else {
                    (
                        format!("{crit} KRYT · {high} WYS · {med} ŚR · {low} NISK"),
                        if crit > 0 {
                            ERR_RED
                        } else if high > 0 {
                            NEON_MAGENTA
                        } else {
                            WARN_AMBER
                        },
                    )
                };
                kv_row(ui, "THREATS", txt, c);
            });
    }

    fn draw_chart(&self, ui: &mut Ui, h: f32, t: f64) {
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), h.max(80.0)), Sense::hover());
        let p = ui.painter_at(rect);
        p.rect_filled(rect, 0.0, BG_VOID);
        for i in 1..4 {
            let y = rect.top() + rect.height() * i as f32 / 4.0;
            p.line_segment(
                [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
                Stroke::new(1.0, GRID_DIM.gamma_multiply(0.5)),
            );
        }
        let data: Vec<f32> = self.rate_history.iter().copied().collect();
        if data.len() < 2 {
            p.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "zbieranie próbek…",
                FontId::new(13.0, FontFamily::Monospace),
                DIM_VIOLET,
            );
            return;
        }
        let max = data.iter().cloned().fold(1.0f32, f32::max) * 1.15;
        let n = data.len();
        let step = rect.width() / (RATE_HISTORY_LEN.max(n) - 1) as f32;
        let x0 = rect.right() - step * (n - 1) as f32;
        let pts: Vec<Pos2> = data
            .iter()
            .enumerate()
            .map(|(i, v)| {
                Pos2::new(
                    x0 + step * i as f32,
                    rect.bottom() - (v / max) * rect.height(),
                )
            })
            .collect();
        // wypełnienie pod krzywą (pionowe paski z przezroczystością)
        for q in &pts {
            p.line_segment(
                [*q, Pos2::new(q.x, rect.bottom())],
                Stroke::new(step.max(1.0), NEON_CYAN.gamma_multiply(0.10)),
            );
        }
        // poświata + linia
        p.add(Shape::line(
            pts.clone(),
            Stroke::new(6.0, NEON_CYAN.gamma_multiply(0.15)),
        ));
        p.add(Shape::line(pts.clone(), Stroke::new(2.0, NEON_CYAN)));
        if let Some(last) = pts.last() {
            let r = 3.0 + 1.5 * (t * 6.0).sin().abs() as f32;
            p.circle_filled(*last, r + 3.0, NEON_MAGENTA.gamma_multiply(0.3));
            p.circle_filled(*last, r, NEON_MAGENTA);
        }
        let font = FontId::new(11.0, FontFamily::Monospace);
        p.text(
            rect.left_top() + Vec2::new(6.0, 4.0),
            Align2::LEFT_TOP,
            format!("{} p/s", fmt_num(max as u64)),
            font.clone(),
            DIM_VIOLET,
        );
        p.text(
            rect.right_top() + Vec2::new(-6.0, 4.0),
            Align2::RIGHT_TOP,
            format!(
                "NOW {}   ▲ {}",
                fmt_num(self.current_rate() as u64),
                fmt_num(self.rate_peak as u64)
            ),
            FontId::new(13.0, FontFamily::Monospace),
            ACID_GREEN,
        );
    }

    fn draw_log(&self, ui: &mut Ui, h: f32) {
        egui::ScrollArea::vertical()
            .max_height(h.max(60.0))
            .min_scrolled_height(h.max(60.0))
            .auto_shrink([false; 2])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for l in &self.log {
                    let (glyph, gc, tc) = match l.kind {
                        LogKind::Info => ("◆", NEON_CYAN, TEXT_LIGHT),
                        LogKind::Node => ("●", NEON_PURPLE, TEXT_LIGHT),
                        LogKind::Breach => ("⚡", NEON_MAGENTA, CYBER_YELLOW),
                        LogKind::Done => ("✔", ACID_GREEN, ACID_GREEN),
                        LogKind::Warn => ("✖", ERR_RED, ERR_RED),
                    };
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(RichText::new(fmt_clock(l.at)).color(GRID_DIM));
                        ui.label(RichText::new(glyph).color(gc));
                        ui.label(RichText::new(&l.text).color(tc));
                    });
                }
            });
    }

    fn draw_services(&self, ui: &mut Ui) {
        let mut counts: HashMap<&'static str, usize> = HashMap::new();
        for e in &self.open_ports {
            let s = identify_service(e.port);
            *counts
                .entry(if s == "—" { "unknown" } else { s })
                .or_default() += 1;
        }
        let mut v: Vec<_> = counts.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        if v.is_empty() {
            ui.label(RichText::new("brak otwartych portów… jeszcze").color(DIM_VIOLET));
            return;
        }
        let max = v[0].1.max(1) as f32;
        for (svc, n) in v.iter().take(14) {
            ui.horizontal(|ui| {
                ui.add_sized(
                    [120.0, 18.0],
                    egui::Label::new(RichText::new(*svc).color(NEON_CYAN)),
                );
                let w = ui.available_width() - 44.0;
                let (r, _) = ui.allocate_exact_size(Vec2::new(w.max(20.0), 12.0), Sense::hover());
                let p = ui.painter();
                p.rect_filled(r, 0.0, BG_VOID);
                let seg = 8.0;
                let filled = ((*n as f32 / max) * (r.width() / seg)).ceil() as i32;
                for i in 0..(r.width() / seg) as i32 {
                    let x = r.left() + i as f32 * seg;
                    let c = if i < filled {
                        NEON_MAGENTA
                    } else {
                        GRID_DIM.gamma_multiply(0.6)
                    };
                    p.rect_filled(
                        Rect::from_min_size(
                            Pos2::new(x, r.top()),
                            Vec2::new(seg - 2.0, r.height()),
                        ),
                        0.0,
                        c,
                    );
                }
                ui.label(
                    RichText::new(format!("{n:>3}"))
                        .color(CYBER_YELLOW)
                        .strong(),
                );
            });
        }
    }

    fn draw_dump(&mut self, ui: &mut Ui) {
        let h = ui.available_height();
        let mut action = None;
        ui.horizontal_top(|ui| {
            column(ui, Vec2::new(420.0, h), |ui| {
                neon_panel(
                    ui,
                    &format!("LIVE_NODES ({})", self.active_hosts.len()),
                    NEON_CYAN,
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("nodes")
                            .auto_shrink([false; 2])
                            .max_height(h - 52.0)
                            .min_scrolled_height(h - 52.0)
                            .show(ui, |ui| {
                                if self.active_hosts.is_empty() {
                                    ui.label(RichText::new("brak żywych węzłów").color(DIM_VIOLET));
                                }
                                let hosts = self.active_hosts.clone();
                                for host in &hosts {
                                    self.node_card(ui, host);
                                    ui.add_space(4.0);
                                }
                            });
                    },
                );
            });
            column(ui, Vec2::new(ui.available_width() - 10.0, h), |ui| {
                let title = match (self.filter_selected, self.selected_host) {
                    (true, Some(ip)) => {
                        format!("EXPOSED_PORTS ({}) · FILTER {ip}", self.open_ports.len())
                    }
                    _ => format!("EXPOSED_PORTS ({})", self.open_ports.len()),
                };
                neon_panel(ui, &title, NEON_MAGENTA, |ui| {
                    ui.horizontal_top(|ui| {
                        ui.add_enabled(
                            self.selected_host.is_some(),
                            egui::Checkbox::new(
                                &mut self.filter_selected,
                                "tylko zaznaczony węzeł",
                            ),
                        );
                    });
                    ui.add_space(4.0);
                    action = self.ports_table(ui, h - 84.0);
                });
            });
        });
        self.apply_verify_action(action);
    }

    fn node_card(&mut self, ui: &mut Ui, h: &HostInfo) {
        let selected = self.selected_host == Some(h.ip);
        let scanning = self.scanning_hosts.contains(&h.ip);
        let open = self.open_ports.iter().filter(|e| e.host == h.ip).count();
        let accent = if selected {
            CYBER_YELLOW
        } else if scanning {
            ACID_GREEN
        } else {
            GRID_DIM
        };
        let resp = egui::Frame::new()
            .fill(if selected { BG_HIGHLIGHT } else { BG_RAISED })
            .stroke(Stroke::new(1.0, accent))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(h.ip.to_string())
                            .color(if selected { CYBER_YELLOW } else { NEON_CYAN })
                            .strong(),
                    );
                    if let Some(n) = &h.hostname {
                        ui.label(RichText::new(n).color(TEXT_LIGHT));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if open > 0 {
                            chip(ui, &format!("{open} OPEN"), BG_VOID, NEON_MAGENTA);
                        }
                        if scanning {
                            ui.add_space(4.0);
                            chip(ui, "SCAN", BG_VOID, ACID_GREEN);
                        }
                    });
                });
                ui.label(
                    RichText::new(format!(
                        "{}  ·  {}{}",
                        h.mac.as_deref().unwrap_or("??:??:??:??:??:??"),
                        h.vendor,
                        h.rtt
                            .map(|r| format!("  ·  {:.2} ms", r.as_secs_f64() * 1000.0))
                            .unwrap_or_default()
                    ))
                    .small()
                    .color(DIM_VIOLET),
                );
            });
        let r = resp.response.rect;
        // lewy pasek akcentu
        ui.painter().rect_filled(
            Rect::from_min_size(r.min, Vec2::new(3.0, r.height())),
            0.0,
            accent,
        );
        if ui
            .interact(r, ui.scope_id().with(h.ip), Sense::click())
            .clicked()
        {
            self.selected_host = if selected { None } else { Some(h.ip) };
            if self.selected_host.is_none() {
                self.filter_selected = false;
            }
        }
    }

    fn ports_table(&self, ui: &mut Ui, h: f32) -> Option<verify_ui::VerifyAction> {
        let grouped = report::group_open_ports(&self.open_ports);
        let mut action = None;
        egui::ScrollArea::both()
            .id_salt("ports")
            .auto_shrink([false; 2])
            .max_height(h.max(60.0))
            .min_scrolled_height(h.max(60.0))
            .show(ui, |ui| {
                if grouped.is_empty() {
                    ui.label(RichText::new("brak otwartych portów").color(DIM_VIOLET));
                    return;
                }
                egui::Grid::new("ports_grid")
                    .num_columns(7)
                    .striped(true)
                    .spacing([22.0, 6.0])
                    .min_col_width(60.0)
                    .show(ui, |ui| {
                        for head in [
                            "NODE",
                            "PORT",
                            "SERVICE",
                            "RYZYKO",
                            "WERYFIKACJA",
                            "RTT",
                            "BANNER",
                        ] {
                            ui.label(RichText::new(head).color(NEON_MAGENTA).strong());
                        }
                        ui.end_row();
                        for (host, ports) in grouped {
                            if self.filter_selected && Some(host) != self.selected_host {
                                continue;
                            }
                            for (i, e) in ports.iter().enumerate() {
                                if i == 0 {
                                    ui.label(
                                        RichText::new(host.to_string())
                                            .color(CYBER_YELLOW)
                                            .strong(),
                                    );
                                } else {
                                    ui.label(RichText::new("  └").color(GRID_DIM));
                                }
                                ui.label(
                                    RichText::new(format!("{}/tcp", e.port))
                                        .color(ACID_GREEN)
                                        .strong(),
                                );
                                let svc = self.port_db.service_name(e.port);
                                ui.label(RichText::new(&svc).color(if svc == "—" {
                                    DIM_VIOLET
                                } else {
                                    NEON_CYAN
                                }))
                                .on_hover_text(self.port_db.describe(e.port));
                                threats::risk_chip(
                                    ui,
                                    &self.findings_for(host, e.port, e.banner.as_deref()),
                                );
                                if let Some(a) = self.verify_cell(ui, host, e.port) {
                                    action = Some(a);
                                }
                                ui.label(
                                    RichText::new(format!("{:.2?}", e.latency)).color(DIM_VIOLET),
                                );
                                ui.label(RichText::new(e.banner.as_deref().unwrap_or("—")).color(
                                    if e.banner.is_some() {
                                        CYBER_YELLOW
                                    } else {
                                        DIM_VIOLET
                                    },
                                ));
                                ui.end_row();
                            }
                        }
                    });
            });
        action
    }
}

// === Minimalny enkoder PNG (bez kompresji) — tylko dla trybu zrzutu ekranu ===

fn encode_png(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
        }
        !c
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut body = kind.to_vec();
        body.extend_from_slice(data);
        out.extend_from_slice(&body);
        out.extend_from_slice(&crc32(&body).to_be_bytes());
    }
    let mut raw = Vec::with_capacity((w * 4 + 1) as usize * h as usize);
    for y in 0..h as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * w as usize * 4..(y + 1) * w as usize * 4]);
    }
    // zlib: bloki "stored" po 65535 bajtów + adler32
    let mut z = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65535).peekable();
    while let Some(c) = chunks.next() {
        z.push(if chunks.peek().is_none() { 1 } else { 0 });
        z.extend_from_slice(&(c.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(c.len() as u16)).to_le_bytes());
        z.extend_from_slice(c);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &x in &raw {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}
