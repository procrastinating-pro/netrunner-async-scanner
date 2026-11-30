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
        Block, BorderType, Borders, Cell, Gauge, List, ListItem, Paragraph, Row, Table, Tabs,
    },
    Frame, Terminal,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Stdout};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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
const DIM_VIOLET: Color = Color::Rgb(115, 110, 155);
const TEXT_LIGHT: Color = Color::Rgb(225, 235, 250);

#[derive(Clone)]
struct InterfaceSubnet {
    iface: String,
    ip: Ipv4Addr,
    prefix: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PortRangeMode {
    Fast1024,
    Full65535,
}

impl PortRangeMode {
    fn max_port(self) -> u16 {
        match self {
            Self::Fast1024 => 1024,
            Self::Full65535 => 65535,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Fast1024 => "FAST_SWEEP  [1 - 1024]",
            Self::Full65535 => "FULL_MATRIX [1 - 65535]",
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

#[derive(Clone)]
struct OpenPortEntry {
    host: Ipv4Addr,
    port: u16,
    latency: Duration,
}

enum ScanEvent {
    DiscoveryProgress { checked: usize, total: usize },
    HostsDiscovered(Vec<Ipv4Addr>),
    HostStarted { host: Ipv4Addr, host_index: usize, total_hosts: usize },
    PortScanned { host: Ipv4Addr, scanned_ports_delta: u64, open: Option<(u16, Duration)> },
    HostFinished { host: Ipv4Addr, elapsed: Duration },
    ScanFinished,
}

#[derive(PartialEq, Eq)]
enum AppMode {
    Setup,
    Scanning,
    Finished,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupField {
    Subnet,
    PortRange,
    Concurrency,
    CustomConcurrency,
    TimeoutMs,
}

impl SetupField {
    fn all() -> &'static [SetupField] {
        &[
            Self::Subnet,
            Self::PortRange,
            Self::Concurrency,
            Self::CustomConcurrency,
            Self::TimeoutMs,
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

struct App {
    mode: AppMode,
    subnets: Vec<InterfaceSubnet>,
    selected_subnet: usize,
    port_mode: PortRangeMode,
    concurrency_preset: ConcurrencyPreset,
    custom_concurrency_str: String,
    timeout_str: String,
    active_field: SetupField,
    status_message: Option<String>,

    // Stan skanowania
    scan_worker: Option<JoinHandle<()>>,
    event_rx: Option<mpsc::UnboundedReceiver<ScanEvent>>,
    scan_start: Option<Instant>,
    scan_elapsed_frozen: Option<Duration>,
    discovery_checked: usize,
    discovery_total: usize,
    active_hosts: Vec<Ipv4Addr>,
    current_host: Option<Ipv4Addr>,
    current_host_idx: usize,
    total_ports_planned: u64,
    total_ports_scanned: u64,
    open_ports: Vec<OpenPortEntry>,
    ports_scroll: usize,
}

impl App {
    fn new(subnets: Vec<InterfaceSubnet>) -> Self {
        Self {
            mode: AppMode::Setup,
            subnets,
            selected_subnet: 0,
            port_mode: PortRangeMode::Fast1024,
            concurrency_preset: ConcurrencyPreset::Safe800,
            custom_concurrency_str: "800".to_string(),
            timeout_str: "100".to_string(),
            active_field: SetupField::Subnet,
            status_message: None,
            scan_worker: None,
            event_rx: None,
            scan_start: None,
            scan_elapsed_frozen: None,
            discovery_checked: 0,
            discovery_total: 0,
            active_hosts: Vec::new(),
            current_host: None,
            current_host_idx: 0,
            total_ports_planned: 0,
            total_ports_scanned: 0,
            open_ports: Vec::new(),
            ports_scroll: 0,
        }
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

    fn grouped_open_ports(&self) -> BTreeMap<Ipv4Addr, Vec<(u16, Duration)>> {
        let mut grouped: BTreeMap<Ipv4Addr, Vec<(u16, Duration)>> = BTreeMap::new();
        for entry in &self.open_ports {
            grouped
                .entry(entry.host)
                .or_default()
                .push((entry.port, entry.latency));
        }
        for ports in grouped.values_mut() {
            ports.sort_by_key(|&(port, _)| port);
        }
        grouped
    }

    fn export_json(&mut self) {
        let filename = timestamped_filename("scan_report", "json");
        let subnet_info = self
            .subnets
            .get(self.selected_subnet)
            .map(|s| format!("{}/{} ({})", s.ip, s.prefix, s.iface))
            .unwrap_or_else(|| "unknown".to_string());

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
            let mut ports_json = Vec::new();
            for (port, latency) in ports {
                let svc = identify_service(*port);
                let latency_ms = latency.as_secs_f64() * 1000.0;
                ports_json.push(format!(
                    "        {{\n          \"port\": {port},\n          \"service\": \"{}\",\n          \"latency_ms\": {:.3}\n        }}",
                    escape_json(svc),
                    latency_ms
                ));
            }
            hosts_json.push(format!(
                "    {{\n      \"ip\": \"{host}\",\n      \"open_ports_count\": {},\n      \"open_ports\": [\n{}\n      ]\n    }}",
                ports.len(),
                ports_json.join(",\n")
            ));
        }

        let active_hosts_json: Vec<String> = self
            .active_hosts
            .iter()
            .map(|ip| format!("    \"{ip}\""))
            .collect();

        let payload = format!(
            "{{\n  \"subnet\": \"{}\",\n  \"port_range_max\": {},\n  \"concurrency\": {},\n  \"timeout_ms\": {},\n  \"total_ports_scanned\": {},\n  \"elapsed_seconds\": {:.3},\n  \"ports_per_second\": {:.1},\n  \"active_hosts\": [\n{}\n  ],\n  \"hosts\": [\n{}\n  ]\n}}\n",
            escape_json(&subnet_info),
            self.port_mode.max_port(),
            self.effective_concurrency(),
            self.effective_timeout_ms(),
            self.total_ports_scanned,
            secs,
            pps,
            active_hosts_json.join(",\n"),
            hosts_json.join(",\n")
        );

        match fs::write(&filename, payload) {
            Ok(_) => {
                self.status_message = Some(format!("SAVED_JSON // {filename}"));
            }
            Err(err) => {
                self.status_message = Some(format!("EXPORT_ERR // {err}"));
            }
        }
    }

    fn export_txt(&mut self) {
        let filename = timestamped_filename("scan_report", "txt");
        let subnet_info = self
            .subnets
            .get(self.selected_subnet)
            .map(|s| format!("{}/{} ({})", s.ip, s.prefix, s.iface))
            .unwrap_or_else(|| "unknown".to_string());

        let elapsed = self.elapsed();
        let secs = elapsed.as_secs_f64();
        let pps = if secs > 0.0 {
            self.total_ports_scanned as f64 / secs
        } else {
            0.0
        };

        let mut out = String::new();
        out.push_str("=== ASYNC-SCANNER REPORT ===\n");
        out.push_str(&format!("Podsieć            : {subnet_info}\n"));
        out.push_str(&format!("Zakres portów      : 1 - {}\n", self.port_mode.max_port()));
        out.push_str(&format!("Równoległość       : {}\n", self.effective_concurrency()));
        out.push_str(&format!("Timeout            : {} ms\n", self.effective_timeout_ms()));
        out.push_str(&format!("Aktywne hosty      : {}\n", self.active_hosts.len()));
        out.push_str(&format!("Otwarte porty      : {}\n", self.open_ports.len()));
        out.push_str(&format!("Przeskanowano portów: {}\n", self.total_ports_scanned));
        out.push_str(&format!("Całkowity czas     : {elapsed:.2?}\n"));
        out.push_str(&format!("Średnia prędkość   : {pps:.0} portów/s\n\n"));

        let grouped = self.grouped_open_ports();
        if grouped.is_empty() {
            out.push_str("Brak wykrytych otwartych portów.\n");
        } else {
            for (host, ports) in grouped {
                out.push_str(&format!("[{host}] ({} otwartych)\n", ports.len()));
                for (port, latency) in ports {
                    let svc = identify_service(port);
                    out.push_str(&format!("  - Port {:<5} | Usługa: {:<24} | Latencja: {:.2?}\n", port, svc, latency));
                }
                out.push('\n');
            }
        }

        match fs::write(&filename, out) {
            Ok(_) => {
                self.status_message = Some(format!("SAVED_TXT // {filename}"));
            }
            Err(err) => {
                self.status_message = Some(format!("EXPORT_ERR // {err}"));
            }
        }
    }

    fn start_scan(&mut self) {
        let Some(subnet) = self.subnets.get(self.selected_subnet).cloned() else {
            self.status_message = Some("ERR // BRAK_WYBRANEJ_PODSIECI".to_string());
            return;
        };

        let max_port = self.port_mode.max_port();
        let max_concurrent = self.effective_concurrency();
        let timeout_ms = self.effective_timeout_ms();
        let ips_to_scan = subnet_ips(subnet.ip, subnet.prefix);

        let (tx, rx) = mpsc::unbounded_channel();

        self.mode = AppMode::Scanning;
        self.status_message = None;
        self.event_rx = Some(rx);
        self.scan_start = Some(Instant::now());
        self.scan_elapsed_frozen = None;
        self.discovery_checked = 0;
        self.discovery_total = ips_to_scan.len();
        self.active_hosts.clear();
        self.current_host = None;
        self.current_host_idx = 0;
        self.total_ports_planned = 0;
        self.total_ports_scanned = 0;
        self.open_ports.clear();
        self.ports_scroll = 0;

        let handle = tokio::spawn(async move {
            let active_hosts = find_active_hosts(ips_to_scan, tx.clone()).await;
            let total_hosts = active_hosts.len();
            let _ = tx.send(ScanEvent::HostsDiscovered(active_hosts.clone()));

            let semaphore = Arc::new(Semaphore::new(max_concurrent));
            for (idx, host_ip) in active_hosts.into_iter().enumerate() {
                let _ = tx.send(ScanEvent::HostStarted {
                    host: host_ip,
                    host_index: idx + 1,
                    total_hosts,
                });

                let host_start = Instant::now();
                scan_host_ports_streaming(
                    host_ip,
                    max_port,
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
        self.event_rx = None;
        if self.scan_elapsed_frozen.is_none() {
            self.scan_elapsed_frozen = Some(self.elapsed());
        }
        self.mode = AppMode::Finished;
        self.status_message = Some("ABORTED // PRZERWANO_PRZEZ_OPERATORA".to_string());
    }

    fn poll_events(&mut self) {
        let mut events = Vec::new();
        if let Some(rx) = self.event_rx.as_mut() {
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        }

        let max_port = self.port_mode.max_port() as u64;

        for ev in events {
            match ev {
                ScanEvent::DiscoveryProgress { checked, total } => {
                    self.discovery_checked = checked;
                    self.discovery_total = total;
                }
                ScanEvent::HostsDiscovered(hosts) => {
                    self.active_hosts = hosts.clone();
                    self.total_ports_planned = (hosts.len() as u64) * max_port;
                }
                ScanEvent::HostStarted {
                    host,
                    host_index,
                    total_hosts,
                } => {
                    self.current_host = Some(host);
                    self.current_host_idx = host_index;
                    if self.total_ports_planned == 0 {
                        self.total_ports_planned = (total_hosts as u64) * max_port;
                    }
                }
                ScanEvent::PortScanned {
                    host,
                    scanned_ports_delta,
                    open,
                } => {
                    self.total_ports_scanned += scanned_ports_delta;
                    if let Some((port, latency)) = open {
                        self.open_ports.push(OpenPortEntry {
                            host,
                            port,
                            latency,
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
                    self.event_rx = None;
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
                        KeyCode::Down | KeyCode::Tab => app.active_field = app.active_field.next(),
                        KeyCode::Up | KeyCode::BackTab => {
                            app.active_field = app.active_field.prev()
                        }
                        KeyCode::Left => handle_setup_adjust(app, -1),
                        KeyCode::Right => handle_setup_adjust(app, 1),
                        KeyCode::Char('s') | KeyCode::Enter => app.start_scan(),
                        KeyCode::Backspace => handle_setup_backspace(app),
                        KeyCode::Char(c) if c.is_ascii_digit() => handle_setup_digit(app, c),
                        _ => {}
                    },
                    AppMode::Scanning => match key.code {
                        KeyCode::Esc | KeyCode::Char('c') => app.cancel_scan(),
                        KeyCode::Char('e') => app.export_json(),
                        KeyCode::Char('t') => app.export_txt(),
                        KeyCode::Down | KeyCode::Char('j') => {
                            app.ports_scroll = app.ports_scroll.saturating_add(1);
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            app.ports_scroll = app.ports_scroll.saturating_sub(1);
                        }
                        _ => {}
                    },
                    AppMode::Finished => match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => break,
                        KeyCode::Char('e') => app.export_json(),
                        KeyCode::Char('t') => app.export_txt(),
                        KeyCode::Char('r') | KeyCode::Enter => {
                            app.mode = AppMode::Setup;
                            app.status_message = None;
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            app.ports_scroll = app.ports_scroll.saturating_add(1);
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            app.ports_scroll = app.ports_scroll.saturating_sub(1);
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
        SetupField::Subnet => {
            if !app.subnets.is_empty() {
                let len = app.subnets.len() as isize;
                app.selected_subnet =
                    ((app.selected_subnet as isize + dir).rem_euclid(len)) as usize;
            }
        }
        SetupField::PortRange => {
            app.port_mode = match app.port_mode {
                PortRangeMode::Fast1024 => PortRangeMode::Full65535,
                PortRangeMode::Full65535 => PortRangeMode::Fast1024,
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
        SetupField::CustomConcurrency | SetupField::TimeoutMs => {}
    }
}

fn handle_setup_digit(app: &mut App, c: char) {
    match app.active_field {
        SetupField::CustomConcurrency => {
            app.concurrency_preset = ConcurrencyPreset::Custom;
            if app.custom_concurrency_str.len() < 6 {
                app.custom_concurrency_str.push(c);
            }
        }
        SetupField::TimeoutMs => {
            if app.timeout_str.len() < 6 {
                app.timeout_str.push(c);
            }
        }
        _ => {}
    }
}

fn handle_setup_backspace(app: &mut App) {
    match app.active_field {
        SetupField::CustomConcurrency => {
            app.concurrency_preset = ConcurrencyPreset::Custom;
            app.custom_concurrency_str.pop();
        }
        SetupField::TimeoutMs => {
            app.timeout_str.pop();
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

fn draw_ui(f: &mut Frame, app: &App) {
    f.render_widget(
        Block::default().style(Style::default().bg(BG_VOID)),
        f.area(),
    );

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(f.area());

    let selected_tab = match app.mode {
        AppMode::Setup => 0,
        AppMode::Scanning => 1,
        AppMode::Finished => 2,
    };

    let sys_badge = match app.mode {
        AppMode::Setup => " [SYS: STANDBY] ",
        AppMode::Scanning => " [SYS: BREACHING ⚡] ",
        AppMode::Finished => " [SYS: COMPLETE ✓] ",
    };

    let header = Tabs::new(vec![
        Line::from(" 01 // CONFIG "),
        Line::from(" 02 // NET_SCAN "),
        Line::from(" 03 // DUMP_REPORT "),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(Style::default().fg(NEON_CYAN))
            .style(Style::default().bg(BG_PANEL))
            .title(Span::styled(
                " ◈ NETRUNNER // ASYNC-SCANNER v2.77 ",
                Style::default()
                    .fg(CYBER_YELLOW)
                    .add_modifier(Modifier::BOLD),
            ))
            .title_top(
                Line::from(Span::styled(
                    sys_badge,
                    Style::default()
                        .fg(ACID_GREEN)
                        .add_modifier(Modifier::BOLD),
                ))
                .right_aligned(),
            ),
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
    }

    let help_text = match app.mode {
        AppMode::Setup => {
            " [↑/↓] POLE  │  [←/→] ZMIANA  │  [0-9/BS] EDYCJA  │  [S / ENTER] INICJUJ SKAN  │  [Q] WYJŚCIE"
        }
        AppMode::Scanning => {
            " [↑/↓ / J/K] PRZEWIŃ  │  [E] ZAPISZ JSON  │  [T] ZAPISZ TXT  │  [ESC / C] PRZERWIJ"
        }
        AppMode::Finished => {
            " [↑/↓ / J/K] PRZEWIŃ  │  [E] ZAPISZ JSON  │  [T] ZAPISZ TXT  │  [R / ENTER] REKONFIG  │  [Q] WYJŚCIE"
        }
    };

    let footer = Paragraph::new(Span::styled(
        help_text,
        Style::default().fg(NEON_CYAN),
    ))
    .block(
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
        .constraints([Constraint::Min(12), Constraint::Length(3)])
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

    let lines = vec![
        Line::from(Span::styled(
            " ◈ TARGET_SUBNET // PODSIEĆ LAN (←/→):",
            field_label_style(SetupField::Subnet),
        )),
        Line::from(Span::styled(
            format!(" {subnet_line} "),
            field_value_style(SetupField::Subnet),
        )),
        Line::from(""),
        Line::from(Span::styled(
            " ◈ PORT_SPECTRUM // ZAKRES PORTÓW (←/→):",
            field_label_style(SetupField::PortRange),
        )),
        Line::from(Span::styled(
            format!(" {}{} ", marker(SetupField::PortRange), app.port_mode.label()),
            field_value_style(SetupField::PortRange),
        )),
        Line::from(""),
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
        Line::from(""),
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
        Line::from(""),
        Line::from(Span::styled(
            " ◈ PACKET_TTL // TIMEOUT NA PORT W MS (0-9):",
            field_label_style(SetupField::TimeoutMs),
        )),
        Line::from(Span::styled(
            format!(" {}{} ms ", marker(SetupField::TimeoutMs), timeout_display),
            field_value_style(SetupField::TimeoutMs),
        )),
    ];

    let config_box = Paragraph::new(lines).block(cyber_block(
        " ◈ DECK_CONFIGURATION // PARAMETRY SKANOWANIA ",
        NEON_CYAN,
        BorderType::Thick,
    ));
    f.render_widget(config_box, chunks[0]);

    let msg = app
        .status_message
        .as_deref()
        .unwrap_or("READY // WCIŚNIJ [S] LUB [ENTER], ABY URUCHOMIĆ SONDĘ SIECIOWĄ.");
    let info_box = Paragraph::new(Span::styled(
        format!(" ⚡ {msg}"),
        Style::default()
            .fg(ACID_GREEN)
            .add_modifier(Modifier::BOLD),
    ))
    .block(cyber_block(" ◈ SYSTEM_LOG ", NEON_MAGENTA, BorderType::Plain));
    f.render_widget(info_box, chunks[1]);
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
                "PING_SWEEP // {}/{} ADRESÓW ({:.0}%)",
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
        .constraints([Constraint::Percentage(28), Constraint::Percentage(72)])
        .split(vertical[1]);

    let host_items: Vec<ListItem> = if app.active_hosts.is_empty() {
        vec![ListItem::new(Span::styled(
            "  SKANOWANIE PODSIECI...",
            Style::default().fg(DIM_VIOLET),
        ))]
    } else {
        app.active_hosts
            .iter()
            .map(|ip| {
                let is_current = app.current_host == Some(*ip);
                if is_current {
                    ListItem::new(format!(" ⚡ {ip} [SCAN]")).style(
                        Style::default()
                            .fg(CYBER_YELLOW)
                            .bg(BG_HIGHLIGHT)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    ListItem::new(format!(" ◈  {ip}")).style(Style::default().fg(NEON_CYAN))
                }
            })
            .collect()
    };

    let hosts_title = format!(" ◈ LIVE_NODES ({}) ", app.active_hosts.len());
    let hosts_list = List::new(host_items).block(cyber_block(
        &hosts_title,
        NEON_CYAN,
        BorderType::Plain,
    ));
    f.render_widget(hosts_list, mid[0]);

    let grouped_ports = app.grouped_open_ports();
    let mut all_rows: Vec<Row> = Vec::new();
    for (host, ports) in grouped_ports {
        all_rows.push(
            Row::new(vec![
                Cell::from(format!("◈ {host}")),
                Cell::from(format!("[{} OPEN]", ports.len())),
                Cell::from("HOST_NODE"),
                Cell::from(""),
            ])
            .style(
                Style::default()
                    .fg(CYBER_YELLOW)
                    .bg(BG_HIGHLIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        );

        for (port, latency) in ports {
            let service = identify_service(port);
            let service_style = if service == "—" {
                Style::default().fg(DIM_VIOLET)
            } else {
                Style::default()
                    .fg(NEON_CYAN)
                    .add_modifier(Modifier::BOLD)
            };

            all_rows.push(
                Row::new(vec![
                    Cell::from(""),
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

    let ports_title = format!(" ◈ EXPOSED_PORTS ({}) ", app.open_ports.len());
    let ports_table = Table::new(
        visible_rows,
        [
            Constraint::Length(18),
            Constraint::Length(13),
            Constraint::Length(24),
            Constraint::Min(10),
        ],
    )
    .header(
        Row::new(vec!["NODE // IP", "PORT", "PROTOCOL // SVC", "PING_RTT"]).style(
            Style::default()
                .fg(NEON_MAGENTA)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(cyber_block(
        &ports_title,
        NEON_MAGENTA,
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

    let mut telemetry_spans = vec![
        Span::styled(" PROBED: ", Style::default().fg(DIM_VIOLET)),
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
        Span::styled("  ║  THROUGHPUT: ", Style::default().fg(DIM_VIOLET)),
        Span::styled(
            format!("{pps:.0} ports/s"),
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

async fn scan_host_ports_streaming(
    ip: Ipv4Addr,
    max_port: u16,
    timeout_ms: u64,
    semaphore: Arc<Semaphore>,
    tx: mpsc::UnboundedSender<ScanEvent>,
) {
    let mut tasks = Vec::with_capacity(max_port as usize);

    for port in 1..=max_port {
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        tasks.push(tokio::spawn(async move {
            let addr = SocketAddr::new(ip.into(), port);
            let start = Instant::now();
            let res = timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr)).await;
            let latency = start.elapsed();
            drop(permit);

            match res {
                Ok(Ok(_)) => Some((port, latency)),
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
