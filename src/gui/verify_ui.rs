//! GUI głębokiej weryfikacji usług: przycisk przy porcie, okno szczegółów,
//! tryb ręczny / z pytaniem / automatyczny po skanie.
//!
//! Weryfikacje działają w tle na runtime tokio (domyślnie `DEFAULT_PARALLEL` naraz, bo nmap
//! jest ciężki), a wyniki wracają kanałem — GUI nigdy nie czeka na proces zewnętrzny.
//! Zakres po skanie: tylko porty WYSOKIE/KRYTYCZNE albo wszystkie wykryte porty.

use super::*;
use async_scanner::security::{assess_port, Finding, Severity};
use async_scanner::verify::{
    self as ver, Tools, Verification, VerifyOptions, VerifyStatus, X11Access,
};
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::sync::Semaphore;

const DEFAULT_PARALLEL: usize = 3;
const MAX_PARALLEL: usize = 8;

/// Które porty obejmuje weryfikacja po skanie (tryby PYTAJ / AUTOMATYCZNIE).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VerifyScope {
    /// Tylko porty z oceną WYSOKIE lub KRYTYCZNE.
    HighRisk,
    /// Wszystkie wykryte otwarte porty.
    All,
}

type PortKey = (Ipv4Addr, u16);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VerifyMode {
    /// Tylko przycisk przy porcie.
    Manual,
    /// Po skanie okno z pytaniem o porty wysokiego ryzyka.
    Ask,
    /// Po skanie od razu weryfikuje porty wysokiego ryzyka.
    Auto,
}

/// Akcja wybrana w komórce tabeli — wykonywana po narysowaniu (unika konfliktu pożyczeń).
pub(super) enum VerifyAction {
    Start(Ipv4Addr, u16),
    ShowDetail(Ipv4Addr, u16),
}

pub(super) struct PromptItem {
    ip: Ipv4Addr,
    port: u16,
    reason: String,
    severity: Severity,
    checked: bool,
}

pub(super) struct VerifyUi {
    pub mode: VerifyMode,
    pub scope: VerifyScope,
    pub tools: Tools,
    pub use_nmap: bool,
    pub use_openssl: bool,
    /// Liczba weryfikacji działających równocześnie.
    pub parallel: usize,
    /// Zlecone (w kolejce lub w toku) → moment zlecenia.
    pub pending: HashMap<PortKey, Instant>,
    /// Faktycznie wykonywane teraz (zdobyły miejsce w semaforze) → moment startu.
    running: Arc<Mutex<HashMap<PortKey, Instant>>>,
    handles: HashMap<PortKey, tokio::task::JoinHandle<()>>,
    tx: mpsc::UnboundedSender<Verification>,
    rx: mpsc::UnboundedReceiver<Verification>,
    sem: Arc<Semaphore>,
    pub prompt: Option<Vec<PromptItem>>,
    prompt_scope: VerifyScope,
    pub detail: Option<PortKey>,
}

impl VerifyUi {
    pub fn new(tools: Tools) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            mode: VerifyMode::Ask,
            scope: VerifyScope::HighRisk,
            parallel: DEFAULT_PARALLEL,
            running: Arc::new(Mutex::new(HashMap::new())),
            handles: HashMap::new(),
            prompt_scope: VerifyScope::HighRisk,
            use_nmap: tools.nmap,
            use_openssl: tools.openssl,
            tools,
            pending: HashMap::new(),
            tx,
            rx,
            sem: Arc::new(Semaphore::new(DEFAULT_PARALLEL)),
            prompt: None,
            detail: None,
        }
    }

    fn is_running(&self, key: &PortKey) -> Option<Instant> {
        self.running.lock().ok().and_then(|m| m.get(key).copied())
    }

    pub fn running_count(&self) -> usize {
        self.running.lock().map(|m| m.len()).unwrap_or(0)
    }
}

fn status_color(v: &Verification) -> Color32 {
    match (&v.status, &v.x11) {
        (_, Some(X11Access::Open)) => ERR_RED,
        (VerifyStatus::TcpWrapped, _) => NEON_PURPLE,
        (VerifyStatus::Closed, _) => DIM_VIOLET,
        (VerifyStatus::Unknown, _) => WARN_AMBER,
        (VerifyStatus::Identified, _) => ACID_GREEN,
    }
}

impl GuiApp {
    pub(super) fn banner_of(&self, ip: Ipv4Addr, port: u16) -> Option<String> {
        self.open_ports
            .iter()
            .find(|e| e.host == ip && e.port == port)
            .and_then(|e| e.banner.clone())
    }

    /// Ustalenia dla portu: po weryfikacji — ocena ponowna, inaczej — z numeru portu/bannera.
    pub(super) fn findings_for(
        &self,
        ip: Ipv4Addr,
        port: u16,
        banner: Option<&str>,
    ) -> Vec<Finding> {
        match self.verify_done.get(&(ip, port)) {
            Some(v) => ver::reassess(port, banner, v),
            None => assess_port(port, banner),
        }
    }

    pub(super) fn start_verify(&mut self, ip: Ipv4Addr, port: u16) {
        self.enqueue_verify(ip, port, true);
    }

    fn verify_options(&self) -> VerifyOptions {
        VerifyOptions {
            use_nmap: self.vui.use_nmap && self.vui.tools.nmap,
            use_openssl: self.vui.use_openssl && self.vui.tools.openssl,
        }
    }

    fn tools_label(&self) -> String {
        let o = self.verify_options();
        let mut t = vec!["sondy wbudowane"];
        if o.use_nmap {
            t.push("nmap");
        }
        if o.use_openssl {
            t.push("openssl");
        }
        t.join(" + ")
    }

    fn enqueue_verify(&mut self, ip: Ipv4Addr, port: u16, log: bool) {
        let key = (ip, port);
        if self.vui.pending.contains_key(&key) {
            return;
        }
        self.vui.pending.insert(key, Instant::now());
        let opts = self.verify_options();
        if log {
            let tools = self.tools_label();
            self.push_log(
                LogKind::Info,
                format!("VERIFY   {ip}:{port} — start ({tools})"),
            );
        }
        let (tx, sem, running) = (
            self.vui.tx.clone(),
            Arc::clone(&self.vui.sem),
            Arc::clone(&self.vui.running),
        );
        let handle = self.rt.spawn(async move {
            let _permit = sem.acquire_owned().await;
            if let Ok(mut m) = running.lock() {
                m.insert(key, Instant::now());
            }
            let v = ver::verify_port(ip, port, opts).await;
            if let Ok(mut m) = running.lock() {
                m.remove(&key);
            }
            let _ = tx.send(v);
        });
        self.vui.handles.insert(key, handle);
    }

    /// Zleca weryfikację wielu portów naraz — jeden wpis w logu zamiast setek.
    pub(super) fn verify_many(&mut self, keys: Vec<PortKey>, reason: &str) {
        let keys: Vec<PortKey> = keys
            .into_iter()
            .filter(|k| !self.vui.pending.contains_key(k))
            .collect();
        if keys.is_empty() {
            return;
        }
        let msg = format!(
            "VERIFY   {reason}: {} portów w kolejce ({}, {} naraz, szac. {})",
            keys.len(),
            self.tools_label(),
            self.vui.parallel,
            self.estimate(keys.len())
        );
        self.push_log(LogKind::Info, msg);
        for (ip, port) in keys {
            self.enqueue_verify(ip, port, false);
        }
    }

    /// Przybliżony czas weryfikacji `n` portów przy bieżących ustawieniach.
    fn estimate(&self, n: usize) -> String {
        let per = if self.verify_options().use_nmap {
            (5.0, 30.0)
        } else {
            (2.0, 6.0)
        };
        let p = self.vui.parallel.max(1) as f64;
        let lo = (n as f64 * per.0 / p).ceil() as u64;
        let hi = (n as f64 * per.1 / p).ceil() as u64;
        let fmt = |s: u64| {
            if s < 90 {
                format!("{s} s")
            } else {
                format!("{} min", s.div_ceil(60))
            }
        };
        format!("~{}–{}", fmt(lo), fmt(hi))
    }

    /// Przerywa wszystkie zlecone i trwające weryfikacje (zabija też procesy nmap/openssl).
    pub(super) fn cancel_verify_queue(&mut self, log: bool) {
        let n = self.vui.pending.len();
        for (_, h) in self.vui.handles.drain() {
            h.abort();
        }
        self.vui.pending.clear();
        if let Ok(mut m) = self.vui.running.lock() {
            m.clear();
        }
        if log && n > 0 {
            self.push_log(LogKind::Warn, format!("VERIFY   anulowano {n} weryfikacji"));
            self.notify(format!("VERIFY // anulowano {n} weryfikacji"), WARN_AMBER);
        }
    }

    fn set_parallel(&mut self, n: usize) {
        let n = n.clamp(1, MAX_PARALLEL);
        if n != self.vui.parallel {
            self.vui.parallel = n;
            // nowy semafor obowiązuje dla kolejnych zleceń; trwające kończą się normalnie
            self.vui.sem = Arc::new(Semaphore::new(n));
        }
    }

    /// Odbiera zakończone weryfikacje (wywoływane co klatkę).
    pub(super) fn poll_verifications(&mut self) {
        while let Ok(v) = self.vui.rx.try_recv() {
            let key = (v.ip, v.port);
            self.vui.handles.remove(&key);
            // wynik anulowanej weryfikacji lub z poprzedniego skanu — pomijamy
            if self.vui.pending.remove(&key).is_none() {
                continue;
            }
            let banner = self.banner_of(v.ip, v.port);
            let before = assess_port(v.port, banner.as_deref())
                .first()
                .map(|f| f.severity);
            let after = ver::reassess(v.port, banner.as_deref(), &v)
                .first()
                .map(|f| f.severity);
            let change = match (before, after) {
                (Some(b), Some(a)) if a != b => format!(" — ryzyko {} → {}", b.short(), a.short()),
                (None, Some(a)) if a > Severity::Info => format!(" — ryzyko → {}", a.short()),
                _ => String::new(),
            };
            let msg = format!("VERIFIED {}:{} → {}{change}", v.ip, v.port, v.summary());
            let escalated =
                matches!((before, after), (b, Some(a)) if Some(a) > b && a >= Severity::High);
            self.push_log(
                if escalated {
                    LogKind::Warn
                } else {
                    LogKind::Done
                },
                msg.clone(),
            );
            self.notify(msg, if escalated { ERR_RED } else { ACID_GREEN });
            let findings = ver::reassess(v.port, banner.as_deref(), &v);
            self.persist_verification(&v, &findings);
            self.verify_done.insert(key, v);
        }
    }

    /// Niezweryfikowane (i niezlecone) porty bieżącego skanu w danym zakresie,
    /// od najpoważniejszych.
    fn verify_candidates(&self, scope: VerifyScope) -> Vec<PromptItem> {
        let mut v: Vec<PromptItem> = self
            .open_ports
            .iter()
            .filter(|e| {
                let k = (e.host, e.port);
                !self.verify_done.contains_key(&k) && !self.vui.pending.contains_key(&k)
            })
            .filter_map(|e| {
                let top = assess_port(e.port, e.banner.as_deref()).into_iter().next();
                let severity = top.as_ref().map(|f| f.severity).unwrap_or(Severity::Info);
                if scope == VerifyScope::HighRisk && severity < Severity::High {
                    return None;
                }
                let reason = match top {
                    Some(f) => f.title,
                    None => format!(
                        "{} — brak reguły, usługa do potwierdzenia",
                        self.port_db.service_name(e.port)
                    ),
                };
                Some(PromptItem {
                    ip: e.host,
                    port: e.port,
                    reason,
                    severity,
                    checked: true,
                })
            })
            .collect();
        v.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.ip.cmp(&b.ip))
                .then(a.port.cmp(&b.port))
        });
        v
    }

    /// Reakcja na koniec skanu zgodnie z ustawionym trybem i zakresem.
    pub(super) fn after_scan_risk_check(&mut self) {
        let scope = self.vui.scope;
        let list = self.verify_candidates(scope);
        if list.is_empty() {
            return;
        }
        let what = match scope {
            VerifyScope::HighRisk => "porty wysokiego ryzyka",
            VerifyScope::All => "wszystkie wykryte porty",
        };
        match self.vui.mode {
            VerifyMode::Manual => {}
            VerifyMode::Auto => {
                let keys = list.iter().map(|i| (i.ip, i.port)).collect();
                self.verify_many(keys, &format!("AUTO_VERIFY ({what})"));
                self.notify(
                    format!(
                        "AUTO_VERIFY // {} portów ({what}) — weryfikuję w tle",
                        list.len()
                    ),
                    CYBER_YELLOW,
                );
            }
            VerifyMode::Ask => {
                self.vui.prompt_scope = scope;
                self.vui.prompt = Some(list);
            }
        }
    }

    // ---------- WIDŻETY ----------

    pub(super) fn draw_verify_settings(&mut self, ui: &mut Ui) {
        neon_panel(ui, "DEEP_VERIFY", ERR_RED, |ui| {
            ui.label(RichText::new("po skanie:").small().color(DIM_VIOLET));
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.vui.mode, VerifyMode::Manual, "RĘCZNIE");
                ui.selectable_value(&mut self.vui.mode, VerifyMode::Ask, "PYTAJ");
                ui.selectable_value(&mut self.vui.mode, VerifyMode::Auto, "AUTOMATYCZNIE");
            });
            ui.label(RichText::new("zakres:").small().color(DIM_VIOLET));
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.vui.scope, VerifyScope::HighRisk, "WYSOKIE+")
                    .on_hover_text("tylko porty z oceną WYSOKIE lub KRYTYCZNE");
                ui.selectable_value(&mut self.vui.scope, VerifyScope::All, "WSZYSTKIE PORTY")
                    .on_hover_text("każdy wykryty otwarty port — dokładniej, ale dłużej");
            });
            let mut par = self.vui.parallel;
            ui.horizontal(|ui| {
                ui.label(RichText::new("RÓWNOLEGLE").color(DIM_VIOLET));
                ui.add(
                    egui::DragValue::new(&mut par)
                        .range(1..=MAX_PARALLEL)
                        .suffix(" naraz"),
                )
                .on_hover_text("ile weryfikacji naraz (nmap obciąża CPU i sieć)");
            });
            self.set_parallel(par);
            let tool_box =
                |ui: &mut Ui, on: &mut bool, available: bool, label: &str, hint: &str| {
                    ui.add_enabled(available, egui::Checkbox::new(on, label))
                        .on_hover_text(hint)
                        .on_disabled_hover_text(
                            "narzędzia nie ma w PATH — działają tylko sondy wbudowane",
                        );
                };
            tool_box(
                ui,
                &mut self.vui.use_nmap,
                self.vui.tools.nmap,
                if self.vui.tools.nmap {
                    "nmap -sV (+ x11-access, ssl-cert)"
                } else {
                    "nmap — brak w systemie"
                },
                "Rozpoznawanie usług i wersji przez sondy nmap; wolniejsze (do ~30 s na port).",
            );
            tool_box(
                ui,
                &mut self.vui.use_openssl,
                self.vui.tools.openssl,
                if self.vui.tools.openssl {
                    "openssl s_client (certyfikat TLS)"
                } else {
                    "openssl — brak (certyfikat odczyta sonda wbudowana)"
                },
                "Subject/Issuer/ważność certyfikatu dla usług szyfrowanych (np. 443, 8883). \
                 Bez openssl certyfikat odczytuje wbudowany handshake TLS 1.2/1.3.",
            );
            ui.label(
                RichText::new("zawsze: banner, HTTP, certyfikat TLS, handshake X11, tcpwrapped")
                    .small()
                    .color(GRID_DIM),
            );
            ui.add_space(4.0);
            let idle = !self.running();
            let all = self.verify_candidates(VerifyScope::All).len();
            let high = self.verify_candidates(VerifyScope::HighRisk).len();
            let mut run: Option<VerifyScope> = None;
            ui.horizontal_wrapped(|ui| {
                if small_button(
                    ui,
                    &format!("ZWERYFIKUJ WSZYSTKIE ({all})"),
                    NEON_CYAN,
                    idle && all > 0,
                ) {
                    run = Some(VerifyScope::All);
                }
                if small_button(
                    ui,
                    &format!("TYLKO WYSOKIE+ ({high})"),
                    ERR_RED,
                    idle && high > 0,
                ) {
                    run = Some(VerifyScope::HighRisk);
                }
            });
            if let Some(sc) = run {
                let keys = self
                    .verify_candidates(sc)
                    .iter()
                    .map(|i| (i.ip, i.port))
                    .collect();
                self.verify_many(keys, "ręcznie");
            }
            if !self.vui.pending.is_empty() {
                let running = self.vui.running_count();
                let queued = self.vui.pending.len().saturating_sub(running);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(12.0).color(CYBER_YELLOW));
                    ui.label(
                        RichText::new(format!(
                            "w toku {running} · w kolejce {queued} · {}",
                            self.estimate(queued + running)
                        ))
                        .color(CYBER_YELLOW),
                    );
                });
                if small_button(ui, "✖ ANULUJ KOLEJKĘ", WARN_AMBER, true) {
                    self.cancel_verify_queue(true);
                }
            }
        });
    }

    /// Komórka „WERYFIKACJA” w tabeli portów. Zwraca akcję do wykonania po rysowaniu.
    pub(super) fn verify_cell(&self, ui: &mut Ui, ip: Ipv4Addr, port: u16) -> Option<VerifyAction> {
        if self.vui.pending.contains_key(&(ip, port)) {
            ui.horizontal(|ui| match self.vui.is_running(&(ip, port)) {
                Some(t0) => {
                    ui.add(egui::Spinner::new().size(12.0).color(CYBER_YELLOW));
                    ui.label(
                        RichText::new(format!("weryfikuję… {}s", t0.elapsed().as_secs()))
                            .color(CYBER_YELLOW),
                    );
                }
                None => {
                    ui.label(RichText::new("◷ w kolejce").color(DIM_VIOLET));
                }
            });
            return None;
        }
        if let Some(v) = self.verify_done.get(&(ip, port)) {
            let mut action = None;
            ui.horizontal(|ui| {
                let text: String = v.summary().chars().take(42).collect();
                let r = ui
                    .add(
                        egui::Label::new(RichText::new(format!("✔ {text}")).color(status_color(v)))
                            .sense(Sense::click()),
                    )
                    .on_hover_text("kliknij: szczegóły weryfikacji")
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if r.clicked() {
                    action = Some(VerifyAction::ShowDetail(ip, port));
                }
                if ui
                    .small_button("↻")
                    .on_hover_text("zweryfikuj ponownie")
                    .clicked()
                {
                    action = Some(VerifyAction::Start(ip, port));
                }
            });
            return action;
        }
        let b = egui::Button::new(RichText::new("Zweryfikuj usługę").small().color(NEON_CYAN))
            .stroke(Stroke::new(1.0, NEON_CYAN.gamma_multiply(0.6)))
            .fill(BG_RAISED);
        ui.add(b)
            .on_hover_text("Sprawdza, co naprawdę działa na porcie (banner, HTTP, TLS, X11, nmap -sV, openssl)")
            .clicked()
            .then_some(VerifyAction::Start(ip, port))
    }

    pub(super) fn apply_verify_action(&mut self, a: Option<VerifyAction>) {
        match a {
            Some(VerifyAction::Start(ip, port)) => self.start_verify(ip, port),
            Some(VerifyAction::ShowDetail(ip, port)) => self.vui.detail = Some((ip, port)),
            None => {}
        }
    }

    /// Okno z pytaniem po skanie + okno szczegółów weryfikacji.
    pub(super) fn draw_verify_windows(&mut self, ctx: &egui::Context) {
        let prompt_scope = self.vui.prompt_scope;
        let parallel = self.vui.parallel;
        let est_n: Vec<String> = (0..=self.vui.prompt.as_ref().map(|p| p.len()).unwrap_or(0))
            .map(|n| self.estimate(n))
            .collect();
        let estimate = |n: usize| est_n.get(n).cloned().unwrap_or_default();
        if let Some(items) = self.vui.prompt.as_mut() {
            let mut decision: Option<bool> = None;
            let modal = egui::Modal::new(egui::Id::unique("verify_prompt"))
                .frame(
                    egui::Frame::new()
                        .fill(BG_PANEL)
                        .stroke(Stroke::new(2.0, ERR_RED))
                        .inner_margin(Margin::same(18)),
                )
                .show(ctx, |ui| {
                    ui.set_width(620.0);
                    let (title, question, note) = match prompt_scope {
                        VerifyScope::HighRisk => (
                            "⚠ WYKRYTO PORTY WYSOKIEGO RYZYKA".to_string(),
                            "Czy uruchomić głęboką weryfikację, aby potwierdzić usługi?".to_string(),
                            "Ocena „wysokie” wynika z numeru portu — weryfikacja sprawdzi, co naprawdę na nim działa i zaktualizuje poziom zagrożenia.",
                        ),
                        VerifyScope::All => (
                            format!("◈ WYKRYTO {} OTWARTYCH PORTÓW", items.len()),
                            "Czy uruchomić głęboką weryfikację wszystkich wykrytych portów?".to_string(),
                            "Każdy port zostanie sprawdzony (banner, HTTP, TLS, X11, nmap, openssl), a ocena ryzyka — zaktualizowana. Odznacz porty, których nie chcesz sprawdzać.",
                        ),
                    };
                    ui.label(RichText::new(title).size(18.0).color(ERR_RED).strong());
                    ui.add_space(4.0);
                    ui.label(RichText::new(question).color(TEXT_LIGHT));
                    ui.label(RichText::new(note).small().color(DIM_VIOLET));
                    let n_checked = items.iter().filter(|i| i.checked).count();
                    ui.label(
                        RichText::new(format!("szacowany czas: {} ({} naraz)", estimate(n_checked), parallel))
                            .small()
                            .color(CYBER_YELLOW),
                    );
                    ui.horizontal(|ui| {
                        if ui.small_button("zaznacz wszystkie").clicked() {
                            items.iter_mut().for_each(|i| i.checked = true);
                        }
                        if ui.small_button("odznacz wszystkie").clicked() {
                            items.iter_mut().for_each(|i| i.checked = false);
                        }
                        if ui.small_button("tylko WYSOKIE+").clicked() {
                            items
                                .iter_mut()
                                .for_each(|i| i.checked = i.severity >= Severity::High);
                        }
                    });
                    ui.add_space(8.0);
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        for it in items.iter_mut() {
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut it.checked, "");
                                chip(ui, it.severity.short(), BG_VOID, threats::severity_color(it.severity));
                                ui.label(RichText::new(format!("{}:{}", it.ip, it.port)).color(NEON_CYAN).strong());
                                ui.label(RichText::new(&it.reason).color(TEXT_LIGHT));
                            });
                        }
                    });
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let n = items.iter().filter(|i| i.checked).count();
                        if small_button(ui, &format!("WERYFIKUJ ZAZNACZONE ({n})"), ERR_RED, n > 0) {
                            decision = Some(true);
                        }
                        if small_button(ui, "NIE TERAZ", DIM_VIOLET, true) {
                            decision = Some(false);
                        }
                    });
                });
            if modal.should_close() && decision.is_none() {
                decision = Some(false);
            }
            if let Some(go) = decision {
                let items = self.vui.prompt.take().unwrap_or_default();
                if go {
                    let keys = items
                        .into_iter()
                        .filter(|i| i.checked)
                        .map(|i| (i.ip, i.port))
                        .collect();
                    self.verify_many(keys, "po skanie");
                }
            }
        }

        let Some((ip, port)) = self.vui.detail else {
            return;
        };
        let Some(v) = self.verify_done.get(&(ip, port)).cloned() else {
            self.vui.detail = None;
            return;
        };
        let banner = self.banner_of(ip, port);
        let before = assess_port(port, banner.as_deref());
        let after = ver::reassess(port, banner.as_deref(), &v);
        let mut open = true;
        let mut rerun = false;
        egui::Window::new(format!("WERYFIKACJA // {ip}:{port}"))
            .open(&mut open)
            .default_size([760.0, 560.0])
            .collapsible(false)
            .frame(
                egui::Frame::new()
                    .fill(BG_PANEL)
                    .stroke(Stroke::new(1.5, status_color(&v)))
                    .inner_margin(Margin::same(14)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    chip(
                        ui,
                        &format!("{:?}", v.status).to_uppercase(),
                        BG_VOID,
                        status_color(&v),
                    );
                    ui.label(
                        RichText::new(v.summary())
                            .size(16.0)
                            .color(CYBER_YELLOW)
                            .strong(),
                    );
                });
                ui.label(
                    RichText::new(format!(
                        "narzędzia: {} · czas: {:.1?}",
                        v.tools.join(" + "),
                        v.took
                    ))
                    .small()
                    .color(DIM_VIOLET),
                );
                ui.add_space(8.0);
                egui::Grid::new("verify_kv")
                    .num_columns(2)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        let row = |ui: &mut Ui, k: &str, val: Option<String>| {
                            if let Some(val) = val.filter(|s| !s.is_empty()) {
                                kv_row(ui, k, val, TEXT_LIGHT);
                            }
                        };
                        row(ui, "USŁUGA", v.service.clone());
                        row(ui, "PRODUKT", v.product.clone());
                        row(ui, "BANNER", v.banner.clone());
                        row(ui, "HTTP", v.http_status.clone());
                        row(ui, "SERVER", v.http_server.clone());
                        if let Some(x) = &v.x11 {
                            row(ui, "X11", Some(format!("{x:?}")));
                        }
                        if let Some(t) = &v.tls {
                            row(ui, "TLS SUBJECT", Some(t.subject.clone()));
                            row(ui, "TLS ISSUER", Some(t.issuer.clone()));
                            row(ui, "WAŻNY DO", Some(t.not_after.clone()));
                            row(ui, "PROTOKÓŁ", Some(t.protocol.clone()));
                            if t.self_signed {
                                row(ui, "UWAGA", Some("certyfikat samopodpisany".into()));
                            }
                        }
                    });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("RYZYKO:").color(DIM_VIOLET));
                    threats::risk_chip(ui, &before);
                    ui.label(RichText::new("→").color(GRID_DIM));
                    threats::risk_chip(ui, &after);
                    ui.label(
                        RichText::new("(najedź, aby zobaczyć uzasadnienie)")
                            .small()
                            .color(GRID_DIM),
                    );
                });
                for f in after.iter().take(3) {
                    ui.label(
                        RichText::new(format!("{} — {}", f.severity.label(), f.title))
                            .color(threats::severity_color(f.severity))
                            .strong(),
                    );
                    ui.label(RichText::new(&f.why).color(TEXT_LIGHT));
                    ui.label(RichText::new(format!("➜ {}", f.advice)).color(ACID_GREEN));
                }
                ui.add_space(8.0);
                ui.label(
                    RichText::new("SUROWE WYNIKI SOND")
                        .color(NEON_MAGENTA)
                        .strong(),
                );
                egui::ScrollArea::vertical()
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for l in &v.log {
                            ui.label(RichText::new(l).monospace().color(DIM_VIOLET));
                        }
                    });
                ui.add_space(6.0);
                if small_button(ui, "↻ ZWERYFIKUJ PONOWNIE", NEON_CYAN, true) {
                    rerun = true;
                }
            });
        if !open {
            self.vui.detail = None;
        }
        if rerun {
            self.start_verify(ip, port);
        }
    }
}
