//! GUI głębokiej weryfikacji usług: przycisk przy porcie, okno szczegółów,
//! tryb ręczny / z pytaniem / automatyczny po skanie.
//!
//! Weryfikacje działają w tle na runtime tokio (max `MAX_PARALLEL` naraz, bo nmap jest
//! ciężki), a wyniki wracają kanałem — GUI nigdy nie czeka na proces zewnętrzny.

use super::*;
use async_scanner::security::{assess_port, Finding, Severity};
use async_scanner::verify::{
    self as ver, Tools, Verification, VerifyOptions, VerifyStatus, X11Access,
};
use std::collections::HashMap;
use tokio::sync::Semaphore;

const MAX_PARALLEL: usize = 3;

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
    pub tools: Tools,
    pub use_nmap: bool,
    pub use_openssl: bool,
    pub pending: HashMap<(Ipv4Addr, u16), Instant>,
    tx: mpsc::UnboundedSender<Verification>,
    rx: mpsc::UnboundedReceiver<Verification>,
    sem: Arc<Semaphore>,
    pub prompt: Option<Vec<PromptItem>>,
    pub detail: Option<(Ipv4Addr, u16)>,
}

impl VerifyUi {
    pub fn new(tools: Tools) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            mode: VerifyMode::Ask,
            use_nmap: tools.nmap,
            use_openssl: tools.openssl,
            tools,
            pending: HashMap::new(),
            tx,
            rx,
            sem: Arc::new(Semaphore::new(MAX_PARALLEL)),
            prompt: None,
            detail: None,
        }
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
    fn banner_of(&self, ip: Ipv4Addr, port: u16) -> Option<String> {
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
        let key = (ip, port);
        if self.vui.pending.contains_key(&key) {
            return;
        }
        self.vui.pending.insert(key, Instant::now());
        let opts = VerifyOptions {
            use_nmap: self.vui.use_nmap && self.vui.tools.nmap,
            use_openssl: self.vui.use_openssl && self.vui.tools.openssl,
        };
        let tools: Vec<&str> = [("nmap", opts.use_nmap), ("openssl", opts.use_openssl)]
            .into_iter()
            .filter_map(|(n, on)| on.then_some(n))
            .collect();
        self.push_log(
            LogKind::Info,
            format!(
                "VERIFY   {ip}:{port} — start (sondy wbudowane{}{})",
                if tools.is_empty() { "" } else { " + " },
                tools.join(" + ")
            ),
        );
        let (tx, sem) = (self.vui.tx.clone(), Arc::clone(&self.vui.sem));
        self.rt.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let v = ver::verify_port(ip, port, opts).await;
            let _ = tx.send(v);
        });
    }

    /// Odbiera zakończone weryfikacje (wywoływane co klatkę).
    pub(super) fn poll_verifications(&mut self) {
        while let Ok(v) = self.vui.rx.try_recv() {
            let key = (v.ip, v.port);
            self.vui.pending.remove(&key);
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
            self.verify_done.insert(key, v);
        }
    }

    /// Porty z oceną ≥ WYSOKIE, jeszcze niezweryfikowane.
    fn high_risk_unverified(&self) -> Vec<PromptItem> {
        let mut v: Vec<PromptItem> = self
            .open_ports
            .iter()
            .filter(|e| !self.verify_done.contains_key(&(e.host, e.port)))
            .filter_map(|e| {
                let f = assess_port(e.port, e.banner.as_deref())
                    .into_iter()
                    .next()?;
                (f.severity >= Severity::High).then_some(PromptItem {
                    ip: e.host,
                    port: e.port,
                    reason: f.title,
                    severity: f.severity,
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

    /// Reakcja na koniec skanu zgodnie z ustawionym trybem.
    pub(super) fn after_scan_risk_check(&mut self) {
        let list = self.high_risk_unverified();
        if list.is_empty() {
            return;
        }
        match self.vui.mode {
            VerifyMode::Manual => {}
            VerifyMode::Auto => {
                self.push_log(
                    LogKind::Warn,
                    format!(
                        "AUTO_VERIFY // {} portów wysokiego ryzyka — weryfikuję",
                        list.len()
                    ),
                );
                for it in list {
                    self.start_verify(it.ip, it.port);
                }
            }
            VerifyMode::Ask => self.vui.prompt = Some(list),
        }
    }

    // ---------- WIDŻETY ----------

    pub(super) fn draw_verify_settings(&mut self, ui: &mut Ui) {
        neon_panel(ui, "DEEP_VERIFY", ERR_RED, |ui| {
            ui.label(
                RichText::new("po skanie, dla portów WYSOKIE/KRYTYCZNE:")
                    .small()
                    .color(DIM_VIOLET),
            );
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.vui.mode, VerifyMode::Manual, "RĘCZNIE");
                ui.selectable_value(&mut self.vui.mode, VerifyMode::Ask, "PYTAJ");
                ui.selectable_value(&mut self.vui.mode, VerifyMode::Auto, "AUTOMATYCZNIE");
            });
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
                    "openssl — brak w systemie"
                },
                "Subject/Issuer/ważność certyfikatu dla usług szyfrowanych (np. 443, 8883).",
            );
            ui.label(
                RichText::new("zawsze: banner, HTTP, wykrycie TLS, handshake X11, tcpwrapped")
                    .small()
                    .color(GRID_DIM),
            );
            if !self.vui.pending.is_empty() {
                ui.label(
                    RichText::new(format!("⟳ w toku: {}", self.vui.pending.len()))
                        .color(CYBER_YELLOW),
                );
            }
        });
    }

    /// Komórka „WERYFIKACJA” w tabeli portów. Zwraca akcję do wykonania po rysowaniu.
    pub(super) fn verify_cell(&self, ui: &mut Ui, ip: Ipv4Addr, port: u16) -> Option<VerifyAction> {
        if let Some(t0) = self.vui.pending.get(&(ip, port)) {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(12.0).color(CYBER_YELLOW));
                ui.label(
                    RichText::new(format!("weryfikuję… {}s", t0.elapsed().as_secs()))
                        .color(CYBER_YELLOW),
                );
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
                    ui.label(RichText::new("⚠ WYKRYTO PORTY WYSOKIEGO RYZYKA").size(18.0).color(ERR_RED).strong());
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Czy uruchomić głęboką weryfikację, aby potwierdzić usługi?")
                            .color(TEXT_LIGHT),
                    );
                    ui.label(
                        RichText::new("Ocena „wysokie” wynika z numeru portu — weryfikacja sprawdzi, co naprawdę na nim działa i zaktualizuje poziom zagrożenia.")
                            .small()
                            .color(DIM_VIOLET),
                    );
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
                    for it in items.into_iter().filter(|i| i.checked) {
                        self.start_verify(it.ip, it.port);
                    }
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
