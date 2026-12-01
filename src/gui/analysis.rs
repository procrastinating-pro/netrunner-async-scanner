//! Widoki analityczne GUI: INVENTORY, TOPOLOGY (mapa sieci) i DIFF (porównania).
//!
//! Dane pochodzą z `async_scanner::inventory` — tego samego modułu, z którego korzysta
//! TUI, więc baza `inventory_db.json` i raporty są w pełni współdzielone.

use super::*;
use async_scanner::inventory::{
    build_asset_records, diff_snapshots, load_all_reports, load_inventory_db, render_diff_markdown,
    render_inventory_csv, render_inventory_markdown, save_inventory_db, subnet24, AssetRecord,
    DiffKind, InventoryDb, LoadedReport, NetworkDiff, NetworkSnapshot, INVENTORY_DB_FILE,
    ROLE_PRESETS,
};
use std::collections::BTreeMap;
use std::f32::consts::{PI, TAU};

// === STAN ===

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TopoGroup {
    Role,
    Vendor,
    Subnet,
}

impl TopoGroup {
    fn label(self) -> &'static str {
        match self {
            TopoGroup::Role => "ROLA",
            TopoGroup::Vendor => "PRODUCENT",
            TopoGroup::Subnet => "PODSIEĆ /24",
        }
    }
}

/// Źródło stanu „A” w porównaniu.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum DiffBase {
    Report(usize),
    /// Suma wszystkich raportów wcześniejszych niż B — „czy to kiedykolwiek widzieliśmy?”.
    History,
}

pub(super) struct AnalysisState {
    pub reports: Vec<LoadedReport>,
    pub db: InventoryDb,
    pub assets: Vec<AssetRecord>,

    pub inv_search: String,
    pub inv_online_only: bool,
    pub inv_role_filter: String,
    pub inv_selected: Option<String>,
    pub edit_for: Option<String>,
    pub edit_name: String,
    pub edit_role: String,
    pub edit_note: String,

    pub topo_group: TopoGroup,
    pub topo_zoom: f32,
    pub topo_pan: Vec2,
    pub topo_show_offline: bool,
    pub topo_selected: Option<String>,

    pub diff_base: DiffBase,
    pub diff_target: usize,
    pub diff_enabled: [bool; 7],
    pub diff_search: String,
    pub diff_cache: Option<((DiffBase, usize, usize), NetworkDiff)>,
}

impl Default for AnalysisState {
    fn default() -> Self {
        Self {
            reports: Vec::new(),
            db: InventoryDb::default(),
            assets: Vec::new(),
            inv_search: String::new(),
            inv_online_only: false,
            inv_role_filter: String::new(),
            inv_selected: None,
            edit_for: None,
            edit_name: String::new(),
            edit_role: String::new(),
            edit_note: String::new(),
            topo_group: TopoGroup::Role,
            topo_zoom: 1.0,
            topo_pan: Vec2::ZERO,
            topo_show_offline: true,
            topo_selected: None,
            diff_base: DiffBase::History,
            diff_target: 0,
            diff_enabled: [true; 7],
            diff_search: String::new(),
            diff_cache: None,
        }
    }
}

// === POMOCNICZE ===

pub(super) fn fmt_ts(ts: Option<u64>) -> String {
    ts.and_then(|t| chrono::DateTime::from_timestamp(t as i64, 0))
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "????-??-?? ??:??".into())
}

fn report_label(r: &LoadedReport) -> String {
    let hosts = r.report.active_hosts.len();
    let ports: usize = r.report.hosts.iter().map(|h| h.open_ports.len()).sum();
    format!("{}  ·  {hosts} węzłów · {ports} portów", fmt_ts(r.ts))
}

fn role_color(role: &str) -> Color32 {
    let r = role.to_ascii_uppercase();
    if r.contains("ROUTER") {
        CYBER_YELLOW
    } else if r.contains("INFRA") {
        NEON_CYAN
    } else if r.contains("SERVER") {
        ACID_GREEN
    } else if r.contains("NAS") {
        NEON_PURPLE
    } else if r.contains("WORKSTATION") {
        Color32::from_rgb(96, 165, 255)
    } else if r.contains("IOT") {
        WARN_AMBER
    } else if r.contains("PRINTER") {
        Color32::from_rgb(255, 128, 200)
    } else if r.contains("MOBILE") {
        Color32::from_rgb(120, 255, 230)
    } else {
        Color32::from_rgb(170, 166, 210)
    }
}

fn hash_color(s: &str) -> Color32 {
    const PALETTE: [Color32; 7] = [
        NEON_CYAN,
        NEON_MAGENTA,
        NEON_PURPLE,
        CYBER_YELLOW,
        ACID_GREEN,
        WARN_AMBER,
        Color32::from_rgb(96, 165, 255),
    ];
    let h = s
        .bytes()
        .fold(2166136261u32, |h, b| (h ^ b as u32).wrapping_mul(16777619));
    PALETTE[h as usize % PALETTE.len()]
}

fn hash01(s: &str) -> f32 {
    let h = s
        .bytes()
        .fold(2166136261u32, |h, b| (h ^ b as u32).wrapping_mul(16777619));
    (h % 10_000) as f32 / 10_000.0
}

fn diff_color(k: DiffKind) -> Color32 {
    match k {
        DiffKind::DeviceNew | DiffKind::PortOpened => ACID_GREEN,
        DiffKind::DeviceGone | DiffKind::PortClosed => ERR_RED,
        DiffKind::IpChanged | DiffKind::HostnameChanged => WARN_AMBER,
        DiffKind::BannerChanged => NEON_PURPLE,
    }
}

fn open_port_count(a: &AssetRecord) -> usize {
    a.ports.values().filter(|p| p.is_open_in_latest).count()
}

// === LOGIKA ===

impl GuiApp {
    pub(super) fn reports_path(&self) -> std::path::PathBuf {
        let d = self.reports_dir.trim();
        std::path::PathBuf::from(if d.is_empty() { "reports" } else { d })
    }

    pub(super) fn reload_analysis(&mut self) {
        let dir = self.reports_path();
        let a = &mut self.analysis;
        a.reports = load_all_reports(&dir);
        a.db = load_inventory_db(&dir.join(INVENTORY_DB_FILE));
        a.assets = build_asset_records(&a.reports, &a.db);
        async_scanner::inventory::refresh_vendors(&mut a.assets, &self.oui_db);
        a.diff_cache = None;
        let n = a.reports.len();
        a.diff_target = n.saturating_sub(1);
        a.diff_base = if n >= 2 {
            DiffBase::Report(n - 2)
        } else {
            DiffBase::History
        };
        if let Some(sel) = &a.inv_selected {
            if !a.assets.iter().any(|x| &x.key == sel) {
                a.inv_selected = None;
            }
        }
        a.edit_for = None;
    }

    fn filtered_assets(&self) -> Vec<usize> {
        let a = &self.analysis;
        let q = a.inv_search.trim().to_lowercase();
        a.assets
            .iter()
            .enumerate()
            .filter(|(_, x)| !a.inv_online_only || x.online_in_latest)
            .filter(|(_, x)| {
                a.inv_role_filter.is_empty() || x.effective_role() == a.inv_role_filter
            })
            .filter(|(_, x)| {
                q.is_empty()
                    || [
                        x.display_name(),
                        x.latest_ip.clone(),
                        x.mac.clone().unwrap_or_default(),
                        x.vendor.clone(),
                        x.effective_role(),
                        x.meta.note.clone(),
                    ]
                    .iter()
                    .any(|f| f.to_lowercase().contains(&q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn select_asset(&mut self, key: Option<String>) {
        self.analysis.inv_selected = key;
        self.analysis.edit_for = None;
    }

    fn save_asset_edit(&mut self) {
        let Some(key) = self.analysis.edit_for.clone() else {
            return;
        };
        let a = &mut self.analysis;
        let e = a.db.assets.entry(key).or_default();
        e.custom_name = a.edit_name.trim().to_string();
        e.role = a.edit_role.trim().to_string();
        e.note = a.edit_note.trim().to_string();
        let path = self.reports_path().join(INVENTORY_DB_FILE);
        match save_inventory_db(&path, &self.analysis.db) {
            Ok(()) => {
                let a = &mut self.analysis;
                a.assets = build_asset_records(&a.reports, &a.db);
                async_scanner::inventory::refresh_vendors(&mut a.assets, &self.oui_db);
                self.notify(format!("INV_SAVED // {}", path.display()), ACID_GREEN);
            }
            Err(e) => self.notify(format!("DB_WRITE_ERR // {e}"), ERR_RED),
        }
    }

    pub(super) fn export_text(&mut self, filename: &str, content: String) {
        let dir = self.reports_path();
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(filename);
        match std::fs::write(&path, content) {
            Ok(_) => self.notify(format!("SAVED // {}", path.display()), ACID_GREEN),
            Err(e) => self.notify(format!("EXPORT_ERR // {e}"), ERR_RED),
        }
    }

    fn base_label(&self) -> String {
        match self.analysis.diff_base {
            DiffBase::History => "∪ CAŁA HISTORIA przed B".into(),
            DiffBase::Report(i) => self
                .analysis
                .reports
                .get(i)
                .map(report_label)
                .unwrap_or_else(|| "—".into()),
        }
    }

    fn current_diff(&mut self) -> Option<NetworkDiff> {
        let a = &mut self.analysis;
        let target = a.reports.get(a.diff_target)?;
        let key = (a.diff_base, a.diff_target, a.reports.len());
        if let Some((k, d)) = &a.diff_cache {
            if *k == key {
                return Some(d.clone());
            }
        }
        let base_snap = match a.diff_base {
            DiffBase::Report(i) => NetworkSnapshot::from_report(&a.reports.get(i)?.report),
            DiffBase::History => {
                NetworkSnapshot::union(a.reports[..a.diff_target].iter().map(|r| &r.report))
            }
        };
        let d = diff_snapshots(&base_snap, &NetworkSnapshot::from_report(&target.report));
        a.diff_cache = Some((key, d.clone()));
        Some(d)
    }

    /// Najnowszy raport (przed B) starszy od B o co najmniej `secs`; inaczej najstarszy.
    fn report_older_than(&self, secs: u64) -> Option<usize> {
        let r = &self.analysis.reports;
        let t = self.analysis.diff_target;
        let tts = r.get(t)?.ts?;
        (0..t)
            .rev()
            .find(|&i| r[i].ts.is_some_and(|x| tts.saturating_sub(x) >= secs))
            .or(if t > 0 { Some(0) } else { None })
    }
}

// === WIDOKI ===

impl GuiApp {
    fn no_reports(&self, ui: &mut Ui) {
        ui.add_space(40.0);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("BRAK RAPORTÓW W KATALOGU")
                    .size(20.0)
                    .color(NEON_MAGENTA)
                    .strong(),
            );
            ui.label(
                RichText::new(format!(
                    "{}/ — wykonaj skan (JACK IN) i zapisz go przyciskiem EXPORT JSON",
                    self.reports_path().display()
                ))
                .color(DIM_VIOLET),
            );
        });
    }

    // ---------- INVENTORY ----------

    pub(super) fn draw_inventory(&mut self, ui: &mut Ui) {
        if self.analysis.reports.is_empty() {
            self.no_reports(ui);
            return;
        }
        let online = self
            .analysis
            .assets
            .iter()
            .filter(|a| a.online_in_latest)
            .count();
        ui.horizontal(|ui| {
            chip(
                ui,
                &format!("{} URZĄDZEŃ", self.analysis.assets.len()),
                BG_VOID,
                NEON_CYAN,
            );
            chip(ui, &format!("{online} ONLINE"), BG_VOID, ACID_GREEN);
            chip(
                ui,
                &format!("{} OFFLINE", self.analysis.assets.len() - online),
                TEXT_LIGHT,
                GRID_DIM,
            );
            chip(
                ui,
                &format!("{} RAPORTÓW", self.analysis.reports.len()),
                BG_VOID,
                NEON_PURPLE,
            );
            ui.add_space(12.0);
            ui.label(RichText::new("SZUKAJ").color(DIM_VIOLET));
            ui.add(
                egui::TextEdit::singleline(&mut self.analysis.inv_search)
                    .hint_text("IP, MAC, nazwa, producent, rola, notatka…")
                    .desired_width(260.0),
            );
            ui.checkbox(&mut self.analysis.inv_online_only, "tylko ONLINE");
            let roles: BTreeSet<String> = self
                .analysis
                .assets
                .iter()
                .map(|a| a.effective_role())
                .collect();
            egui::ComboBox::from_id_salt("role_filter")
                .selected_text(if self.analysis.inv_role_filter.is_empty() {
                    "każda rola".to_string()
                } else {
                    self.analysis.inv_role_filter.clone()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut self.analysis.inv_role_filter,
                        String::new(),
                        "każda rola",
                    );
                    for r in roles {
                        ui.selectable_value(&mut self.analysis.inv_role_filter, r.clone(), r);
                    }
                });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if small_button(ui, "EXPORT CSV", NEON_CYAN, true) {
                    let csv = render_inventory_csv(&self.analysis.assets);
                    self.export_text("network_inventory.csv", csv);
                }
                if small_button(ui, "EXPORT MD", ACID_GREEN, true) {
                    let md = render_inventory_markdown(
                        &self.analysis.assets,
                        self.analysis.reports.len(),
                    );
                    self.export_text("network_inventory.md", md);
                }
                if small_button(ui, "↻ RELOAD", WARN_AMBER, true) {
                    self.reload_analysis();
                    self.notify("INVENTORY // przeładowano raporty", NEON_CYAN);
                }
            });
        });
        ui.add_space(8.0);

        let h = ui.available_height();
        ui.horizontal_top(|ui| {
            let list_w = (ui.available_width() * 0.6).max(520.0);
            column(ui, Vec2::new(list_w, h), |ui| {
                neon_panel(ui, "ASSET_REGISTRY", NEON_CYAN, |ui| {
                    self.asset_table(ui, h - 52.0);
                });
            });
            column(ui, Vec2::new(ui.available_width() - 10.0, h), |ui| {
                neon_panel(ui, "NODE_DOSSIER", NEON_MAGENTA, |ui| {
                    ui.set_min_height(h - 52.0);
                    self.asset_details(ui, h - 52.0);
                });
            });
        });
    }

    fn asset_table(&mut self, ui: &mut Ui, h: f32) {
        let idx = self.filtered_assets();
        // kolumny: x-offset i nagłówek
        let cols: [(f32, &str); 7] = [
            (14.0, "NAZWA"),
            (0.25, "IP"),
            (0.40, "MAC"),
            (0.58, "PRODUCENT"),
            (0.76, "ROLA"),
            (0.885, "PORTY"),
            (0.95, "SKAN"),
        ];
        let w = ui.available_width();
        let colx = |i: usize| if i == 0 { cols[0].0 } else { cols[i].0 * w };

        let (hdr, _) = ui.allocate_exact_size(Vec2::new(w, 20.0), Sense::hover());
        for (i, (_, name)) in cols.iter().enumerate() {
            ui.painter().text(
                Pos2::new(hdr.left() + colx(i), hdr.center().y),
                Align2::LEFT_CENTER,
                name,
                FontId::new(12.0, FontFamily::Monospace),
                NEON_MAGENTA,
            );
        }
        ui.painter().line_segment(
            [hdr.left_bottom(), hdr.right_bottom()],
            Stroke::new(1.0, GRID_DIM),
        );

        let mut clicked: Option<String> = None;
        egui::ScrollArea::vertical()
            .id_salt("assets")
            .auto_shrink([false; 2])
            .max_height((h - 28.0).max(60.0))
            .min_scrolled_height((h - 28.0).max(60.0))
            .show(ui, |ui| {
                if idx.is_empty() {
                    ui.label(RichText::new("brak urządzeń dla tego filtra").color(DIM_VIOLET));
                }
                for (row, &i) in idx.iter().enumerate() {
                    let x = &self.analysis.assets[i];
                    let (r, resp) = ui.allocate_exact_size(Vec2::new(w, 26.0), Sense::click());
                    let selected = self.analysis.inv_selected.as_deref() == Some(x.key.as_str());
                    let p = ui.painter_at(r);
                    let bg = if selected {
                        BG_HIGHLIGHT
                    } else if resp.hovered() {
                        BG_RAISED
                    } else if row % 2 == 1 {
                        Color32::from_rgb(16, 19, 36)
                    } else {
                        BG_PANEL
                    };
                    p.rect_filled(r, 0.0, bg);
                    let role = x.effective_role();
                    let rc = role_color(&role);
                    if selected {
                        p.rect_filled(
                            Rect::from_min_size(r.min, Vec2::new(3.0, r.height())),
                            0.0,
                            CYBER_YELLOW,
                        );
                    }
                    let dot = if x.online_in_latest {
                        ACID_GREEN
                    } else {
                        GRID_DIM
                    };
                    p.circle_filled(Pos2::new(r.left() + 7.0, r.center().y), 4.0, dot);
                    let f = FontId::new(13.0, FontFamily::Monospace);
                    let txt = |col: usize, s: String, c: Color32| {
                        let max_chars = ((if col + 1 < cols.len() {
                            colx(col + 1)
                        } else {
                            w
                        }) - colx(col))
                            / 8.2;
                        let s: String = if s.chars().count() as f32 > max_chars {
                            s.chars()
                                .take(max_chars.max(2.0) as usize - 1)
                                .collect::<String>()
                                + "…"
                        } else {
                            s
                        };
                        p.text(
                            Pos2::new(r.left() + colx(col), r.center().y),
                            Align2::LEFT_CENTER,
                            s,
                            f.clone(),
                            c,
                        );
                    };
                    let name_c = if selected {
                        CYBER_YELLOW
                    } else if x.online_in_latest {
                        TEXT_LIGHT
                    } else {
                        DIM_VIOLET
                    };
                    txt(0, x.display_name(), name_c);
                    txt(1, x.latest_ip.clone(), NEON_CYAN);
                    txt(2, x.mac.clone().unwrap_or_else(|| "—".into()), DIM_VIOLET);
                    txt(3, x.vendor.clone(), TEXT_LIGHT);
                    txt(4, role, rc);
                    let open = open_port_count(x);
                    let ver = x.ports.values().filter(|p| p.verified.is_some()).count();
                    txt(
                        5,
                        if ver > 0 {
                            format!("{open} ✔{ver}")
                        } else {
                            open.to_string()
                        },
                        if open > 0 { NEON_MAGENTA } else { GRID_DIM },
                    );
                    txt(6, x.seen_count.to_string(), DIM_VIOLET);
                    if resp.clicked() {
                        clicked = Some(x.key.clone());
                    }
                }
            });
        if let Some(k) = clicked {
            let same = self.analysis.inv_selected.as_deref() == Some(k.as_str());
            self.select_asset(if same { None } else { Some(k) });
        }
    }

    fn asset_details(&mut self, ui: &mut Ui, h: f32) {
        let Some(key) = self.analysis.inv_selected.clone() else {
            ui.label(RichText::new("wybierz urządzenie z listy po lewej").color(DIM_VIOLET));
            ui.add_space(6.0);
            ui.label(
                RichText::new("tu edytujesz własną nazwę, rolę i notatkę — zapis trafia do inventory_db.json (wspólnej z TUI)")
                    .small()
                    .color(GRID_DIM),
            );
            return;
        };
        let Some(x) = self.analysis.assets.iter().find(|a| a.key == key).cloned() else {
            return;
        };
        if self.analysis.edit_for.as_deref() != Some(key.as_str()) {
            self.analysis.edit_for = Some(key.clone());
            self.analysis.edit_name = x.meta.custom_name.clone();
            self.analysis.edit_role = x.meta.role.clone();
            self.analysis.edit_note = x.meta.note.clone();
        }
        let ts_of = |name: &str| {
            self.analysis
                .reports
                .iter()
                .find(|r| r.filename == name)
                .and_then(|r| r.ts)
        };
        let (first_ts, last_ts) = (ts_of(&x.first_seen_report), ts_of(&x.last_seen_report));

        let ip = x.latest_ip.parse::<Ipv4Addr>().ok();
        let mut vaction: Option<super::verify_ui::VerifyAction> = None;
        egui::ScrollArea::vertical()
            .id_salt("dossier")
            .auto_shrink([false; 2])
            .max_height(h.max(60.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(x.display_name())
                            .size(20.0)
                            .color(CYBER_YELLOW)
                            .strong(),
                    );
                    if x.online_in_latest {
                        chip(ui, "ONLINE", BG_VOID, ACID_GREEN);
                    } else {
                        chip(ui, "OFFLINE", TEXT_LIGHT, GRID_DIM);
                    }
                    let role = x.effective_role();
                    chip(ui, &role, BG_VOID, role_color(&role));
                });
                ui.add_space(6.0);
                egui::Grid::new("dossier_kv")
                    .num_columns(2)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        kv_row(ui, "IP", x.latest_ip.clone(), NEON_CYAN);
                        if x.all_ips.len() > 1 {
                            kv_row(
                                ui,
                                "HISTORIA IP",
                                x.all_ips.iter().cloned().collect::<Vec<_>>().join(", "),
                                DIM_VIOLET,
                            );
                        }
                        kv_row(
                            ui,
                            "MAC",
                            x.mac.clone().unwrap_or_else(|| "—".into()),
                            TEXT_LIGHT,
                        );
                        kv_row(ui, "PRODUCENT", x.vendor.clone(), TEXT_LIGHT);
                        kv_row(
                            ui,
                            "HOSTNAME",
                            x.hostname.clone().unwrap_or_else(|| "—".into()),
                            TEXT_LIGHT,
                        );
                        kv_row(
                            ui,
                            "PIERWSZY RAZ",
                            if x.first_seen_report.is_empty() {
                                "— (znane tylko z weryfikacji usług)".to_string()
                            } else {
                                fmt_ts(first_ts)
                            },
                            DIM_VIOLET,
                        );
                        kv_row(
                            ui,
                            "OSTATNIO",
                            if x.last_seen_report.is_empty() {
                                "—".to_string()
                            } else {
                                fmt_ts(last_ts)
                            },
                            DIM_VIOLET,
                        );
                        kv_row(
                            ui,
                            "WIDZIANY",
                            format!("{} / {} skanów", x.seen_count, self.analysis.reports.len()),
                            NEON_PURPLE,
                        );
                    });

                ui.add_space(10.0);
                ui.label(RichText::new("PORTY").color(NEON_MAGENTA).strong());
                if x.ports.is_empty() {
                    ui.label(RichText::new("nigdy nie wykryto otwartych portów").color(DIM_VIOLET));
                }
                let verified_n = x.ports.values().filter(|p| p.verified.is_some()).count();
                if verified_n > 0 {
                    ui.label(
                        RichText::new(format!(
                            "✔ zweryfikowane usługi: {verified_n} / {} (zapisane w inventory_db.json)",
                            x.ports.len()
                        ))
                        .small()
                        .color(ACID_GREEN),
                    );
                }
                egui::Grid::new("dossier_ports")
                    .num_columns(5)
                    .spacing([14.0, 4.0])
                    .striped(true)
                    .show(ui, |ui| {
                        for p in x.ports.values() {
                            let (st, c) = if p.is_open_in_latest {
                                ("OPEN", ACID_GREEN)
                            } else {
                                ("hist", GRID_DIM)
                            };
                            ui.label(RichText::new(format!("{}/tcp", p.port)).color(c).strong());
                            // ryzyko: weryfikacja z tej sesji → zapisana w bazie → z numeru portu
                            let session = ip.and_then(|ip| self.verify_done.get(&(ip, p.port)));
                            let findings = match (session, &p.verified, ip) {
                                (Some(_), _, Some(ip)) => {
                                    self.findings_for(ip, p.port, p.banner.as_deref())
                                }
                                (None, Some(vs), _) if !vs.findings.is_empty() => vs.findings(p.port),
                                _ => async_scanner::security::assess_port(
                                    p.port,
                                    p.banner.as_deref(),
                                ),
                            };
                            super::threats::risk_chip(ui, &findings);
                            let svc = if p.service.is_empty() || p.service == "—" {
                                self.port_db.service_name(p.port)
                            } else {
                                p.service.clone()
                            };
                            ui.label(RichText::new(format!("{st} {svc}")).color(NEON_CYAN))
                                .on_hover_text(self.port_db.describe(p.port));
                            if let Some(a) = verified_cell(self, ui, ip, p) {
                                vaction = Some(a);
                            }
                            ui.label(
                                RichText::new(p.banner.as_deref().unwrap_or("—"))
                                    .color(CYBER_YELLOW),
                            );
                            ui.end_row();
                        }
                    });

                ui.add_space(12.0);
                ui.label(
                    RichText::new("EDYCJA OPERATORA")
                        .color(NEON_MAGENTA)
                        .strong(),
                );
                egui::Grid::new("dossier_edit")
                    .num_columns(2)
                    .spacing([14.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("NAZWA").color(DIM_VIOLET));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.analysis.edit_name)
                                .hint_text(
                                    x.hostname.clone().unwrap_or_else(|| x.latest_ip.clone()),
                                )
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();
                        ui.label(RichText::new("ROLA").color(DIM_VIOLET));
                        let auto = format!(
                            "(auto: {})",
                            async_scanner::inventory::infer_device_role(&x)
                        );
                        egui::ComboBox::from_id_salt("edit_role")
                            .width(260.0)
                            .selected_text(if self.analysis.edit_role.is_empty() {
                                auto.clone()
                            } else {
                                self.analysis.edit_role.clone()
                            })
                            .show_ui(ui, |ui| {
                                for r in ROLE_PRESETS {
                                    let label = if r.is_empty() {
                                        auto.clone()
                                    } else {
                                        r.to_string()
                                    };
                                    ui.selectable_value(
                                        &mut self.analysis.edit_role,
                                        r.to_string(),
                                        label,
                                    );
                                }
                            });
                        ui.end_row();
                        ui.label(RichText::new("NOTATKA").color(DIM_VIOLET));
                        ui.add(
                            egui::TextEdit::multiline(&mut self.analysis.edit_note)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();
                    });
                ui.add_space(8.0);
                let dirty = self.analysis.edit_name.trim() != x.meta.custom_name
                    || self.analysis.edit_role.trim() != x.meta.role
                    || self.analysis.edit_note.trim() != x.meta.note;
                ui.horizontal(|ui| {
                    if small_button(ui, "ZAPISZ DO INVENTORY", ACID_GREEN, dirty) {
                        self.save_asset_edit();
                    }
                    if small_button(ui, "POKAŻ NA MAPIE", NEON_CYAN, true) {
                        self.analysis.topo_selected = Some(key.clone());
                        self.tab = Tab::Topology;
                    }
                });
            });
        self.apply_verify_action(vaction);
    }

    // ---------- TOPOLOGY ----------

    pub(super) fn draw_topology(&mut self, ui: &mut Ui, t: f64) {
        if self.analysis.reports.is_empty() {
            self.no_reports(ui);
            return;
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new("GRUPUJ WG").color(DIM_VIOLET));
            for g in [TopoGroup::Role, TopoGroup::Vendor, TopoGroup::Subnet] {
                ui.selectable_value(&mut self.analysis.topo_group, g, g.label());
            }
            ui.add_space(10.0);
            ui.checkbox(&mut self.analysis.topo_show_offline, "pokaż OFFLINE");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if small_button(ui, "RESET WIDOKU", NEON_CYAN, true) {
                    self.analysis.topo_zoom = 1.0;
                    self.analysis.topo_pan = Vec2::ZERO;
                }
                ui.label(
                    RichText::new("przeciągnij = przesuń · kółko = zoom · klik = szczegóły")
                        .small()
                        .color(GRID_DIM),
                );
            });
        });
        ui.add_space(6.0);

        let rect = ui.available_rect_before_wrap();
        let resp = ui.allocate_rect(rect, Sense::click_and_drag());
        let a = &mut self.analysis;
        // --- układ (współrzędne świata) ---
        let assets: Vec<&AssetRecord> = a
            .assets
            .iter()
            .filter(|x| a.topo_show_offline || x.online_in_latest)
            .collect();
        let gw_idx = assets
            .iter()
            .position(|x| x.effective_role().contains("ROUTER"))
            .or_else(|| assets.iter().position(|x| x.latest_ip.ends_with(".1")));
        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, x) in assets.iter().enumerate() {
            if Some(i) == gw_idx {
                continue;
            }
            let g = match a.topo_group {
                TopoGroup::Role => x.effective_role(),
                TopoGroup::Vendor => {
                    let v = x.vendor.trim();
                    if v.is_empty() || v.starts_with("NO_") || v.starts_with("UNKNOWN") {
                        "NIEZNANY".to_string()
                    } else {
                        v.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
                    }
                }
                TopoGroup::Subnet => subnet24(&x.latest_ip),
            };
            groups.entry(g).or_default().push(i);
        }

        let ng = groups.len().max(1) as f32;
        let ring = 230.0 + 26.0 * ng;
        struct Node {
            pos: Pos2,
            idx: usize,
            hub: Pos2,
            color: Color32,
        }
        let mut nodes: Vec<Node> = Vec::new();
        let mut hubs: Vec<(String, Pos2, Color32, usize)> = Vec::new();
        for (gi, (name, members)) in groups.iter().enumerate() {
            let ang = -PI / 2.0 + TAU * gi as f32 / ng;
            let dir = Vec2::angled(ang);
            let hub = Pos2::ZERO + dir * ring;
            let gcolor = match a.topo_group {
                TopoGroup::Role => role_color(name),
                _ => hash_color(name),
            };
            hubs.push((name.clone(), hub, gcolor, members.len()));
            let n = members.len();
            let spread = (0.42 * n as f32).min(PI * 0.95);
            for (k, &i) in members.iter().enumerate() {
                let ring_no = k / 14;
                let k_in = k % 14;
                let n_in = (n - ring_no * 14).min(14);
                let local = if n_in <= 1 {
                    0.0
                } else {
                    -spread / 2.0 + spread * k_in as f32 / (n_in - 1) as f32
                };
                let r = 130.0 + 8.0 * n_in as f32 + 80.0 * ring_no as f32;
                nodes.push(Node {
                    pos: hub + Vec2::angled(ang + local) * r,
                    idx: i,
                    hub,
                    color: gcolor,
                });
            }
        }

        // automatyczne dopasowanie: cała mapa (z marginesem na etykiety) mieści się w widoku
        let mut bb = Rect::from_center_size(Pos2::ZERO, Vec2::splat(120.0));
        for n in &nodes {
            bb.extend_with(n.pos);
        }
        for (_, h, _, _) in &hubs {
            bb.extend_with(*h);
        }
        let bb = bb.expand(70.0);
        let fit = ((rect.width() - 40.0) / bb.width())
            .min((rect.height() - 40.0) / bb.height())
            .clamp(0.2, 1.4);
        let bc = bb.center();

        if resp.dragged() {
            a.topo_pan += resp.drag_delta();
        }
        if resp.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            let pinch = ui.input(|i| i.zoom_delta());
            let factor = (scroll * 0.0015).exp() * pinch;
            if (factor - 1.0).abs() > 1e-4 {
                let old_z = fit * a.topo_zoom;
                a.topo_zoom = (a.topo_zoom * factor).clamp(0.3, 6.0);
                let new_z = fit * a.topo_zoom;
                if let Some(mp) = resp.hover_pos() {
                    // zoom wokół kursora: punkt świata pod kursorem zostaje na miejscu
                    let w = (mp - rect.center() - a.topo_pan) / old_z;
                    a.topo_pan = mp - rect.center() - w * new_z;
                }
            }
        }

        let zoom = fit * a.topo_zoom;
        let center = rect.center() + a.topo_pan - (bc - Pos2::ZERO) * zoom;
        let to_screen = |p: Pos2| center + (p - Pos2::ZERO) * zoom;
        let p = ui.painter_at(rect);

        // --- tło radaru ---
        p.rect_filled(rect, 0.0, Color32::from_rgba_unmultiplied(7, 8, 16, 235));
        for k in 1..=6 {
            p.circle_stroke(
                to_screen(Pos2::ZERO),
                k as f32 * 120.0 * zoom,
                Stroke::new(1.0, Color32::from_rgba_unmultiplied(0, 240, 255, 14)),
            );
        }
        for k in 0..12 {
            let d = Vec2::angled(TAU * k as f32 / 12.0);
            p.line_segment(
                [
                    to_screen(Pos2::ZERO),
                    to_screen(Pos2::ZERO) + d * 760.0 * zoom,
                ],
                Stroke::new(1.0, Color32::from_rgba_unmultiplied(0, 240, 255, 8)),
            );
        }
        let sweep = (t as f32 * 0.6) % TAU;
        let radar_r = 900.0 * zoom;
        for k in 0..10 {
            let a0 = sweep - (k + 1) as f32 * 0.045;
            let a1 = sweep - k as f32 * 0.045;
            let pts = vec![
                to_screen(Pos2::ZERO),
                to_screen(Pos2::ZERO) + Vec2::angled(a0) * radar_r,
                to_screen(Pos2::ZERO) + Vec2::angled(a1) * radar_r,
            ];
            p.add(Shape::convex_polygon(
                pts,
                Color32::from_rgba_unmultiplied(255, 42, 109, (10 - k) as u8 * 3),
                Stroke::NONE,
            ));
        }
        p.line_segment(
            [
                to_screen(Pos2::ZERO),
                to_screen(Pos2::ZERO) + Vec2::angled(sweep) * radar_r,
            ],
            Stroke::new(1.5, Color32::from_rgba_unmultiplied(255, 42, 109, 90)),
        );

        // --- krawędzie ---
        let gw_pos = to_screen(Pos2::ZERO);
        for (_, hub, c, _) in &hubs {
            let h = to_screen(*hub);
            p.line_segment(
                [gw_pos, h],
                Stroke::new(6.0 * zoom.sqrt(), c.gamma_multiply(0.12)),
            );
            p.line_segment([gw_pos, h], Stroke::new(2.0, c.gamma_multiply(0.8)));
        }
        for n in &nodes {
            let x = assets[n.idx];
            let (a_pos, b_pos) = (to_screen(n.hub), to_screen(n.pos));
            if x.online_in_latest {
                p.line_segment(
                    [a_pos, b_pos],
                    Stroke::new(1.2, n.color.gamma_multiply(0.55)),
                );
                // pakiet biegnący po łączu
                let ph = ((t as f32 * 0.35 + hash01(&x.key)) % 1.0).clamp(0.0, 1.0);
                p.circle_filled(a_pos + (b_pos - a_pos) * ph, 2.2, n.color);
            } else {
                p.extend(Shape::dashed_line(
                    &[a_pos, b_pos],
                    Stroke::new(1.0, GRID_DIM),
                    5.0,
                    5.0,
                ));
            }
        }
        // pakiety na magistrali gateway→hub
        for (name, hub, c, _) in &hubs {
            let h = to_screen(*hub);
            let ph = (t as f32 * 0.25 + hash01(name)) % 1.0;
            p.circle_filled(gw_pos + (h - gw_pos) * ph, 3.0, *c);
        }

        // --- węzły ---
        let small = FontId::new(11.0, FontFamily::Monospace);
        let mid = FontId::new(12.5, FontFamily::Monospace);
        let show_labels = zoom > 0.55;
        let hover = resp.hover_pos();
        let mut hovered: Option<usize> = None;
        let selected_key = a.topo_selected.clone();

        for (name, hub, c, count) in &hubs {
            let h = to_screen(*hub);
            let r = 16.0 * zoom.sqrt();
            let hex: Vec<Pos2> = (0..6)
                .map(|k| h + Vec2::angled(TAU * k as f32 / 6.0 + PI / 6.0) * r)
                .collect();
            p.add(Shape::convex_polygon(
                hex.clone(),
                BG_PANEL,
                Stroke::new(2.0, *c),
            ));
            p.text(h, Align2::CENTER_CENTER, count.to_string(), mid.clone(), *c);
            p.text(
                h + Vec2::new(0.0, r + 10.0),
                Align2::CENTER_TOP,
                name,
                mid.clone(),
                *c,
            );
        }

        for n in &nodes {
            let x = assets[n.idx];
            let s = to_screen(n.pos);
            let open = open_port_count(x);
            let r = (6.0 + (open.min(10) as f32) * 0.9) * zoom.sqrt();
            let col = if x.online_in_latest {
                n.color
            } else {
                GRID_DIM
            };
            let is_sel = selected_key.as_deref() == Some(x.key.as_str());
            if x.online_in_latest {
                p.circle_filled(s, r + 5.0, col.gamma_multiply(0.15));
            }
            p.circle_filled(s, r, BG_VOID);
            p.circle_stroke(s, r, Stroke::new(2.0, col));
            p.circle_filled(s, r * 0.45, col);
            if is_sel {
                let pulse = 4.0 + 3.0 * (t as f32 * 5.0).sin().abs();
                p.circle_stroke(s, r + pulse, Stroke::new(2.0, CYBER_YELLOW));
            }
            if hover.is_some_and(|hp| hp.distance(s) <= r + 4.0) {
                hovered = Some(n.idx);
            }
            if show_labels {
                // etykieta na zewnątrz grupy — kierunek od huba do węzła
                let dir = (n.pos - n.hub).normalized();
                let right = dir.x >= 0.0;
                let (anchor, off) = (
                    if right {
                        Align2::LEFT_CENTER
                    } else {
                        Align2::RIGHT_CENTER
                    },
                    Vec2::new(if right { r + 6.0 } else { -(r + 6.0) }, 0.0),
                );
                let name: String = x.display_name().chars().take(22).collect();
                let show_ip = zoom > 0.9 && name != x.latest_ip;
                let text = if show_ip {
                    format!("{name}\n{}", x.latest_ip)
                } else {
                    name
                };
                p.text(
                    s + off,
                    anchor,
                    text,
                    small.clone(),
                    if x.online_in_latest {
                        TEXT_LIGHT
                    } else {
                        DIM_VIOLET
                    },
                );
            }
        }

        // --- rdzeń sieci (gateway lub wirtualny "LAN CORE") ---
        let core_r = 24.0 * zoom.sqrt();
        let pulse = 1.0 + 0.08 * (t as f32 * 3.0).sin();
        p.circle_filled(
            gw_pos,
            core_r * 1.8 * pulse,
            CYBER_YELLOW.gamma_multiply(0.08),
        );
        p.circle_filled(gw_pos, core_r, BG_PANEL);
        p.circle_stroke(gw_pos, core_r, Stroke::new(3.0, CYBER_YELLOW));
        p.circle_stroke(
            gw_pos,
            core_r * 0.7,
            Stroke::new(1.0, CYBER_YELLOW.gamma_multiply(0.6)),
        );
        let (core_name, core_ip) = match gw_idx {
            Some(i) => (assets[i].display_name(), assets[i].latest_ip.clone()),
            None => ("LAN CORE".to_string(), String::new()),
        };
        p.text(
            gw_pos,
            Align2::CENTER_CENTER,
            "GW",
            FontId::new(14.0, FontFamily::Monospace),
            CYBER_YELLOW,
        );
        p.text(
            gw_pos + Vec2::new(0.0, core_r + 6.0),
            Align2::CENTER_TOP,
            core_name,
            mid.clone(),
            CYBER_YELLOW,
        );
        if !core_ip.is_empty() {
            p.text(
                gw_pos + Vec2::new(0.0, core_r + 21.0),
                Align2::CENTER_TOP,
                core_ip,
                small.clone(),
                DIM_VIOLET,
            );
        }
        if gw_idx.is_some() && hover.is_some_and(|hp| hp.distance(gw_pos) <= core_r) {
            hovered = gw_idx;
        }

        // --- legenda ---
        let mut ly = rect.top() + 12.0;
        p.text(
            Pos2::new(rect.left() + 12.0, ly),
            Align2::LEFT_TOP,
            format!("NET_MAP // {} węzłów · {} grup", assets.len(), hubs.len()),
            mid.clone(),
            NEON_CYAN,
        );
        ly += 20.0;
        for (txt, c) in [
            ("● online", ACID_GREEN),
            ("○ offline (przerywane łącze)", GRID_DIM),
            ("rozmiar = liczba otwartych portów", DIM_VIOLET),
        ] {
            p.text(
                Pos2::new(rect.left() + 12.0, ly),
                Align2::LEFT_TOP,
                txt,
                small.clone(),
                c,
            );
            ly += 15.0;
        }
        paint_brackets(&p, rect.shrink(2.0), NEON_CYAN, 18.0);

        // --- interakcja ---
        if resp.clicked() {
            a.topo_selected = hovered.map(|i| assets[i].key.clone());
        }
        let sel_asset = a
            .topo_selected
            .as_ref()
            .and_then(|k| assets.iter().find(|x| &x.key == k))
            .map(|x| (*x).clone());
        let hover_asset = hovered.map(|i| assets[i].clone());

        if let Some(x) = hover_asset {
            if let Some(hp) = hover {
                info_card(&p, hp + Vec2::new(16.0, 16.0), &x, rect, false);
            }
        }
        if let Some(x) = sel_asset {
            let pos = Pos2::new(rect.right() - 330.0, rect.top() + 12.0);
            info_card(&p, pos, &x, rect, true);
            // przycisk otwarcia w Inventory
            let btn = Rect::from_min_size(pos + Vec2::new(10.0, 168.0), Vec2::new(300.0, 26.0));
            let br = ui.interact(btn, ui.scope_id().with("open_inv"), Sense::click());
            p.rect_filled(
                btn,
                0.0,
                if br.hovered() {
                    NEON_CYAN
                } else {
                    NEON_CYAN.gamma_multiply(0.75)
                },
            );
            p.text(
                btn.center(),
                Align2::CENTER_CENTER,
                "OTWÓRZ W INVENTORY ▶",
                mid,
                BG_VOID,
            );
            if br.clicked() {
                self.select_asset(Some(x.key.clone()));
                self.tab = Tab::Inventory;
            }
        }
    }

    // ---------- DIFF ----------

    pub(super) fn draw_diff(&mut self, ui: &mut Ui) {
        let n = self.analysis.reports.len();
        if n == 0 {
            self.no_reports(ui);
            return;
        }

        neon_panel(ui, "COMPARE // WYBÓR STANÓW", NEON_CYAN, |ui| {
            egui::Grid::new("diff_sel")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("A  BAZA").color(NEON_PURPLE).strong());
                    let base_text = self.base_label();
                    egui::ComboBox::from_id_salt("diff_a")
                        .width(560.0)
                        .selected_text(base_text)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.analysis.diff_base,
                                DiffBase::History,
                                "∪ CAŁA HISTORIA przed B (czy to kiedykolwiek widzieliśmy?)",
                            );
                            for (i, r) in self.analysis.reports.iter().enumerate().rev() {
                                ui.selectable_value(
                                    &mut self.analysis.diff_base,
                                    DiffBase::Report(i),
                                    report_label(r),
                                );
                            }
                        });
                    ui.end_row();
                    ui.label(RichText::new("B  CEL").color(NEON_MAGENTA).strong());
                    let t_label = self
                        .analysis
                        .reports
                        .get(self.analysis.diff_target)
                        .map(report_label)
                        .unwrap_or_default();
                    egui::ComboBox::from_id_salt("diff_b")
                        .width(560.0)
                        .selected_text(t_label)
                        .show_ui(ui, |ui| {
                            for (i, r) in self.analysis.reports.iter().enumerate().rev() {
                                ui.selectable_value(
                                    &mut self.analysis.diff_target,
                                    i,
                                    report_label(r),
                                );
                            }
                        });
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("SZYBKO:").color(DIM_VIOLET));
                let last = n - 1;
                if small_button(ui, "OSTATNI ↔ POPRZEDNI", NEON_CYAN, n >= 2) {
                    self.analysis.diff_target = last;
                    self.analysis.diff_base = DiffBase::Report(last - 1);
                }
                if small_button(ui, "OSTATNI ↔ PIERWSZY", NEON_CYAN, n >= 2) {
                    self.analysis.diff_target = last;
                    self.analysis.diff_base = DiffBase::Report(0);
                }
                if small_button(ui, "OSTATNI ↔ ≥24H TEMU", NEON_CYAN, n >= 2) {
                    self.analysis.diff_target = last;
                    if let Some(i) = self.report_older_than(86_400) {
                        self.analysis.diff_base = DiffBase::Report(i);
                    }
                }
                if small_button(ui, "OSTATNI ↔ ≥7 DNI TEMU", NEON_CYAN, n >= 2) {
                    self.analysis.diff_target = last;
                    if let Some(i) = self.report_older_than(7 * 86_400) {
                        self.analysis.diff_base = DiffBase::Report(i);
                    }
                }
                if small_button(ui, "OSTATNI ↔ CAŁA HISTORIA", NEON_PURPLE, true) {
                    self.analysis.diff_target = last;
                    self.analysis.diff_base = DiffBase::History;
                }
                let can_swap = matches!(self.analysis.diff_base, DiffBase::Report(_));
                if small_button(ui, "⇄ ZAMIEŃ A/B", CYBER_YELLOW, can_swap) {
                    if let DiffBase::Report(i) = self.analysis.diff_base {
                        self.analysis.diff_base = DiffBase::Report(self.analysis.diff_target);
                        self.analysis.diff_target = i;
                    }
                }
            });

            // ostrzeżenia o porównywalności
            let target = &self.analysis.reports[self.analysis.diff_target];
            if let DiffBase::Report(i) = self.analysis.diff_base {
                let base = &self.analysis.reports[i];
                if i == self.analysis.diff_target {
                    ui.label(RichText::new("⚠ A i B to ten sam raport").color(WARN_AMBER));
                } else if base.ts > target.ts {
                    ui.label(
                        RichText::new("⚠ A jest nowszy niż B — kierunek zmian jest odwrócony")
                            .color(WARN_AMBER),
                    );
                }
                if let (Some(pa), Some(pb)) = (&base.report.port_spec, &target.report.port_spec) {
                    if pa != pb {
                        ui.label(
                            RichText::new(format!(
                                "⚠ różne zakresy portów (A: {pa} · B: {pb}) — „zamknięte” porty mogą wynikać tylko z węższego skanu"
                            ))
                            .color(WARN_AMBER),
                        );
                    }
                }
            } else if self.analysis.diff_target == 0 {
                ui.label(RichText::new("ℹ B to najstarszy raport — historia przed nim jest pusta, wszystko będzie „nowe”").color(DIM_VIOLET));
            }
        });
        ui.add_space(8.0);

        let Some(diff) = self.current_diff() else {
            return;
        };

        // karty podsumowania (klik = włącz/wyłącz kategorię)
        ui.horizontal_wrapped(|ui| {
            for (ki, kind) in DiffKind::ALL.iter().enumerate() {
                let c = diff_color(*kind);
                let on = self.analysis.diff_enabled[ki];
                let cnt = diff.count(*kind);
                let size = Vec2::new(150.0, 58.0);
                let (r, resp) = ui.allocate_exact_size(size, Sense::click());
                let p = ui.painter();
                p.rect_filled(r, 0.0, if on { BG_PANEL } else { BG_VOID });
                p.rect_stroke(
                    r,
                    0.0,
                    Stroke::new(
                        if resp.hovered() { 2.0 } else { 1.0 },
                        if on { c } else { GRID_DIM },
                    ),
                    StrokeKind::Inside,
                );
                p.rect_filled(
                    Rect::from_min_size(r.min, Vec2::new(4.0, r.height())),
                    0.0,
                    if on { c } else { GRID_DIM },
                );
                p.text(
                    r.left_top() + Vec2::new(14.0, 8.0),
                    Align2::LEFT_TOP,
                    format!("{} {}", kind.sign(), cnt),
                    FontId::new(22.0, FontFamily::Monospace),
                    if on { c } else { GRID_DIM },
                );
                p.text(
                    r.left_bottom() + Vec2::new(14.0, -8.0),
                    Align2::LEFT_BOTTOM,
                    kind.label(),
                    FontId::new(10.5, FontFamily::Monospace),
                    if on { TEXT_LIGHT } else { GRID_DIM },
                );
                if resp
                    .on_hover_text("kliknij, aby pokazać/ukryć tę kategorię")
                    .clicked()
                {
                    self.analysis.diff_enabled[ki] = !on;
                }
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let dd = diff.target_devices as i64 - diff.base_devices as i64;
            let dp = diff.target_ports as i64 - diff.base_ports as i64;
            ui.label(
                RichText::new(format!(
                    "URZĄDZENIA  A {} → B {} ({dd:+})     PORTY  A {} → B {} ({dp:+})",
                    diff.base_devices, diff.target_devices, diff.base_ports, diff.target_ports
                ))
                .color(TEXT_LIGHT),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if small_button(ui, "EXPORT DIFF MD", ACID_GREEN, true) {
                    let base = self.base_label();
                    let target = self
                        .analysis
                        .reports
                        .get(self.analysis.diff_target)
                        .map(report_label)
                        .unwrap_or_default();
                    let md = render_diff_markdown(&diff, &base, &target);
                    let name = format!("diff_report_{}.md", report::unix_now());
                    self.export_text(&name, md);
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.analysis.diff_search)
                        .hint_text("filtr: IP, MAC, port, banner…")
                        .desired_width(240.0),
                );
            });
        });
        ui.add_space(6.0);

        let q = self.analysis.diff_search.trim().to_lowercase();
        let rows: Vec<_> = diff
            .entries
            .iter()
            .filter(|e| {
                let ki = DiffKind::ALL.iter().position(|k| *k == e.kind).unwrap_or(0);
                self.analysis.diff_enabled[ki]
            })
            .filter(|e| {
                q.is_empty()
                    || e.device.to_lowercase().contains(&q)
                    || e.detail.to_lowercase().contains(&q)
            })
            .collect();
        let h = ui.available_height();
        neon_panel(
            ui,
            &format!("CHANGESET ({} / {})", rows.len(), diff.entries.len()),
            NEON_MAGENTA,
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("diff_rows")
                    .auto_shrink([false; 2])
                    .max_height((h - 52.0).max(60.0))
                    .min_scrolled_height((h - 52.0).max(60.0))
                    .show(ui, |ui| {
                        if diff.entries.is_empty() {
                            ui.label(
                                RichText::new("✔ brak różnic między A i B")
                                    .color(ACID_GREEN)
                                    .strong(),
                            );
                        }
                        for e in rows {
                            let c = diff_color(e.kind);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(" {} ", e.kind.sign()))
                                        .color(BG_VOID)
                                        .background_color(c)
                                        .strong(),
                                );
                                ui.add_sized(
                                    [190.0, 18.0],
                                    egui::Label::new(
                                        RichText::new(e.kind.label()).color(c).small(),
                                    ),
                                );
                                ui.label(RichText::new(&e.device).color(TEXT_LIGHT));
                                ui.label(RichText::new("▸").color(GRID_DIM));
                                ui.label(RichText::new(&e.detail).color(
                                    if matches!(e.kind, DiffKind::DeviceGone | DiffKind::PortClosed)
                                    {
                                        DIM_VIOLET
                                    } else {
                                        CYBER_YELLOW
                                    },
                                ));
                            });
                        }
                    });
            },
        );
    }
}

/// Karta informacyjna węzła rysowana na mapie (podpowiedź lub zaznaczenie).
fn info_card(p: &egui::Painter, pos: Pos2, x: &AssetRecord, bounds: Rect, pinned: bool) {
    let w = 320.0;
    let h = if pinned { 204.0 } else { 150.0 };
    let mut r = Rect::from_min_size(pos, Vec2::new(w, h));
    if r.right() > bounds.right() - 4.0 {
        r = r.translate(Vec2::new(bounds.right() - 4.0 - r.right(), 0.0));
    }
    if r.bottom() > bounds.bottom() - 4.0 {
        r = r.translate(Vec2::new(0.0, bounds.bottom() - 4.0 - r.bottom()));
    }
    let role = x.effective_role();
    let c = role_color(&role);
    p.rect_filled(r, 0.0, Color32::from_rgba_unmultiplied(13, 15, 30, 245));
    p.rect_stroke(r, 0.0, Stroke::new(1.0, c), StrokeKind::Inside);
    p.rect_filled(Rect::from_min_size(r.min, Vec2::new(w, 3.0)), 0.0, c);
    paint_brackets(p, r, c, 10.0);
    let f = FontId::new(12.5, FontFamily::Monospace);
    let mut y = r.top() + 12.0;
    let mut line = |txt: String, col: Color32, big: bool| {
        p.text(
            Pos2::new(r.left() + 12.0, y),
            Align2::LEFT_TOP,
            txt,
            if big {
                FontId::new(16.0, FontFamily::Monospace)
            } else {
                f.clone()
            },
            col,
        );
        y += if big { 24.0 } else { 17.0 };
    };
    let name: String = x.display_name().chars().take(30).collect();
    line(name, CYBER_YELLOW, true);
    line(
        format!(
            "{}  {}",
            if x.online_in_latest {
                "● ONLINE"
            } else {
                "○ OFFLINE"
            },
            role
        ),
        if x.online_in_latest {
            ACID_GREEN
        } else {
            DIM_VIOLET
        },
        false,
    );
    line(format!("IP   {}", x.latest_ip), NEON_CYAN, false);
    line(
        format!("MAC  {}", x.mac.as_deref().unwrap_or("—")),
        TEXT_LIGHT,
        false,
    );
    let vendor: String = x.vendor.chars().take(34).collect();
    line(format!("VEND {vendor}"), TEXT_LIGHT, false);
    let ports: Vec<String> = x
        .ports
        .values()
        .filter(|p| p.is_open_in_latest)
        .map(|p| p.port.to_string())
        .collect();
    let ports_txt = if ports.is_empty() {
        "—".to_string()
    } else {
        let s = ports.join(",");
        if s.len() > 34 {
            format!("{}…", &s[..33])
        } else {
            s
        }
    };
    line(format!("PORT {ports_txt}"), NEON_MAGENTA, false);
    if pinned && !x.meta.note.is_empty() {
        let note: String = x.meta.note.chars().take(36).collect();
        line(format!("NOTE {note}"), DIM_VIOLET, false);
    }
}

/// Komórka „WERYFIKACJA” w panelu urządzenia: wynik z tej sesji, zapisany wynik z bazy
/// albo przycisk weryfikacji.
fn verified_cell(
    app: &GuiApp,
    ui: &mut Ui,
    ip: Option<Ipv4Addr>,
    p: &async_scanner::inventory::PortSnapshot,
) -> Option<super::verify_ui::VerifyAction> {
    use super::verify_ui::VerifyAction;
    if let Some(ip) = ip {
        let k = (ip, p.port);
        if app.vui.pending.contains_key(&k) || app.verify_done.contains_key(&k) {
            return app.verify_cell(ui, ip, p.port);
        }
    }
    let mut action = None;
    ui.horizontal(|ui| {
        if let Some(v) = &p.verified {
            let color = match v.status.as_str() {
                "Identified" => ACID_GREEN,
                "TcpWrapped" => NEON_PURPLE,
                _ => DIM_VIOLET,
            };
            let text: String = v.summary.chars().take(30).collect();
            ui.label(RichText::new(format!("✔ {text}")).color(color))
                .on_hover_ui(|ui| {
                    ui.set_max_width(460.0);
                    ui.label(RichText::new(&v.summary).color(color).strong());
                    ui.label(
                        RichText::new(format!(
                            "zweryfikowano: {} · IP {} · {}",
                            fmt_ts(Some(v.verified_at)),
                            v.ip,
                            v.tools.join(" + ")
                        ))
                        .small()
                        .color(DIM_VIOLET),
                    );
                    for (k, val) in [
                        ("usługa", &v.service),
                        ("produkt", &v.product),
                        ("HTTP Server", &v.http_server),
                        ("X11", &v.x11),
                        ("TLS Subject", &v.tls_subject),
                        ("TLS Issuer", &v.tls_issuer),
                        ("TLS ważny do", &v.tls_not_after),
                    ] {
                        if let Some(val) = val.as_deref().filter(|s| !s.is_empty()) {
                            ui.label(RichText::new(format!("{k}: {val}")).color(TEXT_LIGHT));
                        }
                    }
                    for f in v.findings.iter().take(2) {
                        ui.label(
                            RichText::new(format!("{} — {}", f.severity, f.title))
                                .color(CYBER_YELLOW),
                        );
                    }
                });
            ui.label(
                RichText::new(fmt_ts(Some(v.verified_at)))
                    .small()
                    .color(GRID_DIM),
            );
            if let Some(ip) = ip {
                if ui
                    .small_button("↻")
                    .on_hover_text("zweryfikuj ponownie")
                    .clicked()
                {
                    action = Some(VerifyAction::Start(ip, p.port));
                }
            }
        } else {
            if let Some(note) = &p.verified_note {
                ui.label(RichText::new(format!("✔ {note}")).color(ACID_GREEN))
                    .on_hover_text("wynik z raportu JSON");
            }
            if let Some(ip) = ip {
                let b = egui::Button::new(RichText::new("Zweryfikuj").small().color(NEON_CYAN))
                    .stroke(Stroke::new(1.0, NEON_CYAN.gamma_multiply(0.6)))
                    .fill(BG_RAISED);
                if ui
                    .add(b)
                    .on_hover_text(format!(
                        "sprawdź usługę na {ip}:{} (urządzenie musi być osiągalne)",
                        p.port
                    ))
                    .clicked()
                {
                    action = Some(VerifyAction::Start(ip, p.port));
                }
            }
        }
    });
    action
}

impl GuiApp {
    /// Klucz urządzenia dla IP: MAC z bieżącego skanu → rekord Inventory o tym IP → `IP:…`.
    fn device_key_for(&self, ip: Ipv4Addr) -> String {
        if let Some(h) = self.active_hosts.iter().find(|h| h.ip == ip) {
            return async_scanner::inventory::normalize_device_key(
                h.mac.as_deref(),
                &ip.to_string(),
            );
        }
        let ips = ip.to_string();
        if let Some(a) = self.analysis.assets.iter().find(|a| a.latest_ip == ips) {
            return a.key.clone();
        }
        async_scanner::inventory::normalize_device_key(None, &ips)
    }

    /// Zapisuje wynik weryfikacji do inventory_db.json i odświeża Inventory.
    pub(super) fn persist_verification(
        &mut self,
        v: &async_scanner::verify::Verification,
        findings: &[async_scanner::security::Finding],
    ) {
        let key = self.device_key_for(v.ip);
        let rec = async_scanner::inventory::VerifiedService::from_verification(v, findings);
        // bieżąca wersja z dysku — żeby nie nadpisać zmian zrobionych w międzyczasie w TUI
        let path = self.reports_path().join(INVENTORY_DB_FILE);
        if path.exists() {
            self.analysis.db = load_inventory_db(&path);
        }
        if !self.analysis.db.record_verification(&key, v.port, rec) {
            return;
        }
        match save_inventory_db(&path, &self.analysis.db) {
            Ok(()) => {
                let a = &mut self.analysis;
                a.assets = build_asset_records(&a.reports, &a.db);
                async_scanner::inventory::refresh_vendors(&mut a.assets, &self.oui_db);
            }
            Err(e) => self.notify(format!("INV_WRITE_ERR // {e}"), ERR_RED),
        }
    }
}
