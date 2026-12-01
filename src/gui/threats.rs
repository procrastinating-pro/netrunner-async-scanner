//! Zakładka THREATS: audyt bezpieczeństwa otwartych portów (bieżący skan lub dowolny raport).

use super::*;
use async_scanner::security::{assess_port, Finding, Severity};

pub(super) fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => ERR_RED,
        Severity::High => NEON_MAGENTA,
        Severity::Medium => WARN_AMBER,
        Severity::Low => CYBER_YELLOW,
        Severity::Info => DIM_VIOLET,
    }
}

/// Mały kolorowy znacznik poziomu ryzyka z podpowiedzią (dlaczego + co zrobić).
pub(super) fn risk_chip(ui: &mut Ui, findings: &[Finding]) {
    let Some(top) = findings.first() else {
        ui.label(RichText::new("—").color(GRID_DIM));
        return;
    };
    let c = severity_color(top.severity);
    let resp = ui.label(
        RichText::new(format!(" {} ", top.severity.short()))
            .color(BG_VOID)
            .background_color(c)
            .strong(),
    );
    resp.on_hover_ui(|ui| {
        ui.set_max_width(460.0);
        for f in findings {
            ui.label(
                RichText::new(format!("{} — {}", f.severity.label(), f.title))
                    .color(severity_color(f.severity))
                    .strong(),
            );
            ui.label(RichText::new(&f.why).color(TEXT_LIGHT));
            ui.label(RichText::new(format!("➜ {}", f.advice)).color(ACID_GREEN));
            ui.add_space(4.0);
        }
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ThreatSource {
    LiveScan,
    Report(usize),
}

pub(super) struct ThreatState {
    pub source: ThreatSource,
    pub min: Severity,
}

impl Default for ThreatState {
    fn default() -> Self {
        Self {
            source: ThreatSource::LiveScan,
            min: Severity::Low,
        }
    }
}

struct Row {
    ip: String,
    name: String,
    port: u16,
    finding: Finding,
}

impl GuiApp {
    fn threat_rows(&self) -> (Vec<Row>, String) {
        let mut rows = Vec::new();
        let label;
        match self.threats.source {
            ThreatSource::LiveScan => {
                label = if self.scan_target_label.is_empty() {
                    "bieżący skan (brak danych)".to_string()
                } else {
                    format!("bieżący skan · {}", self.scan_target_label)
                };
                for e in &self.open_ports {
                    let name = self
                        .active_hosts
                        .iter()
                        .find(|h| h.ip == e.host)
                        .and_then(|h| h.hostname.clone())
                        .unwrap_or_default();
                    for f in self.findings_for(e.host, e.port, e.banner.as_deref()) {
                        rows.push(Row {
                            ip: e.host.to_string(),
                            name: name.clone(),
                            port: e.port,
                            finding: f,
                        });
                    }
                }
            }
            ThreatSource::Report(i) => {
                let Some(r) = self.analysis.reports.get(i) else {
                    return (rows, "—".into());
                };
                label = format!("raport {}", analysis::fmt_ts(r.ts));
                for h in &r.report.hosts {
                    for p in &h.open_ports {
                        for f in assess_port(p.port, p.banner.as_deref()) {
                            rows.push(Row {
                                ip: h.ip.clone(),
                                name: h.hostname.clone().unwrap_or_default(),
                                port: p.port,
                                finding: f,
                            });
                        }
                    }
                }
            }
        }
        rows.sort_by(|a, b| {
            b.finding
                .severity
                .cmp(&a.finding.severity)
                .then_with(|| a.ip.cmp(&b.ip))
                .then(a.port.cmp(&b.port))
        });
        (rows, label)
    }

    pub(super) fn threat_counts(&self) -> [usize; 5] {
        let mut c = [0usize; 5];
        for e in &self.open_ports {
            if let Some(f) = self
                .findings_for(e.host, e.port, e.banner.as_deref())
                .first()
            {
                c[f.severity as usize] += 1;
            }
        }
        c
    }

    pub(super) fn draw_threats(&mut self, ui: &mut Ui) {
        // źródło: bieżący skan albo dowolny zapisany raport
        ui.horizontal(|ui| {
            ui.label(RichText::new("ŹRÓDŁO").color(DIM_VIOLET));
            let cur = match self.threats.source {
                ThreatSource::LiveScan => "BIEŻĄCY SKAN".to_string(),
                ThreatSource::Report(i) => self
                    .analysis
                    .reports
                    .get(i)
                    .map(|r| format!("RAPORT {}", analysis::fmt_ts(r.ts)))
                    .unwrap_or_default(),
            };
            egui::ComboBox::from_id_salt("threat_src")
                .width(300.0)
                .selected_text(cur)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut self.threats.source,
                        ThreatSource::LiveScan,
                        "BIEŻĄCY SKAN",
                    );
                    for (i, r) in self.analysis.reports.iter().enumerate().rev() {
                        ui.selectable_value(
                            &mut self.threats.source,
                            ThreatSource::Report(i),
                            format!("RAPORT {}", analysis::fmt_ts(r.ts)),
                        );
                    }
                });
            ui.add_space(14.0);
            ui.label(RichText::new("POKAŻ OD").color(DIM_VIOLET));
            for s in [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ] {
                ui.selectable_value(&mut self.threats.min, s, s.label());
            }
        });
        ui.add_space(8.0);

        let (rows, label) = self.threat_rows();
        let mut per = [0usize; 5];
        for r in &rows {
            per[r.finding.severity as usize] += 1;
        }

        ui.horizontal(|ui| {
            for s in Severity::ALL_DESC {
                let c = severity_color(s);
                let n = per[s as usize];
                let (r, resp) = ui.allocate_exact_size(Vec2::new(150.0, 58.0), Sense::click());
                let p = ui.painter();
                let active = s >= self.threats.min;
                p.rect_filled(r, 0.0, if active { BG_PANEL } else { BG_VOID });
                p.rect_stroke(
                    r,
                    0.0,
                    Stroke::new(1.0, if active { c } else { GRID_DIM }),
                    StrokeKind::Inside,
                );
                p.rect_filled(
                    Rect::from_min_size(r.min, Vec2::new(4.0, r.height())),
                    0.0,
                    c,
                );
                p.text(
                    r.left_top() + Vec2::new(14.0, 8.0),
                    Align2::LEFT_TOP,
                    n.to_string(),
                    FontId::new(22.0, FontFamily::Monospace),
                    if n > 0 { c } else { GRID_DIM },
                );
                p.text(
                    r.left_bottom() + Vec2::new(14.0, -8.0),
                    Align2::LEFT_BOTTOM,
                    s.label(),
                    FontId::new(11.0, FontFamily::Monospace),
                    TEXT_LIGHT,
                );
                if resp
                    .on_hover_text("kliknij: pokaż od tego poziomu")
                    .clicked()
                {
                    self.threats.min = s;
                }
            }
            ui.add_space(12.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(&label).color(DIM_VIOLET));
                if small_button(ui, "EXPORT AUDYT MD", ACID_GREEN, !rows.is_empty()) {
                    let md = threats_markdown(&rows, &label, self.threats.min);
                    self.export_text(&format!("security_audit_{}.md", report::unix_now()), md);
                }
            });
        });
        ui.add_space(8.0);

        let shown: Vec<&Row> = rows
            .iter()
            .filter(|r| r.finding.severity >= self.threats.min)
            .collect();
        let h = ui.available_height();
        let live = self.threats.source == ThreatSource::LiveScan;
        let mut action = None;
        neon_panel(
            ui,
            &format!("THREAT_FEED ({})", shown.len()),
            ERR_RED,
            |ui| {
                egui::ScrollArea::vertical()
                .id_salt("threat_feed")
                .auto_shrink([false; 2])
                .max_height((h - 52.0).max(60.0))
                .min_scrolled_height((h - 52.0).max(60.0))
                .show(ui, |ui| {
                    if rows.is_empty() {
                        ui.label(RichText::new("brak otwartych portów do oceny — uruchom skan lub wybierz raport").color(DIM_VIOLET));
                    } else if shown.is_empty() {
                        ui.label(RichText::new("✔ brak ostrzeżeń na wybranym poziomie").color(ACID_GREEN).strong());
                    }
                    for r in shown {
                        let c = severity_color(r.finding.severity);
                        let resp = egui::Frame::new()
                            .fill(BG_RAISED)
                            .stroke(Stroke::new(1.0, c.gamma_multiply(0.6)))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    chip(ui, r.finding.severity.label(), BG_VOID, c);
                                    ui.label(RichText::new(format!("{}:{}", r.ip, r.port)).color(NEON_CYAN).strong());
                                    if !r.name.is_empty() {
                                        ui.label(RichText::new(&r.name).color(TEXT_LIGHT));
                                    }
                                    ui.label(RichText::new(self.port_db.service_name(r.port)).color(DIM_VIOLET));
                                    ui.label(RichText::new("▸").color(GRID_DIM));
                                    ui.label(RichText::new(&r.finding.title).color(c).strong());
                                });
                                ui.label(RichText::new(&r.finding.why).color(TEXT_LIGHT));
                                ui.label(RichText::new(format!("➜ {}", r.finding.advice)).color(ACID_GREEN));
                                if live {
                                    if let Ok(ip) = r.ip.parse::<Ipv4Addr>() {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new("WERYFIKACJA:").small().color(DIM_VIOLET));
                                            if let Some(a) = self.verify_cell(ui, ip, r.port) {
                                                action = Some(a);
                                            }
                                        });
                                    }
                                }
                            });
                        ui.painter().rect_filled(
                            Rect::from_min_size(resp.response.rect.min, Vec2::new(3.0, resp.response.rect.height())),
                            0.0,
                            c,
                        );
                        ui.add_space(6.0);
                    }
                });
            },
        );
        self.apply_verify_action(action);
    }
}

fn threats_markdown(rows: &[Row], label: &str, min: Severity) -> String {
    let mut md = format!(
        "# NetRunner — audyt bezpieczeństwa\n\n- **Źródło:** {label}\n- **Poziom od:** {}\n\n> Ocena heurystyczna na podstawie numerów portów i bannerów — traktuj jako listę rzeczy do sprawdzenia.\n\n",
        min.label()
    );
    for s in Severity::ALL_DESC.into_iter().filter(|s| *s >= min) {
        let items: Vec<&Row> = rows.iter().filter(|r| r.finding.severity == s).collect();
        if items.is_empty() {
            continue;
        }
        md.push_str(&format!("## {} ({})\n\n", s.label(), items.len()));
        for r in items {
            md.push_str(&format!(
                "### {}:{} {} — {}\n\n{}\n\n**Zalecenie:** {}\n\n",
                r.ip,
                r.port,
                if r.name.is_empty() {
                    String::new()
                } else {
                    format!("({})", r.name)
                },
                r.finding.title,
                r.finding.why,
                r.finding.advice
            ));
        }
    }
    md
}
