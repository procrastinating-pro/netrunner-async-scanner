//! Baza portów TCP: nazwy, opisy i częstość występowania.
//!
//! Źródła:
//! - nmap `nmap-services` — nazwa usługi i „open-frequency” (jak często port bywa otwarty)
//! - IANA Service Name and Transport Protocol Port Number Registry — oficjalne opisy
//!
//! Ręcznie dobrane, czytelne nazwy z `engine::identify_service` mają pierwszeństwo.

use crate::dbcache::{self, Origin};
use crate::engine::identify_service;
use std::collections::HashMap;
use std::sync::Arc;

pub const NMAP_SERVICES_URL: &str =
    "https://raw.githubusercontent.com/nmap/nmap/master/nmap-services";
pub const IANA_PORTS_CSV: &str =
    "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv";

#[derive(Clone, Debug, Default)]
pub struct PortInfo {
    pub name: Arc<str>,
    pub description: Arc<str>,
    /// Ułamek hostów w Internecie z tym portem otwartym (dane nmap); 0 = brak danych.
    pub freq: f32,
}

#[derive(Clone, Debug, Default)]
pub struct PortDb {
    map: HashMap<u16, PortInfo>,
    pub source: String,
    pub detail: String,
}

impl PortDb {
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn get(&self, port: u16) -> Option<&PortInfo> {
        self.map.get(&port)
    }

    /// Najlepsza krótka nazwa usługi: ręczna → nmap/IANA → „—”.
    pub fn service_name(&self, port: u16) -> String {
        let curated = identify_service(port);
        if curated != "—" {
            return curated.to_string();
        }
        match self.map.get(&port) {
            Some(i) if !i.name.is_empty() => i.name.to_string(),
            _ => "—".to_string(),
        }
    }

    /// Pełny opis do podpowiedzi: nazwa, opis IANA/nmap i popularność.
    pub fn describe(&self, port: u16) -> String {
        let Some(i) = self.map.get(&port) else {
            return format!("{port}/tcp — brak w bazach IANA/nmap (port niestandardowy)");
        };
        let name = if i.name.is_empty() {
            "nieznana usługa"
        } else {
            &i.name
        };
        let mut s = format!("{port}/tcp  {name}");
        if !i.description.is_empty() {
            s.push_str(&format!(" — {}", i.description));
        }
        if i.freq > 0.0 {
            s.push_str(&format!(
                "  (otwarty u ~{:.3}% hostów wg nmap)",
                i.freq * 100.0
            ));
        }
        s
    }
}

fn parse_nmap_services(map: &mut HashMap<u16, PortInfo>, content: &str) -> usize {
    let mut n = 0;
    for line in content.lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(name), Some(pp)) = (cols.next(), cols.next()) else {
            continue;
        };
        let Some(port) = pp.strip_suffix("/tcp").and_then(|p| p.parse::<u16>().ok()) else {
            continue;
        };
        let freq = cols
            .next()
            .and_then(|f| f.trim().parse::<f32>().ok())
            .unwrap_or(0.0);
        let comment = cols
            .next()
            .map(|c| c.trim_start_matches('#').trim())
            .unwrap_or("");
        let e = map.entry(port).or_default();
        if name != "unknown" {
            e.name = Arc::from(name);
        }
        e.freq = e.freq.max(freq);
        if e.description.is_empty() && !comment.is_empty() {
            e.description = Arc::from(comment);
        }
        n += 1;
    }
    n
}

fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// IANA CSV: `Service Name,Port Number,Transport Protocol,Description,...`.
/// Opisy bywają wieloliniowe w cudzysłowach — sklejamy rekordy do zamknięcia cudzysłowu.
fn parse_iana_csv(map: &mut HashMap<u16, PortInfo>, content: &str) -> usize {
    let mut n = 0;
    let mut record = String::new();
    for line in content.lines().skip(1) {
        if !record.is_empty() {
            record.push(' ');
        }
        record.push_str(line);
        if record.matches('"').count() % 2 == 1 {
            continue; // rekord trwa w następnej linii
        }
        let f = csv_fields(&record);
        record.clear();
        if f.len() < 4 || f[2].trim() != "tcp" {
            continue;
        }
        let (name, desc) = (f[0].trim(), f[3].trim());
        if desc.eq_ignore_ascii_case("reserved") || desc.eq_ignore_ascii_case("unassigned") {
            continue;
        }
        let range = f[1].trim();
        let (a, b) = match range.split_once('-') {
            Some((a, b)) => (a.parse::<u16>(), b.parse::<u16>()),
            None => (range.parse::<u16>(), range.parse::<u16>()),
        };
        let (Ok(a), Ok(b)) = (a, b) else { continue };
        if b < a || b - a > 128 {
            continue; // pomijamy szerokie zakresy (np. dynamiczne)
        }
        for port in a..=b {
            let e = map.entry(port).or_default();
            if e.name.is_empty() && !name.is_empty() {
                e.name = Arc::from(name);
            }
            // IANA ma pierwszeństwo dla opisu (oficjalny), nmap — dla nazwy i częstości
            if !desc.is_empty() {
                e.description = Arc::from(desc);
            }
            n += 1;
        }
    }
    n
}

pub async fn load_or_download_port_db(force: bool) -> PortDb {
    let max_age = dbcache::DEFAULT_MAX_AGE;
    let (nmap, iana) = tokio::join!(
        dbcache::fetch_cached("nmap-services", NMAP_SERVICES_URL, max_age, force, |s| {
            s.len() > 100_000 && s.contains("/tcp")
        }),
        dbcache::fetch_cached("iana-ports.csv", IANA_PORTS_CSV, max_age, force, |s| {
            s.starts_with("Service Name,Port Number")
        }),
    );
    let mut map = HashMap::new();
    let mut sources = Vec::new();
    let mut errors = Vec::new();
    let mut stale = false;
    for (r, label, parse) in [
        (
            &nmap,
            "nmap",
            parse_nmap_services as fn(&mut HashMap<u16, PortInfo>, &str) -> usize,
        ),
        (&iana, "IANA", parse_iana_csv),
    ] {
        match r {
            Ok((c, origin)) => {
                if parse(&mut map, c) > 0 {
                    sources.push(label);
                }
                stale |= *origin == Origin::StaleCache;
            }
            Err(e) => errors.push(e.clone()),
        }
    }
    PortDb {
        map,
        source: if sources.is_empty() {
            "none".into()
        } else {
            sources.join("+")
        },
        detail: if !errors.is_empty() {
            errors.join("; ")
        } else if stale {
            "offline — użyto starszej kopii".into()
        } else {
            String::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_nmap_and_iana() {
        let mut m = HashMap::new();
        parse_nmap_services(
            &mut m,
            "# comment\nssh\t22/tcp\t0.182286\t# Secure Shell Login\nssh\t22/udp\t0.003905\n\
             iphone-sync\t62078/tcp\t0.000752\t# Apple iPhone sync\n",
        );
        parse_iana_csv(
            &mut m,
            "Service Name,Port Number,Transport Protocol,Description,Assignee\n\
             ssh,22,tcp,The Secure Shell (SSH) Protocol,x\n\
             x11,6000-6063,tcp,\"X Window\nSystem\",y\n",
        );
        let db = PortDb {
            map: m,
            ..Default::default()
        };
        assert_eq!(
            &*db.get(22).unwrap().description,
            "The Secure Shell (SSH) Protocol"
        );
        assert!(db.get(22).unwrap().freq > 0.18);
        assert_eq!(&*db.get(6001).unwrap().name, "x11");
        assert_eq!(db.service_name(62078), "iphone-sync");
        assert_eq!(db.service_name(22), "SSH");
    }
}
