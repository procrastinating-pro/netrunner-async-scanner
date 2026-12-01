//! Baza producentów MAC (OUI) z wielu źródeł i dopasowaniem najdłuższego prefiksu.
//!
//! Źródła (łączone, w kolejności ważności):
//! 1. IEEE Registration Authority — oficjalne CSV: MA-L (/24), MA-M (/28), MA-S (/36)
//! 2. Wireshark `manuf` — IEEE + bloki /28 /36, IAB/CID i wpisy spoza IEEE
//! 3. nmap `nmap-mac-prefixes` / pliki systemowe — awaryjnie, bez sieci
//!
//! Dodatkowo rozpoznawane są adresy lokalnie administrowane (losowe MAC telefonów,
//! maszyny wirtualne, kontenery), których z definicji nie ma w żadnym rejestrze.

use crate::dbcache::{self, Origin};
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;

pub const IEEE_MAL_CSV: &str = "https://standards-oui.ieee.org/oui/oui.csv";
pub const IEEE_MAM_CSV: &str = "https://standards-oui.ieee.org/oui28/mam.csv";
pub const IEEE_MAS_CSV: &str = "https://standards-oui.ieee.org/oui36/oui36.csv";
pub const WIRESHARK_MANUF: &str = "https://www.wireshark.org/download/automated/data/manuf";
pub const NMAP_MAC_PREFIXES_URL: &str =
    "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OuiDbState {
    Loading,
    Ready,
    Missing,
}

/// Prefiks MAC o długości 24, 28 lub 36 bitów (wyrównany do lewej w 48-bitowej liczbie).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Prefix {
    bits: u8,
    value: u64,
}

#[derive(Clone, Debug)]
pub struct OuiDatabase {
    pub state: OuiDbState,
    map: HashMap<Prefix, Arc<str>>,
    pub source: String,
    pub detail: String,
}

/// Wynik rozpoznania adresu MAC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacKind {
    /// Globalnie unikalny adres z rejestru IEEE.
    Vendor(String),
    /// Globalny, ale prefiks nieznany w bazie.
    UnknownVendor(String),
    /// Lokalnie administrowany: losowy/prywatny MAC (telefony, Wi-Fi privacy), VM, kontenery.
    LocallyAdministered(String),
    Invalid,
}

pub fn mac_to_u64(mac: &str) -> Option<u64> {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return None;
    }
    u64::from_str_radix(&hex, 16).ok()
}

fn prefix_of(mac: u64, bits: u8) -> Prefix {
    Prefix {
        bits,
        value: mac >> (48 - bits as u32) << (48 - bits as u32),
    }
}

impl OuiDatabase {
    pub fn loading() -> Self {
        Self {
            state: OuiDbState::Loading,
            map: HashMap::new(),
            source: "net".to_string(),
            detail: "Synchronizacja baz OUI…".to_string(),
        }
    }

    pub fn missing(detail: impl Into<String>) -> Self {
        Self {
            state: OuiDbState::Missing,
            map: HashMap::new(),
            source: "none".to_string(),
            detail: detail.into(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn insert(&mut self, p: Prefix, vendor: &str, overwrite: bool) {
        let v = vendor.trim();
        if v.is_empty() {
            return;
        }
        if overwrite || !self.map.contains_key(&p) {
            self.map.insert(p, Arc::from(v));
        }
    }

    /// Najdłuższe dopasowanie prefiksu: /36 → /28 → /24.
    pub fn vendor_of(&self, mac: u64) -> Option<&str> {
        [36u8, 28, 24]
            .into_iter()
            .find_map(|b| self.map.get(&prefix_of(mac, b)).map(|s| s.as_ref()))
    }

    pub fn classify(&self, mac: &str) -> MacKind {
        let Some(m) = mac_to_u64(mac) else {
            return MacKind::Invalid;
        };
        let first = (m >> 40) as u8;
        if first & 0x02 != 0 {
            return MacKind::LocallyAdministered(local_mac_hint(m).to_string());
        }
        match self.vendor_of(m) {
            Some(v) => MacKind::Vendor(v.to_string()),
            None => MacKind::UnknownVendor(format!(
                "{:02X}:{:02X}:{:02X}",
                first,
                (m >> 32) as u8,
                (m >> 24) as u8
            )),
        }
    }

    /// Tekstowa etykieta producenta używana w raportach i UI.
    pub fn lookup_vendor(&self, mac: &str) -> String {
        match self.classify(mac) {
            MacKind::Vendor(v) => v,
            MacKind::LocallyAdministered(hint) => hint,
            MacKind::UnknownVendor(p) if self.state != OuiDbState::Ready => {
                format!("NO_OUI_DB [{p}]")
            }
            MacKind::UnknownVendor(p) => format!("UNKNOWN_OUI [{p}]"),
            MacKind::Invalid => "INVALID_MAC".to_string(),
        }
    }
}

/// Podpowiedź dla adresów lokalnie administrowanych (nie występują w żadnym rejestrze).
fn local_mac_hint(m: u64) -> &'static str {
    let p16 = (m >> 32) as u16;
    let p24 = (m >> 24) as u32;
    match () {
        _ if p16 == 0x0242 => "Docker container (LAA)",
        _ if p24 == 0x525400 => "QEMU/KVM VM (LAA)",
        _ if p24 == 0x0A0027 => "VirtualBox host-only (LAA)",
        _ => "Prywatny/losowy MAC (LAA) — telefon/tablet/laptop",
    }
}

/// Czy etykieta producenta oznacza losowy/prywatny MAC.
pub fn is_private_mac_label(vendor: &str) -> bool {
    vendor.starts_with("Prywatny/losowy MAC")
}

// === PARSERY ===

/// Minimalny parser jednej linii CSV z obsługą cudzysłowów.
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

/// IEEE CSV: `Registry,Assignment,Organization Name,Organization Address`.
/// Assignment ma 6 (MA-L), 7 (MA-M) lub 9 (MA-S) cyfr hex.
fn parse_ieee_csv(db: &mut OuiDatabase, content: &str) -> usize {
    let mut n = 0;
    for line in content.lines().skip(1) {
        let f = csv_fields(line);
        if f.len() < 3 {
            continue;
        }
        let a = f[1].trim();
        let bits = match a.len() {
            6 => 24,
            7 => 28,
            9 => 36,
            _ => continue,
        };
        let Ok(v) = u64::from_str_radix(a, 16) else {
            continue;
        };
        let name = f[2].trim();
        if name.eq_ignore_ascii_case("private") {
            continue;
        }
        db.insert(
            Prefix {
                bits,
                value: v << (48 - bits as u32),
            },
            name,
            true,
        );
        n += 1;
    }
    n
}

/// Wireshark `manuf`: `00:1B:C5:00:00/36<TAB>Short<TAB>Long name`, bez maski = /24.
/// Format nmap: `001BC5 Vendor` — też obsługiwany (fallback).
fn parse_manuf_like(db: &mut OuiDatabase, content: &str, overwrite: bool) -> usize {
    let mut n = 0;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (prefix_raw, rest) = match line.split_once(['\t', ' ']) {
            Some(x) => x,
            None => continue,
        };
        let (hex_part, mask) = match prefix_raw.split_once('/') {
            Some((h, m)) => (h, m.parse::<u8>().ok()),
            None => (prefix_raw, None),
        };
        let hex: String = hex_part.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() < 6 || hex.len() > 12 {
            continue;
        }
        let bits = mask.unwrap_or(24);
        if ![24u8, 28, 36].contains(&bits) {
            continue;
        }
        let padded = format!("{hex:0<12}");
        let Ok(full) = u64::from_str_radix(&padded, 16) else {
            continue;
        };
        // kolumny: Short \t Long (Wireshark) lub sama nazwa (nmap)
        let cols: Vec<&str> = rest
            .split('\t')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let vendor = cols.get(1).or(cols.first()).copied().unwrap_or("");
        db.insert(prefix_of(full, bits), vendor, overwrite);
        n += 1;
    }
    n
}

/// Format starszego `oui.txt` IEEE: `00-1B-C5   (hex)   Vendor`.
fn parse_ieee_txt(db: &mut OuiDatabase, content: &str) -> usize {
    let mut n = 0;
    for line in content.lines() {
        if let Some((left, right)) = line.split_once("(hex)") {
            if let Some(v) = mac_to_u64(&format!("{}000000", left.trim().replace('-', ""))) {
                db.insert(prefix_of(v, 24), right, false);
                n += 1;
            }
        }
    }
    n
}

fn looks_like_ieee_csv(s: &str) -> bool {
    s.starts_with("Registry,Assignment") && s.len() > 10_000
}

fn looks_like_manuf(s: &str) -> bool {
    s.len() > 100_000 && s.lines().filter(|l| !l.starts_with('#')).take(50).count() >= 50
}

/// Ładuje i łączy wszystkie źródła. `force` wymusza pobranie mimo świeżego cache.
pub async fn load_or_download_oui_db(force: bool) -> OuiDatabase {
    let max_age = dbcache::DEFAULT_MAX_AGE;
    let (mal, mam, mas, ws) = tokio::join!(
        dbcache::fetch_cached(
            "ieee_ma-l.csv",
            IEEE_MAL_CSV,
            max_age,
            force,
            looks_like_ieee_csv
        ),
        dbcache::fetch_cached(
            "ieee_ma-m.csv",
            IEEE_MAM_CSV,
            max_age,
            force,
            looks_like_ieee_csv
        ),
        dbcache::fetch_cached(
            "ieee_ma-s.csv",
            IEEE_MAS_CSV,
            max_age,
            force,
            looks_like_ieee_csv
        ),
        dbcache::fetch_cached(
            "wireshark_manuf",
            WIRESHARK_MANUF,
            max_age,
            force,
            looks_like_manuf
        ),
    );

    let mut db = OuiDatabase::missing("");
    let mut sources = Vec::new();
    let mut errors = Vec::new();
    let mut stale = false;
    let mut note = |r: &Result<(String, Origin), String>| match r {
        Ok((_, Origin::StaleCache)) => stale = true,
        Err(e) => errors.push(e.clone()),
        _ => {}
    };
    for r in [&mal, &mam, &mas, &ws] {
        note(r);
    }

    // IEEE jest autorytatywne → wstawiane jako pierwsze; Wireshark tylko uzupełnia luki.
    let mut ieee = 0;
    for (content, _) in [&mal, &mam, &mas].into_iter().flatten() {
        ieee += parse_ieee_csv(&mut db, content);
    }
    if ieee > 0 {
        sources.push("IEEE");
    }
    if let Ok((content, _)) = &ws {
        if parse_manuf_like(&mut db, content, false) > 0 {
            sources.push("Wireshark");
        }
    }

    // Awaryjnie: stary cache w katalogu roboczym, nmap, pliki systemowe.
    if db.is_empty() {
        for path in [
            "oui_cache.txt",
            "/usr/share/wireshark/manuf",
            "/usr/share/nmap/nmap-mac-prefixes",
            "/usr/share/ieee-data/oui.txt",
            "/var/lib/ieee-data/oui.txt",
        ] {
            if let Ok(c) = fs::read_to_string(path) {
                let n = parse_manuf_like(&mut db, &c, false) + parse_ieee_txt(&mut db, &c);
                if n > 0 {
                    sources.push("lokalny plik");
                    break;
                }
            }
        }
    }
    if db.is_empty() {
        if let Ok((c, _)) = dbcache::fetch_cached(
            "nmap-mac-prefixes",
            NMAP_MAC_PREFIXES_URL,
            max_age,
            force,
            |s| s.len() > 10_000,
        )
        .await
        {
            if parse_manuf_like(&mut db, &c, false) > 0 {
                sources.push("nmap");
            }
        }
    }

    if db.is_empty() {
        return OuiDatabase::missing(format!("brak źródeł OUI: {}", errors.join("; ")));
    }
    db.state = OuiDbState::Ready;
    db.source = sources.join("+");
    db.detail = format!(
        "{}{}",
        dbcache::cache_dir().display(),
        if stale {
            " (offline — użyto starszej kopii)"
        } else {
            ""
        }
    );
    db
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_and_private_macs() {
        let mut db = OuiDatabase::missing("t");
        parse_ieee_csv(
            &mut db,
            "Registry,Assignment,Organization Name,Organization Address\n\
             MA-L,001BC5,IEEE Registration Authority,x\n\
             MA-S,001BC5001,\"Converging Systems, Inc.\",y\n\
             MA-M,DCA6320,Some MA-M Vendor,z\n",
        );
        parse_manuf_like(
            &mut db,
            "DC:A6:32\tRaspberr\tRaspberry Pi Trading Ltd\n",
            false,
        );
        db.state = OuiDbState::Ready;
        assert_eq!(
            db.lookup_vendor("00:1B:C5:00:10:22"),
            "Converging Systems, Inc."
        );
        assert_eq!(
            db.lookup_vendor("00:1B:C5:FF:00:01"),
            "IEEE Registration Authority"
        );
        assert_eq!(db.lookup_vendor("DC:A6:32:01:02:03"), "Some MA-M Vendor");
        assert_eq!(
            db.lookup_vendor("DC:A6:32:F1:02:03"),
            "Raspberry Pi Trading Ltd"
        );
        assert!(is_private_mac_label(&db.lookup_vendor("52:1F:41:E7:2F:EA")));
        assert_eq!(
            db.lookup_vendor("02:42:AC:11:00:02"),
            "Docker container (LAA)"
        );
        assert!(db
            .lookup_vendor("00:00:5E:00:00:01")
            .starts_with("UNKNOWN_OUI"));
    }
}
