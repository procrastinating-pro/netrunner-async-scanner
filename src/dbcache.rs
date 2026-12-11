//! Wspólny cache plików referencyjnych (OUI, porty) w `~/.cache/async-scanner/`
//! (na Windows: `%LOCALAPPDATA%\\async-scanner\\`).
//!
//! Każdy plik jest pobierany raz i odświeżany, gdy jest starszy niż `max_age`.
//! Gdy sieć nie działa, używana jest ostatnia zapisana kopia (nawet przeterminowana).

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// Domyślny wiek, po którym bazy są odświeżane w tle.
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

pub fn cache_dir() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_CACHE_HOME") {
        if !x.is_empty() {
            return PathBuf::from(x).join("async-scanner");
        }
    }
    #[cfg(windows)]
    if let Ok(x) = std::env::var("LOCALAPPDATA") {
        if !x.is_empty() {
            return PathBuf::from(x).join("async-scanner");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".cache").join("async-scanner");
    }
    PathBuf::from(".async-scanner-cache")
}

/// Skąd pochodzi zwrócona treść.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    FreshCache,
    Downloaded,
    StaleCache,
}

pub async fn download_text(url: &str, timeout: Duration) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(concat!("async-scanner/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    resp.text().await.map_err(|e| e.to_string())
}

fn age_of(path: &PathBuf) -> Option<Duration> {
    let m = fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now().duration_since(m).ok()
}

/// Zwraca treść pliku `name` z cache albo pobiera ją z `url`.
///
/// `validate` odrzuca odpowiedzi, które nie wyglądają na właściwy plik (np. stronę błędu),
/// żeby nie nadpisać dobrej kopii śmieciami.
pub async fn fetch_cached(
    name: &str,
    url: &str,
    max_age: Duration,
    force: bool,
    validate: impl Fn(&str) -> bool,
) -> Result<(String, Origin), String> {
    let path = cache_dir().join(name);
    let cached = fs::read_to_string(&path).ok().filter(|c| validate(c));
    let fresh = age_of(&path).is_some_and(|a| a < max_age);

    if !force && fresh {
        if let Some(c) = cached {
            return Ok((c, Origin::FreshCache));
        }
    }

    match download_text(url, Duration::from_secs(60)).await {
        Ok(body) if validate(&body) => {
            let _ = fs::create_dir_all(cache_dir());
            let tmp = path.with_extension("part");
            if fs::write(&tmp, &body).is_ok() {
                let _ = fs::rename(&tmp, &path);
            }
            Ok((body, Origin::Downloaded))
        }
        Ok(_) => cached
            .map(|c| (c, Origin::StaleCache))
            .ok_or_else(|| format!("{name}: nieoczekiwana treść odpowiedzi")),
        Err(e) => cached
            .map(|c| (c, Origin::StaleCache))
            .ok_or_else(|| format!("{name}: {e}")),
    }
}
