// SPDX-License-Identifier: GPL-2.0-or-later
//! `CIP2Country` in the daemon: `geoip.mmdb` in the config directory, read
//! when `GeoIPEnabled` is on, and the country codes External Connections
//! give for servers and peers (`EC_TAG_SERVER_COUNTRY`,
//! `EC_TAG_CLIENT_COUNTRY`).
//!
//! The database is fetched (`Update`, `DownloadFinished`) from the source
//! `GeoIPSource` names: DB-IP's free monthly file (the month before when
//! this month's is not out yet), MaxMind's with a license key, or any URL;
//! as it is, gzipped or in a tar.gz, then checked and put in place. That
//! happens at start when there is none, every week with `GeoIPAutoUpdate`
//! (`CGeoIPUpdateSchedule`), and when External Connections ask
//! (`EC_TAG_IP2COUNTRY_UPDATE_NOW`).

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, SystemTime};

use remule_core::geoip::GeoIp;
use tracing::{info, warn};

/// `m_DataBaseName`
pub const DATABASE: &str = "geoip.mmdb";
/// Where aMule 2.x kept it.
const LEGACY: &str = "GeoLite2-Country.mmdb";

static DB: RwLock<Option<GeoIp>> = RwLock::new(None);

/// `Enable` (`enabled`) or `Disable`: read the database again, or drop it.
pub fn load(config: &Path, enabled: bool) {
    let g = read(config, enabled);
    *DB.write().unwrap_or_else(|e| e.into_inner()) = g;
}

/// The database `load` takes: none when off. A file that is there but
/// will not open is discarded, so a fresh copy can take its place, as
/// aMule does; a missing one leaves GeoIP off.
pub fn read(config: &Path, enabled: bool) -> Option<GeoIp> {
    if !enabled || config.as_os_str().is_empty() {
        return None;
    }
    let path = config.join(DATABASE);
    // One-shot migration of aMule 2.x's file.
    let legacy = config.join(LEGACY);
    if !path.exists() && legacy.exists() {
        match std::fs::rename(&legacy, &path) {
            Ok(()) => info!("Migrated existing {LEGACY} to {}", path.display()),
            Err(e) => warn!("{}: {e}", legacy.display()),
        }
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => {
            info!("{DATABASE} is missing: no countries are told");
            return None;
        }
    };
    match GeoIp::open(bytes) {
        Ok(g) => {
            info!("{DATABASE} loaded: countries are told");
            Some(g)
        }
        Err(e) => {
            warn!(
                "{DATABASE} is not a readable MaxMindDB file ({e}) - discarding it. \
                 A fresh copy will be downloaded on the next start, or now via \
                 Preferences -> IP2Country -> 'Update now'."
            );
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

#[cfg(test)]
thread_local! {
    /// This thread's database, in place of the daemon's (tests run side
    /// by side).
    pub static TEST_DB: std::cell::RefCell<Option<GeoIp>> = const { std::cell::RefCell::new(None) };
}

/// `IsEnabled`: a database is open.
pub fn enabled() -> bool {
    #[cfg(test)]
    if TEST_DB.with(|t| t.borrow().is_some()) {
        return true;
    }
    DB.read().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// `GetCountryCode`: the ISO code of `ip`'s country, empty when it is not
/// known; `None` when GeoIP is off (no tag is sent then).
pub fn country(ip: Ipv4Addr) -> Option<String> {
    #[cfg(test)]
    if let Some(c) = TEST_DB.with(|t| {
        t.borrow()
            .as_ref()
            .map(|g| g.country(ip).unwrap_or_default())
    }) {
        return Some(c);
    }
    let db = DB.read().unwrap_or_else(|e| e.into_inner());
    db.as_ref().map(|g| g.country(ip).unwrap_or_default())
}

/// `GeoIPSource`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Dbip,
    MaxMind,
    Custom,
}

impl Source {
    /// As `amule.conf` and External Connections number them.
    pub fn from_code(n: u64) -> Source {
        match n {
            1 => Source::MaxMind,
            2 => Source::Custom,
            _ => Source::Dbip,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Source::Dbip => "dbip",
            Source::MaxMind => "maxmind",
            Source::Custom => "custom",
        }
    }
}

/// The GeoIP preferences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub source: Source,
    pub custom_url: String,
    pub maxmind_license: String,
    pub auto_update: bool,
}

/// `CGeoIPUpdateSchedule::Interval`
pub const UPDATE_EVERY: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The config directory and the settings as last told.
static SETTINGS: Mutex<Option<(PathBuf, Settings)>> = Mutex::new(None);
static DOWNLOADING: AtomicBool = AtomicBool::new(false);
static LAST_RESULT: Mutex<String> = Mutex::new(String::new());
/// `GeoIPLoadedSource`: the source the file in place came from.
static LOADED_SOURCE: Mutex<String> = Mutex::new(String::new());

/// The settings and source above are the process's, and every daemon a
/// test starts configures them: a test that reads them back holds this,
/// and so does a daemon's start in tests.
#[cfg(test)]
pub fn test_guard() -> std::sync::MutexGuard<'static, ()> {
    static GUARD: Mutex<()> = Mutex::new(());
    GUARD.lock().unwrap_or_else(|e| e.into_inner())
}
static LAST_ATTEMPT: Mutex<Option<SystemTime>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `GetGeoIPResolvedDownloadUrl`: where `source` is fetched from in the
/// month `month_offset` months from `(year, month)`; none for MaxMind
/// without a key or a custom source without a URL.
pub fn download_url(s: &Settings, year: i32, month: u32, month_offset: i32) -> Option<String> {
    match s.source {
        Source::Dbip => {
            let m = year * 12 + month as i32 - 1 + month_offset;
            Some(format!(
                "https://download.db-ip.com/free/dbip-country-lite-{:04}-{:02}.mmdb.gz",
                m.div_euclid(12),
                m.rem_euclid(12) + 1
            ))
        }
        Source::MaxMind => (!s.maxmind_license.is_empty()).then(|| {
            format!(
                "https://download.maxmind.com/app/geoip_download\
                 ?edition_id=GeoLite2-Country&license_key={}&suffix=tar.gz",
                s.maxmind_license
            )
        }),
        Source::Custom => (!s.custom_url.is_empty()).then(|| s.custom_url.clone()),
    }
}

/// `DownloadUrlForLog`: a MaxMind URL without its key.
fn url_for_log(url: &str) -> String {
    match url.find("license_key=") {
        Some(i) => {
            let end = url[i..].find('&').map_or(url.len(), |j| i + j);
            format!("{}license_key=***{}", &url[..i], &url[end..])
        }
        None => url.to_owned(),
    }
}

/// The current year and month (UTC).
fn year_month(now: SystemTime) -> (i32, u32) {
    let days = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400) as i64;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = (yoe + era * 400 + i64::from(m <= 2)) as i32;
    (y, m)
}

/// The settings from now on (`EnableIP2Country`): the database read again
/// or dropped; at start (`starting`) a missing one is fetched, and the
/// weekly check is run from then on.
pub fn configure(config: &Path, s: Settings, loaded_source: String, starting: bool) {
    *lock(&SETTINGS) = Some((config.to_path_buf(), s.clone()));
    if starting {
        *lock(&LOADED_SOURCE) = loaded_source;
        *lock(&LAST_ATTEMPT) = Some(SystemTime::now());
    }
    load(config, s.enabled);
    if s.enabled && !config.join(DATABASE).exists() {
        spawn_update(false);
    }
    if starting {
        if let (false, Ok(rt)) = (cfg!(test), tokio::runtime::Handle::try_current()) {
            rt.spawn(async {
                loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    if update_due(SystemTime::now()) {
                        update(false).await;
                    }
                }
            });
        }
    }
}

/// `CGeoIPUpdateSchedule::IsDue`: on, auto-updating, not fetching, and a
/// week since the last attempt (failed ones count).
fn update_due(now: SystemTime) -> bool {
    let Some((_, s)) = lock(&SETTINGS).clone() else {
        return false;
    };
    let last = lock(&LAST_ATTEMPT).unwrap_or(now);
    s.enabled
        && s.auto_update
        && !DOWNLOADING.load(Ordering::SeqCst)
        && now.duration_since(last).unwrap_or_default() >= UPDATE_EVERY
}

/// `Update`, in the background when there is a runtime. Never in the
/// tests, which must not reach the network.
pub fn spawn_update(manual: bool) {
    if cfg!(test) {
        return;
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(update(manual));
    }
}

/// `Update` and `DownloadFinished`: fetch, unpack, check and put in place;
/// a scheduled one only when the file is newer than ours.
pub async fn update(manual: bool) {
    let Some((config, s)) = lock(&SETTINGS).clone() else {
        return;
    };
    if DOWNLOADING.swap(true, Ordering::SeqCst) {
        return;
    }
    *lock(&LAST_ATTEMPT) = Some(SystemTime::now());
    let result = fetch_and_install(&config, &s, manual).await;
    info!("{result}");
    *lock(&LAST_RESULT) = result;
    DOWNLOADING.store(false, Ordering::SeqCst);
}

async fn fetch_and_install(config: &Path, s: &Settings, manual: bool) -> String {
    let (y, m) = year_month(SystemTime::now());
    let path = config.join(DATABASE);
    // Scheduled updates send If-Modified-Since; "Update now" always fetches.
    let since = if manual {
        None
    } else {
        std::fs::metadata(&path).and_then(|m| m.modified()).ok()
    };
    let mut offset = 0;
    let bytes = loop {
        let Some(url) = download_url(s, y, m, offset) else {
            return match s.source {
                Source::MaxMind => "IP2Country: MaxMind selected as the GeoIP source but no License Key \
                                    configured. Open Preferences -> IP2Country, paste your free MaxMind \
                                    License Key and click 'Update now'."
                    .to_owned(),
                _ => "IP2Country: Custom URL selected as the GeoIP source but no URL configured. \
                      Open Preferences -> IP2Country and supply a URL that points to an .mmdb \
                      (or .gz / .tar.gz containing one)."
                    .to_owned(),
            };
        };
        info!("Download new {DATABASE} from {}", url_for_log(&url));
        match crate::http::fetch_if_newer(&url, since).await {
            Ok(Some(b)) => break b,
            Ok(None) => {
                return format!(
                    "Skipped download of {DATABASE}, because requested file is not newer."
                )
            }
            // DB-IP's new month is often not out for a few days.
            Err(e) if s.source == Source::Dbip && offset == 0 => {
                info!(
                    "DB-IP download failed for the current month ({e}) - retrying with the \
                     previous month's URL."
                );
                offset = -1;
            }
            Err(e) => {
                warn!("{e}");
                return format!("Failed to download {DATABASE} from {}", url_for_log(&url));
            }
        }
    };
    let mmdb = match ed2k_formats::archive::unpack(&bytes, &["*.mmdb"]) {
        Some((b, _)) => b,
        None => return format!("Download of {DATABASE} file failed, aborting update."),
    };
    if GeoIp::open(mmdb.clone()).is_err() {
        return format!("Error updating {DATABASE}");
    }
    let download = config.join(format!("{DATABASE}.download"));
    let placed = std::fs::write(&download, &mmdb).and_then(|()| std::fs::rename(&download, &path));
    if let Err(e) = placed {
        warn!("{}: {e}", path.display());
        let _ = std::fs::remove_file(&download);
        return format!("Error updating {DATABASE}");
    }
    load(config, s.enabled);
    *lock(&LOADED_SOURCE) = s.source.name().to_owned();
    if let Err(e) = crate::config::update_conf(config, |c| {
        c.set("/eMule/GeoIPLoadedSource", s.source.name());
    }) {
        warn!("{e}");
    }
    format!("Successfully updated {DATABASE}")
}

/// What External Connections are told of it: the file, whether it is
/// loaded, whether a fetch runs, the last outcome and where it came from.
pub fn status(config: &Path) -> (String, bool, bool, String, String) {
    (
        config.join(DATABASE).display().to_string(),
        enabled(),
        DOWNLOADING.load(Ordering::SeqCst),
        lock(&LAST_RESULT).clone(),
        lock(&LOADED_SOURCE).clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(source: Source) -> Settings {
        Settings {
            enabled: true,
            source,
            custom_url: String::new(),
            maxmind_license: String::new(),
            auto_update: true,
        }
    }

    #[test]
    fn the_sources_urls_are_amules() {
        let dbip = settings(Source::Dbip);
        assert_eq!(
            download_url(&dbip, 2026, 12, 0).unwrap(),
            "https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz"
        );
        assert_eq!(
            download_url(&dbip, 2027, 1, -1).unwrap(),
            "https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz",
            "the month before, across the year"
        );
        let mut mm = settings(Source::MaxMind);
        assert_eq!(download_url(&mm, 2026, 12, 0), None, "no key");
        mm.maxmind_license = "KEY123".into();
        let url = download_url(&mm, 2026, 12, 0).unwrap();
        assert!(url.contains("edition_id=GeoLite2-Country&license_key=KEY123&suffix=tar.gz"));
        assert!(!url_for_log(&url).contains("KEY123"));
        let mut custom = settings(Source::Custom);
        assert_eq!(download_url(&custom, 2026, 12, 0), None);
        custom.custom_url = "http://example.org/x.mmdb".into();
        assert_eq!(
            download_url(&custom, 2026, 12, 0).as_deref(),
            Some("http://example.org/x.mmdb")
        );
    }

    #[test]
    fn months_are_told_from_the_clock() {
        let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        assert_eq!(year_month(at(0)), (1970, 1));
        // 2026-12-04T00:00:00Z
        assert_eq!(year_month(at(1_796_342_400)), (2026, 12));
        // 2024-02-29T12:00:00Z
        assert_eq!(year_month(at(1_709_208_000)), (2024, 2));
    }
}
