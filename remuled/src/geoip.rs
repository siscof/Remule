// SPDX-License-Identifier: GPL-2.0-or-later
//! `CIP2Country` in the daemon: `geoip.mmdb` in the config directory, read
//! when `GeoIPEnabled` is on, and the country codes External Connections
//! give for servers and peers (`EC_TAG_SERVER_COUNTRY`,
//! `EC_TAG_CLIENT_COUNTRY`).

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::RwLock;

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
