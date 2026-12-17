// SPDX-License-Identifier: GPL-2.0-or-later
//! The log as External Connections read it (`CLogger`, `CLoggerAccess`,
//! `GetLog`, `GetServerLog`).
//!
//! Every `tracing` event at info level and above is kept, as the line
//! aMule's logfile replays over EC: a marker (`' '`, or `'!'` for what
//! aMule also puts in the status bar: warnings and errors here), the record
//! header (`2026-11-19T18:30:09.123+00:00 INFO  `) and the message. Each
//! connection reads what it has not seen yet with its own [`Cursor`].
//! Beside it, the server's messages (`server_msg`).

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// Lines kept; older ones go, as a rotated logfile's would.
pub const MAX_LINES: usize = 10_000;

#[derive(Debug, Default)]
struct Inner {
    lines: VecDeque<String>,
    /// The number of the first line kept, counting from the last reset.
    first: u64,
    /// Bumped by a reset: every cursor starts over.
    generation: u64,
    server: String,
}

/// The daemon's log.
#[derive(Debug, Default)]
pub struct AppLog {
    inner: Mutex<Inner>,
}

/// Where one reader is (`CLoggerAccess`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    generation: u64,
    next: u64,
}

/// The process's log, which the `tracing` layer fills.
pub fn global() -> &'static AppLog {
    static LOG: OnceLock<AppLog> = OnceLock::new();
    LOG.get_or_init(AppLog::default)
}

/// `FormatLogPrefix` for a moment in UTC, to the millisecond.
pub fn header(unix_ms: u64, level: Level) -> String {
    let secs = unix_ms / 1000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let name = match level {
        Level::ERROR => "ERROR",
        Level::WARN => "WARN ",
        Level::INFO => "INFO ",
        Level::DEBUG => "DEBUG",
        Level::TRACE => "TRACE",
    };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}+00:00 {name} ",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        unix_ms % 1000
    )
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl AppLog {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One record: a line per line of `message`, each with the header.
    pub fn push_at(&self, unix_ms: u64, level: Level, message: &str) {
        let marker = if level <= Level::WARN { '!' } else { ' ' };
        let head = header(unix_ms, level);
        let text = message.replace("\r\n", "\n").replace('\r', "\n");
        let text = text.trim_end();
        let mut inner = self.lock();
        let parts: Vec<&str> = if text.is_empty() {
            vec![""]
        } else {
            text.split('\n').collect()
        };
        for part in parts {
            inner.lines.push_back(format!("{marker}{head}{part}\n"));
            if inner.lines.len() > MAX_LINES {
                inner.lines.pop_front();
                inner.first += 1;
            }
        }
    }

    pub fn push(&self, level: Level, message: &str) {
        self.push_at(now_ms(), level, message);
    }

    /// A reader at the start.
    pub fn cursor(&self) -> Cursor {
        Cursor {
            generation: self.lock().generation,
            next: 0,
        }
    }

    /// `CLoggerAccess::GetString`, up to `max` times: the lines `cursor`
    /// has not seen (those dropped since are skipped).
    pub fn read(&self, cursor: &mut Cursor, max: usize) -> Vec<String> {
        let inner = self.lock();
        if cursor.generation != inner.generation {
            *cursor = Cursor {
                generation: inner.generation,
                next: 0,
            };
        }
        let from = cursor.next.max(inner.first);
        let skip = (from - inner.first) as usize;
        let out: Vec<String> = inner.lines.iter().skip(skip).take(max).cloned().collect();
        cursor.next = from + out.len() as u64;
        out
    }

    /// `GetLog(false)`: every line kept.
    pub fn text(&self) -> String {
        self.lock().lines.iter().map(String::as_str).collect()
    }

    /// `GetLog(true)`: the log started over, every reader with it.
    pub fn reset(&self) {
        {
            let mut inner = self.lock();
            inner.lines.clear();
            inner.first = 0;
            inner.generation += 1;
        }
        self.push(Level::INFO, "Log has been reset");
    }

    /// `AddServerMessageLine`: kept, and logged.
    pub fn server_message(&self, msg: &str) {
        self.lock().server.push_str(&format!("{msg}\n"));
        self.push(Level::INFO, &format!("ServerMessage: {msg}"));
    }

    /// `GetServerLog`, emptied when `reset`.
    pub fn server_text(&self, reset: bool) -> String {
        let mut inner = self.lock();
        if reset {
            std::mem::take(&mut inner.server)
        } else {
            inner.server.clone()
        }
    }
}

/// The `tracing` layer that fills [`global`].
pub struct EcLogLayer;

struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_owned();
        }
    }
}

/// `VerboseDebug` (`CLogger::SetVerbose`): our debug lines shown too.
static VERBOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `VerboseDebugLogfile` (`CLogger::SetVerboseLogfile`): debug lines go
/// to remuled's own output (its log file) only, not to the log External
/// Connections read.
static VERBOSE_LOGFILE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_verbose_logfile(on: bool) {
    VERBOSE_LOGFILE.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Show our debug lines from now on, or stop.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// `LogLevel`: the lowest severity written, 0 DEBUG, 1 INFO (the
/// default), 2 WARN, 3 ERROR.
static MIN_LEVEL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);

/// `SetLogLevel` (aMule-org #2819): DEBUG is what verbose meant.
pub fn set_level(level: u8) {
    MIN_LEVEL.store(level.min(3), std::sync::atomic::Ordering::Relaxed);
    set_verbose(level == 0);
}

/// aMule's debug categories (`g_debugcats`), but `GUI`, which amuled
/// neither reports nor changes.
pub const CATEGORIES: &[&str] = &[
    "General",
    "Hasher",
    "ED2k Client",
    "Local Client Protocol",
    "Remote Client Protocol",
    "Packet Parsing Errors",
    "CFile",
    "FileIO",
    "ZLib",
    "AICH-Hasher",
    "AICH-Transfer",
    "AICH-Recovery",
    "ListenSocket",
    "Credits",
    "ClientUDPSocket",
    "DownloadQueue",
    "IPFilter",
    "KnownFileList",
    "PartFiles",
    "SHAHashSet",
    "Servers",
    "Proxy",
    "Searching",
    "ServerUDP",
    "Client Kademlia UDP",
    "Kademlia Search",
    "Kademlia Routing",
    "Kademlia Indexing",
    "Kademlia Main Thread",
    "Kademlia Preferences",
    "PartFileConvert",
    "MuleUDPSocket",
    "ThreadScheduler",
    "Universal Plug and Play",
    "Kademlia UDP Firewall Tester",
    "Kademlia Packet Tracking",
    "Kademlia Entry Tracking",
    "Kademlia Node Tracking",
    "Kademlia Buddy",
    "External Connect",
    "HTTP",
    "Asio Sockets",
    "Media Probe",
    "Verify Local Data",
];

/// Held by each test that changes the categories enabled: they are the
/// process's, and tests run side by side.
#[cfg(test)]
pub static CATEGORIES_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The categories enabled (`/Debug/Cat_<name>`, all off by default).
static ENABLED: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

/// `CLogger::SetEnabled` for each category: `names` on, the rest off;
/// names aMule does not know are ignored.
pub fn set_enabled_categories<S: AsRef<str>>(names: &[S]) {
    let on: Vec<&'static str> = CATEGORIES
        .iter()
        .copied()
        .filter(|c| names.iter().any(|n| n.as_ref() == *c))
        .collect();
    *ENABLED.lock().unwrap_or_else(|e| e.into_inner()) = on;
}

/// The categories enabled now.
pub fn enabled_categories() -> Vec<String> {
    ENABLED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|c| c.to_string())
        .collect()
}

/// Which of aMule's categories a line from this module belongs to.
pub fn category_of(target: &str) -> &'static str {
    const BY_MODULE: &[(&str, &str)] = &[
        ("remuled::ec_search", "Searching"),
        ("remuled::global_sources", "Searching"),
        ("remuled::server_stats", "ServerUDP"),
        ("remuled::server_udp", "ServerUDP"),
        ("remuled::server_conn", "Servers"),
        ("remuled::ec_servers", "Servers"),
        ("remuled::http", "HTTP"),
        ("remuled::version_check", "HTTP"),
        ("remuled::bootstrap", "HTTP"),
        ("remuled::friends", "ED2k Client"),
        ("remuled::ec_clients", "ED2k Client"),
        ("remuled::udp_port", "ClientUDPSocket"),
        ("remuled::kad", "Kademlia Main Thread"),
        ("remuled::firewall", "Kademlia Main Thread"),
        ("remuled::ec_shared", "KnownFileList"),
        ("remuled::dir_watch", "KnownFileList"),
        ("remuled::disk", "FileIO"),
        ("remuled::ec", "External Connect"),
        ("remule_ec", "External Connect"),
        ("ed2k_kad", "Kademlia Main Thread"),
        ("remule_net", "Asio Sockets"),
    ];
    BY_MODULE
        .iter()
        .find(|(m, _)| target == *m || target.starts_with(&format!("{m}::")))
        .map_or("General", |(_, c)| c)
}

/// Whether a line is logged, to the console and to the log External
/// Connections read: up to info always; debug ones only remule's own
/// (aMule's debug lines are its own, not its libraries'), when verbose
/// and their category is enabled (`CLogger::IsEnabled`).
pub fn shown(meta: &tracing::Metadata<'_>) -> bool {
    let level = *meta.level();
    if level <= Level::INFO {
        let min = MIN_LEVEL.load(std::sync::atomic::Ordering::Relaxed);
        let rank = if level == Level::ERROR {
            3
        } else if level == Level::WARN {
            2
        } else {
            1
        };
        return rank >= min;
    }
    let ours = |t: &str| t.starts_with("remule") || t.starts_with("ed2k");
    level == Level::DEBUG
        && VERBOSE.load(std::sync::atomic::Ordering::Relaxed)
        && ours(meta.target())
        && ENABLED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&category_of(meta.target()))
}

/// `AddDebugLogLine` in `category`: whether it reaches the log External
/// Connections read (verbose, the category on, not to the log file only).
pub fn debug_logged(category: &str) -> bool {
    VERBOSE.load(std::sync::atomic::Ordering::Relaxed)
        && !VERBOSE_LOGFILE.load(std::sync::atomic::Ordering::Relaxed)
        && ENABLED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&category)
}

impl<S: Subscriber> Layer<S> for EcLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let level = *event.metadata().level();
        if !shown(event.metadata()) {
            return;
        }
        if level == Level::DEBUG && VERBOSE_LOGFILE.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let mut m = Message(String::new());
        event.record(&mut m);
        global().push(level, &m.0);
    }
}
