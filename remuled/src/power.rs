// SPDX-License-Identifier: GPL-2.0-or-later
//! Keeping the computer awake (`PowerManagement`, `PlatformSpecific::
//! PreventSleepMode` / `AllowSleepMode`).
//!
//! `/PowerManagement/PreventSleep`: 0 lets the computer sleep, 1 keeps it
//! awake while there is something to download (or the session has
//! received more than it sent), 2 while the daemon runs. Profiles from
//! before that key have the older `PreventSleepWhileDownloading` switch.
//! The decision is taken once a second; the request is held, and let go as
//! soon as it is no longer wanted.

use ed2k_formats::amule_conf::{parse_long, ConfFile};
use tracing::{info, warn};

/// `PowerManagement::SleepMode`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SleepMode {
    #[default]
    Off = 0,
    WhileDownloading = 1,
    WhileRunning = 2,
}

impl SleepMode {
    /// `NormalizeMode`: an unknown value lets it sleep.
    pub fn from_value(v: i64) -> SleepMode {
        match v {
            1 => SleepMode::WhileDownloading,
            2 => SleepMode::WhileRunning,
            _ => SleepMode::Off,
        }
    }

    /// `LoadMode`: the key, or the older switch when it is absent.
    pub fn load(conf: &ConfFile) -> SleepMode {
        match conf.get("/PowerManagement/PreventSleep") {
            Some(v) => SleepMode::from_value(parse_long(v).unwrap_or(0)),
            None => {
                let legacy = conf
                    .get("/PowerManagement/PreventSleepWhileDownloading")
                    .and_then(parse_long)
                    .is_some_and(|v| v != 0);
                if legacy {
                    SleepMode::WhileDownloading
                } else {
                    SleepMode::Off
                }
            }
        }
    }
}

/// `ShouldPreventSleep`: always while running; while downloading, with a
/// download going or more received than sent this session.
pub fn should_prevent(mode: SleepMode, pending_download: bool, sent: u64, received: u64) -> bool {
    mode == SleepMode::WhileRunning
        || (mode == SleepMode::WhileDownloading && (pending_download || sent < received))
}

/// The request to the system, held while wanted.
#[derive(Default)]
pub struct Inhibitor {
    /// What is held, and whether for running (the reason told differs).
    held: Option<(platform::Hold, bool)>,
    /// A failure logged once until it works again; asked again at most
    /// once a minute while still wanted.
    failing: bool,
    last_try: Option<std::time::Instant>,
}

impl Inhibitor {
    /// `PreventSleepMode(whileRunning)` when `want` is `Some`, else
    /// `AllowSleepMode`.
    pub fn set(&mut self, want: Option<bool>) {
        match (want, &self.held) {
            (None, None) => {}
            (None, Some(_)) => {
                self.held = None;
                info!("Allowing the computer to sleep again");
            }
            (Some(running), Some((_, held_running))) if running == *held_running => {}
            (Some(running), _) => {
                // A refusal (polkit, no system bus) is not asked again
                // every second.
                let now = std::time::Instant::now();
                if self.failing
                    && self.held.is_none()
                    && self
                        .last_try
                        .is_some_and(|t| now.duration_since(t) < std::time::Duration::from_secs(60))
                {
                    return;
                }
                self.last_try = Some(now);
                // A change of reason: let go first, then ask anew.
                self.held = None;
                match platform::hold(running) {
                    Ok(h) => {
                        self.held = Some((h, running));
                        self.failing = false;
                        info!(
                            "Keeping the computer awake while {}",
                            if running {
                                "remuled runs"
                            } else {
                                "transferring files"
                            }
                        );
                    }
                    Err(e) => {
                        if !self.failing {
                            warn!("Could not keep the computer awake: {e}");
                        }
                        self.failing = true;
                    }
                }
            }
        }
    }

    /// Whether a request is held.
    pub fn holding(&self) -> bool {
        self.held.is_some()
    }
}

/// Linux: a "sleep" block inhibitor from logind (`org.freedesktop.login1.
/// Manager.Inhibit`), held as long as its file descriptor stays open.
#[cfg(target_os = "linux")]
mod platform {
    /// The inhibitor's file descriptor: closing it lets go.
    pub struct Hold(#[allow(dead_code)] zbus::zvariant::OwnedFd);

    pub fn hold(while_running: bool) -> Result<Hold, String> {
        let why = if while_running {
            "remuled is running"
        } else {
            "remuled is transferring files"
        };
        let conn = zbus::blocking::Connection::system().map_err(|e| e.to_string())?;
        let reply = conn
            .call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                Some("org.freedesktop.login1.Manager"),
                "Inhibit",
                &("sleep", "remuled", why, "block"),
            )
            .map_err(|e| e.to_string())?;
        let fd: zbus::zvariant::OwnedFd = reply.body().deserialize().map_err(|e| e.to_string())?;
        Ok(Hold(fd))
    }
}

/// Windows: `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)`.
/// The state belongs to the thread that set it, so a thread of its own
/// sets it, waits, and clears it when told to let go.
#[cfg(windows)]
mod platform {
    use std::sync::mpsc;
    use windows_sys::Win32::System::Power::{
        SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
    };

    /// Dropping it ends the thread, which lets go.
    pub struct Hold(#[allow(dead_code)] mpsc::Sender<()>);

    pub fn hold(_while_running: bool) -> Result<Hold, String> {
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let (ok_tx, ok_rx) = mpsc::channel::<bool>();
        std::thread::Builder::new()
            .name("keep awake".into())
            .spawn(move || {
                // SAFETY: a plain Win32 call with constant flags.
                let set = unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
                let _ = ok_tx.send(set != 0);
                if set == 0 {
                    return;
                }
                // Until the Hold is dropped.
                let _ = stop_rx.recv();
                // SAFETY: as above.
                unsafe { SetThreadExecutionState(ES_CONTINUOUS) };
            })
            .map_err(|e| e.to_string())?;
        match ok_rx.recv() {
            Ok(true) => Ok(Hold(stop_tx)),
            _ => Err("SetThreadExecutionState failed".into()),
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    /// What keeps the request alive: dropping it lets go.
    pub struct Hold;

    pub fn hold(_while_running: bool) -> Result<Hold, String> {
        Err("not supported on this platform".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(text: &str) -> ConfFile {
        ConfFile::parse(text)
    }

    #[test]
    fn the_mode_is_read_as_amule_reads_it() {
        assert_eq!(SleepMode::load(&conf("")), SleepMode::Off);
        assert_eq!(
            SleepMode::load(&conf("[PowerManagement]\nPreventSleep=2\n")),
            SleepMode::WhileRunning
        );
        assert_eq!(
            SleepMode::load(&conf("[PowerManagement]\nPreventSleep=7\n")),
            SleepMode::Off,
            "unknown: off"
        );
        // The older switch, only without the key.
        assert_eq!(
            SleepMode::load(&conf("[PowerManagement]\nPreventSleepWhileDownloading=1\n")),
            SleepMode::WhileDownloading
        );
        assert_eq!(
            SleepMode::load(&conf(
                "[PowerManagement]\nPreventSleep=0\nPreventSleepWhileDownloading=1\n"
            )),
            SleepMode::Off
        );
    }

    #[test]
    fn sleep_is_prevented_as_amule_decides() {
        use SleepMode::*;
        assert!(should_prevent(WhileRunning, false, 10, 0));
        assert!(should_prevent(WhileDownloading, true, 10, 0));
        assert!(
            should_prevent(WhileDownloading, false, 1, 2),
            "more received than sent"
        );
        assert!(!should_prevent(WhileDownloading, false, 2, 2));
        assert!(!should_prevent(Off, true, 0, 10));
    }

    /// On Windows the request is always granted; held, then let go.
    #[cfg(windows)]
    #[test]
    fn windows_holds_the_computer_awake() {
        let mut i = Inhibitor::default();
        i.set(Some(true));
        assert!(i.holding());
        i.set(None);
        assert!(!i.holding());
    }

    /// Where logind answers: the inhibitor is listed while held and gone
    /// once let go. Elsewhere (no system bus, or not allowed) it says why.
    #[cfg(target_os = "linux")]
    #[test]
    fn logind_holds_the_computer_awake() {
        let listed = || {
            std::process::Command::new("systemd-inhibit")
                .arg("--list")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains("remuled is transferring"))
        };
        let mut i = Inhibitor::default();
        i.set(Some(false));
        if !i.holding() {
            return;
        }
        if let Some(on) = listed() {
            assert!(on, "listed while held");
        }
        i.set(None);
        assert!(!i.holding());
        if let Some(on) = listed() {
            assert!(!on, "gone once let go");
        }
    }
}
