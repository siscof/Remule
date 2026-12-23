// SPDX-License-Identifier: GPL-2.0-or-later
//! `AutoRescanSharedDirs` (`CSharedDirWatcher`): the shared folders are
//! watched, and a burst of changes in them is followed by one reload of
//! the shared files once it has been quiet for five seconds
//! (`kDebounceMs`).
//!
//! aMule asks the system to tell it (inotify, FSEvents and the like);
//! here the folders are looked at every few seconds: a folder whose
//! modification time changed (a file or folder in it added, removed or
//! renamed) or that is gone counts as a change. A file changed in place,
//! which leaves its folder's time alone, is not seen until the next
//! reload.
//!
//! The configured folders are looked at too, those that do not exist
//! among them (aMule-org #2737, `RegisterAllPaths`' missing list): one
//! that comes back (renamed back, a drive mounted after the start) is
//! seen appear, and its files are shared again.
//!
//! A folder is known by its identity too, not only its time (aMule-org
//! #3040, `PrepareWatch`): one deleted and made again at its path, or
//! replaced by another moved there, counts as a change even when it
//! carries the same time, as a copy restored with its times kept does.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// `kDebounceMs`: a reload once changes stopped for this long.
pub const DEBOUNCE: Duration = Duration::from_secs(5);

/// How often the folders are looked at.
pub const POLL_EVERY: Duration = Duration::from_secs(2);

/// What was seen of the shared folders.
#[derive(Debug, Default)]
pub struct DirWatch {
    seen: HashMap<PathBuf, Option<Stamp>>,
    /// The last change, while a reload waits for quiet.
    changed_at: Option<Instant>,
    last_poll: Option<Instant>,
}

/// What a look at a folder tells: its time, and which folder it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub modified: SystemTime,
    /// The folder itself (its inode on Unix, its creation time
    /// elsewhere): another folder at the same path has another one.
    pub id: u128,
}

impl From<SystemTime> for Stamp {
    fn from(modified: SystemTime) -> Self {
        Stamp { modified, id: 0 }
    }
}

#[cfg(unix)]
fn identity(m: &std::fs::Metadata) -> u128 {
    use std::os::unix::fs::MetadataExt;
    (u128::from(m.dev()) << 64) | u128::from(m.ino())
}

#[cfg(not(unix))]
fn identity(m: &std::fs::Metadata) -> u128 {
    m.created()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

fn stamp(dir: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(dir).ok()?;
    Some(Stamp {
        modified: m.modified().ok()?,
        id: identity(&m),
    })
}

impl DirWatch {
    /// Look at `dirs` (the folders the last scan shared), at most every
    /// [`POLL_EVERY`]; `true` when the shared files are to be reloaded.
    /// A folder seen for the first time is only noted: it is new because
    /// a reload just walked it.
    pub fn poll(&mut self, dirs: &[PathBuf], now: Instant) -> bool {
        self.poll_with(dirs, now, stamp)
    }

    /// [`DirWatch::poll`], each folder's time and identity told by
    /// `stat`.
    pub fn poll_with(
        &mut self,
        dirs: &[PathBuf],
        now: Instant,
        stat: impl Fn(&Path) -> Option<Stamp>,
    ) -> bool {
        if self
            .last_poll
            .is_some_and(|t| now.saturating_duration_since(t) < POLL_EVERY)
        {
            return self.due(now);
        }
        self.last_poll = Some(now);
        let mut changed = false;
        let mut seen = HashMap::with_capacity(dirs.len());
        for d in dirs {
            let t = stat(d);
            if let Some(before) = self.seen.get(d) {
                changed |= *before != t;
            }
            seen.insert(d.clone(), t);
        }
        self.seen = seen;
        if changed {
            // Restarted at each change, so a burst gives one reload.
            self.changed_at = Some(now);
        }
        self.due(now)
    }

    /// Whether the next [`DirWatch::poll`] looks at the folders (else it
    /// only tells whether a reload is due): the caller may gather them
    /// then only.
    pub fn looks_now(&self, now: Instant) -> bool {
        self.last_poll
            .is_none_or(|t| now.saturating_duration_since(t) >= POLL_EVERY)
    }

    fn due(&mut self, now: Instant) -> bool {
        match self.changed_at {
            Some(t) if now.saturating_duration_since(t) >= DEBOUNCE => {
                self.changed_at = None;
                true
            }
            _ => false,
        }
    }

    /// Turned off: nothing pending, everything to be seen afresh.
    pub fn reset(&mut self) {
        *self = DirWatch::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A configured folder missing at first and then back counts as a
    /// change, so its files are shared again.
    #[test]
    fn a_missing_folder_coming_back_is_a_change() {
        let back: RefCell<bool> = RefCell::new(false);
        let stat = |_: &Path| back.borrow().then_some(SystemTime::UNIX_EPOCH.into());
        let dirs = vec![PathBuf::from("/mnt/films")];
        let mut w = DirWatch::default();
        let t = Instant::now();
        assert!(w.looks_now(t));
        assert!(!w.poll_with(&dirs, t, stat));
        assert!(!w.looks_now(t + Duration::from_secs(1)));
        *back.borrow_mut() = true;
        let t = t + POLL_EVERY;
        assert!(!w.poll_with(&dirs, t, stat), "not before it is quiet");
        assert!(w.poll_with(&dirs, t + DEBOUNCE, stat));
    }

    #[test]
    fn a_change_is_followed_by_one_reload_once_quiet() {
        let times: RefCell<HashMap<PathBuf, SystemTime>> = RefCell::default();
        let stat = |d: &Path| times.borrow().get(d).copied().map(Stamp::from);
        let set = |d: &str, secs: u64| {
            times.borrow_mut().insert(
                PathBuf::from(d),
                SystemTime::UNIX_EPOCH + Duration::from_secs(secs),
            )
        };
        set("/s", 1);
        let dirs = vec![PathBuf::from("/s")];
        let mut w = DirWatch::default();
        let t0 = Instant::now();
        assert!(
            !w.poll_with(&dirs, t0, stat),
            "first look: nothing to compare"
        );
        assert!(
            !w.poll_with(&dirs, t0 + POLL_EVERY, stat),
            "nothing changed"
        );

        // Something added in it.
        set("/s", 2);
        let t = t0 + 2 * POLL_EVERY;
        assert!(!w.poll_with(&dirs, t, stat), "seen, waiting for quiet");
        // Another change in the burst puts the reload off.
        set("/s", 3);
        assert!(!w.poll_with(&dirs, t + POLL_EVERY, stat));
        assert!(!w.poll_with(&dirs, t + DEBOUNCE, stat));
        assert!(
            w.poll_with(&dirs, t + POLL_EVERY + DEBOUNCE, stat),
            "quiet for 5 s"
        );
        assert!(!w.poll_with(&dirs, t + 2 * DEBOUNCE, stat), "once");

        // A folder new to the list is only noted.
        set("/s/sub", 1);
        let more = vec![PathBuf::from("/s"), PathBuf::from("/s/sub")];
        let t = t + 4 * DEBOUNCE;
        assert!(!w.poll_with(&more, t, stat));
        assert!(
            !w.poll_with(&more, t + DEBOUNCE + POLL_EVERY, stat),
            "no change"
        );

        // A folder gone counts.
        times.borrow_mut().remove(Path::new("/s/sub"));
        let t = t + 3 * DEBOUNCE;
        assert!(!w.poll_with(&more, t, stat));
        assert!(w.poll_with(&more, t + DEBOUNCE, stat));

        // Between looks, nothing is stat'ed again.
        let mut w = DirWatch::default();
        assert!(!w.poll_with(&dirs, t0, stat));
        set("/s", 9);
        assert!(!w.poll_with(&dirs, t0 + Duration::from_millis(500), stat));
        assert!(!w.poll_with(&dirs, t0 + POLL_EVERY, stat), "seen now");
    }

    /// The same path and time, another folder: a copy restored with its
    /// times kept in place of the deleted one is a change.
    #[test]
    fn a_folder_made_again_with_the_same_time_is_a_change() {
        let id: RefCell<u128> = RefCell::new(1);
        let stat = |_: &Path| {
            Some(Stamp {
                modified: SystemTime::UNIX_EPOCH,
                id: *id.borrow(),
            })
        };
        let dirs = vec![PathBuf::from("/s/show")];
        let mut w = DirWatch::default();
        let t = Instant::now();
        assert!(!w.poll_with(&dirs, t, stat));
        assert!(!w.poll_with(&dirs, t + POLL_EVERY, stat), "the same one");
        *id.borrow_mut() = 2;
        let t = t + 2 * POLL_EVERY;
        assert!(!w.poll_with(&dirs, t, stat), "seen, waiting for quiet");
        assert!(w.poll_with(&dirs, t + DEBOUNCE, stat));
    }

    #[test]
    fn a_real_folder_is_stat_ed() {
        let tmp = std::env::temp_dir();
        assert!(stamp(&tmp).is_some());
        assert!(stamp(Path::new("/remuled-no-such-folder")).is_none());
        // A folder of our own, which nothing else changes meanwhile.
        let d = tmp.join(format!("remuled-dir-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        let first = stamp(&d).unwrap();
        assert_eq!(stamp(&d), Some(first), "the same folder");
        // A folder made again at its path is another folder.
        std::fs::rename(&d, d.with_extension("old")).unwrap();
        std::fs::create_dir(&d).unwrap();
        let again = stamp(&d).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(d.with_extension("old"));
        if cfg!(unix) {
            assert_ne!(first.id, again.id);
        }
    }
}
