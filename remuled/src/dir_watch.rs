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
    seen: HashMap<PathBuf, Option<SystemTime>>,
    /// The last change, while a reload waits for quiet.
    changed_at: Option<Instant>,
    last_poll: Option<Instant>,
}

fn mtime(dir: &Path) -> Option<SystemTime> {
    std::fs::metadata(dir).and_then(|m| m.modified()).ok()
}

impl DirWatch {
    /// Look at `dirs` (the folders the last scan shared), at most every
    /// [`POLL_EVERY`]; `true` when the shared files are to be reloaded.
    /// A folder seen for the first time is only noted: it is new because
    /// a reload just walked it.
    pub fn poll(&mut self, dirs: &[PathBuf], now: Instant) -> bool {
        self.poll_with(dirs, now, mtime)
    }

    /// [`DirWatch::poll`], each folder's time told by `stat`.
    pub fn poll_with(
        &mut self,
        dirs: &[PathBuf],
        now: Instant,
        stat: impl Fn(&Path) -> Option<SystemTime>,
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
        let stat = |_: &Path| back.borrow().then_some(SystemTime::UNIX_EPOCH);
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
        let stat = |d: &Path| times.borrow().get(d).copied();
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

    #[test]
    fn a_real_folder_is_stat_ed() {
        assert!(mtime(&std::env::temp_dir()).is_some());
        assert!(mtime(Path::new("/remuled-no-such-folder")).is_none());
    }
}
