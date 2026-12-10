// SPDX-License-Identifier: GPL-2.0-or-later
//! One daemon per config directory (`InstanceLock`, `muleLock`): a lock
//! on a file in it, held while the daemon runs, so a second one started on
//! the same directory, remuled's or aMule's, refuses rather than corrupting
//! its files. The file says who holds it ("pid\nkind\n"), for the user to
//! read; the kernel's lock, not the file, is what counts. (Being a POSIX
//! `fcntl` lock, it is lost if the daemon opens and closes the file again:
//! nothing but this module touches it.)

use std::path::{Path, PathBuf};

/// aMule's lock file's name, shared with aMule so either sees the other.
pub const FILE: &str = "muleLock";

/// What became of taking the lock.
#[derive(Debug)]
pub enum Taken {
    /// Ours while this lives; the file removed when it goes.
    Acquired(InstanceLock),
    /// Another holds it: what its file says (pid, what it is), if anything.
    Held { pid: Option<u32>, kind: String },
    /// The file could not be used (made, owned by us, locked).
    Error(String),
}

/// The lock held.
#[derive(Debug)]
pub struct InstanceLock {
    path: PathBuf,
    #[allow(dead_code)]
    file: std::fs::File,
}

/// "pid\nkind\n", as aMule writes it; either part may be missing.
pub fn parse_holder(text: &str) -> (Option<u32>, String) {
    let mut lines = text.lines();
    let pid = lines.next().and_then(|l| l.trim().parse().ok());
    let kind = lines.next().unwrap_or_default().trim().to_owned();
    (pid, kind)
}

/// `InstanceLock::Acquire` on POSIX: the file opened (made if missing),
/// refused when someone else owns it, then locked with `fcntl` for its
/// whole length; ours, it says our pid and `kind`.
#[cfg(unix)]
pub fn acquire(dir: &Path, kind: &str) -> Taken {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    let path = dir.join(FILE);
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) => return Taken::Error(format!("{}: {e}", path.display())),
    };
    // A lock file planted by another user is not one to touch.
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    match file.metadata() {
        Ok(m) if m.uid() != uid => {
            return Taken::Error(format!("{} belongs to another user", path.display()))
        }
        _ => {}
    }
    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    // SAFETY: an all-zero flock is valid; the fields set below are its
    // whole-file write lock.
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK as _;
    fl.l_whence = libc::SEEK_SET as _;
    // SAFETY: the descriptor is open for as long as `file` lives.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &fl) } == -1 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            // EACCES and EAGAIN both mean another process holds it.
            Some(libc::EAGAIN) | Some(libc::EACCES) => {
                let mut text = String::new();
                let _ = file.seek(SeekFrom::Start(0));
                let _ = file.take(64).read_to_string(&mut text);
                let (pid, kind) = parse_holder(&text);
                Taken::Held { pid, kind }
            }
            _ => Taken::Error(format!("{}: {err}", path.display())),
        };
    }
    let _ = file.set_len(0);
    let _ = write!(file, "{}\n{kind}\n", std::process::id());
    Taken::Acquired(InstanceLock { path, file })
}

/// On Windows (`wxSingleInstanceChecker`'s place): the file opened with no
/// sharing, which Windows refuses to any other opener, this process's
/// included, while it is open; refused that way, another holds it.
#[cfg(windows)]
pub fn acquire(dir: &Path, kind: &str) -> Taken {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    /// `ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`.
    const SHARING: [i32; 2] = [32, 33];
    let path = dir.join(FILE);
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(&path)
    {
        Ok(mut file) => {
            let _ = file.set_len(0);
            let _ = write!(file, "{}\n{kind}\n", std::process::id());
            Taken::Acquired(InstanceLock { path, file })
        }
        Err(e) if e.raw_os_error().is_some_and(|c| SHARING.contains(&c)) => Taken::Held {
            pid: None,
            kind: String::new(),
        },
        Err(e) => Taken::Error(format!("{}: {e}", path.display())),
    }
}

/// Elsewhere there is no lock: always taken.
#[cfg(not(any(unix, windows)))]
pub fn acquire(dir: &Path, _kind: &str) -> Taken {
    match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(FILE))
    {
        Ok(file) => Taken::Acquired(InstanceLock {
            path: dir.join(FILE),
            file,
        }),
        Err(e) => Taken::Error(e.to_string()),
    }
}

impl InstanceLock {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// `InstanceLock::Release`: the file removed first, so a fresh start does
/// not read a stale holder, then closed, which lets the lock go with it.
impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The holder as aMule writes it, and what is missing.
    #[test]
    fn the_holder_is_read() {
        assert_eq!(
            parse_holder("123\nremuled\n"),
            (Some(123), "remuled".into())
        );
        assert_eq!(parse_holder("x"), (None, String::new()));
    }

    /// On Windows, a second taker is refused while the first holds it,
    /// and takes it once let go.
    #[cfg(windows)]
    #[test]
    fn a_second_daemon_is_refused_on_windows() {
        let dir = std::env::temp_dir().join(format!("remuled-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let Taken::Acquired(lock) = acquire(&dir, "remuled") else {
            panic!("not acquired");
        };
        assert!(matches!(acquire(&dir, "other"), Taken::Held { .. }));
        drop(lock);
        assert!(matches!(acquire(&dir, "remuled"), Taken::Acquired(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A second taker on the same directory is told who holds it. (fcntl
    /// locks are per process: the second try runs in a child.)
    #[cfg(unix)]
    #[test]
    fn a_second_daemon_is_refused() {
        let dir = std::env::temp_dir().join(format!("remuled-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let Taken::Acquired(lock) = acquire(&dir, "remuled") else {
            panic!("not acquired");
        };
        // SAFETY: the child only takes the lock and exits.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let held = matches!(acquire(&dir, "other"), Taken::Held { pid: Some(_), .. });
            // SAFETY: ends the child at once, without unwinding the test.
            unsafe { libc::_exit(if held { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above.
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(libc::WEXITSTATUS(status), 0, "the child was not refused");
        // Read only now: closing another descriptor of the file in this
        // process would drop its lock (POSIX fcntl locks).
        assert_eq!(
            std::fs::read_to_string(lock.path()).unwrap(),
            format!("{}\nremuled\n", std::process::id())
        );
        let path = lock.path().to_owned();
        drop(lock);
        assert!(!path.exists(), "removed once let go");
        assert!(
            matches!(acquire(&dir, "remuled"), Taken::Acquired(_)),
            "free again"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
