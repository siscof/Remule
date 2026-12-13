// SPDX-License-Identifier: GPL-2.0-or-later
//! `ED2KLinks`: links handed to a running client through its config
//! directory. Anyone (aMule's `ed2k` tool, a browser's link handler,
//! `remule ed2k`) appends a link a line, a category after a colon when one
//! is wanted; the running client reads the file once a second, adds the
//! links and deletes it (`CamuleAppCommon::AddLinksFromFile`).
//!
//! Both sides hold `ED2KLinks_lock` meanwhile (`CFileLock`): an `fcntl`
//! write lock on Unix, `LockFileEx` on its first byte on Windows, waited
//! for; so a link is neither half read nor written into a file being
//! deleted, aMule's tools and remule's alike.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The file's name in the config directory.
pub const FILE: &str = "ED2KLinks";

/// What a secondary aMule writes to bring the running one's window up;
/// a daemon has none, so it is skipped.
const RAISE_DIALOG: &str = "RAISE_DIALOG";

/// `CFileLock` on `<file>_lock`, released when dropped.
struct FileLock {
    _file: Option<File>,
}

impl FileLock {
    /// Waits for the lock; without one (the lock file cannot be made),
    /// goes on unlocked, as aMule does.
    fn take(file: &Path) -> FileLock {
        let mut name = file.as_os_str().to_owned();
        name.push("_lock");
        let path = PathBuf::from(name);
        FileLock { _file: lock(&path) }
    }
}

#[cfg(unix)]
fn lock(path: &Path) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .ok()?;
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK as _;
    fl.l_whence = libc::SEEK_SET as _;
    // The whole file, waited for (`F_SETLKW`); let go when closed.
    loop {
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLKW, &fl) } == 0 {
            return Some(file);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
}

#[cfg(windows)]
fn lock(path: &Path) -> Option<File> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
    use windows_sys::Win32::System::IO::OVERLAPPED;
    // Shared for reading and writing, as aMule opens it; the lock is on
    // its first byte, let go when the handle closes.
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .ok()?;
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as _,
            LOCKFILE_EXCLUSIVE_LOCK,
            0,
            1,
            0,
            &mut ov,
        )
    };
    (ok != 0).then_some(file)
}

#[cfg(not(any(unix, windows)))]
fn lock(_: &Path) -> Option<File> {
    None
}

/// A line of the file: the link and its category (`:N` at its end; 0
/// when there is none, `AfterLast(':')` not being a number).
pub fn parse_line(line: &str) -> Option<(String, u32)> {
    let line = line.trim();
    if line.is_empty() || line == RAISE_DIALOG {
        return None;
    }
    match line.rsplit_once(':') {
        Some((link, cat)) if !cat.is_empty() && cat.bytes().all(|b| b.is_ascii_digit()) => {
            Some((link.to_owned(), cat.parse().unwrap_or(0)))
        }
        _ => Some((line.to_owned(), 0)),
    }
}

/// `AddLinksFromFile`: the links waiting in `dir`'s `ED2KLinks` with
/// their categories, in order, and the file deleted. Nothing when there
/// is no file; an error when it cannot be read (it is deleted all the
/// same, as aMule deletes it).
pub fn take(dir: &Path) -> io::Result<Vec<(String, u32)>> {
    let path = dir.join(FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let _lock = FileLock::take(&path);
    let read = std::fs::read(&path);
    let _ = std::fs::remove_file(&path);
    let bytes = read?;
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(parse_line)
        .collect())
}

/// The `ed2k` tool's `writeLink`: `links` appended to `dir`'s `ED2KLinks`
/// for the running client to add, each with `:category` when not 0. A
/// link with a line break in it would forge more lines: refused, and
/// nothing written.
pub fn append(dir: &Path, links: &[String], category: u32) -> io::Result<()> {
    if let Some(bad) = links.iter().find(|l| l.contains(['\r', '\n'])) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Line break in link, not queued: {bad}"),
        ));
    }
    let path = dir.join(FILE);
    let _lock = FileLock::take(&path);
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    let mut text = String::new();
    for l in links {
        text.push_str(l);
        if category != 0 {
            text.push_str(&format!(":{category}"));
        }
        text.push('\n');
    }
    f.write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Links with and without a category; blank lines and the raise
    /// request skipped; a link's own colons are no category.
    #[test]
    fn lines_give_links_and_categories() {
        assert_eq!(
            parse_line("  ed2k://|file|a|1|00|/:3 \r"),
            Some(("ed2k://|file|a|1|00|/".into(), 3))
        );
        assert_eq!(
            parse_line("ed2k://|server|1.2.3.4|4661|/"),
            Some(("ed2k://|server|1.2.3.4|4661|/".into(), 0))
        );
        assert_eq!(
            parse_line("magnet:?xt=urn:ed2k:ab"),
            Some(("magnet:?xt=urn:ed2k:ab".into(), 0)),
            "not a number after the last colon"
        );
        assert_eq!(parse_line("   "), None);
        assert_eq!(parse_line("RAISE_DIALOG"), None);
    }

    /// What one side appends the other takes, once; a link with a line
    /// break is refused.
    #[test]
    fn appended_links_are_taken_once() {
        let dir = std::env::temp_dir().join(format!("ed2k-formats-links-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(take(&dir).unwrap().is_empty());
        append(&dir, &["ed2k://|file|a|1|00|/".into()], 0).unwrap();
        append(&dir, &["ed2k://|file|b|1|00|/".into()], 2).unwrap();
        assert!(append(&dir, &["x\ned2k://|file|c|1|00|/".into()], 0).is_err());
        assert_eq!(
            take(&dir).unwrap(),
            [
                ("ed2k://|file|a|1|00|/".into(), 0),
                ("ed2k://|file|b|1|00|/".into(), 2)
            ]
        );
        assert!(!dir.join(FILE).exists());
        assert!(take(&dir).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
