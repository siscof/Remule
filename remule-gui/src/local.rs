// SPDX-License-Identifier: GPL-2.0-or-later
//! Files of a daemon on this machine: opened with what the desktop opens
//! them with, as aMule previews a download or opens a shared file. Only
//! when the daemon is here and the file is there to open.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Whether the daemon at `host` runs on this machine: localhost or a
/// loopback address.
pub fn daemon_is_here(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// A download's `.part` file: in its temp folder (`EC_TAG_KNOWNFILE_PATH`),
/// named as the daemon tells (`EC_TAG_KNOWNFILE_FILENAME`), else from its
/// `.part.met` number as aMule names it (`%03u.part`).
pub fn part_file(dir: &str, file_name: &str, part_met_id: u64) -> Option<PathBuf> {
    if dir.is_empty() {
        return None;
    }
    let name = if file_name.is_empty() {
        format!("{part_met_id:03}.part")
    } else {
        file_name.to_owned()
    };
    Some(Path::new(dir).join(name))
}

/// `path` opened by the desktop (`xdg-open`, `open`, `start`), not waited
/// for.
pub fn open(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("{} is not on this machine", path.display()));
    }
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        // The empty title keeps a quoted path from being taken as one.
        c.args(["/C", "start", ""]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut cmd = std::process::Command::new("xdg-open");
    cmd.arg(path)
        .spawn()
        .map(drop)
        .map_err(|e| format!("Could not open {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn here_is_loopback_only() {
        for h in ["localhost", "127.0.0.1", "::1", "[::1]", " LocalHost "] {
            assert!(daemon_is_here(h), "{h}");
        }
        for h in ["nas.local", "192.168.1.5", ""] {
            assert!(!daemon_is_here(h), "{h}");
        }
    }

    #[test]
    fn a_part_file_is_named_as_told_or_by_its_number() {
        assert_eq!(part_file("/t", "", 7), Some(PathBuf::from("/t/007.part")));
        assert_eq!(
            part_file("/t", "012.part", 7),
            Some(PathBuf::from("/t/012.part"))
        );
        assert_eq!(part_file("", "", 7), None);
    }
}
