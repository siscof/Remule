// SPDX-License-Identifier: GPL-2.0-or-later
//! The daemon's log file (`CamuleAppCommon::InitCommon`, `CLogger::
//! OpenLogfile`).
//!
//! amuled writes everything it logs to `logfile` in the config directory,
//! or to `/eMule/LogFilePath` (relative to that directory) when set; the
//! previous run's file is kept as `<name>.bak` first. If that copy cannot
//! be made, the old log is kept and this run is added to its end.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use ed2k_formats::amule_conf::ConfFile;

/// `m_logFile` for amuled.
pub const DEFAULT: &str = "logfile";

/// Where the log goes: `given` (`--log-file`), else `LogFilePath`, else
/// [`DEFAULT`]; relative to `dir`. A path naming a directory, or no file
/// name at all, is refused as aMule refuses it.
pub fn path(dir: &Path, conf: &ConfFile, given: Option<&Path>) -> Result<PathBuf, String> {
    let configured = conf.get("/eMule/LogFilePath").unwrap_or_default();
    let chosen: PathBuf = match given {
        Some(p) => p.to_owned(),
        None if configured.is_empty() => PathBuf::from(DEFAULT),
        None => PathBuf::from(configured),
    };
    let full = dir.join(&chosen);
    let named = chosen.file_name().is_some()
        && !chosen.as_os_str().to_string_lossy().ends_with(['/', '\\']);
    if !named || full.is_dir() {
        return Err(format!(
            "ERROR: invalid log file path '{}': expected a filename",
            chosen.display()
        ));
    }
    Ok(full)
}

/// What [`open`] did with an earlier log.
#[derive(Debug, PartialEq, Eq)]
pub enum Earlier {
    None,
    /// Kept as `<name>.bak`; this run starts the file anew.
    BackedUp,
    /// Could not be copied: this run is added to its end.
    Appended,
}

/// `BackupFile(".bak")`, then the file opened for this run.
pub fn open(path: &Path) -> Result<(File, Earlier), String> {
    let earlier = if path.is_file() {
        let mut bak = path.as_os_str().to_owned();
        bak.push(".bak");
        if std::fs::copy(path, PathBuf::from(bak)).is_ok() {
            Earlier::BackedUp
        } else {
            Earlier::Appended
        }
    } else {
        Earlier::None
    };
    let mut o = OpenOptions::new();
    o.create(true);
    if earlier == Earlier::Appended {
        o.append(true);
    } else {
        o.write(true).truncate(true);
    }
    let f = o.open(path).map_err(|_| {
        format!(
            "ERROR: unable to open log file '{}': ensure its parent directory exists and is writable",
            path.display()
        )
    })?;
    Ok((f, earlier))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_is_chosen_as_amule_chooses_it() {
        let d = std::env::temp_dir().join(format!("remuled-logfile-{}", std::process::id()));
        std::fs::create_dir_all(d.join("sub")).unwrap();
        let none = ConfFile::new();
        assert_eq!(path(&d, &none, None).unwrap(), d.join("logfile"));
        let set = ConfFile::parse("[eMule]\nLogFilePath=other.log\n");
        assert_eq!(path(&d, &set, None).unwrap(), d.join("other.log"));
        assert_eq!(
            path(&d, &set, Some(Path::new("given.log"))).unwrap(),
            d.join("given.log"),
            "the option wins"
        );
        assert!(path(&d, &none, Some(Path::new("sub"))).is_err(), "a folder");
        assert!(path(&d, &none, Some(Path::new("x/"))).is_err(), "no name");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_last_log_is_kept_as_bak() {
        use std::io::Write;
        let d = std::env::temp_dir().join(format!("remuled-logbak-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("logfile");
        let (mut f, e) = open(&p).unwrap();
        assert_eq!(e, Earlier::None);
        f.write_all(b"first run\n").unwrap();
        drop(f);
        let (mut f, e) = open(&p).unwrap();
        assert_eq!(e, Earlier::BackedUp);
        f.write_all(b"second\n").unwrap();
        drop(f);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "second\n");
        assert_eq!(
            std::fs::read_to_string(d.join("logfile.bak")).unwrap(),
            "first run\n"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
