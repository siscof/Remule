// SPDX-License-Identifier: GPL-2.0-or-later
//! aMule's user events, the daemon's side (`CUserEvents::ProcessEvent`
//! with `CoreEnabled`): the command set for an event in `amule.conf`
//! (`/UserEvents/<Event>/CoreEnabled`, `CoreCommand`) run when it happens,
//! its values put in ([`ed2k_formats::user_events::build`]), started and
//! not waited for; one that cannot or may not run is logged.

use ed2k_formats::amule_conf::ConfFile;
use ed2k_formats::user_events::{build, Event};
use tracing::warn;

/// The commands set, by event; none when off or empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserEvents {
    commands: Vec<(Event, String)>,
}

impl UserEvents {
    /// As `amule.conf` sets them (each off unless set on).
    pub fn from_conf(conf: &ConfFile) -> UserEvents {
        let commands = Event::ALL
            .iter()
            .filter_map(|&e| {
                let on = conf
                    .get(&format!("/UserEvents/{}/CoreEnabled", e.key()))
                    .is_some_and(|v| v.trim() == "1");
                let cmd = conf
                    .get(&format!("/UserEvents/{}/CoreCommand", e.key()))
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                (on && !cmd.is_empty()).then_some((e, cmd))
            })
            .collect();
        UserEvents { commands }
    }

    /// The command for `event`, when one is set.
    pub fn command(&self, event: Event) -> Option<&str> {
        self.commands
            .iter()
            .find(|(e, _)| *e == event)
            .map(|(_, c)| c.as_str())
    }

    /// `ProcessEvent`: `event` happened with these values (each name
    /// without its `%`); its command run, if one is set.
    pub fn fire(&self, event: Event, values: &[(&str, String)]) {
        let Some(cmd) = self.command(event) else {
            return;
        };
        let keyed: Vec<(String, &str)> = values
            .iter()
            .map(|(k, v)| (format!("%{k}"), v.as_str()))
            .collect();
        let pairs: Vec<(&str, &str)> = keyed.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        match build(cmd, &pairs) {
            Err(r) => warn!(
                "Command '{cmd}' was not run on '{}' event: {}",
                event.name(),
                r.describe()
            ),
            Ok(args) => {
                let spawned = std::process::Command::new(&args[0])
                    .args(&args[1..])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
                match spawned {
                    // `RunDetached`: not waited for here, reaped on a
                    // thread of its own.
                    Ok(mut child) => {
                        std::thread::spawn(move || child.wait());
                    }
                    Err(_) => warn!(
                        "Failed to execute command '{cmd}' on '{}' event.",
                        event.name()
                    ),
                }
            }
        }
    }
}

/// `CheckDiskspace`'s test: free space under the least kept (`MinFreeDiskSpace`
/// when set; a part, 9500 kB, at the least).
pub fn out_of_space(free: u64, min_free: u64) -> bool {
    free < min_free.max(ed2k_types::ed2k::PARTSIZE)
}

/// `CastSecondsToHM`, as `%DLACTIVETIME` gives the time: "05 secs",
/// "4:05 mins", "1:02 hours", "2 days 03:04 hours".
pub fn seconds_to_hm(count: u64) -> String {
    if count < 60 {
        format!("{count:02} secs")
    } else if count < 3600 {
        format!("{}:{:02} mins", count / 60, count % 60)
    } else if count < 86_400 {
        format!("{}:{:02} hours", count / 3600, count % 3600 / 60)
    } else {
        format!(
            "{} days {:02}:{:02} hours",
            count / 86_400,
            count % 86_400 / 3600,
            count % 3600 / 60
        )
    }
}

/// `%FILE`, `%NAME`, `%HASH`, `%SIZE` and `%DLACTIVETIME` of a download
/// completed into `path`.
pub fn completed_values(
    path: &std::path::Path,
    hash: &ed2k_types::Md4Hash,
    size: u64,
    dl_active_secs: u64,
) -> Vec<(&'static str, String)> {
    vec![
        ("FILE", path.display().to_string()),
        (
            "NAME",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
        ("HASH", hash.to_string().to_uppercase()),
        ("SIZE", size.to_string()),
        ("DLACTIVETIME", seconds_to_hm(dl_active_secs)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The values of a completed download, as aMule fills them.
    #[test]
    fn a_completed_download_gives_its_values() {
        let v = completed_values(
            std::path::Path::new("/in/a b.iso"),
            &ed2k_types::Md4Hash([0xab; 16]),
            1234,
            3_725,
        );
        let get = |k: &str| v.iter().find(|(n, _)| *n == k).unwrap().1.clone();
        assert_eq!(get("FILE"), "/in/a b.iso");
        assert_eq!(get("NAME"), "a b.iso");
        assert_eq!(get("HASH"), "AB".repeat(16));
        assert_eq!(get("SIZE"), "1234");
        assert_eq!(get("DLACTIVETIME"), "1:02 hours");
        assert_eq!(seconds_to_hm(5), "05 secs");
        assert_eq!(seconds_to_hm(90_061), "1 days 01:01 hours");
    }

    /// Out of space under the least kept, never under a part.
    #[test]
    fn out_of_space_is_under_the_least() {
        let part = ed2k_types::ed2k::PARTSIZE;
        assert!(out_of_space(part - 1, 0));
        assert!(!out_of_space(part, 0));
        assert!(out_of_space(5 * part, 6 * part));
    }

    /// Only an event set on with a command has one.
    #[test]
    fn the_commands_are_read_from_amule_conf() {
        let conf = ConfFile::from_bytes(
            b"[UserEvents/DownloadCompleted]\nCoreEnabled=1\nCoreCommand=notify %NAME\n\
              [UserEvents/NewChatSession]\nCoreEnabled=0\nCoreCommand=beep\n\
              [UserEvents/OutOfDiskSpace]\nCoreEnabled=1\nCoreCommand=\n",
        );
        let u = UserEvents::from_conf(&conf);
        assert_eq!(u.command(Event::DownloadCompleted), Some("notify %NAME"));
        assert_eq!(u.command(Event::NewChatSession), None, "off");
        assert_eq!(u.command(Event::OutOfDiskSpace), None, "empty");
    }

    /// A command set runs, its values in; one that may not run does not.
    #[cfg(unix)]
    #[test]
    fn a_command_runs_with_its_values() {
        let dir = std::env::temp_dir().join(format!("remuled-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("done");
        let conf = ConfFile::from_bytes(
            format!(
                "[UserEvents/DownloadCompleted]\nCoreEnabled=1\nCoreCommand=touch {}/%NAME\n",
                dir.display()
            )
            .as_bytes(),
        );
        UserEvents::from_conf(&conf).fire(Event::DownloadCompleted, &[("NAME", "done".into())]);
        for _ in 0..50 {
            if out.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(out.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
