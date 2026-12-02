// SPDX-License-Identifier: GPL-2.0-or-later
//! The online signature (`CamuleApp::OnlineSig`): `onlinesig.dat` (eMule's)
//! and `amulesig.dat` in `OSDirectory`, written every `OnlineSignatureUpdate`
//! seconds, at each server login, and zeroed at shutdown, for programs that
//! show the client's state (signature images, status bars).

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::ec::Status;

/// What `OnlineSignature`, `OSDirectory` and `OnlineSignatureUpdate` say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineSig {
    pub dir: PathBuf,
    pub every: Duration,
}

/// `SetOSFiles`: the signature when enabled and its folder exists.
pub fn configured(enabled: bool, dir: &Path, update_secs: u64) -> Option<OnlineSig> {
    (enabled && dir.is_dir()).then(|| OnlineSig {
        dir: dir.to_owned(),
        every: Duration::from_secs(update_secs),
    })
}

/// The two files' text: `None` for the zeroed signature of a shutdown.
pub fn texts(status: Option<&Status>, nick: &str, version: &str) -> (String, String) {
    let mut emule = String::new();
    let mut amule: Vec<String> = Vec::new();
    let mut add = |s: &str| amule.extend(s.split('\n').map(str::to_owned));
    match status {
        None => {
            emule.push_str("0\n0.0|0.0|0");
            add("0\n0\n0\n0\n0\n0\n0.0\n0.0\n0\n0");
        }
        Some(s) => {
            match (&s.server, s.connecting) {
                (Some(server), _) => {
                    let (ip, port) = server
                        .addr
                        .map_or((String::new(), 0), |a| (a.ip().to_string(), a.port()));
                    emule.push_str(&format!("1|{}|{ip}|{port}", server.name));
                    add("1");
                    add(&server.name);
                    add(&ip);
                    add(&port.to_string());
                    add(if s.ed2k_id < 0x0100_0000 { "L" } else { "H" });
                }
                (None, true) => {
                    emule.push('0');
                    add("2\n0\n0\n0\n0");
                }
                (None, false) => {
                    emule.push('0');
                    add("0\n0\n0\n0\n0");
                }
            }
            add(match &s.kad {
                Some(k) if k.connected && k.firewalled => "1",
                Some(k) if k.connected => "2",
                _ => "0",
            });
            emule.push('\n');
            let down = format!("{:.1}", s.dl_speed as f64 / 1024.0);
            let up = format!("{:.1}", s.ul_speed as f64 / 1024.0);
            emule.push_str(&format!("{down}|{up}|{}", s.upload_queue));
            add(&down);
            add(&up);
            add(&s.upload_queue.to_string());
            add(&s.shared_files.to_string());
        }
    }
    add(nick);
    let (received, sent) = status.map_or((0, 0), |s| (s.total_received, s.total_sent));
    add(&received.to_string());
    add(&sent.to_string());
    add(version);
    match status {
        None => add("0\n0\n0"),
        Some(s) => {
            add(&s.session_received.to_string());
            add(&s.session_sent.to_string());
            add(&s.uptime.to_string());
        }
    }
    let eol = if cfg!(windows) { "\r\n" } else { "\n" };
    let mut a = amule.join(eol);
    a.push_str(eol);
    emule.push_str(eol);
    (emule, a)
}

/// Both files written anew (the old ones removed first, as aMule does).
pub fn write(sig: &OnlineSig, status: Option<&Status>, nick: &str, version: &str) {
    let (emule, amule) = texts(status, nick, version);
    for (name, text) in [("onlinesig.dat", emule), ("amulesig.dat", amule)] {
        let p = sig.dir.join(name);
        let _ = std::fs::remove_file(&p);
        if let Err(e) = std::fs::write(&p, text) {
            tracing::warn!("{}: {e}", p.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::{KadStatus, ServerStatus};

    fn lines(s: &str) -> Vec<&str> {
        s.lines().collect()
    }

    #[test]
    fn the_signature_tells_the_state_as_amule_writes_it() {
        let status = Status {
            server: Some(ServerStatus {
                name: "Big server".into(),
                addr: Some("1.2.3.4:4661".parse().unwrap()),
                ..Default::default()
            }),
            ed2k_id: 0x0500_0000,
            kad: Some(KadStatus {
                connected: true,
                firewalled: true,
                ..Default::default()
            }),
            dl_speed: 2048,
            ul_speed: 512,
            upload_queue: 7,
            shared_files: 12,
            total_received: 1000,
            total_sent: 2000,
            session_received: 100,
            session_sent: 200,
            uptime: 60,
            ..Default::default()
        };
        let (emule, amule) = texts(Some(&status), "me", "1.0");
        assert_eq!(lines(&emule), ["1|Big server|1.2.3.4|4661", "2.0|0.5|7"]);
        assert_eq!(
            lines(&amule),
            [
                "1",
                "Big server",
                "1.2.3.4",
                "4661",
                "H",
                "1",
                "2.0",
                "0.5",
                "7",
                "12",
                "me",
                "1000",
                "2000",
                "1.0",
                "100",
                "200",
                "60"
            ]
        );
        // Connecting, no Kad.
        let connecting = Status {
            connecting: true,
            ..Default::default()
        };
        let (emule, amule) = texts(Some(&connecting), "me", "1.0");
        assert_eq!(lines(&emule), ["0", "0.0|0.0|0"]);
        assert_eq!(lines(&amule)[..6], ["2", "0", "0", "0", "0", "0"]);
        // Zeroed at shutdown.
        let (emule, amule) = texts(None, "me", "1.0");
        assert_eq!(lines(&emule), ["0", "0.0|0.0|0"]);
        assert_eq!(
            lines(&amule),
            [
                "0", "0", "0", "0", "0", "0", "0.0", "0.0", "0", "0", "me", "0", "0", "1.0", "0",
                "0", "0"
            ]
        );
    }

    #[test]
    fn a_missing_folder_disables_it() {
        let dir = std::env::temp_dir();
        assert!(configured(true, &dir, 5).is_some());
        assert!(configured(false, &dir, 5).is_none());
        assert!(configured(true, &dir.join("remuled-no-such-sig-folder"), 5).is_none());
    }
}
