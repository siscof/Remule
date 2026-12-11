// SPDX-License-Identifier: GPL-2.0-or-later
//! What amuled's command line does before it runs (`CamuleAppCommon::
//! InitCommon`, `CamuleApp::OnInit`): `--reset-config`, `--ec-config`.

use std::path::Path;

use ed2k_formats::amule_conf::keys;
use remule_ec::srp::{password_digest, Verifier};

/// The settings file the options act on (`m_configFile`).
pub const CONFIG_FILE: &str = "amule.conf";

/// `--reset-config`: `amule.conf` set aside as `amule.conf.backup` (an
/// older backup removed first), so this run starts from the defaults.
pub fn reset_config(dir: &Path) -> Result<(), String> {
    let conf = dir.join(CONFIG_FILE);
    let backup = dir.join(format!("{CONFIG_FILE}.backup"));
    let _ = std::fs::remove_file(&backup);
    match std::fs::rename(&conf, &backup) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Could not set {} aside: {e}", conf.display())),
    }
}

/// What `--reset-config` tells (aMule's words).
pub const RESET_NOTE: &str = "Your settings have been reset to default values.\nThe old config file has been saved as amule.conf.backup";

/// `GetPassword(false)`: the MD5 digest of a password, `None` for the
/// empty one ("No empty password allowed.").
pub fn digest(password: &str) -> Option<String> {
    (!password.is_empty()).then(|| password_digest(password))
}

/// `--ec-config` with the password asked: its verifier saved (the older
/// `ECPassword` dropped) and External Connections switched on.
pub fn ec_config(dir: &Path, password: &str) -> Result<(), String> {
    let digest = digest(password).ok_or("No empty password allowed.")?;
    let v = Verifier::create_random(&digest)
        .map_err(|_| "Could not generate ECPasswordVerifier.".to_owned())?;
    crate::config::update_conf(dir, |c| {
        c.set(keys::EC_PASSWORD_VERIFIER, &v.encode());
        c.remove(keys::EC_PASSWORD_LEGACY);
        c.set("/ExternalConnect/AcceptExternalConnections", "1");
    })
    .map_err(|_| "Could not save AcceptExternalConnections to amule.conf.".to_owned())
}

/// `getpass("Enter password for mule connection: ")`: read from the
/// terminal without echo where it can be turned off.
pub fn ask_password() -> std::io::Result<String> {
    use std::io::Write;
    print!("Enter password for mule connection: ");
    std::io::stdout().flush()?;
    let _quiet = NoEcho::new();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    println!();
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// Echo off on a Unix terminal for as long as it lives.
struct NoEcho {
    #[cfg(unix)]
    saved: Option<libc::termios>,
}

impl NoEcho {
    #[cfg(unix)]
    fn new() -> NoEcho {
        // SAFETY: termios calls on stdin with a zeroed, then filled, struct.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return NoEcho { saved: None };
            }
            let saved = t;
            t.c_lflag &= !libc::ECHO;
            libc::tcsetattr(0, libc::TCSANOW, &t);
            NoEcho { saved: Some(saved) }
        }
    }

    #[cfg(not(unix))]
    fn new() -> NoEcho {
        NoEcho {}
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(t) = self.saved {
            // SAFETY: restoring what tcgetattr gave.
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &t);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("remuled-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn reset_config_sets_the_settings_aside() {
        let d = temp("reset");
        std::fs::write(d.join("amule.conf"), "[eMule]\nNick=old\n").unwrap();
        std::fs::write(d.join("amule.conf.backup"), "older").unwrap();
        reset_config(&d).unwrap();
        assert!(!d.join("amule.conf").exists());
        assert_eq!(
            std::fs::read_to_string(d.join("amule.conf.backup")).unwrap(),
            "[eMule]\nNick=old\n"
        );
        // Nothing to set aside: nothing to do.
        reset_config(&d).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn ec_config_saves_a_verifier_and_turns_ec_on() {
        let d = temp("ecconfig");
        std::fs::write(
            d.join("amule.conf"),
            "[ExternalConnect]\nAcceptExternalConnections=0\nECPassword=5ebe2294ecd0e0f08eab7690d2a6ee69\n",
        )
        .unwrap();
        assert!(ec_config(&d, "").is_err(), "no empty password");
        ec_config(&d, "hunter2").unwrap();
        let saved = std::fs::read_to_string(d.join("amule.conf")).unwrap();
        assert!(saved.contains("AcceptExternalConnections=1"), "{saved}");
        assert!(!saved.contains("ECPassword="), "{saved}");
        let conf = ed2k_formats::amule_conf::ConfFile::parse(&saved);
        let v = Verifier::decode(conf.get(keys::EC_PASSWORD_VERIFIER).unwrap()).unwrap();
        assert!(v.matches(&password_digest("hunter2")));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
