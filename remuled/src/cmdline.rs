// SPDX-License-Identifier: GPL-2.0-or-later
//! What amuled's command line does before it runs (`CamuleAppCommon::
//! InitCommon`, `CamuleApp::OnInit`): `--reset-config`, `--ec-config`,
//! and links given to it.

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

/// `CheckPassedLink`: the line `ED2KLinks` gets for a link given on the
/// command line. A magnet becomes its ed2k link; a file link is kept as
/// given (sources and hashes too) with `:category` always added, as the
/// reader takes a trailing number for one; a server or server list link
/// as given.
pub fn passed_link(given: &str, category: u32) -> Result<String, String> {
    use remule_core::link;
    let l = if link::is_magnet(given) {
        link::magnet_to_ed2k(given)
            .ok_or_else(|| format!("Cannot convert magnet link to eD2k: {given}"))?
    } else {
        given.to_owned()
    };
    let parsed =
        link::parse_any(&l).map_err(|e| format!("Invalid eD2k link \"{l}\" - ERROR: {e}"))?;
    let out = match parsed {
        link::Link::File(_) => format!("{l}:{category}"),
        _ => l.clone(),
    };
    if out.contains(['\r', '\n']) {
        return Err(format!(
            "Invalid eD2k link \"{l}\" - ERROR: line break in link"
        ));
    }
    Ok(out)
}

/// The links given on the command line (an `.emulecollection` standing
/// for every link in it) added to `dir`'s `ED2KLinks` for the client that
/// runs there; how many were, and what was wrong with the others.
pub fn pass_links(dir: &Path, given: &[String], category: u32) -> (usize, Vec<String>) {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    for g in given {
        let path = Path::new(g);
        if g.to_ascii_lowercase().ends_with(".emulecollection") && path.is_file() {
            match ed2k_formats::collection::open(path) {
                Some(links) if !links.is_empty() => {
                    for l in links {
                        match passed_link(&l, category) {
                            Ok(line) => lines.push(line),
                            Err(e) => errors.push(e),
                        }
                    }
                }
                _ => errors.push(format!("No usable links in collection: {g}")),
            }
            continue;
        }
        match passed_link(g, category) {
            Ok(line) => lines.push(line),
            Err(e) => errors.push(e),
        }
    }
    if !lines.is_empty() {
        if let Err(e) = crate::links_file::append(dir, &lines, 0) {
            errors.push(format!(
                "Failed to open 'ED2KLinks', cannot add links. ({e})"
            ));
            return (0, errors);
        }
    }
    (lines.len(), errors)
}

/// aMule's warning for a client run by the superuser.
pub const ROOT_WARNING: &str = "Warning! You are running remuled as root.\nDoing so is not recommended for security reasons,\nand you are advised to run remuled as an normal\nuser instead.";

/// Whether the process runs as root (Unix; never elsewhere).
pub fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: getuid cannot fail.
        unsafe { libc::getuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// The `lastversion` file: the versions run on this config directory,
/// newest first. aMule keeps its own there too.
pub const LAST_VERSION: &str = "lastversion";

/// How this program is named in `lastversion`.
pub fn version_line() -> String {
    format!("remuled {}", env!("CARGO_PKG_VERSION"))
}

/// `lastversion` updated for `version`: whether this is its first run on
/// the directory (it is then put first; at most 10 lines are kept).
pub fn first_run_of(dir: &Path, version: &str) -> std::io::Result<bool> {
    let path = dir.join(LAST_VERSION);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut lines: Vec<&str> = text.lines().collect();
    let first = !lines.contains(&version);
    if first {
        lines.insert(0, version);
    }
    lines.truncate(10);
    let mut out = lines.join("\n");
    out.push('\n');
    if out != text {
        std::fs::write(&path, out)?;
    }
    Ok(first)
}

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

/// `SetECPassFromStdin` (`--set-ec-pass-stdin`): a new EC password,
/// read with `read`, saved as its verifier with External Connections on;
/// what to say when it cannot be. A one-shot: the daemon does not run, and
/// the log is not opened, so the last run's is kept (aMule-org #2547).
pub fn set_ec_pass(
    dir: &Path,
    read: impl FnOnce() -> std::io::Result<String>,
) -> Result<(), String> {
    let password = read().map_err(|e| format!("Could not read the EC password: {e}"))?;
    if password.is_empty() {
        return Err("The EC password must not be empty.".into());
    }
    ec_config(dir, &password)
}

/// `getpass("Enter password for mule connection: ")`: read from the
/// terminal without echo where it can be turned off.
pub fn ask_password() -> std::io::Result<String> {
    ask_password_as("Enter password for mule connection: ")
}

/// [`ask_password`], asked with `prompt`.
pub fn ask_password_as(prompt: &str) -> std::io::Result<String> {
    use std::io::Write;
    print!("{prompt}");
    std::io::stdout().flush()?;
    let _quiet = NoEcho::new();
    let mut line = String::new();
    // No input at all (a script, /dev/null): an error, not an empty
    // password to ask again for forever.
    if std::io::stdin().read_line(&mut line)? == 0 {
        println!();
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "no password given: stdin is closed",
        ));
    }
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
    fn links_given_are_handed_to_the_client() {
        let d = temp("links");
        let hash = "ab".repeat(16);
        let file = format!("ed2k://|file|one.iso|1000|{hash}|/");
        let (n, errors) = pass_links(
            &d,
            &[
                file.clone(),
                "ed2k://|server|1.2.3.4|4661|/".into(),
                "http://not.ed2k/".into(),
            ],
            3,
        );
        assert_eq!(n, 2);
        assert_eq!(errors.len(), 1, "{errors:?}");
        let text = std::fs::read_to_string(d.join(crate::links_file::FILE)).unwrap();
        assert_eq!(
            text,
            format!("{file}:3\ned2k://|server|1.2.3.4|4661|/\n"),
            "a file link always carries its category"
        );
        assert_eq!(
            crate::links_file::take(&d).unwrap(),
            vec![
                (file.clone(), 3),
                ("ed2k://|server|1.2.3.4|4661|/".into(), 0)
            ]
        );
        assert!(passed_link(&file, 0).unwrap().ends_with("|/:0"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn lastversion_tells_a_first_run() {
        let d = temp("lastversion");
        std::fs::write(d.join(LAST_VERSION), "3.2.0\n").unwrap();
        assert!(first_run_of(&d, "remuled 1").unwrap());
        assert!(!first_run_of(&d, "remuled 1").unwrap());
        assert_eq!(
            std::fs::read_to_string(d.join(LAST_VERSION)).unwrap(),
            "remuled 1\n3.2.0\n",
            "newest first, aMule's kept"
        );
        for i in 2..15 {
            first_run_of(&d, &format!("remuled {i}")).unwrap();
        }
        let text = std::fs::read_to_string(d.join(LAST_VERSION)).unwrap();
        assert_eq!(text.lines().count(), 10);
        assert!(text.starts_with("remuled 14\n"));
        std::fs::remove_dir_all(&d).unwrap();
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

    /// `--set-ec-pass-stdin` (aMule-org #2547): the password saved, an
    /// empty or unreadable one refused, and the log left as it was.
    #[test]
    fn set_ec_pass_saves_and_keeps_the_log() {
        let d = temp("setecpass");
        std::fs::write(d.join("logfile"), "last run\n").unwrap();
        let e = set_ec_pass(&d, || Ok(String::new())).unwrap_err();
        assert_eq!(e, "The EC password must not be empty.");
        let e = set_ec_pass(&d, || {
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stdin is closed",
            ))
        })
        .unwrap_err();
        assert!(e.starts_with("Could not read the EC password"), "{e}");
        set_ec_pass(&d, || Ok("hunter2".into())).unwrap();
        let saved = std::fs::read_to_string(d.join("amule.conf")).unwrap();
        assert!(saved.contains("AcceptExternalConnections=1"), "{saved}");
        let conf = ed2k_formats::amule_conf::ConfFile::parse(&saved);
        let v = Verifier::decode(conf.get(keys::EC_PASSWORD_VERIFIER).unwrap()).unwrap();
        assert!(v.matches(&password_digest("hunter2")));
        assert_eq!(
            std::fs::read_to_string(d.join("logfile")).unwrap(),
            "last run\n"
        );
        assert!(!d.join("logfile.bak").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
