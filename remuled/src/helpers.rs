// SPDX-License-Identifier: GPL-2.0-or-later
//! The helper programs the core starts (`CamuleApp::OnInit`,
//! `StartAmuleApi`, HelperBinaryPath.h, AmuleApiRestart.h): amuleweb when
//! `/WebServer/Enabled`, amuleapi when `/AmuleApi/Enabled`.
//!
//! A helper configured by a bare name (the defaults `amuleweb` and
//! `amuleapi`) is looked for next to this program first, then on `PATH`.
//! Each is handed a one-run EC token in a file of the config directory
//! (`amuleapi-ec-token`, `amuleweb-ec-token`, written owner-only), which it
//! reads and deletes; the core accepts logins with that token for as long
//! as the helper runs. amuleapi is started again after a failure, 5 s
//! later, then 10, 20, 40 and every minute, a minute of stable running
//! ending the streak.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// `EcTokenFilePath`, `EcWebTokenFilePath`.
pub const API_TOKEN_FILE: &str = "amuleapi-ec-token";
pub const WEB_TOKEN_FILE: &str = "amuleweb-ec-token";

/// `EC_TOKEN_FILE_TTL_MS`: a token file not taken by then is removed.
pub const TOKEN_FILE_TTL: Duration = Duration::from_secs(10);

/// What `amule.conf` says about the helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSettings {
    pub web_enabled: bool,
    /// `/WebServer/Path` (`amuleweb`), or `-w`'s.
    pub web_path: String,
    pub api_enabled: bool,
    /// `/AmuleApi/Path` (`amuleapi`).
    pub api_path: String,
    /// `/AmuleApi/BindAddress` (127.0.0.1), `/AmuleApi/HttpPort` (4713).
    pub api_bind: String,
    pub api_port: u16,
}

impl Default for HelperSettings {
    fn default() -> Self {
        HelperSettings {
            web_enabled: false,
            web_path: "amuleweb".into(),
            api_enabled: false,
            api_path: "amuleapi".into(),
            api_bind: "127.0.0.1".into(),
            api_port: 4713,
        }
    }
}

impl HelperSettings {
    /// From `amule.conf`, aMule's defaults where it says nothing.
    pub fn load(conf: &ed2k_formats::amule_conf::ConfFile) -> HelperSettings {
        use ed2k_formats::amule_conf::parse_long;
        let d = HelperSettings::default();
        let flag = |k: &str| conf.get(k).and_then(parse_long).is_some_and(|v| v != 0);
        let text = |k: &str, def: &str| {
            conf.get(k)
                .filter(|v| !v.is_empty())
                .unwrap_or(def)
                .to_owned()
        };
        HelperSettings {
            web_enabled: flag("/WebServer/Enabled"),
            web_path: text("/WebServer/Path", &d.web_path),
            api_enabled: flag("/AmuleApi/Enabled"),
            api_path: text("/AmuleApi/Path", &d.api_path),
            api_bind: text("/AmuleApi/BindAddress", &d.api_bind),
            api_port: conf
                .get("/AmuleApi/HttpPort")
                .and_then(parse_long)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p != 0)
                .unwrap_or(d.api_port),
        }
    }
}

/// `ResolveHelperBinary`: a path with a folder as it is; a bare name next
/// to `self_exe` when it is there; else, on Unix, the name for the
/// system's `PATH` search, and on Windows the first `PATH` entry that has
/// it (`.exe` added), none when no entry does.
pub fn resolve(configured: &str, self_exe: &Path, search_path: &str) -> Option<PathBuf> {
    if configured.is_empty() {
        return None;
    }
    let as_given = Path::new(configured);
    if as_given.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
        return Some(as_given.to_owned());
    }
    let mut name = configured.to_owned();
    if cfg!(windows) && as_given.extension().is_none() {
        name.push_str(".exe");
    }
    if let Some(dir) = self_exe.parent() {
        let sibling = dir.join(&name);
        if is_executable(&sibling) {
            return Some(sibling);
        }
    }
    if cfg!(windows) {
        std::env::split_paths(search_path)
            .filter(|d| d.is_absolute())
            .map(|d| d.join(&name))
            .find(|p| is_executable(p))
    } else {
        Some(PathBuf::from(configured))
    }
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

/// `AmuleApiArguments`: the config directory, the HTTP bind and port, and
/// where the EC listener is (a wildcard bind reached over loopback).
pub fn amuleapi_args(
    config_dir: &Path,
    bind: &str,
    http_port: u16,
    ec: Option<std::net::SocketAddrV4>,
) -> Vec<String> {
    let mut a = vec![
        format!("--config-dir={}", config_dir.display()),
        format!("--bind={bind}"),
        format!("--http-port={http_port}"),
    ];
    if let Some(ec) = ec.filter(|e| e.port() != 0) {
        let host = if ec.ip().is_unspecified() {
            std::net::Ipv4Addr::LOCALHOST
        } else {
            *ec.ip()
        };
        a.push(format!("--host={host}"));
        a.push(format!("--port={}", ec.port()));
    }
    a
}

/// amuleweb's: aMule's own config file, which it reads its settings from.
pub fn amuleweb_args(config_dir: &Path) -> Vec<String> {
    vec![format!(
        "--amule-config-file={}",
        config_dir.join("amule.conf").display()
    )]
}

/// `GenerateEcToken`: 16 random bytes as 32 lowercase hex characters, the
/// shape of the password digest EC's challenge takes.
pub fn new_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `WriteFileAtomic0600`: the token and a newline, readable by the owner
/// only, put in place whole.
pub fn write_token(path: &Path, token: &str) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    {
        use std::io::Write;
        let mut f = o.open(&tmp)?;
        f.write_all(format!("{token}\n").as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// `AmuleApiRestart`: when to start amuleapi again after it failed.
#[derive(Debug, Default, Clone)]
pub struct Restart {
    started: Option<Instant>,
    due: Option<Instant>,
    delay: Duration,
}

impl Restart {
    pub fn started(&mut self, now: Instant) {
        self.started = Some(now);
        self.due = None;
    }

    /// It stopped with a failure: the next try scheduled.
    pub fn failed(&mut self, now: Instant) {
        // A minute of stable running ends the earlier streak.
        if self
            .started
            .is_some_and(|s| now.duration_since(s) >= Duration::from_secs(60))
        {
            self.delay = Duration::ZERO;
        }
        self.started = None;
        self.delay = if self.delay.is_zero() {
            Duration::from_secs(5)
        } else if self.delay < Duration::from_secs(30) {
            self.delay * 2
        } else {
            Duration::from_secs(60)
        };
        self.due = Some(now + self.delay);
    }

    pub fn cancel(&mut self) {
        *self = Restart::default();
    }

    pub fn due(&self) -> Option<Instant> {
        self.due
    }

    pub fn delay(&self) -> Duration {
        self.delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_read_with_amules_defaults() {
        let conf = ed2k_formats::amule_conf::ConfFile::parse(
            "[AmuleApi]\nEnabled=1\nHttpPort=8080\n[WebServer]\nPath=/opt/aMule/amuleweb\n",
        );
        let s = HelperSettings::load(&conf);
        assert!(s.api_enabled && !s.web_enabled);
        assert_eq!((s.api_port, s.api_bind.as_str()), (8080, "127.0.0.1"));
        assert_eq!(s.web_path, "/opt/aMule/amuleweb");
        assert_eq!(s.api_path, "amuleapi");
        assert_eq!(
            HelperSettings::load(&ed2k_formats::amule_conf::ConfFile::new()),
            HelperSettings::default()
        );
    }

    #[test]
    fn helpers_are_found_as_amule_finds_them() {
        let d = std::env::temp_dir().join(format!("remuled-helpers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let me = d.join("remuled");
        // A path with a folder: as it is.
        assert_eq!(
            resolve("/usr/local/bin/amuleapi", &me, ""),
            Some(PathBuf::from("/usr/local/bin/amuleapi"))
        );
        assert_eq!(resolve("", &me, ""), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Not beside us: the bare name, for PATH.
            assert_eq!(
                resolve("amuleapi", &me, ""),
                Some(PathBuf::from("amuleapi"))
            );
            let sib = d.join("amuleapi");
            std::fs::write(&sib, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&sib, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(resolve("amuleapi", &me, ""), Some(sib));
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn amuleapi_is_told_where_the_core_listens() {
        let a = amuleapi_args(
            Path::new("/home/u/.aMule"),
            "0.0.0.0",
            4713,
            Some("0.0.0.0:4712".parse().unwrap()),
        );
        assert_eq!(
            a,
            [
                "--config-dir=/home/u/.aMule",
                "--bind=0.0.0.0",
                "--http-port=4713",
                "--host=127.0.0.1",
                "--port=4712"
            ]
        );
        assert_eq!(
            amuleapi_args(Path::new("/c"), "127.0.0.1", 1, None).len(),
            3
        );
        assert_eq!(
            amuleweb_args(Path::new("/c")),
            [format!(
                "--amule-config-file={}",
                Path::new("/c").join("amule.conf").display()
            )]
        );
    }

    #[test]
    fn tokens_are_fresh_and_kept_private() {
        let t = new_token();
        assert_eq!(t.len(), 32);
        assert!(t
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_ne!(t, new_token());
        assert!(remule_ec::srp::is_password_digest(&t));
        let p = std::env::temp_dir().join(format!("remuled-token-{}", std::process::id()));
        write_token(&p, &t).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("{t}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn restarts_back_off_as_amules() {
        let t = Instant::now();
        let mut r = Restart::default();
        r.started(t);
        let mut delays = Vec::new();
        for i in 0..6 {
            r.failed(t + Duration::from_secs(i));
            delays.push(r.delay().as_secs());
        }
        assert_eq!(delays, [5, 10, 20, 40, 60, 60]);
        // A minute of stable running: back to 5 s.
        r.started(t + Duration::from_secs(100));
        r.failed(t + Duration::from_secs(200));
        assert_eq!(r.delay(), Duration::from_secs(5));
        r.cancel();
        assert_eq!(r.due(), None);
    }
}
