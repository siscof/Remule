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
#[derive(Debug, Clone)]
pub struct Restart {
    started: Option<Instant>,
    due: Option<Instant>,
    delay: Duration,
    /// The policy's second (shorter in tests, as `AmuleApiRestart`'s).
    second: Duration,
}

impl Default for Restart {
    fn default() -> Self {
        Restart::with_second(Duration::from_secs(1))
    }
}

impl Restart {
    pub fn with_second(second: Duration) -> Restart {
        Restart {
            started: None,
            due: None,
            delay: Duration::ZERO,
            second,
        }
    }

    pub fn started(&mut self, now: Instant) {
        self.started = Some(now);
        self.due = None;
    }

    /// It stopped with a failure: the next try scheduled.
    pub fn failed(&mut self, now: Instant) {
        // A minute of stable running ends the earlier streak.
        let sec = self.second;
        if self
            .started
            .is_some_and(|s| now.duration_since(s) >= sec * 60)
        {
            self.delay = Duration::ZERO;
        }
        self.started = None;
        self.delay = if self.delay.is_zero() {
            sec * 5
        } else if self.delay < sec * 30 {
            self.delay * 2
        } else {
            sec * 60
        };
        self.due = Some(now + self.delay);
    }

    pub fn cancel(&mut self) {
        *self = Restart::with_second(self.second);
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

/// Where a token goes, and what is set in the credentials for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    Api,
    Web,
}

impl Which {
    fn file(self) -> &'static str {
        match self {
            Which::Api => API_TOKEN_FILE,
            Which::Web => WEB_TOKEN_FILE,
        }
    }
}

type SharedCreds = std::sync::Arc<std::sync::RwLock<remule_ec::server::Credentials>>;

/// `ClearAmuleApiToken` / `ClearAmulewebToken`: the token no longer
/// accepted and its file gone.
pub fn clear_token(config_dir: &Path, creds: &SharedCreds, which: Which) {
    let mut c = creds.write().unwrap_or_else(|e| e.into_inner());
    match which {
        Which::Api => c.api_token = None,
        Which::Web => c.web_token = None,
    }
    let _ = std::fs::remove_file(config_dir.join(which.file()));
}

/// A fresh token written for the helper and accepted from now on; false
/// when it could not be (the helper then falls back to its own settings).
pub fn issue_token(config_dir: &Path, creds: &SharedCreds, which: Which) -> bool {
    clear_token(config_dir, creds, which);
    let token = new_token();
    let Ok(v) = remule_ec::srp::Verifier::create_random(&token) else {
        return false;
    };
    let path = config_dir.join(which.file());
    if write_token(&path, &token).is_err() {
        return false;
    }
    {
        let mut c = creds.write().unwrap_or_else(|e| e.into_inner());
        match which {
            Which::Api => c.api_token = Some(v),
            Which::Web => c.web_token = Some(v),
        }
    }
    // Not taken within the time allowed: removed all the same.
    tokio::spawn(async move {
        tokio::time::sleep(TOKEN_FILE_TTL).await;
        let _ = std::fs::remove_file(path);
    });
    true
}

/// A helper started: its process, `None` (said why) when it could not be.
fn spawn(exe: &Path, args: &[String]) -> std::io::Result<tokio::process::Child> {
    tokio::process::Command::new(exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
}

/// How long a helper asked to end is given before it is killed.
pub const TERMINATE_GRACE: Duration = Duration::from_secs(3);

/// At shutdown (`OnExit`): "Terminating {name} instance with pid N", a
/// SIGTERM it can save on, then killed if it has not ended in time.
async fn terminate(child: &mut tokio::process::Child, name: &str) {
    let Some(pid) = child.id() else {
        return;
    };
    tracing::info!("Terminating {name} instance with pid '{pid}' ... ");
    #[cfg(unix)]
    {
        // SAFETY: a signal to the child this process started and waits for.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        if tokio::time::timeout(TERMINATE_GRACE, child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    tracing::info!("Killing {name} instance with pid '{pid}' ... ");
    let _ = child.kill().await;
}

/// Until `stop` is set (never, once its sender is gone).
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        if stop.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// This program, for helpers beside it.
fn self_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_default()
}

/// "Run webserver?": amuleweb started once, pointed at aMule's config
/// file and handed its own token (not started without one), and let go
/// of (its token cleared) when `stop` says so or it ends. Not restarted.
pub async fn run_amuleweb(
    s: HelperSettings,
    config_dir: PathBuf,
    creds: SharedCreds,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let Some(exe) = resolve(
        &s.web_path,
        &self_exe(),
        &std::env::var("PATH").unwrap_or_default(),
    ) else {
        tracing::warn!(
            "Not starting {}: it is neither next to aMule nor on PATH.",
            s.web_path
        );
        return;
    };
    if !issue_token(&config_dir, &creds, Which::Web) {
        tracing::warn!("Could not prepare the amuleweb EC token.");
        tracing::warn!(
            "Could not prepare the amuleweb authentication token. The web server was not started."
        );
        return;
    }
    let mut child = match spawn(&exe, &amuleweb_args(&config_dir)) {
        Ok(c) => c,
        Err(e) => {
            clear_token(&config_dir, &creds, Which::Web);
            tracing::warn!(
                "You requested to run web server on startup, but the amuleweb binary cannot be run ({e}). Please install the package containing aMule web server."
            );
            return;
        }
    };
    tracing::info!("web server running on pid {}", child.id().unwrap_or(0));
    tokio::select! {
        _ = child.wait() => {}
        _ = stopped(&mut stop) => terminate(&mut child, "amuleweb").await,
    }
    // `OnAmulewebTerminated`.
    clear_token(&config_dir, &creds, Which::Web);
}

/// `StartAmuleApi` with the daemon: amuleapi run (its token issued), and
/// let go of (its token cleared) when `stop` says so or it ends.
pub async fn run_amuleapi(
    s: HelperSettings,
    config_dir: PathBuf,
    ec: Option<std::net::SocketAddrV4>,
    creds: SharedCreds,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    run_amuleapi_paced(s, config_dir, ec, creds, stop, Duration::from_secs(1)).await
}

/// [`run_amuleapi`], its restart policy's second given.
async fn run_amuleapi_paced(
    s: HelperSettings,
    config_dir: PathBuf,
    ec: Option<std::net::SocketAddrV4>,
    creds: SharedCreds,
    mut stop: tokio::sync::watch::Receiver<bool>,
    second: Duration,
) {
    let Some(exe) = resolve(
        &s.api_path,
        &self_exe(),
        &std::env::var("PATH").unwrap_or_default(),
    ) else {
        tracing::warn!(
            "Not starting {}: it is neither next to aMule nor on PATH.",
            s.api_path
        );
        return;
    };
    let args = amuleapi_args(&config_dir, &s.api_bind, s.api_port, ec);
    let mut restart = Restart::with_second(second);
    let mut startup = true;
    loop {
        if !issue_token(&config_dir, &creds, Which::Api) {
            tracing::warn!(
                "Could not write the amuleapi EC token to {}; amuleapi will fall back to its configured password.",
                config_dir.join(API_TOKEN_FILE).display()
            );
        }
        let failed = match spawn(&exe, &args) {
            Err(e) => {
                clear_token(&config_dir, &creds, Which::Api);
                if startup {
                    tracing::warn!(
                        "You requested to run amuleapi on startup, but the amuleapi binary cannot be run ({e}). Please install the package containing aMule's REST API server."
                    );
                    return;
                }
                tracing::info!("Could not launch amuleapi during automatic restart.");
                true
            }
            Ok(mut child) => {
                restart.started(Instant::now());
                tracing::info!("amuleapi running on pid {}", child.id().unwrap_or(0));
                tokio::select! {
                    status = child.wait() => {
                        clear_token(&config_dir, &creds, Which::Api);
                        // `OnAmuleApiTerminated`: a failure is started again,
                        // a clean exit is left at that.
                        match status {
                            Ok(st) if st.success() => false,
                            Ok(st) => {
                                tracing::warn!("amuleapi stopped: {st}");
                                true
                            }
                            Err(_) => true,
                        }
                    }
                    _ = stopped(&mut stop) => {
                        terminate(&mut child, "amuleapi").await;
                        clear_token(&config_dir, &creds, Which::Api);
                        return;
                    }
                }
            }
        };
        startup = false;
        if !failed {
            restart.cancel();
            return;
        }
        // `ScheduleAmuleApiRestart`.
        restart.failed(Instant::now());
        tracing::info!(
            "Restarting amuleapi in {} seconds.",
            restart.delay().as_secs()
        );
        let due = restart.due().unwrap_or_else(Instant::now);
        tokio::select! {
            _ = tokio::time::sleep_until(due.into()) => {}
            _ = stopped(&mut stop) => return,
        }
    }
}

#[cfg(all(test, unix))]
mod run_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in helper: it writes its arguments and the token it was
    /// handed (deleting the file, as amuleapi does), then waits.
    pub fn fake_helper(dir: &Path, name: &str, token_file: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\necho \"$@\" > \"{d}/{name}.args\"\ncat \"{d}/{token_file}\" > \"{d}/{name}.token\" && rm -f \"{d}/{token_file}\"\nexec sleep 30\n",
                d = dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    pub async fn wait_for(p: &Path) -> String {
        for _ in 0..100 {
            if let Ok(t) = std::fs::read_to_string(p) {
                if !t.is_empty() {
                    return t;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{} never came", p.display());
    }

    /// `OnAmuleApiTerminated`: a failed amuleapi is started again, after
    /// the backoff's first 5 "seconds".
    #[tokio::test]
    async fn a_failed_amuleapi_is_started_again() {
        let d = std::env::temp_dir().join(format!("remuled-restart-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // It counts its starts and fails the first time.
        let exe = d.join("amuleapi");
        std::fs::write(
            &exe,
            format!(
                "#!/bin/sh
echo x >> \"{d}/starts\"
[ $(wc -l < \"{d}/starts\") -ge 2 ] && exec sleep 30
exit 3
",
                d = d.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let creds: SharedCreds = std::sync::Arc::new(std::sync::RwLock::new(
            remule_ec::server::Credentials::new(None),
        ));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let s = HelperSettings {
            api_enabled: true,
            api_path: exe.display().to_string(),
            ..Default::default()
        };
        // A policy second of 20 ms: started again 100 ms after failing.
        let run = tokio::spawn(run_amuleapi_paced(
            s,
            d.clone(),
            None,
            creds.clone(),
            rx,
            Duration::from_millis(20),
        ));
        let mut starts = 0;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            starts = std::fs::read_to_string(d.join("starts")).map_or(0, |t| t.lines().count());
            if starts >= 2 {
                break;
            }
        }
        assert_eq!(starts, 2, "started again after failing");
        tx.send(true).unwrap();
        run.await.unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Stopped, a helper gets a SIGTERM it can act on (this one writes it
    /// down and leaves), not a kill.
    #[tokio::test]
    async fn helpers_are_asked_to_end() {
        let d = std::env::temp_dir().join(format!("remuled-term-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("amuleweb");
        std::fs::write(
            &exe,
            format!(
                "#!/bin/sh
trap 'echo term > \"{d}/got\"; exit 0' TERM
echo up > \"{d}/up\"
while true; do sleep 0.05; done
",
                d = d.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let creds: SharedCreds = std::sync::Arc::new(std::sync::RwLock::new(
            remule_ec::server::Credentials::new(None),
        ));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let s = HelperSettings {
            web_enabled: true,
            web_path: exe.display().to_string(),
            ..Default::default()
        };
        let run = tokio::spawn(run_amuleweb(s, d.clone(), creds, rx));
        wait_for(&d.join("up")).await;
        tx.send(true).unwrap();
        run.await.unwrap();
        assert_eq!(wait_for(&d.join("got")).await.trim(), "term");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn amuleweb_is_started_with_its_own_token() {
        let d = std::env::temp_dir().join(format!("remuled-run-web-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let exe = fake_helper(&d, "amuleweb", WEB_TOKEN_FILE);
        let creds: SharedCreds = std::sync::Arc::new(std::sync::RwLock::new(
            remule_ec::server::Credentials::new(None),
        ));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let s = HelperSettings {
            web_enabled: true,
            web_path: exe.display().to_string(),
            ..Default::default()
        };
        let run = tokio::spawn(run_amuleweb(s, d.clone(), creds.clone(), rx));
        let args = wait_for(&d.join("amuleweb.args")).await;
        assert_eq!(
            args.trim(),
            format!("--amule-config-file={}", d.join("amule.conf").display())
        );
        let token = wait_for(&d.join("amuleweb.token")).await;
        {
            let c = creds.read().unwrap();
            assert!(c.web_token.as_ref().unwrap().matches(token.trim()));
            assert!(c.api_token.is_none(), "amuleapi's is apart");
        }
        tx.send(true).unwrap();
        run.await.unwrap();
        assert!(creds.read().unwrap().web_token.is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn amuleapi_is_started_with_its_token_and_let_go_of() {
        let d = std::env::temp_dir().join(format!("remuled-run-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let exe = fake_helper(&d, "amuleapi", API_TOKEN_FILE);
        let creds: SharedCreds = std::sync::Arc::new(std::sync::RwLock::new(
            remule_ec::server::Credentials::new(None),
        ));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let s = HelperSettings {
            api_enabled: true,
            api_path: exe.display().to_string(),
            ..Default::default()
        };
        let run = tokio::spawn(run_amuleapi(
            s,
            d.clone(),
            Some("127.0.0.1:4712".parse().unwrap()),
            creds.clone(),
            rx,
        ));
        let args = wait_for(&d.join("amuleapi.args")).await;
        assert_eq!(
            args.trim(),
            format!(
                "--config-dir={} --bind=127.0.0.1 --http-port=4713 --host=127.0.0.1 --port=4712",
                d.display()
            )
        );
        let token = wait_for(&d.join("amuleapi.token")).await;
        let token = token.trim();
        assert_eq!(token.len(), 32);
        {
            let c = creds.read().unwrap();
            assert!(c.api_token.as_ref().unwrap().matches(token), "accepted");
            assert!(c.web_token.is_none());
        }
        tx.send(true).unwrap();
        run.await.unwrap();
        assert!(
            creds.read().unwrap().api_token.is_none(),
            "no longer accepted"
        );
        assert!(!d.join(API_TOKEN_FILE).exists());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
