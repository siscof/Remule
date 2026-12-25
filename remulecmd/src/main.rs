// SPDX-License-Identifier: GPL-2.0-or-later
//! `remulecmd`: amulecmd ported to Rust. A text client for a running
//! `amuled` (3.3 or later) or `remuled`, over External Connections.
//!
//!     remulecmd [-h HOST] [-p PORT] [--password-stdin] [-c COMMAND] ...
//!
//! It reads the same `remote.conf` amulecmd reads (in `~/.aMule`, or
//! `%APPDATA%\aMule` on Windows), takes the same options and commands and
//! prints what amulecmd prints, so scripts written for amulecmd keep
//! working. Not ported: translations (`--locale` is accepted and ignored)
//! and line editing.
//!
//! A password is never taken from the command line (aMule-org #2531): it is
//! the `[EC]/PasswordMD5` of `remote.conf`, or the first line of stdin with
//! `--password-stdin` (hidden on a terminal), the rest of stdin still read
//! as commands.

mod app;
mod commands;
mod format;

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use ed2k_formats::amule_conf::{parse_long, ConfFile};
use remule_ec::codes::*;
use remule_ec::{srp, Client, ConnectOptions, Error, Packet};

use app::{App, Link};

const NAME: &str = "remulecmd";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// What amulecmd says it is in its greeting.
const GREETING: &str = "remule text client";
/// The only password key of `remote.conf` (`ECClientPassword::KEY`).
const PASSWORD_KEY: &str = "/EC/PasswordMD5";
/// The key it replaces, moved to it on load.
const LEGACY_PASSWORD_KEY: &str = "/EC/Password";

const USAGE: &str = "\
Usage: remulecmd [--help] [-h <str>] [-p <num>] [--password-stdin] [-f <str>] [-q] [-v] [-l <str>] [-w] [--version] [--force-zlib] [-c <str>] [--space-separated]
  --help                      Show this help text.
  -h, --host=<str>            Host where aMule is running. (default: 127.0.0.1)
  -p, --port=<num>            aMule's port for External Connection. (default: 4712)
  --password-stdin            Read the External Connection password from the first line of stdin (hidden on a terminal).
  -f, --config-file=<str>     Read configuration from file.
  -q, --quiet                 Do not print any output to stdout.
  -v, --verbose               Be verbose - show also debug messages.
  -l, --locale=<str>          Sets program locale (language).
  -w, --write-config          Write command line options to config file.
  --version                   Print program version.
  --force-zlib                Force ZLIB compression regardless of dialed-IP locality (useful when the server is reachable over a VPN tunnel that resolves to a LAN IP).
  -c, --command=<str>         Execute <str> and exit.
  --space-separated           Separate list fields with spaces, as before, instead of tabs.
";

/// The command line, as wxCmdLineParser reads amulecmd's.
#[derive(Default, Debug)]
struct Options {
    help: bool,
    host: Option<String>,
    port: Option<String>,
    password_stdin: bool,
    config_file: Option<String>,
    quiet: bool,
    write_config: bool,
    version: bool,
    force_zlib: bool,
    command: Option<String>,
    space_separated: bool,
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        i += 1;
        let (name, inline) = if let Some(long) = arg.strip_prefix("--") {
            match long.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (long.to_string(), None),
            }
        } else if let Some(short) = arg.strip_prefix('-').filter(|s| !s.is_empty()) {
            let (c, rest) = short.split_at(short.chars().next().unwrap().len_utf8());
            let long = match c {
                "h" => "host",
                "p" => "port",
                "f" => "config-file",
                "q" => "quiet",
                "v" => "verbose",
                "l" => "locale",
                "w" => "write-config",
                "c" => "command",
                _ => return Err(format!("Unknown option '{arg}'")),
            };
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            (
                long.to_string(),
                (!rest.is_empty()).then(|| rest.to_string()),
            )
        } else {
            return Err(format!("Unexpected parameter '{arg}'"));
        };
        let mut value = || -> Result<String, String> {
            if let Some(v) = &inline {
                return Ok(v.clone());
            }
            let v = args
                .get(i)
                .cloned()
                .ok_or_else(|| format!("Option '{name}' requires a value."))?;
            i += 1;
            Ok(v)
        };
        match name.as_str() {
            "help" => o.help = true,
            "host" => o.host = Some(value()?),
            "port" => o.port = Some(value()?),
            "password-stdin" => o.password_stdin = true,
            "config-file" => o.config_file = Some(value()?),
            "quiet" => o.quiet = true,
            "verbose" => {}
            "locale" => drop(value()?),
            "write-config" => o.write_config = true,
            "version" => o.version = true,
            "force-zlib" => o.force_zlib = true,
            "command" => o.command = Some(value()?),
            "space-separated" => o.space_separated = true,
            _ => return Err(format!("Unknown long option '{name}'")),
        }
    }
    Ok(o)
}

/// aMule's user data directory.
fn user_config_dir() -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("APPDATA").map_or_else(PathBuf::new, |d| PathBuf::from(d).join("aMule"))
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map_or_else(PathBuf::new, |d| {
            PathBuf::from(d).join("Library/Application Support/aMule")
        })
    } else {
        std::env::var_os("HOME").map_or_else(PathBuf::new, |d| PathBuf::from(d).join(".aMule"))
    }
}

/// `GetConfigDir`: `./config` when it holds the file ("portable aMule").
fn config_dir(probe: &str) -> PathBuf {
    let portable = std::env::current_dir().unwrap_or_default().join("config");
    if portable.join(probe).is_file() {
        portable
    } else {
        user_config_dir()
    }
}

/// `FinalizeFilename`: `~/` expanded, a bare name put in the config dir.
fn finalize_filename(name: &str, dir: &Path) -> PathBuf {
    if let Some(rest) = name.strip_prefix("~/").or_else(|| name.strip_prefix("~\\")) {
        if let Some(home) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
            return PathBuf::from(home).join(rest);
        }
    }
    if cfg!(windows)
        && name.len() >= 2
        && name.as_bytes()[1] == b':'
        && name.as_bytes()[0].is_ascii_alphabetic()
    {
        return PathBuf::from(name);
    }
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    if !name.contains(separators) {
        return dir.join(name);
    }
    PathBuf::from(name)
}

/// `CECFileConfig::ReadHash`: a 32-digit MD5 or nothing.
fn read_hash(conf: &ConfFile, path: &str) -> String {
    match conf.get(path) {
        Some(v) if srp::is_password_digest(v) => v.to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// The settings the connection is made with.
struct Settings {
    host: String,
    port: i64,
    /// MD5 hex of the password, lower case; empty for none.
    password: String,
    zlib: bool,
    force_zlib: bool,
    locale: String,
}

impl Settings {
    /// `LoadConfigFile`.
    fn load(conf: &ConfFile) -> Self {
        Settings {
            host: conf.get("/EC/Host").unwrap_or("127.0.0.1").to_string(),
            port: conf.get("/EC/Port").and_then(parse_long).unwrap_or(4712),
            password: read_hash(conf, PASSWORD_KEY),
            zlib: conf.get("/EC/ZLIB").and_then(parse_long).unwrap_or(1) != 0,
            force_zlib: conf.get("/EC/ForceZLIB").and_then(parse_long).unwrap_or(0) != 0,
            locale: conf.get("/Locale").unwrap_or("").to_string(),
        }
    }

    /// `SaveConfigFile`.
    fn save(&self, conf: &mut ConfFile) {
        conf.set("/Locale", &self.locale);
        conf.set("/EC/Host", &self.host);
        conf.set("/EC/Port", &self.port.to_string());
        conf.set(PASSWORD_KEY, &self.password.to_ascii_uppercase());
        conf.remove(LEGACY_PASSWORD_KEY);
        conf.set("/EC/ZLIB", if self.zlib { "1" } else { "0" });
        conf.set("/EC/ForceZLIB", if self.force_zlib { "1" } else { "0" });
        conf.remove("/EC/Encryption");
    }
}

/// `FlushConfigFile`: written, readable by its owner only.
fn write_config(path: &Path, conf: &ConfFile) -> bool {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if std::fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    let written = std::fs::write(path, conf.to_bytes()).is_ok();
    #[cfg(unix)]
    if written {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    written
}

/// What `ECClientPassword::MigrateRemoteConf` did to `remote.conf`.
#[derive(Debug, PartialEq, Eq)]
enum Migration {
    /// No `[EC]/Password`: nothing to do.
    Unchanged,
    /// `[EC]/Password` moved to `[EC]/PasswordMD5`; the file needs saving.
    Moved,
    /// Both keys hold a password: neither can be known to be the current one.
    Conflict,
}

/// `MigrateLegacyKey`: `[EC]/Password` (a digest, as amulecmd saved it)
/// moved to `[EC]/PasswordMD5`, an empty one just removed.
fn migrate_password_key(conf: &mut ConfFile) -> Migration {
    let Some(old) = conf.get(LEGACY_PASSWORD_KEY).map(str::to_owned) else {
        return Migration::Unchanged;
    };
    if !old.is_empty() && !conf.get(PASSWORD_KEY).unwrap_or("").is_empty() {
        return Migration::Conflict;
    }
    if !old.is_empty() {
        conf.set(PASSWORD_KEY, &old);
    }
    conf.remove(LEGACY_PASSWORD_KEY);
    Migration::Moved
}

/// Output, unless `--quiet`.
struct Out {
    quiet: bool,
}

impl Out {
    fn show(&self, s: &str) {
        if !self.quiet && !s.is_empty() {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(s.as_bytes());
            let _ = stdout.flush();
        }
    }
}

/// `mulecommon::ReadPassword`: hidden on a terminal, with the prompt on
/// stderr; else the first line of stdin, without its line end. Stdin's
/// buffer is the process's own, so what follows the line is still read as
/// commands.
fn read_password(prompt: &str) -> Result<String, String> {
    let mut line = String::new();
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        let mut stderr = std::io::stderr();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();
        let read = hidden_read_line(&mut line);
        let _ = writeln!(stderr);
        if !matches!(read, Ok(n) if n > 0) {
            return Err("password input cancelled or failed".into());
        }
    } else {
        match stdin.lock().read_line(&mut line) {
            Ok(n) if n > 0 => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err("password must be valid UTF-8 without NUL bytes".into())
            }
            _ => return Err("cannot read password from stdin (EOF or input error)".into()),
        }
    }
    let line = line.strip_suffix('\n').unwrap_or(&line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.contains('\0') {
        return Err("password must be valid UTF-8 without NUL bytes".into());
    }
    Ok(line.to_owned())
}

/// `ReadEcPassword`: the digest of a password read from stdin, or what to
/// say when there is none.
fn read_ec_password() -> Result<String, String> {
    match read_password("EC password: ") {
        Err(e) => Err(format!("Cannot read the password: {e}\n")),
        Ok(p) if p.is_empty() => Err("The EC password must not be empty.\n".into()),
        Ok(p) => Ok(srp::password_digest(&p)),
    }
}

/// One line from the terminal without echoing it.
#[cfg(unix)]
fn hidden_read_line(line: &mut String) -> std::io::Result<usize> {
    let echo_off = std::process::Command::new("stty")
        .arg("-echo")
        .stdin(std::process::Stdio::inherit())
        .status()
        .is_ok_and(|s| s.success());
    let read = std::io::stdin().lock().read_line(line);
    if echo_off {
        let _ = std::process::Command::new("stty")
            .arg("echo")
            .stdin(std::process::Stdio::inherit())
            .status();
    }
    read
}

#[cfg(windows)]
fn hidden_read_line(line: &mut String) -> std::io::Result<usize> {
    type Handle = *mut core::ffi::c_void;
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;
    extern "system" {
        fn GetStdHandle(which: u32) -> Handle;
        fn GetConsoleMode(console: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(console: Handle, mode: u32) -> i32;
    }
    // SAFETY: plain Win32 console calls on this process's own input handle.
    unsafe {
        let input = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0u32;
        let got = GetConsoleMode(input, &mut mode) != 0;
        if got {
            SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT);
        }
        let read = std::io::stdin().lock().read_line(line);
        if got {
            SetConsoleMode(input, mode);
        }
        read
    }
}

#[cfg(not(any(unix, windows)))]
fn hidden_read_line(line: &mut String) -> std::io::Result<usize> {
    std::io::stdin().lock().read_line(line)
}

/// The logged-in client.
struct Conn {
    client: Client,
    alive: bool,
}

impl Link for Conn {
    fn request(&mut self, p: &Packet) -> Result<Packet, Error> {
        let r = self.client.request(p);
        if let Err(e) = &r {
            if e.is_fatal() {
                self.alive = false;
            }
        }
        r
    }

    fn echoed(&self, capability: u16) -> bool {
        self.client.info().echoed(capability)
    }

    fn connected(&self) -> bool {
        self.alive
    }
}

/// `CRemoteConnect`'s explanation of a failed login.
/// What the line editor asks of us: the command words Tab completes
/// ([`commands::Command::complete`]); nothing else.
struct CommandHelper(commands::Command);

impl rustyline::completion::Completer for CommandHelper {
    type Candidate = String;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _: &rustyline::Context<'_>,
    ) -> rustyline::Result<(usize, Vec<String>)> {
        Ok(self.0.complete(line, pos))
    }
}

impl rustyline::hint::Hinter for CommandHelper {
    type Hint = String;
}
impl rustyline::highlight::Highlighter for CommandHelper {}
impl rustyline::validate::Validator for CommandHelper {}
impl rustyline::Helper for CommandHelper {}

fn server_reply(e: &Error) -> String {
    match e {
        Error::AuthFailed { message, .. } => {
            format!("External Connection: Access denied because: {message}")
        }
        Error::Auth(message) => format!("External Connection: {message}."),
        _ => String::new(),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_options(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    // `-c help...` answers without a daemon.
    if let Some(cmd) = &opts.command {
        if cmd.to_lowercase().starts_with("help") {
            println!("{NAME} {VERSION}");
            let mut app: App<Conn> = App::new(None);
            app.parse_command(cmd);
            print!("{}", app.take_output());
            return ExitCode::SUCCESS;
        }
    }
    if opts.version {
        println!("{NAME} {VERSION}");
        return ExitCode::SUCCESS;
    }

    // Before the config load, which can refuse or rewrite remote.conf.
    if opts.help {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let out = Out { quiet: opts.quiet };

    let dir = config_dir("remote.conf");
    let config_path = finalize_filename(opts.config_file.as_deref().unwrap_or("remote.conf"), &dir);
    // It holds the EC password: owner-only, even one written before
    // (aMule-org #746).
    ed2k_formats::amule_conf::restrict_to_owner(&config_path);
    let mut conf = std::fs::read(&config_path)
        .map(|b| ConfFile::from_bytes(&b))
        .unwrap_or_default();
    match migrate_password_key(&mut conf) {
        Migration::Unchanged => {}
        // The password from stdin replaces both keys when -w saves.
        Migration::Conflict if opts.password_stdin && opts.write_config => {
            conf.remove(LEGACY_PASSWORD_KEY);
        }
        Migration::Conflict => {
            out.show(&format!(
                "{}: [EC]/Password and [EC]/PasswordMD5 cannot both be nonempty; remove one. To replace both, run {NAME} -w --password-stdin.\n",
                config_path.display()
            ));
            return ExitCode::FAILURE;
        }
        Migration::Moved => {
            if !write_config(&config_path, &conf) {
                out.show(&format!(
                    "Cannot save {}; using its migrated password for this run only.\n",
                    config_path.display()
                ));
            }
        }
    }
    let mut settings = Settings::load(&conf);

    if let Some(host) = &opts.host {
        settings.host = host.clone();
    }
    if let Some(port) = &opts.port {
        match parse_long(port) {
            Some(p) => settings.port = p,
            None => {
                eprintln!("'{port}' is not a correct numeric value for option 'port'.\n{USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }
    if opts.force_zlib {
        settings.force_zlib = true;
    }
    // Last, so a bad option never waits for input.
    if opts.password_stdin {
        match read_ec_password() {
            Ok(digest) => settings.password = digest,
            Err(e) => {
                out.show(&e);
                return ExitCode::FAILURE;
            }
        }
    }
    if opts.write_config {
        settings.save(&mut conf);
        return if write_config(&config_path, &conf) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let interactive = opts.command.is_none();
    out.show(&format!("This is {NAME} {VERSION}\n"));

    if settings.password.is_empty() {
        match read_ec_password() {
            Ok(digest) => settings.password = digest,
            Err(e) => {
                out.show(&e);
                return ExitCode::FAILURE;
            }
        }
    }

    out.show("\nCreating client...\n");
    let Ok(port) = u16::try_from(settings.port) else {
        out.show(&format!(
            "Connection Failed. Unable to connect to {}:{}\n",
            settings.host, settings.port
        ));
        return ExitCode::SUCCESS;
    };
    let mut connect = ConnectOptions::new(settings.host.clone(), port, settings.password.clone());
    connect.client_name = NAME.into();
    connect.client_version = VERSION.into();
    connect.connect_timeout = Duration::from_secs(15);
    connect.capabilities = vec![
        EC_TAG_CAN_PARTIAL_UPDATE,
        EC_TAG_CAN_PARTIAL_SEARCH,
        EC_TAG_CAN_SHAREDDIRS_CONFIG,
        EC_TAG_CAN_SEARCH_LIST,
        EC_TAG_CAN_KAD_LOOKUPS,
        // Searches are addressed by the ID the daemon hands out, so several
        // can be kept at once; `progress` without an ID shows the latest one,
        // so not the union.
        EC_TAG_CAN_MULTI_SEARCH,
    ];
    let client = match Client::connect(&connect) {
        Ok(c) => c,
        Err(e) => {
            let reply = server_reply(&e);
            if !reply.is_empty() {
                out.show(&format!("{reply}\n"));
            }
            out.show(&format!(
                "Connection Failed. Unable to connect to {}:{}\n",
                settings.host, settings.port
            ));
            return ExitCode::SUCCESS;
        }
    };
    let version = client.info().version.clone();
    out.show(&if version.is_empty() {
        "Succeeded! Connection established.\n".to_string()
    } else {
        format!("Succeeded! Connection established to aMule {version}\n")
    });

    let mut app = App::new(Some(Conn {
        client,
        alive: true,
    }));
    app.space_separated = opts.space_separated;

    if let Some(cmd) = &opts.command {
        app.parse_command(cmd);
        out.show(&app.take_output());
        return ExitCode::SUCCESS;
    }

    if interactive {
        let rule = "-".repeat(22 + GREETING.chars().count());
        out.show(&format!(
            "\n{rule}\n|{pad}{GREETING}{pad}|\n{rule}\n\nUse 'Help' for command list\n\n",
            pad = " ".repeat(10)
        ));
    }
    let stdin = std::io::stdin();
    // On a terminal, amulecmd's readline: the line can be edited, earlier
    // ones come back with the arrows, and Tab completes the command word.
    let mut editor = if stdin.is_terminal() {
        rustyline::Editor::<CommandHelper, rustyline::history::MemHistory>::with_history(
            // readline's: the common part of several matches, then
            // the list at a second Tab.
            rustyline::Config::builder()
                .auto_add_history(false)
                .completion_type(rustyline::CompletionType::List)
                .build(),
            rustyline::history::MemHistory::new(),
        )
        .ok()
        .map(|mut e| {
            e.set_helper(Some(CommandHelper(commands::command_set())));
            e
        })
    } else {
        None
    };
    let mut lines = stdin.lock();
    let mut previous = String::new();
    loop {
        let line = match &mut editor {
            Some(e) => match e.readline(&format!("{NAME}$ ")) {
                Ok(text) => {
                    // `add_history`: a line that is not empty and not the
                    // one before it.
                    if !text.is_empty() && text != previous {
                        let _ = e.add_history_entry(text.as_str());
                    }
                    previous.clone_from(&text);
                    text
                }
                // Ctrl-D, Ctrl-C or a broken terminal: as at the end of input.
                Err(_) => "quit".to_string(),
            },
            None => {
                out.show(&format!("{NAME}$ "));
                let mut line = String::new();
                match lines.read_line(&mut line) {
                    Ok(0) | Err(_) => "quit".to_string(),
                    Ok(_) => line,
                }
            }
        };
        let quit = app.parse_command(&line);
        out.show(&app.take_output());
        if quit || !app.connected() {
            break;
        }
    }
    out.show(&format!("\nOk, exiting {NAME}...\n"));
    ExitCode::SUCCESS
}
