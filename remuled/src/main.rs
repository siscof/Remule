// SPDX-License-Identifier: GPL-2.0-or-later
//! `remuled`: run the client from an aMule config directory until stopped
//! (Ctrl-C, or SIGTERM on Unix), then save everything.

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use tracing::{error, info, warn};

/// The remule daemon: an aMule-compatible eD2k/Kad client run from an
/// aMule config directory. Stop aMule first: both must not use the same
/// directory at once.
#[derive(Parser, Debug)]
#[command(name = "remuled", version)]
struct Args {
    /// The aMule config directory (default: ~/.aMule, or %APPDATA%\aMule
    /// on Windows)
    #[arg(short = 'c', long = "config-dir")]
    config_dir: Option<PathBuf>,
    /// Write logs to <file> instead of the default log file (relative to
    /// the config directory)
    #[arg(long = "log-file", value_name = "file")]
    log_file: Option<PathBuf>,
    /// Print log messages to stdout (remuled always does; accepted as
    /// amuled's)
    #[arg(short = 'o', long = "log-stdout")]
    log_stdout: bool,
    /// Resets config to default values (amule.conf kept as
    /// amule.conf.backup)
    #[arg(short = 'r', long = "reset-config")]
    reset_config: bool,
    /// Configure EC (External Connections): asks for a password, saves it
    /// and turns External Connections on
    #[arg(short = 'e', long = "ec-config")]
    ec_config: bool,
    /// Read a new EC password from stdin, save it, turn External
    /// Connections on, and exit
    #[arg(long = "set-ec-pass-stdin")]
    set_ec_pass_stdin: bool,
    /// Fork to background (Unix)
    #[arg(short = 'f', long = "full-daemon")]
    full_daemon: bool,
    /// After fork, create a pid-file in the given fullname file
    #[arg(short = 'p', long = "pid-file", value_name = "file")]
    pid_file: Option<PathBuf>,
    /// Set category for passed ED2K links
    #[arg(short = 't', long = "category", default_value_t = 0)]
    category: u32,
    /// ED2K links (or magnets, or .emulecollection files) for the client
    /// running on the config directory, or for this one once it runs
    #[arg(value_name = "ED2K link")]
    links: Vec<String>,
    /// Enable or disable starting this binary on user login (on|off), then
    /// exit with status 0, or 1 on failure
    #[arg(long = "configure-autostart", value_name = "on|off")]
    configure_autostart: Option<String>,
    /// Don't catch fatal exceptions or block exit on assertions (accepted
    /// as amuled's: remuled never does either)
    #[arg(short = 'd', long = "disable-fatal")]
    disable_fatal: bool,
    /// Do not disable stdin (Unix; without it, stdin is pointed at
    /// /dev/null once the daemon runs)
    #[arg(short = 'i', long = "enable-stdin")]
    enable_stdin: bool,
    /// Specify location of amuleweb binary (for this run, instead of
    /// /WebServer/Path)
    #[arg(short = 'w', long = "use-amuleweb", value_name = "path")]
    use_amuleweb: Option<PathBuf>,
    /// Stop after this many seconds (0: run until stopped)
    #[arg(long, default_value_t = 0)]
    duration: u64,
}

fn default_config_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("aMule"))
    } else {
        std::env::var_os("HOME").map(|d| PathBuf::from(d).join(".aMule"))
    }
}

/// Ctrl-C, SIGTERM on Unix, or the time limit.
async fn stopped(duration: u64) {
    let limit = async {
        if duration > 0 {
            tokio::time::sleep(Duration::from_secs(duration)).await;
            info!("time is up: saving");
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
                info!("terminated: saving");
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => info!("interrupted: saving"),
        _ = term => {}
        _ = limit => {}
    }
}

fn main() -> std::process::ExitCode {
    let args = Args::parse();
    // A one-shot: done, and out.
    if let Some(v) = &args.configure_autostart {
        let Some(on) = remuled::autostart::parse(v) else {
            eprintln!("--configure-autostart takes on or off");
            return std::process::ExitCode::FAILURE;
        };
        return match remuled::autostart::configure(on) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Could not configure autostart: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    // An old pid file goes at once; the daemon writes its own.
    if let Some(p) = &args.pid_file {
        let _ = std::fs::remove_file(p);
    }
    // `--full-daemon` forks before the runtime's threads exist.
    #[cfg(unix)]
    if args.full_daemon {
        remuled::daemon::fork_early();
    }
    #[cfg(not(unix))]
    if args.full_daemon {
        eprintln!("--full-daemon: not on this platform; running in the foreground");
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            remuled::daemon::report(Err(&e.to_string()));
            eprintln!("{e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let code = rt.block_on(run(args));
    // A file still being hashed is not waited for to the end.
    rt.shutdown_timeout(Duration::from_secs(5));
    code
}

async fn run(args: Args) -> std::process::ExitCode {
    use std::io::IsTerminal;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer;
    // Logged to the console either way; nothing fatal is caught.
    let _ = (args.log_stdout, args.disable_fatal);
    let dir = args.config_dir.clone().or_else(default_config_dir);
    // The log file, in the config directory (made if missing, as aMule's
    // `CheckMuleDirectory` does).
    // Links given are left in `ED2KLinks` for whichever client runs there.
    let passed = match (&dir, args.links.is_empty()) {
        (Some(d), false) if std::fs::create_dir_all(d).is_ok() => {
            let (n, errors) = remuled::cmdline::pass_links(d, &args.links, args.category);
            for e in errors {
                eprintln!("{e}");
            }
            Some(n)
        }
        _ => None,
    };
    // `CheckOtherInstance` first: a second daemon must not touch the
    // first one's log.
    let taken = dir
        .as_deref()
        .filter(|d| d.is_dir())
        .map(|d| remuled::instance_lock::acquire(d, "remuled"));
    let running = matches!(taken, Some(remuled::instance_lock::Taken::Held { .. }));
    // `--set-ec-pass-stdin`: a one-shot, before the log is opened, so the
    // last run's log is kept (aMule-org #2547); not while a daemon runs,
    // which would write its old verifier back on exit.
    if args.set_ec_pass_stdin {
        let Some(d) = dir.as_deref().filter(|_| !running) else {
            eprintln!(
                "{}",
                if running {
                    "ERROR: there is an instance of remuled already running"
                } else {
                    "no config directory: give --config-dir"
                }
            );
            return std::process::ExitCode::from(2);
        };
        if let Err(e) = std::fs::create_dir_all(d) {
            eprintln!("{}: {e}", d.display());
            return std::process::ExitCode::FAILURE;
        }
        return match remuled::cmdline::set_ec_pass(d, || {
            remuled::cmdline::ask_password_as("New EC password: ")
        }) {
            Ok(()) => {
                println!("Password set and external connections enabled.");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    // `--reset-config`, before anything reads the settings.
    let reset = (args.reset_config && !running)
        .then(|| dir.as_deref().map(remuled::cmdline::reset_config))
        .flatten();
    let mut earlier = None;
    let file = match &dir {
        Some(d) if !running && std::fs::create_dir_all(d).is_ok() => {
            let conf = std::fs::read(d.join("amule.conf"))
                .map(|b| ed2k_formats::amule_conf::ConfFile::from_bytes(&b))
                .unwrap_or_else(|_| ed2k_formats::amule_conf::ConfFile::new());
            let opened = remuled::logfile::path(d, &conf, args.log_file.as_deref())
                .and_then(|p| remuled::logfile::open(&p).map(|(f, e)| (p, f, e)));
            match opened {
                Ok((p, f, e)) => {
                    earlier = Some((p, e));
                    Some(f)
                }
                Err(e) => {
                    remuled::daemon::report(Err(&e));
                    eprintln!("{e}");
                    return std::process::ExitCode::FAILURE;
                }
            }
        }
        _ => None,
    };
    // To the console, the log file, and the log External Connections read.
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_ansi(std::io::stdout().is_terminal())
                .with_filter(tracing_subscriber::filter::filter_fn(
                    remuled::applog::shown,
                )),
        )
        .with(file.map(|f| {
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(f))
                .with_filter(tracing_subscriber::filter::filter_fn(
                    remuled::applog::shown,
                ))
        }))
        .with(remuled::applog::EcLogLayer)
        .init();
    if let (true, Some(n)) = (running, passed) {
        // Handed over: the running client takes them.
        let what = if args.links.len() == 1 {
            "link"
        } else {
            "links"
        };
        println!("passed {n} {what} to it, finished");
        remuled::daemon::report(Ok(()));
        return if n > 0 {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    if running {
        remuled::daemon::report(Err(
            "ERROR: there is an instance of remuled already running",
        ));
    }
    if earlier.is_none() {
        remuled::daemon::report(Err("ERROR: no usable config directory for the log file"));
    }
    let forked = remuled::daemon::pending();
    remuled::daemon::report(Ok(()));
    if let (true, Some(p)) = (forked, &args.pid_file) {
        if remuled::daemon::write_pid_file(p).is_err() {
            warn!("Cannot Create Pid File");
        }
    }
    if let Some((p, remuled::logfile::Earlier::Appended)) = &earlier {
        warn!(
            "WARNING: unable to back up log file '{}'; appending to the existing log",
            p.display()
        );
    }
    match reset {
        Some(Ok(())) => info!("{}", remuled::cmdline::RESET_NOTE),
        Some(Err(e)) => warn!("{e}"),
        None => {}
    }
    let Some(dir) = dir else {
        error!("no config directory: give --config-dir");
        return std::process::ExitCode::from(2);
    };
    // `CheckOtherInstance`: one daemon per config directory, before
    // anything in it is touched.
    let taken = match taken {
        Some(t) => Some(t),
        // Made just now, for the log.
        None if dir.is_dir() => Some(remuled::instance_lock::acquire(&dir, "remuled")),
        None => None,
    };
    let _lock = if let Some(taken) = taken {
        match taken {
            remuled::instance_lock::Taken::Acquired(l) => Some(l),
            remuled::instance_lock::Taken::Held { pid, kind } => {
                let who = match (pid, kind.is_empty()) {
                    (Some(p), false) => format!(" ({kind}, pid {p})"),
                    (Some(p), true) => format!(" (pid {p})"),
                    _ => String::new(),
                };
                error!(
                    "There is an instance of remuled already running{who} (lock file: {})",
                    dir.join(remuled::instance_lock::FILE).display()
                );
                return std::process::ExitCode::from(2);
            }
            remuled::instance_lock::Taken::Error(e) => {
                warn!("Could not access lock file ({e}); continuing without the single instance check.");
                None
            }
        }
    } else {
        None
    };
    // `--ec-config`: a password asked for and saved, External
    // Connections on; then the daemon runs.
    if args.ec_config {
        info!("EC configuration");
        let password = loop {
            match remuled::cmdline::ask_password() {
                Ok(p) if p.is_empty() => println!("No empty password allowed."),
                Ok(p) => break p,
                Err(e) => {
                    error!("{e}");
                    return std::process::ExitCode::FAILURE;
                }
            }
        };
        if let Err(e) = remuled::cmdline::ec_config(&dir, &password) {
            error!("{e}");
            return std::process::ExitCode::FAILURE;
        }
        info!("Password set and external connections enabled.");
    }
    if remuled::cmdline::running_as_root() {
        let line = "-".repeat(50);
        eprintln!("\n{line}\n{}\n{line}\n", remuled::cmdline::ROOT_WARNING);
        warn!("{}", remuled::cmdline::ROOT_WARNING.replace('\n', " "));
    }
    // `lastversion`: a version run here for the first time says so.
    match remuled::cmdline::first_run_of(&dir, &remuled::cmdline::version_line()) {
        Ok(true) => info!(
            " --- This is the first time you run {} --- More information, support and new releases can be found at https://github.com/siscof/Remule.",
            remuled::cmdline::version_line()
        ),
        Ok(false) => {}
        Err(e) => warn!("lastversion: {e}"),
    }
    // Without `--enable-stdin`, stdin is let go (Unix; a forked daemon has
    // let go of it already), after anything asked on the terminal.
    #[cfg(unix)]
    if !args.enable_stdin && !forked {
        // SAFETY: /dev/null opened and put on descriptor 0, as aMule's
        // close(0) means, without freeing 0 for the next file opened.
        unsafe {
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
            if null >= 0 {
                libc::dup2(null, 0);
                if null != 0 {
                    libc::close(null);
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = args.enable_stdin;
    // What amuled fetches before the networks start: a nodes.dat, server lists.
    if dir.is_dir() {
        let conf = std::fs::read(dir.join("amule.conf"))
            .map(|b| ed2k_formats::amule_conf::ConfFile::from_bytes(&b))
            .unwrap_or_else(|_| ed2k_formats::amule_conf::ConfFile::new());
        let mut notes = Vec::new();
        let plan = remuled::bootstrap::plan(&dir, &conf, &mut notes);
        for n in &notes {
            warn!("{n}");
        }
        remuled::bootstrap::run(&dir, &plan).await;
    }
    let mut loaded = match remuled::config::load(&dir) {
        Ok(l) => l,
        Err(e) => {
            error!("{e}");
            return std::process::ExitCode::from(2);
        }
    };
    for n in &loaded.info {
        info!("{n}");
    }
    // `SetWSPath`: amuleweb from here this run.
    if let Some(p) = &args.use_amuleweb {
        loaded.client.helpers.web_path = p.display().to_string();
        info!("Using amuleweb in '{}'.", p.display());
    }
    for n in &loaded.notes {
        warn!("{n}");
    }
    let c = &loaded.client;
    info!(
        "{}: {} as {}, TCP {}, {} servers, Kad {}, {} shared folders",
        dir.display(),
        c.nick,
        c.user_hash,
        c.tcp_port,
        c.servers.len(),
        if c.kad.is_some() { "on" } else { "off" },
        c.share.len()
    );
    let files = if loaded.client.temp.is_dir() {
        match remuled::client::existing_downloads(&loaded.client.temp) {
            Ok(f) => f,
            Err(e) => {
                error!("{e}");
                return std::process::ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };
    for f in &files {
        info!(
            "resuming {} ({} of {})",
            f.name(),
            remuled::client::human(f.completed()),
            remuled::client::human(f.size())
        );
    }
    match remuled::client::run(loaded.client, files, Vec::new(), stopped(args.duration)).await {
        Ok(_) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
