// SPDX-License-Identifier: GPL-2.0-or-later
//! remule-gui: a remote GUI for an aMule daemon, ported from amulegui.
//!
//! It connects to `amuled` over External Connections (EC), the same way
//! `amulegui` does, so it works with an existing daemon today and with
//! `remuled` once that speaks EC (MIGRATION_PLAN.md, Phase 11).
//!
//!     remule-gui [-h|--host HOST] [-p|--port PORT] [-P|--password PASSWORD] [--password-stdin]
//!                [--page PAGE] [--prefs PREFS_PAGE] [LINK...]
//!
//! Each ed2k:// or magnet: LINK is added once logged in, as amulegui adds
//! the links it is given (a browser's link handler).
//! The options are the ones aMule's EC tools take (ExternalConnector.cpp).
//! Given a password, the GUI connects straight away. `--password-stdin`
//! reads it from the first line of stdin, as remulecmd does, so it is not
//! on the command line where other users of the machine can see it; the
//! launcher hands it over that way. With `--prefs`, the
//! preferences dialog opens on that page once logged in, and says on
//! stderr when it has read the settings.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod bars;
mod bmp;
mod chat;
mod collection;
mod desktop;
mod details;
mod fmt;
mod geometry;
mod handlers;
mod links;
mod local;
mod pages;
mod prefs;
mod sensitive_share;
mod table;
mod tray;
mod worker;

/// Command-line overrides for the saved connection settings.
#[derive(Default)]
pub struct Args {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub password: Option<String>,
    /// `--password-stdin`: the password is the first line of stdin.
    pub password_stdin: bool,
    pub page: Option<worker::Page>,
    pub prefs: Option<prefs::PrefsPage>,
    /// Links to add once logged in.
    pub links: Vec<String>,
    /// `-s`/`--skip`: connect with the saved settings at once, without
    /// waiting at the connection dialog (once: a failure shows it).
    pub skip: bool,
    /// `--geometry`: the window's size and place.
    pub geometry: Option<geometry::Geometry>,
    /// `--configure-protocols`, `--configure-file-assoc`: what to make
    /// remule-gui open, or no longer; then exit.
    pub configure: Vec<(desktop::Target, bool)>,
    /// `--configure-autostart`: started at login or not; then exit.
    pub autostart: Option<bool>,
}

/// A collection file named on the command line: a path, or a `file://`
/// URL as a desktop hands it over, ending `.emulecollection`.
fn collection_arg(arg: &str) -> Option<std::path::PathBuf> {
    let path = arg.strip_prefix("file://").unwrap_or(arg);
    let path = percent_decoded(path);
    collection::is_collection_name(&path).then(|| path.into())
}

/// `%XX` escapes undone, as a `file://` URL carries spaces and the like.
fn percent_decoded(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_args() -> Result<Args, String> {
    let mut a = parse_from(std::env::args().skip(1))?;
    // Last, so a bad option never waits for input.
    if a.password_stdin {
        a.password = Some(first_line(std::io::stdin().lock())?);
    }
    Ok(a)
}

/// The first line of `r`, its line end left out: the password given on
/// stdin.
fn first_line(mut r: impl std::io::BufRead) -> Result<String, String> {
    let mut line = String::new();
    r.read_line(&mut line)
        .map_err(|e| format!("could not read the password from stdin: {e}"))?;
    let line = line.trim_end_matches(['\r', '\n']);
    if line.is_empty() {
        return Err("--password-stdin: no password on stdin".into());
    }
    Ok(line.to_owned())
}

/// The options given, the program's name left out.
fn parse_from(args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = args;
    while let Some(arg) = it.next() {
        // A link, whole: it may hold '='.
        if app::links_in(&arg) == [arg.trim()] {
            a.links.push(arg.trim().to_owned());
            continue;
        }
        // An eMule collection the desktop opened with us: its links.
        if let Some(path) = collection_arg(&arg) {
            let data = std::fs::read(&path)
                .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
            let links = collection::links_of(&data).ok_or_else(|| {
                format!("{} is not a collection that can be read", path.display())
            })?;
            a.links.extend(links);
            continue;
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
            None => (arg.clone(), None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| it.next())
                .ok_or(format!("{key} needs a value"))
        };
        match key.as_str() {
            "-h" | "--host" => a.host = Some(value()?),
            "-p" | "--port" => {
                a.port = Some(
                    value()?
                        .parse()
                        .map_err(|_| "--port must be a number".to_owned())?,
                )
            }
            "-P" | "--password" => a.password = Some(value()?),
            "--password-stdin" => a.password_stdin = true,
            "-s" | "--skip" => a.skip = true,
            "--configure-protocols" => {
                let v = value()?;
                a.configure.extend(handlers::parse_protocols(&v).ok_or_else(|| {
                    "--configure-protocols is on, off, ed2k:on, ed2k:off, magnet:on or magnet:off"
                        .to_owned()
                })?)
            }
            "--configure-autostart" => {
                let v = value()?;
                a.autostart = Some(
                    handlers::parse_autostart(&v)
                        .ok_or_else(|| "--configure-autostart is on or off".to_owned())?,
                )
            }
            "--configure-file-assoc" => {
                let v = value()?;
                a.configure.extend(
                    handlers::parse_file_assoc(&v)
                        .ok_or_else(|| "--configure-file-assoc is on or off".to_owned())?,
                )
            }
            "--geometry" => {
                let v = value()?;
                a.geometry = Some(geometry::parse(&v).ok_or_else(|| {
                    "--geometry is [=]<width>x<height>[{+-}<x>{+-}<y>]".to_owned()
                })?)
            }
            "--page" => a.page = Some(match value()?.as_str() {
                "networks" => worker::Page::Networks,
                "searches" => worker::Page::Searches,
                "transfers" => worker::Page::Transfers,
                "shared" => worker::Page::Shared,
                "statistics" => worker::Page::Statistics,
                "messages" => worker::Page::Messages,
                _ => return Err(
                    "--page is one of networks, searches, transfers, shared, statistics, messages"
                        .into(),
                ),
            }),
            "--prefs" => {
                let v = value()?;
                a.prefs = Some(prefs::PrefsPage::from_name(&v).ok_or_else(|| {
                    let names: Vec<_> = prefs::PrefsPage::ALL.iter().map(|p| p.2).collect();
                    format!("--prefs is one of {}", names.join(", "))
                })?)
            }
            "--help" => {
                return Err(
                    "usage: remule-gui [-h HOST] [-p PORT] [-P PASSWORD] [--password-stdin] [-s] [--geometry WxH+X+Y] [--configure-protocols on|off] [--configure-file-assoc on|off] [--configure-autostart on|off] [--page PAGE] [--prefs PREFS_PAGE]"
                        .into(),
                )
            }
            other => return Err(format!("unknown option {other}; try --help")),
        }
    }
    Ok(a)
}

fn main() -> eframe::Result {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    // One-shots: done, and out.
    if !args.configure.is_empty() || args.autostart.is_some() {
        let done = handlers::configure(&args.configure)
            .and_then(|()| args.autostart.map_or(Ok(()), desktop::set_start_at_login));
        match done {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("Could not register remule-gui: {e}");
                std::process::exit(1);
            }
        }
    }
    let size = args
        .geometry
        .map_or([1180.0, 720.0], |g| [g.width as f32, g.height as f32]);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("remule")
            .with_inner_size(size)
            .with_min_inner_size([760.0, 420.0])
            .with_icon(std::sync::Arc::new(tray::window_icon())),
        ..Default::default()
    };
    eframe::run_native(
        "remule",
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, args)))),
    )
}

#[cfg(test)]
mod tests {
    fn parse(args: &[&str]) -> Result<super::Args, String> {
        super::parse_from(args.iter().map(|s| s.to_string()))
    }

    /// `--password-stdin` takes the first line of stdin, its line end left
    /// out, and asks for nothing on the command line.
    #[test]
    fn the_password_can_come_from_stdin() {
        let a = parse(&["-p", "4712", "--password-stdin"]).unwrap();
        assert!(a.password_stdin && a.password.is_none());
        let line = |s: &str| super::first_line(std::io::Cursor::new(s.as_bytes().to_vec()));
        assert_eq!(line("s3cret\r\nrest\n").unwrap(), "s3cret");
        assert_eq!(line("s3cret").unwrap(), "s3cret");
        assert!(line("").is_err());
        assert!(line("\n").is_err());
    }

    /// A collection handed over as a path or a file:// URL gives its
    /// links; anything else is not taken for one.
    #[test]
    fn a_collection_file_gives_its_links() {
        assert_eq!(
            super::collection_arg("file:///home/a/My%20list.emulecollection"),
            Some("/home/a/My list.emulecollection".into())
        );
        assert_eq!(super::collection_arg("notes.txt"), None);
        let dir = std::env::temp_dir().join(format!("remule-gui-col-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x.emulecollection");
        let link = "ed2k://|file|a.iso|5|00000000000000000000000000000001|/";
        std::fs::write(&f, link).unwrap();
        let a = parse(&[f.to_str().unwrap()]).unwrap();
        assert_eq!(a.links, [link]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(parse(&["/nowhere/y.emulecollection"]).is_err());
    }

    /// Links are taken whole, beside the options; anything else is not.
    #[test]
    fn links_are_taken_from_the_command_line() {
        let a = parse(&[
            "-h",
            "nas",
            "ed2k://|file|a.iso|10|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/",
            "magnet:?xt=urn:ed2k:aa&xl=1&dn=a",
        ])
        .unwrap();
        assert_eq!(a.host.as_deref(), Some("nas"));
        assert_eq!(
            a.links,
            [
                "ed2k://|file|a.iso|10|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/",
                "magnet:?xt=urn:ed2k:aa&xl=1&dn=a"
            ]
        );
        assert!(parse(&["http://example.org"]).is_err());
        assert!(parse(&["--page=shared"]).unwrap().page.is_some());
        assert!(parse(&["-s"]).unwrap().skip && !parse(&[]).unwrap().skip);
    }
}
