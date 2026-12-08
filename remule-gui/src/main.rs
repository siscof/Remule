// SPDX-License-Identifier: GPL-2.0-or-later
//! remule-gui: a remote GUI for an aMule daemon, ported from amulegui.
//!
//! It connects to `amuled` over External Connections (EC), the same way
//! `amulegui` does, so it works with an existing daemon today and with
//! `remuled` once that speaks EC (MIGRATION_PLAN.md, Phase 11).
//!
//!     remule-gui [-h|--host HOST] [-p|--port PORT] [-P|--password PASSWORD] [--page PAGE]
//!                [--prefs PREFS_PAGE] [LINK...]
//!
//! Each ed2k:// or magnet: LINK is added once logged in, as amulegui adds
//! the links it is given (a browser's link handler).
//! The options are the ones aMule's EC tools take (ExternalConnector.cpp).
//! Given a password, the GUI connects straight away. With `--prefs`, the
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
mod links;
mod local;
mod pages;
mod prefs;
mod table;
mod tray;
mod worker;

/// Command-line overrides for the saved connection settings.
#[derive(Default)]
pub struct Args {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub password: Option<String>,
    pub page: Option<worker::Page>,
    pub prefs: Option<prefs::PrefsPage>,
    /// Links to add once logged in.
    pub links: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    parse_from(std::env::args().skip(1))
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
                    "usage: remule-gui [-h HOST] [-p PORT] [-P PASSWORD] [--page PAGE] [--prefs PREFS_PAGE]"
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
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("remule")
            .with_inner_size([1180.0, 720.0])
            .with_min_inner_size([760.0, 420.0]),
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
    }
}
