// SPDX-License-Identifier: GPL-2.0-or-later
//! The one way remulecmd takes an EC password (aMule-org #2531): the
//! `[EC]/PasswordMD5` of `remote.conf`, or the first line of stdin with
//! `--password-stdin`, never the command line. Driven against the fake
//! daemon, through the real binary.

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;

use remule_ec::codes::*;
use remule_ec::fake;
use remule_ec::srp::password_digest;
use remule_ec::{Packet, Tag};

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("remulecmd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A daemon that accepts `password` once; the opcodes it was asked.
fn daemon(password: &str) -> (u16, mpsc::Receiver<u8>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let login = fake::Login {
        digest: password_digest(password),
        version: "3.3.0-fake".into(),
        tamper_m2: false,
    };
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let Ok(Some(conn)) = fake::accept(s, &login) else {
            return;
        };
        let _ = conn.serve(|req| {
            let _ = tx.send(req.opcode);
            Packet::new(EC_OP_STATS)
                .with(Tag::int(EC_TAG_STATS_DL_SPEED, 0))
                .with(Tag::int(EC_TAG_STATS_UL_SPEED, 0))
                .with(Tag::int(EC_TAG_CONNSTATE, 0).with(Tag::int(EC_TAG_CLIENT_ID, 0)))
        });
    });
    (port, rx)
}

fn remulecmd(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_remulecmd"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// The first line is the password, and the rest is still read as commands.
#[test]
fn the_first_line_of_stdin_is_the_password_and_the_rest_commands() {
    let d = temp("stdin");
    let (port, asked) = daemon("hunter2");
    let conf = d.join("remote.conf");
    std::fs::write(&conf, format!("[EC]\nHost=127.0.0.1\nPort={port}\n")).unwrap();
    let conf = conf.to_str().unwrap();
    let o = remulecmd(&d, &["-f", conf, "--password-stdin"], "hunter2\r\nstatus\n");
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("Succeeded! Connection established"), "{out}");
    assert!(
        asked.try_iter().any(|op| op == EC_OP_STAT_REQ),
        "status was run: {out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// An empty or missing line is refused, not sent.
#[test]
fn an_empty_password_from_stdin_is_refused() {
    let d = temp("empty");
    let conf = d.join("remote.conf");
    std::fs::write(&conf, "[EC]\nHost=127.0.0.1\nPort=1\n").unwrap();
    let conf = conf.to_str().unwrap();
    let o = remulecmd(&d, &["-f", conf, "--password-stdin"], "\n");
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("The EC password must not be empty."));
    let o = remulecmd(&d, &["-f", conf, "--password-stdin"], "");
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(
        text(&o).contains("Cannot read the password"),
        "{}",
        text(&o)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// `-P` and `--create-config-from` are gone.
#[test]
fn no_password_is_taken_from_the_command_line() {
    let d = temp("argv");
    for args in [
        &["-P", "hunter2"][..],
        &["--password=hunter2"],
        &["--create-config-from=amule.conf"],
    ] {
        let o = remulecmd(&d, args, "");
        assert!(!o.status.success(), "{args:?}: {}", text(&o));
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// `[EC]/Password` moves to `[EC]/PasswordMD5` on load, as it is.
#[test]
fn the_legacy_key_moves_to_password_md5() {
    let d = temp("migrate");
    let (port, asked) = daemon("hunter2");
    let conf = d.join("remote.conf");
    let digest = password_digest("hunter2").to_ascii_uppercase();
    std::fs::write(
        &conf,
        format!("[EC]\nHost=127.0.0.1\nPort={port}\nPassword={digest}\n"),
    )
    .unwrap();
    let o = remulecmd(&d, &["-f", conf.to_str().unwrap()], "status\n");
    let out = text(&o);
    assert!(out.contains("Succeeded! Connection established"), "{out}");
    assert!(asked.try_iter().any(|op| op == EC_OP_STAT_REQ), "{out}");
    let saved = std::fs::read_to_string(&conf).unwrap();
    assert!(saved.contains(&format!("PasswordMD5={digest}")), "{saved}");
    assert!(!saved.contains("\nPassword="), "{saved}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// Two passwords are refused with the repair named, the file untouched;
/// `-w --password-stdin` replaces both.
#[test]
fn two_password_keys_are_refused_until_replaced() {
    let d = temp("conflict");
    let conf = d.join("remote.conf");
    let both = format!(
        "[EC]\nHost=127.0.0.1\nPort=1\nPassword={}\nPasswordMD5={}\n",
        password_digest("old"),
        password_digest("older")
    );
    std::fs::write(&conf, &both).unwrap();
    let path = conf.to_str().unwrap();
    let o = remulecmd(&d, &["-f", path], "");
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(
        text(&o).contains("-w --password-stdin"),
        "the repair is named: {}",
        text(&o)
    );
    assert_eq!(std::fs::read_to_string(&conf).unwrap(), both);
    // --help works on such a file and leaves it alone.
    let o = remulecmd(&d, &["-f", path, "--help"], "");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&conf).unwrap(), both);

    let o = remulecmd(&d, &["-f", path, "-w", "--password-stdin"], "new\n");
    assert!(o.status.success(), "{}", text(&o));
    let saved = std::fs::read_to_string(&conf).unwrap();
    let new = password_digest("new").to_ascii_uppercase();
    assert!(saved.contains(&format!("PasswordMD5={new}")), "{saved}");
    assert!(!saved.contains("\nPassword="), "{saved}");
    std::fs::remove_dir_all(&d).unwrap();
}
