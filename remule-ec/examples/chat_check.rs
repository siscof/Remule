// SPDX-License-Identifier: GPL-2.0-or-later
//! Chat between two running daemons, each driven over EC as remule-gui
//! drives it (`EC_OP_CHAT_SEND`, `EC_OP_GET_CHAT_SESSIONS`): A writes to
//! B, B sees it come and answers, A sees the answer. Each finds the
//! other by its user hash (the preferences tell it) and its address.
//!
//!     cargo run -p remule-ec --example chat_check -- \
//!         IP  A_EC_PORT A_PASSWORD A_TCP_PORT  B_EC_PORT B_PASSWORD B_TCP_PORT
//!
//! With `captcha` last, B asks captchas of strangers: A's first message is
//! held, A is sent a captcha (its image a valid BMP), answers it wrong and
//! is told so; B never shows the message.
//!
//! Prints a line a step; exits with 1 at the first step that fails.

use std::process::ExitCode;
use std::time::Duration;

use remule_ec::chat::{ChatSession, ChatTarget};
use remule_ec::codes::*;
use remule_ec::{srp, Client, ConnectOptions};

type R<T> = Result<T, String>;

fn e(err: remule_ec::Error) -> String {
    err.to_string()
}

fn login(port: u16, password: &str) -> R<Client> {
    let mut o = ConnectOptions::new("127.0.0.1", port, srp::password_digest(password));
    o.client_name = "remule-gui".into();
    o.capabilities = vec![EC_TAG_CAN_CHAT_SESSIONS, EC_TAG_CAN_CHAT_PEER_HASH];
    let c = Client::connect(&o).map_err(|x| format!("EC {port}: {x}"))?;
    if !c.info().echoed(EC_TAG_CAN_CHAT_SESSIONS) {
        return Err(format!("{}: no chat sessions", c.info().version));
    }
    Ok(c)
}

/// The session with `peer`, once it holds a message `text` the given way.
fn wait_for(c: &mut Client, peer: [u8; 16], text: &str, outgoing: bool) -> R<ChatSession> {
    let mut last = Vec::new();
    for _ in 0..120 {
        let s = c.chat_sessions(0).map_err(e)?;
        if let Some(x) = s.sessions.iter().find(|x| x.peer_hash == Some(peer)) {
            if x.messages
                .iter()
                .any(|m| m.text == text && m.outgoing == outgoing)
            {
                return Ok(x.clone());
            }
        }
        last = s.sessions;
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!(
        "never {text:?} (outgoing: {outgoing}); the sessions: {last:?}"
    ))
}

fn run(args: &[String]) -> R<()> {
    let (args, captcha) = match args {
        [rest @ .., last] if last == "captcha" => (rest, true),
        _ => (args, false),
    };
    let [ip, a_ec, a_pw, a_tcp, b_ec, b_pw, b_tcp] = args else {
        return Err("usage: chat_check IP A_EC A_PW A_TCP B_EC B_PW B_TCP [captcha]".into());
    };
    let ip: std::net::Ipv4Addr = ip.parse().map_err(|_| format!("bad IP {ip}"))?;
    let port = |s: &String| s.parse::<u16>().map_err(|_| format!("bad port {s}"));
    let (mut a, mut b) = (login(port(a_ec)?, a_pw)?, login(port(b_ec)?, b_pw)?);
    println!(
        "ok: logged in to {} and {}",
        a.info().version,
        b.info().version
    );
    let hash = |c: &mut Client| -> R<[u8; 16]> {
        c.core_prefs()
            .map_err(e)?
            .user_hash
            .ok_or_else(|| "no user hash in the preferences".to_owned())
    };
    let (ha, hb) = (hash(&mut a)?, hash(&mut b)?);
    let to_b = ChatTarget::new(Some(hb), ip.octets(), port(b_tcp)?);
    let to_a = ChatTarget::new(Some(ha), ip.octets(), port(a_tcp)?);

    if captcha {
        return captcha_round(&mut a, &mut b, hb, ha, to_b);
    }
    a.chat_send(to_b, "hello from A").map_err(e)?;
    wait_for(&mut a, hb, "hello from A", true)?;
    println!("ok: A wrote to B, and keeps it");
    let s = wait_for(&mut b, ha, "hello from A", false)?;
    println!("ok: B got it, from {:?}", s.name);

    // Answered on the connection A opened, or one B opens.
    b.chat_send(to_a, "hello back from B").map_err(e)?;
    let s = wait_for(&mut a, hb, "hello back from B", false)?;
    println!("ok: A got B's answer, from {:?}", s.name);

    // Closed on B: gone from its list, kept on A.
    b.chat_close(to_a).map_err(e)?;
    let gone = b.chat_sessions(0).map_err(e)?;
    if gone.sessions.iter().any(|x| x.peer_hash == Some(ha)) {
        return Err("B still lists the session it closed".into());
    }
    wait_for(&mut a, hb, "hello from A", true)?;
    println!("ok: B closed its session, A keeps its own");
    Ok(())
}

/// A writes to B, which wants a captcha solved first.
fn captcha_round(
    a: &mut Client,
    b: &mut Client,
    hb: [u8; 16],
    ha: [u8; 16],
    to_b: ChatTarget,
) -> R<()> {
    a.chat_send(to_b, "held until solved").map_err(e)?;
    let mut pending = None;
    let mut seen = Vec::new();
    for _ in 0..120 {
        let s = a.chat_sessions(0).map_err(e)?;
        seen = s.sessions.clone();
        let x = s.sessions.iter().find(|x| x.peer_hash == Some(hb));
        if let Some(x) = x.filter(|x| x.captcha_id != 0) {
            pending = Some(x.clone());
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let x = pending.ok_or_else(|| format!("A was never sent a captcha; A's sessions: {seen:?}"))?;
    let image = x
        .messages
        .iter()
        .find(|m| m.id == x.captcha_id)
        .and_then(|m| m.captcha.clone())
        .or(x.captcha_image.clone())
        .ok_or("the captcha came without its image")?;
    if image.get(..2) != Some(b"BM") || image.len() <= 128 {
        return Err(format!("not a captcha BMP: {} bytes", image.len()));
    }
    println!("ok: A was sent a captcha, a {}-byte BMP", image.len());
    a.chat_answer_captcha(to_b, x.captcha_id, "WRONG")
        .map_err(e)?;
    // Told it was wrong (1, or 2 with no tries left).
    let mut told = None;
    for _ in 0..120 {
        let s = a.chat_sessions(0).map_err(e)?;
        if let Some(r) = s
            .sessions
            .iter()
            .find(|x| x.peer_hash == Some(hb))
            .and_then(|x| x.messages.iter().find_map(|m| m.captcha_result))
        {
            told = Some(r);
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    match told {
        Some(1 | 2) => println!("ok: A was told its answer was wrong"),
        other => return Err(format!("the captcha's result: {other:?}")),
    }
    let s = b.chat_sessions(0).map_err(e)?;
    if s.sessions
        .iter()
        .filter(|x| x.peer_hash == Some(ha))
        .flat_map(|x| &x.messages)
        .any(|m| !m.outgoing && m.text == "held until solved")
    {
        return Err("B showed a message held for a captcha".into());
    }
    println!("ok: B never showed the held message");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => {
            println!("PASS: the two daemons chatted");
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!("FAIL: {err}");
            ExitCode::FAILURE
        }
    }
}
