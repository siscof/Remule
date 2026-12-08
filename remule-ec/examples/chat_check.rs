// SPDX-License-Identifier: GPL-2.0-or-later
//! Chat between two running daemons, each driven over EC as remule-gui
//! drives it (`EC_OP_CHAT_SEND`, `EC_OP_GET_CHAT_SESSIONS`): A writes to
//! B, B sees it come and answers, A sees the answer. Each finds the
//! other by its user hash (the preferences tell it) and its address.
//!
//!     cargo run -p remule-ec --example chat_check -- \
//!         IP  A_EC_PORT A_PASSWORD A_TCP_PORT  B_EC_PORT B_PASSWORD B_TCP_PORT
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
    let [ip, a_ec, a_pw, a_tcp, b_ec, b_pw, b_tcp] = args else {
        return Err("usage: chat_check IP A_EC A_PW A_TCP B_EC B_PW B_TCP".into());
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
