// SPDX-License-Identifier: GPL-2.0-or-later
//! Ports for the tests' daemons, servers and peers.
//!
//! A port the system hands out for `:0` and that is then let go can be
//! handed out again, to another test running at the same time, before the
//! daemon meant to listen on it binds it (an EC client then talked to an
//! HTTP test server). These come from a range below the systems' ephemeral
//! ones (Linux from 32768, Windows and macOS from 49152), so a `:0` bind
//! never takes them; each is given out once per process, and only when
//! TCP and UDP are both free on it.
//!
//! A daemon also binds ports next to the one it is given (its server UDP
//! socket at TCP + 3, as aMule's), so each port comes with the [`BLOCK`]
//! after it: given out one after another, a test's TCP + 3 was another
//! test's Kad port, whose Kad then never ran.

use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};

const FIRST: u16 = 20_000;
const LAST: u16 = 32_000;
/// The ports reserved with each one given out.
const BLOCK: u16 = 10;

/// Where this process starts, so test binaries running side by side
/// (cargo runs them one after another, but a developer may not) mostly
/// keep apart.
fn start() -> u16 {
    FIRST + (std::process::id() % 100) as u16 * 100
}

static NEXT: AtomicU16 = AtomicU16::new(0);

/// A port free for TCP and UDP on every address, not given out before.
pub fn free_port() -> u16 {
    let _ = NEXT.compare_exchange(0, start(), Ordering::SeqCst, Ordering::SeqCst);
    loop {
        let mut p = NEXT.fetch_add(BLOCK, Ordering::SeqCst);
        if p > LAST {
            // Wrapped: start over (ports from long ago are free again).
            NEXT.store(FIRST, Ordering::SeqCst);
            p = FIRST;
        }
        let free = (p..p + BLOCK).all(|q| {
            TcpListener::bind((Ipv4Addr::UNSPECIFIED, q)).is_ok()
                && UdpSocket::bind((Ipv4Addr::UNSPECIFIED, q)).is_ok()
        });
        if free {
            return p;
        }
    }
}

#[test]
fn ports_are_distinct_and_free() {
    let a = free_port();
    let b = free_port();
    assert!(
        b.abs_diff(a) >= BLOCK,
        "{a} {b}: a daemon's TCP + 3 stays its own"
    );
    assert!((FIRST..=LAST).contains(&a));
    TcpListener::bind((Ipv4Addr::LOCALHOST, a)).unwrap();
    UdpSocket::bind((Ipv4Addr::LOCALHOST, b)).unwrap();
}
