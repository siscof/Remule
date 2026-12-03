// SPDX-License-Identifier: GPL-2.0-or-later
//! The server connector's sweeps, passes, waits and reconnects.

use std::net::SocketAddr;
use std::time::Instant;

use crate::server_conn::{Attempt, Connector, Next, RETRY_AFTER};

fn addr(n: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, n], 4661))
}

fn connect(n: u8, obfuscated: bool) -> Next {
    Next::Connect(Attempt {
        addr: addr(n),
        obfuscated,
    })
}

#[test]
fn servers_are_tried_in_order_then_retried_after_a_wait() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1), addr(2)], false, true);
    assert_eq!(c.start(t), connect(1, false));
    assert_eq!(c.failed(t), connect(2, false));
    assert_eq!(c.failed(t), Next::RetryAt(t + RETRY_AFTER));
    // Nothing before the wait is over, then a sweep from the top.
    assert_eq!(c.poll(t + RETRY_AFTER / 2), None);
    assert_eq!(c.poll(t + RETRY_AFTER), Some(connect(1, false)));
}

#[test]
fn an_obfuscated_pass_comes_before_a_plain_one() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1), addr(2)], true, true);
    c.set_crypt_capable(c.servers().to_vec());
    assert_eq!(c.start(t), connect(1, true));
    assert_eq!(c.failed(t), connect(2, true));
    assert_eq!(c.failed(t), connect(1, false));
    assert_eq!(c.failed(t), connect(2, false));
    assert_eq!(c.failed(t), Next::RetryAt(t + RETRY_AFTER));
    // The next sweep is obfuscated again.
    assert_eq!(c.poll(t + RETRY_AFTER), Some(connect(1, true)));
}

#[test]
fn a_lost_connection_starts_a_sweep_at_once() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1), addr(2)], false, true);
    c.start(t);
    assert_eq!(c.failed(t), connect(2, false));
    c.logged_in();
    assert_eq!(
        c.connected(),
        Some(Attempt {
            addr: addr(2),
            obfuscated: false
        })
    );
    // From the top of the list, not after the server just lost.
    assert_eq!(c.lost(t), connect(1, false));
    assert_eq!(c.connected(), None);
    assert!(c.connecting().is_some());
}

#[test]
fn without_reconnect_it_stops() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1)], false, false);
    assert_eq!(c.start(t), connect(1, false));
    assert_eq!(c.failed(t), Next::Idle);
    assert_eq!(c.poll(t + RETRY_AFTER * 10), None);

    let mut c = Connector::new(vec![addr(1)], false, false);
    c.start(t);
    c.logged_in();
    assert_eq!(c.lost(t), Next::Idle);
    assert_eq!(c.connected(), None);
}

#[test]
fn no_servers_means_idle() {
    let t = Instant::now();
    let mut c = Connector::new(Vec::new(), true, true);
    assert_eq!(c.start(t), Next::Idle);
    assert_eq!(c.poll(t + RETRY_AFTER), None);
}

#[test]
fn reports_out_of_turn_are_ignored() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1)], false, true);
    // Nothing in progress: neither a failure nor a loss changes anything.
    assert_eq!(c.failed(t), Next::Idle);
    assert_eq!(c.lost(t), Next::Idle);
    c.logged_in();
    assert_eq!(c.connected(), None);
    // A loss while still connecting is a failure, not a loss.
    c.start(t);
    assert_eq!(c.lost(t), Next::Idle);
    assert!(c.connecting().is_some());
}

#[test]
fn one_picked_server_is_tried_obfuscated_then_plain_then_left() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1), addr(2)], true, true);
    c.set_crypt_capable(c.servers().to_vec());
    assert_eq!(c.connect_to(addr(2)), connect(2, true));
    assert_eq!(c.failed(t), connect(2, false));
    // No sweep, no wait: `singleconnecting`.
    assert_eq!(c.failed(t), Next::Idle);
    assert_eq!(c.connecting(), None);
    assert_eq!(c.poll(t + RETRY_AFTER), None);
    // Logged in to it: a later loss starts a sweep, as any other.
    assert_eq!(c.connect_to(addr(2)), connect(2, true));
    c.logged_in();
    assert_eq!(c.connected().map(|a| a.addr), Some(addr(2)));
    assert_eq!(c.lost(t), connect(1, true));
}

#[test]
fn the_user_disconnects_stops_and_changes_the_list() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1), addr(2), addr(3)], false, true);
    assert_eq!(c.start(t), connect(1, false));
    // Stopping leaves no attempt and no sweep; a disconnect needs a connection.
    c.stop();
    assert_eq!(c.connecting(), None);
    assert!(!c.disconnect());
    assert_eq!(c.start(t), connect(1, false));
    c.logged_in();
    // Stop keeps a connection that is up; disconnect ends it, and nothing follows.
    c.stop();
    assert!(c.connected().is_some());
    assert!(c.disconnect());
    assert_eq!(c.connected(), None);
    assert_eq!(c.lost(t), Next::Idle);
    assert_eq!(c.poll(t + RETRY_AFTER), None);

    // A server removed behind the sweep's position moves it back one, so
    // the next one is not skipped; one added goes last.
    assert_eq!(c.start(t), connect(1, false));
    assert_eq!(c.failed(t), connect(2, false));
    c.remove(addr(1));
    assert_eq!(c.failed(t), connect(3, false));
    c.add(addr(4));
    c.add(addr(4));
    assert_eq!(c.servers(), [addr(2), addr(3), addr(4)]);
    assert_eq!(c.failed(t), connect(4, false));
}

/// `Scoresystem` turned on: `CServerList::Sort` by priority, equals keeping
/// their order, the sweep starting from the first.
#[test]
fn a_sort_by_priority_starts_the_sweep_over() {
    let mut c = Connector::new(vec![addr(1), addr(2), addr(3)], false, true);
    let now = Instant::now();
    assert_eq!(c.start(now), connect(1, false));
    c.stop();
    // 3 high, 1 low, 2 normal.
    c.sort_by_rank(|a| match *a {
        a if a == addr(3) => 0,
        a if a == addr(1) => 2,
        _ => 1,
    });
    assert_eq!(c.servers(), [addr(3), addr(2), addr(1)]);
    assert_eq!(c.start(now), connect(3, false));
}

/// `SmartIdCheck`: after a HighID, up to three LowIDs in a row are
/// refused, then one is taken; a HighID starts it over. Off, every login
/// is taken and the state left alone; a login with no ID counts either
/// way.
#[test]
fn smart_id_refuses_lowids_after_a_highid() {
    use crate::server_conn::SmartId;
    let mut s = SmartId { on: true, state: 0 };
    assert!(s.login(true), "no HighID seen: a LowID is taken");
    assert_eq!(s.state, 0);
    assert!(s.login(false));
    assert_eq!(s.state, 1);
    assert!(!s.login(true));
    assert_eq!(s.state, 2);
    assert!(!s.login(true));
    assert_eq!(s.state, 3);
    assert!(!s.login(true));
    assert_eq!(s.state, 0, "past 3: back to taking a LowID");
    assert!(s.login(true));
    assert!(s.login(false));
    assert!(!s.login(true));
    assert!(s.login(false), "a HighID is always taken");
    assert_eq!(s.state, 1);

    // A refusal without an ID counts as a LowID refused.
    s.no_id();
    assert_eq!(s.state, 2);
    s.no_id();
    s.no_id();
    assert_eq!(s.state, 0);
    s.no_id();
    assert_eq!(s.state, 0, "not counted from 0");

    let mut off = SmartId {
        on: false,
        state: 2,
    };
    assert!(off.login(true));
    assert!(off.login(false));
    assert_eq!(off.state, 2);
    off.no_id();
    assert_eq!(off.state, 3);
}

/// `SafeServerConnect` off (aMule's default): a second attempt joins the
/// first when asked ([`Connector::more`], once a second); a failure makes
/// room for the next server; the next pass, or the wait, comes only once
/// every attempt has ended.
#[test]
fn two_attempts_at_a_time_without_safe_connect() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1), addr(2), addr(3)], true, true);
    c.set_crypt_capable(c.servers().to_vec());
    c.set_safe_connect(false);
    let a = |n, obfuscated| Attempt {
        addr: addr(n),
        obfuscated,
    };
    assert_eq!(c.start(t), connect(1, true));
    assert_eq!(c.more(), Some(a(2, true)));
    assert_eq!(c.more(), None, "two at most");
    assert_eq!(c.attempts(), [a(1, true), a(2, true)]);
    // The newer fails first: the third server takes its place.
    assert_eq!(c.failed_one(a(2, true), t), connect(3, true));
    assert_eq!(c.attempts(), [a(1, true), a(3, true)]);
    // No server left in this pass: wait for the one still under way.
    assert_eq!(c.failed_one(a(1, true), t), Next::Idle);
    assert_eq!(c.more(), None);
    // The last one ends: the plain pass.
    assert_eq!(c.failed_one(a(3, true), t), connect(1, false));
    assert_eq!(c.more(), Some(a(2, false)));
    // One logs in: the other is over.
    c.logged_in_as(a(2, false));
    assert_eq!(c.connected(), Some(a(2, false)));
    assert!(c.attempts().is_empty());
    assert_eq!(c.more(), None);
    // A result for an attempt no longer under way changes nothing.
    assert_eq!(c.failed_one(a(1, false), t), Next::Idle);
    assert_eq!(c.connected(), Some(a(2, false)));
}

/// `SafeServerConnect` on, and a server the user picked: one at a time.
#[test]
fn one_attempt_at_a_time_with_safe_connect_or_one_server() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1), addr(2)], false, true);
    c.set_safe_connect(true);
    assert_eq!(c.start(t), connect(1, false));
    assert_eq!(c.more(), None);
    c.set_safe_connect(false);
    assert!(c.more().is_some(), "followed at once");
    let mut c = Connector::new(vec![addr(1), addr(2)], false, true);
    c.set_safe_connect(false);
    assert_eq!(c.connect_to(addr(2)), connect(2, false));
    assert_eq!(c.more(), None, "one server picked");
    // A new sweep drops what an earlier one left under way.
    assert_eq!(c.start(t), connect(1, false));
    assert_eq!(c.attempts().len(), 1);
}

/// `GetNextServer(true)`: the obfuscated pass tries only the servers
/// known to support obfuscation; with it required there is no plain pass,
/// and a picked server is not tried plain after obfuscated.
#[test]
fn the_obfuscated_pass_skips_servers_without_it_and_required_stops_there() {
    let t = Instant::now();
    let mut c = Connector::new(vec![addr(1), addr(2), addr(3)], true, true);
    c.set_crypt_capable([addr(2)]);
    assert_eq!(c.start(t), connect(2, true));
    assert_eq!(c.failed(t), connect(1, false), "then everyone plain");
    assert_eq!(c.failed(t), connect(2, false));

    c.set_obfuscation(true, true);
    assert_eq!(c.start(t), connect(2, true));
    assert_eq!(c.failed(t), Next::RetryAt(t + RETRY_AFTER), "no plain pass");
    assert_eq!(c.connect_to(addr(2)), connect(2, true));
    assert_eq!(c.failed(t), Next::Idle, "not plain either");
    // A picked server without obfuscation is tried plain at once.
    assert_eq!(c.connect_to(addr(3)), connect(3, false));
    // Required only counts with requested.
    c.set_obfuscation(false, true);
    assert_eq!(c.start(t), connect(1, false));
}

/// Which listed servers the obfuscated pass tries (`SupportsObfuscationTCP`
/// or `...UDP`), and where an obfuscated attempt connects: the server's
/// TCP obfuscation port when it supports obfuscation over TCP, else its
/// own port, plain.
#[test]
fn obfuscated_attempts_go_to_the_obfuscation_port() {
    use crate::client::{crypt_capable_servers, dial};
    use crate::ec_servers::ServerList;
    use ed2k_types::ed2k::server_udp::flags;
    let mut l = ServerList::new(&[addr(1), addr(2), addr(3)], None);
    {
        let e = l.entries_mut();
        e[0].udp_flags = flags::TCPOBFUSCATION;
        e[0].obfuscation_port_tcp = 4670;
        e[1].udp_flags = flags::UDPOBFUSCATION;
    }
    let servers = [addr(1), addr(2), addr(3)];
    assert_eq!(
        crypt_capable_servers(false, &l, &servers),
        [addr(1), addr(2)]
    );
    assert_eq!(crypt_capable_servers(true, &l, &servers), servers);
    let a = |n: u8, obfuscated: bool| Attempt {
        addr: addr(n),
        obfuscated,
    };
    assert_eq!(
        dial(a(1, true), false, &l),
        (SocketAddr::from(([10, 0, 0, 1], 4670)), true)
    );
    assert_eq!(dial(a(2, true), false, &l), (addr(2), false), "UDP only");
    assert_eq!(dial(a(1, false), false, &l), (addr(1), false));
    assert_eq!(dial(a(3, true), true, &l), (addr(3), true), "port given");
}
