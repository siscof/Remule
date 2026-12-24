// SPDX-License-Identifier: GPL-2.0-or-later
//! The NAT traversal counters of the session (aMule-org #2228, #2765):
//! what the statistics tree's "NAT Traversal (Session)" node and the
//! rendezvous rows of "Our Own Buddy" show.
//!
//! Pure: the caller passes the time. An attempt is each rendezvous acted
//! on, once per peer: a `0x61` we punch for (server hole punch), a NAT
//! callback forward we dial, or a `0xA6` (or cross-server request) we send
//! (NAT callback); a reverse callback for our own `0xA6` counts no second
//! attempt. A success is that peer's hello within [`SUCCESS_WITHIN`] of
//! the attempt, on either side, so the target of a punch counts too. The
//! extension's wake counts as the server punch, its fallback dial as the
//! NAT callback.
//!
//! The served Kad buddy rendezvous and direct NAT-T requests count the
//! same way: one accepted is connected when the requester's hello comes in
//! time. The requested ones count in [`crate::kad_rendezvous`], their
//! attempts' own outcomes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ed2k_types::Md4Hash;

/// An attempt succeeds when the peer's hello comes this soon.
pub const SUCCESS_WITHIN: Duration = Duration::from_secs(60);

/// What a rendezvous went through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Path {
    /// The ed2k server's hole punch (`0x61`), or the extension's wake.
    ServerPunch,
    /// The NAT callback (`0xA6`, its forward, a cross-server request).
    NatCallback,
    /// A Kad buddy rendezvous our buddy forwarded, served.
    KadServed,
    /// A direct NAT-T request, served.
    DirectServed,
}

/// How the peer of an attempt is known, until its hello names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Peer {
    Ip(IpAddr),
    /// A LowID of our server (`OP_NAT_CALLBACKREQUEST` names only it).
    LowId(u32),
    User(Md4Hash),
}

/// `SServedStats`: requests that reached us. Received ends as without a
/// shared transport, accepted, or held back by the limits; connected are
/// the accepted ones whose requester said hello.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Served {
    pub received: u64,
    pub no_shared_transport: u64,
    pub accepted: u64,
    pub connected: u64,
}

/// `SRequestedStats`: our attempts. Started ends as connected, timed
/// out, not spoken (`OP_FILENOTFOUND`, the buddy rendezvous only) or
/// failed (a failure frame); sent are the requests (several an attempt),
/// punched the attempts the source punched back, fallback dials each dial
/// without a punch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Requested {
    pub started: u64,
    pub sent: u64,
    pub punched: u64,
    pub fallback_dials: u64,
    pub connected: u64,
    pub timed_out: u64,
    pub no_rendezvous: u64,
    pub failed: u64,
}

/// The counts, as the statistics tree shows them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NattCounts {
    pub server_punch_attempts: u64,
    pub server_punch_successes: u64,
    pub nat_callback_attempts: u64,
    pub nat_callback_successes: u64,
    /// The Kad buddy rendezvous our buddy forwarded: no shared transport,
    /// accepted and connected (received and malformed are the links'
    /// count, [`remule_core::buddy::BuddyStats`]).
    pub kad_served: Served,
    pub kad_requested: Requested,
    pub direct_served: Served,
    pub direct_requested: Requested,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    path: Path,
    at: Instant,
    /// The attempt: a peer known two ways is one attempt.
    id: u64,
}

/// The counters, and the attempts waiting for their peer's hello.
#[derive(Debug, Default)]
pub struct NattStats {
    pub counts: NattCounts,
    pending: HashMap<Peer, Pending>,
    next_id: u64,
}

impl NattStats {
    fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.at) < SUCCESS_WITHIN);
    }

    /// A rendezvous on `path` with `peer` was acted on: counted unless an
    /// attempt with that peer waits for its hello already. Accepted served
    /// requests count as accepted.
    pub fn attempt(&mut self, path: Path, peer: Peer, now: Instant) -> bool {
        self.expire(now);
        if self.pending.contains_key(&peer) {
            return false;
        }
        match path {
            Path::ServerPunch => self.counts.server_punch_attempts += 1,
            Path::NatCallback => self.counts.nat_callback_attempts += 1,
            Path::KadServed => self.counts.kad_served.accepted += 1,
            Path::DirectServed => self.counts.direct_served.accepted += 1,
        }
        self.next_id += 1;
        let id = self.next_id;
        self.pending.insert(peer, Pending { path, at: now, id });
        true
    }

    /// The attempt waiting on `known` is also `alias` (an IPv6 endpoint of
    /// a punch, the address a callback's source dials from): its hello
    /// there counts, as the same attempt.
    pub fn alias(&mut self, known: Peer, alias: Peer, now: Instant) {
        self.expire(now);
        if let Some(p) = self.pending.get(&known).copied() {
            self.pending.entry(alias).or_insert(p);
        }
    }

    /// A request on a served path came in, accepted or not.
    pub fn received(&mut self, path: Path) {
        match path {
            Path::KadServed => self.counts.kad_served.received += 1,
            Path::DirectServed => self.counts.direct_served.received += 1,
            Path::ServerPunch | Path::NatCallback => {}
        }
    }

    /// A served request shared no NAT-T transport with ours.
    pub fn no_shared_transport(&mut self, path: Path) {
        match path {
            Path::KadServed => self.counts.kad_served.no_shared_transport += 1,
            Path::DirectServed => self.counts.direct_served.no_shared_transport += 1,
            Path::ServerPunch | Path::NatCallback => {}
        }
    }

    /// A peer said hello, at `ip`, as `user`: the attempt waiting on it
    /// succeeded.
    pub fn hello(&mut self, ip: IpAddr, user: Md4Hash, now: Instant) {
        self.succeed(&[Peer::Ip(ip), Peer::User(user)], now);
    }

    /// A LowID of our server connected to us, named by its ID.
    pub fn low_id_connected(&mut self, low_id: u32, now: Instant) {
        self.succeed(&[Peer::LowId(low_id)], now);
    }

    fn succeed(&mut self, peers: &[Peer], now: Instant) {
        self.expire(now);
        let Some(p) = peers.iter().find_map(|k| self.pending.get(k).copied()) else {
            return;
        };
        self.pending.retain(|_, q| q.id != p.id);
        match p.path {
            Path::ServerPunch => self.counts.server_punch_successes += 1,
            Path::NatCallback => self.counts.nat_callback_successes += 1,
            Path::KadServed => self.counts.kad_served.connected += 1,
            Path::DirectServed => self.counts.direct_served.connected += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const USER: Md4Hash = Md4Hash([7; 16]);

    #[test]
    fn an_attempt_succeeds_once_at_its_peers_hello_within_the_minute() {
        let t = Instant::now();
        let mut s = NattStats::default();
        assert!(s.attempt(Path::ServerPunch, Peer::Ip(IP), t));
        // Once per peer while it waits.
        assert!(!s.attempt(Path::ServerPunch, Peer::Ip(IP), t + Duration::from_secs(1)));
        s.hello(IP, USER, t + Duration::from_secs(2));
        s.hello(IP, USER, t + Duration::from_secs(3));
        assert_eq!(
            (
                s.counts.server_punch_attempts,
                s.counts.server_punch_successes
            ),
            (1, 1)
        );
        // Too late: an attempt, no success.
        assert!(s.attempt(Path::NatCallback, Peer::LowId(42), t));
        s.low_id_connected(42, t + SUCCESS_WITHIN);
        assert_eq!(
            (
                s.counts.nat_callback_attempts,
                s.counts.nat_callback_successes
            ),
            (1, 0)
        );
    }

    #[test]
    fn a_peer_known_two_ways_is_one_attempt() {
        let t = Instant::now();
        let mut s = NattStats::default();
        assert!(s.attempt(Path::NatCallback, Peer::LowId(42), t));
        s.alias(Peer::LowId(42), Peer::Ip(IP), t);
        // The reverse callback for our own 0xA6: no second attempt.
        assert!(!s.attempt(Path::NatCallback, Peer::Ip(IP), t));
        s.hello(IP, USER, t + Duration::from_secs(5));
        s.low_id_connected(42, t + Duration::from_secs(6));
        assert_eq!(
            (
                s.counts.nat_callback_attempts,
                s.counts.nat_callback_successes
            ),
            (1, 1)
        );
        // By the hash a cross-server request knew.
        assert!(s.attempt(Path::NatCallback, Peer::User(USER), t));
        s.hello(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), USER, t);
        assert_eq!(s.counts.nat_callback_successes, 2);
    }

    #[test]
    fn served_requests_count_received_no_shared_accepted_and_connected() {
        let t = Instant::now();
        let mut s = NattStats::default();
        s.received(Path::DirectServed);
        s.no_shared_transport(Path::DirectServed);
        s.received(Path::DirectServed);
        assert!(s.attempt(Path::DirectServed, Peer::Ip(IP), t));
        s.hello(IP, USER, t + Duration::from_secs(1));
        assert_eq!(
            s.counts.direct_served,
            Served {
                received: 2,
                no_shared_transport: 1,
                accepted: 1,
                connected: 1
            }
        );
        assert!(s.attempt(Path::KadServed, Peer::Ip(IP), t));
        assert_eq!(s.counts.kad_served.accepted, 1);
        assert_eq!(s.counts.server_punch_attempts, 0);
    }
}
