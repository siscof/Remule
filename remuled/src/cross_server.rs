// SPDX-License-Identifier: GPL-2.0-or-later
//! The cross-server NAT callback, the requester's side (aMule-org's
//! NAT_T_Protocol.md, "Cross-server NAT callback (ed2k-server 0.9.86)";
//! `NatCallback::ForeignCallbackRequests`).
//!
//! Pure: the caller passes the time and does what the answers say. A LowID
//! source of a listed server that takes a callback from a client of
//! another server is asked there: `OP_NAT_CALLBACKREQUEST` naming it, with
//! requester ID 0. The server answers the address the request came from
//! with the source's endpoint (`OP_NAT_CALLBACKREQUESTED_UDP`, 27 bytes),
//! which we punch and dial. Per server a burst of 5, then one every 2 s,
//! and at most 30 different targets in 10 minutes; a request waits 30 s
//! for its answer, and a target that never answers, or whose answer was
//! taken, is not asked again for 10 minutes. A source is asked at most
//! once every 30 s.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ed2k_server::packets::NatCallbackForward;
use ed2k_types::Md4Hash;

pub const BURST: u32 = 5;
pub const EVERY: Duration = Duration::from_secs(2);
pub const MAX_TARGETS: usize = 30;
pub const TARGETS_WINDOW: Duration = Duration::from_secs(10 * 60);
pub const PENDING_FOR: Duration = Duration::from_secs(30);
pub const COOLDOWN: Duration = Duration::from_secs(10 * 60);
pub const RETRY_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Server {
    tokens: u32,
    last: Instant,
    targets: VecDeque<(u32, Instant)>,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    hash: Option<Md4Hash>,
    sent: Instant,
}

/// An answer taken: punch and dial this source of `server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub server: SocketAddr,
    pub low_id: u32,
    pub udp: SocketAddr,
    pub hash: Md4Hash,
    pub crypt: u8,
}

/// The requests in flight, by server and target.
#[derive(Debug, Default)]
pub struct CrossServer {
    servers: HashMap<SocketAddr, Server>,
    pending: HashMap<(SocketAddr, u32), Pending>,
    cooldown: HashMap<(SocketAddr, u32), Instant>,
    last_try: HashMap<(SocketAddr, u32), Instant>,
}

impl CrossServer {
    fn expire(&mut self, now: Instant) {
        let lapsed: Vec<((SocketAddr, u32), Instant)> = self
            .pending
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.sent) >= PENDING_FOR)
            .map(|(k, p)| (*k, p.sent + PENDING_FOR))
            .collect();
        // Resting from when the answer was last due.
        for (k, at) in lapsed {
            self.pending.remove(&k);
            self.cooldown.insert(k, at);
        }
        self.cooldown
            .retain(|_, t| now.saturating_duration_since(*t) < COOLDOWN);
        self.last_try
            .retain(|_, t| now.saturating_duration_since(*t) < RETRY_EVERY);
    }

    /// Whether to send our request for `low_id` to `server` now, `hash` the
    /// one source exchange gave us for it (the answer must carry it).
    pub fn request(
        &mut self,
        server: SocketAddr,
        low_id: u32,
        hash: Option<Md4Hash>,
        now: Instant,
    ) -> bool {
        self.expire(now);
        let k = (server, low_id);
        if self.last_try.contains_key(&k)
            || self.cooldown.contains_key(&k)
            || self.pending.contains_key(&k)
        {
            return false;
        }
        self.last_try.insert(k, now);
        let s = self.servers.entry(server).or_insert(Server {
            tokens: BURST,
            last: now,
            targets: VecDeque::new(),
        });
        let gained = (now.saturating_duration_since(s.last).as_secs() / EVERY.as_secs()) as u32;
        if gained > 0 {
            s.tokens = (s.tokens + gained).min(BURST);
            s.last += EVERY * gained;
        }
        while s
            .targets
            .front()
            .is_some_and(|(_, t)| now.saturating_duration_since(*t) >= TARGETS_WINDOW)
        {
            s.targets.pop_front();
        }
        let known = s.targets.iter().any(|(id, _)| *id == low_id);
        if s.tokens == 0 || (!known && s.targets.len() >= MAX_TARGETS) {
            return false;
        }
        s.tokens -= 1;
        if !known {
            s.targets.push_back((low_id, now));
        }
        self.pending.insert(k, Pending { hash, sent: now });
        true
    }

    /// An `OP_NAT_CALLBACKREQUESTED_UDP` from `server` (opened with its
    /// key): taken only exactly 27 bytes long (`parsed` from them), with a
    /// UDP port, for a target pending there, with the hash source exchange
    /// gave us when it did; the first copy only (the server resends). The
    /// target then rests 10 minutes, so a dial that fails is not asked
    /// again at once.
    /// `action` spends one of the server actions every server-ordered dial
    /// shares; an answer it refuses is not taken, so a resend still can be.
    pub fn answer(
        &mut self,
        server: SocketAddr,
        len: usize,
        f: &NatCallbackForward,
        action: impl FnOnce() -> bool,
        now: Instant,
    ) -> Option<Answer> {
        self.expire(now);
        if len != 27 {
            return None;
        }
        let (Some(udp), Some(hash), Some(crypt)) = (f.endpoint(), f.user_hash, f.crypt) else {
            return None;
        };
        self.take(
            server,
            f.requester_id,
            hash,
            crypt,
            SocketAddr::V4(udp),
            action,
            now,
        )
    }

    /// An answer's checks past its form: pending, with the hash source
    /// exchange gave; the target then rests.
    #[allow(clippy::too_many_arguments)]
    pub fn take(
        &mut self,
        server: SocketAddr,
        low_id: u32,
        hash: Md4Hash,
        crypt: u8,
        udp: SocketAddr,
        action: impl FnOnce() -> bool,
        now: Instant,
    ) -> Option<Answer> {
        let k = (server, low_id);
        let p = self.pending.get(&k)?;
        if p.hash.is_some_and(|h| h != hash) || !action() {
            return None;
        }
        self.pending.remove(&k);
        self.cooldown.insert(k, now);
        Some(Answer {
            server,
            low_id,
            udp,
            hash,
            crypt,
        })
    }

    /// We logged into `server`: what we asked of it as a foreign server is
    /// over (its answer would now read as our server's forward).
    pub fn forget_server(&mut self, server: SocketAddr) {
        self.pending.retain(|(s, _), _| *s != server);
    }

    /// Whether a request to `server` waits for its answer.
    pub fn awaits(&self, server: SocketAddr) -> bool {
        self.pending.keys().any(|(s, _)| *s == server)
    }
}

/// `OP_NAT_CALLBACKREQUEST`, cross-server: `<target ID 4><0 4><crypt 1>`,
/// then our user hash when we support the crypt layer (a server that
/// forwards it lets a target that requires obfuscation key its punches).
pub fn request_bytes(target: u32, crypt: u8, ours: Option<Md4Hash>) -> Vec<u8> {
    let mut d = ed2k_server::packets::nat_callback_request(target, 0);
    d.push(crypt);
    if let Some(h) = ours {
        d.extend_from_slice(&h.0);
    }
    d
}

/// Not sent when one side requires the crypt layer and the other does not
/// support it (the server answers nothing then); unknown options pass.
pub fn crypt_allows(ours: u8, theirs: Option<u8>) -> bool {
    let Some(t) = theirs else { return true };
    let req = |c: u8| c & 0x04 != 0;
    let sup = |c: u8| c & 0x01 != 0;
    !(req(ours) && !sup(t)) && !(req(t) && !sup(ours))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn answer(id: u32, hash: u8) -> NatCallbackForward {
        NatCallbackForward {
            ip: Ipv4Addr::new(192, 0, 2, 9),
            udp_port: 4672,
            requester_id: id,
            crypt: Some(0x01),
            user_hash: Some(Md4Hash([hash; 16])),
        }
    }

    /// The pacer: five at once, then one every 2 s; at most 30 different
    /// targets in 10 minutes; a source at most once every 30 s.
    #[test]
    fn requests_are_paced_per_server() {
        let t = Instant::now();
        let a: SocketAddr = "198.51.100.10:4661".parse().unwrap();
        let b: SocketAddr = "198.51.100.11:4661".parse().unwrap();
        let mut x = CrossServer::default();
        assert_eq!((1..=10).filter(|&id| x.request(a, id, None, t)).count(), 5);
        assert!(x.request(b, 1, None, t), "another server, its own pacer");
        assert!(!x.request(a, 1, None, t), "a pending one");
        assert!(!x.request(a, 20, None, t + Duration::from_secs(1)));
        assert!(x.request(a, 21, None, t + EVERY));
        // 30 different targets in 10 minutes.
        let mut x = CrossServer::default();
        let mut n = 0;
        for i in 0..60u32 {
            n += x.request(a, 100 + i, None, t + EVERY * (i * 3)) as usize;
        }
        assert_eq!(n, MAX_TARGETS);
    }

    /// An answer: exactly 27 bytes, pending, with the hash source exchange
    /// gave; the first copy only; then the target rests. Unanswered for
    /// 30 s, it rests too.
    #[test]
    fn answers_match_their_request() {
        let t = Instant::now();
        let a: SocketAddr = "198.51.100.10:4661".parse().unwrap();
        let mut x = CrossServer::default();
        assert!(x.request(a, 5, Some(Md4Hash([0x55; 16])), t));
        assert!(x.awaits(a));
        assert_eq!(
            x.answer(a, 26, &answer(5, 0x55), || true, t),
            None,
            "not 27 bytes"
        );
        assert_eq!(
            x.answer(a, 27, &answer(5, 0x66), || true, t),
            None,
            "another hash"
        );
        assert_eq!(
            x.answer(
                "198.51.100.11:4661".parse().unwrap(),
                27,
                &answer(5, 0x55),
                || true,
                t
            ),
            None
        );
        assert_eq!(
            x.answer(a, 27, &answer(6, 0x55), || true, t),
            None,
            "not pending"
        );
        assert_eq!(
            x.answer(a, 27, &answer(5, 0x55), || false, t),
            None,
            "over the action budget"
        );
        let got = x.answer(a, 27, &answer(5, 0x55), || true, t).unwrap();
        assert_eq!(
            (got.low_id, got.udp, got.crypt),
            (5, "192.0.2.9:4672".parse().unwrap(), 1)
        );
        assert_eq!(
            x.answer(a, 27, &answer(5, 0x55), || true, t),
            None,
            "the first copy only"
        );
        assert!(
            !x.request(a, 5, None, t + RETRY_EVERY),
            "resting after an answer"
        );
        assert!(x.request(a, 8, None, t));
        x.forget_server(a);
        assert!(!x.awaits(a), "logged into it: forgotten");
        assert!(x.request(a, 7, None, t));
        assert!(
            !x.request(a, 7, None, t + PENDING_FOR + RETRY_EVERY),
            "resting unanswered"
        );
        assert!(x.request(a, 7, None, t + PENDING_FOR + COOLDOWN));
    }

    #[test]
    fn the_request_and_the_crypt_rule() {
        assert_eq!(
            request_bytes(0x0102_0304, 0x03, Some(Md4Hash([9; 16]))),
            [&[0xE3, 0xA6, 4, 3, 2, 1, 0, 0, 0, 0, 3][..], &[9; 16]].concat()
        );
        assert_eq!(request_bytes(7, 0, None).len(), 11);
        assert!(crypt_allows(0x03, None));
        assert!(crypt_allows(0x07, Some(0x01)));
        assert!(!crypt_allows(0x07, Some(0x00)));
        assert!(!crypt_allows(0x00, Some(0x07)));
    }
}
