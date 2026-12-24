// SPDX-License-Identifier: GPL-2.0-or-later
//! The cross-server NAT callback over IPv6, the requester's side
//! (aMule-org #3049; NAT_T_Protocol.md, "Cross-server NAT callback over
//! IPv6 (ed2k-server 0.9.92)"; `ServerUDPIPv6`).
//!
//! Pure: the caller passes the time and does the steps. A carrier NAT that
//! maps a port per destination defeats the IPv4 punch, so when the IPv4
//! request ([`crate::cross_server`]) brings no stream in
//! [`FOLLOW_AFTER`], while we are LowID, the same `OP_NAT_CALLBACKREQUEST`
//! goes to the source's server over IPv6:
//!
//! * offer: the server names its IPv6 (`ST_IPV6`) with `ST_NATT_IPV6` bits
//!   `0x04` (foreign callback over IPv6) and `0x02` (IPv6 obfuscated UDP)
//!   in its description, asked for at once when none came;
//! * key: the request is keyed to our /64, which a server we are not logged
//!   in to tells only in the answer to an obfuscated status request to its
//!   IPv6 at TCP port + 12; three unanswered, and it rests 10 minutes; a
//!   key is asked again after 4.5 hours, when our /64 changes, or when the
//!   server names another address;
//! * request: from the client UDP socket to the server's IPv6 obfuscation
//!   port, always with our user hash; while the key is missing or the
//!   limits hold it back it is tried again every [`RETRY_EVERY`], within
//!   [`STEP`] of the IPv4 request; the limits are the IPv4 request's,
//!   counted apart;
//! * answer: `OP_NAT_CALLBACKREQUESTED_UDP` from the server's IPv6, 45
//!   bytes: `<0 4><0 2><target_id 4><crypt 1><hash 16><target_ip6 16>
//!   <target_udp6 2>`, checked as the IPv4 answer; then we punch and dial.

use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};

use ed2k_server::packets::NatCallbackForward;
use ed2k_server::udp;
use ed2k_types::Md4Hash;

use crate::cross_server::{Answer, CrossServer};

/// The IPv6 request waits this long on the IPv4 one (the server's 3 s for
/// the target, then the IPv4 dial).
pub const FOLLOW_AFTER: Duration = Duration::from_secs(6);
/// Held back (no key yet, or the limits): tried again this often.
pub const RETRY_EVERY: Duration = Duration::from_secs(5);
/// Within the contact step's answer window.
pub const STEP: Duration = Duration::from_secs(60);
/// The key ping's answer waits this long.
pub const KEY_PING_WAIT: Duration = Duration::from_secs(20);
/// Unanswered key pings before a rest (`ForeignKeyPings`).
pub const KEY_PING_TRIES: u8 = 3;
pub const KEY_PING_REST: Duration = Duration::from_secs(10 * 60);
/// A key is asked for again after this.
pub const KEY_LIFE: Duration = Duration::from_secs(4 * 3600 + 30 * 60);
/// `ST_NATT_IPV6`: IPv6 obfuscated UDP, and the foreign callback over IPv6.
const OFFER_BITS: u8 = 0x02 | udp::NATT_IPV6_FOREIGN;

/// What a server's description offered: its IPv6 and `ST_NATT_IPV6`.
pub type Offer = (Ipv6Addr, u8);

/// Something to do for an IPv6 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Ask `server` for its description: it may name its IPv6 offer.
    Describe(SocketAddrV4),
    /// The obfuscated status request for our /64 key: `bytes` (the raw
    /// crypt ping) to `to`, its answer keyed with `challenge`.
    KeyPing {
        server: SocketAddrV4,
        to: SocketAddrV6,
        challenge: u32,
        bytes: Vec<u8>,
    },
    /// `OP_NAT_CALLBACKREQUEST` for `low_id` (`hash` as source exchange
    /// gave it), keyed with `key`, to `to`.
    Request {
        server: SocketAddrV4,
        low_id: u32,
        hash: Option<Md4Hash>,
        to: SocketAddrV6,
        key: u32,
    },
}

#[derive(Debug, Clone, Copy)]
struct Follow {
    server: SocketAddrV4,
    low_id: u32,
    hash: Option<Md4Hash>,
    due: Instant,
    until: Instant,
}

/// A key for our /64 at a server's IPv6.
#[derive(Debug, Clone, Copy)]
struct Key {
    ip: Ipv6Addr,
    prefix: u64,
    key: u32,
    port: u16,
    at: Instant,
}

#[derive(Debug, Clone, Copy, Default)]
struct KeyAsk {
    ping: Option<(SocketAddrV6, u32, Instant)>,
    unanswered: u8,
    rest_until: Option<Instant>,
}

fn prefix64(ip: Ipv6Addr) -> u64 {
    (u128::from(ip) >> 64) as u64
}

/// The IPv6 requests in waiting, the keys, and their own limits.
#[derive(Debug, Default)]
pub struct CrossServerV6 {
    follows: Vec<Follow>,
    keys: HashMap<SocketAddrV4, Key>,
    asks: HashMap<SocketAddrV4, KeyAsk>,
    /// The IPv4 request's limits, counted apart.
    pub limits: CrossServer,
}

impl CrossServerV6 {
    /// The IPv4 request for `server`'s LowID `low_id` went while we are
    /// LowID: its IPv6 request follows unless the source connects.
    pub fn ipv4_sent(
        &mut self,
        server: SocketAddrV4,
        low_id: u32,
        hash: Option<Md4Hash>,
        now: Instant,
    ) {
        self.follows
            .retain(|f| !(f.server == server && f.low_id == low_id));
        self.follows.push(Follow {
            server,
            low_id,
            hash,
            due: now + FOLLOW_AFTER,
            until: now + STEP,
        });
    }

    /// The LowID connected: no IPv6 request for it.
    pub fn connected(&mut self, low_id: u32) {
        self.follows.retain(|f| f.low_id != low_id);
    }

    /// We logged into `server`: what we asked of it as a foreign server
    /// is over.
    pub fn forget_server(&mut self, server: SocketAddrV4) {
        self.follows.retain(|f| f.server != server);
        self.limits.forget_server(SocketAddr::V4(server));
    }

    /// When the next request is due.
    pub fn next_due(&self) -> Option<Instant> {
        self.follows.iter().map(|f| f.due).min()
    }

    /// The steps due now. `offer` gives a server's IPv6 offer, `source`
    /// the IPv6 our NAT-T datagrams leave from (none: nothing goes),
    /// `allowed` whether the server IP filter lets an address through.
    pub fn steps<R: rand::RngCore + ?Sized>(
        &mut self,
        now: Instant,
        offer: impl Fn(SocketAddrV4) -> Option<Offer>,
        source: Option<Ipv6Addr>,
        allowed: impl Fn(Ipv6Addr) -> bool,
        rng: &mut R,
    ) -> Vec<Step> {
        let mut out = Vec::new();
        let follows = std::mem::take(&mut self.follows);
        for mut f in follows {
            if now >= f.until {
                continue;
            }
            if now < f.due {
                self.follows.push(f);
                continue;
            }
            let Some(src) = source else { continue };
            let Some((ip, bits)) = offer(f.server) else {
                // No description named it yet: asked for now.
                if !out.contains(&Step::Describe(f.server)) {
                    out.push(Step::Describe(f.server));
                }
                f.due = now + RETRY_EVERY;
                self.follows.push(f);
                continue;
            };
            // The server chooses where we send: a global one the filter
            // lets through, offering both bits.
            if bits & OFFER_BITS != OFFER_BITS
                || !remule_core::download_queue::is_global_ipv6(ip)
                || !allowed(ip)
            {
                continue;
            }
            match self.key(f.server, ip, src, now) {
                None => {
                    if let Some(step) = self.key_ping(f.server, ip, now, rng) {
                        out.push(step);
                    }
                    f.due = now + RETRY_EVERY;
                    self.follows.push(f);
                }
                Some(k) => {
                    if self
                        .limits
                        .request(SocketAddr::V4(f.server), f.low_id, f.hash, now)
                    {
                        out.push(Step::Request {
                            server: f.server,
                            low_id: f.low_id,
                            hash: f.hash,
                            to: SocketAddrV6::new(ip, k.port, 0, 0),
                            key: k.key,
                        });
                    } else {
                        f.due = now + RETRY_EVERY;
                        self.follows.push(f);
                    }
                }
            }
        }
        out
    }

    /// The key for our /64 at `server`'s IPv6 `ip`, while it holds.
    fn key(&self, server: SocketAddrV4, ip: Ipv6Addr, src: Ipv6Addr, now: Instant) -> Option<Key> {
        self.keys.get(&server).copied().filter(|k| {
            k.ip == ip
                && k.prefix == prefix64(src)
                && k.key != 0
                && k.port != 0
                && now.saturating_duration_since(k.at) < KEY_LIFE
        })
    }

    /// The key ping to `server`'s IPv6, unless one waits for its answer or
    /// the pings rest.
    fn key_ping<R: rand::RngCore + ?Sized>(
        &mut self,
        server: SocketAddrV4,
        ip: Ipv6Addr,
        now: Instant,
        rng: &mut R,
    ) -> Option<Step> {
        let a = self.asks.entry(server).or_default();
        if a.rest_until.is_some_and(|t| now < t) {
            return None;
        }
        if let Some((_, _, sent)) = a.ping {
            if now.saturating_duration_since(sent) < KEY_PING_WAIT {
                return None;
            }
            a.ping = None;
            a.unanswered += 1;
            if a.unanswered >= KEY_PING_TRIES {
                a.unanswered = 0;
                a.rest_until = Some(now + KEY_PING_REST);
                tracing::debug!("No key from {server}'s IPv6 after {KEY_PING_TRIES} asks: resting");
                return None;
            }
        }
        let challenge = rand::Rng::gen::<u32>(rng).max(1);
        let to = SocketAddrV6::new(ip, server.port().wrapping_add(12), 0, 0);
        a.ping = Some((to, challenge, now));
        Some(Step::KeyPing {
            server,
            to,
            challenge,
            bytes: udp::crypt_ping(challenge, rng),
        })
    }

    /// The key pings waiting for their answer: where each went and its
    /// challenge, which opens the answer.
    pub fn pings(&self) -> Vec<(SocketAddrV6, u32)> {
        self.asks
            .values()
            .filter_map(|a| a.ping.map(|(to, c, _)| (to, c)))
            .collect()
    }

    /// The keys that open a server's answer from its IPv6.
    pub fn answer_keys(&self) -> Vec<(Ipv6Addr, u32)> {
        self.keys.values().map(|k| (k.ip, k.key)).collect()
    }

    /// A status answer (opened) from `from`: the answer to a key ping, from
    /// where it went and with its challenge, gives the key and the UDP
    /// obfuscation port for `source`'s /64. Whether it was one.
    pub fn key_answer(
        &mut self,
        from: SocketAddrV6,
        plain: &[u8],
        source: Option<Ipv6Addr>,
        now: Instant,
    ) -> bool {
        let Some((&server, a)) = self
            .asks
            .iter_mut()
            .find(|(_, a)| a.ping.is_some_and(|(to, _, _)| to == from))
        else {
            return false;
        };
        let (Some(s), Some(src)) = (udp::parse_ping_answer(plain), source) else {
            return false;
        };
        if a.ping.is_none_or(|(_, c, _)| c != s.challenge) {
            return false;
        }
        *a = KeyAsk::default();
        tracing::debug!("The /64 key of {server}'s IPv6 {}", from.ip());
        self.keys.insert(
            server,
            Key {
                ip: *from.ip(),
                prefix: prefix64(src),
                key: s.udp_key,
                port: s.udp_obfuscation_port,
                at: now,
            },
        );
        true
    }

    /// An `OP_NAT_CALLBACKREQUESTED_UDP` (opened, without its two header
    /// bytes) from `from`, a server's IPv6: taken only 45 bytes long, with
    /// no IPv4 endpoint, a global IPv6 one with a port, for a request of
    /// ours pending there, with the hash source exchange gave; the first
    /// copy only. `action` spends a server action, as for IPv4.
    pub fn answer(
        &mut self,
        from: SocketAddrV6,
        d: &[u8],
        action: impl FnOnce() -> bool,
        now: Instant,
    ) -> Option<Answer> {
        if d.len() != 45 {
            return None;
        }
        let f = NatCallbackForward::parse(&d[..27])?;
        let (Some(hash), Some(crypt)) = (f.user_hash, f.crypt) else {
            return None;
        };
        if !f.ip.is_unspecified() || f.udp_port != 0 {
            return None;
        }
        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&d[27..43]).ok()?);
        let port = u16::from_le_bytes([d[43], d[44]]);
        if port == 0 || !remule_core::download_queue::is_global_ipv6(ip) {
            return None;
        }
        let (&server, _) = self.keys.iter().find(|(_, k)| k.ip == *from.ip())?;
        let udp = SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0));
        self.limits.take(
            SocketAddr::V4(server),
            f.requester_id,
            hash,
            crypt,
            udp,
            action,
            now,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 7), 4661);

    fn ip(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn status(challenge: u32, key: u32, port: u16) -> Vec<u8> {
        let mut w = ed2k_codec::Writer::new();
        w.u8(0xE3).u8(0x97).u32(challenge);
        for v in [10, 20, 30, 0, 0, 0, 0] {
            w.u32(v);
        }
        w.u16(port).u16(0).u32(key);
        w.into_bytes()
    }

    fn answer_bytes(id: u32, hash: u8, to: SocketAddrV6) -> Vec<u8> {
        let mut d = vec![0u8; 6];
        d.extend_from_slice(&id.to_le_bytes());
        d.push(0x01);
        d.extend_from_slice(&[hash; 16]);
        d.extend_from_slice(&to.ip().octets());
        d.extend_from_slice(&to.port().to_le_bytes());
        d
    }

    /// The request waits 6 s on the IPv4 one; asks for the description,
    /// then the key, then goes keyed to the obfuscation port; nothing for
    /// a source that connected, nor past the step.
    #[test]
    fn the_ipv6_request_follows_the_ipv4_one() {
        let t = Instant::now();
        let mut rng = rand::thread_rng();
        let src = Some(ip("2a00:db8:1:2::9"));
        let server_v6 = ip("2a00:db8:ff::1");
        let mut x = CrossServerV6::default();
        x.ipv4_sent(S, 0x55, Some(Md4Hash([5; 16])), t);
        assert!(
            x.steps(t, |_| None, src, |_| true, &mut rng).is_empty(),
            "6 s first"
        );
        let t1 = t + FOLLOW_AFTER;
        assert_eq!(
            x.steps(t1, |_| None, src, |_| true, &mut rng),
            [Step::Describe(S)]
        );
        let offer = |_| Some((server_v6, 0x07));
        let t2 = t1 + RETRY_EVERY;
        let steps = x.steps(t2, offer, src, |_| true, &mut rng);
        let [Step::KeyPing { to, challenge, .. }] = steps[..] else {
            panic!("{steps:?}")
        };
        assert_eq!(to, SocketAddrV6::new(server_v6, 4661 + 12, 0, 0));
        assert_eq!(x.pings(), [(to, challenge)]);
        assert!(
            !x.key_answer(to, &status(challenge + 1, 9, 5000), src, t2),
            "its challenge"
        );
        assert!(x.key_answer(to, &status(challenge, 0xABCD, 5000), src, t2));
        assert!(x.pings().is_empty());
        let t3 = t2 + RETRY_EVERY;
        assert_eq!(
            x.steps(t3, offer, src, |_| true, &mut rng),
            [Step::Request {
                server: S,
                low_id: 0x55,
                hash: Some(Md4Hash([5; 16])),
                to: SocketAddrV6::new(server_v6, 5000, 0, 0),
                key: 0xABCD
            }]
        );
        assert_eq!(x.next_due(), None, "once");
        // Connected meanwhile, or past the step: nothing.
        x.ipv4_sent(S, 0x57, None, t3);
        x.connected(0x57);
        assert!(x
            .steps(t3 + FOLLOW_AFTER, offer, src, |_| true, &mut rng)
            .is_empty());
        x.ipv4_sent(S, 0x59, None, t3);
        assert!(x
            .steps(t3 + STEP, offer, src, |_| true, &mut rng)
            .is_empty());
        // Another /64 of ours: the key is asked again.
        x.ipv4_sent(S, 0x61, None, t3);
        let steps = x.steps(
            t3 + FOLLOW_AFTER,
            offer,
            Some(ip("2a00:db8:9::1")),
            |_| true,
            &mut rng,
        );
        assert!(matches!(steps[..], [Step::KeyPing { .. }]), "{steps:?}");
    }

    /// No request where the server does not offer both bits, names a
    /// filtered or non-global address, or we have no IPv6.
    #[test]
    fn only_a_server_that_offers_it_is_asked() {
        let t = Instant::now();
        let mut rng = rand::thread_rng();
        let src = Some(ip("2a00:db8:1:2::9"));
        let due = t + FOLLOW_AFTER;
        for (offer, allowed, src) in [
            (Some((ip("2a00:db8:ff::1"), 0x04)), true, src),
            (Some((ip("2a00:db8:ff::1"), 0x02)), true, src),
            (Some((ip("fd00::1"), 0x06)), true, src),
            (Some((ip("2a00:db8:ff::1"), 0x06)), false, src),
            (Some((ip("2a00:db8:ff::1"), 0x06)), true, None),
        ] {
            let mut x = CrossServerV6::default();
            x.ipv4_sent(S, 1, None, t);
            assert!(x
                .steps(due, |_| offer, src, |_| allowed, &mut rng)
                .is_empty());
            assert_eq!(x.next_due(), None, "dropped");
        }
    }

    /// Three key pings unanswered, and they rest 10 minutes.
    #[test]
    fn unanswered_key_pings_rest() {
        let t = Instant::now();
        let mut rng = rand::thread_rng();
        let src = Some(ip("2a00:db8:1:2::9"));
        let offer = |_| Some((ip("2a00:db8:ff::1"), 0x06));
        let mut x = CrossServerV6::default();
        let mut pings = 0;
        let mut now = t;
        for _ in 0..12 {
            x.ipv4_sent(S, 1, None, now);
            now += FOLLOW_AFTER;
            pings += x
                .steps(now, offer, src, |_| true, &mut rng)
                .iter()
                .filter(|s| matches!(s, Step::KeyPing { .. }))
                .count();
            now += KEY_PING_WAIT;
        }
        assert_eq!(pings, KEY_PING_TRIES as usize);
        x.ipv4_sent(S, 1, None, now + KEY_PING_REST);
        let steps = x.steps(
            now + KEY_PING_REST + FOLLOW_AFTER,
            offer,
            src,
            |_| true,
            &mut rng,
        );
        assert!(
            matches!(steps[..], [Step::KeyPing { .. }]),
            "rested: {steps:?}"
        );
    }

    /// The answer: 45 bytes from a keyed server's IPv6, no IPv4 endpoint,
    /// pending, its hash; the first copy only.
    #[test]
    fn the_answer_over_ipv6_is_checked_as_over_ipv4() {
        let t = Instant::now();
        let mut rng = rand::thread_rng();
        let src = Some(ip("2a00:db8:1:2::9"));
        let server_v6 = ip("2a00:db8:ff::1");
        let offer = |_| Some((server_v6, 0x06));
        let mut x = CrossServerV6::default();
        x.ipv4_sent(S, 0x55, Some(Md4Hash([5; 16])), t);
        let t1 = t + FOLLOW_AFTER;
        let steps = x.steps(t1, offer, src, |_| true, &mut rng);
        let [Step::KeyPing { to, challenge, .. }] = steps[..] else {
            panic!()
        };
        x.key_answer(to, &status(challenge, 7, 5000), src, t1);
        assert_eq!(
            x.steps(t1 + RETRY_EVERY, offer, src, |_| true, &mut rng)
                .len(),
            1
        );
        let from = SocketAddrV6::new(server_v6, 5000, 0, 0);
        let target = SocketAddrV6::new(ip("2a00:db8:77::5"), 4672, 0, 0);
        let good = answer_bytes(0x55, 5, target);
        assert!(
            x.answer(from, &good[..44], || true, t1).is_none(),
            "45 bytes"
        );
        assert!(
            x.answer(from, &answer_bytes(0x55, 6, target), || true, t1)
                .is_none(),
            "its hash"
        );
        assert!(
            x.answer(from, &answer_bytes(0x56, 5, target), || true, t1)
                .is_none(),
            "pending"
        );
        let other = SocketAddrV6::new(ip("2a00:db8:fe::1"), 5000, 0, 0);
        assert!(
            x.answer(other, &good, || true, t1).is_none(),
            "another server"
        );
        let mut v4 = good.clone();
        v4[0] = 10;
        assert!(
            x.answer(from, &v4, || true, t1).is_none(),
            "an IPv4 endpoint"
        );
        let a = x.answer(from, &good, || true, t1).unwrap();
        assert_eq!(
            (a.server, a.low_id, a.udp),
            (SocketAddr::V4(S), 0x55, SocketAddr::V6(target))
        );
        assert!(
            x.answer(from, &good, || true, t1).is_none(),
            "the first copy only"
        );
    }
}
