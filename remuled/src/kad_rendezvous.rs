// SPDX-License-Identifier: GPL-2.0-or-later
//! The Kad buddy rendezvous, the requester's side (aMule-org's
//! NAT_T_Protocol.md, "Kad buddy rendezvous", Requester;
//! `CKadRendezvousRequests`).
//!
//! Pure: the caller passes the time and does what the answers say. A
//! firewalled source with a Kad buddy is asked through the buddy: an
//! `OP_REASKCALLBACKUDP` carrying a rendezvous request, up to three times,
//! 5 s apart, until the source punches back. Its first punch is dialled;
//! without one in 3 s, its record's endpoint is dialled anyway. The
//! source's hello ends the attempt; else it ends after 45 s and the source
//! is not asked this way again for 10 minutes. A failure frame from the
//! buddy or the source ends it as well (a "refused for now" only once the
//! last request went out); an `OP_FILENOTFOUND` from the source says it
//! does not speak the rendezvous: ended, and never asked again this
//! session, the source kept.
//!
//! A request that named our IPv6 source (`0x01`) may bring the source's
//! IPv6 handoff (`0x11`) while the attempt runs: its first one is dialled
//! where it came from, and the stream from there ends the attempt
//! (aMule-org #2934).
//!
//! The direct NAT-T path (Kad type 6) runs as an attempt too
//! ([`Target::direct`]): its requests (`OP_DIRECTCALLBACKREQ`) go to the
//! source itself, 2 s apart, its endpoint is dialled after 1 s without a
//! punch, and any failure frame ends it at once.
//!
//! Each path counts its attempts' outcomes ([`KadRendezvous::stats`],
//! aMule-org #2765).

use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use ed2k_types::Md4Hash;

/// The requests an attempt sends, 5 s apart.
pub const SENDS: u8 = 3;
pub const SEND_EVERY: Duration = Duration::from_secs(5);
/// Without a punch by then, the source's endpoint is dialled anyway.
pub const FALLBACK_AFTER: Duration = Duration::from_secs(3);
/// An attempt lasts this long without the source's hello.
pub const ATTEMPT_FOR: Duration = Duration::from_secs(45);
/// A source whose attempt timed out or failed is not asked again for this
/// long.
pub const COOLDOWN: Duration = Duration::from_secs(10 * 60);
/// At most this many attempts at once.
pub const MAX_ATTEMPTS: usize = 32;
/// The direct path's request spacing and fallback dial.
pub const DIRECT_SEND_EVERY: Duration = Duration::from_secs(2);
pub const DIRECT_FALLBACK_AFTER: Duration = Duration::from_secs(1);

/// A source to reach through its buddy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub user_hash: Md4Hash,
    /// Its Kad endpoint: the IP the storer recorded, its Kad UDP port.
    pub udp: SocketAddrV4,
    /// Its record's crypt options.
    pub crypt: u8,
    /// Its buddy's IP and Kad port, and the buddy ID, as the record has it.
    pub buddy: SocketAddrV4,
    pub buddy_id: [u8; 16],
    pub file: Md4Hash,
    /// The direct path (type 6): asked itself, with these NAT-T
    /// transports; no buddy (`buddy` and `buddy_id` unused).
    pub direct: Option<u8>,
}

/// Something to do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Send the rendezvous request through the target's buddy.
    Send(Target),
    /// Dial the source over uTP here.
    Dial {
        user_hash: Md4Hash,
        udp: SocketAddr,
        crypt: u8,
    },
}

#[derive(Debug, Clone)]
struct Attempt {
    target: Target,
    started: Instant,
    sends: u8,
    next_send: Instant,
    punched: bool,
    dialled: HashSet<SocketAddr>,
    /// A request named our IPv6 source.
    asked_v6: bool,
    /// The IPv6 endpoint its handoff brought, dialled.
    handoff: Option<SocketAddr>,
    /// The endpoint the buddy's hint named: the first fallback dial.
    hinted: Option<SocketAddrV4>,
}

/// The attempts' outcomes, of the buddy rendezvous and the direct path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestedStats {
    pub kad: crate::natt_stats::Requested,
    pub direct: crate::natt_stats::Requested,
}

impl RequestedStats {
    fn of(&mut self, t: &Target) -> &mut crate::natt_stats::Requested {
        match t.direct {
            Some(_) => &mut self.direct,
            None => &mut self.kad,
        }
    }
}

/// The attempts in flight, and the sources resting.
#[derive(Debug, Default)]
pub struct KadRendezvous {
    attempts: HashMap<Md4Hash, Attempt>,
    cooldown: HashMap<Md4Hash, Instant>,
    /// Sources that answered `OP_FILENOTFOUND`: they do not speak it.
    no_rendezvous: HashSet<Md4Hash>,
    pub stats: RequestedStats,
}

impl KadRendezvous {
    fn expire(&mut self, now: Instant) {
        self.cooldown
            .retain(|_, t| now.saturating_duration_since(*t) < COOLDOWN);
        let over: Vec<Md4Hash> = self
            .attempts
            .iter()
            .filter(|(_, a)| now.saturating_duration_since(a.started) >= ATTEMPT_FOR)
            .map(|(h, _)| *h)
            .collect();
        for h in over {
            if let Some(a) = self.attempts.remove(&h) {
                self.stats.of(&a.target).timed_out += 1;
            }
            self.cooldown.insert(h, now);
        }
    }

    /// Start an attempt for `t` (the source's round): not while one is in
    /// flight, the source rests, does not speak the rendezvous, or
    /// [`MAX_ATTEMPTS`] run. Its first request is due at once.
    pub fn start(&mut self, t: Target, now: Instant) -> bool {
        self.expire(now);
        let h = t.user_hash;
        if self.attempts.contains_key(&h)
            || self.cooldown.contains_key(&h)
            || self.no_rendezvous.contains(&h)
            || self.attempts.len() >= MAX_ATTEMPTS
        {
            return false;
        }
        self.stats.of(&t).started += 1;
        self.attempts.insert(
            h,
            Attempt {
                target: t,
                started: now,
                sends: 0,
                next_send: now,
                punched: false,
                dialled: HashSet::new(),
                asked_v6: false,
                handoff: None,
                hinted: None,
            },
        );
        true
    }

    /// The buddy's endpoint hint (aMule-org #2663): taken from the buddy
    /// we asked, naming the buddy ID we sent, the target and the file,
    /// while the target has not punched; it becomes the first fallback
    /// dial, the record's endpoint the next. The endpoint to punch, when
    /// taken (a hint naming the same endpoint again changes nothing).
    pub fn hint(
        &mut self,
        from: SocketAddr,
        h: &ed2k_peer::natt::EndpointHint,
        now: Instant,
    ) -> Option<SocketAddrV4> {
        self.expire(now);
        let a = self.attempts.get_mut(&h.target)?;
        let t = &a.target;
        if a.punched
            || t.direct.is_some()
            || from != SocketAddr::V4(t.buddy)
            || h.buddy_id != t.buddy_id
            || h.file != t.file
            || a.hinted == Some(h.udp)
        {
            return None;
        }
        a.hinted = Some(h.udp);
        Some(h.udp)
    }

    /// A request for `user_hash` went out naming our IPv6 source.
    pub fn asked_v6(&mut self, user_hash: &Md4Hash) {
        if let Some(a) = self.attempts.get_mut(user_hash) {
            a.asked_v6 = true;
        }
    }

    /// An IPv6 handoff from `from` naming `sender` (the caller checked the
    /// frame, the filters and the transports): dialled when an attempt for
    /// that hash runs, asked with our IPv6, and took no handoff yet.
    pub fn handoff(
        &mut self,
        from: std::net::SocketAddrV6,
        sender: &Md4Hash,
        now: Instant,
    ) -> Option<Due> {
        self.expire(now);
        let a = self.attempts.get_mut(sender)?;
        if !a.asked_v6 || a.handoff.is_some() {
            return None;
        }
        let at = SocketAddr::V6(from);
        a.handoff = Some(at);
        a.dialled.insert(at);
        Some(Due::Dial {
            user_hash: *sender,
            udp: at,
            crypt: a.target.crypt,
        })
    }

    /// Whether an attempt runs toward this endpoint's address.
    pub fn runs_toward(&self, at: SocketAddr) -> bool {
        self.attempts
            .values()
            .any(|a| SocketAddr::V4(a.target.udp).ip() == at.ip())
    }

    /// What is due now: requests not yet sent (until the source punched),
    /// and the fallback dial of a source that did not punch in 3 s.
    pub fn due(&mut self, now: Instant) -> Vec<Due> {
        self.expire(now);
        let mut out = Vec::new();
        let mut keys: Vec<Md4Hash> = self.attempts.keys().copied().collect();
        keys.sort_by_key(|h| h.0);
        for h in keys {
            let a = self.attempts.get_mut(&h).unwrap();
            let (every, fallback) = match a.target.direct {
                Some(_) => (DIRECT_SEND_EVERY, DIRECT_FALLBACK_AFTER),
                None => (SEND_EVERY, FALLBACK_AFTER),
            };
            if !a.punched && a.sends < SENDS && now >= a.next_send {
                a.sends += 1;
                a.next_send = now + every;
                self.stats.of(&a.target).sent += 1;
                out.push(Due::Send(a.target));
            }
            // The hinted endpoint first, then the record's, a fallback
            // apart.
            let record = SocketAddr::V4(a.target.udp);
            let order: Vec<(SocketAddr, Instant)> = match a.hinted.map(SocketAddr::V4) {
                Some(hinted) if hinted != record => vec![
                    (hinted, a.started + fallback),
                    (record, a.started + fallback + fallback),
                ],
                _ => vec![(record, a.started + fallback)],
            };
            for (at, when) in order {
                if !a.punched && now >= when && a.dialled.insert(at) {
                    self.stats.of(&a.target).fallback_dials += 1;
                    out.push(Due::Dial {
                        user_hash: h,
                        udp: at,
                        crypt: a.target.crypt,
                    });
                    break;
                }
            }
        }
        out
    }

    /// An `OP_HOLEPUNCH` from `from`: the punch of the target at that
    /// address (its NAT may have moved the port), the first one ending its
    /// requests. Dialled where it came from, unless already.
    pub fn punched(&mut self, from: SocketAddr) -> Option<Due> {
        let mut at = self
            .attempts
            .values_mut()
            .filter(|a| SocketAddr::V4(a.target.udp).ip() == from.ip());
        let a = match (at.next(), at.next()) {
            (Some(a), None) => a,
            _ => {
                // Two at one address: only the exact endpoint names one.
                return self
                    .attempts
                    .values_mut()
                    .find(|a| SocketAddr::V4(a.target.udp) == from)
                    .and_then(|a| Self::dial_punch(a, from, &mut self.stats));
            }
        };
        Self::dial_punch(a, from, &mut self.stats)
    }

    fn dial_punch(a: &mut Attempt, from: SocketAddr, stats: &mut RequestedStats) -> Option<Due> {
        if !a.punched {
            stats.of(&a.target).punched += 1;
        }
        a.punched = true;
        a.dialled.insert(from).then_some(Due::Dial {
            user_hash: a.target.user_hash,
            udp: from,
            crypt: a.target.crypt,
        })
    }

    /// The source's stream came up from `peer`: its attempt is done, the
    /// one toward that endpoint, or the only one toward its address (its
    /// NAT may have moved the port); another source behind the same
    /// address keeps its own.
    pub fn connected(&mut self, peer: SocketAddr) {
        let exact: Vec<Md4Hash> = self
            .attempts
            .iter()
            .filter(|(_, a)| SocketAddr::V4(a.target.udp) == peer || a.handoff == Some(peer))
            .map(|(h, _)| *h)
            .collect();
        let at: Vec<Md4Hash> = self
            .attempts
            .iter()
            .filter(|(_, a)| SocketAddr::V4(a.target.udp).ip() == peer.ip())
            .map(|(h, _)| *h)
            .collect();
        let done = if !exact.is_empty() {
            exact
        } else if at.len() == 1 {
            at
        } else {
            Vec::new()
        };
        for h in done {
            if let Some(a) = self.attempts.remove(&h) {
                self.stats.of(&a.target).connected += 1;
            }
        }
    }

    /// `TakeFailure`: a failure frame from `from` naming `id`, for an
    /// attempt still waiting (not punched): from the buddy we asked,
    /// naming the buddy ID we sent, or from the target, naming its hash. A
    /// "refused for now" (reason 2) ends a buddy attempt only once its last
    /// request went out. The target rests. `true` when taken.
    pub fn failure(&mut self, from: SocketAddr, id: [u8; 16], reason: u8, now: Instant) -> bool {
        self.expire(now);
        let Some(h) = self
            .attempts
            .iter()
            .find(|(_, a)| {
                !a.punched
                    && ((from == SocketAddr::V4(a.target.buddy) && id == a.target.buddy_id)
                        || (from == SocketAddr::V4(a.target.udp) && id == a.target.user_hash.0))
            })
            .map(|(h, _)| *h)
        else {
            return false;
        };
        let a = &self.attempts[&h];
        // A direct attempt ends at once: the source's stock limit drops
        // its resends.
        if reason == ed2k_peer::natt::failure::REFUSED_FOR_NOW
            && a.sends < SENDS
            && a.target.direct.is_none()
        {
            return true;
        }
        if let Some(a) = self.attempts.remove(&h) {
            self.stats.of(&a.target).failed += 1;
        }
        self.cooldown.insert(h, now);
        true
    }

    /// An `OP_FILENOTFOUND` from `from`: when it is an attempt's target
    /// endpoint, the source does not speak the rendezvous (it read the
    /// request as a reask for a zero file hash): the attempt ends, the
    /// source is never asked this way again this session, and the answer
    /// is not taken as a dead source. Its hash when so.
    pub fn file_not_found(&mut self, from: SocketAddr) -> Option<Md4Hash> {
        let h = self
            .attempts
            .iter()
            .find(|(_, a)| SocketAddr::V4(a.target.udp) == from)
            .map(|(h, _)| *h)?;
        if let Some(a) = self.attempts.remove(&h) {
            self.stats.of(&a.target).no_rendezvous += 1;
        }
        self.no_rendezvous.insert(h);
        Some(h)
    }

    /// The endpoint an attempt for `user_hash` punches.
    pub fn endpoint_of(&self, user_hash: &Md4Hash) -> Option<SocketAddrV4> {
        self.attempts.get(user_hash).map(|a| a.target.udp)
    }

    /// When something is next due.
    pub fn next_due(&self) -> Option<Instant> {
        self.attempts
            .values()
            .flat_map(|a| {
                let send = (!a.punched && a.sends < SENDS).then_some(a.next_send);
                let fallback = match a.target.direct {
                    Some(_) => DIRECT_FALLBACK_AFTER,
                    None => FALLBACK_AFTER,
                };
                let dial = (!a.punched && !a.dialled.contains(&SocketAddr::V4(a.target.udp)))
                    .then_some(
                        a.started
                            + fallback
                            + if a.hinted.is_some() {
                                fallback
                            } else {
                                Duration::ZERO
                            },
                    );
                [send, dial, Some(a.started + ATTEMPT_FOR)]
            })
            .flatten()
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn target(h: u8) -> Target {
        Target {
            user_hash: Md4Hash([h; 16]),
            udp: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, h), 4672),
            crypt: 0x01,
            buddy: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4672),
            buddy_id: [0xB0; 16],
            file: Md4Hash([0xF1; 16]),
            direct: None,
        }
    }

    /// The direct path: requests 2 s apart, the fallback dial at 1 s, any
    /// failure frame from the source ending it at once.
    #[test]
    fn a_direct_attempt() {
        use ed2k_peer::natt::failure;
        let t = Instant::now();
        let mut k = KadRendezvous::default();
        let d = Target {
            direct: Some(0x80),
            ..target(6)
        };
        assert!(k.start(d, t));
        assert_eq!(k.due(t), vec![Due::Send(d)]);
        let ep = SocketAddr::V4(d.udp);
        assert_eq!(
            k.due(t + DIRECT_FALLBACK_AFTER),
            vec![Due::Dial {
                user_hash: d.user_hash,
                udp: ep,
                crypt: 1
            }]
        );
        assert_eq!(k.due(t + DIRECT_SEND_EVERY), vec![Due::Send(d)]);
        assert!(k.failure(ep, d.user_hash.0, failure::REFUSED_FOR_NOW, t));
        assert!(k.endpoint_of(&d.user_hash).is_none(), "ended at once");
        // Counted as the direct path's, not the buddy rendezvous's.
        let want = crate::natt_stats::Requested {
            started: 1,
            sent: 2,
            fallback_dials: 1,
            failed: 1,
            ..Default::default()
        };
        assert_eq!((k.stats.direct, k.stats.kad), (want, Default::default()));
    }

    /// Three requests 5 s apart; the fallback dial at 3 s; over at 45 s,
    /// then resting for 10 minutes; at most 32.
    #[test]
    fn an_attempt_without_a_punch() {
        let t = Instant::now();
        let mut k = KadRendezvous::default();
        assert!(k.start(target(1), t));
        assert!(!k.start(target(1), t), "one in flight");
        assert_eq!(k.due(t), vec![Due::Send(target(1))]);
        assert!(k.due(t + Duration::from_secs(2)).is_empty());
        let ep = SocketAddr::V4(target(1).udp);
        assert_eq!(
            k.due(t + FALLBACK_AFTER),
            vec![Due::Dial {
                user_hash: Md4Hash([1; 16]),
                udp: ep,
                crypt: 1
            }]
        );
        assert_eq!(k.due(t + SEND_EVERY), vec![Due::Send(target(1))]);
        assert_eq!(k.due(t + SEND_EVERY * 2), vec![Due::Send(target(1))]);
        assert!(k.due(t + SEND_EVERY * 3).is_empty(), "three sends");
        assert!(k.due(t + ATTEMPT_FOR).is_empty());
        assert!(!k.start(target(1), t + ATTEMPT_FOR), "resting");
        assert!(k.start(target(1), t + ATTEMPT_FOR + COOLDOWN));
        assert_eq!(
            k.stats.kad,
            crate::natt_stats::Requested {
                started: 2,
                sent: 3,
                fallback_dials: 1,
                timed_out: 1,
                ..Default::default()
            }
        );
        let mut k = KadRendezvous::default();
        for h in 1..=40u8 {
            k.start(target(h), t);
        }
        assert_eq!(k.attempts.len(), MAX_ATTEMPTS);
    }

    /// The first punch is dialled where it came from and ends the
    /// requests; a dial already made is not made again.
    #[test]
    fn a_punch_is_dialled() {
        let t = Instant::now();
        let mut k = KadRendezvous::default();
        k.start(target(1), t);
        k.due(t);
        let moved: SocketAddr = "192.0.2.1:40000".parse().unwrap();
        assert_eq!(
            k.punched(moved),
            Some(Due::Dial {
                user_hash: Md4Hash([1; 16]),
                udp: moved,
                crypt: 1
            })
        );
        assert_eq!(k.punched(moved), None);
        assert!(
            k.due(t + SEND_EVERY).is_empty(),
            "no more requests nor fallback"
        );
        assert_eq!(k.punched("198.51.100.9:1".parse().unwrap()), None);
        k.connected(moved);
        assert!(
            k.start(target(1), t + Duration::from_secs(1)),
            "done, not resting"
        );
        assert_eq!(
            k.stats.kad,
            crate::natt_stats::Requested {
                started: 2,
                sent: 1,
                punched: 1,
                connected: 1,
                ..Default::default()
            }
        );
    }

    /// Failure frames: taken from the buddy naming its ID or from the
    /// target naming its hash; a "refused for now" waits for the last
    /// request; FILENOTFOUND from the target ends it for the session.
    #[test]
    fn failures_and_file_not_found() {
        use ed2k_peer::natt::failure;
        let t = Instant::now();
        let mut k = KadRendezvous::default();
        k.start(target(1), t);
        k.due(t);
        let buddy = SocketAddr::V4(target(1).buddy);
        assert!(
            !k.failure(buddy, [0xB1; 16], failure::NO_SUCH_NODE, t),
            "another ID"
        );
        assert!(
            !k.failure("203.0.113.1:4672".parse().unwrap(), [0xB0; 16], 3, t),
            "not the buddy"
        );
        assert!(k.failure(buddy, [0xB0; 16], failure::REFUSED_FOR_NOW, t));
        assert!(
            k.endpoint_of(&Md4Hash([1; 16])).is_some(),
            "refused for now: goes on"
        );
        k.due(t + SEND_EVERY);
        k.due(t + SEND_EVERY * 2);
        assert!(k.failure(buddy, [0xB0; 16], failure::REFUSED_FOR_NOW, t));
        assert!(
            k.endpoint_of(&Md4Hash([1; 16])).is_none(),
            "after the last request"
        );
        assert!(!k.start(target(1), t), "resting");
        k.start(target(2), t);
        let ep2 = SocketAddr::V4(target(2).udp);
        assert!(k.failure(ep2, [2; 16], failure::NO_SHARED_TRANSPORT, t));
        k.start(target(3), t);
        let ep3 = SocketAddr::V4(target(3).udp);
        assert_eq!(k.file_not_found("192.0.2.3:1".parse().unwrap()), None);
        assert_eq!(k.file_not_found(ep3), Some(Md4Hash([3; 16])));
        assert!(!k.start(target(3), t + COOLDOWN * 2), "never this session");
        assert_eq!(
            k.stats.kad,
            crate::natt_stats::Requested {
                started: 3,
                sent: 3,
                fallback_dials: 1,
                failed: 2,
                no_rendezvous: 1,
                ..Default::default()
            }
        );
    }

    /// A stream from one source behind a shared address ends its attempt
    /// only; from a moved port, the only attempt at that address.
    #[test]
    fn a_stream_ends_its_own_attempt() {
        let t = Instant::now();
        let mut k = KadRendezvous::default();
        let mut b = target(2);
        b.udp = SocketAddrV4::new(*target(1).udp.ip(), 4673);
        k.start(target(1), t);
        k.start(b, t);
        k.connected(SocketAddr::V4(target(1).udp));
        assert!(k.endpoint_of(&Md4Hash([1; 16])).is_none());
        assert!(k.endpoint_of(&Md4Hash([2; 16])).is_some());
        k.connected("192.0.2.1:5000".parse().unwrap());
        assert!(
            k.endpoint_of(&Md4Hash([2; 16])).is_none(),
            "the only one left at the address"
        );
    }

    /// aMule-org #2934: a handoff is dialled only for an attempt that
    /// named our IPv6, once, and the stream from there ends the attempt.
    #[test]
    fn an_ipv6_handoff_is_dialled_once() {
        let t = Instant::now();
        let mut k = KadRendezvous::default();
        let from: std::net::SocketAddrV6 = "[2001:db8::7]:4672".parse().unwrap();
        assert!(k.start(target(7), t));
        assert_eq!(
            k.handoff(from, &Md4Hash([7; 16]), t),
            None,
            "not asked with our IPv6"
        );
        k.asked_v6(&Md4Hash([7; 16]));
        assert_eq!(k.handoff(from, &Md4Hash([8; 16]), t), None, "another hash");
        assert_eq!(
            k.handoff(from, &Md4Hash([7; 16]), t),
            Some(Due::Dial {
                user_hash: Md4Hash([7; 16]),
                udp: SocketAddr::V6(from),
                crypt: 0x01
            })
        );
        assert_eq!(
            k.handoff(from, &Md4Hash([7; 16]), t),
            None,
            "the first only"
        );
        k.connected(SocketAddr::V6(from));
        assert_eq!(k.endpoint_of(&Md4Hash([7; 16])), None, "done");
    }

    /// aMule-org #2663: a hint from the buddy we asked, naming what we
    /// sent, is punched and dialled first, the record's endpoint a
    /// fallback later; a hint from elsewhere, or after the punch, is not.
    #[test]
    fn a_buddys_hint_is_the_first_fallback() {
        use ed2k_peer::natt::EndpointHint;
        let t = Instant::now();
        let mut k = KadRendezvous::default();
        let tg = target(7);
        assert!(k.start(tg, t));
        let moved = SocketAddrV4::new(*tg.udp.ip(), 40000);
        let h = EndpointHint {
            target: tg.user_hash,
            buddy_id: tg.buddy_id,
            file: tg.file,
            udp: moved,
            options: 0x81,
        };
        let stranger: SocketAddr = "198.51.100.9:4672".parse().unwrap();
        assert_eq!(k.hint(stranger, &h, t), None, "not our buddy");
        let wrong = EndpointHint {
            file: Md4Hash([0; 16]),
            ..h
        };
        assert_eq!(
            k.hint(SocketAddr::V4(tg.buddy), &wrong, t),
            None,
            "another file"
        );
        assert_eq!(k.hint(SocketAddr::V4(tg.buddy), &h, t), Some(moved));
        assert_eq!(
            k.hint(SocketAddr::V4(tg.buddy), &h, t),
            None,
            "the same again"
        );
        k.due(t);
        let dials = |k: &mut KadRendezvous, at| -> Vec<SocketAddr> {
            k.due(at)
                .into_iter()
                .filter_map(|d| match d {
                    Due::Dial { udp, .. } => Some(udp),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(dials(&mut k, t + FALLBACK_AFTER), [SocketAddr::V4(moved)]);
        assert_eq!(
            dials(&mut k, t + FALLBACK_AFTER * 2),
            [SocketAddr::V4(tg.udp)]
        );
        // After the target punched, a hint changes nothing.
        let mut k = KadRendezvous::default();
        assert!(k.start(tg, t));
        k.punched(SocketAddr::V4(tg.udp));
        assert_eq!(k.hint(SocketAddr::V4(tg.buddy), &h, t), None);
    }
}
