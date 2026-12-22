// SPDX-License-Identifier: GPL-2.0-or-later
//! The EAQC capability exchange (aMule-org's NAT_T_Protocol.md, "NAT-T UDP
//! EAQC CAPS/CAPS_ACK": Receiver behavior, Sender behavior;
//! `QuicCapabilityCache`, `QuicCapsRequestLedger`, the CAPS limiter).
//!
//! Pure: the caller passes the time and the facts. A CAPS is answered with
//! a CAPS_ACK only from a peer a rendezvous announced, not refused by the
//! IP filter, at most once per address scope every 3 s. A CAPS we send is
//! recorded for 30 s; an ACK is taken only when it matches one, and tells
//! for 29 minutes whether that peer serves QUIC.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use ed2k_peer::natt::{caps, Eaqc};
use ed2k_types::Md4Hash;

/// One CAPS_ACK per scope this often.
pub const ANSWER_EVERY: Duration = Duration::from_secs(3);
/// A CAPS we sent waits this long for its ACK.
pub const REQUEST_FOR: Duration = Duration::from_secs(30);
/// What an ACK told is kept this long.
pub const CACHE_FOR: Duration = Duration::from_secs(29 * 60);
/// A QUIC dial that failed: that peer is not dialled over QUIC this long.
pub const COOLDOWN: Duration = Duration::from_secs(30);
/// CAPS is sent up to three times, this far apart, while a dial waits.
pub const CAPS_EVERY: Duration = Duration::from_millis(500);
pub const CAPS_SENDS: usize = 3;
/// A dial waits this long for the CAPS_ACK.
pub const CAPS_WAIT: Duration = Duration::from_millis(1500);
/// The limiter, the ledger and the cache each hold at most this many.
pub const MAX_ENTRIES: usize = 256;

/// `RateLimitScope`: one IPv4 address, or one IPv6 /64.
pub fn scope(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

/// What a peer told of QUIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quic {
    Compatible,
    Incompatible,
    /// A QUIC dial to it failed lately.
    CoolingDown,
    Unknown,
}

/// A transport of a NAT-T dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Quic,
    Utp,
}

/// `TryNatTDial` with QUIC preferred (the default): the transports to
/// try, in order, each at most once; `None` when the peer's QUIC is
/// unknown and CAPS was not asked yet (ask, then call again with
/// `asked`). Only a dial with the peer's hash can use QUIC.
/// - Compatible: QUIC, then uTP.
/// - Incompatible, or cooling down after a failed QUIC dial: uTP, if
///   there is a uTP carrier; else nothing.
/// - Unknown after asking: uTP, then QUIC (each tried at most once: a
///   peer that never answers a SYN, as eMuleQt, still gets QUIC).
pub fn order(
    state: Quic,
    peer_known: bool,
    quic: bool,
    utp: bool,
    asked: bool,
) -> Option<Vec<Transport>> {
    let u = utp.then_some(Transport::Utp);
    if !quic || !peer_known {
        return Some(u.into_iter().collect());
    }
    Some(match state {
        Quic::Compatible => std::iter::once(Transport::Quic).chain(u).collect(),
        Quic::Incompatible | Quic::CoolingDown => u.into_iter().collect(),
        Quic::Unknown if !asked => return None,
        Quic::Unknown => u
            .into_iter()
            .chain(std::iter::once(Transport::Quic))
            .collect(),
    })
}

/// `TryNatTDial` with uTP preferred (`NatTPreferredTransport` 1): uTP,
/// then QUIC, each at most once; QUIC only for a dial with the peer's
/// hash, and not when the peer said it serves none or is cooling down.
/// A peer whose ACK names QUIC but not uTP gets QUIC first
/// (`NextTransport`: one known to lack the preferred transport and not
/// the other). `utp_lacking` is what its ACK said of uTP.
pub fn order_utp_first(
    state: Quic,
    utp_lacking: bool,
    peer_known: bool,
    quic: bool,
    utp: bool,
) -> Vec<Transport> {
    let q = (quic && peer_known && !matches!(state, Quic::Incompatible | Quic::CoolingDown))
        .then_some(Transport::Quic);
    let u = utp.then_some(Transport::Utp);
    if state == Quic::Compatible && utp_lacking {
        q.into_iter().chain(u).collect()
    } else {
        u.into_iter().chain(q).collect()
    }
}

/// The dial waits on a uTP SYN while CAPS asks: an answer that names
/// QUIC but not uTP (a peer that never answers a SYN, such as eMuleQt)
/// ends the uTP dial for QUIC.
pub fn abandon_utp(state: Quic, utp: Option<bool>) -> bool {
    state == Quic::Compatible && utp == Some(false)
}

#[derive(Debug, Default)]
pub struct QuicCaps {
    answered: HashMap<IpAddr, Instant>,
    /// Our CAPS by peer endpoint: the peer hash we sent it to, when.
    requests: HashMap<SocketAddr, (Md4Hash, Instant)>,
    /// What each peer's ACK said (its options), by its hash.
    cache: HashMap<Md4Hash, (u8, Instant)>,
    /// Peers whose QUIC dial failed, since when.
    cooling: HashMap<Md4Hash, Instant>,
}

fn bounded<K: Eq + std::hash::Hash + Copy, V>(m: &mut HashMap<K, V>, at: impl Fn(&V) -> Instant) {
    if m.len() >= MAX_ENTRIES {
        if let Some(k) = m.iter().min_by_key(|(_, v)| at(v)).map(|(k, _)| *k) {
            m.remove(&k);
        }
    }
}

impl QuicCaps {
    /// A CAPS from `from` (decoded for us): the CAPS_ACK to send when the
    /// sender is a peer a rendezvous announced (`announced`) and not
    /// IP-filtered (`refused`), within the per-scope limit. `options` are
    /// what we serve.
    #[allow(clippy::too_many_arguments)]
    pub fn answer(
        &mut self,
        from: SocketAddr,
        caps_frame: &Eaqc,
        ours: Md4Hash,
        options: u8,
        announced: bool,
        refused: bool,
        now: Instant,
    ) -> Option<Eaqc> {
        if !announced || refused {
            return None;
        }
        self.answered
            .retain(|_, t| now.saturating_duration_since(*t) < ANSWER_EVERY);
        let s = scope(from.ip());
        if self.answered.contains_key(&s) {
            return None;
        }
        bounded(&mut self.answered, |t| *t);
        self.answered.insert(s, now);
        Some(caps_frame.ack(ours, options))
    }

    /// A CAPS of ours to `to`, the peer `peer`: the frame to send, our
    /// options, and the request recorded (the first one to an endpoint for
    /// 30 s).
    pub fn request(
        &mut self,
        to: SocketAddr,
        peer: Md4Hash,
        ours: Md4Hash,
        options: u8,
        now: Instant,
    ) -> Eaqc {
        self.requests
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < REQUEST_FOR);
        if !self.requests.contains_key(&to) {
            bounded(&mut self.requests, |(_, t)| *t);
            self.requests.insert(to, (peer, now));
        }
        Eaqc {
            options,
            sender: ours,
            expected: peer,
            file: Md4Hash([0; 16]),
        }
    }

    /// A CAPS_ACK from `from`: taken only with a nonzero sender hash and
    /// options, matching an unexpired CAPS of ours to that endpoint and
    /// hash; the first matching ACK consumes it. Whether taken.
    pub fn take_ack(&mut self, from: SocketAddr, ack: &Eaqc, now: Instant) -> bool {
        self.requests
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < REQUEST_FOR);
        if ack.sender.0 == [0; 16] || ack.options == 0 {
            return false;
        }
        match self.requests.get(&from) {
            Some((peer, _)) if *peer == ack.sender => {}
            _ => return false,
        }
        self.requests.remove(&from);
        bounded(&mut self.cache, |(_, t)| *t);
        self.cache.insert(ack.sender, (ack.options, now));
        true
    }

    /// A QUIC dial to `peer` failed (it could not start, or ended before
    /// its stream opened): not over QUIC for 30 s.
    pub fn cool(&mut self, peer: Md4Hash, now: Instant) {
        self.cooling
            .retain(|_, t| now.saturating_duration_since(*t) < COOLDOWN);
        bounded(&mut self.cooling, |t| *t);
        self.cooling.insert(peer, now);
    }

    /// Whether `peer`'s ACK said it serves uTP; `None` with no ACK.
    pub fn utp(&self, peer: &Md4Hash, now: Instant) -> Option<bool> {
        match self.cache.get(peer) {
            Some((o, t)) if now.saturating_duration_since(*t) < CACHE_FOR => {
                Some(o & caps::UTP != 0)
            }
            _ => None,
        }
    }

    /// What we know of `peer`'s QUIC.
    pub fn quic(&self, peer: &Md4Hash, now: Instant) -> Quic {
        if self
            .cooling
            .get(peer)
            .is_some_and(|t| now.saturating_duration_since(*t) < COOLDOWN)
        {
            return Quic::CoolingDown;
        }
        match self.cache.get(peer) {
            Some((o, t)) if now.saturating_duration_since(*t) < CACHE_FOR => {
                if o & caps::QUIC != 0 {
                    Quic::Compatible
                } else {
                    Quic::Incompatible
                }
            }
            _ => Quic::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(sender: u8) -> Eaqc {
        Eaqc {
            options: caps::QUIC,
            sender: Md4Hash([sender; 16]),
            expected: Md4Hash([0; 16]),
            file: Md4Hash([7; 16]),
        }
    }

    /// Answered only to an announced, unfiltered peer, once per scope every
    /// 3 s (an IPv6 /64 is one scope); the ACK names us, expects the
    /// sender and echoes the file.
    #[test]
    fn caps_are_answered_within_limits() {
        let t = Instant::now();
        let ours = Md4Hash([1; 16]);
        let a: SocketAddr = "192.0.2.1:4672".parse().unwrap();
        let mut c = QuicCaps::default();
        assert_eq!(
            c.answer(a, &frame(2), ours, caps::UTP, false, false, t),
            None,
            "not announced"
        );
        assert_eq!(
            c.answer(a, &frame(2), ours, caps::UTP, true, true, t),
            None,
            "filtered"
        );
        let ack = c
            .answer(a, &frame(2), ours, caps::UTP, true, false, t)
            .unwrap();
        assert_eq!(
            (ack.sender, ack.expected, ack.file, ack.options),
            (ours, Md4Hash([2; 16]), Md4Hash([7; 16]), caps::UTP)
        );
        assert_eq!(
            c.answer(
                "192.0.2.1:5000".parse().unwrap(),
                &frame(2),
                ours,
                0x80,
                true,
                false,
                t
            ),
            None
        );
        assert!(c
            .answer(a, &frame(2), ours, 0x80, true, false, t + ANSWER_EVERY)
            .is_some());
        let v6a: SocketAddr = "[2001:db8:1:2::1]:4672".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8:1:2::9]:4672".parse().unwrap();
        assert!(c
            .answer(v6a, &frame(2), ours, 0x80, true, false, t)
            .is_some());
        assert_eq!(
            c.answer(v6b, &frame(2), ours, 0x80, true, false, t),
            None,
            "one /64"
        );
    }

    /// The transport order of a NAT-T dial.
    #[test]
    fn the_transport_order() {
        use Transport::{Quic as Q, Utp as U};
        assert_eq!(
            order(Quic::Compatible, true, true, true, false),
            Some(vec![Q, U])
        );
        assert_eq!(
            order(Quic::Compatible, true, true, false, false),
            Some(vec![Q])
        );
        assert_eq!(
            order(Quic::Incompatible, true, true, true, false),
            Some(vec![U])
        );
        assert_eq!(
            order(Quic::CoolingDown, true, true, false, false),
            Some(vec![])
        );
        assert_eq!(
            order(Quic::Unknown, true, true, true, false),
            None,
            "ask first"
        );
        assert_eq!(
            order(Quic::Unknown, true, true, true, true),
            Some(vec![U, Q]),
            "uTP, then QUIC"
        );
        assert_eq!(
            order(Quic::Unknown, true, true, false, true),
            Some(vec![Q]),
            "QUIC anyway"
        );
        assert_eq!(
            order(Quic::Compatible, false, true, true, false),
            Some(vec![U]),
            "no hash: uTP"
        );
        assert_eq!(
            order(Quic::Compatible, true, false, true, false),
            Some(vec![U]),
            "no QUIC carrier"
        );
        let t = Instant::now();
        let mut c = QuicCaps::default();
        let p = Md4Hash([2; 16]);
        c.cool(p, t);
        assert_eq!(c.quic(&p, t), Quic::CoolingDown);
        assert_eq!(c.quic(&p, t + COOLDOWN), Quic::Unknown);
    }

    /// An ACK is taken only for our CAPS to that endpoint and hash, once,
    /// within 30 s; it tells QUIC or not for 29 minutes.
    #[test]
    fn acks_match_our_caps() {
        let t = Instant::now();
        let ours = Md4Hash([1; 16]);
        let peer = Md4Hash([2; 16]);
        let a: SocketAddr = "192.0.2.1:4672".parse().unwrap();
        let mut c = QuicCaps::default();
        assert_eq!(c.quic(&peer, t), Quic::Unknown);
        let ack = frame(2).ack(peer, caps::QUIC | caps::UTP);
        assert!(!c.take_ack(a, &ack, t), "no CAPS sent");
        let req = c.request(a, peer, ours, caps::UTP, t);
        assert_eq!(
            (req.sender, req.expected, req.file),
            (ours, peer, Md4Hash([0; 16]))
        );
        assert!(
            !c.take_ack("192.0.2.1:4673".parse().unwrap(), &ack, t),
            "another port"
        );
        assert!(
            !c.take_ack(a, &frame(3).ack(Md4Hash([3; 16]), caps::QUIC), t),
            "another peer"
        );
        assert!(!c.take_ack(a, &Eaqc { options: 0, ..ack }, t), "no options");
        assert!(c.take_ack(a, &ack, t));
        assert!(!c.take_ack(a, &ack, t), "consumed");
        assert_eq!(c.quic(&peer, t), Quic::Compatible);
        assert_eq!(c.quic(&peer, t + CACHE_FOR), Quic::Unknown);
        c.request(a, peer, ours, 0x80, t);
        assert!(c.take_ack(a, &frame(2).ack(peer, caps::UTP), t));
        assert_eq!(c.quic(&peer, t), Quic::Incompatible);
        c.request(a, peer, ours, 0x80, t);
        assert!(!c.take_ack(a, &ack, t + REQUEST_FOR), "expired");
    }

    /// uTP first: uTP then QUIC; QUIC first for a peer whose ACK names
    /// QUIC alone; no QUIC without the hash, nor for a peer that serves
    /// none or is cooling down; the SYN is dropped for such a QUIC peer.
    #[test]
    fn utp_first_order() {
        use Transport::{Quic as Q, Utp as U};
        assert_eq!(
            order_utp_first(Quic::Unknown, false, true, true, true),
            vec![U, Q]
        );
        assert_eq!(
            order_utp_first(Quic::Compatible, false, true, true, true),
            vec![U, Q]
        );
        assert_eq!(
            order_utp_first(Quic::Compatible, true, true, true, true),
            vec![Q, U]
        );
        assert_eq!(
            order_utp_first(Quic::Incompatible, false, true, true, true),
            vec![U]
        );
        assert_eq!(
            order_utp_first(Quic::CoolingDown, false, true, true, true),
            vec![U]
        );
        assert_eq!(
            order_utp_first(Quic::Unknown, false, false, true, true),
            vec![U],
            "no hash"
        );
        assert_eq!(
            order_utp_first(Quic::Unknown, false, true, true, false),
            vec![Q],
            "no uTP carrier"
        );
        assert!(abandon_utp(Quic::Compatible, Some(false)));
        assert!(!abandon_utp(Quic::Compatible, Some(true)));
        assert!(!abandon_utp(Quic::Compatible, None));
        assert!(!abandon_utp(Quic::Incompatible, Some(false)));
        let t = Instant::now();
        let (ours, peer) = (Md4Hash([1; 16]), Md4Hash([2; 16]));
        let a: SocketAddr = "192.0.2.1:4672".parse().unwrap();
        let mut c = QuicCaps::default();
        assert_eq!(c.utp(&peer, t), None);
        c.request(a, peer, ours, caps::UTP | caps::QUIC, t);
        assert!(c.take_ack(a, &frame(2).ack(peer, caps::QUIC), t));
        assert_eq!(
            (c.quic(&peer, t), c.utp(&peer, t)),
            (Quic::Compatible, Some(false))
        );
    }
}
