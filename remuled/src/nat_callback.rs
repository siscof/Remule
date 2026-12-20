// SPDX-License-Identifier: GPL-2.0-or-later
//! Lugdunum's NAT callback, the daemon's side (aMule-org's
//! NAT_T_Protocol.md, "NAT callback (eserver 17.15+)"; `NatCallback`,
//! `CCallbackRendezvous`, `RequestedCallbackTargets`).
//!
//! Pure: the caller passes the time and does what the answers say. Two
//! LowIDs of one server that opted in (`SRVCAP_NATTRAVERSAL`) meet through
//! it: the requester sends `OP_NAT_CALLBACKREQUEST` (`0xA6`) naming the
//! target, the server forwards the requester's endpoint to the target
//! (`0xA7` over UDP or `0x37` over TCP), the target punches it, dials it
//! over uTP and asks the reverse (its own `0xA6` naming the requester), so
//! the requester gets the target's endpoint too, punches and dials it.
//! Both then keep the mapping open with an empty `OP_HOLEPUNCH` every 3 s
//! until the peer's hello, for 60 s.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ed2k_server::packets::NatCallbackForward;
use ed2k_types::Md4Hash;

/// `MakeNatCallbackRequestPacer`: every `0xA6` to our server, a burst of 9,
/// then one a second (one below the smallest server limit).
pub const PACER_BURST: u32 = 9;
/// A request that brought neither the source's hello nor its reverse is
/// taken as lost after this, and sent again.
pub const RESEND_AFTER: Duration = Duration::from_secs(5);
/// At most this many copies of a request.
pub const MAX_COPIES: u8 = 4;
/// A forward from a target this soon after our latest request to it is
/// its reverse: no reverse of the reverse.
pub const REVERSE_WINDOW: Duration = Duration::from_secs(60);
/// A rendezvous lasts this long without the peer's hello.
pub const RENDEZVOUS_FOR: Duration = Duration::from_secs(60);
/// The empty `OP_HOLEPUNCH` that keeps the mapping open.
pub const KEEP_OPEN_EVERY: Duration = Duration::from_secs(3);
/// `RecentDuplicates`: an identical forward is ignored this long.
pub const DUPLICATE_FOR: Duration = Duration::from_secs(10);
/// ... remembering at most this many.
pub const MAX_DUPLICATES: usize = 256;
/// A rendezvous that brought no hello: its requester and endpoint are not
/// dialled again for this long.
pub const FAILURE_COOLDOWN: Duration = Duration::from_secs(10 * 60);

/// `kNatCallbackReverseReserve`: our own requests leave this many slots
/// of the pacer to reverse callbacks.
const OWN_RESERVE: u32 = 1;
/// `kNatCallbackResendReserve`: copies leave one more.
const COPY_RESERVE: u32 = 2;

/// The shared pacer of `0xA6`: [`PACER_BURST`] at once, one more a second.
#[derive(Debug)]
struct Pacer {
    tokens: u32,
    last: Option<Instant>,
}

impl Default for Pacer {
    fn default() -> Self {
        Pacer {
            tokens: PACER_BURST,
            last: None,
        }
    }
}

impl Pacer {
    /// When a slot leaving `reserve` behind comes (now when there is one).
    fn next_slot(&self, reserve: u32, now: Instant) -> Instant {
        match self.last {
            Some(t) if self.tokens <= reserve => {
                t + Duration::from_secs(u64::from(reserve + 1 - self.tokens))
            }
            _ => now,
        }
    }

    /// One slot, leaving `reserve` behind.
    fn take(&mut self, reserve: u32, now: Instant) -> bool {
        match self.last {
            Some(t) => {
                let secs = now.saturating_duration_since(t).as_secs() as u32;
                if secs > 0 {
                    self.tokens = (self.tokens + secs).min(PACER_BURST);
                    self.last = Some(t + Duration::from_secs(secs.into()));
                }
            }
            None => self.last = Some(now),
        }
        if self.tokens > reserve {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Requested {
    latest: Instant,
    /// When its next copy is due (5 s after the last, or when the pacer
    /// has room again for one it held).
    next_copy: Instant,
    copies: u8,
    /// Its reverse forward or the source's hello came: no more copies.
    answered: bool,
    /// The source's hello came: a later reverse finds it connected.
    hello: bool,
}

#[derive(Debug, Clone, Copy)]
struct Rendezvous {
    requester_id: u32,
    until: Instant,
    next_keep_open: Instant,
}

/// What to do about a forwarded callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardAction {
    /// Punch and dial `udp` over uTP, keyed with `hash` when the forward
    /// carried one. `ours`: the forward answers our own request to the
    /// target `requester_id` (it is that target's reverse), so its source
    /// is what we dial; else we are the target and dial back. `reverse`:
    /// the reverse callback to ask, naming the requester, right after.
    Dial {
        udp: SocketAddr,
        hash: Option<Md4Hash>,
        crypt: Option<u8>,
        requester_id: u32,
        ours: bool,
        reverse: Option<u32>,
    },
    /// The rendezvous with this endpoint still runs: no second dial (it
    /// would make the requester's SYN ambiguous), the reverse asked again.
    Reverse(u32),
    /// Dropped: why.
    Drop(&'static str),
}

/// The NAT callback with our server.
#[derive(Debug, Default)]
pub struct NatCallback {
    pacer: Pacer,
    requested: HashMap<u32, Requested>,
    rendezvous: HashMap<SocketAddr, Rendezvous>,
    duplicates: HashMap<(u32, SocketAddr), Instant>,
    failed: HashMap<(u32, SocketAddr), Instant>,
    /// Reverses the pacer held back, oldest first.
    held_reverses: VecDeque<u32>,
    /// When our last `0xA6` to our server went (a request, a copy or a
    /// reverse).
    last_sent: Option<Instant>,
}

impl NatCallback {
    /// A new login: the pacer starts full; requests to the old session's
    /// targets are over.
    pub fn new_session(&mut self) {
        self.pacer = Pacer::default();
        self.requested.clear();
        self.held_reverses.clear();
    }

    fn expire(&mut self, now: Instant) {
        self.duplicates
            .retain(|_, t| now.saturating_duration_since(*t) < DUPLICATE_FOR);
        self.failed
            .retain(|_, t| now.saturating_duration_since(*t) < FAILURE_COOLDOWN);
        self.requested
            .retain(|_, r| now.saturating_duration_since(r.latest) < REVERSE_WINDOW);
        let over: Vec<SocketAddr> = self
            .rendezvous
            .iter()
            .filter(|(_, r)| r.until <= now)
            .map(|(ep, _)| *ep)
            .collect();
        for ep in over {
            let r = self.rendezvous.remove(&ep).unwrap();
            self.failed.insert((r.requester_id, ep), now);
        }
    }

    /// Whether to send our `0xA6` for `target` now (the pacer leaves a slot
    /// for a reverse); a held one waits for the source's next round.
    pub fn request(&mut self, target: u32, now: Instant) -> bool {
        self.expire(now);
        if !self.pacer.take(OWN_RESERVE, now) {
            return false;
        }
        self.requested.insert(
            target,
            Requested {
                latest: now,
                next_copy: now + RESEND_AFTER,
                copies: 0,
                answered: false,
                hello: false,
            },
        );
        self.last_sent = Some(now);
        true
    }

    /// Whether we sent our server an `0xA6` in the last 20 s: only then
    /// does it send a wake by UDP (its quick path), which with requester
    /// ID 0 comes from a client of another server.
    pub fn sent_recently(&self, now: Instant) -> bool {
        self.last_sent
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(20))
    }

    /// Our server can take no `0xA6` now (no UDP key for our IP, or its
    /// callback gone): requests in flight and held reverses are over.
    pub fn route_lost(&mut self) {
        self.requested.clear();
        self.held_reverses.clear();
    }

    /// `ResendNatCallbackRequest`: the targets whose request brought
    /// nothing in [`RESEND_AFTER`], to be asked again (at most
    /// [`MAX_COPIES`] times, as the pacer allows).
    pub fn copies_due(&mut self, now: Instant) -> Vec<u32> {
        self.expire(now);
        let mut due: Vec<u32> = self
            .requested
            .iter()
            .filter(|(_, r)| !r.answered && r.copies < MAX_COPIES && now >= r.next_copy)
            .map(|(t, _)| *t)
            .collect();
        due.sort_unstable();
        due.retain(|t| {
            let sent = self.pacer.take(COPY_RESERVE, now);
            let next = if sent {
                now + RESEND_AFTER
            } else {
                // Held: tried again when the pacer has a slot more.
                self.pacer
                    .next_slot(COPY_RESERVE, now)
                    .max(now + Duration::from_millis(100))
            };
            let r = self.requested.get_mut(t).unwrap();
            r.next_copy = next;
            if sent {
                r.copies += 1;
            }
            sent
        });
        if !due.is_empty() {
            self.last_sent = Some(now);
        }
        due
    }

    /// The source `target` said hello: its request is answered.
    pub fn answered(&mut self, target: u32) {
        if let Some(r) = self.requested.get_mut(&target) {
            r.answered = true;
            r.hello = true;
        }
    }

    /// `ChooseForwardedCallbackAction`: a forward from our server
    /// (`0xA7` or `0x37`). `refused` judges the endpoint (LAN, the IP
    /// filter, bans); `action` spends one of the server actions every
    /// server-ordered punch and dial shares.
    pub fn forward(
        &mut self,
        f: &NatCallbackForward,
        refused: impl Fn(SocketAddr) -> bool,
        action: impl FnOnce() -> bool,
        now: Instant,
    ) -> ForwardAction {
        self.expire(now);
        let Some(udp) = f.endpoint().map(SocketAddr::V4) else {
            return ForwardAction::Drop("no endpoint");
        };
        if refused(udp) {
            return ForwardAction::Drop("refused address");
        }
        let tuple = (f.requester_id, udp);
        if self.duplicates.contains_key(&tuple) {
            return ForwardAction::Drop("a repeat within 10 s");
        }
        if self.duplicates.len() >= MAX_DUPLICATES {
            if let Some(oldest) = self
                .duplicates
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| *k)
            {
                self.duplicates.remove(&oldest);
            }
        }
        self.duplicates.insert(tuple, now);
        // The target we asked about, sending its reverse.
        let (ours, connected) = match self.requested.get_mut(&f.requester_id) {
            Some(r) if f.requester_id != 0 => {
                r.answered = true;
                (true, r.hello)
            }
            _ => (false, false),
        };
        if connected {
            return ForwardAction::Drop("its source is connected");
        }
        let reverse = (f.requester_id != 0 && !ours).then_some(f.requester_id);
        if self.rendezvous.contains_key(&udp) {
            return match reverse {
                Some(id) => ForwardAction::Reverse(id),
                None => ForwardAction::Drop("its rendezvous still runs"),
            };
        }
        if self.failed.contains_key(&tuple) {
            return ForwardAction::Drop("failed in the last 10 minutes");
        }
        if !action() {
            return ForwardAction::Drop("over the server action budget");
        }
        self.rendezvous.insert(
            udp,
            Rendezvous {
                requester_id: f.requester_id,
                until: now + RENDEZVOUS_FOR,
                next_keep_open: now + KEEP_OPEN_EVERY,
            },
        );
        ForwardAction::Dial {
            udp,
            hash: f.user_hash,
            crypt: f.crypt,
            requester_id: f.requester_id,
            ours,
            reverse,
        }
    }

    /// Whether a reverse naming `requester` may go now (ahead of our own
    /// requests); a held one goes from [`NatCallback::reverses_due`].
    pub fn reverse(&mut self, requester: u32, now: Instant) -> bool {
        if self.pacer.take(0, now) {
            self.last_sent = Some(now);
            return true;
        }
        if !self.held_reverses.contains(&requester) {
            self.held_reverses.push_back(requester);
        }
        false
    }

    /// The held reverses the pacer lets go now.
    pub fn reverses_due(&mut self, now: Instant) -> Vec<u32> {
        let mut out = Vec::new();
        while !self.held_reverses.is_empty() && self.pacer.take(0, now) {
            out.extend(self.held_reverses.pop_front());
        }
        if !out.is_empty() {
            self.last_sent = Some(now);
        }
        out
    }

    /// The endpoints owed an empty `OP_HOLEPUNCH` now: each rendezvous
    /// every [`KEEP_OPEN_EVERY`], skipped while its punch schedule still
    /// runs (`punching`).
    pub fn keep_open_due(
        &mut self,
        punching: impl Fn(SocketAddr) -> bool,
        now: Instant,
    ) -> Vec<SocketAddr> {
        self.expire(now);
        let mut out = Vec::new();
        for (ep, r) in self.rendezvous.iter_mut() {
            if now >= r.next_keep_open {
                r.next_keep_open = now + KEEP_OPEN_EVERY;
                if !punching(*ep) {
                    out.push(*ep);
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Whether a rendezvous runs with this endpoint, or the only one at
    /// its address (the NAT may move the port).
    pub fn runs_with(&self, from: SocketAddr) -> Option<SocketAddr> {
        if self.rendezvous.contains_key(&from) {
            return Some(from);
        }
        let mut at = self.rendezvous.keys().filter(|ep| ep.ip() == from.ip());
        match (at.next(), at.next()) {
            (Some(ep), None) => Some(*ep),
            _ => None,
        }
    }

    /// The peer at `from` connected: its rendezvous is over, and a failure
    /// recorded for it forgotten.
    pub fn connected(&mut self, from: SocketAddr) {
        if let Some(ep) = self.runs_with(from) {
            if let Some(r) = self.rendezvous.remove(&ep) {
                self.failed.remove(&(r.requester_id, ep));
            }
        }
    }

    /// When something is next due: a copy, a keep-open punch or a held
    /// reverse.
    pub fn next_due(&self) -> Option<Instant> {
        let copies = self
            .requested
            .values()
            .filter(|r| !r.answered && r.copies < MAX_COPIES)
            .map(|r| r.next_copy);
        let keep = self.rendezvous.values().map(|r| r.next_keep_open);
        let held = self
            .held_reverses
            .front()
            .and(self.pacer.last.map(|t| t + Duration::from_secs(1)));
        copies.chain(keep).chain(held).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn fwd(requester_id: u32, port: u16) -> NatCallbackForward {
        NatCallbackForward {
            ip: Ipv4Addr::new(192, 0, 2, 9),
            udp_port: port,
            requester_id,
            crypt: Some(0x01),
            user_hash: Some(Md4Hash([0x33; 16])),
        }
    }

    /// The pacer: nine at once, then one a second; our own requests leave
    /// the last slot to a reverse, copies one more.
    #[test]
    fn the_pacer_keeps_room_for_reverses() {
        let t = Instant::now();
        let mut n = NatCallback::default();
        let sent = (1..=20).filter(|&id| n.request(id, t)).count();
        assert_eq!(sent, 8, "one slot left for a reverse");
        assert!(n.reverse(99, t));
        assert!(!n.reverse(98, t), "the pacer is empty");
        assert_eq!(n.reverses_due(t), Vec::<u32>::new());
        assert_eq!(n.reverses_due(t + Duration::from_secs(1)), vec![98]);
        // A second later one more slot: a reverse could take it, a request
        // may not.
        assert!(!n.request(30, t + Duration::from_secs(2)));
        n.new_session();
        assert!(n.request(31, t + Duration::from_secs(2)), "full again");
    }

    /// A request that brings nothing is sent again every 5 s, four times;
    /// an answer (the reverse forward, or the source's hello) ends it.
    #[test]
    fn a_lost_request_is_sent_again() {
        let t = Instant::now();
        let mut n = NatCallback::default();
        assert!(n.request(5, t));
        assert!(n.request(7, t));
        assert!(n.copies_due(t + Duration::from_secs(4)).is_empty());
        assert_eq!(n.copies_due(t + Duration::from_secs(5)), vec![5, 7]);
        n.answered(7);
        let mut copies = 1;
        for s in [10, 15, 20, 25, 30] {
            copies += n.copies_due(t + Duration::from_secs(s)).len();
        }
        assert_eq!(copies, 4);
        // Copies the pacer holds are due again when it has room, not at
        // once.
        let mut n2 = NatCallback::default();
        for id in 1..=8 {
            assert!(n2.request(id, t));
        }
        let t5 = t + Duration::from_secs(5);
        let sent = n2.copies_due(t5);
        assert!(sent.len() < 8);
        assert!(n2.next_due().unwrap() > t5, "no busy loop on held copies");
        assert!(
            n2.next_due().unwrap() >= t5 + Duration::from_secs(1),
            "held until the pacer has a slot beyond the reserve"
        );
        n2.route_lost();
        assert_eq!(n2.next_due(), None);
        // A reverse for a source that said hello finds it connected.
        let mut n3 = NatCallback::default();
        assert!(n3.request(9, t));
        n3.answered(9);
        assert_eq!(
            n3.forward(&fwd(9, 4672), |_| false, || true, t),
            ForwardAction::Drop("its source is connected")
        );
        assert!(n3.runs_with("192.0.2.9:4672".parse().unwrap()).is_none());
        // The target's reverse forward answers it too.
        let t2 = t + Duration::from_secs(100);
        assert!(n.request(9, t2));
        let a = n.forward(&fwd(9, 4672), |_| false, || true, t2);
        assert!(
            matches!(
                a,
                ForwardAction::Dial {
                    ours: true,
                    reverse: None,
                    requester_id: 9,
                    ..
                }
            ),
            "{a:?}"
        );
        assert!(n.copies_due(t2 + Duration::from_secs(5)).is_empty());
    }

    /// The target's side: a forward dials and asks the reverse; the same
    /// forward again within 10 s is dropped; another while the rendezvous
    /// runs dials nothing and asks the reverse again; one that brought no
    /// hello in 60 s cools down for 10 minutes; a hello forgets that.
    #[test]
    fn forwards_dial_once_per_rendezvous() {
        let t = Instant::now();
        let mut n = NatCallback::default();
        let a = n.forward(&fwd(41, 4672), |_| false, || true, t);
        let ep: SocketAddr = "192.0.2.9:4672".parse().unwrap();
        assert_eq!(
            a,
            ForwardAction::Dial {
                udp: ep,
                hash: Some(Md4Hash([0x33; 16])),
                crypt: Some(0x01),
                requester_id: 41,
                ours: false,
                reverse: Some(41),
            }
        );
        assert!(matches!(
            n.forward(&fwd(41, 4672), |_| false, || true, t),
            ForwardAction::Drop(_)
        ));
        let t1 = t + Duration::from_secs(11);
        assert_eq!(
            n.forward(&fwd(41, 4672), |_| false, || true, t1),
            ForwardAction::Reverse(41)
        );
        // Keep-open punches every 3 s, not while the schedule runs.
        assert!(n
            .keep_open_due(|_| false, t + Duration::from_secs(2))
            .is_empty());
        assert_eq!(
            n.keep_open_due(|_| false, t + Duration::from_secs(3)),
            vec![ep]
        );
        assert!(n
            .keep_open_due(|_| true, t + Duration::from_secs(6))
            .is_empty());
        // No hello: over after 60 s, and not dialled again for 10 minutes.
        let t2 = t + Duration::from_secs(61);
        assert!(n.keep_open_due(|_| false, t2).is_empty());
        assert_eq!(
            n.forward(&fwd(41, 4672), |_| false, || true, t2),
            ForwardAction::Drop("failed in the last 10 minutes")
        );
        // A changed endpoint is another tuple.
        let t3 = t2 + Duration::from_secs(11);
        assert!(matches!(
            n.forward(&fwd(41, 4673), |_| false, || true, t3),
            ForwardAction::Dial { .. }
        ));
        n.connected("192.0.2.9:5000".parse().unwrap());
        assert!(n.runs_with(ep).is_none());
        // Refused, port 0, or over the action budget: nothing.
        assert!(matches!(
            n.forward(&fwd(42, 4672), |_| true, || true, t3),
            ForwardAction::Drop(_)
        ));
        assert!(matches!(
            n.forward(&fwd(42, 0), |_| false, || true, t3),
            ForwardAction::Drop(_)
        ));
        assert!(matches!(
            n.forward(&fwd(43, 4680), |_| false, || false, t3),
            ForwardAction::Drop(_)
        ));
        // A requester ID 0 dials but asks no reverse.
        let a = n.forward(&fwd(0, 4690), |_| false, || true, t3);
        assert!(
            matches!(
                a,
                ForwardAction::Dial {
                    reverse: None,
                    ours: false,
                    ..
                }
            ),
            "{a:?}"
        );
    }
}
