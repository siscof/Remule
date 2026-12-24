// SPDX-License-Identifier: GPL-2.0-or-later
//! The ed2k-server LowID hole punch, the daemon's side (aMule-org's
//! NAT_T_Protocol.md, "ed2k-server LowID hole punch";
//! `NatServerHolePunch`, `CServerConnect::TrySendLowIdHolePunchKeepalive`,
//! `HandleLowIdHolePunchInfo`, `CClientUDPSocket::HandleHolePunch`).
//!
//! Pure: the caller passes the time and does what the answers say. The
//! server keeps our UDP endpoint from our `OP_NATT_KEEPALIVE`; a LowID
//! source of ours is asked for with `OP_LOWID_HOLEPUNCH_REQUEST`; the
//! server's `OP_LOWID_HOLEPUNCH_INFO` gives each side the other's
//! endpoint. The side whose request it answers dials over uTP; the other
//! punches and, when the peer has not connected 5 s after its punch came,
//! dials back. Both sides punch on the schedule of
//! [`remule_core::natt_punch`].

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use ed2k_server::packets::{HolePunchInfo, NatCallbackForward};
use ed2k_types::Md4Hash;
use remule_core::natt_punch::PunchSet;

use crate::nat_callback::{ForwardAction, NatCallback, RENDEZVOUS_FOR};

/// `kMaxPendingRequests`: requests in flight per server, one per target.
pub const MAX_PENDING: usize = 8;
/// A request without an answer is given up after this.
pub const PENDING_FOR: Duration = Duration::from_secs(30);
/// `kMaxRequestsPerWindow`: requests a minute, every file together.
pub const REQUESTS_PER_MINUTE: usize = 60;
/// `ActionRateLimiter`: the server actions a minute an unasked `0x61` may
/// make us take.
pub const ACTIONS_PER_MINUTE: usize = 20;
/// Repeated `0x61` for one hash are ignored this long.
pub const DUPLICATE_FOR: Duration = Duration::from_secs(10);
/// `NatPunch::kExpectedEndpointTtlMs`: what a `0x61` vouched for an
/// endpoint lasts.
pub const EXPECTED_FOR: Duration = Duration::from_secs(30);
/// The punched peer that has not connected by then is dialled back.
pub const DIAL_BACK_AFTER: Duration = Duration::from_secs(5);
/// The keepalive, roughly every 60 s.
pub const KEEPALIVE_EVERY: Duration = Duration::from_secs(60);
/// `kNatStepAnswerWindowMs`: a punch request that brought no `0x61` by
/// then has failed, and the source's next round may take the NAT callback.
pub const ANSWER_WINDOW: Duration = Duration::from_secs(60);
/// A woken target waits this long for the `0x61` naming the requester, then
/// dials it the NAT callback way.
pub const WAKE_WAIT: Duration = Duration::from_secs(5);
/// `NatServerHolePunch::PendingWakeSet`: at most this many wakes wait.
pub const MAX_WAKES: usize = 16;
/// The `0x9F` burst a wake sends, after the wake.
pub const WAKE_BURST: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_millis(500),
    Duration::from_millis(1000),
];

/// A rendezvous repeated to one endpoint this soon joins the one in flight.
pub const RENDEZVOUS_JOIN: Duration = Duration::from_secs(20);
/// One rendezvous per requester address this often.
pub const RENDEZVOUS_PER_ADDRESS: Duration = Duration::from_secs(5);
/// Rendezvous a minute, every requester together (apart from the server
/// paths' actions).
pub const RENDEZVOUS_PER_MINUTE: usize = 20;

/// `ServedNatTTransports`: the NAT-T transports we serve, which our hello,
/// our `0x51`, our Kad records, our CAPS and the served side's checks all
/// declare alike: uTP and QUIC, each while its carrier runs.
pub fn served_natt_transports(utp: bool, quic: bool) -> u8 {
    (if utp {
        ed2k_peer::natt::transport::UTP
    } else {
        0
    }) | (if quic {
        ed2k_peer::natt::transport::QUIC
    } else {
        0
    })
}

/// What a CAPS or CAPS_ACK frame comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsOutcome {
    /// Send this CAPS_ACK back, obfuscated with the CAPS sender's hash.
    Reply(ed2k_peer::natt::Eaqc),
    /// A CAPS_ACK matched a CAPS of ours: the cache knows the peer now.
    Taken,
    Drop,
}

/// A CAPS (`ty` 0x02) or CAPS_ACK (0x03) frame's body from `from`: a CAPS
/// from a peer a rendezvous announced (`announced`) and the IP filter
/// allows gets our ACK naming `options`, within the per-scope limit, none
/// when we serve nothing; an ACK is matched to our CAPS.
#[allow(clippy::too_many_arguments)]
pub fn caps_frame(
    caps: &mut remule_core::quic_caps::QuicCaps,
    ty: u8,
    body: &[u8],
    from: SocketAddr,
    ours: Md4Hash,
    options: u8,
    announced: bool,
    refused: bool,
    now: Instant,
) -> CapsOutcome {
    use ed2k_peer::natt::{frame, Eaqc};
    let Some(f) = Eaqc::decode(body, ours) else {
        return CapsOutcome::Drop;
    };
    match ty {
        frame::CAPS_ACK if caps.take_ack(from, &f, now) => CapsOutcome::Taken,
        frame::CAPS if options != 0 => caps
            .answer(from, &f, ours, options, announced, refused, now)
            .map_or(CapsOutcome::Drop, CapsOutcome::Reply),
        _ => CapsOutcome::Drop,
    }
}

/// What a served node does with a request (a forwarded rendezvous, or a
/// direct request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServedAction {
    /// Expect the requester and punch it; it dials.
    Punch(SocketAddr),
    /// Tell it, with a failure frame of this reason.
    Fail(u8),
    /// Nothing, not even a frame.
    Drop(&'static str),
}

/// After each `0xA6` we send, a uTP stream is taken from anyone this long:
/// its target dials before we learn who it is.
pub const OPEN_AFTER_CALLBACK_REQUEST: Duration = Duration::from_secs(30);
/// Nodes keep a Kad source record this long (`KADEMLIAREPUBLISHTIMES`): a
/// type 6 record of ours invites direct NAT-T dials so long after it went.
pub const DIRECT_INVITE_FOR: Duration = Duration::from_secs(5 * 3600);

/// The IPv6 handoff (`0x11`) repeats this often...
pub const HANDOFF_EVERY: Duration = Duration::from_secs(2);
/// ...for at most this long (the punch window).
pub const HANDOFF_FOR: Duration = Duration::from_secs(30);
/// At most this many endpoints are owed handoffs; the oldest goes.
pub const MAX_HANDOFFS: usize = 8;

/// `IPv6HandoffRefusalOf`: why a served node does not hand a requester our
/// IPv6 endpoint, when it does not: no port, not a global unscoped IPv6,
/// the peer refused (IP filter, bans), no IPv6 of our own, QUIC not shared
/// (the frame arms QUIC alone: uTP runs on IPv4), or nothing to key it
/// with while we require obfuscation.
pub fn handoff_refusal(
    at: std::net::SocketAddrV6,
    refused: bool,
    own_v6: bool,
    shared: u8,
    required: bool,
    keyed: bool,
) -> Option<&'static str> {
    match () {
        _ if at.port() == 0 => Some("the UDP port is 0"),
        _ if !remule_core::download_queue::is_global_ipv6(*at.ip()) => Some("not a global IPv6"),
        _ if refused => Some("the peer is filtered or banned"),
        _ if !own_v6 => Some("no IPv6 of our own to name"),
        // Either transport will do over IPv6 (aMule-org #2963).
        _ if shared & (ed2k_peer::natt::transport::QUIC | ed2k_peer::natt::transport::UTP) == 0 => {
            Some("no transport is shared")
        }
        _ if required && !keyed => Some("nothing to key it with, which we require"),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
struct Handoff {
    key: Option<Md4Hash>,
    next: Instant,
    until: Instant,
    /// The requester's first punch brought one at once.
    punch_answered: bool,
}

/// The IPv6 handoffs owed: the first with the punch, then one every 2 s
/// until the requester's stream comes, its punch arrives, or the punch
/// window ends; a new one for the endpoint or another in its /64 replaces
/// it.
#[derive(Debug, Default)]
pub struct Handoffs(HashMap<std::net::SocketAddrV6, Handoff>);

fn slash64(a: &std::net::Ipv6Addr) -> [u16; 4] {
    let s = a.segments();
    [s[0], s[1], s[2], s[3]]
}

impl Handoffs {
    pub fn start(&mut self, at: std::net::SocketAddrV6, key: Option<Md4Hash>, now: Instant) {
        self.0.retain(|e, _| slash64(e.ip()) != slash64(at.ip()));
        if self.0.len() >= MAX_HANDOFFS {
            if let Some(oldest) = self.0.iter().min_by_key(|(_, h)| h.until).map(|(e, _)| *e) {
                self.0.remove(&oldest);
            }
        }
        self.0.insert(
            at,
            Handoff {
                key,
                next: now,
                until: now + HANDOFF_FOR,
                punch_answered: false,
            },
        );
    }

    /// The requester's punch (aMule-org #2989): its first brings a handoff
    /// at once, its firewall open now; a later one ends them.
    pub fn punched(&mut self, from: SocketAddr, now: Instant) {
        let SocketAddr::V6(a) = from else {
            return;
        };
        let at = std::net::SocketAddrV6::new(*a.ip(), a.port(), 0, 0);
        match self.0.get_mut(&at) {
            Some(h) if !h.punch_answered => {
                h.punch_answered = true;
                h.next = now;
            }
            Some(_) => {
                self.0.remove(&at);
            }
            None => {}
        }
    }

    /// Its stream came: no more.
    pub fn stop(&mut self, from: SocketAddr) {
        if let SocketAddr::V6(a) = from {
            self.0
                .remove(&std::net::SocketAddrV6::new(*a.ip(), a.port(), 0, 0));
        }
    }

    /// The handoffs to send now, each with its key.
    pub fn due(&mut self, now: Instant) -> Vec<(std::net::SocketAddrV6, Option<Md4Hash>)> {
        self.0.retain(|_, h| h.until > now);
        let mut out: Vec<_> = self
            .0
            .iter_mut()
            .filter(|(_, h)| h.next <= now)
            .map(|(e, h)| {
                h.next = now + HANDOFF_EVERY;
                (*e, h.key)
            })
            .collect();
        out.sort_by_key(|(e, _)| *e);
        out
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.0.values().map(|h| h.next.min(h.until)).min()
    }
}

/// A failed punch is remembered this long for the fallback.
pub const FAILED_FOR: Duration = Duration::from_secs(10 * 60);

/// `NatSourceEcho::CKeyIps`: a key IP is kept this long without use.
pub const KEY_IP_FOR: Duration = Duration::from_secs(60 * 60);
/// An echo goes to a punched endpoint at most this often.
pub const ECHO_EVERY: Duration = Duration::from_secs(30);

/// The key IP per peer (NAT_T_Protocol.md, Split TCP and UDP exit): the
/// address that peer sees our UDP at, kept only when it differs from our
/// login address, which the ed2k client UDP key is made with. At most 256,
/// each until an hour without use, all until our login address changes.
#[derive(Debug, Default)]
pub struct KeyIps {
    login: Option<Ipv4Addr>,
    by_peer: HashMap<Ipv4Addr, (Ipv4Addr, Instant)>,
}

impl KeyIps {
    /// Our login address: a new one forgets every key IP.
    pub fn set_login_ip(&mut self, ip: Option<Ipv4Addr>) {
        if ip != self.login {
            self.login = ip;
            self.by_peer.clear();
        }
    }

    /// `peer` sees our UDP at `ours`; kept when it is not our login address.
    pub fn learn(&mut self, peer: Ipv4Addr, ours: Ipv4Addr, now: Instant) {
        if self.login.is_none() || Some(ours) == self.login {
            self.by_peer.remove(&peer);
            return;
        }
        self.by_peer
            .retain(|_, (_, t)| now.duration_since(*t) < KEY_IP_FOR);
        if self.by_peer.len() >= 256 && !self.by_peer.contains_key(&peer) {
            return;
        }
        self.by_peer.insert(peer, (ours, now));
    }

    /// The server has no fresh view of us for this peer: none kept.
    pub fn forget(&mut self, peer: Ipv4Addr) {
        self.by_peer.remove(&peer);
    }

    /// The address to key datagrams to `peer` with: its key IP, else our
    /// login address (`ClientCryptKeyIP`).
    pub fn for_peer(&mut self, peer: Ipv4Addr, now: Instant) -> Option<Ipv4Addr> {
        match self.by_peer.get_mut(&peer) {
            Some((ip, t)) if now.duration_since(*t) < KEY_IP_FOR => {
                *t = now;
                Some(*ip)
            }
            _ => self.login,
        }
    }
}

/// `OP_NATT_SOURCE_ECHO`: `<IPv4 4 (as 0x61 writes it)><port 2 LE>`, the
/// source we saw a punched peer's undecodable datagram come from.
pub fn source_echo(from: SocketAddrV4) -> Vec<u8> {
    let mut d = vec![
        0xC5,
        ed2k_types::ed2k::client_udp::Opcode::NattSourceEcho as u8,
    ];
    d.extend_from_slice(&from.ip().octets());
    d.extend_from_slice(&from.port().to_le_bytes());
    d
}

/// The address an echo names, from its payload after the opcode.
pub fn parse_source_echo(payload: &[u8]) -> Option<SocketAddrV4> {
    let d = payload.get(..6)?;
    Some(SocketAddrV4::new(
        Ipv4Addr::new(d[0], d[1], d[2], d[3]),
        u16::from_le_bytes([d[4], d[5]]),
    ))
}

/// Our key frame goes to an endpoint at most this often.
pub const KEY_FRAME_EVERY: Duration = Duration::from_secs(10);

/// When our key frame last went to each endpoint (at most 256).
#[derive(Debug, Default)]
pub struct KeyFrames(HashMap<SocketAddr, Instant>);

impl KeyFrames {
    /// Whether ours may go to `to` now (once per endpoint every
    /// [`KEY_FRAME_EVERY`]); taken if so.
    pub fn due(&mut self, to: SocketAddr, now: Instant) -> bool {
        self.0
            .retain(|_, t| now.duration_since(*t) < KEY_FRAME_EVERY);
        if self.0.contains_key(&to) || self.0.len() >= 256 {
            return false;
        }
        self.0.insert(to, now);
        true
    }
}

/// A sliding one-minute budget.
#[derive(Debug, Default)]
struct PerMinute(VecDeque<Instant>);

impl PerMinute {
    fn take(&mut self, cap: usize, now: Instant) -> bool {
        while self
            .0
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.0.pop_front();
        }
        if self.0.len() >= cap {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

/// What a `0x61` vouched for an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vouched {
    /// The peer's hash, when the rendezvous gave one (a NAT callback
    /// forward may not).
    pub hash: Option<Md4Hash>,
    /// The peer's crypt options, when the frame told them.
    pub crypt: Option<u8>,
    /// We dial it (our request's answer); else we wait.
    pub requester: bool,
    /// A Kad path's (the buddy rendezvous, the direct path): a server login
    /// does not end it.
    pub kad: bool,
    /// Waiting, we dial back when it has not connected 5 s after its
    /// punch (the server punch's target); never where only the requester
    /// dials (the Kad buddy and direct paths' served side).
    pub dial_back: bool,
    /// The LowID source we dial there, when we dial a source.
    pub low_id: Option<u32>,
    /// Dialled again at the port its punch came from.
    redialled: bool,
    until: Instant,
}

impl Vouched {
    /// The hash to obfuscate punches to the peer with: when there is one
    /// and the peer supports obfuscation (or did not say).
    pub fn key(&self) -> Option<Md4Hash> {
        self.hash
            .filter(|_| self.crypt.is_none_or(|c| c & 0x01 != 0))
    }
}

/// What our server runs, for a forwarded callback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerPaths {
    /// The LowID hole punch (`0x20000`).
    pub punch: bool,
    /// The wake keepalive is active (`IsWakeKeepaliveActive`).
    pub wake: bool,
    /// `0x100000` in its TCP or UDP flags: a requester ID 0 is a client
    /// logged in elsewhere (the cross-server callback).
    pub foreign: bool,
}

/// What a server's callback datagram is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardKind {
    /// A wake: burst, punch, and wait for the `0x61`.
    Wake,
    /// A NAT callback: punched and dialled.
    NatCallback,
    /// A wake from a client of another server (requester ID 0): punch,
    /// burst, and wait to be dialled; never dial.
    CrossTarget,
    /// Another server's answer to a cross-server request of ours.
    CrossAnswer,
    Drop(&'static str),
}

/// Every server callback datagram's route, from: whether `ours` (our
/// server's, by the key that opened it) or another listed server's; `tcp`
/// (`0x37`) or UDP (`0xA7`); its body's length and requester ID; what our
/// server runs; and whether we sent it an `0xA6` in the last 20 s.
///
/// Another server's is only ever an answer to our request (27 bytes),
/// never a forward to dial back. On a `0x100000` server a requester ID 0
/// comes from a client of another server: a target's wake, by TCP, or by
/// UDP while we asked our server lately (its quick path). A TCP `0x37`
/// with a requester ID on a server that runs the hole punch and the wake
/// keepalive is a wake; everything else is a NAT callback, a requester ID
/// 0 on another server too.
pub fn classify_forward(
    ours: bool,
    tcp: bool,
    len: usize,
    requester_id: u32,
    s: ServerPaths,
    sent_recently: bool,
) -> ForwardKind {
    if !ours {
        return if !tcp && len == 27 {
            ForwardKind::CrossAnswer
        } else {
            ForwardKind::Drop("another server's, not an answer")
        };
    }
    if requester_id == 0 && s.foreign {
        return if tcp || sent_recently {
            ForwardKind::CrossTarget
        } else {
            ForwardKind::Drop("a UDP wake we did not ask for")
        };
    }
    if tcp && requester_id != 0 && s.punch && s.wake {
        return ForwardKind::Wake;
    }
    ForwardKind::NatCallback
}

/// How an `OP_NATT_KEEPALIVE` goes (`ShouldObfuscateKeepalive`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepaliveRoute {
    /// Server-way obfuscated, to the server's UDP obfuscation port.
    Obfuscated,
    /// Plain, to its UDP port.
    Plain,
    /// Not at all.
    None,
}

/// `ShouldObfuscateKeepalive` (aMule-org #2724): obfuscated where the
/// server reads it so (a wake keepalive server, or a proof), with its UDP
/// key for our IP, except a proof without required obfuscation, which
/// stays plain; else plain, but never under required obfuscation: a plain
/// `0x9F` carries our user hash. One owed for want of the key goes with
/// the next, once the key came.
pub fn keepalive_route(wake: bool, proof: bool, key: bool, required: bool) -> KeepaliveRoute {
    let proof_stays_plain = proof && !required;
    match (!proof_stays_plain && (wake || proof) && key, required) {
        (true, _) => KeepaliveRoute::Obfuscated,
        (false, true) => KeepaliveRoute::None,
        (false, false) => KeepaliveRoute::Plain,
    }
}

/// What a wake does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeAction {
    /// The first: the `0x9F` burst, and the requester punched (keyed with
    /// the forwarded hash when there is one).
    Punch(SocketAddr),
    /// Another for a requester whose wake still waits: the burst again,
    /// since the `0x9F` releases the `0x61`, but no punch.
    Burst,
    Drop(&'static str),
}

/// What to do about a `0x61`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InfoAction {
    /// Ours: dial `low_id`'s source at `udp`, punching it meanwhile.
    /// `udp6`: its IPv6 endpoint beside, expected and burst-punched, not
    /// dialled (an IPv6-only pair's `udp` is IPv6, dialled over QUIC).
    Dial {
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
        udp6: Option<SocketAddr>,
    },
    /// Theirs: punch `udp` (and `udp6`) and wait for its dial.
    Punch {
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
        udp6: Option<SocketAddr>,
    },
    /// Dropped: a repeat, no usable endpoint, or over the action budget.
    Drop(&'static str),
}

/// The dial a NAT callback forward makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardDial {
    /// The target's reverse to our request: its LowID source is dialled
    /// (`Command::HolePunchInfo`).
    Source {
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
    },
    /// A requester's forward: the upload side dials back
    /// (`Command::HolePunchDialBack`).
    Back {
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: u8,
    },
}

/// What to do about a NAT callback forward, all of it
/// ([`HolePunch::plan_forward`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardPlan {
    /// The IP to take a uTP stream from, and the hash to key the stream's
    /// datagrams to that endpoint with.
    pub expect: Option<(SocketAddr, Option<Md4Hash>)>,
    pub dial: Option<ForwardDial>,
    /// The reverse callback to ask, naming this requester.
    pub reverse: Option<u32>,
    /// Why nothing is dialled, when nothing is.
    pub dropped: Option<&'static str>,
}

/// A dial-back owed to a punched peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialBack {
    pub udp: SocketAddr,
    pub hash: Md4Hash,
    pub crypt: Option<u8>,
}

/// A source dialled again: its punch came from another port than the
/// server named (its NAT moved it), which our dial to the named one never
/// reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Redial {
    pub low_id: u32,
    pub udp: SocketAddr,
    pub hash: Md4Hash,
    pub crypt: Option<u8>,
}

/// The hole punch with one server.
#[derive(Debug, Default)]
pub struct HolePunch {
    pending: HashMap<u32, Instant>,
    /// Our requests still within their answer window.
    answering: HashMap<u32, Instant>,
    /// Targets whose punch failed (a `0x62`, or no `0x61` within the
    /// window): their next round takes the NAT callback where it runs.
    punch_failed: HashMap<u32, Instant>,
    requests: PerMinute,
    actions: PerMinute,
    recent: HashMap<Md4Hash, Instant>,
    expected: HashMap<SocketAddr, Vouched>,
    /// The punches to send.
    pub punches: PunchSet,
    dial_backs: HashMap<SocketAddr, (Instant, DialBack)>,
    /// Sources to dial again where their punch came from.
    redials: Vec<Redial>,
    /// The rendezvous served lately: by endpoint, and by address.
    served_endpoints: HashMap<SocketAddr, Instant>,
    served_addresses: HashMap<std::net::IpAddr, Instant>,
    served_minute: PerMinute,
    direct_minute: PerMinute,
    /// The IPv6 proof `0x9F` owed, and when the last IPv4 one went.
    v6_keepalive_pending: bool,
    last_v4_keepalive: Option<Instant>,
    /// Wakes waiting for their `0x61`, by requester ID: until when, and the
    /// forward to dial if none comes.
    wakes: HashMap<u32, (Instant, NatCallbackForward)>,
    /// When the wakes' `0x9F` are due.
    bursts: Vec<Instant>,
    /// When an echo last went to each punched endpoint (the moved ports of
    /// an address counted as one).
    echoes: HashMap<(SocketAddr, bool), Instant>,
    /// The peers whose stream came: no dial-back for them.
    connected: HashMap<SocketAddr, Instant>,
    /// `IPv6FallbackDialSchedule` (aMule-org #2946): the IPv6 endpoint of
    /// a `0x61` we dial, dialled [`V6_FALLBACK_AFTER`] after its IPv4 one
    /// unless a stream came from that IPv4 by then.
    v6_fallbacks: Vec<V6Fallback>,
    counter: u32,
    next_keepalive: Option<Instant>,
    /// Lugdunum's NAT callback, sharing the punches and the action budget.
    pub callback: NatCallback,
    /// The Kad buddy rendezvous we ask for; a server login does not end it.
    pub kad: crate::kad_rendezvous::KadRendezvous,
    /// Our cross-server callback requests, to servers other than ours.
    pub cross: crate::cross_server::CrossServer,
    /// The same requests over IPv6, when the IPv4 one brings no stream
    /// (aMule-org #3049).
    pub cross_v6: crate::cross_server_v6::CrossServerV6,
    /// The IPv6 handoffs we owe Kad rendezvous requesters.
    pub handoffs: Handoffs,
    /// The session's attempts and successes (aMule-org #2228, #2765).
    pub stats: crate::natt_stats::NattStats,
    /// We can do IPv6 NAT-T (a pinned IPv6 source, QUIC): a `0x61`'s IPv6
    /// endpoint is taken.
    pub v6: bool,
    /// "Require obfuscation" is on, and whether we have a key IP toward
    /// IPv4 peers (our public IP): an IPv4 punch schedule starts only when
    /// its punches can go keyed (`IPv4PunchRefusalOf`, aMule-org #2943).
    pub require: bool,
    pub v4_key_ip: bool,
}

/// `NatServerHolePunch::kForeignWakePeerId`: the peer ID of a `0x61` that
/// wakes us for a cross-server NAT callback over IPv6, which no client has
/// (aMule-org #3049).
pub const FOREIGN_WAKE_PEER_ID: u32 = 0xFFFF_FFFF;

/// What a `0x61` says of the address the server saw our UDP at, which keys
/// datagrams to its peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnView {
    Learn(std::net::Ipv4Addr),
    /// An IPv6-only frame with zeros for our endpoint: it says nothing
    /// about our IPv4, so the one we know stays (aMule-org #3049).
    Keep,
    /// No fresh view of it.
    Forget,
}

/// [`OwnView`] of a `0x61`.
pub fn own_view(i: &HolePunchInfo) -> OwnView {
    match i.own_udp {
        Some(own) if !own.ip().is_unspecified() => OwnView::Learn(*own.ip()),
        _ if i.peer_udp().is_none() && i.peer_udp6.is_some() => OwnView::Keep,
        _ => OwnView::Forget,
    }
}

/// The IPv6 dial of a dual-stack `0x61` waits this long on the IPv4 one.
pub const V6_FALLBACK_AFTER: Duration = Duration::from_secs(2);
/// At most this many wait at once.
pub const MAX_V6_FALLBACKS: usize = 32;

/// An IPv6 dial that waits on an IPv4 one ([`HolePunch::v6_fallbacks_due`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V6Fallback {
    pub low_id: u32,
    pub udp4: SocketAddr,
    pub udp6: SocketAddr,
    pub hash: Md4Hash,
    pub crypt: Option<u8>,
    pub due: Instant,
}

impl HolePunch {
    /// The IPv6 dials due: their IPv4 dial brought no stream in
    /// [`V6_FALLBACK_AFTER`].
    pub fn v6_fallbacks_due(&mut self, now: Instant) -> Vec<V6Fallback> {
        let (due, wait) = std::mem::take(&mut self.v6_fallbacks)
            .into_iter()
            .partition(|f| now >= f.due);
        self.v6_fallbacks = wait;
        due
    }

    /// When the next one is due.
    pub fn next_v6_fallback(&self) -> Option<Instant> {
        self.v6_fallbacks.iter().map(|f| f.due).min()
    }

    /// A new server session: requests, schedules and the keepalive's
    /// counter start again.
    pub fn new_session(&mut self) {
        let mut callback = std::mem::take(&mut self.callback);
        callback.new_session();
        // The Kad paths' rendezvous, punches and limits go on.
        let mut expected = std::mem::take(&mut self.expected);
        expected.retain(|_, v| v.kad);
        let mut punches = std::mem::take(&mut self.punches);
        punches.retain(|ep| expected.contains_key(&ep));
        *self = HolePunch {
            requests: std::mem::take(&mut self.requests),
            actions: std::mem::take(&mut self.actions),
            callback,
            expected,
            punches,
            served_endpoints: std::mem::take(&mut self.served_endpoints),
            served_addresses: std::mem::take(&mut self.served_addresses),
            served_minute: std::mem::take(&mut self.served_minute),
            direct_minute: std::mem::take(&mut self.direct_minute),
            kad: std::mem::take(&mut self.kad),
            cross: std::mem::take(&mut self.cross),
            cross_v6: std::mem::take(&mut self.cross_v6),
            handoffs: std::mem::take(&mut self.handoffs),
            v6: self.v6,
            ..HolePunch::default()
        };
    }

    /// A forwarded NAT callback ([`NatCallback::forward`]), under the
    /// server action budget the hole punch spends too. A dial punches the
    /// endpoint, keyed with the forwarded hash when there is one, and its
    /// punch is taken as the peer's (no dial-back: both sides dial).
    pub fn forward_callback(
        &mut self,
        f: &NatCallbackForward,
        refused: impl Fn(SocketAddr) -> bool,
        now: Instant,
    ) -> ForwardAction {
        self.expire(now);
        let actions = &mut self.actions;
        let a = self
            .callback
            .forward(f, refused, || actions.take(ACTIONS_PER_MINUTE, now), now);
        if let ForwardAction::Dial {
            udp,
            hash,
            crypt,
            requester_id,
            ours,
            ..
        } = a
        {
            self.expected.insert(
                udp,
                Vouched {
                    hash,
                    crypt,
                    requester: true,
                    dial_back: false,
                    kad: false,
                    low_id: ours.then_some(requester_id),
                    redialled: false,
                    // As long as its rendezvous: keep-open punches stay keyed.
                    until: now + RENDEZVOUS_FOR,
                },
            );
            self.start_v4_punches(udp, now);
        }
        a
    }

    fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|_, t| now.duration_since(*t) < PENDING_FOR);
        let lapsed: Vec<u32> = self
            .answering
            .iter()
            .filter(|(_, t)| now.duration_since(**t) >= ANSWER_WINDOW)
            .map(|(id, _)| *id)
            .collect();
        for id in lapsed {
            self.answering.remove(&id);
            self.punch_failed.insert(id, now);
        }
        self.punch_failed
            .retain(|_, t| now.duration_since(*t) < FAILED_FOR);
        self.recent
            .retain(|_, t| now.duration_since(*t) < DUPLICATE_FOR);
        self.expected.retain(|_, v| v.until > now);
        self.connected
            .retain(|_, t| now.duration_since(*t) < EXPECTED_FOR);
    }

    /// `TrySendLowIdHolePunchRequest`: whether to ask the server for a
    /// punch to `low_id` now (at most [`MAX_PENDING`] in flight, one per
    /// target, and [`REQUESTS_PER_MINUTE`]); a held one waits for the
    /// source's next round.
    pub fn request(&mut self, low_id: u32, now: Instant) -> bool {
        self.expire(now);
        if self.pending.contains_key(&low_id) || self.pending.len() >= MAX_PENDING {
            return false;
        }
        if !self.requests.take(REQUESTS_PER_MINUTE, now) {
            return false;
        }
        self.pending.insert(low_id, now);
        self.answering.insert(low_id, now);
        true
    }

    /// `OP_LOWID_HOLEPUNCH_FAIL`: the request for `target` is over, and
    /// failed.
    pub fn failed(&mut self, target: u32, now: Instant) -> bool {
        if self.answering.remove(&target).is_some() {
            self.punch_failed.insert(target, now);
        }
        self.pending.remove(&target).is_some()
    }

    /// The contact order on a server that runs both paths: the hole punch
    /// first; after it failed for `low_id` (a `0x62`, or its 60 s answer
    /// window passed), the next round takes the NAT callback, and the one
    /// after tries the punch again.
    pub fn falls_back(&mut self, low_id: u32, now: Instant) -> bool {
        self.expire(now);
        self.punch_failed.remove(&low_id).is_some()
    }

    /// `HandleLowIdHolePunchInfo`. `refused` judges the peer's address (LAN,
    /// the IP filter, bans). Our own request's answer makes us the
    /// requester, which dials; any other the target, which punches and
    /// waits, under the server action budget. Both punch.
    pub fn info(
        &mut self,
        i: &HolePunchInfo,
        refused: impl Fn(SocketAddr) -> bool,
        now: Instant,
    ) -> InfoAction {
        self.expire(now);
        // Any `0x61` naming a woken requester answers its wake, even one
        // the limits keep us from acting on.
        if let Some(id) = i.peer_id {
            self.wakes.remove(&id);
        }
        // The peer's IPv6 endpoint (54 bytes), when we can do IPv6 NAT-T and
        // it is allowed; its IPv4 one, else that alone (an IPv6-only pair).
        let v6 = i
            .peer_udp6
            .map(SocketAddr::V6)
            .filter(|a| self.v6 && !refused(*a));
        let v4 = i.peer_udp().map(SocketAddr::V4);
        // A refused IPv4 drops the frame as before: the IPv6 endpoint is
        // dialled only for a pair with no IPv4 at all.
        let (udp, udp6) = match (v4, v6) {
            (Some(a), _) if refused(a) => return InfoAction::Drop("refused address"),
            (Some(a), v6) => (a, v6),
            (None, Some(a)) => (a, None),
            (None, None) => return InfoAction::Drop("no usable UDP endpoint"),
        };
        if self.recent.contains_key(&i.user_hash) {
            return InfoAction::Drop("a repeat within 10 s");
        }
        let ours = i.peer_id.filter(|id| self.pending.contains_key(id));
        if ours.is_none() && !self.actions.take(ACTIONS_PER_MINUTE, now) {
            return InfoAction::Drop("over the server action budget");
        }
        self.recent.insert(i.user_hash, now);
        if let Some(id) = ours {
            self.pending.remove(&id);
            self.answering.remove(&id);
        }
        self.expected.insert(
            udp,
            Vouched {
                hash: Some(i.user_hash),
                crypt: i.peer_crypt,
                requester: ours.is_some(),
                dial_back: true,
                kad: false,
                low_id: ours,
                redialled: false,
                until: now + EXPECTED_FOR,
            },
        );
        if udp.is_ipv6() {
            self.punches.start_burst(udp, now);
        } else {
            self.start_v4_punches(udp, now);
        }
        if let Some(a) = udp6 {
            self.expected.insert(
                a,
                Vouched {
                    hash: Some(i.user_hash),
                    crypt: i.peer_crypt,
                    requester: true,
                    dial_back: false,
                    kad: false,
                    low_id: None,
                    redialled: false,
                    until: now + EXPECTED_FOR,
                },
            );
            self.punches.start_burst(a, now);
        }
        match ours {
            Some(low_id) => {
                // A dual-stack `0x61`: its IPv6 endpoint dialled 2 s after
                // the IPv4 one, unless that brings a stream (a newer one
                // for the hash replaces it).
                if let (true, Some(udp6)) = (udp.is_ipv4(), udp6) {
                    self.v6_fallbacks.retain(|f| f.hash != i.user_hash);
                    if self.v6_fallbacks.len() < MAX_V6_FALLBACKS {
                        self.v6_fallbacks.push(V6Fallback {
                            low_id,
                            udp4: udp,
                            udp6,
                            hash: i.user_hash,
                            crypt: i.peer_crypt,
                            due: now + V6_FALLBACK_AFTER,
                        });
                    }
                }
                InfoAction::Dial {
                    low_id,
                    udp,
                    hash: i.user_hash,
                    crypt: i.peer_crypt,
                    udp6,
                }
            }
            None => InfoAction::Punch {
                udp,
                hash: i.user_hash,
                crypt: i.peer_crypt,
                udp6,
            },
        }
    }

    /// A forward's whole decision: under required obfuscation one without
    /// a key is refused; else [`HolePunch::forward_callback`], and the
    /// dial it makes keyed with the forwarded hash when the requester
    /// takes obfuscation (no hash: a plain dial).
    pub fn plan_forward(
        &mut self,
        f: &NatCallbackForward,
        required: bool,
        refused: impl Fn(SocketAddr) -> bool,
        now: Instant,
    ) -> ForwardPlan {
        let keyed = f.user_hash.is_some() && f.crypt.is_some_and(|c| c & 0x01 != 0);
        if required && !keyed {
            return ForwardPlan {
                dropped: Some("no key under required obfuscation"),
                ..ForwardPlan::default()
            };
        }
        match self.forward_callback(f, refused, now) {
            ForwardAction::Dial {
                udp,
                hash,
                crypt,
                requester_id,
                ours,
                reverse,
            } => {
                let (h, crypt) = match hash {
                    Some(h) => (h, crypt),
                    None => (Md4Hash([0; 16]), Some(0)),
                };
                let dial = if ours {
                    ForwardDial::Source {
                        low_id: requester_id,
                        udp,
                        hash: h,
                        crypt,
                    }
                } else {
                    ForwardDial::Back {
                        udp,
                        hash: h,
                        crypt: crypt.unwrap_or(0),
                    }
                };
                ForwardPlan {
                    expect: Some((udp, hash.filter(|_| keyed))),
                    dial: Some(dial),
                    reverse,
                    dropped: None,
                }
            }
            ForwardAction::Reverse(id) => ForwardPlan {
                reverse: Some(id),
                dropped: Some("its rendezvous still runs"),
                ..ForwardPlan::default()
            },
            ForwardAction::Drop(why) => ForwardPlan {
                dropped: Some(why),
                ..ForwardPlan::default()
            },
        }
    }

    /// What a `0x61` vouched for the endpoint (exact), or the only one at
    /// its address (the peer's NAT may move its port).
    /// Start the punches to an IPv4 endpoint, unless under "require
    /// obfuscation" they could not be keyed (no hash that takes
    /// obfuscation vouched for it, or no key IP): then none, rather than a
    /// schedule each punch of which is dropped as it goes. Whether it
    /// started.
    fn start_v4_punches(&mut self, udp: SocketAddr, now: Instant) -> bool {
        let keyed = self.v4_key_ip && self.vouched(udp).and_then(|(_, v)| v.key()).is_some();
        if self.require && udp.is_ipv4() && !keyed {
            tracing::debug!("No punches to {udp}: they could not go obfuscated");
            return false;
        }
        self.punches.start(udp, Vec::new(), now);
        true
    }

    pub fn vouched(&self, from: SocketAddr) -> Option<(SocketAddr, Vouched)> {
        if let Some(v) = self.expected.get(&from) {
            return Some((from, *v));
        }
        // IPv6 has no port remapping: its exact endpoint only.
        if from.is_ipv6() {
            return None;
        }
        let mut at = self.expected.iter().filter(|(ep, _)| ep.ip() == from.ip());
        match (at.next(), at.next()) {
            (Some((ep, v)), None) => Some((*ep, *v)),
            _ => None,
        }
    }

    /// `HandleHolePunch`: an `OP_HOLEPUNCH` from `from`. Taken once, from an
    /// endpoint a `0x61` vouched for: it ends that endpoint's schedule;
    /// the target dials back 5 s later unless the peer connected by then
    /// (a newer punch replaces the dial-back), from the port the punch
    /// came from, the NAT's real mapping.
    pub fn punched(&mut self, from: SocketAddr, now: Instant) -> bool {
        self.expire(now);
        let Some((ep, v)) = self.vouched(from) else {
            return false;
        };
        self.punches.punched_from(from);
        self.punches.stop(ep);
        // The requester whose source punched from a moved port dials that
        // port too, once.
        if let (true, Some(low_id), false) = (v.requester, v.low_id, v.redialled) {
            if from != ep && !self.connected.contains_key(&ep) {
                if let Some(e) = self.expected.get_mut(&ep) {
                    e.redialled = true;
                }
                let (hash, crypt) = match v.hash {
                    Some(h) => (h, v.crypt),
                    None => (Md4Hash([0; 16]), Some(0)),
                };
                self.redials.push(Redial {
                    low_id,
                    udp: from,
                    hash,
                    crypt,
                });
            }
        }
        if !v.requester && v.dial_back && !self.connected.contains_key(&ep) {
            self.dial_backs.insert(
                ep,
                (
                    now + DIAL_BACK_AFTER,
                    DialBack {
                        udp: from,
                        hash: v.hash.unwrap_or(Md4Hash([0; 16])),
                        crypt: v.hash.and(v.crypt),
                    },
                ),
            );
        }
        true
    }

    /// The peer at `from` connected (its stream came): no dial-back, no
    /// more punches.
    pub fn connected(&mut self, from: SocketAddr, now: Instant) {
        self.callback.connected(from);
        // The IPv4 dial brought its stream (or the IPv6 one came first).
        self.v6_fallbacks
            .retain(|f| f.udp4.ip() != from.ip() && f.udp6.ip() != from.ip());
        if let Some((ep, _)) = self.vouched(from) {
            self.dial_backs.remove(&ep);
            self.punches.stop(ep);
            self.connected.insert(ep, now);
        }
    }

    /// The addresses punched in the last 30 s, whose undecodable datagrams
    /// may get an echo.
    pub fn punched_ips(&self) -> std::collections::HashSet<Ipv4Addr> {
        self.expected
            .keys()
            .filter_map(|ep| match ep {
                SocketAddr::V4(a) => Some(*a.ip()),
                SocketAddr::V6(_) => None,
            })
            .collect()
    }

    /// `NatSourceEcho`: a datagram from `from` no key opened. When it is
    /// an endpoint punched in the last 30 s (or the one live punch at its
    /// address: a moved port), the echo to send it and the vouched hash to
    /// obfuscate it with; none without a hash, and at most one every 30 s
    /// per endpoint, and one for all the moved ports of an address.
    pub fn echo_due(&mut self, from: SocketAddr, now: Instant) -> Option<(Vec<u8>, Md4Hash)> {
        self.expire(now);
        let SocketAddr::V4(f) = from else {
            return None;
        };
        let (ep, v) = self.vouched(from)?;
        let hash = v.hash?;
        self.echoes
            .retain(|_, t| now.duration_since(*t) < ECHO_EVERY);
        let slot = (ep, ep != from);
        if self.echoes.contains_key(&slot) {
            return None;
        }
        self.echoes.insert(slot, now);
        Some((source_echo(f), hash))
    }

    /// An echo from `from`, `obfuscated` or not: the address it says we
    /// are at, taken only obfuscated, from the exact endpoint punched in
    /// the last 30 s (never a moved port: an echo keys the whole address,
    /// which a neighbour behind the same carrier NAT must not do), and
    /// only a public IPv4.
    pub fn take_echo(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        obfuscated: bool,
        now: Instant,
    ) -> Option<Ipv4Addr> {
        self.expire(now);
        if !obfuscated || !self.expected.contains_key(&from) {
            return None;
        }
        let ours = parse_source_echo(payload)?;
        remule_core::download_queue::is_good_ip(*ours.ip(), true).then_some(*ours.ip())
    }

    /// `ShouldAnswerWakeWithKeepalive`: a `0x37` from a server that runs
    /// the hole punch and the wake keepalive wakes us as a punch target:
    /// a `0x9F` burst, the requester punched, no dial and no reverse; the
    /// `0x61` that follows decides who dials. A refused endpoint, or more
    /// than [`MAX_WAKES`] waiting, is dropped.
    pub fn wake(
        &mut self,
        f: &NatCallbackForward,
        refused: impl Fn(SocketAddr) -> bool,
        now: Instant,
    ) -> WakeAction {
        self.expire(now);
        let Some(udp) = f.endpoint().map(SocketAddr::V4) else {
            return WakeAction::Drop("no endpoint");
        };
        if refused(udp) {
            return WakeAction::Drop("refused address");
        }
        self.bursts.extend(WAKE_BURST.iter().map(|d| now + *d));
        if self.wakes.contains_key(&f.requester_id) {
            return WakeAction::Burst;
        }
        if self.wakes.len() >= MAX_WAKES {
            self.bursts.truncate(self.bursts.len() - WAKE_BURST.len());
            return WakeAction::Drop("too many wakes waiting");
        }
        self.wakes.insert(f.requester_id, (now + WAKE_WAIT, *f));
        self.expected.insert(
            udp,
            Vouched {
                hash: f.user_hash,
                crypt: f.crypt,
                requester: true,
                dial_back: false,
                kad: false,
                low_id: None,
                redialled: false,
                until: now + RENDEZVOUS_FOR,
            },
        );
        self.start_v4_punches(udp, now);
        WakeAction::Punch(udp)
    }

    /// The wakes no `0x61` answered in [`WAKE_WAIT`]: their forwards, to
    /// dial the NAT callback way (the server's wake came from a NAT
    /// callback request, which no `0x61` follows).
    pub fn wakes_unanswered(&mut self, now: Instant) -> Vec<NatCallbackForward> {
        let due: Vec<u32> = self
            .wakes
            .iter()
            .filter(|(_, (t, _))| *t <= now)
            .map(|(id, _)| *id)
            .collect();
        let mut out: Vec<NatCallbackForward> = due
            .into_iter()
            .filter_map(|id| self.wakes.remove(&id).map(|(_, f)| f))
            .collect();
        out.sort_by_key(|f| f.requester_id);
        out
    }

    /// Whether a wake's `0x9F` is due now (several due at once count as
    /// one).
    pub fn burst_due(&mut self, now: Instant) -> bool {
        let before = self.bursts.len();
        self.bursts.retain(|t| *t > now);
        self.bursts.len() != before
    }

    /// The regular IPv4 keepalive went (with a proof): the IPv6 one is owed
    /// when `v6` (the server takes it, we have a source).
    pub fn v4_keepalive_sent(&mut self, v6: bool, now: Instant) {
        self.last_v4_keepalive = Some(now);
        self.v6_keepalive_pending |= v6;
    }

    /// `ShouldSendPendingIPv6Keepalive`: the IPv6 proof `0x9F` goes only 3 s
    /// after the last IPv4 one and with no wake `0x9F` due within that gap
    /// (the server takes one monotonic counter for both families, and the
    /// two crossing on their routes would turn the IPv4 one into a replay);
    /// its counter is taken now, as it goes.
    pub fn v6_keepalive_due(&mut self, now: Instant) -> Option<u32> {
        let gap = Duration::from_secs(3);
        if !self.v6_keepalive_pending
            || self.last_v4_keepalive.is_some_and(|t| now < t + gap)
            || self.bursts.iter().any(|t| *t < now + gap)
        {
            return None;
        }
        self.v6_keepalive_pending = false;
        Some(self.next_counter())
    }

    /// The server withdrew the IPv6 keepalive (or we lost our IPv6
    /// source): what was owed is not sent.
    pub fn v6_keepalive_cancel(&mut self) {
        self.v6_keepalive_pending = false;
    }

    /// The next keepalive's counter (a wake's `0x9F` carries one too).
    pub fn next_counter(&mut self) -> u32 {
        self.counter += 1;
        self.counter
    }

    /// The served side of the Kad buddy rendezvous: a requester at `from` declaring `theirs` NAT-T transports,
    /// with `hash` and `crypt` (connect options). We serve `ours`.
    /// Refused addresses are ignored; no transport in common, a frame
    /// (reason 1); a repeat to the endpoint within 20 s joins the one in
    /// flight; one per address every 5 s and 20 a minute in all, else a
    /// frame (reason 2). Taken: the requester is expected, keyed with its
    /// hash when it takes obfuscation, and punched; we never dial (no
    /// dial-back), the requester does.
    #[allow(clippy::too_many_arguments)]
    pub fn serve(
        &mut self,
        from: SocketAddr,
        theirs: u8,
        ours: u8,
        hash: Md4Hash,
        crypt: u8,
        refused: impl Fn(SocketAddr) -> bool,
        now: Instant,
    ) -> ServedAction {
        use ed2k_peer::natt::failure;
        self.expire(now);
        if refused(from) {
            return ServedAction::Drop("refused address");
        }
        if theirs & ours == 0 {
            return ServedAction::Fail(failure::NO_SHARED_TRANSPORT);
        }
        self.served_endpoints
            .retain(|_, t| now.duration_since(*t) < RENDEZVOUS_JOIN);
        self.served_addresses
            .retain(|_, t| now.duration_since(*t) < RENDEZVOUS_PER_ADDRESS);
        if self.served_endpoints.contains_key(&from) {
            return ServedAction::Drop("joins the rendezvous in flight");
        }
        if self.served_addresses.contains_key(&from.ip())
            || !self.served_minute.take(RENDEZVOUS_PER_MINUTE, now)
        {
            return ServedAction::Fail(failure::REFUSED_FOR_NOW);
        }
        self.served_endpoints.insert(from, now);
        self.served_addresses.insert(from.ip(), now);
        self.expected.insert(
            from,
            Vouched {
                hash: Some(hash),
                crypt: Some(crypt),
                requester: false,
                dial_back: false,
                kad: true,
                low_id: None,
                redialled: false,
                until: now + EXPECTED_FOR,
            },
        );
        self.punches
            .start_with(from, Vec::new(), remule_core::natt_punch::Sweep::Kad, now);
        ServedAction::Punch(from)
    }

    /// The served side of the direct NAT-T path (type 6): a request that
    /// passed the stock limit (one per IP every 3 minutes) and shares a
    /// NAT-T bit with ours. Refused addresses are ignored; all senders
    /// together start 20 a minute, else a frame (reason 2). Taken: the
    /// sender is expected and punched where its request came from, which
    /// is already its mapping, so no port is swept and a forged request
    /// costs its victim only those punches; it dials, we never dial back.
    pub fn serve_direct(
        &mut self,
        from: SocketAddr,
        hash: Md4Hash,
        crypt: u8,
        refused: impl Fn(SocketAddr) -> bool,
        now: Instant,
    ) -> ServedAction {
        self.expire(now);
        if refused(from) {
            return ServedAction::Drop("refused address");
        }
        if !self.direct_minute.take(RENDEZVOUS_PER_MINUTE, now) {
            return ServedAction::Fail(ed2k_peer::natt::failure::REFUSED_FOR_NOW);
        }
        self.expected.insert(
            from,
            Vouched {
                hash: Some(hash),
                crypt: Some(crypt),
                requester: false,
                dial_back: false,
                kad: true,
                low_id: None,
                redialled: false,
                until: now + EXPECTED_FOR,
            },
        );
        self.punches
            .start_with(from, Vec::new(), remule_core::natt_punch::Sweep::Off, now);
        ServedAction::Punch(from)
    }

    /// A cross-server answer ([`crate::cross_server::CrossServer::answer`]),
    /// spending a server action only once it would be taken.
    pub fn cross_answer(
        &mut self,
        server: SocketAddr,
        len: usize,
        f: &NatCallbackForward,
        now: Instant,
    ) -> Option<crate::cross_server::Answer> {
        let actions = &mut self.actions;
        self.cross.answer(
            server,
            len,
            f,
            || actions.take(ACTIONS_PER_MINUTE, now),
            now,
        )
    }

    /// A cross-server answer over IPv6
    /// ([`crate::cross_server_v6::CrossServerV6::answer`]), spending a
    /// server action only once it would be taken.
    pub fn cross_v6_answer(
        &mut self,
        from: std::net::SocketAddrV6,
        d: &[u8],
        now: Instant,
    ) -> Option<crate::cross_server::Answer> {
        let actions = &mut self.actions;
        self.cross_v6
            .answer(from, d, || actions.take(ACTIONS_PER_MINUTE, now), now)
    }

    /// The cross-server callback's target (NAT_T_Protocol.md, target): a
    /// client of another server will dial us; its endpoint is punched,
    /// keyed with the wake's hash when it carries one, plain otherwise,
    /// never plain under required obfuscation; a `0x9F` burst goes; we
    /// never dial, not even as a fallback. A repeat for the endpoint while
    /// its entry lasts only bursts again.
    pub fn cross_target(
        &mut self,
        f: &NatCallbackForward,
        required: bool,
        refused: impl Fn(SocketAddr) -> bool,
        now: Instant,
    ) -> Option<SocketAddr> {
        self.expire(now);
        let udp = SocketAddr::V4(f.endpoint()?);
        let keyed = f.user_hash.is_some() && f.crypt.is_some_and(|c| c & 0x01 != 0);
        if refused(udp) || (required && !keyed) {
            return None;
        }
        self.bursts.extend(WAKE_BURST.iter().map(|d| now + *d));
        if self.expected.contains_key(&udp) {
            return None;
        }
        self.expected.insert(
            udp,
            Vouched {
                hash: f.user_hash,
                crypt: f.crypt,
                requester: false,
                dial_back: false,
                kad: false,
                low_id: None,
                redialled: false,
                until: now + RENDEZVOUS_FOR,
            },
        );
        self.start_v4_punches(udp, now);
        Some(udp)
    }

    /// A cross-server callback's answer: its source at `udp` is expected
    /// and punched on the server paths' schedule, keyed with the answer's
    /// hash; we dial it (no dial-back, no redial: its server is not ours).
    pub fn expect_cross(&mut self, udp: SocketAddr, hash: Md4Hash, crypt: u8, now: Instant) {
        self.expire(now);
        self.expected.insert(
            udp,
            Vouched {
                hash: Some(hash),
                crypt: Some(crypt),
                requester: true,
                dial_back: false,
                kad: false,
                low_id: None,
                redialled: false,
                until: now + EXPECTED_FOR,
            },
        );
        self.start_v4_punches(udp, now);
    }

    /// A forwarded rendezvous the served side took, its IPv6 handoff
    /// decided: when the request names the requester's IPv6 endpoint and
    /// [`handoff_refusal`] lets it through (`refused` judges it, `own_v6`
    /// we have a pinned IPv6, `ours` the transports we serve), the endpoint
    /// is expected, burst-punched and owed handoffs; its endpoint and the
    /// key to obfuscate with (the requester's hash when it takes it).
    pub fn serve_handoff(
        &mut self,
        request: &ed2k_peer::natt::Rendezvous,
        refused: impl Fn(SocketAddr) -> bool,
        own_v6: bool,
        ours: u8,
        required: bool,
        now: Instant,
    ) -> Result<(std::net::SocketAddrV6, Option<Md4Hash>), &'static str> {
        let v6 = request.requester_udp6.ok_or("no IPv6 endpoint named")?;
        let key = (request.connect_options & 0x01 != 0).then_some(request.user_hash);
        if let Some(why) = handoff_refusal(
            v6,
            refused(SocketAddr::V6(v6)),
            own_v6,
            request.transports() & ours,
            required,
            key.is_some(),
        ) {
            return Err(why);
        }
        self.serve_v6(v6, request.user_hash, request.connect_options, now);
        self.handoffs.start(v6, key, now);
        Ok((v6, key))
    }

    /// The served side of a Kad rendezvous's IPv6 handoff: the requester's
    /// IPv6 endpoint is expected and burst-punched (as the IPv4 one is
    /// punched), never dialled.
    pub fn serve_v6(&mut self, at: std::net::SocketAddrV6, hash: Md4Hash, crypt: u8, now: Instant) {
        self.expire(now);
        let at = SocketAddr::V6(at);
        self.expected.insert(
            at,
            Vouched {
                hash: Some(hash),
                crypt: Some(crypt),
                requester: false,
                dial_back: false,
                kad: true,
                low_id: None,
                redialled: false,
                until: now + EXPECTED_FOR,
            },
        );
        self.punches.start_burst(at, now);
    }

    /// The requester's side of a Kad rendezvous: the source at `udp` is
    /// expected, keyed with its hash when it takes obfuscation, and punched
    /// on the Kad paths' own sweep budget, before the first request leaves.
    pub fn expect_kad(&mut self, udp: SocketAddr, hash: Md4Hash, crypt: u8, now: Instant) {
        self.expire(now);
        self.expected.insert(
            udp,
            Vouched {
                hash: Some(hash),
                crypt: Some(crypt),
                requester: true,
                dial_back: false,
                kad: true,
                low_id: None,
                redialled: false,
                until: now + crate::kad_rendezvous::ATTEMPT_FOR,
            },
        );
        self.punches
            .start_with(udp, Vec::new(), remule_core::natt_punch::Sweep::Kad, now);
    }

    /// The served node's IPv6 endpoint a hint's block named (aMule-org
    /// #2989): expected and burst-punched, so its next handoff gets
    /// through our firewall; never dialled from here.
    pub fn expect_kad_v6(
        &mut self,
        at: std::net::SocketAddrV6,
        hash: Md4Hash,
        crypt: u8,
        now: Instant,
    ) {
        self.expire(now);
        let at = SocketAddr::V6(at);
        self.expected.insert(
            at,
            Vouched {
                hash: Some(hash),
                crypt: Some(crypt),
                requester: true,
                dial_back: false,
                kad: true,
                low_id: None,
                redialled: false,
                until: now + crate::kad_rendezvous::ATTEMPT_FOR,
            },
        );
        self.punches.start_burst(at, now);
    }

    /// The redials owed ([`Redial`]).
    pub fn take_redials(&mut self) -> Vec<Redial> {
        std::mem::take(&mut self.redials)
    }

    /// The dial-backs due.
    pub fn dial_backs_due(&mut self, now: Instant) -> Vec<DialBack> {
        let due: Vec<SocketAddr> = self
            .dial_backs
            .iter()
            .filter(|(_, (t, _))| *t <= now)
            .map(|(ep, _)| *ep)
            .collect();
        due.into_iter()
            .filter_map(|ep| self.dial_backs.remove(&ep).map(|(_, d)| d))
            .collect()
    }

    /// When something is next due: a punch, a dial-back, or a NAT
    /// callback's copy, keep-open punch or held reverse.
    pub fn next_due(&self) -> Option<Instant> {
        let d = self.dial_backs.values().map(|(t, _)| *t).min();
        let w = self.wakes.values().map(|(t, _)| *t).min();
        let v6 = self
            .last_v4_keepalive
            .filter(|_| self.v6_keepalive_pending)
            .map(|t| t + Duration::from_secs(3));
        let b = self.bursts.iter().min().copied();
        [
            self.punches.next_due(),
            d,
            self.callback.next_due(),
            w,
            b,
            self.kad.next_due(),
            v6,
            self.handoffs.next_due(),
            self.next_v6_fallback(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The NAT callback's keep-open punches due: not while a schedule
    /// still punches that endpoint.
    pub fn keep_open_due(&mut self, now: Instant) -> Vec<SocketAddr> {
        let punches = &self.punches;
        self.callback.keep_open_due(|ep| punches.runs(ep, now), now)
    }

    /// `TrySendLowIdHolePunchKeepalive`: whether the keepalive is due
    /// (once at login, then every [`KEEPALIVE_EVERY`]), and its counter,
    /// rising with each one of the login (`ShouldSendKeepalive`: the caller
    /// checks we are LowID with a UDP port and the server runs the punch).
    pub fn keepalive_due(&mut self, now: Instant) -> Option<u32> {
        if self.next_keepalive.is_some_and(|t| now < t) {
            return None;
        }
        self.next_keepalive = Some(now + KEEPALIVE_EVERY);
        Some(self.next_counter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn info(hash: u8, peer_id: Option<u32>, port: u16) -> HolePunchInfo {
        HolePunchInfo {
            peer_ip: Ipv4Addr::new(192, 0, 2, 7),
            tcp_port: 4662,
            udp_port: port,
            user_hash: Md4Hash([hash; 16]),
            role: 0,
            peer_id,
            peer_crypt: Some(1),
            own_udp: None,
            peer_udp6: None,
        }
    }

    /// Our endpoint as the server saw it: learnt, forgotten without a fresh
    /// view, and left alone by an IPv6-only frame with zeros for it, which
    /// says nothing about our IPv4 (aMule-org #3049).
    #[test]
    fn an_ipv6_only_frame_keeps_our_ipv4_view() {
        let zero = Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        let ours = Ipv4Addr::new(203, 0, 113, 4);
        let mut i = info(1, Some(9), 4672);
        i.own_udp = Some(SocketAddrV4::new(ours, 4672));
        assert_eq!(own_view(&i), OwnView::Learn(ours));
        i.own_udp = None;
        assert_eq!(own_view(&i), OwnView::Forget);
        i.own_udp = zero;
        assert_eq!(
            own_view(&i),
            OwnView::Forget,
            "an IPv4 peer without our endpoint"
        );
        let mut wake = info(1, Some(FOREIGN_WAKE_PEER_ID), 0);
        wake.peer_ip = Ipv4Addr::UNSPECIFIED;
        wake.own_udp = zero;
        wake.peer_udp6 = Some("[2a00:db8::5]:4672".parse().unwrap());
        assert_eq!(own_view(&wake), OwnView::Keep);
    }

    fn at(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), port))
    }

    #[test]
    fn requests_are_limited() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        assert!(h.request(1, t));
        assert!(!h.request(1, t), "one per target");
        for id in 2..=8 {
            assert!(h.request(id, t));
        }
        assert!(!h.request(9, t), "eight in flight");
        assert!(h.failed(3, t));
        assert!(!h.failed(3, t));
        assert!(h.request(9, t));
        assert!(h.request(10, t + PENDING_FOR), "the old ones expired");
        // Sixty a minute.
        let mut h = HolePunch::default();
        let mut sent = 0;
        for id in 0..100u32 {
            if h.request(id, t + Duration::from_secs(u64::from(id / 8) * 31)) {
                sent += 1;
            }
        }
        assert!(sent <= 100);
        let mut m = PerMinute::default();
        assert!((0..60).all(|_| m.take(REQUESTS_PER_MINUTE, t)));
        assert!(!m.take(REQUESTS_PER_MINUTE, t));
    }

    /// The answer to our request: we dial. Another's: we punch, and dial
    /// back 5 s after its punch unless it connected. Repeats within 10 s
    /// and refused addresses are dropped.
    #[test]
    fn a_0x61_makes_us_requester_or_target() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        h.request(5, t);
        let a = h.info(&info(1, Some(5), 4672), |_| false, t);
        assert!(matches!(a, InfoAction::Dial { low_id: 5, .. }), "{a:?}");
        assert!(h.punches.runs(at(4672), t));
        assert!(matches!(
            h.info(&info(1, Some(5), 4672), |_| false, t),
            InfoAction::Drop(_)
        ));
        // Two endpoints at one address: a punch from a moved port matches
        // neither.
        let a = h.info(&info(2, Some(99), 5000), |_| false, t);
        assert!(matches!(a, InfoAction::Punch { .. }));
        assert!(!h.punched(at(5003), t));
        let mut h = HolePunch::default();
        assert!(matches!(
            h.info(&info(2, None, 5000), |_| false, t),
            InfoAction::Punch { .. }
        ));
        assert!(matches!(
            h.info(&info(3, None, 6000), |_| true, t),
            InfoAction::Drop("refused address")
        ));
        // The target's punch from the peer, from a moved port: a dial-back
        // to that port 5 s on.
        assert!(h.punched(at(5003), t));
        assert!(!h.punches.runs(at(5000), t));
        assert!(h.dial_backs_due(t + Duration::from_secs(4)).is_empty());
        let d = h.dial_backs_due(t + DIAL_BACK_AFTER);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].udp, at(5003));
        assert_eq!(d[0].hash, Md4Hash([2; 16]));
        // A peer that connects in time gets none.
        let mut h = HolePunch::default();
        h.info(&info(2, None, 5000), |_| false, t);
        h.punched(at(5000), t);
        h.connected(at(5000), t);
        assert!(h.dial_backs_due(t + DIAL_BACK_AFTER).is_empty());
        // A punch from nowhere vouched is not taken.
        assert!(!h.punched(SocketAddr::from(([198, 51, 100, 1], 4672)), t));
    }

    /// aMule-org #2943: under "require obfuscation" an IPv4 punch schedule
    /// starts only when its punches can go keyed: a peer that takes
    /// obfuscation, and a key IP of ours.
    #[test]
    fn under_require_no_ipv4_punches_that_could_not_be_keyed() {
        let t = Instant::now();
        let mut h = HolePunch {
            require: true,
            v4_key_ip: true,
            ..Default::default()
        };
        let mut plain = info(1, None, 4001);
        plain.peer_crypt = Some(0);
        h.info(&plain, |_| false, t);
        assert!(
            !h.punches.runs(at(4001), t),
            "the peer takes no obfuscation"
        );
        h.info(&info(2, None, 4002), |_| false, t);
        assert!(h.punches.runs(at(4002), t));
        h.v4_key_ip = false;
        h.info(&info(3, None, 4003), |_| false, t);
        assert!(!h.punches.runs(at(4003), t), "no key IP");
        // Without "require", plain punches as before.
        let mut h = HolePunch::default();
        h.info(&plain, |_| false, t);
        assert!(h.punches.runs(at(4001), t));
    }

    #[test]
    fn unasked_0x61_spend_the_action_budget() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        for i in 0..ACTIONS_PER_MINUTE as u8 {
            assert!(matches!(
                h.info(&info(i, None, 4000 + u16::from(i)), |_| false, t),
                InfoAction::Punch { .. }
            ));
        }
        assert!(matches!(
            h.info(&info(200, None, 4999), |_| false, t),
            InfoAction::Drop("over the server action budget")
        ));
        // Our own request's answer spends none.
        h.request(7, t);
        assert!(matches!(
            h.info(&info(201, Some(7), 4998), |_| false, t),
            InfoAction::Dial { .. }
        ));
    }

    #[test]
    fn the_keepalive_goes_at_login_then_every_minute() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        assert_eq!(h.keepalive_due(t), Some(1));
        assert_eq!(h.keepalive_due(t + Duration::from_secs(30)), None);
        assert_eq!(h.keepalive_due(t + KEEPALIVE_EVERY), Some(2));
        h.new_session();
        assert_eq!(
            h.keepalive_due(t + KEEPALIVE_EVERY),
            Some(1),
            "a new login counts again"
        );
    }

    /// The fallback: a punch refused (`0x62`) or unanswered for 60 s makes
    /// the source's next round take the NAT callback, once; an answered one
    /// does not.
    #[test]
    fn a_failed_punch_falls_back_to_the_nat_callback() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        assert!(!h.falls_back(5, t));
        assert!(h.request(5, t));
        assert!(h.failed(5, t));
        assert!(h.falls_back(5, t));
        assert!(!h.falls_back(5, t), "once");
        assert!(h.request(6, t));
        assert!(!h.falls_back(6, t + Duration::from_secs(59)));
        assert!(h.falls_back(6, t + ANSWER_WINDOW));
        assert!(h.request(7, t));
        let mut i = info(0x77, Some(7), 4672);
        i.peer_ip = Ipv4Addr::new(192, 0, 2, 70);
        assert!(matches!(h.info(&i, |_| false, t), InfoAction::Dial { .. }));
        assert!(!h.falls_back(7, t + ANSWER_WINDOW));
    }

    /// The requester's source punches from another port than the server
    /// named: dialled there, once; a punch from the named port, or the
    /// target's side, owes none.
    #[test]
    fn a_punch_from_a_moved_port_is_dialled() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        assert!(h.request(5, t));
        assert!(matches!(
            h.info(&info(0x55, Some(5), 4672), |_| false, t),
            InfoAction::Dial { .. }
        ));
        let moved: SocketAddr = "192.0.2.7:40001".parse().unwrap();
        assert!(h.punched(moved, t));
        assert_eq!(
            h.take_redials(),
            vec![Redial {
                low_id: 5,
                udp: moved,
                hash: Md4Hash([0x55; 16]),
                crypt: Some(1)
            }]
        );
        assert!(h.punched("192.0.2.7:40002".parse().unwrap(), t));
        assert!(h.take_redials().is_empty(), "once");
        let mut h = HolePunch::default();
        assert!(h.request(5, t));
        h.info(&info(0x55, Some(5), 4672), |_| false, t);
        assert!(h.punched("192.0.2.7:4672".parse().unwrap(), t));
        assert!(h.take_redials().is_empty(), "the named port");
        let mut h = HolePunch::default();
        h.info(&info(0x56, None, 4672), |_| false, t);
        assert!(h.punched(moved, t));
        assert!(h.take_redials().is_empty(), "the target dials back instead");
    }

    /// Our key frame: once per endpoint every 10 s.
    #[test]
    fn key_frames_are_paced() {
        let t = Instant::now();
        let a: SocketAddr = "192.0.2.1:4672".parse().unwrap();
        let mut k = KeyFrames::default();
        assert!(k.due(a, t));
        assert!(!k.due(a, t + Duration::from_secs(9)));
        assert!(k.due("192.0.2.2:4672".parse().unwrap(), t));
        assert!(k.due(a, t + KEY_FRAME_EVERY));
    }

    /// Key IPs: kept only when not our login address, for an hour without
    /// use, all forgotten when the login address changes.
    #[test]
    fn key_ips_follow_what_peers_see() {
        let t = Instant::now();
        let (login, split) = (
            Ipv4Addr::new(203, 0, 113, 9),
            Ipv4Addr::new(203, 0, 113, 77),
        );
        let peer = Ipv4Addr::new(192, 0, 2, 7);
        let mut k = KeyIps::default();
        k.learn(peer, split, t);
        assert_eq!(k.for_peer(peer, t), None, "no login address yet");
        k.set_login_ip(Some(login));
        k.learn(peer, split, t);
        assert_eq!(k.for_peer(peer, t), Some(split));
        assert_eq!(k.for_peer(Ipv4Addr::new(192, 0, 2, 8), t), Some(login));
        assert_eq!(
            k.for_peer(peer, t + KEY_IP_FOR),
            Some(login),
            "an hour unused"
        );
        k.learn(peer, split, t);
        k.learn(peer, login, t);
        assert_eq!(k.for_peer(peer, t), Some(login));
        k.learn(peer, split, t);
        k.set_login_ip(Some(Ipv4Addr::new(203, 0, 113, 10)));
        assert_eq!(k.for_peer(peer, t), Some(Ipv4Addr::new(203, 0, 113, 10)));
    }

    /// The source echo: sent once per 30 s to a punched endpoint with a
    /// vouched hash (and once for its moved ports); taken only obfuscated,
    /// from the exact punched endpoint, naming a public IPv4.
    #[test]
    fn the_source_echo() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        h.info(&info(0x55, None, 4672), |_| false, t);
        let ep: SocketAddr = "192.0.2.7:4672".parse().unwrap();
        let (bytes, key) = h.echo_due(ep, t).unwrap();
        assert_eq!(bytes, [0xC5, 0xAB, 192, 0, 2, 7, 0x40, 0x12]);
        assert_eq!(key, Md4Hash([0x55; 16]));
        assert!(h.echo_due(ep, t).is_none(), "once per 30 s");
        let moved: SocketAddr = "192.0.2.7:5000".parse().unwrap();
        assert!(h.echo_due(moved, t).is_some(), "the moved ports once");
        assert!(h.echo_due("192.0.2.7:5001".parse().unwrap(), t).is_none());
        assert!(
            h.echo_due("198.51.100.1:4672".parse().unwrap(), t)
                .is_none(),
            "not punched"
        );
        let echo = [203, 0, 113, 77, 0x40, 0x12];
        assert_eq!(
            h.take_echo(ep, &echo, true, t),
            Some(Ipv4Addr::new(203, 0, 113, 77))
        );
        assert_eq!(h.take_echo(ep, &echo, false, t), None, "plain");
        assert_eq!(h.take_echo(moved, &echo, true, t), None, "a moved port");
        assert_eq!(
            h.take_echo(ep, &[10, 0, 0, 1, 0x40, 0x12], true, t),
            None,
            "not public"
        );
        assert!(
            h.echo_due(ep, t + ECHO_EVERY).is_none(),
            "its punch window over too"
        );
    }

    /// A wake: the `0x9F` burst at 0, 0.5 and 1 s and the requester punched;
    /// a second one bursts again without a punch; a `0x61` naming the
    /// requester answers it; one unanswered for 5 s is dialled the NAT
    /// callback way; at most 16 wait.
    #[test]
    fn a_wake_bursts_punches_and_waits_for_its_0x61() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        let f = |id: u32, port: u16| NatCallbackForward {
            ip: Ipv4Addr::new(192, 0, 2, 7),
            udp_port: port,
            requester_id: id,
            crypt: Some(1),
            user_hash: Some(Md4Hash([0x44; 16])),
        };
        let ep: SocketAddr = "192.0.2.7:4672".parse().unwrap();
        assert_eq!(h.wake(&f(41, 4672), |_| false, t), WakeAction::Punch(ep));
        assert!(h.punches.runs(ep, t));
        assert_eq!(
            h.vouched(ep).and_then(|(_, v)| v.key()),
            Some(Md4Hash([0x44; 16]))
        );
        assert!(h.burst_due(t));
        assert!(!h.burst_due(t + Duration::from_millis(100)));
        assert!(h.burst_due(t + Duration::from_millis(500)));
        assert!(h.burst_due(t + Duration::from_millis(1000)));
        assert!(!h.burst_due(t + Duration::from_secs(2)));
        assert_eq!(h.wake(&f(41, 4672), |_| false, t), WakeAction::Burst);
        // The 0x61 naming the requester answers it, even a repeat.
        let mut i = info(0x44, Some(41), 4672);
        i.peer_id = Some(41);
        h.info(&i, |_| false, t);
        assert!(h.wakes_unanswered(t + WAKE_WAIT).is_empty());
        // Unanswered: dialled the NAT callback way after 5 s.
        assert_eq!(
            h.wake(&f(42, 4680), |_| false, t),
            WakeAction::Punch("192.0.2.7:4680".parse().unwrap())
        );
        assert!(h.wakes_unanswered(t + Duration::from_secs(4)).is_empty());
        assert_eq!(h.wakes_unanswered(t + WAKE_WAIT), vec![f(42, 4680)]);
        for id in 100..116 {
            assert!(matches!(
                h.wake(&f(id, 5000), |_| false, t),
                WakeAction::Punch(_)
            ));
        }
        assert_eq!(
            h.wake(&f(200, 5000), |_| false, t),
            WakeAction::Drop("too many wakes waiting")
        );
        assert_eq!(
            h.wake(&f(201, 5000), |_| true, t),
            WakeAction::Drop("refused address")
        );
    }

    /// Which forwards wake, which are NAT callbacks, and that a requester
    /// ID 0 on a `0x100000` server is never dialled.
    #[test]
    fn forwards_are_classified() {
        let all = ServerPaths {
            punch: true,
            wake: true,
            foreign: true,
        };
        let c = classify_forward;
        assert_eq!(c(true, true, 27, 41, all, false), ForwardKind::Wake);
        assert_eq!(
            c(true, false, 27, 41, all, false),
            ForwardKind::NatCallback,
            "a UDP answer to ours"
        );
        assert_eq!(c(true, true, 27, 0, all, false), ForwardKind::CrossTarget);
        assert_eq!(
            c(true, false, 27, 0, all, true),
            ForwardKind::CrossTarget,
            "UDP, we asked lately"
        );
        assert!(matches!(
            c(true, false, 27, 0, all, false),
            ForwardKind::Drop(_)
        ));
        // Another server's: an answer, never a forward to dial back.
        assert_eq!(
            c(false, false, 27, 41, all, false),
            ForwardKind::CrossAnswer
        );
        assert!(matches!(
            c(false, false, 10, 41, all, false),
            ForwardKind::Drop(_)
        ));
        assert!(matches!(
            c(false, true, 27, 41, all, false),
            ForwardKind::Drop(_)
        ));
        let lugdunum = ServerPaths::default();
        assert_eq!(
            c(true, true, 27, 41, lugdunum, false),
            ForwardKind::NatCallback
        );
        assert_eq!(
            c(true, true, 27, 0, lugdunum, false),
            ForwardKind::NatCallback,
            "requester ID 0 keeps its meaning"
        );
        let no_punch = ServerPaths {
            punch: false,
            wake: true,
            foreign: true,
        };
        assert_eq!(
            c(true, true, 27, 41, no_punch, false),
            ForwardKind::NatCallback,
            "eNode-go"
        );
        // (wake, proof, key, required)
        assert_eq!(
            keepalive_route(true, false, true, true),
            KeepaliveRoute::Obfuscated
        );
        assert_eq!(
            keepalive_route(true, false, true, false),
            KeepaliveRoute::Obfuscated
        );
        assert_eq!(
            keepalive_route(true, false, false, false),
            KeepaliveRoute::Plain
        );
        assert_eq!(
            keepalive_route(true, false, false, true),
            KeepaliveRoute::None
        );
        assert_eq!(
            keepalive_route(false, false, true, false),
            KeepaliveRoute::Plain,
            "an older server"
        );
        assert_eq!(
            keepalive_route(false, false, true, true),
            KeepaliveRoute::None
        );
        // aMule-org #2724: a proof goes obfuscated under "require" once the
        // key is known, wake keepalive or not; without "require" it stays
        // plain; under "require" without the key, not at all.
        assert_eq!(
            keepalive_route(false, true, true, true),
            KeepaliveRoute::Obfuscated
        );
        assert_eq!(
            keepalive_route(true, true, true, false),
            KeepaliveRoute::Plain
        );
        assert_eq!(
            keepalive_route(false, true, false, true),
            KeepaliveRoute::None
        );
    }

    /// A forward's entry outlasts the 30 s window: its keep-open punches
    /// stay keyed for the rendezvous's 60 s.
    #[test]
    fn a_rendezvous_stays_keyed() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        let f = NatCallbackForward {
            ip: Ipv4Addr::new(192, 0, 2, 9),
            udp_port: 4672,
            requester_id: 41,
            crypt: Some(1),
            user_hash: Some(Md4Hash([0x33; 16])),
        };
        assert!(h.plan_forward(&f, false, |_| false, t).dial.is_some());
        let ep: SocketAddr = "192.0.2.9:4672".parse().unwrap();
        let later = t + Duration::from_secs(45);
        assert_eq!(h.keep_open_due(later), vec![ep]);
        h.expire(later);
        assert_eq!(
            h.vouched(ep).and_then(|(_, v)| v.key()),
            Some(Md4Hash([0x33; 16]))
        );
    }

    /// The served side: punched and expected, never dialled back; no shared
    /// transport, or over the limits, a frame; a repeat joins; a refused
    /// address nothing.
    #[test]
    fn a_rendezvous_is_served_by_punching_only() {
        use ed2k_peer::natt::{failure, transport};
        let t = Instant::now();
        let h = Md4Hash([0x44; 16]);
        let ep: SocketAddr = "203.0.113.9:4672".parse().unwrap();
        let utp = served_natt_transports(true, false);
        assert_eq!(served_natt_transports(false, false), 0);
        assert_eq!(served_natt_transports(true, true), 0xC0);
        let mut n = HolePunch::default();
        assert_eq!(
            n.serve(ep, transport::UTP, utp, h, 0x01, |_| false, t),
            ServedAction::Punch(ep)
        );
        assert!(n.punches.runs(ep, t));
        assert_eq!(n.vouched(ep).and_then(|(_, v)| v.key()), Some(h));
        assert!(n.punched(ep, t));
        assert!(
            n.dial_backs_due(t + DIAL_BACK_AFTER).is_empty(),
            "the requester dials"
        );
        assert!(
            matches!(
                n.serve(ep, transport::UTP, utp, h, 1, |_| false, t),
                ServedAction::Drop(_)
            ),
            "joins"
        );
        let other: SocketAddr = "203.0.113.9:4673".parse().unwrap();
        assert_eq!(
            n.serve(other, transport::UTP, utp, h, 1, |_| false, t),
            ServedAction::Fail(failure::REFUSED_FOR_NOW),
            "one per address every 5 s"
        );
        assert_eq!(
            n.serve(
                "198.51.100.3:4672".parse().unwrap(),
                transport::QUIC,
                utp,
                h,
                1,
                |_| false,
                t
            ),
            ServedAction::Fail(failure::NO_SHARED_TRANSPORT)
        );
        assert!(matches!(
            n.serve(other, transport::UTP, utp, h, 1, |_| true, t),
            ServedAction::Drop(_)
        ));
        let mut n = HolePunch::default();
        let mut taken = 0;
        for i in 0..25u8 {
            let a = SocketAddr::from((Ipv4Addr::new(198, 51, 100, i + 1), 4672));
            taken += matches!(
                n.serve(a, transport::UTP, utp, h, 1, |_| false, t),
                ServedAction::Punch(_)
            ) as usize;
        }
        assert_eq!(taken, RENDEZVOUS_PER_MINUTE);
    }

    /// The direct path's served side: punched without a sweep, never
    /// dialled back, 20 a minute.
    #[test]
    fn a_direct_request_is_served_by_punching_only() {
        let t = Instant::now();
        let h = Md4Hash([0x44; 16]);
        let ep: SocketAddr = "203.0.113.9:4672".parse().unwrap();
        let mut n = HolePunch::default();
        assert_eq!(
            n.serve_direct(ep, h, 0x01, |_| false, t),
            ServedAction::Punch(ep)
        );
        let mut sent = Vec::new();
        let mut at = t;
        while at < t + Duration::from_secs(30) {
            sent.extend(n.punches.due(at));
            at += Duration::from_millis(25);
        }
        assert!(sent.iter().all(|a| *a == ep), "no sweep");
        assert!(n.punched(ep, t));
        assert!(n.dial_backs_due(t + DIAL_BACK_AFTER).is_empty());
        assert!(matches!(
            n.serve_direct(ep, h, 1, |_| true, t),
            ServedAction::Drop(_)
        ));
        let mut n = HolePunch::default();
        let taken = (0..25u8)
            .filter(|i| {
                let a = SocketAddr::from((Ipv4Addr::new(198, 51, 100, i + 1), 4672));
                matches!(
                    n.serve_direct(a, h, 1, |_| false, t),
                    ServedAction::Punch(_)
                )
            })
            .count();
        assert_eq!(taken, RENDEZVOUS_PER_MINUTE);
    }

    /// The cross-server target: punched, keyed, a burst, never a dial; a
    /// repeat bursts only; nothing plain under required obfuscation.
    #[test]
    fn a_cross_server_target_punches_and_waits() {
        let t = Instant::now();
        let f = NatCallbackForward {
            ip: Ipv4Addr::new(192, 0, 2, 9),
            udp_port: 4672,
            requester_id: 0,
            crypt: Some(1),
            user_hash: Some(Md4Hash([0x33; 16])),
        };
        let ep: SocketAddr = "192.0.2.9:4672".parse().unwrap();
        let mut n = HolePunch::default();
        assert_eq!(n.cross_target(&f, false, |_| false, t), Some(ep));
        assert!(n.punches.runs(ep, t));
        assert_eq!(
            n.vouched(ep).and_then(|(_, v)| v.key()),
            Some(Md4Hash([0x33; 16]))
        );
        assert!(n.burst_due(t));
        assert_eq!(
            n.cross_target(&f, false, |_| false, t),
            None,
            "a repeat bursts only"
        );
        assert!(n.punched(ep, t));
        assert!(n.dial_backs_due(t + DIAL_BACK_AFTER).is_empty());
        assert!(
            n.wakes_unanswered(t + WAKE_WAIT).is_empty(),
            "no fallback dial"
        );
        let plain = NatCallbackForward {
            user_hash: None,
            crypt: None,
            udp_port: 4673,
            ..f
        };
        assert_eq!(
            n.cross_target(&plain, true, |_| false, t),
            None,
            "required: none plain"
        );
        assert_eq!(
            n.cross_target(&plain, false, |_| false, t),
            Some("192.0.2.9:4673".parse().unwrap())
        );
        assert_eq!(
            n.cross_target(
                &NatCallbackForward {
                    udp_port: 4674,
                    ..f
                },
                false,
                |_| true,
                t
            ),
            None
        );
    }

    /// The IPv6 keepalive: owed after an IPv4 one, sent 3 s later, never
    /// within 3 s of a wake's burst, its counter taken as it goes.
    #[test]
    fn the_ipv6_keepalive_waits_its_gap() {
        let t = Instant::now();
        let mut h = HolePunch::default();
        assert_eq!(
            h.v6_keepalive_due(t + Duration::from_secs(10)),
            None,
            "none owed"
        );
        let c4 = h.keepalive_due(t).unwrap();
        h.v4_keepalive_sent(true, t);
        assert_eq!(h.v6_keepalive_due(t + Duration::from_secs(2)), None);
        assert_eq!(h.v6_keepalive_due(t + Duration::from_secs(3)), Some(c4 + 1));
        assert_eq!(h.v6_keepalive_due(t + Duration::from_secs(4)), None, "once");
        h.v4_keepalive_sent(false, t);
        assert_eq!(
            h.v6_keepalive_due(t + Duration::from_secs(9)),
            None,
            "not owed without a source"
        );
        // A wake's 0x9F counts for the gap as the regular one does.
        h.v4_keepalive_sent(true, t);
        h.v4_keepalive_sent(false, t + Duration::from_secs(2));
        assert_eq!(
            h.v6_keepalive_due(t + Duration::from_secs(4)),
            None,
            "3 s after any IPv4 0x9F"
        );
        assert!(h.v6_keepalive_due(t + Duration::from_secs(5)).is_some());
        h.v4_keepalive_sent(true, t);
        h.v6_keepalive_cancel();
        assert_eq!(
            h.v6_keepalive_due(t + Duration::from_secs(9)),
            None,
            "withdrawn"
        );
        h.v4_keepalive_sent(true, t);
        h.bursts.push(t + Duration::from_secs(4));
        assert_eq!(
            h.v6_keepalive_due(t + Duration::from_secs(3)),
            None,
            "a burst due within the gap"
        );
        h.new_session();
        assert_eq!(
            h.v6_keepalive_due(t + Duration::from_secs(30)),
            None,
            "a login clears it"
        );
    }

    /// A 54-byte `0x61`: the IPv6 endpoint expected and burst-punched
    /// beside the IPv4 one, not dialled; an IPv6-only pair's requester
    /// dials the IPv6 one; IPv6 punches only from the exact endpoint; none
    /// of it without IPv6 NAT-T of ours.
    #[test]
    fn a_0x61_with_an_ipv6_endpoint() {
        let t = Instant::now();
        let v6: std::net::SocketAddrV6 = "[2001:db8::7]:4672".parse().unwrap();
        let mut i = info(0x55, Some(5), 4672);
        i.peer_udp6 = Some(v6);
        let mut h = HolePunch {
            v6: true,
            ..Default::default()
        };
        assert!(h.request(5, t));
        let a = h.info(&i, |_| false, t);
        assert!(
            matches!(a, InfoAction::Dial { udp, udp6: Some(u6), .. } if udp.is_ipv4() && u6 == SocketAddr::V6(v6)),
            "{a:?}"
        );
        let mut sent = Vec::new();
        let mut at = t;
        while at < t + Duration::from_secs(1) {
            sent.extend(h.punches.due(at).into_iter().filter(|a| a.is_ipv6()));
            at += Duration::from_millis(25);
        }
        assert_eq!(sent.len(), 5, "a burst of five");
        // Its IPv6 endpoint dialled 2 s on, unless a stream came from the
        // IPv4 one (aMule-org #2946).
        assert_eq!(h.next_v6_fallback(), Some(t + V6_FALLBACK_AFTER));
        assert!(h.v6_fallbacks_due(t + Duration::from_secs(1)).is_empty());
        let d = h.v6_fallbacks_due(t + V6_FALLBACK_AFTER);
        assert_eq!(
            (d.len(), d[0].low_id, d[0].udp6),
            (1, 5, SocketAddr::V6(v6))
        );
        assert!(h.v6_fallbacks_due(t + V6_FALLBACK_AFTER).is_empty(), "once");
        let mut h2 = HolePunch {
            v6: true,
            ..Default::default()
        };
        assert!(h2.request(5, t));
        let InfoAction::Dial { udp: udp4, .. } = h2.info(&i, |_| false, t) else {
            panic!()
        };
        h2.connected(udp4, t + Duration::from_secs(1));
        assert!(
            h2.v6_fallbacks_due(t + V6_FALLBACK_AFTER).is_empty(),
            "the IPv4 stream came"
        );
        assert!(
            h.vouched("[2001:db8::7]:4673".parse().unwrap()).is_none(),
            "exact endpoint only"
        );
        assert!(h.punched(SocketAddr::V6(v6), t));
        // IPv6 only: no IPv4 endpoint.
        let mut only = info(0x66, Some(6), 0);
        only.peer_ip = Ipv4Addr::UNSPECIFIED;
        only.peer_udp6 = Some(v6);
        assert!(h.request(6, t));
        let a = h.info(&only, |_| false, t);
        assert!(
            matches!(a, InfoAction::Dial { udp, udp6: None, .. } if udp == SocketAddr::V6(v6)),
            "{a:?}"
        );
        // Without IPv6 NAT-T of ours, or an IPv6 refused: the IPv4 alone.
        let mut h = HolePunch::default();
        assert!(matches!(h.info(&only, |_| false, t), InfoAction::Drop(_)));
        let mut h = HolePunch {
            v6: true,
            ..Default::default()
        };
        let a = h.info(&i, |a| a.is_ipv6(), t);
        assert!(matches!(a, InfoAction::Punch { udp6: None, .. }), "{a:?}");
        let mut h = HolePunch {
            v6: true,
            ..Default::default()
        };
        let a = h.info(&i, |a| a.is_ipv4(), t);
        assert!(
            matches!(a, InfoAction::Drop(_)),
            "a refused IPv4 drops it, IPv6 or not: {a:?}"
        );
    }

    /// The handoff's refusals, and its schedule: at once, every 2 s, for
    /// 30 s; stopped by the requester's punch; replaced within a /64; at
    /// most eight.
    #[test]
    fn the_ipv6_handoff() {
        use ed2k_peer::natt::transport::{QUIC, UTP};
        let at: std::net::SocketAddrV6 = "[2a00:1450::5]:4672".parse().unwrap();
        assert_eq!(handoff_refusal(at, false, true, QUIC, false, false), None);
        assert!(handoff_refusal(
            std::net::SocketAddrV6::new(*at.ip(), 0, 0, 0),
            false,
            true,
            QUIC,
            false,
            false
        )
        .is_some());
        assert!(handoff_refusal(
            "[fe80::5]:4672".parse().unwrap(),
            false,
            true,
            QUIC,
            false,
            false
        )
        .is_some());
        assert!(handoff_refusal(at, true, true, QUIC, false, false).is_some());
        assert!(handoff_refusal(at, false, false, QUIC, false, false).is_some());
        assert_eq!(
            handoff_refusal(at, false, true, UTP, false, false),
            None,
            "uTP alone"
        );
        assert!(handoff_refusal(at, false, true, 0, false, false).is_some());
        assert!(
            handoff_refusal(at, false, true, QUIC, true, false).is_some(),
            "required, no key"
        );
        assert_eq!(handoff_refusal(at, false, true, QUIC, true, true), None);
        let t = Instant::now();
        let mut h = Handoffs::default();
        let k = Some(Md4Hash([1; 16]));
        h.start(at, k, t);
        assert_eq!(h.due(t), vec![(at, k)]);
        assert!(h.due(t + Duration::from_secs(1)).is_empty());
        assert_eq!(h.due(t + HANDOFF_EVERY).len(), 1);
        assert!(h.due(t + HANDOFF_FOR).is_empty(), "the window ended");
        h.start(at, k, t);
        let same64: std::net::SocketAddrV6 = "[2a00:1450::9]:4000".parse().unwrap();
        h.start(same64, None, t);
        assert_eq!(h.due(t), vec![(same64, None)], "replaced within its /64");
        h.stop(SocketAddr::V6(same64));
        assert!(h.due(t + HANDOFF_EVERY).is_empty(), "its stream came");
        // Its first punch brings one at once, a later one ends them
        // (aMule-org #2989).
        h.start(same64, None, t);
        assert_eq!(h.due(t).len(), 1);
        let p = t + Duration::from_millis(500);
        h.punched(SocketAddr::V6(same64), p);
        assert_eq!(h.due(p), vec![(same64, None)], "at once");
        h.punched(SocketAddr::V6(same64), p);
        assert!(
            h.due(p + HANDOFF_EVERY).is_empty(),
            "the second punch ends them"
        );
        for i in 0..10u16 {
            h.start(
                std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::new(0x2a00, 0x1450, i, 0, 0, 0, 0, 1),
                    4672,
                    0,
                    0,
                ),
                None,
                t + Duration::from_millis(i.into()),
            );
        }
        assert_eq!(h.due(t + Duration::from_millis(20)).len(), MAX_HANDOFFS);
    }

    /// From a forwarded request's bytes: the requester's IPv6 element
    /// read, the endpoint vouched with its key, five IPv6 punches, the
    /// handoff owed, its frame naming both transports; a uTP-only requester
    /// gets one too (aMule-org #2963), one sharing neither none.
    #[test]
    fn a_handoff_from_a_forwarded_request() {
        use ed2k_peer::natt::{handoff_frame, transport, Rendezvous};
        let v6: std::net::SocketAddrV6 = "[2a00:1450::5]:4672".parse().unwrap();
        let sent = Rendezvous {
            user_hash: Md4Hash([0x44; 16]),
            connect_options: 0x41,
            file: Md4Hash([0x55; 16]),
            tail: Some((Ipv4Addr::UNSPECIFIED, 0, 2)),
            requester_udp6: Some(v6),
        };
        let request = Rendezvous::parse(&sent.ping()).unwrap();
        let t = Instant::now();
        let mut h = HolePunch::default();
        let served = served_natt_transports(true, true);
        assert_eq!(
            h.serve_handoff(&request, |_| false, true, served, false, t),
            Ok((v6, Some(Md4Hash([0x44; 16]))))
        );
        assert_eq!(
            h.vouched(SocketAddr::V6(v6)).and_then(|(_, v)| v.key()),
            Some(Md4Hash([0x44; 16]))
        );
        let mut punches = Vec::new();
        let mut at = t;
        while at < t + Duration::from_secs(1) {
            punches.extend(h.punches.due(at));
            at += Duration::from_millis(25);
        }
        assert_eq!(punches, vec![SocketAddr::V6(v6); 5]);
        assert_eq!(h.handoffs.due(t), vec![(v6, Some(Md4Hash([0x44; 16])))]);
        let f = handoff_frame(
            7,
            Md4Hash([0x11; 16]),
            served,
            4662,
            Some("2a00:1450::9".parse().unwrap()),
        );
        assert_eq!(
            (&f[..4], f[2 + 22]),
            (
                &[0xB2u8, 0x11, 1, 0x07][..],
                transport::QUIC | transport::UTP
            )
        );
        let utp_only = Rendezvous {
            connect_options: 0x81,
            tail: Some((Ipv4Addr::UNSPECIFIED, 0, 1)),
            ..request
        };
        let mut h = HolePunch::default();
        assert!(h
            .serve_handoff(&utp_only, |_| false, true, served, false, t)
            .is_ok());
        let mut h = HolePunch::default();
        let quic_only = served_natt_transports(false, true);
        assert!(h
            .serve_handoff(&utp_only, |_| false, true, quic_only, false, t)
            .is_err());
        assert!(
            h.serve_handoff(&request, |_| false, false, served, false, t)
                .is_err(),
            "no IPv6 of ours"
        );
    }
}

#[cfg(test)]
mod e2e {
    use super::*;
    use crate::udp_port::UdpPort;
    use remule_core::download_queue::UdpOut;
    use remule_net::utp::UtpCarrier;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    struct Side {
        port: Arc<UdpPort>,
        utp: Arc<UtpCarrier>,
        hash: Md4Hash,
        udp_in: mpsc::UnboundedReceiver<crate::udp_port::Ed2kDatagram>,
    }

    async fn side(hash: Md4Hash) -> Side {
        let (utp, mut out) = UtpCarrier::new(0).unwrap();
        let utp = Arc::new(utp);
        let (tx, udp_in) = mpsc::unbounded_channel();
        let port = Arc::new(
            UdpPort::bind(
                &Default::default(),
                0,
                hash,
                tx,
                Arc::default(),
                Arc::default(),
                Some(utp.clone()),
            )
            .await
            .unwrap(),
        );
        let (p, u) = (port.clone(), utp.clone());
        tokio::spawn(async move {
            while let Some((dg, to)) = out.recv().await {
                p.send_utp(&dg, to, u.key_of(to), Some(Ipv4Addr::LOCALHOST), false)
                    .await;
            }
        });
        Side {
            port,
            utp,
            hash,
            udp_in,
        }
    }

    fn info_for(peer: &Side, peer_id: Option<u32>) -> HolePunchInfo {
        HolePunchInfo {
            peer_ip: Ipv4Addr::LOCALHOST,
            tcp_port: 4662,
            udp_port: peer.port.port,
            user_hash: peer.hash,
            role: 0,
            peer_id,
            peer_crypt: Some(0x01),
            own_udp: None,
            peer_udp6: None,
        }
    }

    /// Send what `h` owes now, obfuscated with the vouched hash, as the
    /// daemon does.
    async fn send_punches(h: &mut HolePunch, s: &Side) {
        for to in h.punches.due(Instant::now()) {
            let key = h.vouched(to).and_then(|(_, v)| v.hash);
            let SocketAddr::V4(to) = to else { continue };
            let punch = UdpOut {
                to,
                payload: vec![0xC5, 0xA1],
                obfuscate_for: key,
            };
            s.port.send_ed2k(&punch, Some(Ipv4Addr::LOCALHOST)).await;
        }
    }

    /// Two client UDP ports on 127.0.0.1, a `0x61` given each: the punches
    /// cross as obfuscated `OP_HOLEPUNCH`, each ending the other's
    /// schedule; the requester dials over uTP in NAT-T frames; the target,
    /// whose peer connected, owes no dial-back.
    #[tokio::test]
    async fn a_hole_punch_between_two_ports() {
        let (mut a, mut b) = (
            side(Md4Hash([0xA1; 16])).await,
            side(Md4Hash([0xB2; 16])).await,
        );
        let (mut ha, mut hb) = (HolePunch::default(), HolePunch::default());
        let t = Instant::now();
        assert!(ha.request(5, t));
        let da = ha.info(&info_for(&b, Some(5)), |_| false, t);
        let db = hb.info(&info_for(&a, Some(9)), |_| false, t);
        let InfoAction::Dial {
            udp: to_b, hash, ..
        } = da
        else {
            panic!("{da:?}")
        };
        assert_eq!(hash, b.hash);
        assert!(matches!(db, InfoAction::Punch { .. }));
        for (s, peer) in [(&a, &b), (&b, &a)] {
            let at = SocketAddr::from((Ipv4Addr::LOCALHOST, peer.port.port));
            s.utp.expect(at.ip(), Duration::from_secs(180));
            s.utp.key(at, peer.hash);
        }
        // The punches, until each side got the other's.
        let (mut a_got, mut b_got) = (false, false);
        let until = Instant::now() + Duration::from_secs(5);
        while !(a_got && b_got) && Instant::now() < until {
            send_punches(&mut ha, &a).await;
            send_punches(&mut hb, &b).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            while let Ok(d) = a.udp_in.try_recv() {
                assert!(d.obfuscated, "punches go obfuscated with the vouched hash");
                a_got |=
                    d.payload == [0xC5, 0xA1] && ha.punched(SocketAddr::V4(d.from), Instant::now());
            }
            while let Ok(d) = b.udp_in.try_recv() {
                b_got |=
                    d.payload == [0xC5, 0xA1] && hb.punched(SocketAddr::V4(d.from), Instant::now());
            }
        }
        assert!(a_got && b_got);
        assert!(!ha.punches.runs(to_b, Instant::now()));
        // The requester dials; the target takes the stream.
        let accept = tokio::spawn({
            let u = b.utp.clone();
            async move { u.accept().await.unwrap() }
        });
        let mut s = a.utp.dial(to_b).await.unwrap();
        let (mut r, syn_obfuscated) = accept.await.unwrap();
        assert!(syn_obfuscated);
        hb.connected(r.remote_addr(), Instant::now());
        s.write_all(b"punched").await.unwrap();
        let mut got = [0u8; 7];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"punched");
        assert!(hb
            .dial_backs_due(Instant::now() + DIAL_BACK_AFTER)
            .is_empty());
        assert!(b.utp.syn_from(Ipv4Addr::LOCALHOST.into(), DIAL_BACK_AFTER));
    }

    fn forward(requester_id: u32, port: u16, hash: Option<Md4Hash>) -> NatCallbackForward {
        NatCallbackForward {
            ip: Ipv4Addr::new(192, 0, 2, 9),
            udp_port: port,
            requester_id,
            crypt: hash.map(|_| 0x01),
            user_hash: hash,
        }
    }

    /// A NAT callback forward's plan: the target dials back keyed with the
    /// hash, or plainly without one; the target's reverse to our request
    /// dials our source by that LowID and asks no reverse; nothing under
    /// required obfuscation without a hash; a forward while its rendezvous
    /// runs asks the reverse only. A hashless endpoint's punch is still
    /// taken as the peer's.
    #[test]
    fn a_forwards_plan() {
        let t = Instant::now();
        let ep: SocketAddr = "192.0.2.9:4672".parse().unwrap();
        let h = Md4Hash([0x33; 16]);
        let mut n = HolePunch::default();
        let p = n.plan_forward(&forward(41, 4672, Some(h)), false, |_| false, t);
        assert_eq!(
            p,
            ForwardPlan {
                expect: Some((ep, Some(h))),
                dial: Some(ForwardDial::Back {
                    udp: ep,
                    hash: h,
                    crypt: 0x01
                }),
                reverse: Some(41),
                dropped: None,
            }
        );
        assert_eq!(
            n.vouched(ep).and_then(|(_, v)| v.key()),
            Some(h),
            "punches keyed"
        );
        let later = t + Duration::from_secs(11);
        let p = n.plan_forward(&forward(41, 4672, Some(h)), false, |_| false, later);
        assert_eq!((p.dial, p.reverse), (None, Some(41)));

        let mut n = HolePunch::default();
        let p = n.plan_forward(&forward(42, 4672, None), false, |_| false, t);
        assert_eq!(p.expect, Some((ep, None)));
        assert_eq!(
            p.dial,
            Some(ForwardDial::Back {
                udp: ep,
                hash: Md4Hash([0; 16]),
                crypt: 0
            })
        );
        assert!(
            n.punched("192.0.2.9:5000".parse().unwrap(), t),
            "a hashless endpoint's punch"
        );
        assert!(!n.punches.runs(ep, t));

        let mut n = HolePunch::default();
        assert!(n
            .plan_forward(&forward(42, 4672, None), true, |_| false, t)
            .dial
            .is_none());

        let mut n = HolePunch::default();
        assert!(n.callback.request(7, t));
        let p = n.plan_forward(&forward(7, 4672, Some(h)), false, |_| false, t);
        assert_eq!(
            (p.dial, p.reverse),
            (
                Some(ForwardDial::Source {
                    low_id: 7,
                    udp: ep,
                    hash: h,
                    crypt: Some(0x01)
                }),
                None
            )
        );
    }

    /// The Kad buddy rendezvous between two ports: the requester expects
    /// and punches the source; the served side (its buddy having
    /// forwarded the request) punches back; the requester dials on that
    /// punch and the served side takes the stream; the served side owes
    /// no dial-back. A failure frame from the source ends another attempt.
    #[tokio::test]
    async fn a_kad_buddy_rendezvous_between_two_ports() {
        use crate::kad_rendezvous::{Due, Target};
        use ed2k_peer::natt::transport;
        let (mut a, mut b) = (
            side(Md4Hash([0xA1; 16])).await,
            side(Md4Hash([0xB2; 16])).await,
        );
        let (mut ha, mut hb) = (HolePunch::default(), HolePunch::default());
        let t = Instant::now();
        let to_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, b.port.port);
        let to_a = SocketAddr::from((Ipv4Addr::LOCALHOST, a.port.port));
        // The requester.
        let target = Target {
            user_hash: b.hash,
            udp: to_b,
            crypt: 0x01,
            buddy: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4672),
            buddy_id: [0xB0; 16],
            file: Md4Hash([0xF1; 16]),
            direct: None,
        };
        assert!(ha.kad.start(target, t));
        ha.expect_kad(SocketAddr::V4(to_b), b.hash, 0x01, t);
        a.utp
            .expect(to_b.ip().to_owned().into(), Duration::from_secs(180));
        a.utp.key(SocketAddr::V4(to_b), b.hash);
        assert_eq!(ha.kad.due(t), vec![Due::Send(target)]);
        // The served side, the forwarded request taken.
        let served = hb.serve(
            to_a,
            transport::UTP,
            served_natt_transports(true, false),
            a.hash,
            0x01,
            |_| false,
            t,
        );
        assert_eq!(served, ServedAction::Punch(to_a));
        b.utp.expect(to_a.ip(), Duration::from_secs(180));
        b.utp.key(to_a, a.hash);
        // Punches cross; the requester's first one from b names its dial.
        let mut dial = None;
        let until = Instant::now() + Duration::from_secs(5);
        while dial.is_none() && Instant::now() < until {
            send_punches(&mut ha, &a).await;
            send_punches(&mut hb, &b).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            while let Ok(d) = a.udp_in.try_recv() {
                if d.payload == [0xC5, 0xA1] {
                    ha.punched(SocketAddr::V4(d.from), Instant::now());
                    if let Some(Due::Dial { udp, .. }) = ha.kad.punched(SocketAddr::V4(d.from)) {
                        dial = Some(udp);
                    }
                }
            }
            while let Ok(d) = b.udp_in.try_recv() {
                if d.payload == [0xC5, 0xA1] {
                    hb.punched(SocketAddr::V4(d.from), Instant::now());
                }
            }
        }
        let dial = dial.expect("the source punched back");
        assert_eq!(dial, SocketAddr::V4(to_b));
        let accept = tokio::spawn({
            let u = b.utp.clone();
            async move { u.accept().await.unwrap() }
        });
        let mut s = a.utp.dial(dial).await.unwrap();
        let (mut r, syn_obfuscated) = accept.await.unwrap();
        assert!(syn_obfuscated);
        s.write_all(b"rendezvous").await.unwrap();
        let mut got = [0u8; 10];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"rendezvous");
        ha.kad.connected(dial);
        assert!(
            hb.dial_backs_due(Instant::now() + DIAL_BACK_AFTER)
                .is_empty(),
            "the requester dials"
        );
        // A failure frame from a source ends its attempt.
        let mut other = target;
        other.user_hash = Md4Hash([0xC3; 16]);
        other.udp = SocketAddrV4::new(Ipv4Addr::LOCALHOST, b.port.port);
        assert!(ha.kad.start(other, t));
        let f = UdpOut {
            to: SocketAddrV4::new(Ipv4Addr::LOCALHOST, a.port.port),
            payload: ed2k_peer::natt::failure_frame(
                [0xC3; 16],
                ed2k_peer::natt::failure::NO_SHARED_TRANSPORT,
            ),
            obfuscate_for: Some(a.hash),
        };
        b.port.send_ed2k(&f, Some(Ipv4Addr::LOCALHOST)).await;
        let got = tokio::time::timeout(Duration::from_secs(2), a.udp_in.recv())
            .await
            .unwrap()
            .unwrap();
        let (ty, p) = ed2k_peer::natt::split(&got.payload).unwrap();
        assert_eq!(ty, ed2k_peer::natt::frame::FAILED);
        let (id, reason) = ed2k_peer::natt::parse_failure(p).unwrap();
        assert!(ha
            .kad
            .failure(SocketAddr::V4(got.from), id, reason, Instant::now()));
        assert!(ha.kad.endpoint_of(&Md4Hash([0xC3; 16])).is_none());
    }

    /// QUIC between two real client UDP ports: the frames go through the
    /// ports (0xB2 0x01, obfuscated with the peer's hash), the dialled side
    /// expects the dialler, and the proofs name each other.
    #[tokio::test]
    async fn quic_between_two_ports() {
        use remule_net::quic::QuicCarrier;
        let sides = [Md4Hash([0xA1; 16]), Md4Hash([0xB2; 16])];
        let mut ports = Vec::new();
        let mut carriers = Vec::new();
        for h in sides {
            let s = side(h).await;
            let (q, mut out) = QuicCarrier::new(s.port.port, h).unwrap();
            let q = Arc::new(q);
            s.port.set_quic(Some(q.clone()));
            let (p, keys) = (s.port.clone(), s.utp.clone());
            tokio::spawn(async move {
                while let Some((dg, to)) = out.recv().await {
                    p.send_quic(&dg, to, keys.key_of(to), Some(Ipv4Addr::LOCALHOST), false)
                        .await;
                }
            });
            ports.push(s);
            carriers.push(q);
        }
        let at = |i: usize| SocketAddr::from((Ipv4Addr::LOCALHOST, ports[i].port.port));
        for (i, j) in [(0, 1), (1, 0)] {
            ports[i].utp.key(at(j), sides[j]);
        }
        carriers[1].expect(at(0), Some(sides[0]), Duration::from_secs(180));
        let accept = tokio::spawn({
            let q = carriers[1].clone();
            async move { q.accept().await.unwrap() }
        });
        let mut s = carriers[0].dial(at(1), sides[1]).await.unwrap();
        let mut r = accept.await.unwrap();
        assert_eq!(r.peer_hash(), sides[0]);
        s.write_all(b"over quic").await.unwrap();
        let mut got = [0u8; 9];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"over quic");
    }

    /// CAPS over two real client UDP ports: obfuscated with the recipient's
    /// hash; not answered before a rendezvous announced the sender; then
    /// answered, the ACK taken, the peer known to serve QUIC.
    #[tokio::test]
    async fn caps_between_two_ports() {
        use ed2k_peer::natt::{caps, frame};
        use remule_core::quic_caps::{Quic, QuicCaps};
        let (mut a, mut b) = (
            side(Md4Hash([0xA1; 16])).await,
            side(Md4Hash([0xB2; 16])).await,
        );
        let at_a = SocketAddr::from((Ipv4Addr::LOCALHOST, a.port.port));
        let at_b = SocketAddr::from((Ipv4Addr::LOCALHOST, b.port.port));
        let (mut ca, mut cb) = (QuicCaps::default(), QuicCaps::default());
        let mut hb = HolePunch::default();
        let t = Instant::now();
        let send = |port: &Arc<UdpPort>,
                    to: SocketAddr,
                    ty: u8,
                    f: ed2k_peer::natt::Eaqc,
                    key: Md4Hash| {
            let port = port.clone();
            async move {
                let SocketAddr::V4(to) = to else {
                    unreachable!()
                };
                let out = UdpOut {
                    to,
                    payload: ed2k_peer::natt::frame(ty, &f.encode()),
                    obfuscate_for: Some(key),
                };
                port.send_ed2k(&out, Some(Ipv4Addr::LOCALHOST)).await;
            }
        };
        for round in 0..2 {
            let req = ca.request(at_b, b.hash, a.hash, caps::UTP | caps::QUIC, t);
            send(&a.port, at_b, frame::CAPS, req, b.hash).await;
            let got = tokio::time::timeout(Duration::from_secs(2), b.udp_in.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(got.obfuscated);
            let (ty, body) = ed2k_peer::natt::split(&got.payload).unwrap();
            let announced = hb.vouched(SocketAddr::V4(got.from)).is_some();
            let o = caps_frame(
                &mut cb,
                ty,
                body,
                SocketAddr::V4(got.from),
                b.hash,
                caps::UTP | caps::QUIC,
                announced,
                false,
                t,
            );
            if round == 0 {
                assert_eq!(o, CapsOutcome::Drop, "nobody announced it");
                // A rendezvous announces it.
                hb.serve(at_a, 0x80, 0xC0, a.hash, 0x01, |_| false, t);
                continue;
            }
            let CapsOutcome::Reply(ack) = o else {
                panic!("{o:?}")
            };
            send(&b.port, at_a, frame::CAPS_ACK, ack, a.hash).await;
            let back = tokio::time::timeout(Duration::from_secs(2), a.udp_in.recv())
                .await
                .unwrap()
                .unwrap();
            let (ty, body) = ed2k_peer::natt::split(&back.payload).unwrap();
            assert_eq!(
                caps_frame(
                    &mut ca,
                    ty,
                    body,
                    SocketAddr::V4(back.from),
                    a.hash,
                    0xC0,
                    false,
                    false,
                    t
                ),
                CapsOutcome::Taken
            );
            assert_eq!(ca.quic(&b.hash, t), Quic::Compatible);
        }
    }

    /// QUIC between two dual-stack client UDP ports over IPv6 (loopback):
    /// the frames leave from the pinned IPv6 source, obfuscated with the
    /// 35-byte IPv6 key, and the stream comes up; a punch over IPv6 reaches
    /// the client's IPv6 channel.
    #[tokio::test]
    async fn quic_over_ipv6_between_two_ports() {
        use remule_net::quic::QuicCarrier;
        let egress = remule_net::Egress {
            dual_stack: true,
            ..Default::default()
        };
        egress.ipv6_source.set(Some(std::net::Ipv6Addr::LOCALHOST));
        let sides = [Md4Hash([0xA1; 16]), Md4Hash([0xB2; 16])];
        let mut ports = Vec::new();
        let mut carriers = Vec::new();
        let mut v6 = Vec::new();
        for h in sides {
            let (tx, _rx) = mpsc::unbounded_channel();
            let Ok(port) =
                UdpPort::bind(&egress, 0, h, tx, Arc::default(), Arc::default(), None).await
            else {
                return;
            };
            if port.natt_source_v6().is_none() {
                return; // no dual-stack socket here
            }
            let port = Arc::new(port);
            let (q, mut out) = QuicCarrier::new(port.port, h).unwrap();
            let q = Arc::new(q);
            port.set_quic(Some(q.clone()));
            let (vtx, vrx) = mpsc::unbounded_channel();
            port.set_v6_in(Some(vtx));
            v6.push(vrx);
            let p = port.clone();
            let peer_of = sides[(ports.len() + 1) % 2];
            tokio::spawn(async move {
                while let Some((dg, to)) = out.recv().await {
                    p.send_quic(&dg, to, Some(peer_of), None, true).await;
                }
            });
            ports.push(port);
            carriers.push(q);
        }
        let at = |i: usize| SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, ports[i].port));
        carriers[1].expect(at(0), Some(sides[0]), Duration::from_secs(60));
        let accept = tokio::spawn({
            let q = carriers[1].clone();
            async move { q.accept().await.unwrap() }
        });
        let mut s = carriers[0].dial(at(1), sides[1]).await.unwrap();
        let mut r = accept.await.unwrap();
        assert_eq!(r.remote_addr(), at(0));
        s.write_all(b"v6 quic").await.unwrap();
        let mut got = [0u8; 7];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"v6 quic");
        // A punch over IPv6, obfuscated, to the client.
        let SocketAddr::V6(to) = at(1) else {
            unreachable!()
        };
        assert!(
            ports[0]
                .send_v6(&[0xC5, 0xA1], to, Some(sides[1]), true)
                .await
        );
        let (from, plain, obfuscated) = tokio::time::timeout(Duration::from_secs(2), v6[1].recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (SocketAddr::V6(from), plain.as_slice(), obfuscated),
            (at(0), &[0xC5u8, 0xA1][..], true)
        );
        assert!(
            !ports[0].send_v6(&[0xC5, 0xA1], to, None, true).await,
            "never plain under require"
        );
    }

    /// An IPv6-only hole punch between two dual-stack client UDP ports
    /// (loopback): each side takes the 0x61 naming the other's IPv6
    /// endpoint, bursts its punches from the pinned source, takes the
    /// other's punch, and the requester dials over QUIC.
    #[tokio::test]
    async fn an_ipv6_hole_punch_between_two_ports() {
        use remule_net::quic::QuicCarrier;
        let egress = remule_net::Egress {
            dual_stack: true,
            ..Default::default()
        };
        egress.ipv6_source.set(Some(std::net::Ipv6Addr::LOCALHOST));
        let hashes = [Md4Hash([0xA1; 16]), Md4Hash([0xB2; 16])];
        let mut ports = Vec::new();
        let mut carriers = Vec::new();
        let mut v6 = Vec::new();
        for (n, h) in hashes.into_iter().enumerate() {
            let (tx, _rx) = mpsc::unbounded_channel();
            let Ok(port) =
                UdpPort::bind(&egress, 0, h, tx, Arc::default(), Arc::default(), None).await
            else {
                return;
            };
            if port.natt_source_v6().is_none() {
                return;
            }
            let port = Arc::new(port);
            let (q, mut out) = QuicCarrier::new(port.port, h).unwrap();
            let q = Arc::new(q);
            port.set_quic(Some(q.clone()));
            let (vtx, vrx) = mpsc::unbounded_channel();
            port.set_v6_in(Some(vtx));
            v6.push(vrx);
            let p = port.clone();
            let peer = hashes[1 - n];
            tokio::spawn(async move {
                while let Some((dg, to)) = out.recv().await {
                    p.send_quic(&dg, to, Some(peer), None, true).await;
                }
            });
            ports.push(port);
            carriers.push(q);
        }
        let at6 = |i: usize| {
            std::net::SocketAddrV6::new(std::net::Ipv6Addr::LOCALHOST, ports[i].port, 0, 0)
        };
        let t = Instant::now();
        let mut hs = [
            HolePunch {
                v6: true,
                ..Default::default()
            },
            HolePunch {
                v6: true,
                ..Default::default()
            },
        ];
        assert!(hs[0].request(5, t));
        for (i, me) in [(0usize, 1usize), (1, 0)] {
            let info = HolePunchInfo {
                peer_ip: Ipv4Addr::UNSPECIFIED,
                tcp_port: 0,
                udp_port: 0,
                user_hash: hashes[me],
                role: 0,
                peer_id: Some(if i == 0 { 5 } else { 9 }),
                peer_crypt: Some(0x01),
                own_udp: None,
                peer_udp6: Some(at6(me)),
            };
            let a = hs[i].info(&info, |_| false, t);
            assert!(
                matches!(a, InfoAction::Dial { .. } | InfoAction::Punch { .. }),
                "{a:?}"
            );
            carriers[i].expect(
                SocketAddr::V6(at6(me)),
                Some(hashes[me]),
                Duration::from_secs(60),
            );
        }
        // The bursts, from the pinned source, keyed; each takes the other's.
        let (mut got0, mut got1) = (false, false);
        let until = Instant::now() + Duration::from_secs(3);
        while !(got0 && got1) && Instant::now() < until {
            for i in 0..2 {
                for to in hs[i].punches.due(Instant::now()) {
                    let SocketAddr::V6(to6) = to else {
                        panic!("an IPv4 punch")
                    };
                    let key = hs[i].vouched(to).and_then(|(_, v)| v.key());
                    assert!(ports[i].send_v6(&[0xC5, 0xA1], to6, key, true).await);
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            while let Ok((from, plain, ob)) = v6[0].try_recv() {
                got0 |= plain == [0xC5, 0xA1]
                    && ob
                    && hs[0].punched(SocketAddr::V6(from), Instant::now());
            }
            while let Ok((from, plain, ob)) = v6[1].try_recv() {
                got1 |= plain == [0xC5, 0xA1]
                    && ob
                    && hs[1].punched(SocketAddr::V6(from), Instant::now());
            }
        }
        assert!(got0 && got1, "both bursts arrived");
        let accept = tokio::spawn({
            let q = carriers[1].clone();
            async move { q.accept().await.unwrap() }
        });
        let mut s = carriers[0]
            .dial(SocketAddr::V6(at6(1)), hashes[1])
            .await
            .unwrap();
        let mut r = accept.await.unwrap();
        s.write_all(b"punched v6").await.unwrap();
        let mut g = [0u8; 10];
        r.read_exact(&mut g).await.unwrap();
        assert_eq!(&g, b"punched v6");
    }
}
