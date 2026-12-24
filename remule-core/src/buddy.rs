// SPDX-License-Identifier: GPL-2.0-or-later
//! Kad buddies, the TCP side (`CClientList`'s buddy, the `KS_*_BUDDY`
//! states, `CBuddyLiveness`, `OP_CALLBACK`, `OP_BUDDYPING`), without IO.
//!
//! A firewalled client cannot be connected to, so it keeps a TCP
//! connection open to a node that can be (its buddy), found through Kad
//! ([`ed2k_kad::Event::BuddyOffer`]). Someone who wants it to connect asks
//! the buddy over Kad (`KADEMLIA_CALLBACK_REQ`); the buddy passes that on
//! (`OP_CALLBACK`) and the firewalled client connects to the asker.
//!
//! Both halves are here: our own buddy when we are firewalled (one at a
//! time: the first offer is taken), and those we serve when we are open
//! (up to `KadMaxServedBuddies`, one an IP: Kad offers only while a slot
//! is free, aMule-org #2457). Either link
//! stays up while packets come: the firewalled side pings every ten
//! minutes, the buddy answers (at most every three), and 25 minutes of
//! silence end it. A link that has not come up two minutes after the offer
//! or the request is given up.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use ed2k_codec::Packet;
use ed2k_peer::packets::{buddy_ping, buddy_pong, callback};
use ed2k_peer::{BuddyCallback, Hello, PeerPacket};
use ed2k_types::{Md4Hash, UInt128};

use crate::download_queue::{Action, ConnId, Report};

/// `CBuddyLiveness::RequestTimeout`: a link that has not come up.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// `KadMaxServedBuddies`: its default and range (aMule-org #2457).
pub const DEFAULT_MAX_SERVED: usize = 8;
pub const MIN_SERVED: usize = 4;
pub const MAX_SERVED: usize = 16;
/// `EffectiveServedBuddyLimit`: the `KadMaxServedBuddies` setting, 4 to
/// 16, capped at a tenth of `MaxConnections` since each served node holds
/// a connection; never fewer than one, the stock count.
pub fn effective_served_limit(setting: usize, max_connections: usize) -> usize {
    setting
        .clamp(MIN_SERVED, MAX_SERVED)
        .min(max_connections / 10)
        .max(1)
}

/// One callback request a minute from a sender for each buddy we serve
/// (aMule-org #2457).
pub const CALLBACK_ASK_EVERY: Duration = Duration::from_secs(60);
/// `ServedBuddyRelayBytesPerMinute`: what one served buddy is passed on in
/// a minute; a busy node needs a few KB (aMule-org #2457).
pub const RELAY_BYTES_PER_MINUTE: u64 = 64 * 1024;
/// `MaxReaskRelaySize`: the largest `OP_REASKCALLBACKUDP` after its
/// opcode: buddy ID, file hash, part count, a bit for each of 65,535 parts
/// and the complete sources.
pub const MAX_REASK_RELAY_SIZE: usize = 8228;
/// `PingInterval`
pub const PING_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// `IncomingPingInterval`: pings answered at most this often.
pub const INCOMING_PING_INTERVAL: Duration = Duration::from_secs(3 * 60);
/// A Kad buddy rendezvous request to the source whose buddy is at `buddy`
/// (`buddy_id` as its record has it), for `file`: an
/// `OP_REASKCALLBACKUDP`, plain as a reask through a buddy is (the record
/// names the buddy, not a key), naming our hash, our connect options with
/// the NAT-T transports we serve (no endpoint hint asked), and a tail
/// with our public IPv4 (zeros while unknown), our UDP port and the
/// transport we prefer; `udp6`, our IPv6 NAT-T source and port, asks the
/// source for an IPv6 handoff (the `0x01` element, aMule-org #2934).
#[allow(clippy::too_many_arguments)]
pub fn rendezvous_request(
    buddy: SocketAddrV4,
    buddy_id: [u8; 16],
    file: Md4Hash,
    ours: Md4Hash,
    connect_options: u8,
    served: u8,
    public_ip: Option<Ipv4Addr>,
    udp_port: u16,
    udp6: Option<std::net::SocketAddrV6>,
) -> crate::download_queue::UdpOut {
    let request = ed2k_peer::natt::Rendezvous {
        user_hash: ours,
        // An endpoint hint asked of the buddy (aMule-org #2663).
        connect_options: (connect_options & 0x07) | served | ed2k_peer::natt::ASKS_ENDPOINT_HINT,
        file,
        // The tail names QUIC (2) when we serve it, else uTP (1).
        tail: Some((
            public_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
            udp_port,
            if served & ed2k_peer::natt::transport::QUIC != 0 {
                2
            } else {
                1
            },
        )),
        requester_udp6: udp6,
    };
    // We read the served node's block after a hint (aMule-org #2989).
    let mut ping = request.ping();
    ping.extend_from_slice(&[ed2k_peer::natt::EXT_READS_HINT_BLOCK, 0]);
    let relayed = ed2k_peer::udp::UdpPacket::ReaskCallbackUdp { buddy_id, ping };
    crate::download_queue::UdpOut {
        to: buddy,
        payload: relayed.to_datagram(0),
        obfuscate_for: None,
    }
}

/// A refresh this soon after a hint sends it again.
pub const HINT_AGAIN_WITHIN: Duration = Duration::from_secs(3);

/// An endpoint hint sent ([`Buddies::refreshed`]).
#[derive(Debug, Clone)]
struct RecentHint {
    /// The served node it names.
    served: Md4Hash,
    to: SocketAddrV4,
    hint: ed2k_peer::natt::EndpointHint,
    /// Its request had a `0x03`: the block follows.
    reads_block: bool,
    /// Its request named the requester's IPv6: a `0x02` may follow.
    v6: bool,
    obfuscate_for: Option<Md4Hash>,
    at: Instant,
}

impl RecentHint {
    /// The hint, with the served block for a requester that reads one,
    /// and one punch.
    fn actions(&self, block: &[u8]) -> Vec<Action> {
        let mut hint = self.hint.to_datagram();
        if self.reads_block {
            hint.extend(ed2k_peer::natt::hint_block(block, self.v6));
        }
        [hint, vec![0xC5, 0xA1]]
            .into_iter()
            .map(|payload| {
                Action::SendUdp(crate::download_queue::UdpOut {
                    to: self.to,
                    payload,
                    obfuscate_for: self.obfuscate_for,
                })
            })
            .collect()
    }
}

/// A failure frame goes to an address at most this often.
pub const FAILURE_EVERY: Duration = Duration::from_secs(3);
/// `ReceiveTimeout`: silence that ends a link.
pub const RECEIVE_TIMEOUT: Duration = Duration::from_secs(25 * 60);

pub use ed2k_kad::search::{buddy_id_other_layout as other_layout, same_buddy_id};

#[derive(Debug, Clone)]
struct Link {
    conn: ConnId,
    addr: SocketAddrV4,
    /// Its Kad port (ours: published with our sources).
    kad_port: u16,
    /// Its client UDP port, from its hello.
    udp_port: u16,
    user_hash: Md4Hash,
    /// The hellos are done (`KS_CONNECTED_BUDDY`).
    up: bool,
    since: Instant,
    last_received: Instant,
    next_ping: Instant,
    last_incoming_ping: Option<Instant>,
    /// The NAT-T transports a node we serve declared in its `0x51`.
    transports: u8,
    /// The UDP port its `0x51` or last refresh came from: what an
    /// endpoint hint names (0: not known).
    natt_port: u16,
    /// Its hello's crypt bits (supports, requests, requires).
    crypt: u8,
    /// The block after its last refresh (aMule-org #2989).
    block: Vec<u8>,
    /// Our buddy relays a callback's crypt fields (bit 12 of its hello's
    /// `CT_MOD_MISCOPTIONS`, aMule-org #2952).
    relays_crypt: bool,
}

impl Link {
    fn new(conn: ConnId, addr: SocketAddrV4, user_hash: Md4Hash, now: Instant) -> Self {
        Link {
            conn,
            addr,
            kad_port: 0,
            udp_port: 0,
            user_hash,
            up: false,
            since: now,
            last_received: now,
            next_ping: now + PING_INTERVAL,
            last_incoming_ping: None,
            transports: 0,
            relays_crypt: false,
            natt_port: 0,
            crypt: 0,
            block: Vec::new(),
        }
    }

    fn renew(&mut self, now: Instant) {
        self.last_received = now;
        self.next_ping = now + PING_INTERVAL;
    }
}

/// A firewalled node we offered to serve, not connected yet
/// (`KS_INCOMING_BUDDY`).
#[derive(Debug, Clone)]
struct Expected {
    buddy_id: UInt128,
    user_hash: Md4Hash,
    ip: Ipv4Addr,
    transports: u8,
    /// The UDP port its `0x51` came from (0: not known).
    udp_port: u16,
    until: Instant,
}

/// What our buddy passes on for the upload side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForUploader {
    /// `OP_CALLBACK`: connect to `addr`, who wants `file` from us.
    CallBack {
        addr: SocketAddrV4,
        file: Md4Hash,
        /// The requester's connect options and user hash, when our buddy
        /// passed them on (aMule-org #2952).
        requester: Option<ed2k_types::kad::CallbackRequester>,
    },
    /// An `0xAD` brought the crypt fields of a callback we dialled plain
    /// within [`CALLBACK_CRYPT_FRESH`]: dial `addr` again with them, unless
    /// the requester is connected by then (aMule-org #2952).
    CallBackAgain {
        addr: SocketAddrV4,
        file: Md4Hash,
        requester: ed2k_types::kad::CallbackRequester,
    },
    /// `OP_REASKCALLBACKTCP`: a reask from `from`, answered over UDP there
    /// as an `OP_REASKFILEPING` would be; `datagram` is that ping.
    Reask {
        from: SocketAddrV4,
        datagram: Vec<u8>,
    },
    /// A Kad buddy rendezvous request our buddy forwarded: the requester
    /// at `from` (the endpoint the buddy saw) will dial us; punch it.
    Rendezvous {
        from: SocketAddrV4,
        request: ed2k_peer::natt::Rendezvous,
    },
}

/// `CBuddyStats`, the part the links count: the buddy we serve and our
/// own, and what went through them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuddyStats {
    /// Offers made over Kad whose node never connected in time.
    pub offers_expired: u64,
    /// Offers withdrawn: other nodes took every slot first.
    pub offers_superseded: u64,
    /// Offers dropped: the node linked through another offer.
    pub offers_duplicate: u64,
    /// Offers dropped for a newer request: as many were pending as we
    /// serve (aMule-org #2457).
    pub offers_evicted: u64,
    /// Buddies we started serving.
    pub served_started: u64,
    /// Keyed `0x51` refreshes from nodes we serve (`RefreshServedBuddy`,
    /// aMule-org #2457).
    pub served_refreshed: u64,
    /// Callback requests and reasks not passed on whose BuddyID is of a
    /// buddy that left (aMule-org #2443).
    pub relays_for_departed: u64,
    /// Served links that ended, those of them silent too long, and how
    /// long the ended ones lasted.
    pub served_ended: u64,
    pub served_timed_out: u64,
    pub served_ended_ms: u64,
    /// `OP_CALLBACK` passed on to the buddy we serve, and their bytes.
    pub callbacks: u64,
    pub callback_bytes: u64,
    /// Callback requests not passed on: we serve no buddy, or another.
    pub callbacks_no_buddy: u64,
    pub callbacks_mismatched: u64,
    /// Callback requests dropped: the sender asked for that buddy within
    /// the minute (aMule-org #2457).
    pub callbacks_throttled: u64,
    /// `OP_REASKCALLBACKTCP` passed on, and their bytes.
    pub reasks: u64,
    pub reask_bytes: u64,
    /// Callbacks not dialled: we require obfuscation and the requester's
    /// hash never came (aMule-org #2952).
    pub own_callbacks_without_fields: u64,
    /// `OP_REASKCALLBACKUDP` not passed on: no buddy, another, too short.
    pub reasks_no_buddy: u64,
    /// Rendezvous requests our buddy forwarded to us, and of those the
    /// malformed ones: a zero file hash, neither a rendezvous request nor
    /// a callback's crypt fields (aMule-org #2765).
    pub own_rendezvous_received: u64,
    pub own_rendezvous_malformed: u64,
    /// Rendezvous requests passed on to the node we serve.
    pub rendezvous_relayed: u64,
    /// Rendezvous requests dropped: no NAT-T transport shared.
    pub rendezvous_no_shared_transport: u64,
    pub reasks_mismatched: u64,
    pub reasks_malformed: u64,
    /// The most bytes passed on to a buddy we serve within a minute.
    pub peak_relay_bytes_per_minute: u64,
    /// Callbacks, and reasks, not passed on: that buddy had its
    /// [`RELAY_BYTES_PER_MINUTE`] (aMule-org #2457).
    pub callbacks_over_budget: u64,
    pub reasks_over_budget: u64,
    /// Connections to a buddy that offered, and of those that failed.
    pub own_connect_attempts: u64,
    pub own_connect_failures: u64,
    /// Our own buddy links that came up, ended, went silent too long, and
    /// how long the ended ones lasted.
    pub own_connected: u64,
    pub own_ended: u64,
    pub own_timed_out: u64,
    pub own_ended_ms: u64,
    /// What our buddy passed on to us: `OP_CALLBACK` for our ID, and
    /// `OP_REASKCALLBACKTCP`.
    pub own_callbacks_received: u64,
    pub own_reasks_received: u64,
}

/// The buddies as they are now, with the counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuddyView {
    pub stats: BuddyStats,
    /// Offers waiting for their node to connect (`GetPendingBuddyCount`).
    pub pending: u32,
    /// Buddies served now (`GetServedBuddyCount`).
    pub served_now: u32,
    /// How long the served link and our own have been up, in ms
    /// (`GetServedLinkedMs`, `GetOwnBuddyLinkedMs`).
    pub served_linked_ms: u64,
    pub own_linked_ms: u64,
    /// `GetBuddyStatus`: 0 no buddy, 1 connecting to our own, 2 linked
    /// (ours, or one we serve).
    pub status: u8,
    /// The linked buddy's IP and client UDP port (`GetBuddy`).
    pub buddy: Option<(Ipv4Addr, u16)>,
}

/// What a link went down for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    Closed,
    NotUp,
    Silent,
}

impl Why {
    fn text(self) -> &'static str {
        match self {
            Why::Closed => "connection closed",
            Why::NotUp => "did not come up in time",
            Why::Silent => "silent for 25 minutes",
        }
    }
}

/// `ed2k_codec`'s size of a TCP packet as aMule counts it
/// (`GetPacketSize`): the payload and the 6-byte header.
fn packet_size(p: &Packet) -> u64 {
    p.payload.len() as u64 + 6
}

/// How long a buddy that left is remembered, to name relays for its
/// BuddyID: the life of a Kad source entry (aMule-org #2443).
pub const DEPARTED_KEPT: Duration = Duration::from_secs(5 * 3600);
/// Relays for a buddy that left logged a minute, at most.
const DEPARTED_LOGGED_PER_MINUTE: u32 = 10;

/// Both halves of the buddy business.
#[derive(Debug)]
pub struct Buddies {
    ours: Hello,
    /// Buddies we served that left: their BuddyID, address and when, at
    /// most twice the slots and [`DEPARTED_KEPT`] (aMule-org #2443).
    departed: Vec<(UInt128, SocketAddrV4, Instant)>,
    /// The minute relays for them are logged in, and how many so far.
    departed_logged: (Option<Instant>, u32),
    /// Our Kad ID: our buddy ID is it with every bit flipped.
    kad_id: Option<UInt128>,
    own: Option<Link>,
    /// The firewalled nodes we serve, and their buddy IDs: at most
    /// `max_served`, one an IP (aMule-org #2457).
    served: Vec<(Link, UInt128)>,
    /// `KadMaxServedBuddies`
    max_served: usize,
    /// What Kad was last told: no more offers.
    reported_full: bool,
    /// What [`Report::BuddyOpenSlotsFull`] last said.
    reported_open_full: bool,
    /// What Kad was last told: the addresses served or offered to.
    reported_ips: Vec<(Ipv4Addr, Md4Hash, bool)>,
    /// When each sender last had a callback request passed on to each
    /// served buddy: one a minute.
    callback_asks: std::collections::HashMap<(Ipv4Addr, ConnId), Instant>,
    expected: Vec<Expected>,
    /// When a failure frame last went to each address.
    failures_sent: std::collections::HashMap<Ipv4Addr, Instant>,
    /// The hints of the last [`HINT_AGAIN_WITHIN`]: a refresh that moves
    /// the port or changes the block sends them again (aMule-org #2989).
    recent_hints: Vec<RecentHint>,
    stats: BuddyStats,
    /// Bytes passed on to each served buddy in the minute that started
    /// then.
    relay_minutes: std::collections::HashMap<ConnId, (Instant, u64)>,
    /// Crypt fields an `0xAD` brought, by the requester's address, for a
    /// callback that comes without them (aMule-org #2952).
    crypt_fields: Vec<(SocketAddrV4, ed2k_types::kad::CallbackRequester, Instant)>,
    /// Callbacks we dialled with no fields: an `0xAD` soon after dials
    /// again.
    plain_callbacks: Vec<(SocketAddrV4, Md4Hash, Instant)>,
    /// Callbacks with no fields while we require obfuscation, held for an
    /// `0xAD` for [`CALLBACK_CRYPT_WAIT`].
    held_callbacks: Vec<(SocketAddrV4, Md4Hash, Instant)>,
}

/// How long a callback with no fields waits for an `0xAD` while we
/// require obfuscation (aMule-org #2952).
pub const CALLBACK_CRYPT_WAIT: Duration = Duration::from_secs(3);

/// How long an `0xAD`'s fields wait for their callback, and a plain
/// callback for its `0xAD` (aMule-org #2952).
pub const CALLBACK_CRYPT_FRESH: Duration = Duration::from_secs(10);
/// The most of each kept.
pub const CALLBACK_CRYPT_MAX: usize = 64;

/// Keeps `entry` for its address, the fresh ones and at most
/// [`CALLBACK_CRYPT_MAX`] (the oldest go).
fn note_fresh<T>(v: &mut Vec<(SocketAddrV4, T, Instant)>, entry: (SocketAddrV4, T, Instant)) {
    let now = entry.2;
    v.retain(|(a, _, t)| {
        *a != entry.0 && now.saturating_duration_since(*t) <= CALLBACK_CRYPT_FRESH
    });
    if v.len() >= CALLBACK_CRYPT_MAX {
        v.remove(0);
    }
    v.push(entry);
}

/// The fresh entry for `addr`, taken out.
fn take_fresh<T>(
    v: &mut Vec<(SocketAddrV4, T, Instant)>,
    addr: SocketAddrV4,
    now: Instant,
) -> Option<T> {
    take_within(v, addr, now, CALLBACK_CRYPT_FRESH)
}

/// The entry for `addr` noted within `window`, taken out.
fn take_within<T>(
    v: &mut Vec<(SocketAddrV4, T, Instant)>,
    addr: SocketAddrV4,
    now: Instant,
    window: Duration,
) -> Option<T> {
    let i = v
        .iter()
        .position(|(a, _, t)| *a == addr && now.saturating_duration_since(*t) <= window)?;
    Some(v.remove(i).1)
}

/// Holds a callback for its address (at most [`CALLBACK_CRYPT_MAX`]); the
/// held ones go at their [`CALLBACK_CRYPT_WAIT`] in [`Buddies::tick`].
fn note_held(
    v: &mut Vec<(SocketAddrV4, Md4Hash, Instant)>,
    entry: (SocketAddrV4, Md4Hash, Instant),
) {
    v.retain(|(a, ..)| *a != entry.0);
    if v.len() >= CALLBACK_CRYPT_MAX {
        v.remove(0);
    }
    v.push(entry);
}

impl Buddies {
    pub fn new(ours: Hello) -> Self {
        Buddies {
            ours,
            departed: Vec::new(),
            departed_logged: (None, 0),
            kad_id: None,
            own: None,
            served: Vec::new(),
            max_served: DEFAULT_MAX_SERVED,
            reported_full: false,
            reported_open_full: false,
            reported_ips: Vec::new(),
            callback_asks: Default::default(),
            expected: Vec::new(),
            failures_sent: Default::default(),
            recent_hints: Vec::new(),
            stats: BuddyStats::default(),
            relay_minutes: Default::default(),
            crypt_fields: Vec::new(),
            plain_callbacks: Vec::new(),
            held_callbacks: Vec::new(),
        }
    }

    /// The counters and the state now.
    pub fn view(&self, now: Instant) -> BuddyView {
        let linked = |l: &Link| now.saturating_duration_since(l.since).as_millis() as u64;
        let up: Vec<&Link> = self
            .served
            .iter()
            .map(|(l, _)| l)
            .filter(|l| l.up)
            .collect();
        // The longest served link.
        let served = up.iter().copied().min_by_key(|l| l.since);
        let own = self.own.as_ref().filter(|l| l.up);
        BuddyView {
            stats: self.stats.clone(),
            pending: self.expected.iter().filter(|e| e.until > now).count() as u32,
            served_now: up.len() as u32,
            served_linked_ms: served.map_or(0, linked),
            own_linked_ms: own.map_or(0, linked),
            status: if own.is_some() || served.is_some() {
                2
            } else if self.own.is_some() {
                1
            } else {
                0
            },
            buddy: own.or(served).map(|l| (*l.addr.ip(), l.udp_port)),
        }
    }

    /// Offers are dropped (and counted, `KS_INCOMING_BUDDY` in
    /// `Process`): whose node linked through another, all of them when
    /// every slot is served, and whose node did not come in time.
    fn expire(&mut self, now: Instant) {
        let before = self.expected.len();
        let served = &self.served;
        self.expected
            .retain(|e| !served.iter().any(|(_, id)| *id == e.buddy_id));
        let after = self.expected.len();
        self.stats.offers_duplicate += (before - after) as u64;
        if self.serving() {
            self.stats.offers_superseded += after as u64;
            self.expected.clear();
        }
        let before = self.expected.len();
        self.expected.retain(|e| e.until > now);
        self.stats.offers_expired += (before - self.expected.len()) as u64;
    }

    /// Bytes to pass on to the buddy we serve on `conn`: added to its
    /// minute's total (and the highest so far) unless they would take it
    /// past [`RELAY_BYTES_PER_MINUTE`], when they are not passed on
    /// (aMule-org #2457).
    fn relayed(&mut self, conn: ConnId, bytes: u64, callback: bool, now: Instant) -> bool {
        let m = self.relay_minutes.entry(conn).or_insert((now, 0));
        if now.saturating_duration_since(m.0) >= Duration::from_secs(60) {
            *m = (now, 0);
        }
        if m.1 + bytes > RELAY_BYTES_PER_MINUTE {
            if callback {
                self.stats.callbacks_over_budget += 1;
            } else {
                self.stats.reasks_over_budget += 1;
            }
            return false;
        }
        m.1 += bytes;
        let peak = &mut self.stats.peak_relay_bytes_per_minute;
        *peak = (*peak).max(m.1);
        true
    }

    /// Our hello changed (a new ID from the server).
    pub fn set_ours(&mut self, ours: Hello) {
        self.ours = ours;
    }

    /// Kad runs with this ID (callbacks are checked against it).
    pub fn set_kad_id(&mut self, id: Option<UInt128>) {
        self.kad_id = id;
    }

    /// We have a buddy, or are connecting to one (`m_nBuddyStatus !=
    /// Disconnected`): no buddy search.
    pub fn has_own(&self) -> bool {
        self.own.is_some()
    }

    /// Our buddy, once the link is up.
    pub fn own_buddy(&self) -> Option<SocketAddrV4> {
        self.own.as_ref().filter(|l| l.up).map(|l| l.addr)
    }

    /// Our buddy's IP and client UDP port, once the link is up: what our
    /// hellos tell while we are firewalled (`CT_EMULE_BUDDYIP`,
    /// `CT_EMULE_BUDDYUDP`).
    pub fn own_buddy_udp(&self) -> Option<(std::net::Ipv4Addr, u16)> {
        self.own
            .as_ref()
            .filter(|l| l.up)
            .map(|l| (*l.addr.ip(), l.udp_port))
    }

    /// Every slot is served: Kad makes no more offers. A pending offer
    /// holds none (`AdmitsServedBuddy`, aMule-org #2457).
    pub fn serving(&self) -> bool {
        self.served.len() >= self.max_served
    }

    /// `ReservedNatTSlots` (aMule-org #2608): a third of the slots, rounded
    /// down, kept for nodes that declared a NAT-T transport in their buddy
    /// request, since we relay the Kad rendezvous they need.
    pub fn reserved_natt_slots(&self) -> usize {
        self.max_served / 3
    }

    /// `AdmitsServedBuddy` (aMule-org #2608): whether one more node fits, a
    /// NAT-T one (`natt`) in any free slot, another only in a free slot
    /// that is not kept for NAT-T nodes. No node we serve is dropped for it.
    pub fn admits(&self, natt: bool) -> bool {
        let (served, limit) = (self.served.len(), self.max_served);
        if served >= limit {
            return false;
        }
        if natt {
            return true;
        }
        let reserved = self.reserved_natt_slots().min(limit);
        let natt_served = self
            .served
            .iter()
            .filter(|(l, _)| l.transports & ed2k_peer::natt::transport::MASK != 0)
            .count();
        let open_used = (served - natt_served) + natt_served.saturating_sub(reserved);
        open_used < limit - reserved
    }

    /// How many firewalled nodes we serve at once, at least one
    /// ([`effective_served_limit`]). Links past a lowered limit stay until
    /// they end.
    pub fn set_max_served(&mut self, n: usize) -> Vec<Action> {
        self.max_served = n.max(1);
        self.full_changed()
    }

    /// [`Report::BuddySlotsFull`] when whether Kad may offer changed.
    fn full_changed(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        let full = self.serving();
        if full != self.reported_full {
            self.reported_full = full;
            out.push(Action::Report(Report::BuddySlotsFull(full)));
        }
        let open_full = !full && !self.admits(false);
        if open_full != self.reported_open_full {
            self.reported_open_full = open_full;
            out.push(Action::Report(Report::BuddyOpenSlotsFull(open_full)));
        }
        let ips = self.taken_ips();
        if ips != self.reported_ips {
            self.reported_ips = ips.clone();
            out.push(Action::Report(Report::BuddyIpsTaken(ips)));
        }
        out
    }

    /// The addresses we serve or have offered to, the node at each, and
    /// whether we serve it: Kad offers no other node there (aMule-org
    /// #2457), and takes a keyed request of a served one as a refresh.
    fn taken_ips(&self) -> Vec<(Ipv4Addr, Md4Hash, bool)> {
        let mut ips: Vec<_> = self
            .served
            .iter()
            .map(|(l, _)| (*l.addr.ip(), l.user_hash, true))
            .chain(self.expected.iter().map(|e| (e.ip, e.user_hash, false)))
            .collect();
        ips.sort_unstable_by_key(|(ip, h, s)| (u32::from(*ip), h.0, *s));
        ips
    }

    fn served_at(&self, conn: ConnId) -> Option<usize> {
        self.served.iter().position(|(l, _)| l.conn == conn)
    }

    /// Whether a connection is one of ours.
    pub fn owns(&self, conn: ConnId) -> bool {
        self.own.as_ref().is_some_and(|l| l.conn == conn) || self.served_at(conn).is_some()
    }

    /// `RequestBuddy`: an offer, for when we are firewalled. Taken if we
    /// have no buddy and are not connecting to one: connect to it
    /// (obfuscated when it says it supports that).
    #[allow(clippy::too_many_arguments)]
    pub fn offer(
        &mut self,
        tcp: SocketAddrV4,
        kad_port: u16,
        user_hash: Md4Hash,
        connect_options: u8,
        conn: ConnId,
        now: Instant,
    ) -> Vec<Action> {
        if self.own.is_some() {
            return Vec::new();
        }
        // `CryptSettingsForbidDial` (aMule-org #2729): while we require
        // obfuscation, an offer from a node we could reach only plain (no
        // crypt layer, or Kad 1) is not taken; the next one is.
        let required = self.ours.misc2.is_some_and(|m| m.requires_crypt);
        if required && connect_options & 0x01 == 0 {
            return Vec::new();
        }
        let mut link = Link::new(conn, tcp, user_hash, now);
        link.kad_port = kad_port;
        self.own = Some(link);
        self.stats.own_connect_attempts += 1;
        vec![Action::Connect {
            conn,
            addr: SocketAddr::V4(tcp),
            obfuscate_for: (connect_options & 0x01 != 0).then_some(user_hash),
        }]
    }

    /// Our connection to the buddy is up: say hello.
    pub fn connected(&mut self, conn: ConnId, now: Instant) -> Vec<Action> {
        match &mut self.own {
            Some(l) if l.conn == conn => {
                l.last_received = now;
                match self.ours.to_hello() {
                    Ok(p) => vec![Action::Send {
                        conn,
                        packets: vec![p],
                    }],
                    Err(_) => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }

    /// `IncomingBuddy`: Kad offered to serve a firewalled node; it should
    /// connect within two minutes.
    /// `transports`: the NAT-T transports its `0x51` declared (0: none),
    /// which a rendezvous for it is checked against.
    /// One node an IP, served or offered, and an offer only for a free
    /// slot (aMule-org #2457): the rest are not expected.
    pub fn expect(
        &mut self,
        buddy_id: UInt128,
        user_hash: Md4Hash,
        ip: Ipv4Addr,
        transports: u8,
        now: Instant,
    ) -> Vec<Action> {
        self.expire(now);
        self.expected.retain(|e| e.user_hash != user_hash);
        let ip_taken = self.served.iter().any(|(l, _)| *l.addr.ip() == ip)
            || self.expected.iter().any(|e| e.ip == ip);
        if !ip_taken && self.admits(transports & ed2k_peer::natt::transport::MASK != 0) {
            // Capped, as a forged request costs one UDP packet: the
            // oldest goes (`EvictOldestBuddyOffer`).
            if self.expected.len() >= self.max_served {
                if let Some(i) = (0..self.expected.len()).min_by_key(|&i| self.expected[i].until) {
                    self.expected.remove(i);
                    self.stats.offers_evicted += 1;
                }
            }
            self.expected.push(Expected {
                buddy_id,
                user_hash,
                ip,
                transports,
                udp_port: 0,
                until: now + REQUEST_TIMEOUT,
            });
        }
        self.full_changed()
    }

    /// The UDP port the `0x51` of the node we offered to serve came from:
    /// its NAT's outside port, which our endpoint hints name
    /// (aMule-org #2663).
    pub fn note_request_port(&mut self, user_hash: &Md4Hash, port: u16) {
        if let Some(e) = self.expected.iter_mut().find(|e| e.user_hash == *user_hash) {
            e.udp_port = port;
        }
    }

    /// A refresh with its block (aMule-org #2989): [`Buddies::refresh`],
    /// the block kept for the hints; a refresh that moves the port or
    /// changes the block within [`HINT_AGAIN_WITHIN`] of a hint sends that
    /// requester a second one with both.
    pub fn refreshed(
        &mut self,
        user_hash: Md4Hash,
        kad: SocketAddrV4,
        transports: u8,
        block: Vec<u8>,
        now: Instant,
    ) -> Vec<Action> {
        let Some((port, _)) = self.refresh(user_hash, kad, transports) else {
            return Vec::new();
        };
        let Some((l, _)) = self
            .served
            .iter_mut()
            .find(|(l, _)| l.user_hash == user_hash)
        else {
            return Vec::new();
        };
        let changed = port != kad.port() || l.block != block;
        l.block = block.clone();
        self.recent_hints
            .retain(|h| now.saturating_duration_since(h.at) < HINT_AGAIN_WITHIN);
        if !changed {
            return Vec::new();
        }
        let mut out = Vec::new();
        for h in self
            .recent_hints
            .iter_mut()
            .filter(|h| h.served == user_hash)
        {
            h.hint.udp = SocketAddrV4::new(*h.hint.udp.ip(), kad.port());
            out.extend(h.actions(&block));
        }
        out
    }

    /// `RefreshServedBuddy` (aMule-org #2457): a node we serve repeated
    /// its `0x51`, keyed: its Kad port and NAT-T transports as it says
    /// them now. Whether it is one we serve (its hash, at that IP); if
    /// so, the old values.
    pub fn refresh(
        &mut self,
        user_hash: Md4Hash,
        kad: SocketAddrV4,
        transports: u8,
    ) -> Option<(u16, u8)> {
        let (l, _) = self
            .served
            .iter_mut()
            .find(|(l, _)| l.user_hash == user_hash && l.addr.ip() == kad.ip())?;
        let before = (l.kad_port, l.transports);
        l.kad_port = kad.port();
        l.natt_port = kad.port();
        l.transports = transports;
        self.stats.served_refreshed += 1;
        Some(before)
    }

    /// Whether an incoming connection's hello is from a node we expect,
    /// with a slot for it. A HighID is reached directly and needs no buddy
    /// (aMule-org #2457): it is served as any other peer.
    pub fn wants_incoming(&self, hello: &Hello, ip: Ipv4Addr, now: Instant) -> bool {
        hello.id < 0x0100_0000
            && !self.served.iter().any(|(l, _)| *l.addr.ip() == ip)
            && self.expected.iter().any(|e| {
                e.user_hash == hello.user_hash
                    && e.ip == ip
                    && e.until > now
                    && self.admits(e.transports & ed2k_peer::natt::transport::MASK != 0)
            })
    }

    /// The node we expected connected (`KS_INCOMING_BUDDY` to
    /// `KS_CONNECTED_BUDDY`): answer its hello; we serve it now.
    pub fn accept(
        &mut self,
        conn: ConnId,
        hello: &Hello,
        ip: Ipv4Addr,
        now: Instant,
    ) -> Vec<Action> {
        if !self.wants_incoming(hello, ip, now) {
            return Vec::new();
        }
        let Some(i) = self
            .expected
            .iter()
            .position(|e| e.user_hash == hello.user_hash && e.ip == ip)
        else {
            return Vec::new();
        };
        let e = self.expected.remove(i);
        let addr = SocketAddrV4::new(ip, hello.port);
        let mut link = Link::new(conn, addr, e.user_hash, now);
        link.up = true;
        link.udp_port = hello.udp_port;
        link.transports = e.transports;
        link.natt_port = e.udp_port;
        link.crypt = hello.misc2.map_or(0, |m| {
            u8::from(m.supports_crypt)
                | u8::from(m.requests_crypt) << 1
                | u8::from(m.requires_crypt) << 2
        });
        self.served.push((link, e.buddy_id));
        self.stats.served_started += 1;
        self.expire(now);
        let mut out = self.full_changed();
        if let Ok(p) = self.ours.to_hello_answer() {
            out.push(Action::Send {
                conn,
                packets: vec![p],
            });
        }
        out.push(Action::Report(Report::BuddyLinked {
            addr: addr.into(),
            kad_port: 0,
            serving: true,
        }));
        out
    }

    /// A packet on one of our links. Callbacks for the upload side come
    /// back separately.
    pub fn packet(
        &mut self,
        conn: ConnId,
        packet: Packet,
        now: Instant,
    ) -> (Vec<Action>, Vec<ForUploader>) {
        let mut out = Vec::new();
        let mut callbacks = Vec::new();
        let parsed = PeerPacket::parse(packet, Default::default());
        if let Some(l) = self.own.as_mut().filter(|l| l.conn == conn) {
            l.last_received = now;
            match parsed {
                Ok(PeerPacket::HelloAnswer(h)) if !l.up => {
                    l.up = true;
                    l.relays_crypt = h
                        .mod_misc_options
                        .is_some_and(|m| m & crate::downloader::MOD_MISCOPT_KADCALLBACK_CRYPT != 0);
                    l.user_hash = h.user_hash;
                    l.udp_port = h.udp_port;
                    l.since = now;
                    l.renew(now);
                    self.stats.own_connected += 1;
                    out.push(Action::Report(Report::BuddyLinked {
                        addr: l.addr.into(),
                        kad_port: l.kad_port,
                        serving: false,
                    }));
                }
                Ok(PeerPacket::BuddyPong) => l.renew(now),
                // Ours is the inverse of our Kad ID, in either layout.
                Ok(PeerPacket::Callback(c)) => {
                    let ours = self.kad_id.map(|id| UInt128::new(u128::MAX) ^ id);
                    if ours.is_some_and(|b| same_buddy_id(c.buddy_id, b)) {
                        self.stats.own_callbacks_received += 1;
                        let addr = SocketAddrV4::new(c.ip, c.tcp_port);
                        // Without the fields: those an `0xAD` brought from
                        // that requester, else dialled plain and noted
                        // (aMule-org #2952).
                        let requester = c
                            .requester
                            .or_else(|| take_fresh(&mut self.crypt_fields, addr, now));
                        let required = self.ours.misc2.is_some_and(|m| m.requires_crypt);
                        match (requester, required, l.relays_crypt) {
                            // Requiring obfuscation, no dial without the
                            // hash: a buddy that relays the fields got none
                            // from the requester; through another, an
                            // `0xAD` may yet bring them.
                            (None, true, true) => {
                                self.stats.own_callbacks_without_fields += 1;
                            }
                            (None, true, false) => {
                                note_held(&mut self.held_callbacks, (addr, c.file, now));
                            }
                            (None, false, _) => {
                                note_fresh(&mut self.plain_callbacks, (addr, c.file, now));
                                callbacks.push(ForUploader::CallBack {
                                    addr,
                                    file: c.file,
                                    requester: None,
                                });
                            }
                            (Some(_), ..) => callbacks.push(ForUploader::CallBack {
                                addr,
                                file: c.file,
                                requester,
                            }),
                        }
                    }
                }
                // A rendezvous request or a callback's crypt fields
                // (`0xAD`) is no reask, and a payload with a zero file hash
                // and neither is malformed: none is answered
                // `OP_FILENOTFOUND`.
                Ok(PeerPacket::ReaskCallbackTcp { from, ping })
                    if ping.get(..16).is_some_and(|h| h == [0; 16]) =>
                {
                    if let Some(request) = ed2k_peer::natt::Rendezvous::parse(&ping) {
                        self.stats.own_rendezvous_received += 1;
                        callbacks.push(ForUploader::Rendezvous { from, request });
                    } else if let Some(f) = ed2k_peer::natt::KadCallbackCrypt::parse(&ping) {
                        // The requester's address as its callback names
                        // it: the IP the buddy saw, its TCP port.
                        let addr = SocketAddrV4::new(*from.ip(), f.tcp_port);
                        let held =
                            take_within(&mut self.held_callbacks, addr, now, CALLBACK_CRYPT_WAIT);
                        if let Some(file) = held {
                            callbacks.push(ForUploader::CallBack {
                                addr,
                                file,
                                requester: Some(f.requester),
                            });
                        } else if let Some(file) = take_fresh(&mut self.plain_callbacks, addr, now)
                        {
                            callbacks.push(ForUploader::CallBackAgain {
                                addr,
                                file,
                                requester: f.requester,
                            });
                        } else {
                            note_fresh(&mut self.crypt_fields, (addr, f.requester, now));
                        }
                    } else {
                        self.stats.own_rendezvous_received += 1;
                        self.stats.own_rendezvous_malformed += 1;
                    }
                }
                Ok(PeerPacket::ReaskCallbackTcp { from, ping }) => {
                    self.stats.own_reasks_received += 1;
                    let mut datagram = vec![
                        ed2k_types::Protocol::Emule as u8,
                        ed2k_types::ed2k::client_udp::Opcode::ReaskFilePing as u8,
                    ];
                    datagram.extend_from_slice(&ping);
                    callbacks.push(ForUploader::Reask { from, datagram });
                }
                _ => {}
            }
        } else if let Some((l, _)) = self.served.iter_mut().find(|(l, _)| l.conn == conn) {
            l.last_received = now;
            if let Ok(PeerPacket::BuddyPing) = parsed {
                let allowed = l
                    .last_incoming_ping
                    .is_none_or(|t| now.saturating_duration_since(t) >= INCOMING_PING_INTERVAL);
                if allowed {
                    l.last_incoming_ping = Some(now);
                    l.renew(now);
                    out.push(Action::Send {
                        conn,
                        packets: vec![buddy_pong()],
                    });
                }
            }
        }
        (out, callbacks)
    }

    /// `ProcessCallbackRequest` and `BuildBuddyCallback`: a callback request
    /// came over Kad for `buddy_id`; if we serve that buddy (either
    /// layout), pass it on with the ID we know it by, and the requester's
    /// connect options and user hash when it sent them.
    pub fn relay(
        &mut self,
        buddy_id: UInt128,
        file: Md4Hash,
        from: SocketAddrV4,
        requester: Option<ed2k_types::kad::CallbackRequester>,
        now: Instant,
    ) -> Vec<Action> {
        let target = self
            .served
            .iter()
            .find(|(l, id)| l.up && same_buddy_id(buddy_id, *id));
        let any_up = self.served.iter().any(|(l, _)| l.up);
        match target {
            Some((l, _))
                if self
                    .callback_asks
                    .get(&(*from.ip(), l.conn))
                    .is_some_and(|t| now.saturating_duration_since(*t) < CALLBACK_ASK_EVERY) =>
            {
                self.stats.callbacks_throttled += 1;
                Vec::new()
            }
            Some((l, id)) => {
                let key = (*from.ip(), l.conn);
                self.callback_asks
                    .retain(|_, t| now.saturating_duration_since(*t) < CALLBACK_ASK_EVERY);
                self.callback_asks.insert(key, now);
                let p = callback(&BuddyCallback {
                    buddy_id: *id,
                    file,
                    ip: *from.ip(),
                    tcp_port: from.port(),
                    // Passed on as they came (aMule-org #2952).
                    requester,
                    tail: Vec::new(),
                });
                let conn = l.conn;
                let bytes = packet_size(&p);
                if !self.relayed(conn, bytes, true, now) {
                    return Vec::new();
                }
                self.stats.callbacks += 1;
                self.stats.callback_bytes += bytes;
                vec![Action::Send {
                    conn,
                    packets: vec![p],
                }]
            }
            // `RecordBuddyRelayDrop`
            None if any_up => {
                self.stats.callbacks_mismatched += 1;
                self.for_departed(buddy_id, "callback request", now)
            }
            _ => {
                self.stats.callbacks_no_buddy += 1;
                self.for_departed(buddy_id, "callback request", now)
            }
        }
    }

    /// `OP_REASKCALLBACKUDP` for the node we serve: passed on as
    /// `OP_REASKCALLBACKTCP`, with the asker's address. A Kad buddy
    /// rendezvous request in it (NAT_T_Protocol.md, Kad buddy rendezvous)
    /// is rebuilt from what was parsed, not copied, and dropped when both
    /// sides declared NAT-T transports and share none; the asker then gets
    /// a failure frame, as it does when we serve no node with that ID
    /// (never for a plain reask).
    pub fn relay_reask(
        &mut self,
        from: SocketAddrV4,
        buddy_id: [u8; 16],
        ping: &[u8],
        now: Instant,
    ) -> Vec<Action> {
        self.relay_reask_from(from, true, buddy_id, ping, now)
    }

    /// [`Buddies::relay_reask`], with `allowed` false for an asker the IP
    /// filter, the ban list or the LAN rule refuses (`IsRendezvousPeerAllowed`,
    /// aMule-org #2943): it gets no failure frame; its request is still
    /// relayed, the served node judging it itself.
    pub fn relay_reask_from(
        &mut self,
        from: SocketAddrV4,
        allowed: bool,
        buddy_id: [u8; 16],
        ping: &[u8],
        now: Instant,
    ) -> Vec<Action> {
        use ed2k_peer::natt::{failure, Rendezvous};
        // Larger than the format can carry: not passed on.
        if 16 + ping.len() > MAX_REASK_RELAY_SIZE {
            self.stats.reasks_malformed += 1;
            return Vec::new();
        }
        let rendezvous = Rendezvous::parse(ping);
        // Its `0x03`: it reads the block after a hint (for us only).
        let reads_block = ed2k_peer::natt::has_element(ping, ed2k_peer::natt::EXT_READS_HINT_BLOCK);
        let target = UInt128::from_be_bytes(buddy_id);
        let link = self
            .served
            .iter()
            .find(|(l, id)| l.up && same_buddy_id(target, *id))
            .map(|(l, _)| {
                (
                    l.conn,
                    l.transports,
                    *l.addr.ip(),
                    l.natt_port,
                    l.crypt,
                    l.user_hash,
                    l.block.clone(),
                )
            });
        let any_up = self.served.iter().any(|(l, _)| l.up);
        match link {
            Some((conn, transports, served_ip, natt_port, crypt, served_hash, block)) => {
                let ping = match rendezvous {
                    Some(r) => {
                        let theirs = r.transports();
                        if theirs != 0 && transports != 0 && theirs & transports == 0 {
                            self.stats.rendezvous_no_shared_transport += 1;
                            return self.failure_if(
                                allowed,
                                from,
                                buddy_id,
                                failure::NO_SHARED_TRANSPORT,
                                &r,
                                now,
                            );
                        }
                        self.stats.rendezvous_relayed += 1;
                        // Rebuilt, the elements we do not know passed on
                        // as received (aMule-org #2936).
                        let mut rebuilt = r.ping();
                        if r.tail.is_some() {
                            rebuilt.extend(ed2k_peer::natt::unknown_elements(ping));
                        }
                        rebuilt
                    }
                    None => ping.to_vec(),
                };
                let p = ed2k_peer::packets::reask_callback_tcp(from, &ping);
                let bytes = packet_size(&p);
                if !self.relayed(conn, bytes, false, now) {
                    return Vec::new();
                }
                self.stats.reasks += 1;
                self.stats.reask_bytes += bytes;
                let mut out = vec![Action::Send {
                    conn,
                    packets: vec![p],
                }];
                // An endpoint hint asked (aMule-org #2663): the served
                // node's IPv4 with its NAT's outside port, and one punch;
                // none without a file, a known port or a public address,
                // nor to an asker the filters refuse. Obfuscated with the
                // asker's hash when it supports obfuscation; plain
                // otherwise, but never while we require obfuscation
                // (aMule-org #2709).
                let required = self.ours.misc2.is_some_and(|m| m.requires_crypt);
                if let Some(r) = rendezvous.filter(|r| {
                    r.connect_options & ed2k_peer::natt::ASKS_ENDPOINT_HINT != 0
                        && r.file.0 != [0; 16]
                        && allowed
                        && (r.connect_options & 0x01 != 0 || !required)
                        && natt_port != 0
                        && ed2k_types::ip::is_good_ip(served_ip, true)
                }) {
                    let hint = ed2k_peer::natt::EndpointHint {
                        target: r.user_hash,
                        buddy_id,
                        file: r.file,
                        udp: SocketAddrV4::new(served_ip, natt_port),
                        options: (crypt & 0x07) | (transports & ed2k_peer::natt::transport::MASK),
                    };
                    let recent = RecentHint {
                        served: served_hash,
                        to: from,
                        hint,
                        reads_block,
                        v6: r.requester_udp6.is_some(),
                        obfuscate_for: (r.connect_options & 0x01 != 0).then_some(r.user_hash),
                        at: now,
                    };
                    out.extend(recent.actions(&block));
                    self.recent_hints
                        .retain(|h| now.saturating_duration_since(h.at) < HINT_AGAIN_WITHIN);
                    if self.recent_hints.len() < 64 {
                        self.recent_hints.push(recent);
                    }
                }
                out
            }
            None if any_up => {
                self.stats.reasks_mismatched += 1;
                let mut out = self.for_departed(target, "reask", now);
                if let Some(r) = rendezvous {
                    out.extend(self.failure_if(
                        allowed,
                        from,
                        buddy_id,
                        failure::NO_SUCH_NODE,
                        &r,
                        now,
                    ));
                }
                out
            }
            _ => {
                self.stats.reasks_no_buddy += 1;
                let mut out = self.for_departed(target, "reask", now);
                if let Some(r) = rendezvous {
                    out.extend(self.failure_if(
                        allowed,
                        from,
                        buddy_id,
                        failure::NO_SUCH_NODE,
                        &r,
                        now,
                    ));
                }
                out
            }
        }
    }

    /// `SendNatTFailure`: the buddy's failure frame (its ID the buddy ID the
    /// request named), keyed with the asker's hash when its connect
    /// options take obfuscation; at most one to an address every 3 s,
    /// since the source can be forged.
    fn failure_if(
        &mut self,
        allowed: bool,
        to: SocketAddrV4,
        buddy_id: [u8; 16],
        reason: u8,
        r: &ed2k_peer::natt::Rendezvous,
        now: Instant,
    ) -> Vec<Action> {
        if !allowed {
            return Vec::new();
        }
        self.failure(to, buddy_id, reason, r, now)
    }

    fn failure(
        &mut self,
        to: SocketAddrV4,
        buddy_id: [u8; 16],
        reason: u8,
        r: &ed2k_peer::natt::Rendezvous,
        now: Instant,
    ) -> Vec<Action> {
        self.failures_sent
            .retain(|_, t| now.saturating_duration_since(*t) < FAILURE_EVERY);
        if self.failures_sent.contains_key(to.ip()) {
            return Vec::new();
        }
        self.failures_sent.insert(*to.ip(), now);
        vec![Action::SendUdp(crate::download_queue::UdpOut {
            to,
            payload: ed2k_peer::natt::failure_frame(buddy_id, reason),
            obfuscate_for: (r.connect_options & 0x01 != 0).then_some(r.user_hash),
        })]
    }

    /// An `OP_REASKCALLBACKUDP` too short to pass on.
    pub fn reask_malformed(&mut self) {
        self.stats.reasks_malformed += 1;
    }

    /// One of our connections closed.
    pub fn closed(&mut self, conn: ConnId, now: Instant) -> Vec<Action> {
        self.drop_link(conn, Why::Closed, now)
    }

    /// A link goes: counted as ended (with its time) if it was up, as a
    /// failed connection if it was our own and never came up
    /// (`RecordBuddyFailure`), as timed out if it went silent
    /// (`RecordBuddyTimeout`).
    fn drop_link(&mut self, conn: ConnId, why: Why, now: Instant) -> Vec<Action> {
        let lasted = |l: &Link| now.saturating_duration_since(l.since).as_millis() as u64;
        if self.own.as_ref().is_some_and(|l| l.conn == conn) {
            let l = self.own.take().unwrap();
            if l.up {
                self.stats.own_ended += 1;
                self.stats.own_ended_ms += lasted(&l);
            } else {
                self.stats.own_connect_failures += 1;
            }
            if why == Why::Silent {
                self.stats.own_timed_out += 1;
            }
            return vec![Action::Report(Report::BuddyLost {
                addr: l.addr.into(),
                serving: false,
                why: why.text().to_owned(),
                failed: !l.up,
            })];
        }
        if let Some(i) = self.served_at(conn) {
            let (l, departed_id) = self.served.remove(i);
            self.relay_minutes.remove(&conn);
            self.callback_asks.retain(|(_, c), _| *c != conn);
            self.stats.served_ended += 1;
            self.stats.served_ended_ms += lasted(&l);
            // Remembered, to name relays that still come for it.
            self.departed.retain(|(_, a, t)| {
                *a != l.addr && now.saturating_duration_since(*t) < DEPARTED_KEPT
            });
            if self.departed.len() >= 2 * self.max_served.max(1) {
                self.departed.remove(0);
            }
            self.departed.push((departed_id, l.addr, now));
            if why == Why::Silent {
                self.stats.served_timed_out += 1;
            }
            let mut out = vec![Action::Report(Report::BuddyLost {
                addr: l.addr.into(),
                serving: true,
                why: why.text().to_owned(),
                failed: false,
            })];
            out.extend(self.full_changed());
            return out;
        }
        Vec::new()
    }

    /// A relay for no buddy we serve: one for a buddy that left is counted,
    /// and logged with its address and when it left, at most
    /// [`DEPARTED_LOGGED_PER_MINUTE`] a minute (aMule-org #2443).
    fn for_departed(&mut self, buddy_id: UInt128, what: &'static str, now: Instant) -> Vec<Action> {
        self.departed
            .retain(|(.., t)| now.saturating_duration_since(*t) < DEPARTED_KEPT);
        let Some(&(_, addr, left)) = self
            .departed
            .iter()
            .rev()
            .find(|(id, ..)| same_buddy_id(buddy_id, *id))
        else {
            return Vec::new();
        };
        self.stats.relays_for_departed += 1;
        let (minute, n) = &mut self.departed_logged;
        if minute.is_none_or(|m| now.saturating_duration_since(m) >= Duration::from_secs(60)) {
            *minute = Some(now);
            *n = 0;
        }
        if *n >= DEPARTED_LOGGED_PER_MINUTE {
            return Vec::new();
        }
        *n += 1;
        vec![Action::Report(Report::BuddyRelayForDeparted {
            addr,
            what,
            left_secs: now.saturating_duration_since(left).as_secs(),
        })]
    }

    /// The timers: our ping, links that went quiet or never came up,
    /// expected nodes that never came.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        self.expire(now);
        // No `0xAD` came for them: not dialled (aMule-org #2952).
        let before = self.held_callbacks.len();
        self.held_callbacks
            .retain(|(.., t)| now.saturating_duration_since(*t) <= CALLBACK_CRYPT_WAIT);
        self.stats.own_callbacks_without_fields += (before - self.held_callbacks.len()) as u64;
        let mut dead = Vec::new();
        if let Some(l) = self.own.as_mut() {
            if !l.up && now.saturating_duration_since(l.since) >= REQUEST_TIMEOUT {
                dead.push((l.conn, Why::NotUp));
            } else if l.up && now.saturating_duration_since(l.last_received) >= RECEIVE_TIMEOUT {
                dead.push((l.conn, Why::Silent));
            } else if l.up && now >= l.next_ping {
                l.next_ping = now + PING_INTERVAL;
                out.push(Action::Send {
                    conn: l.conn,
                    packets: vec![buddy_ping()],
                });
                out.push(Action::Report(Report::OwnBuddyPinged));
            }
        }
        for (l, _) in &self.served {
            if now.saturating_duration_since(l.last_received) >= RECEIVE_TIMEOUT {
                dead.push((l.conn, Why::Silent));
            }
        }
        for (conn, why) in dead {
            out.push(Action::Close { conn });
            out.extend(self.drop_link(conn, why, now));
        }
        // Offers that expired free their slots.
        out.extend(self.full_changed());
        out
    }
}
