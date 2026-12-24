// SPDX-License-Identifier: GPL-2.0-or-later
//! A Kad node without IO (`CKademlia`, `CKademliaUDPListener`): datagrams
//! and the clock go in, datagrams and events come out.
//!
//! It answers what keeps the network healthy (bootstrap, hello, routing
//! requests, pings), keeps its routing table alive with the small timer
//! (hello to the oldest contact of each bin every minute), the big timer
//! (a random lookup in a thin zone every 10 s) and a lookup of its own ID,
//! runs keyword and source searches, and publishes: files under keywords
//! and ourselves as a source ([`Kad::store_keyword`], [`Kad::store_source`]).
//! It stores what others publish to it ([`crate::index`]) when it is
//! reachable, answers searches from that, and keeps flooders out
//! ([`crate::tracking`]).
//!
//! When it takes TCP connections it runs the TCP firewall check
//! ([`crate::firewall`]): nodes that say hello while a check runs are asked
//! to connect to our TCP port, and [`Kad::firewall_ack`] counts those that
//! got through ([`Event::Firewalled`] tells when the answer changes). The
//! same check asked of us comes out as [`Event::FirewallCheck`], for the
//! application to connect back.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4};

use ed2k_crypto::udp::{self, ClientKey, OwnKeys, VerifyKeys};
use ed2k_formats::nodes_dat;
use ed2k_server::search::{encode_kad_search, kad_words, QueryError, SearchParams};
use ed2k_types::kad::v2::Opcode;
use ed2k_types::{Md4Hash, Protocol, UInt128};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::contact::{is_good_ip_port, is_lan_ip, Contact, UdpKey};
use crate::firewall::{PublicIpVote, Recheck, Reply, Requests, RECHECK_INTERVAL};
use crate::index::{size_of, Entry, Index, KeyEntry};
use crate::packets::{ContactRecord, Hello, KadPacket, SearchAnswer, SizedTag};
use crate::routing::{RoutingTable, CONTACT_FILE_LIMIT};
use crate::search::{keyword_target, Action, Found, Search, SearchKind, SEARCH_TOLERANCE};
use crate::tracking::{Admission, InTracker};
use crate::udp_firewall::{ExternalPort, PortAnswer, UdpFirewallTester};
use ed2k_codec::{Tag, TagName, TagValue};
use ed2k_types::kad::{
    FindType, KADEMLIAMAXNOTECOMMENTLEN, KADEMLIAMAXNOTENAMELEN, KADEMLIAMAXSOURCEEXTRABYTES,
    KADEMLIAMAXSOURCESTRLEN, KADEMLIAREPUBLISHTIMEK, KADEMLIAREPUBLISHTIMEN,
    KADEMLIAREPUBLISHTIMES,
};
use ed2k_types::tags::kad as tag;

/// `KADEMLIA_VERSION_DEFAULT` (0.49b).
pub const VERSION: u8 = ed2k_types::kad::version::DEFAULT;

/// `GetAdvertisedKadVersion`: the Kad version we say we speak, with
/// `KadProtocol10` on (aMule's default) or off.
pub fn advertised_version(protocol10: bool) -> u8 {
    if protocol10 {
        ed2k_types::kad::version::PROTOCOL10
    } else {
        VERSION
    }
}
/// Tracked requests are answerable this long (`PacketTracking`).
pub const TRACK_TIME: u64 = 180;
/// `KADEMLIADISCONNECTDELAY`: no packet for this long and we are offline.
pub const DISCONNECT_DELAY: u64 = 20 * 60;
/// `BuddySearchRetrySeconds`: a buddy search is due again this long after
/// the last (aMule-org #2459: 10 minutes, not 20).
pub const BUDDY_SEARCH_RETRY: u64 = 10 * 60;
/// `CLIENTBANTIME`: how long a flooder is ignored.
pub const BAN_TIME: u64 = 2 * 3600;
/// How often a ping keeps our NAT's mapping of an outside UDP port, in
/// seconds (aMule-org #2749): a NAT may drop a quiet one after 2 minutes.
pub const EXTERN_KEEPALIVE: u64 = 60;
/// Answers per `KADEMLIA2_SEARCH_RES`.
pub const RESULTS_PER_PACKET: usize = 50;

/// Who we are.
#[derive(Debug, Clone)]
pub struct Config {
    pub kad_id: UInt128,
    /// `CryptoKadUDPKey`: the secret our verify keys come from.
    pub udp_key_secret: u32,
    /// Our user hash (what eD2k-keyed obfuscated packets to us use).
    pub user_hash: Md4Hash,
    pub tcp_port: u16,
    /// Our (internal) Kad UDP port, which UDP firewall checks are sent to.
    pub udp_port: u16,
    /// Nothing listens on `tcp_port`: say we are TCP-firewalled, and run no
    /// firewall checks, ours or others'. Otherwise the application has the
    /// TCP side: it passes on the acks peers send there
    /// ([`Kad::firewall_ack`]) and connects back when asked
    /// ([`Event::FirewallCheck`]).
    pub tcp_firewalled: bool,
    /// Say we cannot take unsolicited UDP: other nodes then keep us out of
    /// their routing tables, which suits a short-lived node.
    pub udp_firewalled: bool,
}

/// A datagram to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub to: SocketAddrV4,
    pub bytes: Vec<u8>,
}

/// Something for the application.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// The first packet from the network.
    Connected,
    /// Nothing from the network for [`DISCONNECT_DELAY`] after having had
    /// contact (`HasLostConnection`): aMule stops Kad then, and starts it
    /// again when it reconnects by itself. Told once.
    LostConnection,
    Found {
        search: u32,
        found: Found,
    },
    SearchDone {
        search: u32,
        answers: u32,
        requests: u32,
    },
    /// The TCP firewall check changed its answer (`CKademlia::IsFirewalled`):
    /// `false` when other nodes can connect to our TCP port. We start
    /// firewalled.
    Firewalled(bool),
    /// A node asks us to connect to its TCP port (`KADEMLIA_FIREWALLED2_REQ`,
    /// `CClientList::RequestTCP`): after the hellos, send it
    /// `OP_KAD_FWTCPCHECK_ACK` there. It has been told its IP already.
    FirewallCheck {
        tcp: SocketAddrV4,
        user_hash: Md4Hash,
        /// Its connect options: bit 0 crypt supported, 1 requested, 2 required.
        connect_options: u8,
        /// Where it asked from: a node before Kad version 7 is acked there,
        /// over UDP ([`Kad::firewalled_ack`]), not over TCP.
        udp: SocketAddrV4,
    },
    /// A datagram went out or came in (only with [`Kad::trace_wire`] set).
    Wire(Wire),
    /// A node offers to be our buddy (`KADEMLIA_FINDBUDDY_RES`,
    /// `RequestBuddy`): connect to its TCP port and keep the connection.
    BuddyOffer {
        tcp: SocketAddrV4,
        /// Its Kad port: published with our sources, for callbacks.
        kad_port: u16,
        user_hash: Md4Hash,
        /// Bit 0 crypt supported, 1 requested, 2 required (0 from old nodes).
        connect_options: u8,
    },
    /// A firewalled node asked us to be its buddy and we offered
    /// (`KADEMLIA_FINDBUDDY_REQ`, `IncomingBuddy`): expect it to connect;
    /// callbacks for `buddy_id` go to it.
    BuddyRequest {
        buddy_id: UInt128,
        user_hash: Md4Hash,
        tcp: SocketAddrV4,
        /// The NAT-T transports its request declared (0: none).
        transports: u8,
        /// The UDP port the request came from: its NAT's outside port, the
        /// one a buddy's endpoint hint names (aMule-org #2663).
        udp_port: u16,
    },
    /// A node we serve repeated its `0x51`, keyed so its IP is proven
    /// (`RefreshServedBuddy`, aMule-org #2457): its Kad port and NAT-T
    /// transports as it says them now. It gets no answer.
    BuddyRefresh {
        user_hash: Md4Hash,
        kad: SocketAddrV4,
        transports: u8,
        /// Its block after the 35 bytes, as received (aMule-org #2989).
        block: Vec<u8>,
    },
    /// The UDP firewall test wants this node asked, over TCP
    /// (`DoRequestFirewallCheckUDP`): connect, say hello, send
    /// `OP_FWCHECKUDPREQ` ([`Kad::udp_check_request`]); if the connection
    /// ends without the answer coming, [`Kad::udp_check_ended`].
    UdpFirewallCheck {
        tcp: SocketAddrV4,
    },
    /// The UDP firewall test's answer changed: firewalled or open.
    UdpFirewalled(bool),
    /// A node flooded us and is banned (`MassiveFlood`): aMule bans the
    /// address from the whole client (`AddBannedClient`).
    Banned(Ipv4Addr),
    /// The Kad node protection banned this address from Kad for four
    /// hours: a second refused change of its Kad ID (`LogKadBan`).
    IdentityBan(Ipv4Addr),
    /// Someone wants the firewalled node whose buddy ID is `buddy_id` to
    /// connect to it (`KADEMLIA_CALLBACK_REQ`): if we serve that buddy,
    /// send it `OP_CALLBACK` (`BuildBuddyCallback`).
    CallbackRequest {
        buddy_id: UInt128,
        file: Md4Hash,
        /// The asker, and the TCP port it listens on.
        from: SocketAddrV4,
        /// Its connect options and user hash, when it sent them
        /// (aMule-org #2952): passed on in the `OP_CALLBACK`.
        requester: Option<ed2k_types::kad::CallbackRequester>,
    },
}

/// How a datagram was sent: plain, or obfuscated with which key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireForm {
    Plain,
    /// Keyed on the receiver's Kad ID.
    KadId,
    /// Keyed on the verify key the receiver gave the sender.
    KadVerifyKey,
    /// Keyed on the receiver's user hash (eD2k).
    Ed2k,
}

impl From<udp::KeyKind> for WireForm {
    fn from(k: udp::KeyKind) -> Self {
        match k {
            udp::KeyKind::Ed2k => WireForm::Ed2k,
            udp::KeyKind::KadId => WireForm::KadId,
            udp::KeyKind::KadVerifyKey => WireForm::KadVerifyKey,
        }
    }
}

/// One Kad datagram, for tracing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wire {
    /// Came in (else went out).
    pub incoming: bool,
    pub peer: SocketAddrV4,
    pub opcode: u8,
    pub form: WireForm,
    /// Incoming: it carried the verify key we gave its sender.
    pub receiver_key_valid: bool,
}

/// What a call produced.
#[derive(Debug, Default)]
pub struct Output {
    pub send: Vec<Datagram>,
    pub events: Vec<Event>,
}

/// Counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub packets_in: u64,
    pub packets_out: u64,
    pub bad_packets: u64,
    pub unrequested: u64,
    /// Requests dropped by the flood protection.
    pub flood_drops: u64,
    pub bans: u64,
    /// Publish requests stored.
    pub publishes_stored: u64,
    /// Search requests answered with at least one result.
    pub searches_answered: u64,
    /// Packets that came in obfuscated.
    pub obfuscated_in: u64,
    /// Packets sent obfuscated.
    pub obfuscated_out: u64,
    /// The requests that should carry the receiver key we gave their
    /// sender, by [`ReceiverKeyHandler`]: how many did (valid) and did not
    /// (missing) (`CKadReceiverKeyCounts`).
    pub receiver_keys: [ReceiverKeyCount; ReceiverKeyHandler::COUNT],
    /// The buddy business as Kad sees it.
    pub buddy: BuddyStats,
    /// What Kad costs, as aMule's overhead counters see it.
    pub overhead: Overhead,
}

/// Kad's part of aMule's overhead counters: each packet sent, by its
/// payload (`AddUpOverheadKad(GetPacketSize())`), each received, by the
/// datagram's size (`AddDownOverheadKad(length)`), and what obfuscation
/// added each way (`AddUpOverheadCrypt`, `AddDownOverheadCrypt`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Overhead {
    pub sent: u64,
    pub sent_packets: u64,
    pub received: u64,
    pub received_packets: u64,
    pub crypt_sent: u64,
    pub crypt_received: u64,
}

/// `CBuddyStats`, the part Kad counts: requests to serve as a buddy and
/// what came of them, and our own search for one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BuddyStats {
    /// `KADEMLIA_FINDBUDDY_REQ` handled.
    pub requests_received: u64,
    /// Answered with an offer (`KADEMLIA_FINDBUDDY_RES`).
    pub requests_offered: u64,
    /// Refused: we are firewalled (TCP or UDP) ourselves.
    pub requests_refused_firewalled: u64,
    /// Refused: we already serve a buddy.
    pub requests_refused_full: u64,
    /// Refused: we serve, or have offered to, another node at that address.
    pub requests_refused_same_ip: u64,
    /// Dropped by the flood protection.
    pub requests_rate_limited: u64,
    /// From a node declaring NAT-T transports, while we are open
    /// (`requestsNatT`, `IsNatTCapableRequest`).
    pub requests_natt: u64,
    /// `KADEMLIA_CALLBACK_REQ` dropped by the flood protection.
    pub callbacks_rate_limited: u64,
    /// The most `KADEMLIA_CALLBACK_REQ` from one IP within a minute
    /// (`callbackRequestsPerClient.Peak()`).
    pub callback_requests_peak: u64,
    /// Buddy searches started.
    pub searches: u64,
    /// Due searches held for want of a shared file (`searchesHeld`).
    pub searches_held: u64,
    /// `KADEMLIA_FINDBUDDY_REQ` sent by them.
    pub requests_sent: u64,
    /// Refreshes we sent our buddy as a served node (aMule-org #2457).
    pub refreshes_sent: u64,
    /// Offers for our buddy ID.
    pub offers_received: u64,
    /// Seconds connected and needing a buddy (`NeedsBuddy`), and of those
    /// without one.
    pub needed_secs: u64,
    pub without_buddy_secs: u64,
}

/// `CMinutePeak`: counts per key in one-minute windows.
#[derive(Debug, Clone, Default)]
struct MinutePeak {
    totals: HashMap<u32, u64>,
    window_start: u64,
}

impl MinutePeak {
    const MAX_KEYS: usize = 1024;

    /// Adds one for `key` at `now` (seconds): the key's count this window
    /// (0 when the window already has too many keys).
    fn add(&mut self, key: u32, now: u64) -> u64 {
        if now < self.window_start || now - self.window_start >= 60 {
            self.totals.clear();
            self.window_start = now;
        }
        if !self.totals.contains_key(&key) && self.totals.len() >= Self::MAX_KEYS {
            return 0;
        }
        let n = self.totals.entry(key).or_default();
        *n += 1;
        *n
    }
}

/// How many requests of one kind carried a valid receiver key, and not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiverKeyCount {
    pub valid: u64,
    pub missing: u64,
}

/// The requests whose receiver key is counted (`EKadReceiverKeyHandler`),
/// in aMule's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverKeyHandler {
    KeywordPublish,
    SourcePublish,
    NotesPublish,
    FirewallCheck,
    Firewall2Check,
    FindBuddy,
    Callback,
}

impl ReceiverKeyHandler {
    pub const COUNT: usize = 7;

    /// The handler a request goes to, if its key is counted.
    pub fn of(packet: &KadPacket) -> Option<Self> {
        Some(match packet {
            KadPacket::PublishKeyReq { .. } => Self::KeywordPublish,
            KadPacket::PublishSourceReq { .. } => Self::SourcePublish,
            KadPacket::PublishNotesReq { .. } => Self::NotesPublish,
            KadPacket::FirewalledReq { .. } => Self::FirewallCheck,
            KadPacket::Firewalled2Req { .. } => Self::Firewall2Check,
            KadPacket::FindBuddyReq { .. } => Self::FindBuddy,
            KadPacket::CallbackReq { .. } => Self::Callback,
            _ => return None,
        })
    }
}

/// A served node's refresh waits this long after its last `0x51`.
pub const BUDDY_REFRESH_GAP: u64 = 45;

/// The node.
#[derive(Debug)]
pub struct Kad {
    pub(crate) cfg: Config,
    pub routing: RoutingTable,
    searches: BTreeMap<u32, Search>,
    /// The lookups that ended lately, for the lookup reports.
    recent_lookups: crate::lookups::Recent,
    /// The nodes that took each target's last source or keyword publish
    /// (`kadseeds.dat`, aMule-org #2524, #2550); `saved` on the node's
    /// clock, Unix seconds.
    pub publish_seeds: crate::publish_seeds::Seeds,
    /// [`Self::publish_seeds`] changed since it was last written.
    pub publish_seeds_changed: bool,
    /// The time of the last tick, seconds: when a lookup stopped ended.
    last_now: u64,
    /// The keys the buddy offers (`0x5A`) carried, by the offering node's
    /// Kad endpoint: what our refreshes to the one we link to are keyed
    /// with (aMule-org #2457).
    offer_keys: HashMap<SocketAddrV4, UdpKey>,
    /// When our last `0x51` went out (a buddy search's or a refresh).
    last_find_buddy: Option<u64>,
    /// What we send each node, kept under its flood limits.
    budgets: crate::send_budget::Shared,
    by_target: HashMap<UInt128, u32>,
    next_search: u32,
    tracked: Vec<(u32, u8, u64)>,
    last_contact: u64,
    /// [`Event::LostConnection`] was told since the last contact.
    lost_told: bool,
    next_self_lookup: u64,
    big_timer: u64,
    next_consolidate: u64,
    next_jump_start: u64,
    /// How long lookups wait on a node, from the answers seen (`CFastKad`,
    /// aMule-org #2987); a new node starts it afresh.
    pub fast_kad: crate::fast_kad::FastKad,
    /// The clock in ms the driver sets before each call, for the lookups'
    /// round trips; none: the seconds given.
    clock_ms: Option<u64>,
    /// The UDP port others see us at (`KADEMLIA2_PONG`).
    pub external_port: Option<u16>,
    pub stats: Stats,
    /// What others published to us.
    pub index: Index,
    /// The saved index is still being read (aMule-org #1742): until
    /// [`Kad::adopt_index`], publishes are not taken or acknowledged and
    /// no indexed results are served, so no publish is falsely confirmed.
    pub index_loading: bool,
    tracker: InTracker,
    banned: HashMap<u32, u64>,
    rng: StdRng,
    /// The TCP firewall check (`CPrefs::m_firewallRecheck`).
    recheck: Recheck,
    /// Nodes asked to check it (`CClientList::m_firewallCheckRequests`).
    fw_requests: Requests,
    /// Our public IP as nodes tell it (`CPrefs::m_publicIP`).
    ip_vote: PublicIpVote,
    next_firewall_check: u64,
    /// The answer last given as [`Event::Firewalled`].
    shown_firewalled: bool,
    /// Record every datagram as an [`Event::Wire`].
    pub trace_wire: bool,
    /// `KadStrictAichPublishers`: refuse the AICH hash a keyword publisher
    /// sends when the routing table knows it at a Kad version before
    /// 0x09, which cannot have meant it.
    pub strict_aich_publishers: bool,
    /// `KadProtocol10`: see [`Kad::set_protocol10`].
    protocol10: bool,
    /// Our connect options (`GetMyConnectOptions(true, false)`): bit 0
    /// obfuscation supported, 1 requested, 2 required.
    pub connect_options: u8,
    /// The NAT-T transports we serve (`0x80` uTP, `0x40` QUIC): declared
    /// in the 35th byte of our `0x51`, none (34 bytes) when 0.
    pub natt_transports: u8,
    /// Shared with the TCP listener: the nodes asked to check our port,
    /// with when their request lapses (Unix seconds), so that they may
    /// connect plain when obfuscation is required.
    pub test_ips:
        Option<std::sync::Arc<std::sync::Mutex<std::collections::HashMap<Ipv4Addr, u64>>>>,
    wire: Vec<Wire>,
    /// Legacy challenges out (`CPacketTracking::listChallengeRequests`):
    /// IP, when, the contact, the challenge.
    challenges: Vec<(u32, u64, UInt128, UInt128)>,
    /// We are some firewalled node's buddy (`GetBuddyStatus() ==
    /// Connected`): no more offers. The application keeps it.
    pub serving_buddy: bool,
    /// Every buddy slot not kept for NAT-T nodes is taken: only a request
    /// declaring a NAT-T transport is offered one (aMule-org #2608).
    pub buddy_open_slots_full: bool,
    /// The addresses we serve as a buddy or have offered to, the node at
    /// each (`EIncomingBuddy::SameIP`), and whether we serve it (a keyed
    /// `0x51` of a served node is a refresh). The application keeps it.
    pub buddy_ips: Vec<(Ipv4Addr, Md4Hash, bool)>,
    /// `m_nextFindBuddy`, and the flag it sets (`SetFindBuddy`).
    next_find_buddy: u64,
    find_buddy: bool,
    /// `CBuddyHunt`: the next buddy search is the first of a stretch
    /// without a buddy (it looks up our BuddyID).
    buddy_hunt_first: bool,
    /// A due search is held, nothing being shared.
    buddy_search_held: bool,
    /// We have a buddy, as the last buddy search was told.
    have_buddy: bool,
    /// When the buddy time was last accounted.
    buddy_accounted: Option<u64>,
    callback_requests: MinutePeak,
    /// `CUDPFirewallTester`, and the external port it needs first.
    pub udp_firewall: UdpFirewallTester,
    pub extern_port: ExternalPort,
    next_extern_lookup: u64,
    /// The next ping that keeps our NAT's mapping of an outside port
    /// (aMule-org #2749).
    next_extern_keepalive: u64,
}

/// How long a legacy challenge waits for its answer.
pub const CHALLENGE_TIME: u64 = 180;

/// aMule-order IP of an address.
fn ip_of(a: &SocketAddrV4) -> u32 {
    u32::from(*a.ip())
}

impl Kad {
    pub fn new(cfg: Config, now: u64) -> Self {
        let kad_id = cfg.kad_id;
        let routing = RoutingTable::new(kad_id, now);
        Kad {
            cfg,
            routing,
            searches: BTreeMap::new(),
            recent_lookups: Default::default(),
            publish_seeds: Default::default(),
            publish_seeds_changed: false,
            last_now: 0,
            offer_keys: HashMap::new(),
            last_find_buddy: None,
            budgets: Default::default(),
            by_target: HashMap::new(),
            next_search: 1,
            tracked: Vec::new(),
            last_contact: 0,
            lost_told: false,
            next_self_lookup: now + 3 * 60,
            big_timer: now,
            next_consolidate: now + 45 * 60,
            next_jump_start: now,
            fast_kad: Default::default(),
            clock_ms: None,
            external_port: None,
            stats: Stats::default(),
            index: Index::new(kad_id),
            index_loading: false,
            tracker: InTracker::default(),
            banned: HashMap::new(),
            rng: StdRng::from_entropy(),
            // The first check runs from the start.
            recheck: Recheck::default(),
            fw_requests: Requests::default(),
            ip_vote: PublicIpVote::default(),
            next_firewall_check: now + RECHECK_INTERVAL,
            shown_firewalled: true,
            trace_wire: false,
            strict_aich_publishers: false,
            protocol10: true,
            connect_options: 0x03,
            natt_transports: 0,
            test_ips: None,
            wire: Vec::new(),
            challenges: Vec::new(),
            serving_buddy: false,
            buddy_open_slots_full: false,
            buddy_ips: Vec::new(),
            // The first buddy search waits five minutes, so that a
            // firewalled answer is not a false one.
            next_find_buddy: now + 5 * 60,
            find_buddy: false,
            buddy_hunt_first: true,
            buddy_search_held: false,
            have_buddy: false,
            buddy_accounted: None,
            callback_requests: MinutePeak::default(),
            udp_firewall: UdpFirewallTester::default(),
            extern_port: ExternalPort::default(),
            next_extern_lookup: now,
            next_extern_keepalive: now + EXTERN_KEEPALIVE,
        }
    }

    /// `IsFirewalledUDP(true)`, as far as it is known: the test's answer once
    /// it has one, else what we were told (`Config::udp_firewalled`).
    pub fn udp_firewalled(&mut self, now: u64) -> bool {
        let tcp = self.is_firewalled(now);
        if self.udp_firewall.is_verified(now) {
            self.udp_firewall.is_firewalled(true, tcp, now)
        } else {
            self.cfg.udp_firewalled
        }
    }

    /// `DirectCallbackAvailable`: TCP-firewalled, but the UDP test says
    /// others reach our UDP port. Then sources are published as type 6
    /// (peers ask us over UDP to connect), and no buddy is needed. The UDP
    /// port to publish with them when it is the internal one (`None` when
    /// the external one answered: receivers take the port it came from).
    pub fn direct_callback(&mut self, now: u64) -> Option<Option<u16>> {
        let tcp = self.is_firewalled(now);
        let verified = self.udp_firewall.is_verified(now);
        let udp = self.udp_firewall.is_firewalled(true, tcp, now);
        (tcp && verified && !udp)
            .then(|| (!self.udp_firewall.use_external_port).then_some(self.cfg.udp_port))
    }

    /// The data of `OP_FWCHECKUDPREQ` for a node at `ip`
    /// (`SendFirewallCheckUDPRequest`): our internal and external Kad
    /// ports and our verify key for it.
    pub fn udp_check_request(&self, ip: Ipv4Addr) -> (u16, u16, u32) {
        let external = self.extern_port.get().unwrap_or(0);
        (self.cfg.udp_port, external, self.verify_key(u32::from(ip)))
    }

    /// A UDP firewall test over TCP with the node at `ip` ended without its
    /// answer: `cancelled` when the request never went out (it proves
    /// nothing), else the test failed.
    pub fn udp_check_ended(&mut self, ip: Ipv4Addr, cancelled: bool, now: u64) -> Output {
        let mut out = Output::default();
        let port = self.cfg.udp_port;
        if self
            .udp_firewall
            .result(false, cancelled, u32::from(ip), 0, port, now)
        {
            out.events
                .push(Event::UdpFirewalled(self.udp_firewall.peek().0));
        }
        self.udp_query_next(&mut out);
        out
    }

    /// `ProcessFirewallCheckUDPRequest`: a node asked us over TCP
    /// (`OP_FWCHECKUDPREQ`) to test its UDP ports. Send `KADEMLIA2_FIREWALLUDP`
    /// to its internal port, and its external one if different, keyed with
    /// its verify key; with an error when we already know it (`known`, or it
    /// is in our routing table), as the test would prove nothing.
    /// `KADEMLIA_FIREWALLED_ACK_RES` to `to` (`SendNullPacket`, plain): we
    /// got through to the TCP port of a node before Kad version 7 that
    /// asked us to check it ([`Event::FirewallCheck`]).
    pub fn firewalled_ack(&mut self, to: SocketAddrV4, now: u64) -> Datagram {
        self.packet(
            &KadPacket::FirewalledAckRes,
            to,
            0,
            None,
            UdpKey::default(),
            now,
        )
    }

    pub fn answer_udp_check(
        &mut self,
        to: Ipv4Addr,
        internal: u16,
        external: u16,
        sender_key: u32,
        known: bool,
        now: u64,
    ) -> Vec<Datagram> {
        if internal == 0 {
            return Vec::new();
        }
        let ip = u32::from(to);
        let error = u8::from(known || self.routing.get_by_addr(ip, 0, false).is_some());
        let key = UdpKey::new(sender_key, self.routing.public_ip);
        let mut out = Vec::new();
        for port in [internal, external] {
            if port == 0 || (port == external && external == internal && !out.is_empty()) {
                continue;
            }
            let p = KadPacket::FirewallUdp {
                error,
                incoming_port: port,
            };
            out.push(self.packet(&p, SocketAddrV4::new(to, port), 0, None, key, now));
        }
        out
    }

    /// The key an offer from `kad` carried, as [`Kad::handle`] notes it.
    #[cfg(test)]
    pub(crate) fn note_offer_key_for_test(&mut self, kad: SocketAddrV4, key: UdpKey) {
        self.offer_keys.insert(kad, key);
    }

    /// The refresh a served node sends its buddy at `kad` (its Kad
    /// endpoint, as its offer came from; aMule-org #2457): our `0x51`
    /// again, keyed with the key its `0x5A` carried; none without one, nor
    /// within [`BUDDY_REFRESH_GAP`] of our last `0x51`.
    /// `block` follows the 35 bytes (aMule-org #2989: our IPv6 endpoint),
    /// only here, never in a buddy search's `0x51`, which goes to strangers.
    pub fn refresh_buddy(
        &mut self,
        kad: SocketAddrV4,
        block: Vec<u8>,
        now: u64,
    ) -> Option<Datagram> {
        let key = *self.offer_keys.get(&kad)?;
        if self
            .last_find_buddy
            .is_some_and(|t| now.saturating_sub(t) < BUDDY_REFRESH_GAP)
        {
            return None;
        }
        self.last_find_buddy = Some(now);
        self.stats.buddy.refreshes_sent += 1;
        let p = KadPacket::FindBuddyReq {
            buddy_id: self.cfg.kad_id ^ UInt128::new(u128::MAX),
            user_hash: UInt128::from_be_bytes(self.cfg.user_hash.0),
            tcp_port: self.cfg.tcp_port,
            // The options byte always, so a block can follow it.
            connect_options: Some((self.connect_options & 0x07) | self.natt_transports),
            block,
        };
        Some(self.packet(&p, kad, 0, None, key, now))
    }

    /// `CSearchManager::StopSearch`: the lookup `id` ends now; what it
    /// would still have found is not asked for. `false` when none runs.
    pub fn stop_search(&mut self, id: u32) -> bool {
        match self.searches.remove(&id) {
            Some(s) => {
                self.by_target.remove(&s.target);
                self.recent_lookups.ended(&s, self.last_now);
                true
            }
            None => false,
        }
    }

    /// `CSearchManager::RequestMoreResults`: the lookup `id` asks one node
    /// that answered for more (see [`Search::request_more`]). Whether it
    /// can be asked again afterwards, and what to send; None when no such
    /// lookup runs.
    pub fn request_more(&mut self, id: u32, now: u64) -> Option<(bool, Vec<Datagram>)> {
        let s = self.searches.get_mut(&id)?;
        let target = s.target;
        s.clock_ms = self.clock_ms;
        let action = s.request_more();
        let again = s.can_reask_more();
        let out = action
            .into_iter()
            .map(|a| self.action(a, target, now))
            .collect();
        Some((again, out))
    }

    /// Start a `NODEFWCHECKUDP` lookup (`FindNodeFWCheckUDP`); false, and
    /// none, with no verified contact to ask.
    fn start_udp_check_lookup(&mut self, now: u64, out: &mut Output) -> bool {
        let ids: Vec<u32> = self
            .searches
            .iter()
            .filter(|(_, s)| s.kind == SearchKind::NodeFwCheckUdp)
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            if let Some(s) = self.searches.remove(&id) {
                self.by_target.remove(&s.target);
                self.recent_lookups.ended(&s, now);
            }
        }
        let target = UInt128::new(self.rng.gen());
        // The same choice as `Search::go`.
        if self.routing.closest_to(3, target, 1).is_empty() {
            return false;
        }
        if let Some((_, d)) = self.start(SearchKind::NodeFwCheckUdp, target, now) {
            out.send.extend(d);
        }
        true
    }

    /// `QueryNextClient`: hand the next test contact to the application.
    /// Whether Kad uses an outside UDP port: its UDP check is done, and
    /// we are reached on another port than the configured one.
    pub fn uses_outside_port(&self) -> bool {
        !self.udp_firewall.is_running() && self.udp_firewall.use_external_port
    }

    /// A `KADEMLIA2_PING` to a random contact, whose pong names the port
    /// it saw us at.
    fn ping_a_contact(&mut self, now: u64, out: &mut Output) {
        let picked = self
            .routing
            .contacts()
            .filter(|c| c.version >= 6 && c.kind <= 3)
            .map(|c| (c.addr(), c.version, c.id, c.udp_key))
            .collect::<Vec<_>>();
        if !picked.is_empty() {
            let (to, version, id, key) = picked[self.rng.gen_range(0..picked.len())];
            let d = self.packet(&KadPacket::Ping, to, version, Some(id), key, now);
            out.send.push(d);
        }
    }

    fn udp_query_next(&mut self, out: &mut Output) {
        let ours = self.cfg.kad_id;
        let public = self.routing.public_ip;
        let known_port = !self.extern_port.finding(false);
        let routing = &self.routing;
        if let Some(c) = self.udp_firewall.next_client(
            known_port,
            |c| c.id == ours || (public != 0 && c.ip == public),
            |ip| routing.get_by_addr(ip, 0, false).is_some(),
        ) {
            out.events.push(Event::UdpFirewallCheck {
                tcp: SocketAddrV4::new(Ipv4Addr::from(c.ip), c.tcp_port),
            });
        }
    }

    /// `CClientList::Process` for the buddy: when the time has come (5
    /// minutes after start, then every 20), we are connected and
    /// TCP-firewalled, and have no buddy, look for one: a `FINDBUDDY`
    /// search toward our Kad ID with every bit flipped. The nodes it finds
    /// get `KADEMLIA_FINDBUDDY_REQ`; offers come back as
    /// [`Event::BuddyOffer`]. Not with obfuscation required (callbacks do
    /// not support it): the application does not call it then.
    pub fn buddy_search(
        &mut self,
        have_buddy: bool,
        shared: bool,
        now: u64,
    ) -> Option<(u32, Vec<Datagram>)> {
        // `CBuddyHunt::BuddyLost`: the next hunt starts at our BuddyID.
        if self.have_buddy && !have_buddy {
            self.buddy_hunt_first = true;
        }
        self.have_buddy = have_buddy;
        if self.next_find_buddy <= now {
            self.find_buddy = true;
            // `BuddySearchRetrySeconds` (aMule-org #2459).
            self.next_find_buddy = now + BUDDY_SEARCH_RETRY;
        }
        if !self.find_buddy || have_buddy || !self.is_connected(now) || !self.is_firewalled(now) {
            return None;
        }
        // `NeedsBuddy`: not while the direct callback works.
        if self.direct_callback(now).is_some() {
            return None;
        }
        // With nothing shared no one calls us back: the search stays due
        // until a file is (also when Kad connects before hashing ends).
        if !shared {
            if !self.buddy_search_held {
                self.buddy_search_held = true;
                self.stats.buddy.searches_held += 1;
            }
            return None;
        }
        self.buddy_search_held = false;
        // `BuddySearchTarget`: our BuddyID for the first search of a hunt,
        // so the buddy sits near the key our sources publish; a random
        // target after, to reach other nodes.
        let target = if self.buddy_hunt_first {
            UInt128::new(u128::MAX) ^ self.cfg.kad_id
        } else {
            UInt128::new(self.rng.gen())
        };
        // Already going: try again next time.
        let started = self.start(SearchKind::FindBuddy, target, now)?;
        self.find_buddy = false;
        self.buddy_hunt_first = false;
        self.stats.buddy.searches += 1;
        Some(started)
    }

    /// `NeedsBuddy`, with Kad connected: TCP-firewalled, and the direct
    /// callback not available.
    fn needs_buddy(&mut self, now: u64) -> bool {
        self.is_connected(now) && self.is_firewalled(now) && self.direct_callback(now).is_none()
    }

    /// `AccountBuddyTime`: the time since the last call, while a buddy is
    /// needed, and of that while there is none.
    fn account_buddy_time(&mut self, now: u64) {
        let elapsed = self.buddy_accounted.map_or(0, |t| now.saturating_sub(t));
        self.buddy_accounted = Some(now);
        if self.needs_buddy(now) {
            self.stats.buddy.needed_secs += elapsed;
            if !self.have_buddy {
                self.stats.buddy.without_buddy_secs += elapsed;
            }
        }
    }

    /// `HasActiveLegacyChallenge`
    fn has_active_challenge(&self, ip: u32, now: u64) -> bool {
        self.challenges
            .iter()
            .any(|&(i, t, ..)| i == ip && now.saturating_sub(t) <= CHALLENGE_TIME)
    }

    /// `SendLegacyChallenge`: a contact older than Kad version 7 has no
    /// keys to prove its IP, so it is sent a `KADEMLIA2_REQ` for a random
    /// target, plain; an answer naming that target proves the IP is its
    /// own. One challenge per IP at a time.
    fn send_legacy_challenge(
        &mut self,
        to: SocketAddrV4,
        contact: UInt128,
        now: u64,
        out: &mut Output,
    ) {
        let ip = ip_of(&to);
        if self.has_active_challenge(ip, now) {
            return;
        }
        let mut challenge = UInt128::new(self.rng.gen());
        if challenge.is_zero() {
            challenge = UInt128::new(1);
        }
        let req = KadPacket::Req {
            count: FindType::FindValue.into(),
            target: challenge,
            receiver: contact,
        };
        // Those versions have no obfuscation.
        let d = self.packet(&req, to, 0, None, UdpKey::default(), now);
        out.send.push(d);
        self.challenges
            .retain(|&(_, t, ..)| now.saturating_sub(t) <= CHALLENGE_TIME);
        self.challenges.push((ip, now, contact, challenge));
    }

    /// `IsLegacyChallenge` for a `KADEMLIA2_RES`: the contact it verifies.
    fn take_challenge(&mut self, ip: u32, target: UInt128, now: u64) -> Option<UInt128> {
        let i = self.challenges.iter().position(|&(i, t, _, c)| {
            i == ip && now.saturating_sub(t) < CHALLENGE_TIME && c == target
        })?;
        Some(self.challenges.remove(i).2)
    }

    /// The datagrams recorded since the last call (with [`Self::trace_wire`]).
    pub fn take_wire(&mut self) -> Vec<Wire> {
        std::mem::take(&mut self.wire)
    }

    fn record_wire(&mut self, w: Wire) {
        if self.trace_wire {
            self.wire.push(w);
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// `IsConnected`: a packet came in lately.
    pub fn is_connected(&self, now: u64) -> bool {
        self.last_contact != 0 && now.saturating_sub(self.last_contact) < DISCONNECT_DELAY
    }

    pub fn searches(&self) -> impl Iterator<Item = &Search> {
        self.searches.values()
    }

    /// `GetLookupSnapshots`: the lookups running and those ended lately,
    /// as `EC_OP_GET_KAD_LOOKUPS` tells them.
    pub fn lookups(&self, now: u64) -> Vec<crate::lookups::LookupReport> {
        self.recent_lookups.reports(self.searches.values(), now)
    }

    // ------------------------------------------------------------ firewall

    /// `CKademlia::IsFirewalled`: other nodes cannot connect to our TCP port
    /// (or we do not know yet).
    pub fn is_firewalled(&self, now: u64) -> bool {
        self.cfg.tcp_firewalled || self.recheck.is_firewalled(now)
    }

    /// Our public IP as nodes tell it (aMule order; 0 if unknown).
    pub fn public_ip(&self) -> u32 {
        self.ip_vote.get()
    }

    /// The public IP saved with the Kad preferences (`preferencesKad.dat`).
    pub fn load_public_ip(&mut self, ip: u32) {
        self.ip_vote.load(ip);
        self.routing.public_ip = ip;
    }

    /// `OP_KAD_FWTCPCHECK_ACK` came over a TCP connection from `ip`: a node
    /// we asked got through to our TCP port. Whether it counted (each node
    /// asked counts once).
    pub fn firewall_ack(&mut self, ip: Ipv4Addr, now: u64) -> bool {
        if !self.fw_requests.take(u32::from(ip), Reply::Reachable, now) {
            return false;
        }
        self.recheck.add_confirmation();
        true
    }

    /// Start as if enough nodes had reached our TCP port (the application
    /// knows it is reachable). The hourly check still runs and can say
    /// otherwise.
    pub fn assume_tcp_open(&mut self) {
        for _ in 0..crate::firewall::CONFIRMATIONS {
            self.recheck.add_confirmation();
        }
    }

    /// `CKademliaUDPListener::FirewalledCheck`: ask a node that said hello
    /// to check our TCP port, while the check wants answers.
    fn firewalled_check(
        &mut self,
        to: SocketAddrV4,
        version: u8,
        key: UdpKey,
        now: u64,
        out: &mut Output,
    ) {
        if self.cfg.tcp_firewalled || !self.recheck.awaiting_answers() {
            return;
        }
        let p = if version > 6 {
            KadPacket::Firewalled2Req {
                tcp_port: self.cfg.tcp_port,
                user_hash: UInt128::from_be_bytes(self.cfg.user_hash.0),
                connect_options: self.connect_options,
            }
        } else {
            KadPacket::FirewalledReq {
                tcp_port: self.cfg.tcp_port,
            }
        };
        let d = self.packet(&p, to, version, None, key, now);
        out.send.push(d);
        self.fw_requests.add(ip_of(&to), now);
        if let Some(ips) = &self.test_ips {
            let mut ips = ips.lock().unwrap_or_else(|e| e.into_inner());
            let until = ips.entry(*to.ip()).or_insert(0);
            *until = (*until).max(now + crate::firewall::REQUEST_LIFETIME);
        }
    }

    /// Our verify key for `ip` (`GetUDPVerifyKey`).
    pub(crate) fn verify_key(&self, ip: u32) -> u32 {
        udp::udp_verify_key(self.cfg.udp_key_secret, Ipv4Addr::from(ip))
    }

    // ------------------------------------------------------------ nodes.dat

    /// `ReadFile`: the contacts of a nodes.dat into the routing table.
    /// Returns how many were taken.
    pub fn load_nodes(&mut self, nodes: &nodes_dat::NodesDat, now: u64) -> usize {
        let all_verified = nodes.treat_all_as_verified();
        let mut n = 0;
        for c in &nodes.contacts {
            if c.version <= 1 {
                continue;
            }
            let key = c
                .udp_key
                .map(|k| UdpKey::new(k.key, k.ip))
                .unwrap_or_default();
            let mut verified = c.is_verified();
            if self.routing.add(
                c.id,
                u32::from(c.ip),
                c.udp_port,
                c.tcp_port,
                c.version,
                key,
                &mut verified,
                false,
                false,
                now,
            ) {
                n += 1;
            }
        }
        if all_verified {
            self.routing.set_all_verified();
        }
        n
    }

    /// `WriteFile`: a nodes.dat (version 2) of up to 200 contacts, or
    /// `None` with fewer than 25.
    pub fn nodes_to_save(&mut self) -> Option<nodes_dat::NodesDat> {
        let rng = &mut self.rng;
        let mut pick = || rng.gen::<usize>();
        let mut list = self.routing.bootstrap_contacts(200, &mut pick);
        list.truncate(CONTACT_FILE_LIMIT);
        if list.len() < 25 {
            return None;
        }
        let contacts: Vec<nodes_dat::Contact> = list
            .iter()
            .map(|c| nodes_dat::Contact {
                id: c.id,
                ip: Ipv4Addr::from(c.ip),
                udp_port: c.udp_port,
                tcp_port: c.tcp_port,
                version: c.version,
                udp_key: Some(nodes_dat::KadUdpKey {
                    key: c.udp_key.key,
                    ip: c.udp_key.ip,
                }),
                verified: Some(c.ip_verified as u8),
            })
            .collect();
        nodes_dat::NodesDat::for_writing(&contacts)
    }

    // ------------------------------------------------------------ sending

    fn track(&mut self, ip: u32, op: impl Into<u8>, now: u64) {
        self.tracked.push((ip, op.into(), now));
    }

    /// `IsOnOutTrackList` (and take it off).
    fn was_requested(&mut self, ip: u32, op: impl Into<u8>, now: u64) -> bool {
        let op: u8 = op.into();
        match self
            .tracked
            .iter()
            .position(|&(i, o, t)| i == ip && o == op && now.saturating_sub(t) < TRACK_TIME)
        {
            Some(p) => {
                self.tracked.remove(p);
                true
            }
            None => false,
        }
    }

    /// `SendPacket`: obfuscated with the receiver's Kad ID (or its key)
    /// when it is version 6 or later.
    fn packet(
        &mut self,
        p: &KadPacket,
        to: SocketAddrV4,
        version: u8,
        crypt_id: Option<UInt128>,
        key: UdpKey,
        now: u64,
    ) -> Datagram {
        let ip = ip_of(&to);
        // Responses are tracked to check what answers them.
        let tracked: Option<u8> = match p {
            KadPacket::BootstrapReq => Some(Opcode::BootstrapReq.into()),
            KadPacket::HelloReq(_) => Some(Opcode::HelloReq.into()),
            KadPacket::HelloRes(_) => Some(Opcode::HelloRes.into()),
            KadPacket::Req { .. } => Some(Opcode::Req.into()),
            KadPacket::Ping => Some(Opcode::Ping.into()),
            KadPacket::FindBuddyReq { .. } => Some(p.opcode()),
            _ => None,
        };
        if let Some(op) = tracked {
            self.track(ip, op, now);
        }
        let plain = p.to_datagram();
        let plain_len = plain.len() as u64;
        let receiver_key = key.value_for(self.routing.public_ip);
        let id = crypt_id.filter(|id| !id.is_zero() && version >= 6);
        let ckey = match (id, receiver_key) {
            (Some(id), _) => Some(ClientKey::KadId(id)),
            (None, k) if k != 0 => Some(ClientKey::KadVerifyKey(k)),
            _ => None,
        };
        let bytes = match ckey {
            Some(k) => udp::encrypt_client(
                &plain,
                &k,
                VerifyKeys {
                    receiver: receiver_key,
                    sender: self.verify_key(ip),
                },
                &mut self.rng,
            ),
            None => plain,
        };
        self.stats.packets_out += 1;
        if ckey.is_some() {
            self.stats.obfuscated_out += 1;
        }
        let o = &mut self.stats.overhead;
        o.sent += plain_len.saturating_sub(2);
        o.sent_packets += 1;
        o.crypt_sent += (bytes.len() as u64).saturating_sub(plain_len);
        self.record_wire(Wire {
            incoming: false,
            peer: to,
            opcode: p.opcode(),
            form: ckey.map_or(WireForm::Plain, |k| k.kind().into()),
            receiver_key_valid: false,
        });
        Datagram { to, bytes }
    }

    /// Send any packet (tests play the parts the node does not have yet).
    #[cfg(test)]
    pub(crate) fn send_to_test(
        &mut self,
        p: &KadPacket,
        to: SocketAddrV4,
        version: u8,
        crypt_id: Option<UInt128>,
        now: u64,
    ) -> Datagram {
        self.packet(p, to, version, crypt_id, UdpKey::default(), now)
    }

    /// As [`send_to_test`](Self::send_to_test), carrying `key` as the
    /// receiver key.
    #[cfg(test)]
    pub(crate) fn packet_for_test(
        &mut self,
        p: &KadPacket,
        to: SocketAddrV4,
        version: u8,
        crypt_id: Option<UInt128>,
        key: UdpKey,
        now: u64,
    ) -> Datagram {
        self.packet(p, to, version, crypt_id, key, now)
    }

    fn send_to_contact(&mut self, p: &KadPacket, c: &Contact, now: u64) -> Datagram {
        self.packet(p, c.addr(), c.version, Some(c.id), c.udp_key, now)
    }

    /// `SendMyDetails`
    #[cfg(test)]
    pub(crate) fn my_details_for_test(&self, now: u64) -> Hello {
        self.my_details(8, false, now)
    }

    fn my_details(&self, target_version: u8, request_ack: bool, now: u64) -> Hello {
        let mut misc = 0;
        let tcp_firewalled = self.is_firewalled(now);
        if target_version >= 8 && (request_ack || tcp_firewalled || self.cfg.udp_firewalled) {
            misc = (request_ack as u8) << 2
                | (tcp_firewalled as u8) << 1
                | self.cfg.udp_firewalled as u8;
        }
        Hello {
            id: self.cfg.kad_id,
            tcp_port: self.cfg.tcp_port,
            version: advertised_version(self.protocol10),
            udp_port: None,
            misc_options: misc,
        }
    }

    fn action(&mut self, a: Action, search_target: UInt128, now: u64) -> Datagram {
        match a {
            Action::FindNodes { to, count } => self.send_to_contact(
                &KadPacket::Req {
                    count,
                    target: search_target,
                    receiver: to.id,
                },
                &to,
                now,
            ),
            Action::SearchKey { to, terms } => self.send_to_contact(
                &KadPacket::SearchKeyReq {
                    target: search_target,
                    start: 0,
                    terms: Some(terms),
                },
                &to,
                now,
            ),
            Action::SearchSource { to, size } => self.send_to_contact(
                &KadPacket::SearchSourceReq {
                    target: search_target,
                    start: 0,
                    size,
                },
                &to,
                now,
            ),
            Action::SearchNotes { to, size } => self.send_to_contact(
                &KadPacket::SearchNotesReq {
                    target: search_target,
                    size,
                },
                &to,
                now,
            ),
            Action::PublishKey { to, files } => {
                let protocol10 = self.protocol10;
                self.send_to_contact(
                    &KadPacket::PublishKeyReq {
                        key: search_target,
                        files: files
                            .into_iter()
                            .map(|(id, tags)| {
                                (
                                    id,
                                    keyword_tags_for(tags, protocol10, to.version)
                                        .into_iter()
                                        .map(SizedTag::new)
                                        .collect(),
                                )
                            })
                            .collect(),
                    },
                    &to,
                    now,
                )
            }
            Action::FindBuddy { to } => {
                self.stats.buddy.requests_sent += 1;
                self.last_find_buddy = Some(now);
                self.send_to_contact(
                    &KadPacket::FindBuddyReq {
                        block: Vec::new(),
                        buddy_id: search_target,
                        user_hash: UInt128::from_be_bytes(self.cfg.user_hash.0),
                        tcp_port: self.cfg.tcp_port,
                        connect_options: (self.natt_transports != 0)
                            .then_some((self.connect_options & 0x07) | self.natt_transports),
                    },
                    &to,
                    now,
                )
            }
            Action::PublishSource { to, tags } => self.send_to_contact(
                &KadPacket::PublishSourceReq {
                    file: search_target,
                    // Our user hash names us as the source.
                    source: UInt128::from_be_bytes(self.cfg.user_hash.0),
                    tags: tags.into_iter().map(SizedTag::new).collect(),
                },
                &to,
                now,
            ),
            Action::PublishNotes { to, tags } => self.send_to_contact(
                &KadPacket::PublishNotesReq {
                    file: search_target,
                    // Notes go by our Kad ID.
                    source: self.cfg.kad_id,
                    tags: tags.into_iter().map(SizedTag::new).collect(),
                },
                &to,
                now,
            ),
        }
    }

    /// The clock in ms for what follows: the driver's, so a lookup's
    /// round trips are timed finer than the seconds given.
    pub fn set_clock_ms(&mut self, ms: u64) {
        self.clock_ms = Some(ms);
    }

    /// Send `KADEMLIA2_BOOTSTRAP_REQ` to an address (unobfuscated: its ID is unknown).
    pub fn bootstrap(&mut self, to: SocketAddrV4, now: u64) -> Datagram {
        self.packet(
            &KadPacket::BootstrapReq,
            to,
            0,
            None,
            UdpKey::default(),
            now,
        )
    }

    // ------------------------------------------------------------ searches

    fn start(
        &mut self,
        kind: SearchKind,
        target: UInt128,
        now: u64,
    ) -> Option<(u32, Vec<Datagram>)> {
        if self.by_target.contains_key(&target) {
            return None;
        }
        let id = self.next_search;
        self.next_search += 1;
        let mut s = Search::new(id, kind, target, now);
        s.budgets = Some(self.budgets.clone());
        s.clock_ms = self.clock_ms;
        self.set_budget_clock(now);
        if matches!(
            s.kind,
            SearchKind::StoreSource { .. } | SearchKind::StoreKeyword { .. }
        ) {
            s.add_seeds(&self.routing, self.usable_seeds(target, now));
        }
        let actions = s.go(&self.routing);
        self.searches.insert(id, s);
        self.by_target.insert(target, id);
        let out = actions
            .into_iter()
            .map(|a| self.action(a, target, now))
            .collect();
        Some((id, out))
    }

    /// `IsUsableSeed`: the seeds of `target`'s last publish, still current,
    /// that pass the checks every contact does (checked now, so a filter
    /// loaded since keeps them out).
    fn usable_seeds(&self, target: UInt128, now: u64) -> Vec<Contact> {
        let now32 = now as u32;
        let Some(e) = self.publish_seeds.get(&target) else {
            return Vec::new();
        };
        if !e.is_current(now32) {
            return Vec::new();
        }
        e.seeds
            .iter()
            .filter(|s| s.version > 1 && self.routing.usable_address(s.ip, s.udp_port, s.version))
            .map(|s| s.contact(now))
            .collect()
    }

    /// `PublishSeedsBusy` (aMule-org #2524): the targets whose last source
    /// publish went to a node with no source store left this minute; their
    /// next publish waits a little, so it does not skip that node.
    pub fn publish_seeds_busy(&self, now: u64) -> Vec<UInt128> {
        let mut b = self.budgets.lock().unwrap_or_else(|e| e.into_inner());
        self.publish_seeds
            .iter()
            .filter(|(_, e)| e.is_current(now as u32))
            .filter(|(_, e)| {
                e.seeds
                    .iter()
                    .any(|s| !b.source_stores.allows(s.ip, now, 1))
            })
            .map(|(t, _)| *t)
            .collect()
    }

    /// `RecordFailedBuddyIP` (aMule-org #2238): our buddy connection to
    /// `ip` failed; the buddy hunt passes over it for an hour.
    pub fn buddy_failed(&mut self, ip: Ipv4Addr, now: u64) {
        let mut b = self.budgets.lock().unwrap_or_else(|e| e.into_inner());
        b.failed_buddies.retain(|_, t| *t > now);
        b.failed_buddies
            .insert(u32::from(ip), now + crate::send_budget::FAILED_BUDDY_FOR);
    }

    /// `KeepPublishSeeds`: a source or keyword publish that ran its course
    /// leaves the nodes that took it for the next one.
    fn keep_publish_seeds(&mut self, s: &Search, now: u64) {
        if !matches!(
            s.kind,
            SearchKind::StoreSource { .. } | SearchKind::StoreKeyword { .. }
        ) {
            return;
        }
        let seeds = s.publish_seeds();
        if seeds.is_empty() {
            self.publish_seeds_changed |= self.publish_seeds.remove(&s.target).is_some();
            return;
        }
        self.publish_seeds.insert(
            s.target,
            crate::publish_seeds::Entry {
                saved: now as u32,
                seeds,
            },
        );
        self.publish_seeds_changed = true;
    }

    /// `FindNode`: a routing lookup.
    pub fn find_node(
        &mut self,
        target: UInt128,
        complete: bool,
        now: u64,
    ) -> Option<(u32, Vec<Datagram>)> {
        let kind = if complete {
            SearchKind::NodeComplete
        } else {
            SearchKind::Node
        };
        self.start(kind, target, now)
    }

    /// A keyword search (`PrepareFindKeywords`); returns the search ID, the
    /// keyword it looks up, and what to send.
    pub fn search_keyword(
        &mut self,
        params: &SearchParams,
        now: u64,
    ) -> Result<(u32, String, Vec<Datagram>), SearchError> {
        let (keyword, terms) = encode_kad_search(params)?;
        let word = kad_words(&keyword)
            .into_iter()
            .next()
            .ok_or(SearchError::Query(QueryError::NoKeyword))?;
        let target = keyword_target(&word);
        let (id, out) = self
            .start(SearchKind::Keyword { terms }, target, now)
            .ok_or(SearchError::AlreadySearching)?;
        if let Some(s) = self.searches.get_mut(&id) {
            s.keyword = word.clone();
        }
        Ok((id, word, out))
    }

    /// `NOTES`: others' comments and ratings of a file.
    pub fn search_notes(
        &mut self,
        hash: Md4Hash,
        size: u64,
        now: u64,
    ) -> Result<(u32, Vec<Datagram>), SearchError> {
        let target = UInt128::from_be_bytes(hash.0);
        self.start(SearchKind::Notes { size }, target, now)
            .ok_or(SearchError::AlreadySearching)
    }

    /// A source search for a file.
    pub fn search_sources(
        &mut self,
        hash: Md4Hash,
        size: u64,
        now: u64,
    ) -> Result<(u32, Vec<Datagram>), SearchError> {
        let target = UInt128::from_be_bytes(hash.0);
        self.start(SearchKind::Source { size }, target, now)
            .ok_or(SearchError::AlreadySearching)
    }

    /// `STOREKEYWORD`: publish files under a keyword (`keyword_target` of
    /// the word). Each file is its ID and the tags a keyword search
    /// returns ([`keyword_publish_tags`]).
    pub fn store_keyword(
        &mut self,
        target: UInt128,
        files: Vec<(UInt128, Vec<Tag>)>,
        now: u64,
    ) -> Result<(u32, Vec<Datagram>), SearchError> {
        self.start(SearchKind::StoreKeyword { files }, target, now)
            .ok_or(SearchError::AlreadySearching)
    }

    /// `STOREFILE`: publish ourselves as a source of a file, with these
    /// source tags ([`source_publish_tags`]).
    pub fn store_source(
        &mut self,
        hash: Md4Hash,
        size: u64,
        tags: Vec<Tag>,
        now: u64,
    ) -> Result<(u32, Vec<Datagram>), SearchError> {
        let target = UInt128::from_be_bytes(hash.0);
        self.start(
            SearchKind::StoreSource {
                tags,
                size,
                marked: false,
            },
            target,
            now,
        )
        .ok_or(SearchError::AlreadySearching)
    }

    /// [`Kad::store_source`] with the buddy pointer marker for keyed
    /// storers (aMule-org #2565).
    pub fn store_source_marked(
        &mut self,
        hash: Md4Hash,
        size: u64,
        tags: Vec<Tag>,
        now: u64,
    ) -> Result<(u32, Vec<Datagram>), SearchError> {
        let target = UInt128::from_be_bytes(hash.0);
        self.start(
            SearchKind::StoreSource {
                tags,
                size,
                marked: true,
            },
            target,
            now,
        )
        .ok_or(SearchError::AlreadySearching)
    }

    /// `STOREPOINTER` (aMule-org #2565): our buddy pointer, at our user
    /// hash with every bit flipped ([`pointer_key`]), with these tags
    /// ([`pointer_publish_tags`]).
    pub fn store_pointer(
        &mut self,
        tags: Vec<Tag>,
        now: u64,
    ) -> Result<(u32, Vec<Datagram>), SearchError> {
        let target = pointer_key(self.cfg.user_hash);
        self.start(SearchKind::StorePointer { tags }, target, now)
            .ok_or(SearchError::AlreadySearching)
    }

    /// `STORENOTES`: publish our comment and rating of a file, with these
    /// tags ([`notes_publish_tags`]).
    pub fn store_notes(
        &mut self,
        hash: Md4Hash,
        size: u64,
        tags: Vec<Tag>,
        now: u64,
    ) -> Result<(u32, Vec<Datagram>), SearchError> {
        let target = UInt128::from_be_bytes(hash.0);
        self.start(SearchKind::StoreNotes { tags, size }, target, now)
            .ok_or(SearchError::AlreadySearching)
    }

    /// Publish searches running now, keyword and source
    /// (`GetTotalStoreKey`, `GetTotalStoreSrc`).
    pub fn store_counts(&self) -> (usize, usize) {
        let mut k = (0, 0);
        // A publish that stopped (enough nodes took it, or none left) only
        // waits for late answers: it holds no slot (aMule-org #2502, #2510).
        for s in self.searches.values().filter(|s| !s.is_stopping()) {
            match s.kind {
                SearchKind::StoreKeyword { .. } => k.0 += 1,
                // The pointer goes in a source publish slot.
                SearchKind::StoreSource { .. } | SearchKind::StorePointer { .. } => k.1 += 1,
                _ => {}
            }
        }
        k
    }

    /// Notes publishes running now (`GetTotalStoreNotes`).
    pub fn store_notes_count(&self) -> usize {
        self.searches
            .values()
            .filter(|s| matches!(s.kind, SearchKind::StoreNotes { .. }))
            .count()
    }

    // ------------------------------------------------------------ timers

    /// Run the timers; call it about once a second.
    pub fn tick(&mut self, now: u64) -> Output {
        let mut out = Output::default();
        self.last_now = now;
        self.set_budget_clock(now);
        self.account_buddy_time(now);
        if self.last_contact != 0 && !self.is_connected(now) && !self.lost_told {
            self.lost_told = true;
            out.events.push(Event::LostConnection);
        }
        self.tracked
            .retain(|&(_, _, t)| now.saturating_sub(t) < TRACK_TIME);

        if self.next_self_lookup <= now {
            self.next_self_lookup = now + 4 * 3600;
            if let Some((_, d)) = self.find_node(self.cfg.kad_id, true, now) {
                out.send.extend(d);
            }
        }
        if self.big_timer <= now {
            let random: u128 = self.rng.gen();
            let stale = self.last_contact != 0
                && now.saturating_sub(self.last_contact) > DISCONNECT_DELAY - 5 * 60;
            if let Some(target) = self.routing.big_timer(now, random, stale) {
                self.big_timer = now + 10;
                if let Some((_, d)) = self.find_node(target, false, now) {
                    out.send.extend(d);
                }
            }
        }
        for c in self.routing.small_timer(now) {
            let hello = KadPacket::HelloReq(self.my_details(c.version, false, now));
            let d = self.send_to_contact(&hello, &c, now);
            out.send.push(d);
        }
        if self.next_consolidate <= now {
            self.next_consolidate = now + 45 * 60;
            self.routing.consolidate(now);
        }
        // `RecheckFirewalled`, every hour.
        if self.next_firewall_check <= now {
            self.next_firewall_check = now + RECHECK_INTERVAL;
            self.recheck.start(now);
            // `ReCheckFirewallUDP(false)` too.
            if self.last_contact != 0 && self.udp_firewall.recheck(false, now) {
                // Our external port may have changed too (`FindExternKadPort(true)`).
                self.extern_port.finding(true);
                if !self.start_udp_check_lookup(now, &mut out) {
                    self.udp_firewall.search_not_started();
                }
            }
        }
        // While the UDP test waits for our external port, a node is pinged
        // every 15 seconds; its pong says the port it saw.
        // So does a new measurement after a pong saw the port move.
        let outside = self.uses_outside_port();
        if self.next_extern_lookup <= now {
            self.next_extern_lookup = now + 15;
            if (self.udp_firewall.is_running() || outside) && self.extern_port.finding(false) {
                self.ping_a_contact(now, &mut out);
            }
        }
        // While we use an outside port, a ping a minute keeps the NAT's
        // mapping, and its pong checks the port (aMule-org #2749).
        if self.next_extern_keepalive <= now {
            self.next_extern_keepalive = now + EXTERN_KEEPALIVE;
            if outside && !self.extern_port.finding(false) {
                self.ping_a_contact(now, &mut out);
            }
        }
        let firewalled = self.is_firewalled(now);
        if firewalled != self.shown_firewalled {
            self.shown_firewalled = firewalled;
            out.events.push(Event::Firewalled(firewalled));
        }
        if self.next_jump_start <= now {
            self.next_jump_start = now + 1;
            let ids: Vec<u32> = self.searches.keys().copied().collect();
            for id in ids {
                let Some(s) = self.searches.get_mut(&id) else {
                    continue;
                };
                let target = s.target;
                s.clock_ms = self.clock_ms;
                s.max_pending_ms = u64::from(self.fast_kad.estimate());
                let (done, actions) = s.tick(now);
                if done {
                    let s = self.searches.remove(&id).expect("present");
                    self.by_target.remove(&s.target);
                    self.recent_lookups.ended(&s, now);
                    self.keep_publish_seeds(&s, now);
                    // Lookups and publishes report how they went; for a
                    // publish, answers are the nodes that took it.
                    if !matches!(
                        s.kind,
                        SearchKind::Node | SearchKind::NodeComplete | SearchKind::NodeFwCheckUdp
                    ) {
                        out.events.push(Event::SearchDone {
                            search: id,
                            answers: s.answering_nodes(),
                            requests: s.requests,
                        });
                    }
                    continue;
                }
                for a in actions {
                    let d = self.action(a, target, now);
                    out.send.push(d);
                }
            }
        }
        out
    }

    // ------------------------------------------------------------ receiving

    /// Handle a datagram from `from`.
    /// The budgets count with the node's time.
    fn set_budget_clock(&self, now: u64) {
        self.budgets.lock().unwrap_or_else(|e| e.into_inner()).now = now;
    }

    /// Lookups and stores passed over this run for want of budget
    /// (lookups, keyword stores, source stores).
    pub fn budget_skips(&self) -> (u64, u64, u64) {
        let b = self.budgets.lock().unwrap_or_else(|e| e.into_inner());
        (
            b.lookups.skipped,
            b.keyword_stores.skipped,
            b.source_stores.skipped,
        )
    }

    pub fn handle(&mut self, from: SocketAddrV4, datagram: &[u8], now: u64) -> Output {
        self.set_budget_clock(now);
        let mut out = Output::default();
        let ip = ip_of(&from);
        let port = from.port();
        if self.banned.get(&ip).is_some_and(|&until| until > now) {
            return out;
        }
        // Decrypt (DecryptReceivedClient): our Kad ID, then our verify key for the sender.
        let (plain, valid_receiver_key, sender_key, form) = match datagram.first() {
            Some(&b) if b == Protocol::Kademlia as u8 || b == Protocol::KademliaPacked as u8 => {
                (datagram.to_vec(), false, UdpKey::default(), WireForm::Plain)
            }
            _ => {
                let own = OwnKeys {
                    user_hash: self.cfg.user_hash,
                    sender_ip: (*from.ip()).into(),
                    kad_id: Some(self.cfg.kad_id),
                    verify_key: Some(self.verify_key(ip)),
                };
                match udp::decrypt_client(datagram, &own) {
                    Some(d) if d.kad => (
                        d.payload,
                        d.verify.receiver == self.verify_key(ip),
                        UdpKey::new(d.verify.sender, self.routing.public_ip),
                        d.key.into(),
                    ),
                    _ => {
                        self.stats.bad_packets += 1;
                        return out;
                    }
                }
            }
        };
        // Counted once it reads as Kad (`CClientUDPSocket::OnPacketReceived`).
        let o = &mut self.stats.overhead;
        o.received += datagram.len() as u64;
        o.received_packets += 1;
        o.crypt_received += (datagram.len() - plain.len().min(datagram.len())) as u64;
        // No unobfuscated packets from port 53 (DNS).
        if port == 53 && sender_key.is_empty() {
            return out;
        }
        let packet = match KadPacket::parse(&plain) {
            Ok(p) => p,
            Err(_) => {
                self.stats.bad_packets += 1;
                return out;
            }
        };
        self.stats.packets_in += 1;
        if form != WireForm::Plain {
            self.stats.obfuscated_in += 1;
        }
        self.record_wire(Wire {
            incoming: true,
            peer: from,
            opcode: packet.opcode(),
            form,
            receiver_key_valid: valid_receiver_key,
        });
        // The buddy counters around the flood protection.
        let opcode = packet.opcode();
        let find_buddy = opcode == ed2k_types::kad::v1::Opcode::FindBuddyReq as u8;
        let callback = opcode == ed2k_types::kad::v1::Opcode::CallbackReq as u8;
        if callback {
            let n = self.callback_requests.add(ip, now);
            let peak = &mut self.stats.buddy.callback_requests_peak;
            *peak = (*peak).max(n);
        }
        let admission = self
            .tracker
            .admit(ip, opcode, valid_receiver_key, now * 1000);
        if !matches!(admission, Admission::Allowed) {
            if find_buddy {
                self.stats.buddy.requests_rate_limited += 1;
            } else if callback {
                self.stats.buddy.callbacks_rate_limited += 1;
            }
        }
        match admission {
            Admission::Allowed => {}
            Admission::Drop => {
                self.stats.flood_drops += 1;
                return out;
            }
            Admission::MassiveFlood => {
                // Only keyed packets get here: the sender cannot be spoofed.
                self.stats.bans += 1;
                self.banned.insert(ip, now + BAN_TIME);
                out.events.push(Event::Banned(*from.ip()));
                if let Some(id) = self.routing.get_by_addr(ip, port, false).map(|c| c.id) {
                    if let Some(c) = self.routing.get_mut(id) {
                        c.kind = 4;
                        c.expires = 1;
                    }
                }
                return out;
            }
        }
        if self.last_contact == 0 {
            out.events.push(Event::Connected);
        }
        self.last_contact = now;
        self.lost_told = false;
        // `AddKadReceiverKeyObservation`, as each of these handlers starts
        // (the Kad 1 firewall check too, which we do not answer).
        if let Some(h) = ReceiverKeyHandler::of(&packet) {
            let c = &mut self.stats.receiver_keys[h as usize];
            if valid_receiver_key {
                c.valid += 1;
            } else {
                c.missing += 1;
            }
        }
        self.dispatch(packet, from, valid_receiver_key, sender_key, now, &mut out);
        // `CUDPFirewallTester::Connected`, on each Kad packet: the round's
        // lookup once a verified contact can be asked (aMule-org #2983:
        // the first packets of a bootstrap come before one).
        if self.udp_firewall.wants_search() && self.start_udp_check_lookup(now, &mut out) {
            self.udp_firewall.connected(now);
        }
        out.events.extend(
            self.routing
                .take_new_bans()
                .into_iter()
                .map(|ip| Event::IdentityBan(Ipv4Addr::from(ip))),
        );
        out
    }

    /// `AddContact2`: the sender of a hello, unless it is UDP-firewalled.
    fn add_hello_sender(
        &mut self,
        h: &Hello,
        ip: u32,
        port: &mut u16,
        key: UdpKey,
        verified: &mut bool,
        now: u64,
    ) -> bool {
        if let Some(p) = h.udp_port {
            *port = p;
        }
        if h.udp_firewalled() {
            return false;
        }
        self.routing.add(
            h.id, ip, *port, h.tcp_port, h.version, key, verified, true, true, now,
        )
    }

    fn dispatch(
        &mut self,
        packet: KadPacket,
        from: SocketAddrV4,
        valid_key: bool,
        sender_key: UdpKey,
        now: u64,
        out: &mut Output,
    ) {
        let ip = ip_of(&from);
        let mut port = from.port();
        if self.index_loading
            && matches!(
                packet,
                KadPacket::SearchKeyReq { .. }
                    | KadPacket::SearchSourceReq { .. }
                    | KadPacket::SearchNotesReq { .. }
                    | KadPacket::PublishKeyReq { .. }
                    | KadPacket::PublishSourceReq { .. }
                    | KadPacket::PublishNotesReq { .. }
            )
        {
            return;
        }
        match packet {
            KadPacket::BootstrapReq => {
                let rng = &mut self.rng;
                let mut pick = || rng.gen::<usize>();
                let contacts = self
                    .routing
                    .bootstrap_contacts(20, &mut pick)
                    .iter()
                    .map(|c| ContactRecord {
                        id: c.id,
                        ip: c.ip,
                        udp_port: c.udp_port,
                        tcp_port: c.tcp_port,
                        version: c.version,
                    })
                    .collect();
                let res = KadPacket::BootstrapRes {
                    id: self.cfg.kad_id,
                    tcp_port: self.cfg.tcp_port,
                    version: advertised_version(self.protocol10),
                    contacts,
                };
                let d = self.packet(&res, from, 0, None, sender_key, now);
                out.send.push(d);
            }
            KadPacket::BootstrapRes {
                id,
                tcp_port,
                version,
                contacts,
            } => {
                if !self.was_requested(ip, Opcode::BootstrapReq, now) {
                    self.stats.unrequested += 1;
                    return;
                }
                let assume_verified = self.routing.is_empty();
                let mut v = valid_key;
                self.routing.add(
                    id, ip, port, tcp_port, version, sender_key, &mut v, true, false, now,
                );
                for c in contacts {
                    let mut v = assume_verified;
                    self.routing.add(
                        c.id,
                        c.ip,
                        c.udp_port,
                        c.tcp_port,
                        c.version,
                        UdpKey::default(),
                        &mut v,
                        false,
                        false,
                        now,
                    );
                }
            }
            KadPacket::HelloReq(h) => {
                let mut verified = valid_key;
                let added =
                    self.add_hello_sender(&h, ip, &mut port, sender_key, &mut verified, now);
                let res = KadPacket::HelloRes(self.my_details(h.version, added && !valid_key, now));
                let to = SocketAddrV4::new(*from.ip(), port);
                let d = self.packet(&res, to, h.version, Some(h.id), sender_key, now);
                out.send.push(d);
                let unproven = added && !valid_key && !self.has_active_challenge(ip, now);
                // Version 7 has keys but no HELLO_RES_ACK: a ping, keyed.
                if unproven && h.version == 7 {
                    let d = self.packet(&KadPacket::Ping, to, h.version, None, sender_key, now);
                    out.send.push(d);
                }
                if unproven && h.version < 7 {
                    self.send_legacy_challenge(to, h.id, now, out);
                }
                // Do we need to find out our external port?
                if !(unproven && h.version == 7) && h.version > 5 && self.extern_port.finding(false)
                {
                    let d = self.packet(&KadPacket::Ping, to, h.version, None, sender_key, now);
                    out.send.push(d);
                }
                self.firewalled_check(to, h.version, sender_key, now, out);
            }
            KadPacket::HelloRes(h) => {
                if !self.was_requested(ip, Opcode::HelloReq, now) {
                    self.stats.unrequested += 1;
                    return;
                }
                let mut verified = valid_key;
                let added =
                    self.add_hello_sender(&h, ip, &mut port, sender_key, &mut verified, now);
                if h.wants_ack() && h.version >= 8 {
                    // Without a sender key there is no answering it.
                    if !sender_key.is_empty() {
                        let ack = KadPacket::HelloResAck {
                            id: self.cfg.kad_id,
                        };
                        let to = SocketAddrV4::new(*from.ip(), port);
                        let d = self.packet(&ack, to, h.version, None, sender_key, now);
                        out.send.push(d);
                    }
                } else if added && !valid_key && h.version < 7 {
                    // An answer to our hello can be spoofed too, by someone
                    // who knows we said hello.
                    let to = SocketAddrV4::new(*from.ip(), port);
                    self.send_legacy_challenge(to, h.id, now, out);
                }
                let to = SocketAddrV4::new(*from.ip(), port);
                self.firewalled_check(to, h.version, sender_key, now, out);
            }
            KadPacket::HelloResAck { id } => {
                if !self.was_requested(ip, Opcode::HelloRes, now) || !valid_key {
                    return;
                }
                self.routing.verify(id, ip, now);
            }
            KadPacket::Req {
                count,
                target,
                receiver,
            } => {
                if count == 0 || receiver != self.cfg.kad_id {
                    return;
                }
                let contacts = self
                    .routing
                    .closest_to(2, target, count as usize)
                    .values()
                    .map(|c| ContactRecord {
                        id: c.id,
                        ip: c.ip,
                        udp_port: c.udp_port,
                        tcp_port: c.tcp_port,
                        version: c.version,
                    })
                    .collect();
                let res = KadPacket::Res { target, contacts };
                let d = self.packet(&res, from, 0, None, sender_key, now);
                out.send.push(d);
            }
            KadPacket::Res { target, contacts } => {
                if !self.was_requested(ip, Opcode::Req, now) {
                    self.stats.unrequested += 1;
                    return;
                }
                // A node judged bad since we asked it: the identity is the
                // one we hold for it, checked, never recorded.
                if let Some(id) = self
                    .routing
                    .get_by_addr(ip, from.port(), false)
                    .map(|c| c.id)
                {
                    if self
                        .routing
                        .safe_kad
                        .contradicts_proved_identity(ip, from.port(), id, now)
                    {
                        return;
                    }
                }
                // A UDP firewall check lookup: the nodes it names go to the
                // tester only, neither into the routing table nor asked
                // anything over UDP (they must not have heard from us).
                let fw_search = self
                    .by_target
                    .get(&target)
                    .and_then(|id| self.searches.get(id))
                    .is_some_and(|s| s.kind == SearchKind::NodeFwCheckUdp);
                if fw_search && self.udp_firewall.is_running() {
                    let filter_lan = self.routing.filter_lan;
                    for c in contacts {
                        if c.version > 1
                            && is_good_ip_port(c.ip, c.udp_port, filter_lan)
                            && !self.routing.filtered(c.ip)
                            && !(c.udp_port == 53 && c.version <= 5)
                        {
                            self.udp_firewall.add_possible(Contact::new(
                                c.id,
                                c.ip,
                                c.udp_port,
                                c.tcp_port,
                                c.version,
                                UdpKey::default(),
                                false,
                                now,
                            ));
                            // `AddPossibleTestContact` asks the next each time.
                            self.udp_query_next(out);
                        }
                    }
                    if let Some(s) = self
                        .by_target
                        .get(&target)
                        .and_then(|id| self.searches.get_mut(id))
                    {
                        s.clock_ms = self.clock_ms;
                        let actions = s.process_response(ip, port, sender_key, Vec::new(), now);
                        if let Some((ip, ms)) = s.rtt.take() {
                            let at = self.clock_ms.unwrap_or(now * 1000);
                            self.fast_kad.add(ip, ms, at);
                        }
                        for a in actions {
                            let d = self.action(a, target, now);
                            out.send.push(d);
                        }
                    }
                    return;
                }
                // The answer to a legacy challenge: the contact is verified,
                // and what it lists does not matter.
                if let Some(id) = self.take_challenge(ip, target, now) {
                    self.routing.verify(id, ip, now);
                    return;
                }
                let filter_lan = self.routing.filter_lan;
                let mut results = Vec::new();
                for c in contacts {
                    if c.version <= 1
                        || !is_good_ip_port(c.ip, c.udp_port, filter_lan)
                        || self.routing.filtered(c.ip)
                        || (c.udp_port == 53 && c.version <= 5)
                    {
                        continue;
                    }
                    let mut verified = false;
                    let added = self.routing.add_unfiltered(
                        c.id,
                        c.ip,
                        c.udp_port,
                        c.tcp_port,
                        c.version,
                        UdpKey::default(),
                        &mut verified,
                        false,
                        false,
                        now,
                    );
                    let contact = Contact::new(
                        c.id,
                        c.ip,
                        c.udp_port,
                        c.tcp_port,
                        c.version,
                        UdpKey::default(),
                        false,
                        now,
                    );
                    if added || self.routing.is_acceptable(&contact) {
                        results.push(contact);
                    }
                }
                let Some(&id) = self.by_target.get(&target) else {
                    return;
                };
                let Some(s) = self.searches.get_mut(&id) else {
                    return;
                };
                s.clock_ms = self.clock_ms;
                let actions = s.process_response(ip, port, sender_key, results, now);
                if let Some((ip, ms)) = s.rtt.take() {
                    let at = self.clock_ms.unwrap_or(now * 1000);
                    self.fast_kad.add(ip, ms, at);
                }
                for a in actions {
                    let d = self.action(a, target, now);
                    out.send.push(d);
                }
            }
            KadPacket::SearchRes {
                target, results, ..
            } => {
                let Some(&id) = self.by_target.get(&target) else {
                    return;
                };
                let Some(s) = self.searches.get_mut(&id) else {
                    return;
                };
                let protocol10 = self.protocol10;
                s.item_reply(ip, from.port());
                for r in results {
                    if let Some(found) =
                        s.process_result(r.answer, &r.tags, ip, from.port(), protocol10)
                    {
                        out.events.push(Event::Found { search: id, found });
                    }
                }
            }
            // `ProcessFindBuddyRequest`: only an open node without a buddy
            // offers.
            KadPacket::FindBuddyReq {
                buddy_id,
                user_hash,
                tcp_port,
                connect_options,
                block,
            } => {
                // A node we serve repeats its request as a refresh, keyed
                // so the IP is proven: no slot or firewall rule applies,
                // and it gets no answer (ModderMule/emule-qt#281).
                let hash = Md4Hash(user_hash.to_be_bytes());
                if valid_key
                    && self
                        .buddy_ips
                        .iter()
                        .any(|(i, h, served)| *served && *i == *from.ip() && *h == hash)
                {
                    out.events.push(Event::BuddyRefresh {
                        user_hash: hash,
                        kad: from,
                        transports: connect_options.unwrap_or(0) & 0xC0,
                        block,
                    });
                    return;
                }
                self.stats.buddy.requests_received += 1;
                if self.is_firewalled(now) || self.udp_firewalled(now) {
                    self.stats.buddy.requests_refused_firewalled += 1;
                    return;
                }
                if connect_options.unwrap_or(0) & 0xC0 != 0 {
                    self.stats.buddy.requests_natt += 1;
                }
                let natt = connect_options.unwrap_or(0) & 0xC0 != 0;
                if self.serving_buddy || (self.buddy_open_slots_full && !natt) {
                    self.stats.buddy.requests_refused_full += 1;
                    return;
                }
                // The same node may ask again when our offer was lost.
                if self
                    .buddy_ips
                    .iter()
                    .any(|(i, h, _)| *i == *from.ip() && *h != hash)
                {
                    self.stats.buddy.requests_refused_same_ip += 1;
                    return;
                }
                let res = KadPacket::FindBuddyRes {
                    buddy_id,
                    user_hash: UInt128::from_be_bytes(self.cfg.user_hash.0),
                    tcp_port: self.cfg.tcp_port,
                    // GetMyConnectOptions(true, false), new since 0.49a.
                    connect_options: (!sender_key.is_empty()).then_some(0x03),
                };
                let d = self.packet(&res, from, 0, None, sender_key, now);
                out.send.push(d);
                self.stats.buddy.requests_offered += 1;
                out.events.push(Event::BuddyRequest {
                    buddy_id,
                    user_hash: Md4Hash(user_hash.to_be_bytes()),
                    tcp: SocketAddrV4::new(*from.ip(), tcp_port),
                    transports: connect_options.unwrap_or(0) & 0xC0,
                    udp_port: from.port(),
                });
            }
            // `ProcessFindBuddyResponse`: an offer for the ID we searched.
            KadPacket::FindBuddyRes {
                buddy_id,
                user_hash,
                tcp_port,
                connect_options,
            } => {
                if !self.was_requested(ip, ed2k_types::kad::v1::Opcode::FindBuddyReq, now) {
                    self.stats.unrequested += 1;
                    return;
                }
                if (buddy_id ^ UInt128::new(u128::MAX)) != self.cfg.kad_id {
                    return;
                }
                self.stats.buddy.offers_received += 1;
                if !sender_key.is_empty() {
                    if self.offer_keys.len() >= 64 {
                        self.offer_keys.clear();
                    }
                    self.offer_keys.insert(from, sender_key);
                }
                out.events.push(Event::BuddyOffer {
                    tcp: SocketAddrV4::new(*from.ip(), tcp_port),
                    kad_port: from.port(),
                    user_hash: Md4Hash(user_hash.to_be_bytes()),
                    connect_options: connect_options.unwrap_or(0),
                });
            }
            // `ProcessCallbackRequest`: the application relays it, if the
            // buddy is its own.
            KadPacket::CallbackReq {
                buddy_id,
                file,
                tcp_port,
                requester,
            } => {
                out.events.push(Event::CallbackRequest {
                    buddy_id,
                    file: Md4Hash(file.to_be_bytes()),
                    from: SocketAddrV4::new(*from.ip(), tcp_port),
                    requester,
                });
            }
            KadPacket::Ping => {
                let pong = KadPacket::Pong { port };
                let d = self.packet(&pong, from, 0, None, sender_key, now);
                out.send.push(d);
            }
            KadPacket::Pong { port } => {
                if self.was_requested(ip, Opcode::Ping, now) {
                    // `CExternKadPort::Answer`: measured while it is looked
                    // for, else checked (aMule-org #2749).
                    let measuring = self.extern_port.finding(false);
                    // A moved port is measured again, the next pings
                    // every 15 s.
                    if self.extern_port.answer(port, ip, now) == PortAnswer::Moved {
                        self.next_extern_lookup = now + 15;
                    }
                    if measuring {
                        self.udp_query_next(out);
                    }
                    self.external_port = self.extern_port.fresh(now).or(Some(port));
                }
            }
            // `Process2FirewallUDP`: the answer to our UDP firewall test.
            KadPacket::FirewallUdp {
                error,
                incoming_port,
            } => {
                let internal = self.cfg.udp_port;
                let external = self.extern_port.get();
                let expected = incoming_port != 0
                    && (incoming_port == internal || Some(incoming_port) == external);
                let ok = expected && error == 0;
                if self
                    .udp_firewall
                    .result(ok, !ok, ip, incoming_port, internal, now)
                {
                    out.events
                        .push(Event::UdpFirewalled(self.udp_firewall.peek().0));
                }
                self.udp_query_next(out);
            }
            KadPacket::SearchKeyReq {
                target,
                start,
                terms,
            } => {
                let terms = match terms {
                    Some(t) => match crate::terms::parse(&t) {
                        Some(t) => Some(t),
                        None => return, // "Invalid search expression"
                    },
                    None => None,
                };
                let res = self
                    .index
                    .keyword_results(target, terms.as_ref(), start, now);
                self.send_results(target, res, from, sender_key, now, out);
            }
            KadPacket::SearchSourceReq {
                target,
                start,
                size,
            } => {
                let res = self.index.source_results(target, start, size, now);
                self.send_results(target, res, from, sender_key, now, out);
            }
            KadPacket::SearchNotesReq { target, size } => {
                let res = self.index.note_results(target, size, now);
                self.send_results(target, res, from, sender_key, now, out);
            }
            KadPacket::PublishKeyReq { key, files } => {
                if let Some(load) = self.publish_keys(key, files, ip, port, now) {
                    self.publish_res(key, load, from, sender_key, now, out);
                }
            }
            KadPacket::PublishSourceReq { file, source, tags } => {
                // A type 7 record without a valid receiver key is dropped
                // (aMule-org #2540, `KadReceiverKeyPolicy`): its routes are
                // only what its tags claim.
                let type7 = tags.iter().any(|t| {
                    let mut n = t.tag.name.clone();
                    if let TagName::Str(b) = &mut n {
                        if let Some(i) = b.iter().position(|&c| c == 0) {
                            b.truncate(i);
                        }
                    }
                    n.is(tag::SOURCETYPE) && t.tag.as_int() == Some(7)
                });
                if type7 && !valid_key {
                    return;
                }
                if let Some(load) = self.publish_source(file, source, tags, ip, port, now) {
                    self.publish_res(file, load, from, sender_key, now, out);
                }
            }
            KadPacket::PublishNotesReq { file, source, tags } => {
                if let Some(load) = self.publish_note(file, source, tags, ip, port, now) {
                    self.publish_res(file, load, from, sender_key, now, out);
                }
            }
            // A node took one of our publishes.
            KadPacket::PublishRes { target, .. } => {
                if let Some(id) = self.by_target.get(&target).copied() {
                    if let Some(s) = self.searches.get_mut(&id) {
                        s.publish_answered();
                    }
                }
            }
            // `ProcessFirewalled2Request`: tell the node its IP, and have the
            // application connect to it (`RequestTCP`), not to ourselves.
            KadPacket::Firewalled2Req {
                tcp_port,
                user_hash,
                connect_options,
            } => {
                // `DropsWithoutReceiverKey` (aMule-org #2536): it makes us
                // dial the address it came from, on the port it names; sent
                // from a hello exchange by clients that always obfuscate, so
                // one without our key did not come from that address.
                if !valid_key {
                    return;
                }
                if self.cfg.tcp_firewalled
                    || (ip == self.ip_vote.get() && tcp_port == self.cfg.tcp_port)
                {
                    return;
                }
                let res = KadPacket::FirewalledRes { ip };
                let d = self.packet(&res, from, 0, None, sender_key, now);
                out.send.push(d);
                out.events.push(Event::FirewallCheck {
                    tcp: SocketAddrV4::new(*from.ip(), tcp_port),
                    user_hash: Md4Hash(user_hash.to_be_bytes()),
                    connect_options,
                    udp: from,
                });
            }
            // `ProcessFirewalledRequest`: the Kad 1 check, from nodes before
            // version 7: the same, but no user hash or connect options.
            KadPacket::FirewalledReq { tcp_port } => {
                if self.cfg.tcp_firewalled
                    || (ip == self.ip_vote.get() && tcp_port == self.cfg.tcp_port)
                {
                    return;
                }
                let res = KadPacket::FirewalledRes { ip };
                let d = self.packet(&res, from, 0, None, sender_key, now);
                out.send.push(d);
                out.events.push(Event::FirewallCheck {
                    tcp: SocketAddrV4::new(*from.ip(), tcp_port),
                    user_hash: Md4Hash::default(),
                    connect_options: 0,
                    udp: from,
                });
            }
            // `ProcessFirewalledResponse`: a node we asked tells us our IP.
            KadPacket::FirewalledRes { ip: ours } => {
                // The check has its answers: a late one would only let its
                // sender have the last word.
                if !self.recheck.awaiting_answers() {
                    return;
                }
                if !self.fw_requests.take(ip, Reply::PublicIp, now) {
                    self.stats.unrequested += 1;
                    return;
                }
                if self.ip_vote.get() != ours {
                    self.ip_vote.report(ours, ip);
                    self.routing.public_ip = self.ip_vote.get();
                }
                self.recheck.add_answer(now);
            }
            // `ProcessFirewalledAckResponse`: the UDP ack of nodes before
            // version 7 that got through to our TCP port.
            KadPacket::FirewalledAckRes => {
                if !self.fw_requests.take(ip, Reply::Reachable, now) {
                    self.stats.unrequested += 1;
                    return;
                }
                self.recheck.add_confirmation();
            }
            KadPacket::PublishResAck | KadPacket::Other { .. } => {}
        }
    }
}

/// `PreparePacketForTags`: what a keyword publish says of a file. Archives
/// and disc images are published as programs. `aich`, the root of the
/// file's full AICH hash set (`HasProperAICHHashSet`), goes to the nodes
/// that store it ([`Kad::set_protocol10`]); the others get it left out.
pub fn keyword_publish_tags(
    name: &str,
    size: u64,
    complete_sources: u32,
    aich: Option<[u8; crate::aich::HASH_SIZE]>,
) -> Vec<Tag> {
    use ed2k_types::tags::{kad as t, FileType};
    let mut tags = vec![
        Tag::new(
            TagName::Str(t::FILENAME.to_vec()),
            TagValue::String(name.into()),
        ),
        int_tag(t::FILESIZE, size),
        int_tag(t::SOURCES, u64::from(complete_sources)),
    ];
    if let Some(root) = aich {
        tags.push(Tag::new(
            TagName::Str(tag::KADAICHHASHPUB.to_vec()),
            TagValue::Bsob(root.to_vec()),
        ));
    }
    if let Some(ft) = FileType::of_name(name) {
        tags.push(Tag::new(
            TagName::Str(t::FILETYPE.to_vec()),
            TagValue::String(ft.published().as_str().into()),
        ));
    }
    tags
}

/// A keyword publish's tags as sent to a node at `version`: the AICH root
/// only with `KadProtocol10` on, and only to a node that stores it
/// (`PeerSupportsAICHKeywordStorage`, 0x09 and later); one at 0x08 has no
/// handling for it.
pub fn keyword_tags_for(tags: Vec<Tag>, protocol10: bool, version: u8) -> Vec<Tag> {
    let aich = protocol10 && version >= ed2k_types::kad::version::V9_50A;
    tags.into_iter()
        .filter(|t| aich || !t.name.is(tag::KADAICHHASHPUB))
        .collect()
}

/// `CSearch::StorePacket` for `STORENOTES`: the file's name, our rating
/// (when one is set) and comment (when there is one).
pub fn notes_publish_tags(name: &str, rating: u8, comment: &str) -> Vec<Tag> {
    use ed2k_types::tags::kad as t;
    let mut tags = vec![Tag::new(
        TagName::Str(t::FILENAME.to_vec()),
        TagValue::String(name.into()),
    )];
    if rating != 0 {
        tags.push(int_tag(t::FILERATING, u64::from(rating)));
    }
    if !comment.is_empty() {
        tags.push(Tag::new(
            TagName::Str(t::DESCRIPTION.to_vec()),
            TagValue::String(comment.into()),
        ));
    }
    tags
}

/// The source tags of a `STOREFILE` for a client that can be reached
/// directly (type 1, or 4 for a file over 4 GB), on `tcp_port`, with our
/// obfuscation flags. Firewalled clients publish through a buddy, which is
/// not ported.
pub fn source_publish_tags(size: u64, tcp_port: u16, crypt_options: u8) -> Vec<Tag> {
    use ed2k_types::tags::kad as t;
    let large = size > u64::from(u32::MAX);
    vec![
        Tag::new(
            TagName::Str(t::SOURCETYPE.to_vec()),
            TagValue::U8(if large { 4 } else { 1 }),
        ),
        int_tag(t::SOURCEPORT, u64::from(tcp_port)),
        Tag::new(
            TagName::Str(t::ENCRYPTION.to_vec()),
            TagValue::U8(crypt_options),
        ),
    ]
}

/// `CSearch::StorePacket` for `STOREFILE` when we are firewalled and have
/// a buddy (`EKadSourcePublish::Buddy`): source type 3 (5 for a file over
/// 4 GB), the buddy's IP (network order) and Kad port, and the buddy ID
/// that callbacks for us go by, as hex in eMule's layout as everyone
/// publishes it.
/// `KadPointerKey`: where a client's buddy pointer is stored, its user
/// hash with every bit flipped (the same in any byte order).
pub fn pointer_key(user_hash: Md4Hash) -> UInt128 {
    UInt128::from_be_bytes(user_hash.0.map(|b| !b))
}

/// `AddKadPointerRecordTags` (emule-qt ipv6-spec 5.6.1): our pointer, a
/// type 3 record with the buddy route and `bpv`, read like a file record;
/// no size, as it names no file.
pub fn pointer_publish_tags(
    tcp_port: u16,
    crypt_options: u8,
    buddy: SocketAddrV4,
    buddy_id: UInt128,
) -> Vec<Tag> {
    let mut tags = buddy_source_publish_tags(0, tcp_port, crypt_options, buddy, buddy_id);
    let enc = tags.pop();
    tags.push(crate::search::pointer_tag());
    tags.extend(enc);
    tags
}

pub fn buddy_source_publish_tags(
    size: u64,
    tcp_port: u16,
    crypt_options: u8,
    buddy: SocketAddrV4,
    buddy_id: UInt128,
) -> Vec<Tag> {
    use ed2k_types::tags::kad as t;
    let large = size > u64::from(u32::MAX);
    let hash: String = crate::search::buddy_id_other_layout(buddy_id)
        .to_be_bytes()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    vec![
        Tag::new(
            TagName::Str(t::SOURCETYPE.to_vec()),
            TagValue::U8(if large { 5 } else { 3 }),
        ),
        int_tag(
            t::SERVERIP,
            u64::from(u32::from_le_bytes(buddy.ip().octets())),
        ),
        int_tag(t::SERVERPORT, u64::from(buddy.port())),
        Tag::new(TagName::Str(t::BUDDYHASH.to_vec()), TagValue::String(hash)),
        int_tag(t::SOURCEPORT, u64::from(tcp_port)),
        Tag::new(
            TagName::Str(t::ENCRYPTION.to_vec()),
            TagValue::U8(crypt_options),
        ),
    ]
}

/// `CSearch::StorePacket` for `STOREFILE` with `EKadSourcePublish::IPv6Only`
/// (aMule-org #1952, #2540): firewalled on IPv4 with neither a direct
/// callback nor a buddy, reached at the IPv6 the caller's `ip6` tag names:
/// source type 7, "reach me by a route in my tags", which a receiver that
/// does not know it drops before it makes a source, rather than a 3 or 5
/// without the buddy tags those imply.
pub fn ipv6_only_source_publish_tags(tcp_port: u16, crypt_options: u8) -> Vec<Tag> {
    use ed2k_types::tags::kad as t;
    vec![
        Tag::new(TagName::Str(t::SOURCETYPE.to_vec()), TagValue::U8(7)),
        int_tag(t::SOURCEPORT, u64::from(tcp_port)),
        Tag::new(
            TagName::Str(t::ENCRYPTION.to_vec()),
            TagValue::U8(crypt_options),
        ),
    ]
}

/// `CSearch::StorePacket` for `STOREFILE` with `EKadSourcePublish::DirectCallback`:
/// firewalled, but peers may ask us over UDP to connect (source type 6):
/// our TCP port, our internal Kad port when that is the one others reach,
/// and our connect options with the direct callback bit (0x08).
pub fn direct_callback_source_publish_tags(
    tcp_port: u16,
    udp_port: Option<u16>,
    crypt_options: u8,
) -> Vec<Tag> {
    use ed2k_types::tags::kad as t;
    let mut tags = vec![
        Tag::new(TagName::Str(t::SOURCETYPE.to_vec()), TagValue::U8(6)),
        int_tag(t::SOURCEPORT, u64::from(tcp_port)),
    ];
    if let Some(p) = udp_port {
        tags.push(Tag::new(
            TagName::Str(t::SOURCEUPORT.to_vec()),
            TagValue::U16(p),
        ));
    }
    tags.push(Tag::new(
        TagName::Str(t::ENCRYPTION.to_vec()),
        TagValue::U8(crypt_options | 0x08),
    ));
    tags
}

/// eMuleAI's `ip6` (and `bi6`) Kad tag: an IPv6 as 32 upper-case hex
/// characters (`EncodeIPv6HexTag`).
pub fn ipv6_tag(a: std::net::Ipv6Addr) -> Tag {
    use ed2k_types::tags::kad as t;
    let hex: String = a.octets().iter().map(|b| format!("{b:02X}")).collect();
    Tag::new(TagName::Str(t::IPV6.to_vec()), TagValue::String(hex))
}

fn int_tag(name: &[u8], v: u64) -> Tag {
    Tag::new(TagName::Str(name.to_vec()), TagValue::int(v))
}

impl Kad {
    fn publish_res(
        &mut self,
        target: UInt128,
        load: u8,
        to: SocketAddrV4,
        key: UdpKey,
        now: u64,
        out: &mut Output,
    ) {
        let res = KadPacket::PublishRes {
            target,
            load,
            options: None,
        };
        let d = self.packet(&res, to, 0, None, key, now);
        out.send.push(d);
    }

    /// The answers to a search request, 50 to a packet.
    fn send_results(
        &mut self,
        target: UInt128,
        results: Vec<SearchAnswer>,
        to: SocketAddrV4,
        key: UdpKey,
        now: u64,
        out: &mut Output,
    ) {
        if !results.is_empty() {
            self.stats.searches_answered += 1;
        }
        for chunk in results.chunks(RESULTS_PER_PACKET) {
            let res = KadPacket::SearchRes {
                sender: self.cfg.kad_id,
                target,
                results: chunk.to_vec(),
            };
            let d = self.packet(&res, to, 0, None, key, now);
            out.send.push(d);
        }
    }

    /// Whether a publish to `target` from `ip` is for us: we are reachable
    /// and close enough to it.
    fn takes_publish(&self, target: UInt128, ip: u32) -> bool {
        !self.cfg.udp_firewalled
            && ((self.cfg.kad_id ^ target).chunk(0) <= SEARCH_TOLERANCE || is_lan_ip(ip))
    }

    /// `KadProtocol10` (on by default): we advertise Kad version 0x0a, keep
    /// the AICH hash keyword publishers send and answer keyword searches
    /// with the hashes kept, and `key_index.dat` is version 4. Off, version
    /// 0x08 as upstream aMule: the hash is kept as any other tag, none is
    /// given in answers, and the index is written as version 3.
    pub fn set_protocol10(&mut self, on: bool) {
        self.protocol10 = on;
        self.index.legacy = !on;
    }

    /// Take the index read in the background (aMule-org #1742), keeping
    /// how it is written and answered, and the publish delays recorded
    /// meanwhile (#1808).
    pub fn adopt_index(&mut self, mut index: Index, now: u64) {
        index.legacy = self.index.legacy;
        index.merge_loads(&self.index, now);
        self.index = index;
        self.index_loading = false;
    }

    pub fn protocol10(&self) -> bool {
        self.protocol10
    }

    /// Whether the AICH hash a keyword publisher at `ip`:`port` sends is
    /// taken: always, unless `KadStrictAichPublishers` is on and the
    /// routing table knows the publisher at a version that predates AICH
    /// keyword storage (`PeerSupportsAICHKeywordStorage`). Unknown
    /// publishers, and those of unknown version, are taken: an advertised
    /// version is no authentication.
    fn takes_aich_from(&self, ip: u32, port: u16) -> bool {
        if !self.strict_aich_publishers {
            return true;
        }
        let version = self
            .routing
            .get_by_addr(ip, port, false)
            .map_or(0, |c| c.version);
        version == 0 || version >= ed2k_types::kad::version::V9_50A
    }

    /// `Process2PublishKeyRequest`: the load to answer with, or `None` to stay silent.
    pub(crate) fn publish_keys(
        &mut self,
        key: UInt128,
        files: Vec<(UInt128, Vec<SizedTag>)>,
        ip: u32,
        port: u16,
        now: u64,
    ) -> Option<u8> {
        if !self.takes_publish(key, ip) {
            return None;
        }
        let mut load = 0;
        let mut refused_full = false;
        for (file, tags) in files {
            let mut e = KeyEntry::new(Entry {
                ip,
                udp_port: port,
                key_id: key,
                source_id: file,
                lifetime: now + KADEMLIAREPUBLISHTIMEK.as_secs(),
                ..Default::default()
            });
            for SizedTag { tag: t, bytes } in tags {
                if t.name.is(tag::FILESIZE) {
                    if e.entry.size == 0 {
                        e.entry.size = size_of(&t);
                    }
                } else if self.protocol10 && t.name.is(tag::KADAICHHASHPUB) {
                    if let TagValue::Bsob(b) = &t.value {
                        if let Ok(h) = <[u8; crate::aich::HASH_SIZE]>::try_from(&b[..]) {
                            if e.aich_count() == 0 && self.takes_aich_from(ip, port) {
                                e.set_published_aich(&h);
                            }
                        }
                    }
                } else {
                    e.add_published_tag(t, bytes);
                }
            }
            let (stored, l) = self.index.add_keyword(key, file, e, now);
            load = l;
            if stored {
                self.stats.publishes_stored += 1;
            } else {
                refused_full |= l == 100 && self.index.keyword_index_full();
            }
        }
        // A refresh after the refused entry must not hide that this node
        // is full (aMule-org #1870).
        Some(if refused_full { 100 } else { load })
    }

    /// `Process2PublishSourceRequest`: answered only when stored.
    fn publish_source(
        &mut self,
        file: UInt128,
        source: UInt128,
        tags: Vec<SizedTag>,
        ip: u32,
        port: u16,
        now: u64,
    ) -> Option<u8> {
        if !self.takes_publish(file, ip) {
            return None;
        }
        let mut e = Entry {
            ip,
            udp_port: port,
            key_id: file,
            source_id: source,
            lifetime: now + KADEMLIAREPUBLISHTIMES.as_secs(),
            ..Default::default()
        };
        let mut udp_tag_pending = true;
        let (mut extra, mut extra_full) = (0u32, false);
        // The known tags skip the extra budget, so each is kept once, the
        // first usable one (aMule-org #2542).
        let mut kept: Vec<Vec<u8>> = Vec::new();
        let mut first = |name: &[u8]| {
            if kept.iter().any(|k| k == name) {
                false
            } else {
                kept.push(name.to_vec());
                true
            }
        };
        for SizedTag { tag: mut t, bytes } in tags {
            // aMule's `ReadTag` cuts a name at its first NUL, as it writes
            // names up to it: "\xFE\0" is `TAG_SOURCEIP` to it.
            if let TagName::Str(b) = &mut t.name {
                if let Some(i) = b.iter().position(|&c| c == 0) {
                    b.truncate(i);
                }
            }
            let n = &t.name;
            if n.is(tag::SOURCEIP) {
                // Ours is the packet's address; searchers take the last
                // one, so a publisher's would send them anywhere
                // (aMule-org #2543).
                continue;
            } else if n.is(tag::SOURCETYPE) {
                if !e.is_source {
                    e.add_tag(int_tag(tag::SOURCEIP, ip as u64));
                    e.add_tag(t);
                    e.is_source = true;
                }
            } else if n.is(tag::FILESIZE) {
                if e.size == 0 {
                    e.size = size_of(&t);
                }
            } else if n.is(tag::SOURCEPORT) {
                if e.tcp_port == 0 {
                    e.tcp_port = t.as_int().unwrap_or(0) as u16;
                    e.add_tag(t);
                }
            } else if n.is(tag::SOURCEUPORT) {
                if udp_tag_pending && t.as_int().is_some_and(|v| v != 0) {
                    e.udp_port = t.as_int().unwrap_or(0) as u16;
                    e.add_tag(t);
                    udp_tag_pending = false;
                }
            } else if n.is(tag::SERVERIP) || n.is(tag::SERVERPORT) || n.is(tag::ENCRYPTION) {
                if t.as_int().is_some() && first(n.as_bytes()) {
                    e.add_tag(t);
                }
            } else if n.is(tag::BUDDYHASH) || n.is(tag::IPV6) || n.is(tag::SERVINGBUDDYIPV6) {
                if t.as_str()
                    .is_some_and(|s| s.chars().count() <= KADEMLIAMAXSOURCESTRLEN)
                    && first(n.as_bytes())
                {
                    e.add_tag(t);
                }
            } else if !extra_full
                && extra + bytes <= KADEMLIAMAXSOURCEEXTRABYTES as u32
                && self.index.has_room_for_extra_tags(extra + bytes)
            {
                extra += bytes;
                e.add_tag(t);
            } else {
                extra_full = true;
            }
        }
        if udp_tag_pending {
            e.add_tag(int_tag(tag::SOURCEUPORT, e.udp_port as u64));
        }
        e.extra_tag_bytes = extra;
        if !e.is_source {
            return None;
        }
        let (stored, load) = self.index.add_source(file, source, e, now);
        if stored {
            self.stats.publishes_stored += 1;
        }
        stored.then_some(load)
    }

    /// `Process2PublishNotesRequest`: answered only when stored.
    fn publish_note(
        &mut self,
        file: UInt128,
        source: UInt128,
        tags: Vec<SizedTag>,
        ip: u32,
        port: u16,
        now: u64,
    ) -> Option<u8> {
        if !self.takes_publish(file, ip) {
            return None;
        }
        let mut e = Entry {
            ip,
            udp_port: port,
            key_id: file,
            source_id: source,
            lifetime: now + KADEMLIAREPUBLISHTIMEN.as_secs(),
            ..Default::default()
        };
        let mut valid = true;
        for SizedTag { tag: t, .. } in tags {
            let n = &t.name;
            if n.is(tag::FILENAME) {
                let s = t.as_str().unwrap_or_default();
                if s.chars().count() > KADEMLIAMAXNOTENAMELEN {
                    valid = false;
                } else if e.common_name().is_empty() {
                    e.set_name(s);
                }
            } else if n.is(tag::FILESIZE) {
                if e.size == 0 {
                    e.size = t.as_int().unwrap_or(0);
                }
            } else if n.is(tag::DESCRIPTION) {
                if t.as_str().unwrap_or_default().chars().count() > KADEMLIAMAXNOTECOMMENTLEN {
                    valid = false;
                } else {
                    e.add_tag(t);
                }
            } else if n.is(tag::FILERATING) && t.as_int().is_some() {
                e.add_tag(t);
            }
        }
        if !valid {
            return None;
        }
        let (stored, load) = self.index.add_note(file, source, e, now);
        if stored {
            self.stats.publishes_stored += 1;
        }
        stored.then_some(load)
    }
}

/// Why a search could not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SearchError {
    #[error(transparent)]
    Query(#[from] QueryError),
    #[error("already searching for that")]
    AlreadySearching,
}
