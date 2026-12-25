// SPDX-License-Identifier: GPL-2.0-or-later
//! External connections (`ExternalConn.cpp`): what `amulecmd` and
//! `amulegui` log into.
//!
//! A listener on `ECAddress:ECPort`; per connection, the login of
//! [`remule_ec::server`] and then requests, answered from a [`Status`] the
//! client refreshes every second. Served so far: `EC_OP_STAT_REQ`,
//! `EC_OP_GET_CONNSTATE`, `EC_OP_GET_DLOAD_QUEUE`, `EC_OP_ADD_LINK`, the
//! partfile pause, resume, stop and delete commands, the search requests
//! ([`crate::ec_search`]), and `EC_OP_SHUTDOWN`; anything else is answered `EC_OP_FAILED`, as aMule
//! answers an opcode it does not know.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ed2k_types::{Md4Hash, UInt128};
use remule_core::downloader::FileOp;
use remule_ec::codes::*;
use remule_ec::server::{AuthLimiter, Credentials, Identity, Limits, Received, ServerConn};
use remule_ec::{Packet, Tag};
use remule_net::overhead::{Kind, Totals as Overhead};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, warn};

/// How external connections are accepted (`[ExternalConnect]`).
#[derive(Clone, Debug)]
pub struct EcSettings {
    pub addr: SocketAddrV4,
    /// `/ExternalConnect/TransmitOnlyUploadingClients`: incremental
    /// updates list only the clients we upload to ("for poor CPU cores").
    pub only_uploading_clients: bool,
    /// `/ExternalConnect/ECNetworkInterface`: the listener bound to this
    /// interface too (`CExternalConnListener`); none for any.
    pub interface: Option<String>,
    pub credentials: Credentials,
    pub limits: Limits,
    /// `ConnectToED2K` and `ConnectToKad`, which the server and network
    /// requests check.
    pub ed2k: bool,
    pub kad: bool,
    /// The preferences ([`crate::prefs`]).
    pub prefs: crate::prefs::PrefStore,
}

/// The connected server, as the EC server tag tells it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerStatus {
    /// Its ECID, as the incremental updates name it.
    pub ecid: u32,
    pub addr: Option<SocketAddrV4>,
    pub name: String,
    pub description: String,
    pub version: String,
    pub users: u32,
    pub files: u32,
    pub tcp_flags: u32,
}

/// Kad, as the connection state and statistics tell it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KadStatus {
    pub connected: bool,
    /// The TCP firewall check's answer.
    pub firewalled: bool,
    /// The UDP firewall test's (`IsFirewalledUDP(true)`).
    pub udp_firewalled: bool,
    pub id: UInt128,
    /// Our IP as nodes tell it (unspecified if unknown).
    pub public_ip: Ipv4Addr,
    /// Estimated users on the network.
    pub users: u32,
    /// Estimated files on the network ([`kad_files`]).
    pub files: u32,
    /// Contacts in the routing table.
    pub nodes: u32,
    /// Unix time it connected.
    pub since: Option<u32>,
    /// What our index holds (`CIndexed`'s totals): sources, keywords,
    /// notes and load entries; None until the node runs.
    pub indexed: Option<[u32; 4]>,
    /// The routing table's contacts over the ID space, encoded as
    /// `EC_TAG_STATS_KAD_DISTRIBUTION` carries them; None until it runs.
    pub distribution: Option<Vec<u8>>,
}

impl Default for KadStatus {
    fn default() -> Self {
        KadStatus {
            connected: false,
            firewalled: false,
            udp_firewalled: false,
            id: UInt128::ZERO,
            public_ip: Ipv4Addr::UNSPECIFIED,
            users: 0,
            files: 0,
            nodes: 0,
            since: None,
            indexed: None,
            distribution: None,
        }
    }
}

/// `CPrefs::SetKademliaFiles`: there is no knowing how many files Kad
/// has, so the users times the files each shares: the servers' average
/// (`server_avg`, [`crate::ec_servers::avg_file`]) or the keywords we
/// index, the larger, and at least 108.
pub fn kad_files(server_avg: u32, keyword_keys: usize, users: u32) -> u32 {
    let avg = server_avg
        .max(keyword_keys.min(u32::MAX as usize) as u32)
        .max(108);
    avg.wrapping_mul(users)
}

/// Valid and missing receiver keys, by `ed2k_kad::node::ReceiverKeyHandler`.
pub type KadReceiverKeys =
    [ed2k_kad::node::ReceiverKeyCount; ed2k_kad::node::ReceiverKeyHandler::COUNT];

/// Adds `b`'s counts to `a`'s.
pub fn add_receiver_keys(a: &mut KadReceiverKeys, b: &KadReceiverKeys) {
    for (a, b) in a.iter_mut().zip(b) {
        a.valid += b.valid;
        a.missing += b.missing;
    }
}

/// Adds `b`'s buddy counts to `a`'s; the peak is the higher one.
pub fn add_kad_buddy(a: &mut ed2k_kad::node::BuddyStats, b: &ed2k_kad::node::BuddyStats) {
    a.requests_received += b.requests_received;
    a.requests_offered += b.requests_offered;
    a.requests_refused_firewalled += b.requests_refused_firewalled;
    a.requests_refused_full += b.requests_refused_full;
    a.requests_refused_same_ip += b.requests_refused_same_ip;
    a.requests_rate_limited += b.requests_rate_limited;
    a.requests_natt += b.requests_natt;
    a.callbacks_rate_limited += b.callbacks_rate_limited;
    a.callback_requests_peak = a.callback_requests_peak.max(b.callback_requests_peak);
    a.searches += b.searches;
    a.searches_held += b.searches_held;
    a.requests_sent += b.requests_sent;
    a.offers_received += b.offers_received;
    a.needed_secs += b.needed_secs;
    a.without_buddy_secs += b.without_buddy_secs;
}

/// What the Kad nodes stopped this session counted: aMule's counts are the
/// session's, Kad restarted or not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KadCarried {
    pub receiver_keys: KadReceiverKeys,
    pub buddy: ed2k_kad::node::BuddyStats,
    pub overhead: ed2k_kad::node::Overhead,
}

impl KadCarried {
    /// Adds a Kad node's counts.
    pub fn add(&mut self, s: &ed2k_kad::node::Stats) {
        add_receiver_keys(&mut self.receiver_keys, &s.receiver_keys);
        add_kad_buddy(&mut self.buddy, &s.buddy);
        let (a, b) = (&mut self.overhead, &s.overhead);
        a.sent += b.sent;
        a.sent_packets += b.sent_packets;
        a.received += b.received;
        a.received_packets += b.received_packets;
        a.crypt_sent += b.crypt_sent;
        a.crypt_received += b.crypt_received;
    }
}

/// The links' overhead with Kad's: its packets as Kad, its crypt bytes.
pub fn with_kad_overhead(links: Overhead, kad: &ed2k_kad::node::Overhead) -> Overhead {
    let k = Kind::Kad as usize;
    let mut t = links;
    t.up.bytes[k] += kad.sent;
    t.up.packets[k] += kad.sent_packets;
    t.up.crypt += kad.crypt_sent;
    t.down.bytes[k] += kad.received;
    t.down.packets[k] += kad.received_packets;
    t.down.crypt += kad.crypt_received;
    t
}

/// `CPreciseRateCounter(5000)`, the overhead rates: bytes per second each
/// way over the last 5 seconds, from the totals taken once a second.
#[derive(Clone, Debug, Default)]
pub struct OverheadRate {
    samples: std::collections::VecDeque<(u64, u64)>,
}

impl OverheadRate {
    /// Takes this second's totals: the rates up and down.
    pub fn sample(&mut self, t: &Overhead) -> (u64, u64) {
        self.samples.push_back((t.up.total().0, t.down.total().0));
        while self.samples.len() > 6 {
            self.samples.pop_front();
        }
        let n = self.samples.len() as u64 - 1;
        match (self.samples.front(), self.samples.back()) {
            (Some(a), Some(b)) if n > 0 => ((b.0 - a.0) / n, (b.1 - a.1) / n),
            _ => (0, 0),
        }
    }
}

/// The Kad buddies: what Kad counted this session, and the links.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuddyStatus {
    pub kad: ed2k_kad::node::BuddyStats,
    pub links: remule_core::buddy::BuddyView,
    /// The NAT traversal counts: the rendezvous, served and requested,
    /// the direct NAT-T path, the server punch and the NAT callback.
    pub natt: crate::natt_stats::NattCounts,
}

/// What the client is doing, as the EC replies need it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// `IsTransmitOnlyUploadingClients`, for the incremental update.
    pub only_uploading_clients: bool,
    /// `IsMediaMetadataAvailable`: aMule's media helper found and working.
    pub media_available: bool,
    pub ed2k_enabled: bool,
    pub kad_enabled: bool,
    pub server: Option<ServerStatus>,
    pub connecting: bool,
    /// Our ID from the server's login, 0 when not logged in.
    pub ed2k_id: u32,
    /// Unix time of the login.
    pub ed2k_since: Option<u32>,
    pub kad: Option<KadStatus>,
    /// Bytes per second over the last second.
    pub ul_speed: u64,
    pub dl_speed: u64,
    /// Bytes per second, 0 for no limit.
    pub ul_limit: u32,
    pub dl_limit: u32,
    pub session_sent: u64,
    pub session_received: u64,
    pub total_sent: u64,
    pub total_received: u64,
    pub uptime: u64,
    pub shared_files: u32,
    pub connections: u32,
    pub sources: u32,
    /// The sources by origin (`SF_*`, count), as the statistics show them.
    pub source_origins: Vec<(u8, u64)>,
    /// Sources that turned up on another channel this session
    /// (aMule-org #2501).
    pub sources_gained_origin: u64,
    /// The source requests peers sent us (aMule-org #2500).
    pub source_exchange: remule_core::download_queue::SxStats,
    /// IPv6 dials, hellos and server sources (aMule-org #2477).
    pub ipv6_stats: remule_core::download_queue::Ipv6Stats,
    /// How sources were reached past a failed route (aMule-org #2491).
    pub source_routes: remule_core::download_queue::RouteStats,
    /// Our lookups of sources' buddy pointers (aMule-org #2582).
    pub kad_pointer: remule_core::download_queue::PointerStats,
    /// The session's payload by connection, each way (aMule-org #2957).
    pub traffic_up: remule_core::statistics::SessionTraffic,
    pub traffic_down: remule_core::statistics::SessionTraffic,
    pub upload_queue: u32,
    pub banned: u32,
    /// The Kad requests that carried the receiver key we gave, and not,
    /// this session (`AddKadReceiverKeyObservation`), every Kad node run
    /// this session counted.
    pub kad_receiver_keys: KadReceiverKeys,
    /// The Kad buddies, the session's counters and the links now.
    pub buddy: BuddyStatus,
    /// Our IPv6 for peers: why it is or is not advertised
    /// (`EIPv6AdvertisingState`), and the address chosen.
    pub ipv6: Option<(u8, Option<std::net::Ipv6Addr>)>,
    /// What the protocols cost this session, each way, Kad's included.
    pub overhead: Overhead,
    /// Bytes per second of it, up and down ([`OverheadRate`]).
    pub overhead_rate: (u64, u64),
    /// The download queue, in the client's order.
    pub downloads: Vec<Download>,
    /// The peers with an upload slot (`GetUploadingList`).
    pub uploads: Vec<Client>,
    /// The peers waiting in the upload queue (`GetWaitingList`).
    pub waiting_clients: Vec<Client>,
    /// The download sources' peers neither with an upload slot nor
    /// waiting.
    pub source_clients: Vec<Client>,
    /// How many changes to the downloads the client had applied when it
    /// took this view ([`DownloadChanges`]).
    pub applied: u64,
    /// Free space where downloads are kept and where they finish, when
    /// it can be told.
    pub temp_free: Option<u64>,
    pub incoming_free: Option<u64>,
}

/// Changes to the downloads the client has applied, counted as it applies
/// them; each view carries the count it was taken at. A connection that
/// made a change answers once a view at least that recent is out, so what
/// its client asks next sees the change (a view published between its
/// request and the change does not count).
pub type DownloadChanges = std::sync::atomic::AtomicU64;

/// `PS_*`, as EC reports a download's state.
pub mod ps {
    pub const READY: u8 = 0;
    pub const EMPTY: u8 = 1;
    pub const ERROR: u8 = 4;
    pub const INSUFFICIENT: u8 = 5;
    pub const PAUSED: u8 = 7;
    pub const COMPLETING: u8 = 8;
    pub const COMPLETE: u8 = 9;
}

/// One download, as `CEC_PartFile_Tag` tells it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Download {
    /// Its ID for this daemon process.
    pub ecid: u32,
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    pub completed: u64,
    pub transferred: u64,
    pub sources: u32,
    /// Sources neither in their upload queue for it nor sending
    /// (`GetNotCurrentSourcesCount`: not `DS_ONQUEUE` or `DS_DOWNLOADING`).
    pub not_current: u32,
    /// Sources sending data.
    pub transferring: u32,
    /// `GetStatus()`: [`ps`].
    pub status: u8,
    pub stopped: bool,
    /// Bytes per second over the last second.
    pub speed: u64,
    /// `NNN.part.met`'s number.
    pub part_met_id: u16,
    /// The temp directory.
    pub dir: String,
    /// `EC_TAG_PARTFILE_PRIO`: `PR_*`, plus 10 when automatic.
    pub priority: u8,
    /// `EC_TAG_KNOWNFILE_PRIO`, the same way.
    pub up_priority: u8,
    pub category: u32,
    pub last_seen_complete: u32,
    pub lost_to_corruption: u64,
    pub saved_by_ich: u32,
    /// The sources' ratings and comments, filtered (`GetShownRatingAndComments`).
    pub comments: Vec<remule_core::download_queue::FileRating>,
    /// A Kad notes search for it is running.
    pub kad_comment_searching: bool,
    /// Bytes compressed blocks saved (`GetGainDueToCompression`).
    pub gained_by_compression: u64,
    /// When data last came in (`GetLastChangeDatetime`), the seconds spent
    /// downloading (`GetDlActiveTime`), and the parts some source has
    /// (`GetAvailablePartCount`).
    pub last_received: u32,
    pub dl_active_time: u32,
    pub available_parts: u16,
    /// The missing ranges, inclusive (the gap bar).
    pub gaps: Vec<(u64, u64)>,
    /// The blocks being downloaded, inclusive.
    pub requested: Vec<(u64, u64)>,
    /// How many sources have each part.
    pub part_frequency: Vec<u16>,
    /// What its sources call it, and how many of them do.
    pub source_names: Vec<(String, u32)>,
    /// Its sources asked for another file (A4AF), and `IsA4AFAuto`.
    pub a4af: u32,
    pub a4af_auto: bool,
    /// Those A4AF sources' clients, by ECID (`GetA4AFList`).
    pub a4af_ids: Vec<u32>,
}

/// A peer as `CEC_UpDownClient_Tag` tells it: one we upload to, a source
/// of a download, or both.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Client {
    pub ecid: u32,
    pub user_hash: Md4Hash,
    pub name: String,
    /// `GetUserIDHybrid`.
    pub id_hybrid: u32,
    /// `SO_*`, `GetSoftVerStr`, `GetClientModString`.
    pub soft: u8,
    pub soft_version: String,
    /// `GetVersion` (`MAKE_CLIENT_VERSION`): what the statistics key a
    /// version by.
    pub version_id: u32,
    pub mod_version: String,
    pub ip: [u8; 4],
    /// Its IPv6, when we know it by one.
    pub ipv6: Option<std::net::Ipv6Addr>,
    pub port: u16,
    pub kad_port: u16,
    pub server: Option<std::net::SocketAddrV4>,
    /// `GetServerName`: that server's name in our list, else "Unknown"
    /// ([`Client::name_servers`]).
    pub server_name: String,
    /// Bytes a second, over the last second.
    pub speed: u64,
    /// This session, and all sessions each way.
    pub session_up: u64,
    pub uploaded_total: u64,
    pub downloaded_total: u64,
    /// Waiting in our upload queue: its place, 1 first
    /// (`GetUploadQueueWaitingPosition`), and its score (`GetScore`).
    pub waiting_position: u16,
    pub score: u32,
    /// `GetObfuscationStatus` (`OBST_*`).
    pub obfuscation: u8,
    /// `IsFriend`, and the friend slot its friend entry gives
    /// (`GetFriendSlot`) ([`Client::mark_friends`]).
    pub is_friend: bool,
    pub friend_slot: bool,
    /// `HasDisabledSharedFiles`: its hello's misc options say so, or it
    /// sent none.
    pub no_view_shared: bool,
    /// `GetClientOSInfo`: its OS, as it told it.
    pub os_info: String,
    /// `GetModCapabilities().KnownBits()`: its `CT_MOD_MISCOPTIONS`, the
    /// five known bits.
    pub mod_capabilities: u32,
    /// `GetUpPartStatus`: what it has of the file it asks us for, a flag
    /// per part, when it said; and the complete sources of it it knows of
    /// (`GetUpCompleteSourcesCount`).
    pub upload_parts: Option<Vec<bool>>,
    pub up_complete_sources: u16,
    /// How its upload side's connection came about, while it has one
    /// (aMule-org #2561); the download side's is the source's.
    pub connection_route: u8,
    /// `GetCreditRatio`, in thousandths (1000 to 10000).
    pub credit_ratio_milli: u32,
    /// [`us`]: [`us::UPLOADING`] for an upload slot.
    pub upload_state: u8,
    /// `EIdentState`.
    pub ident: u8,
    pub connected: bool,
    pub ext_protocol: bool,
    /// The file it is sent, by ECID and name.
    pub file_ecid: u32,
    pub file_name: String,
    /// What it is to our downloads, when it is a source.
    pub source: Option<SourceSide>,
}

impl Client {
    /// `US_BANNED` (`Ban`): each of `clients` whose address we have banned,
    /// as the client lists show it ("Banned").
    pub fn mark_banned(clients: &mut [Client], banned: &dyn Fn(std::net::Ipv4Addr) -> bool) {
        for c in clients {
            if banned(std::net::Ipv4Addr::from(c.ip)) {
                c.upload_state = us::BANNED;
            }
        }
    }

    /// `m_Friend`: each of `clients` our friend list has, by user hash, or
    /// by address when the friend's hash is not known; its friend slot.
    pub fn mark_friends(clients: &mut [Client], friends: &[crate::friends::FriendView]) {
        for c in clients {
            let f = friends.iter().find(|f| f.is(c));
            c.is_friend = f.is_some();
            c.friend_slot = f.is_some_and(|f| f.friend_slot);
        }
    }

    /// `GetServerName` for each of `clients`: the name `servers` lists for
    /// its server (or its address, when it has none), else "Unknown".
    pub fn name_servers(clients: &mut [Client], servers: &[ed2k_formats::server_met::ServerInfo]) {
        for c in clients {
            let listed = c.server.and_then(|a| {
                servers
                    .iter()
                    .find(|s| s.ip == Some(*a.ip()) && s.port == a.port())
                    .map(|s| {
                        if s.name.is_empty() {
                            a.to_string()
                        } else {
                            s.name.clone()
                        }
                    })
            });
            c.server_name = listed.unwrap_or_else(|| "Unknown".to_owned());
        }
    }
}

/// A client's download side (`CUpDownClient` with a `m_reqfile`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceSide {
    /// [`ds`].
    pub state: u8,
    /// `ESourceFrom`.
    pub from: u8,
    /// Every channel it was seen on, one bit per `ESourceFrom`
    /// (aMule-org #2497).
    pub from_mask: u16,
    /// How it is being contacted, or was last (`GetContactRoute`,
    /// `remule_core::download_queue::contact_route`, aMule-org #2495).
    pub contact_route: u8,
    /// How its current or last connection came about
    /// (`GetConnectionRoute`, aMule-org #2561).
    pub connection_route: u8,
    /// The download it is asked for, by ECID (`GetRequestFile`).
    pub request_file: u32,
    /// What it calls that file (`GetClientFilename`).
    pub remote_filename: String,
    /// `GetRemoteQueueRank`, 0xffff when its queue is full.
    pub remote_rank: u16,
    /// `GetNextAskTime`: Unix time it is asked next, 0 for none.
    pub next_ask_at: u64,
    /// Whether it has each part of that file (`GetPartStatus`), once it
    /// said.
    pub parts: Option<Vec<bool>>,
    /// The file data it sent us (`GetTransferredDown`), and over the last
    /// second.
    pub transferred_down: u64,
    pub down_speed: u64,
    /// `GetOldRemoteQueueRank`: its rank before the last it told.
    pub old_remote_rank: u16,
    /// `GetNextRequestedPart` (0xffff for none) and `GetLastDownloadingPart`.
    pub next_requested_part: u16,
    pub last_downloading_part: u16,
}

/// `EUploadState`.
pub mod us {
    pub const UPLOADING: u8 = 0;
    pub const ONUPLOADQUEUE: u8 = 1;
    pub const BANNED: u8 = 6;
    pub const NONE: u8 = 8;
}

/// `EDownloadState`.
pub mod ds {
    pub const DOWNLOADING: u8 = 0;
    pub const ONQUEUE: u8 = 1;
    pub const CONNECTED: u8 = 2;
    pub const CONNECTING: u8 = 3;
    pub const WAITCALLBACK: u8 = 4;
    pub const WAITCALLBACKKAD: u8 = 5;
    pub const REQHASHSET: u8 = 6;
    pub const NONEEDEDPARTS: u8 = 7;
    pub const LOWTOLOWIP: u8 = 10;
    pub const NONE: u8 = 13;
}

/// `ESourceFrom`.
pub mod sf {
    pub const NONE: u8 = 0;
    pub const LOCAL_SERVER: u8 = 1;
    pub const KADEMLIA: u8 = 3;
    pub const SOURCE_EXCHANGE: u8 = 4;
    pub const LINK: u8 = 6;
}

/// `BitVector`'s buffer: eight flags a byte, the first in the low bit.
fn bit_buffer(bits: &[bool]) -> Vec<u8> {
    let mut v = vec![0u8; bits.len().div_ceil(8)];
    for (i, _) in bits.iter().enumerate().filter(|(_, b)| **b) {
        v[i / 8] |= 1 << (i % 8);
    }
    v
}

/// `CEC_UpDownClient_Tag`.
pub fn client_tag(u: &Client, detail: u8) -> Tag {
    let ip = |a: std::net::Ipv4Addr| u64::from(u32::from_le_bytes(a.octets()));
    let int = |name: u16, v: u64| Tag::int(name, v);
    let src = u.source.as_ref();
    let down_state = src.map_or(ds::NONE, |s| s.state);
    let mut t = Tag::int(EC_TAG_CLIENT, u.ecid.into());
    let mut add = |c: Tag| t.children.push(c);
    add(Tag::string(EC_TAG_CLIENT_NAME, &u.name));
    add(Tag::hash(EC_TAG_CLIENT_HASH, u.user_hash.0));
    add(int(EC_TAG_CLIENT_USER_ID, u.id_hybrid.into()));
    add(int(EC_TAG_CLIENT_SCORE, u.score.into()));
    add(int(EC_TAG_CLIENT_SOFTWARE, u.soft.into()));
    add(Tag::string(EC_TAG_CLIENT_SOFT_VER_STR, &u.soft_version));
    add(Tag::string(EC_TAG_CLIENT_MOD_VERSION, &u.mod_version));
    add(int(EC_TAG_CLIENT_USER_IP, ip(u.ip.into())));
    add(Tag::string(
        EC_TAG_CLIENT_USER_IPV6,
        &u.ipv6.map(|a| a.to_string()).unwrap_or_default(),
    ));
    add(int(EC_TAG_CLIENT_USER_PORT, u.port.into()));
    // Its country, with GeoIP on, even when unknown.
    if let Some(code) = crate::geoip::country(u.ip.into()) {
        add(Tag::string(EC_TAG_CLIENT_COUNTRY, &code));
    }
    add(int(
        EC_TAG_CLIENT_FROM,
        src.map_or(sf::NONE, |s| s.from).into(),
    ));
    add(int(
        EC_TAG_CLIENT_FROM_MASK,
        src.map_or(0, |s| s.from_mask).into(),
    ));
    add(int(
        EC_TAG_CLIENT_CONTACT_ROUTE,
        src.map_or(0, |s| s.contact_route).into(),
    ));
    // The upload side's connection while it has one, else the source's.
    let route = Some(u.connection_route)
        .filter(|r| *r != 0)
        .unwrap_or_else(|| src.map_or(0, |s| s.connection_route));
    add(int(EC_TAG_CLIENT_CONNECTION_ROUTE, route.into()));
    let (sip, sport) = u.server.map_or((0, 0), |s| (ip(*s.ip()), s.port()));
    add(int(EC_TAG_CLIENT_SERVER_IP, sip));
    add(int(EC_TAG_CLIENT_SERVER_PORT, sport.into()));
    add(Tag::string(EC_TAG_CLIENT_SERVER_NAME, &u.server_name));
    add(int(EC_TAG_CLIENT_UP_SPEED, u.speed));
    // `GetDisplayKBpsDown`: KiB/s.
    if down_state == ds::DOWNLOADING || detail == EC_DETAIL_INC_UPDATE {
        let speed = src.map_or(0, |s| s.down_speed);
        add(Tag::double(EC_TAG_CLIENT_DOWN_SPEED, speed as f64 / 1024.0));
    }
    add(int(EC_TAG_CLIENT_UPLOAD_SESSION, u.session_up));
    add(int(
        EC_TAG_PARTFILE_SIZE_XFER,
        src.map_or(0, |s| s.transferred_down),
    ));
    add(int(EC_TAG_CLIENT_UPLOAD_TOTAL, u.uploaded_total));
    add(int(EC_TAG_CLIENT_DOWNLOAD_TOTAL, u.downloaded_total));
    add(int(EC_TAG_CLIENT_UPLOAD_STATE, u.upload_state.into()));
    add(int(EC_TAG_CLIENT_DOWNLOAD_STATE, down_state.into()));
    add(int(EC_TAG_CLIENT_IDENT_STATE, u.ident.into()));
    add(int(EC_TAG_CLIENT_CONNECTED, u.connected.into()));
    add(int(EC_TAG_CLIENT_EXT_PROTOCOL, u.ext_protocol.into()));
    add(int(
        EC_TAG_CLIENT_WAITING_POSITION,
        u.waiting_position.into(),
    ));
    add(int(
        EC_TAG_CLIENT_REMOTE_QUEUE_RANK,
        src.map_or(0, |s| s.remote_rank).into(),
    ));
    add(int(
        EC_TAG_CLIENT_OLD_REMOTE_QUEUE_RANK,
        src.map_or(0, |s| s.old_remote_rank).into(),
    ));
    add(int(EC_TAG_CLIENT_OBFUSCATION_STATUS, u.obfuscation.into()));
    add(int(EC_TAG_CLIENT_KAD_PORT, u.kad_port.into()));
    add(int(EC_TAG_CLIENT_FRIEND_SLOT, u.friend_slot.into()));
    add(int(
        EC_TAG_CLIENT_MOD_CAPABILITIES,
        u.mod_capabilities.into(),
    ));
    // Only while one is scheduled (aMule-org #2551).
    if let Some(at) = src.map(|s| s.next_ask_at).filter(|&a| a != 0) {
        add(int(EC_TAG_CLIENT_NEXT_ASK_AT, at));
    }
    if detail == EC_DETAIL_UPDATE {
        return t;
    }
    add(Tag::string(EC_TAG_PARTFILE_NAME, &u.file_name));
    add(int(EC_TAG_CLIENT_UPLOAD_FILE, u.file_ecid.into()));
    add(int(
        EC_TAG_CLIENT_REQUEST_FILE,
        src.map_or(0, |s| s.request_file).into(),
    ));
    add(Tag::string(
        EC_TAG_CLIENT_REMOTE_FILENAME,
        src.map_or("", |s| s.remote_filename.as_str()),
    ));
    if detail != EC_DETAIL_INC_UPDATE {
        return t;
    }
    add(int(EC_TAG_CLIENT_IS_FRIEND, u.is_friend.into()));
    add(Tag::double(
        EC_TAG_CLIENT_SCORE_RATIO,
        f64::from(u.credit_ratio_milli) / 1000.0,
    ));
    add(int(
        EC_TAG_CLIENT_DISABLE_VIEW_SHARED,
        u.no_view_shared.into(),
    ));
    add(int(EC_TAG_CLIENT_VERSION, u.version_id.into()));
    add(Tag::string(EC_TAG_CLIENT_OS_INFO, &u.os_info));
    let parts = src.and_then(|s| s.parts.as_deref());
    let available = parts.map_or(0, |p| p.iter().filter(|b| **b).count());
    add(int(EC_TAG_CLIENT_AVAILABLE_PARTS, available as u64));
    if let Some(s) = src.filter(|s| s.request_file != 0) {
        if let Some(p) = &s.parts {
            if p.iter().all(|b| *b) {
                // A full source: an empty tag.
                add(Tag::empty(EC_TAG_CLIENT_PART_STATUS));
            } else {
                add(Tag::custom(EC_TAG_CLIENT_PART_STATUS, bit_buffer(p)));
            }
        }
        add(int(
            EC_TAG_CLIENT_NEXT_REQUESTED_PART,
            s.next_requested_part.into(),
        ));
        add(int(
            EC_TAG_CLIENT_LAST_DOWNLOADING_PART,
            s.last_downloading_part.into(),
        ));
    }
    if let Some(p) = &u.upload_parts {
        add(Tag::custom(EC_TAG_CLIENT_UPLOAD_PART_STATUS, bit_buffer(p)));
    }
    t
}

/// `Get_EC_Response_GetClientQueue`: the peers with an upload slot, or
/// those of them named by ECID.
fn upload_queue(req: &Packet, s: &Status) -> Packet {
    let detail = req
        .tag(EC_TAG_DETAIL_LEVEL)
        .map_or(EC_DETAIL_FULL, |t| t.as_int() as u8);
    let asked: Vec<u64> = req
        .tags
        .iter()
        .filter(|t| t.name == EC_TAG_CLIENT)
        .map(Tag::as_int)
        .collect();
    let mut p = Packet::new(EC_OP_ULOAD_QUEUE);
    for u in &s.uploads {
        if asked.is_empty() || asked.contains(&u64::from(u.ecid)) {
            p = p.with(client_tag(u, detail));
        }
    }
    p
}

/// ECIDs for the downloads, and their speeds.
#[derive(Debug, Default)]
pub struct DownloadIds {
    ids: std::collections::HashMap<Md4Hash, u32>,
    last: std::collections::HashMap<Md4Hash, u64>,
}

impl DownloadIds {
    /// Every download listed, by hash, with its ECID.
    pub fn all(&self) -> std::collections::HashMap<Md4Hash, u32> {
        self.ids.clone()
    }

    /// A download's ECID, while it is listed.
    pub fn ecid_of(&self, hash: &Md4Hash) -> Option<u32> {
        self.ids.get(hash).copied()
    }

    /// The downloads as EC tells them; called once a second, so the
    /// difference in bytes transferred is the speed.
    pub fn view(
        &mut self,
        files: &[remule_core::download_queue::FileProgress],
        temp: &std::path::Path,
    ) -> Vec<Download> {
        use remule_core::part_file::Status as S;
        let mut last = std::collections::HashMap::new();
        let out = files
            .iter()
            .map(|f| {
                let ecid = *self
                    .ids
                    .entry(f.hash)
                    .or_insert_with(crate::ec_shared::next_ecid);
                let speed = f
                    .transferred
                    .saturating_sub(*self.last.get(&f.hash).unwrap_or(&f.transferred));
                last.insert(f.hash, f.transferred);
                let status = match f.status {
                    _ if f.done => ps::COMPLETE,
                    S::Error => ps::ERROR,
                    S::Completing => ps::COMPLETING,
                    S::Complete => ps::COMPLETE,
                    _ if f.insufficient => ps::INSUFFICIENT,
                    _ if f.paused => ps::PAUSED,
                    S::Ready => ps::READY,
                    S::Empty => ps::EMPTY,
                };
                let prio = |p: u32, auto: bool| (p as u8).saturating_add(if auto { 10 } else { 0 });
                Download {
                    ecid,
                    hash: f.hash,
                    name: f.name.clone(),
                    size: f.size,
                    completed: f.completed,
                    transferred: f.transferred,
                    sources: f.sources as u32,
                    not_current: f.sources.saturating_sub(f.queued + f.downloading) as u32,
                    transferring: f.downloading as u32,
                    status,
                    stopped: f.stopped,
                    speed,
                    part_met_id: f
                        .part_met_name
                        .strip_suffix(".part")
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0),
                    dir: temp.display().to_string(),
                    priority: prio(f.priority, f.auto_priority),
                    up_priority: prio(f.up_priority, f.auto_up_priority),
                    category: f.category,
                    last_seen_complete: f.last_seen_complete,
                    lost_to_corruption: f.lost_to_corruption,
                    saved_by_ich: f.saved_by_ich,
                    comments: f.comments.clone(),
                    kad_comment_searching: f.kad_comment_searching,
                    gained_by_compression: f.gained_by_compression,
                    last_received: f.last_changed,
                    dl_active_time: f.dl_active_time,
                    available_parts: f.part_frequency.iter().filter(|&&n| n > 0).count() as u16,
                    gaps: f.gaps.clone(),
                    requested: f.requested.clone(),
                    part_frequency: f.part_frequency.clone(),
                    source_names: f.source_names.clone(),
                    a4af: f.a4af.min(u32::MAX as usize) as u32,
                    a4af_auto: f.a4af_auto,
                    // Filled in by the caller, which knows the clients.
                    a4af_ids: Vec::new(),
                }
            })
            .collect();
        self.ids.retain(|h, _| last.contains_key(h));
        self.last = last;
        out
    }
}

impl Status {
    /// `CamuleApp::GetID`: Kad is trusted above eD2k.
    pub fn client_id(&self) -> u32 {
        match &self.kad {
            Some(k) if k.connected && !k.firewalled => u32::from_le_bytes(k.public_ip.octets()),
            _ if self.server.is_some() => self.ed2k_id,
            Some(k) if k.connected => 1,
            _ => 0,
        }
    }
}

/// What a request asks of the client.
#[derive(Debug)]
pub enum Control {
    Shutdown,
    /// The speed limits changed (`/eMule/MaxUpload`, `MaxDownload`, KiB/s,
    /// 0 for none): applied now, as aMule's preferences take effect.
    Limits {
        up_kbps: u32,
        down_kbps: u32,
    },
    /// `/eMule/SharedFileReverifyDays` changed: the checks follow it now.
    ReverifyDays(u32),
    /// `/eMule/Nick` changed: the hellos and server logins from now on
    /// carry it.
    Nick(String),
    /// Switches aMule reads when it needs them changed: they apply now.
    Switches(crate::prefs::Switches),
    /// `/eMule/IncomingDir` changed: the downloads completed from now on
    /// go there, and the shared files' reloads walk it.
    Incoming(std::path::PathBuf),
    /// The categories' folders, by index, after a category was created,
    /// changed or deleted.
    CategoryDirs(Vec<std::path::PathBuf>),
    /// The queues' settings changed: they apply now.
    Tuning(remule_core::downloader::Tuning),
    /// `CDownloadQueue::AddLink`, one link: true when it was taken.
    AddLink {
        link: String,
        category: u32,
        reply: oneshot::Sender<bool>,
    },
    /// Shared files ([`crate::ec_shared`]).
    Shared(crate::ec_shared::SharedRequest),
    /// One partfile command on one download.
    File {
        file: Md4Hash,
        op: FileOp,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// A search request, answered by the client, which holds the search
    /// ([`crate::ec_search`]).
    Search {
        req: Packet,
        ctx: crate::ec_search::Ctx,
        /// The reply, and the ID of a search it started.
        reply: oneshot::Sender<(Packet, Option<u32>)>,
    },
    /// A server or network request ([`crate::ec_servers`]), answered by
    /// the client loop.
    Servers {
        request: Packet,
        reply: oneshot::Sender<Packet>,
    },
    /// The shared files and servers for an incremental update
    /// ([`crate::ec_update`]).
    Update(oneshot::Sender<crate::ec_update::UpdateData>),
    /// The statistics tree's data ([`crate::ec_stats`]).
    StatsTree(oneshot::Sender<crate::ec_stats::TreeData>),
    /// `EC_OP_REFRESH_MEDIA_METADATA` (`RefreshMediaMetadata`): the shared
    /// files named (every one when none is) probed again; how many were
    /// taken.
    MediaRefresh {
        hashes: Vec<Md4Hash>,
        reply: oneshot::Sender<u32>,
    },
    /// `EC_OP_CLIENT_BAN` / `EC_OP_CLIENT_UNBAN`: the peer at `ip` banned
    /// for uploads, or its ban lifted.
    Ban {
        ip: Ipv4Addr,
        ban: bool,
    },
    /// `EC_OP_FRIEND`, answered by the client loop, which keeps the
    /// friends ([`crate::friends`]).
    Friend {
        req: Packet,
        /// The connection speaks multi-search (a browse is told its ID).
        multi: bool,
        reply: oneshot::Sender<Packet>,
    },
    /// A chat request (`EC_OP_GET_CHAT_SESSIONS`, `EC_OP_GET_CHAT_MESSAGES`,
    /// `EC_OP_CHAT_SEND`, `EC_OP_CHAT_CLOSE_SESSION`), from a client that
    /// is told the peers' hashes or not; answered whole.
    Chat {
        req: Packet,
        hash_cap: bool,
        reply: oneshot::Sender<Packet>,
    },
    /// The credit history (`EC_OP_GET_CLIENT_HISTORY`).
    ClientHistory(oneshot::Sender<Vec<remule_core::credits::HistoryEntry>>),
    /// The Kad lookups running and ended lately (`EC_OP_GET_KAD_LOOKUPS`);
    /// none while Kad is off.
    KadLookups(oneshot::Sender<Vec<ed2k_kad::lookups::LookupReport>>),
    /// `ResetCatParts`: a category was deleted; answered once applied.
    CategoryRemoved(u32, oneshot::Sender<()>),
    /// `NotifyAlways_IPFilter_Reload`: the IP filter read again.
    IpFilterReload,
    /// `UPnPEnabled` changed in the preferences.
    Upnp(bool),
    /// The proxy changed in the preferences: from the next connection on.
    Proxy(Option<remule_net::proxy::Proxy>),
    /// `RequestKadNoteSearch`: others' notes of a download looked up on
    /// Kad.
    KadNotes(Md4Hash),
    /// How the IP filter is applied changed (`SetFilteringClients`).
    IpFilterSettings(crate::prefs::FilterSettings),
    /// `CIPFilter::Update`: `ipfilter.dat` fetched from this URL, then
    /// the filter read again.
    IpFilterUpdate(String),
    /// `UpdateNotesDat`: `nodes.dat` fetched from this URL, then Kad
    /// started again from it.
    NodesUpdate(String),
    /// `RebindP2PSockets`: the P2P TCP or client UDP port changed (the
    /// bind address staying): the sockets moved to the new ones.
    Ports {
        tcp: u16,
        udp: u16,
        /// Rebound, or why not (aMule's message; nothing was changed).
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// `ApplyNetworkChange`: eD2k and Kad switched on or off in the
    /// preferences.
    Networks {
        ed2k: bool,
        kad: bool,
        /// `AutoServerlist`: a server list read anew is updated from its
        /// URLs.
        auto_serverlist: bool,
    },
}

fn detail(req: &Packet) -> u8 {
    req.tag(EC_TAG_DETAIL_LEVEL)
        .map_or(EC_DETAIL_FULL, |t| t.as_int() as u8)
}

/// `CEC_Server_Tag(server, detail_level)`.
fn server_tag(s: &ServerStatus, detail: u8) -> Tag {
    let (ip, port) = s.addr.map_or(([0; 4], 0), |a| (a.ip().octets(), a.port()));
    let mut t = Tag::ipv4(EC_TAG_SERVER, ip, port);
    let mut add = |c: Tag| t.children.push(c);
    if detail == EC_DETAIL_WEB || detail == EC_DETAIL_FULL {
        // Ping, priority, failures and the static flag are not kept yet:
        // their defaults are what aMule leaves out.
        if !s.version.is_empty() {
            add(Tag::string(EC_TAG_SERVER_VERSION, &s.version));
        }
        if !s.description.is_empty() {
            add(Tag::string(EC_TAG_SERVER_DESC, &s.description));
        }
        if s.users != 0 {
            add(Tag::int(EC_TAG_SERVER_USERS, s.users.into()));
        }
        if s.files != 0 {
            add(Tag::int(EC_TAG_SERVER_FILES, s.files.into()));
        }
        if s.tcp_flags != 0 {
            add(Tag::int(EC_TAG_SERVER_TCP_FLAGS, s.tcp_flags.into()));
        }
    }
    if detail != EC_DETAIL_UPDATE && !s.name.is_empty() {
        add(Tag::string(EC_TAG_SERVER_NAME, &s.name));
    }
    t
}

/// `CEC_ConnState_Tag`.
pub fn connstate_tag(s: &Status, detail: u8) -> Tag {
    let kad = s.kad.as_ref();
    let bits = u64::from(s.server.is_some())
        | if s.connecting { 0x02 } else { 0 }
        | if kad.is_some_and(|k| k.connected) {
            0x04
        } else {
            0
        }
        | if kad.is_some_and(|k| k.firewalled) {
            0x08
        } else {
            0
        }
        | if kad.is_some() { 0x10 } else { 0 };
    let mut t = Tag::int(EC_TAG_CONNSTATE, bits).with(Tag::int(
        EC_TAG_NETWORKS_ENABLED,
        u64::from(s.ed2k_enabled) | if s.kad_enabled { 0x02 } else { 0 },
    ));
    if let Some(server) = &s.server {
        if detail == EC_DETAIL_INC_UPDATE {
            // Just the connected server's ECID.
            t = t.with(Tag::int(EC_TAG_SERVER, server.ecid.into()));
        } else {
            t = t.with(server_tag(server, detail));
        }
        t = t.with(Tag::int(EC_TAG_ED2K_ID, s.ed2k_id.into()));
        if let Some(since) = s.ed2k_since {
            t = t.with(Tag::int(EC_TAG_ED2K_CONNECTED_SINCE, since.into()));
        }
    } else if s.connecting {
        t = t.with(Tag::int(EC_TAG_ED2K_ID, 0xFFFF_FFFF));
    }
    t = t.with(Tag::int(EC_TAG_CLIENT_ID, s.client_id().into()));
    if let Some(k) = kad {
        t = t.with(Tag {
            name: EC_TAG_KAD_ID,
            ty: EC_TAGTYPE_UINT128,
            data: k.id.to_be_bytes().to_vec(),
            children: Vec::new(),
        });
        if let (true, Some(since)) = (k.connected, k.since) {
            t = t.with(Tag::int(EC_TAG_KAD_CONNECTED_SINCE, since.into()));
        }
    }
    if let Some((state, addr)) = s.ipv6 {
        t = t
            .with(Tag::int(EC_TAG_IPV6_STATE, state.into()))
            .with(Tag::string(
                EC_TAG_IPV6_PUBLIC_IP,
                &addr.map(|a| a.to_string()).unwrap_or_default(),
            ));
    }
    t
}

/// `Get_EC_Response_StatRequest`, with the connection state.
pub fn stats_reply(s: &Status, detail: u8) -> Packet {
    let mut p = Packet::new(EC_OP_STATS);
    let int = |name: u16, v: u64| Tag::int(name, v);
    if detail == EC_DETAIL_FULL || detail == EC_DETAIL_INC_UPDATE {
        p = p
            .with(int(EC_TAG_STATS_UP_OVERHEAD, s.overhead_rate.0))
            .with(int(EC_TAG_STATS_DOWN_OVERHEAD, s.overhead_rate.1))
            .with(int(EC_TAG_STATS_BANNED_COUNT, s.banned.into()))
            .with(int(EC_TAG_STATS_SESSION_SENT_BYTES, s.session_sent))
            .with(int(EC_TAG_STATS_SESSION_RECEIVED_BYTES, s.session_received))
            .with(int(EC_TAG_STATS_ACTIVE_CONNECTIONS, s.connections.into()))
            .with(int(EC_TAG_STATS_UPTIME_SECONDS, s.uptime))
            .with(int(EC_TAG_STATS_TOTAL_SENT_BYTES, s.total_sent))
            .with(int(EC_TAG_STATS_TOTAL_RECEIVED_BYTES, s.total_received))
            .with(int(EC_TAG_STATS_SHARED_FILE_COUNT, s.shared_files.into()));
        // The daemon's own CPU time and memory, where they can be told.
        if let Some(cpu) = crate::process_usage::cpu_milliseconds() {
            p = p.with(int(EC_TAG_STATS_CPU_MILLISECONDS, cpu));
        }
        if let Some(rss) = crate::process_usage::resident_bytes() {
            p = p.with(int(EC_TAG_STATS_RESIDENT_MEMORY_BYTES, rss));
        }
        // The Downloads and Shared Files panels' disk space.
        for (tag, free) in [
            (EC_TAG_STATS_TEMP_FREE_SPACE, s.temp_free),
            (EC_TAG_STATS_INCOMING_FREE_SPACE, s.incoming_free),
        ] {
            if let Some(free) = free {
                p = p.with(int(tag, free));
            }
        }
        // The version check's outcome, once one has finished.
        if let Some(v) = crate::version_check::global().result() {
            p = p
                .with(Tag::string(EC_TAG_GENERAL_VERSION_CHECK_LATEST, &v.latest))
                .with(int(EC_TAG_GENERAL_VERSION_CHECK_TIMESTAMP, v.at));
            if v.outdated {
                p = p.with(Tag::empty(EC_TAG_GENERAL_VERSION_CHECK_OUTDATED));
            }
        }
    }
    if detail != EC_DETAIL_UPDATE {
        let (ed2k_users, ed2k_files) = s.server.as_ref().map_or((0, 0), |sv| (sv.users, sv.files));
        let kad = s.kad.as_ref();
        p = p
            .with(int(EC_TAG_STATS_UL_SPEED, s.ul_speed))
            .with(int(EC_TAG_STATS_DL_SPEED, s.dl_speed))
            .with(int(EC_TAG_STATS_UL_SPEED_LIMIT, s.ul_limit.into()))
            .with(int(EC_TAG_STATS_DL_SPEED_LIMIT, s.dl_limit.into()))
            .with(int(EC_TAG_STATS_UL_QUEUE_LEN, s.upload_queue.into()))
            .with(int(EC_TAG_STATS_TOTAL_SRC_COUNT, s.sources.into()))
            .with(int(EC_TAG_STATS_ED2K_USERS, ed2k_users.into()))
            .with(int(
                EC_TAG_STATS_KAD_USERS,
                kad.map_or(0, |k| k.users).into(),
            ))
            .with(int(EC_TAG_STATS_ED2K_FILES, ed2k_files.into()))
            .with(int(
                EC_TAG_STATS_KAD_FILES,
                kad.map_or(0, |k| k.files).into(),
            ))
            .with(int(
                EC_TAG_STATS_KAD_NODES,
                kad.map_or(0, |k| k.nodes).into(),
            ));
        // The index's totals, once it is loaded, before Kad connects too.
        if let Some([sources, keywords, notes, load]) = kad.and_then(|k| k.indexed) {
            p = p
                .with(int(EC_TAG_STATS_KAD_INDEXED_SOURCES, sources.into()))
                .with(int(EC_TAG_STATS_KAD_INDEXED_KEYWORDS, keywords.into()))
                .with(int(EC_TAG_STATS_KAD_INDEXED_NOTES, notes.into()))
                .with(int(EC_TAG_STATS_KAD_INDEXED_LOAD, load.into()));
        }
        if let Some(k) = kad.filter(|k| k.connected) {
            p = p
                .with(int(
                    EC_TAG_STATS_KAD_FIREWALLED_UDP,
                    k.udp_firewalled.into(),
                ))
                .with(int(
                    EC_TAG_STATS_KAD_IP_ADDRESS,
                    u32::from_le_bytes(k.public_ip.octets()).into(),
                ))
                .with(int(EC_TAG_STATS_KAD_IN_LAN_MODE, 0))
                .with(int(EC_TAG_STATS_BUDDY_STATUS, s.buddy.links.status.into()))
                .with(int(
                    EC_TAG_STATS_BUDDY_IP,
                    s.buddy
                        .links
                        .buddy
                        .map_or(0, |(ip, _)| u32::from_le_bytes(ip.octets()).into()),
                ))
                .with(int(
                    EC_TAG_STATS_BUDDY_PORT,
                    s.buddy.links.buddy.map_or(0, |(_, port)| port.into()),
                ))
                .with(int(
                    EC_TAG_STATS_BUDDY_SERVED,
                    s.buddy.links.served_now.into(),
                ))
                // `CClientList::MaxServedBuddies`
                .with(int(EC_TAG_STATS_BUDDY_SERVED_LIMIT, 1));
        }
    }
    p.with(connstate_tag(s, detail))
}

/// `MakeKadBuddyTag`: the buddy counters, serving and own, in aMule's
/// order. What remule does not do reads 0: refusing a node it already
/// knows (conflict), duplicate offers, releasing an extra buddy, skipping
/// a node that failed us.
pub fn kad_buddy_tag(b: &BuddyStatus) -> Tag {
    let (k, l, v, n) = (&b.kad, &b.links.stats, &b.links, &b.natt);
    let mut t = Tag::empty(EC_TAG_KAD_BUDDY);
    t.children = [
        (EC_TAG_KAD_BUDDY_PENDING, v.pending.into()),
        (EC_TAG_KAD_BUDDY_SERVING_REQUESTS, k.requests_received),
        (EC_TAG_KAD_BUDDY_SERVING_OFFERED, k.requests_offered),
        (
            EC_TAG_KAD_BUDDY_SERVING_REFUSED_FIREWALLED,
            k.requests_refused_firewalled,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_REFUSED_FULL,
            k.requests_refused_full,
        ),
        (EC_TAG_KAD_BUDDY_SERVING_REFUSED_CONFLICT, 0),
        (
            EC_TAG_KAD_BUDDY_SERVING_REFUSED_SAME_IP,
            k.requests_refused_same_ip,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_RATE_LIMITED,
            k.requests_rate_limited,
        ),
        (EC_TAG_KAD_BUDDY_SERVING_OFFERS_EXPIRED, l.offers_expired),
        (
            EC_TAG_KAD_BUDDY_SERVING_OFFERS_SUPERSEDED,
            l.offers_superseded,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_OFFERS_DUPLICATE,
            l.offers_duplicate,
        ),
        (EC_TAG_KAD_BUDDY_SERVING_OFFERS_EVICTED, l.offers_evicted),
        (EC_TAG_KAD_BUDDY_SERVING_STARTED, l.served_started),
        (EC_TAG_KAD_BUDDY_SERVING_RELEASED_EXTRA, 0),
        (EC_TAG_KAD_BUDDY_SERVING_ENDED, l.served_ended),
        (EC_TAG_KAD_BUDDY_SERVING_TIMED_OUT, l.served_timed_out),
        (EC_TAG_KAD_BUDDY_SERVING_SECONDS, buddy_served_secs(b)),
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACKS, l.callbacks),
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACK_BYTES, l.callback_bytes),
        (
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_NO_BUDDY,
            l.callbacks_no_buddy,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_MISMATCHED,
            l.callbacks_mismatched,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_RATE_LIMITED,
            // Kad's per-node allowance, and one sender a minute for each
            // buddy (aMule-org #2457).
            k.callbacks_rate_limited + l.callbacks_throttled,
        ),
        (EC_TAG_KAD_BUDDY_SERVING_REASKS, l.reasks),
        (EC_TAG_KAD_BUDDY_SERVING_REASK_BYTES, l.reask_bytes),
        (EC_TAG_KAD_BUDDY_SERVING_REASKS_NO_BUDDY, l.reasks_no_buddy),
        (
            EC_TAG_KAD_BUDDY_SERVING_REASKS_MISMATCHED,
            l.reasks_mismatched,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_REASKS_MALFORMED,
            l.reasks_malformed,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_OVER_BUDGET,
            l.callbacks_over_budget,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_REASKS_OVER_BUDGET,
            l.reasks_over_budget,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_RELAY_BYTES_PEAK,
            l.peak_relay_bytes_per_minute,
        ),
        (
            EC_TAG_KAD_BUDDY_SERVING_CALLBACK_REQUESTS_PEAK,
            k.callback_requests_peak,
        ),
        (EC_TAG_KAD_BUDDY_OWN_SEARCHES, k.searches),
        (EC_TAG_KAD_BUDDY_OWN_SEARCHES_HELD, k.searches_held),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTS, k.requests_sent),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTS_SKIPPED, 0),
        (EC_TAG_KAD_BUDDY_OWN_OFFERS, k.offers_received),
        (
            EC_TAG_KAD_BUDDY_OWN_CONNECT_ATTEMPTS,
            l.own_connect_attempts,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_CONNECT_FAILURES,
            l.own_connect_failures,
        ),
        (EC_TAG_KAD_BUDDY_OWN_CONNECTED, l.own_connected),
        (EC_TAG_KAD_BUDDY_OWN_ENDED, l.own_ended),
        (EC_TAG_KAD_BUDDY_OWN_TIMED_OUT, l.own_timed_out),
        (
            EC_TAG_KAD_BUDDY_OWN_SECONDS,
            (l.own_ended_ms + v.own_linked_ms) / 1000,
        ),
        (EC_TAG_KAD_BUDDY_OWN_CALLBACKS, l.own_callbacks_received),
        (EC_TAG_KAD_BUDDY_OWN_REASKS, l.own_reasks_received),
        (EC_TAG_KAD_BUDDY_OWN_NEEDED_SECONDS, k.needed_secs),
        (EC_TAG_KAD_BUDDY_OWN_MISSING_SECONDS, k.without_buddy_secs),
        // The rendezvous and the direct NAT-T path (aMule-org #2765).
        (
            EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_RECEIVED,
            l.own_rendezvous_received,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_MALFORMED,
            l.own_rendezvous_malformed,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_NO_SHARED_TRANSPORT,
            n.kad_served.no_shared_transport,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_ACCEPTED,
            n.kad_served.accepted,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_CONNECTED,
            n.kad_served.connected,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_STARTED,
            n.kad_requested.started,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_SENT,
            n.kad_requested.sent,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_PUNCHED,
            n.kad_requested.punched,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_FALLBACK_DIALS,
            n.kad_requested.fallback_dials,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_CONNECTED,
            n.kad_requested.connected,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_TIMED_OUT,
            n.kad_requested.timed_out,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_NO_RENDEZVOUS,
            n.kad_requested.no_rendezvous,
        ),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_FAILED,
            n.kad_requested.failed,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_SERVED_RECEIVED,
            n.direct_served.received,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_SERVED_NO_SHARED_TRANSPORT,
            n.direct_served.no_shared_transport,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_SERVED_ACCEPTED,
            n.direct_served.accepted,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_SERVED_CONNECTED,
            n.direct_served.connected,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_STARTED,
            n.direct_requested.started,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_SENT,
            n.direct_requested.sent,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_PUNCHED,
            n.direct_requested.punched,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_FALLBACK_DIALS,
            n.direct_requested.fallback_dials,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_CONNECTED,
            n.direct_requested.connected,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_TIMED_OUT,
            n.direct_requested.timed_out,
        ),
        (
            EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_FAILED,
            n.direct_requested.failed,
        ),
    ]
    .into_iter()
    .map(|(n, v)| Tag::int(n, v))
    .collect();
    t
}

/// Seconds served as a buddy: the ended links and the one now.
pub fn buddy_served_secs(b: &BuddyStatus) -> u64 {
    (b.links.stats.served_ended_ms + b.links.served_linked_ms) / 1000
}

/// `FormatPackedClientVersion`: `major * 100000 + minor * 1000 + update *
/// 100`, written as each client family writes its version.
pub fn format_client_version(soft: u8, packed: u32) -> String {
    let (major, minor, update) = (
        packed / 100_000,
        (packed % 100_000) / 1000,
        (packed % 1000) / 100,
    );
    let letter = |n: u32| char::from_u32(u32::from(b'a') + n).unwrap_or('?');
    match soft {
        // aMule, lxMule, Hydranode and the MLDonkeys: three numbers.
        3 | 2 | 6 | 0x34 | 0x98 | 0x0a => format!("v{major}.{minor}.{update}"),
        // eDonkeyHybrid drops a zero update.
        0x32 if update == 0 => format!("v{major}.{minor}"),
        0x32 => format!("v{major}.{minor}.{update}"),
        // lphant: the major one lower, the minor two digits, the update a letter.
        0x14 => format!(" v{}.{minor:02}{}", major.saturating_sub(1), letter(update)),
        // eMule Plus: trailing zeros left out, 'a' meaning 1.
        5 => {
            let mut out = format!("v{major}");
            if minor != 0 {
                out += &format!(".{minor}");
            }
            if update != 0 {
                out.push(letter(update - 1));
            }
            out
        }
        // eMule and its kind: the update a letter, 'a' meaning 0.
        _ => format!("v{major}.{minor}{}", letter(update)),
    }
}

/// `AddLookupDiagnosticsTags`: one `EC_TAG_KAD_LOOKUP` a lookup, its
/// nodes and referrals within.
pub fn kad_lookups_reply(reports: &[ed2k_kad::lookups::LookupReport]) -> Packet {
    let int = |n: u16, v: u64| Tag::int(n, v);
    let id = |n: u16, v: UInt128| Tag::custom(n, v.to_be_bytes().to_vec());
    let mut p = Packet::new(EC_OP_GET_KAD_LOOKUPS);
    for r in reports {
        let mut t = Tag::empty(EC_TAG_KAD_LOOKUP)
            .with(Tag::string(EC_TAG_KAD_LOOKUP_TARGET, &r.target))
            .with(int(EC_TAG_KAD_LOOKUP_TYPE, r.kind.into()))
            .with(Tag::string(EC_TAG_KAD_LOOKUP_KEYWORD, &r.keyword))
            .with(int(EC_TAG_KAD_LOOKUP_ACTIVE, r.active.into()))
            .with(int(EC_TAG_KAD_LOOKUP_OVERDUE, r.overdue.into()))
            .with(int(EC_TAG_KAD_LOOKUP_OMITTED_PEERS, r.omitted_peers.into()))
            .with(int(
                EC_TAG_KAD_LOOKUP_EVICTED_REFERRALS,
                r.evicted_referrals.into(),
            ));
        for x in &r.peers {
            let q = &x.peer;
            t = t.with(
                Tag::empty(EC_TAG_KAD_LOOKUP_PEER)
                    .with(int(EC_TAG_KAD_LOOKUP_PEER_IP, x.address.0.into()))
                    .with(int(EC_TAG_KAD_LOOKUP_PEER_PORT, x.address.1.into()))
                    .with(id(EC_TAG_KAD_LOOKUP_PEER_ID, q.id))
                    .with(id(EC_TAG_KAD_LOOKUP_PEER_DISTANCE, q.distance))
                    .with(int(EC_TAG_KAD_LOOKUP_PEER_VERSION, q.version.into()))
                    .with(int(EC_TAG_KAD_LOOKUP_PEER_REQUESTS, q.requests.into()))
                    .with(int(EC_TAG_KAD_LOOKUP_PEER_REPLIES, q.replies.into()))
                    .with(int(EC_TAG_KAD_LOOKUP_PEER_RTT, q.round_trip))
                    .with(int(
                        EC_TAG_KAD_LOOKUP_PEER_ITEM_REQUESTS,
                        q.item_requests.into(),
                    ))
                    .with(int(
                        EC_TAG_KAD_LOOKUP_PEER_ITEM_REPLIES,
                        q.item_replies.into(),
                    ))
                    .with(int(EC_TAG_KAD_LOOKUP_PEER_RESULTS, q.results.into()))
                    .with(int(EC_TAG_KAD_LOOKUP_PEER_PENDING, q.pending.into())),
            );
        }
        for f in &r.referrals {
            t = t.with(
                Tag::empty(EC_TAG_KAD_LOOKUP_REFERRAL)
                    .with(int(EC_TAG_KAD_LOOKUP_REFERRAL_SOURCE_IP, f.source.0.into()))
                    .with(int(
                        EC_TAG_KAD_LOOKUP_REFERRAL_SOURCE_PORT,
                        f.source.1.into(),
                    ))
                    .with(int(EC_TAG_KAD_LOOKUP_REFERRAL_PEER_IP, f.peer.0.into()))
                    .with(int(EC_TAG_KAD_LOOKUP_REFERRAL_PEER_PORT, f.peer.1.into()))
                    .with(int(EC_TAG_KAD_LOOKUP_REFERRAL_ELAPSED, f.elapsed))
                    .with(id(EC_TAG_KAD_LOOKUP_REFERRAL_DISTANCE, f.distance))
                    .with(int(EC_TAG_KAD_LOOKUP_REFERRAL_CLOSER, f.closer.into())),
            );
        }
        p = p.with(t);
    }
    p
}

/// `Get_EC_Response_ClientHistory`: one tag per peer with credits, its
/// totals, ratio and last-seen date, and what the metadata block remembers
/// of it when it has any.
pub fn client_history_reply(entries: &[remule_core::credits::HistoryEntry]) -> Packet {
    let mut p = Packet::new(EC_OP_CLIENT_HISTORY);
    for (r, meta) in entries {
        let mut t = Tag::hash(EC_TAG_CLIENT, r.key.0)
            .with(Tag::int(EC_TAG_CLIENT_UPLOAD_TOTAL, r.uploaded))
            .with(Tag::int(EC_TAG_CLIENT_DOWNLOAD_TOTAL, r.downloaded))
            .with(Tag::double(
                EC_TAG_CLIENT_SCORE_RATIO,
                r.credit_ratio().into(),
            ))
            .with(Tag::int(EC_TAG_CLIENT_LAST_SEEN, r.last_seen.into()));
        if let Some(m) = meta {
            t = t
                .with(Tag::int(EC_TAG_CLIENT_FIRST_SEEN, m.first_seen.into()))
                .with(Tag::int(EC_TAG_CLIENT_SESSIONS, m.sessions.into()));
            if !m.name.is_empty() {
                t = t.with(Tag::string(EC_TAG_CLIENT_NAME, &m.name));
            }
            t = t
                .with(Tag::int(EC_TAG_CLIENT_USER_IP, m.last_ip.into()))
                .with(Tag::int(EC_TAG_CLIENT_USER_PORT, m.last_port.into()))
                .with(Tag::int(EC_TAG_CLIENT_KAD_PORT, m.kad_port.into()))
                .with(Tag::int(EC_TAG_CLIENT_SOFTWARE, m.client_soft.into()));
            if !m.mod_version.is_empty() {
                t = t.with(Tag::string(EC_TAG_CLIENT_MOD_VERSION, &m.mod_version));
            }
            t = t
                .with(Tag::string(
                    EC_TAG_CLIENT_SOFT_VER_STR,
                    &format_client_version(m.client_soft, m.version),
                ))
                .with(Tag::int(EC_TAG_CLIENT_FROM, m.source_from.into()))
                .with(Tag::int(
                    EC_TAG_CLIENT_OBFUSCATION_STATUS,
                    m.obfuscation.into(),
                ));
        }
        p = p.with(t);
    }
    p
}

/// A category command's answer: a kept folder with its category and
/// path (which clients read as applied), a refusal with its category or
/// the folder refused (reason 3, outside the allowed roots).
fn category_reply(r: crate::prefs::CategoryResult) -> Packet {
    use crate::prefs::CategoryResult;
    match r {
        CategoryResult::Done => Packet::new(EC_OP_NOOP),
        CategoryResult::PathKept { index, path } => Packet::new(EC_OP_FAILED)
            .with(Tag::int(EC_TAG_CATEGORY, index.into()))
            .with(Tag::string(EC_TAG_CATEGORY_PATH, &path)),
        CategoryResult::Refused {
            index,
            folder,
            message,
        } => {
            let mut p = Packet::new(EC_OP_FAILED);
            if let Some(dir) = folder {
                p = p.with(Tag::string(EC_TAG_SHAREDDIR_REJECTED, &dir).with(Tag::int(
                    EC_TAG_SHAREDDIR_ERROR,
                    crate::prefs::SHAREDDIR_ERR_OUTSIDE_ROOTS,
                )));
            }
            if let Some(i) = index {
                p = p.with(Tag::int(EC_TAG_CATEGORY, i.into()));
            }
            p.with(Tag::string(EC_TAG_STRING, message))
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn failed(message: &str) -> Packet {
    Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, message))
}

/// `CEC_PartFile_Tag(file, detail_level)`, and its `CEC_SharedFile_Tag`
/// base. Upload statistics, comments and media data are not kept yet:
/// their zeros and blanks are sent, as for a file nobody asked for.
pub fn partfile_tag(d: &Download, detail: u8) -> Tag {
    let int = |name: u16, v: u64| Tag::int(name, v);
    let base = crate::ec_shared::SharedBase {
        ecid: d.ecid,
        hash: d.hash,
        name: d.name.clone(),
        size: d.size,
        file_name: format!("{:03}.part", d.part_met_id),
        dir: d.dir.clone(),
        up_priority: d.up_priority,
        others: d.comments.clone(),
        kad_comment_searching: d.kad_comment_searching,
        ..Default::default()
    };
    let mut t = crate::ec_shared::shared_tag(EC_TAG_PARTFILE, &base, detail);
    let mut add = |c: Tag| t.children.push(c);
    // CEC_PartFile_Tag.
    add(int(EC_TAG_PARTFILE_STATUS, d.status.into()));
    add(int(EC_TAG_PARTFILE_STOPPED, d.stopped.into()));
    add(int(EC_TAG_PARTFILE_SOURCE_COUNT, d.sources.into()));
    add(int(
        EC_TAG_PARTFILE_SOURCE_COUNT_NOT_CURRENT,
        d.not_current.into(),
    ));
    add(int(
        EC_TAG_PARTFILE_SOURCE_COUNT_XFER,
        d.transferring.into(),
    ));
    add(int(EC_TAG_PARTFILE_SOURCE_COUNT_A4AF, d.a4af.into()));
    if d.transferring > 0 || detail != EC_DETAIL_UPDATE {
        add(int(EC_TAG_PARTFILE_SIZE_XFER, d.transferred));
        add(int(EC_TAG_PARTFILE_SIZE_DONE, d.completed));
        add(int(EC_TAG_PARTFILE_SPEED, d.speed));
        // `GetKBpsDown`, KiB/s: the last second's here.
        add(Tag::double(
            EC_TAG_PARTFILE_SPEED_SMOOTHED,
            d.speed as f64 / 1024.0,
        ));
    }
    add(int(EC_TAG_PARTFILE_PRIO, d.priority.into()));
    add(int(EC_TAG_PARTFILE_CAT, d.category.into()));
    add(int(
        EC_TAG_PARTFILE_LAST_SEEN_COMP,
        d.last_seen_complete.into(),
    ));
    add(int(EC_TAG_PARTFILE_LAST_RECV, d.last_received.into()));
    add(int(
        EC_TAG_PARTFILE_DOWNLOAD_ACTIVE,
        d.dl_active_time.into(),
    ));
    add(int(
        EC_TAG_PARTFILE_AVAILABLE_PARTS,
        d.available_parts.into(),
    ));
    // Hashing is done when a download completes, not shown as it goes.
    add(int(EC_TAG_PARTFILE_HASHED_PART_COUNT, 0));
    add(int(EC_TAG_PARTFILE_LOST_CORRUPTION, d.lost_to_corruption));
    add(int(
        EC_TAG_PARTFILE_GAINED_COMPRESSION,
        d.gained_by_compression,
    ));
    add(int(EC_TAG_PARTFILE_SAVED_ICH, d.saved_by_ich.into()));
    add(int(EC_TAG_PARTFILE_A4AFAUTO, d.a4af_auto.into()));
    if detail != EC_DETAIL_UPDATE {
        add(int(EC_TAG_PARTFILE_PARTMETID, d.part_met_id.into()));
        let mut a4af = Tag::empty(EC_TAG_PARTFILE_A4AF_SOURCES);
        for id in &d.a4af_ids {
            a4af.children.push(int(EC_TAG_ECID, (*id).into()));
        }
        add(a4af);
    }
    t
}

/// `CreateED2kLink(file, false)`: `ed2k://|file|NAME|SIZE|HASH|/`.
pub fn ed2k_link(d: &Download) -> String {
    crate::ec_shared::ed2k_link(&d.name, d.size, &d.hash)
}

/// `Get_EC_Response_GetDownloadQueue`: every download, or those asked for
/// by ECID.
pub fn download_queue_reply(req: &Packet, s: &Status) -> Packet {
    let detail = detail(req);
    let asked: Vec<u64> = req.tags_named(EC_TAG_PARTFILE).map(Tag::as_int).collect();
    let mut p = Packet::new(EC_OP_DLOAD_QUEUE);
    for d in &s.downloads {
        if asked.is_empty() || asked.contains(&u64::from(d.ecid)) {
            p = p.with(partfile_tag(d, detail));
        }
    }
    p
}

/// `EC_OP_ADD_LINK`: each tag a link; one reply for all of them.
async fn add_links(req: &Packet, control: &mpsc::UnboundedSender<Control>) -> Packet {
    let (mut ok, mut failed_count) = (0, 0);
    for t in &req.tags {
        let link = t.as_str();
        let category = t
            .child(EC_TAG_PARTFILE_CAT)
            .map_or(0, |c| c.as_int() as u32);
        info!("ExternalConn: adding link '{link}'.");
        let (reply, rx) = oneshot::channel();
        let taken = control
            .send(Control::AddLink {
                link,
                category,
                reply,
            })
            .is_ok()
            && rx.await.unwrap_or(false);
        if taken {
            ok += 1;
        } else {
            failed_count += 1;
        }
    }
    if failed_count == 0 {
        Packet::new(EC_OP_NOOP)
    } else if ok == 0 {
        failed("Invalid link or already on list.")
    } else {
        failed(&format!(
            "{failed_count} of {} links failed (invalid or already on list).",
            failed_count + ok
        ))
    }
}

/// `Get_EC_Response_PartFile_Cmd`: the command on each download named, in
/// order, stopping at the first that is not one.
/// `EC_OP_CLIENT_SWAP_TO_ANOTHER_FILE`: a peer, by ECID, asked for another
/// download it is a source of; what happened told, as aMule tells it.
async fn swap_client(req: &Packet, s: &Status, control: &mpsc::UnboundedSender<Control>) -> Packet {
    let id = req.tag(EC_TAG_CLIENT).map_or(0, Tag::as_int);
    let Some(c) = s
        .uploads
        .iter()
        .chain(&s.waiting_clients)
        .chain(&s.source_clients)
        .find(|c| u64::from(c.ecid) == id)
    else {
        return failed("Client not found.");
    };
    let Some(file) = req
        .tag(EC_TAG_PARTFILE)
        .and_then(Tag::as_hash)
        .map(Md4Hash)
        .filter(|f| s.downloads.iter().any(|d| d.hash == *f))
    else {
        return failed("File not found.");
    };
    let (reply, rx) = oneshot::channel();
    let op = FileOp::SwapPeer(SocketAddrV4::new(Ipv4Addr::from(c.ip), c.port));
    if control.send(Control::File { file, op, reply }).is_err() {
        return failed("Already shutting down.");
    }
    match rx.await {
        Ok(Ok(())) => Packet::new(EC_OP_NOOP),
        _ => failed("Client could not be swapped to that file."),
    }
}

/// `EC_OP_CLIENT_BAN` / `EC_OP_CLIENT_UNBAN`: a client of the lists, by
/// ECID, banned for uploads or its ban lifted; `NOOP` also when it already
/// was (or was not), `FAILED` for an ECID that names no client.
fn ban_client(req: &Packet, s: &Status, control: &mpsc::UnboundedSender<Control>) -> Packet {
    let id = req.tag(EC_TAG_CLIENT).map_or(0, Tag::as_int);
    let Some(c) = s
        .uploads
        .iter()
        .chain(&s.waiting_clients)
        .chain(&s.source_clients)
        .find(|c| u64::from(c.ecid) == id)
    else {
        return failed("Client not found.");
    };
    let ip = Ipv4Addr::from(c.ip);
    let ban = req.opcode == EC_OP_CLIENT_BAN;
    if control.send(Control::Ban { ip, ban }).is_err() {
        return failed("Already shutting down.");
    }
    Packet::new(EC_OP_NOOP)
}

/// `EC_OP_CLEAR_COMPLETED` (`ClearCompleted`): the completed downloads
/// named by ECID taken off the list, their files kept; one not complete,
/// or not known, left alone. Answered with `NOOP`, as aMule answers it.
async fn clear_completed(
    req: &Packet,
    s: &Status,
    control: &mpsc::UnboundedSender<Control>,
) -> Packet {
    for t in req.tags.iter().filter(|t| t.name == EC_TAG_ECID) {
        let Some(d) = s
            .downloads
            .iter()
            .find(|d| u64::from(d.ecid) == t.as_int() && d.status == ps::COMPLETE)
        else {
            continue;
        };
        let (reply, rx) = oneshot::channel();
        if control
            .send(Control::File {
                file: d.hash,
                op: FileOp::Clear,
                reply,
            })
            .is_err()
        {
            break;
        }
        let _ = rx.await;
    }
    Packet::new(EC_OP_NOOP)
}

async fn partfile_cmd(
    req: &Packet,
    s: &Status,
    categories: u32,
    control: &mpsc::UnboundedSender<Control>,
) -> Packet {
    let mut response: Option<Packet> = None;
    for t in &req.tags {
        // The priority or category is the target's first child.
        let first = || t.children.first().map_or(0, Tag::as_int);
        let op = match req.opcode {
            EC_OP_PARTFILE_PAUSE => FileOp::Pause,
            EC_OP_PARTFILE_RESUME => FileOp::Resume,
            EC_OP_PARTFILE_STOP => FileOp::Stop,
            EC_OP_PARTFILE_PRIO_SET => match first() as u32 {
                // PR_AUTO: automatic, starting high.
                5 => FileOp::Priority {
                    prio: 2,
                    auto: true,
                },
                p => FileOp::Priority {
                    prio: p,
                    auto: false,
                },
            },
            EC_OP_PARTFILE_SET_CAT => FileOp::Category(first() as u32),
            EC_OP_PARTFILE_SWAP_A4AF_THIS => FileOp::SwapA4afHere,
            EC_OP_PARTFILE_SWAP_A4AF_OTHERS => FileOp::SwapA4afOthers,
            // Flipped, as the GUI's menu item flips it.
            EC_OP_PARTFILE_SWAP_A4AF_THIS_AUTO => FileOp::A4afAuto(None),
            // Set (`SetA4AFAuto`), so a repeated request does not undo itself.
            EC_OP_PARTFILE_SET_A4AF_AUTO => FileOp::A4afAuto(Some(first() != 0)),
            _ => FileOp::Delete,
        };
        if t.name != EC_TAG_PARTFILE || t.ty != EC_TAGTYPE_HASH16 {
            return failed("Invalid partfile command target.");
        }
        let Some(hash) = t.as_hash().map(Md4Hash) else {
            return failed("Invalid partfile command target.");
        };
        let Some(d) = s.downloads.iter().find(|d| d.hash == hash) else {
            info!("Remote PartFile command failed: FileHash not found: {hash}");
            return failed(&format!("FileHash not found: {hash}"));
        };
        // An older client addresses files by hash only; a GUI adds the ECID
        // it saw, so a replacement is not acted on.
        if let Some(id) = t.child(EC_TAG_ECID) {
            if !id.is_int() || id.as_int() != u64::from(d.ecid) {
                return failed("The selected download has changed. Refresh and try again.");
            }
        }
        if let FileOp::Category(c) = op {
            if c >= categories {
                response.get_or_insert_with(|| failed(&format!("No such category: {c}")));
                continue;
            }
        }
        if op == FileOp::Delete {
            // Finished (or finishing) downloads are skipped, the rest
            // cancelled.
            if matches!(d.status, ps::COMPLETING | ps::COMPLETE) {
                response.get_or_insert_with(|| {
                    failed(&format!(
                        "Cannot cancel a hashing or finished download: {}",
                        d.name
                    ))
                });
                continue;
            }
            let name_differs = t
                .child(EC_TAG_PARTFILE_NAME)
                .is_some_and(|n| n.ty != EC_TAGTYPE_STRING || n.as_str() != d.name);
            let dir_differs = t
                .child(EC_TAG_KNOWNFILE_PATH)
                .is_some_and(|n| n.ty != EC_TAGTYPE_STRING || n.as_str() != d.dir);
            if name_differs || dir_differs {
                return failed(
                    "The selected download has changed or is completing. Refresh and try again.",
                );
            }
        }
        let (reply, rx) = oneshot::channel();
        if control
            .send(Control::File {
                file: hash,
                op,
                reply,
            })
            .is_err()
        {
            return failed("Already shutting down.");
        }
        if let Ok(Err(e)) = rx.await {
            return failed(&e);
        }
    }
    response.unwrap_or_else(|| Packet::new(EC_OP_NOOP))
}

/// `EC_OP_RENAME_FILE` for a download in progress: aMule looks the hash
/// up in the download queue first (`GetFileByID`), then in the known
/// files, and `CSharedFileList::RenameFile` sets a part file's name and
/// saves its met (`SetFileName`, `SavePartFile`) unless it is completing.
/// `None` when the hash names no such download: a complete one is renamed
/// on disk as a shared file ([`crate::ec_shared`]).
async fn rename_download(
    req: &Packet,
    s: &Status,
    control: &mpsc::UnboundedSender<Control>,
) -> Option<Packet> {
    let hash = req
        .tag(EC_TAG_KNOWNFILE)
        .filter(|t| t.ty == EC_TAGTYPE_HASH16)
        .and_then(Tag::as_hash)
        .map(Md4Hash)?;
    let d = s
        .downloads
        .iter()
        .find(|d| d.hash == hash && d.status != ps::COMPLETE)?;
    let name = req
        .tag(EC_TAG_PARTFILE_NAME)
        .map(Tag::as_str)
        .unwrap_or_default();
    if name.is_empty() {
        return Some(failed("Invalid file name."));
    }
    // A plain file name only (`IsBareFileName`), whatever the file.
    if !remule_core::shared::is_bare_file_name(&name) {
        warn!(
            "Refused to rename '{}' to '{name}': the new name must be a plain file name,              not a path.",
            d.name
        );
        return Some(failed("Unable to rename file."));
    }
    if d.status == ps::COMPLETING {
        return Some(failed("Unable to rename file."));
    }
    let (reply, rx) = oneshot::channel();
    let sent = control.send(Control::File {
        file: hash,
        op: FileOp::Rename(name),
        reply,
    });
    Some(match (sent, rx.await) {
        (Ok(()), Ok(Ok(()))) => Packet::new(EC_OP_NOOP),
        (Ok(()), Ok(Err(e))) => failed(&e),
        _ => failed("Already shutting down."),
    })
}

/// What came of a request: the reply, and whether it shut the daemon down.
pub async fn answer(
    req: &Packet,
    s: &Status,
    shutting_down: bool,
    control: &mpsc::UnboundedSender<Control>,
    conn: &mut ConnView<'_>,
) -> (Packet, bool) {
    // A download is looked for first, then a shared file.
    if req.opcode == EC_OP_RENAME_FILE {
        if let Some(p) = rename_download(req, s, control).await {
            return (p, false);
        }
    }
    match req.opcode {
        // Only incremental: aMule has no other answer for it.
        EC_OP_GET_UPDATE if detail(req) == EC_DETAIL_INC_UPDATE => {
            let (reply, rx) = oneshot::channel();
            let mut data: crate::ec_update::UpdateData = match control.send(Control::Update(reply))
            {
                Ok(()) => rx.await.unwrap_or_default(),
                Err(_) => Default::default(),
            };
            // `TransmitOnlyUploadingClients`: only those we upload to.
            data.clients = if s.only_uploading_clients {
                s.uploads.to_vec()
            } else {
                s.uploads
                    .iter()
                    .chain(&s.waiting_clients)
                    .chain(&s.source_clients)
                    .cloned()
                    .collect()
            };
            crate::friends::link(&mut data.friends, &data.clients);
            (conn.update.reply(&s.downloads, &data, conn.partial), false)
        }
        EC_OP_GET_PREFERENCES => {
            let mut p = lock(conn.prefs);
            p.set_media_available(s.media_available);
            (p.reply(req), false)
        }
        EC_OP_SET_PREFERENCES => {
            let (
                before,
                days_before,
                nick_before,
                incoming_before,
                switches_before,
                tuning_before,
                filter_before,
                proxy_before,
                upnp_before,
                networks_before,
                ports_before,
                mut reply,
                networks,
                auto_serverlist,
                ports,
                rebind,
                proxy,
                upnp,
                filter,
                tuning,
                nick,
                incoming,
                switches,
                up,
                down,
                days,
            ) = {
                let mut prefs = lock(conn.prefs);
                let before = prefs.limits();
                let days_before = prefs.reverify_days();
                let nick_before = prefs.nick();
                let incoming_before = prefs.incoming();
                let switches_before = prefs.switches();
                let tuning_before = prefs.tuning();
                let filter_before = prefs.ip_filter_settings();
                let proxy_before = prefs.proxy();
                let upnp_before = prefs.upnp().0;
                let networks_before = prefs.networks();
                let (ports_before, bind_before) = (prefs.ports(), prefs.bind_to());
                let reply = prefs.apply(req);
                let networks = prefs.networks();
                let auto_serverlist = prefs.auto_serverlist();
                let ports = prefs.ports();
                // Rebound only with the address they bind to unchanged; else
                // at the next start, as aMule.
                let rebind = ports != ports_before && prefs.bind_to() == bind_before;
                if rebind {
                    prefs.set_listening(ports.0, ports.1);
                }
                let proxy = prefs.proxy();
                let upnp = prefs.upnp().0;
                let filter = prefs.ip_filter_settings();
                let tuning = prefs.tuning();
                let nick = prefs.nick();
                let incoming = prefs.incoming();
                let switches = prefs.switches();
                let (up, down) = prefs.limits();
                let days = prefs.reverify_days();
                (
                    before,
                    days_before,
                    nick_before,
                    incoming_before,
                    switches_before,
                    tuning_before,
                    filter_before,
                    proxy_before,
                    upnp_before,
                    networks_before,
                    ports_before,
                    reply,
                    networks,
                    auto_serverlist,
                    ports,
                    rebind,
                    proxy,
                    upnp,
                    filter,
                    tuning,
                    nick,
                    incoming,
                    switches,
                    up,
                    down,
                    days,
                )
            };
            if days != days_before {
                let _ = control.send(Control::ReverifyDays(days));
            }
            if incoming != incoming_before && !incoming.is_empty() {
                let _ = control.send(Control::Incoming(incoming.into()));
            }
            if nick != nick_before {
                let _ = control.send(Control::Nick(nick));
            }
            if switches != switches_before {
                let _ = control.send(Control::Switches(switches));
            }
            if tuning != tuning_before {
                let _ = control.send(Control::Tuning(tuning));
            }
            if filter != filter_before {
                let _ = control.send(Control::IpFilterSettings(filter));
            }
            if proxy != proxy_before {
                let _ = control.send(Control::Proxy(proxy));
            }
            if upnp != upnp_before {
                let _ = control.send(Control::Upnp(upnp));
            }
            if rebind {
                let (tcp, udp) = ports;
                let (tx, rx) = oneshot::channel();
                let failed = match control.send(Control::Ports {
                    tcp,
                    udp,
                    reply: tx,
                }) {
                    Ok(()) => rx.await.ok().and_then(Result::err),
                    Err(_) => None,
                };
                // A failed rebind: the old ports put back and saved, and
                // the client told (the rest of the change stays).
                if let Some(why) = failed {
                    let mut prefs = lock(conn.prefs);
                    prefs.restore_ports(ports_before.0, ports_before.1);
                    let mut message = why;
                    if reply.opcode == EC_OP_FAILED {
                        if let Some(m) = reply.message() {
                            message = format!("{m}\n{message}");
                        }
                    }
                    let mut out = Packet::new(EC_OP_FAILED);
                    for t in reply.tags.iter().filter(|t| t.name != EC_TAG_STRING) {
                        out = out.with(t.clone());
                    }
                    reply = out.with(Tag::string(EC_TAG_STRING, &message));
                }
            }
            if networks != networks_before {
                let (ed2k, kad) = networks;
                let _ = control.send(Control::Networks {
                    ed2k,
                    kad,
                    auto_serverlist,
                });
            }
            if (up, down) != before {
                let _ = control.send(Control::Limits {
                    up_kbps: up.min(u32::MAX.into()) as u32,
                    down_kbps: down.min(u32::MAX.into()) as u32,
                });
            }
            (reply, false)
        }
        EC_OP_GET_STATSTREE => {
            let (reply, rx) = oneshot::channel();
            let data = match control.send(Control::StatsTree(reply)) {
                Ok(()) => rx.await.unwrap_or_default(),
                Err(_) => Default::default(),
            };
            (
                crate::ec_stats::tree_reply(req, &data, conn.version, &lock(conn.prefs).nick()),
                false,
            )
        }
        EC_OP_GET_STATSGRAPHS => {
            let h = conn.history.lock().unwrap_or_else(|e| e.into_inner());
            (crate::graphs::graphs_reply(req, &h), false)
        }
        // amuleapi's `POST /version/check`: started, or throttled.
        EC_OP_VERSION_CHECK => (
            if crate::version_check::global().start() {
                Packet::new(EC_OP_NOOP)
            } else {
                failed("Version check throttled; try again shortly.")
            },
            false,
        ),
        EC_OP_FRIEND => {
            let (reply, rx) = oneshot::channel();
            let p = match control.send(Control::Friend {
                req: req.clone(),
                multi: conn.search.multi,
                reply,
            }) {
                Ok(()) => rx
                    .await
                    .unwrap_or_else(|_| failed("Already shutting down.")),
                Err(_) => failed("Already shutting down."),
            };
            (p, false)
        }
        EC_OP_GET_CHAT_SESSIONS
        | EC_OP_GET_CHAT_MESSAGES
        | EC_OP_CHAT_SEND
        | EC_OP_CHAT_CLOSE_SESSION => {
            let (reply, rx) = oneshot::channel();
            let p = match control.send(Control::Chat {
                req: req.clone(),
                hash_cap: conn.chat_hash,
                reply,
            }) {
                Ok(()) => rx
                    .await
                    .unwrap_or_else(|_| failed("Already shutting down.")),
                Err(_) => failed("Already shutting down."),
            };
            (p, false)
        }
        EC_OP_GET_KAD_LOOKUPS => {
            let (reply, rx) = oneshot::channel();
            let reports = match control.send(Control::KadLookups(reply)) {
                Ok(()) => rx.await.unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            (kad_lookups_reply(&reports), false)
        }
        EC_OP_CLIENT_SWAP_TO_ANOTHER_FILE => (swap_client(req, s, control).await, false),
        EC_OP_CLIENT_BAN | EC_OP_CLIENT_UNBAN => (ban_client(req, s, control), false),
        EC_OP_GET_CLIENT_HISTORY => {
            let (reply, rx) = oneshot::channel();
            let entries = match control.send(Control::ClientHistory(reply)) {
                Ok(()) => rx.await.unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            (client_history_reply(&entries), false)
        }
        EC_OP_IPFILTER_RELOAD => {
            let _ = control.send(Control::IpFilterReload);
            (Packet::new(EC_OP_NOOP), false)
        }
        EC_OP_IPFILTER_UPDATE => {
            // The URL given, remembered; none, the configured one.
            let given = req.tags.first().map(Tag::as_str).unwrap_or_default();
            let url = {
                let mut p = lock(conn.prefs);
                if given.is_empty() {
                    p.ipfilter_url()
                } else {
                    p.set_ipfilter_url(&given);
                    given
                }
            };
            if !url.is_empty() {
                let _ = control.send(Control::IpFilterUpdate(url));
            }
            (Packet::new(EC_OP_NOOP), false)
        }
        EC_OP_KAD_UPDATE_FROM_URL => {
            // The URL is remembered (`SetKadNodesUrl`), then fetched.
            let url = req.tags.first().map(Tag::as_str).unwrap_or_default();
            lock(conn.prefs).set_kad_nodes_url(&url);
            let _ = control.send(Control::NodesUpdate(url));
            (Packet::new(EC_OP_NOOP), false)
        }
        EC_OP_SHUTDOWN if shutting_down => (failed("Already shutting down."), false),
        EC_OP_SHUTDOWN => {
            let _ = control.send(Control::Shutdown);
            (Packet::new(EC_OP_NOOP), true)
        }
        EC_OP_STAT_REQ => {
            let d = detail(req);
            let mut p = stats_reply(s, d);
            // The contacts over the ID space, when asked for: empty while
            // Kad does not run (`GetKadContactDistribution`).
            if d != EC_DETAIL_UPDATE && req.tag(EC_TAG_STATS_KAD_DISTRIBUTION).is_some() {
                let wire = s
                    .kad
                    .as_ref()
                    .and_then(|k| k.distribution.clone())
                    .unwrap_or_else(|| ed2k_kad::distribution::Distribution::default().encode());
                p = p.with(Tag::custom(EC_TAG_STATS_KAD_DISTRIBUTION, wire));
            }
            // `MakeKadBuddyTag`, when asked for.
            if d != EC_DETAIL_UPDATE && req.tag(EC_TAG_KAD_BUDDY).is_some() {
                let at = p.tags.len().saturating_sub(1);
                p.tags.insert(at, kad_buddy_tag(&s.buddy));
            }
            // `AddLoggerTag`: the lines this connection has not seen, after
            // the banned count, at the GUI's levels.
            if d == EC_DETAIL_FULL || d == EC_DETAIL_INC_UPDATE {
                let lines = crate::applog::global().read(&mut conn.log, LOG_LINES_PER_MESSAGE);
                if !lines.is_empty() {
                    let mut t = Tag::empty(EC_TAG_STATS_LOGGER_MESSAGE);
                    t.children = lines
                        .iter()
                        .map(|l| Tag::string(EC_TAG_STRING, l))
                        .collect();
                    p.tags.insert(3.min(p.tags.len()), t);
                }
            }
            (p, false)
        }
        EC_OP_GET_LOG => (
            Packet::new(EC_OP_LOG)
                .with(Tag::string(EC_TAG_STRING, &crate::applog::global().text())),
            false,
        ),
        // `GetDebugLog` is `GetLog`: the debug lines are in the one log.
        EC_OP_GET_DEBUGLOG => (
            Packet::new(EC_OP_DEBUGLOG)
                .with(Tag::string(EC_TAG_STRING, &crate::applog::global().text())),
            false,
        ),
        EC_OP_RESET_LOG | EC_OP_RESET_DEBUGLOG => {
            crate::applog::global().reset();
            (Packet::new(EC_OP_NOOP), false)
        }
        // `AddDebugLogLine(logGeneral, ...)`: kept as aMule keeps a debug
        // line, only when verbose with General on.
        EC_OP_ADDDEBUGLOGLINE => {
            if crate::applog::debug_logged("General") {
                let level = if req.tag(EC_TAG_LOG_TO_STATUS).is_some() {
                    tracing::Level::WARN
                } else {
                    tracing::Level::DEBUG
                };
                let line = req.tag(EC_TAG_STRING).map(Tag::as_str).unwrap_or_default();
                crate::applog::global().push(level, &line);
            }
            (Packet::new(EC_OP_NOOP), false)
        }
        EC_OP_GET_LAST_LOG_ENTRY => {
            let text = crate::applog::global().text();
            let last = text
                .strip_suffix('\n')
                .unwrap_or(&text)
                .rsplit('\n')
                .next()
                .unwrap_or("")
                .to_owned();
            (
                Packet::new(EC_OP_LOG).with(Tag::string(EC_TAG_STRING, &last)),
                false,
            )
        }
        EC_OP_GET_SERVERINFO => (
            Packet::new(EC_OP_SERVERINFO).with(Tag::string(
                EC_TAG_STRING,
                &crate::applog::global().server_text(false),
            )),
            false,
        ),
        EC_OP_CLEAR_SERVERINFO => {
            crate::applog::global().server_text(true);
            (Packet::new(EC_OP_NOOP), false)
        }
        EC_OP_ADDLOGLINE => {
            let level = if req.tag(EC_TAG_LOG_TO_STATUS).is_some() {
                tracing::Level::WARN
            } else {
                tracing::Level::INFO
            };
            let line = req.tag(EC_TAG_STRING).map(Tag::as_str).unwrap_or_default();
            crate::applog::global().push(level, &line);
            (Packet::new(EC_OP_NOOP), false)
        }
        EC_OP_GET_CONNSTATE => (
            Packet::new(EC_OP_MISC_DATA).with(connstate_tag(s, detail(req))),
            false,
        ),
        // amulegui's incremental updates come with the update protocol.
        // Any other detail: refused with aMule's reason (aMule-org #2773).
        EC_OP_GET_UPDATE => (failed("GET_UPDATE requires incremental detail."), false),
        // Refused with aMule's reason (aMule-org #2773).
        EC_OP_GET_DLOAD_QUEUE if detail(req) == EC_DETAIL_INC_UPDATE => {
            (failed("Use GET_UPDATE for incremental detail."), false)
        }
        EC_OP_GET_DLOAD_QUEUE => (download_queue_reply(req, s), false),
        EC_OP_ADD_LINK => (add_links(req, control).await, false),
        op if crate::ec_search::is_search(op) => {
            let (p, started) = crate::ec_search::forward(req, conn.search, control).await;
            // amulegui's union poll: diffed against what this connection
            // was told (`m_obj_tagmap`).
            let p = if req.opcode == EC_OP_SEARCH_RESULTS
                && conn.search.multi
                && detail(req) == EC_DETAIL_INC_UPDATE
                && p.opcode == EC_OP_SEARCH_RESULTS
            {
                conn.update.search_union(p, conn.search.partial)
            } else {
                p
            };
            if let Some(id) = started {
                conn.search.current = id;
            }
            (p, false)
        }
        EC_OP_GET_ULOAD_QUEUE => (upload_queue(req, s), false),
        EC_OP_PARTFILE_PAUSE
        | EC_OP_PARTFILE_RESUME
        | EC_OP_PARTFILE_STOP
        | EC_OP_PARTFILE_DELETE
        | EC_OP_PARTFILE_PRIO_SET
        | EC_OP_PARTFILE_SET_CAT
        | EC_OP_PARTFILE_SWAP_A4AF_THIS
        | EC_OP_PARTFILE_SWAP_A4AF_THIS_AUTO
        | EC_OP_PARTFILE_SET_A4AF_AUTO
        | EC_OP_PARTFILE_SWAP_A4AF_OTHERS => {
            let categories = lock(conn.prefs).category_count();
            (partfile_cmd(req, s, categories, control).await, false)
        }
        EC_OP_CLEAR_COMPLETED => (clear_completed(req, s, control).await, false),
        EC_OP_CREATE_CATEGORY | EC_OP_UPDATE_CATEGORY => {
            // One category, or nothing to do.
            if req.tags.len() != 1 {
                return (Packet::new(EC_OP_NOOP), false);
            }
            let mut p = lock(conn.prefs);
            let before = p.category_dirs();
            let r = if req.opcode == EC_OP_CREATE_CATEGORY {
                p.create_category(&req.tags[0])
            } else {
                p.update_category_from(&req.tags[0])
            };
            let dirs = p.category_dirs();
            drop(p);
            if dirs != before {
                let _ = control.send(Control::CategoryDirs(dirs));
            }
            (category_reply(r), false)
        }
        EC_OP_DELETE_CATEGORY => {
            if req.tags.len() != 1 {
                return (failed("Malformed category request."), false);
            }
            let index = req.tags[0].as_int();
            let r = lock(conn.prefs).delete_category(index);
            if r == crate::prefs::CategoryResult::Done {
                let (done, applied) = oneshot::channel();
                if control
                    .send(Control::CategoryRemoved(index as u32, done))
                    .is_ok()
                {
                    let _ = applied.await;
                }
                let dirs = lock(conn.prefs).category_dirs();
                let _ = control.send(Control::CategoryDirs(dirs));
            }
            (category_reply(r), false)
        }
        op if crate::ec_servers::is_server_request(op) => {
            (crate::ec_servers::ask(req, control).await, false)
        }
        EC_OP_REFRESH_MEDIA_METADATA => {
            let enabled = lock(conn.prefs).media_metadata_enabled();
            if !enabled || !s.media_available {
                return (media_refresh(enabled), false);
            }
            let hashes: Vec<Md4Hash> = req
                .tags
                .iter()
                .filter(|t| t.name == EC_TAG_KNOWNFILE)
                .filter_map(Tag::as_hash)
                .map(Md4Hash)
                .collect();
            let (reply, rx) = oneshot::channel();
            if control
                .send(Control::MediaRefresh {
                    hashes: hashes.clone(),
                    reply,
                })
                .is_err()
            {
                return (failed("Already shutting down."), false);
            }
            let queued = rx.await.unwrap_or(0);
            // One file named and not taken: not an audio or video file,
            // or a download.
            if hashes.len() == 1 && queued == 0 {
                return (
                    failed(
                        "File is not eligible for media metadata extraction (not an \
                         audio/video file, or an incomplete download)",
                    ),
                    false,
                );
            }
            (
                Packet::new(EC_OP_NOOP)
                    .with(Tag::int(EC_TAG_KNOWNFILE_MEDIA_QUEUED, queued.into())),
                false,
            )
        }
        // `CKnownFile::VerifyLocalData` on a file still downloading: not
        // checked, and said so.
        EC_OP_VERIFY_LOCAL_DATA if downloading_named(req, s).is_some() => {
            let name = downloading_named(req, s).unwrap_or_default();
            info!("Verify Local Data: {name} is still downloading, so it was not checked.");
            (Packet::new(EC_OP_NOOP), false)
        }
        EC_OP_GET_SHARED_FILES
        | EC_OP_SHAREDFILES_RELOAD
        | EC_OP_SHARED_SET_PRIO
        | EC_OP_GET_SHARED_DIRS
        | EC_OP_SET_SHARED_DIRS
        | EC_OP_KNOWNFILE_DELETE
        | EC_OP_VERIFY_LOCAL_DATA
        | EC_OP_SHARED_FILE_SET_COMMENT
        | EC_OP_SHARED_FILE_SEARCH_KAD_NOTES
        | EC_OP_RENAME_FILE => match crate::ec_shared::answer(req, control).await {
            Some(p) => (p, false),
            None => (failed("Invalid opcode (wrong protocol version?)"), false),
        },
        op => {
            info!("External Connection: invalid opcode received: {op:#x}");
            (failed("Invalid opcode (wrong protocol version?)"), false)
        }
    }
}

/// `EC_OP_REFRESH_MEDIA_METADATA`, answered as aMule answers it before
/// looking at the files: off in the preferences, or unavailable (no
/// helper, or its restrictions failed); each a failure naming the reason.
pub fn media_refresh(enabled: bool) -> Packet {
    if enabled {
        failed(
            "Media metadata extraction is unavailable: the helper is missing or its OS \
             restrictions failed. See the core log for details.",
        )
    } else {
        failed("Media metadata extraction is disabled in preferences")
    }
}

/// `ExternalConn`: bind `ECAddress:ECPort`, on `ECNetworkInterface` when
/// one is set, logging as aMule does.
pub async fn listen(settings: &EcSettings) -> Option<TcpListener> {
    let a = settings.addr;
    let egress = remule_net::Egress {
        address: (!a.ip().is_unspecified()).then_some(*a.ip()),
        interface: settings.interface.clone(),
        ..Default::default()
    };
    if let Some(name) = &egress.interface {
        if let Err(e) = egress.check_interface() {
            warn!(
                "WARNING: could not bind external connections to network interface \
                 '{name}' ({e})."
            );
        }
    }
    match egress.listen(a.port()).await {
        Ok(l) => {
            info!(
                "*** TCP socket (ECServer) listening on {}:{}",
                a.ip(),
                a.port()
            );
            Some(l)
        }
        Err(e) => {
            warn!(
                "Could not listen for external connections at {}:{}! ({e})",
                a.ip(),
                a.port()
            );
            None
        }
    }
}

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What the EC server shares with the rest of the daemon.
pub struct EcShared {
    pub history: Arc<Mutex<crate::graphs::History>>,
    pub applied: Arc<DownloadChanges>,
    /// The logins accepted, which the helpers' tokens are added to.
    pub creds: Arc<std::sync::RwLock<remule_ec::server::Credentials>>,
}

/// Accept connections until the listener fails; each runs on its own.
pub async fn serve(
    listener: TcpListener,
    settings: EcSettings,
    identity: Identity,
    status: watch::Receiver<Status>,
    control: mpsc::UnboundedSender<Control>,
    shared: EcShared,
) {
    let EcShared {
        history,
        applied,
        creds,
    } = shared;
    let limiter = Arc::new(Mutex::new(AuthLimiter::new(settings.limits)));
    let prefs = Arc::new(Mutex::new(settings.prefs));
    // The daily version check, on while the preference is.
    {
        let prefs = prefs.clone();
        tokio::spawn(crate::version_check::run_daily(
            crate::version_check::global(),
            move || lock(&prefs).check_new_version(),
        ));
    }
    let identity = Arc::new(identity);
    // `IsOnShutDown`: one shutdown, whichever connection asks.
    let shutting_down = Arc::new(AtomicBool::new(false));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                warn!("ERROR: couldn't accept a new external connection ({e})");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        info!("New external connection accepted");
        let prefs = prefs.clone();
        let history = history.clone();
        let applied = applied.clone();
        let (limiter, creds, identity, status, control, down) = (
            limiter.clone(),
            creds.clone(),
            identity.clone(),
            status.clone(),
            control.clone(),
            shutting_down.clone(),
        );
        tokio::spawn(async move {
            let shared = Shared {
                creds: &creds,
                identity: &identity,
                limiter: &limiter,
                shutting_down: &down,
                prefs: &prefs,
                history: &history,
                applied: &applied,
            };
            let why = connection(stream, peer.ip(), shared, status, control).await;
            debug!("EC {peer}: {why}");
            info!("External connection closed.");
        });
    }
}

/// Requests that change the download queue; the client refreshes its view
/// at once after each.
fn changes_downloads(opcode: u8) -> bool {
    matches!(
        opcode,
        EC_OP_ADD_LINK
            | EC_OP_CLEAR_COMPLETED
            | EC_OP_PARTFILE_PAUSE
            | EC_OP_PARTFILE_RESUME
            | EC_OP_PARTFILE_STOP
            | EC_OP_PARTFILE_DELETE
            | EC_OP_PARTFILE_PRIO_SET
            | EC_OP_PARTFILE_SET_CAT
            | EC_OP_PARTFILE_SWAP_A4AF_THIS
            | EC_OP_PARTFILE_SWAP_A4AF_THIS_AUTO
            | EC_OP_PARTFILE_SET_A4AF_AUTO
            | EC_OP_PARTFILE_SWAP_A4AF_OTHERS
            | EC_OP_DELETE_CATEGORY
            | EC_OP_DOWNLOAD_SEARCH_RESULT
            | EC_OP_RENAME_FILE
            | EC_OP_CLIENT_SWAP_TO_ANOTHER_FILE
    )
}

/// What every connection shares.
struct Shared<'a> {
    /// Changed when a client sets a new EC password.
    creds: &'a std::sync::RwLock<Credentials>,
    identity: &'a Identity,
    limiter: &'a Mutex<AuthLimiter>,
    shutting_down: &'a AtomicBool,
    prefs: &'a Mutex<crate::prefs::PrefStore>,
    history: &'a Mutex<crate::graphs::History>,
    applied: &'a DownloadChanges,
}

/// The name of the download, not yet complete, that `req`'s
/// `EC_TAG_KNOWNFILE` names by hash.
fn downloading_named(req: &Packet, s: &Status) -> Option<String> {
    let hash = req.tag(EC_TAG_KNOWNFILE)?.as_hash()?;
    s.downloads
        .iter()
        .find(|d| d.hash.0 == hash && d.status != ps::COMPLETE)
        .map(|d| d.name.clone())
}

/// `EC_LOG_LINES_PER_MESSAGE`: a big backlog goes over a few polls.
pub const LOG_LINES_PER_MESSAGE: usize = 5000;

/// What one connection keeps between its requests.
pub struct ConnView<'a> {
    /// What it has read of the log.
    pub log: crate::applog::Cursor,
    /// It speaks the partial-update protocol.
    pub partial: bool,
    /// It is told chat peers' hashes (`EC_TAG_CAN_CHAT_PEER_HASH`).
    pub chat_hash: bool,
    /// How it searches, and the last search it started.
    pub search: crate::ec_search::Ctx,
    /// What it was sent of each object, for incremental updates.
    pub update: crate::ec_update::UpdateState,
    pub prefs: &'a Mutex<crate::prefs::PrefStore>,
    /// The statistics graphs' history.
    pub history: &'a Mutex<crate::graphs::History>,
    /// The daemon's version, as `EC_OP_AUTH_OK` gives it.
    pub version: &'a str,
}

/// One connection, until it closes; returns why.
async fn connection(
    mut s: TcpStream,
    peer: std::net::IpAddr,
    sh: Shared<'_>,
    mut status: watch::Receiver<Status>,
    control: mpsc::UnboundedSender<Control>,
) -> String {
    let mut conn = ServerConn::new(peer);
    let mut cv = ConnView {
        log: crate::applog::global().cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: sh.prefs,
        history: sh.history,
        version: &sh.identity.version,
    };
    // A failed send: the commands the client sent before are still read
    // and done, and nothing more is sent (aMule-org #3018).
    let mut send_failed: Option<String> = None;
    loop {
        let mut header = [0u8; 8];
        if let Err(e) = s.read_exact(&mut header).await {
            return send_failed.unwrap_or_else(|| e.to_string());
        }
        let (flags, len) = match conn.check_header(header) {
            Ok(x) => x,
            Err(e) => return e,
        };
        let mut body = vec![0u8; len];
        if let Err(e) = s.read_exact(&mut body).await {
            return send_failed.unwrap_or_else(|| e.to_string());
        }
        let received = {
            let mut l = sh.limiter.lock().unwrap_or_else(|e| e.into_inner());
            let creds = sh.creds.read().unwrap_or_else(|e| e.into_inner());
            conn.receive(flags, body, &creds, sh.identity, &mut l, unix_now())
        };
        for line in conn.take_log() {
            info!("{line}");
        }
        let frame = match received {
            Received::Reply(f) => f,
            Received::Close(why) => return why,
            Received::Request(req) => {
                let down = sh.shutting_down.load(Ordering::SeqCst);
                let view = status.borrow_and_update().clone();
                cv.partial = conn.partial_update();
                if conn.take_paged_update() {
                    cv.update.start_paging();
                }
                cv.chat_hash = conn.chat_peer_hash();
                cv.search.multi = conn.multi_search();
                cv.search.union = conn.progress_union();
                cv.search.partial = conn.partial_search();
                let password = crate::ec_password::check(&req, conn.password_login());
                let (reply, stops, verifier) = match password {
                    crate::ec_password::Check::Refuse(r) => (r, false, None),
                    crate::ec_password::Check::Change(v) => {
                        let (r, s) = answer(&req, &view, down, &control, &mut cv).await;
                        (r, s, Some(v))
                    }
                    crate::ec_password::Check::Keep => {
                        let (r, s) = answer(&req, &view, down, &control, &mut cv).await;
                        (r, s, None)
                    }
                };
                // The new password takes over once the rest applied, kept in
                // `amule.conf` as its verifier.
                if let Some(v) = verifier {
                    if reply.opcode != EC_OP_FAILED {
                        if let Err(e) = lock(sh.prefs).save_ec_verifier(&v.encode()) {
                            warn!("Could not save the new EC password: {e}");
                        }
                        sh.creds.write().unwrap_or_else(|e| e.into_inner()).password = Some(v);
                        info!("The EC password was changed.");
                    }
                }
                // A change to the downloads is answered once the view shows
                // it, as aMule's are: what the client asks next sees it.
                if changes_downloads(req.opcode) && reply.opcode != EC_OP_FAILED {
                    let target = sh.applied.load(Ordering::SeqCst);
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                        while status.borrow_and_update().applied < target {
                            if status.changed().await.is_err() {
                                break;
                            }
                        }
                    })
                    .await;
                }
                if stops {
                    info!("External Connection: shutdown requested");
                    sh.shutting_down.store(true, Ordering::SeqCst);
                }
                match conn.frame(&reply) {
                    Ok(f) => f,
                    Err(e) => return e,
                }
            }
        };
        if send_failed.is_none() {
            if let Err(e) = s.write_all(&frame).await {
                send_failed = Some(e.to_string());
            }
        }
    }
}
