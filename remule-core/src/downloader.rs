// SPDX-License-Identifier: GPL-2.0-or-later
//! The download queue on tokio: one task per peer connection on
//! [`remule_net`], and a loop that hands the queue what the network does
//! and the network what the queue wants.
//!
//! The queue, and so every part file, lives in the loop's task: sessions
//! only ever touch a file from there, and connection tasks only move
//! packets. File writes and hash checks run in that task too (a later step
//! can move them to blocking threads).
//!
//! ```text
//!  commands ──▶ ┌───────────┐ ──▶ reports
//!  listener ──▶ │ run loop  │
//!   ticks   ──▶ │  (queue)  │ ──▶ Connect / Send / Close
//!  net events ▶ └───────────┘         │
//!        ▲                            ▼
//!        └──── connection tasks (establish, read, write)
//! ```

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed2k_codec::Packet;
use ed2k_types::ed2k::client_tcp::Extended;
use ed2k_types::ed2k::CONNECTION_TIMEOUT;
use ed2k_types::{Md4Hash, Protocol};
use remule_net::utp::UtpCarrier;
use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::buddy::{Buddies, ForUploader};
use crate::download_queue::{
    Action, ConnId, DownloadQueue, Endpoint, FileProgress, Origin, QueueStats, Report, UdpOut,
};
use crate::part_file::PartFile;
use crate::udp_check::{CheckRequest, UdpChecks};
use crate::uploader::Uploader;
use ed2k_peer::packets::parse_fw_check_udp_req;
use ed2k_peer::PeerPacket;
use ed2k_types::ed2k::client_udp::Opcode as UdpOpcode;

/// What the application can tell a running downloader.
#[derive(Debug)]
pub enum Command {
    /// `CDownloadQueue::CheckDiskspace`: `free` bytes free in the temp
    /// folder, `min_free` to be kept (`CheckDiskspace`, `MinFreeDiskSpace`).
    CheckDiskSpace {
        free: u64,
        min_free: u64,
    },
    /// `CClientList::FilterQueues`: every peer the IP filter now blocks is
    /// hung up on and forgotten, sources and the upload queue's alike.
    FilterClients,
    AddFile(Box<PartFile>),
    /// A download was published as a Kad source: not again before `next`
    /// (kept in its met).
    KadSourcePublished {
        file: Md4Hash,
        next: u32,
    },
    AddSources {
        file: Md4Hash,
        sources: Vec<Endpoint>,
        origin: Origin,
    },
    /// `RequestSharedFileList`: browse the peer at `addr` (its user hash,
    /// when known, to obfuscate for); the answer comes as a
    /// [`crate::download_queue::Report::Browsed`] or `BrowseFailed` under
    /// `id`.
    Browse {
        id: u32,
        addr: std::net::SocketAddrV4,
        user: Option<Md4Hash>,
        obfuscate: bool,
    },
    /// `EC_OP_CLIENT_BAN` / `EC_OP_CLIENT_UNBAN`: the peer at `ip` banned
    /// for uploads ([`Uploader::ban`]), or its ban lifted
    /// ([`Uploader::unban`]).
    Ban {
        ip: std::net::Ipv4Addr,
        ban: bool,
    },
    /// `SendChatMessage`: a chat message to the peer with this user hash,
    /// on a connection we have with it or one opened to `addr`; whether it
    /// went (or waits for the peer's hello).
    Chat {
        user: Md4Hash,
        addr: Option<std::net::SocketAddrV4>,
        obfuscate: bool,
        text: String,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// A record the buddy pointer lookup of `user` returned (aMule-org
    /// #2568, [`crate::download_queue::Report::FindKadPointer`]).
    KadPointerRecord {
        user: Md4Hash,
        record: ed2k_kad::search::SourceResult,
    },
    /// That lookup ended.
    KadPointerDone {
        user: Md4Hash,
    },
    /// `AddNote`: a Kad note of a download.
    KadNote {
        file: Md4Hash,
        note: ed2k_kad::search::NoteResult,
    },
    /// `SetKadCommentSearchRunning`
    KadNotesSearching {
        file: Md4Hash,
        on: bool,
    },
    /// Where each file stands, and the bytes received so far.
    Progress(tokio::sync::oneshot::Sender<(Vec<FileProgress>, QueueStats)>),
    /// The buddies' counters and state.
    Buddies(tokio::sync::oneshot::Sender<crate::buddy::BuddyView>),
    /// The upload slots and their peers, then the peers waiting in the
    /// upload queue (`on_queue`).
    Uploads(tokio::sync::oneshot::Sender<Vec<crate::uploader::UploadView>>),
    /// The download sources' peers (the client list's download side).
    Sources(tokio::sync::oneshot::Sender<Vec<crate::download_queue::SourcePeer>>),
    /// The upload slots held now, and how those that ended went (for the
    /// statistics tree); none without an uploader.
    UploadSessions(tokio::sync::oneshot::Sender<(usize, crate::upload_queue::SessionStats)>),
    /// The file data received and sent so far: the session's counts for
    /// the statistics.
    Traffic(tokio::sync::oneshot::Sender<crate::statistics::Totals>),
    /// A server login gave us this ID (0 when logged out) and public
    /// address: the hellos of connections from now on carry them.
    SetOurId {
        id: u32,
        public_ip: Option<std::net::Ipv4Addr>,
    },
    /// Our Kad UDP port, while Kad is connected, else 0 (`CT_EMULE_UDPPORTS`'
    /// upper half): the hellos from now on carry it.
    SetKadPort(u16),
    /// `RebindP2PSockets`: our TCP port moved. Connections are taken on the
    /// new listener (none: not listening), those already up stay, and the
    /// hellos from now on carry the port.
    SetListener {
        listener: Option<TcpListener>,
        port: u16,
    },
    /// Our client UDP port moved (0: none): the hellos from now on carry it.
    SetUdpPort(u16),
    /// The IPv6 our hellos carry from now on (`CT_MOD_IP_V6`), none to
    /// withdraw it (aMule-org `AdvertisedIPv6ForPeers`).
    SetOurIpv6(Option<std::net::Ipv6Addr>),
    /// Whether IPv6 sources are taken: the listener takes IPv6 and no
    /// proxy is set.
    SetIpv6Sources(bool),
    /// Whether our server's IPv6 callback is ours to ask
    /// ([`crate::download_queue::QueueConfig::ipv6_callback`]).
    SetIpv6Callback(bool),
    /// The dial-back of the hole punch's target: a peer that punched us
    /// and has not connected is dialled over uTP at `udp`, as a callback
    /// answered (the uploader serves it).
    HolePunchDialBack {
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: u8,
    },
    /// The hole punch's source `low_id` punched from `udp`, another port
    /// than the server named: dialled there too.
    HolePunchRedial {
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
    },
    /// The cross-server request for `server`'s `low_id` did not leave.
    CrossServerHeld {
        server: SocketAddr,
        low_id: u32,
    },
    /// A cross-server callback's answer: dial `server`'s LowID source
    /// `low_id` over uTP at `udp`.
    CrossServerDial {
        server: SocketAddr,
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
    },
    /// A rendezvous with the peer at `peer` runs (`route`, a
    /// [`crate::download_queue::connection_route`]): a uTP or QUIC stream
    /// it opens to us within [`NATT_ROUTE_FOR`] is named by it, not as
    /// incoming (aMule-org #2975).
    NattRoute {
        peer: IpAddr,
        route: u8,
    },
    /// A Kad source's rendezvous: it punched from `udp`, or did not in
    /// time; dial it there over uTP.
    DialKadSource {
        user_hash: Md4Hash,
        udp: SocketAddr,
        crypt: u8,
    },
    /// The listed servers that take the cross-server callback with their
    /// key for our IP, and those whose key we lack.
    SetForeignServers {
        usable: std::collections::HashSet<SocketAddr>,
        keyless: std::collections::HashSet<SocketAddr>,
    },
    /// The server we are on and whether it runs the hole punch (none: on
    /// none).
    SetServer(Option<(SocketAddr, bool)>),
    /// The hole punch request for `low_id` did not leave: its round does
    /// not count.
    HolePunchHeld(u32),
    /// `OP_LOWID_HOLEPUNCH_INFO` for one of our requests: the LowID source
    /// `low_id` is to be dialled over uTP at `udp`.
    HolePunchInfo {
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
    },
    /// `UseSecIdent` switched: secure identification offered and done
    /// with this key from now on, or not at all (`CryptoAvailable`).
    SetIdentity(Option<Arc<ed2k_peer::secident::Identity>>),
    /// Our nick changed (`/eMule/Nick`): the hellos from now on carry it
    /// (`CT_NAME`, `GetUserNick` read for each hello).
    SetNick(String),
    /// The obfuscation preferences changed: the hellos and connections
    /// from now on follow them.
    SetObfuscation(crate::obfuscation::Obfuscation),
    /// `KadProtocol10` changed: the Kad version our hellos give.
    SetKadVersion(u8),
    /// New speed limits, KiB/s, 0 for none: the bandwidth buckets and the
    /// upload slots follow them.
    SetLimits {
        up_kbps: u32,
        down_kbps: u32,
    },
    /// `SharedFileReverifyDays` changed (0: off).
    SetReverifyDays(u32),
    /// Settings changed while running ([`Tuning`]): they apply now.
    SetTuning(Tuning),
    /// `/eMule/IncomingDir` changed: the downloads completed from now on
    /// go there.
    SetIncoming(std::path::PathBuf),
    /// Each download category's folder, by index (empty: the incoming
    /// folder): a download completed from now on goes to its category's.
    SetCategoryDirs(Vec<std::path::PathBuf>),
    /// Pause, stop, resume or cancel a download; the reply is false when
    /// it is not in the queue (or could not be deleted).
    File {
        file: Md4Hash,
        op: FileOp,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// The credit history ([`crate::credits::Credits::history`]); empty
    /// without an uploader.
    CreditHistory(tokio::sync::oneshot::Sender<Vec<crate::credits::HistoryEntry>>),
    /// A category was deleted: the downloads in it, or after it, moved
    /// ([`DownloadQueue::remove_category`]).
    RemoveCategory(u32),
    /// A client UDP datagram (eMule protocol, decrypted) came to our UDP
    /// port: a reask for the uploader, or an answer to one of ours.
    Udp {
        from: SocketAddrV4,
        datagram: Vec<u8>,
    },
    /// The same from a global IPv6 peer (aMule-org #2804): a reask for the
    /// uploader, or an answer to one of ours; nothing else is taken over
    /// IPv6.
    Udp6 {
        from: std::net::SocketAddrV6,
        datagram: Vec<u8>,
    },
    /// Whether we can send ed2k client UDP over IPv6
    /// ([`crate::download_queue::QueueConfig::udp6`]).
    SetUdp6(bool),
    /// Kad runs with this ID (buddy callbacks are checked against it).
    SetKadId(Option<ed2k_types::UInt128>),
    /// Kad found a node offering to be our buddy
    /// (`ed2k_kad::Event::BuddyOffer`).
    BuddyOffer {
        tcp: SocketAddrV4,
        kad_port: u16,
        user_hash: Md4Hash,
        connect_options: u8,
    },
    /// Whether others can connect to us now (a HighID, Kad's firewall
    /// check, or told so).
    SetReachable(bool),
    /// See [`crate::download_queue::QueueConfig::kad_udp_open`].
    SetKadUdpOpen(bool),
    /// Kad's UDP firewall test wants the node at `tcp` asked
    /// ([`crate::udp_check`]).
    UdpFirewallCheck {
        tcp: SocketAddrV4,
        request: CheckRequest,
    },
    /// Kad offered to serve a firewalled node (`ed2k_kad::Event::BuddyRequest`).
    BuddyRequest {
        buddy_id: ed2k_types::UInt128,
        user_hash: Md4Hash,
        tcp: SocketAddrV4,
        /// The NAT-T transports its `0x51` declared.
        transports: u8,
        /// The UDP port its `0x51` came from.
        udp_port: u16,
    },
    /// A node we serve refreshed its request (`ed2k_kad::Event::BuddyRefresh`).
    BuddyRefresh {
        user_hash: Md4Hash,
        kad: SocketAddrV4,
        transports: u8,
        /// Its block after the 35 bytes (aMule-org #2989).
        block: Vec<u8>,
    },
    /// A callback request for a buddy came over Kad
    /// (`ed2k_kad::Event::CallbackRequest`).
    BuddyCallback {
        buddy_id: ed2k_types::UInt128,
        file: Md4Hash,
        from: SocketAddrV4,
        /// The requester's connect options and user hash, if it sent them
        /// (aMule-org #2952).
        requester: Option<ed2k_types::kad::CallbackRequester>,
    },
    /// `OP_CALLBACKREQUESTED` or `OP_IPV6_CALLBACKREQUESTED`: a requester
    /// of our server waits at `addr` for us to dial it
    /// (`ProcessCallbackRequested`, IPv6_Server_Sources.md). An IPv4 one
    /// is dialled past the IP filter and bans, an IPv6 one past the checks
    /// on an IPv6 source too (global, not ours, IPv6 sources taken). With
    /// no user hash the dial is plain, so none is made while obfuscation is
    /// required.
    ServerCallback {
        addr: SocketAddr,
        user_hash: Option<Md4Hash>,
        crypt_options: u8,
    },
    /// `OP_CALLBACK_FAIL`: see [`DownloadQueue::server_callback_failed`].
    ServerCallbackFailed,
    /// `OP_CALLBACK_FAIL` naming the LowID refused and why.
    ServerCallbackRefused {
        low_id: u32,
        reason: u8,
    },
    /// Hang up, save the files, and return the queue.
    Shutdown,
}

/// A CAPS to send: the endpoint, the peer's hash, and where to say whether
/// it could go (none under "require obfuscation" without a key toward the
/// peer; aMule-org #2943).
pub type CapsOut = (
    SocketAddr,
    Md4Hash,
    Option<tokio::sync::oneshot::Sender<bool>>,
);

/// The transport choice's shared state: the EAQC capability cache, and
/// where to ask for a CAPS to be sent (to an endpoint, the peer of a hash).
#[derive(Debug, Clone)]
pub struct NattDial {
    pub caps: Arc<std::sync::Mutex<crate::quic_caps::QuicCaps>>,
    /// A CAPS to send to the endpoint for the peer, and where to say
    /// whether it went out ([`CapsOut`]).
    pub caps_out: mpsc::UnboundedSender<CapsOut>,
    /// `NatTPreferredTransport` 1: uTP first (read at each dial).
    pub utp_first: Arc<std::sync::atomic::AtomicBool>,
}

/// What [`Command::File`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOp {
    /// `PauseFile`.
    Pause,
    /// `StopFile`.
    Stop,
    /// `ResumeFile`.
    Resume,
    /// `Delete`: out of the queue, the `.part` and its met removed.
    Delete,
    /// `ClearCompleted`: a completed download off the list, its file kept
    /// where it was moved. Refused for one not complete.
    Clear,
    /// `SetDownPriority` (`PR_*`), or automatic.
    Priority { prio: u32, auto: bool },
    /// `SetCategory`.
    Category(u32),
    /// `PartFile_Swap_A4AF`: its A4AF sources swapped to it.
    SwapA4afHere,
    /// `PartFile_Swap_A4AF_Others`: its sources swapped to other files.
    SwapA4afOthers,
    /// `SetA4AFAuto`, or flipped (`PartFile_Swap_A4AF_Auto`) with `None`.
    A4afAuto(Option<bool>),
    /// `RenameFile`: the download's name, saved in its met. Refused while
    /// it completes.
    Rename(String),
    /// `SwapToAnotherFile`: the peer at this address asked for the file
    /// from now on, if it has it and is not sending us data.
    SwapPeer(std::net::SocketAddrV4),
}

/// The queues' settings a client can change while they run, as aMule
/// reads each from its preferences when it needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tuning {
    /// `SlotAllocation`: KiB/s each upload slot should get (at least 1).
    pub slot_allocation_kbps: u32,
    /// `ExtraUploadSlots`: more upload slots while the upload is below
    /// the limit.
    pub extra_upload_slots: bool,
    /// `QueueSizePref` × 100: peers kept waiting for an upload slot.
    pub queue_size: usize,
    /// `MaxSourcesPerFile`: sources kept per download.
    pub max_sources_per_file: usize,
    /// `MaxConnections`: connections at once.
    pub max_connections: usize,
    /// `KadMaxServedBuddies`: firewalled nodes served as their Kad buddy.
    pub max_served_buddies: usize,
    /// `MaxConnectionsPerFiveSeconds`: connections opened in five seconds.
    pub max_conn_per_five: usize,
    /// `StartNextFile`: a completed or cancelled download resumes a paused
    /// one.
    pub start_next_file: bool,
    /// `StartNextFileSameCat`: one in the same category first.
    pub start_next_same_cat: bool,
    /// `StartNextFileAlpha`: the first by name rather than by priority.
    pub start_next_alpha: bool,
    /// `ParanoidFiltering`: hellos claiming another HighID are refused.
    pub paranoid: bool,
    /// `PreviewPrio`: archives' and videos' first and last parts first.
    pub preview_prio: bool,
    /// `FileBufferSizePref` in bytes: buffered before a download writes.
    pub file_buffer: u64,
    /// `WriteBufferLimitMiB` in bytes: the downloads' shared write budget.
    pub write_buffer_limit: u64,
    /// `ICH`
    pub ich: bool,
    /// `FilterComments` with `CommentFilter`.
    pub comment_filter: Option<String>,
    /// `AICHTrust`: the AICH root reported most is trusted.
    pub aich_trust_every_hash: bool,
    /// `UseSrcSeeds`: rare downloads' sources saved at shutdown.
    pub src_seeds: bool,
    /// `Endgame`: near the end, blocks taken from a slower source.
    pub endgame: bool,
    /// `SeeShare`: who may see our shared files (0 everybody, 1 friends,
    /// 2 nobody).
    pub see_shares: u8,
    /// `SourceReaskMinutes`: before asking a source again.
    pub reask: Duration,
    /// `FilterLanIPs`: LAN and loopback addresses are not taken as sources.
    pub filter_lan: bool,
    /// The message filter.
    pub chat: crate::chat::ChatPrefs,
}

impl Default for Tuning {
    fn default() -> Self {
        Tuning {
            slot_allocation_kbps: 10,
            extra_upload_slots: false,
            queue_size: 5000,
            max_sources_per_file: 300,
            max_connections: 500,
            max_served_buddies: crate::buddy::DEFAULT_MAX_SERVED,
            max_conn_per_five: 50,
            start_next_file: false,
            start_next_same_cat: false,
            start_next_alpha: false,
            paranoid: true,
            preview_prio: false,
            // aMule's default, 16 steps of 15000 bytes.
            file_buffer: 16 * 15000,
            write_buffer_limit: crate::download_queue::DEFAULT_WRITE_BUFFER_LIMIT,
            ich: true,
            comment_filter: None,
            aich_trust_every_hash: false,
            src_seeds: false,
            endgame: true,
            see_shares: crate::uploader::SEE_SHARES_NOBODY,
            reask: Duration::from_secs(15 * 60),
            filter_lan: true,
            chat: Default::default(),
        }
    }
}

/// Settings for [`run`].
#[derive(Debug, Clone)]
pub struct DownloaderConfig {
    pub bandwidth: Arc<Bandwidth>,
    /// How often the queue ticks.
    pub tick: Duration,
    /// Stop by itself once every file is complete.
    pub stop_when_done: bool,
    /// Accept obfuscated callbacks, padded up to this much.
    pub max_padding: u8,
    /// Where client UDP datagrams go out ([`Action::SendUdp`]): the
    /// application owns the UDP port (shared with Kad, as in aMule).
    /// Without it, nothing is sent over UDP.
    pub udp: Option<mpsc::UnboundedSender<UdpOut>>,
    /// Where client UDP datagrams for IPv6 peers go out
    /// ([`Action::SendUdp6`]); without it none is sent.
    pub udp6: Option<mpsc::UnboundedSender<crate::download_queue::UdpOut6>>,
    /// Where the peer packets each way are counted.
    pub overhead: Option<Arc<remule_net::Overhead>>,
    /// Who may connect plain while obfuscation is required.
    pub test_ips: crate::obfuscation::TestIps,
    /// Where our connections leave from (`/eMule/Address`).
    pub egress: remule_net::Egress,
    /// uTP over the client UDP socket's NAT-T frames: dials to sources
    /// reached by NAT traversal ([`Action::ConnectUtp`]), and streams
    /// expected peers open (none: no uTP).
    pub utp: Option<Arc<UtpCarrier>>,
    /// The QUIC carrier (NAT-T dials over QUIC, and streams taken).
    pub quic: Option<Arc<remule_net::quic::QuicCarrier>>,
    /// What the transport choice of a NAT-T dial consults
    /// ([`Action::ConnectUtp`]): without it, uTP only.
    pub natt_dial: Option<NattDial>,
    /// The message filter, at start.
    pub chat: crate::chat::ChatPrefs,
    /// Our friends (the application keeps the list up to date).
    pub friends: crate::friends::Friends,
}

impl DownloaderConfig {
    pub fn new(bandwidth: Arc<Bandwidth>) -> Self {
        DownloaderConfig {
            bandwidth,
            tick: Duration::from_secs(1),
            stop_when_done: false,
            max_padding: remule_net::conn::DEFAULT_MAX_PADDING,
            udp: None,
            udp6: None,
            overhead: None,
            test_ips: Default::default(),
            egress: Default::default(),
            utp: None,
            quic: None,
            natt_dial: None,
            chat: Default::default(),
            friends: Default::default(),
        }
    }
}

/// What a connection task reports.
#[derive(Debug)]
enum NetEvent {
    Connected(ConnId),
    /// A NAT-T dial came up over QUIC, ahead of its `Connected`.
    OverQuic(ConnId),
    Packet(ConnId, Packet),
    Closed(ConnId),
}

struct ConnHandle {
    tx: mpsc::UnboundedSender<Packet>,
    task: JoinHandle<()>,
    /// File data written to the peer so far (`GetSessionUp`, counted as it
    /// leaves, not as it is queued).
    sent: Arc<std::sync::atomic::AtomicU64>,
    /// The connection came up obfuscated.
    obfuscated: Arc<std::sync::atomic::AtomicBool>,
    /// A TCP connection the peer opened to us.
    incoming_tcp: bool,
}

/// The file data a part packet carries: its payload less the hash and the
/// offsets (`OP_SENDINGPART`, `_I64`) or the offset and packed size
/// (`OP_COMPRESSEDPART`, `_I64`). 0 for any other packet.
fn part_data_len(p: &Packet) -> u64 {
    use ed2k_types::ed2k::client_tcp::{Extended as X, Standard as S};
    use ed2k_types::Protocol;
    let header = if p.protocol == Protocol::Edonkey as u8 && p.opcode == u8::from(S::SendingPart) {
        24
    } else if p.protocol == Protocol::Emule as u8 {
        match X::try_from(p.opcode) {
            Ok(X::SendingPartI64) => 32,
            Ok(X::CompressedPart) => 24,
            Ok(X::CompressedPartI64) => 28,
            _ => return 0,
        }
    } else {
        return 0;
    };
    (p.payload.len() as u64).saturating_sub(header)
}

/// Which upload queue a packet goes in (`UploadBandwidthThrottler`): file
/// data waits behind control packets (`QueueForSendingControlPacket`), so a
/// handshake or an answer is never starved by the blocks other slots send.
fn send_priority(p: &Packet) -> Priority {
    if part_data_len(p) > 0 {
        Priority::Standard
    } else {
        Priority::Control
    }
}

enum How {
    /// To this address, leaving as the egress says.
    Outgoing(SocketAddr, Handshake, remule_net::Egress),
    /// A NAT-T dial to this UDP endpoint: QUIC or uTP, as chosen.
    OutgoingNatt(NattTarget),
    Incoming(Incoming, Handshake),
}

/// How long a rendezvous names the streams its peer opens to us
/// (`RendezvousOutcomes` keeps a record 60 s).
pub const NATT_ROUTE_FOR: Duration = Duration::from_secs(60);

/// A NAT-T dial's target and what it may use.
struct NattTarget {
    addr: SocketAddr,
    peer: Option<Md4Hash>,
    utp: Option<Arc<UtpCarrier>>,
    quic: Option<Arc<remule_net::quic::QuicCarrier>>,
    dial: Option<NattDial>,
}

/// `TryNatTDial`: the transports in the order the choice gives, each at
/// most once; an unknown peer is asked with CAPS (three times, 500 ms
/// apart) and waited for 1.5 s first; a failed QUIC dial cools the peer
/// down for 30 s and goes on with the next.
async fn natt_dial(t: NattTarget) -> Option<(Box<dyn PeerIo>, &'static str)> {
    use crate::quic_caps::{order, Quic, CAPS_EVERY, CAPS_SENDS, CAPS_WAIT};
    let state = |d: &Option<NattDial>| match (d, t.peer) {
        (Some(d), Some(p)) => d
            .caps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .quic(&p, Instant::now()),
        _ => Quic::Unknown,
    };
    // An IPv6 dial follows an IPv4 one's order, uTP included (aMule-org
    // #2963).
    let (quic_ok, utp_ok) = (t.quic.is_some() && t.dial.is_some(), t.utp.is_some());
    let peer_known = t.peer.is_some();
    let utp_first = t
        .dial
        .as_ref()
        .is_some_and(|d| d.utp_first.load(std::sync::atomic::Ordering::Relaxed));
    if utp_first && utp_ok {
        return natt_dial_utp_first(&t, quic_ok, peer_known).await;
    }
    let plan = match order(state(&t.dial), peer_known, quic_ok, utp_ok, false) {
        Some(p) => p,
        None => {
            let (d, peer) = (t.dial.as_ref().unwrap(), t.peer.unwrap());
            let started = Instant::now();
            // `HoldsDialForCapsAnswer` (aMule-org #2943): held only when
            // the CAPS went out; otherwise on to the next transport at
            // once, as QUIC's datagrams could not leave either.
            let (tx, rx) = tokio::sync::oneshot::channel();
            let _ = d.caps_out.send((t.addr, peer, Some(tx)));
            if !rx.await.unwrap_or(false) {
                let plan =
                    order(state(&t.dial), peer_known, false, utp_ok, true).unwrap_or_default();
                return natt_dial_in_order(&t, plan).await;
            }
            for i in 0..CAPS_SENDS {
                if i > 0 {
                    let _ = d.caps_out.send((t.addr, peer, None));
                }
                tokio::time::sleep(CAPS_EVERY).await;
                if state(&t.dial) != Quic::Unknown || i + 1 == CAPS_SENDS {
                    break;
                }
            }
            while state(&t.dial) == Quic::Unknown && started.elapsed() < CAPS_WAIT {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            order(state(&t.dial), peer_known, quic_ok, utp_ok, true).unwrap_or_default()
        }
    };
    natt_dial_in_order(&t, plan).await
}

/// The transports of `plan`, each once, as [`natt_dial`] dials them.
async fn natt_dial_in_order(
    t: &NattTarget,
    plan: Vec<crate::quic_caps::Transport>,
) -> Option<(Box<dyn PeerIo>, &'static str)> {
    use crate::quic_caps::{Quic, Transport};
    let state = |d: &Option<NattDial>| match (d, t.peer) {
        (Some(d), Some(p)) => d
            .caps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .quic(&p, Instant::now()),
        _ => Quic::Unknown,
    };
    for tr in plan {
        match tr {
            Transport::Quic => {
                let (q, peer) = (t.quic.as_ref()?, t.peer?);
                // An answer that came meanwhile may say it serves none.
                if matches!(state(&t.dial), Quic::Incompatible | Quic::CoolingDown) {
                    continue;
                }
                match q.dial(t.addr, peer).await {
                    Ok(s) => return Some((Box::new(s), "QUIC")),
                    Err(_) => {
                        if let Some(d) = &t.dial {
                            d.caps
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .cool(peer, Instant::now());
                        }
                    }
                }
            }
            Transport::Utp => {
                if let Ok(s) = t.utp.as_ref()?.dial(t.addr).await {
                    return Some((Box::new(s), "uTP"));
                }
            }
        }
    }
    None
}

/// `TryNatTDial` with uTP first: the SYN goes out while CAPS asks (three
/// times, 500 ms apart, when the peer's QUIC is unknown); an answer that
/// names QUIC but not uTP drops the SYN for QUIC, one dial at a time. A
/// uTP stream that connects keeps the dial; one that fails goes on over
/// QUIC, unless the peer said it serves none or is cooling down. A peer
/// already known to lack uTP but serve QUIC is dialled QUIC first.
async fn natt_dial_utp_first(
    t: &NattTarget,
    quic_ok: bool,
    peer_known: bool,
) -> Option<(Box<dyn PeerIo>, &'static str)> {
    use crate::quic_caps::{abandon_utp, order_utp_first, Quic, Transport, CAPS_EVERY, CAPS_SENDS};
    let known = || match (&t.dial, t.peer) {
        (Some(d), Some(p)) => {
            let c = d.caps.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            (c.quic(&p, now), c.utp(&p, now))
        }
        _ => (Quic::Unknown, None),
    };
    let (state, utp) = known();
    let plan = order_utp_first(state, utp == Some(false), peer_known, quic_ok, true);
    if plan.first() != Some(&Transport::Utp) {
        return natt_dial_in_order(t, plan).await;
    }
    let utp_carrier = t.utp.as_ref()?;
    // CAPS while the SYN is out, and the answer watched.
    let watch = async {
        let (Some(d), Some(peer), true) = (&t.dial, t.peer, quic_ok && state == Quic::Unknown)
        else {
            return std::future::pending::<()>().await;
        };
        let mut sent = 0;
        loop {
            if sent < CAPS_SENDS {
                let _ = d.caps_out.send((t.addr, peer, None));
                sent += 1;
            }
            tokio::time::sleep(if sent < CAPS_SENDS {
                CAPS_EVERY
            } else {
                Duration::from_millis(50)
            })
            .await;
            let (q, u) = known();
            if abandon_utp(q, u) {
                return;
            }
        }
    };
    // The SYN's dial lives in this block alone: dropped (and with it its
    // resends) before any QUIC dial, so one dial at a time is in flight.
    let won = {
        let dial = utp_carrier.dial(t.addr);
        tokio::select! {
            r = dial => r.ok(),
            _ = watch => None,
        }
    };
    if let Some(s) = won {
        return Some((Box::new(s), "uTP"));
    }
    let (state, _) = known();
    let rest = order_utp_first(state, false, peer_known, quic_ok, false);
    natt_dial_in_order(t, rest).await
}

/// A connection taken: over TCP, or a uTP stream from an expected peer.
enum Incoming {
    Tcp(TcpStream),
    /// A uTP stream, and whether its SYN came obfuscated.
    Utp(remule_net::utp::UtpStream, bool),
    /// A QUIC stream (TLS protects it: it counts as obfuscated).
    Quic(remule_net::quic::QuicStream),
}

impl Incoming {
    fn peer(&self) -> Option<SocketAddr> {
        match self {
            Incoming::Tcp(s) => remule_net::peer_of(s),
            Incoming::Utp(s, _) => Some(s.remote_addr()),
            Incoming::Quic(s) => Some(s.remote_addr()),
        }
    }
}

/// A peer connection's stream, whichever transport carries it.
trait PeerIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> PeerIo for T {}

async fn conn_task(
    conn: ConnId,
    how: How,
    mut rx: mpsc::UnboundedReceiver<Packet>,
    events: mpsc::UnboundedSender<NetEvent>,
    cfg: ConnConfig,
    sent: Arc<std::sync::atomic::AtomicU64>,
    obfuscated: Arc<std::sync::atomic::AtomicBool>,
) {
    let how_addr = match &how {
        How::Outgoing(a, ..) => Some(*a),
        How::OutgoingNatt(t) => Some(t.addr),
        How::Incoming(s, _) => s.peer(),
    };
    let tcp = |s: TcpStream| -> Box<dyn PeerIo> {
        let _ = s.set_nodelay(true);
        Box::new(s)
    };
    let (stream, handshake, outgoing, carrier): (Box<dyn PeerIo>, _, _, &str) = match how {
        How::Outgoing(addr, hs, egress) => {
            match tokio::time::timeout(CONNECTION_TIMEOUT, egress.connect(addr)).await {
                Ok(Ok(s)) => (tcp(s), hs, true, "TCP"),
                _ => {
                    let _ = events.send(NetEvent::Closed(conn));
                    return;
                }
            }
        }
        // Neither transport runs the obfuscation handshake.
        How::OutgoingNatt(t) => match natt_dial(t).await {
            Some((s, carrier)) => (s, Handshake::Plain, true, carrier),
            None => {
                let _ = events.send(NetEvent::Closed(conn));
                return;
            }
        },
        How::Incoming(Incoming::Tcp(s), hs) => (tcp(s), hs, false, "TCP"),
        How::Incoming(Incoming::Utp(s, _), hs) => (Box::new(s), hs, false, "uTP"),
        How::Incoming(Incoming::Quic(s), hs) => (Box::new(s), hs, false, "QUIC"),
    };
    let established =
        tokio::time::timeout(CONNECTION_TIMEOUT, establish(stream, handshake, cfg)).await;
    // REMULE_TRACE: each connection made or accepted and whether it is
    // obfuscated, and each packet's protocol, opcode and size; =2 also the
    // payload of packets up to 64 bytes, in hex.
    let trace_level = std::env::var("REMULE_TRACE").map_or(0, |v| if v == "2" { 2 } else { 1 });
    let trace = trace_level > 0;
    let way = if outgoing { "connected" } else { "accepted" };
    let Ok(Ok((mut reader, mut writer))) = established else {
        if let (true, Some(a)) = (trace, &how_addr) {
            eprintln!("{a} handshake failed ({way})");
        }
        let _ = events.send(NetEvent::Closed(conn));
        return;
    };
    obfuscated.store(writer.is_obfuscated(), std::sync::atomic::Ordering::Relaxed);
    if let (true, Some(a)) = (trace, &how_addr) {
        let kind = if writer.is_obfuscated() {
            "obfuscated"
        } else {
            "plain"
        };
        // The carrier after the kind, so "connected, plain" still matches.
        eprintln!("{a} {way}, {kind}, {carrier}");
    }
    if outgoing {
        if carrier == "QUIC" {
            let _ = events.send(NetEvent::OverQuic(conn));
        }
        let _ = events.send(NetEvent::Connected(conn));
    }
    let hex = |p: &Packet| -> String {
        if trace_level < 2 || p.payload.len() > 64 {
            return String::new();
        }
        let h: String = p.payload.iter().map(|b| format!("{b:02x}")).collect();
        format!(" {h}")
    };
    // A NAT-T stream's lines name their carrier and connection
    // ("1.2.3.4:4672/uTP#7"): a callback can leave two streams to one
    // endpoint.
    let peer = match (&how_addr, carrier) {
        (Some(a), "TCP") => a.to_string(),
        (Some(a), c) => format!("{a}/{c}#{conn}"),
        (None, _) => format!("conn {conn}"),
    };
    let write = async {
        while let Some(p) = rx.recv().await {
            if trace {
                eprintln!(
                    "{peer} <- {:#04x}/{:#04x} {} bytes{}",
                    p.protocol,
                    p.opcode,
                    p.payload.len(),
                    hex(&p)
                );
            }
            if writer.send(&p, send_priority(&p)).await.is_err() {
                return true;
            }
            let data = part_data_len(&p);
            if data > 0 {
                sent.fetch_add(data, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let _ = writer.shutdown().await;
        false
    };
    let read = async {
        loop {
            let p = match reader.recv().await {
                Ok(Some(p)) => p,
                Ok(None) => {
                    if trace {
                        eprintln!("{peer} closed");
                    }
                    break;
                }
                Err(e) => {
                    if trace {
                        eprintln!("{peer} error: {e}");
                    }
                    break;
                }
            };
            if trace {
                eprintln!(
                    "{peer} -> {:#04x}/{:#04x} {} bytes{}",
                    p.protocol,
                    p.opcode,
                    p.payload.len(),
                    hex(&p)
                );
            }
            if events.send(NetEvent::Packet(conn, p)).is_err() {
                break;
            }
        }
    };
    read_to_the_end(write, read, CONNECTION_TIMEOUT).await;
    let _ = events.send(NetEvent::Closed(conn));
}

/// A connection's writing and reading, until either ends. A failed send
/// (`write` gives `true`: the peer closed it, say) leaves what the peer
/// sent before to be read, for up to `grace`, nothing more being sent
/// (aMule-org #3018); a close of ours (`false`) ends it there.
pub(crate) async fn read_to_the_end(
    write: impl std::future::Future<Output = bool>,
    read: impl std::future::Future<Output = ()>,
    grace: Duration,
) {
    tokio::pin!(read);
    let failed = tokio::select! {
        f = write => f,
        _ = &mut read => return,
    };
    if failed {
        let _ = tokio::time::timeout(grace, read).await;
    }
}

/// Run `queue` until [`Command::Shutdown`], the command channel closing,
/// or (with `stop_when_done`) every file completing. Reports go to
/// `reports` as they happen. Returns the queue, files saved.
pub async fn run(
    queue: DownloadQueue,
    config: DownloaderConfig,
    listener: Option<TcpListener>,
    commands: mpsc::UnboundedReceiver<Command>,
    reports: mpsc::UnboundedSender<Report>,
) -> DownloadQueue {
    run_with(queue, None, config, listener, commands, reports)
        .await
        .0
}

/// [`run`], uploading too: peers that connect to us and are not sources of
/// ours calling back are served by `uploader`, and finished downloads are
/// shared. With an uploader, `stop_when_done` is ignored: sharing goes on.
pub async fn run_with(
    mut queue: DownloadQueue,
    mut uploader: Option<Uploader>,
    config: DownloaderConfig,
    mut listener: Option<TcpListener>,
    mut commands: mpsc::UnboundedReceiver<Command>,
    reports: mpsc::UnboundedSender<Report>,
) -> (DownloadQueue, Option<Uploader>) {
    // Where each connection goes (or came from).
    let mut peer_addrs: HashMap<ConnId, SocketAddr> = HashMap::new();
    // The latest rendezvous with each peer ([`Command::NattRoute`]).
    let mut natt_routes: HashMap<IpAddr, (u8, Instant)> = HashMap::new();
    // Our uTP dials not yet up, to report when they are.
    let mut utp_conns: std::collections::HashSet<ConnId> = Default::default();
    // Our TCP dials to an IPv6 address whose hellos are not done yet.
    let mut v6_dialing: std::collections::HashSet<ConnId> = Default::default();
    let (net_tx, mut net_rx) = mpsc::unbounded_channel();
    let mut conns: HashMap<ConnId, ConnHandle> = HashMap::new();
    let mut conn_cfg = ConnConfig::new(config.bandwidth.clone());
    if let Some(o) = &config.overhead {
        conn_cfg = conn_cfg.counted(o.clone(), remule_net::overhead::Link::Peer);
    }
    let own_hash = queue.config().ours.user_hash;
    // What NAT-T we serve: uTP while its carrier runs.
    queue.set_natt_transports(
        (if config.utp.is_some() {
            ed2k_peer::natt::transport::UTP
        } else {
            0
        }) | (if config.quic.is_some() {
            ed2k_peer::natt::transport::QUIC
        } else {
            0
        }),
    );
    {
        let c = queue.config();
        let misc = hello_mod_misc_options(c.ours.id, c.reachable, c.natt_transports);
        queue.set_mod_misc_options(misc);
        if let Some(up) = uploader.as_mut() {
            up.set_mod_misc_options(misc);
        }
    }
    let mut buddies = Buddies::new(queue.config().ours.clone());
    let _ = buddies.set_max_served(crate::buddy::effective_served_limit(
        queue.config().max_served_buddies,
        queue.config().max_connections,
    ));
    let mut udp_checks = UdpChecks::new(queue.config().ours.clone());
    let mut chat = crate::chat::Chat::new(config.chat.clone());
    if let Some(up) = uploader.as_mut() {
        up.set_friends(config.friends.clone());
    }
    // `AddTrackCallbackRequests`: direct callback requests by IP.
    let mut direct_callbacks: HashMap<Ipv4Addr, Instant> = HashMap::new();
    let mut ticker = tokio::time::interval(config.tick);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // `LoadSourceSeeds` at start: what the last shutdown saved.
    if queue.config().src_seeds {
        for a in queue.load_seeds(Instant::now()) {
            if let Action::Report(r) = a {
                let _ = reports.send(r);
            }
        }
    }

    let spawn = |conn: ConnId, how: How, conns: &mut HashMap<ConnId, ConnHandle>| {
        let (tx, rx) = mpsc::unbounded_channel();
        let sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let obfuscated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let incoming_tcp = matches!(how, How::Incoming(Incoming::Tcp(_), _));
        let task = tokio::spawn(conn_task(
            conn,
            how,
            rx,
            net_tx.clone(),
            conn_cfg.clone(),
            sent.clone(),
            obfuscated.clone(),
        ));
        conns.insert(
            conn,
            ConnHandle {
                tx,
                task,
                sent,
                obfuscated,
                incoming_tcp,
            },
        );
    };

    // The uploads' reads, done on the pool (aMule-org #2067).
    let mut block_reads = uploader.as_mut().map(Uploader::start_read_pool);

    loop {
        let actions = tokio::select! {
            Some(done) = async {
                match block_reads.as_mut() {
                    Some(r) => r.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let now = Instant::now();
                let mut a = Vec::new();
                if let Some(up) = uploader.as_mut() {
                    a.extend(up.block_read(done, now));
                    // Each read sent as soon as it is drained.
                    while let Some(d) = block_reads.as_mut().and_then(|r| r.try_recv().ok()) {
                        a.extend(up.block_read(d, now));
                    }
                }
                a
            }
            _ = ticker.tick() => {
                let now = Instant::now();
                // `SendHelloTypePacket`: our buddy in our hellos while we
                // are firewalled and have one.
                let buddy = buddies.own_buddy_udp().filter(|_| !queue.config().reachable);
                if queue.set_hello_buddy(buddy) {
                    if let Some(up) = uploader.as_mut() {
                        up.set_hello_buddy(queue.config().ours.buddy);
                    }
                    buddies.set_ours(queue.config().ours.clone());
                    udp_checks.set_ours(queue.config().ours.clone());
                }
                let mut a = queue.tick(now);
                if let Some(up) = uploader.as_mut() {
                    up.set_downloading(queue.downloading_from());
                    up.set_buddy_routes(queue.buddy_routes());
                    // The downloads' checked parts, given as aMule gives
                    // its part files.
                    let partial = queue.partial_shares();
                    let completing = queue.completing();
                    {
                        let mut s = up.shares().lock().unwrap_or_else(|e| e.into_inner());
                        s.set_partial(partial);
                        s.set_completing(completing);
                    }
                    a.extend(up.tick(now, &mut || queue.new_conn_id()));
                }
                a.extend(buddies.tick(now));
                a.extend(udp_checks.tick(now));
                a
            }
            Some(ev) = net_rx.recv() => {
                let now = Instant::now();
                match &ev {
                    NetEvent::Connected(c) if utp_conns.remove(c) => {
                        if let Some(&peer) = peer_addrs.get(c) {
                            let _ = reports.send(Report::UtpConnected { peer });
                        }
                    }
                    NetEvent::Closed(c) => {
                        utp_conns.remove(c);
                        if v6_dialing.remove(c) {
                            queue.ipv6_stats.dials_unanswered += 1;
                        }
                    }
                    _ => {}
                }
                if let NetEvent::Packet(c, p) = &ev {
                    let peer = peer_addrs.get(c).copied().or_else(|| queue.conn_peer(*c));
                    let our = queue.config().ours.ipv6;
                    count_ipv6_hello(&mut queue.ipv6_stats, p, peer, our, v6_dialing.remove(c));
                    if let Some(r) = ipv6_hello(p, peer) {
                        let _ = reports.send(r);
                    }
                }
                match ev {
                    // Its route names the transport that carried it.
                    NetEvent::OverQuic(c) => {
                        queue.over_quic(c);
                        if let Some(up) = uploader.as_mut() {
                            up.over_quic(c);
                        }
                        Vec::new()
                    }
                    NetEvent::Connected(c) if buddies.owns(c) => buddies.connected(c, now),
                    NetEvent::Connected(c) if udp_checks.owns(c) => udp_checks.connected(c, now),
                    NetEvent::Connected(c) => match uploader.as_mut() {
                        // A waiting peer we call back.
                        Some(up) if up.owns(c) => up.connected(c, now),
                        _ => queue.connected(c, now),
                    },
                    // `OP_KAD_FWTCPCHECK_ACK`: a Kad node we asked to check our
                    // firewall got through. Kad's business, counted only over a
                    // plain TCP connection the checker opened to us (aMule-org
                    // #2634): eMule sends it over one we opened too, which
                    // proves nothing of our port.
                    NetEvent::Packet(c, p) if is_kad_firewall_ack(&p) => {
                        // Plain TCP: not a uTP or QUIC stream; obfuscated
                        // or not.
                        let theirs = conns.get(&c).is_some_and(|h| h.incoming_tcp);
                        match peer_addrs.get(&c) {
                            Some(SocketAddr::V4(a)) if theirs => {
                                let _ = reports.send(Report::KadFirewallAck { ip: *a.ip() });
                            }
                            Some(a) => {
                                let _ = reports.send(Report::Log(format!(
                                    "Kad: firewall check ack from {a} ignored: not over a connection it opened"
                                )));
                            }
                            None => {}
                        }
                        Vec::new()
                    }
                    // `OP_FWCHECKUDPREQ`: a node wants its UDP ports tested;
                    // Kad answers (`ProcessFirewallCheckUDPRequest`).
                    NetEvent::Packet(c, p) if parse_fw_check_udp_req(&p).is_some() => {
                        if let (Some((internal, external, key)), Some(SocketAddr::V4(a))) =
                            (parse_fw_check_udp_req(&p), peer_addrs.get(&c))
                        {
                            let _ = reports.send(Report::UdpCheckRequested {
                                ip: *a.ip(),
                                internal,
                                external,
                                key,
                                known: queue.is_source_conn(c),
                            });
                        }
                        Vec::new()
                    }
                    NetEvent::Packet(c, p) if udp_checks.owns(c) => udp_checks.packet(c, p, now),
                    // A peer we wrote to: its captcha, or how our answer went.
                    NetEvent::Packet(c, p) if crate::chat::is_captcha(&p) => {
                        let user = uploader
                            .as_ref()
                            .and_then(|u| u.peer_hello(c))
                            .or_else(|| queue.peer_hello(c))
                            .map(|h| h.user_hash);
                        match user.and_then(|u| Some((u, chat.captcha(u, &p)?))) {
                            Some((user, crate::chat::CaptchaIn::Challenge(image))) => {
                                let _ = reports.send(Report::ChatCaptcha { user, image });
                            }
                            Some((user, crate::chat::CaptchaIn::Result(status))) => {
                                let _ = reports.send(Report::ChatCaptchaResult { user, status });
                            }
                            // Unexpected (aMule logs and drops it).
                            None => {}
                        }
                        Vec::new()
                    }
                    // `OP_MESSAGE`: chat, on any connection with a peer.
                    NetEvent::Packet(c, p) if crate::chat::is_message(&p) => {
                        let hello = uploader
                            .as_ref()
                            .and_then(|u| u.peer_hello(c))
                            .or_else(|| queue.peer_hello(c));
                        let ip = match peer_addrs.get(&c) {
                            Some(SocketAddr::V4(a)) => *a.ip(),
                            _ => Ipv4Addr::UNSPECIFIED,
                        };
                        let unicode = hello.and_then(|h| h.misc1).is_some_and(|m| m.unicode);
                        match (crate::chat::read_message(&p, unicode), hello) {
                            (Some(text), Some(h)) => {
                                let from = crate::chat::ChatPeer {
                                    user_hash: h.user_hash,
                                    name: h.name.as_deref(),
                                    ip,
                                    captcha: h.misc2.is_some_and(|m| m.captcha),
                                    unicode,
                                    friend: config.friends.is_friend(h.user_hash, ip, h.port),
                                };
                                let o = chat.message(from, text);
                                for line in o.log {
                                    let _ = reports.send(Report::Chat(line));
                                }
                                if let Some(text) = o.delivered {
                                    let _ = reports.send(Report::ChatMessage {
                                        user: h.user_hash,
                                        name: h.name.clone().unwrap_or_default(),
                                        addr: SocketAddrV4::new(ip, h.port).into(),
                                        text,
                                    });
                                }
                                if o.ban {
                                    queue.config().bans.ban(ip, now);
                                }
                                if o.send.is_empty() {
                                    Vec::new()
                                } else {
                                    vec![Action::Send { conn: c, packets: o.send }]
                                }
                            }
                            // Malformed: aMule drops the connection.
                            (None, _) => vec![Action::Close { conn: c }],
                            // No hello yet: no valid hash to chat with.
                            (Some(_), None) => Vec::new(),
                        }
                    }
                    // `ParanoidFiltering`: a peer connecting to us whose
                    // hello claims a HighID other than its address.
                    NetEvent::Packet(c, p)
                        if queue.config().paranoid
                            && queue.is_unmatched_incoming(c)
                            && paranoid_mismatch(&p, peer_addrs.get(&c)) =>
                    {
                        queue.forget(c);
                        vec![Action::Close { conn: c }]
                    }
                    // `AttachToAlreadyKnown`: a peer connecting under the
                    // user hash of a client connected already, from
                    // elsewhere, is refused; banned when that client proved
                    // the hash its own.
                    NetEvent::Packet(c, p)
                        if queue.is_unmatched_incoming(c)
                            && incoming_hash_in_use(&p, c, &peer_addrs, &queue, uploader.as_ref()).is_some() =>
                    {
                        let (ip, v) = incoming_hash_in_use(&p, c, &peer_addrs, &queue, uploader.as_ref()).unwrap();
                        let mut out = Vec::new();
                        if v == HashInUse::Ban {
                            if let IpAddr::V4(v4) = ip {
                                queue.config().bans.ban(v4, now);
                            }
                            out.push(Action::Report(Report::Log(format!(
                                "Client ({ip}), Banreason: Userhash invalid"
                            ))));
                        }
                        queue.forget(c);
                        out.push(Action::Close { conn: c });
                        out
                    }
                    // A Kad buddy link; callbacks through it are answered by
                    // the upload side.
                    NetEvent::Packet(c, p) if buddies.owns(c) => {
                        let (mut a, work) = buddies.packet(c, p, now);
                        for w in work {
                            match (w, uploader.as_mut()) {
                                (ForUploader::Rendezvous { from, request }, _) => {
                                    a.push(Action::Report(Report::Rendezvous { from, request }));
                                }
                                (ForUploader::CallBack { addr, file, requester }, Some(up)) => {
                                    a.extend(up.answer_callback(addr, file, requester, now, &mut || queue.new_conn_id()));
                                }
                                (ForUploader::CallBackAgain { addr, file, requester }, Some(up)) => {
                                    a.extend(up.answer_callback_again(addr, file, requester, now, &mut || queue.new_conn_id()));
                                }
                                (ForUploader::Reask { from, datagram }, Some(up)) => {
                                    a.extend(up.udp_reask(from, &datagram, now));
                                }
                                _ => {}
                            }
                        }
                        a
                    }
                    // The firewalled node we offered to serve, connecting.
                    NetEvent::Packet(c, p) if queue.is_unmatched_incoming(c) && is_expected_buddy(&buddies, &p, peer_addrs.get(&c), now) => {
                        let Ok(PeerPacket::Hello(h)) = PeerPacket::parse(p, Default::default()) else {
                            unreachable!()
                        };
                        let Some(SocketAddr::V4(a)) = peer_addrs.get(&c) else {
                            unreachable!()
                        };
                        queue.forget(c);
                        buddies.accept(c, &h, *a.ip(), now)
                    }
                    NetEvent::Packet(c, p) => match uploader.as_mut() {
                        Some(up) if up.owns(c) => up.packet(c, p, now),
                        Some(up) if queue.is_unmatched_incoming(c) => {
                            // The first packet of a peer that connected to us: a
                            // source of ours calling back, or someone to serve.
                            match PeerPacket::parse(p.clone(), Default::default()) {
                                Ok(PeerPacket::Hello(h)) if !queue.wants_incoming(&h) => {
                                    let route = queue.take_incoming_route(c);
                                    queue.forget(c);
                                    let ip = peer_addrs
                                        .get(&c)
                                        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip());
                                    let a = up.accept(c, h, ip, now);
                                    if let Some(route) = route {
                                        up.set_connection(c, route);
                                    }
                                    a
                                }
                                _ => queue.packet(c, p, now),
                            }
                        }
                        _ => queue.packet(c, p, now),
                    },
                    NetEvent::Closed(c) => {
                        conns.remove(&c);
                        peer_addrs.remove(&c);
                        if buddies.owns(c) {
                            buddies.closed(c, now)
                        } else if udp_checks.owns(c) {
                            udp_checks.closed(c)
                        } else { match uploader.as_mut() {
                            Some(up) if up.owns(c) => up.closed(c),
                            _ => queue.closed(c, now),
                        } }
                    }
                }
            }
            accepted = accept(listener.as_ref(), config.utp.as_deref(), config.quic.as_deref()) => match accepted {
                // `CListenSocket::OnAccept`: a peer the IP filter blocks, or
                // a banned one, is hung up on before anything is read.
                Some(stream) if stream.peer().is_some_and(|a| queue.refuses(a.ip(), Instant::now())) => {
                    drop(stream);
                    Vec::new()
                }
                Some(stream) => {
                    let conn = queue.incoming();
                    if let Some(a) = stream.peer() {
                        peer_addrs.insert(conn, a);
                    }
                    let test = match stream.peer() {
                        Some(std::net::SocketAddr::V4(a)) => crate::obfuscation::is_test_ip(
                            &config.test_ips,
                            *a.ip(),
                            crate::download_queue::unix_secs().into(),
                        ),
                        _ => false,
                    };
                    if let (Incoming::Utp(..) | Incoming::Quic(..), Some(peer)) = (&stream, stream.peer()) {
                        let _ = reports.send(Report::UtpConnected { peer });
                        use crate::download_queue::connection_route as r;
                        let now = Instant::now();
                        natt_routes.retain(|_, (_, at)| now.saturating_duration_since(*at) < NATT_ROUTE_FOR);
                        let peer = remule_net::unmap(peer);
                        if let Some(&(route, _)) = natt_routes.get(&peer.ip()) {
                            let transport = if matches!(stream, Incoming::Quic(..)) { r::QUIC } else { r::UTP };
                            let family = if peer.is_ipv6() { r::IPV6 } else { 0 };
                            queue.set_incoming_route(conn, route | transport | family);
                        }
                    }
                    let hs = match &stream {
                        // A uTP stream runs no obfuscation handshake: its
                        // datagrams carry it. Under "require obfuscation"
                        // one whose SYN came plain is refused, as a plain
                        // TCP connection is.
                        Incoming::Utp(_, syn_obfuscated) => {
                            if queue.config().obfuscation.required() && !syn_obfuscated {
                                queue.forget(conn);
                                peer_addrs.remove(&conn);
                                continue;
                            }
                            Handshake::Plain
                        }
                        Incoming::Quic(_) => Handshake::Plain,
                        Incoming::Tcp(_) => queue
                            .config()
                            .obfuscation
                            .incoming(own_hash, config.max_padding, test),
                    };
                    spawn(conn, How::Incoming(stream, hs), &mut conns);
                    Vec::new()
                }
                None => Vec::new(),
            },
            cmd = commands.recv() => {
                let now = Instant::now();
                match cmd {
                    Some(Command::AddFile(f)) => {
                        queue.add_file(*f);
                        Vec::new()
                    }
                    Some(Command::AddSources { file, sources, origin }) => sources
                        .into_iter()
                        .flat_map(|ep| queue.add_source(file, ep, origin, now))
                        .collect(),
                    Some(Command::Progress(reply)) => {
                        let mut stats = queue.stats();
                        stats.traffic_up = uploader.as_ref().map_or_else(Default::default, |u| u.traffic());
                        let _ = reply.send((queue.progress(), stats));
                        Vec::new()
                    }
                    Some(Command::Browse { id, addr, user, obfuscate }) => match uploader.as_mut() {
                        Some(up) => up.browse(id, addr, user, obfuscate, now, &mut || queue.new_conn_id()),
                        None => vec![Action::Report(Report::BrowseFailed {
                            id,
                            why: "not uploading, so no connections of that kind".into(),
                        })],
                    },
                    Some(Command::Ban { ip, ban }) => match uploader.as_mut() {
                        Some(up) if ban => up.ban(ip, now),
                        Some(up) => {
                            up.unban(ip);
                            Vec::new()
                        }
                        None if ban => {
                            queue.config().bans.ban(ip, now);
                            Vec::new()
                        }
                        None => {
                            queue.config().bans.unban(ip);
                            Vec::new()
                        }
                    },
                    Some(Command::Chat { user, addr, obfuscate, text, reply }) => {
                        if !user.is_bad_user_hash() {
                            chat.sending(user);
                        }
                        if let Some((conn, unicode)) = queue.conn_of_user(user) {
                            let _ = reply.send(true);
                            vec![Action::Send {
                                conn,
                                packets: vec![crate::chat::message_packet(&text, unicode)],
                            }]
                        } else {
                            let sent = uploader.as_mut().and_then(|up| {
                                up.chat(user, addr, obfuscate, &text, now, &mut || queue.new_conn_id())
                            });
                            let _ = reply.send(sent.is_some());
                            sent.unwrap_or_default()
                        }
                    }
                    Some(Command::KadPointerRecord { user, record }) => {
                        queue.kad_pointer_record(user, &record, now);
                        Vec::new()
                    }
                    Some(Command::KadPointerDone { user }) => {
                        queue.kad_pointer_done(user, now);
                        Vec::new()
                    }
                    Some(Command::KadNote { file, note }) => {
                        queue.add_kad_note(file, note);
                        Vec::new()
                    }
                    Some(Command::KadNotesSearching { file, on }) => {
                        queue.set_kad_notes_searching(file, on);
                        Vec::new()
                    }
                    Some(Command::Sources(reply)) => {
                        let mut v = queue.source_peers();
                        for s in &mut v {
                            s.obfuscated = s.conn.and_then(|c| conns.get(&c)).is_some_and(|h| {
                                h.obfuscated.load(std::sync::atomic::Ordering::Relaxed)
                            });
                        }
                        let _ = reply.send(v);
                        Vec::new()
                    }
                    Some(Command::Uploads(reply)) => {
                        // The slots, then the peers waiting.
                        let mut v = uploader
                            .as_ref()
                            .map(|u| {
                                let mut v = u.uploads();
                                v.extend(u.waiting(Instant::now()));
                                v
                            })
                            .unwrap_or_default();
                        // What actually went out on each peer's connection.
                        for u in &mut v {
                            let h = u.conn.and_then(|c| conns.get(&c));
                            u.wire_sent = h.map(|h| h.sent.load(std::sync::atomic::Ordering::Relaxed));
                            u.obfuscated = h.is_some_and(|h| {
                                h.obfuscated.load(std::sync::atomic::Ordering::Relaxed)
                            });
                        }
                        let _ = reply.send(v);
                        Vec::new()
                    }
                    Some(Command::Buddies(reply)) => {
                        let _ = reply.send(buddies.view(Instant::now()));
                        Vec::new()
                    }
                    Some(Command::UploadSessions(reply)) => {
                        let _ = reply.send(uploader.as_ref().map_or_else(Default::default, |u| {
                            (u.queue().slot_count(), u.queue().session_stats())
                        }));
                        Vec::new()
                    }
                    Some(Command::Traffic(reply)) => {
                        let _ = reply.send(crate::statistics::Totals {
                            received: queue.stats().received,
                            sent: uploader.as_ref().map_or(0, |u| u.sent_total()),
                        });
                        Vec::new()
                    }
                    Some(Command::SetLimits { up_kbps, down_kbps }) => {
                        config.bandwidth.set_limits(up_kbps, down_kbps);
                        if let Some(up) = uploader.as_mut() {
                            up.queue_mut().set_max_upload(up_kbps);
                        }
                        Vec::new()
                    }
                    Some(Command::CheckDiskSpace { free, min_free }) => {
                        let mut out = Vec::new();
                        queue.check_disk_space(free, min_free, now, &mut out);
                        out
                    }
                    Some(Command::FilterClients) => {
                        let mut out = Vec::new();
                        queue.filter_clients(now, &mut out);
                        if let Some(up) = uploader.as_mut() {
                            let waiting: Vec<Md4Hash> = up
                                .queue()
                                .waiting(now)
                                .into_iter()
                                .filter(|w| matches!(w.ip, std::net::IpAddr::V4(ip) if queue.blocks(ip)))
                                .map(|w| w.user_hash)
                                .collect();
                            for h in waiting {
                                up.queue_mut().remove(&h);
                            }
                        }
                        for (conn, a) in &peer_addrs {
                            if matches!(a, SocketAddr::V4(v4) if queue.blocks(*v4.ip())) {
                                out.push(Action::Close { conn: *conn });
                            }
                        }
                        out
                    }
                    Some(Command::SetTuning(t)) => {
                        queue.set_tuning(&t);
                        if let Some(up) = uploader.as_mut() {
                            up.queue_mut().set_tuning(&t);
                            up.set_see_shares(t.see_shares);
                        }
                        chat.set_prefs(t.chat.clone());
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        buddies.set_max_served(crate::buddy::effective_served_limit(
                            t.max_served_buddies,
                            t.max_connections,
                        ))
                    }
                    Some(Command::SetCategoryDirs(dirs)) => {
                        queue.set_category_dirs(dirs);
                        Vec::new()
                    }
                    Some(Command::SetIncoming(dir)) => {
                        queue.set_incoming(dir);
                        Vec::new()
                    }
                    Some(Command::SetReverifyDays(days)) => {
                        if let Some(up) = uploader.as_mut() {
                            up.set_reverify_days(days);
                        }
                        Vec::new()
                    }
                    Some(Command::SetKadPort(port)) => {
                        queue.set_kad_port(port);
                        if let Some(up) = uploader.as_mut() {
                            up.set_kad_port(port);
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        Vec::new()
                    }
                    Some(Command::SetKadVersion(v)) => {
                        queue.set_kad_version(v);
                        if let Some(up) = uploader.as_mut() {
                            up.set_kad_version(v);
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        Vec::new()
                    }
                    Some(Command::SetObfuscation(o)) => {
                        queue.set_obfuscation(o);
                        if let Some(up) = uploader.as_mut() {
                            up.set_obfuscation(o);
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        Vec::new()
                    }
                    Some(Command::HolePunchDialBack { udp, hash, crypt }) => match uploader.as_mut() {
                        Some(up) if !queue.refuses(udp.ip(), now) => {
                            up.answer_direct_callback(udp, hash, crypt, now, &mut || queue.new_conn_id(), true, crate::download_queue::connection_route::SERVER_HOLE_PUNCH)
                        }
                        _ => Vec::new(),
                    },
                    Some(Command::CrossServerHeld { server, low_id }) => {
                        queue.cross_server_held(server, low_id, now);
                        Vec::new()
                    }
                    Some(Command::CrossServerDial { server, low_id, udp, hash, crypt }) => {
                        queue.cross_server_dial(server, low_id, udp, hash, crypt, now)
                    }
                    Some(Command::NattRoute { peer, route }) => {
                        natt_routes.insert(remule_net::unmap(SocketAddr::new(peer, 0)).ip(), (route, now));
                        Vec::new()
                    }
                    Some(Command::DialKadSource { user_hash, udp, crypt }) => {
                        queue.dial_kad_source(user_hash, udp, crypt, now)
                    }
                    Some(Command::HolePunchRedial { low_id, udp, hash, crypt }) => {
                        queue.hole_punch_redial(low_id, udp, hash, crypt, now)
                    }
                    Some(Command::SetServer(s)) => {
                        queue.set_server(s);
                        if let Some(up) = uploader.as_mut() {
                            up.set_server(s.map(|(a, _)| a));
                        }
                        Vec::new()
                    }
                    Some(Command::SetForeignServers { usable, keyless }) => {
                        queue.set_foreign_servers(usable, keyless);
                        Vec::new()
                    }
                    Some(Command::HolePunchHeld(id)) => {
                        queue.hole_punch_held(id);
                        Vec::new()
                    }
                    Some(Command::ServerCallbackFailed) => queue.server_callback_failed(now),
                    Some(Command::ServerCallbackRefused { low_id, reason }) => {
                        queue.server_callback_refused(low_id, reason, now)
                    }
                    Some(Command::HolePunchInfo { low_id, udp, hash, crypt }) => {
                        queue.hole_punch_info(low_id, udp, hash, crypt, now)
                    }
                    Some(Command::SetIpv6Sources(on)) => {
                        queue.set_ipv6_sources(on);
                        if let Some(up) = uploader.as_mut() {
                            up.set_dial_ipv6(on);
                        }
                        Vec::new()
                    }
                    Some(Command::SetUdp6(on)) => {
                        queue.set_udp6(on);
                        Vec::new()
                    }
                    Some(Command::SetIpv6Callback(on)) => {
                        queue.set_ipv6_callback(on);
                        Vec::new()
                    }
                    Some(Command::Udp6 { from, datagram }) => {
                        if datagram.get(1) == Some(&(UdpOpcode::ReaskFilePing as u8)) {
                            match uploader.as_mut() {
                                Some(up) => up.udp_reask(from, &datagram, now),
                                None => Vec::new(),
                            }
                        } else {
                            queue.udp_packet(from, &datagram, now)
                        }
                    }
                    Some(Command::SetOurIpv6(ipv6)) => {
                        let mut a = queue.set_our_ipv6(ipv6);
                        if let Some(up) = uploader.as_mut() {
                            a.extend(up.set_our_ipv6(ipv6));
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        a
                    }
                    Some(Command::SetListener { listener: l, port }) => {
                        listener = l;
                        queue.set_ports(Some(port), None);
                        if let Some(up) = uploader.as_mut() {
                            up.set_ports(Some(port), None);
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        Vec::new()
                    }
                    Some(Command::SetIdentity(id)) => {
                        queue.set_identity(id.clone());
                        if let Some(up) = uploader.as_mut() {
                            up.set_identity(id);
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        Vec::new()
                    }
                    Some(Command::SetUdpPort(port)) => {
                        queue.set_ports(None, Some(port));
                        if let Some(up) = uploader.as_mut() {
                            up.set_ports(None, Some(port));
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        Vec::new()
                    }
                    Some(Command::SetNick(nick)) => {
                        queue.set_nick(&nick);
                        if let Some(up) = uploader.as_mut() {
                            up.set_nick(&nick);
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        Vec::new()
                    }
                    Some(Command::SetOurId { id, public_ip }) => {
                        queue.set_our_id(id, public_ip);
                        let misc = hello_mod_misc_options(id, queue.config().reachable, queue.config().natt_transports);
                        queue.set_mod_misc_options(misc);
                        if let Some(up) = uploader.as_mut() {
                            up.set_our_id(id);
                            up.set_mod_misc_options(misc);
                        }
                        buddies.set_ours(queue.config().ours.clone());
                        udp_checks.set_ours(queue.config().ours.clone());
                        Vec::new()
                    }
                    Some(Command::CreditHistory(reply)) => {
                        let h = uploader
                            .as_ref()
                            .and_then(|u| u.credits())
                            .map(|c| c.history())
                            .unwrap_or_default();
                        let _ = reply.send(h);
                        Vec::new()
                    }
                    Some(Command::RemoveCategory(cat)) => {
                        queue.remove_category(cat);
                        Vec::new()
                    }
                    Some(Command::SetKadId(id)) => {
                        buddies.set_kad_id(id);
                        Vec::new()
                    }
                    Some(Command::BuddyOffer { tcp, kad_port, user_hash, connect_options }) => {
                        let conn = queue.new_conn_id();
                        buddies.offer(tcp, kad_port, user_hash, connect_options, conn, now)
                    }
                    Some(Command::UdpFirewallCheck { tcp, request }) => {
                        let conn = queue.new_conn_id();
                        udp_checks.start(tcp, request, conn, now)
                    }
                    Some(Command::SetKadUdpOpen(open)) => {
                        queue.set_kad_udp_open(open);
                        Vec::new()
                    }
                    Some(Command::SetReachable(r)) => {
                        queue.set_reachable(r);
                        let misc = hello_mod_misc_options(queue.config().ours.id, r, queue.config().natt_transports);
                        queue.set_mod_misc_options(misc);
                        if let Some(up) = uploader.as_mut() {
                            up.set_mod_misc_options(misc);
                        }
                        Vec::new()
                    }
                    Some(Command::BuddyRequest { buddy_id, user_hash, tcp, transports, udp_port }) => {
                        let a = buddies.expect(buddy_id, user_hash, *tcp.ip(), transports, now);
                        buddies.note_request_port(&user_hash, udp_port);
                        a
                    }
                    Some(Command::BuddyRefresh { user_hash, kad, transports, block }) => {
                        buddies.refreshed(user_hash, kad, transports, block, now)
                    }
                    Some(Command::ServerCallback { addr, user_hash, crypt_options }) => {
                        match (uploader.as_mut(), server_callback(&queue, addr, user_hash, crypt_options, now)) {
                            (Some(up), Some((hash, crypt))) => up.answer_direct_callback(
                                addr,
                                hash,
                                crypt,
                                now,
                                &mut || queue.new_conn_id(),
                                false,
                                crate::download_queue::connection_route::ANSWERED_SERVER_CALLBACK,
                            ),
                            _ => Vec::new(),
                        }
                    }
                    Some(Command::BuddyCallback { buddy_id, file, from, requester }) => {
                        buddies.relay(buddy_id, file, from, requester, now)
                    }
                    Some(Command::Udp { from, datagram }) => {
                        if datagram.get(1) == Some(&(UdpOpcode::DirectCallbackReq as u8)) {
                            // `OP_DIRECTCALLBACKREQ`: only while we are
                            // firewalled, one per IP every three minutes.
                            direct_callbacks.retain(|_, t| now.saturating_duration_since(*t) < DIRECT_CALLBACK_THROTTLE);
                            match (ed2k_peer::udp::UdpPacket::parse(&datagram, None), uploader.as_mut()) {
                                // `DecideDirectCallback`: its NAT-T bits shared
                                // with ours, a direct NAT-T request: no TCP
                                // dial-back, which nothing would reach.
                                (Ok(ed2k_peer::udp::UdpPacket::DirectCallbackReq { user_hash, connect_options, .. }), _)
                                    if direct_callback_kind(
                                        queue.config().reachable,
                                        direct_callbacks.contains_key(from.ip()),
                                        connect_options,
                                        queue.config().natt_transports,
                                    ) == DirectCallback::Natt =>
                                {
                                    direct_callbacks.insert(*from.ip(), now);
                                    vec![Action::Report(Report::DirectNattRequest { from, user_hash, connect_options })]
                                }
                                (Ok(ed2k_peer::udp::UdpPacket::DirectCallbackReq { tcp_port, user_hash, connect_options }), Some(up))
                                    if !queue.config().reachable && !direct_callbacks.contains_key(from.ip()) =>
                                {
                                    direct_callbacks.insert(*from.ip(), now);
                                    let addr = SocketAddrV4::new(*from.ip(), tcp_port);
                                    let mut a = up.answer_direct_callback(addr.into(), user_hash, connect_options, now, &mut || queue.new_conn_id(), false, crate::download_queue::connection_route::ANSWERED_DIRECT_CALLBACK);
                                    if natt_without_shared_transport(connect_options, queue.config().natt_transports) {
                                        a.push(Action::Report(Report::DirectNattNoSharedTransport));
                                    }
                                    a
                                }
                                _ => Vec::new(),
                            }
                        } else                         if datagram.get(1) == Some(&(UdpOpcode::ReaskCallbackUdp as u8)) {
                            // For the firewalled node we serve as its buddy.
                            match ed2k_peer::udp::UdpPacket::parse(&datagram, None) {
                                Ok(ed2k_peer::udp::UdpPacket::ReaskCallbackUdp { buddy_id, ping }) => {
                                    let allowed = !queue.refuses(*from.ip(), now)
                                        && crate::download_queue::is_good_ip(*from.ip(), queue.config().filter_lan);
                                    buddies.relay_reask_from(from, allowed, buddy_id, &ping, now)
                                }
                                _ => {
                                    buddies.reask_malformed();
                                    Vec::new()
                                }
                            }
                        } else if datagram.get(1) == Some(&(UdpOpcode::ReaskFilePing as u8)) {
                            match uploader.as_mut() {
                                Some(up) => up.udp_reask(from, &datagram, now),
                                None => Vec::new(),
                            }
                        } else {
                            queue.udp_packet(from, &datagram, now)
                        }
                    }
                    Some(Command::File { file, op, reply }) => {
                        let mut out = Vec::new();
                        let missing = || Err(format!("FileHash not found: {file}"));
                        let found = |ok: bool| if ok { Ok(()) } else { missing() };
                        let r = match op {
                            FileOp::Pause => found(queue.pause(&file, now, &mut out)),
                            FileOp::Stop => found(queue.stop(&file, now, &mut out)),
                            FileOp::Resume => found(queue.resume(&file)),
                            FileOp::Priority { prio, auto } => {
                                found(queue.set_file(&file, |f| f.set_down_priority(prio, auto)))
                            }
                            FileOp::Category(c) => found(queue.set_file(&file, |f| f.set_category(c))),
                            FileOp::SwapA4afHere => found(queue.swap_a4af_to(&file, now)),
                            FileOp::SwapA4afOthers => found(queue.swap_a4af_others(&file, now)),
                            FileOp::SwapPeer(addr) => match queue.swap_peer_to(addr.into(), &file, now) {
                                None => missing(),
                                Some(true) => Ok(()),
                                Some(false) => Err("Client could not be swapped to that file.".into()),
                            },
                            FileOp::A4afAuto(on) => {
                                let on = on.unwrap_or_else(|| !queue.a4af_auto(&file).unwrap_or(false));
                                found(queue.set_a4af_auto(&file, on))
                            }
                            FileOp::Rename(name) => match queue.rename(&file, &name) {
                                Some(true) => Ok(()),
                                Some(false) => Err("Unable to rename file.".into()),
                                None => Err("File not found.".into()),
                            },
                            FileOp::Clear => match queue.is_done(&file) {
                                None => missing(),
                                Some(false) => Err("The download is not complete.".into()),
                                Some(true) => {
                                    queue.remove(&file, now, &mut out);
                                    Ok(())
                                }
                            },
                            // aMule #1854: a cancel never deletes a
                            // finished (or finishing) download, however
                            // late it comes.
                            FileOp::Delete if queue.can_cancel(&file) == Some(false) => {
                                Err("Cannot cancel a hashing or finished download.".into())
                            }
                            FileOp::Delete => {
                                // `EC_OP_PARTFILE_DELETE`: one not paused
                                // makes room for the next (`StartNextFile`).
                                let next = queue
                                    .files()
                                    .find(|f| f.hash() == file)
                                    .filter(|f| !f.is_paused())
                                    .map(|f| f.info().category);
                                match queue.remove(&file, now, &mut out) {
                                    Some(f) => {
                                        if let Some(cat) = next {
                                            queue.start_next_file(cat, &mut out);
                                        }
                                        f.delete().map_err(|e| e.to_string())
                                    }
                                    None => missing(),
                                }
                            }
                        };
                        let _ = reply.send(r);
                        out
                    }
                    Some(Command::KadSourcePublished { file, next }) => {
                        queue.set_kad_next_source_publish(&file, next);
                        Vec::new()
                    }
                    Some(Command::Shutdown) | None => break,
                }
            }
        };
        // A source request the upload side took: answered from ours.
        // Our obfuscation settings, for the histories the hellos settle.
        let ours = queue.config().obfuscation;
        let actions = actions.into_iter().filter_map(|a| match a {
            Action::Report(r @ Report::SourcesWanted { .. }) => {
                let Report::SourcesWanted { conn, .. } = r else {
                    unreachable!()
                };
                let now = Instant::now();
                queue.answer_sources(&r, now).map(|p| Action::Send {
                    conn,
                    packets: vec![p],
                })
            }
            a => Some(a),
        });
        let mut v6_dials = 0;
        for a in actions {
            match a {
                Action::Connect {
                    conn,
                    addr,
                    obfuscate_for,
                } => {
                    let hs = match obfuscate_for {
                        Some(target) => Handshake::Client {
                            target,
                            max_padding: config.max_padding,
                        },
                        None => Handshake::Plain,
                    };
                    peer_addrs.insert(conn, addr);
                    if addr.is_ipv6() {
                        v6_dials += 1;
                        v6_dialing.insert(conn);
                    }
                    spawn(
                        conn,
                        How::Outgoing(addr, hs, config.egress.clone()),
                        &mut conns,
                    );
                }
                Action::ConnectUtp {
                    conn,
                    addr,
                    obfuscate_for,
                    peer,
                } => {
                    // No obfuscation handshake on uTP or QUIC: the datagrams
                    // are obfuscated with the peer's hash instead. No uTP
                    // while a proxy is set: its frames would leave beside it,
                    // and the transport order must not count on it
                    // (`CanStartNatTUtpDial`, aMule-org #2937).
                    let utp = config
                        .utp
                        .clone()
                        .filter(|_| config.egress.proxy.get().is_none());
                    if utp.is_none() && config.quic.is_none() {
                        // No carrier: the dial fails at once.
                        let _ = net_tx.send(NetEvent::Closed(conn));
                    } else {
                        utp_conns.insert(conn);
                        if let (Some(c), Some(h)) = (&config.utp, obfuscate_for) {
                            c.key(addr, h);
                        }
                        peer_addrs.insert(conn, addr);
                        let t = NattTarget {
                            addr,
                            peer,
                            utp,
                            quic: config.quic.clone(),
                            dial: config.natt_dial.clone(),
                        };
                        spawn(conn, How::OutgoingNatt(t), &mut conns);
                    }
                }
                Action::Send { conn, packets } => {
                    if let Some(h) = conns.get(&conn) {
                        for p in packets {
                            let _ = h.tx.send(p);
                        }
                    }
                }
                Action::Close { conn } => {
                    if let Some(h) = conns.remove(&conn) {
                        // Let the writer drain what was queued, then hang up.
                        drop(h.tx);
                        let task = h.task;
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
                        });
                    }
                }
                Action::SendUdp(d) => {
                    if let Some(tx) = &config.udp {
                        let _ = tx.send(d);
                    }
                }
                Action::SendUdp6(d) => {
                    if let Some(tx) = &config.udp6 {
                        let _ = tx.send(d);
                    }
                }
                // A source's hello goes into its history, kept with the
                // credits (`UpdateClientMeta`).
                Action::Report(Report::PeerMet {
                    user,
                    mut meta,
                    count_session,
                    conn,
                }) => {
                    let live = conns
                        .get(&conn)
                        .is_some_and(|h| h.obfuscated.load(std::sync::atomic::Ordering::Relaxed));
                    meta.settle_obfuscation(&ours, live);
                    if let Some(c) = uploader.as_mut().and_then(|u| u.credits_mut()) {
                        c.update_meta(&user, &meta, crate::uploader::unix_now(), count_session);
                    }
                }
                Action::Report(r) => {
                    // A finished download is shared at once.
                    if let (Report::Completed { path, .. }, Some(up)) = (&r, uploader.as_mut()) {
                        let _ = up.share_completed(path);
                    }
                    let _ = reports.send(r);
                }
            }
        }
        queue.ipv6_stats.dials += v6_dials;
        if uploader.is_none()
            && config.stop_when_done
            && queue.files().next().is_some()
            && queue.all_done()
        {
            break;
        }
    }
    if let Some(up) = uploader.as_mut() {
        let _ = up.save();
    }

    for a in queue.shutdown(Instant::now()) {
        if let Action::Report(r) = a {
            let _ = reports.send(r);
        }
    }
    for (_, h) in conns.drain() {
        h.task.abort();
    }
    (queue, uploader)
}

/// `OP_KAD_FWTCPCHECK_ACK` (eMule protocol, no payload).
/// `kCallbackRequestThrottleMs`: a direct callback request per IP at most
/// this often.
const DIRECT_CALLBACK_THROTTLE: Duration = Duration::from_secs(3 * 60);

/// Whether the first packet of an incoming connection is the hello of the
/// firewalled node we offered to serve as its Kad buddy.
fn is_expected_buddy(
    buddies: &Buddies,
    p: &Packet,
    from: Option<&SocketAddr>,
    now: Instant,
) -> bool {
    let Some(SocketAddr::V4(a)) = from else {
        return false;
    };
    match PeerPacket::parse(p.clone(), Default::default()) {
        Ok(PeerPacket::Hello(h)) => buddies.wants_incoming(&h, *a.ip(), now),
        _ => false,
    }
}

/// What `AttachToAlreadyKnown` makes of a hello under a user hash that a
/// client already connected uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashInUse {
    /// Nobody else, or the same client (same address and port).
    Free,
    /// Someone else: refused ("Found matching client, to a currently
    /// connected client").
    Refuse,
    /// Someone else, from another address, and the one connected proved
    /// the hash its own: the newcomer banned ("Banreason: Userhash invalid").
    Ban,
}

/// `AttachToAlreadyKnown` for a hello from `ip`, giving `port`, against
/// the clients connected under the same hash (each one's address when
/// known, its port, whether it is identified). An empty hash is no one's.
pub fn hash_in_use(
    user_hash: &Md4Hash,
    ip: IpAddr,
    port: u16,
    connected: &[(Option<IpAddr>, u16, bool)],
) -> HashInUse {
    if user_hash.is_bad_user_hash() {
        return HashInUse::Free;
    }
    let mut verdict = HashInUse::Free;
    for &(other_ip, other_port, identified) in connected {
        let other_host = other_ip.is_some_and(|o| o != ip);
        if !other_host && other_port == port {
            continue;
        }
        if identified && other_host {
            return HashInUse::Ban;
        }
        verdict = HashInUse::Refuse;
    }
    verdict
}

/// What an `OP_DIRECTCALLBACKREQ` gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectCallback {
    /// Punched for its NAT-T stream; no TCP dial-back.
    Natt,
    /// The stock TCP dial-back.
    DialBack,
    /// Nothing: we can be reached, or the IP asked within 3 minutes.
    Ignore,
}

/// `DecideDirectCallback`: only while we are firewalled and the IP has not
/// asked in the last 3 minutes; a request whose options share a NAT-T bit
/// with what we serve is a direct NAT-T request, any other the stock one.
pub fn direct_callback_kind(
    reachable: bool,
    throttled: bool,
    options: u8,
    natt: u8,
) -> DirectCallback {
    match () {
        _ if reachable || throttled => DirectCallback::Ignore,
        _ if options & natt & ed2k_peer::natt::transport::MASK != 0 => DirectCallback::Natt,
        _ => DirectCallback::DialBack,
    }
}

/// `EDirectCallback::NoSharedTransport` (aMule-org #2765): a direct
/// callback request that declares NAT-T bits, none of them one we serve
/// (`natt`); answered as the stock one, and counted.
pub fn natt_without_shared_transport(options: u8, natt: u8) -> bool {
    let declared = options & ed2k_peer::natt::transport::MASK;
    declared != 0 && declared & natt == 0
}

/// [`Command::ServerCallback`]: whether to dial `addr` (an IPv4 one a good
/// address, as a source's is), and with which user hash and crypt options (no hash, no key: a plain dial, which is
/// not made while obfuscation is required).
pub fn server_callback(
    queue: &DownloadQueue,
    addr: SocketAddr,
    user_hash: Option<Md4Hash>,
    crypt_options: u8,
    now: Instant,
) -> Option<(Md4Hash, u8)> {
    let cfg = queue.config();
    let family = match addr.ip() {
        IpAddr::V6(v6) => {
            cfg.ipv6
                && (cfg.ipv6_any_scope || crate::download_queue::is_global_ipv6(v6))
                && cfg.ours.ipv6 != Some(v6)
        }
        // `ProcessCallbackRequested` (aMule-org #1864): a server names
        // no address a source could not have, loopback or LAN under
        // "Filter LAN IPs" among them.
        IpAddr::V4(v4) => crate::download_queue::is_good_ip(v4, cfg.filter_lan),
    };
    let crypt = if user_hash.is_some() {
        crypt_options
    } else {
        0
    };
    let ok = family
        && addr.port() != 0
        && !queue.refuses(addr.ip(), now)
        && !(cfg.obfuscation.required && crypt & 0x01 == 0);
    ok.then(|| (user_hash.unwrap_or(Md4Hash([0; 16])), crypt))
}

/// [`hash_in_use`] for the first packet of the incoming `conn`, when it is
/// a hello: the clients under its hash looked for on every other
/// connection, the uploader's and the queue's.
fn incoming_hash_in_use(
    p: &Packet,
    conn: ConnId,
    peer_addrs: &HashMap<ConnId, SocketAddr>,
    queue: &DownloadQueue,
    uploader: Option<&Uploader>,
) -> Option<(IpAddr, HashInUse)> {
    let ip = peer_addrs.get(&conn)?.ip();
    let Ok(PeerPacket::Hello(h)) = PeerPacket::parse(p.clone(), Default::default()) else {
        return None;
    };
    let mut connected: Vec<(Option<IpAddr>, u16, bool)> = queue
        .connected_as(&h.user_hash)
        .into_iter()
        .filter(|&(c, _, _)| c != conn)
        .map(|(c, src, port)| {
            let ip = src.or_else(|| peer_addrs.get(&c).map(SocketAddr::ip));
            (ip, port, false)
        })
        .collect();
    if let Some(up) = uploader {
        connected.extend(
            up.connected_as(&h.user_hash)
                .into_iter()
                .map(|(ip, port, id)| (Some(ip), port, id)),
        );
    }
    match hash_in_use(&h.user_hash, ip, h.port, &connected) {
        HashInUse::Free => None,
        v => Some((ip, v)),
    }
}

/// `MOD_MISCOPT_NAT_TRAVERSAL`: the hello bit that declares uTP NAT-T.
pub const MOD_MISCOPT_NAT_TRAVERSAL: u32 = 0x02;
/// `MOD_MISCOPT_NAT_TRAVERSAL_QUIC`: the one that declares QUIC NAT-T.
pub const MOD_MISCOPT_NAT_TRAVERSAL_QUIC: u32 = 0x10;
/// `MOD_MISCOPT_KADCALLBACK_CRYPT`: as a Kad buddy we pass a requester's
/// connect options and user hash on in `OP_CALLBACK` (aMule-org #2952).
pub const MOD_MISCOPT_KADCALLBACK_CRYPT: u32 = 1 << 12;

/// `CT_MOD_MISCOPTIONS` in our hello: the NAT-T bits of
/// [`mod_misc_options`], and always [`MOD_MISCOPT_KADCALLBACK_CRYPT`] and
/// Extended Source Exchange, whose unknown tags we skip
/// (`MOD_MISCOPT_ALWAYS_ADVERTISED`, aMule-org #2473).
pub fn hello_mod_misc_options(our_id: u32, reachable: bool, natt: u8) -> Option<u32> {
    use ed2k_peer::ext_sx::{MOD_MISCOPT_EXTENDED_XS, MOD_MISCOPT_EXTXS_SKIP_TAGS};
    Some(
        mod_misc_options(our_id, reachable, natt).unwrap_or(0)
            | MOD_MISCOPT_KADCALLBACK_CRYPT
            | MOD_MISCOPT_EXTENDED_XS
            | MOD_MISCOPT_EXTXS_SKIP_TAGS,
    )
}

/// `LocalAdvertisedModMiscOptions`: our hello declares the NAT-T transports
/// we serve only while firewalled: a LowID, or not reachable at all (a
/// Kad-only session behind a NAT has no ID); a HighID is reached over
/// TCP. eMuleAI asks for a file on a uTP or QUIC stream only from a peer
/// whose hello declares that transport. `natt`: the transports we serve
/// (`0x80` uTP, `0x40` QUIC).
pub fn mod_misc_options(our_id: u32, reachable: bool, natt: u8) -> Option<u32> {
    let low = our_id != 0 && our_id < 0x0100_0000;
    let bits = (if natt & ed2k_peer::natt::transport::UTP != 0 {
        MOD_MISCOPT_NAT_TRAVERSAL
    } else {
        0
    }) | (if natt & ed2k_peer::natt::transport::QUIC != 0 {
        MOD_MISCOPT_NAT_TRAVERSAL_QUIC
    } else {
        0
    });
    (bits != 0 && our_id < 0x0100_0000 && (low || !reachable)).then_some(bits)
}

/// Count a hello in the IPv6 figures (aMule-org #2477): one with an IPv6
/// address (`CT_MOD_IP_V6`), an inbound one over IPv6 from outside our
/// /48, and the hello answer to an IPv6 dial of ours (`dialled`).
fn count_ipv6_hello(
    stats: &mut crate::download_queue::Ipv6Stats,
    p: &Packet,
    from: Option<SocketAddr>,
    our: Option<std::net::Ipv6Addr>,
    dialled: bool,
) {
    let is_hello = p.protocol == u8::from(Protocol::Edonkey)
        && (p.opcode == u8::from(ed2k_types::ed2k::client_tcp::Standard::Hello)
            || p.opcode == u8::from(ed2k_types::ed2k::client_tcp::Standard::HelloAnswer));
    if !is_hello {
        return;
    }
    let (h, inbound) = match PeerPacket::parse(p.clone(), Default::default()) {
        Ok(PeerPacket::Hello(h)) => (h, true),
        Ok(PeerPacket::HelloAnswer(h)) => (h, false),
        _ => return,
    };
    if h.ipv6.is_some() {
        stats.hellos_with_address += 1;
    }
    if dialled && !inbound {
        stats.dials_answered += 1;
    }
    if let (true, Some(SocketAddr::V6(a))) = (inbound, from) {
        let outside = our.is_none_or(|o| o.octets()[..6] != a.ip().octets()[..6]);
        if a.ip().to_ipv4_mapped().is_none() && outside {
            stats.inbound_hellos += 1;
        }
    }
}

/// [`Report::Ipv6Hello`] for a hello (inbound) or a hello answer (to our
/// dial) from a peer at an IPv6 address.
pub fn ipv6_hello(p: &Packet, from: Option<SocketAddr>) -> Option<Report> {
    let SocketAddr::V6(a) = from? else {
        return None;
    };
    if a.ip().to_ipv4_mapped().is_some() {
        return None;
    }
    let is_hello = p.protocol == u8::from(Protocol::Edonkey)
        && (p.opcode == u8::from(ed2k_types::ed2k::client_tcp::Standard::Hello)
            || p.opcode == u8::from(ed2k_types::ed2k::client_tcp::Standard::HelloAnswer));
    if !is_hello {
        return None;
    }
    let (h, inbound) = match PeerPacket::parse(p.clone(), Default::default()).ok()? {
        PeerPacket::Hello(h) => (h, true),
        PeerPacket::HelloAnswer(h) => (h, false),
        _ => return None,
    };
    Some(Report::Ipv6Hello {
        peer: IpAddr::V6(*a.ip()),
        inbound,
        your_ip: h.your_ip,
    })
}

/// `ParanoidHelloMismatch`: a hello whose HighID is not the IPv4 address
/// it came from.
pub fn paranoid_mismatch(p: &Packet, from: Option<&SocketAddr>) -> bool {
    let Some(SocketAddr::V4(a)) = from else {
        return false;
    };
    match PeerPacket::parse(p.clone(), Default::default()) {
        Ok(PeerPacket::Hello(h)) => {
            h.id >= 0x0100_0000 && Ipv4Addr::from(h.id.to_le_bytes()) != *a.ip()
        }
        _ => false,
    }
}

fn is_kad_firewall_ack(p: &Packet) -> bool {
    p.protocol == u8::from(Protocol::Emule) && p.opcode == u8::from(Extended::KadFwTcpCheckAck)
}

/// The next incoming connection, or never without a listener.
/// The next connection: on the listener, or a uTP stream an expected peer
/// opened; never without either.
async fn accept(
    listener: Option<&TcpListener>,
    utp: Option<&UtpCarrier>,
    quic: Option<&remule_net::quic::QuicCarrier>,
) -> Option<Incoming> {
    let quic = async {
        match quic {
            Some(c) => c.accept().await.ok().map(Incoming::Quic),
            None => std::future::pending().await,
        }
    };
    let tcp = async {
        match listener {
            Some(l) => l.accept().await.ok().map(|(s, _)| Incoming::Tcp(s)),
            None => std::future::pending().await,
        }
    };
    let utp = async {
        match utp {
            Some(c) => c.accept().await.ok().map(|(s, o)| Incoming::Utp(s, o)),
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        s = tcp => s,
        s = utp => s,
        s = quic => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AttachToAlreadyKnown`: the same client again is let in; another
    /// under a hash in use is refused, banned when the one connected was
    /// identified from another address; an empty hash is nobody's.
    #[test]
    fn a_user_hash_in_use_is_refused_or_banned() {
        let h = Md4Hash([7; 16]);
        let a: IpAddr = Ipv4Addr::new(10, 0, 0, 1).into();
        let b: IpAddr = Ipv4Addr::new(10, 0, 0, 2).into();
        assert_eq!(hash_in_use(&h, a, 4662, &[]), HashInUse::Free);
        assert_eq!(
            hash_in_use(&h, a, 4662, &[(Some(a), 4662, true)]),
            HashInUse::Free
        );
        assert_eq!(
            hash_in_use(&h, b, 4662, &[(Some(a), 4662, false)]),
            HashInUse::Refuse
        );
        assert_eq!(
            hash_in_use(&h, a, 4663, &[(Some(a), 4662, true)]),
            HashInUse::Refuse,
            "same host"
        );
        assert_eq!(
            hash_in_use(&h, b, 4662, &[(None, 4000, true)]),
            HashInUse::Refuse,
            "address unknown"
        );
        assert_eq!(
            hash_in_use(
                &h,
                b,
                4662,
                &[(Some(a), 4662, false), (Some(a), 4662, true)]
            ),
            HashInUse::Ban
        );
        assert_eq!(
            hash_in_use(&Md4Hash([0; 16]), b, 1, &[(Some(a), 2, true)]),
            HashInUse::Free
        );
        // The bare eMule marker is no identity either (aMule-org #2566):
        // two peers sending it are two peers.
        let mut marker = [0u8; 16];
        marker[5] = 0x0E;
        marker[14] = 0x6F;
        assert_eq!(
            hash_in_use(&Md4Hash(marker), b, 1, &[(Some(a), 2, true)]),
            HashInUse::Free
        );
    }
    use ed2k_types::ed2k::client_tcp::{Extended, Standard};
    use ed2k_types::Protocol;

    /// File data goes behind control packets; everything else, hellos,
    /// answers and the rest, first.
    #[test]
    fn file_data_waits_behind_control_packets() {
        let data = [
            Packet::new(Protocol::Edonkey, Standard::SendingPart, vec![0; 24 + 100]),
            Packet::new(Protocol::Emule, Extended::SendingPartI64, vec![0; 32 + 100]),
            Packet::new(Protocol::Emule, Extended::CompressedPart, vec![0; 24 + 100]),
            Packet::new(
                Protocol::Emule,
                Extended::CompressedPartI64,
                vec![0; 28 + 100],
            ),
        ];
        for p in &data {
            assert_eq!(send_priority(p), Priority::Standard, "{:#04x}", p.opcode);
        }
        let control = [
            Packet::new(Protocol::Edonkey, Standard::HelloAnswer, vec![0; 90]),
            Packet::new(Protocol::Emule, Extended::MultiPacketAnswer, vec![0; 56]),
            Packet::new(Protocol::Emule, Extended::SecIdentState, vec![0; 5]),
            Packet::new(Protocol::Emule, Extended::QueueRanking, vec![0; 12]),
        ];
        for p in &control {
            assert_eq!(send_priority(p), Priority::Control, "{:#04x}", p.opcode);
        }
    }
}
