// SPDX-License-Identifier: GPL-2.0-or-later
//! The download queue (`CDownloadQueue`, the source half of `CPartFile`,
//! and `CUpDownClient`'s reask logic), without IO.
//!
//! It holds the part files and their sources, decides which sources to
//! connect to and when to ask again, runs one [`Session`] per connection,
//! and acts on what the sessions report: sources from source exchange,
//! AICH roots and recovery data, finished files. Everything that needs
//! the network comes out as an [`Action`]; what the network does comes
//! back in through [`DownloadQueue::connected`], [`DownloadQueue::packet`]
//! and [`DownloadQueue::closed`]. The [`downloader`](crate::downloader)
//! runs it on tokio.
//!
//! Sources come from servers, Kad and source exchange, all through
//! [`DownloadQueue::add_source`]. Only sources that can be connected to
//! directly are used: callbacks through a server or a Kad buddy are not
//! ported yet. A source whose queue we wait in is asked again over UDP
//! first ([`Action::SendUdp`], [`DownloadQueue::udp_packet`]).

use ed2k_kad::search::NoteResult;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed2k_codec::Packet;
use ed2k_hash::aich::signing_key_v4;
use ed2k_peer::download::{CloseReason, Event, Output, Session, State};
use ed2k_peer::secident::{IdentConfig, IdentResult, Identity};
use ed2k_peer::sources::{source_request_allowed, ExchangedSource, SourceRequestInput};
use ed2k_peer::udp::UdpPacket;
use ed2k_peer::{Hello, PartStatus, PeerPacket};
use ed2k_types::ed2k::MAX_SOURCES_FILE_SOFT;
use ed2k_types::{AichHash, Md4Hash};

use crate::dead_sources::{DeadKey, DeadSources};
use crate::ip_filter::AddressFilter;
use crate::part_file::{Completion, FileEvent, PartFile, SourceView};
use crate::source_seeds;

/// A connection, as the queue and the network layer name it.
pub type ConnId = u64;

/// Where a source came from (`ESourceFrom`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    Server,
    Kad,
    SourceExchange,
    /// Given by the user or a link.
    Manual,
    /// Saved at the last shutdown (`SF_SOURCE_SEEDS`, `UseSrcSeeds`).
    SourceSeeds,
}

impl Origin {
    /// `GetSourceFrom` (`ESourceFrom`): a server's as the local server's,
    /// Kad's, source exchange's, a link's.
    pub fn source_from(self) -> u8 {
        match self {
            Origin::Server => 1,
            Origin::Kad => 3,
            Origin::SourceExchange => 4,
            Origin::Manual => 6,
            Origin::SourceSeeds => 7,
        }
    }

    /// `SourceFromBit`: its bit in a set of channels (aMule-org #2497).
    pub fn bit(self) -> u16 {
        1 << self.source_from()
    }
}

/// Obfuscation flags as servers, Kad and source exchange give them
/// (`SetConnectOptions`): bit 0 supported, 1 requested, 2 required.
pub mod crypt {
    pub const SUPPORTED: u8 = 1;
    pub const REQUESTED: u8 = 2;
    pub const REQUIRED: u8 = 4;
}

/// How to reach a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    /// Its TCP address: an IPv4 one, or a native IPv6 one.
    pub addr: SocketAddr,
    /// Needed to connect obfuscated.
    pub user_hash: Option<Md4Hash>,
    /// [`crypt`] flags.
    pub crypt: u8,
    /// A firewalled Kad source: it is not connected to, its buddy is asked
    /// to have it connect to us.
    pub buddy: Option<BuddyRoute>,
    /// A Kad source that takes UDP but not TCP (type 6): asked over UDP,
    /// at this port, to connect to us (`OP_DIRECTCALLBACKREQ`).
    pub direct_udp: Option<u16>,
    /// A firewalled Kad source's UDP endpoint port (types 3, 5 and 6, at
    /// `addr`'s IP) and the NAT-T transports its record declares
    /// (`TAG_ENCRYPTION` `0x80` uTP, `0x40` QUIC): where a NAT-T
    /// rendezvous punches and dials it.
    pub natt: Option<(u16, u8)>,
    /// Dialled over uTP at `addr` (its UDP endpoint), not TCP: a peer
    /// reached by NAT traversal.
    pub utp: bool,
    /// A LowID source of our server that runs the hole punch: no address
    /// of its own (`addr` names it by its ID, never dialled), reached by
    /// asking the server for a punch (`OP_LOWID_HOLEPUNCH_REQUEST`).
    pub low_id: Option<u32>,
    /// The server that gave [`Endpoint::low_id`]: the ID means something
    /// only there.
    pub low_server: Option<SocketAddr>,
    /// Its Kad record carried the buddy pointer route (`bpv`, aMule-org
    /// #2568), with this source IP as the storer recorded it: once its
    /// buddies leave a callback unanswered, the pointer at
    /// [`ed2k_kad::node::pointer_key`] of its user hash names the current
    /// one, accepted only from the same IP.
    pub kad_pointer: Option<Ipv4Addr>,
}

/// A firewalled source's Kad buddy (source types 3 and 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuddyRoute {
    /// Its IP and Kad port.
    pub kad: SocketAddrV4,
    /// The ID callbacks for the source go by (aMule's layout).
    pub id: ed2k_types::UInt128,
}

/// Which dead source list a dropped source goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dead {
    /// The download's: it lacks the file (`OP_FILEREQANSNOFIL`, a UDP
    /// file-not-found).
    File,
    /// Every download's: unreachable, silent, in error or banned
    /// (`CClientList::AddDeadSource`).
    Global,
    /// None: dropped for another reason (the IP filter).
    No,
}

/// A source's `CDeadSourceKey`: its address (a HighID's ID is its IP).
/// A cross-server request held back is asked again this soon.
pub const CROSS_SERVER_RETRY: Duration = Duration::from_secs(30);

fn dead_key(ep: &Endpoint) -> DeadKey {
    // A LowID means something only on its server: keyed by both.
    match (ep.low_id, ep.low_server) {
        (Some(id), Some(std::net::SocketAddr::V4(srv))) => DeadKey {
            id,
            tcp_port: ep.addr.port(),
            kad_port: 0,
            server_ip: u32::from_le_bytes(srv.ip().octets()),
            ipv6: None,
        },
        _ => DeadKey::of_addr(ep.addr),
    }
}

impl Endpoint {
    pub fn new(addr: impl Into<SocketAddr>) -> Self {
        Endpoint {
            addr: addr.into(),
            user_hash: None,
            crypt: 0,
            buddy: None,
            direct_udp: None,
            natt: None,
            utp: false,
            low_id: None,
            low_server: None,
            kad_pointer: None,
        }
    }

    /// A source a server sent (`OP_FOUNDSOURCES(_OBFU)`); `None` for a
    /// LowID, which needs a callback through the server. A sentinel record
    /// is its IPv6 (IPv6_Server_Sources.md), dialled whatever our own ID;
    /// the queue's IPv6 gates still apply.
    pub fn from_server(s: &ed2k_server::packets::Source) -> Option<Endpoint> {
        Self::from_server_as(s, None)
    }

    /// [`Endpoint::from_server`], a LowID source of `keep_low_id`, the server
    /// that sent it, kept (`CanAddSource`: we are HighID on it, so it can
    /// have the source call us back; `ShouldKeepLowIdServerSource`: it runs
    /// the hole punch and we can be punched to), named by its ID within
    /// 0.0.0.0/8.
    pub fn from_server_as(
        s: &ed2k_server::packets::Source,
        keep_low_id: Option<SocketAddr>,
    ) -> Option<Endpoint> {
        let mut low_id = None;
        let addr = match s.ipv6 {
            Some(v6) => SocketAddr::from((v6, s.port)),
            None if s.id < 0x0100_0000 && keep_low_id.is_some() && s.id != 0 => {
                low_id = Some(s.id);
                SocketAddrV4::new(Ipv4Addr::from(s.id), s.port).into()
            }
            None if s.id < 0x0100_0000 => return None,
            None => SocketAddrV4::new(ed2k_server::packets::id_to_ip(s.id), s.port).into(),
        };
        Some(Endpoint {
            addr,
            user_hash: s.user_hash,
            crypt: s.crypt_options.unwrap_or(0) & 0x07,
            buddy: None,
            direct_udp: None,
            natt: None,
            utp: false,
            low_id,
            low_server: low_id.and(keep_low_id),
            kad_pointer: None,
        })
    }

    /// A source a Kad search found; `None` unless it can be reached
    /// directly (types 1 and 4, with a TCP port).
    pub fn from_kad(s: &ed2k_kad::search::SourceResult) -> Option<Endpoint> {
        Self::from_kad_as(s, 0, false)
    }

    /// [`Endpoint::from_kad`] knowing our hello's ID (`our_id`, 0 for
    /// none): `ShouldContactKadSourceOverIPv6`. A source firewalled on IPv4
    /// (types 3, 5, 6, 7) that publishes its IPv6 (`ip6`) is dialled there
    /// when it has no buddy (type 7, or 3/5 without one), or while we are
    /// LowID: eMuleAI keeps a LowID from a peer arriving over IPv6 but
    /// would take a HighID's IPv4 route away. Never with no ID of ours,
    /// nor while we cannot dial IPv6 (`ipv6`: `IsDialableKadSourceIPv6`,
    /// a usable local IPv6 and no proxy): the IPv4 route is kept then.
    pub fn from_kad_as(
        s: &ed2k_kad::search::SourceResult,
        our_id: u32,
        ipv6: bool,
    ) -> Option<Endpoint> {
        if s.tcp_port == 0 {
            return None;
        }
        if let Some(v6) = s.ipv6.filter(|_| ipv6) {
            let usable_buddy =
                s.buddy_id.is_some() && !s.buddy_ip.is_unspecified() && s.buddy_port != 0;
            let buddyless = s.source_type == 7 || (matches!(s.source_type, 3 | 5) && !usable_buddy);
            if matches!(s.source_type, 3 | 5 | 6 | 7)
                && our_id != 0
                && (buddyless || our_id < 0x0100_0000)
            {
                return Some(Endpoint {
                    addr: SocketAddr::from((v6, s.tcp_port)),
                    user_hash: Some(s.user_hash),
                    crypt: s.crypt_options & 0x07,
                    buddy: None,
                    direct_udp: None,
                    natt: None,
                    utp: false,
                    low_id: None,
                    low_server: None,
                    kad_pointer: None,
                });
            }
        }
        let mut direct_udp = None;
        let natt = (matches!(s.source_type, 3 | 5 | 6) && s.udp_port != 0).then_some((
            s.udp_port,
            s.crypt_options & ed2k_peer::natt::transport::MASK,
        ));
        let buddy = match s.source_type {
            1 | 4 => None,
            // Direct callback: only with its flag set (0x08) and a UDP port.
            6 if s.crypt_options & 0x08 != 0 && s.udp_port != 0 => {
                direct_udp = Some(s.udp_port);
                None
            }
            // `KademliaSearchFile` for types 3 and 5: reached through its
            // buddy. Its IP only matches it when it calls.
            3 | 5 => match s.buddy_id {
                Some(id) if !s.buddy_ip.is_unspecified() && s.buddy_port != 0 => Some(BuddyRoute {
                    kad: SocketAddrV4::new(s.buddy_ip, s.buddy_port),
                    id,
                }),
                _ => return None,
            },
            // A type 7 with only the pointer route (aMule-org #2582): its
            // address is never dialled; its pointer names the buddy to ask
            // once it has one.
            7 if s.pointer => None,
            _ => return None,
        };
        let pointer_only = s.source_type == 7;
        Some(Endpoint {
            addr: SocketAddrV4::new(s.ip, s.tcp_port).into(),
            user_hash: Some(s.user_hash),
            crypt: s.crypt_options & 0x07,
            buddy,
            direct_udp,
            natt,
            utp: false,
            low_id: None,
            low_server: None,
            kad_pointer: ((buddy.is_some() || pointer_only) && s.pointer).then_some(s.ip),
        })
    }

    /// A source from source exchange; `None` for a LowID.
    pub fn from_exchange(s: &ExchangedSource) -> Option<Endpoint> {
        Self::from_exchange_as(s, |_| false)
    }

    /// [`Endpoint::from_exchange`], a LowID kept, named by its ID within
    /// 0.0.0.0/8 and bound to its server, when `keep` says that server can
    /// reach it (`ShouldKeepLowIdServerSource`).
    pub fn from_exchange_as(
        s: &ExchangedSource,
        keep: impl Fn(SocketAddr) -> bool,
    ) -> Option<Endpoint> {
        if s.is_low_id() && s.id != 0 && s.port != 0 && keep(SocketAddr::V4(s.server)) {
            return Some(Endpoint {
                addr: SocketAddrV4::new(Ipv4Addr::from(s.id), s.port).into(),
                user_hash: s.user_hash,
                crypt: s.crypt_options.unwrap_or(0) & 0x07,
                buddy: None,
                direct_udp: None,
                natt: None,
                utp: false,
                low_id: Some(s.id),
                low_server: Some(SocketAddr::V4(s.server)),
                kad_pointer: None,
            });
        }
        Some(Endpoint {
            addr: SocketAddrV4::new(s.ip()?, s.port).into(),
            user_hash: s.user_hash,
            crypt: s.crypt_options.unwrap_or(0) & 0x07,
            buddy: None,
            direct_udp: None,
            natt: None,
            utp: false,
            low_id: None,
            low_server: None,
            kad_pointer: None,
        })
    }
}

impl Endpoint {
    /// An Extended Source Exchange record (`AddExtendedSource`, aMule-org
    /// #2473), sanitized first: a HighID dialled on its ID; a LowID with
    /// its own IPv4 through its buddy, else by a direct callback, else
    /// through its server as [`Endpoint::from_exchange_as`] keeps one. A
    /// LowID named by nothing but its IPv6 or a buddy ID is not kept: a
    /// source is known by its IPv4 here.
    pub fn from_ext_record(
        r: &ed2k_peer::ext_sx::Record,
        filter_lan: bool,
        keep: impl Fn(SocketAddr) -> bool,
    ) -> Option<Endpoint> {
        let mut r = *r;
        let good = |ip: Ipv4Addr| is_good_ip(ip, filter_lan);
        // No third party's IPv6 is used.
        r.sanitize(good, |_| false);
        let crypt = r.connect_options.unwrap_or(0) & 0x07;
        let base = |addr: SocketAddrV4| Endpoint {
            addr: addr.into(),
            user_hash: r.user_hash,
            crypt,
            buddy: None,
            direct_udp: None,
            natt: None,
            utp: false,
            low_id: None,
            low_server: None,
            kad_pointer: None,
        };
        if r.port == 0 {
            return None;
        }
        if !r.is_low_id() {
            let ip = Ipv4Addr::from(r.ed2k_id().to_le_bytes());
            return Some(base(SocketAddrV4::new(ip, r.port)));
        }
        let own =
            (!r.callback_ip.is_unspecified()).then(|| SocketAddrV4::new(r.callback_ip, r.port));
        if let (Some(own), Some(id), false) = (own, r.buddy_id, r.buddy_ip.is_unspecified()) {
            return Some(Endpoint {
                buddy: Some(BuddyRoute {
                    kad: SocketAddrV4::new(r.buddy_ip, r.buddy_port),
                    // `CUInt128::ToByteArray` order.
                    id: ed2k_types::UInt128::from_be_bytes(id),
                }),
                ..base(own)
            });
        }
        if let (Some(own), true) = (own, r.has_direct_callback()) {
            return Some(Endpoint {
                direct_udp: Some(r.kad_port),
                ..base(own)
            });
        }
        let server = SocketAddr::V4(SocketAddrV4::new(r.server_ip, r.server_port));
        let classic = ExchangedSource {
            id: r.hybrid_id,
            port: r.port,
            server: SocketAddrV4::new(r.server_ip, r.server_port),
            user_hash: r.user_hash,
            crypt_options: r.connect_options,
        };
        (ed2k_peer::ext_sx::has_server_route(r.server_ip, r.server_port) && keep(server))
            .then(|| Endpoint::from_exchange_as(&classic, |_| true))
            .flatten()
    }
}

/// A source's rating and comment of a download (`SFileRating`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRating {
    pub user_name: String,
    pub file_name: String,
    /// 0 (none) to 5.
    pub rating: u8,
    pub comment: String,
}

/// `AddNote`: a Kad note added to a file's, newest first; one per
/// publisher (by Kad ID, or IP). Whether it was new.
pub fn add_note(notes: &mut Vec<NoteResult>, note: NoteResult) -> bool {
    if notes
        .iter()
        .any(|n| n.source == note.source || (!n.ip.is_unspecified() && n.ip == note.ip))
    {
        return false;
    }
    notes.insert(0, note);
    true
}

/// `GetKadNotesComments`: a file's Kad notes as comments, named by the
/// publisher's IP ("Kad user" without one), those `CommentFilter` catches
/// left out.
pub fn notes_comments<'a>(
    notes: &'a [NoteResult],
    filter: Option<&'a str>,
) -> impl Iterator<Item = FileRating> + 'a {
    notes
        .iter()
        .filter(move |n| {
            !filter.is_some_and(|words| crate::chat::contains_any_keyword(&n.comment, words))
        })
        .map(|n| FileRating {
            user_name: if n.ip.is_unspecified() {
                "Kad user".to_owned()
            } else {
                n.ip.to_string()
            },
            file_name: n.name.clone(),
            rating: n.rating,
            comment: n.comment.clone(),
        })
}

/// `OP_FILEDESC` (`ProcessMuleCommentPacket`): a rating (one above 5 taken
/// as none) and a comment with a 32-bit length, read safely, cut to
/// `MAXFILECOMMENTLEN` characters.
pub fn parse_file_desc(p: &Packet, unicode: bool) -> Option<(u8, String)> {
    use ed2k_types::ed2k::client_tcp::Extended;
    if p.protocol != ed2k_types::Protocol::Emule as u8 || p.opcode != Extended::FileDesc as u8 {
        return None;
    }
    let mut r = ed2k_codec::Reader::new(&p.payload);
    let rating = r.u8().ok()?;
    let comment = r
        .string(unicode, ed2k_codec::LenField::U32, true)
        .unwrap_or_default();
    Some((
        if rating > 5 { 0 } else { rating },
        comment
            .chars()
            .take(ed2k_types::ed2k::MAXFILECOMMENTLEN)
            .collect(),
    ))
}

/// `WriteBufferLimits::defaultMiB`: 128 MiB.
pub const DEFAULT_WRITE_BUFFER_LIMIT: u64 = 128 << 20;

/// `WriteToBuffer`'s early flush waits for this much of a file's data.
const EARLY_FLUSH_MIN: u64 = 10240;

/// The 40 s a server callback is waited for (`CONNECTION_TIMEOUT`,
/// `CServerCallbackRequests`).
pub const SERVER_CALLBACK_WAIT: Duration = Duration::from_secs(40);

/// Settings.
#[derive(Debug, Clone)]
pub struct QueueConfig {
    /// Our hello: user hash, ID, port, name and capabilities.
    pub ours: Hello,
    /// Where finished files go.
    pub incoming: PathBuf,
    /// Where the finished files of each category go, by index; an empty
    /// one, or a category not listed, means [`QueueConfig::incoming`].
    pub category_dirs: Vec<PathBuf>,
    /// Connections at once.
    pub max_connections: usize,
    /// `KadMaxServedBuddies`: firewalled nodes served as their Kad buddy.
    pub max_served_buddies: usize,
    /// New connections per tick (aMule: `MAXCONPER5SEC` in five seconds).
    pub max_new_per_tick: usize,
    /// `MaxConnectionsPerFiveSeconds`: connections opened in each five
    /// seconds, past which no more are until the next.
    pub max_conn_per_five: usize,
    /// Sources kept per file (`GetMaxSourcePerFile`).
    pub max_sources_per_file: usize,
    /// `StartNextFile`: a download completed, or cancelled while not
    /// paused, resumes a paused one ([`DownloadQueue::start_next_file`]).
    pub start_next_file: bool,
    /// `StartNextFileSameCat`: one in the same category first.
    pub start_next_same_cat: bool,
    /// `StartNextFileAlpha`: the first by name rather than by priority.
    pub start_next_alpha: bool,
    /// `ParanoidFiltering`: a peer connecting to us whose hello claims a
    /// HighID other than the address it comes from is hung up on.
    pub paranoid: bool,
    /// `PreviewPrio`: an archive's or a video's first and last parts are
    /// downloaded first.
    pub preview_prio: bool,
    /// `FileBufferSizePref` in bytes: each download writes to disk once
    /// this much is buffered.
    pub file_buffer: u64,
    /// `WriteBufferLimitMiB` in bytes: what all downloads together keep
    /// buffered before they flush early (an eighth of it) and stop asking
    /// for blocks (all of it, until half is left; `WriteBufferBudget`).
    pub write_buffer_limit: u64,
    /// `ICH`: a corrupt part hashed again after each write to it.
    pub ich: bool,
    /// `FilterComments` with `CommentFilter`: sources' comments holding
    /// any of these comma-separated keywords are not shown; none, all are.
    pub comment_filter: Option<String>,
    /// `AICHTrust`: the AICH root reported most is trusted, however few
    /// peers report it.
    pub aich_trust_every_hash: bool,
    /// `UseSrcSeeds`: a rare download's sources saved at shutdown
    /// ([`DownloadQueue::shutdown`]) and taken again at the next start
    /// ([`DownloadQueue::load_seeds`]).
    pub src_seeds: bool,
    /// `Endgame`: near the end of a file, a source out of blocks takes
    /// them from one less than half as fast.
    pub endgame: bool,
    /// `DropSlowSources`: a source out of blocks takes a slower one's at
    /// any point of the download, not only near its end.
    pub drop_slow_sources: bool,
    /// Before asking a source again (`GetSourceReaskTime`, 15 minutes);
    /// twice that for one with nothing we need.
    pub reask: Duration,
    /// Write buffered data and check parts at least this often.
    pub flush_every: Duration,
    /// The obfuscation preferences: when to obfuscate what we send a
    /// source, and which sources cannot be talked to.
    pub obfuscation: crate::obfuscation::Obfuscation,
    /// Drop LAN and loopback addresses (`FilterLanIPs`).
    pub filter_lan: bool,
    /// Sources and incoming peers the IP filter blocks are dropped.
    pub ip_filter: Option<Arc<AddressFilter>>,
    /// Native IPv6 sources are taken and dialled (aMule-org docs/IPv6.md:
    /// `AddressFamilies` 1 and a listener that takes IPv6, so no IPv4
    /// address set). Off, an IPv6 source is passed over.
    pub ipv6: bool,
    /// The server we are on, and whether it runs the LowID hole punch
    /// (`0x20000`): LowID sources of that server are asked to call us back
    /// while we are HighID, and punched to while we are LowID.
    pub server: Option<(SocketAddr, bool)>,
    /// Tests only: IPv6 sources outside the global unicast space (`::1`)
    /// are taken too.
    #[doc(hidden)]
    pub ipv6_any_scope: bool,
    /// Banned peers: neither taken as sources nor let in.
    pub bans: Arc<crate::bans::BanList>,
    /// How much space is free in the temp folder, checked before each
    /// write (`CheckFreeDiskSpace`); none, no check.
    pub free_space: Option<crate::part_file::FreeSpaceProbe>,
    /// `MinFreeDiskSpace` in bytes with `CheckDiskspace` on, else 0.
    pub min_free: u64,
    /// Our key, for secure identification.
    pub identity: Option<Arc<Identity>>,
    pub our_public_ip: Option<Ipv4Addr>,
    /// Others can connect to us (`!IsFirewalled`): firewalled Kad sources
    /// can be asked, through their buddy, to connect.
    pub reachable: bool,
    /// Kad found our UDP port open (`!IsFirewalledKadUDP`): while we are a
    /// LowID, a source's answer to a reask through its buddy gets in only
    /// then (aMule-org #2849).
    pub kad_udp_open: bool,
    /// Listed servers that take a NAT callback request from a client of
    /// another server (`SRV_UDPFLG_FOREIGN_NAT_CALLBACK`) and gave us their
    /// UDP key for our IP: their LowID sources are kept while we are
    /// firewalled, reached by the cross-server callback.
    pub foreign_servers: std::collections::HashSet<SocketAddr>,
    /// Listed ones of those whose key we lack: a LowID source of theirs is
    /// dropped, and their key wanted ([`Report::ServerKeyWanted`]).
    pub foreign_keyless: std::collections::HashSet<SocketAddr>,
    /// The NAT-T transports we serve (`ServedNatTTransports`): while we
    /// cannot be reached, a firewalled Kad source with a buddy is asked
    /// for a Kad buddy rendezvous over one of them.
    pub natt_transports: u8,
    /// We can send ed2k client UDP over IPv6: we advertise a global IPv6
    /// and our datagrams leave from it (aMule-org #2804).
    pub udp6: bool,
    /// Our server takes `OP_IPV6_CALLBACK_REQUEST` and its dial-back
    /// verified our IPv6: while we are LowID, a LowID source of it is
    /// asked to dial our IPv6 first (aMule-org #2620).
    pub ipv6_callback: bool,
    /// `/eMule/KadBuddyPointer`: a source whose record carried the pointer
    /// route has its pointer looked up once its buddies fail (aMule-org
    /// #2568).
    pub kad_buddy_pointer: bool,
}

impl QueueConfig {
    pub fn new(ours: Hello, incoming: PathBuf) -> Self {
        QueueConfig {
            ours,
            incoming,
            category_dirs: Vec::new(),
            max_connections: 50,
            max_served_buddies: crate::buddy::DEFAULT_MAX_SERVED,
            max_new_per_tick: 10,
            max_conn_per_five: 50,
            max_sources_per_file: 300,
            start_next_file: false,
            start_next_same_cat: false,
            start_next_alpha: false,
            paranoid: true,
            preview_prio: false,
            file_buffer: crate::part_file::DEFAULT_BUFFER_LIMIT,
            write_buffer_limit: DEFAULT_WRITE_BUFFER_LIMIT,
            ich: true,
            comment_filter: None,
            aich_trust_every_hash: false,
            src_seeds: false,
            endgame: true,
            drop_slow_sources: false,
            reask: Duration::from_secs(15 * 60),
            flush_every: Duration::from_secs(60),
            obfuscation: Default::default(),
            filter_lan: true,
            ip_filter: None,
            ipv6: false,
            server: None,
            ipv6_any_scope: false,
            bans: Arc::default(),
            free_space: None,
            min_free: 0,
            identity: None,
            our_public_ip: None,
            reachable: false,
            kad_udp_open: false,
            natt_transports: 0,
            foreign_servers: Default::default(),
            foreign_keyless: Default::default(),
            udp6: false,
            ipv6_callback: false,
            kad_buddy_pointer: true,
        }
    }
}

/// Something for the network layer, or news for the application.
#[derive(Debug)]
pub enum Action {
    /// Open a TCP connection; obfuscated for this user hash if given.
    Connect {
        conn: ConnId,
        addr: SocketAddr,
        obfuscate_for: Option<Md4Hash>,
    },
    /// [`Action::Connect`] over uTP, to this UDP endpoint.
    /// A NAT-T dial of `addr`, a UDP endpoint: over QUIC or uTP, as the
    /// transport choice goes (only one with the `peer`'s hash can use
    /// QUIC); uTP datagrams obfuscated with `obfuscate_for`.
    ConnectUtp {
        conn: ConnId,
        addr: SocketAddr,
        obfuscate_for: Option<Md4Hash>,
        peer: Option<Md4Hash>,
    },
    Send {
        conn: ConnId,
        packets: Vec<Packet>,
    },
    Close {
        conn: ConnId,
    },
    /// Send a datagram from our client UDP port.
    SendUdp(UdpOut),
    /// Send an ed2k client datagram to an IPv6 peer, from our advertised
    /// IPv6 (aMule-org #2804).
    SendUdp6(UdpOut6),
    Report(Report),
}

/// A client UDP datagram to send ([`ed2k_peer::udp`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpOut {
    pub to: SocketAddrV4,
    /// The plain datagram, protocol byte first.
    pub payload: Vec<u8>,
    /// Obfuscate it for this user hash (`ShouldReceiveCryptUDPPackets`).
    pub obfuscate_for: Option<Md4Hash>,
}

/// An ed2k client datagram for an IPv6 peer (aMule-org #2804): keyed with
/// the peer's hash and our IPv6 (eMuleQt's 35-byte key) when given, and
/// never plain under "require obfuscation".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpOut6 {
    pub to: std::net::SocketAddrV6,
    /// The plain datagram, protocol byte first.
    pub payload: Vec<u8>,
    pub obfuscate_for: Option<Md4Hash>,
}

/// A browsed peer's files, as a search answer gives them, each with the
/// folder it listed it in (empty when it listed them all at once).
#[derive(Debug, Clone, PartialEq)]
pub struct BrowsedFiles(pub Vec<(String, ed2k_server::SearchResult)>);

// Compared only in tests; its tags hold no floats in practice.
impl Eq for BrowsedFiles {}

/// What happened, for the application to show or log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// A source's hello (`UpdateClientMeta`): what it tells, for its
    /// history in `clients.met`; `count_session` the first time this
    /// source is met.
    PeerMet {
        user: Md4Hash,
        meta: crate::credits::MetaUpdate,
        count_session: bool,
        /// The connection the hello came on: its obfuscation settles
        /// `meta`'s.
        conn: ConnId,
    },
    /// The server a source's hello says it is connected to, for the
    /// server list (`AddServersFromClient`).
    PeerServer(SocketAddrV4),
    /// A peer said hello, a source or one we upload to: who it is and
    /// where, so a friend's record can follow it (`CFriend::LinkClient`).
    PeerHello {
        user: Md4Hash,
        name: String,
        ip: IpAddr,
        port: u16,
    },
    /// A peer's shared files, as it listed them when we browsed it
    /// (`OP_ASKSHAREDFILESANSWER`, `ProcessSharedFileList`).
    Browsed {
        /// The browse, as [`crate::downloader::Command::Browse`] named it.
        id: u32,
        user: Md4Hash,
        name: String,
        addr: SocketAddr,
        files: BrowsedFiles,
    },
    /// A browse that got no list: refused (`OP_ASKSHAREDDENIEDANS`), or
    /// the connection went first.
    BrowseFailed {
        id: u32,
        why: String,
    },
    /// A hello, or the answer to ours, over IPv6 (aMule-org docs/IPv6.md):
    /// `inbound` when the peer dialled us (an inbound hello is the proof we
    /// are reachable), and the IPv6 it says it sees us at
    /// (`CT_MOD_YOUR_IP`), for [`crate::ipv6_advert::Corroboration`].
    Ipv6Hello {
        peer: IpAddr,
        inbound: bool,
        your_ip: Option<std::net::Ipv6Addr>,
    },
    /// A uTP stream came up, dialled or taken, with this peer endpoint.
    UtpConnected {
        peer: SocketAddr,
    },
    /// A LowID source of our server is due: ask the server for a punch
    /// (`OP_LOWID_HOLEPUNCH_REQUEST`).
    HolePunchRequest {
        low_id: u32,
    },
    /// A firewalled Kad source with a buddy is due while we cannot be
    /// reached: ask it for a Kad buddy rendezvous, through `buddy` (its IP
    /// and Kad port), punching it at `udp`.
    KadRendezvous {
        user_hash: Md4Hash,
        udp: SocketAddrV4,
        crypt: u8,
        buddy: SocketAddrV4,
        buddy_id: [u8; 16],
        file: Md4Hash,
    },
    /// Look up the Kad buddy pointer of this source (`FINDPOINTER`,
    /// aMule-org #2568): its buddies left a callback unanswered. Each
    /// record the lookup returns goes to [`DownloadQueue::kad_pointer_record`],
    /// its end to [`DownloadQueue::kad_pointer_done`].
    FindKadPointer {
        user_hash: Md4Hash,
    },
    /// A LowID source of another listed server is due: ask that server
    /// for a cross-server callback (`OP_NAT_CALLBACKREQUEST`, requester ID
    /// 0); `user_hash` and `crypt` as source exchange gave them.
    CrossServerRequest {
        low_id: u32,
        server: SocketAddr,
        user_hash: Option<Md4Hash>,
        crypt: u8,
    },
    /// A LowID source of this listed server came while we lack its UDP
    /// key: recover it (`RecoverServerKeyUDP`), so later ones are kept.
    ServerKeyWanted {
        server: SocketAddr,
    },
    /// A type 6 Kad source is due while we cannot be reached and both
    /// serve `transports`: ask it directly (`OP_DIRECTCALLBACKREQ` with
    /// those bits) to punch and take our NAT-T stream.
    DirectNatt {
        user_hash: Md4Hash,
        udp: SocketAddrV4,
        crypt: u8,
        transports: u8,
    },
    /// A requester asked us directly for a NAT-T stream
    /// (`OP_DIRECTCALLBACKREQ` with NAT-T bits we serve, while we are
    /// firewalled): punch it; it dials.
    DirectNattRequest {
        from: SocketAddrV4,
        user_hash: Md4Hash,
        connect_options: u8,
    },
    /// A direct callback request (`OP_DIRECTCALLBACKREQ`) declared NAT-T
    /// bits, none of them one we serve: answered as the stock one, and
    /// counted (`EDirectCallback::NoSharedTransport`, aMule-org #2765).
    DirectNattNoSharedTransport,
    /// Our Kad buddy forwarded a rendezvous request: the requester at
    /// `from` will dial us over a NAT-T transport.
    Rendezvous {
        from: SocketAddrV4,
        request: ed2k_peer::natt::Rendezvous,
    },
    /// A LowID source of our server connected to us, named by its ID: what
    /// we asked the server to reach it with is answered.
    LowIdConnected {
        low_id: u32,
    },
    /// A LowID source of our server is due while we are HighID: ask the
    /// server to have it connect to us (`OP_CALLBACKREQUEST`).
    CallbackRequest {
        low_id: u32,
    },
    /// A LowID source of our server is due while we are LowID and the
    /// server's IPv6 callback is ours: ask it to have the source dial our
    /// IPv6 (`OP_IPV6_CALLBACK_REQUEST`, aMule-org #2620).
    Ipv6CallbackRequest {
        low_id: u32,
    },
    /// A chat message that got through the filters (`ProcessChatMessage`).
    ChatMessage {
        user: Md4Hash,
        name: String,
        addr: SocketAddr,
        text: String,
    },
    /// A peer we wrote to sent a captcha to solve (`AddCaptchaChallenge`):
    /// the BMP.
    ChatCaptcha {
        user: Md4Hash,
        image: Vec<u8>,
    },
    /// And told how our answer went (`AddCaptchaResult`): 0 solved, 1
    /// wrong, 2 wrong and no more tries.
    ChatCaptchaResult {
        user: Md4Hash,
        status: u8,
    },
    /// A shared file is due to be checked again (`MaybeScheduleVerification`,
    /// `SharedFileReverifyDays`): the application runs "Verify Local Data".
    VerifyDue(Md4Hash),
    SourceAdded {
        file: Md4Hash,
        addr: SocketAddr,
        origin: Origin,
    },
    /// A source found and not taken (`LogDroppedSource`): the file is
    /// stopped, it is on a dead source list, its encryption settings
    /// do not match ours, its address is invalid, filtered or ours
    /// (aMule-org #2314).
    SourceRefused {
        file: Md4Hash,
        addr: SocketAddr,
        why: &'static str,
    },
    /// A source dropped: the reason in words.
    SourceDropped {
        file: Md4Hash,
        addr: SocketAddr,
        why: String,
    },
    Queued {
        file: Md4Hash,
        addr: SocketAddr,
        rank: Option<u32>,
    },
    DownloadStarted {
        file: Md4Hash,
        addr: SocketAddr,
    },
    PartVerified {
        file: Md4Hash,
        part: u16,
    },
    PartCorrupt {
        file: Md4Hash,
        part: u16,
    },
    AichRecovered {
        file: Md4Hash,
        part: u16,
        bytes: u64,
    },
    /// ICH took a corrupt part as it stood once it hashed right; `bytes`
    /// did not need downloading again.
    IchRecovered {
        file: Md4Hash,
        part: u16,
        bytes: u64,
    },
    Identified {
        addr: SocketAddr,
        passed: bool,
    },
    /// The file is complete and at this path.
    Completed {
        file: Md4Hash,
        path: PathBuf,
    },
    /// `StartNextFile`: this paused download was resumed because another
    /// completed or was cancelled.
    NextStarted {
        file: Md4Hash,
    },
    /// `PauseFile(true)`: paused for want of disk space.
    OutOfDiskSpace {
        file: Md4Hash,
    },
    /// Resumed once there was disk space for it again.
    DiskSpaceAgain {
        file: Md4Hash,
    },
    /// The file failed its final check; the named parts are missing again.
    CompletionFailed {
        file: Md4Hash,
        corrupt: Vec<u16>,
    },
    FileError {
        file: Md4Hash,
        error: String,
    },
    /// The corruption black box's finding on a sender of corrupt data for
    /// the file (`EvaluateData`).
    CorruptSender {
        file: Md4Hash,
        verdict: crate::black_box::Verdict,
    },
    /// The finished file could not be moved out of the temp folder
    /// (`CompleteFileEnded` with an error): it stays a download.
    CompletionError {
        file: Md4Hash,
        error: String,
    },
    /// A peer got an upload slot for a file of ours.
    UploadStarted {
        user: Md4Hash,
        file: Md4Hash,
    },
    /// `OP_KAD_FWTCPCHECK_ACK` came from a peer at `ip`: for Kad's firewall
    /// check (`ed2k_kad::Kad::firewall_ack`). The downloader reports it.
    KadFirewallAck {
        ip: Ipv4Addr,
    },
    /// A peer's chat message, or that it was filtered: a line for the log
    /// ([`crate::chat`]).
    Chat(String),
    /// Any other line aMule writes to its log (a peer browsing our shares).
    Log(String),
    /// Two /16s of peers agree on our public IP, which we knew none of
    /// (aMule-org #2573): it is ours from now on (`SetPublicIP`).
    PublicIpAgreed(Ipv4Addr),
    /// Every buddy slot we serve is taken or offered (`true`), or one is
    /// free again: Kad makes buddy offers only while one is
    /// ([`crate::buddy`], aMule-org #2457).
    BuddySlotsFull(bool),
    /// Every buddy slot not kept for NAT-T nodes is taken (`true`), or one
    /// is free again: Kad offers then only to a node whose request declares
    /// a NAT-T transport (aMule-org #2608).
    BuddyOpenSlotsFull(bool),
    /// A peer we upload to asked for other sources of `file` (SX1 when
    /// `version` is 0): [`DownloadQueue::answer_sources`] answers it.
    SourcesWanted {
        conn: ConnId,
        user: Md4Hash,
        file: Md4Hash,
        version: u8,
        peer_sx2: bool,
        peer_sx1: u8,
        /// Its hello's `CT_MOD_MISCOPTIONS`: Extended Source Exchange and
        /// NAT-T.
        peer_mod_misc: u32,
        /// The parts it has of the file, when it said.
        up_parts: Option<PartStatus>,
    },
    /// The addresses we serve as a buddy or have offered to, and the node
    /// at each: Kad offers no other node there (aMule-org #2457).
    BuddyIpsTaken(Vec<(Ipv4Addr, Md4Hash, bool)>),
    /// We pinged our own buddy (every 10 min): a served node's refresh is
    /// due with it (aMule-org #2457).
    OwnBuddyPinged,
    /// A Kad buddy link is up ([`crate::buddy`]): ours (we are firewalled),
    /// or one we serve.
    BuddyLinked {
        addr: SocketAddr,
        /// Our buddy's Kad port (0 for one we serve).
        kad_port: u16,
        serving: bool,
    },
    /// A UDP firewall test over TCP ended without its answer having been
    /// seen here (Kad reads the answer itself): `cancelled` when the request
    /// never went out ([`crate::udp_check`]).
    UdpCheckEnded {
        ip: Ipv4Addr,
        cancelled: bool,
    },
    /// A peer asked us to test its UDP ports (`OP_FWCHECKUDPREQ`): for Kad
    /// to answer. `known`: it is one of our sources, so the test would
    /// prove nothing.
    UdpCheckRequested {
        ip: Ipv4Addr,
        internal: u16,
        external: u16,
        key: u32,
        known: bool,
    },
    /// A Kad buddy link ended.
    /// A callback request or reask came for a buddy we served that left
    /// `left_secs` ago (aMule-org #2443).
    BuddyRelayForDeparted {
        addr: SocketAddrV4,
        what: &'static str,
        left_secs: u64,
    },
    BuddyLost {
        addr: SocketAddr,
        serving: bool,
        why: String,
        /// Our own, and it never came up: the node offering it is not
        /// asked again for an hour (aMule-org #2238).
        failed: bool,
    },
}

/// How a source is contacted (`EContactRouteReport`, aMule-org #2495),
/// packed in one byte as `EC_TAG_CLIENT_CONTACT_ROUTE` carries it: the
/// route in bits 0-3, then its flags.
pub mod contact_route {
    pub const NONE: u8 = 0;
    pub const DIAL: u8 = 1;
    pub const DIRECT_UDP_CALLBACK: u8 = 2;
    pub const SERVER_CALLBACK: u8 = 3;
    pub const KAD_BUDDY: u8 = 4;
    /// A callback through the source's own server, not ours.
    pub const FOREIGN_SERVER_CALLBACK: u8 = 5;
    pub const SERVER_HOLE_PUNCH: u8 = 6;
    /// A NAT-T rendezvous, while both ends are firewalled.
    pub const NATT: u8 = 7;
    pub const ROUTE_MASK: u8 = 0x0f;
    /// The route comes from a record no hello has proved.
    pub const UNPROVEN: u8 = 1 << 4;
    /// The route is the one kept for when the others failed.
    pub const FALLBACK: u8 = 1 << 5;
    /// A dial to the peer's IPv6.
    pub const IPV6: u8 = 1 << 6;
}

/// How a source's current or last connection came about
/// (`EConnectionRoute`, aMule-org #2561), packed in one byte as
/// `EC_TAG_CLIENT_CONNECTION_ROUTE` carries it: the route in bits 0-3,
/// the transport in bits 4-5, then IPv6.
pub mod connection_route {
    pub const NONE: u8 = 0;
    pub const DIAL: u8 = 1;
    /// The peer dialled us unasked.
    pub const INBOUND: u8 = 2;
    pub const SERVER_CALLBACK: u8 = 3;
    pub const KAD_BUDDY_CALLBACK: u8 = 4;
    pub const DIRECT_UDP_CALLBACK: u8 = 5;
    pub const FOREIGN_SERVER_CALLBACK: u8 = 6;
    pub const SERVER_HOLE_PUNCH: u8 = 7;
    pub const NATT_CALLBACK: u8 = 8;
    /// Our answers to the peer's callback requests.
    pub const ANSWERED_SERVER_CALLBACK: u8 = 9;
    pub const ANSWERED_KAD_CALLBACK: u8 = 10;
    pub const ANSWERED_DIRECT_CALLBACK: u8 = 11;
    pub const ANSWERED_NATT_CALLBACK: u8 = 12;
    /// A rendezvous we asked the peer's Kad buddy for, whichever side
    /// dialled; the peer's, which our buddy forwarded.
    pub const KAD_BUDDY_RENDEZVOUS: u8 = 13;
    pub const ANSWERED_KAD_BUDDY_RENDEZVOUS: u8 = 14;
    pub const ROUTE_MASK: u8 = 0x0f;
    /// The transport, bits 4-5: TCP (0), uTP, QUIC.
    pub const UTP: u8 = 1 << 4;
    pub const QUIC: u8 = 2 << 4;
    pub const TRANSPORT_MASK: u8 = 0x30;
    pub const IPV6: u8 = 1 << 6;

    /// `IsNatTraversalConnection` (aMule-org #2957): a rendezvous (a
    /// foreign-server NAT callback, a server hole punch, a NAT callback
    /// either way, a Kad buddy rendezvous either way), or a direct UDP
    /// callback over uTP or QUIC.
    pub fn is_nat_traversal(packed: u8) -> bool {
        match packed & ROUTE_MASK {
            FOREIGN_SERVER_CALLBACK
            | SERVER_HOLE_PUNCH
            | NATT_CALLBACK
            | ANSWERED_NATT_CALLBACK
            | KAD_BUDDY_RENDEZVOUS
            | ANSWERED_KAD_BUDDY_RENDEZVOUS => true,
            DIRECT_UDP_CALLBACK | ANSWERED_DIRECT_CALLBACK => packed & TRANSPORT_MASK != 0,
            _ => false,
        }
    }

    /// The connection that answers a contact asked on `contact`
    /// ([`super::contact_route`]).
    pub fn answering(contact: u8) -> u8 {
        use super::contact_route as c;
        match contact & c::ROUTE_MASK {
            c::DIRECT_UDP_CALLBACK => DIRECT_UDP_CALLBACK,
            c::SERVER_CALLBACK => SERVER_CALLBACK,
            c::KAD_BUDDY => KAD_BUDDY_CALLBACK,
            c::FOREIGN_SERVER_CALLBACK => FOREIGN_SERVER_CALLBACK,
            c::SERVER_HOLE_PUNCH => SERVER_HOLE_PUNCH,
            c::NATT => NATT_CALLBACK,
            _ => INBOUND,
        }
    }
}

/// Where a source stands (`EDownloadState`, simplified).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceState {
    /// Not asked yet, or due to be asked again.
    Idle,
    Connecting,
    /// Connected; the session says the rest.
    Connected,
    /// In the source's upload queue (`DS_ONQUEUE`).
    OnQueue,
    /// It has nothing we need (`DS_NONEEDEDPARTS`).
    NoNeededParts,
}

impl Source {
    /// A contact goes out on `route` ([`contact_route`]), with the flags
    /// it takes from what is known of the source (aMule-org #2495).
    fn set_route(&mut self, route: u8, now: Instant) {
        let mut r = route;
        // Only a dial goes to an address a hello proves; the others come
        // from a source record.
        if route != contact_route::DIAL && self.hello.is_none() {
            r |= contact_route::UNPROVEN;
        }
        if route == contact_route::KAD_BUDDY && self.on_fallback {
            r |= contact_route::FALLBACK;
        }
        if route == contact_route::DIAL && self.endpoint.addr.is_ipv6() {
            r |= contact_route::IPV6;
        }
        self.route = r;
        self.route_at = Some(now);
    }
}

#[derive(Debug)]
struct Source {
    file: Md4Hash,
    endpoint: Endpoint,
    origin: Origin,
    /// Every channel it was seen on, one [`Origin::bit`] each: a copy
    /// from another channel merges into this one, which keeps its own
    /// `origin` (aMule-org #2497).
    origins: u16,
    state: SourceState,
    conn: Option<ConnId>,
    last_asked: Option<Instant>,
    /// `m_lastPartAsked`
    last_part: Option<u16>,
    /// The parts counted in the file's frequencies.
    parts: Option<PartStatus>,
    /// Kept after a disconnect, for a callback (`accepted` with `queued`).
    queued_parts: Option<PartStatus>,
    complete: bool,
    aich_root: Option<AichHash>,
    /// When it was last asked for sources (aMule-org #3026: not answered).
    last_sources_asked_peer: Option<Instant>,
    /// Its client UDP port and UDP version, from its hello.
    udp: Option<(u16, u8)>,
    /// `m_metaSessionCounted`: its visit counted in its history.
    meta_counted: bool,
    /// Obfuscate datagrams to it (`ShouldReceiveCryptUDPPackets`).
    crypt_udp: bool,
    /// A callback through its buddy went unasked-for (no connection came):
    /// the next goes with the buddy ID in the other layout
    /// (`NextBuddyIdUsesAmuleLayout`).
    callback_unanswered: bool,
    /// Kad callbacks sent in this round: each layout of the buddy, then of
    /// the fallback, one after the other (aMule-org #2553).
    callback_round: u8,
    callback_other_layout: bool,
    /// Another buddy address a later Kad result gave (aMule-org #2462):
    /// tried once callbacks through the one kept went unanswered in both
    /// layouts. The buddy ID stays over a buddy change, and nodes the
    /// republish missed keep the old address for hours, so the last result
    /// does not replace a working route.
    fallback_buddy: Option<BuddyRoute>,
    /// A callback through its route went unanswered since it was last
    /// reached ([`RouteStats::reached_after_failure`]).
    route_failed: bool,
    /// The route of the contact in flight, or of the last one tried
    /// ([`contact_route`]), and when it went out (aMule-org #2495).
    route: u8,
    route_at: Option<Instant>,
    /// The buddy in use is the one that was the fallback.
    on_fallback: bool,
    /// Our server refused a callback to it: its Kad buddy is asked
    /// instead, until it is reached (aMule-org #2469).
    server_route_failed: bool,
    /// How its current or last connection came about
    /// ([`connection_route`]).
    connection: u8,
    /// Hole punch rounds asked for a LowID source without a connection
    /// (`SourceRetryPolicy::LowToLowRoundDelay`).
    punch_rounds: u32,
    /// A round held back is due again then, whatever the reask.
    retry_at: Option<Instant>,
    /// It waits for its buddy pointer lookup (aMule-org #2568), and where
    /// it is in the buddies the pointer names this round.
    pointer_waiting: bool,
    pointer_next: u8,
    /// Lookups in a row its pointer gave no buddy, for a source with no
    /// route but its pointer (aMule-org #2582).
    pointer_misses: u8,
    /// It was last asked through a buddy its pointer named, until it
    /// calls back (`m_kadPointerBuddyAsked`).
    pointer_asked: bool,
    /// A hole punch round went out for it while both sides are LowID and
    /// it has a Kad buddy: once its answer window is over, the round goes
    /// on to the Kad rendezvous (aMule-org #2656).
    rendezvous_after_punch: bool,
    /// A UDP reask went out unanswered (`m_bUDPPending`).
    udp_pending: bool,
    /// The connection in flight dials the IPv6 its hello advertised, not
    /// the address it is known by ([`DownloadQueue::advertised_dial`]).
    v6_dial: bool,
    /// Such a dial never brought a hello: it is dialled at the address it
    /// is known by from now on (aMule-org #1872).
    v6_unanswered: bool,
    /// The UDP reask in flight went to the IPv6 its hello advertised
    /// ([`DownloadQueue::reask_alias`]).
    reask_alias: bool,
    /// One there went unanswered: the next goes the other way, if there is
    /// one (aMule-org #2827).
    alias_missed: bool,
    /// It said its queue is full (`IsRemoteQueueFull`).
    remote_queue_full: bool,
    /// What it calls the file (`GetClientFilename`, from its file name
    /// answer).
    file_name: Option<String>,
    /// Its rating of the file and its comment (`OP_FILEDESC`,
    /// `ProcessMuleCommentPacket`).
    rating: u8,
    comment: String,
    /// Its hello, kept after the connection closes.
    hello: Option<Box<Hello>>,
    /// Its place in its upload queue, as it last told it
    /// (`m_nRemoteQueueRank`).
    remote_rank: Option<u16>,
    /// The file data it sent us (`m_nTransferredDown`).
    received: u64,
    /// The part of the last block it sent us (`m_lastDownloadingPart`).
    last_downloading_part: u16,
    /// Its rank before the last it told (`m_nOldRemoteQueueRank`).
    old_remote_rank: Option<u16>,
    /// The peer was swapped away from this file: not swapped back to it
    /// before then (`m_A4AF_list[file].timestamp`, `PURGESOURCESWAPSTOP`).
    swap_suspended_until: Option<Instant>,
}

/// A Kad callback request to the same buddy IP within a round goes this
/// long after the last: eMule's Kad flood protection drops a second one
/// within a minute (aMule-org #2553).
const CALLBACK_RETRY_SAME_IP: Duration = Duration::from_secs(65);
/// How long an `OP_FILENOTFOUND` from a source we sent our crypt fields
/// (`0xAD`) answers that, not a reask (`KadCallbackCrypt::SentReasks`,
/// aMule-org #2952); and the most such sends kept.
const CALLBACK_CRYPT_ANSWER: Duration = Duration::from_secs(30);
const CALLBACK_CRYPT_SENT_MAX: usize = 64;

/// `PURGESOURCESWAPSTOP`: how long a peer swapped away from a file is not
/// swapped back to it.
pub const SWAP_SUSPENSION: Duration = Duration::from_secs(15 * 60);

/// A queued source is reasked over UDP this long before its TCP reask is
/// due, giving UDP a chance to answer first (`CPartFile::Process`).
pub const UDP_REASK_EARLY: Duration = Duration::from_secs(20);

/// How long an IPv6 server callback has to bring the source before the
/// IPv4 steps of the round (`kIPv6CallbackAnswerMs`).
pub const IPV6_CALLBACK_ANSWER: Duration = Duration::from_secs(10);

/// How long a hole punch round of a LowID source with a Kad buddy has to
/// bring it before its buddy is asked for the rendezvous
/// (`MayRetryKadRendezvous`, the punch's answer window, aMule-org #2656).
pub const PUNCH_ANSWER_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Conn {
    /// `None` for an incoming connection not matched to a source yet.
    source: Option<u64>,
    session: Option<Session>,
}

#[derive(Debug)]
struct FileEntry {
    file: PartFile,
    /// Sources were last asked for (`SetLastAnsweredTimeTimeout`).
    last_sources_asked: Option<Instant>,
    done: bool,
    /// `m_stopped`: no sources are kept or taken. A file loaded paused is
    /// stopped, as aMule loads it.
    stopped: bool,
    /// `m_is_A4AF_auto`, and when it last pulled sources over.
    a4af_auto: bool,
    last_a4af_check: Option<Instant>,
    /// Its place in the queue (`m_filelist`'s order): earlier, smaller.
    order: u64,
    /// `m_insufficient`: paused for want of disk space, resumed once
    /// there is room again.
    insufficient: bool,
    /// `m_kadNotes`: others' notes a Kad notes search found, newest first.
    kad_notes: Vec<NoteResult>,
    /// `IsKadCommentSearchRunning`.
    kad_notes_searching: bool,
}

/// One file's progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProgress {
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    /// Bytes present.
    pub completed: u64,
    pub sources: usize,
    /// Sources whose upload queue we are in.
    pub queued: usize,
    /// Sources connected now, and those sending data.
    pub connected: usize,
    pub downloading: usize,
    pub done: bool,
    pub paused: bool,
    /// `IsStopped`.
    pub stopped: bool,
    /// `GetInsufficient`: paused for want of disk space.
    pub insufficient: bool,
    pub status: crate::part_file::Status,
    /// Bytes received for it, counting those thrown away (`GetTransferred`).
    pub transferred: u64,
    /// The `.part.met` file name, without `.met` (`NNN.part`).
    pub part_met_name: String,
    /// `PR_*`, and whether it is chosen automatically.
    pub priority: u32,
    pub auto_priority: bool,
    /// The upload priority, as shared while downloading.
    pub up_priority: u32,
    pub auto_up_priority: bool,
    pub category: u32,
    /// Unix time a complete source was last seen.
    pub last_seen_complete: u32,
    pub lost_to_corruption: u64,
    /// Parts ICH recovered (`m_iTotalPacketsSavedDueToICH`).
    pub saved_by_ich: u32,
    /// The sources' ratings and comments, those `CommentFilter` catches
    /// left out (`GetShownRatingAndComments`).
    pub comments: Vec<FileRating>,
    /// A Kad notes search for it is running (`IsKadCommentSearchRunning`).
    pub kad_comment_searching: bool,
    /// Bytes compressed blocks saved (`GetGainDueToCompression`).
    pub gained_by_compression: u64,
    /// When data last came in, unix time (`GetLastChangeDatetime`), and
    /// the seconds spent downloading (`GetDlActiveTime`).
    pub last_changed: u32,
    pub dl_active_time: u32,
    /// The missing ranges, inclusive.
    pub gaps: Vec<(u64, u64)>,
    /// The blocks being downloaded, inclusive.
    pub requested: Vec<(u64, u64)>,
    /// How many sources have each part.
    pub part_frequency: Vec<u16>,
    /// What its sources call it, and how many of them do, by name.
    pub source_names: Vec<(String, u32)>,
    /// Its sources whose peer is being asked for another file (A4AF).
    pub a4af: usize,
    /// `IsA4AFAuto`.
    pub a4af_auto: bool,
}

/// A source's peer as the client list shows it (the download side of
/// `CUpDownClient`): one per peer, for the file it is asked for
/// (`GetRequestFile`), with the other files it is a source of (its A4AF
/// files, `m_A4AF_list`).
#[derive(Debug, Clone, PartialEq)]
pub struct SourcePeer {
    pub addr: SocketAddr,
    pub user_hash: Option<Md4Hash>,
    /// Its hello, once one was heard.
    pub hello: Option<Hello>,
    pub origin: Origin,
    /// Every channel it was seen on ([`Origin::bit`]s).
    pub origins: u16,
    /// The file it is asked for.
    pub file: Md4Hash,
    /// The other files it is a source of.
    pub a4af: Vec<Md4Hash>,
    pub state: SourceState,
    /// Its connection's session state, while connected.
    pub session: Option<State>,
    /// `GetRemoteQueueRank`, `IsRemoteQueueFull`.
    pub remote_rank: Option<u16>,
    pub remote_queue_full: bool,
    /// Whether it has each part of the asked file (`GetPartStatus`), once
    /// it said.
    pub parts: Option<Vec<bool>>,
    /// What it calls the asked file (`GetClientFilename`).
    pub file_name: Option<String>,
    /// The file data it sent us (`GetTransferredDown`).
    pub transferred_down: u64,
    /// The part of the last block it sent us (`GetLastDownloadingPart`),
    /// and of the first block asked of it in another part, 0xffff for
    /// none (`GetNextRequestedPart`).
    pub last_downloading_part: u16,
    pub next_requested_part: u16,
    /// Its rank before the last it told (`GetOldRemoteQueueRank`).
    pub old_remote_rank: Option<u16>,
    /// Its OS, as it told it this connection (`GetClientOSInfo`).
    pub os_info: Option<String>,
    /// Its connection, while it has one, and whether that came up
    /// obfuscated (filled in by the downloader, which owns connections).
    pub conn: Option<ConnId>,
    pub obfuscated: bool,
    /// When it is asked next, while it waits for that (`GetNextAskTime`,
    /// aMule-org #2551): due, and its uploader's budget allowing.
    pub next_ask: Option<Instant>,
    /// The route of its contact in flight, or of the last one tried
    /// ([`contact_route`], aMule-org #2495).
    pub contact_route: u8,
    /// When that contact went out.
    pub contact_at: Option<Instant>,
    /// How its current or last connection came about
    /// ([`connection_route`], aMule-org #2561).
    pub connection_route: u8,
}

impl SourcePeer {
    /// A callback asked of it is still awaited at `now`: within the 40 s
    /// a callback is waited for, with no connection yet (aMule-org #2495).
    pub fn awaiting_callback(&self, now: Instant) -> bool {
        self.conn.is_none()
            && self.state == SourceState::Idle
            && !matches!(
                self.contact_route & contact_route::ROUTE_MASK,
                contact_route::NONE | contact_route::DIAL
            )
            && self.contact_at.is_some_and(|t| {
                now.saturating_duration_since(t) < ed2k_types::ed2k::CONNECTION_TIMEOUT
            })
    }
}

/// `GetNextRequestedPart`: the part of the first pending block that is not
/// the last downloading one, else of the last pending block; 0xffff with
/// none pending.
pub fn next_requested_part(pending: &[u16], last_downloading: u16) -> u16 {
    let mut part = 0xffff;
    for &p in pending {
        part = p;
        if p != last_downloading {
            break;
        }
    }
    part
}

/// Download statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub received: u64,
    pub connections: usize,
    pub sources: usize,
    /// The sources by where they were found (`AddSourceOrigin`): server,
    /// Kad, source exchange, given by hand (a link), source seeds.
    pub by_origin: [usize; 5],
    /// Sources this session that turned up on a channel beyond the one
    /// they were first seen on (aMule-org #2501, `AdoptSourceOrigins`).
    pub gained_origin: u64,
    /// The source requests peers sent us this session.
    pub sx: SxStats,
    /// IPv6 dials, hellos and server sources (aMule-org #2477).
    pub ipv6: Ipv6Stats,
    /// How sources were reached when a contact route failed, and what
    /// copies merged in brought (aMule-org #2491).
    pub routes: RouteStats,
    /// Our lookups of sources' buddy pointers (aMule-org #2582).
    pub pointer: PointerStats,
    /// The payload received, by connection ([`crate::statistics::SessionTraffic`]).
    pub traffic_down: crate::statistics::SessionTraffic,
    /// And sent: the uploader's, filled in by the downloader (zero here).
    pub traffic_up: crate::statistics::SessionTraffic,
}

/// The statistics' Source Contact Routes (Session) node (aMule-org #2491).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteStats {
    /// The fallback buddy tried once callbacks through the first went
    /// unanswered in both layouts.
    pub next_route: u64,
    /// Sources that connected after a callback through their route went
    /// unanswered.
    pub reached_after_failure: u64,
    /// Copies of a known source that gave it a route it lacked (a buddy,
    /// a direct callback, a NAT-T route).
    pub merge_took_route: u64,
    /// Copies whose other buddy was kept only as a fallback.
    pub merge_kept_fallback: u64,
}

/// The statistics' Kad Buddy Pointer node, its session counters
/// (`EKadPointerEvent`, aMule-org #2582): our lookups of other sources'
/// pointers, and the sources reached through one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PointerStats {
    /// Lookups started.
    pub lookups: u64,
    /// Lookups that ended with a buddy, and with none.
    pub found: u64,
    pub missed: u64,
    /// Lookups not started, as many as may run at once already did.
    pub busy: u64,
    /// Sources that called back once asked through a buddy their pointer
    /// named.
    pub reached: u64,
}

/// The session's IPv6 figures under Diagnostics, `IPv6 (Session)`
/// (aMule-org #2477).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ipv6Stats {
    /// TCP dials to a peer's IPv6 address.
    pub dials: u64,
    /// Of those, the ones whose hellos completed.
    pub dials_answered: u64,
    /// And the ones that closed before.
    pub dials_unanswered: u64,
    /// Inbound hellos over IPv6 from outside our /48: the proof we are
    /// reachable.
    pub inbound_hellos: u64,
    /// Hellos with an IPv6 address (`CT_MOD_IP_V6`).
    pub hellos_with_address: u64,
    /// IPv6 source records from servers taken, and dropped as unusable or
    /// IP-filtered.
    pub server_sources_accepted: u64,
    pub server_sources_ignored: u64,
}

/// The source requests peers sent us, and what they got (aMule-org #2500,
/// the statistics' Source Exchange node).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SxStats {
    /// Received, whatever they got.
    pub requests: u64,
    /// Answered with sources.
    pub answered: u64,
    /// Not answered: asked again too soon.
    pub too_soon: u64,
    /// Not answered: no source worth passing on.
    pub no_sources: u64,
    /// Not answered: a file we do not download.
    pub unknown_file: u64,
    /// Not answered: an SX1 request from a peer without SX1.
    pub unsupported: u64,
    /// The sources sent, in all.
    pub sources_sent: u64,
    /// The answers in the extended format (ExtSX), and their sources.
    pub extended_answers: u64,
    pub extended_sources: u64,
    /// LowID sources sent with a buddy route.
    pub low_id_buddy_sources: u64,
}

/// The queue.
#[derive(Debug)]
pub struct DownloadQueue {
    config: QueueConfig,
    /// Peers' answers to `OP_PUBLICIP_REQ`, while we know no public IP,
    /// and the connections we asked (aMule-org #2573).
    public_ip_votes: crate::public_ip::PublicIpVotes,
    /// The last IPv6 of ours told with `OP_CHANGE_CLIENT_IP`.
    ipv6_told: Option<std::net::Ipv6Addr>,
    /// Our server refused our IPv6 callbacks this session (not offered,
    /// we are HighID, our IPv6 not verified).
    v6_callback_refused: bool,
    /// LowIDs of our server that take no IPv6 callback this session.
    v6_callback_declined: HashSet<u32>,
    ip_asked: std::collections::HashSet<ConnId>,
    /// [`QueueStats::gained_origin`].
    gained_origin: u64,
    /// [`QueueStats::sx`].
    sx: SxStats,
    /// IPv6 dials, hellos and server sources this session.
    pub ipv6_stats: Ipv6Stats,
    /// Buddy pointer lookups by source (aMule-org #2568).
    pointers: crate::kad_pointer::PointerCache,
    /// [`QueueStats::routes`].
    routes: RouteStats,
    /// [`QueueStats::pointer`].
    pointer_stats: PointerStats,
    /// When each peer last had its source request answered or refused as
    /// too soon (`GetLastSrcReqTime`).
    src_requests: HashMap<Md4Hash, Instant>,
    /// The sources' IPv4s we sent our crypt fields to through their buddy
    /// (`0xAD`), and when (aMule-org #2952).
    crypt_reasks: Vec<(IpAddr, Instant)>,
    /// `CServerCallbackRequests` (aMule-org #2617): the sources we asked
    /// our server to have call us (`OP_CALLBACKREQUEST`), and when; each
    /// kept until it connects or [`SERVER_CALLBACK_WAIT`] passes.
    server_callbacks: Vec<(u64, Instant)>,
    /// Our copy of each uploader's aggressiveness score for us, by its
    /// address and port, as one client (`CheckForAggressive`, aMule-org
    /// #2551): peers behind one router are separate clients.
    asks: HashMap<SocketAddr, crate::bans::Aggressiveness>,
    /// AICH recovery requests no source may take yet (each would be an
    /// early request): retried every minute, with when last tried.
    aich_waiting: Vec<(Md4Hash, u16, AichHash, Instant)>,
    /// The sources whose AICH recovery of a part failed, by file and part:
    /// another is asked first (`ClientAICHRequestFailed`).
    aich_failed: HashMap<(Md4Hash, u16), Vec<SocketAddr>>,
    files: HashMap<Md4Hash, FileEntry>,
    sources: HashMap<u64, Source>,
    conns: HashMap<ConnId, Conn>,
    /// Each download's dead sources (`CPartFile::m_deadSources`): those
    /// that said they lack the file.
    dead: HashMap<Md4Hash, DeadSources>,
    /// Sources dead for every download (`CClientList::m_deadSources`):
    /// those that could not be reached, gave no answer, or were banned.
    global_dead: DeadSources,
    next_id: u64,
    last_flush: Option<Instant>,
    /// The write budget is spent (`WriteBufferBudget::IsPressured`).
    write_pressured: bool,
    /// Connections opened since `interval_start` (`m_OpenSocketsInterval`,
    /// cleared every five seconds by `CListenSocket::Process`).
    opened_in_interval: usize,
    /// `averageconnections`: the connections open, averaged once a tick
    /// over the session (`UpdateConnectionsStatus`).
    average_conns: f32,
    /// `totalconnectionchecks`
    conn_checks: u64,
    interval_start: Option<Instant>,
    /// Where the downloads' active time was last counted up to
    /// (`SetActive`); `None` while not connected.
    active_since: Option<Instant>,
    rng: u64,
    received: u64,
    /// [`QueueStats::traffic_down`].
    traffic: crate::statistics::SessionTraffic,
    /// [`DownloadQueue::set_incoming_route`].
    incoming_routes: HashMap<ConnId, u8>,
    /// The file each peer was last asked for (`m_reqfile`): its sources of
    /// other files are "asked for another file" (A4AF).
    asked_file: HashMap<SocketAddr, Md4Hash>,
}

/// How often a file with A4AF auto pulls its A4AF sources over (eMule
/// 0.30c's 15 minutes, `m_LastNoNeededCheck`).
pub const A4AF_AUTO_EVERY: Duration = Duration::from_secs(900);

/// How long our copy of an uploader's score is kept after its last request
/// (aMule's client list keeps a deleted client's for 1 h 34 min).
pub const ASK_SCORE_KEPT: Duration = Duration::from_secs(94 * 60);
/// An AICH request held back is tried again this often.
pub const AICH_RETRY: Duration = Duration::from_secs(60);

/// aMule-org #2551's per-peer budget: a request now is allowed when it is
/// not early (`MIN_REQUESTTIME` since the last), or our copy of the
/// uploader's score stays at 6 or less, so that one more early one (3)
/// stays under its ban at 10.
pub fn ask_allowed(a: &crate::bans::Aggressiveness, now: Instant) -> bool {
    let early = a
        .last_request()
        .is_some_and(|t| now.saturating_duration_since(t) < crate::bans::MIN_REQUEST_TIME);
    !early || a.score() <= 6
}

/// `IsGoodIP`: no zero, broadcast or multicast address; with `filter_lan`,
/// no private or loopback one either.
/// `addr` as an IPv4 socket address, the unspecified one for an IPv6
/// peer (for the views and records that hold IPv4 only).
pub fn v4_sock(addr: SocketAddr) -> SocketAddrV4 {
    match addr {
        SocketAddr::V4(a) => a,
        SocketAddr::V6(a) => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, a.port()),
    }
}

/// The IPv4 address of `addr`, none for an IPv6 one.
pub fn v4_of(addr: SocketAddr) -> Option<Ipv4Addr> {
    match addr {
        SocketAddr::V4(a) => Some(*a.ip()),
        SocketAddr::V6(_) => None,
    }
}

/// `IsGloballyRoutableIPv6`: global unicast (2000::/3) outside the blocks
/// no peer can be reached at (`kIPv6ExcludedPrefixes`): the IETF protocol
/// assignments (2001::/23, Teredo among them), documentation (2001:db8::/32,
/// 3fff::/20) and 6to4 (2002::/16).
pub fn is_global_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let v = u128::from(ip);
    let within = |net: u128, bits: u32| (v ^ net) >> (128 - bits) == 0;
    within(0x2000 << 112, 3)
        && !within(0x2001 << 112, 23)
        && !within(0x2001_0db8 << 96, 32)
        && !within(0x2002 << 112, 16)
        && !within(0x3fff << 112, 20)
}

/// `IsGoodIP`: the table Kad checks its contacts with too
/// ([`ed2k_types::ip`]).
pub use ed2k_types::ip::is_good_ip;

impl DownloadQueue {
    pub fn new(config: QueueConfig) -> Self {
        let seed = u64::from_le_bytes(config.ours.user_hash.0[..8].try_into().unwrap()) | 1;
        DownloadQueue {
            config,
            public_ip_votes: Default::default(),
            ipv6_told: None,
            v6_callback_refused: false,
            v6_callback_declined: HashSet::new(),
            ip_asked: Default::default(),
            gained_origin: 0,
            sx: SxStats::default(),
            ipv6_stats: Ipv6Stats::default(),
            pointers: Default::default(),
            routes: RouteStats::default(),
            pointer_stats: PointerStats::default(),
            crypt_reasks: Vec::new(),
            src_requests: HashMap::new(),
            server_callbacks: Vec::new(),
            asks: HashMap::new(),
            aich_waiting: Vec::new(),
            aich_failed: HashMap::new(),
            files: HashMap::new(),
            sources: HashMap::new(),
            conns: HashMap::new(),
            dead: HashMap::new(),
            global_dead: DeadSources::new(true, Instant::now()),
            next_id: 1,
            last_flush: None,
            write_pressured: false,
            opened_in_interval: 0,
            average_conns: 0.0,
            conn_checks: 0,
            interval_start: None,
            active_since: None,
            rng: seed,
            received: 0,
            traffic: Default::default(),
            incoming_routes: HashMap::new(),
            asked_file: HashMap::new(),
        }
    }

    /// `SetActive` / `GetDlActiveTime`: while connected (to a server or
    /// Kad), each download neither paused, stopped nor done counts the
    /// time, in whole seconds.
    fn count_active(&mut self, now: Instant) {
        let connected = self.config.ours.id != 0 || self.config.ours.kad_port != 0;
        if !connected {
            self.active_since = None;
            return;
        }
        let Some(since) = self.active_since else {
            self.active_since = Some(now);
            return;
        };
        let secs = now.saturating_duration_since(since).as_secs();
        if secs == 0 {
            return;
        }
        for e in self.files.values_mut() {
            if !e.done && !e.stopped && !e.file.is_paused() {
                e.file.add_dl_active(secs.min(u32::MAX.into()) as u32);
            }
        }
        self.active_since = Some(since + Duration::from_secs(secs));
    }

    /// Whether the IP filter blocks this peer (`IsFiltered(ip, false)`).
    pub fn blocks(&self, ip: impl Into<IpAddr>) -> bool {
        let ip = ip.into();
        self.config
            .ip_filter
            .as_ref()
            .is_some_and(|f| f.blocks_client(ip))
    }

    /// The IP filter blocks this peer, or it is banned
    /// (`CListenSocket::OnAccept`, `CPartFile::AddSources`).
    pub fn refuses(&self, ip: impl Into<IpAddr> + Copy, now: Instant) -> bool {
        self.blocks(ip) || self.config.bans.is_banned(ip, now)
    }

    /// The peers sending us file data now (`DS_DOWNLOADING`), by user hash.
    pub fn downloading_from(&self) -> std::collections::HashSet<Md4Hash> {
        self.conns
            .values()
            .filter_map(|c| c.session.as_ref())
            .filter(|s| s.state() == ed2k_peer::download::State::Downloading)
            .filter_map(|s| s.peer().map(|h| h.user_hash))
            .collect()
    }

    /// The Kad buddy route of each firewalled source we know the user hash
    /// of, and the file it is a source of: how the upload side can have a
    /// queued LowID call us (aMule-org #2583).
    pub fn buddy_routes(&self) -> HashMap<Md4Hash, (BuddyRoute, Md4Hash)> {
        self.sources
            .values()
            .filter_map(|s| Some((s.endpoint.user_hash?, (s.endpoint.buddy?, s.file))))
            .collect()
    }

    pub fn config(&self) -> &QueueConfig {
        &self.config
    }

    /// A server login (`CServerConnect::SetClientID`): our ID, which is our
    /// address for a HighID, and the public address the server saw, for the
    /// connections made from now on. 0 and `None` when logged out.
    /// Whether others can connect to us now.
    /// See [`QueueConfig::kad_udp_open`].
    pub fn set_kad_udp_open(&mut self, open: bool) {
        self.config.kad_udp_open = open;
    }

    /// A record a buddy pointer lookup of `user` returned
    /// ([`Report::FindKadPointer`]). A buddy not listed before wakes the
    /// sources waiting for it, which ask it at once. The verdict, for the
    /// log.
    pub fn kad_pointer_record(
        &mut self,
        user: Md4Hash,
        r: &ed2k_kad::search::SourceResult,
        now: Instant,
    ) -> crate::kad_pointer::Verdict {
        let (verdict, new) = self.pointers.add(user, r);
        if new {
            self.wake_pointer_waiters(user, now);
        }
        verdict
    }

    /// The buddy pointer lookup of `user` ended: a miss is kept for the
    /// reask interval. Its sources go on with what it found.
    pub fn kad_pointer_done(
        &mut self,
        user: Md4Hash,
        now: Instant,
    ) -> Option<crate::kad_pointer::Outcome> {
        let o = self.pointers.finished(user, now, self.config.reask);
        if let Some(o) = o {
            if o.buddies > 0 {
                self.pointer_stats.found += 1;
            } else {
                self.pointer_stats.missed += 1;
            }
        }
        self.pointers.prune(now);
        self.wake_pointer_waiters(user, now);
        o
    }

    /// Whether a buddy pointer lookup of `user` runs.
    pub fn kad_pointer_running(&self, user: Md4Hash) -> bool {
        self.pointers.is_running(user)
    }

    fn wake_pointer_waiters(&mut self, user: Md4Hash, now: Instant) {
        for s in self.sources.values_mut() {
            if s.pointer_waiting && s.endpoint.user_hash == Some(user) {
                s.retry_at = Some(now);
            }
        }
    }

    pub fn set_reachable(&mut self, reachable: bool) {
        self.config.reachable = reachable;
    }

    /// Our buddy in our hellos (`None`: no buddy, or not firewalled):
    /// `true` when that changed them.
    pub fn set_hello_buddy(&mut self, buddy: Option<(Ipv4Addr, u16)>) -> bool {
        let b = buddy.map(|(ip, port)| (u32::from_le_bytes(ip.octets()), port));
        let changed = self.config.ours.buddy != b;
        self.config.ours.buddy = b;
        changed
    }

    /// Our Kad UDP port in our hellos (0: Kad not connected).
    pub fn set_kad_port(&mut self, port: u16) {
        self.config.ours.kad_port = port;
    }

    /// The settings changed while running: the sources taken and the
    /// connections made from now on follow them.
    pub fn set_tuning(&mut self, t: &crate::downloader::Tuning) {
        self.config.max_sources_per_file = t.max_sources_per_file;
        self.config.max_connections = t.max_connections;
        self.config.max_served_buddies = t.max_served_buddies;
        self.config.max_conn_per_five = t.max_conn_per_five;
        self.config.reask = t.reask;
        self.config.start_next_file = t.start_next_file;
        self.config.start_next_same_cat = t.start_next_same_cat;
        self.config.start_next_alpha = t.start_next_alpha;
        self.config.paranoid = t.paranoid;
        self.config.preview_prio = t.preview_prio;
        self.config.file_buffer = t.file_buffer;
        self.config.write_buffer_limit = t.write_buffer_limit;
        self.config.ich = t.ich;
        self.config.comment_filter = t.comment_filter.clone();
        self.config.aich_trust_every_hash = t.aich_trust_every_hash;
        let files: Vec<Md4Hash> = self.files.keys().copied().collect();
        for h in files {
            self.apply_file_settings(&h);
        }
        self.config.src_seeds = t.src_seeds;
        self.config.endgame = t.endgame;
        crate::uploader::see_shares_hello(&mut self.config.ours, t.see_shares);
        self.config.filter_lan = t.filter_lan;
    }

    /// Where the downloads completed from now on go (`GetIncomingDir`,
    /// read at each completion).
    pub fn set_incoming(&mut self, dir: PathBuf) {
        self.config.incoming = dir;
    }

    /// Each category's folder, by index (`GetCatPath`, read at each
    /// completion).
    pub fn set_category_dirs(&mut self, dirs: Vec<PathBuf>) {
        // `LoadPartFile`: a download in a category there is no such category
        // for (`m_category > GetCatCount() - 1`) is put back in none.
        let count = dirs.len() as u32;
        if count > 0 {
            for e in self.files.values_mut() {
                if e.file.info().category >= count {
                    e.file.set_category(0);
                    if !e.done {
                        let _ = e.file.save();
                    }
                }
            }
        }
        self.config.category_dirs = dirs;
    }

    /// `GetCatPath`: where a finished file of category `cat` goes.
    fn completed_dir(&self, cat: u32) -> PathBuf {
        match self.config.category_dirs.get(cat as usize) {
            Some(d) if !d.as_os_str().is_empty() => d.clone(),
            _ => self.config.incoming.clone(),
        }
    }

    /// The obfuscation preferences changed: our hellos and what we
    /// connect to follow them from now on.
    pub fn set_obfuscation(&mut self, o: crate::obfuscation::Obfuscation) {
        self.config.obfuscation = o;
        o.apply(&mut self.config.ours);
    }

    /// The Kad version our hellos give (`GetAdvertisedKadVersion`).
    pub fn set_kad_version(&mut self, version: u8) {
        if let Some(m) = self.config.ours.misc2.as_mut() {
            m.kad_version = version;
        }
    }

    /// Our nick, in the hellos from now on.
    pub fn set_nick(&mut self, nick: &str) {
        self.config.ours.name = Some(nick.to_string());
    }

    /// `CryptoAvailable`: secure identification with this key, and our
    /// hellos offering it (`SecIdent::SupportedVersions`), or neither.
    pub fn set_identity(&mut self, id: Option<Arc<Identity>>) {
        if let Some(m) = self.config.ours.misc1.as_mut() {
            m.secure_ident = if id.is_some() {
                ed2k_peer::MiscOptions1::amule().secure_ident
            } else {
                0
            };
        }
        self.config.identity = id;
    }

    /// Our TCP and client UDP ports in our hellos, those given.
    pub fn set_ports(&mut self, tcp: Option<u16>, udp: Option<u16>) {
        if let Some(p) = tcp {
            self.config.ours.port = p;
        }
        if let Some(p) = udp {
            self.config.ours.udp_port = p;
        }
    }

    /// An `OP_LOWID_HOLEPUNCH_INFO` answering our request for `low_id`: dial
    /// its UDP endpoint over uTP, keyed with the hash the server vouched for
    /// when its crypt options allow (never written into the source: its
    /// hello says who it is).
    pub fn hole_punch_info(
        &mut self,
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
        now: Instant,
    ) -> Vec<Action> {
        let server = self.config.server.map(|(a, _)| a);
        self.dial_low_id(
            server,
            low_id,
            udp,
            hash,
            crypt,
            false,
            connection_route::SERVER_HOLE_PUNCH,
            now,
        )
    }

    /// A cross-server callback's answer: the LowID source `low_id` of
    /// `server` (another than ours) is dialled over uTP at `udp`.
    pub fn cross_server_dial(
        &mut self,
        server: SocketAddr,
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
        now: Instant,
    ) -> Vec<Action> {
        // Its stream is the cross-server callback's (aMule-org #2975).
        self.dial_low_id(
            Some(server),
            low_id,
            udp,
            hash,
            crypt,
            false,
            connection_route::FOREIGN_SERVER_CALLBACK,
            now,
        )
    }

    /// A firewalled Kad source reached by a NAT-T rendezvous: dialled over
    /// uTP at `udp`, keyed with its hash when it takes obfuscation; a dial
    /// of ours still in its handshake gives way.
    pub fn dial_kad_source(
        &mut self,
        user_hash: Md4Hash,
        udp: SocketAddr,
        crypt: u8,
        now: Instant,
    ) -> Vec<Action> {
        let Some(id) = self
            .sources
            .iter()
            .filter(|(_, s)| {
                s.endpoint.user_hash == Some(user_hash)
                    && s.endpoint.natt.is_some()
                    && (s.conn.is_none() || s.state == SourceState::Connecting)
            })
            .filter(|(_, s)| {
                self.files
                    .get(&s.file)
                    .is_some_and(|e| !e.done && !e.stopped)
            })
            .map(|(id, _)| *id)
            .min()
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(old) = self.sources[&id].conn {
            self.conns.remove(&old);
            out.push(Action::Close { conn: old });
        }
        let conn = self.id();
        let s = self.sources.get_mut(&id).unwrap();
        s.conn = Some(conn);
        s.state = SourceState::Connecting;
        s.last_asked = Some(now);
        // The rendezvous we asked its Kad buddy for (aMule-org #2664),
        // a NAT traversal connection (aMule-org #2957).
        s.connection = connection_route::KAD_BUDDY_RENDEZVOUS
            | connection_route::UTP
            | if udp.is_ipv6() {
                connection_route::IPV6
            } else {
                0
            };
        self.asked_file.insert(s.endpoint.addr, s.file);
        self.conns.insert(
            conn,
            Conn {
                source: Some(id),
                session: None,
            },
        );
        let obfuscate_for = (crypt & crypt::SUPPORTED != 0 && self.config.obfuscation.supported())
            .then_some(user_hash);
        self.opened_in_interval += 1;
        out.push(Action::ConnectUtp {
            conn,
            addr: udp,
            obfuscate_for,
            peer: Some(user_hash),
        });
        out
    }

    /// The servers whose LowID sources the cross-server callback reaches,
    /// and those whose key we lack ([`QueueConfig::foreign_servers`]).
    pub fn set_foreign_servers(
        &mut self,
        usable: std::collections::HashSet<SocketAddr>,
        keyless: std::collections::HashSet<SocketAddr>,
    ) {
        self.config.foreign_servers = usable;
        self.config.foreign_keyless = keyless;
    }

    /// `AwaitsCryptFromCrossServerAnswer` (aMule-org #2732): a LowID source
    /// from another server's UDP source answer, with no crypt options and
    /// no user hash yet, that the cross-server callback can reach, now or
    /// once that server's UDP key exists. Its server's `0xA7` brings both,
    /// and the server answers only when both sides' crypt settings fit, so
    /// "require obfuscation" keeps it until then; nothing dials it plain.
    fn awaits_cross_server_crypt(&self, ep: &Endpoint) -> bool {
        let ours = self.config.ours.id;
        let firewalled = (ours != 0 && ours < 0x0100_0000) || !self.config.reachable;
        ep.user_hash.is_none()
            && ep.crypt == 0
            && ep.low_id.is_some_and(|id| id & 1 == 1)
            && ep.low_server.is_some_and(|srv| {
                self.config.server.map(|(s, _)| s) != Some(srv)
                    && firewalled
                    && self.config.natt_transports != 0
                    && (self.config.foreign_servers.contains(&srv)
                        || self.config.foreign_keyless.contains(&srv))
            })
    }

    /// Whether a LowID source of `server` is kept: we are firewalled with
    /// NAT-T, and the server is ours with a LowID path, or a usable foreign
    /// one.
    pub fn keeps_low_id_of(&self, server: SocketAddr) -> bool {
        let ours = self.config.ours.id;
        let firewalled = (ours != 0 && ours < 0x0100_0000) || !self.config.reachable;
        firewalled
            && self.config.natt_transports != 0
            && (self.config.server == Some((server, true))
                || self.config.foreign_servers.contains(&server))
    }

    /// We serve these NAT-T transports ([`QueueConfig::natt_transports`]).
    pub fn set_natt_transports(&mut self, t: u8) {
        self.config.natt_transports = t;
    }

    /// The hole punch's source punched from another port than the server
    /// named (its NAT moved it): dialled there, our dial to the named port
    /// given up while still in its handshake.
    pub fn hole_punch_redial(
        &mut self,
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
        now: Instant,
    ) -> Vec<Action> {
        let server = self.config.server.map(|(a, _)| a);
        self.dial_low_id(
            server,
            low_id,
            udp,
            hash,
            crypt,
            true,
            connection_route::SERVER_HOLE_PUNCH,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn dial_low_id(
        &mut self,
        server: Option<SocketAddr>,
        low_id: u32,
        udp: SocketAddr,
        hash: Md4Hash,
        crypt: Option<u8>,
        replace: bool,
        route: u8,
        now: Instant,
    ) -> Vec<Action> {
        let Some(id) = self
            .sources
            .iter()
            .filter(|(_, s)| {
                s.endpoint.low_id == Some(low_id)
                    && s.endpoint.low_server.is_some()
                    && s.endpoint.low_server == server
                    && (s.conn.is_none() || (replace && s.state == SourceState::Connecting))
            })
            .filter(|(_, s)| {
                self.files
                    .get(&s.file)
                    .is_some_and(|e| !e.done && !e.stopped)
            })
            .map(|(id, _)| *id)
            .min()
        else {
            return Vec::new();
        };
        let supports = crypt.is_none_or(|c| c & crypt::SUPPORTED != 0);
        let obfuscate_for =
            (supports && self.config.obfuscation.supported() && hash.0 != [0; 16]).then_some(hash);
        // Never plain under "require obfuscation" (aMule-org #2732).
        if obfuscate_for.is_none() && self.config.obfuscation.required() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(old) = self.sources[&id].conn {
            self.conns.remove(&old);
            out.push(Action::Close { conn: old });
        }
        let conn = self.id();
        let s = self.sources.get_mut(&id).unwrap();
        s.conn = Some(conn);
        s.state = SourceState::Connecting;
        s.last_asked = Some(now);
        s.punch_rounds = 0;
        // The redial a server hole punch, or a cross-server callback,
        // asked for.
        s.connection = route
            | connection_route::UTP
            | if udp.is_ipv6() {
                connection_route::IPV6
            } else {
                0
            };
        self.asked_file.insert(s.endpoint.addr, s.file);
        self.conns.insert(
            conn,
            Conn {
                source: Some(id),
                session: None,
            },
        );
        self.opened_in_interval += 1;
        out.push(Action::ConnectUtp {
            conn,
            addr: udp,
            obfuscate_for,
            peer: Some(hash).filter(|h| h.0 != [0; 16]),
        });
        out
    }

    /// The server we are on, and whether it runs the hole punch.
    pub fn set_server(&mut self, server: Option<(SocketAddr, bool)>) {
        if server != self.config.server {
            self.v6_callback_refused = false;
            self.v6_callback_declined.clear();
        }
        self.config.server = server;
    }

    /// The request for `low_id`'s round did not leave (held back by its
    /// limits): the round does not count, nor does it lead to the Kad
    /// rendezvous, which waits for a punch that went out (aMule-org #2656).
    pub fn hole_punch_held(&mut self, low_id: u32) {
        for s in self.sources.values_mut() {
            if s.endpoint.low_id == Some(low_id) {
                s.punch_rounds = s.punch_rounds.saturating_sub(1);
                if std::mem::take(&mut s.rendezvous_after_punch) {
                    s.retry_at = None;
                }
            }
        }
    }

    /// The cross-server request for `server`'s LowID `low_id` did not leave
    /// (paced, capped, or the key missing): asked again in 30 s, not a
    /// whole reask later.
    pub fn cross_server_held(&mut self, server: SocketAddr, low_id: u32, now: Instant) {
        for s in self.sources.values_mut() {
            if s.endpoint.low_id == Some(low_id) && s.endpoint.low_server == Some(server) {
                s.retry_at = Some(now + CROSS_SERVER_RETRY);
            }
        }
    }

    /// Whether a source may take an incoming stream: it has no connection,
    /// or (a LowID source of the hole punch) only our dial still in its
    /// handshake, which loses to the stream that brings the hello.
    fn free_for_incoming(&self, s: &Source) -> bool {
        match s.conn {
            None => true,
            Some(c) => {
                s.endpoint.low_id.is_some()
                    && self.conns.get(&c).is_some_and(|c| c.session.is_none())
            }
        }
    }

    /// A LowID source of our current server under the ID a hello gives.
    fn low_id_of_hello(&self, s: &Source, hello_id: u32) -> bool {
        s.endpoint.low_id == Some(hello_id)
            && s.endpoint.low_server.is_some()
            && s.endpoint.low_server == self.config.server.map(|(a, _)| a)
    }

    /// Whether IPv6 sources are taken from now on ([`QueueConfig::ipv6`]).
    pub fn set_ipv6_sources(&mut self, on: bool) {
        self.config.ipv6 = on;
    }

    /// Whether we can send ed2k client UDP over IPv6
    /// ([`QueueConfig::udp6`]).
    pub fn set_udp6(&mut self, on: bool) {
        self.config.udp6 = on;
    }

    /// Whether our server's IPv6 callback is ours to ask
    /// ([`QueueConfig::ipv6_callback`]).
    pub fn set_ipv6_callback(&mut self, on: bool) {
        self.config.ipv6_callback = on;
    }

    /// `CT_MOD_MISCOPTIONS` in our hellos (none: not sent).
    pub fn set_mod_misc_options(&mut self, v: Option<u32>) {
        self.config.ours.mod_misc_options = v;
    }

    /// The IPv6 our hellos carry (`CT_MOD_IP_V6`); none withdraws it. A
    /// new one is told (`OP_CHANGE_CLIENT_IP`) to each source connected now
    /// that said hello with an IPv6, once per address, not again after a
    /// lapse (aMule-org #1901).
    pub fn set_our_ipv6(&mut self, ipv6: Option<std::net::Ipv6Addr>) -> Vec<Action> {
        self.config.ours.ipv6 = ipv6;
        let mut out = Vec::new();
        let Some(a) = ipv6.filter(|a| self.ipv6_told != Some(*a)) else {
            return out;
        };
        self.ipv6_told = Some(a);
        for (&conn, c) in &self.conns {
            let told = c.session.is_some()
                && c.source
                    .and_then(|id| self.sources.get(&id))
                    .is_some_and(|s| {
                        s.conn == Some(conn) && s.hello.as_ref().is_some_and(|h| h.ipv6.is_some())
                    });
            if told {
                out.push(Action::Send {
                    conn,
                    packets: vec![ed2k_peer::packets::change_client_ip(a)],
                });
            }
        }
        out
    }

    /// The address of the source a connection is to.
    pub fn conn_peer(&self, conn: ConnId) -> Option<SocketAddr> {
        let id = self.conns.get(&conn)?.source?;
        Some(self.sources.get(&id)?.endpoint.addr)
    }

    pub fn set_our_id(&mut self, id: u32, public_ip: Option<Ipv4Addr>) {
        if (id, public_ip) != (self.config.ours.id, self.config.our_public_ip) {
            self.public_ip_votes.reset();
        }
        self.config.ours.id = id;
        self.config.our_public_ip = public_ip;
    }

    /// A connection id for another part of the client (the uploader's
    /// callbacks), from the same sequence as ours.
    pub fn new_conn_id(&mut self) -> ConnId {
        self.id()
    }

    fn id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn random(&mut self) -> u32 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        (x >> 32) as u32
    }

    /// Start downloading a part file. False if it is already here.
    pub fn add_file(&mut self, file: PartFile) -> bool {
        let hash = file.hash();
        if self.files.contains_key(&hash) {
            return false;
        }
        let order = self.next_id;
        self.next_id += 1;
        self.files.insert(
            hash,
            FileEntry {
                file,
                last_sources_asked: None,
                done: false,
                stopped: false,
                a4af_auto: false,
                insufficient: false,
                last_a4af_check: None,
                order,
                kad_notes: Vec::new(),
                kad_notes_searching: false,
            },
        );
        let e = self.files.get_mut(&hash).unwrap();
        e.stopped = e.file.is_paused();
        self.apply_file_settings(&hash);
        true
    }

    /// The preferences each download follows, applied when it is added
    /// and when they change.
    fn apply_file_settings(&mut self, hash: &Md4Hash) {
        let c = &self.config;
        let preview_prio = c.preview_prio;
        let file_buffer = c.file_buffer;
        let trust = c.aich_trust_every_hash;
        let ich = c.ich;
        let space = c
            .free_space
            .clone()
            .map(|probe| crate::part_file::SpaceCheck {
                probe,
                min_free: c.min_free,
            });
        let Some(e) = self.files.get_mut(hash) else {
            return;
        };
        e.file.set_space_check(space);
        e.file.set_ich(ich);
        // `GetPreviewPrio`, for an archive or a video only.
        let previewable = matches!(
            ed2k_types::tags::FileType::of_name(e.file.name()),
            Some(ed2k_types::tags::FileType::Archive | ed2k_types::tags::FileType::Video)
        );
        e.file.set_preview_priority(preview_prio && previewable);
        // `GetFileBufferSize`.
        e.file.set_buffer_limit(file_buffer);
        // `IsTrustingEveryHash`.
        e.file.set_trust_every_aich_hash(trust);
    }

    /// A source of a file its peer is not being asked for (A4AF).
    fn is_a4af(&self, s: &Source) -> bool {
        self.asked_file
            .get(&s.endpoint.addr)
            .is_some_and(|f| *f != s.file)
    }

    /// Whether the peer at `addr` is sending us data now (`DS_DOWNLOADING`).
    fn peer_downloading(&self, addr: SocketAddr) -> bool {
        self.conns.values().any(|c| {
            c.source
                .and_then(|id| self.sources.get(&id))
                .is_some_and(|s| s.endpoint.addr == addr)
                && c.session
                    .as_ref()
                    .is_some_and(|x| x.state() == State::Downloading)
        })
    }

    /// Whether a file takes sources swapped to it (`PS_READY`, `PS_EMPTY`).
    fn takes_swaps(&self, file: &Md4Hash) -> bool {
        self.files
            .get(file)
            .is_some_and(|e| !e.done && !e.stopped && !e.file.is_paused())
    }

    /// `SwapToAnotherFile`: the peer at `addr` is to be asked for `to` from
    /// now on, when its time comes (the source of `to` takes the peer's
    /// last ask, so the peer is not asked sooner); not while it is sending
    /// us data. Whether it was swapped.
    fn swap(&mut self, addr: SocketAddr, to: Md4Hash, now: Instant) -> bool {
        if self.peer_downloading(addr) || !self.takes_swaps(&to) {
            return false;
        }
        let peer: Vec<u64> = self
            .sources
            .iter()
            .filter(|(_, s)| s.endpoint.addr == addr)
            .map(|(&id, _)| id)
            .collect();
        let Some(&target) = peer.iter().find(|id| self.sources[id].file == to) else {
            return false;
        };
        // `IsValidSwapTarget`: not to a file it was swapped away from lately.
        if self.sources[&target]
            .swap_suspended_until
            .is_some_and(|until| now < until)
        {
            return false;
        }
        // The file it leaves is suspended for it (`SwapToAnotherFile`).
        let from = self.asked_file.get(&addr).copied();
        if let Some(from) = from.filter(|f| *f != to) {
            if let Some(id) = peer.iter().find(|id| self.sources[id].file == from) {
                self.sources.get_mut(id).unwrap().swap_suspended_until =
                    Some(now + SWAP_SUSPENSION);
            }
        }
        let last = peer
            .iter()
            .filter_map(|id| self.sources[id].last_asked)
            .max();
        for id in &peer {
            let s = self.sources.get_mut(id).unwrap();
            if *id == target {
                s.last_asked = last;
            } else if s.conn.is_none() {
                s.last_asked = Some(now);
            }
        }
        self.asked_file.insert(addr, to);
        true
    }

    /// `SwapToAnotherFile` asked for one peer (the GUI's "Swap to this
    /// file"): `None` if the file is not here, else whether it was swapped.
    pub fn swap_peer_to(&mut self, addr: SocketAddr, file: &Md4Hash, now: Instant) -> Option<bool> {
        self.files
            .contains_key(file)
            .then(|| self.swap(addr, *file, now))
    }

    /// `PartFile_Swap_A4AF`: the file's A4AF sources swapped to it. False
    /// if the file is not here.
    pub fn swap_a4af_to(&mut self, file: &Md4Hash, now: Instant) -> bool {
        if !self.files.contains_key(file) {
            return false;
        }
        if self.takes_swaps(file) {
            let peers: Vec<SocketAddr> = self
                .sources
                .values()
                .filter(|s| s.file == *file && self.is_a4af(s))
                .map(|s| s.endpoint.addr)
                .collect();
            for a in peers {
                self.swap(a, *file, now);
            }
        }
        true
    }

    /// `PartFile_Swap_A4AF_Others`: the file's sources swapped to the best
    /// other file their peer has (the highest priority, one with parts we
    /// need first). False if the file is not here.
    pub fn swap_a4af_others(&mut self, file: &Md4Hash, now: Instant) -> bool {
        if !self.files.contains_key(file) {
            return false;
        }
        if !self.takes_swaps(file) {
            return true;
        }
        let peers: Vec<SocketAddr> = self
            .sources
            .values()
            .filter(|s| s.file == *file && !self.is_a4af(s))
            .map(|s| s.endpoint.addr)
            .collect();
        for a in peers {
            let best = self
                .sources
                .values()
                .filter(|s| s.endpoint.addr == a && s.file != *file && self.takes_swaps(&s.file))
                .map(|s| {
                    let prio = self.files[&s.file].file.info().down_priority as i32;
                    let needed = if s.state == SourceState::NoNeededParts {
                        0
                    } else {
                        10
                    };
                    (prio + needed, s.file)
                })
                .max_by_key(|(p, _)| *p);
            if let Some((_, to)) = best {
                self.swap(a, to, now);
            }
        }
        true
    }

    /// `SetA4AFAuto`. False if the file is not here.
    pub fn set_a4af_auto(&mut self, file: &Md4Hash, on: bool) -> bool {
        match self.files.get_mut(file) {
            Some(e) => {
                e.a4af_auto = on;
                true
            }
            None => false,
        }
    }

    /// `IsA4AFAuto`.
    pub fn a4af_auto(&self, file: &Md4Hash) -> Option<bool> {
        self.files.get(file).map(|e| e.a4af_auto)
    }

    /// Files with A4AF auto pull over, every [`A4AF_AUTO_EVERY`], their A4AF
    /// sources whose peer is asked for a file without it, or one it has
    /// nothing we need of (eMule 0.30c, in `CPartFile::Process`).
    fn a4af_auto_swaps(&mut self, now: Instant) {
        // A peer whose asked-for file has no source of it any more asks
        // for nothing in particular.
        let have: std::collections::HashSet<(SocketAddr, Md4Hash)> = self
            .sources
            .values()
            .map(|s| (s.endpoint.addr, s.file))
            .collect();
        self.asked_file.retain(|a, f| have.contains(&(*a, *f)));
        let due: Vec<Md4Hash> = self
            .files
            .iter_mut()
            .filter(|(_, e)| e.a4af_auto)
            .filter(|(_, e)| {
                e.last_a4af_check
                    .is_none_or(|t| now.saturating_duration_since(t) >= A4AF_AUTO_EVERY)
            })
            .map(|(h, e)| {
                e.last_a4af_check = Some(now);
                *h
            })
            .collect();
        for file in due {
            let peers: Vec<SocketAddr> = self
                .sources
                .values()
                .filter(|s| s.file == file && self.is_a4af(s))
                .filter(|s| {
                    let current = self.asked_file[&s.endpoint.addr];
                    let theirs = self
                        .sources
                        .values()
                        .find(|o| o.endpoint.addr == s.endpoint.addr && o.file == current);
                    !self.files.get(&current).is_some_and(|e| e.a4af_auto)
                        || theirs.is_some_and(|o| o.state == SourceState::NoNeededParts)
                })
                .map(|s| s.endpoint.addr)
                .collect();
            for a in peers {
                self.swap(a, file, now);
            }
        }
    }

    /// `PauseFile`: nothing more is asked for the file, its connections
    /// are closed, and it is saved paused. Its sources are kept. False if
    /// the file is not here; a completing or complete one is left alone.
    pub fn pause(&mut self, hash: &Md4Hash, now: Instant, out: &mut Vec<Action>) -> bool {
        let Some(e) = self.files.get_mut(hash) else {
            return false;
        };
        if e.done
            || matches!(
                e.file.status(),
                crate::part_file::Status::Completing | crate::part_file::Status::Complete
            )
        {
            return true;
        }
        e.file.set_paused(true);
        e.insufficient = false;
        let _ = e.file.save();
        self.close_file_conns(*hash, now, out);
        true
    }

    /// `CDownloadQueue::CheckDiskspace`: with less than `min_free` (at
    /// least a part) free in the temp folder, every running download is
    /// paused as insufficient (`PauseFile(true)`); with enough again, those
    /// are resumed in turn while the space the running ones still need
    /// leaves room for theirs (`CDiskSpaceResumeBudget`).
    pub fn check_disk_space(
        &mut self,
        free: u64,
        min_free: u64,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        use crate::part_file::Status as S;
        if self.config.min_free != min_free {
            self.config.min_free = min_free;
            let hashes: Vec<Md4Hash> = self.files.keys().copied().collect();
            for h in hashes {
                self.apply_file_settings(&h);
            }
        }
        let min = min_free.max(ed2k_types::ed2k::PARTSIZE);
        let mut hashes: Vec<(u64, Md4Hash)> =
            self.files.iter().map(|(h, e)| (e.order, *h)).collect();
        hashes.sort();
        let settled = |e: &FileEntry| {
            e.done || matches!(e.file.status(), S::Error | S::Completing | S::Complete)
        };
        let needed = |e: &FileEntry| {
            let on_disk = std::fs::metadata(e.file.part_path()).map_or(0, |m| m.len());
            e.file.size().saturating_sub(on_disk)
        };
        if free < min {
            for (_, h) in hashes {
                let e = &self.files[&h];
                if settled(e) || e.file.is_paused() {
                    continue;
                }
                self.pause_for_space(h, now, out);
            }
            return;
        }
        let mut budget = free - min;
        for e in self.files.values() {
            if !settled(e) && !e.file.is_paused() && !e.insufficient {
                budget = budget.saturating_sub(needed(e));
            }
        }
        for (_, h) in hashes {
            let e = &self.files[&h];
            if settled(e) || !e.insufficient {
                continue;
            }
            let n = needed(e);
            if n <= budget {
                budget -= n;
                self.resume(&h);
                out.push(Action::Report(Report::DiskSpaceAgain { file: h }));
            }
        }
    }

    /// `PauseFile(true)`: paused as insufficient, resumed once there is
    /// room again.
    fn pause_for_space(&mut self, h: Md4Hash, now: Instant, out: &mut Vec<Action>) {
        self.pause(&h, now, out);
        if let Some(e) = self.files.get_mut(&h) {
            e.insufficient = true;
        }
        out.push(Action::Report(Report::OutOfDiskSpace { file: h }));
    }

    /// `StopFile`: paused, and every source dropped.
    pub fn stop(&mut self, hash: &Md4Hash, now: Instant, out: &mut Vec<Action>) -> bool {
        if !self.pause(hash, now, out) {
            return false;
        }
        let e = self.files.get_mut(hash).unwrap();
        if !e.done {
            e.stopped = true;
            self.forget_sources(hash);
        }
        true
    }

    /// `ResumeFile`: asked for again, sources taken again, saved.
    /// `CSharedFileList::RenameFile` for a download: its name set
    /// (`CPartFile::SetFileName`) and its met saved (`SavePartFile`).
    /// `None` if the file is not here; `Some(false)`, untouched, if it is
    /// completing or complete (`PS_COMPLETING`: aMule refuses it).
    pub fn rename(&mut self, hash: &Md4Hash, name: &str) -> Option<bool> {
        let e = self.files.get_mut(hash)?;
        if e.done
            || matches!(
                e.file.status(),
                crate::part_file::Status::Completing | crate::part_file::Status::Complete
            )
        {
            return Some(false);
        }
        e.file.set_name(name);
        let _ = e.file.save();
        self.apply_file_settings(hash);
        Some(true)
    }

    /// A download's priority or category, saved at once. False if the
    /// file is not here.
    pub fn set_file(&mut self, hash: &Md4Hash, f: impl FnOnce(&mut PartFile)) -> bool {
        let Some(e) = self.files.get_mut(hash) else {
            return false;
        };
        f(&mut e.file);
        if !e.done {
            let _ = e.file.save();
        }
        true
    }

    /// `ResetCatParts` after a category is deleted (`RemoveCategory`): its
    /// downloads go to the default category, those in a later one move
    /// down one; each changed file is saved.
    pub fn remove_category(&mut self, cat: u32) {
        for e in self.files.values_mut() {
            let now = e.file.info().category;
            let new = if now == cat {
                0
            } else if now > cat {
                now - 1
            } else {
                continue;
            };
            e.file.set_category(new);
            if !e.done {
                let _ = e.file.save();
            }
        }
    }

    /// `CDownloadQueue::StartNextFile` after `old` (in category `cat`)
    /// completed or was cancelled: with `StartNextFile` on, the paused
    /// download of the highest priority is resumed, the first in the queue
    /// among equals (`SFindBestPF`), and reported. With
    /// `StartNextFileSameCat`, one in category `cat` if there is one.
    pub fn start_next_file(&mut self, cat: u32, out: &mut Vec<Action>) {
        if !self.config.start_next_file {
            return;
        }
        let best = self
            .config
            .start_next_same_cat
            .then(|| self.next_paused(Some(cat)))
            .flatten()
            .or_else(|| self.next_paused(None));
        if let Some(file) = best {
            self.resume(&file);
            out.push(Action::Report(Report::NextStarted { file }));
        }
    }

    /// `SFindBestPF`: the paused download to resume, in category `cat`
    /// when given. The highest priority wins, the first in the queue among
    /// equals; with `StartNextFileAlpha`, the first by name, case ignored
    /// (`CmpNoCase`), before that.
    fn next_paused(&self, cat: Option<u32>) -> Option<Md4Hash> {
        self.files
            .iter()
            .filter(|(_, e)| {
                !e.done
                    && e.file.is_paused()
                    && cat.is_none_or(|c| e.file.info().category == c)
                    && !matches!(
                        e.file.status(),
                        crate::part_file::Status::Completing | crate::part_file::Status::Complete
                    )
            })
            .min_by_key(|(_, e)| {
                (
                    self.config
                        .start_next_alpha
                        .then(|| e.file.name().to_lowercase()),
                    std::cmp::Reverse(e.file.info().down_priority),
                    e.order,
                )
            })
            .map(|(h, _)| *h)
    }

    pub fn resume(&mut self, hash: &Md4Hash) -> bool {
        let Some(e) = self.files.get_mut(hash) else {
            return false;
        };
        if e.done {
            return true;
        }
        e.file.set_paused(false);
        e.stopped = false;
        e.insufficient = false;
        e.last_sources_asked = None;
        let _ = e.file.save();
        true
    }

    /// Take a download out of the queue: its connections closed and its
    /// sources dropped. The caller deletes it (`CPartFile::Delete`).
    pub fn remove(
        &mut self,
        hash: &Md4Hash,
        now: Instant,
        out: &mut Vec<Action>,
    ) -> Option<PartFile> {
        if !self.files.contains_key(hash) {
            return None;
        }
        self.close_file_conns(*hash, now, out);
        self.forget_sources(hash);
        self.dead.remove(hash);
        self.files.remove(hash).map(|e| e.file)
    }

    /// `CanCancelDownload`: not completing or complete. `None` when the
    /// file is not here.
    pub fn can_cancel(&self, hash: &Md4Hash) -> Option<bool> {
        let e = self.files.get(hash)?;
        Some(
            !e.done
                && !matches!(
                    e.file.status(),
                    crate::part_file::Status::Completing | crate::part_file::Status::Complete
                ),
        )
    }

    /// The downloads with parts to give peers, as `SharedFiles::set_partial`
    /// takes them (aMule shares every part file with a complete, checked
    /// part).
    pub fn partial_shares(&self) -> Vec<crate::shared::PartialShare> {
        self.files
            .values()
            .filter(|e| !e.done)
            .filter_map(|e| {
                let f = &e.file;
                let parts = f.shareable_parts()?;
                if !parts.iter().any(|&p| p) {
                    return None;
                }
                Some(crate::shared::PartialShare {
                    info: ed2k_peer::upload::SharedInfo {
                        hash: f.hash(),
                        name: f.name().to_owned(),
                        size: f.size(),
                        part_hashes: f.part_hashes().to_vec(),
                        parts: ed2k_peer::PartStatus::Parts(parts),
                        // Only a root peers agree on or we were given, as
                        // aMule tells a part file's (`AICH_TRUSTED`,
                        // `AICH_VERIFIED`): never a lone peer's word.
                        aich_root: f.aich_root().filter(|_| {
                            matches!(
                                f.aich_status(),
                                crate::part_file::AichStatus::Trusted
                                    | crate::part_file::AichStatus::Verified
                            )
                        }),
                        comment: None,
                    },
                    path: f.part_path().to_owned(),
                    kad_next_source: f.kad_next_source_publish(),
                })
            })
            .collect()
    }

    /// `SetLastPublishTimeKadSrc` for a download: kept in its met.
    pub fn set_kad_next_source_publish(&mut self, hash: &Md4Hash, next: u32) {
        if let Some(e) = self.files.get_mut(hash) {
            e.file.set_kad_next_source_publish(next);
            let _ = e.file.save();
        }
    }

    /// The downloads completing (`PerformFileComplete`): their uploads wait
    /// (`SuspendUpload`) rather than end. Once complete, a file is shared
    /// or not, and a read of it succeeds or ends the slot.
    pub fn completing(&self) -> Vec<Md4Hash> {
        self.files
            .values()
            .filter(|e| !e.done && e.file.status() == crate::part_file::Status::Completing)
            .map(|e| e.file.hash())
            .collect()
    }

    /// Whether the download has completed (moved out of the temp folder);
    /// None when it is not in the queue.
    pub fn is_done(&self, hash: &Md4Hash) -> Option<bool> {
        self.files.get(hash).map(|e| e.done)
    }

    /// Whether the file is stopped (`IsStopped`).
    pub fn is_stopped(&self, hash: &Md4Hash) -> bool {
        self.files.get(hash).is_some_and(|e| e.stopped)
    }

    /// `RemoveAllSources`: no dead-list entries, so they can come back.
    fn forget_sources(&mut self, hash: &Md4Hash) {
        let ids: Vec<u64> = self
            .sources
            .iter()
            .filter(|(_, s)| &s.file == hash && s.conn.is_none())
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            if let Some(s) = self.sources.remove(&id) {
                if let (Some(parts), Some(e)) = (&s.parts, self.files.get_mut(&s.file)) {
                    e.file.remove_source(parts);
                }
            }
        }
    }

    pub fn file(&self, hash: &Md4Hash) -> Option<&PartFile> {
        self.files.get(hash).map(|e| &e.file)
    }

    pub fn file_mut(&mut self, hash: &Md4Hash) -> Option<&mut PartFile> {
        self.files.get_mut(hash).map(|e| &mut e.file)
    }

    pub fn files(&self) -> impl Iterator<Item = &PartFile> {
        self.files.values().map(|e| &e.file)
    }

    /// Whether every file is complete.
    pub fn all_done(&self) -> bool {
        self.files.values().all(|e| e.done)
    }

    pub fn source_count(&self, file: &Md4Hash) -> usize {
        self.sources.values().filter(|s| &s.file == file).count()
    }

    /// The state of each source of a file.
    pub fn sources_of(&self, file: &Md4Hash) -> Vec<(SocketAddr, Origin, SourceState)> {
        let mut v: Vec<_> = self
            .sources
            .values()
            .filter(|s| &s.file == file)
            .map(|s| (s.endpoint.addr, s.origin, s.state))
            .collect();
        v.sort_by_key(|s| s.0);
        v
    }

    /// For tests: each source's endpoint, by address.
    #[cfg(test)]
    pub(crate) fn source_endpoints(&self, file: &Md4Hash) -> Vec<Endpoint> {
        let mut v: Vec<_> = self
            .sources
            .values()
            .filter(|s| &s.file == file)
            .map(|s| s.endpoint)
            .collect();
        v.sort_by_key(|e| e.addr);
        v
    }

    /// Where each file stands.
    pub fn progress(&self) -> Vec<FileProgress> {
        let mut v: Vec<FileProgress> = self
            .files
            .values()
            .map(|e| {
                let hash = e.file.hash();
                let mine = |c: &Conn| {
                    c.source
                        .and_then(|id| self.sources.get(&id))
                        .is_some_and(|s| s.file == hash)
                };
                FileProgress {
                    hash,
                    name: e.file.name().to_owned(),
                    size: e.file.size(),
                    completed: e.file.completed(),
                    sources: self.source_count(&hash),
                    queued: self
                        .sources
                        .values()
                        .filter(|s| s.file == hash && s.state == SourceState::OnQueue)
                        .count(),
                    connected: self.conns.values().filter(|c| mine(c)).count(),
                    downloading: self
                        .conns
                        .values()
                        .filter(|c| {
                            mine(c)
                                && c.session
                                    .as_ref()
                                    .is_some_and(|s| s.state() == State::Downloading)
                        })
                        .count(),
                    done: e.done,
                    paused: e.file.is_paused(),
                    stopped: e.stopped,
                    insufficient: e.insufficient,
                    status: e.file.status(),
                    transferred: e.file.transferred(),
                    part_met_name: e
                        .file
                        .met_path()
                        .file_stem()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    priority: e.file.info().down_priority,
                    auto_priority: e.file.info().auto_down_priority,
                    up_priority: e.file.info().up_priority,
                    auto_up_priority: e.file.info().auto_up_priority,
                    category: e.file.info().category,
                    last_seen_complete: e.file.info().last_seen_complete,
                    lost_to_corruption: e.file.lost_to_corruption(),
                    saved_by_ich: e.file.saved_by_ich(),
                    comments: self
                        .sources
                        .values()
                        .filter(|s| s.file == hash && (s.rating > 0 || !s.comment.is_empty()))
                        .filter(|s| {
                            !self.config.comment_filter.as_deref().is_some_and(|words| {
                                crate::chat::contains_any_keyword(&s.comment, words)
                            })
                        })
                        .map(|s| FileRating {
                            user_name: s
                                .hello
                                .as_ref()
                                .and_then(|h| h.name.clone())
                                .unwrap_or_default(),
                            file_name: s.file_name.clone().unwrap_or_default(),
                            rating: s.rating,
                            comment: s.comment.clone(),
                        })
                        // `GetKadNotesComments`: then the Kad notes, named
                        // by the publisher's IP.
                        .chain(notes_comments(
                            &e.kad_notes,
                            self.config.comment_filter.as_deref(),
                        ))
                        .collect(),
                    kad_comment_searching: e.kad_notes_searching,
                    gained_by_compression: e.file.gained_by_compression(),
                    last_changed: e.file.last_changed(),
                    dl_active_time: e.file.dl_active_time(),
                    gaps: e.file.gaps().iter().collect(),
                    requested: e.file.requested_inclusive().to_vec(),
                    part_frequency: e.file.part_frequency().to_vec(),
                    source_names: {
                        let mut names = std::collections::BTreeMap::<String, u32>::new();
                        for s in self.sources.values().filter(|s| s.file == hash) {
                            if let Some(n) = &s.file_name {
                                *names.entry(n.clone()).or_default() += 1;
                            }
                        }
                        names.into_iter().collect()
                    },
                    a4af: self
                        .sources
                        .values()
                        .filter(|s| s.file == hash && self.is_a4af(s))
                        .count(),
                    a4af_auto: e.a4af_auto,
                }
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    /// Each source's peer (`CClientList`'s download clients), by address.
    pub fn source_peers(&self) -> Vec<SourcePeer> {
        let mut by_addr: std::collections::BTreeMap<SocketAddr, Vec<(u64, &Source)>> =
            Default::default();
        for (&id, s) in &self.sources {
            by_addr.entry(s.endpoint.addr).or_default().push((id, s));
        }
        by_addr
            .into_iter()
            .map(|(addr, mut list)| {
                list.sort_by_key(|(id, _)| *id);
                let (a4af, asked): (Vec<_>, Vec<_>) =
                    list.into_iter().partition(|(_, s)| self.is_a4af(s));
                // The one asked for: connected first, then the oldest.
                let (_, s) = asked
                    .iter()
                    .find(|(_, s)| s.conn.is_some())
                    .or_else(|| asked.first())
                    .or_else(|| a4af.first())
                    .copied()
                    .expect("a peer has a source");
                let session = s
                    .conn
                    .and_then(|c| self.conns.get(&c))
                    .and_then(|c| c.session.as_ref())
                    .map(Session::state);
                let parts = s.parts.as_ref().and_then(|p| {
                    let e = self.files.get(&s.file)?;
                    let n = ed2k_peer::part_status::part_count(e.file.size()) as usize;
                    Some((0..n).map(|i| p.has(i)).collect())
                });
                let next_ask = (s.conn.is_none() && s.state == SourceState::Idle)
                    .then(|| self.next_ask(s))
                    .flatten();
                SourcePeer {
                    contact_route: s.route,
                    contact_at: s.route_at,
                    connection_route: s.connection,
                    next_ask,
                    addr,
                    user_hash: s
                        .endpoint
                        .user_hash
                        .or_else(|| s.hello.as_ref().map(|h| h.user_hash)),
                    hello: s.hello.as_deref().cloned(),
                    origin: s.origin,
                    origins: s.origins,
                    file: s.file,
                    a4af: a4af
                        .iter()
                        .map(|(_, o)| o.file)
                        .filter(|f| *f != s.file)
                        .collect(),
                    state: s.state,
                    session,
                    remote_rank: s.remote_rank,
                    remote_queue_full: s.remote_queue_full,
                    parts,
                    file_name: s.file_name.clone(),
                    conn: s.conn,
                    obfuscated: false,
                    transferred_down: s.received,
                    last_downloading_part: s.last_downloading_part,
                    old_remote_rank: s.old_remote_rank,
                    os_info: s
                        .conn
                        .and_then(|c| self.conns.get(&c))
                        .and_then(|c| c.session.as_ref())
                        .and_then(|ses| ses.peer_os())
                        .map(str::to_owned),
                    next_requested_part: {
                        let pending: Vec<u16> = s
                            .conn
                            .and_then(|c| self.conns.get(&c))
                            .and_then(|c| c.session.as_ref())
                            .map(|ses| {
                                ses.pending_blocks()
                                    .map(|b| (b.start / ed2k_types::ed2k::PARTSIZE) as u16)
                                    .collect()
                            })
                            .unwrap_or_default();
                        next_requested_part(&pending, s.last_downloading_part)
                    },
                }
            })
            .collect()
    }

    pub fn stats(&self) -> QueueStats {
        let mut by_origin = [0usize; 5];
        for s in self.sources.values() {
            by_origin[match s.origin {
                Origin::Server => 0,
                Origin::Kad => 1,
                Origin::SourceExchange => 2,
                Origin::Manual => 3,
                Origin::SourceSeeds => 4,
            }] += 1;
        }
        QueueStats {
            received: self.received,
            connections: self.conns.len(),
            sources: self.sources.len(),
            by_origin,
            gained_origin: self.gained_origin,
            sx: self.sx,
            ipv6: self.ipv6_stats,
            routes: self.routes,
            pointer: self.pointer_stats,
            traffic_down: self.traffic,
            traffic_up: Default::default(),
        }
    }

    /// `CanAddSource` / `CheckAndAddSource`: take a source of `file`.
    /// False for an unknown or finished file, a bad address, ourselves, a
    /// source already known (whose missing details are filled in), one
    /// that failed recently, or a full list.
    /// `AddNote`: a Kad note of a download, newest first; one per
    /// publisher (by IP or Kad ID). Whether it was new.
    pub fn add_kad_note(&mut self, file: Md4Hash, note: NoteResult) -> bool {
        let Some(e) = self.files.get_mut(&file) else {
            return false;
        };
        add_note(&mut e.kad_notes, note)
    }

    /// `SetKadCommentSearchRunning`
    pub fn set_kad_notes_searching(&mut self, file: Md4Hash, on: bool) {
        if let Some(e) = self.files.get_mut(&file) {
            e.kad_notes_searching = on;
        }
    }

    pub fn add_source(
        &mut self,
        file: Md4Hash,
        ep: Endpoint,
        origin: Origin,
        now: Instant,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        let taken = self.add_source_into(file, ep, origin, now, &mut out);
        if origin == Origin::Server && ep.addr.is_ipv6() {
            if taken {
                self.ipv6_stats.server_sources_accepted += 1;
            } else {
                self.ipv6_stats.server_sources_ignored += 1;
            }
        }
        out
    }

    fn add_source_into(
        &mut self,
        file: Md4Hash,
        mut ep: Endpoint,
        origin: Origin,
        now: Instant,
        out: &mut Vec<Action>,
    ) -> bool {
        // A server record whose ID is an IPv4 the source is known at is
        // that HighID: one at an IP ending in .0 keeps its dial
        // (aMule-org #2469).
        if let Some(id) = ep.low_id {
            let at = SocketAddr::from((ed2k_server::packets::id_to_ip(id), ep.addr.port()));
            if self
                .sources
                .values()
                .any(|s| s.file == file && s.endpoint.low_id.is_none() && s.endpoint.addr == at)
            {
                ep.addr = at;
                ep.low_id = None;
                ep.low_server = None;
            }
        }
        let refused = |why, out: &mut Vec<Action>| {
            out.push(Action::Report(Report::SourceRefused {
                file,
                addr: ep.addr,
                why,
            }));
            false
        };
        // `CheckAndAddSource`: none for a stopped file.
        match self.files.get(&file) {
            Some(e) if !e.done && !e.stopped => {}
            Some(e) if e.stopped => return refused("the file is stopped", out),
            _ => return false,
        }
        let good = match ep.addr.ip() {
            // A LowID source has no address to judge yet.
            IpAddr::V4(_) if ep.low_id.is_some() => true,
            IpAddr::V4(v4) => is_good_ip(v4, self.config.filter_lan),
            IpAddr::V6(v6) => {
                self.config.ipv6 && (self.config.ipv6_any_scope || is_global_ipv6(v6))
            }
        };
        // Each drop logged, as aMule-org #2314 has them.
        if ep.addr.port() == 0 || !good {
            return refused(
                if ep.addr.is_ipv6() && ep.addr.port() != 0 {
                    "an IPv6 address we do not use"
                } else {
                    "invalid, or a LAN address while LAN addresses are filtered"
                },
                out,
            );
        }
        if ep.low_id.is_none() && self.refuses(ep.addr.ip(), now) {
            return refused("IP filtered or banned", out);
        }
        if self
            .config
            .obfuscation
            .refuses_source(ep.crypt, ep.user_hash.is_some())
            && !self.awaits_cross_server_crypt(&ep)
        {
            return refused("encryption settings do not match", out);
        }
        let our_ip = Ipv4Addr::from(self.config.ours.id.to_le_bytes());
        let ours = match ep.addr.ip() {
            IpAddr::V4(v4) => v4 == our_ip,
            IpAddr::V6(v6) => self.config.ours.ipv6 == Some(v6),
        };
        if (ours && ep.addr.port() == self.config.ours.port)
            || ep.user_hash == Some(self.config.ours.user_hash)
        {
            return refused("our own address", out);
        }
        // A LowID's address names it only on its server.
        if let Some(s) = self.sources.values_mut().find(|s| {
            s.file == file
                && ((s.endpoint.addr == ep.addr && s.endpoint.low_server == ep.low_server)
                    || (ep.user_hash.is_some() && s.endpoint.user_hash == ep.user_hash))
        }) {
            if s.endpoint.user_hash.is_none() {
                s.endpoint.user_hash = ep.user_hash;
            }
            // `AdoptSourceOrigins`: the copy kept was seen here too, a
            // channel beyond its first counted (aMule-org #2501).
            if s.origins & origin.bit() == 0 {
                s.origins |= origin.bit();
                self.gained_origin += 1;
            }
            s.endpoint.crypt |= ep.crypt;
            // A Kad result is the only source of a buddy route: the copy
            // kept takes what it lacks from it (aMule-org #2462), so a
            // source known from a server or source exchange keeps its
            // queue place through its buddy.
            // Counted as the statistics' Source Contact Routes do
            // (aMule-org #2491).
            let mut took = false;
            match (s.endpoint.buddy, ep.buddy) {
                (None, Some(b)) => {
                    s.endpoint.buddy = Some(b);
                    took = true;
                }
                (Some(kept), Some(b)) if kept.kad != b.kad => {
                    s.fallback_buddy = Some(b);
                    self.routes.merge_kept_fallback += 1;
                }
                _ => {}
            }
            // A copy from another channel takes the pointer mark when the
            // Kad copy merges into it (aMule-org #2568), when it has a
            // buddy: one with no route but its pointer (a type 7) never
            // keeps a copy that is dialled from being dialled, and a
            // dialled copy ends the wait for its pointer (#2582).
            if s.endpoint.buddy.is_some() {
                s.endpoint.kad_pointer = s.endpoint.kad_pointer.or(ep.kad_pointer);
            } else if ep.kad_pointer.is_none() && ep.low_id.is_none() {
                s.endpoint.kad_pointer = None;
            }
            if s.endpoint.direct_udp.is_none() && ep.direct_udp.is_some() {
                s.endpoint.direct_udp = ep.direct_udp;
                took = true;
            }
            if s.endpoint.natt.is_none() && ep.natt.is_some() {
                s.endpoint.natt = ep.natt;
                took = true;
            }
            self.routes.merge_took_route += u64::from(took);
            return false;
        }
        // `IsDeadSource`: known to be dead or useless, for every download
        // or for this one.
        let key = dead_key(&ep);
        if self.global_dead.is_dead(&key, now)
            || self
                .dead
                .get_mut(&file)
                .is_some_and(|d| d.is_dead(&key, now))
        {
            return refused("on the dead source list", out);
        }
        if self.source_count(&file) >= self.config.max_sources_per_file {
            return false;
        }
        let id = self.id();
        self.sources.insert(
            id,
            Source {
                file,
                endpoint: ep,
                origin,
                origins: origin.bit(),
                state: SourceState::Idle,
                conn: None,
                last_asked: None,
                last_part: None,
                parts: None,
                queued_parts: None,
                complete: false,
                aich_root: None,
                last_sources_asked_peer: None,
                udp: None,
                meta_counted: false,
                crypt_udp: false,
                callback_unanswered: false,
                callback_other_layout: false,
                callback_round: 0,
                fallback_buddy: None,
                route_failed: false,
                route: contact_route::NONE,
                route_at: None,
                on_fallback: false,
                server_route_failed: false,
                connection: connection_route::NONE,
                punch_rounds: 0,
                retry_at: None,
                pointer_waiting: false,
                pointer_next: 0,
                pointer_misses: 0,
                pointer_asked: false,
                rendezvous_after_punch: false,
                file_name: None,
                rating: 0,
                comment: String::new(),
                udp_pending: false,
                v6_dial: false,
                v6_unanswered: false,
                reask_alias: false,
                alias_missed: false,
                remote_queue_full: false,
                hello: None,
                remote_rank: None,
                received: 0,
                last_downloading_part: 0,
                old_remote_rank: None,
                swap_suspended_until: None,
            },
        );
        out.push(Action::Report(Report::SourceAdded {
            file,
            addr: ep.addr,
            origin,
        }));
        true
    }

    /// `OP_CALLBACK_FAIL` naming the LowID it refuses and why (aMule-org
    /// #2652): while we ask IPv6 callbacks, `ActOnIPv6CallbackRefusal`
    /// (#2620): reasons 1-3 end them for this server session, 6 for that
    /// source; its IPv4 steps go now. Otherwise the refusal of that
    /// source's classic callback.
    pub fn server_callback_refused(
        &mut self,
        low_id: u32,
        reason: u8,
        now: Instant,
    ) -> Vec<Action> {
        let we_low = self.config.ours.id != 0 && self.config.ours.id < 0x0100_0000;
        if we_low && self.config.ipv6_callback {
            match reason {
                1..=3 => self.v6_callback_refused = true,
                6 => {
                    self.v6_callback_declined.insert(low_id);
                }
                _ => {}
            }
            let server = self.config.server;
            for s in self.sources.values_mut().filter(|s| {
                s.endpoint.low_id == Some(low_id)
                    && server.is_some_and(|(a, _)| s.endpoint.low_server == Some(a))
                    && s.conn.is_none()
            }) {
                if server.is_some_and(|(_, punch)| punch) {
                    s.retry_at = Some(now);
                }
            }
            return Vec::new();
        }
        // The callback out for that LowID is the refused one.
        let named = self.server_callbacks.iter().position(|(id, _)| {
            self.sources
                .get(id)
                .is_some_and(|s| s.endpoint.low_id == Some(low_id))
        });
        match named {
            Some(i) => {
                let entry = self.server_callbacks.remove(i);
                let others = std::mem::replace(&mut self.server_callbacks, vec![entry]);
                let out = self.server_callback_failed(now);
                self.server_callbacks.extend(others);
                out
            }
            None => self.server_callback_failed(now),
        }
    }

    /// `OP_CALLBACK_FAIL`: our server could not pass a callback request on
    /// (the source left it, say). The answer names no request: with one
    /// out, the refusal is its, and that source is given up at once rather
    /// than waited for; with more, each waits for its time as before
    /// (aMule-org #2617). One with a Kad buddy as well moves on to it
    /// (aMule-org #2469).
    pub fn server_callback_failed(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        self.server_callbacks.retain(|(id, at)| {
            now.saturating_duration_since(*at) < SERVER_CALLBACK_WAIT
                && self
                    .sources
                    .get(id)
                    .is_some_and(|s| s.state == SourceState::Idle && s.conn.is_none())
        });
        if let [(id, _)] = self.server_callbacks[..] {
            self.server_callbacks.clear();
            // A source with another route is not given up for this one:
            // its Kad buddy is asked at once (aMule-org #2469).
            if let Some(s) = self
                .sources
                .get_mut(&id)
                .filter(|s| s.endpoint.buddy.is_some())
            {
                s.server_route_failed = true;
                s.route_failed = true;
                s.retry_at = Some(now);
                self.routes.next_route += 1;
                return out;
            }
            self.drop_source(
                id,
                "Its server refused the callback",
                Dead::No,
                now,
                &mut out,
            );
        }
        out
    }

    /// `CClientList::FilterQueues`, as far as the downloads go: the
    /// sources the IP filter now blocks are dropped and hung up on.
    pub fn filter_clients(&mut self, now: Instant, out: &mut Vec<Action>) {
        let blocked: Vec<u64> = self
            .sources
            .iter()
            .filter(|(_, s)| self.blocks(s.endpoint.addr.ip()))
            .map(|(id, _)| *id)
            .collect();
        for id in blocked {
            if let Some(conn) = self.sources.get(&id).and_then(|s| s.conn) {
                out.push(Action::Close { conn });
            }
            self.drop_source(id, "Filtered by IPFilter", Dead::No, now, out);
        }
    }

    fn drop_source(&mut self, id: u64, why: &str, dead: Dead, now: Instant, out: &mut Vec<Action>) {
        let Some(s) = self.sources.remove(&id) else {
            return;
        };
        if let (Some(parts), Some(e)) = (&s.parts, self.files.get_mut(&s.file)) {
            e.file.remove_source(parts);
        }
        // `AddDeadSource`, on the download's list or the client list's.
        match dead {
            Dead::File => self
                .dead
                .entry(s.file)
                .or_insert_with(|| DeadSources::new(false, now))
                .add(dead_key(&s.endpoint), now),
            Dead::Global => self.global_dead.add(dead_key(&s.endpoint), now),
            Dead::No => {}
        }
        out.push(Action::Report(Report::SourceDropped {
            file: s.file,
            addr: s.endpoint.addr,
            why: why.to_owned(),
        }));
    }

    /// `CPartFile::Process` for `DS_ONQUEUE` and `UDPReaskForDownload`:
    /// a queued source with a UDP port is asked again over UDP shortly
    /// before its TCP reask is due; an answer puts the TCP reask off.
    /// Only while others can reach us (a HighID), with a UDP port of our
    /// own, and not when the source is to be asked for sources (that
    /// needs TCP).
    ///
    /// A firewalled source (one reached through its Kad buddy) is asked
    /// through the buddy instead (`OP_REASKCALLBACKUDP`), unobfuscated;
    /// it answers us directly: as a LowID, only while Kad found our UDP
    /// open, or the answer does not get in (aMule-org #2849).
    /// The IPv6 a LowID source is reasked at over UDP (`UdpReaskTarget`,
    /// aMule-org #2827): the one its hello advertised, while we reask over
    /// IPv6. Its IPv4 NAT usually drops a reask; a HighID keeps its IPv4
    /// reask.
    fn reask_alias(&self, s: &Source) -> Option<std::net::Ipv6Addr> {
        if !self.config.udp6 || s.endpoint.addr.is_ipv6() {
            return None;
        }
        let h = s.hello.as_ref()?;
        if s.endpoint.low_id.is_none() && !(h.id != 0 && h.id < 0x0100_0000) {
            return None;
        }
        h.ipv6
            .filter(|v6| self.config.ipv6_any_scope || is_global_ipv6(*v6))
            .filter(|v6| self.config.ours.ipv6 != Some(*v6))
    }

    fn udp_reasks(&mut self, now: Instant, out: &mut Vec<Action>) {
        if self.config.ours.udp_port == 0 {
            return;
        }
        let high_id = self.config.ours.id >= 0x0100_0000;
        let early = self.config.reask.saturating_sub(UDP_REASK_EARLY);
        let udp6 = self.config.udp6;
        let ids: Vec<u64> = self
            .sources
            .iter()
            .filter(|(_, s)| {
                // An IPv6 source is reasked at its IPv6 while we advertise
                // one, firewalled on IPv4 or not: that address is ours
                // alone (aMule-org #2804, #2830); never through a buddy.
                // A LowID of a server is known by no IPv4 of its own:
                // reasked only through its buddy or at its IPv6 alias.
                let v6 = s.endpoint.addr.is_ipv6();
                let relay = s.endpoint.buddy.is_some() && self.config.kad_udp_open;
                let alias = self.reask_alias(s).is_some();
                s.state == SourceState::OnQueue
                    && s.conn.is_none()
                    && !s.udp_pending
                    && s.udp.is_some()
                    && (!v6 || udp6)
                    && (v6 || alias || relay || (high_id && s.endpoint.low_id.is_none()))
                    && s.last_asked
                        .is_some_and(|t| now.saturating_duration_since(t) > early)
            })
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            let s = &self.sources[&id];
            let Some(e) = self.files.get(&s.file) else {
                continue;
            };
            if e.done || e.file.is_stopped() {
                continue;
            }
            // Only a direct reask gives way to asking for sources over TCP
            // (the buddy branch of `UDPReaskForDownload` does not check).
            let count = self.source_count(&s.file);
            if s.endpoint.buddy.is_none() && wants_sources(&self.config, e, s, count, now) {
                continue;
            }
            // A reask counts as a request (aMule-org #2551).
            let peer = s.endpoint.addr;
            if !self.asks.get(&peer).is_none_or(|a| ask_allowed(a, now)) {
                continue;
            }
            let (port, version) = s.udp.unwrap_or_default();
            let complete = self
                .sources
                .values()
                .filter(|o| o.file == s.file && o.complete)
                .count();
            let ping = UdpPacket::ReaskFilePing {
                file: s.file,
                parts: Some(e.file.part_status()),
                complete_sources: Some(complete.min(u16::MAX as usize) as u16),
            };
            let datagram = ping.to_datagram(version);
            let obfuscate_for = s.endpoint.user_hash.filter(|_| s.crypt_udp);
            // After an unanswered reask at its alias, the other family, if
            // it has a way there: its IPv6 may take TCP through a pinhole
            // but drop UDP (aMule-org #2827).
            let other = (s.endpoint.buddy.is_some() && self.config.kad_udp_open)
                || (high_id && s.endpoint.low_id.is_none());
            let alias = self.reask_alias(s).filter(|_| !(s.alias_missed && other));
            let at = match (alias, s.endpoint.addr.ip()) {
                (Some(a), _) => Some(a),
                (None, IpAddr::V6(v6)) => Some(v6),
                _ => None,
            };
            {
                let s = self.sources.get_mut(&id).unwrap();
                s.reask_alias = alias.is_some();
                s.alias_missed = false;
            }
            let s = &self.sources[&id];
            if let Some(v6) = at {
                // Never plain under "require obfuscation" (aMule-org
                // #2804).
                if obfuscate_for.is_none() && self.config.obfuscation.required() {
                    continue;
                }
                out.push(Action::SendUdp6(UdpOut6 {
                    to: std::net::SocketAddrV6::new(v6, port, 0, 0),
                    payload: datagram,
                    obfuscate_for,
                }));
                self.asks.entry(peer).or_default().request(now);
                self.sources.get_mut(&id).unwrap().udp_pending = true;
                continue;
            }
            match s.endpoint.buddy {
                Some(route) => {
                    let relayed = UdpPacket::ReaskCallbackUdp {
                        buddy_id: if s.callback_other_layout {
                            ed2k_kad::search::buddy_id_other_layout(route.id)
                        } else {
                            route.id
                        }
                        .to_be_bytes(),
                        ping: datagram[2..].to_vec(),
                    };
                    out.push(Action::SendUdp(UdpOut {
                        to: route.kad,
                        payload: relayed.to_datagram(version),
                        obfuscate_for: None,
                    }));
                }
                None => {
                    // UDP reasks stay on IPv4 for now.
                    let IpAddr::V4(v4) = s.endpoint.addr.ip() else {
                        continue;
                    };
                    let to = SocketAddrV4::new(v4, port);
                    let obfuscate_for = s.endpoint.user_hash.filter(|_| s.crypt_udp);
                    out.push(Action::SendUdp(UdpOut {
                        to,
                        payload: datagram,
                        obfuscate_for,
                    }));
                }
            }
            self.asks.entry(peer).or_default().request(now);
            self.sources.get_mut(&id).unwrap().udp_pending = true;
        }
    }

    /// A client UDP datagram (decrypted) from `from` that answers a reask
    /// of ours (`OP_REASKACK`, `OP_QUEUEFULL`, `OP_FILENOTFOUND`): it goes
    /// to the source waiting for an answer at that address
    /// (`GetDownloadClientByIP_UDP`).
    pub fn udp_packet(
        &mut self,
        from: impl Into<SocketAddr>,
        datagram: &[u8],
        now: Instant,
    ) -> Vec<Action> {
        let from: SocketAddr = from.into();
        let mut out = Vec::new();
        let ip = from.ip();
        // `MatchUdpSource`: the address it is known by, then the IPv6 alias
        // a reask of ours went to (aMule-org #2827).
        let names = |s: &Source| {
            s.endpoint.addr.ip() == ip
                || (s.reask_alias
                    && s.hello.as_ref().and_then(|h| h.ipv6).map(IpAddr::V6) == Some(ip))
        };
        let exact = self.sources.iter().find(|(_, s)| {
            s.udp_pending && names(s) && s.udp.is_some_and(|(p, _)| p == from.port())
        });
        // From another port when no other source has the IP: a LowID behind
        // a NAT that changes ports answers a relayed reask from a new one
        // (aMule-org #2874). Not `OP_FILENOTFOUND`, which drops the source.
        let (id, exact) = match exact {
            Some((&id, _)) => (id, true),
            None => {
                let mut at_ip = self.sources.iter().filter(|(_, s)| names(s));
                match (at_ip.next(), at_ip.next()) {
                    (Some((&id, s)), None) if s.udp_pending => (id, false),
                    _ => return out,
                }
            }
        };
        let s = &self.sources[&id];
        let version = s.udp.map(|(_, v)| v);
        let (file, addr) = (s.file, s.endpoint.addr);
        let via_alias = ip.is_ipv6() && addr.is_ipv4();
        // From a source our crypt fields (`0xAD`) went to: a target without
        // the extension answers them `OP_FILENOTFOUND`, which keeps the
        // source (aMule-org #2952).
        let fields_answer = self.crypt_reasks.iter().position(|(i, t)| {
            *i == ip && now.saturating_duration_since(*t) <= CALLBACK_CRYPT_ANSWER
        });
        match UdpPacket::parse(datagram, version) {
            Ok(UdpPacket::FileNotFound) if fields_answer.is_some() => {
                self.crypt_reasks.remove(fields_answer.unwrap());
            }
            // `UDPReaskACK`
            Ok(UdpPacket::ReaskAck { rank, .. }) => {
                let s = self.sources.get_mut(&id).unwrap();
                s.udp_pending = false;
                s.remote_queue_full = false;
                s.old_remote_rank = s.remote_rank;
                s.remote_rank = Some(rank);
                s.last_asked = Some(now);
                out.push(Action::Report(Report::Queued {
                    file,
                    addr,
                    rank: Some(u32::from(rank)),
                }));
            }
            // `UDPReaskQueueFull`: an answer only when our last ask found
            // the queue full too; one that has us queued sends it to a
            // reask it could not match, and the TCP ask follows (aMule-org
            // #2832).
            // At its alias, neither answer nor miss: only an uploader that
            // could not match the reask sends it, and the TCP ask that
            // follows goes over IPv6 (aMule-org #2827).
            Ok(UdpPacket::QueueFull) if via_alias => {
                let s = self.sources.get_mut(&id).unwrap();
                s.udp_pending = false;
                s.reask_alias = false;
            }
            Ok(UdpPacket::QueueFull) => {
                let s = self.sources.get_mut(&id).unwrap();
                if s.remote_queue_full {
                    s.udp_pending = false;
                    s.last_asked = Some(now);
                }
            }
            // `UDPReaskFNF`
            Ok(UdpPacket::FileNotFound) if exact => {
                self.drop_source(id, "file not found (UDP)", Dead::File, now, &mut out);
            }
            _ => {}
        }
        out
    }

    /// `AnswerSourceRequest` and `CPartFile::CreateSrcInfoPacket`: the
    /// answer to a peer's source request for a file we download, at most
    /// once in 40 minutes for a rare file (and 160 otherwise) for each
    /// peer. The sources passed on are HighIDs whose hello we had, that
    /// send to us or have us queued with room, and have a part the peer
    /// lacks; only one with parts we know of. None: nothing to send.
    pub fn answer_sources(&mut self, want: &Report, now: Instant) -> Option<Packet> {
        use ed2k_peer::sources::AnswerBuilder;
        use ed2k_types::ed2k::{
            CONNECTION_LATENCY, MINCOMMONPENALTY, RARE_FILE, SOURCECLIENTREASKS,
        };
        let Report::SourcesWanted {
            user,
            file,
            version,
            peer_sx2,
            peer_sx1,
            peer_mod_misc,
            up_parts,
            ..
        } = want
        else {
            return None;
        };
        self.sx.requests += 1;
        // An SX1 request from a peer without SX1.
        if *version == 0 && *peer_sx1 == 0 {
            self.sx.unsupported += 1;
            return None;
        }
        let Some(e) = self.files.get(file).filter(|e| !e.done && !e.stopped) else {
            self.sx.unknown_file += 1;
            return None;
        };
        let n = ed2k_peer::part_status::part_count(e.file.size()) as usize;
        if up_parts
            .as_ref()
            .is_some_and(|p| p.wire_count() != 0 && p.wire_count() != n)
        {
            return None;
        }
        let count = self.sources.values().filter(|s| s.file == *file).count();
        let interval = if count <= RARE_FILE as usize {
            SOURCECLIENTREASKS
        } else {
            SOURCECLIENTREASKS * MINCOMMONPENALTY
        };
        let horizon = SOURCECLIENTREASKS * MINCOMMONPENALTY;
        self.src_requests
            .retain(|_, t| now.saturating_duration_since(*t) <= horizon);
        if self
            .src_requests
            .get(user)
            .is_some_and(|t| now.saturating_duration_since(*t) + CONNECTION_LATENCY <= interval)
        {
            self.sx.too_soon += 1;
            return None;
        }
        self.src_requests.insert(*user, now);
        use ed2k_peer::ext_sx::{self, MOD_MISCOPT_EXTENDED_XS, MOD_MISCOPT_EXTXS_SKIP_TAGS};
        let ours_ext = self
            .config
            .ours
            .mod_misc_options
            .is_some_and(|m| m & MOD_MISCOPT_EXTENDED_XS != 0);
        // Both hellos declare it and the peer asked for its version
        // (aMule-org #2473).
        if *peer_sx2
            && *version == ext_sx::VERSION
            && ours_ext
            && peer_mod_misc & MOD_MISCOPT_EXTENDED_XS != 0
        {
            let skips = peer_mod_misc & MOD_MISCOPT_EXTXS_SKIP_TAGS != 0;
            let natt = peer_mod_misc
                & (crate::downloader::MOD_MISCOPT_NAT_TRAVERSAL
                    | crate::downloader::MOD_MISCOPT_NAT_TRAVERSAL_QUIC)
                != 0;
            let mut answer = ext_sx::AnswerBuilder::new(*file, skips);
            for s in self.sources.values().filter(|s| s.file == *file) {
                if !Self::worth_passing_on(s, up_parts.as_ref(), n) {
                    continue;
                }
                let Some(r) = Self::ext_record(&s.endpoint) else {
                    continue;
                };
                if r.should_offer(skips, natt) {
                    answer.add(&r);
                    if r.is_low_id() && (r.buddy_port != 0 || r.buddy_id.is_some()) {
                        self.sx.low_id_buddy_sources += 1;
                    }
                }
                if answer.is_full() {
                    break;
                }
            }
            let sent = answer.len() as u64;
            let p = answer.finish();
            self.count_answer(p.is_some(), sent, true);
            return p;
        }
        let mut answer = AnswerBuilder::new(*file, *peer_sx2, *peer_sx1, *version);
        for s in self.sources.values().filter(|s| s.file == *file) {
            let ep = &s.endpoint;
            // The classic format: HighIDs only.
            let (SocketAddr::V4(addr), None, None, None, Some(hash)) =
                (ep.addr, ep.low_id, ep.buddy, ep.direct_udp, ep.user_hash)
            else {
                continue;
            };
            if !Self::worth_passing_on(s, up_parts.as_ref(), n) {
                continue;
            }
            answer.add(&ExchangedSource {
                id: u32::from_le_bytes(addr.ip().octets()),
                port: addr.port(),
                server: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                user_hash: Some(hash),
                crypt_options: Some(ep.crypt),
            });
            if answer.is_full() {
                break;
            }
        }
        let sent = answer.len() as u64;
        let p = answer.finish();
        self.count_answer(p.is_some(), sent, false);
        p
    }

    /// An answer built: sent with `sent` sources, or none to send.
    fn count_answer(&mut self, answered: bool, sent: u64, extended: bool) {
        if !answered {
            self.sx.no_sources += 1;
            return;
        }
        self.sx.answered += 1;
        self.sx.sources_sent += sent;
        if extended {
            self.sx.extended_answers += 1;
            self.sx.extended_sources += sent;
        }
    }

    /// A source worth passing on (`CreateSrcInfoPacket`): it sends to us
    /// or has us queued with room, and has a part the peer lacks, of the
    /// parts we know it has.
    fn worth_passing_on(s: &Source, up_parts: Option<&PartStatus>, n: usize) -> bool {
        let valid = s.state == SourceState::Connected
            || (s.state == SourceState::OnQueue && !s.remote_queue_full);
        let Some(parts) = s
            .parts
            .as_ref()
            .filter(|p| p.wire_count() == 0 || p.wire_count() == n)
        else {
            return false;
        };
        valid && (0..n).any(|i| parts.has(i) && !up_parts.is_some_and(|u| u.has(i)))
    }

    /// `GetExtendedSourceRecord`: a source as an ExtSX record, its route
    /// with it: a HighID's ID, a Kad LowID's buddy or direct callback, a
    /// server LowID's server.
    fn ext_record(ep: &Endpoint) -> Option<ed2k_peer::ext_sx::Record> {
        use ed2k_peer::ext_sx::Record;
        let SocketAddr::V4(addr) = ep.addr else {
            return None;
        };
        let base = Record {
            port: addr.port(),
            user_hash: ep.user_hash,
            connect_options: Some(ep.crypt),
            ..Default::default()
        };
        Some(match (ep.low_id, ep.buddy, ep.direct_udp) {
            (Some(id), ..) => {
                let SocketAddr::V4(server) = ep.low_server? else {
                    return None;
                };
                Record {
                    hybrid_id: id,
                    server_ip: *server.ip(),
                    server_port: server.port(),
                    ..base
                }
            }
            // A Kad LowID's ID is 1, as `CPartFile` makes it.
            (None, Some(b), _) => Record {
                hybrid_id: 1,
                callback_ip: *addr.ip(),
                buddy_ip: *b.kad.ip(),
                buddy_port: b.kad.port(),
                buddy_id: Some(b.id.to_be_bytes()),
                ..base
            },
            (None, None, Some(kad_port)) => Record {
                hybrid_id: 1,
                callback_ip: *addr.ip(),
                kad_port,
                connect_options: Some(ep.crypt | 0x08),
                ..base
            },
            (None, None, None) => Record {
                hybrid_id: u32::from_le_bytes(addr.ip().octets()).swap_bytes(),
                ..base
            },
        })
    }

    /// For tests: the sources at `addr` wait for a UDP answer from `port`.
    #[cfg(test)]
    pub(crate) fn test_udp_pending(&mut self, addr: SocketAddr, port: u16) {
        for s in self
            .sources
            .values_mut()
            .filter(|s| s.endpoint.addr == addr)
        {
            s.udp_pending = true;
            s.udp = Some((port, 4));
        }
    }

    /// For tests: the sources at `addr` last asked at `t`, and that many
    /// requests counted to their uploader then.
    #[cfg(test)]
    pub(crate) fn test_asked(&mut self, addr: SocketAddr, t: Instant, requests: usize) {
        for s in self
            .sources
            .values_mut()
            .filter(|s| s.endpoint.addr == addr)
        {
            s.last_asked = Some(t);
        }
        for i in 0..requests {
            self.asks
                .entry(addr)
                .or_default()
                .request(t + Duration::from_secs(i as u64));
        }
    }

    /// When a source not connected is asked next: once due, and not before
    /// its uploader's budget allows an early request (`GetNextAskTime`).
    fn next_ask(&self, s: &Source) -> Option<Instant> {
        let wait = match s.state {
            SourceState::NoNeededParts => self.config.reask * 2,
            _ => self.config.reask,
        };
        let due = s.last_asked.map(|t| t + wait)?;
        let budget = self
            .asks
            .get(&s.endpoint.addr)
            .filter(|a| a.score() > 6)
            .and_then(|a| a.last_request())
            .map(|t| t + crate::bans::MIN_REQUEST_TIME);
        Some(budget.map_or(due, |b| due.max(b)))
    }

    /// The IPv6 a source is dialled at instead of the address it is known
    /// by (`GetDialAddress`, aMule-org #1872, #1938): the one its hello
    /// advertised (`CT_MOD_IP_V6`), while we dial IPv6 (a usable local
    /// IPv6, no proxy), at its TCP port. Not one that went unanswered, ours,
    /// one on our /64 while LAN addresses are filtered (#2867: it would be
    /// refused there), one the IP filter or a ban refuses, nor for a uTP
    /// route. Also a LowID's or firewalled source's, before its callback
    /// (aMule-org #1940). The source keeps the identity it is known by.
    fn advertised_dial(&self, s: &Source, now: Instant) -> Option<SocketAddr> {
        if !self.config.ipv6 || s.v6_unanswered || s.endpoint.utp {
            return None;
        }
        let hello = s.hello.as_ref()?;
        let v6 = hello.ipv6?;
        if !(self.config.ipv6_any_scope || is_global_ipv6(v6))
            || s.endpoint.addr.ip() == IpAddr::V6(v6)
        {
            return None;
        }
        if let Some(our) = self.config.ours.ipv6 {
            if our == v6 || (self.config.filter_lan && our.octets()[..8] == v6.octets()[..8]) {
                return None;
            }
        }
        if self.refuses(v6, now) {
            return None;
        }
        let port = if hello.port != 0 {
            hello.port
        } else {
            s.endpoint.addr.port()
        };
        Some(SocketAddr::from((v6, port)))
    }

    /// Whether a source is due to be asked (`SourceRetryPolicy::IsDue`).
    fn due(&self, s: &Source, now: Instant) -> bool {
        if s.conn.is_some() {
            return false;
        }
        if s.retry_at.is_some_and(|t| now >= t) {
            return true;
        }
        let wait = match s.state {
            SourceState::NoNeededParts => self.config.reask * 2,
            // `LowToLowRoundDelay`: the reask time, doubled for each round
            // that reached no one, up to 4 hours.
            _ if s.endpoint.low_id.is_some() && s.punch_rounds > 1 => (self.config.reask
                * 2u32.saturating_pow(s.punch_rounds - 1))
            .min(Duration::from_secs(4 * 3600)),
            _ => self.config.reask,
        };
        s.last_asked
            .is_none_or(|t| now.saturating_duration_since(t) > wait)
    }

    /// The periodic work (`CDownloadQueue::Process`): time-outs, flushing
    /// the files, and connecting to the sources that are due.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut out_early = Vec::new();
        // Forgotten as aMule's client list forgets a deleted client's
        // score: 1 h 34 min after its last request.
        self.asks.retain(|_, a| {
            a.last_request()
                .is_some_and(|t| now.saturating_duration_since(t) < ASK_SCORE_KEPT)
        });
        // The AICH requests held back, tried again every minute.
        let retry: Vec<(Md4Hash, u16, AichHash)> = self
            .aich_waiting
            .iter()
            .filter(|(.., t)| now.saturating_duration_since(*t) >= AICH_RETRY)
            .map(|&(f, p, r, _)| (f, p, r))
            .collect();
        if !retry.is_empty() {
            self.aich_waiting
                .retain(|(.., t)| now.saturating_duration_since(*t) < AICH_RETRY);
            let mut sent = Vec::new();
            for (f, p, r) in retry {
                // A minute on, a source that failed may be asked again.
                self.ask_aich(f, p, r, true, now, &mut sent);
            }
            out_early.extend(sent);
        }
        let mut out = Vec::new();
        out.extend(out_early);
        self.count_active(now);

        let ids: Vec<ConnId> = self.conns.keys().copied().collect();
        for conn in ids {
            self.with_session(conn, now, &mut out, |s, view, now| s.tick(view, now));
        }

        // `Process`: with an eighth of the write budget spent, every file
        // with data buffered writes it.
        let flush_due = self
            .last_flush
            .is_none_or(|t| now.saturating_duration_since(t) >= self.config.flush_every)
            || (self.buffered_bytes() > 0 && self.should_flush());
        if flush_due {
            self.last_flush = Some(now);
            let hashes: Vec<Md4Hash> = self.files.keys().copied().collect();
            for h in hashes {
                let e = self.files.get_mut(&h).unwrap();
                if !e.done {
                    let _ = e.file.flush();
                }
                self.file_events(h, now, &mut out);
            }
        }

        self.udp_reasks(now, &mut out);

        // `CFileAutoClose`: downloads idle for ten minutes let their
        // `.part` go until they are used again.
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for e in self.files.values_mut().filter(|e| !e.done) {
            e.file.close_if_idle(unix);
        }

        self.a4af_auto_swaps(now);
        self.update_average_conns();
        if self
            .interval_start
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(5))
        {
            self.interval_start = Some(now);
            self.opened_in_interval = 0;
        }
        // Connect to the sources that are due, the longest waiting first.
        let room = self.config.max_connections.saturating_sub(self.conns.len());
        // Equally due, a peer's source of the file it is to be asked for
        // goes first (a swap's choice).
        let mut due: Vec<(Option<Instant>, bool, u64)> = self
            .sources
            .iter()
            .filter(|(_, s)| {
                self.files
                    .get(&s.file)
                    .is_some_and(|e| !e.done && !e.file.is_stopped())
                    && self.due(s, now)
            })
            .map(|(&id, s)| {
                let other = self
                    .asked_file
                    .get(&s.endpoint.addr)
                    .is_some_and(|f| *f != s.file);
                (s.last_asked, other, id)
            })
            .collect();
        due.sort();
        // One connection per peer, as aMule has one client object per peer
        // (asking it for several files over parallel connections confuses
        // it): a peer that is a source of several files is asked for one at
        // a time.
        // A LowID is a peer only with its server.
        let mut busy: Vec<(SocketAddr, Option<SocketAddr>)> = self
            .sources
            .values()
            .filter(|s| s.conn.is_some())
            .map(|s| (s.endpoint.addr, s.endpoint.low_server))
            .collect();
        let mut started = 0;
        for (_, _, id) in due {
            if started == room.min(self.config.max_new_per_tick) {
                break;
            }
            let addr = self.sources[&id].endpoint.addr;
            let peer = (addr, self.sources[&id].endpoint.low_server);
            if busy.contains(&peer) {
                continue;
            }
            // `TooManySockets`: more opened in these five seconds than
            // `MaxConnectionsPerFiveSeconds` allows.
            // Fewer while the connections open spike above their average
            // (`GetMaxConperFiveModifier`).
            let allowed = self.config.max_conn_per_five as f32 * self.conn_per_five_modifier();
            if self.opened_in_interval as f32 > allowed {
                break;
            }
            // Banned since it was taken (`TryToConnect`): the source goes.
            if self.config.bans.is_banned(addr.ip(), now) {
                self.drop_source(id, "banned", Dead::Global, now, &mut out);
                continue;
            }
            // Its uploader counts our requests as `CheckForAggressive`
            // does (3 for one within `MIN_REQUESTTIME` of the last, a ban
            // at 10): an early ask (for another of its files) only while
            // our copy of that score is 6 or less; else it waits until it
            // is not early (aMule-org #2551).
            if !self.asks.get(&addr).is_none_or(|a| ask_allowed(a, now)) {
                continue;
            }
            busy.push(peer);
            started += 1;
            // The IPv6 its hello advertised is dialled before any callback
            // route: a LowID or firewalled source there takes our dial
            // (aMule-org #1940).
            let promoted = self.advertised_dial(&self.sources[&id], now);
            // `AskForDownload`: a UDP reask still pending at the TCP ask
            // went unanswered; one at its IPv6 alias is a miss there
            // (aMule-org #2827).
            {
                let s = self.sources.get_mut(&id).unwrap();
                if std::mem::take(&mut s.udp_pending) && s.reask_alias {
                    s.alias_missed = true;
                }
            }
            // A source that takes UDP only (`SupportsDirectUDPCallback`):
            // ask it to connect to us, if it can (we are reachable, and have
            // a UDP port to ask from). One packet, like a connection try.
            if let Some(udp) = self.sources[&id]
                .endpoint
                .direct_udp
                .filter(|_| promoted.is_none())
            {
                let ok = self.config.reachable && self.config.ours.udp_port != 0;
                let ours = &self.config.ours;
                let req = UdpPacket::DirectCallbackReq {
                    tcp_port: ours.port,
                    user_hash: ours.user_hash,
                    // GetMyConnectOptions(true, false)
                    connect_options: self.config.obfuscation.connect_options(),
                };
                let s = self.sources.get_mut(&id).unwrap();
                s.last_asked = Some(now);
                if ok {
                    self.asks.entry(addr).or_default().request(now);
                    let s = self.sources.get_mut(&id).unwrap();
                    let ep = s.endpoint;
                    let obfuscate_for = ep
                        .user_hash
                        .filter(|_| self.config.obfuscation.obfuscate_to(ep.crypt));
                    // Direct callbacks stay on IPv4 for now.
                    let IpAddr::V4(v4) = ep.addr.ip() else {
                        continue;
                    };
                    out.push(Action::SendUdp(UdpOut {
                        to: SocketAddrV4::new(v4, udp),
                        payload: req.to_datagram(0),
                        obfuscate_for,
                    }));
                    let s = self.sources.get_mut(&id).unwrap();
                    s.set_route(contact_route::DIRECT_UDP_CALLBACK, now);
                } else if !self.config.reachable {
                    // Neither side can be reached: the direct NAT-T path,
                    // when its record declares a transport we serve
                    // (`KeepsType6WhileFirewalled`).
                    let natt = self.config.natt_transports;
                    let ep = self.sources[&id].endpoint;
                    if let (Some((port, bits)), Some(user_hash), IpAddr::V4(ip)) =
                        (ep.natt, ep.user_hash, ep.addr.ip())
                    {
                        if bits & natt != 0 {
                            out.push(Action::Report(Report::DirectNatt {
                                user_hash,
                                udp: SocketAddrV4::new(ip, port),
                                crypt: ep.crypt,
                                transports: bits & natt,
                            }));
                            let s = self.sources.get_mut(&id).unwrap();
                            s.set_route(contact_route::NATT, now);
                        }
                    }
                }
                continue;
            }
            // A LowID source of our server: while we are HighID, the server
            // has it connect to us (`TryToConnect`, `OP_CALLBACKREQUEST`);
            // while we are LowID too, a round of the hole punch
            // (`TrySendLowIdHolePunchRequest`).
            // Its server refused the last callback: on to its buddy
            // (aMule-org #2469).
            // A punch round's answer window is over and nothing came: this
            // retry asks its buddy for the rendezvous; the next round
            // starts with the server again (aMule-org #2656).
            let s = self.sources.get_mut(&id).unwrap();
            let rendezvous_now = s.rendezvous_after_punch
                && s.retry_at.is_some_and(|t| now >= t)
                && s.endpoint.buddy.is_some();
            if rendezvous_now {
                s.rendezvous_after_punch = false;
                s.retry_at = None;
            }
            let s = &self.sources[&id];
            let server_route = s
                .endpoint
                .low_id
                .filter(|_| !(s.server_route_failed && s.endpoint.buddy.is_some()))
                .filter(|_| !rendezvous_now);
            if let Some(low_id) = server_route.filter(|_| promoted.is_none()) {
                let ours = self.config.ours.id;
                let we_low = ours != 0 && ours < 0x0100_0000;
                // Only on the server that gave the ID.
                let on_its_server = self
                    .config
                    .server
                    .filter(|(srv, _)| Some(*srv) == self.sources[&id].endpoint.low_server);
                // Another listed server that takes the cross-server
                // callback: an odd LowID of it is asked there.
                let foreign = self.sources[&id]
                    .endpoint
                    .low_server
                    .filter(|srv| on_its_server.is_none() && self.keeps_low_id_of(*srv))
                    .filter(|srv| self.config.foreign_servers.contains(srv))
                    .filter(|_| low_id & 1 == 1);
                // `ShouldRequestIPv6Callback`: first in a LowID-to-LowID
                // round, not again when its IPv4 steps come due; not to a
                // source whose IPv6 is on our network while LAN addresses
                // are filtered: it would refuse to dial us there (#2867).
                let on_our_net = self.config.filter_lan
                    && self.sources[&id]
                        .hello
                        .as_ref()
                        .and_then(|h| h.ipv6)
                        .zip(self.config.ours.ipv6)
                        .is_some_and(|(a, b)| a.octets()[..8] == b.octets()[..8]);
                let v6_callback = we_low
                    && self.config.ipv6_callback
                    && !self.v6_callback_refused
                    && !self.v6_callback_declined.contains(&low_id)
                    && !on_our_net;
                let s = self.sources.get_mut(&id).unwrap();
                s.last_asked = Some(now);
                let steps_due = s.retry_at.take().is_some();
                if let Some(server) = foreign {
                    out.push(Action::Report(Report::CrossServerRequest {
                        low_id,
                        server,
                        user_hash: s.endpoint.user_hash,
                        crypt: s.endpoint.crypt,
                    }));
                    s.set_route(contact_route::FOREIGN_SERVER_CALLBACK, now);
                    continue;
                }
                match on_its_server {
                    Some((_, punch)) if v6_callback && !steps_due => {
                        out.push(Action::Report(Report::Ipv6CallbackRequest { low_id }));
                        s.set_route(contact_route::SERVER_CALLBACK | contact_route::IPV6, now);
                        if punch {
                            s.retry_at = Some(now + IPV6_CALLBACK_ANSWER);
                        }
                    }
                    Some(_) if ours >= 0x0100_0000 => {
                        out.push(Action::Report(Report::CallbackRequest { low_id }));
                        s.set_route(contact_route::SERVER_CALLBACK, now);
                        self.server_callbacks.push((id, now));
                    }
                    // While the server runs the punch: a round that sends
                    // nothing does not count.
                    Some((_, true)) if we_low => {
                        s.punch_rounds = s.punch_rounds.saturating_add(1).min(16);
                        out.push(Action::Report(Report::HolePunchRequest { low_id }));
                        s.set_route(contact_route::SERVER_HOLE_PUNCH, now);
                        // A source a Kad rendezvous can reach as well: its
                        // buddy is asked once the punch can no longer answer.
                        let natt = self.config.natt_transports;
                        let rendezvous_can = !self.config.reachable
                            && natt != 0
                            && s.endpoint.buddy.is_some()
                            && s.endpoint.user_hash.is_some()
                            && s.endpoint
                                .natt
                                .is_some_and(|(_, bits)| bits == 0 || bits & natt != 0);
                        if rendezvous_can && !steps_due {
                            s.rendezvous_after_punch = true;
                            s.retry_at = Some(now + PUNCH_ANSWER_WINDOW);
                        }
                    }
                    _ => {}
                }
                continue;
            }
            // A source with no route but its buddy pointer (a type 7 with
            // `bpv`, aMule-org #2582): the pointer is looked up before any
            // callback; once it names a buddy, that is asked. A lookup that
            // gives none keeps it for 4 reasks.
            let s = &self.sources[&id];
            if let (None, Some(record_ip), Some(user), None) = (
                s.endpoint.buddy,
                s.endpoint.kad_pointer,
                s.endpoint.user_hash,
                promoted,
            ) {
                use crate::kad_pointer::Step;
                let enabled = self.config.kad_buddy_pointer;
                let s = self.sources.get_mut(&id).unwrap();
                s.last_asked = Some(now);
                if s.retry_at.take().is_none() {
                    s.pointer_next = 0;
                }
                let next = s.pointer_next;
                let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
                let step = if enabled {
                    self.pointers.next(user, next, any, now)
                } else {
                    Step::Exhausted
                };
                let s = self.sources.get_mut(&id).unwrap();
                s.pointer_waiting = step == Step::Wait;
                match step {
                    Step::Look if self.pointers.can_start(now) => {
                        self.pointers.started(user, record_ip, now);
                        self.pointer_stats.lookups += 1;
                        out.push(Action::Report(Report::FindKadPointer { user_hash: user }));
                        s.pointer_waiting = true;
                        s.retry_at = Some(now + crate::kad_pointer::LOOKUP);
                    }
                    Step::Look | Step::Wait => {
                        if step == Step::Look {
                            self.pointer_stats.busy += 1;
                        }
                        s.retry_at = Some(now + crate::kad_pointer::LOOKUP);
                    }
                    // Asked at the next tick, as a source with a buddy.
                    Step::Use { buddy, next } => {
                        s.pointer_asked = true;
                        s.endpoint.buddy = Some(buddy);
                        s.pointer_next = next;
                        s.pointer_misses = 0;
                        s.retry_at = Some(now);
                    }
                    Step::Exhausted => {
                        s.pointer_misses = s.pointer_misses.saturating_add(1);
                        if !enabled || s.pointer_misses >= crate::kad_pointer::MAX_MISSES {
                            self.drop_source(
                                id,
                                "its buddy pointer named no buddy",
                                Dead::No,
                                now,
                                &mut out,
                            );
                        }
                    }
                }
                continue;
            }
            // A firewalled source: ask its buddy to have it connect to us
            // (`DS_WAITCALLBACKKAD`), unless we cannot be reached either.
            if let Some(route) = self.sources[&id]
                .endpoint
                .buddy
                .filter(|_| promoted.is_none())
            {
                let reachable = self.config.reachable;
                let natt = self.config.natt_transports;
                let s = self.sources.get_mut(&id).unwrap();
                s.last_asked = Some(now);
                if !reachable {
                    // Neither side can be reached: a NAT-T rendezvous,
                    // when its record declares no transport or one we
                    // serve.
                    let ep = &s.endpoint;
                    if let (true, Some((udp, bits)), Some(user_hash), IpAddr::V4(ip)) =
                        (natt != 0, ep.natt, ep.user_hash, ep.addr.ip())
                    {
                        if bits == 0 || bits & natt != 0 {
                            out.push(Action::Report(Report::KadRendezvous {
                                user_hash,
                                udp: SocketAddrV4::new(ip, udp),
                                crypt: ep.crypt,
                                buddy: route.kad,
                                buddy_id: route.id.to_be_bytes(),
                                file: s.file,
                            }));
                            s.set_route(contact_route::NATT, now);
                        }
                    }
                    continue;
                }
                let s = self.sources.get_mut(&id).unwrap();
                // At its reask a new round starts, counted as one request
                // to its uploader; a retry within one comes by `retry_at`.
                if s.retry_at.take().is_none() {
                    s.callback_round = 0;
                    s.pointer_next = 0;
                    s.pointer_waiting = false;
                    self.asks.entry(addr).or_default().request(now);
                }
                let s = self.sources.get_mut(&id).unwrap();
                // A marked record (aMule-org #2568): its buddy is asked in
                // its one layout, then the fallback, then the buddies its
                // pointer names.
                let pointer = s
                    .endpoint
                    .kad_pointer
                    .zip(s.endpoint.user_hash)
                    .filter(|_| self.config.kad_buddy_pointer);
                let base = 1 + u8::from(s.fallback_buddy.is_some());
                if pointer.is_some() {
                    s.callback_other_layout = false;
                }
                if s.callback_unanswered {
                    s.route_failed = true;
                    if pointer.is_none() {
                        s.callback_other_layout = !s.callback_other_layout;
                    }
                    // Both layouts tried: the other address, if one came.
                    if !s.callback_other_layout
                        && (pointer.is_none() || s.callback_round > 0 && s.callback_round < base)
                    {
                        if let Some(f) = s.fallback_buddy.take() {
                            s.fallback_buddy = s.endpoint.buddy.replace(f);
                            s.on_fallback = !s.on_fallback;
                            self.routes.next_route += 1;
                        }
                    }
                }
                if let (Some((record_ip, user)), true) =
                    (pointer, s.callback_unanswered && s.callback_round >= base)
                {
                    use crate::kad_pointer::Step;
                    let asked = s.endpoint.buddy.unwrap_or(route).kad;
                    let step = self.pointers.next(user, s.pointer_next, asked, now);
                    let s = self.sources.get_mut(&id).unwrap();
                    match step {
                        Step::Look if self.pointers.can_start(now) => {
                            self.pointers.started(user, record_ip, now);
                            self.pointer_stats.lookups += 1;
                            out.push(Action::Report(Report::FindKadPointer { user_hash: user }));
                            s.pointer_waiting = true;
                            s.retry_at = Some(now + crate::kad_pointer::LOOKUP);
                            continue;
                        }
                        // Five run already: tried again once one may have
                        // ended.
                        Step::Look | Step::Wait => {
                            if step == Step::Look {
                                self.pointer_stats.busy += 1;
                            }
                            s.pointer_waiting = step == Step::Wait;
                            s.retry_at = Some(now + crate::kad_pointer::LOOKUP);
                            continue;
                        }
                        Step::Use { buddy, next } => {
                            s.pointer_waiting = false;
                            s.pointer_asked = true;
                            s.pointer_next = next;
                            s.endpoint.buddy = Some(buddy);
                            self.routes.next_route += 1;
                        }
                        // Nothing more this round: at its next reask, when
                        // a pointer whose buddies all failed is looked up
                        // again (`Spent`, aMule-org #2582).
                        Step::Exhausted => {
                            s.pointer_waiting = false;
                            self.pointers.spent(user, now);
                            continue;
                        }
                    }
                }
                let s = self.sources.get_mut(&id).unwrap();
                s.callback_unanswered = true;
                s.set_route(contact_route::KAD_BUDDY, now);
                let route = s.endpoint.buddy.unwrap_or(route);
                let buddy_id = if s.callback_other_layout {
                    ed2k_kad::search::buddy_id_other_layout(route.id)
                } else {
                    route.id
                };
                let req = ed2k_kad::packets::KadPacket::CallbackReq {
                    buddy_id,
                    file: ed2k_types::UInt128::from_be_bytes(s.file.0),
                    tcp_port: self.config.ours.port,
                    // Our connect options and user hash, so the source
                    // can dial us obfuscated (aMule-org #2952); a buddy
                    // without the extension reads the first 34 bytes.
                    requester: ed2k_types::kad::CallbackRequester::new(
                        self.config.obfuscation.connect_options(),
                        self.config.ours.user_hash,
                    ),
                };
                // `KadBuddyCallbackRetry` (aMule-org #2553): unanswered,
                // the next of the round is asked soon, not at the next
                // reask: the other layout, then the fallback's. eMule takes
                // one callback request from an IP a minute, so one to the
                // same buddy waits 65 s; another buddy is asked at once.
                s.callback_round = s.callback_round.saturating_add(1);
                let tries = if s.fallback_buddy.is_some() { 4 } else { 2 };
                if pointer.is_some() {
                    // The fallback at once when it is elsewhere; the
                    // pointer once the last buddy had its time to answer.
                    let fallback_now = s.callback_round < base
                        && s.fallback_buddy
                            .is_some_and(|f| f.kad.ip() != route.kad.ip());
                    s.retry_at = Some(if fallback_now {
                        now
                    } else {
                        now + CALLBACK_RETRY_SAME_IP
                    });
                } else if s.callback_round < tries {
                    let next_same_ip = !s.callback_other_layout || s.fallback_buddy.is_none();
                    let next_same_ip = next_same_ip
                        || s.fallback_buddy
                            .is_some_and(|f| f.kad.ip() == route.kad.ip());
                    s.retry_at = Some(if next_same_ip {
                        now + CALLBACK_RETRY_SAME_IP
                    } else {
                        now
                    });
                }
                // When we or the source require obfuscation, our crypt
                // fields go first in a reask, which every buddy forwards,
                // for one that rebuilds the `0x52` without them
                // (`OP_KADCALLBACK_CRYPT`, aMule-org #2952).
                let required =
                    self.config.obfuscation.required() || s.endpoint.crypt & crypt::REQUIRED != 0;
                let fields = ed2k_types::kad::CallbackRequester::new(
                    self.config.obfuscation.connect_options(),
                    self.config.ours.user_hash,
                );
                if let (true, Some(requester), Some(tcp_port)) = (
                    required,
                    fields,
                    std::num::NonZeroU16::new(self.config.ours.port),
                ) {
                    let f = ed2k_peer::natt::KadCallbackCrypt {
                        requester,
                        file: s.file,
                        tcp_port: tcp_port.get(),
                    };
                    let reask = UdpPacket::ReaskCallbackUdp {
                        buddy_id: buddy_id.to_be_bytes(),
                        ping: f.ping(),
                    };
                    out.push(Action::SendUdp(UdpOut {
                        to: route.kad,
                        payload: reask.to_datagram(0),
                        obfuscate_for: None,
                    }));
                    let ip = s.endpoint.addr.ip();
                    let sent = &mut self.crypt_reasks;
                    sent.retain(|(i, t)| {
                        *i != ip && now.saturating_duration_since(*t) <= CALLBACK_CRYPT_ANSWER
                    });
                    if sent.len() >= CALLBACK_CRYPT_SENT_MAX {
                        sent.remove(0);
                    }
                    sent.push((ip, now));
                }
                // Unobfuscated: the buddy's Kad version is not known.
                out.push(Action::SendUdp(UdpOut {
                    to: route.kad,
                    payload: req.to_datagram(),
                    obfuscate_for: None,
                }));
                continue;
            }
            let conn = self.id();
            let s = self.sources.get_mut(&id).unwrap();
            s.conn = Some(conn);
            s.v6_dial = promoted.is_some();
            self.asked_file.insert(s.endpoint.addr, s.file);
            s.state = SourceState::Connecting;
            s.last_asked = Some(now);
            s.udp_pending = false;
            s.set_route(contact_route::DIAL, now);
            let ep = s.endpoint;
            let dial_at = promoted.unwrap_or(ep.addr);
            s.connection = connection_route::DIAL
                | if ep.utp { connection_route::UTP } else { 0 }
                | if dial_at.is_ipv6() {
                    connection_route::IPV6
                } else {
                    0
                };
            let obfuscate_for = ep
                .user_hash
                .filter(|_| self.config.obfuscation.obfuscate_to(ep.crypt));
            self.conns.insert(
                conn,
                Conn {
                    source: Some(id),
                    session: None,
                },
            );
            out.push(if ep.utp {
                Action::ConnectUtp {
                    conn,
                    addr: ep.addr,
                    obfuscate_for,
                    peer: ep.user_hash,
                }
            } else {
                Action::Connect {
                    conn,
                    addr: dial_at,
                    obfuscate_for,
                }
            });
            self.asks.entry(addr).or_default().request(now);
            self.opened_in_interval += 1;
        }
        out
    }

    // ------------------------------------------------------ network in ---

    /// An outgoing connection is up: say hello.
    /// The route an incoming stream came by, for the source or peer its
    /// hello turns out to be (a rendezvous; else it came unasked).
    pub fn set_incoming_route(&mut self, conn: ConnId, route: u8) {
        self.incoming_routes.insert(conn, route);
    }

    /// And taken, for the uploader.
    pub fn take_incoming_route(&mut self, conn: ConnId) -> Option<u8> {
        self.incoming_routes.remove(&conn)
    }

    /// A NAT-T dial of ours came up over QUIC: its connection route says
    /// so, not uTP.
    pub fn over_quic(&mut self, conn: ConnId) {
        let Some(id) = self.conns.get(&conn).and_then(|c| c.source) else {
            return;
        };
        if let Some(s) = self.sources.get_mut(&id) {
            s.connection =
                (s.connection & !connection_route::TRANSPORT_MASK) | connection_route::QUIC;
        }
    }

    pub fn connected(&mut self, conn: ConnId, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        let Some(source) = self.conns.get(&conn).and_then(|c| c.source) else {
            return out;
        };
        if self.conns[&conn].session.is_some() {
            return out;
        }
        let ours = self.config.ours.clone();
        let Some(s) = self.sources.get_mut(&source) else {
            return out;
        };
        s.state = SourceState::Connected;
        let Some(e) = self.files.get_mut(&s.file) else {
            return out;
        };
        let view = SourceView {
            file: &mut e.file,
            last_part: &mut s.last_part,
            wants_sources: false,
            sender: v4_of(s.endpoint.addr),
        };
        match Session::connect(ours, &view, now) {
            Ok((session, hello)) => {
                self.conns.get_mut(&conn).unwrap().session = Some(session);
                out.push(Action::Send {
                    conn,
                    packets: vec![hello],
                });
            }
            Err(_) => {
                self.finish_conn(conn, None, now, &mut out);
                out.push(Action::Close { conn });
            }
        }
        out
    }

    /// Someone connected to us (a source calling back with a slot). The
    /// first packet must be its hello.
    pub fn incoming(&mut self) -> ConnId {
        let conn = self.id();
        self.conns.insert(
            conn,
            Conn {
                source: None,
                session: None,
            },
        );
        conn
    }

    /// A packet arrived on `conn`.
    pub fn packet(&mut self, conn: ConnId, packet: Packet, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        let Some(c) = self.conns.get(&conn) else {
            return out;
        };
        let Some(session) = &c.session else {
            if c.source.is_none() {
                match PeerPacket::parse(packet, Default::default()) {
                    Ok(PeerPacket::Hello(h)) => self.accept_incoming(conn, h, now, &mut out),
                    _ => {
                        self.conns.remove(&conn);
                        out.push(Action::Close { conn });
                    }
                }
            }
            return out;
        };
        match PeerPacket::parse(packet, session.parse_context()) {
            // `ProcessPublicIPAnswer`: only an answer we asked for, while
            // we still know no IP; two /16s must agree.
            Ok(PeerPacket::PublicIpAnswer(ip)) => {
                let asked = self.ip_asked.remove(&conn);
                let answerer = self
                    .source_of(conn)
                    .map(|id| self.sources[&id].endpoint.addr.ip());
                if let (true, None, Some(ip), Some(IpAddr::V4(from))) =
                    (asked, self.config.our_public_ip, ip, answerer)
                {
                    if let Some(agreed) = self.public_ip_votes.add(from, ip, self.config.ours.id) {
                        self.config.our_public_ip = Some(agreed);
                        out.push(Action::Report(Report::PublicIpAgreed(agreed)));
                    }
                }
            }
            // `OP_CHANGE_CLIENT_IP` (aMule-org #1851): a new global IPv6
            // replaces the one its hello advertised; anything else leaves
            // it.
            Ok(PeerPacket::ChangeClientIp(ip)) => {
                let any = self.config.ipv6_any_scope;
                let v6 = ip.filter(|v6| any || is_global_ipv6(*v6));
                if let (Some(v6), Some(id)) = (v6, self.source_of(conn)) {
                    let s = self.sources.get_mut(&id).unwrap();
                    if let Some(h) = s.hello.as_mut().filter(|h| h.ipv6 != Some(v6)) {
                        h.ipv6 = Some(v6);
                        s.v6_unanswered = false;
                    }
                }
            }
            Ok(PeerPacket::PublicIpReq) => {
                if let Some(id) = self.source_of(conn) {
                    let ip = self.sources[&id].endpoint.addr.ip();
                    out.extend(crate::uploader::public_ip_answer(conn, ip));
                }
            }
            Ok(p) => self.with_session(conn, now, &mut out, |s, v, now| s.handle(p, v, now)),
            Err(e) => {
                self.close_conn(conn, now, &mut out);
                if let Some(id) = self.source_of(conn) {
                    self.drop_source(id, &e.to_string(), Dead::Global, now, &mut out);
                }
            }
        }
        out
    }

    /// `conn` is gone: it closed, or could not be opened.
    pub fn closed(&mut self, conn: ConnId, now: Instant) -> Vec<Action> {
        self.incoming_routes.remove(&conn);
        let mut out = Vec::new();
        let Some(c) = self.conns.get(&conn) else {
            return out;
        };
        if c.session.is_some() {
            self.with_session(conn, now, &mut out, |s, v, _| s.closed(v));
        }
        // Not connected (or no session to say so): finish here.
        if self.conns.contains_key(&conn) {
            self.finish_conn(conn, None, now, &mut out);
        }
        out
    }

    /// Hang up every connection and save every file.
    pub fn shutdown(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        // `SaveSourceSeeds`, while the sources downloading still are.
        if self.config.src_seeds {
            self.save_seeds(unix_secs());
        }
        let ids: Vec<ConnId> = self.conns.keys().copied().collect();
        for conn in ids {
            self.close_conn(conn, now, &mut out);
        }
        // Each met only if it changed (aMule-org #2923).
        for e in self.files.values_mut() {
            if !e.done {
                let _ = e.file.save_if_changed();
            }
        }
        out
    }

    /// The seeds of a download (`SaveSourceSeeds`): none when it has more
    /// than [`source_seeds::RARE_UP_TO`] sources; else up to
    /// [`source_seeds::MAX_SAVED`] HighID ones, those connected first,
    /// then the newest.
    fn seeds_of(&self, file: &Md4Hash) -> Vec<source_seeds::Seed> {
        let mut of_file: Vec<(&u64, &Source)> = self
            .sources
            .iter()
            .filter(|(_, s)| s.file == *file)
            .collect();
        if of_file.len() > source_seeds::RARE_UP_TO {
            return Vec::new();
        }
        of_file.sort_by_key(|(id, s)| (s.state != SourceState::Connected, std::cmp::Reverse(**id)));
        of_file
            .into_iter()
            .map(|(_, s)| &s.endpoint)
            // A firewalled source is a LowID.
            .filter(|e| e.buddy.is_none() && e.direct_udp.is_none())
            // `sources.met` holds IPv4 sources only.
            .filter_map(|e| match e.addr.ip() {
                IpAddr::V4(v4) => Some((e, v4)),
                IpAddr::V6(_) => None,
            })
            .take(source_seeds::MAX_SAVED)
            .map(|(e, v4)| source_seeds::Seed {
                id: u32::from_le_bytes(v4.octets()),
                port: e.addr.port(),
                user_hash: e.user_hash,
                crypt_options: Some(e.crypt),
            })
            .collect()
    }

    /// `SaveSourceSeeds` for every download not complete: its seeds
    /// written to `<n>.part.met.seeds`; one without any is left alone.
    pub fn save_seeds(&self, now: u32) {
        for (hash, e) in &self.files {
            if e.done {
                continue;
            }
            let seeds = self.seeds_of(hash);
            if seeds.is_empty() {
                continue;
            }
            // aMule logs a failure and goes on.
            let _ = std::fs::write(
                seeds_path(e.file.met_path()),
                source_seeds::write(&seeds, now),
            );
        }
    }

    /// `LoadSourceSeeds`: the seeds saved for each download taken as its
    /// sources, unless older than two hours; a file that cannot be read is
    /// deleted.
    pub fn load_seeds(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        let files: Vec<(Md4Hash, std::path::PathBuf)> = self
            .files
            .iter()
            .filter(|(_, e)| !e.done)
            .map(|(h, e)| (*h, seeds_path(e.file.met_path())))
            .collect();
        for (hash, path) in files {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let seeds = match source_seeds::read(&bytes, unix_secs()) {
                Ok(Some(s)) => s,
                Ok(None) => continue,
                Err(_) => {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
            };
            for s in seeds {
                let ip = Ipv4Addr::from(s.id.to_le_bytes());
                let mut ep = Endpoint::new(SocketAddrV4::new(ip, s.port));
                ep.user_hash = s.user_hash;
                ep.crypt = s.crypt_options.unwrap_or(0);
                self.add_source_into(hash, ep, Origin::SourceSeeds, now, &mut out);
            }
        }
        out
    }

    /// Whether `conn` is an incoming connection not yet matched to a source.
    pub fn is_unmatched_incoming(&self, conn: ConnId) -> bool {
        self.conns
            .get(&conn)
            .is_some_and(|c| c.source.is_none() && c.session.is_none())
    }

    /// Whether a peer that connected to us with this hello is one of our
    /// sources calling back (by user hash, else by address).
    pub fn wants_incoming(&self, hello: &Hello) -> bool {
        let ip = Ipv4Addr::from(hello.id.to_le_bytes());
        self.sources.values().any(|s| {
            self.free_for_incoming(s)
                && self.files.get(&s.file).is_some_and(|e| !e.done)
                && (s.endpoint.user_hash == Some(hello.user_hash)
                    || (s.endpoint.low_id.is_none() && s.endpoint.addr.ip() == IpAddr::V4(ip))
                    || self.low_id_of_hello(s, hello.id))
        })
    }

    /// Whether a connection is a source's (`GetUploadState` or
    /// `GetDownloadState` not `NONE`, as far as the queue goes).
    pub fn is_source_conn(&self, conn: ConnId) -> bool {
        self.source_of(conn).is_some()
    }

    /// The hello of the peer on `conn`, once it said it.
    pub fn peer_hello(&self, conn: ConnId) -> Option<&Hello> {
        self.conns.get(&conn)?.session.as_ref()?.peer()
    }

    /// A connection to the peer with this user hash that has said hello,
    /// and whether its strings are UTF-8.
    pub fn conn_of_user(&self, user: Md4Hash) -> Option<(ConnId, bool)> {
        if user.is_bad_user_hash() {
            return None;
        }
        self.conns.iter().find_map(|(&c, x)| {
            let h = x.session.as_ref()?.peer()?;
            (h.user_hash == user).then(|| (c, h.misc1.is_some_and(|m| m.unicode)))
        })
    }

    /// The connections whose peer said hello under `user_hash`: each one,
    /// the address of the source it is (None for one that connected to us
    /// and is not matched yet), and the TCP port its hello gave.
    pub fn connected_as(&self, user_hash: &Md4Hash) -> Vec<(ConnId, Option<IpAddr>, u16)> {
        self.conns
            .iter()
            .filter_map(|(&c, x)| {
                let h = x.session.as_ref()?.peer()?;
                (h.user_hash == *user_hash).then(|| {
                    let ip = x
                        .source
                        .and_then(|id| self.sources.get(&id))
                        .map(|s| s.endpoint.addr.ip());
                    (c, ip, h.port)
                })
            })
            .collect()
    }

    /// Hand an unmatched incoming connection over to someone else (the
    /// uploader): the queue forgets it.
    pub fn forget(&mut self, conn: ConnId) {
        if self.is_unmatched_incoming(conn) {
            self.conns.remove(&conn);
        }
    }

    fn source_of(&self, conn: ConnId) -> Option<u64> {
        self.conns.get(&conn).and_then(|c| c.source)
    }

    /// Match a callback to a source (by user hash, else by address) and
    /// resume its session.
    fn accept_incoming(&mut self, conn: ConnId, hello: Hello, now: Instant, out: &mut Vec<Action>) {
        let ip = Ipv4Addr::from(hello.id.to_le_bytes());
        let found = self
            .sources
            .iter()
            .filter(|(_, s)| {
                self.free_for_incoming(s) && self.files.get(&s.file).is_some_and(|e| !e.done)
            })
            .find(|(_, s)| {
                s.endpoint.user_hash == Some(hello.user_hash)
                    || (s.endpoint.low_id.is_none() && s.endpoint.addr.ip() == IpAddr::from(ip))
                    || self.low_id_of_hello(s, hello.id)
            })
            .map(|(&id, _)| id);
        let Some(id) = found else {
            // Nothing to download from it; uploads are not ported yet.
            self.conns.remove(&conn);
            out.push(Action::Close { conn });
            return;
        };
        // A LowID source of our server came: a request of ours to reach it
        // is answered.
        if self.low_id_of_hello(&self.sources[&id], hello.id) {
            out.push(Action::Report(Report::LowIdConnected { low_id: hello.id }));
        }
        // Our own dial to it, still in its handshake, gives way to the
        // stream that brought the hello (the peer may never answer it).
        if let Some(old) = self.sources[&id].conn {
            self.conns.remove(&old);
            out.push(Action::Close { conn: old });
        }
        let ours = self.config.ours.clone();
        let s = self.sources.get_mut(&id).unwrap();
        let queued = (s.state == SourceState::OnQueue)
            .then(|| s.queued_parts.clone())
            .flatten();
        s.conn = Some(conn);
        self.asked_file.insert(s.endpoint.addr, s.file);
        s.state = SourceState::Connected;
        s.last_asked = Some(now);
        s.callback_unanswered = false;
        s.server_route_failed = false;
        // A callback we asked for, while it is waited for; else the peer
        // came unasked (aMule-org #2561).
        let asked = s.route_at.is_some_and(|t| {
            now.saturating_duration_since(t) < ed2k_types::ed2k::CONNECTION_TIMEOUT
        });
        let rendezvous = self.incoming_routes.remove(&conn);
        s.connection = if asked {
            connection_route::answering(s.route)
        } else {
            rendezvous.unwrap_or(connection_route::INBOUND)
        };
        if std::mem::take(&mut s.route_failed) {
            self.routes.reached_after_failure += 1;
        }
        // The callback came through the buddy its pointer named.
        if std::mem::take(&mut s.pointer_asked) && asked {
            self.pointer_stats.reached += 1;
        }
        s.callback_round = 0;
        s.pointer_next = 0;
        s.pointer_waiting = false;
        if s.endpoint.buddy.is_some() {
            s.retry_at = None;
            s.rendezvous_after_punch = false;
        }
        s.endpoint.user_hash.get_or_insert(hello.user_hash);
        note_udp(s, &hello, &self.config.obfuscation);
        let e = self.files.get_mut(&s.file).unwrap();
        let view = SourceView {
            file: &mut e.file,
            last_part: &mut s.last_part,
            wants_sources: false,
            sender: v4_of(s.endpoint.addr),
        };
        match Session::accepted(ours, hello, &view, queued, now) {
            Ok((session, output)) => {
                let c = self.conns.get_mut(&conn).unwrap();
                c.source = Some(id);
                c.session = Some(session);
                self.handle_output(conn, output, now, out);
            }
            Err(_) => {
                self.conns.remove(&conn);
                out.push(Action::Close { conn });
                if let Some(s) = self.sources.get_mut(&id) {
                    s.conn = None;
                }
            }
        }
    }

    /// Run `f` on a connection's session with its file, then act on the
    /// output.
    fn with_session(
        &mut self,
        conn: ConnId,
        now: Instant,
        out: &mut Vec<Action>,
        f: impl FnOnce(&mut Session, &mut SourceView<'_>, Instant) -> Output,
    ) {
        let Some(source) = self.source_of(conn) else {
            return;
        };
        let Some(file) = self.sources.get(&source).map(|s| s.file) else {
            return;
        };
        self.update_write_hold();
        let count = self.source_count(&file);
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some(session) = c.session.as_mut() else {
            return;
        };
        let s = self.sources.get_mut(&source).unwrap();
        let Some(e) = self.files.get_mut(&file) else {
            return;
        };
        let wants = wants_sources(&self.config, e, s, count, now);
        // `GetDropSlowSources() || (nearCompletion && GetEndgame())`: out of
        // blocks, a slower source's are taken.
        let near = near_completion(&e.file);
        session.set_endgame(self.config.drop_slow_sources || (self.config.endgame && near));
        // Not gated on `Endgame`: requeuing neither cancels another source
        // nor asks for a block twice.
        session.set_near_completion(near);
        let mut view = SourceView {
            file: &mut e.file,
            last_part: &mut s.last_part,
            wants_sources: wants,
            sender: v4_of(s.endpoint.addr),
        };
        let output = f(session, &mut view, now);
        self.handle_output(conn, output, now, out);
        // `WriteToBuffer`: with the budget an eighth spent, a file that
        // buffered enough writes now rather than at its own limit.
        let buffered = self.files.get(&file).map_or(0, |e| e.file.buffered_bytes());
        if buffered >= EARLY_FLUSH_MIN && self.should_flush() {
            if let Some(e) = self.files.get_mut(&file) {
                let _ = e.file.flush();
            }
            self.file_events(file, now, out);
        }
    }

    /// `UpdateConnectionsStatus`: the open connections into their running
    /// average, the newest weighing 1/n, at least 1%.
    fn update_average_conns(&mut self) {
        self.conn_checks += 1;
        let percent = ((self.conn_checks - 1) as f32 / self.conn_checks as f32).min(0.99);
        self.average_conns =
            self.average_conns * percent + self.conns.len() as f32 * (1.0 - percent);
    }

    /// `GetMaxConperFiveModifier`: 1 while the connections open are not
    /// above their average; less the more they are, down to 0 at a spike
    /// of 2.5 times `MaxConnectionsPerFiveSeconds`.
    pub fn conn_per_five_modifier(&self) -> f32 {
        let spike = self.conns.len() as f32 - self.average_conns;
        if spike < 1.0 {
            return 1.0;
        }
        let tolerance = 2.5 * self.config.max_conn_per_five as f32;
        if spike > tolerance {
            return 0.0;
        }
        1.0 - spike / tolerance
    }

    /// The data buffered by every download, not yet written.
    pub fn buffered_bytes(&self) -> u64 {
        self.files.values().map(|e| e.file.buffered_bytes()).sum()
    }

    /// `WriteBufferBudget::ShouldFlush`: an eighth of the budget spent.
    fn should_flush(&self) -> bool {
        self.buffered_bytes() >= self.config.write_buffer_limit / 8
    }

    /// `WriteBufferBudget::IsPressured`: block requests stop once the
    /// budget is spent and go on once half of it is left.
    fn update_write_hold(&mut self) {
        let used = self.buffered_bytes();
        let limit = self.config.write_buffer_limit;
        let was = self.write_pressured;
        if used >= limit {
            self.write_pressured = true;
        } else if used <= limit / 2 {
            self.write_pressured = false;
        }
        if was != self.write_pressured || self.write_pressured {
            for e in self.files.values_mut() {
                e.file.set_write_held(self.write_pressured);
            }
        }
    }

    /// Act on what a session produced.
    fn handle_output(&mut self, conn: ConnId, output: Output, now: Instant, out: &mut Vec<Action>) {
        if !output.send.is_empty() {
            out.push(Action::Send {
                conn,
                packets: output.send,
            });
        }
        let Some(sid) = self.source_of(conn) else {
            return;
        };
        let Some((file, addr)) = self.sources.get(&sid).map(|s| (s.file, s.endpoint.addr)) else {
            return;
        };
        let mut start_ident = false;
        let mut closed = None;
        let mut told_name = None;
        let mut nothing_needed = false;
        let mut aich_answered = false;
        let mut aich_failed = Vec::new();
        let mut starved = None;
        let mut exchanged = Vec::new();
        let mut wanted_keys: Vec<SocketAddr> = Vec::new();
        // The servers whose LowID sources we keep, and those whose key we
        // would need for that.
        let keep_low: std::collections::HashSet<SocketAddr> = self
            .config
            .foreign_servers
            .iter()
            .copied()
            .chain(self.config.server.filter(|(_, p)| *p).map(|(a, _)| a))
            .filter(|a| self.keeps_low_id_of(*a))
            .collect();
        let keyless = self.config.foreign_keyless.clone();
        for ev in output.events {
            let Some(s) = self.sources.get_mut(&sid) else {
                break;
            };
            let Some(e) = self.files.get_mut(&file) else {
                break;
            };
            match ev {
                Event::Handshake(h) => {
                    // The file request goes out now: until the peer ranks
                    // us, its queue counts as full (`SetRemoteQueueFull`
                    // for an eMule client).
                    if h.misc1.is_some() {
                        s.remote_queue_full = true;
                    }
                    // A firewalled peer names its IPv4 Kad buddy in every
                    // hello (`CT_EMULE_BUDDYIP`): one that names none has no
                    // buddy we can reach now, and the route a Kad record
                    // gave goes; a later record gives one back (aMule-org
                    // #2856).
                    match h.buddy {
                        Some((ip, port)) if ip != 0 && port != 0 => {
                            if let Some(r) = &mut s.endpoint.buddy {
                                r.kad = SocketAddrV4::new(Ipv4Addr::from(ip.to_le_bytes()), port);
                            }
                        }
                        _ => s.endpoint.buddy = None,
                    }
                    s.endpoint.user_hash.get_or_insert(h.user_hash);
                    s.v6_dial = false;
                    s.hello = Some(h.clone());
                    start_ident = self.config.identity.is_some();
                    // No public IP from our ID, the server or Kad: an IPv4
                    // peer is asked which it sees (`SendPublicIPRequest`,
                    // while on a server).
                    if self.config.our_public_ip.is_none()
                        && self.config.server.is_some()
                        && s.endpoint.addr.is_ipv4()
                        && self.ip_asked.insert(conn)
                    {
                        out.push(Action::Send {
                            conn,
                            packets: vec![ed2k_peer::packets::public_ip_req()],
                        });
                    }
                    out.push(Action::Report(Report::PeerMet {
                        user: h.user_hash,
                        meta: crate::credits::MetaUpdate::from_hello(
                            &h,
                            s.endpoint.addr.ip(),
                            s.origin.source_from(),
                        ),
                        count_session: !s.meta_counted,
                        conn,
                    }));
                    if let Some(server) = h.server {
                        out.push(Action::Report(Report::PeerServer(server)));
                    }
                    out.push(Action::Report(Report::PeerHello {
                        user: h.user_hash,
                        name: h.name.clone().unwrap_or_default(),
                        ip: s.endpoint.addr.ip(),
                        port: h.port,
                    }));
                    s.meta_counted = true;
                    note_udp(s, &h, &self.config.obfuscation);
                }
                Event::PeerParts(p) => {
                    if let Some(old) = s.parts.take() {
                        e.file.remove_source(&old);
                    }
                    e.file.add_source(&p);
                    s.complete = match &p {
                        PartStatus::Complete => true,
                        PartStatus::Parts(v) => !v.is_empty() && v.iter().all(|&b| b),
                    };
                    s.queued_parts = Some(p.clone());
                    s.parts = Some(p);
                }
                Event::Queued { rank } => {
                    if rank.is_some() {
                        s.remote_queue_full = false;
                    }
                    if let Some(r) = rank {
                        // `SetRemoteQueueRank`: the rank before, kept.
                        s.old_remote_rank = s.remote_rank;
                        s.remote_rank = Some(r.min(u16::MAX.into()) as u16);
                    }
                    // Once on entering the queue, then with each rank.
                    if s.state != SourceState::OnQueue || rank.is_some() {
                        out.push(Action::Report(Report::Queued { file, addr, rank }));
                    }
                    s.state = SourceState::OnQueue;
                }
                Event::NoNeededParts => {
                    s.state = SourceState::NoNeededParts;
                    nothing_needed = true;
                }
                // Asked again at the reask time, as a queued source is.
                Event::Requeue => {
                    s.state = SourceState::OnQueue;
                    nothing_needed = true;
                }
                Event::Starved { speed } => starved = Some(speed),
                Event::DownloadStarted => {
                    s.remote_queue_full = false;
                    s.state = SourceState::Connected;
                    out.push(Action::Report(Report::DownloadStarted { file, addr }));
                }
                Event::CompressionGain(n) => e.file.add_compression_gain(n),
                Event::Received(r) => {
                    s.last_downloading_part =
                        (r.start / ed2k_types::ed2k::PARTSIZE).min(u16::MAX.into()) as u16;
                    s.received += r.end - r.start;
                    self.received += r.end - r.start;
                    let low_ids = self.config.ours.id < 0x0100_0000 && s.endpoint.low_id.is_some();
                    self.traffic.add(
                        s.connection,
                        low_ids,
                        s.endpoint.addr.is_ipv6(),
                        r.end - r.start,
                    );
                }
                Event::SourcesRequested => {
                    e.last_sources_asked = Some(now);
                    s.last_sources_asked_peer = Some(now);
                }
                Event::Sources(list) => {
                    for x in list.iter() {
                        if x.is_low_id() && keyless.contains(&SocketAddr::V4(x.server)) {
                            wanted_keys.push(SocketAddr::V4(x.server));
                        }
                    }
                    exchanged.extend(list.iter().filter_map(|x| {
                        Endpoint::from_exchange_as(x, |srv| keep_low.contains(&srv))
                    }));
                }
                Event::ExtSources(list) => {
                    let filter_lan = self.config.filter_lan;
                    exchanged.extend(list.iter().filter_map(|r| {
                        Endpoint::from_ext_record(r, filter_lan, |srv| keep_low.contains(&srv))
                    }));
                }
                Event::AichFileHash(root) => {
                    s.aich_root = Some(root);
                    e.file.aich_hash_received(
                        root,
                        match addr.ip() {
                            IpAddr::V4(v4) => signing_key_v4(v4),
                            IpAddr::V6(v6) => ed2k_hash::aich::signing_key_v6(v6),
                        },
                        false,
                    );
                }
                Event::AichRecovery(r) => {
                    aich_answered = true;
                    match e.file.aich_recovery_data(r.part, r.root, &r.data) {
                        Ok(Some(bytes)) => out.push(Action::Report(Report::AichRecovered {
                            file,
                            part: r.part,
                            bytes,
                        })),
                        _ => aich_failed.push(r.part),
                    }
                }
                Event::AichRecoveryFailed { part } => {
                    aich_answered = true;
                    aich_failed.push(part);
                }
                Event::Identified(r) => out.push(Action::Report(Report::Identified {
                    addr,
                    passed: matches!(r, IdentResult::Passed { .. }),
                })),
                Event::Closed(reason) => closed = Some(reason),
                Event::FileName(n) => told_name = Some(n),
                Event::HashSetReceived
                | Event::BlockFailed(_)
                | Event::DownloadStopped
                | Event::SourcesRejected(_) => {}
                // `OP_FILEDESC`: its rating and comment of the file.
                Event::Unhandled(p) => {
                    // Taken once its hello is (`CheckHandshakeFinished`).
                    if let (PeerPacket::Other(pk), true) = (*p, s.hello.is_some()) {
                        let unicode = s
                            .hello
                            .as_ref()
                            .and_then(|h| h.misc1)
                            .is_some_and(|m| m.unicode);
                        if let Some((rating, comment)) = parse_file_desc(&pk, unicode) {
                            s.rating = rating;
                            s.comment = comment;
                        }
                    }
                }
            }
        }
        // SetClientFilename.
        if let Some(n) = told_name.filter(|n| !n.is_empty()) {
            if let Some(s) = self.sources.get_mut(&sid) {
                s.file_name = Some(n);
            }
        }
        for ep in exchanged {
            self.add_source_into(file, ep, Origin::SourceExchange, now, out);
        }
        wanted_keys.sort();
        wanted_keys.dedup();
        for server in wanted_keys {
            out.push(Action::Report(Report::ServerKeyWanted { server }));
        }
        if let Some(reason) = closed {
            if reason != CloseReason::Disconnected {
                out.push(Action::Close { conn });
            }
            self.finish_conn(conn, Some(reason), now, out);
            self.file_events(file, now, out);
            return;
        }
        if start_ident {
            self.start_ident(conn, addr, now, out);
        }
        if let Some(speed) = starved {
            self.endgame(conn, file, speed, now, out);
            return;
        }
        if nothing_needed {
            // Check what this source sent before hanging up: a corrupt part
            // can still ask it for AICH recovery data.
            if let Some(e) = self.files.get_mut(&file) {
                let _ = e.file.flush();
            }
        }
        for part in aich_failed {
            self.aich_source_failed(file, part, addr, now, out);
        }
        self.file_events(file, now, out);
        if nothing_needed || aich_answered {
            let idle = self
                .conns
                .get(&conn)
                .and_then(|c| c.session.as_ref())
                .is_some_and(|s| s.state() == State::NoNeededParts && s.aich_pending().is_none());
            if idle {
                self.close_conn(conn, now, out);
            }
        }
    }

    /// `SendBlockRequests` out of blocks near the end with `Endgame` on: a
    /// source downloading the same file at less than half the speed of
    /// this one's last block, with a block in a part this one has, cancels
    /// and gives its blocks back (`GetSlowerDownloadingClient`,
    /// `DROP_FACTOR`); this one then asks for what there is, or ends.
    fn endgame(
        &mut self,
        conn: ConnId,
        file: Md4Hash,
        speed: u64,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let parts = self
            .source_of(conn)
            .and_then(|sid| self.sources.get(&sid))
            .and_then(|s| s.parts.clone());
        let slower = parts.and_then(|parts| {
            self.conns.iter().find_map(|(&c, x)| {
                let session = x.session.as_ref()?;
                let source = self.sources.get(&x.source?)?;
                let slower = c != conn
                    && source.file == file
                    && session.state() == State::Downloading
                    && session.has_useful_blocks_for(&parts)
                    && session.speed().saturating_mul(ENDGAME_DROP_FACTOR) < speed;
                slower.then_some(c)
            })
        });
        if let Some(c) = slower {
            self.with_session(c, now, out, |s, view, _| s.give_way(view));
        }
        self.with_session(conn, now, out, |s, view, _| s.endgame_done(view));
    }

    fn start_ident(&mut self, conn: ConnId, addr: SocketAddr, now: Instant, out: &mut Vec<Action>) {
        let Some(ours) = self.config.identity.clone() else {
            return;
        };
        let cfg = IdentConfig {
            ours,
            stored_key: None,
            peer_ip: v4_of(addr),
            our_id: self.config.ours.id,
            our_public_ip: self.config.our_public_ip,
        };
        let challenge = self.random();
        let Some(session) = self.conns.get_mut(&conn).and_then(|c| c.session.as_mut()) else {
            return;
        };
        let output = session.start_secure_ident(cfg, challenge);
        self.handle_output(conn, output, now, out);
    }

    /// We hang up `conn`: its blocks go back to the file.
    fn close_conn(&mut self, conn: ConnId, now: Instant, out: &mut Vec<Action>) {
        if !self.conns.contains_key(&conn) {
            return;
        }
        out.push(Action::Close { conn });
        self.with_session(conn, now, out, |s, v, _| s.closed(v));
        if self.conns.contains_key(&conn) {
            self.finish_conn(conn, None, now, out);
        }
    }

    /// Forget `conn`, and decide what happens to its source.
    fn finish_conn(
        &mut self,
        conn: ConnId,
        reason: Option<CloseReason>,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let Some(c) = self.conns.remove(&conn) else {
            return;
        };
        self.ip_asked.remove(&conn);
        // An AICH recovery still asked of it: another source is asked
        // (aMule-org #3019: the part was never recovered).
        if let (Some(part), Some(id)) =
            (c.session.as_ref().and_then(|s| s.aich_pending()), c.source)
        {
            if let Some((file, addr)) = self.sources.get(&id).map(|s| (s.file, s.endpoint.addr)) {
                self.aich_source_failed(file, part, addr, now, out);
            }
        }
        let Some(id) = c.source else {
            return;
        };
        let Some(s) = self.sources.get_mut(&id) else {
            return;
        };
        if s.conn != Some(conn) {
            return;
        }
        s.conn = None;
        if let Some(p) = s.parts.take() {
            if let Some(e) = self.files.get_mut(&s.file) {
                e.file.remove_source(&p);
            }
        }
        let never_connected = s.state == SourceState::Connecting;
        // Its advertised IPv6 never brought a hello: the source is kept
        // and dialled at once at the address it is known by, and there
        // from now on (aMule-org #1872, #1938).
        if std::mem::take(&mut s.v6_dial)
            && !matches!(
                reason,
                Some(CloseReason::NoSuchFile | CloseReason::Protocol(_))
            )
        {
            s.v6_unanswered = true;
            s.state = SourceState::Idle;
            s.retry_at = Some(now);
            return;
        }
        match reason {
            Some(CloseReason::NoSuchFile) => {
                self.drop_source(id, "does not have the file", Dead::File, now, out)
            }
            Some(CloseReason::Protocol(why)) => self.drop_source(id, &why, Dead::Global, now, out),
            Some(CloseReason::HandshakeTimeout) => {
                self.drop_source(id, "no hello answer", Dead::Global, now, out)
            }
            // A source only a NAT-T rendezvous reaches (a LowID of its
            // server, a firewalled Kad source): a dial that did not come up
            // is one rendezvous lost, not a dead source; its next round asks
            // again.
            _ if never_connected && (s.endpoint.low_id.is_some() || s.endpoint.natt.is_some()) => {
                s.state = SourceState::Idle;
            }
            _ if never_connected => {
                self.drop_source(id, "could not connect", Dead::Global, now, out)
            }
            _ => {
                // Ask again later; queued and needless sources keep their state.
                if s.state == SourceState::Connected {
                    s.state = SourceState::Idle;
                }
            }
        }
    }

    /// Act on what a part file reports.
    fn file_events(&mut self, file: Md4Hash, now: Instant, out: &mut Vec<Action>) {
        let Some(e) = self.files.get_mut(&file) else {
            return;
        };
        for ev in e.file.take_events() {
            match ev {
                FileEvent::PartVerified(part) => {
                    out.push(Action::Report(Report::PartVerified { file, part }))
                }
                FileEvent::PartCorrupt(part) => {
                    out.push(Action::Report(Report::PartCorrupt { file, part }))
                }
                FileEvent::AichRecoveryWanted { part, root } => {
                    // A new round: no source failed it yet.
                    self.aich_failed.remove(&(file, part));
                    self.ask_aich(file, part, root, true, now, out)
                }
                FileEvent::ReadyToComplete => self.complete_file(file, now, out),
                FileEvent::CorruptSender(verdict) => {
                    // `EvaluateData`: one over the limit banned
                    // (`pEvilClient->Ban()`) and its connections as a
                    // source dropped ("Upload of corrupted data").
                    if verdict.ban {
                        self.config.bans.ban(verdict.sender, now);
                        let evil: Vec<u64> = self
                            .sources
                            .iter()
                            .filter(|(_, s)| s.endpoint.addr.ip() == IpAddr::V4(verdict.sender))
                            .map(|(&id, _)| id)
                            .collect();
                        for id in evil {
                            self.drop_source(
                                id,
                                "Upload of corrupted data",
                                Dead::Global,
                                now,
                                out,
                            );
                        }
                    }
                    out.push(Action::Report(Report::CorruptSender { file, verdict }))
                }
                FileEvent::Error(error) => {
                    out.push(Action::Report(Report::FileError { file, error }));
                    self.close_file_conns(file, now, out);
                }
                FileEvent::HashSetNeeded => {}
                FileEvent::IchRecovered { part, saved } => {
                    out.push(Action::Report(Report::IchRecovered {
                        file,
                        part,
                        bytes: saved,
                    }))
                }
                // `PauseForSpace`, unless paused already.
                FileEvent::OutOfSpace => {
                    let running = self.files.get(&file).is_some_and(|e| !e.file.is_paused());
                    if running {
                        self.pause_for_space(file, now, out);
                    }
                    return;
                }
            }
        }
    }

    /// `ClientAICHRequestFailed`: the source at `addr` could not recover
    /// `part` (no data, data too short or not matching, or it went): another
    /// source that reported the trusted root is asked now, one that failed
    /// already only when no other is left (aMule-org #3019).
    fn aich_source_failed(
        &mut self,
        file: Md4Hash,
        part: u16,
        addr: SocketAddr,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let Some(root) = self.files.get(&file).and_then(|e| e.file.aich_root()) else {
            if let Some(e) = self.files.get_mut(&file) {
                e.file.aich_recovery_failed(part);
            }
            return;
        };
        self.aich_failed.entry((file, part)).or_default().push(addr);
        self.ask_aich(file, part, root, false, now, out);
    }

    /// `RequestAICHRecovery`: ask a connected source that reported the
    /// trusted root, one whose recovery of the part did not fail first,
    /// else give up for now.
    fn ask_aich(
        &mut self,
        file: Md4Hash,
        part: u16,
        root: AichHash,
        retry_failed: bool,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let able: Vec<(ConnId, SocketAddr)> = self
            .conns
            .iter()
            .filter_map(|(&conn, c)| {
                let s = self.sources.get(&c.source?)?;
                let session = c.session.as_ref()?;
                (s.file == file
                    && s.aich_root == Some(root)
                    && session.peer_supports_aich()
                    && session.aich_pending().is_none())
                .then_some((conn, s.endpoint.addr))
            })
            .collect();
        // An AICH request counts as an upload request to its uploader
        // (aMule-org #2551): only one whose budget allows it.
        let failed = self.aich_failed.get(&(file, part));
        let tried = |a: &SocketAddr| failed.is_some_and(|f| f.contains(a));
        let allowed = |a: &SocketAddr| self.asks.get(a).is_none_or(|x| ask_allowed(x, now));
        let pick = able
            .iter()
            .find(|(_, a)| !tried(a) && allowed(a))
            .or_else(|| able.iter().find(|(_, a)| retry_failed && allowed(a)))
            .copied();
        let request = pick.and_then(|(conn, addr)| {
            let session = self.conns.get_mut(&conn)?.session.as_mut()?;
            Some((conn, addr, session.request_aich(part, root)?))
        });
        match request {
            Some((conn, addr, packet)) => {
                self.asks.entry(addr).or_default().request(now);
                out.push(Action::Send {
                    conn,
                    packets: vec![packet],
                })
            }
            // Sources that may take it later: it waits, tried again in
            // a minute, rather than dropped.
            None if !able.is_empty() => self.aich_waiting.push((file, part, root, now)),
            None => {
                if let Some(e) = self.files.get_mut(&file) {
                    e.file.aich_recovery_failed(part);
                }
            }
        }
    }

    fn close_file_conns(&mut self, file: Md4Hash, now: Instant, out: &mut Vec<Action>) {
        let conns: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| {
                c.source
                    .and_then(|id| self.sources.get(&id))
                    .is_some_and(|s| s.file == file)
            })
            .map(|(&id, _)| id)
            .collect();
        for conn in conns {
            self.close_conn(conn, now, out);
        }
    }

    /// `CompleteFile`: hang up, check the whole file, move it to incoming.
    fn complete_file(&mut self, file: Md4Hash, now: Instant, out: &mut Vec<Action>) {
        self.close_file_conns(file, now, out);
        let Some(cat) = self.files.get(&file).map(|e| e.file.info().category) else {
            return;
        };
        let incoming = self.completed_dir(cat);
        if !incoming.is_dir() {
            let _ = std::fs::create_dir_all(&incoming);
        }
        let Some(e) = self.files.get_mut(&file) else {
            return;
        };
        match e.file.complete(&incoming) {
            Ok(Completion::Done(path)) => {
                e.done = true;
                self.sources.retain(|_, s| s.file != file);
                out.push(Action::Report(Report::Completed { file, path }));
                // `CompleteFile` ends with `StartNextFile`.
                self.start_next_file(cat, out);
            }
            Ok(Completion::Corrupt(corrupt)) => {
                out.push(Action::Report(Report::CompletionFailed { file, corrupt }));
                self.file_events(file, now, out);
            }
            Ok(Completion::AwaitingHashSet) => {}
            Err(err) => out.push(Action::Report(Report::CompletionError {
                file,
                error: err.to_string(),
            })),
        }
    }
}

/// What a source's hello says of reaching it over UDP: its port and UDP
/// version, and whether to obfuscate (`ShouldReceiveCryptUDPPackets`).
/// `DROP_FACTOR`: a source is slower when twice its speed is still less.
const ENDGAME_DROP_FACTOR: u64 = 2;

/// Fewer than four parts' worth left of a file of more than four parts
/// (`nearCompletion` in `SendBlockRequests`).
fn near_completion(f: &PartFile) -> bool {
    let part = ed2k_types::ed2k::PARTSIZE;
    let left = f.size().saturating_sub(f.completed());
    f.size().div_ceil(part) > 4 && left > 0 && left <= 4 * part
}

fn note_udp(s: &mut Source, h: &Hello, obfuscation: &crate::obfuscation::Obfuscation) {
    let udp_version = h.misc1.map_or(0, |m| m.udp_version);
    s.udp = (h.udp_port != 0 && udp_version != 0).then_some((h.udp_port, udp_version));
    let theirs = h.misc2.unwrap_or_default();
    s.crypt_udp = obfuscation.obfuscate_to_peer(theirs.supports_crypt, theirs.requests_crypt);
}

/// Whether to ask a source for more sources (the file's half of
/// `IsSourceRequestAllowed`; the session checks the peer's half).
fn wants_sources(
    config: &QueueConfig,
    e: &FileEntry,
    s: &Source,
    sources: usize,
    now: Instant,
) -> bool {
    source_request_allowed(SourceRequestInput {
        ext_protocol: true,
        peer_sx2: true,
        peer_sx1_version: 4,
        sources: sources as u32,
        valid_sources: sources as u32,
        max_sources_soft: (config.max_sources_per_file as u32).min(MAX_SOURCES_FILE_SOFT),
        peer_complete: s.complete,
        since_peer_asked: s
            .last_sources_asked_peer
            .map(|t| now.saturating_duration_since(t)),
        since_file_answer: e
            .last_sources_asked
            .map_or(Duration::MAX, |t| now.saturating_duration_since(t)),
    })
}

/// Where a part file's seeds are kept: its `.part.met` name and
/// [`source_seeds::SUFFIX`].
fn seeds_path(met: &std::path::Path) -> std::path::PathBuf {
    let mut p = met.as_os_str().to_owned();
    p.push(source_seeds::SUFFIX);
    p.into()
}

pub(crate) fn unix_secs() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}
