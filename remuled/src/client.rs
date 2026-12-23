// SPDX-License-Identifier: GPL-2.0-or-later
//! A running client: downloads with sources from a server, Kad and links,
//! uploads to those who ask, shared files offered to the server and
//! published on Kad. Both `remuled` and `remule download` run this.
//!
//! What happens is logged with [`tracing`] at `info`, each line prefixed
//! with the seconds since start.
//!
//! With [`ClientConfig::ec`], external connections are accepted too
//! ([`crate::ec`]): the client refreshes their view of it every second, and
//! stops when one asks it to.
//!
//! With `REMULE_TRACE` set, every peer packet's protocol, opcode and size
//! is printed to stderr, and every Kad datagram with how it was obfuscated.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed2k_formats::cryptkey_dat::CryptKey;
use ed2k_kad::node::Event as KadEvent;
use ed2k_kad::search::Found;
use ed2k_peer::hello::MiscOptions2;
use ed2k_peer::secident::Identity;
use ed2k_peer::Hello;
use ed2k_server::session::Event as ServerEvent;
use ed2k_server::{ConnectOptions, Login, LoginInfo, ServerClient};
use ed2k_types::ed2k::SERVERREASKTIME;
use ed2k_types::Md4Hash;
use remule_core::bans::BanList;
use remule_core::credits::Credits;
use remule_core::download_queue::{DownloadQueue, Endpoint, Origin, QueueConfig, Report};
use remule_core::downloader::{self, Command, DownloaderConfig, FileOp};
use remule_core::ip_filter::AddressFilter;
use remule_core::publish::{KadPublish, OfferLimits, Publisher};
use remule_core::shared::{ScanOptions, SharedFiles};
use remule_core::statistics::{Statistics, Totals};
use remule_core::upload_queue::{UploadConfig, UploadQueue};
use remule_core::uploader::Uploader;
use remule_core::PartFile;
use remule_net::{Bandwidth, Overhead};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::ec::{self, Control, DownloadIds, EcSettings, KadStatus, ServerStatus, Status};
use crate::ec_search;
use crate::ec_servers::{Effect, ServerList};
use crate::firewall::{self, Reachability, MAX_CONNECT_BACKS};
use crate::kad::{self, KadStart};
use crate::server_conn::{Attempt, Connector, Next, ATTEMPT_TIMEOUT, RETRY_AFTER};
use crate::udp_port::UdpPort;
use remule_core::download_queue::UdpOut;
use remule_core::publish::SourceRoute;
use remule_core::udp_check::CheckRequest;

/// How often Kad source searches are repeated (`GetKadSourceReaskTime`):
/// `KadSourceReaskMinutes` within `KAD_SOURCE_REASK_MINUTES` (30 to 60).
pub(crate) fn kad_reask(minutes: u64) -> Duration {
    Duration::from_secs(60 * minutes.clamp(30, 60))
}
/// `KadMaxSourceSearches` within `KAD_MAX_SOURCE_SEARCHES` (5 to 50): Kad
/// source searches running at once.
pub(crate) fn kad_max_searches(n: u64) -> usize {
    n.clamp(5, 50) as usize
}

/// Seconds after Kad connects before searching, so the table fills.
pub const KAD_WARMUP: u64 = 20;
/// Shared files are offered to the server this often (new ones as they come).
const OFFER_EVERY: Duration = Duration::from_secs(60);

/// Where Kad keeps its state.
#[derive(Debug, Clone)]
pub struct KadSettings {
    /// `nodes.dat`, `preferencesKad.dat` and the index files.
    pub dir: PathBuf,
    /// The `nodes.dat` to start from (default: the one in `dir`).
    pub nodes: Option<PathBuf>,
    /// Nodes to bootstrap from as well.
    pub bootstrap: Vec<SocketAddrV4>,
    /// Seconds after Kad connects before the first source searches.
    pub warmup: u64,
}

/// How to run.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// The `.part` / `.part.met` files.
    pub temp: PathBuf,
    /// Where finished files go (shared too).
    pub incoming: PathBuf,
    /// Where `known.met`, `known2_64.met` and `clients.met` are kept.
    pub config: PathBuf,
    pub user_hash: Md4Hash,
    pub identity: Arc<Identity>,
    /// `UseSecIdent`: secure identification offered and done with it.
    pub sec_ident: bool,
    /// What the protocols cost: every link counts its packets here.
    pub overhead: Arc<Overhead>,
    /// The banned peers (`CClientList`'s ban list).
    pub bans: Arc<BanList>,
    /// `/eMule/SharedFileReverifyDays`: shared files checked again this
    /// often, when uploaded (0: never).
    pub reverify_days: u32,
    /// Servers to try in turn; the first that logs in is used.
    pub servers: Vec<SocketAddr>,
    /// `IsServerCryptLayerTCPRequested`: an obfuscated pass first.
    pub obfuscate_server: bool,
    /// The server addresses given are their obfuscation ports already
    /// (remule-cli's `--obfuscate`): every server is tried obfuscated
    /// there, whatever the list knows of it.
    pub obfuscate_given_ports: bool,
    /// Log into a server at start (aMule's `Autoconnect`).
    pub autoconnect: bool,
    /// Log in again when the server connection is lost, and try the list
    /// again 30 s after every server failed (aMule's `Reconnect`).
    pub reconnect: bool,
    /// `Scoresystem`: the servers tried by priority, high first.
    pub score: bool,
    /// `AddNewFilesPaused`: new downloads start paused.
    pub new_files_paused: bool,
    /// `DAPPref`: new downloads start at automatic priority (high), else
    /// at normal.
    pub new_auto_down: bool,
    /// `AllocateFullFile`: a new download's space reserved at once.
    pub alloc_full: bool,
    /// `CreateSparseFiles`: otherwise, a new download's file is made
    /// sparse where that takes doing (Windows).
    pub sparse: bool,
    /// `OnlineSignature`: `onlinesig.dat` and `amulesig.dat` written in
    /// `online_sig_dir` (`OSDirectory`) every `online_sig_every`.
    pub online_sig: bool,
    pub online_sig_dir: PathBuf,
    pub online_sig_every: Duration,
    /// `CheckDiskspace` with `MinFreeDiskSpace`, in bytes: the space kept
    /// free in the temp folder (0: unchecked, a part kept all the same).
    pub min_free_space: u64,
    /// `AddServerListFromServer`: ask the server we log into for its
    /// server list, and add the servers it names.
    pub add_servers_from_server: bool,
    /// `AddServerListFromClient`: the servers peers' hellos name are added.
    pub add_servers_from_client: bool,
    /// `AutoConnectStaticOnly`: only static servers are tried.
    pub static_only: bool,
    /// `DeadServerRetry` when `RemoveDeadServer` is on: servers whose status
    /// pings failed this often are dropped.
    pub dead_server_retries: Option<u32>,
    pub kad: Option<KadSettings>,
    pub tcp_port: u16,
    pub udp_port: u16,
    /// `UDPEnable` off: no client UDP port, and Kad is never started.
    pub udp_disabled: bool,
    pub nick: String,
    pub max_connections: usize,
    /// KiB/s, 0 for no limit.
    pub max_download: u32,
    pub max_upload: u32,
    /// `SlotAllocation`: KiB/s each upload slot should get.
    pub slot_allocation: u32,
    /// `QueueSizePref` × 100: peers kept waiting for an upload slot.
    pub queue_size: usize,
    /// `MaxSourcesPerFile`: sources kept per download.
    pub max_sources_per_file: usize,
    /// Share the incoming directory and [`ClientConfig::share`], and upload
    /// to those who ask.
    pub upload: bool,
    /// More directories to share.
    pub share: Vec<PathBuf>,
    /// `KadSourceReaskMinutes`: Kad is asked for the downloads' sources
    /// again this often.
    pub kad_reask: Duration,
    /// `KadMaxSourceSearches`: Kad source searches running at once.
    pub kad_max_searches: usize,
    /// `KadMaxServedBuddies`: firewalled nodes we serve as their Kad
    /// buddy, 4 to 16 (aMule-org #2457).
    pub max_served_buddies: usize,
    /// `ServerKeepAliveTimeout`: the server is pinged after this long
    /// without sending it anything (zero: never).
    pub server_keepalive: Duration,
    /// `UseSrcSeeds`: rare downloads' sources saved at shutdown and taken
    /// again at the next start.
    pub src_seeds: bool,
    /// `Endgame`: near a download's end, a source out of blocks takes
    /// them from one less than half as fast.
    pub endgame: bool,
    /// `SeeShare`: who may see our shared files (0 everybody, 1 friends,
    /// 2 nobody).
    pub see_shares: u8,
    /// The message filter (`FilterMessages` and the rest).
    pub chat: remule_core::chat::ChatPrefs,
    /// `VerboseDebug`: our debug lines logged too.
    /// `/eMule/LogLevel`: 0 DEBUG, 1 INFO, 2 WARN, 3 ERROR.
    pub log_level: u8,
    pub verbose: bool,
    /// `VerboseDebugLogfile`: debug lines kept out of the EC log.
    pub verbose_logfile: bool,
    /// `/eMule/AdvertiseIPv6Mode`: 0 when verified, 1 always, 2 never.
    pub advertise_ipv6: u8,
    /// `/eMule/NatTPreferredTransport` 1: a NAT-T dial tries uTP first
    /// (else QUIC first).
    pub natt_utp_first: bool,
    /// The debug categories enabled (`/Debug/Cat_<name>`).
    pub debug_categories: Vec<String>,
    /// The commands run on aMule's user events (`/UserEvents/...`).
    pub user_events: crate::user_events::UserEvents,
    /// `/Obfuscation/IsClientCryptLayerSupported` and the rest.
    pub obfuscation: remule_core::obfuscation::Obfuscation,
    /// Who may connect plain while obfuscation is required: the servers
    /// we log into, the Kad nodes checking our port.
    pub test_ips: remule_core::obfuscation::TestIps,
    /// `/eMule/Address`: where our P2P sockets bind and our connections
    /// leave from.
    pub egress: remule_net::Egress,
    /// `SafeServerConnect`: one login attempt at a time, rather than two.
    pub safe_connect: bool,
    /// `SmartIdCheck` and `SmartIdState`: LowIDs refused after a HighID.
    pub smart_id: crate::server_conn::SmartId,
    /// `KadStrictAichPublishers`: AICH hashes from keyword publishers known
    /// at a Kad version before 0x09 are refused.
    pub kad_strict_aich: bool,
    /// `KadNodeProtection` (aMule-org #2987): nodes that keep changing
    /// their Kad ID are refused, then banned from Kad.
    pub kad_node_protection: bool,
    /// `/eMule/KadBuddyPointer` (aMule-org #2565, on by default, no
    /// widget): our buddy pointer, and its marker on our buddy records.
    pub kad_buddy_pointer: bool,
    /// `ED2KAcceleratedPublication`: servers asked how fast they take our
    /// files, and offered them at that pace.
    pub accelerated_publication: bool,
    /// `/eMule/DropSlowSources`: a slower source's blocks taken whenever a
    /// source runs out, not only near the end with `Endgame`.
    pub drop_slow_sources: bool,
    /// `/Obfuscation/CryptoKadUDPKey`: the secret of our Kad UDP verify
    /// keys, made once and kept in `amule.conf`.
    pub kad_udp_key: u32,
    /// `/Obfuscation/CryptoPaddingLenght` (aMule's spelling): the most
    /// random padding an obfuscated handshake carries, 254 by default.
    /// amuleweb and amuleapi, started with the daemon when asked.
    pub helpers: crate::helpers::HelperSettings,
    pub crypt_padding: u8,
    /// `/PowerManagement/PreventSleep`: the computer kept awake.
    pub sleep_mode: crate::power::SleepMode,
    /// `RememberSearchHistory` (`/eMule/SearchHistoryEnabled`): the
    /// searches kept across restarts in `StoredSearches.met`.
    pub remember_searches: bool,
    /// `KadProtocol10`: Kad version 0x0a and AICH hashes on keyword
    /// storage (on by default).
    pub kad_protocol10: bool,
    /// `ShareHiddenFiles`: share files whose names start with a dot.
    pub share_hidden: bool,
    /// `AutoRescanSharedDirs`: the shared folders watched, and reloaded
    /// after changes ([`crate::dir_watch`]).
    pub auto_rescan: bool,
    /// `/eMule/KadMaxSourcePublishes`, `KadMaxKeywordPublishes`: the caps
    /// on the Kad publish slots (aMule-org #2650; 12 and 8).
    pub kad_max_publishes: (usize, usize),
    /// `/MediaMetadata/Enabled`: the shared files' media metadata read by
    /// aMule's helper ([`crate::media_probe`]).
    pub media_metadata: bool,
    /// `FollowSymlinksInShares`: links in the shared folders are followed,
    /// to files and, below recursive roots, to folders.
    pub follow_symlinks: bool,
    /// `IPFilterAutoLoad` with `IPFilterURL`: the IP filter is updated
    /// from this URL once loaded at start.
    pub ipfilter_auto_update: Option<String>,
    /// `ExcludeSharePatterns`: files, and folders below a recursive root,
    /// left out of the shares by name.
    pub share_exclude: remule_core::share_exclude::ShareExclude,
    /// `UAPPref`: files shared from now on start at automatic priority.
    pub new_auto_up: bool,
    /// Assume others can connect to our TCP port (publish sources on Kad)
    /// before anything says so: a HighID login or Kad's firewall check
    /// tell while running.
    pub reachable: bool,
    /// Take sources on LAN and loopback addresses (aMule's FilterLanIPs off).
    pub allow_lan: bool,
    /// Before asking a source again (`SourceReaskMinutes`); a queued one is
    /// asked over UDP 20 s before that.
    pub reask: Duration,
    /// Peers and servers it blocks are left alone (`ipfilter.dat`).
    pub ip_filter: Option<Arc<AddressFilter>>,
    /// Stop once every download is complete (ignored when sharing).
    pub stop_when_done: bool,
    /// Between progress lines.
    pub status_every: Duration,
    /// Accept external connections (`amulecmd`, `amulegui`).
    pub ec: Option<EcSettings>,
}

/// How a run ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub completed: usize,
    pub received: u64,
    pub uploaded: u64,
    /// The bytes of every session, this one's included (`statistics.dat`).
    pub totals: Totals,
}

pub fn human(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Our RSA key for secure identification from a `cryptkey.dat`, made and
/// saved there if missing or unreadable, as aMule does.
pub fn load_identity(path: &Path) -> Result<Arc<Identity>, String> {
    let key = match std::fs::read(path)
        .ok()
        .and_then(|b| CryptKey::read(&b).ok())
    {
        Some(k) => k,
        None => {
            let k = CryptKey::generate(&mut rand::rngs::OsRng).map_err(|e| e.to_string())?;
            std::fs::write(path, k.write()).map_err(|e| format!("{}: {e}", path.display()))?;
            k
        }
    };
    Ok(Arc::new(Identity {
        key: key.private_key().map_err(|e| e.to_string())?,
        public: key.public_key().map_err(|e| e.to_string())?,
    }))
}

/// Open every `*.part.met` in `temp`.
pub fn existing_downloads(temp: &Path) -> Result<Vec<PartFile>, String> {
    let mut v = Vec::new();
    let entries = std::fs::read_dir(temp).map_err(|e| format!("{}: {e}", temp.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.to_string_lossy().ends_with(".part.met"))
        .collect();
    paths.sort();
    for p in paths {
        match PartFile::open(&p) {
            Ok(f) => v.push(f),
            Err(e) => warn!("{}: {e} (skipped)", p.display()),
        }
    }
    Ok(v)
}

fn log_report(t: Duration, r: &Report, names: &HashMap<Md4Hash, String>) {
    let name = |h: &Md4Hash| names.get(h).cloned().unwrap_or_else(|| h.to_string());
    let line = match r {
        // `LogDroppedSource`, on the download queue's debug log.
        Report::SourceRefused { file, addr, why } => {
            debug!("Dropped source {}:{} of '{}': {why}", addr.ip(), addr.port(), name(file));
            return;
        }
        // On the Kademlia Buddy debug log (aMule-org #2443).
        Report::BuddyRelayForDeparted { addr, what, left_secs } => {
            debug!("Kad buddy: {what} dropped for {addr}, a buddy we served that left {left_secs} s ago");
            return;
        }
        Report::VerifyDue(_)
        | Report::PeerMet { .. }
        | Report::PeerServer(_)
        | Report::PeerHello { .. }
        | Report::SourceAdded { .. }
        | Report::SourceDropped { .. }
        | Report::Queued { rank: None, .. }
        | Report::KadFirewallAck { .. }
        | Report::UdpCheckEnded { .. }
        | Report::BuddySlotsFull(_)
        | Report::BuddyOpenSlotsFull(_)
        | Report::BuddyIpsTaken(_)
        | Report::SourcesWanted { .. }
        | Report::PublicIpAgreed(_)
        | Report::UdpCheckRequested { .. }
        | Report::ChatMessage { .. }
        | Report::Ipv6Hello { .. }
        | Report::HolePunchRequest { .. }
        | Report::CallbackRequest { .. }
        | Report::Ipv6CallbackRequest { .. }
        | Report::LowIdConnected { .. }
        | Report::Rendezvous { .. }
        | Report::KadRendezvous { .. }
        | Report::FindKadPointer { .. }
        | Report::ServerKeyWanted { .. }
        | Report::CrossServerRequest { .. }
        | Report::DirectNatt { .. }
        | Report::DirectNattRequest { .. }
        | Report::DirectNattNoSharedTransport
        | Report::UtpConnected { .. }
        | Report::OwnBuddyPinged
        | Report::ChatCaptcha { .. }
        | Report::ChatCaptchaResult { .. } => return,
        Report::Queued {
            addr,
            rank: Some(n),
            ..
        } => format!("{addr}: queue rank {n}"),
        Report::DownloadStarted { file, addr } => format!("{addr}: sending {}", name(file)),
        Report::Browsed {
            name: who,
            addr,
            files,
            ..
        } => format!("{addr}: {who} shares {} files", files.0.len()),
        Report::BrowseFailed { why, .. } => format!("browsing a peer's files failed: {why}"),
        Report::BuddyLinked {
            addr,
            serving: false,
            ..
        } => format!("Kad: {addr} is our buddy"),
        Report::BuddyLinked {
            addr,
            serving: true,
            ..
        } => format!("Kad: we are {addr}'s buddy"),
        Report::BuddyLost { addr, why, .. } => format!("Kad: buddy {addr} lost ({why})"),
        Report::PartVerified { file, part } => format!("{}: part {part} verified", name(file)),
        Report::PartCorrupt { file, part } => format!("{}: part {part} CORRUPT", name(file)),
        Report::IchRecovered { file, part, bytes } => format!(
            "ICH: Recovered corrupted part {part} for {} -> Saved bytes: {}",
            name(file),
            human(*bytes)
        ),
        Report::AichRecovered { file, part, bytes } => {
            format!(
                "{}: AICH recovered {} of part {part}",
                name(file),
                human(*bytes)
            )
        }
        Report::Identified { addr, passed } => format!(
            "{addr}: secure ident {}",
            if *passed { "passed" } else { "FAILED" }
        ),
        Report::Completed { file, path } => {
            format!("{}: COMPLETE -> {}", name(file), path.display())
        }
        Report::NextStarted { file } => format!("{}: resumed, the next download", name(file)),
        Report::OutOfDiskSpace { file } => {
            format!("{}: paused, not enough free disk space", name(file))
        }
        Report::DiskSpaceAgain { file } => {
            format!("{}: resumed, there is disk space again", name(file))
        }
        Report::CompletionFailed { file, corrupt } => {
            format!(
                "{}: final check failed, parts {corrupt:?} again",
                name(file)
            )
        }
        Report::FileError { file, error } => format!("{}: ERROR {error}", name(file)),
        // `EvaluateData`'s words.
        Report::CorruptSender { file, verdict } if verdict.ban => format!(
            "Banned client {} for sending {} corrupt data of {} total for the file '{}'",
            verdict.sender,
            human(verdict.bad),
            human(verdict.total),
            name(file)
        ),
        Report::CorruptSender { file, verdict } => format!(
            "CorruptionBlackBox({}): {} probably sent {} of {} corrupted data, but it is within the acceptable limit",
            name(file),
            verdict.sender,
            human(verdict.bad),
            human(verdict.total)
        ),
        Report::CompletionError { file, error } => {
            format!("{}: could not be completed: {error}", name(file))
        }
        Report::UploadStarted { user, file } => {
            format!("uploading {} to {user}", name(file))
        }
        Report::Chat(line) | Report::Log(line) => line.clone(),
    };
    info!("[{:>5}s] {line}", t.as_secs());
}

/// Say so when whether others can reach us changed.
fn log_reach(t: Duration, was: Reachability, now: Reachability) {
    if was.reachable() != now.reachable() {
        info!("[{:>5}s] {}", t.as_secs(), now.describe());
    }
}

/// A server connection attempt under way: connect and log in. Logged in,
/// or why not and whether the server refused us outright (no ID).
type Attempting =
    Pin<Box<dyn Future<Output = Result<(ServerClient, Login), (String, bool)>> + Send>>;

/// The attempts under way, each ending with its server; dropping the set
/// drops them all.
type Attempts = tokio::task::JoinSet<(Attempt, Result<(ServerClient, Login), (String, bool)>)>;

/// Connect to and log into `a.addr`, within [`ATTEMPT_TIMEOUT`].
fn attempt(dial: SocketAddr, obfuscate: bool, c: &ClientConfig) -> Attempting {
    let mut login = LoginInfo::new(c.user_hash, c.tcp_port, c.nick.clone());
    login.offer_files_v1 = c.accelerated_publication;
    // `SRVCAP_SUPPORTCRYPT` and the rest, as the preferences say.
    login.crypt_supported = c.obfuscation.supported();
    login.crypt_requested = c.obfuscation.requested();
    login.crypt_required = c.obfuscation.required();
    // `CT_EMULE_UDPPORTS`: lets another LowID's hole punch request name us
    // (NAT traversal needs the client UDP port).
    login.udp_port = (c.udp_port != 0).then_some(c.udp_port);
    // `SRVCAP_NATTRAVERSAL`: Lugdunum's NAT callback, whose forwards are
    // dialled over uTP on the client UDP port.
    login.nat_callback = c.udp_port != 0;
    // `DecideServerLoginIPv6`: what peers are told; a probing server gets
    // the address to test after its OP_IDCHANGE.
    login.ipv6 = c.egress.ipv6_advertised.get();
    let mut opts = ConnectOptions::new(login);
    opts.obfuscate = obfuscate;
    opts.overhead = Some(c.overhead.clone());
    opts.egress = c.egress.clone();
    // OP_GETSERVERLIST after the login, with AddServerListFromServer.
    opts.session.ask_server_list = c.add_servers_from_server;
    Box::pin(async move {
        match tokio::time::timeout(ATTEMPT_TIMEOUT, ServerClient::connect(dial, opts)).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err((
                e.to_string(),
                matches!(e, ed2k_server::client::ClientError::Refused(_)),
            )),
            Err(_) => Err((
                format!("no login within {} s", ATTEMPT_TIMEOUT.as_secs()),
                false,
            )),
        }
    })
}

/// `SmartIdState` written to `amule.conf` when it changes, as aMule keeps
/// it there across restarts.
fn save_smart_id_state(config: &Path, state: u8) {
    if config.as_os_str().is_empty() {
        return;
    }
    if let Err(e) = crate::config::update_conf(config, |conf| {
        conf.set("/eMule/SmartIdState", &state.to_string());
    }) {
        warn!("{e}");
    }
}

/// `SupportsObfuscationTCP() || SupportsObfuscationUDP()`: the servers
/// the obfuscated pass tries, as the list knows them now.
pub(crate) fn crypt_capable_servers(
    given_ports: bool,
    list: &ServerList,
    servers: &[SocketAddr],
) -> Vec<SocketAddr> {
    use ed2k_types::ed2k::server_udp::flags;
    if given_ports {
        return servers.to_vec();
    }
    list.entries()
        .iter()
        .filter(|e| {
            e.udp_flags & flags::UDPOBFUSCATION != 0
                || (e.obfuscation_port_tcp != 0 && e.udp_flags & flags::TCPOBFUSCATION != 0)
        })
        .filter_map(|e| e.ip.map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, e.port))))
        .collect()
}

/// Where an attempt connects and whether obfuscated (`ConnectToServer`):
/// obfuscated to the server's TCP obfuscation port when it is asked for
/// and the server supports it there (`SupportsObfuscationTCP`), else
/// plain to its port.
pub(crate) fn dial(a: Attempt, given_ports: bool, list: &ServerList) -> (SocketAddr, bool) {
    use ed2k_types::ed2k::server_udp::flags;
    if !a.obfuscated {
        return (a.addr, false);
    }
    if given_ports {
        return (a.addr, true);
    }
    let SocketAddr::V4(v4) = a.addr else {
        return (a.addr, false);
    };
    match list.find(v4) {
        Some(e) if e.obfuscation_port_tcp != 0 && e.udp_flags & flags::TCPOBFUSCATION != 0 => (
            SocketAddr::V4(SocketAddrV4::new(*v4.ip(), e.obfuscation_port_tcp)),
            true,
        ),
        _ => (a.addr, false),
    }
}

/// Start what the connector says to do next.
fn follow(next: Next, c: &ClientConfig, list: &ServerList, attempting: &mut Attempts, t: Duration) {
    match next {
        Next::Connect(a) => {
            let (to, obfuscated) = dial(a, c.obfuscate_given_ports, list);
            info!(
                "[{:>5}s] server {}: connecting{}",
                t.as_secs(),
                a.addr,
                if obfuscated {
                    format!(" (obfuscated, port {})", to.port())
                } else {
                    String::new()
                }
            );
            // `AwaitingTestFromIP`: its HighID check may come plain.
            if let std::net::SocketAddr::V4(v4) = a.addr {
                let until = u64::from(unix_now()) + ATTEMPT_TIMEOUT.as_secs();
                remule_core::obfuscation::add_test_ip(&c.test_ips, *v4.ip(), until);
            }
            let f = attempt(to, obfuscated, c);
            attempting.spawn(async move { (a, f.await) });
        }
        Next::RetryAt(_) => info!(
            "[{:>5}s] could not log into any server; trying again in {} s",
            t.as_secs(),
            RETRY_AFTER.as_secs()
        ),
        Next::Idle => {}
    }
}

/// Before a Kad node stops: what it counted, kept for the session.
async fn carry_kad_counts(k: &kad::KadNode, carried: &mut crate::ec::KadCarried) {
    if let Some(snap) = k.handle.snapshot().await {
        carried.add(&snap.stats);
    }
}

/// What the EC view is made from.
struct EcInputs<'a> {
    c: &'a ClientConfig,
    server: Option<(&'a ServerClient, Option<(SocketAddr, u32)>)>,
    connecting: bool,
    our_id: u32,
    kad: Option<(
        Option<ed2k_kad::driver::Snapshot>,
        ed2k_types::UInt128,
        Option<u32>,
    )>,
    statistics: &'a Statistics,
    /// Bytes in the last second.
    rates: Totals,
    queue: Option<(
        Vec<remule_core::download_queue::FileProgress>,
        remule_core::download_queue::QueueStats,
    )>,
    shared: usize,
    now: Instant,
    download_ids: &'a mut DownloadIds,
    /// The connected server as `server.met` lists it.
    listed: Option<&'a ed2k_formats::server_met::ServerInfo>,
    /// The files each eD2k user shares, by the servers (`GetAvgFile`).
    server_avg_file: u32,
    /// The connected server's ECID.
    server_ecid: u32,
    /// The receiver keys counted by the Kad nodes stopped this session.
    kad_carried: crate::ec::KadCarried,
    /// The buddies' links and counters.
    buddies: remule_core::buddy::BuddyView,
    /// The NAT traversal counts.
    natt: crate::natt_stats::NattCounts,
    /// The links' overhead (Kad's comes with its counts).
    overhead: remule_net::overhead::Totals,
}

/// `GetFileCount() != 0`, which the buddy search waits for (aMule-org
/// #2459): aMule's shared list has its part files from a download's start,
/// so a client that only downloads has one.
pub(crate) fn has_shared_file(complete_shared: usize, downloads: usize) -> bool {
    complete_shared > 0 || downloads > 0
}

/// `IsFirewalledKadUDP` (aMule-org #2599): what Kad Info and EC tell of
/// Kad's UDP: firewalled while not connected, and until the UDP test has a
/// verified answer, as TCP reads firewalled until two peers confirm it.
/// Only what is told: the protocol keeps its own reading.
pub(crate) fn kad_udp_firewalled(connected: bool, verified: bool, firewalled: bool) -> bool {
    !connected || !verified || firewalled
}

/// The client as the EC replies tell it.
fn ec_status(i: EcInputs<'_>) -> Status {
    let session = i.statistics.session();
    let totals = i.statistics.totals();
    let server = i.server.map(|(s, since)| {
        let info = s.info();
        ServerStatus {
            ecid: i.server_ecid,
            addr: match since {
                Some((SocketAddr::V4(a), _)) => Some(a),
                _ => None,
            },
            // `GetListName`: what the server calls itself, else the list's name.
            name: info
                .name
                .filter(|n| !n.is_empty())
                .or_else(|| i.listed.map(|l| l.name.clone()))
                .unwrap_or_default(),
            description: info
                .description
                .filter(|d| !d.is_empty())
                .or_else(|| i.listed.map(|l| l.description.clone()))
                .unwrap_or_default(),
            version: info.version.unwrap_or_default(),
            users: info.users,
            files: info.files,
            tcp_flags: info.tcp_flags,
        }
    });
    let ed2k_since = i.server.and_then(|(_, s)| s).map(|(_, t)| t);
    // The session's: the stopped nodes' and this one's.
    let mut carried = i.kad_carried;
    if let Some((Some(snap), ..)) = &i.kad {
        carried.add(&snap.stats);
    }
    let kad_receiver_keys = carried.receiver_keys;
    let overhead = crate::ec::with_kad_overhead(i.overhead, &carried.overhead);
    let buddy = crate::ec::BuddyStatus {
        kad: carried.buddy,
        links: i.buddies,
        natt: i.natt,
    };
    let kad = i.kad.map(|(snap, id, since)| match snap {
        Some(snap) => KadStatus {
            connected: snap.connected,
            firewalled: snap.firewalled,
            udp_firewalled: kad_udp_firewalled(
                snap.connected,
                snap.udp_verified,
                snap.udp_firewalled,
            ),
            id,
            public_ip: snap.public_ip,
            users: snap.estimated_users,
            files: crate::ec::kad_files(
                i.server_avg_file,
                snap.index.keyword_keys,
                snap.estimated_users,
            ),
            nodes: snap.contacts as u32,
            since: since.filter(|_| snap.connected),
            indexed: Some([
                snap.index.sources,
                snap.index.keywords,
                snap.index.notes,
                snap.index.loads,
            ]),
            distribution: Some(snap.distribution.encode()),
        },
        None => KadStatus {
            id,
            ..Default::default()
        },
    });
    let (files, q) = i.queue.unwrap_or_default();
    let downloads = i.download_ids.view(&files, &i.c.temp);
    Status {
        ipv6: None,
        only_uploading_clients: i.c.ec.as_ref().is_some_and(|e| e.only_uploading_clients),
        // Set by the loop from the media worker.
        media_available: false,
        // `GetNetworkED2K`, `GetNetworkKademlia`, as now set.
        ed2k_enabled: i.c.ec.as_ref().map_or(!i.c.servers.is_empty(), |e| e.ed2k),
        kad_enabled: i.c.ec.as_ref().map_or(i.c.kad.is_some(), |e| e.kad),
        server,
        connecting: i.connecting,
        ed2k_id: i.our_id,
        ed2k_since,
        kad,
        ul_speed: i.rates.sent,
        dl_speed: i.rates.received,
        ul_limit: i.c.max_upload.saturating_mul(1024),
        dl_limit: i.c.max_download.saturating_mul(1024),
        session_sent: session.sent,
        session_received: session.received,
        total_sent: totals.sent,
        total_received: totals.received,
        uptime: i.statistics.uptime(i.now).as_secs(),
        shared_files: i.shared as u32,
        connections: q.connections as u32,
        sources: q.sources as u32,
        // GetSourceFrom: a server's sources as the local server's (SF_LOCAL_SERVER),
        // Kad's, source exchange's, a link's (SF_LINK), the seeds'.
        source_origins: [1u8, 3, 4, 6, 7]
            .into_iter()
            .zip(q.by_origin)
            .map(|(sf, n)| (sf, n as u64))
            .collect(),
        sources_gained_origin: q.gained_origin,
        source_exchange: q.sx,
        ipv6_stats: q.ipv6,
        source_routes: q.routes,
        kad_pointer: q.pointer,
        traffic_up: q.traffic_up,
        traffic_down: q.traffic_down,
        // Set by the caller, with the clients (`ClientsView::into_status`).
        upload_queue: 0,
        banned: i.c.bans.count(i.now) as u32,
        kad_receiver_keys,
        buddy,
        overhead,
        // Set by the caller, which keeps the samples.
        overhead_rate: (0, 0),
        downloads,
        // Set by the caller, once the downloads have their ECIDs.
        uploads: Vec::new(),
        waiting_clients: Vec::new(),
        source_clients: Vec::new(),
        // Set by the caller, which counts the changes.
        applied: 0,
        temp_free: crate::disk::free_space(&i.c.temp),
        incoming_free: crate::disk::free_space(&i.c.incoming),
    }
}

/// ECIDs for the servers in the list (`CECID`), kept while each is listed.
#[derive(Debug, Default)]
struct ServerIds(HashMap<SocketAddrV4, u32>);

impl ServerIds {
    fn id(&mut self, a: SocketAddrV4) -> u32 {
        *self.0.entry(a).or_insert_with(crate::ec_shared::next_ecid)
    }

    /// Forget the servers no longer listed.
    fn keep(&mut self, list: &[ed2k_formats::server_met::ServerInfo]) {
        self.0.retain(|a, _| {
            list.iter()
                .any(|s| s.ip == Some(*a.ip()) && s.port == a.port())
        });
    }
}

/// What a link added: a new download (or none when it is already being
/// downloaded), and its sources.
struct Added {
    hash: Md4Hash,
    size: u64,
    file: Option<PartFile>,
    sources: Vec<Endpoint>,
    origin: Origin,
}

/// What a new download changes in the client loop.
struct Starting<'a> {
    names: &'a mut HashMap<Md4Hash, String>,
    paused: &'a mut HashSet<Md4Hash>,
    wanted: &'a mut Vec<(Md4Hash, u64)>,
    kad_searches: &'a mut HashMap<u32, Md4Hash>,
    /// `KadMaxSourceSearches`.
    kad_max: usize,
    cmd: &'a mpsc::UnboundedSender<Command>,
    /// The connected server's source asks: a new download goes first
    /// (aMule-org #2110).
    server_asks: &'a mut crate::server_asks::ServerAsks,
    /// Kad, when connected.
    kad: Option<&'a ed2k_kad::driver::KadHandle>,
}

/// Start what [`new_download`] made: the file to the downloader, its
/// sources, and sources asked for it at once from the server and Kad.
async fn take_download(add: Added, s: Starting<'_>) {
    let (hash, size) = (add.hash, add.size);
    if let Some(f) = add.file {
        s.names.insert(hash, f.name().to_owned());
        if f.is_paused() {
            s.paused.insert(hash);
        }
        let _ = s.cmd.send(Command::AddFile(Box::new(f)));
        s.wanted.push((hash, size));
    }
    if !add.sources.is_empty() {
        let _ = s.cmd.send(Command::AddSources {
            file: hash,
            sources: add.sources,
            origin: add.origin,
        });
    }
    // A download added paused asks for nobody's sources.
    if s.paused.contains(&hash) {
        return;
    }
    s.server_asks.ask_first(hash, size);
    // `GetTotalFile() < GetKadMaxSourceSearches()`.
    if let Some(k) = s.kad.filter(|_| s.kad_searches.len() < s.kad_max) {
        match k.search_sources(hash, size).await {
            Ok(id) => {
                s.kad_searches.insert(id, hash);
            }
            Err(e) => warn!("Kad source search: {e}"),
        }
    }
}

/// `ED2KLinks` in `dir` looked at once a second: its links handed on as
/// [`Control::AddLink`] (the reply only logged), until the client is gone.
async fn read_links_file(dir: PathBuf, control: mpsc::UnboundedSender<Control>) {
    let mut every = tokio::time::interval(Duration::from_secs(1));
    loop {
        every.tick().await;
        if control.is_closed() {
            return;
        }
        let d = dir.clone();
        let links = match tokio::task::spawn_blocking(move || crate::links_file::take(&d)).await {
            Ok(Ok(l)) => l,
            Ok(Err(_)) => {
                warn!("Failed to open ED2KLinks file.");
                continue;
            }
            Err(_) => continue,
        };
        let mut failed = 0;
        for (link, category) in links {
            let (reply, rx) = oneshot::channel();
            if control
                .send(Control::AddLink {
                    link,
                    category,
                    reply,
                })
                .is_err()
            {
                return;
            }
            if !rx.await.unwrap_or(false) {
                failed += 1;
            }
        }
        // `AddLinks`' one alert for the lot.
        if failed > 0 {
            warn!(
                "Could not add {failed} link{} (see log for details).",
                if failed == 1 { "" } else { "s" }
            );
        }
    }
}

/// `CDownloadQueue::AddLink` for an ed2k file link: a new download in the
/// temp directory, or more sources for one already there. `None` (with the
/// reason logged as aMule logs it) when the link is not taken.
/// What an added link asks for (`AddED2KLink` by kind).
enum LinkAction {
    /// A file: a new download, or more sources for one.
    Download(Box<Added>),
    /// `ed2k://|server|...`: a server to list.
    Server(SocketAddrV4),
    /// `ed2k://|serverlist|...`: a server list to fetch.
    ServerList(String),
}

fn add_link(
    link: &str,
    c: &ClientConfig,
    wanted: &[(Md4Hash, u64)],
    shares: Option<&Arc<Mutex<SharedFiles>>>,
) -> Option<LinkAction> {
    // `AddLink`: a magnet with an ed2k hash is taken as its ed2k link.
    let converted;
    let link = if remule_core::link::is_magnet(link) {
        match remule_core::link::magnet_to_ed2k(link) {
            Some(l) => {
                converted = l;
                converted.as_str()
            }
            None => {
                warn!("Cannot convert magnet link to eD2k: {link}");
                return None;
            }
        }
    } else {
        link
    };
    if !link
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("ed2k://"))
    {
        warn!("Unknown protocol of link: {link}");
        return None;
    }
    let mut uri = link.to_owned();
    if !uri.ends_with('/') {
        uri.push('/');
    }
    let l = match remule_core::link::parse_any(&uri) {
        Ok(remule_core::link::Link::File(l)) => l,
        Ok(remule_core::link::Link::Server(a)) => return Some(LinkAction::Server(a)),
        Ok(remule_core::link::Link::ServerList(u)) => return Some(LinkAction::ServerList(u)),
        Err(e) => {
            warn!("Invalid eD2k link! ERROR: {e}");
            return None;
        }
    };
    let sources = l.sources.iter().map(|a| Endpoint::new(*a)).collect();
    // A link's sources are taken for a download already there.
    new_download(
        c,
        wanted,
        shares,
        NewDownload {
            name: &l.name,
            hash: l.hash,
            size: l.size,
            aich: l.aich,
            evidence: Default::default(),
            sources,
            origin: Origin::Manual,
            part_hashes: l.part_hashes.clone(),
            sources_if_downloading: true,
        },
    )
    .map(|a| LinkAction::Download(Box::new(a)))
}

/// A download to start, from a link or a search result.
struct NewDownload<'a> {
    name: &'a str,
    hash: Md4Hash,
    size: u64,
    aich: Option<ed2k_types::AichHash>,
    /// A search result's AICH evidence: votes, not a verified root.
    evidence: crate::aich_evidence::Evidence,
    sources: Vec<Endpoint>,
    origin: Origin,
    /// A link's part hashes (`p=`), when it had them.
    part_hashes: Vec<Md4Hash>,
    /// Hand the sources on when the file is already being downloaded
    /// (`AddED2KLink` does, `AddSearchToDownload` does not).
    sources_if_downloading: bool,
}

/// `IsFileExisting`'s shared half: the file is shared and on the disk
/// (logged as aMule logs it); one shared but gone from the disk is unshared
/// so it can be downloaded again without a reload of the shares.
pub(crate) fn already_have(sh: &mut SharedFiles, hash: &Md4Hash, requested: &str) -> bool {
    let had = sh
        .files()
        .into_iter()
        .find(|(f, _)| f.hash == *hash)
        .map(|(f, path)| (f.name.clone(), path.to_path_buf()));
    let Some((name, path)) = had else {
        return false;
    };
    if !path.exists() {
        sh.unshare(hash);
        info!(
            "'{}' is no longer on the disk: unshared, downloading it again",
            path.display()
        );
        return false;
    }
    if !requested.is_empty() && requested != name {
        warn!(
            "You already have the file '{}' (requested as '{}')",
            path.display(),
            requested
        );
    } else {
        warn!("You already have the file '{}'", path.display());
    }
    true
}

/// What a new download starts with: paused (`AddDownload(file,
/// AddNewFilesPaused())`), and its priority as `CPartFile`'s constructor
/// sets it from `GetNewAutoDown` (automatic, starting high; else normal).
pub(crate) fn new_download_settings(f: &mut PartFile, paused: bool, auto_down: bool) {
    use ed2k_formats::part_met::priority;
    if auto_down {
        f.set_down_priority(priority::HIGH, true);
    } else {
        f.set_down_priority(priority::NORMAL, false);
    }
    if paused {
        f.set_paused(true);
    }
}

/// `CryptoAvailable`: with `UseSecIdent` off our hellos offer no secure
/// identification (`SecIdent::SupportedVersions` 0), so no peer asks for
/// it, and none is asked of them.
pub(crate) fn sec_ident_offered(ours: &mut Hello, on: bool) {
    if !on {
        if let Some(m) = ours.misc1.as_mut() {
            m.secure_ident = 0;
        }
    }
}

/// `CAllocateFileTask`: a new download's space reserved beside it, if the
/// temp folder has room for it.
fn allocate_in_background(path: PathBuf, size: u64) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    rt.spawn_blocking(move || {
        let dir = path.parent().unwrap_or(&path);
        if crate::disk::free_space(dir).is_some_and(|free| free < size) {
            warn!(
                "{}: not enough free space to allocate {}",
                path.display(),
                human(size)
            );
            return;
        }
        if let Err(e) = crate::disk::allocate(&path, size) {
            warn!("{}: allocating: {e}", path.display());
        }
    });
}

/// `IsFileExisting`, then a new download in the temp directory. `None`
/// (logged as aMule logs it) when nothing is to be done.
/// The folders configured to be shared, unexpanded (the explicit ones and
/// the recursive roots), the incoming folder and the categories' folders:
/// what `CSharedDirWatcher::RegisterAllPaths` watches, whether they exist
/// or not.
fn configured_folders(
    config: &std::path::Path,
    r: &crate::ec_shared::ReloadDirs,
) -> Vec<std::path::PathBuf> {
    let intents = crate::config::shared_dir_intents(config);
    let mut out: Vec<std::path::PathBuf> = intents
        .explicit
        .iter()
        .chain(&intents.recursive)
        .map(std::path::PathBuf::from)
        .collect();
    if let Some((_, incoming)) = &r.incoming {
        out.push(incoming.clone());
    }
    out.extend(r.categories.iter().cloned());
    out
}

/// `ProcessED2K` and `SendListToServer`: the files not yet offered, once
/// the server's advertisement came or was waited for long enough
/// (`CanPublishOfferFiles`), at its pace when it came (`legacy_due`, a
/// batch a minute, otherwise); true when a batch went out.
/// `CCanceledFileList`: `canceled.met`, the hashes of downloads the user
/// cancelled, saved as each comes or goes.
pub(crate) struct Canceled {
    dir: PathBuf,
    set: std::collections::BTreeSet<Md4Hash>,
}

impl Canceled {
    pub(crate) fn load(dir: &Path) -> Canceled {
        use ed2k_formats::canceled_met::{CanceledMet, FILE_NAME};
        let set = std::fs::read(dir.join(FILE_NAME))
            .ok()
            .and_then(|b| CanceledMet::read(&b).ok())
            .map(|m| m.set())
            .unwrap_or_default();
        Canceled {
            dir: dir.to_owned(),
            set,
        }
    }

    pub(crate) fn contains(&self, h: &Md4Hash) -> bool {
        self.set.contains(h)
    }

    pub(crate) fn add(&mut self, h: Md4Hash) {
        if self.set.insert(h) {
            self.save();
        }
    }

    pub(crate) fn remove(&mut self, h: &Md4Hash) {
        if self.set.remove(h) {
            self.save();
        }
    }

    /// `CHashListFile::Save`: sorted, one each.
    fn save(&self) {
        use ed2k_formats::canceled_met::{CanceledMet, FILE_NAME, VERSION};
        if self.dir.as_os_str().is_empty() {
            return;
        }
        let m = CanceledMet {
            version: VERSION,
            hashes: self.set.iter().copied().collect(),
            trailing: Vec::new(),
        };
        if let Err(e) = std::fs::write(self.dir.join(FILE_NAME), m.write()) {
            warn!("{FILE_NAME}: {e}");
        }
    }
}

/// `STORE_INTERVAL_MS`
const STORE_SEARCHES_EVERY: Duration = Duration::from_secs(30);

/// `s_storedSearchesFilename`
pub const STORED_SEARCHES: &str = "StoredSearches.met";

/// `StoreSearches`: written whole beside the old file, then put in its place
/// (`CFile::write_safe`).
pub(crate) fn store_searches(
    dir: &Path,
    searches: &[ed2k_formats::stored_searches::StoredSearch],
) -> std::io::Result<()> {
    let path = dir.join(STORED_SEARCHES);
    let tmp = dir.join(format!("{STORED_SEARCHES}.new"));
    std::fs::write(&tmp, ed2k_formats::stored_searches::write(searches))?;
    std::fs::rename(&tmp, &path)
}

/// The servers the IP filter lets us try (`FilterServers`).
fn unblocked_servers(c: &ClientConfig, servers: &[SocketAddr]) -> Vec<SocketAddr> {
    servers
        .iter()
        .copied()
        .filter(|a| {
            let blocked = match (a, &c.ip_filter) {
                (SocketAddr::V4(v4), Some(f)) => f.blocks_server(*v4.ip()),
                _ => false,
            };
            if blocked {
                info!("server {a}: blocked by the IP filter");
            }
            !blocked
        })
        .collect()
}

/// The static servers (`staticservers.dat`) marked for the connector.
fn mark_statics(list: &ServerList, connector: &mut Connector) {
    for e in list.entries() {
        if let Some(ip) = e.ip {
            let a = SocketAddrV4::new(ip, e.port);
            if list.is_static(a) {
                connector.set_static(SocketAddr::V4(a), true);
            }
        }
    }
}

/// What [`offer_to_server`] needs of the moment.
struct OfferTick {
    /// The server list's soft and hard limits of the server.
    listed: (u32, u32),
    our_id: u32,
    /// The legacy minute is over.
    legacy_due: bool,
    t: Duration,
}

async fn offer_to_server(
    s: &ServerClient,
    shares: &Arc<Mutex<SharedFiles>>,
    publisher: &mut Publisher,
    c: &ClientConfig,
    tick: OfferTick,
) -> bool {
    let OfferTick {
        listed,
        our_id,
        legacy_due,
        t,
    } = tick;
    let (policy, ms) = s.offer_policy();
    if !policy.can_publish(ms) {
        return false;
    }
    let advertisement = policy.get();
    let due = match advertisement {
        Some(a) => publisher.publication().due(
            ms,
            a.publication_interval_ms(
                c.accelerated_publication,
                ed2k_server::offer_files::LEGACY_INTERVAL_MS,
            ),
        ),
        None => legacy_due,
    };
    if !due {
        return false;
    }
    let info = s.info();
    let limits = match advertisement {
        Some(a) => OfferLimits::advertised(
            a,
            publisher.publication().count(),
            [(info.soft_files, info.hard_files), listed],
        ),
        None => OfferLimits::legacy(listed.0, listed.1),
    };
    let files = {
        let sh = shares.lock().unwrap_or_else(|e| e.into_inner());
        publisher.server_offer(&sh, info.tcp_flags, limits, policy.requested())
    };
    if files.is_empty() || s.offer_files(&files, our_id, c.tcp_port).await.is_err() {
        return false;
    }
    info!(
        "[{:>5}s] offering {} files to the server",
        t.as_secs(),
        files.len()
    );
    let p = publisher.publication_mut();
    p.sent(ms);
    if policy.awaiting_advertisement() {
        p.sent_before_advertisement(files.len() as u32);
    }
    true
}

fn new_download(
    c: &ClientConfig,
    wanted: &[(Md4Hash, u64)],
    shares: Option<&Arc<Mutex<SharedFiles>>>,
    d: NewDownload<'_>,
) -> Option<Added> {
    if wanted.iter().any(|(h, _)| *h == d.hash) {
        warn!("You are already trying to download the file '{}'", d.name);
        return d.sources_if_downloading.then_some(Added {
            hash: d.hash,
            size: d.size,
            file: None,
            sources: d.sources,
            origin: d.origin,
        });
    }
    if let Some(sh) = shares {
        let mut sh = sh.lock().unwrap_or_else(|e| e.into_inner());
        if already_have(&mut sh, &d.hash, d.name) {
            return None;
        }
    }
    let mut f = match PartFile::create(&c.temp, d.name, d.hash, d.size) {
        Ok(f) => f,
        Err(e) => {
            warn!("{}: {e}", d.name);
            return None;
        }
    };
    // `LoadHashsetFromFile(checkhash)` for a link's part hashes: taken
    // when they are as many as the file has and hash to the file hash, so
    // no peer has to send them; else said so and left out.
    if !d.part_hashes.is_empty() && !f.set_hash_set(d.part_hashes.clone()) {
        tracing::debug!("eD2K link contained invalid hashset: {}", d.name);
    }
    if let Some(root) = d.aich {
        f.set_aich_root(root);
    } else {
        // `ApplyAICHEvidence`, once, as the download is made.
        d.evidence.apply(&mut f);
    }
    new_download_settings(&mut f, c.new_files_paused, c.new_auto_down);
    if c.alloc_full {
        allocate_in_background(f.part_path().to_owned(), d.size);
    } else if c.sparse {
        if let Err(e) = crate::disk::make_sparse(f.part_path(), d.size) {
            // aMule only notes it: the file stays as it is.
            warn!("{}: could not make it sparse: {e}", d.name);
        }
    }
    info!(
        "new download {} ({}, {})",
        d.name,
        human(d.size),
        f.met_path().display()
    );
    Some(Added {
        hash: d.hash,
        size: d.size,
        file: Some(f),
        sources: d.sources,
        origin: d.origin,
    })
}

/// `IsServerCryptLayerUDPEnabled` (`IsClientCryptLayerSupported`): our
/// public IP as the server UDP port's obfuscation goes by it, none when
/// obfuscation is off, so no server's key is used.
fn server_crypt_ip(
    c: &ClientConfig,
    public_ip: Option<std::net::Ipv4Addr>,
) -> Option<std::net::Ipv4Addr> {
    public_ip.filter(|_| c.obfuscation.supported())
}

/// A step of a cross-server callback over IPv6 (aMule-org #3049), done:
/// the description asked for, the key ping sent, or the request, keyed
/// with the server's key for our /64, to its IPv6 obfuscation port.
#[allow(clippy::too_many_arguments)]
async fn cross_v6_step(
    step: crate::cross_server_v6::Step,
    c: &ClientConfig,
    p: &crate::udp_port::UdpPort,
    stats: &mut crate::server_stats::ServerStats,
    list: &ServerList,
    server_udp: Option<&crate::server_udp::ServerUdp>,
    natt: &mut crate::natt::HolePunch,
    (utp, quic): (
        Option<&remule_net::utp::UtpCarrier>,
        Option<&remule_net::quic::QuicCarrier>,
    ),
    public_ip: Option<std::net::Ipv4Addr>,
    now: Instant,
) {
    use crate::cross_server_v6::Step;
    match step {
        Step::Describe(server) => {
            let o = stats.ask_description(server, now, list, &mut rand::thread_rng());
            if let (Some(crate::server_stats::Out::Packet { server, packet }), Some(u)) =
                (o, server_udp)
            {
                u.send(&packet, &server, server_crypt_ip(c, public_ip))
                    .await;
            }
        }
        Step::KeyPing { to, bytes, .. } => {
            debug!("Asking {to} for its key for our /64");
            p.send_v6(&bytes, to, None, false).await;
        }
        Step::Request {
            server,
            low_id,
            hash,
            to,
            key,
        } => {
            // The same bytes, always with our user hash: the server
            // refuses the request without.
            let ours = c.obfuscation.connect_options();
            let plain = crate::cross_server::request_bytes(low_id, ours & 0x07, Some(c.user_hash));
            let bytes = ed2k_crypto::udp::encrypt_server(&plain, key, &mut rand::thread_rng());
            open_natt(utp, quic, crate::natt::OPEN_AFTER_CALLBACK_REQUEST);
            if p.send_v6(&bytes, to, None, false).await {
                // Its own attempt, beside the IPv4 one's.
                let peer = hash.map_or(
                    crate::natt_stats::Peer::LowId(low_id),
                    crate::natt_stats::Peer::User,
                );
                natt.stats
                    .attempt(crate::natt_stats::Path::NatCallback, peer, now);
                debug!("cross-server callback over IPv6 asked of {server} at {to} for {low_id}");
            }
        }
    }
}

/// What the status pings want done: sent, or a dead server dropped.
async fn stats_out(
    u: &crate::server_udp::ServerUdp,
    o: crate::server_stats::Out,
    list: &mut ServerList,
    connector: &mut Connector,
    public_ip: Option<std::net::Ipv4Addr>,
) {
    use crate::server_stats::Out;
    match o {
        Out::Raw { to, bytes } => u.send_raw(to, &bytes).await,
        Out::Packet { server, packet } => u.send(&packet, &server, public_ip).await,
        Out::Remove(a) => {
            info!("Removed dead server {a}");
            list.remove(a);
            connector.remove(SocketAddr::V4(a));
        }
    }
}

pub(crate) fn unix_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

/// `FindSharedFiles`: the categories' folders are shared too (the default
/// one's being the incoming folder).
fn category_folders(dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    dirs.into_iter()
        .skip(1)
        .filter(|d| !d.as_os_str().is_empty())
        .collect()
}

/// `TestSocketBindInterface`'s outcomes as aMule words them: an interface
/// that is not there, one that needs privileges to bind to, or another
/// failure; each saying the traffic is not bound to it.
pub fn interface_warning(name: &str, e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => format!(
            "WARNING: configured network interface '{name}' was not found - traffic is NOT \
             bound to it and may leave via the default route. Check the interface name in \
             Preferences."
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "WARNING: binding to network interface '{name}' requires elevated privileges and \
             was NOT applied - traffic may leave via the default route. Grant the capability \
             (e.g. 'sudo setcap cap_net_raw+ep' on the remuled binary) or run with sufficient \
             privileges."
        ),
        _ => format!(
            "WARNING: could not bind to network interface '{name}' ({e}) - traffic may leave \
             via the default route."
        ),
    }
}

/// Sets its flag when dropped: `run` returning, however it returns.
struct StopOnDrop(Arc<std::sync::atomic::AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Scan the shared directories (and incoming), as aMule does at start-up:
/// what known.met knows is shared at once; the files to hash are returned,
/// for the hashing to run beside everything else (`CHashingTask`).
fn share_files(c: &ClientConfig) -> Result<(Arc<Mutex<SharedFiles>>, Vec<PathBuf>), String> {
    let mut s = SharedFiles::load(&c.config).map_err(|e| format!("{}: {e}", c.config.display()))?;
    s.set_new_auto_up(c.new_auto_up);
    s.set_exclude(c.share_exclude.clone());
    let mut dirs = c.share.clone();
    dirs.push(c.incoming.clone());
    for d in category_folders(
        c.ec.as_ref()
            .map(|e| e.prefs.category_dirs())
            .unwrap_or_default(),
    ) {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    let r = s.scan(
        &ScanOptions {
            dirs,
            reserved: vec![c.temp.clone(), c.config.clone()],
            hidden: c.share_hidden,
            no_follow_symlinks: !c.follow_symlinks,
            exclude: c.share_exclude.clone(),
        },
        unix_now(),
    );
    for (d, why) in &r.skipped {
        warn!("{}: not shared ({why})", d.display());
    }
    s.save(unix_now())
        .map_err(|e| format!("{}: {e}", c.config.display()))?;
    info!("sharing {} files", s.shared_count());
    if !r.to_hash.is_empty() {
        info!("{} new files to hash", r.to_hash.len());
    }
    Ok((Arc::new(Mutex::new(s)), r.to_hash))
}

/// Run with `files` to download (and these sources for them) until
/// `shutdown` completes, or every download is done when `stop_when_done`
/// and nothing is shared. Everything is saved before returning.
pub async fn run(
    mut c: ClientConfig,
    files: Vec<PartFile>,
    link_sources: Vec<(Md4Hash, SocketAddrV4)>,
    shutdown: impl Future<Output = ()>,
) -> Result<Summary, String> {
    for d in [&c.temp, &c.incoming, &c.config] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    // What we share: the shared directories and the incoming one.
    // Set when shutting down: the startup hashing stops between files.
    let hashing_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _stop_hashing = StopOnDrop(hashing_stop.clone());
    let shares = if c.upload {
        let (shares, to_hash) = share_files(&c)?;
        // New files hashed while the networks start; each shared once
        // hashed, known.met saved when all are.
        if !to_hash.is_empty() {
            let s = shares.clone();
            let stop = hashing_stop.clone();
            tokio::task::spawn_blocking(move || {
                let new = crate::ec_shared::hash_new_until(&s, &to_hash, &stop);
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    // Shutting down: saved with everything else.
                    return;
                }
                let mut s = s.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = s.save(unix_now()) {
                    warn!("known.met: {e}");
                }
                info!("hashed {new} new files: sharing {} files", s.shared_count());
            });
        }
        Some(shares)
    } else {
        None
    };
    // Media metadata, read by aMule's helper off the loop.
    let media_state = std::sync::Arc::new(crate::media_probe::MediaState::default());
    media_state
        .enabled
        .store(c.media_metadata, std::sync::atomic::Ordering::SeqCst);
    let media_jobs = shares.as_ref().map(|s| {
        let helper = std::env::current_exe()
            .ok()
            .and_then(|exe| crate::media_probe::detect(&exe));
        crate::media_probe::start(s.clone(), media_state.clone(), helper)
    });
    let mut wanted: Vec<(Md4Hash, u64)> = files.iter().map(|f| (f.hash(), f.size())).collect();
    // `CCanceledFileList`: the downloads the user cancelled.
    let mut canceled = Canceled::load(&c.config);
    // Paused or stopped downloads: no sources are asked for them.
    let mut paused: HashSet<Md4Hash> = files
        .iter()
        .filter(|f| f.is_paused())
        .map(|f| f.hash())
        .collect();
    let mut names: HashMap<Md4Hash, String> = files
        .iter()
        .map(|f| (f.hash(), f.name().to_owned()))
        .collect();
    if let Some(s) = &shares {
        let s = s.lock().unwrap_or_else(|e| e.into_inner());
        names.extend(s.files().into_iter().map(|(f, _)| (f.hash, f.name.clone())));
    }

    // The server connection: our ID comes from its login, and changes with
    // each new one.
    let mut server: Option<ServerClient> = None;
    let mut our_id = 0u32;
    // Servers the IP filter blocks are not tried (`CServerList::AddServer`).
    let servers = unblocked_servers(&c, &c.servers);
    // What is known of each, for the EC server list.
    let mut server_list = ServerList::load(&c.config, &servers);
    let mut connector = Connector::new(servers, c.obfuscate_server, c.reconnect);
    // Static servers (`staticservers.dat`), and whether only they are tried.
    mark_statics(&server_list, &mut connector);
    connector.set_static_only(c.static_only);
    connector.set_obfuscation(c.obfuscate_server, c.obfuscation.required());
    connector.set_crypt_capable(crypt_capable_servers(
        c.obfuscate_given_ports,
        &server_list,
        connector.servers(),
    ));
    connector.set_safe_connect(c.safe_connect);
    // Dynamic-IP servers: their names looked up now and every half hour.
    let (dns_tx, mut dns_rx) = mpsc::unbounded_channel();
    for (host, port) in server_list.dyn_servers() {
        resolve_server(host, port, dns_tx.clone());
    }
    let mut next_dns = Instant::now() + DNS_SOLVE_TIME;
    let mut attempting = Attempts::new();
    // Whether others can connect to us: found out as we run.
    let mut reach = Reachability {
        assumed: c.reachable,
        ..Default::default()
    };
    // Connections answering other Kad nodes' firewall checks.
    // Firewall checks answered; each ends with where a UDP ack goes, if one.
    let mut connect_backs: JoinSet<Option<SocketAddrV4>> = JoinSet::new();

    if let Some(p) = &c.egress.proxy.get() {
        info!(
            "Connecting to servers and peers through the {:?} proxy {}:{}{}",
            p.kind,
            p.host,
            p.port,
            if p.auth.is_some() {
                ", with a user name"
            } else {
                ""
            }
        );
    }
    // `TestSocketBindInterface`: say whether the interface binds (VPN-leak
    // prevention), loudly when it does not.
    if let Some(name) = &c.egress.interface {
        match c.egress.check_interface() {
            Ok(()) if cfg!(any(target_os = "linux", target_os = "macos")) => {
                info!("Binding remuled's peer-to-peer and HTTP traffic to interface: {name}")
            }
            Ok(()) => info!(
                "Binding remuled's peer-to-peer traffic to interface: {name} (HTTP \
                 downloads follow the default route)"
            ),
            Err(e) => warn!("{}", interface_warning(name, &e)),
        }
    }
    crate::http::set_interface(c.egress.interface.clone());
    crate::http::set_proxy(c.egress.proxy.get());
    crate::applog::set_level(c.log_level);
    crate::applog::set_enabled_categories(&c.debug_categories);
    // `CIP2Country`: read with `GeoIPEnabled` on, fetched when missing,
    // and checked for a new one every week with `GeoIPAutoUpdate`.
    if let Some(e) = &c.ec {
        let loaded_source = std::fs::read_to_string(c.config.join("amule.conf"))
            .ok()
            .and_then(|t| {
                ed2k_formats::amule_conf::ConfFile::parse(&t)
                    .get("/eMule/GeoIPLoadedSource")
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        #[cfg(test)]
        let _guard = crate::geoip::test_guard();
        crate::geoip::configure(&c.config, e.prefs.geoip_settings(), loaded_source, true);
    }
    crate::applog::set_verbose_logfile(c.verbose_logfile);
    // `StartUPnP`: the gateway asked to forward our ports, in the
    // background (finding it takes seconds); removed at shutdown, or when
    // `UPnPEnabled` is turned off.
    let mut upnp_maps = c.ec.as_ref().map(|e| {
        let (_, ec_on) = e.prefs.upnp();
        crate::upnp::mappings(c.tcp_port, c.udp_port, ec_on.then_some(e.addr.port()))
    });
    let mut upnp =
        c.ec.as_ref()
            .filter(|e| e.prefs.upnp().0)
            .zip(upnp_maps.clone())
            .map(|(_, maps)| crate::upnp::Upnp::start(crate::upnp::SSDP.into(), maps));
    // The pinholes granted and lost that were looked at.
    let mut pinhole_seen = (0u64, 0u64);
    let listener = match c.egress.listen_p2p(c.tcp_port).await {
        Ok((l, v6)) => {
            info!(
                "ed2k TCP port {} listening on {}",
                c.tcp_port,
                if v6 { "IPv4 and IPv6" } else { "IPv4" }
            );
            Some(l)
        }
        Err(e) => {
            warn!("TCP port {}: {e} (no callbacks)", c.tcp_port);
            None
        }
    };
    let mut listening = listener.is_some();
    let mut listener_v6 = listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .is_some_and(|a| a.is_ipv6());
    // Our IPv6 for peers: decided once a second, the interfaces looked at
    // every five minutes.
    let mut advertiser = crate::ipv6::Advertiser::new(
        remule_net::interfaces::ipv6_addresses,
        c.egress.interface.clone(),
        remule_core::ipv6_advert::Mode::from_pref(c.advertise_ipv6),
        c.egress.wants_ipv6(),
        listener_v6,
    );
    // The interfaces now, so the IPv6 gates below start from them.
    advertiser.refresh(Instant::now());

    // The ed2k-server LowID hole punch, and the server the queue was last
    // told we are on.
    let mut natt = crate::natt::HolePunch::default();
    // `InvitesDirectNatTDial`: until when a type 6 record of ours with NAT-T
    // transports may still be stored.
    let mut direct_invite_until: Option<Instant> = None;
    let mut key_frames = crate::natt::KeyFrames::default();
    // The address each split peer sees our UDP at.
    let mut key_ips = crate::natt::KeyIps::default();
    // `NatCallbackAwaitsServerKey`, checked at most every 30 s.
    let mut next_key_check = Instant::now();
    let mut queue_server: Option<(SocketAddr, bool)> = None;
    // The listed servers the cross-server callback can use, and those whose
    // key we lack, as the queue last heard them.
    let mut queue_foreign: (HashSet<SocketAddr>, HashSet<SocketAddr>) = Default::default();
    // NAT traversal's uTP, in the client UDP port's NAT-T frames: the
    // carrier outlives a rebound port; what it sends goes out of the
    // port of the moment.
    let (utp, mut utp_out) =
        match (c.udp_port != 0).then(|| remule_net::utp::UtpCarrier::new(c.udp_port)) {
            Some(Ok((u, out))) => (Some(Arc::new(u)), Some(out)),
            Some(Err(e)) => {
                warn!("uTP: {e} (no NAT traversal)");
                (None, None)
            }
            None => (None, None),
        };
    // NAT traversal's QUIC, in the same NAT-T frames, outliving a rebound
    // port as the uTP carrier does.
    // Only beside a uTP carrier: QUIC's datagram keys and every rendezvous
    // path's arming live with it.
    let (quic, mut quic_out) = match (c.udp_port != 0 && utp.is_some())
        .then(|| remule_net::quic::QuicCarrier::new(c.udp_port, c.user_hash))
    {
        Some(Ok((q, out))) => (Some(Arc::new(q)), Some(out)),
        Some(Err(e)) => {
            warn!("QUIC: {e} (no QUIC NAT traversal)");
            (None, None)
        }
        None => (None, None),
    };
    // What the EAQC capability exchange knows.
    let quic_caps: Arc<std::sync::Mutex<remule_core::quic_caps::QuicCaps>> = Arc::default();
    // NAT-T control datagrams from IPv6 peers (punches, CAPS).
    let (v6_tx, mut v6_rx) = mpsc::unbounded_channel::<(std::net::SocketAddrV6, Vec<u8>, bool)>();
    // The CAPS a NAT-T dial asks for, to send.
    let (caps_tx, mut caps_rx) = mpsc::unbounded_channel::<remule_core::downloader::CapsOut>();
    // The client UDP port, Kad's too (`CClientUDPSocket`): reasks come and
    // go there.
    let (ed2k_udp_tx, mut ed2k_udp_rx) = mpsc::unbounded_channel();
    let mut udp_port = if c.udp_port == 0 {
        None
    } else {
        match UdpPort::bind(
            &c.egress,
            c.udp_port,
            c.user_hash,
            ed2k_udp_tx.clone(),
            c.overhead.clone(),
            c.bans.clone(),
            utp.clone(),
        )
        .await
        {
            Ok(p) => {
                p.set_quic(quic.clone());
                p.set_v6_in(Some(v6_tx.clone()));
                Some(p)
            }
            Err(e) => {
                warn!("UDP port {}: {e} (no UDP reasks, no Kad)", c.udp_port);
                None
            }
        }
    };
    let (udp_out_tx, mut udp_out_rx) = mpsc::unbounded_channel::<UdpOut>();
    let (udp6_out_tx, mut udp6_out_rx) =
        mpsc::unbounded_channel::<remule_core::download_queue::UdpOut6>();
    // Whether the downloader was told we can send client UDP over IPv6.
    let mut told_udp6 = false;
    let mut told_v6_callback = false;
    // The server UDP port (TCP + 3): global searches over the other servers.
    let (server_udp_tx, mut server_udp_rx) = mpsc::unbounded_channel();
    let mut server_udp = match crate::server_udp::ServerUdp::bind(
        &c.egress,
        c.tcp_port.saturating_add(3),
        server_udp_tx.clone(),
        c.overhead.clone(),
    )
    .await
    {
        Ok(s) => Some(s),
        Err(e) => {
            warn!("Server UDP: {e} (global searches ask the connected server only)");
            None
        }
    };
    // Server lists and nodes.dat fetched for EC requests.
    let (met_tx, mut met_rx) = mpsc::unbounded_channel::<MetFetch>();
    let mut server_met_busy = false;
    // A list of this update loaded (`m_serverMetLoaded`).
    let mut server_met_loaded = false;
    let (nodes_tx, mut nodes_rx) = mpsc::unbounded_channel::<Result<Vec<u8>, String>>();
    // An IP filter reload or update is done: the servers it blocks go.
    let (filter_done_tx, mut filter_done_rx) = mpsc::unbounded_channel::<()>();
    // `m_updateAfterLoading`: the filter loaded, then updated from its URL.
    if let (Some(url), Some(f)) = (c.ipfilter_auto_update.clone(), c.ip_filter.clone()) {
        let (dir, done) = (c.config.clone(), filter_done_tx.clone());
        tokio::spawn(async move {
            update_ip_filter(dir, url, f).await;
            let _ = done.send(());
        });
    }
    // The servers' status pings.
    let mut server_stats = crate::server_stats::ServerStats::default();
    server_stats.set_udp_crypt(c.obfuscation.supported());
    // Sources asked of the other servers over UDP, and the downloads seen
    // wanting sources (the new ones go first).
    let mut global_sources = crate::global_sources::GlobalSources::default();
    let mut seen_wanted: HashSet<Md4Hash> = HashSet::new();
    // The global search timer's resolution.
    let mut sweep_tick = tokio::time::interval(Duration::from_millis(250));
    sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Our public IP as the server tells it: obfuscated datagrams are keyed with it.
    let mut public_ip: Option<std::net::Ipv4Addr> = None;

    let mut ours = Hello::amule(c.user_hash, our_id, c.tcp_port, c.nick.clone());
    sec_ident_offered(&mut ours, c.sec_ident);
    ours.udp_port = udp_port.as_ref().map_or(0, |p| p.port);
    // `GetAdvertisedKadVersion`: advertised whether Kad runs or not.
    ours.misc2 = Some(MiscOptions2::amule(
        ed2k_kad::node::advertised_version(c.kad_protocol10),
        c.obfuscation.hello(),
    ));
    remule_core::uploader::see_shares_hello(&mut ours, c.see_shares);
    let mut qc = QueueConfig::new(ours, c.incoming.clone());
    // `CheckFreeDiskSpace` before each write of a download's buffer.
    qc.free_space = Some(remule_core::part_file::FreeSpaceProbe(Arc::new(|p| {
        crate::disk::free_space(p)
    })));
    qc.min_free = c.min_free_space;
    qc.max_connections = c.max_connections;
    qc.max_served_buddies = c.max_served_buddies;
    qc.max_sources_per_file = c.max_sources_per_file;
    qc.drop_slow_sources = c.drop_slow_sources;
    qc.identity = c.sec_ident.then(|| c.identity.clone());
    qc.filter_lan = !c.allow_lan;
    qc.reask = c.reask;
    qc.kad_buddy_pointer = c.kad_buddy_pointer;
    qc.ip_filter = c.ip_filter.clone();
    // IPv6 sources while our listener takes IPv6, a local IPv6 is usable
    // and no proxy is set (it carries IPv4 only).
    qc.ipv6 = {
        let proxy = c.egress.proxy.get().is_some();
        !proxy
            && listener_v6
            && advertiser
                .facts(Instant::now(), proxy)
                .usable_local()
                .is_some()
    };
    let mut ipv6_sources = qc.ipv6;
    qc.bans = c.bans.clone();
    qc.src_seeds = c.src_seeds;
    qc.endgame = c.endgame;
    qc.obfuscation = c.obfuscation;
    let ours_for_upload = qc.ours.clone();
    let ours_for_checks = qc.ours.clone();
    let queue = DownloadQueue::new(qc);
    let mut dc = DownloaderConfig::new(Arc::new(Bandwidth::new(c.max_upload, c.max_download)));
    dc.stop_when_done = c.stop_when_done;
    dc.udp = udp_port.as_ref().map(|_| udp_out_tx);
    dc.udp6 = udp_port.as_ref().map(|_| udp6_out_tx);
    dc.overhead = Some(c.overhead.clone());
    dc.test_ips = c.test_ips.clone();
    dc.egress = c.egress.clone();
    dc.utp = utp.clone();
    dc.quic = quic.clone();
    // `GetNatTPreferredTransport`, read at each dial.
    let natt_utp_first = Arc::new(std::sync::atomic::AtomicBool::new(c.natt_utp_first));
    dc.natt_dial = quic.as_ref().map(|_| remule_core::downloader::NattDial {
        caps: quic_caps.clone(),
        caps_out: caps_tx.clone(),
        utp_first: natt_utp_first.clone(),
    });
    dc.chat = c.chat.clone();
    // `CryptoPaddingLenght`: at most this much random padding in an
    // obfuscated handshake.
    dc.max_padding = c.crypt_padding;
    // Our friends, for the chat filters and `SeeShare`; filled once the
    // list is read, and after each change.
    let friend_set = remule_core::friends::Friends::default();
    dc.friends = friend_set.clone();
    let (cmd, cmd_rx) = mpsc::unbounded_channel();
    let (rep_tx, mut reports) = mpsc::unbounded_channel();
    let uploader = match &shares {
        Some(s) => {
            let credits = Credits::load(&c.config, unix_now())
                .map_err(|e| format!("{}: {e}", c.config.display()))?;
            let mut up = Uploader::new(
                ours_for_upload,
                c.sec_ident.then(|| c.identity.clone()),
                s.clone(),
                UploadQueue::new(UploadConfig {
                    max_upload_kbps: c.max_upload,
                    slot_allocation_kbps: c.slot_allocation.max(1),
                    queue_size: c.queue_size,
                    ..Default::default()
                }),
                Some(credits),
            );
            up.set_see_shares(c.see_shares);
            Some(up)
        }
        None => None,
    };
    // Whether a "Verify Local Data" runs (one at a time).
    let verifying = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let uploader = uploader.map(|mut u| {
        u.set_bans(c.bans.clone());
        u.set_reverify(c.reverify_days, verifying.clone());
        u
    });
    let mut dl = tokio::spawn(downloader::run_with(
        queue, uploader, dc, listener, cmd_rx, rep_tx,
    ));
    let mut publisher = Publisher::new();
    (publisher.max_source_slots, publisher.max_keyword_slots) = c.kad_max_publishes;
    publisher.buddy_pointer = c.kad_buddy_pointer;
    // `LoadPublishTimes`: when each keyword is due again, kept across
    // restarts (aMule-org #2510).
    let keyword_times = c.config.join(remule_core::publish::KEYWORD_TIMES_FILE);
    let mut next_keyword_save = Instant::now() + Duration::from_secs(30 * 60);
    // `SavePublishSeeds` with it, every 30 minutes (and at exit).
    let mut next_seeds_save = Instant::now() + Duration::from_secs(30 * 60);
    if let Ok(b) = std::fs::read(&keyword_times) {
        if !publisher.load_keyword_times(&b, unix_now().into()) {
            debug!(
                "{} is damaged or newer; keeping what was read",
                remule_core::publish::KEYWORD_TIMES_FILE
            );
        }
    }
    if let Some(s) = &shares {
        publisher.update_keywords(&s.lock().unwrap_or_else(|e| e.into_inner()));
    }
    let mut next_offer = Instant::now();
    // `StoreSearchesIfDirty`: the searches saved at most every 30 s when
    // they changed.
    let mut next_store_searches = Instant::now() + STORE_SEARCHES_EVERY;
    // The computer kept awake (`PreventSleepMode`), let go when dropped.
    let mut power = crate::power::Inhibitor::default();
    for f in files {
        let _ = cmd.send(Command::AddFile(Box::new(f)));
    }
    for (file, addr) in link_sources {
        let _ = cmd.send(Command::AddSources {
            file,
            sources: vec![Endpoint::new(addr)],
            origin: Origin::Manual,
        });
    }

    // What the Kad nodes stopped so far counted (aMule's counts are the
    // session's, Kad restarts or not).
    let mut kad_carried = crate::ec::KadCarried::default();
    let mut overhead_rate = crate::ec::OverheadRate::default();
    let mut kad_node = match &c.kad {
        Some(k) => Some(
            start_kad(
                udp_port.as_ref(),
                &KadStart {
                    dir: k.dir.clone(),
                    nodes: k.nodes.clone(),
                    bootstrap: k.bootstrap.clone(),
                    udp_port: c.udp_port,
                    tcp_port: c.tcp_port,
                    user_hash: c.user_hash,
                    reachable: c.reachable,
                    listening,
                    allow_lan: c.allow_lan,
                    trace_wire: kad::trace_from_env(),
                    strict_aich_publishers: c.kad_strict_aich,
                    node_protection: c.kad_node_protection,
                    protocol10: c.kad_protocol10,
                    connect_options: c.obfuscation.connect_options(),
                    natt_transports: crate::natt::served_natt_transports(
                        utp.is_some(),
                        quic.is_some(),
                    ),
                    test_ips: c.test_ips.clone(),
                    egress: c.egress.clone(),
                    ip_filter: c.ip_filter.clone(),
                    udp_key: c.kad_udp_key,
                },
            )
            .await?,
        ),
        None => None,
    };
    // Buddy callbacks are checked against our Kad ID.
    if let Some(k) = &kad_node {
        let _ = cmd.send(Command::SetKadId(Some(k.prefs.kad_id)));
    }
    // Our Kad buddy, once up (we are firewalled): its IP and Kad port.
    let mut own_buddy: Option<SocketAddrV4> = None;
    // What the downloader was last told of whether others reach us.
    let mut told_reachable: Option<bool> = None;

    // External connections: a view of the client, refreshed every second,
    // and what they ask of it.
    let mut ec_view: Option<watch::Sender<Status>> = None;
    // What the statistics graphs show, a record a second.
    let history = Arc::new(Mutex::new(crate::graphs::History::new()));
    // Changes to the downloads applied, for the views EC answers from.
    let download_changes = Arc::new(ec::DownloadChanges::new(0));
    // What external connections ask, and the links handed over in
    // `ED2KLinks`: one channel, there with EC or without.
    // Set when shutting down: the helpers (amuleapi, amuleweb) let go of.
    let (helpers_stop, _) = watch::channel(false);
    let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
    let mut ec_control: Option<mpsc::UnboundedReceiver<Control>> = Some(ctl_rx);
    // `AddLinksFromFile`, once a second: each link added as one given
    // over EC is.
    tokio::spawn(read_links_file(c.config.clone(), ctl_tx.clone()));
    if let Some(e) = &c.ec {
        // `GetCatPath`: each category's folder for its finished downloads.
        let _ = cmd.send(Command::SetCategoryDirs(e.prefs.category_dirs()));
        // The queues' settings as `amule.conf` gives them, those only the
        // preferences read (`StartNextFile`) among them.
        let _ = cmd.send(Command::SetTuning(e.prefs.tuning()));
        if let Some(l) = ec::listen(e).await {
            // Shared with the helpers, whose tokens it accepts.
            let creds = Arc::new(std::sync::RwLock::new(e.credentials.clone()));
            let ec_addr = match l.local_addr() {
                Ok(SocketAddr::V4(a)) => Some(a),
                _ => None,
            };
            if c.helpers.web_enabled {
                tokio::spawn(crate::helpers::run_amuleweb(
                    c.helpers.clone(),
                    c.config.clone(),
                    creds.clone(),
                    helpers_stop.subscribe(),
                ));
            }
            if c.helpers.api_enabled {
                tokio::spawn(crate::helpers::run_amuleapi(
                    c.helpers.clone(),
                    c.config.clone(),
                    ec_addr,
                    creds.clone(),
                    helpers_stop.subscribe(),
                ));
            }
            let (tx, rx) = watch::channel(Status::default());
            let identity = remule_ec::server::Identity {
                version: concat!("remuled ", env!("CARGO_PKG_VERSION")).into(),
                session_id: rand::random(),
            };
            tokio::spawn(ec::serve(
                l,
                e.clone(),
                identity,
                rx,
                ctl_tx,
                ec::EcShared {
                    history: history.clone(),
                    applied: download_changes.clone(),
                    creds,
                },
            ));
            // amuled never writes it, and without it every remote folder
            // change is refused: say which file to edit (aMule-org #2172).
            if let Some(path) = crate::prefs::no_allowed_remote_dirs(&c.config) {
                info!(
                    "no folder listed in {}: remote folder changes are refused; \
                     put one allowed folder a line there and restart",
                    path.display()
                );
            }
            ec_view = Some(tx);
        }
    }
    // For the EC view: the server logged into and since when, when Kad
    // connected, and the traffic a second ago.
    let mut server_since: Option<(SocketAddr, u32)> = None;
    let mut kad_since: Option<u32> = None;
    let mut last_traffic = Totals::default();
    let mut download_ids = DownloadIds::default();
    // The search external connections run.
    let mut searches = ec_search::Searches::default();
    // `LoadSearches`: the daemon's searches back from the last run; with
    // the history not remembered, the file left behind is removed.
    if c.ec.is_some() {
        let path = c.config.join(STORED_SEARCHES);
        if !c.remember_searches {
            let _ = std::fs::remove_file(&path);
        } else if let Ok(bytes) = std::fs::read(&path) {
            match ed2k_formats::stored_searches::read(&bytes) {
                Ok(l) => {
                    if let Some(w) = l.warning {
                        warn!("{w}");
                    }
                    info!("{} stored searches restored", l.searches.len());
                    searches.restore(l.searches);
                }
                Err(e) => warn!("WARNING: {e}"),
            }
        }
    }
    let mut shared_state = crate::ec_shared::SharedState::default();
    shared_state.load_comments(&c.config);
    if let Some(s) = &shares {
        shared_state.push_comments(&mut s.lock().unwrap_or_else(|e| e.into_inner()));
    }
    if let Some(e) = &c.ec {
        shared_state.set_comment_filter(e.prefs.tuning().comment_filter);
        searches.set_comment_filter(e.prefs.tuning().comment_filter);
    }
    let mut friends = crate::friends::FriendList::load(&c.config);
    // `CChatSessionStore`: what the GUIs chat, in memory only.
    let chats = std::sync::Arc::new(std::sync::Mutex::new(crate::chat_store::Store::default()));
    friend_set.set(friends.shared());
    // The servers' ECIDs, kept while they are listed.
    let mut server_ids = ServerIds::default();
    let mut client_ids = crate::ec_clients::ClientIds::default();
    // What the statistics tree shows that is not kept elsewhere.
    let mut tree_track = crate::ec_stats::TreeTrack::default();
    let mut dir_watch = crate::dir_watch::DirWatch::default();
    let mut reload_dirs = crate::ec_shared::ReloadDirs {
        dirs: c.share.iter().chain([&c.incoming]).cloned().collect(),
        reserved: vec![c.temp.clone(), c.config.clone()],
        incoming: Some((c.config.clone(), c.incoming.clone())),
        categories: category_folders(
            c.ec.as_ref()
                .map(|e| e.prefs.category_dirs())
                .unwrap_or_default(),
        ),
        hidden: c.share_hidden,
        follow_symlinks: c.follow_symlinks,
        exclude: c.share_exclude.clone(),
    };

    let start = Instant::now();
    // The totals of earlier sessions, which this one adds to.
    let (before, note) = crate::stats::load(&c.config);
    if let Some(n) = note {
        warn!("{n}");
    }
    let mut statistics = Statistics::new(before, start);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    // When the online signature was last written (`msPrevOS`).
    let mut last_sig: Option<Instant> = None;
    // `DISKSPACERECHECKTIME`: the temp folder's free space, once a minute.
    let mut last_disk_check: Option<Instant> = None;
    let mut next_status = Duration::ZERO;
    let mut next_server_ask = Instant::now();
    // What the connected server is asked about, at its pace (aMule-org #2110).
    let mut server_asks = crate::server_asks::ServerAsks::default();
    let mut kad_connected: Option<Instant> = None;
    let mut next_kad_ask: Option<Instant> = None;
    let mut kad_searches: HashMap<u32, Md4Hash> = HashMap::new();
    // Buddy pointer lookups: the source, and the records returned.
    let mut pointer_searches: HashMap<u32, (Md4Hash, u32)> = HashMap::new();
    // Kad notes searches running, by search: the file, and whether it is
    // a download (`Some(true)`), a shared file (`Some(false)`) or only
    // search results (`None`); search results with its hash get the notes
    // in every case, as `ProcessResultNotes` gives them.
    let mut notes_searches: HashMap<u32, (Md4Hash, Option<bool>)> = HashMap::new();
    let mut done = 0usize;
    let mut last_received = 0u64;
    let mut last_status = Instant::now();
    tokio::pin!(shutdown);
    let mut finished = None;
    if c.autoconnect {
        let capable =
            crypt_capable_servers(c.obfuscate_given_ports, &server_list, connector.servers());
        connector.set_crypt_capable(capable);
        let next = connector.start(Instant::now());
        follow(next, &c, &server_list, &mut attempting, Duration::ZERO);
    }

    loop {
        tokio::select! {
            Some(joined) = attempting.join_next(), if !attempting.is_empty() => {
                // Aborted with its set: nothing to do.
                let Ok((attempt, r)) = joined else { continue };
                let now = Instant::now();
                let t = start.elapsed();
                let addr = attempt.addr.to_string();
                // `SmartIdCheck`: a LowID after a HighID may be refused.
                let smart_before = c.smart_id;
                let r = match r {
                    Ok((s, li)) if !c.smart_id.login(li.low_id) => {
                        drop(s);
                        Err((format!("LowID {} refused after a HighID (SmartIdCheck)", li.id), false))
                    }
                    Err((e, true)) => {
                        c.smart_id.no_id();
                        Err((e, true))
                    }
                    r => r,
                };
                if c.smart_id.state != smart_before.state {
                    save_smart_id_state(&c.config, c.smart_id.state);
                }
                match r {
                    Ok((s, li)) => {
                        // `ConnectionEstablished`: the other attempts are over.
                        connector.logged_in_as(attempt);
                        attempting = Attempts::new();
                        // ConnectionEstablished: its failures are forgotten.
                        if let Some(SocketAddr::V4(a)) = connector.connected().map(|c| c.addr) {
                            if let Some(e) = server_list.entries_mut().iter_mut().find(|e| e.ip == Some(*a.ip()) && e.port == a.port()) {
                                e.failed = 0;
                            }
                        }
                        info!(
                            "[{:>5}s] server {addr}: logged in, {} {}",
                            t.as_secs(),
                            if li.low_id { "LowID" } else { "HighID" },
                            li.id
                        );
                        our_id = li.id;
                        tree_track.logins += 1;
                        server_since = connector.connected().map(|a| (a.addr, unix_now()));
                        // No IPv6 status request in flight; the /64 key may
                        // be asked for at once.
                        server_stats.ipv6_login();
                        if let Some(p) = &udp_port {
                            p.expect_v6_crypt_answer(None);
                        }
                        // `OnlineSig` at each login.
                        last_sig = None;
                        // `GetPublicIP`: a HighID is our IP.
                        let before = public_ip;
                        public_ip = li.public_ip.or_else(|| {
                            (!li.low_id).then(|| ed2k_server::packets::id_to_ip(li.id))
                        });
                        // SetPublicIP: keys given for another IP are recovered.
                        if let Some(ip) = public_ip.filter(|ip| before != Some(*ip)) {
                            server_stats.public_ip_changed(ip, u64::from(unix_now()), &mut server_list);
                        }
                        let _ = cmd.send(Command::SetOurId { id: li.id, public_ip: li.public_ip });
                        let was = reach;
                        reach.high_id = !li.low_id;
                        log_reach(t, was, reach);
                        // A new server: offer everything, and ask it for sources.
                        publisher.server_connected();
                        next_offer = now;
                        next_server_ask = now;
                        server_asks.clear();
                        natt.new_session();
                        if let Some((a, _)) = server_since {
                            natt.cross.forget_server(a);
                            if let SocketAddr::V4(a) = a {
                                natt.cross_v6.forget_server(a);
                            }
                        }
                        // No page of an earlier connection's search can
                        // come now (aMule-org #3060).
                        searches.server_connected();
                        // Each login renews our IPv6 pinholes at once
                        // (aMule-org #2722).
                        if let Some(u) = &upnp {
                            u.renew_pinholes();
                        }
                        server = Some(s);
                    }
                    Err((e, _)) => {
                        warn!("[{:>5}s] server {addr}: {e}", t.as_secs());
                        let next = connector.failed_one(attempt, now);
                        follow(next, &c, &server_list, &mut attempting, t);
                    }
                }
            }
            // Client UDP out (obfuscated when the peer wants it and our IP
            // is known), and in (to the downloader).
            // Client UDP to an IPv6 peer: from our advertised IPv6, keyed
            // with it, never plain under "require obfuscation" (aMule-org
            // #2804).
            d = async { match &udp_port { Some(_) => udp6_out_rx.recv().await, None => std::future::pending().await } } => {
                if let (Some(d), Some(p)) = (d, &udp_port) {
                    p.send_v6(&d.payload, d.to, d.obfuscate_for, c.obfuscation.required()).await;
                }
            }
            d = async { match &udp_port { Some(_) => udp_out_rx.recv().await, None => std::future::pending().await } } => {
                if let (Some(d), Some(p)) = (d, &udp_port) {
                    key_ips.set_login_ip(public_ip);
                    let ip = key_ips.for_peer(*d.to.ip(), Instant::now());
                    p.send_ed2k(&d, ip).await;
                }
            }
            // uTP's datagrams, framed and keyed for their peer.
            // An IPv6 peer's NAT-T control datagram: its punch, or CAPS.
            d = v6_rx.recv() => {
                if let (Some((from6, plain, obfuscated)), Some(p)) = (d, &udp_port) {
                    let now = Instant::now();
                    let from = SocketAddr::V6(from6);
                    use ed2k_types::ed2k::client_udp::Opcode as U;
                    let reask = [U::ReaskFilePing, U::ReaskAck, U::FileNotFound, U::QueueFull].map(|o| o as u8);
                    if plain.first() == Some(&(ed2k_types::Protocol::Emule as u8))
                        && plain.get(1).is_some_and(|o| reask.contains(o))
                    {
                        // A reask, or the answer to ours, from a global IPv6
                        // (aMule-org #2804): the only client UDP taken over
                        // IPv6, besides NAT-T.
                        if remule_core::download_queue::is_global_ipv6(*from6.ip()) {
                            let _ = cmd.send(Command::Udp6 { from: from6, datagram: plain });
                        }
                    } else if obfuscated && plain.get(..2) == Some(&[ed2k_types::Protocol::Edonkey as u8, ed2k_types::ed2k::server_udp::Opcode::NatCallbackRequestedUdp as u8][..]) {
                        // Another server's answer to our cross-server
                        // callback request over IPv6 (aMule-org #3049).
                        match natt.cross_v6_answer(from6, &plain[2..], now) {
                            Some(a) if !rendezvous_refused(&c, a.udp, now) => {
                                debug!("[{:>5}s] cross-server callback over IPv6 from {}: {} at {}", start.elapsed().as_secs(), a.server, a.low_id, a.udp);
                                natt.expect_cross(a.udp, a.hash, a.crypt, now);
                                if let Some(u) = &utp {
                                    expect_natt(Some(u), quic.as_deref(), a.udp, Some(a.hash));
                                    if a.crypt & 0x01 != 0 {
                                        u.key(a.udp, a.hash);
                                    }
                                }
                                let _ = cmd.send(Command::CrossServerDial { server: a.server, low_id: a.low_id, udp: a.udp, hash: a.hash, crypt: Some(a.crypt) });
                            }
                            Some(a) => debug!("cross-server callback over IPv6 to {}: refused address", a.udp),
                            None => {}
                        }
                    } else if plain.first() == Some(&(ed2k_types::Protocol::Edonkey as u8)) {
                        // Our connected server's status over IPv6.
                        let connected = match (&server, server_since) { (Some(_), Some((SocketAddr::V4(a), _))) => Some(a), _ => None };
                        if server_stats.ipv6_datagram(from6, &plain, obfuscated, connected, p.natt_source_v6(), now, &mut server_list) {
                            p.expect_v6_crypt_answer(server_stats.v6_crypt_in_flight());
                        } else if obfuscated && natt.cross_v6.key_answer(from6, &plain, p.natt_source_v6(), now) {
                            // Another server's key for our /64.
                            p.expect_v6_key_pings(natt.cross_v6.pings());
                            p.set_server_keys_v6(natt.cross_v6.answer_keys());
                        }
                    } else if plain == [0xC5, ed2k_types::ed2k::client_udp::Opcode::HolePunch as u8] {
                        natt.punched(from, now);
                        // Its first punch brings a handoff at once.
                        natt.handoffs.punched(from, now);
                    } else if let Some((ed2k_peer::natt::frame::IPV6_HANDOFF, body)) = ed2k_peer::natt::split(&plain) {
                        // A source's IPv6 handoff, for our Kad rendezvous
                        // that named our IPv6 (aMule-org #2934): dialled
                        // from where it came, over a transport it names
                        // (aMule-org #2962), unless filtered or banned.
                        let ours = crate::natt::served_natt_transports(utp.is_some(), quic.is_some());
                        match ed2k_peer::natt::Handoff::parse(body) {
                            None => debug!("An IPv6 handoff from {from} that does not read"),
                            Some(_) if rendezvous_refused(&c, from, now) => {
                                debug!("No NAT-T dial to {from}: the address is filtered or banned");
                            }
                            Some(h) if h.transports() & ours == 0 => {
                                debug!("No NAT-T dial to {from}: the peer names no NAT-T transport we run over IPv6");
                            }
                            Some(h) => {
                                if let Some(crate::kad_rendezvous::Due::Dial { user_hash, udp, crypt }) = natt.kad.handoff(from6, &h.user_hash, now) {
                                    // A stream it opens is our rendezvous too.
                                    let route = remule_core::download_queue::connection_route::KAD_BUDDY_RENDEZVOUS;
                                    let _ = cmd.send(Command::NattRoute { peer: udp.ip(), route });
                                    let _ = cmd.send(Command::DialKadSource { user_hash, udp, crypt });
                                }
                            }
                        }
                    } else if let Some((ty @ (ed2k_peer::natt::frame::CAPS | ed2k_peer::natt::frame::CAPS_ACK), body)) = ed2k_peer::natt::split(&plain) {
                        let announced = natt.vouched(from).is_some();
                        let refused = rendezvous_refused(&c, from, now);
                        let ours = caps_options(utp.is_some(), quic.is_some());
                        let outcome = crate::natt::caps_frame(
                            &mut quic_caps.lock().unwrap_or_else(|e| e.into_inner()),
                            ty, body, from, c.user_hash, ours, announced, refused, now,
                        );
                        if let crate::natt::CapsOutcome::Reply(ack) = outcome {
                            let key = (ack.expected.0 != [0; 16]).then_some(ack.expected);
                            let f = ed2k_peer::natt::frame(ed2k_peer::natt::frame::CAPS_ACK, &ack.encode());
                            p.send_v6(&f, from6, key, c.obfuscation.required()).await;
                        }
                    }
                }
            }
            // A CAPS a NAT-T dial waits on: obfuscated with the dialled peer's
            // hash, never plain under "require obfuscation".
            d = caps_rx.recv() => {
                if let (Some((to, peer, sent_tx)), Some(p)) = (d, &udp_port) {
                    let now = Instant::now();
                    let opts = caps_options(utp.is_some(), quic.is_some());
                    let mut sent = false;
                    let req = quic_caps.lock().unwrap_or_else(|e| e.into_inner()).request(to, peer, c.user_hash, opts, now);
                    let f = ed2k_peer::natt::frame(ed2k_peer::natt::frame::CAPS, &req.encode());
                    match to {
                        SocketAddr::V4(to4) => {
                            key_ips.set_login_ip(public_ip);
                            let ip = key_ips.for_peer(*to4.ip(), now);
                            if ip.is_some() || !c.obfuscation.required() {
                                let out = UdpOut {
                                    to: to4,
                                    payload: f,
                                    obfuscate_for: (c.obfuscation.supported() && ip.is_some()).then_some(peer),
                                };
                                p.send_ed2k(&out, ip).await;
                                sent = true;
                            }
                        }
                        SocketAddr::V6(to6) => {
                            let key = c.obfuscation.supported().then_some(peer);
                            sent = p.send_v6(&f, to6, key, c.obfuscation.required()).await;
                        }
                    }
                    if let Some(tx) = sent_tx {
                        let _ = tx.send(sent);
                    }
                }
            }
            // QUIC's datagrams, framed and keyed as uTP's: our key frame
            // ahead of a long-header packet, once per endpoint every 10 s.
            d = async { match &mut quic_out { Some(o) => o.recv().await, None => std::future::pending().await } } => {
                if let (Some((dg, to)), Some(p)) = (d, &udp_port) {
                    let now = Instant::now();
                    let key = utp.as_ref().and_then(|u| u.key_of(to));
                    key_ips.set_login_ip(public_ip);
                    let key_ip = match to {
                        SocketAddr::V4(a) => key_ips.for_peer(*a.ip(), now),
                        // Keyed with our pinned IPv6 source, the IPv4 unused:
                        // no advertised address needed (aMule-org #2978).
                        SocketAddr::V6(_) => p.natt_source_v6().map(|_| public_ip.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED)),
                    };
                    if let (Some(k), Some(ip), true) = (key, key_ip, dg.first().is_some_and(|b| b & 0x80 != 0)) {
                        if key_frames.due(to, now) {
                            p.send_key_frame(to, c.user_hash, k, ip).await;
                        }
                    }
                    p.send_quic(&dg, to, key, key_ip, c.obfuscation.required()).await;
                }
            }
            d = async { match &mut utp_out { Some(o) => o.recv().await, None => std::future::pending().await } } => {
                if let (Some((dg, to)), Some(p), Some(u)) = (d, &udp_port, &utp) {
                    let now = Instant::now();
                    natt.punches.sent_to(to, now);
                    let key = u.key_of(to);
                    key_ips.set_login_ip(public_ip);
                    let key_ip = match to {
                        SocketAddr::V4(a) => key_ips.for_peer(*a.ip(), now),
                        // Keyed with our pinned IPv6 source, the IPv4 unused:
                        // no advertised address needed (aMule-org #2978).
                        SocketAddr::V6(_) => p.natt_source_v6().map(|_| public_ip.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED)),
                    };
                    // Our key frame, obfuscated with the peer's hash, ahead
                    // of our SYN or of our answer to a plain SYN, so the
                    // stream is obfuscated from its start (NatKeyFrame.h);
                    // once per endpoint every 10 s, never plain.
                    if let (Some(k), Some(ip)) = (key, key_ip) {
                        let syn = dg.first() == Some(&0x41);
                        if (syn || u.answering_plain_syn(to)) && key_frames.due(to, now) {
                            p.send_key_frame(to, c.user_hash, k, ip).await;
                        }
                    }
                    p.send_utp(&dg, to, key, key_ip, c.obfuscation.required()).await;
                }
            }
            // The hole punch's punches and dial-backs, when due.
            _ = async {
                match natt.next_due() {
                    Some(t) => tokio::time::sleep_until(t.into()).await,
                    None => std::future::pending().await,
                }
            } => {
                let now = Instant::now();
                natt.require = c.obfuscation.required();
                natt.v4_key_ip = public_ip.is_some();
                if let Some(p) = &udp_port {
                    for to in natt.punches.due(now) {
                        // Obfuscated with the vouched hash when the peer
                        // supports it; plain otherwise, never under
                        // "require obfuscation".
                        let key = natt.vouched(to).and_then(|(_, v)| v.key());
                        // An IPv6 endpoint's burst: from our pinned source.
                        if let SocketAddr::V6(to6) = to {
                            let punch = [0xC5, ed2k_types::ed2k::client_udp::Opcode::HolePunch as u8];
                            p.send_v6(&punch, to6, key, c.obfuscation.required()).await;
                            continue;
                        }
                        if (key.is_none() || public_ip.is_none()) && c.obfuscation.required() {
                            continue;
                        }
                        let SocketAddr::V4(to) = to else { continue };
                        let punch = UdpOut {
                            to,
                            payload: vec![0xC5, ed2k_types::ed2k::client_udp::Opcode::HolePunch as u8],
                            obfuscate_for: key,
                        };
                        key_ips.set_login_ip(public_ip);
                        let ip = key_ips.for_peer(*punch.to.ip(), now);
                        p.send_ed2k(&punch, ip).await;
                    }
                }
                // The Kad buddy rendezvous we ask for: requests through the
                // buddy (plain: the record names the buddy, not a key), and
                // fallback dials.
                for due in natt.kad.due(now) {
                    match due {
                        // `DirectRequestOptions`: our crypt bits and the
                        // transports both sides serve; obfuscated when the
                        // source takes obfuscated UDP.
                        crate::kad_rendezvous::Due::Send(t) if t.direct.is_some() => {
                            if let Some(p) = &udp_port {
                                let req = ed2k_peer::udp::UdpPacket::DirectCallbackReq {
                                    tcp_port: c.tcp_port,
                                    user_hash: c.user_hash,
                                    connect_options: (c.obfuscation.connect_options() & 0x07) | t.direct.unwrap_or(0),
                                };
                                let out = UdpOut {
                                    to: t.udp,
                                    payload: req.to_datagram(0),
                                    obfuscate_for: (t.crypt & 0x01 != 0 && c.obfuscation.supported()).then_some(t.user_hash),
                                };
                                key_ips.set_login_ip(public_ip);
                                let ip = key_ips.for_peer(*t.udp.ip(), now);
                                p.send_ed2k(&out, ip).await;
                            }
                        }
                        crate::kad_rendezvous::Due::Send(t) => {
                            // Our outside UDP port as Kad's nodes saw it,
                            // the configured one while unknown
                            // (`ExternalUdpPortForPeers`, aMule-org #2700).
                            let named_port = match &kad_node {
                                Some(k) => k.handle.snapshot().await.and_then(|s| s.peer_udp_port),
                                None => None,
                            }
                            .unwrap_or(c.udp_port);
                            if let Some(p) = &udp_port {
                                let served = crate::natt::served_natt_transports(utp.is_some(), quic.is_some());
                                // Our IPv6 NAT-T source, for the source's
                                // handoff (aMule-org #2934): only when we run
                                // a transport over it (none through a proxy).
                                let udp6 = p
                                    .natt_source_v6()
                                    .filter(|_| served != 0)
                                    .map(|ip| std::net::SocketAddrV6::new(ip, c.udp_port, 0, 0));
                                if udp6.is_some() {
                                    natt.kad.asked_v6(&t.user_hash);
                                }
                                let out = remule_core::buddy::rendezvous_request(
                                    t.buddy,
                                    t.buddy_id,
                                    t.file,
                                    c.user_hash,
                                    c.obfuscation.connect_options(),
                                    served,
                                    public_ip,
                                    named_port,
                                    udp6,
                                );
                                p.send_ed2k(&out, public_ip).await;
                            }
                        }
                        crate::kad_rendezvous::Due::Dial { user_hash, udp, crypt } => {
                            let _ = cmd.send(Command::DialKadSource { user_hash, udp, crypt });
                        }
                    }
                }
                // The IPv6 proof `0x9F`, its gap after the IPv4 one passed.
                if let (Some(s), Some(p)) = (&server, &udp_port) {
                    let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                    let key64 = match k.server_addr { Some(SocketAddr::V4(a)) => server_stats.key64(a, p.natt_source_v6()), _ => None };
                    match ipv6_keepalive_route(&k, p, key64) {
                        // Withdrawn (the bit, the address, our source, the
                        // key): what was owed is not sent.
                        None | Some(V6Keepalive::AwaitsKey) => natt.v6_keepalive_cancel(),
                        Some(route) => if let Some(n) = natt.v6_keepalive_due(now) {
                            let info = s.info();
                            if let Some(token) = info.natt_token.as_ref() {
                                let payload = ed2k_server::packets::natt_keepalive(c.user_hash, Some((token, n)));
                                match route {
                                    V6Keepalive::Plain(to) => {
                                        p.send_v6(&payload, to, None, c.obfuscation.required()).await;
                                    }
                                    // Keyed with the /64 key, to the answer's
                                    // UDP obfuscation port (aMule-org #2898).
                                    V6Keepalive::Obfuscated(to, key) => {
                                        let bytes = {
                                            ed2k_crypto::udp::encrypt_server(&payload, key, &mut rand::thread_rng())
                                        };
                                        p.send_v6(&bytes, to, None, false).await;
                                    }
                                    V6Keepalive::AwaitsKey => {}
                                }
                            }
                        }
                    }
                }
                // The IPv6 handoffs owed.
                if let Some(p) = &udp_port {
                    for (to, key) in natt.handoffs.due(now) {
                        let served = crate::natt::served_natt_transports(utp.is_some(), quic.is_some());
                        // Our crypt bits too, read as the target's crypt
                        // options by the requester (aMule-org #2962).
                        let options = served | (c.obfuscation.connect_options() & 0x07);
                        let f = ed2k_peer::natt::handoff_frame(our_id, c.user_hash, options, c.tcp_port, p.natt_source_v6());
                        p.send_v6(&f, to, key, c.obfuscation.required()).await;
                    }
                }
                // Wakes: their `0x9F` burst; those no `0x61` answered in 5 s
                // dialled the NAT callback way.
                let burst = natt.burst_due(now);
                let unanswered = natt.wakes_unanswered(now);
                if let (Some(s), Some(p)) = (&server, &udp_port) {
                    let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                    if burst {
                        let n = natt.next_counter();
                        send_keepalive(&k, p, n).await;
                        natt.v4_keepalive_sent(false, Instant::now());
                    }
                    for f in unanswered {
                        nat_callback_forward(&k, p, &mut natt, &f, start).await;
                    }
                }
                // The NAT callback: keep-open punches, copies of lost
                // requests, the reverses the pacer held.
                let keep_open = natt.keep_open_due(now);
                let route = server.as_ref().and_then(|s| {
                    let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                    nat_callback_route(&k)
                });
                // No way to the server: what waited for it is over.
                let (copies, reverses) = match route {
                    Some(_) => (natt.callback.copies_due(now), natt.callback.reverses_due(now)),
                    None => {
                        natt.callback.route_lost();
                        (Vec::new(), Vec::new())
                    }
                };
                if let Some(p) = &udp_port {
                    for to in keep_open {
                        let key = natt.vouched(to).and_then(|(_, v)| v.key());
                        if let SocketAddr::V6(to6) = to {
                            let punch = [0xC5, ed2k_types::ed2k::client_udp::Opcode::HolePunch as u8];
                            p.send_v6(&punch, to6, key, c.obfuscation.required()).await;
                            continue;
                        }
                        if (key.is_none() || public_ip.is_none()) && c.obfuscation.required() {
                            continue;
                        }
                        let SocketAddr::V4(to) = to else { continue };
                        let punch = UdpOut { to, payload: vec![0xC5, ed2k_types::ed2k::client_udp::Opcode::HolePunch as u8], obfuscate_for: key };
                        key_ips.set_login_ip(public_ip);
                        let ip = key_ips.for_peer(*punch.to.ip(), now);
                        p.send_ed2k(&punch, ip).await;
                    }
                    if let Some(route) = route {
                        for t in copies.into_iter().chain(reverses) {
                            natt.stats.attempt(crate::natt_stats::Path::NatCallback, crate::natt_stats::Peer::LowId(t), now);
                            send_nat_callback_request(p, route, t, our_id, utp.as_deref(), quic.as_deref()).await;
                        }
                    }
                }
                for d in natt.dial_backs_due(now) {
                    // The peer's own dial came meanwhile: none owed.
                    let within = crate::natt::EXPECTED_FOR + crate::natt::DIAL_BACK_AFTER;
                    if utp.as_ref().is_some_and(|u| u.syn_from(d.udp.ip(), within))
                        || quic.as_ref().is_some_and(|q| q.initial_from(d.udp.ip(), within))
                    {
                        continue;
                    }
                    let _ = cmd.send(Command::HolePunchDialBack { udp: d.udp, hash: d.hash, crypt: d.crypt.unwrap_or(0) });
                }
                // A dual-stack `0x61`'s IPv6 endpoint, its IPv4 dial
                // silent for 2 s (aMule-org #2946): dialled in its place.
                for f in natt.v6_fallbacks_due(now) {
                    debug!("[{:>5}s] no stream from {} in 2 s: dialling {} over IPv6", start.elapsed().as_secs(), f.udp4, f.udp6);
                    let _ = cmd.send(Command::HolePunchRedial { low_id: f.low_id, udp: f.udp6, hash: f.hash, crypt: f.crypt });
                }
            }
            // A server list fetched: merged, and the list saved.
            f = met_rx.recv() => match f {
                Some(MetFetch::Got { url, body }) => {
                    let met = body.and_then(|b| match ed2k_formats::server_met::ServerMet::read_packed(&b) {
                        Some(m) => m.map_err(|e| format!("{e:?}")),
                        None => Err("unknown format encountered".to_owned()),
                    });
                    match met {
                        Ok(met) => {
                            crate::ec_servers::merge_met(&mut server_list, &met, &mut connector, c.ip_filter.as_deref(), !c.allow_lan);
                            server_list.mark_changed();
                            server_list.save_if_changed(&c.config);
                            server_met_loaded = true;
                            for (host, port) in server_list.unresolved() {
                                resolve_server(host, port, dns_tx.clone());
                            }
                            info!("Finished downloading the server list from {url}");
                        }
                        Err(e) => warn!("Failed to download server.met from {url}: {e}"),
                    }
                }
                Some(MetFetch::Done) | None => {
                    server_met_busy = false;
                    // HTTP_ServerMet: once the whole update is done and a
                    // list loaded, connect, unless connected or connecting.
                    let ed2k = c.ec.as_ref().is_some_and(|e| e.ed2k);
                    if std::mem::take(&mut server_met_loaded) && ed2k && server.is_none() && attempting.is_empty() {
                        let capable = crypt_capable_servers(c.obfuscate_given_ports, &server_list, connector.servers());
                        connector.set_crypt_capable(capable);
                        let next = connector.start(Instant::now());
                        if next == crate::server_conn::Next::Idle {
                            warn!("No valid servers to which to connect found in server list");
                        }
                        follow(next, &c, &server_list, &mut attempting, start.elapsed());
                    }
                }
            },
            // nodes.dat fetched: Kad stopped (it saves its nodes, which
            // would overwrite the new file), the file replaced, Kad started.
            f = nodes_rx.recv() => {
                match f {
                    Some(Ok(body)) => {
                        let t = start.elapsed();
                        if let Some(k) = kad_node.take() {
                            carry_kad_counts(&k, &mut kad_carried).await;
                            if let Err(e) = k.save().await {
                                warn!("Kad: {e}");
                            }
                            kad_connected = None;
                            kad_since = None;
                            next_kad_ask = None;
                            kad_searches.clear();
                            let _ = cmd.send(Command::SetKadPort(0));
                        }
                        let file = c.config.join("nodes.dat");
                        let tmp = c.config.join("nodes.dat.download");
                        if let Err(e) = std::fs::write(&tmp, &body).and_then(|()| std::fs::rename(&tmp, &file)) {
                            warn!("Failed to replace nodes.dat: {e}");
                        }
                        match restart_kad(&c, udp_port.as_ref(), listening, crate::natt::served_natt_transports(utp.is_some(), quic.is_some()), Vec::new()).await {
                            Ok(n) => {
                                info!("[{:>5}s] Kad started from the new nodes.dat", t.as_secs());
                                let _ = cmd.send(Command::SetKadId(Some(n.prefs.kad_id)));
                                kad_node = Some(n);
                            }
                            Err(e) => warn!("Kad: {e}"),
                        }
                    }
                    Some(Err(e)) => warn!("Failed to download the nodes list: {e}"),
                    None => {}
                }
            }
            // A dynamic-IP server's name looked up: the server is tried at
            // that address, unless the address is unusable or filtered.
            d = dns_rx.recv() => {
                if let Some((host, port, ip)) = d {
                    match ip {
                        None => warn!("Cannot resolve the host name of server {host}:{port}"),
                        Some(ip) if !remule_core::download_queue::is_good_ip(ip, !c.allow_lan)
                            || c.ip_filter.as_ref().is_some_and(|f| f.blocks_server(ip)) => {
                            warn!("Server {host}:{port}: its IP {ip} is filtered or invalid");
                        }
                        Some(ip) => {
                            if let Some(old) = server_list.resolved(&host, port, ip) {
                                let new = SocketAddrV4::new(ip, port);
                                debug!("Server {host}:{port} is at {ip}");
                                match old {
                                    Some(o) => connector.replace(SocketAddr::V4(o), SocketAddr::V4(new)),
                                    None => connector.add(SocketAddr::V4(new)),
                                }
                                connector.set_static(SocketAddr::V4(new), server_list.is_static(new));
                            }
                        }
                    }
                }
            }
            // A global search asks one more server, now and then.
            _ = sweep_tick.tick() => {
                let connected = match server_since {
                    Some((SocketAddr::V4(a), _)) if server.is_some() => Some(a),
                    _ => None,
                };
                // `ProcessED2K(true)`: accelerated, the server's pace is
                // kept between the seconds too.
                if let (Some(s), Some(sh), Some(a), true) = (&server, &shares, connected, c.accelerated_publication) {
                    if s.offer_policy().0.get().is_some() {
                        let tick = OfferTick {
                            listed: server_list.file_limits(a),
                            our_id,
                            legacy_due: false,
                            t: start.elapsed(),
                        };
                        offer_to_server(s, sh, &mut publisher, &c, tick).await;
                    }
                }
                if let Some(ask) = searches.sweep(Instant::now(), server_list.entries(), connected) {
                    if let Some(u) = &server_udp {
                        u.send(&ask.packet, &ask.server, server_crypt_ip(&c, public_ip)).await;
                    }
                }
                // The next page of the connected server's results
                // (`OP_QUERY_MORE_RESULT`, aMule-org #3060).
                if searches.page_request(Instant::now(), connected.is_some()) {
                    if let Some(s) = &server {
                        if let Err(e) = s.send(ed2k_server::packets::query_more_results()).await {
                            warn!("asking the server for more search results: {e}");
                        }
                    }
                }
            }
            // Server UDP in: status and description answers, global search
            // answers.
            d = server_udp_rx.recv() => {
                if let Some((from, datagram)) = d {
                    if let Some(u) = &server_udp {
                        let plain = crate::server_udp::decode(&datagram, from, server_list.entries(), server_crypt_ip(&c, public_ip));
                        u.count_received(&datagram, &plain);
                        if u.trace() {
                            eprintln!(
                                "server udp <- {from} {:#04x} {}",
                                plain.get(1).copied().unwrap_or(0),
                                if plain != datagram { "obfuscated" } else { "plain" }
                            );
                        }
                    }
                    let inc = server_stats.datagram(
                        from, &datagram, Instant::now(), u64::from(unix_now()), &mut server_list, public_ip,
                        &mut rand::thread_rng(),
                    );
                    if let Some(results) = inc.results {
                        searches.udp_results(*from.ip(), results);
                    }
                    // AddSources(SF_REMOTE_SERVER): LowIDs cannot be called
                    // back through a server we are not logged into.
                    for (hash, sources) in inc.sources.unwrap_or_default() {
                        if !wanted.iter().any(|(h, _)| *h == hash) {
                            debug!("Sources received for unknown file");
                            continue;
                        }
                        // A LowID of a server that takes the cross-server
                        // callback is kept while we are firewalled with NAT-T;
                        // one lacking only that server's key wants it.
                        let at = crate::server_udp::sender(server_list.entries(), from)
                            .and_then(|e| e.ip.map(|ip| SocketAddr::from((ip, e.port))));
                        let firewalled = (our_id != 0 && our_id < 0x0100_0000) || !reach.reachable();
                        let keep = at.filter(|a| firewalled && utp.is_some() && queue_foreign.0.contains(a));
                        if let Some(SocketAddr::V4(a4)) = at.filter(|a| firewalled && utp.is_some() && queue_foreign.1.contains(a)) {
                            server_stats.recover_key(a4, public_ip, u64::from(unix_now()), &mut server_list);
                        }
                        let eps: Vec<Endpoint> = sources.iter().filter_map(|s| Endpoint::from_server_as(s, keep)).collect();
                        info!("[{:>5}s] server {from} (UDP): {} sources ({} reachable) for {}",
                            start.elapsed().as_secs(), sources.len(), eps.len(),
                            names.get(&hash).map(String::as_str).unwrap_or("?"));
                        if !eps.is_empty() {
                            let _ = cmd.send(Command::AddSources { file: hash, sources: eps, origin: Origin::Server });
                        }
                    }
                    if let Some(u) = &server_udp {
                        for o in inc.out {
                            stats_out(u, o, &mut server_list, &mut connector, server_crypt_ip(&c, public_ip)).await;
                        }
                    }
                }
            }
            d = async { match &udp_port { Some(_) => ed2k_udp_rx.recv().await, None => std::future::pending().await } } => {
                if let Some(d) = d {
                    // `OP_HOLEPUNCH`: the hole punch's, not the downloader's.
                    // A failure frame: a NAT-T request of ours will not be
                    // served (never for the downloader).
                    if d.payload.first() == Some(&ed2k_peer::natt::PROTOCOL) {
                        let split = ed2k_peer::natt::split(&d.payload);
                        // A CAPS from a peer a rendezvous announced gets our
                        // CAPS_ACK, obfuscated with its hash, never plain
                        // under "require obfuscation"; a CAPS_ACK is matched
                        // to a CAPS of ours.
                        if let Some((ty @ (ed2k_peer::natt::frame::CAPS | ed2k_peer::natt::frame::CAPS_ACK), body)) = split {
                            let now = Instant::now();
                            let from = SocketAddr::V4(d.from);
                            let announced = natt.vouched(from).is_some();
                            let refused = c.ip_filter.as_ref().is_some_and(|x| x.blocks_client(*d.from.ip()));
                            let ours = caps_options(utp.is_some(), quic.is_some());
                            let outcome = crate::natt::caps_frame(
                                &mut quic_caps.lock().unwrap_or_else(|e| e.into_inner()),
                                ty, body, from, c.user_hash, ours, announced, refused, now,
                            );
                            if let (crate::natt::CapsOutcome::Reply(ack), Some(p)) = (outcome, &udp_port) {
                                key_ips.set_login_ip(public_ip);
                                let ip = key_ips.for_peer(*d.from.ip(), now);
                                let key = (ack.expected.0 != [0; 16]).then_some(ack.expected);
                                if (key.is_some() && ip.is_some()) || !c.obfuscation.required() {
                                    let out = UdpOut {
                                        to: d.from,
                                        payload: ed2k_peer::natt::frame(ed2k_peer::natt::frame::CAPS_ACK, &ack.encode()),
                                        obfuscate_for: key,
                                    };
                                    p.send_ed2k(&out, ip).await;
                                }
                            }
                            continue;
                        }
                        if let Some((ed2k_peer::natt::frame::FAILED, p)) = split {
                            if let Some((id, reason)) = ed2k_peer::natt::parse_failure(p) {
                                let taken = natt.kad.failure(SocketAddr::V4(d.from), id, reason, Instant::now());
                                debug!("failure frame from {} (reason {reason}): {}", d.from, if taken { "taken" } else { "dropped" });
                            }
                        }
                        continue;
                    }
                    // `OP_FILENOTFOUND` from a source we asked for a Kad
                    // rendezvous: it does not speak it; not a dead source.
                    if d.payload.get(1) == Some(&(ed2k_types::ed2k::client_udp::Opcode::FileNotFound as u8))
                        && natt.kad.file_not_found(SocketAddr::V4(d.from)).is_some()
                    {
                        debug!("{} does not speak the Kad buddy rendezvous", d.from);
                        continue;
                    }
                    // Our Kad buddy rendezvous's endpoint hint, from the
                    // buddy we asked (aMule-org #2663): the endpoint punched
                    // now and dialled first, unless refused.
                    if d.payload.get(1) == Some(&(ed2k_types::ed2k::client_udp::Opcode::NattEndpointHint as u8)) {
                        let now = Instant::now();
                        if let Some(h) = d.payload.get(2..).and_then(ed2k_peer::natt::EndpointHint::parse) {
                            let to = SocketAddr::V4(h.udp);
                            if !rendezvous_refused(&c, to, now) {
                                if let Some(at) = natt.kad.hint(SocketAddr::V4(d.from), &h, now) {
                                    let crypt = h.options & 0x07;
                                    // Its block's IPv6 endpoint, punched from
                                    // our side too (aMule-org #2989).
                                    let v6 = d.payload.get(2 + 56..)
                                        .and_then(|b| ed2k_peer::natt::udp6_of(b, ed2k_peer::natt::EXT_SERVED_UDP6))
                                        .filter(|a| udp_port.as_ref().is_some_and(|p| p.natt_source_v6().is_some()) && !rendezvous_refused(&c, SocketAddr::V6(*a), now));
                                    if let Some(a) = v6 {
                                        natt.expect_kad_v6(a, h.target, crypt, now);
                                        if let Some(u) = &utp {
                                            expect_natt(Some(u), quic.as_deref(), SocketAddr::V6(a), Some(h.target));
                                        }
                                    }
                                    natt.expect_kad(SocketAddr::V4(at), h.target, crypt, now);
                                    if let Some(u) = &utp {
                                        expect_natt(Some(u), quic.as_deref(), SocketAddr::V4(at), Some(h.target));
                                        if crypt & 0x01 != 0 {
                                            u.key(SocketAddr::V4(at), h.target);
                                        }
                                    }
                                    debug!("endpoint hint from {}: {} is at {at}", d.from, h.target);
                                }
                            }
                        }
                        continue;
                    }
                    if d.payload.get(1) == Some(&(ed2k_types::ed2k::client_udp::Opcode::HolePunch as u8)) {
                        natt.punched(SocketAddr::V4(d.from), Instant::now());
                        // A Kad rendezvous's source punched: dialled there.
                        if let Some(crate::kad_rendezvous::Due::Dial { user_hash, udp, crypt }) = natt.kad.punched(SocketAddr::V4(d.from)) {
                            let _ = cmd.send(Command::DialKadSource { user_hash, udp, crypt });
                        }
                        // A source whose NAT moved its port: dialled there.
                        for r in natt.take_redials() {
                            if let (Some(u), true) = (&utp, r.crypt.is_none_or(|c| c & 0x01 != 0) && r.hash.0 != [0; 16]) {
                                u.key(r.udp, r.hash);
                            }
                            let _ = cmd.send(Command::HolePunchRedial { low_id: r.low_id, udp: r.udp, hash: r.hash, crypt: r.crypt });
                        }
                        continue;
                    }
                    // A punched peer's datagram no key opened: tell it the
                    // address we saw it from (`OP_NATT_SOURCE_ECHO`).
                    if d.is_undecoded() {
                        if let (Some((bytes, hash)), Some(p)) = (natt.echo_due(SocketAddr::V4(d.from), Instant::now()), &udp_port) {
                            key_ips.set_login_ip(public_ip);
                            let ip = key_ips.for_peer(*d.from.ip(), Instant::now());
                            if ip.is_some() {
                                p.send_ed2k(&UdpOut { to: d.from, payload: bytes, obfuscate_for: Some(hash) }, ip).await;
                            }
                        }
                        continue;
                    }
                    // Its echo to us: the address it sees our UDP at keys
                    // what we send it from now on.
                    if d.payload.get(1) == Some(&(ed2k_types::ed2k::client_udp::Opcode::NattSourceEcho as u8)) && d.payload.first() == Some(&0xC5) {
                        if let Some(ours) = natt.take_echo(SocketAddr::V4(d.from), &d.payload[2..], d.obfuscated, Instant::now()) {
                            key_ips.set_login_ip(public_ip);
                            key_ips.learn(*d.from.ip(), ours, Instant::now());
                            debug!("{} sees our UDP at {ours}", d.from);
                        }
                        continue;
                    }
                    // Our server's NAT callback forward, server-way
                    // obfuscated (the port takes none from anyone else).
                    if d.payload.first() == Some(&(ed2k_types::Protocol::Edonkey as u8)) {
                        let f = ed2k_server::packets::NatCallbackForward::parse(&d.payload[2..]);
                        let ours = server_since.is_some_and(|(a, _)| a.ip() == std::net::IpAddr::V4(*d.from.ip()));
                        let paths = match &server {
                            Some(s) => {
                                let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                                server_paths(&k)
                            }
                            None => crate::natt::ServerPaths::default(),
                        };
                        let requester = f.map_or(0, |f| f.requester_id);
                        let kind = crate::natt::classify_forward(ours, false, d.payload.len() - 2, requester, paths, natt.callback.sent_recently(Instant::now()));
                        // Another server's: only an answer to a cross-server
                        // request of ours, never a forward to dial back.
                        if kind == crate::natt::ForwardKind::CrossAnswer {
                            let at = server_list.entries().iter()
                                .find(|e| e.ip == Some(*d.from.ip()))
                                .map(|e| SocketAddr::from((*d.from.ip(), e.port)));
                            let now = Instant::now();
                            let taken = match (f, at) {
                                (Some(f), Some(at)) => natt.cross_answer(at, d.payload.len() - 2, &f, now),
                                _ => None,
                            };
                            match taken {
                                Some(a) if !rendezvous_refused(&c, a.udp, now) => {
                                    debug!("[{:>5}s] cross-server callback from {}: {} at {}", start.elapsed().as_secs(), a.server, a.low_id, a.udp);
                                    natt.expect_cross(a.udp, a.hash, a.crypt, now);
                                    if let Some(u) = &utp {
                                        expect_natt(Some(u), quic.as_deref(), a.udp, Some(a.hash));
                                        if a.crypt & 0x01 != 0 {
                                            u.key(a.udp, a.hash);
                                        }
                                    }
                                    let _ = cmd.send(Command::CrossServerDial { server: a.server, low_id: a.low_id, udp: a.udp, hash: a.hash, crypt: Some(a.crypt) });
                                }
                                Some(a) => debug!("cross-server callback to {}: refused address", a.udp),
                                None => {}
                            }
                            continue;
                        }
                        if let (Some(f), Some(s), Some(p)) = (f, &server, &udp_port) {
                            let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                            match kind {
                                crate::natt::ForwardKind::Drop(why) => debug!("callback from the server for {}: {why}", f.ip),
                                crate::natt::ForwardKind::CrossTarget => {
                                    let now = Instant::now();
                                    if let (Some(udp), Some(u)) = (natt.cross_target(&f, c.obfuscation.required(), |a| rendezvous_refused(&c, a, now), now), &utp) {
                                        expect_natt(Some(u), quic.as_deref(), udp, f.user_hash);
                                        if let (Some(h), true) = (f.user_hash, f.crypt.is_some_and(|c| c & 0x01 != 0)) {
                                            u.key(udp, h);
                                        }
                                    }
                                    debug!("[{:>5}s] cross-server callback target for {}", start.elapsed().as_secs(), f.ip);
                                }
                                crate::natt::ForwardKind::CrossAnswer => {}
                                _ => nat_callback_forward(&k, p, &mut natt, &f, start).await,
                            }
                        }
                        continue;
                    }
                    let _ = cmd.send(Command::Udp { from: d.from, datagram: d.payload });
                }
            }
            r = reports.recv() => {
                let Some(r) = r else { continue };
                // `MaybeScheduleVerification`: a shared file due for a check.
                if let (Report::VerifyDue(hash), Some(s)) = (&r, &shares) {
                    crate::ec_shared::verify_local_data_then(s.clone(), *hash, Some(verifying.clone()));
                }
                // A LowID source's round: `OP_LOWID_HOLEPUNCH_REQUEST`, within
                // its limits, to a server that runs the punch.
                // `OP_CALLBACKREQUEST`: the server has the LowID connect to us.
                if let (Report::CallbackRequest { low_id }, Some(s)) = (&r, &server) {
                    let _ = s.send(ed2k_server::packets::callback_request(*low_id)).await;
                }
                // `OP_IPV6_CALLBACK_REQUEST`: the LowID dials our IPv6
                // (aMule-org #2620).
                if let (Report::Ipv6CallbackRequest { low_id }, Some(s)) = (&r, &server) {
                    let _ = s.send(ed2k_server::packets::ipv6_callback_request(*low_id)).await;
                }
                // Else, on a server whose NAT callback is active, an odd
                // LowID's `OP_NAT_CALLBACKREQUEST` (even ones cannot answer).
                if let Report::HolePunchRequest { low_id } = &r {
                    // The server's own capability picks the path, the hole
                    // punch first; its limits apply within it. After a punch
                    // failed, one round takes the NAT callback where both run.
                    let callback_now = server.as_ref().is_some_and(|s| {
                        s.info().nat_callback_active
                            && low_id & 1 == 1
                            && (s.info().tcp_flags & ed2k_types::ed2k::server_tcp::flags::LOWID_HOLEPUNCH == 0
                                || natt.falls_back(*low_id, Instant::now()))
                    });
                    let sent = match (&server, &udp_port) {
                        (Some(s), _) if !callback_now && s.info().tcp_flags & ed2k_types::ed2k::server_tcp::flags::LOWID_HOLEPUNCH != 0 => {
                            let sent = c.udp_port != 0
                                && natt.request(*low_id, Instant::now())
                                && s.send(ed2k_server::packets::lowid_holepunch_request(*low_id, c.udp_port)).await.is_ok();
                            // On a wake keepalive server, a fresh `0x9F` with
                            // each `0x60`: its port is what the server hands out.
                            if let (true, Some(p)) = (sent, &udp_port) {
                                let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                                if wake_keepalive_active(&k) {
                                    let n = natt.next_counter();
                                    send_keepalive(&k, p, n).await;
                        natt.v4_keepalive_sent(false, Instant::now());
                                }
                            }
                            sent
                        }
                        (Some(s), Some(p)) if callback_now => {
                            let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                            match nat_callback_route(&k) {
                                Some(route) if natt.callback.request(*low_id, Instant::now()) => {
                                    natt.stats.attempt(crate::natt_stats::Path::NatCallback, crate::natt_stats::Peer::LowId(*low_id), Instant::now());
                                    send_nat_callback_request(p, route, *low_id, our_id, utp.as_deref(), quic.as_deref()).await;
                                    true
                                }
                                _ => false,
                            }
                        }
                        _ => false,
                    };
                    // A round that sent nothing does not count.
                    if !sent {
                        let _ = cmd.send(Command::HolePunchHeld(*low_id));
                    }
                }
                // A firewalled Kad source to ask for a rendezvous: expected
                // and punched before the first request leaves.
                if let Report::KadRendezvous { user_hash, udp, crypt, buddy, buddy_id, file } = &r {
                    let now = Instant::now();
                    let t = crate::kad_rendezvous::Target { user_hash: *user_hash, udp: *udp, crypt: *crypt, buddy: *buddy, buddy_id: *buddy_id, file: *file, direct: None };
                    let to = SocketAddr::V4(*udp);
                    if utp.is_some() && !rendezvous_refused(&c, to, now) && natt.kad.start(t, now) {
                        let route = remule_core::download_queue::connection_route::KAD_BUDDY_RENDEZVOUS;
                        let _ = cmd.send(Command::NattRoute { peer: to.ip(), route });
                        natt.expect_kad(to, *user_hash, *crypt, now);
                        if let Some(u) = &utp {
                            expect_natt(Some(u), quic.as_deref(), to, Some(*user_hash));
                            if crypt & 0x01 != 0 {
                                u.key(to, *user_hash);
                            }
                        }
                        debug!("[{:>5}s] Kad buddy rendezvous with {udp} through {buddy}", start.elapsed().as_secs());
                    }
                }
                // A marked source's buddies left a callback unanswered: its
                // buddy pointer is looked up (aMule-org #2568).
                if let (Report::FindKadPointer { user_hash }, Some(k), Some(_)) = (&r, &kad_node, kad_connected) {
                    match k.handle.find_pointer(*user_hash).await {
                        Ok(id) => {
                            pointer_searches.insert(id, (*user_hash, 0u32));
                            debug!("[{:>5}s] Kad buddy: looking up the buddy pointer of {user_hash}", start.elapsed().as_secs());
                        }
                        Err(e) => {
                            debug!("Kad buddy pointer of {user_hash}: {e}");
                            let _ = cmd.send(Command::KadPointerDone { user: *user_hash });
                        }
                    }
                } else if let Report::FindKadPointer { user_hash } = &r {
                    let _ = cmd.send(Command::KadPointerDone { user: *user_hash });
                }
                // A type 6 source to ask directly: an attempt like the buddy
                // rendezvous's, its requests to the source itself.
                if let Report::DirectNatt { user_hash, udp, crypt, transports } = &r {
                    let now = Instant::now();
                    let t = crate::kad_rendezvous::Target { user_hash: *user_hash, udp: *udp, crypt: *crypt, buddy: *udp, buddy_id: [0; 16], file: Md4Hash([0; 16]), direct: Some(*transports) };
                    let to = SocketAddr::V4(*udp);
                    if utp.is_some() && !rendezvous_refused(&c, to, now) && natt.kad.start(t, now) {
                        let route = remule_core::download_queue::connection_route::DIRECT_UDP_CALLBACK;
                        let _ = cmd.send(Command::NattRoute { peer: to.ip(), route });
                        natt.expect_kad(to, *user_hash, *crypt, now);
                        if let Some(u) = &utp {
                            expect_natt(Some(u), quic.as_deref(), to, Some(*user_hash));
                            if crypt & 0x01 != 0 {
                                u.key(to, *user_hash);
                            }
                        }
                        debug!("[{:>5}s] direct NAT-T request to {udp}", start.elapsed().as_secs());
                    }
                }
                // A direct NAT-T request to us: the sender punched; it dials.
                if let Report::DirectNattRequest { from, user_hash, connect_options } = &r {
                    let now = Instant::now();
                    let a = natt.serve_direct(SocketAddr::V4(*from), *user_hash, *connect_options, |a| rendezvous_refused(&c, a, now), now);
                    debug!("[{:>5}s] direct NAT-T request from {from}: {a:?}", start.elapsed().as_secs());
                    natt.stats.received(crate::natt_stats::Path::DirectServed);
                    if let crate::natt::ServedAction::Punch(udp) = a {
                        natt.stats.attempt(crate::natt_stats::Path::DirectServed, crate::natt_stats::Peer::Ip(udp.ip()), now);
                    }
                    let key = (connect_options & 0x01 != 0).then_some(*user_hash);
                    match a {
                        crate::natt::ServedAction::Punch(udp) => {
                            // Its stream answers the direct callback it asked
                            // for (aMule-org #2679), not an unasked one.
                            let route = remule_core::download_queue::connection_route::ANSWERED_DIRECT_CALLBACK;
                            let _ = cmd.send(Command::NattRoute { peer: udp.ip(), route });
                            if let Some(u) = &utp {
                                expect_natt(Some(u), quic.as_deref(), udp, Some(*user_hash));
                                if let Some(k) = key {
                                    u.key(udp, k);
                                }
                            }
                        }
                        crate::natt::ServedAction::Fail(reason) => {
                            if let (Some(p), true) = (&udp_port, key.is_some() || !c.obfuscation.required()) {
                                key_ips.set_login_ip(public_ip);
                                let ip = key_ips.for_peer(*from.ip(), now);
                                let f = UdpOut { to: *from, payload: ed2k_peer::natt::failure_frame(c.user_hash.0, reason), obfuscate_for: key };
                                p.send_ed2k(&f, ip).await;
                            }
                        }
                        crate::natt::ServedAction::Drop(_) => {}
                    }
                }
                // A direct request whose NAT-T bits we do not serve.
                if let Report::DirectNattNoSharedTransport = &r {
                    natt.stats.received(crate::natt_stats::Path::DirectServed);
                    natt.stats.no_shared_transport(crate::natt_stats::Path::DirectServed);
                }
                // A Kad buddy rendezvous our buddy forwarded: the requester
                // is punched and dials us; or told why not.
                if let Report::Rendezvous { from, request } = &r {
                    let now = Instant::now();
                    // The IPv4 it names for itself, to key its datagrams
                    // with when ours fail (aMule-org #2752).
                    if let Some(p) = &udp_port {
                        p.note_sender_key_ip(*from.ip(), request.tail.map(|(ip, _, _)| ip));
                    }
                    let ours = crate::natt::served_natt_transports(utp.is_some(), quic.is_some());
                    let a = natt.serve(
                        SocketAddr::V4(*from),
                        request.transports(),
                        ours,
                        request.user_hash,
                        request.connect_options,
                        |a| rendezvous_refused(&c, a, now),
                        now,
                    );
                    debug!("[{:>5}s] Kad buddy rendezvous from {from}: {a:?}", start.elapsed().as_secs());
                    match a {
                        crate::natt::ServedAction::Punch(udp) => {
                            natt.stats.attempt(crate::natt_stats::Path::KadServed, crate::natt_stats::Peer::Ip(udp.ip()), now);
                        }
                        crate::natt::ServedAction::Fail(ed2k_peer::natt::failure::NO_SHARED_TRANSPORT) => {
                            natt.stats.no_shared_transport(crate::natt_stats::Path::KadServed);
                        }
                        _ => {}
                    }
                    let key = (request.connect_options & 0x01 != 0).then_some(request.user_hash);
                    match a {
                        crate::natt::ServedAction::Punch(udp) => {
                            // A rendezvous we act on: our refresh, so the
                            // buddy's next hint has our current port.
                            if let (Some(k), Some(b)) = (&kad_node, own_buddy) {
                                k.handle.refresh_buddy(b, our_served_block(udp_port.as_ref(), crate::natt::served_natt_transports(utp.is_some(), quic.is_some()), c.udp_port)).await;
                            }
                            // Its stream is the rendezvous our buddy
                            // forwarded (aMule-org #2975).
                            let route = remule_core::download_queue::connection_route::ANSWERED_KAD_BUDDY_RENDEZVOUS;
                            let _ = cmd.send(Command::NattRoute { peer: udp.ip(), route });
                            if let Some(u) = &utp {
                                expect_natt(Some(u), quic.as_deref(), udp, Some(request.user_hash));
                                if let Some(k) = key {
                                    u.key(udp, k);
                                }
                            }
                            // The requester's IPv6 endpoint: punched, expected,
                            // and handed ours (`0x11`) from our IPv6, never dialled.
                            if let (Some(_), Some(p)) = (request.requester_udp6, &udp_port) {
                                let own_v6 = p.natt_source_v6().is_some();
                                match natt.serve_handoff(request, |a| rendezvous_refused(&c, a, now), own_v6, ours, c.obfuscation.required(), now) {
                                    Err(why) => debug!("no IPv6 handoff: {why}"),
                                    Ok((v6, key)) => {
                                        natt.stats.alias(crate::natt_stats::Peer::Ip(udp.ip()), crate::natt_stats::Peer::Ip(std::net::IpAddr::V6(*v6.ip())), now);
                                        let route = remule_core::download_queue::connection_route::ANSWERED_KAD_BUDDY_RENDEZVOUS;
                                        let _ = cmd.send(Command::NattRoute { peer: std::net::IpAddr::V6(*v6.ip()), route });
                                        let at = SocketAddr::V6(v6);
                                        expect_natt(utp.as_deref(), quic.as_deref(), at, Some(request.user_hash));
                                        if let (Some(u), Some(k)) = (&utp, key) {
                                            u.key(at, k);
                                        }
                                    }
                                }
                            }
                        }
                        crate::natt::ServedAction::Fail(reason) => {
                            if let Some(p) = &udp_port {
                                key_ips.set_login_ip(public_ip);
                                let ip = key_ips.for_peer(*from.ip(), now);
                                if key.is_some() || !c.obfuscation.required() {
                                    let f = UdpOut { to: *from, payload: ed2k_peer::natt::failure_frame(c.user_hash.0, reason), obfuscate_for: key };
                                    p.send_ed2k(&f, ip).await;
                                }
                            }
                        }
                        crate::natt::ServedAction::Drop(_) => {}
                    }
                }
                // `OP_NAT_CALLBACKREQUEST` to another listed server for its
                // LowID source: server-key obfuscated, from the client UDP
                // socket, to its UDP obfuscation port; none when the crypt
                // settings cannot meet, or without its key (then recovered).
                if let (Report::CrossServerRequest { low_id, server: SocketAddr::V4(at), user_hash, crypt }, Some(p)) = (&r, &udp_port) {
                    let now = Instant::now();
                    // Source exchange before v4 gives no crypt options: 0 is
                    // as good as unknown.
                    let theirs = user_hash.filter(|_| *crypt != 0).map(|_| *crypt);
                    let ours = c.obfuscation.connect_options();
                    let e = server_list.entries().iter().find(|e| e.ip == Some(*at.ip()) && e.port == at.port());
                    match e.map(|e| (crate::server_udp::key_for(e, public_ip), e.obfuscation_port_udp)) {
                        Some((0, _)) | None => {
                            server_stats.recover_key(*at, public_ip, u64::from(unix_now()), &mut server_list);
                            let _ = cmd.send(Command::CrossServerHeld { server: SocketAddr::V4(*at), low_id: *low_id });
                        }
                        Some((key, port)) if crate::cross_server::crypt_allows(ours, theirs)
                            && natt.cross.request(SocketAddr::V4(*at), *low_id, *user_hash, now) =>
                        {
                            let hash = (ours & 0x01 != 0).then_some(c.user_hash);
                            let plain = crate::cross_server::request_bytes(*low_id, ours & 0x07, hash);
                            let bytes = ed2k_crypto::udp::encrypt_server(&plain, key, &mut rand::thread_rng());
                            p.add_server_key(*at.ip(), key);
                            if let Some(u) = &utp {
                                open_natt(Some(u), quic.as_deref(), crate::natt::OPEN_AFTER_CALLBACK_REQUEST);
                            }
                            p.send_raw(&bytes, SocketAddrV4::new(*at.ip(), port)).await;
                            // As a NAT callback request: its success the source's hello.
                            let peer = user_hash.map_or(crate::natt_stats::Peer::LowId(*low_id), crate::natt_stats::Peer::User);
                            natt.stats.attempt(crate::natt_stats::Path::NatCallback, peer, now);
                            debug!("[{:>5}s] cross-server callback asked of {at} for {low_id}", start.elapsed().as_secs());
                            // LowID to LowID: over IPv6 too if this brings no
                            // stream (aMule-org #3049).
                            if our_id != 0 && our_id < 0x0100_0000 {
                                natt.cross_v6.ipv4_sent(*at, *low_id, *user_hash, now);
                            }
                        }
                        // Paced or capped: asked again in 30 s.
                        Some(_) if crate::cross_server::crypt_allows(ours, theirs) => {
                            let _ = cmd.send(Command::CrossServerHeld { server: SocketAddr::V4(*at), low_id: *low_id });
                        }
                        Some(_) => {}
                    }
                }
                // A source-exchange LowID of a listed server whose key we
                // lack: recovered, so its next ones are kept.
                if let Report::ServerKeyWanted { server: SocketAddr::V4(a) } = &r {
                    server_stats.recover_key(*a, public_ip, u64::from(unix_now()), &mut server_list);
                }
                // The LowID we asked the NAT callback for connected: no more
                // copies of the request.
                if let Report::LowIdConnected { low_id } = &r {
                    natt.callback.answered(*low_id);
                    natt.cross_v6.connected(*low_id);
                    natt.stats.low_id_connected(*low_id, Instant::now());
                }
                // A uTP stream up: its punches and dial-back are over.
                if let Report::UtpConnected { peer } = &r {
                    natt.connected(*peer, Instant::now());
                    natt.kad.connected(*peer);
                    natt.handoffs.stop(*peer);
                }
                if let (Report::KadFirewallAck { ip }, Some(k)) = (&r, &kad_node) {
                    k.handle.firewall_ack(*ip).await;
                }
                // `ErrorOnCompletion`: %FILE the download's .part.met.
                if let Report::CompletionError { file, .. } = &r {
                    let met = ec_view.as_ref().and_then(|v| {
                        v.borrow()
                            .downloads
                            .iter()
                            .find(|d| d.hash == *file)
                            .map(|d| std::path::Path::new(&d.dir).join(format!("{:03}.part.met", d.part_met_id)))
                    });
                    c.user_events.fire(
                        ed2k_formats::user_events::Event::ErrorOnCompletion,
                        &[("FILE", met.map_or_else(|| c.temp.display().to_string(), |m| m.display().to_string()))],
                    );
                }
                if let Report::Completed { file, path } = &r {
                    done += 1;
                    // "in case it was canceled once upon a time".
                    canceled.remove(file);
                    // `CUserEvents::DownloadCompleted`, with what the view
                    // last told of it.
                    let (size, active) = ec_view
                        .as_ref()
                        .and_then(|v| {
                            v.borrow()
                                .downloads
                                .iter()
                                .find(|d| d.hash == *file)
                                .map(|d| (d.size, u64::from(d.dl_active_time)))
                        })
                        .unwrap_or_else(|| (std::fs::metadata(path).map_or(0, |m| m.len()), 0));
                    c.user_events.fire(
                        ed2k_formats::user_events::Event::DownloadCompleted,
                        &crate::user_events::completed_values(path, file, size, active),
                    );
                }
                // `StartNextFile` resumed it: asked for sources again.
                if let Report::NextStarted { file } | Report::DiskSpaceAgain { file } = &r {
                    paused.remove(file);
                    // `ResumeFile`'s `m_LastSearchTime = 0`: the server
                    // first, not at the next reask.
                    if let Some(&(h, size)) = wanted.iter().find(|(h, _)| h == file) {
                        server_asks.ask_first(h, size);
                    }
                    download_changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                // `AddServersFromClient`: the server a peer is on.
                // `CFriend::LinkClient`: a friend's record follows it.
                // (Friends are kept by IPv4, as aMule's emfriends.met holds them.)
                if let Report::Ipv6Hello { peer, inbound, your_ip } = &r {
                    advertiser.on_hello(*peer, *inbound, *your_ip, Instant::now());
                }
                // A NAT traversal attempt's peer said hello: it succeeded.
                if let Report::PeerHello { user, ip, .. } = &r {
                    natt.stats.hello(*ip, *user, Instant::now());
                }
                if let Report::PeerHello { user, name, ip: std::net::IpAddr::V4(ip), port } = &r {
                    if friends.seen(*user, name, *ip, *port, unix_now()) {
                        friend_set.set(friends.shared());
                    }
                }
                // `ProcessSharedFileList`: a browse's list, or its failure.
                match &r {
                    Report::Browsed { id, addr, files, .. } => searches.browse_results(*id, files.0.clone(), remule_core::download_queue::v4_sock(*addr)),
                    Report::BrowseFailed { id, .. } => searches.browse_failed(*id),
                    // `AddIncoming`: for the GUIs' chat.
                    Report::ChatMessage { user, name, addr, text } => {
                        lock_chats(&chats).add_incoming(Some(*user), name, Some(remule_core::download_queue::v4_sock(*addr)), text, unix_now());
                    }
                    Report::ChatCaptcha { user, image } => {
                        lock_chats(&chats).add_captcha_challenge(*user, image, unix_now());
                    }
                    Report::ChatCaptchaResult { user, status } => {
                        lock_chats(&chats).add_captcha_result(*user, *status, unix_now());
                    }
                    _ => {}
                }
                // `SetPublicIP` from the peers' answers, while nothing else
                // gave one.
                if let Report::PublicIpAgreed(ip) = &r {
                    if public_ip.is_none() {
                        info!("[{:>5}s] two /16 networks of peers confirm our IP {ip}", start.elapsed().as_secs());
                        public_ip = Some(*ip);
                        server_stats.public_ip_changed(*ip, u64::from(unix_now()), &mut server_list);
                    }
                }
                if let Report::PeerServer(a) = &r {
                    if c.add_servers_from_client
                        && crate::ec_servers::add_told_server(&mut server_list, &mut connector, *a, c.ip_filter.as_deref(), !c.allow_lan)
                    {
                        debug!("server {a} added, from a client");
                    }
                }
                if let Report::OutOfDiskSpace { file } = &r {
                    paused.insert(*file);
                    download_changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                // The UDP firewall test's TCP half: its end, and others'
                // requests, are Kad's to act on.
                match (&r, &kad_node) {
                    (Report::UdpCheckEnded { ip, cancelled }, Some(k)) => {
                        k.handle.udp_check_ended(*ip, *cancelled).await;
                    }
                    (Report::UdpCheckRequested { ip, internal, external, key, known }, Some(k)) => {
                        k.handle.answer_udp_check(*ip, *internal, *external, *key, *known).await;
                    }
                    _ => {}
                }
                // The buddy links: ours stops the buddy search, one we serve
                // stops Kad's offers.
                match (&r, &kad_node) {
                    // Our refresh to our buddy with each ping (aMule-org
                    // #2457), keyed as its offer was; Kad keeps the 45 s gap.
                    (Report::OwnBuddyPinged, Some(k)) => {
                        if let Some(b) = own_buddy {
                            k.handle.refresh_buddy(b, our_served_block(udp_port.as_ref(), crate::natt::served_natt_transports(utp.is_some(), quic.is_some()), c.udp_port)).await;
                        }
                    }
                    (Report::BuddyLinked { serving: false, addr, kad_port }, _) => {
                        if let std::net::IpAddr::V4(ip) = addr.ip() {
                            own_buddy = Some(SocketAddrV4::new(ip, *kad_port));
                        }
                    }
                    (Report::BuddyLost { serving: false, failed, addr, .. }, k) => {
                        own_buddy = None;
                        if let (true, Some(k), std::net::IpAddr::V4(ip)) = (*failed, k, addr.ip()) {
                            k.handle.buddy_failed(ip).await;
                        }
                    }
                    (Report::BuddySlotsFull(full), Some(k)) => k.handle.set_serving_buddy(*full).await,
                    (Report::BuddyOpenSlotsFull(full), Some(k)) => k.handle.set_buddy_open_slots_full(*full).await,
                    (Report::BuddyIpsTaken(ips), Some(k)) => k.handle.set_buddy_ips(ips.clone()).await,
                    _ => {}
                }
                // A file shared since the start (hashed later, or by a
                // reload) known by its shared name from its first upload.
                if let (Report::UploadStarted { file, .. }, Some(sh)) = (&r, &shares) {
                    if !names.contains_key(file) {
                        let sh = sh.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some((f, _)) = sh.get(file) {
                            names.insert(*file, f.name.clone());
                        }
                    }
                }
                log_report(start.elapsed(), &r, &names);
            }
            ev = async { match &mut server { Some(s) => s.next_event().await, None => std::future::pending().await } } => {
                match ev {
                    Some(ServerEvent::SearchResults { results, more }) => searches.server_page(match server_since { Some((SocketAddr::V4(a), _)) => *a.ip(), _ => std::net::Ipv4Addr::UNSPECIFIED }, results, more, Instant::now()),
                    Some(ServerEvent::Message(m)) => {
                        crate::applog::global().server_message(&m);
                        // `[emDynIP: ...]`: the server's own host name.
                        if let (Some(s), Some((SocketAddr::V4(a), _))) = (&server, server_since) {
                            if let Some(d) = s.info().dyn_ip.filter(|d| !d.is_empty()) {
                                server_list.set_dyn_ip(a, &d);
                            }
                        }
                    }
                    // OP_SERVERLIST: the servers it knows, added, and the
                    // list saved.
                    Some(ServerEvent::ServerList(list)) if c.add_servers_from_server => {
                        let added = list
                            .into_iter()
                            .filter(|a| crate::ec_servers::add_told_server(&mut server_list, &mut connector, *a, c.ip_filter.as_deref(), !c.allow_lan))
                            .count();
                        if added > 0 {
                            info!("Received {added} new servers");
                        }
                        server_list.save(&c.config);
                        info!("Saving of server-list completed.");
                    }
                    // The first ident after asking: the server's offer-files
                    // advertisement, or none (`CServerSocket::ProcessPacket`).
                    Some(ServerEvent::OfferFiles(Some(a))) => {
                        debug!(
                            "OFFERFILES v1: soft={} hard={} advertised batch={} interval={} ms; bounded batch={} interval={} ms; acceleration {}",
                            a.soft_limit(),
                            a.hard_limit(),
                            a.advertised_batch_limit(),
                            a.advertised_interval_ms(),
                            a.batch_limit(publisher.publication().count(), 0, 0),
                            a.interval_ms(),
                            if c.accelerated_publication { "enabled (experimental)" } else { "disabled" },
                        );
                        // Files offered before it came, in a batch larger
                        // than it allows, are offered again.
                        if publisher.publication().early_batch_exceeds(a.advertised_batch_limit()) {
                            publisher.republish_offered();
                        }
                        if let Some((SocketAddr::V4(at), _)) = server_since {
                            server_list.set_file_limits(at, a.soft_limit(), a.hard_limit());
                        }
                    }
                    Some(ServerEvent::OfferFiles(None)) => {
                        debug!("OFFERFILES: legacy pacing (absent or invalid advertisement)");
                    }
                    // `OP_IPV6_CALLBACKREQUESTED`: dial the requester, when
                    // its user hash came with it.
                    Some(ServerEvent::Ipv6CallbackRequested { ip, port, crypt_options, user_hash: Some(user_hash) }) => {
                        let _ = cmd.send(Command::ServerCallback {
                            addr: SocketAddr::from((ip, port)),
                            user_hash: Some(user_hash),
                            crypt_options: crypt_options.unwrap_or(0),
                        });
                    }
                    // `OP_CALLBACKREQUESTED`: a HighID asked our server to
                    // have us connect to it.
                    Some(ServerEvent::CallbackRequested { ip, port, crypt_options, user_hash }) => {
                        debug!("[{:>5}s] server: {ip}:{port} asks us to connect to it", start.elapsed().as_secs());
                        let _ = cmd.send(Command::ServerCallback {
                            addr: SocketAddr::from((ip, port)),
                            user_hash,
                            crypt_options: crypt_options.unwrap_or(0),
                        });
                    }
                    Some(ServerEvent::CallbackFail(named)) => {
                        debug!("[{:>5}s] server: a callback we asked for was refused {named:?}", start.elapsed().as_secs());
                        let _ = cmd.send(match named {
                            Some((low_id, reason)) => Command::ServerCallbackRefused { low_id, reason },
                            None => Command::ServerCallbackFailed,
                        });
                    }
                    // `HandleLowIdHolePunchInfo`: dial our source, or punch
                    // and wait for its dial; either way the peer's IP may
                    // open a uTP stream for 3 minutes.
                    Some(ServerEvent::HolePunchInfo(i)) => {
                        let now = Instant::now();
                        // `ExpectNatTPeer`: the address the server saw our UDP
                        // at keys datagrams to this peer (none: no fresh view).
                        key_ips.set_login_ip(public_ip);
                        match crate::natt::own_view(&i) {
                            crate::natt::OwnView::Learn(own) => key_ips.learn(i.peer_ip, own, now),
                            crate::natt::OwnView::Keep => {}
                            crate::natt::OwnView::Forget => key_ips.forget(i.peer_ip),
                        }
                        // A wake for a client of another server over IPv6:
                        // a cross-server NAT callback, not a hole punch.
                        let wake = i.peer_id == Some(crate::natt::FOREIGN_WAKE_PEER_ID);
                        // An IPv6 endpoint is taken only where we can pin and
                        // key IPv6 NAT-T and run a transport over it (uTP
                        // too since aMule-org #2963).
                        natt.v6 = (quic.is_some() || utp.is_some()) && udp_port.as_ref().is_some_and(|p| p.natt_source_v6().is_some());
                        natt.require = c.obfuscation.required();
                        natt.v4_key_ip = public_ip.is_some();
                        let a = natt.info(&i, |a| rendezvous_refused(&c, a, now), now);
                        debug!("[{:>5}s] hole punch from the server for {}: {a:?}", start.elapsed().as_secs(), i.peer_ip);
                        let (udp, hash, crypt, udp6) = match a {
                            crate::natt::InfoAction::Dial { low_id, udp, hash, crypt, udp6 } => {
                                let _ = cmd.send(Command::HolePunchInfo { low_id, udp, hash, crypt });
                                (udp, hash, crypt, udp6)
                            }
                            crate::natt::InfoAction::Punch { udp, hash, crypt, udp6 } => (udp, hash, crypt, udp6),
                            crate::natt::InfoAction::Drop(_) => continue,
                        };
                        // A `0x61` we act on: the server punch's attempt.
                        {
                            use crate::natt_stats::{Path, Peer};
                            let first = Peer::Ip(udp.ip());
                            natt.stats.attempt(if wake { Path::NatCallback } else { Path::ServerPunch }, first, now);
                            if let Some(v6) = udp6 {
                                natt.stats.alias(first, Peer::Ip(v6.ip()), now);
                            }
                        }
                        // A stream either endpoint opens is the hole punch
                        // (aMule-org #2975), or the cross-server callback
                        // that woke us.
                        for at in std::iter::once(udp).chain(udp6) {
                            use remule_core::download_queue::connection_route as cr;
                            let route = if wake { cr::FOREIGN_SERVER_CALLBACK } else { cr::SERVER_HOLE_PUNCH };
                            let _ = cmd.send(Command::NattRoute { peer: at.ip(), route });
                        }
                        if let Some(u) = &utp {
                            for at in std::iter::once(udp).chain(udp6) {
                                expect_natt(Some(u), quic.as_deref(), at, Some(hash));
                                if crypt.is_none_or(|c| c & 0x01 != 0) {
                                    u.key(at, hash);
                                }
                            }
                        }
                    }
                    // `OP_NAT_CALLBACKREQUESTED` over TCP: as the UDP forward.
                    // On a server that runs the hole punch and the wake
                    // keepalive, a requester's `0x37` is a wake: the `0x61`
                    // that follows decides who dials.
                    Some(ServerEvent::NatCallbackRequested(f)) => {
                        if let (Some(s), Some(p)) = (&server, &udp_port) {
                            let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                            let kind = crate::natt::classify_forward(true, true, 27, f.requester_id, server_paths(&k), natt.callback.sent_recently(Instant::now()));
                            if let crate::natt::ForwardKind::Drop(why) = kind {
                                debug!("[{:>5}s] callback from the server for {}: {why}", start.elapsed().as_secs(), f.ip);
                            } else if kind == crate::natt::ForwardKind::CrossTarget {
                                let now = Instant::now();
                                if let (Some(udp), Some(u)) = (natt.cross_target(&f, c.obfuscation.required(), |a| rendezvous_refused(&c, a, now), now), &utp) {
                                    expect_natt(Some(u), quic.as_deref(), udp, f.user_hash);
                                    if let (Some(h), true) = (f.user_hash, f.crypt.is_some_and(|c| c & 0x01 != 0)) {
                                        u.key(udp, h);
                                    }
                                }
                                debug!("[{:>5}s] cross-server callback target for {}", start.elapsed().as_secs(), f.ip);
                            } else if kind == crate::natt::ForwardKind::Wake {
                                let now = Instant::now();
                                let keyed = f.user_hash.is_some() && f.crypt.is_some_and(|c| c & 0x01 != 0);
                                let a = natt.wake(&f, |a| rendezvous_refused(&c, a, now), now);
                                debug!("[{:>5}s] woken by the server for {}: {a:?}", start.elapsed().as_secs(), f.ip);
                                // The extension's wake counts as the server punch.
                                if let crate::natt::WakeAction::Punch(udp) = a {
                                    natt.stats.attempt(crate::natt_stats::Path::ServerPunch, crate::natt_stats::Peer::Ip(udp.ip()), now);
                                }
                                if let (crate::natt::WakeAction::Punch(udp), Some(u)) = (a, &utp) {
                                    expect_natt(Some(u), quic.as_deref(), udp, f.user_hash);
                                    if let (Some(h), true) = (f.user_hash, keyed) {
                                        u.key(udp, h);
                                    }
                                }
                            } else {
                                nat_callback_forward(&k, p, &mut natt, &f, start).await;
                            }
                        }
                    }
                    Some(ServerEvent::HolePunchFail { target, reason }) => {
                        if natt.failed(target, Instant::now()) {
                            debug!("[{:>5}s] the server cannot punch to {target} (reason {reason})", start.elapsed().as_secs());
                        }
                    }
                    Some(ServerEvent::FoundSources { hash, sources }) => {
                        // `ShouldKeepLowIdServerSource`: a LowID source of a
                        // server that runs the punch, while we are LowID
                        // with uTP.
                        // `CanAddSource`: any LowID source while we are HighID,
                        // which the server has call us back.
                        // `NatCallback::ShouldKeepLowIdServerSource`: or one whose
                        // NAT callback is active (it sends only LowIDs it can
                        // call back).
                        // `ShouldKeepLowIdSourceForIPv6Callback`: or while
                        // its IPv6 callback is ours, or soon may be.
                        let v6_callback_keeps = our_id != 0
                            && server.as_ref().is_some_and(|s| {
                                s.info().ipv6_callback_offered
                                    && matches!(
                                        s.ipv6_verdict(),
                                        Some((_, ed2k_server::session::Ipv6Verdict::Verified | ed2k_server::session::Ipv6Verdict::Probing))
                                    )
                            });
                        let keep_low = (our_id >= 0x0100_0000
                            || v6_callback_keeps
                            || (utp.is_some()
                                && our_id != 0
                                && server.as_ref().is_some_and(|s| {
                                    s.info().tcp_flags & ed2k_types::ed2k::server_tcp::flags::LOWID_HOLEPUNCH != 0
                                        || s.info().nat_callback_active
                                })))
                        .then(|| server_since.map(|(a, _)| a))
                        .flatten();
                        let eps: Vec<Endpoint> = sources.iter().filter_map(|s| Endpoint::from_server_as(s, keep_low)).collect();
                        info!("[{:>5}s] server: {} sources ({} reachable) for {}",
                            start.elapsed().as_secs(), sources.len(), eps.len(),
                            names.get(&hash).map(String::as_str).unwrap_or("?"));
                        let _ = cmd.send(Command::AddSources { file: hash, sources: eps, origin: Origin::Server });
                    }
                    Some(ServerEvent::Closed(_)) | None => {
                        let t = start.elapsed();
                        match &ev {
                            Some(ServerEvent::Closed(why)) => warn!("[{:>5}s] server connection lost: {why:?}", t.as_secs()),
                            _ => warn!("[{:>5}s] server connection lost", t.as_secs()),
                        }
                        server = None;
                        server_since = None;
                        our_id = 0;
                        public_ip = None;
                        let _ = cmd.send(Command::SetOurId { id: 0, public_ip: None });
                        let was = reach;
                        reach.high_id = false;
                        log_reach(t, was, reach);
                        let next = connector.lost(Instant::now());
                        follow(next, &c, &server_list, &mut attempting, t);
                    }
                    _ => {}
                }
            }
            ev = async { match &mut kad_node { Some(k) => k.handle.events.recv().await, None => std::future::pending().await } } => {
                match ev {
                    Some(KadEvent::Connected) => {
                        info!("[{:>5}s] Kad connected", start.elapsed().as_secs());
                        kad_connected = Some(Instant::now());
                        kad_since = Some(unix_now());
                        // Our hellos tell our Kad port while Kad is connected.
                        if let Some(p) = &udp_port {
                            let _ = cmd.send(Command::SetKadPort(p.port));
                        }
                        let warmup = c.kad.as_ref().map_or(KAD_WARMUP, |k| k.warmup);
                        next_kad_ask = Some(Instant::now() + Duration::from_secs(warmup));
                    }
                    // `HasLostConnection`: Kad is stopped, and started again
                    // when we reconnect by ourselves (`Reconnect`); the new
                    // node checks our firewall from the start.
                    Some(KadEvent::LostConnection) => {
                        let t = start.elapsed();
                        if let Some(k) = kad_node.take() {
                            carry_kad_counts(&k, &mut kad_carried).await;
                            if let Err(e) = k.save().await {
                                warn!("Kad: {e}");
                            }
                            info!("[{:>5}s] Kad: connection lost, stopped", t.as_secs());
                        }
                        let _ = cmd.send(Command::SetKadPort(0));
                        kad_connected = None;
                        kad_since = None;
                        next_kad_ask = None;
                        kad_searches.clear();
                        // Firewalled again until a new check says otherwise.
                        let was = reach;
                        reach.kad_open = false;
                        log_reach(t, was, reach);
                        if c.reconnect {
                            match restart_kad(&c, udp_port.as_ref(), listening, crate::natt::served_natt_transports(utp.is_some(), quic.is_some()), Vec::new()).await {
                                Ok(n) => {
                                    info!("[{:>5}s] Kad started again", t.as_secs());
                                    let _ = cmd.send(Command::SetKadId(Some(n.prefs.kad_id)));
                                    kad_node = Some(n);
                                }
                                Err(e) => warn!("Kad: {e}"),
                            }
                        }
                    }
                    Some(KadEvent::Found { search, found: Found::Source(s) }) if pointer_searches.contains_key(&search) => {
                        if let Some((user, n)) = pointer_searches.get_mut(&search) {
                            *n += 1;
                            let _ = cmd.send(Command::KadPointerRecord { user: *user, record: s });
                        }
                    }
                    Some(KadEvent::SearchDone { search, .. }) if pointer_searches.contains_key(&search) => {
                        if let Some((user, n)) = pointer_searches.remove(&search) {
                            debug!("[{:>5}s] Kad buddy: the buddy pointer lookup of {user} ended with {n} records", start.elapsed().as_secs());
                            let _ = cmd.send(Command::KadPointerDone { user });
                        }
                    }
                    Some(KadEvent::Found { search, found: Found::Source(s) }) => {
                        if let (Some(&file), Some(ep)) = (kad_searches.get(&search), Endpoint::from_kad_as(&s, our_id, ipv6_sources)) {
                            let _ = cmd.send(Command::AddSources { file, sources: vec![ep], origin: Origin::Kad });
                        }
                    }
                    Some(KadEvent::Found { search, found: Found::Keyword(k) }) => searches.kad_result(search, *k),
                    Some(KadEvent::Found { search, found: Found::Note(note) }) => {
                        if let Some(&(file, known)) = notes_searches.get(&search) {
                            searches.add_kad_note(&file, note.clone());
                            match known {
                                Some(true) => { let _ = cmd.send(Command::KadNote { file, note }); }
                                Some(false) => { shared_state.add_kad_note(file, note); }
                                None => {}
                            }
                        }
                    }
                    Some(KadEvent::SearchDone { search, answers, .. }) if notes_searches.contains_key(&search) => {
                        let (file, known) = notes_searches.remove(&search).unwrap_or_default();
                        searches.set_notes_searching(&file, false);
                        match known {
                            Some(true) => { let _ = cmd.send(Command::KadNotesSearching { file, on: false }); }
                            Some(false) => shared_state.set_notes_searching(file, false),
                            None => {}
                        }
                        info!("[{:>5}s] Kad: {answers} notes for {}", start.elapsed().as_secs(),
                            names.get(&file).cloned().unwrap_or_else(|| file.to_string()));
                    }
                    Some(KadEvent::SearchDone { search, answers, requests }) => {
                        // A source publish: its stores and acknowledgements
                        // (aMule-org #2500).
                        if let Some(sh) = &shares {
                            let mut sh = sh.lock().unwrap_or_else(|e| e.into_inner());
                            publisher.kad_store_done(search, requests, answers, &mut sh);
                        }
                        searches.kad_done(search);
                        if let Some(file) = kad_searches.remove(&search) {
                            info!("[{:>5}s] Kad: {answers} source answers for {}", start.elapsed().as_secs(),
                                names.get(&file).map(String::as_str).unwrap_or("?"));
                        }
                    }
                    Some(KadEvent::Firewalled(f)) => {
                        let was = reach;
                        reach.kad_open = !f;
                        info!("[{:>5}s] Kad: {}", start.elapsed().as_secs(),
                            if f { "firewalled" } else { "nodes reach our TCP port" });
                        log_reach(start.elapsed(), was, reach);
                    }
                    // Another node's firewall check: connect back, unless the
                    // IP filter blocks it or enough are running already.
                    Some(KadEvent::FirewallCheck { tcp, user_hash, connect_options, udp }) => {
                        let blocked = c.ip_filter.as_ref().is_some_and(|f| f.blocks_client(*tcp.ip()))
                            || c.bans.is_banned(*tcp.ip(), Instant::now());
                        if !blocked && connect_backs.len() < MAX_CONNECT_BACKS {
                            let mut hello = ours_for_checks.clone();
                            hello.id = our_id;
                            hello.kad_port = match (&udp_port, kad_connected) {
                                (Some(p), Some(_)) => p.port,
                                _ => 0,
                            };
                            let overhead = c.overhead.clone();
                            let egress = c.egress.clone();
                            let padding = c.crypt_padding;
                            connect_backs.spawn(async move {
                                match firewall::connect_back(&egress, tcp, user_hash, connect_options, hello, overhead, padding).await {
                                    Ok(firewall::Ack::Tcp) => None,
                                    Ok(firewall::Ack::Udp) => Some(udp),
                                    Err(e) => {
                                        debug!("Kad firewall check for {tcp}: {e}");
                                        None
                                    }
                                }
                            });
                        }
                    }
                    Some(KadEvent::Wire(w)) => eprintln!("{}", kad::wire_line(&w)),
                    // Buddies: the TCP side is the downloader's.
                    Some(KadEvent::BuddyOffer { tcp, kad_port, user_hash, connect_options }) => {
                        info!("[{:>5}s] Kad: buddy offer from {tcp}", start.elapsed().as_secs());
                        let _ = cmd.send(Command::BuddyOffer { tcp, kad_port, user_hash, connect_options });
                    }
                    Some(KadEvent::BuddyRefresh { user_hash, kad, transports, block }) => {
                        debug!("[{:>5}s] Kad: buddy refresh from served node {kad}, NAT-T transports {transports:#04x}", start.elapsed().as_secs());
                        let _ = cmd.send(Command::BuddyRefresh { user_hash, kad, transports, block });
                    }
                    Some(KadEvent::BuddyRequest { buddy_id, user_hash, tcp, transports, udp_port }) => {
                        info!("[{:>5}s] Kad: buddy request from {tcp}, offered", start.elapsed().as_secs());
                        let _ = cmd.send(Command::BuddyRequest { buddy_id, user_hash, tcp, transports, udp_port });
                    }
                    // The UDP firewall test: ask this node over TCP.
                    Some(KadEvent::UdpFirewallCheck { tcp }) => {
                        if let Some(k) = &kad_node {
                            if let Some((internal, external, key)) = k.handle.udp_check_request(*tcp.ip()).await {
                                let request = CheckRequest { internal, external, key };
                                let _ = cmd.send(Command::UdpFirewallCheck { tcp, request });
                            }
                        }
                    }
                    // A flooding node is banned from the whole client.
                    Some(KadEvent::Banned(ip)) => {
                        debug!("[{:>5}s] Kad: {ip} banned for flooding", start.elapsed().as_secs());
                        c.bans.ban(ip, Instant::now());
                    }
                    // `LogKadBan`: kept out of Kad, not the whole client.
                    Some(KadEvent::IdentityBan(ip)) => {
                        debug!("[{:>5}s] Kad: banned {ip} after a second rejected identity change", start.elapsed().as_secs());
                    }
                    Some(KadEvent::UdpFirewalled(f)) => {
                        info!("[{:>5}s] Kad: UDP {}", start.elapsed().as_secs(),
                            if f { "firewalled" } else { "open: others reach our UDP port" });
                        let _ = cmd.send(Command::SetKadUdpOpen(!f));
                    }
                    Some(KadEvent::CallbackRequest { buddy_id, file, from, requester }) => {
                        debug!("[{:>5}s] Kad: callback request from {from}", start.elapsed().as_secs());
                        let _ = cmd.send(Command::BuddyCallback { buddy_id, file, from, requester });
                    }
                    None => {
                        kad_node = None;
                        let _ = cmd.send(Command::SetKadPort(0));
                    }
                }
            }
            // A firewall check got through to a node before Kad version 7:
            // Kad acks it over UDP.
            Some(done) = connect_backs.join_next(), if !connect_backs.is_empty() => {
                if let (Ok(Some(to)), Some(k)) = (done, &kad_node) {
                    k.handle.firewalled_ack(to).await;
                }
            }
            // `FilterQueues` and `FilterServers` after the IP filter changed.
            Some(()) = filter_done_rx.recv() => {
                if let Some(f) = c.ip_filter.clone() {
                    if f.filters_clients() {
                        let _ = cmd.send(Command::FilterClients);
                    }
                    let t = start.elapsed();
                    for e in crate::ec_servers::filter_servers(&mut server_list, &mut connector, &f, Instant::now()) {
                        match e {
                            Effect::CancelAttempt => attempting = Attempts::new(),
                            Effect::Disconnect => {
                                info!("[{:>5}s] disconnected from the server", t.as_secs());
                                server = None;
                                server_since = None;
                                our_id = 0;
                                let _ = cmd.send(Command::SetOurId { id: 0, public_ip: None });
                                let was = reach;
                                reach.high_id = false;
                                log_reach(t, was, reach);
                            }
                            Effect::Follow(next) => follow(next, &c, &server_list, &mut attempting, t),
                            _ => {}
                        }
                    }
                }
            }
            r = &mut dl => {
                finished = Some(r.map_err(|e| e.to_string())?);
                break;
            }
            _ = &mut shutdown => {
                // The hashing stops before everything is saved.
                hashing_stop.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = helpers_stop.send(true);
                break;
            }
            ctl = async { match &mut ec_control { Some(r) => r.recv().await, None => std::future::pending().await } } => {
                match ctl {
                    Some(Control::Shutdown) => {
                        info!("[{:>5}s] shutdown requested over an external connection: saving", start.elapsed().as_secs());
                        break;
                    }
                    Some(Control::AddLink { link, category, reply }) => {
                        let taken = match add_link(&link, &c, &wanted, shares.as_ref()) {
                            Some(LinkAction::Download(add)) => {
                                let hash = add.hash;
                                take_download(*add, Starting {
                                    names: &mut names, paused: &mut paused, wanted: &mut wanted,
                                    kad_searches: &mut kad_searches, kad_max: c.kad_max_searches, cmd: &cmd, server_asks: &mut server_asks,
                                    kad: kad_node.as_ref().filter(|_| kad_connected.is_some()).map(|k| &k.handle),
                                }).await;
                                // `AddLink(link, category)`: into it.
                                if category != 0 {
                                    let (tx, _) = oneshot::channel();
                                    let _ = cmd.send(Command::File { file: hash, op: FileOp::Category(category), reply: tx });
                                }
                                true
                            }
                            // AddServer(fromUser), named after its IP.
                            Some(LinkAction::Server(a)) => crate::ec_servers::add_user_server(
                                &mut server_list, &mut connector, a, &a.ip().to_string(),
                                c.ip_filter.as_deref(), !c.allow_lan,
                            ),
                            // UpdateServerMetFromURL; the link is taken either way.
                            Some(LinkAction::ServerList(url)) => {
                                if server_met_busy {
                                    info!("A server list download is already in progress.");
                                } else if !crate::ec_servers::valid_list_url(&url) {
                                    info!("Invalid URL");
                                } else {
                                    server_met_busy = true;
                                    server_met_loaded = false;
                                    let tx = met_tx.clone();
                                    tokio::spawn(async move {
                                        info!("Start downloading server list from {url}");
                                        let body = crate::http::fetch(&url).await;
                                        let _ = tx.send(MetFetch::Got { url, body });
                                        let _ = tx.send(MetFetch::Done);
                                    });
                                }
                                true
                            }
                            None => false,
                        };
                        download_changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = reply.send(taken);
                        // The EC view shows it at once.
                        tick.reset_immediately();
                    }
                    Some(Control::File { file, op, reply }) => {
                        let (tx, rx) = oneshot::channel();
                        let r = match cmd.send(Command::File { file, op: op.clone(), reply: tx }) {
                            Ok(()) => rx.await.unwrap_or_else(|_| Err("Already shutting down.".into())),
                            Err(_) => Err("Already shutting down.".into()),
                        };
                        if r.is_ok() {
                            let name = names.get(&file).cloned().unwrap_or_else(|| file.to_string());
                            let t = start.elapsed().as_secs();
                            match op {
                                FileOp::Pause => { paused.insert(file); info!("[{t:>5}s] {name}: paused"); }
                                FileOp::Stop => { paused.insert(file); info!("[{t:>5}s] {name}: stopped"); }
                                FileOp::Resume => {
                                    paused.remove(&file);
                                    // `ResumeFile`: asked of the server at once,
                                    // within its budget (aMule-org #2110).
                                    if let Some(&(h, size)) = wanted.iter().find(|(h, _)| *h == file) {
                                        server_asks.ask_first(h, size);
                                    }
                                    info!("[{t:>5}s] {name}: resumed");
                                }
                                FileOp::Delete => {
                                    paused.remove(&file);
                                    wanted.retain(|(h, _)| *h != file);
                                    info!("[{t:>5}s] {name}: cancelled");
                                    canceled.add(file);
                                }
                                FileOp::Clear => {
                                    paused.remove(&file);
                                    wanted.retain(|(h, _)| *h != file);
                                    info!("[{t:>5}s] {name}: cleared from the downloads");
                                }
                                FileOp::Priority { .. } | FileOp::Category(_) => {}
                                FileOp::SwapA4afHere => info!("[{t:>5}s] {name}: A4AF sources swapped to it"),
                                FileOp::SwapA4afOthers => info!("[{t:>5}s] {name}: sources swapped to other files"),
                                FileOp::A4afAuto(_) => {}
                                FileOp::SwapPeer(a) => info!("[{t:>5}s] {name}: {a} swapped to it"),
                                FileOp::Rename(new) => {
                                    info!("[{t:>5}s] {name}: renamed to '{new}'");
                                    names.insert(file, new);
                                }
                            }
                        }
                        download_changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = reply.send(r);
                        tick.reset_immediately();
                    }
                    Some(Control::Search { req, ctx, reply }) => {
                        let net = ec_search::Net { server: server.as_ref(), kad: kad_node.as_ref().map(|k| &k.handle) };
                        let status = |h: &Md4Hash| {
                            let queued = wanted.iter().any(|(w, _)| w == h);
                            if canceled.contains(h) {
                                if queued {
                                    ec_search::download_status::QUEUED_CANCELED
                                } else {
                                    ec_search::download_status::CANCELED
                                }
                            } else if queued {
                                ec_search::download_status::QUEUED
                            } else if shares.as_ref().is_some_and(|s| s.lock().unwrap_or_else(|e| e.into_inner()).was_known(h)) {
                                // `WasKnown`: had once, shared now or not.
                                ec_search::download_status::DOWNLOADED
                            } else {
                                ec_search::download_status::NEW
                            }
                        };
                        let (packet, todo, started_id) = ec_search::serve(&req, &mut searches, ctx, net, &status).await;
                        let started = !todo.is_empty();
                        for d in todo {
                            let (hash, category) = (d.hash, d.category);
                            let add = new_download(&c, &wanted, shares.as_ref(), NewDownload {
                                name: &d.name, hash: d.hash, size: d.size, aich: None, evidence: d.aich,
                                sources: d.sources.into_iter().map(Endpoint::new).collect(),
                                origin: Origin::Server, part_hashes: Vec::new(), sources_if_downloading: false,
                            });
                            if let Some(add) = add {
                                take_download(add, Starting {
                                    names: &mut names, paused: &mut paused, wanted: &mut wanted,
                                    kad_searches: &mut kad_searches, kad_max: c.kad_max_searches, cmd: &cmd, server_asks: &mut server_asks,
                                    kad: kad_node.as_ref().filter(|_| kad_connected.is_some()).map(|k| &k.handle),
                                }).await;
                                // `AddFileToDownloadByHash(hash, category)`:
                                // into the category asked for.
                                if category != 0 {
                                    let (tx, _) = oneshot::channel();
                                    let _ = cmd.send(Command::File { file: hash, op: FileOp::Category(category), reply: tx });
                                }
                            }
                        }
                        download_changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = reply.send((packet, started_id));
                        if started {
                            tick.reset_immediately();
                        }
                    }
                    Some(Control::Servers { request, reply }) => {
                        let t = start.elapsed();
                        let live = server.as_ref().map(|s| s.info());
                        let (packet, effects) = crate::ec_servers::handle(&request, &mut crate::ec_servers::Ctx {
                            list: &mut server_list,
                            connector: &mut connector,
                            ed2k: c.ec.as_ref().is_some_and(|e| e.ed2k),
                            kad: c.ec.as_ref().is_some_and(|e| e.kad),
                            kad_running: kad_node.is_some(),
                            kad_connected: kad_node.is_some() && kad_connected.is_some(),
                            live: live.as_ref(),
                            ip_filter: c.ip_filter.as_deref(),
                            filter_lan: !c.allow_lan,
                            now: Instant::now(),
                            config: &c.config,
                            server_met_busy,
                            ecid: &|id| server_ids.0.iter().find(|(_, v)| **v == id).map(|(a, _)| *a),
                        });
                        let _ = reply.send(packet);
                        for e in effects {
                            match e {
                                Effect::CancelAttempt => attempting = Attempts::new(),
                                Effect::Disconnect => {
                                    info!("[{:>5}s] disconnected from the server", t.as_secs());
                                    server = None;
                                    server_since = None;
                                    our_id = 0;
                                    let _ = cmd.send(Command::SetOurId { id: 0, public_ip: None });
                                    let was = reach;
                                    reach.high_id = false;
                                    log_reach(t, was, reach);
                                }
                                Effect::Follow(next) => follow(next, &c, &server_list, &mut attempting, t),
                                Effect::StopKad => {
                                    if let Some(k) = kad_node.take() {
                                        carry_kad_counts(&k, &mut kad_carried).await;
                                        if let Err(e) = k.save().await {
                                            warn!("Kad: {e}");
                                        }
                                        info!("[{:>5}s] Kad stopped", t.as_secs());
                                    }
                                    let _ = cmd.send(Command::SetKadPort(0));
                                    kad_connected = None;
                                    kad_since = None;
                                    next_kad_ask = None;
                                    kad_searches.clear();
                                    let was = reach;
                                    reach.kad_open = false;
                                    log_reach(t, was, reach);
                                }
                                Effect::StartKad => match restart_kad(&c, udp_port.as_ref(), listening, crate::natt::served_natt_transports(utp.is_some(), quic.is_some()), Vec::new()).await {
                                    Ok(n) => {
                                        info!("[{:>5}s] Kad started", t.as_secs());
                                        let _ = cmd.send(Command::SetKadId(Some(n.prefs.kad_id)));
                                        kad_node = Some(n);
                                    }
                                    Err(e) => warn!("Kad: {e}"),
                                },
                                // BootstrapKad: started first if it is not running.
                                Effect::BootstrapKad(a) => match &kad_node {
                                    Some(k) => k.handle.bootstrap(a).await,
                                    None => match restart_kad(&c, udp_port.as_ref(), listening, crate::natt::served_natt_transports(utp.is_some(), quic.is_some()), vec![a]).await {
                                        Ok(n) => {
                                            info!("[{:>5}s] Kad started, bootstrapping from {a}", t.as_secs());
                                            let _ = cmd.send(Command::SetKadId(Some(n.prefs.kad_id)));
                                            kad_node = Some(n);
                                        }
                                        Err(e) => warn!("Kad: {e}"),
                                    },
                                },
                                Effect::Resolve(host, port) => resolve_server(host, port, dns_tx.clone()),
                                Effect::UpdateServerMet(urls) => {
                                    server_met_busy = true;
                                    server_met_loaded = false;
                                    let tx = met_tx.clone();
                                    tokio::spawn(async move {
                                        for url in urls {
                                            info!("Start downloading server list from {url}");
                                            let body = crate::http::fetch(&url).await;
                                            let _ = tx.send(MetFetch::Got { url, body });
                                        }
                                        let _ = tx.send(MetFetch::Done);
                                    });
                                }
                            }
                        }
                        tick.reset_immediately();
                    }
                    Some(Control::KadLookups(reply)) => {
                        let r = match &kad_node {
                            Some(k) => k.handle.lookups().await.unwrap_or_default(),
                            None => Vec::new(),
                        };
                        let _ = reply.send(r);
                    }
                    Some(Control::Chat { req, hash_cap, reply }) => {
                        let clients: Vec<_> = ec_view.as_ref().map(|v| {
                            let s = v.borrow();
                            s.uploads.iter().chain(&s.waiting_clients).chain(&s.source_clients).cloned().collect()
                        }).unwrap_or_default();
                        let friend_view = friends.view();
                        let links = |h: Option<Md4Hash>| match h {
                            Some(h) => crate::chat_store::Links {
                                client: clients.iter().find(|c| c.user_hash == h).map(|c| (c.ecid, c.connected)),
                                friend: friend_view.iter().find(|f| f.user_hash == h.0).map(|f| f.ecid),
                            },
                            None => Default::default(),
                        };
                        let mut store = lock_chats(&chats);
                        match req.opcode {
                            remule_ec::codes::EC_OP_GET_CHAT_SESSIONS => {
                                let _ = reply.send(crate::chat_store::sessions_reply(&store, &req, hash_cap, &links));
                            }
                            remule_ec::codes::EC_OP_GET_CHAT_MESSAGES => {
                                let _ = reply.send(crate::chat_store::messages_reply(&store, &req, hash_cap, &links));
                            }
                            remule_ec::codes::EC_OP_CHAT_CLOSE_SESSION => {
                                let _ = reply.send(crate::chat_store::close_reply(&mut store, &req, hash_cap));
                            }
                            _ => {
                                let client_at = |a: std::net::SocketAddrV4| {
                                    clients.iter().find(|c| (c.ip, c.port) == (a.ip().octets(), a.port())).map(|c| c.user_hash)
                                };
                                match crate::chat_store::send_target(&store, &req, &client_at) {
                                    Err(p) => {
                                        let _ = reply.send(p);
                                    }
                                    Ok(s) => {
                                        let (tx, rx) = oneshot::channel();
                                        // `WantsStreamObfuscation`: a peer known to take it.
                                        let supports = clients.iter().any(|x| Some(x.user_hash) == s.hash && matches!(x.obfuscation, 1 | 2));
                                        let obfuscate = supports && c.obfuscation.requested();
                                        let sent = cmd.send(Command::Chat { user: s.hash.unwrap_or(Md4Hash([0; 16])), addr: s.addr, obfuscate, text: s.text.clone(), reply: tx }).is_ok();
                                        let chats = chats.clone();
                                        tokio::spawn(async move {
                                            let went = sent && rx.await.unwrap_or(false);
                                            let p = crate::chat_store::sent(&mut lock_chats(&chats), &s, went, hash_cap, unix_now());
                                            let _ = reply.send(p);
                                        });
                                    }
                                }
                            }
                        }
                    }
                    Some(Control::MediaRefresh { hashes, reply }) => {
                        // `MaybeScheduleMediaProbe(Refresh)`: an audio or
                        // video file shared whole, whatever it has.
                        let jobs: crate::media_probe::Refresh = match &shares {
                            Some(s) => {
                                let s = s.lock().unwrap_or_else(|e| e.into_inner());
                                s.files()
                                    .into_iter()
                                    .filter(|(f, _)| hashes.is_empty() || hashes.contains(&f.hash))
                                    .filter(|(f, _)| crate::media_probe::is_candidate(&f.name))
                                    .map(|(f, p)| (f.hash, p.to_path_buf()))
                                    .collect()
                            }
                            None => Vec::new(),
                        };
                        let n = jobs.len() as u32;
                        if hashes.is_empty() {
                            info!("Re-extracting media metadata for {n} shared files");
                        }
                        if n > 0 {
                            if let Some(tx) = &media_jobs {
                                let _ = tx.send(jobs);
                            }
                        }
                        let _ = reply.send(n);
                    }
                    Some(Control::Ban { ip, ban }) => {
                        info!("{} client {ip} for uploads, as asked by an external connection.", if ban { "Banned" } else { "Unbanned" });
                        let _ = cmd.send(Command::Ban { ip, ban });
                    }
                    Some(Control::ClientHistory(reply)) => {
                        let (tx, rx) = oneshot::channel();
                        if cmd.send(Command::CreditHistory(tx)).is_ok() {
                            tokio::spawn(async move {
                                let _ = reply.send(rx.await.unwrap_or_default());
                            });
                        }
                    }
                    Some(Control::Friend { req, multi, reply }) => {
                        let clients: Vec<_> = ec_view.as_ref().map(|v| {
                            let s = v.borrow();
                            s.uploads.iter().chain(&s.waiting_clients).chain(&s.source_clients).cloned().collect()
                        }).unwrap_or_default();
                        // "View Files": a browse of the friend or client.
                        if let Some(shared) = req.tag(remule_ec::codes::EC_TAG_FRIEND_SHARED) {
                            let (p, start) = friends.browse(shared, multi, &clients, &mut searches, &c.obfuscation);
                            if let Some(crate::friends::BrowseStart { id, addr, user, obfuscate }) = start {
                                let _ = cmd.send(Command::Browse { id, addr, user, obfuscate });
                            }
                            let _ = reply.send(p);
                        } else {
                            let _ = reply.send(friends.answer(&req, &clients));
                            friend_set.set(friends.shared());
                        }
                    }
                    Some(Control::CategoryRemoved(cat, done)) => {
                        let _ = cmd.send(Command::RemoveCategory(cat));
                        download_changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = done.send(());
                        tick.reset_immediately();
                    }
                    // New speed limits from the preferences: now.
                    Some(Control::Limits { up_kbps, down_kbps }) => {
                        info!("[{:>5}s] speed limits now {up_kbps} kB/s up, {down_kbps} kB/s down (0: none)", start.elapsed().as_secs());
                        let _ = cmd.send(Command::SetLimits { up_kbps, down_kbps });
                    }
                    // `RebindP2PSockets`: the TCP port moved: the server UDP
                    // socket (TCP+3) and the listener bound anew, the
                    // connections up kept; then a server connection again,
                    // so that the server tests the new port.
                    Some(Control::Ports { tcp, udp, reply }) => 'ports: {
                        let t = start.elapsed();
                        // `RebindP2PSockets`: every new socket bound first;
                        // if one cannot be, none is changed and the old
                        // ports stay (the client is told, the preferences
                        // put back).
                        let move_udp = udp != c.udp_port && udp != 0 && !c.udp_disabled;
                        let move_tcp = tcp != c.tcp_port;
                        let new_tcp = if move_tcp {
                            match crate::server_udp::ServerUdp::bind(&c.egress, tcp.saturating_add(3), server_udp_tx.clone(), c.overhead.clone()).await {
                                Ok(su) => match c.egress.listen_p2p(tcp).await.map(|(l, _)| l) {
                                    Ok(l) => Ok(Some((su, l))),
                                    Err(e) => Err(format!("Could not rebind the P2P TCP port {tcp}: {e}. The previous listener and server UDP socket remain active.\n")),
                                },
                                Err(e) => Err(format!("Could not rebind the server UDP port {}; no sockets were changed: {e}\n", tcp.saturating_add(3))),
                            }
                        } else {
                            Ok(None)
                        };
                        let new_udp = match &new_tcp {
                            Ok(_) if move_udp => {
                                match UdpPort::bind(&c.egress, udp, c.user_hash, ed2k_udp_tx.clone(), c.overhead.clone(), c.bans.clone(), utp.clone()).await {
                                    Ok(p) => {
                                        p.set_quic(quic.clone());
                p.set_v6_in(Some(v6_tx.clone()));
                                        Ok(Some(p))
                                    }
                                    Err(e) => Err(format!(
                                        "Could not rebind the client UDP port {udp}: {e}. {}",
                                        if move_tcp { "The previous P2P listeners remain active.\n" } else { "The previous client UDP socket remains active.\n" }
                                    )),
                                }
                            }
                            _ => Ok(None),
                        };
                        let (new_tcp, new_udp) = match (new_tcp, new_udp) {
                            (Ok(a), Ok(b)) => (a, b),
                            (Err(e), _) | (_, Err(e)) => {
                                warn!("{}", e.trim_end());
                                let _ = reply.send(Err(e));
                                break 'ports;
                            }
                        };
                        let _ = reply.send(Ok(()));
                        // Kad, which runs on the client UDP port and names
                        // our TCP port to others, is started again on the
                        // new ones (a fresh firewall check too).
                        let restart = kad_node.is_some() && (new_tcp.is_some() || new_udp.is_some());
                        if restart {
                            if let Some(k) = kad_node.take() {
                                carry_kad_counts(&k, &mut kad_carried).await;
                                if let Err(e) = k.save().await {
                                    warn!("Kad: {e}");
                                }
                            }
                        }
                        if let Some(p) = new_udp {
                            udp_port = Some(p);
                            c.udp_port = udp;
                            let _ = cmd.send(Command::SetUdpPort(udp));
                            info!("[{:>5}s] client UDP port now {udp}", t.as_secs());
                        }
                        if let Some((su, l)) = new_tcp {
                            listener_v6 = l.local_addr().is_ok_and(|a| a.is_ipv6());
                            advertiser.set_listener_v6(listener_v6);
                            server_udp = Some(su);
                            let _ = cmd.send(Command::SetListener { listener: Some(l), port: tcp });
                            c.tcp_port = tcp;
                            listening = true;
                            info!("[{:>5}s] P2P TCP port now {tcp}", t.as_secs());
                            let on_server = server.is_some() || connector.connecting().is_some();
                            let ed2k = c.ec.as_ref().is_none_or(|e| e.ed2k);
                            if ed2k && (on_server || c.autoconnect) {
                                // `ConnectToAnyServer`.
                                connector.stop();
                                attempting = Attempts::new();
                                if connector.disconnect() || server.is_some() {
                                    server = None;
                                    server_since = None;
                                    our_id = 0;
                                    let _ = cmd.send(Command::SetOurId { id: 0, public_ip: None });
                                    let was = reach;
                                    reach.high_id = false;
                                    log_reach(t, was, reach);
                                }
                                let next = connector.start(Instant::now());
                                follow(next, &c, &server_list, &mut attempting, t);
                            }
                        }
                        if restart {
                            let _ = cmd.send(Command::SetKadPort(0));
                            kad_connected = None;
                            kad_since = None;
                            next_kad_ask = None;
                            kad_searches.clear();
                            match restart_kad(&c, udp_port.as_ref(), listening, crate::natt::served_natt_transports(utp.is_some(), quic.is_some()), Vec::new()).await {
                                Ok(n) => {
                                    info!("[{:>5}s] Kad started again on the new ports", t.as_secs());
                                    let _ = cmd.send(Command::SetKadId(Some(n.prefs.kad_id)));
                                    kad_node = Some(n);
                                }
                                Err(e) => warn!("Kad: {e}"),
                            }
                        }
                        // The UPnP forwards follow the ports.
                        if let Some(e) = c.ec.as_ref() {
                            let (_, ec_on) = e.prefs.upnp();
                            let maps = crate::upnp::mappings(c.tcp_port, c.udp_port, ec_on.then_some(e.addr.port()));
                            if upnp_maps.as_ref() != Some(&maps) {
                                upnp_maps = Some(maps.clone());
                                if let Some(u) = upnp.take() {
                                    upnp = Some(u.remap(maps));
                                }
                            }
                        }
                    }
                    // `ApplyNetworkChange`: eD2k switched off stops trying
                    // and hangs up; the server requests follow the switches.
                    Some(Control::Networks { ed2k, kad, auto_serverlist }) => {
                        let t = start.elapsed();
                        let was_ed2k = c.ec.as_ref().is_some_and(|e| e.ed2k);
                        let was_kad = c.ec.as_ref().is_some_and(|e| e.kad);
                        if let Some(e) = c.ec.as_mut() {
                            (e.ed2k, e.kad) = (ed2k, kad);
                        }
                        // Switched on in a daemon started without eD2k:
                        // its servers read now (`CServerList::Init`).
                        if !was_ed2k && ed2k && connector.servers().is_empty() {
                            let mut notes = Vec::new();
                            let servers = crate::config::ed2k_servers(&c.config, c.score, &mut notes);
                            notes.iter().for_each(|n| warn!("{n}"));
                            let servers = unblocked_servers(&c, &servers);
                            server_list = ServerList::load(&c.config, &servers);
                            for a in &servers {
                                connector.add(*a);
                            }
                            mark_statics(&server_list, &mut connector);
                            for (host, port) in server_list.dyn_servers() {
                                resolve_server(host, port, dns_tx.clone());
                            }
                            info!("[{:>5}s] eD2k on: {} servers", t.as_secs(), servers.len());
                            // `StartAutoUpdate`: and from the list's URLs.
                            let urls = crate::ec_servers::list_sources(&c.config);
                            if auto_serverlist && !urls.is_empty() && !server_met_busy {
                                server_met_busy = true;
                                server_met_loaded = false;
                                let tx = met_tx.clone();
                                tokio::spawn(async move {
                                    for url in urls {
                                        info!("Start downloading server list from {url}");
                                        let body = crate::http::fetch(&url).await;
                                        let _ = tx.send(MetFetch::Got { url, body });
                                    }
                                    let _ = tx.send(MetFetch::Done);
                                });
                            }
                        }
                        // Kad switched off: stopped (`StopKad`); switched
                        // on, it may be started again.
                        if was_kad && !kad {
                            if let Some(k) = kad_node.take() {
                                carry_kad_counts(&k, &mut kad_carried).await;
                                if let Err(e) = k.save().await {
                                    warn!("Kad: {e}");
                                }
                                info!("[{:>5}s] Kad off: stopped", t.as_secs());
                            }
                            let _ = cmd.send(Command::SetKadPort(0));
                            kad_connected = None;
                            kad_since = None;
                            next_kad_ask = None;
                            kad_searches.clear();
                            let was = reach;
                            reach.kad_open = false;
                            log_reach(t, was, reach);
                        }
                        if was_ed2k && !ed2k {
                            // `StopConnectionTry`, `DisconnectED2K`.
                            connector.stop();
                            attempting = Attempts::new();
                            if connector.disconnect() || server.is_some() {
                                info!("[{:>5}s] eD2k off: disconnected from the server", t.as_secs());
                                server = None;
                                server_since = None;
                                our_id = 0;
                                let _ = cmd.send(Command::SetOurId { id: 0, public_ip: None });
                                let was = reach;
                                reach.high_id = false;
                                log_reach(t, was, reach);
                            }
                        }
                    }
                    Some(Control::Switches(s)) => {
                        media_state.enabled.store(s.media_metadata, std::sync::atomic::Ordering::SeqCst);
                        c.new_files_paused = s.new_files_paused;
                        c.add_servers_from_server = s.add_servers_from_server;
                        c.add_servers_from_client = s.add_servers_from_client;
                        c.reconnect = s.reconnect;
                        c.static_only = s.static_only;
                        c.dead_server_retries = s.dead_server_retries;
                        // `ShareHiddenFiles`: the next reload follows it.
                        c.share_hidden = s.share_hidden;
                        if c.auto_rescan != s.auto_rescan {
                            c.auto_rescan = s.auto_rescan;
                            dir_watch.reset();
                        }
                        reload_dirs.hidden = s.share_hidden;
                        // `RecompileShareExcludeFilter`: completed and
                        // renamed files at once, the folders at the next
                        // reload.
                        if s.share_exclude != c.share_exclude {
                            c.share_exclude = s.share_exclude.clone();
                            reload_dirs.exclude = s.share_exclude.clone();
                            if let Some(sh) = &shares {
                                sh.lock().unwrap_or_else(|e| e.into_inner()).set_exclude(s.share_exclude.clone());
                            }
                        }
                        c.new_auto_up = s.new_auto_up;
                        c.new_auto_down = s.new_auto_down;
                        c.alloc_full = s.alloc_full;
                        c.sparse = s.sparse;
                        crate::applog::set_verbose_logfile(s.verbose_logfile);
                        // `AdvertiseIPv6Mode` applies at once (next tick).
                        advertiser.mode = remule_core::ipv6_advert::Mode::from_pref(s.advertise_ipv6);
                        if c.log_level != s.log_level {
                            c.verbose = s.verbose;
                            c.log_level = s.log_level;
                            crate::applog::set_level(s.log_level);
                        }
                        if (c.online_sig, c.online_sig_every) != (s.online_sig, s.online_sig_every) {
                            c.online_sig = s.online_sig;
                            c.online_sig_every = s.online_sig_every;
                            last_sig = None;
                        }
                        if c.min_free_space != s.min_free_space {
                            c.min_free_space = s.min_free_space;
                            // Checked again at the next tick.
                            last_disk_check = None;
                        }
                        c.server_keepalive = s.server_keepalive;
                        // `GetED2KAcceleratedPublication`: read at each
                        // offer, and at the next login.
                        c.accelerated_publication = s.accelerated_publication;
                        // `IsUDPDisabled`, read when Kad is started: off, Kad
                        // is not started again (one running goes on);
                        // back on, it may be once the port is open (the
                        // port itself is opened at the next start).
                        if s.udp_disabled != c.udp_disabled && (s.udp_disabled || udp_port.is_some()) {
                            c.udp_disabled = s.udp_disabled;
                        }
                        // `IsSecureIdentEnabled`, read as each peer comes.
                        if c.sec_ident != s.sec_ident {
                            c.sec_ident = s.sec_ident;
                            let _ = cmd.send(Command::SetIdentity(s.sec_ident.then(|| c.identity.clone())));
                        }
                        c.smart_id.on = s.smart_id_check;
                        c.natt_utp_first = s.natt_utp_first;
                        natt_utp_first.store(s.natt_utp_first, std::sync::atomic::Ordering::Relaxed);
                        if s.obfuscation != c.obfuscation {
                            c.obfuscation = s.obfuscation;
                            server_stats.set_udp_crypt(s.obfuscation.supported());
                            c.obfuscate_server = s.obfuscation.requested();
                            connector.set_obfuscation(c.obfuscate_server, s.obfuscation.required());
                            let _ = cmd.send(Command::SetObfuscation(s.obfuscation));
                            if let Some(k) = &kad_node {
                                k.handle.set_connect_options(s.obfuscation.connect_options()).await;
                            }
                        }
                        if s.kad_protocol10 != c.kad_protocol10 {
                            c.kad_protocol10 = s.kad_protocol10;
                            let _ = cmd.send(Command::SetKadVersion(
                                ed2k_kad::node::advertised_version(s.kad_protocol10),
                            ));
                            if let Some(k) = &kad_node {
                                k.handle.set_protocol10(s.kad_protocol10).await;
                            }
                        }
                        if s.kad_node_protection != c.kad_node_protection {
                            c.kad_node_protection = s.kad_node_protection;
                            if let Some(k) = &kad_node {
                                k.handle.set_node_protection(s.kad_node_protection).await;
                            }
                        }
                        if s.kad_strict_aich != c.kad_strict_aich {
                            c.kad_strict_aich = s.kad_strict_aich;
                            if let Some(k) = &kad_node {
                                k.handle.set_strict_aich_publishers(s.kad_strict_aich).await;
                            }
                        }
                        c.kad_max_searches = s.kad_max_searches;
                        // A shorter interval: the next search no later.
                        if s.kad_reask != c.kad_reask {
                            c.kad_reask = s.kad_reask;
                            next_kad_ask = next_kad_ask.map(|at| at.min(Instant::now() + s.kad_reask));
                        }
                        if let Some(sh) = &shares {
                            sh.lock().unwrap_or_else(|e| e.into_inner()).set_new_auto_up(s.new_auto_up);
                        }
                        connector.set_reconnect(s.reconnect);
                        connector.set_static_only(s.static_only);
                        // `Scoresystem` turned on: the next sweep goes by
                        // priority (`CServerList::Sort`).
                        if s.score && !c.score {
                            let rank: HashMap<SocketAddr, u8> = server_list
                                .entries()
                                .iter()
                                .filter_map(|e| Some((SocketAddr::from((e.ip?, e.port)), crate::config::priority_rank(e.preference))))
                                .collect();
                            connector.sort_by_rank(|a| rank.get(a).copied().unwrap_or(1));
                        }
                        c.score = s.score;
                        c.safe_connect = s.safe_connect;
                        connector.set_safe_connect(s.safe_connect);
                    }
                    Some(Control::Tuning(t)) => {
                        shared_state.set_comment_filter(t.comment_filter.clone());
                        searches.set_comment_filter(t.comment_filter.clone());
                        c.slot_allocation = t.slot_allocation_kbps;
                        c.queue_size = t.queue_size;
                        c.max_sources_per_file = t.max_sources_per_file;
                        c.max_connections = t.max_connections;
                        c.reask = t.reask;
                        c.allow_lan = !t.filter_lan;
                        if let Some(k) = &kad_node {
                            k.handle.set_filter_lan(t.filter_lan).await;
                        }
                        let _ = cmd.send(Command::SetTuning(t));
                    }
                    // `GetIncomingDir` is read at each completion and each
                    // reload of the shared files.
                    Some(Control::CategoryDirs(dirs)) => {
                        // Walked by the shared files' reloads from now on.
                        let folders = category_folders(dirs.clone());
                        // A category's folder created, changed or gone:
                        // shared, or no longer, now (aMule-org #2788), not
                        // at whatever reload comes next.
                        let changed = folders != reload_dirs.categories;
                        reload_dirs.categories = folders;
                        if let (true, Some(s)) = (changed, &shares) {
                            info!("Category folders changed: reloading shared files");
                            shared_state.handle(
                                crate::ec_shared::SharedRequest::Reload,
                                Some(s),
                                &reload_dirs,
                                &c.config,
                            );
                        }
                        let _ = cmd.send(Command::SetCategoryDirs(dirs));
                    }
                    Some(Control::Incoming(dir)) => {
                        if let Err(e) = std::fs::create_dir_all(&dir) {
                            warn!("{}: {e}", dir.display());
                        }
                        info!("[{:>5}s] incoming folder now {}", start.elapsed().as_secs(), dir.display());
                        if let Some(d) = reload_dirs.dirs.iter_mut().find(|d| **d == c.incoming) {
                            *d = dir.clone();
                        }
                        if let Some((_, i)) = reload_dirs.incoming.as_mut() {
                            *i = dir.clone();
                        }
                        c.incoming = dir.clone();
                        let _ = cmd.send(Command::SetIncoming(dir));
                    }
                    Some(Control::Nick(nick)) => {
                        c.nick = nick.clone();
                        let _ = cmd.send(Command::SetNick(nick));
                    }
                    Some(Control::ReverifyDays(days)) => {
                        let _ = cmd.send(Command::SetReverifyDays(days));
                    }
                    Some(Control::IpFilterSettings(s)) => {
                        if let Some(f) = &c.ip_filter {
                            // `SetFilteringClients`: turned on, the peers
                            // it blocks are dropped (`FilterQueues`).
                            if s.clients != f.filters_clients() {
                                f.set_clients(s.clients);
                                if s.clients {
                                    let _ = cmd.send(Command::FilterClients);
                                }
                            }
                            // `SetIPFilterLevel`: the filter applied anew,
                            // then peers and servers filtered again.
                            if s.level != f.level() {
                                f.set_level(s.level);
                                info!("[{:>5}s] IP filter level now {}", start.elapsed().as_secs(), s.level);
                                let _ = filter_done_tx.send(());
                            }
                            // `SetFilteringServers`: turned on, the servers
                            // it blocks are removed (`FilterServers`).
                            if s.servers != f.filters_servers() {
                                f.set_servers(s.servers);
                                if s.servers {
                                    let _ = filter_done_tx.send(());
                                }
                            }
                        }
                    }
                    // `RequestKadNoteSearch`: a download's notes, while
                    // Kad is connected; not while its source search runs
                    // (searches go by the file's hash).
                    Some(Control::KadNotes(hash)) => {
                        // A download first, then a shared file, then a
                        // search result.
                        let target = match wanted.iter().find(|(h, _)| *h == hash) {
                            Some(&(_, size)) => Some((size, Some(true), names.get(&hash).cloned())),
                            None => shares
                                .as_ref()
                                .and_then(|s| {
                                    s.lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .get(&hash)
                                        .map(|(f, _)| (f.size, Some(false), Some(f.name.clone())))
                                })
                                .or_else(|| searches.size_of(&hash).map(|size| (size, None, None))),
                        };
                        let name = target.as_ref().and_then(|t| t.2.clone()).unwrap_or_else(|| hash.to_string());
                        match (&kad_node, target) {
                            (Some(k), Some((size, known, _))) if kad_connected.is_some() => {
                                match k.handle.search_notes(hash, size).await {
                                    Ok(id) => {
                                        notes_searches.insert(id, (hash, known));
                                        searches.set_notes_searching(&hash, true);
                                        match known {
                                            Some(true) => { let _ = cmd.send(Command::KadNotesSearching { file: hash, on: true }); }
                                            Some(false) => shared_state.set_notes_searching(hash, true),
                                            None => {}
                                        }
                                    }
                                    Err(_) => info!(
                                        "Kad note search for '{name}' not started: another Kad search \
                                         (e.g. a source search) is already using this file's hash - try again shortly"
                                    ),
                                }
                            }
                            (_, Some(_)) => info!("Kad note search for '{name}' not started: Kad is not connected"),
                            _ => {}
                        }
                    }
                    // A changed proxy: the next connections, everywhere, and
                    // HTTP downloads, go through it.
                    Some(Control::Proxy(p)) => {
                        match &p {
                            Some(p) => info!(
                                "Connecting to servers and peers through the {:?} proxy {}:{}{} from now on",
                                p.kind, p.host, p.port,
                                if p.auth.is_some() { ", with a user name" } else { "" }
                            ),
                            None => info!("Connecting to servers and peers directly from now on"),
                        }
                        c.egress.proxy.set(p.clone());
                        crate::http::set_proxy(p);
                    }
                    // `UPnPEnabled` turned on or off: started, or stopped
                    // and the forwards removed.
                    Some(Control::Upnp(on)) => match (on, upnp.take(), &upnp_maps) {
                        (true, None, Some(maps)) => {
                            info!("UPnP enabled: forwarding our ports");
                            upnp = Some(crate::upnp::Upnp::start(crate::upnp::SSDP.into(), maps.clone()));
                            pinhole_seen = (0, 0);
                        }
                        (false, Some(u), _) => {
                            info!("UPnP disabled: removing our port forwards");
                            tokio::spawn(u.stop());
                        }
                        (_, running, _) => upnp = running,
                    },
                    Some(Control::IpFilterReload) => {
                        if let Some(f) = c.ip_filter.clone() {
                            let dir = c.config.clone();
                            let done = filter_done_tx.clone();
                            tokio::spawn(async move {
                                let _ = tokio::task::spawn_blocking(move || crate::config::reload_ip_filter(&dir, &f)).await;
                                let _ = done.send(());
                            });
                        }
                    }
                    Some(Control::NodesUpdate(url)) => {
                        let tx = nodes_tx.clone();
                        tokio::spawn(async move {
                            let _ = tx.send(crate::http::fetch(&url).await);
                        });
                    }
                    Some(Control::IpFilterUpdate(url)) => {
                        if let Some(f) = c.ip_filter.clone() {
                            let (dir, done) = (c.config.clone(), filter_done_tx.clone());
                            tokio::spawn(async move {
                                update_ip_filter(dir, url, f).await;
                                let _ = done.send(());
                            });
                        }
                    }
                    Some(Control::Shared(req)) => {
                        shared_state.set_download_ecids(download_ids.all());
                        shared_state.handle(req, shares.as_ref(), &reload_dirs, &c.config);
                    }
                    Some(Control::StatsTree(reply)) => {
                        let now_i = Instant::now();
                        let session = statistics.session();
                        let totals = statistics.totals();
                        let view = ec_view.as_ref().map(|v| v.borrow().clone()).unwrap_or_default();
                        let (shared_count, shared_size) = match &shares {
                            Some(s) => {
                                let s = s.lock().unwrap_or_else(|e| e.into_inner());
                                let files = s.files();
                                (files.len() as u64, files.iter().map(|(f, _)| f.size).sum())
                            }
                            None => (0, 0),
                        };
                        // The slots held, and how those that ended went.
                        let (slots, upload_sessions) = {
                            let (tx, rx) = oneshot::channel();
                            match cmd.send(Command::UploadSessions(tx)) {
                                Ok(()) => rx.await.unwrap_or_default(),
                                Err(_) => Default::default(),
                            }
                        };
                        let moment = crate::ec_stats::Moment {
                            uptime: statistics.uptime(now_i).as_secs(),
                            session_sent: session.sent,
                            session_received: session.received,
                            total_sent: totals.sent,
                            total_received: totals.received,
                            connected_since: server_since
                                .filter(|_| server.is_some())
                                .map(|(_, t)| u64::from(unix_now().saturating_sub(t))),
                            connections: view.connections.into(),
                            active_uploads: slots as u64,
                            waiting_uploads: view.upload_queue.into(),
                            upload_sessions,
                            found_sources: view.sources.into(),
                            source_origins: view.source_origins.clone(),
                            sources_gained_origin: view.sources_gained_origin,
                            source_exchange: view.source_exchange,
                            ipv6_stats: view.ipv6_stats,
                            source_routes: view.source_routes,
                            kad_pointer: view.kad_pointer,
                            traffic_up: view.traffic_up,
                            traffic_down: view.traffic_down,
                            publishing: {
                                let sh = shares.as_ref().map(|s| s.lock().unwrap_or_else(|e| e.into_inner()));
                                publisher.stats(server.is_some(), sh.as_deref(), unix_now().into())
                            },
                            clients: {
                                // Each peer once (an upload slot or a place in
                                // the queue and a source are one client).
                                let mut seen = std::collections::HashSet::new();
                                view.uploads
                                    .iter()
                                    .chain(&view.waiting_clients)
                                    .chain(&view.source_clients)
                                    .filter(|c| seen.insert(c.ecid))
                                    .map(|c| crate::ec_stats::ClientSoft {
                                        soft: c.soft,
                                        version_id: c.version_id,
                                        version: c.soft_version.clone(),
                                        os: c.os_info.clone(),
                                    })
                                    .collect()
                            },
                            active_downloads: view.downloads.iter().map(|d| u64::from(d.transferring)).sum(),
                            clients_filtered: c.ip_filter.as_ref().map_or(0, |f| f.filtered_clients()),
                            servers_filtered: c.ip_filter.as_ref().map_or(0, |f| f.filtered_servers()),
                            servers_deleted: server_list.deleted(),
                            banned: view.banned.into(),
                            kad_receiver_keys: view.kad_receiver_keys,
                            buddy: view.buddy.clone(),
                            overhead: view.overhead,
                            servers: server_list.entries().to_vec(),
                            shared_count,
                            shared_size,
                        };
                        let _ = reply.send(tree_track.data(moment));
                    }
                    Some(Control::Update(reply)) => {
                        shared_state.set_download_ecids(download_ids.all());
                        let shared = match &shares {
                            Some(s) => shared_state.list(&s.lock().unwrap_or_else(|e| e.into_inner())),
                            None => Vec::new(),
                        };
                        let live = server.as_ref().map(|s| s.info());
                        let connected = match server_since {
                            Some((SocketAddr::V4(a), _)) if server.is_some() => Some(a),
                            _ => None,
                        };
                        server_ids.keep(server_list.entries());
                        let servers = server_list.entries().iter().filter_map(|e| {
                            let addr = SocketAddrV4::new(e.ip?, e.port);
                            let mut info = e.clone();
                            let mut tcp_flags = 0;
                            // The connected one, as it told us of itself.
                            if let (Some(l), true) = (&live, connected == Some(addr)) {
                                if let Some(n) = l.name.as_ref().filter(|n| !n.is_empty()) { info.name = n.clone(); }
                                if let Some(d) = l.description.as_ref().filter(|d| !d.is_empty()) { info.description = d.clone(); }
                                if let Some(v) = l.version.as_ref().filter(|v| !v.is_empty()) { info.version = v.clone(); }
                                info.users = l.users;
                                info.files = l.files;
                                tcp_flags = l.tcp_flags;
                            }
                            let is_static = server_list.is_static(addr);
                            Some(crate::ec_update::UpdateServer { ecid: server_ids.id(addr), info, tcp_flags, is_static })
                        }).collect();
                        let _ = reply.send(crate::ec_update::UpdateData { shared, servers, friends: friends.view(), ..Default::default() });
                    }
                    None => ec_control = None,
                }
            }
            _ = tick.tick() => {
                // The server we are on, for the LowID sources it gave.
                {
                    let now_server = server.as_ref().zip(server_since).map(|(s, (a, _))| {
                        (a, s.info().tcp_flags & ed2k_types::ed2k::server_tcp::flags::LOWID_HOLEPUNCH != 0
                            || s.info().nat_callback_active)
                    });
                    // The client socket takes the forwards of a server whose
                    // NAT callback is active, with its key for our IP; and
                    // tells what no key opened from a peer punched lately.
                    if let Some(p) = &udp_port {
                        p.set_watched(natt.punched_ips());
                        let key = server.as_ref().filter(|s| s.info().nat_callback_active).and_then(|s| {
                            let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                            nat_callback_route(&k).map(|(to, key)| (*to.ip(), key))
                        });
                        // And the foreign servers a request of ours waits on.
                        let ours_at = server_since.map(|(a, _)| a);
                        let foreign = server_list.entries().iter().filter_map(|e| {
                            let at = SocketAddr::from((e.ip?, e.port));
                            let key = crate::server_udp::key_for(e, public_ip);
                            (Some(at) != ours_at && key != 0 && natt.cross.awaits(at)).then(|| (e.ip.unwrap(), key))
                        });
                        p.set_server_keys(key.into_iter().chain(foreign).collect());
                    }
                    if now_server != queue_server {
                        queue_server = now_server;
                        let _ = cmd.send(Command::SetServer(now_server));
                    }
                    // `ServerTakesForeignCallback`: a listed server that sets
                    // 0x100000 in its UDP flags, with its key for our IP.
                    let foreign = foreign_servers(&server_list, now_server.map(|(a, _)| a), public_ip);
                    if foreign != queue_foreign {
                        queue_foreign = foreign.clone();
                        let _ = cmd.send(Command::SetForeignServers { usable: foreign.0, keyless: foreign.1 });
                    }
                }
                // Our type 6 record invites direct NAT-T dials: anyone may open
                // a uTP stream meanwhile.
                if let (Some(u), Some(t)) = (&utp, direct_invite_until) {
                    if Instant::now() < t {
                        open_natt(Some(u), quic.as_deref(), Duration::from_secs(30));
                    } else {
                        direct_invite_until = None;
                    }
                }
                // `RecoverServerKeyUDP`: our server's NAT callback waits for
                // its UDP key for our IP (none since our IP changed, or its
                // obfuscated ping lost): its status ping brought forward.
                if Instant::now() >= next_key_check {
                    next_key_check = Instant::now() + Duration::from_secs(30);
                    if let (Some(s), Some((SocketAddr::V4(at), _))) = (&server, server_since) {
                        let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                        if s.info().nat_callback_active && nat_callback_route(&k).is_none() {
                            server_stats.recover_key(at, public_ip, u64::from(unix_now()), &mut server_list);
                        }
                    }
                }
                // `TrySendLowIdHolePunchKeepalive`: our UDP endpoint to a
                // server that runs the punch, while we are LowID.
                if let (Some(s), Some(p)) = (&server, &udp_port) {
                    if s.info().tcp_flags & ed2k_types::ed2k::server_tcp::flags::LOWID_HOLEPUNCH != 0
                        && our_id != 0
                        && our_id < 0x0100_0000
                        && c.udp_port != 0
                    {
                        if let Some(counter) = natt.keepalive_due(Instant::now()) {
                            let k = NatCallbackCtx { c: &c, server_list: &server_list, server: s, server_addr: server_since.map(|(a, _)| a), public_ip, our_id, utp: utp.as_deref(), quic: quic.as_deref(), cmd: &cmd };
                            send_keepalive(&k, p, counter).await;
                            // `ShouldSendIPv6Keepalive`: one more proof over
                            // IPv6, for the server's IPv6 slot; obfuscated,
                            // once the /64 key is known, asked for while it
                            // is not (`ShouldReaskIPv6ServerStatus`).
                            let connected = match k.server_addr { Some(SocketAddr::V4(a)) => Some(a), _ => None };
                            let key64 = connected.and_then(|a| server_stats.key64(a, p.natt_source_v6()));
                            let route = ipv6_keepalive_route(&k, p, key64);
                            if let (Some(V6Keepalive::AwaitsKey), Some(a), Some(to)) = (&route, connected, ipv6_status_to(&c, s, connected, p)) {
                                let crypt = s.info().natt_ipv6 & 0x02 != 0;
                                let ask = server_stats.ipv6_reask(a, to, crypt, Instant::now(), &mut rand::thread_rng());
                                if let Some(ask) = ask {
                                    send_v6_status(p, &server_stats, ask).await;
                                }
                            }
                            let v6 = matches!(route, Some(V6Keepalive::Plain(_) | V6Keepalive::Obfuscated(..)));
                            natt.v4_keepalive_sent(v6, Instant::now());
                        }
                    }
                }
                // `AdvertisedIPv6ForPeers`: our hellos carry what is decided;
                // our IPv6 connections leave from the chosen address.
                {
                    let proxy = c.egress.proxy.get().is_some();
                    // IPv6 sources while the listener takes IPv6, a local
                    // IPv6 is usable and no proxy is set, as these change.
                    let v6_sources = !proxy
                        && listener_v6
                        && advertiser.facts(Instant::now(), proxy).usable_local().is_some();
                    if v6_sources != ipv6_sources {
                        ipv6_sources = v6_sources;
                        let _ = cmd.send(Command::SetIpv6Sources(v6_sources));
                    }
                    advertiser.set_server(server.as_ref().map(|s| (s.ipv6_probes(), s.ipv6_verdict())));
                    if let Some(a) = advertiser.poll(Instant::now(), proxy) {
                        let _ = cmd.send(Command::SetOurIpv6(a));
                    }
                    let facts = advertiser.facts(Instant::now(), proxy);
                    c.egress.ipv6_source.set(facts.usable_local());
                    c.egress.ipv6_advertised.set(advertiser.advertised());
                    // Client UDP over IPv6 while we advertise a global IPv6
                    // our datagrams leave from (aMule-org #2804).
                    let udp6 = !proxy
                        && advertiser.advertised().is_some()
                        && udp_port.as_ref().is_some_and(|p| p.natt_source_v6() == advertiser.advertised());
                    if udp6 != told_udp6 {
                        told_udp6 = udp6;
                        let _ = cmd.send(Command::SetUdp6(udp6));
                    }
                    // `ShouldRequestIPv6Callback`: the server offers it and
                    // its dial-back verified the IPv6 we advertise
                    // (aMule-org #2620).
                    let v6_callback = !proxy
                        && advertiser.advertised().is_some()
                        && server.as_ref().is_some_and(|s| {
                            s.info().ipv6_callback_offered
                                && matches!(s.ipv6_verdict(), Some((a, ed2k_server::session::Ipv6Verdict::Verified)) if Some(a) == advertiser.advertised())
                        });
                    if v6_callback != told_v6_callback {
                        told_v6_callback = v6_callback;
                        let _ = cmd.send(Command::SetIpv6Callback(v6_callback));
                    }
                    // `UpdateAdvertisedIPv6`: the server kept at the address
                    // it is to have; the callback opt-in while we can dial.
                    if let Some(s) = &server {
                        let can_dial = facts.family_permitted && !proxy && facts.usable_local().is_some();
                        let _ = s.set_ipv6(facts.for_server(), can_dial).await;
                    }
                    // Our IPv6 pinholes at the gateway (aMule-org #2466,
                    // #2829): to the address the server is to test, else
                    // the one we advertise; none behind a proxy.
                    if let Some(u) = &upnp {
                        let ip = facts.for_server().or(advertiser.advertised()).filter(|_| !proxy);
                        u.set_pinholes(ip, c.tcp_port, c.udp_port);
                        let counts = u.pinhole_counts();
                        if counts != pinhole_seen {
                            let (granted, lost) = (counts.0 > pinhole_seen.0, counts.1 > pinhole_seen.1);
                            pinhole_seen = counts;
                            if lost {
                                advertiser.pinhole_lost();
                            }
                            use ed2k_server::session::Ipv6Verdict;
                            if let Some(s) = &server {
                                match s.ipv6_verdict() {
                                    // Lost while verified: withdrawn and sent
                                    // again, so the server tests it anew
                                    // (aMule-org #2722).
                                    Some((_, Ipv6Verdict::Verified)) if lost => {
                                        let _ = s.reprobe_ipv6(true).await;
                                    }
                                    // Opened after a failed dial-back: the
                                    // server dials again (aMule-org #2559).
                                    Some((_, Ipv6Verdict::Failed)) if granted => {
                                        let _ = s.reprobe_ipv6(false).await;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                if c.remember_searches && c.ec.is_some() && Instant::now() >= next_store_searches {
                    next_store_searches = Instant::now() + STORE_SEARCHES_EVERY;
                    if searches.take_dirty() {
                        let (dir, stored) = (c.config.clone(), searches.stored());
                        tokio::task::spawn_blocking(move || {
                            if let Err(e) = store_searches(&dir, &stored) {
                                warn!("IO error while saving {STORED_SEARCHES}: {e}");
                            }
                        });
                    }
                }
                let now = Instant::now();
                // `CSharedDirWatcher`: changes in the shared folders bring
                // a reload once quiet.
                if c.auto_rescan {
                    if let Some(s) = &shares {
                        let mut dirs = s.lock().unwrap_or_else(|e| e.into_inner()).dirs().to_vec();
                        // The configured folders too, those missing among
                        // them seen when they come back (aMule-org #2737).
                        if dir_watch.looks_now(now) {
                            for d in configured_folders(&c.config, &reload_dirs) {
                                if !dirs.contains(&d) {
                                    dirs.push(d);
                                }
                            }
                        }
                        let settled = s.lock().unwrap_or_else(|e| e.into_inner()).take_settle_due(unix_now());
                        if dir_watch.poll(&dirs, now) || settled {
                            info!("Shared folders changed: reloading shared files");
                            s.lock().unwrap_or_else(|e| e.into_inner()).settle_next_scan();
                            shared_state.handle(
                                crate::ec_shared::SharedRequest::Reload,
                                Some(s),
                                &reload_dirs,
                                &c.config,
                            );
                        }
                    }
                }
                let t = start.elapsed();
                if last_disk_check.is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(60)) {
                    last_disk_check = Some(now);
                    if let Some(free) = crate::disk::free_space(&c.temp) {
                        // `CheckDiskspace`: below the least (a part at
                        // least), the Out of space event, the temp
                        // folder's partition named.
                        if crate::user_events::out_of_space(free, c.min_free_space) {
                            c.user_events.fire(
                                ed2k_formats::user_events::Event::OutOfDiskSpace,
                                &[("PARTITION", c.temp.display().to_string())],
                            );
                        }
                        let _ = cmd.send(Command::CheckDiskSpace { free, min_free: c.min_free_space });
                    }
                }
                // The session's bytes into the statistics, saved once a minute.
                let (tx, rx) = oneshot::channel();
                if cmd.send(Command::Traffic(tx)).is_ok() {
                    if let Ok(traffic) = rx.await {
                        statistics.update(traffic, now);
                        // `ShouldPreventSleep`, then `PreventSleepMode` or
                        // `AllowSleepMode`.
                        if c.sleep_mode != crate::power::SleepMode::Off || power.holding() {
                            let pending = c.sleep_mode == crate::power::SleepMode::WhileDownloading && {
                                let (tx, rx) = oneshot::channel();
                                match cmd.send(Command::Progress(tx)) {
                                    Ok(()) => rx.await.is_ok_and(|(files, _)| {
                                        files.iter().any(|f| {
                                            !(f.done || f.paused || f.stopped || f.insufficient
                                                || f.status == remule_core::part_file::Status::Error)
                                        })
                                    }),
                                    Err(_) => false,
                                }
                            };
                            let prevent = crate::power::should_prevent(c.sleep_mode, pending, traffic.sent, traffic.received);
                            power.set(prevent.then_some(c.sleep_mode == crate::power::SleepMode::WhileRunning));
                        }
                        let sig_due = c.online_sig
                            && last_sig.is_none_or(|at| now.saturating_duration_since(at) >= c.online_sig_every);
                        if ec_view.is_some() || sig_due {
                            let rates = Totals {
                                sent: traffic.sent.saturating_sub(last_traffic.sent),
                                received: traffic.received.saturating_sub(last_traffic.received),
                            };
                            let mut status = ec_status(EcInputs {
                                c: &c,
                                server: server.as_ref().map(|s| (s, server_since)),
                                connecting: !attempting.is_empty(),
                                our_id,
                                kad: match &kad_node {
                                    Some(k) => Some((k.handle.snapshot().await, k.prefs.kad_id, kad_since)),
                                    None => None,
                                },
                                statistics: &statistics,
                                rates,
                                queue: {
                                    let (tx, rx) = oneshot::channel();
                                    match cmd.send(Command::Progress(tx)) {
                                        Ok(()) => rx.await.ok(),
                                        Err(_) => None,
                                    }
                                },
                                download_ids: &mut download_ids,
                                listed: match server_since {
                                    Some((SocketAddr::V4(a), _)) => server_list.find(a),
                                    _ => None,
                                },
                                server_avg_file: crate::ec_servers::avg_file(server_list.entries()),
                                server_ecid: match server_since {
                                    Some((SocketAddr::V4(a), _)) => server_ids.id(a),
                                    _ => 0,
                                },
                                shared: shares.as_ref().map_or(0, |s| s.lock().unwrap_or_else(|e| e.into_inner()).shared_count()),
                                now,
                                kad_carried,
                                buddies: {
                                    let (tx, rx) = oneshot::channel();
                                    match cmd.send(Command::Buddies(tx)) {
                                        Ok(()) => rx.await.unwrap_or_default(),
                                        Err(_) => Default::default(),
                                    }
                                },
                                natt: {
                                    let mut n = natt.stats.counts;
                                    n.kad_requested = natt.kad.stats.kad;
                                    n.direct_requested = natt.kad.stats.direct;
                                    n
                                },
                                overhead: c.overhead.totals(),
                            });
                            status.overhead_rate = overhead_rate.sample(&status.overhead);
                            // `GetIPv6Advertising`: the state and the address chosen.
                            status.ipv6 = {
                                let f = advertiser.facts(Instant::now(), c.egress.proxy.get().is_some());
                                Some((f.state() as u8, f.choice))
                            };
                            status.media_available = media_jobs.is_some()
                                && media_state.available.load(std::sync::atomic::Ordering::SeqCst);
                            // The clients: the upload slots, the peers
                            // waiting for one and the sources' peers, each file by its ECID (a
                            // download's, else the shared file's).
                            {
                                let (tx, rx) = oneshot::channel();
                                let slots = match cmd.send(Command::Uploads(tx)) {
                                    Ok(()) => rx.await.unwrap_or_default(),
                                    Err(_) => Vec::new(),
                                };
                                let (tx, rx) = oneshot::channel();
                                let peers = match cmd.send(Command::Sources(tx)) {
                                    Ok(()) => rx.await.unwrap_or_default(),
                                    Err(_) => Vec::new(),
                                };
                                let clients = client_ids.view(slots, peers, crate::ec_clients::Files {
                                    upload: &mut |h| {
                                        let ecid = download_ids.ecid_of(h).unwrap_or_else(|| shared_state.ecid(h));
                                        // A file shared since the start (hashed
                                        // later, or by a reload) by its shared name.
                                        let name = names.get(h).cloned().or_else(|| {
                                            shares.as_ref().and_then(|s| {
                                                let s = s.lock().unwrap_or_else(|e| e.into_inner());
                                                s.get(h).map(|(f, _)| f.name.clone())
                                            })
                                        });
                                        (ecid, name.unwrap_or_default())
                                    },
                                    download: &|h| download_ids.ecid_of(h).unwrap_or(0),
                                });
                                clients.into_status(&mut status);
                                let friend_list = friends.view();
                                for list in [&mut status.uploads, &mut status.waiting_clients, &mut status.source_clients] {
                                    crate::ec::Client::name_servers(list, server_list.entries());
                                    crate::ec::Client::mark_friends(list, &friend_list);
                                    let at = Instant::now();
                                    crate::ec::Client::mark_banned(list, &|ip| c.bans.is_banned(ip, at));
                                }
                                // Each shared file's upload activity, from them.
                                shared_state.set_activity(&status.uploads, &status.waiting_clients);
                            }
                            tree_track.sample(
                                statistics.uptime(now).as_secs(),
                                status.dl_speed,
                                status.ul_speed,
                                status.session_sent + status.session_received > 0,
                                status.connections.into(),
                            );
                            history.lock().unwrap_or_else(|e| e.into_inner()).record(crate::graphs::Record {
                                kbytes_sent: status.session_sent as f64 / 1024.0,
                                kbytes_received: status.session_received as f64 / 1024.0,
                                kbps_up: status.ul_speed as f32 / 1024.0,
                                kbps_down: status.dl_speed as f32 / 1024.0,
                                timestamp: statistics.uptime(now).as_secs_f64(),
                                downloads: status.downloads.iter().map(|d| d.transferring).sum::<u32>().min(u16::MAX.into()) as u16,
                                uploads: status.uploads.len().min(u16::MAX.into()) as u16,
                                connections: status.connections.min(u16::MAX.into()) as u16,
                                kad_nodes: status.kad.as_ref().map_or(0, |k| k.nodes).min(u16::MAX.into()) as u16,
                                kad_nodes_total: 0,
                            });
                            // Taken after every change handled so far: this
                            // loop handles changes and ticks in turn.
                            status.applied = download_changes.load(std::sync::atomic::Ordering::SeqCst);
                            // `OnlineSig`, every `OnlineSignatureUpdate`.
                            if sig_due {
                                last_sig = Some(now);
                                if let Some(sig) = crate::onlinesig::configured(true, &c.online_sig_dir, 0) {
                                    crate::onlinesig::write(&sig, Some(&status), &c.nick, env!("CARGO_PKG_VERSION"));
                                }
                            }
                            if let Some(view) = &ec_view {
                                view.send_replace(status);
                            }
                        }
                        last_traffic = traffic;
                    }
                }
                if let Some(totals) = statistics.save_due(now) {
                    crate::stats::save_logged(&c.config, &mut statistics, &totals);
                }
                // Every server failed a while ago: a new sweep.
                searches.poll(now);
                if now >= next_dns {
                    next_dns = now + DNS_SOLVE_TIME;
                    for (host, port) in server_list.dyn_servers() {
                        resolve_server(host, port, dns_tx.clone());
                    }
                }
                // Downloads added or resumed are asked about first
                // (`RequestGlobalSources`).
                let connected_addr = match server_since {
                    Some((SocketAddr::V4(a), _)) if server.is_some() => Some(a),
                    _ => None,
                };
                let now_wanted: HashSet<Md4Hash> = wanted.iter().map(|(h, _)| *h).filter(|h| !paused.contains(h)).collect();
                for h in now_wanted.difference(&seen_wanted) {
                    global_sources.request(*h, server_list.entries(), connected_addr);
                }
                seen_wanted = now_wanted;
                // One source request to another server (`SendGlobalSources`),
                // while logged in.
                if let (Some(u), Some(_)) = (&server_udp, &server) {
                    if !wanted.is_empty() {
                        let (tx, rx) = oneshot::channel();
                        if cmd.send(Command::Progress(tx)).is_ok() {
                            if let Ok((files, _)) = rx.await {
                                let max_udp = crate::global_sources::max_sources_udp(c.max_sources_per_file.min(u32::MAX as usize) as u32);
                                let downloads: Vec<crate::global_sources::Wanted> = files.iter()
                                    .filter(|f| matches!(f.status, remule_core::part_file::Status::Ready | remule_core::part_file::Status::Empty)
                                        && !f.paused && !f.stopped && !f.done
                                        && (f.sources as u32) < max_udp)
                                    .map(|f| crate::global_sources::Wanted { hash: f.hash, size: f.size })
                                    .collect();
                                let unix = u64::from(unix_now());
                                let wait = |e: &ed2k_formats::server_met::ServerInfo| server_stats.awaits_first_status(e, unix);
                                if let Some(ask) = global_sources.send_skipping(now, &downloads, server_list.entries(), connected_addr, &wait) {
                                    u.send(&ask.packet, &ask.server, server_crypt_ip(&c, public_ip)).await;
                                }
                            }
                        }
                    }
                }
                // One server's status ping (`ServerStats`), while logged in.
                if let (Some(u), Some(_)) = (&server_udp, &server) {
                    let o = server_stats.tick(
                        now, u64::from(unix_now()), &mut server_list, public_ip, c.dead_server_retries,
                        &mut rand::thread_rng(),
                    );
                    if let Some(o) = o {
                        stats_out(u, o, &mut server_list, &mut connector, server_crypt_ip(&c, public_ip)).await;
                        // The connected server's IPv6 asked too (aMule-org #2873).
                        let connected = match server_since { Some((SocketAddr::V4(a), _)) => Some(a), _ => None };
                        let to = match (&server, &udp_port) {
                            (Some(s), Some(p)) => ipv6_status_to(&c, s, connected, p),
                            _ => None,
                        };
                        let crypt = server.as_ref().is_some_and(|s| s.info().natt_ipv6 & 0x02 != 0);
                        let ask = server_stats.ipv6_request(connected, to, crypt, now, &mut rand::thread_rng());
                        if let (Some(ask), Some(p)) = (ask, &udp_port) {
                            send_v6_status(p, &server_stats, ask).await;
                        }
                    }
                }
                // `ShouldSendIPv6PlainFallback` (aMule-org #2903): a crypt
                // ping over IPv6 unanswered past its window, one plain
                // request after it.
                if let (Some(s), Some(p)) = (&server, &udp_port) {
                    let connected = match server_since { Some((SocketAddr::V4(a), _)) => Some(a), _ => None };
                    let to = ipv6_status_to(&c, s, connected, p);
                    let ask = server_stats.ipv6_fallback(connected, to, now, &mut rand::thread_rng());
                    if let Some(ask) = ask {
                        send_v6_status(p, &server_stats, ask).await;
                    }
                }
                // The cross-server callbacks over IPv6 due (aMule-org #3049).
                if let Some(p) = &udp_port {
                    let steps = natt.cross_v6.steps(
                        now,
                        |a| server_stats.v6_offer(a),
                        p.natt_source_v6(),
                        |ip| !c.ip_filter.as_ref().is_some_and(|f| f.blocks_server(ip)),
                        &mut rand::thread_rng(),
                    );
                    for step in steps {
                        cross_v6_step(step, &c, p, &mut server_stats, &server_list, server_udp.as_ref(), &mut natt, (utp.as_deref(), quic.as_deref()), public_ip, now).await;
                    }
                    p.expect_v6_key_pings(natt.cross_v6.pings());
                    p.set_server_keys_v6(natt.cross_v6.answer_keys());
                }
                let capable = crypt_capable_servers(c.obfuscate_given_ports, &server_list, connector.servers());
                connector.set_crypt_capable(capable);
                if let Some(next) = connector.poll(now) {
                    follow(next, &c, &server_list, &mut attempting, t);
                }
                // `TryAnotherConnectionrequest` from the core timer: a second
                // attempt without `SafeServerConnect`.
                if let Some(a) = connector.more() {
                    follow(Next::Connect(a), &c, &server_list, &mut attempting, t);
                }
                // Offer what we share (new files as they come), within
                // the limits the server list knows of the server.
                if let (Some(s), Some(sh)) = (&server, &shares) {
                    let listed = match server_since {
                        Some((SocketAddr::V4(a), _)) => server_list.file_limits(a),
                        _ => (0, 0),
                    };
                    let tick = OfferTick { listed, our_id, legacy_due: now >= next_offer, t };
                    if offer_to_server(s, sh, &mut publisher, &c, tick).await {
                        next_offer = now + OFFER_EVERY;
                    }
                }
                // Publish on Kad, when others can reach us.
                if let (Some(k), Some(sh), true) = (&kad_node, &shares, kad_connected.is_some()) {
                    let running = k.handle.store_counts().await;
                    if Instant::now() >= next_seeds_save {
                        next_seeds_save = Instant::now() + Duration::from_secs(30 * 60);
                        if let Some(b) = k.handle.publish_seeds().await {
                            let path = k.dir.join(ed2k_kad::publish_seeds::FILE_NAME);
                            if let Err(e) = remule_core::shared::write_safe(&path, &b) {
                                warn!("Error while saving {}: {e}", ed2k_kad::publish_seeds::FILE_NAME);
                            }
                        }
                    }
                    // `PublishSeedsBusy`: files whose last storing nodes
                    // have no source store left this minute wait a little.
                    publisher.seeds_busy = k
                        .handle
                        .publish_seeds_busy()
                        .await
                        .into_iter()
                        .map(|t| Md4Hash(t.to_be_bytes()))
                        .collect();
                    // `DecideKadSourcePublish`: open, else a direct UDP
                    // callback, else through our buddy, else at the IPv6
                    // we advertise, else nothing.
                    let route = if reach.reachable() {
                        Some(SourceRoute::Open)
                    } else if let Some(udp_port) = k.handle.direct_callback().await {
                        // A type 6 record with our NAT-T transports invites a
                        // firewalled eMuleAI to dial us directly, with no
                        // request first, for as long as nodes keep it (5 h).
                        if utp.is_some() {
                            direct_invite_until = Some(Instant::now() + crate::natt::DIRECT_INVITE_FOR);
                        }
                        Some(SourceRoute::DirectCallback { udp_port })
                    } else {
                        own_buddy
                            .map(|at| SourceRoute::Buddy {
                                at,
                                id: ed2k_types::UInt128::new(u128::MAX) ^ k.prefs.kad_id,
                            })
                            .or(c.egress.ipv6_advertised.get().map(|_| SourceRoute::Ipv6Only))
                            // No buddy yet: our pointer will name it
                            // (aMule-org #2582).
                            .or(c.kad_buddy_pointer.then_some(SourceRoute::PointerOnly))
                    };
                    publisher.set_route(route);
                    // `PublishesKadKeywords`: no notes on the pointer alone.
                    let notes_route = route.filter(|r| *r != SourceRoute::PointerOnly);
                    let notes_running = if notes_route.is_some() {
                        k.handle.store_notes_count().await
                    } else {
                        usize::MAX
                    };
                    let publishes = {
                        let mut sh = sh.lock().unwrap_or_else(|e| e.into_inner());
                        publisher.update_keywords(&sh);
                        // Our IPv6 in every source record; a change
                        // republishes them.
                        publisher.set_ipv6(c.egress.ipv6_advertised.get(), &mut sh);
                        // Saved every 30 minutes, as aMule saves it with
                        // known.met, and at shutdown.
                        if Instant::now() >= next_keyword_save {
                            next_keyword_save = Instant::now() + Duration::from_secs(30 * 60);
                            let b = publisher.keyword_times_file(unix_now().into());
                            if let Err(e) = remule_core::shared::write_safe(&keyword_times, &b) {
                                warn!("Error while saving {}: {e}", remule_core::publish::KEYWORD_TIMES_FILE);
                            }
                        }
                        let mut p = publisher.kad_publish(
                            &mut sh,
                            running,
                            route,
                            c.tcp_port,
                            // Our firewalled records (types 3, 5, 6) declare
                            // the NAT-T transports we serve.
                            c.obfuscation.connect_options()
                                | match route {
                                    Some(remule_core::publish::SourceRoute::Open) | None => 0,
                                    _ => crate::natt::served_natt_transports(utp.is_some(), quic.is_some()),
                                },
                            unix_now().into(),
                        );
                        // `PublishNotes`: our comments and ratings.
                        if notes_route.is_some() {
                            p.extend(publisher.kad_publish_notes(
                                &mut sh,
                                notes_running,
                                |h| shared_state.comment(h),
                                unix_now().into(),
                            ));
                        }
                        p
                    };
                    for p in publishes {
                        let r = match p {
                            KadPublish::Keyword { word, target, files } => {
                                info!("[{:>5}s] Kad: publishing {} files under {word:?}", t.as_secs(), files.len());
                                k.handle.store_keyword(target, files).await
                            }
                            KadPublish::Pointer { tags } => {
                                let r = k.handle.store_pointer(tags).await;
                                if let Ok(id) = r {
                                    publisher.kad_pointer_started(id);
                                    info!("[{:>5}s] Kad: publishing our buddy pointer", t.as_secs());
                                }
                                r
                            }
                            KadPublish::Source { hash, size, tags, marked } => {
                                publisher.kad_lookup_started();
                                // A download's time kept in its met, as aMule
                                // keeps `m_lastPublishTimeKadSrc`.
                                let partial = {
                                    let s = sh.lock().unwrap_or_else(|e| e.into_inner());
                                    s.get(&hash).is_none() && s.partial(&hash).is_some()
                                };
                                if partial {
                                    let next = unix_now().saturating_add(remule_core::publish::SOURCE_REPUBLISH as u32);
                                    let _ = cmd.send(Command::KadSourcePublished { file: hash, next });
                                }
                                let r = if marked {
                                    k.handle.store_source_marked(hash, size, tags).await
                                } else {
                                    k.handle.store_source(hash, size, tags).await
                                };
                                if let Ok(id) = r {
                                    publisher.kad_store_started(id, hash, marked, unix_now().into());
                                }
                                r
                            }
                            KadPublish::Notes { hash, size, tags } => {
                                let r = k.handle.store_notes(hash, size, tags).await;
                                // `SetLastPublishTimeKadNotes(0)`: tried again later
                                // (the file's source publish may be running).
                                if let Err(e) = r {
                                    tracing::debug!("Kad notes publish: {e}");
                                    if let Some(f) = sh.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&hash) {
                                        f.kad_last_publish_notes = 0;
                                    }
                                }
                                Ok(0)
                            }
                        };
                        if let Err(e) = r {
                            warn!("Kad publish: {e}");
                        }
                    }
                }
                if let Some(s) = &server {
                    // `KeepConnectionAlive`.
                    if !c.server_keepalive.is_zero() && s.idle_for() >= c.server_keepalive {
                        debug!("Refreshing server connection");
                        let _ = s.keep_alive().await;
                    }
                    // Every download due again, asked within the server's
                    // budget (aMule-org #2110), not all at once.
                    if now >= next_server_ask {
                        next_server_ask = now + SERVERREASKTIME;
                        for (h, size) in wanted.iter().filter(|(h, _)| !paused.contains(h)) {
                            server_asks.ask(*h, *size);
                        }
                    }
                    for (h, size) in server_asks.due(now) {
                        if !paused.contains(&h) && wanted.iter().any(|(w, _)| *w == h) {
                            let _ = s.get_sources(h, size).await;
                        }
                    }
                }
                // Firewalled sources are asked for callbacks only while
                // others can reach us.
                if told_reachable != Some(reach.reachable()) {
                    told_reachable = Some(reach.reachable());
                    let _ = cmd.send(Command::SetReachable(reach.reachable()));
                }
                // Firewalled with no buddy: look for one when it is time;
                // with obfuscation required only while we serve a NAT-T
                // transport, whose rendezvous a buddy relays with the
                // requester's hash (`MaySearchBuddy`, aMule-org #2729): a
                // classic callback could not be answered.
                let may_find_buddy = !c.obfuscation.required()
                    || crate::natt::served_natt_transports(utp.is_some(), quic.is_some()) != 0;
                if let (Some(k), Some(_), true) = (&kad_node, kad_connected, may_find_buddy) {
                    let shared = shares.as_ref().map_or(0, |s| s.lock().unwrap_or_else(|e| e.into_inner()).shared_count());
                    let sharing = has_shared_file(shared, wanted.len());
                    if k.handle.buddy_search(own_buddy.is_some(), sharing).await.is_some() {
                        info!("[{:>5}s] Kad: looking for a buddy", t.as_secs());
                    }
                }
                if let (Some(k), Some(at)) = (&kad_node, next_kad_ask) {
                    if now >= at && kad_connected.is_some() {
                        next_kad_ask = Some(now + c.kad_reask);
                        for (h, size) in wanted.iter().filter(|(h, _)| !paused.contains(h)) {
                            if kad_searches.len() >= c.kad_max_searches {
                                break;
                            }
                            match k.handle.search_sources(*h, *size).await {
                                Ok(id) => { kad_searches.insert(id, *h); }
                                Err(e) => warn!("Kad source search: {e}"),
                            }
                        }
                    }
                }
                if t >= next_status {
                    next_status = t + c.status_every;
                    let (tx, rx) = oneshot::channel();
                    if cmd.send(Command::Progress(tx)).is_ok() {
                        if let Ok((files, stats)) = rx.await {
                            let secs = last_status.elapsed().as_secs_f64().max(0.001);
                            let rate = (stats.received - last_received) as f64 / secs;
                            last_received = stats.received;
                            last_status = Instant::now();
                            for f in files {
                                info!(
                                    "[{:>5}s] {:5.1}% {} of {} {}: {} sources, {} queued, {} connected, {} sending",
                                    t.as_secs(),
                                    100.0 * f.completed as f64 / f.size.max(1) as f64,
                                    human(f.completed), human(f.size), f.name,
                                    f.sources, f.queued, f.connected, f.downloading,
                                );
                            }
                            info!("[{:>5}s] {}/s, {} received, {} connections",
                                t.as_secs(), human(rate as u64), human(stats.received), stats.connections);
                        }
                    }
                    info!("[{:>5}s] {}", t.as_secs(), crate::stats::line(&statistics));
                }
            }
        }
    }

    let (queue, uploader) = match finished {
        Some(q) => q,
        None => {
            let _ = cmd.send(Command::Shutdown);
            dl.await.map_err(|e| e.to_string())?
        }
    };
    let mut summary = Summary::default();
    if let Some(up) = &uploader {
        summary.uploaded = up.sent_total();
        info!(
            "uploaded {}, {} waiting in the upload queue",
            human(up.sent_total()),
            up.queue().waiting_count()
        );
    }
    while let Ok(r) = reports.try_recv() {
        if matches!(r, Report::Completed { .. }) {
            done += 1;
        }
        log_report(start.elapsed(), &r, &names);
    }
    if let Some(k) = kad_node {
        k.save().await?;
    }
    // ~CUPnPControlPoint: the mappings removed.
    if let Some(u) = upnp {
        u.stop().await;
    }
    // `StoreSearches` at exit (the daemon's searches; remule's own commands
    // have none).
    if c.remember_searches && c.ec.is_some() {
        if let Err(e) = store_searches(&c.config, &searches.stored()) {
            warn!("IO error while saving {STORED_SEARCHES}: {e}");
        }
    }
    // `SaveKeywordPublishTimes`, at shutdown.
    if shares.is_some() {
        let file = c.config.join(remule_core::publish::KEYWORD_TIMES_FILE);
        if let Err(e) =
            remule_core::shared::write_safe(&file, &publisher.keyword_times_file(unix_now().into()))
        {
            warn!(
                "Error while saving {}: {e}",
                remule_core::publish::KEYWORD_TIMES_FILE
            );
        }
    }
    // ~CServerList: written at every shutdown while eD2k is on (a client
    // without external connections, as remule's own commands run it, only
    // when it changed).
    match &c.ec {
        Some(e) if e.ed2k => server_list.save(&c.config),
        _ => server_list.save_if_changed(&c.config),
    }
    for f in queue.progress() {
        info!(
            "{}: {} of {}{}",
            f.name,
            human(f.completed),
            human(f.size),
            if f.done { " (complete)" } else { "" }
        );
    }
    summary.completed = done;
    summary.received = queue.stats().received;
    info!(
        "{done} file(s) completed, {} received",
        human(summary.received)
    );
    // The statistics, with the last bytes counted, saved as aMule does on
    // shutdown.
    let now = Instant::now();
    statistics.update(
        Totals {
            sent: summary.uploaded,
            received: summary.received,
        },
        now,
    );
    if let Some(totals) = statistics.unsaved() {
        crate::stats::save_logged(&c.config, &mut statistics, &totals);
    }
    summary.totals = statistics.totals();
    // `OnlineSig(true)`: zeroed on the way out.
    if c.online_sig {
        if let Some(sig) = crate::onlinesig::configured(true, &c.online_sig_dir, 0) {
            crate::onlinesig::write(&sig, None, &c.nick, env!("CARGO_PKG_VERSION"));
        }
    }
    info!("{}", crate::stats::summary(&statistics, now));
    Ok(summary)
}

/// `CIPFilter::Update` and `DownloadFinished`: `ipfilter.dat` fetched to
/// `ipfilter.download`, put in place, and the filter read again. As aMule
/// (`checkDownloadNewer`), only if newer than the file there when that was
/// downloaded from the same URL: else nothing changes (`HTTP_Skipped`).
pub(crate) async fn update_ip_filter(dir: PathBuf, url: String, filter: Arc<AddressFilter>) {
    let body = match crate::http::fetch_if_newer(&url, ip_filter_since(&dir, &url)).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            info!("Skipped download of ipfilter.dat, because requested file is not newer.");
            return;
        }
        Err(e) => {
            debug!("ipfilter.dat from {url}: {e}");
            warn!("Failed to download ipfilter.dat from {url}");
            return;
        }
    };
    // `SetLastHTTPDownloadURL`, on any download, as aMule.
    if let Err(e) =
        crate::config::update_conf(&dir, |c| c.set(crate::config::IPFILTER_LAST_URL, &url))
    {
        warn!("{e}");
    }
    // Unlike aMule, which replaces the file first and only then finds it
    // unreadable, a download that unpacks to no list keeps the filter there
    // is: an update must not lift the blocks of a working one.
    if !matches!(
        ed2k_formats::archive::unpack(&body, crate::config::IPFILTER_MEMBERS),
        Some((_, ed2k_formats::archive::FileType::Text))
    ) {
        warn!("Failed to load ipfilter.dat from {url}, unknown format encountered; the current filter is kept");
        return;
    }
    let (download, dat) = (dir.join("ipfilter.download"), dir.join("ipfilter.dat"));
    if let Err(e) = std::fs::write(&download, &body).and_then(|_| std::fs::rename(&download, &dat))
    {
        warn!("Failed to replace ipfilter.dat file, aborting update: {e}");
        return;
    }
    info!("Successfully updated ipfilter.dat");
    let _ =
        tokio::task::spawn_blocking(move || crate::config::reload_ip_filter(&dir, &filter)).await;
}

/// The `If-Modified-Since` of an IP filter update from `url`
/// (`CHTTPDownloadThread::CHTTPDownloadThread`): `ipfilter.dat`'s
/// modification time, if it is there and was last downloaded from `url`.
fn ip_filter_since(dir: &Path, url: &str) -> Option<std::time::SystemTime> {
    let conf = std::fs::read(dir.join("amule.conf")).ok()?;
    let conf = ed2k_formats::amule_conf::ConfFile::from_bytes(&conf);
    if conf.get(crate::config::IPFILTER_LAST_URL) != Some(url) {
        return None;
    }
    let meta = std::fs::metadata(dir.join("ipfilter.dat")).ok()?;
    debug!("URL {url} matches and file ipfilter.dat exists, only download if newer");
    meta.is_file().then(|| meta.modified().ok()).flatten()
}

/// Kad on the client UDP port when there is one (shared, as in aMule),
/// else on a socket of its own.
/// Kad started (again) as the configuration says, bootstrapping from
/// `bootstrap` as well; a stopped node's socket may still be closing, so it
/// is tried a few times.
/// What aMule says when Kad is asked for with the UDP port disabled.
pub const KAD_NEEDS_UDP: &str =
    "Kad network cannot be used if UDP port is disabled on preferences, not starting.";

async fn restart_kad(
    c: &ClientConfig,
    port: Option<&UdpPort>,
    listening: bool,
    natt: u8,
    bootstrap: Vec<SocketAddrV4>,
) -> Result<kad::KadNode, String> {
    // `StartKad`: "Kad makes no sense without the Client-UDP socket".
    if c.udp_disabled {
        return Err(KAD_NEEDS_UDP.to_owned());
    }
    let k = c.kad.clone().unwrap_or_else(|| KadSettings {
        dir: c.config.clone(),
        nodes: None,
        bootstrap: Vec::new(),
        warmup: KAD_WARMUP,
    });
    let mut started = Err(String::new());
    for _ in 0..20 {
        started = start_kad(
            port,
            &KadStart {
                dir: k.dir.clone(),
                nodes: k.nodes.clone(),
                bootstrap: bootstrap.clone(),
                udp_port: c.udp_port,
                tcp_port: c.tcp_port,
                user_hash: c.user_hash,
                reachable: c.reachable,
                listening,
                allow_lan: c.allow_lan,
                trace_wire: kad::trace_from_env(),
                strict_aich_publishers: c.kad_strict_aich,
                node_protection: c.kad_node_protection,
                protocol10: c.kad_protocol10,
                connect_options: c.obfuscation.connect_options(),
                natt_transports: natt,
                test_ips: c.test_ips.clone(),
                egress: c.egress.clone(),
                ip_filter: c.ip_filter.clone(),
                udp_key: c.kad_udp_key,
            },
        )
        .await;
        if started.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    started
}

/// `DNS_SOLVE_TIME`: dynamic-IP servers' names are looked up again this
/// often.
pub const DNS_SOLVE_TIME: Duration = Duration::from_secs(30 * 60);

/// Look up a dynamic-IP server's host name (`CAsyncDNS`); the answer (its
/// first IPv4 address, or none) comes back on `tx`.
fn resolve_server(
    host: String,
    port: u16,
    tx: mpsc::UnboundedSender<(String, u16, Option<std::net::Ipv4Addr>)>,
) {
    tokio::spawn(async move {
        let ip = match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(addrs) => addrs
                .filter_map(|a| match a {
                    SocketAddr::V4(v) => Some(*v.ip()),
                    SocketAddr::V6(_) => None,
                })
                .next(),
            Err(_) => None,
        };
        let _ = tx.send((host, port, ip));
    });
}

/// A server list fetched for `EC_OP_SERVER_UPDATE_FROM_URL`.
enum MetFetch {
    Got {
        url: String,
        body: Result<Vec<u8>, String>,
    },
    /// Every source tried.
    Done,
}

async fn start_kad(port: Option<&UdpPort>, a: &KadStart) -> Result<kad::KadNode, String> {
    match port {
        Some(p) => kad::start_on(a, p).await,
        None => kad::start(a).await,
    }
}

fn lock_chats(
    m: &std::sync::Mutex<crate::chat_store::Store>,
) -> std::sync::MutexGuard<'_, crate::chat_store::Store> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the NAT callback's handlers need of the client's state.
struct NatCallbackCtx<'a> {
    c: &'a ClientConfig,
    server_list: &'a ServerList,
    server: &'a ServerClient,
    server_addr: Option<SocketAddr>,
    public_ip: Option<std::net::Ipv4Addr>,
    our_id: u32,
    utp: Option<&'a remule_net::utp::UtpCarrier>,
    quic: Option<&'a remule_net::quic::QuicCarrier>,
    cmd: &'a mpsc::UnboundedSender<Command>,
}

/// Where our server takes `OP_NAT_CALLBACKREQUEST` and with which key: its
/// UDP obfuscation port, while its callback is active and its UDP key is
/// for our IP (`IsServerCryptLayerUDPEnabled`, `GetServerKeyUDP`,
/// `SupportsObfuscationUDP`); none otherwise, and nothing goes.
fn nat_callback_route(k: &NatCallbackCtx<'_>) -> Option<(SocketAddrV4, u32)> {
    if !k.server.info().nat_callback_active {
        return None;
    }
    server_way_route(k)
}

/// `ServerWayUdpReady`: our server's UDP obfuscation port and its UDP key
/// for our IP, while we take obfuscation.
fn server_way_route(k: &NatCallbackCtx<'_>) -> Option<(SocketAddrV4, u32)> {
    if !k.c.obfuscation.supported() {
        return None;
    }
    let SocketAddr::V4(at) = k.server_addr? else {
        return None;
    };
    let e = k
        .server_list
        .entries()
        .iter()
        .find(|e| e.ip == Some(*at.ip()) && e.port == at.port())?;
    match crate::server_udp::key_for(e, k.public_ip) {
        0 => None,
        key => Some((SocketAddrV4::new(*at.ip(), e.obfuscation_port_udp), key)),
    }
}

/// `IsWakeKeepaliveActive`: our server answered our NAT callback opt-in and
/// sets `0x100000` in its TCP flags (`SRV_TCPFLG_HOLEPUNCH_EXTENSION`) or
/// its UDP flags (`SRV_UDPFLG_FOREIGN_NAT_CALLBACK`, as eNode-go does).
fn wake_keepalive_active(k: &NatCallbackCtx<'_>) -> bool {
    let info = k.server.info();
    if !info.nat_callback_active {
        return false;
    }
    let udp_flags = server_entry(k).map_or(0, |e| e.udp_flags);
    info.tcp_flags & ed2k_types::ed2k::server_tcp::flags::HOLEPUNCH_EXTENSION != 0
        || udp_flags & ed2k_types::ed2k::server_udp::flags::FOREIGN_NAT_CALLBACK != 0
}

/// Whether a rendezvous peer's address is refused: not a usable IPv4, on
/// the LAN while LAN addresses are filtered, IP-filtered or banned.
fn rendezvous_refused(c: &ClientConfig, a: SocketAddr, now: Instant) -> bool {
    match a.ip() {
        std::net::IpAddr::V4(v4) => {
            !remule_core::download_queue::is_good_ip(v4, !c.allow_lan)
                || c.ip_filter.as_ref().is_some_and(|f| f.blocks_client(v4))
                || c.bans.is_banned(v4, now)
        }
        // A global unicast IPv6, not filtered nor banned.
        std::net::IpAddr::V6(v6) => {
            !remule_core::download_queue::is_global_ipv6(v6)
                || c.ip_filter.as_ref().is_some_and(|f| f.blocks_client(v6))
                || c.bans.is_banned(v6, now)
        }
    }
}

/// `OP_NATT_KEEPALIVE` to our server, with the proof when it asked for one,
/// routed as [`crate::natt::keepalive_route`] says: server-way obfuscated
/// to its obfuscation port, or plain to its UDP port, or not at all.
async fn send_keepalive(k: &NatCallbackCtx<'_>, p: &crate::udp_port::UdpPort, counter: u32) {
    use crate::natt::KeepaliveRoute;
    let info = k.server.info();
    let proof = info
        .natt_token
        .as_ref()
        .filter(|_| info.natt_proof)
        .map(|t| (t, counter));
    let payload = ed2k_server::packets::natt_keepalive(k.c.user_hash, proof);
    let route = server_way_route(k);
    let how = crate::natt::keepalive_route(
        wake_keepalive_active(k),
        proof.is_some(),
        route.is_some(),
        k.c.obfuscation.required(),
    );
    match (how, route) {
        (KeepaliveRoute::Obfuscated, Some((to, key))) => {
            let bytes = ed2k_crypto::udp::encrypt_server(&payload, key, &mut rand::thread_rng());
            p.send_raw(&bytes, to).await;
        }
        (KeepaliveRoute::Plain, _) => {
            if let Some(SocketAddr::V4(srv)) = k.server_addr {
                let to = SocketAddrV4::new(*srv.ip(), srv.port().wrapping_add(4));
                p.send_raw(&payload, to).await;
            }
        }
        _ => {}
    }
}

/// The listed servers other than ours that take a NAT callback request from
/// a client of another server (`SRV_UDPFLG_FOREIGN_NAT_CALLBACK`): those
/// with their UDP key for our IP, and those without.
fn foreign_servers(
    list: &ServerList,
    ours: Option<SocketAddr>,
    public_ip: Option<std::net::Ipv4Addr>,
) -> (HashSet<SocketAddr>, HashSet<SocketAddr>) {
    let mut usable = HashSet::new();
    let mut keyless = HashSet::new();
    for e in list.entries() {
        let Some(ip) = e.ip else { continue };
        let at = SocketAddr::from((ip, e.port));
        if Some(at) == ours
            || e.udp_flags & ed2k_types::ed2k::server_udp::flags::FOREIGN_NAT_CALLBACK == 0
        {
            continue;
        }
        if crate::server_udp::key_for(e, public_ip) != 0 {
            usable.insert(at);
        } else {
            keyless.insert(at);
        }
    }
    (usable, keyless)
}

/// `ExpectNatTPeer` on both carriers: a uTP SYN or QUIC Initial taken from
/// any port of `at`'s IP for 3 minutes; `hash`, when the rendezvous gave
/// one, what that endpoint's QUIC proof must name.
fn expect_natt(
    utp: Option<&remule_net::utp::UtpCarrier>,
    quic: Option<&remule_net::quic::QuicCarrier>,
    at: SocketAddr,
    hash: Option<Md4Hash>,
) {
    let for_ = Duration::from_secs(180);
    if let Some(u) = utp {
        u.expect(at.ip(), for_);
    }
    if let Some(q) = quic {
        q.expect(at, hash, for_);
    }
}

/// Take a uTP SYN or QUIC Initial from anyone for `for_`, on both carriers.
fn open_natt(
    utp: Option<&remule_net::utp::UtpCarrier>,
    quic: Option<&remule_net::quic::QuicCarrier>,
    for_: Duration,
) {
    if let Some(u) = utp {
        u.open_for(for_);
    }
    if let Some(q) = quic {
        q.open_for(for_);
    }
}

/// The CAPS options we answer with: what we serve.
/// Our block after a refresh to our buddy (aMule-org #2989): our IPv6
/// NAT-T source and UDP port as `0x02`, when we run a transport over it
/// (none through a proxy, which hides that address).
fn our_served_block(p: Option<&UdpPort>, served: u8, udp_port: u16) -> Vec<u8> {
    match p.and_then(|p| p.natt_source_v6()).filter(|_| served != 0) {
        Some(ip) => ed2k_peer::natt::udp6_element(
            ed2k_peer::natt::EXT_SERVED_UDP6,
            std::net::SocketAddrV6::new(ip, udp_port, 0, 0),
        ),
        None => Vec::new(),
    }
}

fn caps_options(utp: bool, quic: bool) -> u8 {
    use ed2k_peer::natt::caps;
    (if utp { caps::UTP } else { 0 }) | (if quic { caps::QUIC } else { 0 })
}

/// How the IPv6 proof `0x9F` goes (`ShouldSendIPv6Keepalive`,
/// `ShouldSendObfuscatedIPv6Keepalive`).
enum V6Keepalive {
    /// Plain, to `[ST_IPV6]` at the server's TCP port + 4.
    Plain(std::net::SocketAddrV6),
    /// Under "require obfuscation", keyed with the /64 key to the UDP
    /// obfuscation port of the IPv6 status answer (aMule-org #2898).
    Obfuscated(std::net::SocketAddrV6, u32),
    /// Obfuscated, but the /64 key or its port is not known yet.
    AwaitsKey,
}

/// How the IPv6 proof `0x9F` goes, given `key64`, the key and UDP
/// obfuscation port of the server's IPv6 status answer for our /64: while
/// the server asks for proofs and names a global IPv6 the server IP filter
/// allows, and we have a pinned IPv6 source; plain with its `ST_NATT_IPV6`
/// bit 0x01 unless obfuscation is required, obfuscated with its bit 0x02
/// when it is (the two exclude each other; a missing bit sends nothing).
fn ipv6_keepalive_route(
    k: &NatCallbackCtx<'_>,
    p: &crate::udp_port::UdpPort,
    key64: Option<(u32, u16)>,
) -> Option<V6Keepalive> {
    let info = k.server.info();
    let v6 = info.server_ipv6?;
    let port = k.server_addr?.port();
    let ok = info.natt_proof
        && info.natt_token.is_some()
        && remule_core::download_queue::is_global_ipv6(v6)
        && !k.c.ip_filter.as_ref().is_some_and(|f| f.blocks_server(v6))
        && p.natt_source_v6().is_some();
    if !ok {
        return None;
    }
    if !k.c.obfuscation.required() {
        return (info.natt_ipv6 & 0x01 != 0).then(|| {
            V6Keepalive::Plain(std::net::SocketAddrV6::new(v6, port.wrapping_add(4), 0, 0))
        });
    }
    if info.natt_ipv6 & 0x02 == 0 {
        return None;
    }
    Some(match key64 {
        Some((key, udp)) => {
            V6Keepalive::Obfuscated(std::net::SocketAddrV6::new(v6, udp, 0, 0), key)
        }
        None => V6Keepalive::AwaitsKey,
    })
}

/// A status request to our server's IPv6 (aMule-org #2873, #2903), from
/// our pinned IPv6 source, as it is (the plain `0x96` or the raw crypt
/// ping); the socket told which crypt ping's answer to open.
async fn send_v6_status(
    p: &crate::udp_port::UdpPort,
    stats: &crate::server_stats::ServerStats,
    (to, bytes): crate::server_stats::V6Request,
) {
    p.expect_v6_crypt_answer(stats.v6_crypt_in_flight());
    p.send_v6(&bytes, to, None, false).await;
}

/// `ShouldPingServerOverIPv6` (aMule-org #2873): where the connected
/// server's IPv6 status request goes, its `ST_IPV6` at its TCP port + 4,
/// when that is a global IPv6 the server IP filter lets through and we have
/// an IPv6 source. Not its `ST_NATT_IPV6`, which is for the proof `0x9F`.
fn ipv6_status_to(
    c: &ClientConfig,
    s: &ServerClient,
    connected: Option<std::net::SocketAddrV4>,
    p: &crate::udp_port::UdpPort,
) -> Option<std::net::SocketAddrV6> {
    let v6 = s.info().server_ipv6?;
    let port = connected?.port();
    let ok = remule_core::download_queue::is_global_ipv6(v6)
        && !c.ip_filter.as_ref().is_some_and(|f| f.blocks_server(v6))
        && p.natt_source_v6().is_some();
    ok.then(|| std::net::SocketAddrV6::new(v6, port.wrapping_add(4), 0, 0))
}

/// What our server runs, for [`crate::natt::classify_forward`].
fn server_paths(k: &NatCallbackCtx<'_>) -> crate::natt::ServerPaths {
    let info = k.server.info();
    let udp_flags = server_entry(k).map_or(0, |e| e.udp_flags);
    crate::natt::ServerPaths {
        punch: info.tcp_flags & ed2k_types::ed2k::server_tcp::flags::LOWID_HOLEPUNCH != 0,
        wake: wake_keepalive_active(k),
        foreign: info.tcp_flags & ed2k_types::ed2k::server_tcp::flags::HOLEPUNCH_EXTENSION != 0
            || udp_flags & ed2k_types::ed2k::server_udp::flags::FOREIGN_NAT_CALLBACK != 0,
    }
}

/// Our server's entry in the list.
fn server_entry<'a>(k: &NatCallbackCtx<'a>) -> Option<&'a ed2k_formats::server_met::ServerInfo> {
    let SocketAddr::V4(a) = k.server_addr? else {
        return None;
    };
    k.server_list
        .entries()
        .iter()
        .find(|e| e.ip == Some(*a.ip()) && e.port == a.port())
}

/// `OP_NAT_CALLBACKREQUEST` naming `target`, server-way obfuscated, from the
/// client UDP socket (the server forwards the endpoint it came from).
///
/// Its target dials us before we are told who it is (the server tells
/// only the target): a uTP stream is taken from anyone for 30 s after
/// each one ("Who may open a uTP or QUIC stream").
async fn send_nat_callback_request(
    p: &crate::udp_port::UdpPort,
    (to, key): (SocketAddrV4, u32),
    target: u32,
    our_id: u32,
    utp: Option<&remule_net::utp::UtpCarrier>,
    quic: Option<&remule_net::quic::QuicCarrier>,
) {
    let plain = ed2k_server::packets::nat_callback_request(target, our_id);
    let bytes = ed2k_crypto::udp::encrypt_server(&plain, key, &mut rand::thread_rng());
    open_natt(utp, quic, crate::natt::OPEN_AFTER_CALLBACK_REQUEST);
    p.send_raw(&bytes, to).await;
}

/// A forwarded NAT callback (`0xA7` or `0x37`): what
/// [`crate::natt::HolePunch::plan_forward`] decides, done.
async fn nat_callback_forward(
    k: &NatCallbackCtx<'_>,
    p: &crate::udp_port::UdpPort,
    natt: &mut crate::natt::HolePunch,
    f: &ed2k_server::packets::NatCallbackForward,
    start: Instant,
) {
    use crate::natt::ForwardDial;
    let now = Instant::now();
    let Some(u) = k.utp else { return };
    if !k.server.info().nat_callback_active {
        return;
    }
    let filter_lan = !k.c.allow_lan;
    let refused = |a: SocketAddr| match a.ip() {
        std::net::IpAddr::V4(v4) => {
            !remule_core::download_queue::is_good_ip(v4, filter_lan)
                || k.c.ip_filter.as_ref().is_some_and(|f| f.blocks_client(v4))
                || k.c.bans.is_banned(v4, now)
        }
        std::net::IpAddr::V6(_) => true,
    };
    let plan = natt.plan_forward(f, k.c.obfuscation.required(), refused, now);
    debug!(
        "[{:>5}s] NAT callback from the server for {}: {plan:?}",
        start.elapsed().as_secs(),
        f.ip
    );
    if let Some((udp, key)) = plan.expect {
        expect_natt(Some(u), k.quic, udp, f.user_hash);
        if let Some(h) = key {
            u.key(udp, h);
        }
        // How a stream it opens to us came about (aMule-org #2975): the
        // NAT callback we asked for, or one we answer.
        use remule_core::download_queue::connection_route as cr;
        let route = match plan.dial {
            Some(ForwardDial::Source { .. }) => cr::NATT_CALLBACK,
            _ => cr::ANSWERED_NATT_CALLBACK,
        };
        let _ = k.cmd.send(Command::NattRoute {
            peer: udp.ip(),
            route,
        });
    }
    match plan.dial {
        Some(ForwardDial::Source {
            low_id,
            udp,
            hash,
            crypt,
        }) => {
            let _ = k.cmd.send(Command::HolePunchInfo {
                low_id,
                udp,
                hash,
                crypt,
            });
        }
        Some(ForwardDial::Back { udp, hash, crypt }) => {
            let _ = k.cmd.send(Command::HolePunchDialBack { udp, hash, crypt });
        }
        None => {}
    }
    // A forward we dial is the NAT callback's attempt; the source of our
    // own `0xA6` dialled back is the attempt that request made.
    {
        use crate::natt_stats::{Path, Peer};
        match plan.dial {
            Some(ForwardDial::Back { udp, .. }) => {
                natt.stats
                    .attempt(Path::NatCallback, Peer::Ip(udp.ip()), now);
            }
            Some(ForwardDial::Source { low_id, udp, .. }) => {
                natt.stats
                    .alias(Peer::LowId(low_id), Peer::Ip(udp.ip()), now);
            }
            None => {}
        }
    }
    if let (Some(id), Some(route)) = (plan.reverse, nat_callback_route(k)) {
        if natt.callback.reverse(id, now) {
            natt.stats.attempt(
                crate::natt_stats::Path::NatCallback,
                crate::natt_stats::Peer::LowId(id),
                now,
            );
            send_nat_callback_request(p, route, id, k.our_id, k.utp, k.quic).await;
        }
    }
}
