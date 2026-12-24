// SPDX-License-Identifier: GPL-2.0-or-later
//! The upload side of a running client, without IO: one
//! [`UploadSession`] per peer that connects to download from us, the
//! [`UploadQueue`] deciding who gets a slot, the shared files the data
//! comes from, and the credits. It speaks the same [`Action`]s as the
//! [`DownloadQueue`](crate::download_queue::DownloadQueue), so the
//! [`downloader`](crate::downloader) runs both.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed2k_codec::Packet;
use ed2k_crypto::credits::IdentState;
use ed2k_hash::aich::AichTree;
use ed2k_peer::packets::{self, AichRecovery};
use ed2k_peer::secident::{IdentConfig, IdentResult, Identity};
use ed2k_peer::udp::UdpPacket;
use ed2k_peer::upload::Shares;
use ed2k_peer::upload::{Event, Output, UploadSession, UploadState};
use ed2k_peer::{Hello, PartStatus, PeerPacket};
use ed2k_types::ed2k::{CONNECTION_TIMEOUT, PARTSIZE};
use ed2k_types::Md4Hash;

use crate::bans::{Aggressiveness, BanList};
use crate::credits::Credits;
use crate::download_queue::{Action, ConnId, Report, UdpOut};
use crate::shared::SharedFiles;
use crate::upload_queue::{Answer, Asker, QueueAction, UdpReask, UploadQueue};

/// `SecIdent::HashProof`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashProof {
    Given,
    /// We asked for the signature, and it can still come.
    Pending,
    Missing,
}

struct Peer {
    session: UploadSession,
    user_hash: Md4Hash,
    ip: IpAddr,
    ident: IdentState,
    /// We asked it for its signature, and it can still come.
    ident_due: bool,
    /// Requests for our shares that wait for its signature (aMule-org
    /// #3020: a friend we have the key of must prove its hash).
    browse_waiting: Vec<Packet>,
    /// The last packet from it, or when the connection began.
    last_seen: Instant,
    /// Our hello, to send once a callback connects.
    hello: Option<Packet>,
    /// What it has of the file it asks for, as its request said
    /// (`m_upPartStatus`), and the complete sources it knows of it
    /// (`m_nUpCompleteSourcesCount`).
    up_parts: Option<ed2k_peer::PartStatus>,
    up_complete_sources: u16,
    /// A browse of ours (`RequestSharedFileList`).
    /// the list was asked for yet.
    browse: Option<BrowseState>,
    /// Chat messages of ours to send once it has said hello.
    chat_out: Vec<String>,
    /// How its connection came about
    /// ([`crate::download_queue::connection_route`], aMule-org #2561).
    connection: u8,
    /// We dialled the IPv6 its hello advertised ([`Uploader::advertised_dial`]).
    v6_dial: bool,
    /// Its slot moved to another stream of the peer then (aMule-org
    /// #2686): closed [`GIVEN_UP_GRACE`] later unless heard from again.
    given_up: Option<Instant>,
}

/// How long a stream the slot moved away from stays open: the peer moves
/// off it about a round trip after it asked on the other.
pub const GIVEN_UP_GRACE: Duration = Duration::from_secs(5);

/// A browse of ours: its ID; whether the list was asked for yet; when the
/// peer shares by folder, the folders whose files are still to come; and
/// the files so far, each with its folder (empty for a plain list).
#[derive(Debug)]
struct BrowseState {
    id: u32,
    asked: bool,
    /// Asked on a connection that was there already (aMule-org #1117):
    /// left open when the browse is done.
    reused: bool,
    dirs_left: Option<usize>,
    files: Vec<(String, ed2k_server::SearchResult)>,
}

/// Where a waiting peer can be called back.
#[derive(Debug, Clone, Copy)]
struct Callback {
    addr: SocketAddr,
    obfuscate: bool,
}

/// The connection route of a dial of ours to `addr`.
fn dial_route(addr: SocketAddr) -> u8 {
    use crate::download_queue::connection_route as r;
    r::DIAL | if addr.is_ipv6() { r::IPV6 } else { 0 }
}

/// A secure ident challenge: anything but zero.
fn challenge(now: Instant, user: &Md4Hash) -> u32 {
    (now.elapsed().subsec_nanos() ^ u32::from(user.0[0])) | 1
}

pub(crate) fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

/// A peer with an upload slot.
#[derive(Debug, Clone)]
pub struct UploadView {
    pub slot: crate::upload_queue::SlotView,
    /// Its connection, while it has one.
    pub conn: Option<ConnId>,
    /// File data written on that connection so far (filled in by the
    /// downloader, which owns the connections); `slot.sent` counts what was
    /// handed to it, a block at a time.
    pub wire_sent: Option<u64>,
    /// Its hello, while it is connected.
    pub hello: Option<Hello>,
    pub connected: bool,
    /// How far secure identification got.
    pub ident: IdentState,
    /// What we sent it and it sent us, all sessions (its credits).
    pub uploaded_total: u64,
    pub downloaded_total: u64,
    /// It waits in the queue (`US_ONUPLOADQUEUE`) rather than holding a
    /// slot: `slot.started` is when it began waiting, `slot.sent` 0.
    pub on_queue: bool,
    /// Waiting: its place in our queue, 1 first, and its score; 0 with a
    /// slot.
    pub rank: u16,
    pub score: u32,
    /// `GetCreditRatio`: what it gave us against what we gave it, 1 to 10.
    pub credit_ratio: f32,
    /// Its connection came up obfuscated (filled in by the downloader).
    pub obfuscated: bool,
    /// Its OS, as it told it this connection (`GetClientOSInfo`).
    pub os_info: Option<String>,
    /// What it has of the file it asks for (`GetUpPartStatus`), a flag
    /// per part of that file; `None` when it did not say, or said for
    /// another size.
    pub up_parts: Option<Vec<bool>>,
    /// The complete sources of that file it knows of, as it said
    /// (`GetUpCompleteSourcesCount`).
    pub up_complete_sources: u16,
    /// How its connection came about, while it has one
    /// ([`crate::download_queue::connection_route`], aMule-org #2561).
    pub connection_route: u8,
}

/// The upload side.
pub struct Uploader {
    ours: Hello,
    /// The server we are logged in to: a LowID of it can be asked to
    /// connect to us through it.
    server: Option<SocketAddr>,
    identity: Option<Arc<Identity>>,
    shares: Arc<Mutex<SharedFiles>>,
    queue: UploadQueue,
    credits: Option<Credits>,
    peers: HashMap<ConnId, Peer>,
    /// The last IPv6 of ours told with `OP_CHANGE_CLIENT_IP`.
    ipv6_told: Option<std::net::Ipv6Addr>,
    /// We dial IPv6 (a usable local IPv6, no proxy).
    dial_v6: bool,
    /// Peers whose advertised IPv6 brought no hello: reached the other
    /// way from then on (aMule-org #1872).
    v6_unanswered: HashSet<Md4Hash>,
    /// Peers to reach again the other way at the next tick.
    redial: Vec<Md4Hash>,
    /// HighID peers by user hash, for calling them back.
    callbacks: HashMap<Md4Hash, Callback>,
    /// A connection with no slot and nothing heard for this long is
    /// closed (`CClientTCPSocket::CheckTimeOut`); the peer keeps its place.
    idle_timeout: Duration,
    /// Bytes sent, and over the last rate window.
    sent_total: u64,
    /// [`Uploader::traffic`].
    traffic: crate::statistics::SessionTraffic,
    window: (Instant, u64),
    rate: u64,
    /// The banned peers, shared with the rest of the client.
    bans: Arc<BanList>,
    /// How aggressively each peer asks for uploads.
    aggressive: HashMap<Md4Hash, Aggressiveness>,
    /// The peers we download from now (`DS_DOWNLOADING`): never banned for
    /// asking.
    downloading: HashSet<Md4Hash>,
    /// `SharedFileReverifyDays` (0: off), whether a check runs now (shared
    /// with the application, which runs them), each file's schedule, and
    /// when the uploader started (for the uptime).
    reverify_days: u32,
    verifying: Arc<std::sync::atomic::AtomicBool>,
    schedules: HashMap<Md4Hash, crate::verify::VerifySchedule>,
    started: Instant,
    /// `SeeShare`: who may see our shared files.
    see_shares: u8,
    /// Our friends, who may see them with `SeeShare` at friends.
    friends: crate::friends::Friends,
    /// When we last asked each IP for a direct UDP callback: a peer takes
    /// one from us every three minutes (aMule-org #2574).
    direct_asks: HashMap<std::net::Ipv4Addr, Instant>,
    /// The download side's Kad buddy routes of its sources.
    buddy_routes: HashMap<Md4Hash, (crate::download_queue::BuddyRoute, Md4Hash)>,
    /// When we last sent a callback request to each buddy IP: eMule's
    /// buddies take one from an IP a minute.
    buddy_asks: HashMap<std::net::Ipv4Addr, Instant>,
    /// The workers the blocks are read on (aMule-org #2067); without them,
    /// each is read as it is asked for.
    reads: Option<crate::read_pool::ReadPool>,
}

/// A Kad callback request to the same buddy IP at most this often.
const BUDDY_ASK_EVERY: Duration = Duration::from_secs(65);

/// A peer takes one `OP_DIRECTCALLBACKREQ` from an IP every this often.
const DIRECT_CALLBACK_THROTTLE: Duration = Duration::from_secs(3 * 60);

/// `OP_PUBLICIP_REQ`: the IP we see the peer at, if it has an IPv4 form;
/// none is sent otherwise (zero names nobody).
pub fn public_ip_answer(conn: ConnId, ip: IpAddr) -> Vec<Action> {
    let v4 = match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    match v4.filter(|v| !v.is_unspecified()) {
        Some(v4) => vec![Action::Send {
            conn,
            packets: vec![packets::public_ip_answer(v4)],
        }],
        None => Vec::new(),
    }
}

/// [`Report::PeerHello`] for a peer at `ip` that said `hello`.
fn peer_hello(hello: &Hello, ip: IpAddr) -> Option<Action> {
    Some(Action::Report(Report::PeerHello {
        user: hello.user_hash,
        name: hello.name.clone().unwrap_or_default(),
        ip,
        port: hello.port,
    }))
}

/// `GetUserIDHybrid`: a HighID peer's address, as a number read most
/// significant byte first; a LowID peer's ID.
fn user_id_hybrid(id: u32, ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(v4) if id >= 0x0100_0000 || id == 0 => u32::from(v4),
        _ => id,
    }
}

/// `vsfaEverybody`
pub const SEE_SHARES_EVERYBODY: u8 = 0;
/// `vsfaFriends`
pub const SEE_SHARES_FRIENDS: u8 = 1;
/// `vsfaNobody`, aMule's default.
pub const SEE_SHARES_NOBODY: u8 = 2;

/// Our hello's `uNoViewSharedFiles` bit (`CT_EMULE_MISCOPTIONS1`): set
/// when nobody may see our shares.
pub fn see_shares_hello(ours: &mut Hello, who: u8) {
    if let Some(m) = ours.misc1.as_mut() {
        m.no_view_shared_files = who == SEE_SHARES_NOBODY;
    }
}

impl std::fmt::Debug for Uploader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Uploader")
            .field("peers", &self.peers.len())
            .field("sent_total", &self.sent_total)
            .finish()
    }
}

impl Uploader {
    /// `ours` is our hello (as the download queue's); `credits` the loaded
    /// `clients.met`, if kept.
    pub fn new(
        ours: Hello,
        identity: Option<Arc<Identity>>,
        shares: Arc<Mutex<SharedFiles>>,
        queue: UploadQueue,
        credits: Option<Credits>,
    ) -> Self {
        Uploader {
            ours,
            server: None,
            identity,
            shares,
            queue,
            credits,
            peers: HashMap::new(),
            ipv6_told: None,
            dial_v6: false,
            v6_unanswered: HashSet::new(),
            redial: Vec::new(),
            callbacks: HashMap::new(),
            idle_timeout: CONNECTION_TIMEOUT,
            sent_total: 0,
            traffic: Default::default(),
            window: (Instant::now(), 0),
            rate: 0,
            bans: Arc::default(),
            aggressive: HashMap::new(),
            downloading: HashSet::new(),
            reverify_days: 0,
            verifying: Arc::default(),
            schedules: HashMap::new(),
            started: Instant::now(),
            see_shares: SEE_SHARES_NOBODY,
            friends: Default::default(),
            direct_asks: HashMap::new(),
            buddy_routes: HashMap::new(),
            buddy_asks: HashMap::new(),
            reads: None,
        }
    }

    /// Read the blocks asked for on a pool of workers, one read per volume
    /// at a time (aMule-org #2067): what they read comes on the receiver,
    /// for [`Uploader::block_read`].
    pub fn start_read_pool(
        &mut self,
    ) -> tokio::sync::mpsc::UnboundedReceiver<crate::read_pool::Done> {
        let (pool, rx) = crate::read_pool::ReadPool::start();
        self.reads = Some(pool);
        rx
    }

    /// A block the pool read: sent if its slot still wants it (the session
    /// is checked again, so a block read for one since ended is dropped);
    /// a read error ends the slot, as an inline one does.
    pub fn block_read(&mut self, done: crate::read_pool::Done, now: Instant) -> Vec<Action> {
        let crate::read_pool::Done { job, data } = done;
        let conn = job.conn;
        let Some(p) = self.peers.get(&conn) else {
            return Vec::new();
        };
        if p.user_hash != job.client || !p.session.wants_block(&job.file, &job.range) {
            return Vec::new();
        }
        match data {
            Ok(d) if d.len() as u64 == job.range.end - job.range.start => {
                let (packets, _) = self.deliver_block(conn, job.file, job.range, &d, now);
                if packets.is_empty() {
                    Vec::new()
                } else {
                    vec![Action::Send { conn, packets }]
                }
            }
            _ => self.drop_peer(conn, true),
        }
    }

    /// The packets of a block read, and what it counts for; true when the
    /// slot ends with it.
    fn deliver_block(
        &mut self,
        conn: ConnId,
        hash: Md4Hash,
        b: std::ops::Range<u64>,
        data: &[u8],
        now: Instant,
    ) -> (Vec<Packet>, bool) {
        let n = data.len() as u64;
        let name = {
            let mut s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
            s.add_transferred(&hash, n, unix_now());
            s.get(&hash)
                .map(|(f, _)| f.name.clone())
                .or_else(|| s.partial(&hash).map(|p| p.info.name.clone()))
                .unwrap_or_default()
        };
        let Some(p) = self.peers.get_mut(&conn) else {
            return (Vec::new(), true);
        };
        let mut send = p.session.block_packets(b, data, self.rate as u32, &name);
        self.sent_total += n;
        self.window.1 += n;
        let low_ids =
            self.ours.id < 0x0100_0000 && p.session.peer().is_some_and(|h| h.id < 0x0100_0000);
        let ipv6 = remule_net::unmap(SocketAddr::new(p.ip, 0)).is_ipv6();
        self.traffic.add(p.connection, low_ids, ipv6, n);
        // Credits by the hello's hash (none without one).
        if let Some(c) = self.credits.as_mut() {
            let who = p.session.peer().map_or(p.user_hash, |h| h.user_hash);
            c.add_uploaded(&who, n, unix_now());
        }
        if let Some(QueueAction::TakeSlot(_)) = self.queue.sent(&p.user_hash, n, now) {
            send.push(p.session.end_slot());
            if let Some(r) = &self.reads {
                r.cancel(conn);
            }
            return (send, true);
        }
        (send, false)
    }

    /// Check a shared file again every `days` (`SharedFileReverifyDays`, 0
    /// for never) when it is asked for; `verifying` is set while a check
    /// runs (by us when we ask, cleared by the application at its end).
    pub fn set_reverify(&mut self, days: u32, verifying: Arc<std::sync::atomic::AtomicBool>) {
        self.reverify_days = days;
        self.verifying = verifying;
    }

    /// `MaybeScheduleVerification`: `file` is asked for; a check of it, if
    /// due and none runs.
    fn maybe_reverify(&mut self, file: Md4Hash, verified: u32, now: Instant) -> Option<Action> {
        use std::sync::atomic::Ordering;
        let uptime = now.saturating_duration_since(self.started).as_millis() as u64;
        let schedule = self.schedules.entry(file).or_default();
        if !schedule.is_due(self.reverify_days, verified, u64::from(unix_now()), uptime) {
            return None;
        }
        // `AddTaskIfNoneOfType`: one check at a time.
        if self.verifying.swap(true, Ordering::SeqCst) {
            return None;
        }
        schedule.on_queued(uptime);
        Some(Action::Report(Report::VerifyDue(file)))
    }

    /// `SharedFileReverifyDays` changed (0: off): the files' schedules
    /// stay, as aMule's do.
    pub fn set_reverify_days(&mut self, days: u32) {
        self.reverify_days = days;
    }

    /// `UpdateClientMeta(true)`: what a peer's hello on `conn` tells, for
    /// its credits' metadata (its history), a session counted; the
    /// downloader, which knows whether `conn` is obfuscated, records it.
    fn record_meta(&self, conn: ConnId, hello: &Hello, ip: IpAddr) -> Option<Action> {
        self.credits.as_ref()?;
        Some(Action::Report(Report::PeerMet {
            user: hello.user_hash,
            meta: crate::credits::MetaUpdate::from_hello(hello, ip, 0),
            count_session: true,
            conn,
        }))
    }

    /// Share the client's ban list.
    pub fn set_bans(&mut self, bans: Arc<BanList>) {
        self.bans = bans;
    }

    /// The peers we download from now, by user hash.
    pub fn set_downloading(&mut self, peers: HashSet<Md4Hash>) {
        self.downloading = peers;
    }

    /// The download side's Kad buddy routes, by user hash, with the file
    /// each is a source of ([`crate::download_queue::DownloadQueue::buddy_routes`]).
    pub fn set_buddy_routes(
        &mut self,
        routes: HashMap<Md4Hash, (crate::download_queue::BuddyRoute, Md4Hash)>,
    ) {
        self.buddy_routes = routes;
    }

    /// `CheckForAggressive`, then `IsBanned`: an upload request from
    /// `user` at `ip`. `true` when it is (now) banned: it is not answered,
    /// and leaves the queue.
    /// An IPv6 sender is banned by its address too (aMule-org #2430), and
    /// a ban is read under the IPv6 the peer advertised in its own hello
    /// as well (#2589); only the live address is ever banned.
    fn banned_for_asking(&mut self, user: Md4Hash, ip: IpAddr, now: Instant) -> bool {
        let advertised = self.queue.hello_of(&user).and_then(|h| h.ipv6);
        let banned = self.bans.is_banned(ip, now)
            || advertised.is_some_and(|v6| self.bans.is_banned(v6, now));
        let evil = self.aggressive.entry(user).or_default().request(now);
        // Spared when we download from it, known by its hello's hash (the
        // queue's key is its address for a peer with no hash).
        let real = self
            .peers
            .values()
            .find(|p| p.user_hash == user)
            .and_then(|p| p.session.peer())
            .map_or(user, |h| h.user_hash);
        if evil && !banned && !self.downloading.contains(&real) {
            self.bans.ban(ip, now);
            self.queue.remove(&user);
            return true;
        }
        if banned {
            self.queue.remove(&user);
        }
        banned
    }

    pub fn shares(&self) -> &Arc<Mutex<SharedFiles>> {
        &self.shares
    }

    pub fn queue(&self) -> &UploadQueue {
        &self.queue
    }

    pub fn queue_mut(&mut self) -> &mut UploadQueue {
        &mut self.queue
    }

    /// How long a connection without a slot may stay silent
    /// ([`CONNECTION_TIMEOUT`] by default).
    pub fn set_idle_timeout(&mut self, t: Duration) {
        self.idle_timeout = t;
    }

    pub fn credits(&self) -> Option<&Credits> {
        self.credits.as_ref()
    }

    pub fn credits_mut(&mut self) -> Option<&mut Credits> {
        self.credits.as_mut()
    }

    /// The server we are logged in to (none: not logged in).
    pub fn set_server(&mut self, server: Option<SocketAddr>) {
        self.server = server;
    }

    /// A server login gave us this ID: the hellos of upload connections from
    /// now on carry it.
    pub fn set_our_id(&mut self, id: u32) {
        self.ours.id = id;
    }

    /// Our buddy in our hellos, as [`crate::download_queue::DownloadQueue::set_hello_buddy`]
    /// gives it.
    pub fn set_hello_buddy(&mut self, buddy: Option<(u32, u16)>) {
        self.ours.buddy = buddy;
    }

    /// Our hellos' obfuscation bits, from now on.
    pub fn set_obfuscation(&mut self, o: crate::obfuscation::Obfuscation) {
        o.apply(&mut self.ours);
    }

    /// The Kad version our hellos give (`GetAdvertisedKadVersion`).
    pub fn set_kad_version(&mut self, version: u8) {
        if let Some(m) = self.ours.misc2.as_mut() {
            m.kad_version = version;
        }
    }

    /// Our nick, in the hellos from now on.
    pub fn set_nick(&mut self, nick: &str) {
        self.ours.name = Some(nick.to_string());
    }

    /// `CryptoAvailable`: as [`crate::download_queue::DownloadQueue::set_identity`].
    pub fn set_identity(&mut self, id: Option<Arc<Identity>>) {
        if let Some(m) = self.ours.misc1.as_mut() {
            m.secure_ident = if id.is_some() {
                ed2k_peer::MiscOptions1::amule().secure_ident
            } else {
                0
            };
        }
        self.identity = id;
    }

    /// Our TCP and client UDP ports in our hellos, those given.
    pub fn set_ports(&mut self, tcp: Option<u16>, udp: Option<u16>) {
        if let Some(p) = tcp {
            self.ours.port = p;
        }
        if let Some(p) = udp {
            self.ours.udp_port = p;
        }
    }

    /// `CT_MOD_MISCOPTIONS` in our hellos (none: not sent).
    pub fn set_mod_misc_options(&mut self, v: Option<u32>) {
        self.ours.mod_misc_options = v;
    }

    /// The IPv6 our hellos carry; none withdraws it. A new one is told
    /// (`OP_CHANGE_CLIENT_IP`) to each peer connected now that said hello
    /// with an IPv6, once per address (aMule-org #1901).
    pub fn set_our_ipv6(&mut self, ipv6: Option<std::net::Ipv6Addr>) -> Vec<Action> {
        self.ours.ipv6 = ipv6;
        let Some(a) = ipv6.filter(|a| self.ipv6_told != Some(*a)) else {
            return Vec::new();
        };
        self.ipv6_told = Some(a);
        self.peers
            .iter()
            .filter(|(_, p)| p.session.peer().is_some_and(|h| h.ipv6.is_some()))
            .map(|(&conn, _)| Action::Send {
                conn,
                packets: vec![ed2k_peer::packets::change_client_ip(a)],
            })
            .collect()
    }

    /// Whether we dial IPv6: a peer's advertised IPv6 is dialled then
    /// (`GetDialAddress`, aMule-org #1872, #1940).
    pub fn set_dial_ipv6(&mut self, on: bool) {
        self.dial_v6 = on;
    }

    /// The IPv6 a waiting or called-back peer is dialled at
    /// (`GetDialAddress`, aMule-org #1872, #1940): the global one its hello
    /// advertised (`CT_MOD_IP_V6`), at its TCP port, while we dial IPv6;
    /// not ours, not on our /64, not one that went unanswered. A LowID with
    /// one is dialled there when its turn comes, not asked to call.
    fn advertised_dial(&self, user: &Md4Hash) -> Option<SocketAddr> {
        if !self.dial_v6 || self.v6_unanswered.contains(user) {
            return None;
        }
        let h = self.queue.hello_of(user)?;
        let v6 = h
            .ipv6
            .filter(|v6| crate::download_queue::is_global_ipv6(*v6))?;
        if h.port == 0
            || self
                .ours
                .ipv6
                .is_some_and(|our| our.octets()[..8] == v6.octets()[..8])
        {
            return None;
        }
        Some(SocketAddr::from((v6, h.port)))
    }

    /// Our Kad UDP port in our hellos (0: Kad not connected).
    pub fn set_kad_port(&mut self, port: u16) {
        self.ours.kad_port = port;
    }

    /// Our friends, from now on.
    pub fn set_friends(&mut self, friends: crate::friends::Friends) {
        self.friends = friends;
    }

    /// `SeeShare`: who may see our shared files ([`SEE_SHARES_EVERYBODY`],
    /// friends, [`SEE_SHARES_NOBODY`]), and our hellos' "no view shared
    /// files" bit from now on.
    pub fn set_see_shares(&mut self, who: u8) {
        self.see_shares = who;
        see_shares_hello(&mut self.ours, who);
    }

    /// `ProofOfHash`: whether a peer is the client whose user hash it
    /// uses. Anyone can send a hash; once we have the client's key, only
    /// its signature proves it (aMule-org #3020).
    fn hash_proof(&self, p: &Peer) -> HashProof {
        let hash = p.session.peer().map_or(p.user_hash, |h| h.user_hash);
        let key_known = self
            .credits
            .as_ref()
            .is_some_and(|c| c.public_key(&hash).is_some());
        if !key_known || p.ident == IdentState::Identified {
            HashProof::Given
        } else if p.ident_due {
            HashProof::Pending
        } else {
            HashProof::Missing
        }
    }

    /// `HasProvenFriendSlot`: a friend slot, for the friend itself.
    fn friend_slot(&self, p: &Peer) -> bool {
        let Some(hello) = p.session.peer() else {
            return false;
        };
        let slot = match p.ip {
            IpAddr::V4(v4) => self
                .friends
                .has_friend_slot(hello.user_hash, v4, hello.port),
            IpAddr::V6(_) => false,
        };
        slot && self.hash_proof(p) == HashProof::Given
    }

    /// aMule-org #3032: text for a friend whose key we have waits for its
    /// signature; another client can use its user hash.
    fn chat_waits(&self, p: &Peer) -> bool {
        let Some(hello) = p.session.peer() else {
            return false;
        };
        let friend = match p.ip {
            IpAddr::V4(v4) => self.friends.is_friend(hello.user_hash, v4, hello.port),
            IpAddr::V6(_) => false,
        };
        friend && self.hash_proof(p) != HashProof::Given
    }

    /// `MaySeeSharesOnceProven`: a request for our shares from a friend
    /// whose signature is on its way waits for it.
    fn browse_waits(&self, conn: ConnId, packet: &Packet) -> bool {
        use ed2k_types::ed2k::client_tcp::Standard;
        let Some(p) = self.peers.get(&conn) else {
            return false;
        };
        let Some(hello) = p.session.peer() else {
            return false;
        };
        let browse = packet.protocol == ed2k_types::Protocol::Edonkey as u8
            && matches!(
                Standard::try_from(packet.opcode),
                Ok(Standard::AskSharedFiles
                    | Standard::AskSharedDirs
                    | Standard::AskSharedFilesDir)
            );
        let friend = match p.ip {
            IpAddr::V4(v4) => self.friends.is_friend(hello.user_hash, v4, hello.port),
            IpAddr::V6(_) => false,
        };
        browse
            && self.see_shares == SEE_SHARES_FRIENDS
            && friend
            && self.hash_proof(p) == HashProof::Pending
    }

    /// `OP_ASKSHAREDFILES`, `OP_ASKSHAREDDIRS`, `OP_ASKSHAREDFILESDIR`
    /// (`CClientTCPSocket::ProcessPacket`): a banned peer gets nothing; one
    /// that may see our shares (everybody, or a friend with `SeeShare` at
    /// friends) gets the list of every shared file, of the shared folders
    /// by their public names, or of the files in one of them; any other
    /// `OP_ASKSHAREDDENIEDANS`. `None` for anything else.
    fn browse_answer(
        &self,
        conn: ConnId,
        packet: &Packet,
        log: &mut Vec<String>,
    ) -> Option<Option<Packet>> {
        use ed2k_types::ed2k::client_tcp::Standard;
        if packet.protocol != ed2k_types::Protocol::Edonkey as u8 {
            return None;
        }
        let op = Standard::try_from(packet.opcode).ok()?;
        if !matches!(
            op,
            Standard::AskSharedFiles | Standard::AskSharedDirs | Standard::AskSharedFilesDir
        ) {
            return None;
        }
        let p = self.peers.get(&conn)?;
        let now = Instant::now();
        let advertised = p.session.peer().and_then(|h| h.ipv6);
        if self.bans.is_banned(p.ip, now)
            || advertised.is_some_and(|v6| self.bans.is_banned(v6, now))
        {
            return Some(None);
        }
        let hello = p.session.peer()?;
        let unicode = hello.misc1.is_some_and(|m| m.unicode);
        // What aMule logs of each: who asked (its nick and hybrid ID) and
        // whether it may.
        let who = format!(
            "User {} ({})",
            hello.name.as_deref().unwrap_or(""),
            user_id_hybrid(hello.id, p.ip)
        );
        let asked_dir = (op == Standard::AskSharedFilesDir)
            .then(|| packets::parse_ask_shared_files_dir(&packet.payload, unicode))
            .flatten()
            .unwrap_or_default();
        // `vsfaFriends`: a friend may too.
        let friend = match p.ip {
            IpAddr::V4(v4) => self.friends.is_friend(hello.user_hash, v4, hello.port),
            IpAddr::V6(_) => false,
        } && self.hash_proof(p) == HashProof::Given;
        let allowed = self.see_shares == SEE_SHARES_EVERYBODY
            || (self.see_shares == SEE_SHARES_FRIENDS && friend);
        log.push(match (op, allowed) {
            (Standard::AskSharedFiles, true) => {
                format!("{who} requested your sharedfiles-list -> Accepted")
            }
            (Standard::AskSharedFiles, false) => {
                format!("{who} requested your sharedfiles-list -> Denied")
            }
            (Standard::AskSharedDirs, true) => {
                format!("{who} requested your shareddirectories-list -> Accepted")
            }
            (Standard::AskSharedDirs, false) => {
                format!("{who} requested your shareddirectories-list -> Denied")
            }
            (_, true) => format!(
                "{who} requested your sharedfiles-list for directory '{asked_dir}' -> accepted"
            ),
            (_, false) => format!(
                "{who} requested your sharedfiles-list for directory '{asked_dir}' -> denied"
            ),
        });
        if !allowed {
            return Some(Some(packets::ask_shared_denied()));
        }
        let large = hello.misc2.unwrap_or_default().large_files;
        // `new_ed2k`: every client speaking the eMule protocol now.
        let new_tags = hello.misc1.is_some();
        // Our address only with a HighID (`IsConnected() && !IsFirewalled()`).
        let ours = (self.ours.id >= 0x0100_0000).then_some((self.ours.id, self.ours.port));
        let browsed = |files: Vec<(&ed2k_formats::known_met::KnownFile, &std::path::Path)>| {
            files
                .into_iter()
                .map(|(f, _)| packets::BrowsedFile {
                    hash: f.hash,
                    name: f.name.clone(),
                    size: f.size,
                    file_type: ed2k_types::tags::FileType::of_name(&f.name),
                    media: f.media(),
                })
                .collect::<Vec<_>>()
        };
        let s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
        // The downloads with parts to give, listed as aMule lists its part
        // files.
        let partial: Vec<packets::BrowsedFile> = s
            .partials()
            .map(|p| packets::BrowsedFile {
                hash: p.info.hash,
                name: p.info.name.clone(),
                size: p.info.size,
                file_type: ed2k_types::tags::FileType::of_name(&p.info.name),
                media: Default::default(),
            })
            .collect();
        Some(Some(match op {
            Standard::AskSharedFiles => {
                let mut all = browsed(s.files());
                all.extend(partial.iter().filter(|p| s.get(&p.hash).is_none()).cloned());
                packets::ask_shared_files_answer(&all, ours, large, unicode, new_tags)
            }
            // `SendSharedDirectories`
            Standard::AskSharedDirs => {
                let names: Vec<String> = s.public_dirs().into_iter().map(|(n, _)| n).collect();
                packets::ask_shared_dirs_answer(&names, unicode)
            }
            // `SendSharedFilesOfDirectory`: the files directly in the folder
            // of that public name, the downloads for the incomplete files,
            // none for an unknown name.
            _ => {
                let dir = packets::parse_ask_shared_files_dir(&packet.payload, unicode)?;
                let files = if dir == packets::INCOMPLETE_SHARED_FILES {
                    partial
                } else {
                    match s.public_dirs().into_iter().find(|(n, _)| *n == dir) {
                        Some((_, path)) => browsed(s.files_in(&path)),
                        None => Vec::new(),
                    }
                };
                packets::ask_shared_files_dir_answer(&dir, &files, ours, large, unicode, new_tags)
            }
        }))
    }

    /// Bytes uploaded since start.
    pub fn sent_total(&self) -> u64 {
        self.sent_total
    }

    /// The payload sent, by connection.
    pub fn traffic(&self) -> crate::statistics::SessionTraffic {
        self.traffic
    }

    /// Whether `conn` is one of ours.
    pub fn owns(&self, conn: ConnId) -> bool {
        self.peers.contains_key(&conn)
    }

    /// The connection route of the peer on `conn`: a stream a rendezvous
    /// brought, not one that came unasked.
    pub fn set_connection(&mut self, conn: ConnId, route: u8) {
        if let Some(p) = self.peers.get_mut(&conn) {
            p.connection = route;
        }
    }

    /// A NAT-T dial of ours came up over QUIC: its connection route says
    /// so, not uTP.
    pub fn over_quic(&mut self, conn: ConnId) {
        use crate::download_queue::connection_route as r;
        if let Some(p) = self.peers.get_mut(&conn) {
            p.connection = (p.connection & !r::TRANSPORT_MASK) | r::QUIC;
        }
    }

    /// The hello of the peer on `conn`, once it said it.
    pub fn peer_hello(&self, conn: ConnId) -> Option<&Hello> {
        self.peers.get(&conn)?.session.peer()
    }

    /// The peers connected under `user_hash`: each one's address, the TCP
    /// port its hello gave, and whether it proved the hash its own
    /// (`IS_IDENTIFIED`, secure identification).
    pub fn connected_as(&self, user_hash: &Md4Hash) -> Vec<(IpAddr, u16, bool)> {
        self.peers
            .values()
            // A dial of ours its hello has not answered yet is no client
            // connected: its hash is only the one we expect. (In a NAT
            // callback both sides dial: the peer's stream must not be
            // refused for ours, which the peer may already have given up.)
            .filter(|p| p.user_hash == *user_hash && p.session.peer().is_some())
            .map(|p| {
                (
                    p.ip,
                    p.session.peer().map_or(0, |h| h.port),
                    p.ident == IdentState::Identified,
                )
            })
            .collect()
    }

    /// The key a peer has in the upload queue (and its callbacks): its user
    /// hash; for one with no identity (`!HasValidHash`: zeros, or the bare
    /// eMule marker), its address and port, so that two such peers are two
    /// clients (aMule-org #2797 keeps one waiting entry per client object).
    pub(crate) fn queue_key(hello: &Hello, ip: IpAddr) -> Md4Hash {
        if !hello.user_hash.is_bad_user_hash() {
            return hello.user_hash;
        }
        let mut k = [0xA5u8; 16];
        let octets = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };
        // An MD4 of where it is: never a bad hash, as near never a real one.
        use md4::{Digest, Md4};
        let mut d = Md4::new();
        d.update(b"remule: no user hash");
        d.update(octets);
        d.update(hello.port.to_le_bytes());
        k.copy_from_slice(&d.finalize());
        if Md4Hash(k).is_bad_user_hash() {
            k[0] = 1;
        }
        Md4Hash(k)
    }

    /// A peer connected to us and said hello, and it is not a source of
    /// ours calling back: answer it and serve it.
    pub fn accept(&mut self, conn: ConnId, hello: Hello, ip: IpAddr, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        let real_hash = hello.user_hash;
        let user_hash = Self::queue_key(&hello, ip);
        let Ok((mut session, output)) = UploadSession::accepted(self.ours.clone(), hello) else {
            out.push(Action::Close { conn });
            return out;
        };
        let mut send = output.send;
        if let Some(peer) = session.peer().cloned() {
            self.remember_callback(&peer, ip);
            out.extend(self.record_meta(conn, &peer, ip));
            // `AddServersFromClient`: the server it says it is on.
            if let Some(server) = peer.server {
                out.push(Action::Report(Report::PeerServer(server)));
            }
            out.extend(peer_hello(&peer, ip));
        }
        let mut ident_due = false;
        if let Some(cfg) = self.ident_config(&real_hash, ip) {
            let start = session
                .start_secure_ident(cfg, challenge(now, &real_hash))
                .send;
            ident_due = !start.is_empty();
            send.extend(start);
        }
        self.peers.insert(
            conn,
            Peer {
                session,
                user_hash,
                ip,
                ident: IdentState::NotAvailable,
                ident_due,
                browse_waiting: Vec::new(),
                last_seen: now,
                hello: None,
                up_parts: None,
                up_complete_sources: 0,
                browse: None,
                chat_out: Vec::new(),
                v6_dial: false,
                given_up: None,
                connection: crate::download_queue::connection_route::INBOUND,
            },
        );
        self.queue.set_connected(&user_hash, true);
        if !send.is_empty() {
            out.push(Action::Send {
                conn,
                packets: send,
            });
        }
        out
    }

    /// The peers with an upload slot, with what their hello and their
    /// credits tell (`GetUploadingList` and each client's details).
    pub fn uploads(&self) -> Vec<UploadView> {
        self.queue
            .slots()
            .into_iter()
            .map(|slot| self.view_of(slot, false))
            .collect()
    }

    /// The peers waiting in the queue (`GetWaitingList`), told as
    /// [`uploads`](Self::uploads) tells the slots, with `on_queue` set; a
    /// peer away from us by the hello it last sent.
    pub fn waiting(&self, now: Instant) -> Vec<UploadView> {
        self.queue
            .waiting(now)
            .into_iter()
            .map(|w| {
                let slot = crate::upload_queue::SlotView {
                    user_hash: w.user_hash,
                    ip: w.ip,
                    file: w.file,
                    started: w.wait_start,
                    sent: 0,
                };
                let mut v = self.view_of(slot, true);
                (v.rank, v.score) = (w.rank, w.score);
                v
            })
            .collect()
    }

    fn view_of(&self, slot: crate::upload_queue::SlotView, on_queue: bool) -> UploadView {
        let found = self
            .peers
            .iter()
            .find(|(_, p)| p.user_hash == slot.user_hash);
        let (conn, peer) = (found.map(|(c, _)| *c), found.map(|(_, p)| p));
        let credits = self.credits.as_ref().and_then(|c| c.get(&slot.user_hash));
        UploadView {
            conn,
            wire_sent: None,
            hello: peer
                .and_then(|p| p.session.peer().cloned())
                .or_else(|| self.queue.hello_of(&slot.user_hash).cloned()),
            connected: peer.is_some(),
            ident: peer.map_or(IdentState::NotAvailable, |p| p.ident),
            uploaded_total: credits.map_or(0, |c| c.uploaded),
            downloaded_total: credits.map_or(0, |c| c.downloaded),
            on_queue,
            rank: 0,
            score: 0,
            obfuscated: false,
            os_info: peer.and_then(|p| p.session.peer_os()).map(str::to_owned),
            up_complete_sources: peer.map_or(0, |p| p.up_complete_sources),
            connection_route: peer.map_or(0, |p| p.connection),
            up_parts: {
                let size = self
                    .shares
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&slot.file)
                    .map(|(f, _)| f.size);
                match (peer.and_then(|p| p.up_parts.as_ref()), size) {
                    (Some(parts), Some(size)) => {
                        let n = ed2k_peer::part_status::part_count(size) as usize;
                        match parts {
                            ed2k_peer::PartStatus::Complete => Some(vec![true; n]),
                            ed2k_peer::PartStatus::Parts(v) if v.len() == n => Some(v.clone()),
                            ed2k_peer::PartStatus::Parts(_) => None,
                        }
                    }
                    _ => None,
                }
            },
            credit_ratio: ed2k_crypto::credits::credit_ratio(
                credits.map_or(0, |c| c.downloaded),
                credits.map_or(0, |c| c.uploaded),
            ),
            slot,
        }
    }

    /// What secure identification needs, when we have a key.
    fn ident_config(&self, user_hash: &Md4Hash, ip: IpAddr) -> Option<IdentConfig> {
        Some(IdentConfig {
            ours: self.identity.clone()?,
            stored_key: self.credits.as_ref().and_then(|c| c.public_key(user_hash)),
            peer_ip: match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            },
            our_id: self.ours.id,
            our_public_ip: None,
        })
    }

    /// Note where a HighID peer listens, to call it back when its turn
    /// comes; obfuscated when it supports it and either side asks for it.
    fn remember_callback(&mut self, hello: &Hello, ip: IpAddr) {
        if hello.id < 0x0100_0000 || hello.port == 0 || ip.is_unspecified() {
            return;
        }
        let obfuscate = self.obfuscate_for(hello);
        self.callbacks.insert(
            Self::queue_key(hello, ip),
            Callback {
                addr: SocketAddr::new(ip, hello.port),
                obfuscate,
            },
        );
    }

    /// Whether to obfuscate what we send this peer, over TCP or UDP: it
    /// supports it and either side asks for it.
    fn obfuscate_for(&self, hello: &Hello) -> bool {
        let theirs = hello.misc2.unwrap_or_default();
        let ours = self.ours.misc2.unwrap_or_default();
        ours.supports_crypt
            && theirs.supports_crypt
            && (theirs.requests_crypt || ours.requests_crypt)
    }

    /// A callback connection of ours is up: say hello.
    pub fn connected(&mut self, conn: ConnId, now: Instant) -> Vec<Action> {
        let Some(p) = self.peers.get_mut(&conn) else {
            return Vec::new();
        };
        p.last_seen = now;
        match p.hello.take() {
            Some(hello) => vec![Action::Send {
                conn,
                packets: vec![hello],
            }],
            None => Vec::new(),
        }
    }

    /// A packet from one of our peers.
    pub fn packet(&mut self, conn: ConnId, packet: Packet, now: Instant) -> Vec<Action> {
        let Some(p) = self.peers.get_mut(&conn) else {
            return Vec::new();
        };
        p.last_seen = now;
        let parsed = match PeerPacket::parse(packet, p.session.parse_context()) {
            Ok(x) => x,
            Err(_) => return self.drop_peer(conn, true),
        };
        if let PeerPacket::PublicIpReq = parsed {
            return public_ip_answer(conn, p.ip);
        }
        let shares = self.shares.clone();
        let output = {
            let s = shares.lock().unwrap_or_else(|e| e.into_inner());
            p.session.handle(parsed, &*s)
        };
        self.handle_output(conn, output, now)
    }

    /// `OP_REASKFILEPING` from `from` (decrypted), as
    /// `CClientUDPSocket::ProcessPacket` answers it: `OP_FILENOTFOUND` for a
    /// file we do not share, `OP_REASKACK` with its rank to a peer waiting
    /// for that file, `OP_QUEUEFULL` to a stranger when the queue nearly is.
    /// Answers to a peer we know go obfuscated when it wants that.
    pub fn udp_reask(
        &mut self,
        from: impl Into<std::net::SocketAddr>,
        datagram: &[u8],
        now: Instant,
    ) -> Vec<Action> {
        let from: std::net::SocketAddr = from.into();
        let Ok(UdpPacket::ReaskFilePing { file, .. }) = UdpPacket::parse(datagram, None) else {
            return Vec::new();
        };
        let ip = from.ip();
        let required = self.ours.misc2.is_some_and(|m| m.requires_crypt);
        let info = {
            let s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
            s.shared(&file)
        };
        let send = |packet: UdpPacket, version: u8, crypt: Option<Md4Hash>| match from {
            std::net::SocketAddr::V4(to) => vec![Action::SendUdp(UdpOut {
                to,
                payload: packet.to_datagram(version),
                obfuscate_for: crypt,
            })],
            // Over IPv6 the answer is keyed or not sent under "require
            // obfuscation" (aMule-org #2804).
            std::net::SocketAddr::V6(_) if crypt.is_none() && required => Vec::new(),
            std::net::SocketAddr::V6(to) => {
                vec![Action::SendUdp6(crate::download_queue::UdpOut6 {
                    to,
                    payload: packet.to_datagram(version),
                    obfuscate_for: crypt,
                })]
            }
        };
        let Some(info) = info else {
            let crypt = match self.queue.udp_reask(ip, from.port(), file, now) {
                UdpReask::OtherFile { user, crypt_udp } => crypt_udp.then_some(user),
                _ => None,
            };
            return send(UdpPacket::FileNotFound, 0, crypt);
        };
        match self.queue.udp_reask(ip, from.port(), file, now) {
            UdpReask::Waiting { user, .. } if self.banned_for_asking(user, ip, now) => Vec::new(),
            UdpReask::Waiting {
                user,
                rank,
                udp_version,
                crypt_udp,
            } => {
                // The rest of the ping (its parts, its complete sources)
                // feeds aMule's statistics only; it is read to check it.
                if UdpPacket::parse(datagram, Some(udp_version)).is_err() {
                    return Vec::new();
                }
                let parts = match info.parts {
                    PartStatus::Complete => None,
                    p => Some(p),
                };
                send(
                    UdpPacket::ReaskAck { parts, rank },
                    udp_version,
                    crypt_udp.then_some(user),
                )
            }
            UdpReask::Unknown { queue_full: true } => send(UdpPacket::QueueFull, 0, None),
            UdpReask::Unknown { queue_full: false }
            | UdpReask::OtherFile { .. }
            | UdpReask::Ambiguous => Vec::new(),
        }
    }

    fn handle_output(&mut self, conn: ConnId, output: Output, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        let mut send = output.send;
        let mut close = false;
        for e in output.events {
            let Some(p) = self.peers.get_mut(&conn) else {
                break;
            };
            match e {
                Event::UploadRequested(file) => {
                    let (user, ip) = (p.user_hash, p.ip);
                    if self.banned_for_asking(user, ip, now) {
                        continue;
                    }
                    let Some(p) = self.peers.get_mut(&conn) else {
                        break;
                    };
                    let (prio, auto) = {
                        let s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
                        s.get(&file)
                            .map_or((1, true), |(f, _)| (f.up_priority, f.auto_priority))
                    };
                    let crypto = self.identity.is_some();
                    let ratio = self
                        .credits
                        .as_ref()
                        .map_or(1.0, |c| c.score_ratio(&p.user_hash, p.ident, crypto));
                    let hello = p.session.peer().cloned();
                    let crypt_udp = hello.as_ref().is_some_and(|h| self.obfuscate_for(h));
                    let friend_slot = self.peers.get(&conn).is_some_and(|p| self.friend_slot(p));
                    let Some(p) = self.peers.get_mut(&conn) else {
                        break;
                    };
                    let asker = Asker {
                        user_hash: p.user_hash,
                        ip: p.ip,
                        low_id: hello.as_ref().is_some_and(|h| h.id < 0x0100_0000),
                        score_ratio: ratio,
                        old_emule: false,
                        udp_port: hello.as_ref().map_or(0, |h| h.udp_port),
                        udp_version: hello
                            .as_ref()
                            .and_then(|h| h.misc1)
                            .map_or(0, |m| m.udp_version),
                        crypt_udp,
                        friend_slot,
                        hello,
                    };
                    let had_slot = self.queue.has_slot(&p.user_hash);
                    let answer = self.queue.request(asker, file, prio, auto, self.rate, now);
                    {
                        // `AddClientToQueue`'s `AddRequest`, and
                        // `AddUpNextClient`'s `AddAccepted` for a new slot.
                        let mut s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
                        if answer != Answer::Refused {
                            s.add_request(&file);
                        }
                        if answer == Answer::Slot && !had_slot {
                            s.add_accepted(&file);
                        }
                    }
                    match answer {
                        Answer::Slot => {
                            send.push(p.session.accept());
                            p.given_up = None;
                            // Its other streams' transfers end: the peer
                            // asks on this one now.
                            let user = p.user_hash;
                            for (&c, o) in self.peers.iter_mut() {
                                if c != conn
                                    && o.user_hash == user
                                    && o.session.state() == UploadState::Uploading
                                {
                                    o.session.detach();
                                    o.given_up = Some(now);
                                    if let Some(r) = &self.reads {
                                        r.cancel(c);
                                    }
                                }
                            }
                            let Some(p) = self.peers.get_mut(&conn) else {
                                break;
                            };
                            out.push(Action::Report(Report::UploadStarted {
                                user: p.user_hash,
                                file,
                            }));
                        }
                        Answer::Queued(r) => send.push(p.session.queue_rank(r)),
                        Answer::Refused => {}
                    }
                }
                Event::BlocksRequested { hash, blocks } => {
                    // `AddReqBlock`: a due check of the file, asked for
                    // as it is uploaded.
                    let verified = self
                        .shares
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&hash)
                        .map(|(f, _)| f.verify_date);
                    if let Some(v) = verified {
                        out.extend(self.maybe_reverify(hash, v, now));
                    }
                    if !self.peers.contains_key(&conn) {
                        break;
                    }
                    for b in blocks {
                        // With the pool: prepared here, read there
                        // (aMule-org #2067); the shares are not held
                        // over a read.
                        let read = {
                            let s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
                            match &self.reads {
                                Some(_) => s.block_path(&hash, &b).map(Err),
                                None => s.read_block(&hash, b.clone()).map(Ok),
                            }
                        };
                        let Some(p) = self.peers.get_mut(&conn) else {
                            break;
                        };
                        let data = match read {
                            Ok(Ok(d)) => d,
                            Ok(Err(path)) => {
                                if let Some(r) = &self.reads {
                                    r.submit(crate::read_pool::Job {
                                        conn,
                                        client: p.user_hash,
                                        file: hash,
                                        path,
                                        range: b,
                                    });
                                }
                                continue;
                            }
                            // A download completing, its parts not yet
                            // shared as the whole file (`SuspendUpload`):
                            // back in the queue until it is. A file gone
                            // from disk, or a download cancelled, ends the
                            // slot as any read error does.
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                if self.queue.suspend(&p.user_hash, now) {
                                    send.push(p.session.end_slot());
                                } else {
                                    close = true;
                                }
                                break;
                            }
                            // A read error ends the slot (`m_bIOError`).
                            Err(_) => {
                                close = true;
                                break;
                            }
                        };
                        let (packets, ended) = self.deliver_block(conn, hash, b, &data, now);
                        send.extend(packets);
                        if ended {
                            break;
                        }
                    }
                }
                Event::UploadEnded => {
                    self.queue.ended_at(&p.user_hash, now);
                }
                // Each answer reads a hash set from disk: repeats count as
                // aggressive, as upload requests do (`OP_AICHREQUEST`).
                Event::AichRequested { hash, part, root } => {
                    let (user, ip) = (p.user_hash, p.ip);
                    if self.banned_for_asking(user, ip, now) {
                        continue;
                    }
                    send.push(self.aich_answer(hash, part, root));
                }
                Event::Identified(r) => {
                    let p = self.peers.get_mut(&conn).unwrap();
                    p.ident = match &r {
                        IdentResult::Passed { key } => {
                            let ok = self
                                .credits
                                .as_mut()
                                .is_none_or(|c| c.set_public_key(&p.user_hash, key, unix_now()));
                            if ok {
                                IdentState::Identified
                            } else {
                                IdentState::BadGuy
                            }
                        }
                        IdentResult::Failed => IdentState::Failed,
                    };
                    p.ident_due = false;
                    // Our text for it: sent once it proved who it is, else
                    // not at all (aMule-org #3032).
                    let text = std::mem::take(&mut p.chat_out);
                    if !text.is_empty() {
                        let user = p.user_hash;
                        if p.ident == IdentState::Identified {
                            let unicode = p
                                .session
                                .peer()
                                .and_then(|h| h.misc1)
                                .is_some_and(|m| m.unicode);
                            send.extend(
                                text.iter().map(|t| crate::chat::message_packet(t, unicode)),
                            );
                        } else {
                            out.push(Action::Report(Report::Log(format!(
                                "{} message(s) to {user} not sent: it did not prove who it is",
                                text.len()
                            ))));
                        }
                    }
                    let p = self.peers.get_mut(&conn).unwrap();
                    let waiting = std::mem::take(&mut p.browse_waiting);
                    let mut log = Vec::new();
                    for pk in waiting {
                        send.extend(self.browse_answer(conn, &pk, &mut log).flatten());
                    }
                    out.extend(log.into_iter().map(|l| Action::Report(Report::Log(l))));
                    // The friend slot, now that it proved who it is.
                    if let Some(p) = self.peers.get(&conn) {
                        let slot = self.friend_slot(p);
                        let user = p.user_hash;
                        self.queue.set_friend_slot(&user, slot);
                    }
                }
                Event::CalledBack => {
                    let (user, ip) = (p.user_hash, p.ip);
                    let file = self.queue.slot_file(&user).unwrap_or(Md4Hash([0; 16]));
                    self.queue.set_connected(&user, true);
                    if let Some(cfg) = self.ident_config(&user, ip) {
                        let p = self.peers.get_mut(&conn).unwrap();
                        let start = p
                            .session
                            .start_secure_ident(cfg, challenge(now, &user))
                            .send;
                        p.ident_due |= !start.is_empty();
                        send.extend(start);
                    }
                    out.push(Action::Report(Report::UploadStarted { user, file }));
                }
                Event::Closed(_) => close = true,
                // A peer we connected to on request: now we know who it is.
                Event::Handshake(h) => {
                    let ip = p.ip;
                    // A LowID we dialled at its IPv6 for its turn: the
                    // queue gives it the slot now.
                    if p.v6_dial {
                        let user = p.user_hash;
                        self.queue.set_connected(&user, true);
                    }
                    if p.user_hash == Md4Hash([0; 16]) {
                        p.user_hash = Self::queue_key(&h, ip);
                        self.remember_callback(&h, ip);
                    }
                    out.extend(self.record_meta(conn, &h, ip));
                    if let Some(server) = h.server {
                        out.push(Action::Report(Report::PeerServer(server)));
                    }
                    out.extend(peer_hello(&h, ip));
                    // A browse of ours: now ask, its folders when it shares
                    // them by folder (`m_fSharedDirectories`), else every
                    // file at once.
                    let chat_waits = self.peers.get(&conn).is_some_and(|p| self.chat_waits(p));
                    if let Some(p) = self.peers.get_mut(&conn) {
                        // Chat messages of ours waiting for it; for a
                        // friend we have the key of, until it signs.
                        let unicode = h.misc1.is_some_and(|m| m.unicode);
                        if !chat_waits {
                            for text in p.chat_out.drain(..) {
                                send.push(crate::chat::message_packet(&text, unicode));
                            }
                        }
                        if let Some(b) = p.browse.as_mut().filter(|b| !b.asked) {
                            b.asked = true;
                            send.push(if h.is_emule() {
                                packets::ask_shared_dirs()
                            } else {
                                packets::ask_shared_files()
                            });
                        }
                    }
                }
                // `ProcessExtendedInfo`: what it has of the file.
                Event::FileRequested {
                    parts,
                    complete_sources,
                    ..
                } => {
                    if parts.is_some() {
                        p.up_parts = parts;
                    }
                    if let Some(n) = complete_sources {
                        p.up_complete_sources = n;
                    }
                }
                Event::Unhandled(packet) => {
                    if let ed2k_peer::PeerPacket::Other(pk) = *packet {
                        // A browse of ours answered: on to its folders, or
                        // done with it.
                        if let Some((asks, done)) = self.browse_step(conn, &pk) {
                            send.extend(asks);
                            if let Some(r) = done {
                                let reused = self
                                    .peers
                                    .get_mut(&conn)
                                    .and_then(|p| p.browse.take())
                                    .is_some_and(|b| b.reused);
                                out.push(Action::Report(r));
                                close |= !reused;
                            }
                            continue;
                        }
                        if self.browse_waits(conn, &pk) {
                            if let Some(p) = self.peers.get_mut(&conn) {
                                p.browse_waiting.push(pk);
                            }
                            continue;
                        }
                        let mut log = Vec::new();
                        if let Some(answer) = self.browse_answer(conn, &pk, &mut log) {
                            send.extend(answer);
                        }
                        out.extend(log.into_iter().map(|l| Action::Report(Report::Log(l))));
                    }
                }
                // `AnswerSourceRequest`: the sources are the download
                // side's.
                Event::SourcesRequested { hash, version, .. } => {
                    if let Some(p) = self.peers.get(&conn) {
                        let (m1, m2) = p
                            .session
                            .peer()
                            .map(|h| (h.misc1.unwrap_or_default(), h.misc2.unwrap_or_default()))
                            .unwrap_or_default();
                        let peer_mod_misc = p
                            .session
                            .peer()
                            .and_then(|h| h.mod_misc_options)
                            .unwrap_or(0);
                        // The download side refuses an SX1 request from a
                        // peer without SX1, and counts it (aMule-org #2500).
                        out.push(Action::Report(Report::SourcesWanted {
                            conn,
                            user: p.user_hash,
                            file: hash,
                            version,
                            peer_sx2: m2.source_exchange2,
                            peer_sx1: m1.source_exchange1_version,
                            peer_mod_misc,
                            up_parts: p.up_parts.clone(),
                        }));
                    }
                }
            }
        }
        if !send.is_empty() {
            out.push(Action::Send {
                conn,
                packets: send,
            });
        }
        if close {
            out.extend(self.drop_peer(conn, true));
        }
        out
    }

    /// `OP_AICHANSWER`: recovery data from the shared file's hash set, or
    /// a refusal.
    fn aich_answer(&self, hash: Md4Hash, part: u16, root: ed2k_types::AichHash) -> Packet {
        let s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
        let data = s.get(&hash).and_then(|(f, _)| {
            let set = s.aich_set(&hash)?;
            if set.root != root {
                return None;
            }
            AichTree::from_blocks(f.size, &set.block_hashes)?
                .part_recovery_data(u64::from(part) * PARTSIZE)
        });
        match data {
            Some(data) => packets::aich_answer(&AichRecovery {
                hash,
                part,
                root,
                data,
            }),
            None => packets::aich_answer_failed(hash),
        }
    }

    fn drop_peer(&mut self, conn: ConnId, close: bool) -> Vec<Action> {
        let mut out = Vec::new();
        if let Some(r) = &self.reads {
            r.cancel(conn);
        }
        if let Some(p) = self.peers.remove(&conn) {
            // It may have another connection (it called while we dialled).
            if !self.peers.values().any(|o| o.user_hash == p.user_hash) {
                self.queue.set_connected(&p.user_hash, false);
            }
            // A browse of ours still waiting fails with its connection: gone,
            // never made, refused, or closed for silence (`browse::Fail`).
            if let Some(b) = p.browse {
                out.push(Action::Report(Report::BrowseFailed {
                    id: b.id,
                    why: "the connection ended before its list came".into(),
                }));
            }
        }
        if close {
            out.push(Action::Close { conn });
        }
        out
    }

    /// `EC_OP_CLIENT_BAN` (`RemoveFromUploadQueue`, then `Ban`): `ip`
    /// banned for [`crate::bans::BAN_TIME`], as an automatic ban is. A
    /// slot held from there ends first, so the next in the queue gets it,
    /// and its connections are hung up, as a banned peer's are when it
    /// connects; one waiting in the queue leaves it when it next asks.
    pub fn ban(&mut self, ip: std::net::Ipv4Addr, now: Instant) -> Vec<Action> {
        self.bans.ban(ip, now);
        let at = IpAddr::V4(ip);
        for user in self.queue.users_at(&at) {
            self.queue.ended_at(&user, now);
        }
        let conns: Vec<ConnId> = self
            .peers
            .iter()
            .filter(|(_, p)| p.ip == at)
            .map(|(&c, _)| c)
            .collect();
        let mut out = Vec::new();
        for conn in conns {
            out.extend(self.drop_peer(conn, true));
        }
        out
    }

    /// `EC_OP_CLIENT_UNBAN` (`UnBan`): the ban on `ip` lifted, and the
    /// aggressiveness of the peers from there forgotten, so the next
    /// request does not ban them again. Nothing for an address that is
    /// not banned (an unban resets the upload state, which would end a
    /// slot held now). `true` when there was a ban to lift.
    pub fn unban(&mut self, ip: std::net::Ipv4Addr) -> bool {
        if !self.bans.unban(ip) {
            return false;
        }
        let at = IpAddr::V4(ip);
        let mut users = self.queue.users_at(&at);
        users.extend(
            self.peers
                .values()
                .filter(|p| p.ip == at)
                .map(|p| p.user_hash),
        );
        for user in users {
            if let Some(a) = self.aggressive.get_mut(&user) {
                a.reset();
            }
            // Lifted under the IPv6 it advertised as well (aMule-org #2589).
            if let Some(v6) = self.queue.hello_of(&user).and_then(|h| h.ipv6) {
                self.bans.unban(v6);
            }
        }
        true
    }

    /// The connection went (or never came): a browse still waiting fails.
    pub fn closed(&mut self, conn: ConnId) -> Vec<Action> {
        // Its advertised IPv6 brought no hello: reached the other way, at
        // the next tick, and from then on (aMule-org #1872, #1940).
        if let Some(p) = self
            .peers
            .get(&conn)
            .filter(|p| p.v6_dial && p.session.peer().is_none())
        {
            self.v6_unanswered.insert(p.user_hash);
            self.redial.push(p.user_hash);
        }
        // A slot held on a stream the peer gave up (both dialled in a NAT
        // callback, the peer keeping the other): moved to the one it kept,
        // the slot told again there, or the peer, waiting for it on that
        // stream, never asks for a block.
        let slot = self
            .peers
            .get(&conn)
            .filter(|p| p.session.state() == UploadState::Uploading)
            .map(|p| p.user_hash);
        let mut out = self.drop_peer(conn, false);
        if let Some(user) = slot {
            let kept = self
                .peers
                .iter_mut()
                .filter(|(_, p)| {
                    p.user_hash == user
                        && p.session.peer().is_some()
                        && !matches!(
                            p.session.state(),
                            UploadState::Closed | UploadState::Uploading
                        )
                })
                .max_by_key(|(_, p)| p.last_seen);
            if let Some((&other, p)) = kept {
                out.push(Action::Send {
                    conn: other,
                    packets: vec![p.session.accept()],
                });
            }
        }
        out
    }

    /// `SendChatMessage`: the message to the peer with this user hash, on
    /// the connection we have with it, else on one opened to `addr` and
    /// sent once it says hello. `None` when there is no way to reach it.
    pub fn chat(
        &mut self,
        user: Md4Hash,
        addr: Option<SocketAddrV4>,
        obfuscate: bool,
        text: &str,
        now: Instant,
        new_conn: &mut dyn FnMut() -> ConnId,
    ) -> Option<Vec<Action>> {
        let known = self
            .peers
            .iter()
            .find(|(_, p)| p.user_hash == user && !user.is_bad_user_hash())
            .map(|(&c, p)| (c, self.chat_waits(p)));
        if let Some((conn, waits)) = known {
            let p = self.peers.get_mut(&conn).unwrap();
            return Some(match p.session.peer().filter(|_| !waits) {
                Some(h) => vec![Action::Send {
                    conn,
                    packets: vec![crate::chat::message_packet(
                        text,
                        h.misc1.is_some_and(|m| m.unicode),
                    )],
                }],
                // Connecting: sent with the rest once it answers (a friend
                // we have the key of: once it signs).
                None => {
                    p.chat_out.push(text.to_owned());
                    Vec::new()
                }
            });
        }
        let addr = addr.filter(|a| !a.ip().is_unspecified() && a.port() != 0)?;
        let (session, hello) = UploadSession::connect_on_request(self.ours.clone()).ok()?;
        let conn = new_conn();
        self.peers.insert(
            conn,
            Peer {
                session,
                user_hash: user,
                ip: IpAddr::V4(*addr.ip()),
                ident: IdentState::NotAvailable,
                ident_due: false,
                browse_waiting: Vec::new(),
                last_seen: now,
                hello: Some(hello),
                up_parts: None,
                up_complete_sources: 0,
                browse: None,
                chat_out: vec![text.to_owned()],
                v6_dial: false,
                given_up: None,
                connection: crate::download_queue::connection_route::DIAL,
            },
        );
        Some(vec![Action::Connect {
            conn,
            addr: SocketAddr::V4(addr),
            obfuscate_for: obfuscate.then_some(user),
        }])
    }

    /// `RequestSharedFileList`: connect to the peer at `addr` (obfuscated
    /// for `user` when it takes that) and ask for its shared files once it
    /// answers our hello; the answer comes as [`Report::Browsed`] or
    /// [`Report::BrowseFailed`], under `id`.
    pub fn browse(
        &mut self,
        id: u32,
        addr: SocketAddrV4,
        user: Option<Md4Hash>,
        obfuscate: bool,
        now: Instant,
        new_conn: &mut dyn FnMut() -> ConnId,
    ) -> Vec<Action> {
        // Already connected (aMule-org #1117): asked on that connection, not
        // a new one, which a LowID peer could not take; its ban checked
        // again, as a ban may have come since it connected.
        let open = user.and_then(|u| {
            self.peers
                .iter()
                .filter(|(_, p)| p.user_hash == u && p.browse.is_none())
                .max_by_key(|(_, p)| p.last_seen)
                .map(|(&c, _)| c)
        });
        if let Some(conn) = open {
            let p = &self.peers[&conn];
            if self.bans.is_banned(p.ip, now) {
                return vec![Action::Report(Report::BrowseFailed {
                    id,
                    why: "that peer is banned".into(),
                })];
            }
            let p = self.peers.get_mut(&conn).expect("found above");
            let hello = p.session.peer().cloned();
            p.browse = Some(BrowseState {
                id,
                asked: hello.is_some(),
                reused: true,
                dirs_left: None,
                files: Vec::new(),
            });
            // Asked once its hello is in, if it is not yet.
            return match hello {
                Some(h) => vec![Action::Send {
                    conn,
                    packets: vec![if h.is_emule() {
                        packets::ask_shared_dirs()
                    } else {
                        packets::ask_shared_files()
                    }],
                }],
                None => Vec::new(),
            };
        }
        let Ok((session, hello)) = UploadSession::connect_on_request(self.ours.clone()) else {
            return vec![Action::Report(Report::BrowseFailed {
                id,
                why: "no hello".into(),
            })];
        };
        let conn = new_conn();
        self.peers.insert(
            conn,
            Peer {
                session,
                // Known once it answers.
                user_hash: user.unwrap_or(Md4Hash([0; 16])),
                ip: IpAddr::V4(*addr.ip()),
                ident: IdentState::NotAvailable,
                ident_due: false,
                browse_waiting: Vec::new(),
                last_seen: now,
                hello: Some(hello),
                up_parts: None,
                up_complete_sources: 0,
                browse: Some(BrowseState {
                    id,
                    asked: false,
                    reused: false,
                    dirs_left: None,
                    files: Vec::new(),
                }),
                chat_out: Vec::new(),
                v6_dial: false,
                given_up: None,
                connection: crate::download_queue::connection_route::DIAL,
            },
        );
        vec![Action::Connect {
            conn,
            addr: SocketAddr::V4(addr),
            obfuscate_for: user.filter(|_| obfuscate),
        }]
    }

    /// A browse of ours answered (`ProcessSharedFileList` and the folder
    /// answers): the folders' files to ask for, and the report once the
    /// list is whole or refused. `None` for anything else.
    fn browse_step(
        &mut self,
        conn: ConnId,
        packet: &Packet,
    ) -> Option<(Vec<Packet>, Option<Report>)> {
        use ed2k_types::ed2k::client_tcp::Standard;
        if packet.protocol != ed2k_types::Protocol::Edonkey as u8 {
            return None;
        }
        let op = Standard::try_from(packet.opcode).ok()?;
        let p = self.peers.get_mut(&conn)?;
        let b = p.browse.as_mut().filter(|b| b.asked)?;
        let id = b.id;
        let unicode = p
            .session
            .peer()
            .and_then(|h| h.misc1)
            .is_some_and(|m| m.unicode);
        let failed = |why: String| Some((Vec::new(), Some(Report::BrowseFailed { id, why })));
        let read =
            |payload: &[u8]| ed2k_server::search::parse_search_answer(payload).map(|(f, _)| f);
        match op {
            Standard::AskSharedFilesAnswer => match read(&packet.payload) {
                Ok(files) => b
                    .files
                    .extend(files.into_iter().map(|f| (String::new(), f))),
                Err(e) => return failed(format!("its list is unreadable ({e})")),
            },
            Standard::AskSharedDirsAns if b.dirs_left.is_none() => {
                let Some(dirs) = packets::parse_ask_shared_dirs_answer(&packet.payload, unicode)
                else {
                    return failed("its folder list is unreadable".into());
                };
                if !dirs.is_empty() {
                    b.dirs_left = Some(dirs.len());
                    let asks = dirs
                        .iter()
                        .map(|d| packets::ask_shared_files_dir(d, unicode))
                        .collect();
                    return Some((asks, None));
                }
            }
            Standard::AskSharedFilesDirAns if b.dirs_left.is_some() => {
                let Some((dir, at)) =
                    packets::parse_ask_shared_files_dir_answer(&packet.payload, unicode)
                else {
                    return failed("a folder's list is unreadable".into());
                };
                match read(&packet.payload[at..]) {
                    Ok(files) => b.files.extend(files.into_iter().map(|f| (dir.clone(), f))),
                    Err(e) => return failed(format!("the list of {dir} is unreadable ({e})")),
                }
                let left = b.dirs_left.map_or(0, |n| n.saturating_sub(1));
                b.dirs_left = Some(left);
                if left > 0 {
                    return Some((Vec::new(), None));
                }
            }
            Standard::AskSharedDeniedAns => {
                return failed("it does not show its shared files".into());
            }
            _ => return None,
        }
        // Whole.
        let files = std::mem::take(&mut b.files);
        let hello = p.session.peer();
        Some((
            Vec::new(),
            Some(Report::Browsed {
                id,
                user: p.user_hash,
                name: hello.and_then(|h| h.name.clone()).unwrap_or_default(),
                addr: std::net::SocketAddr::new(p.ip, hello.map_or(0, |h| h.port)),
                files: crate::download_queue::BrowsedFiles(files),
            }),
        ))
    }

    /// The periodic work: the upload rate, idle connections closed, and
    /// free slots filled, calling back waiting peers that are not
    /// connected. `new_conn` names a new connection.
    pub fn tick(&mut self, now: Instant, new_conn: &mut dyn FnMut() -> ConnId) -> Vec<Action> {
        let mut given_up_out: Vec<Action> = Vec::new();
        let given_up: Vec<ConnId> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.given_up.is_some_and(|t| {
                    p.last_seen <= t && now.saturating_duration_since(t) >= GIVEN_UP_GRACE
                })
            })
            .map(|(&c, _)| c)
            .collect();
        for c in given_up {
            given_up_out.extend(self.drop_peer(c, true));
        }
        let secs = now.saturating_duration_since(self.window.0).as_secs_f64();
        if secs >= 10.0 {
            self.rate = (self.window.1 as f64 / secs) as u64;
            self.window = (now, 0);
        }
        // `UpdateAutoUpPriority`: each file on automatic priority follows
        // its clients.
        {
            let counts = self.queue.queued_counts();
            let mut shares = self.shares.lock().unwrap_or_else(|e| e.into_inner());
            let changed: Vec<(Md4Hash, u32)> = shares
                .files()
                .into_iter()
                .filter(|(f, _)| f.auto_priority)
                .filter_map(|(f, _)| {
                    let p = crate::upload_queue::auto_up_priority(
                        counts.get(&f.hash).copied().unwrap_or(0),
                    );
                    (p != f.up_priority).then_some((f.hash, p))
                })
                .collect();
            for (hash, p) in changed {
                if let Some(f) = shares.get_mut(&hash) {
                    f.up_priority = p;
                }
            }
        }
        // Who last asked long ago starts over (aMule forgets the client).
        self.aggressive.retain(|_, a| {
            a.last_request()
                .is_some_and(|t| now.saturating_duration_since(t) < crate::bans::BAN_TIME)
        });
        let mut out = given_up_out;
        let idle: Vec<ConnId> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.session.state() != UploadState::Uploading
                    && now.saturating_duration_since(p.last_seen) > self.idle_timeout
            })
            .map(|(&c, _)| c)
            .collect();
        for conn in idle {
            out.extend(self.drop_peer(conn, true));
        }
        for user in std::mem::take(&mut self.redial) {
            if self.callbacks.contains_key(&user) && self.queue.slot_file(&user).is_some() {
                out.extend(self.call_back(user, now, new_conn));
            } else if self.queue.hello_of(&user).is_some() {
                out.extend(self.ask_to_connect(user, now));
            }
        }
        let bans = self.bans.clone();
        let banned = move |ip: &IpAddr| bans.is_banned(*ip, now);
        for a in self.queue.process_skipping(self.rate, now, &banned) {
            match a {
                QueueAction::GiveSlot(user) => {
                    // Two streams to one peer (both dialled in a NAT
                    // callback, the peer keeping one): the one heard from
                    // last, an answered one before one still dialling. The
                    // file is the one the queue holds the slot for: the
                    // request may have come on the stream the peer gave up.
                    let queued = self.queue.slot_file(&user);
                    let found = self
                        .peers
                        .iter_mut()
                        .filter(|(_, p)| {
                            p.user_hash == user && p.session.state() != UploadState::Closed
                        })
                        .max_by_key(|(_, p)| (p.session.peer().is_some(), p.last_seen));
                    match found {
                        Some((&conn, p)) => {
                            let file = queued.or(p.session.file()).unwrap_or(Md4Hash([0; 16]));
                            self.shares
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .add_accepted(&file);
                            out.push(Action::Send {
                                conn,
                                packets: vec![p.session.accept()],
                            });
                            out.push(Action::Report(Report::UploadStarted { user, file }));
                        }
                        None => {
                            self.queue.ended(&user);
                        }
                    }
                }
                QueueAction::CallBack(user) => {
                    // Its slot is given now (`AddUpNextClient`), it to be
                    // called.
                    if let Some(file) = self.queue.slot_file(&user) {
                        self.shares
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .add_accepted(&file);
                    }
                    out.extend(self.call_back(user, now, new_conn))
                }
                QueueAction::TakeSlot(user) => {
                    self.queue.ended(&user);
                }
                // `SendClassicCallbackRequest` (aMule-org #2368): a HighID
                // asks the server a LowID waiting peer is on, ours, to have
                // it connect; it gets the slot it waits for when it does.
                QueueAction::AskToConnect(user) => {
                    // Its advertised IPv6 is dialled first (aMule-org
                    // #1940); the queue gives it the slot once it says
                    // hello.
                    if let Some(addr) = self.advertised_dial(&user) {
                        out.extend(self.dial_v6_for_slot(user, addr, now, new_conn));
                        continue;
                    }
                    out.extend(self.ask_to_connect(user, now));
                }
            }
        }
        out
    }

    /// Ask a LowID whose turn came to connect: by a direct UDP callback,
    /// our server, or its Kad buddy.
    fn ask_to_connect(&mut self, user: Md4Hash, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        {
            {
                {
                    let high_id = self.ours.id >= 0x0100_0000;
                    // `TryToContact`: a direct UDP callback first, which
                    // needs no server (aMule-org #2574).
                    if let Some(a) = self.direct_callback_ask(user, now) {
                        out.push(a);
                        return out;
                    }
                    let low_id = self.queue.hello_of(&user).and_then(|h| {
                        let ours = h.server.map(SocketAddr::V4) == self.server;
                        (h.id != 0 && h.id < 0x0100_0000 && ours && self.server.is_some())
                            .then_some(h.id)
                    });
                    if let (true, Some(low_id)) = (high_id, low_id) {
                        out.push(Action::Report(Report::CallbackRequest { low_id }));
                    } else if let Some(a) = self.buddy_callback_ask(user, now) {
                        out.push(a);
                    }
                }
            }
        }
        out
    }

    /// `OP_DIRECTCALLBACKREQ` to a waiting LowID whose turn came, when it
    /// takes one (`SupportsDirectUDPCallback`, its Kad UDP port known) and
    /// can reach us (HighID, with a UDP port to ask from): one packet, at
    /// most one to its IP every three minutes. The peer answers by
    /// connecting, or not at all.
    fn direct_callback_ask(&mut self, user: Md4Hash, now: Instant) -> Option<Action> {
        use crate::obfuscation::bits;
        let (ip, crypt_udp, hello) = self.queue.asker_of(&user)?;
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        let takes = hello.misc2.is_some_and(|m| m.direct_udp_callback) && hello.kad_port != 0;
        if !takes || self.ours.id < 0x0100_0000 || self.ours.udp_port == 0 {
            return None;
        }
        self.direct_asks
            .retain(|_, t| now.saturating_duration_since(*t) < DIRECT_CALLBACK_THROTTLE);
        if self.direct_asks.contains_key(&v4) {
            return None;
        }
        self.direct_asks.insert(v4, now);
        // `GetMyConnectOptions(true, false)`
        let m = self.ours.misc2.unwrap_or_default();
        let bit = |on: bool, b: u8| if on { b } else { 0 };
        let req = UdpPacket::DirectCallbackReq {
            tcp_port: self.ours.port,
            user_hash: self.ours.user_hash,
            connect_options: bit(m.supports_crypt, bits::SUPPORTED)
                | bit(m.requests_crypt, bits::REQUESTED)
                | bit(m.requires_crypt, bits::REQUIRED),
        };
        Some(Action::SendUdp(UdpOut {
            to: SocketAddrV4::new(v4, hello.kad_port),
            payload: req.to_datagram(0),
            obfuscate_for: crypt_udp.then_some(user),
        }))
    }

    /// `KADEMLIA_CALLBACK_REQ` to a waiting LowID's Kad buddy, when we
    /// also download from it and so know its buddy (aMule-org #2583): for
    /// the file it is our source of, which it shares, so it connects to
    /// us. We must be reachable; one to a buddy IP every 65 s.
    fn buddy_callback_ask(&mut self, user: Md4Hash, now: Instant) -> Option<Action> {
        if self.ours.id < 0x0100_0000 {
            return None;
        }
        let (route, file) = *self.buddy_routes.get(&user)?;
        let ip = *route.kad.ip();
        self.buddy_asks
            .retain(|_, t| now.saturating_duration_since(*t) < BUDDY_ASK_EVERY);
        if self.buddy_asks.contains_key(&ip) {
            return None;
        }
        self.buddy_asks.insert(ip, now);
        use crate::obfuscation::bits;
        let m = self.ours.misc2.unwrap_or_default();
        let bit = |on: bool, b: u8| if on { b } else { 0 };
        let req = ed2k_kad::packets::KadPacket::CallbackReq {
            buddy_id: route.id,
            file: ed2k_types::UInt128::from_be_bytes(file.0),
            tcp_port: self.ours.port,
            requester: ed2k_types::kad::CallbackRequester::new(
                bit(m.supports_crypt, bits::SUPPORTED)
                    | bit(m.requests_crypt, bits::REQUESTED)
                    | bit(m.requires_crypt, bits::REQUIRED),
                self.ours.user_hash,
            ),
        };
        Some(Action::SendUdp(UdpOut {
            to: route.kad,
            payload: req.to_datagram(),
            obfuscate_for: None,
        }))
    }

    /// `OP_CALLBACK` through our Kad buddy: someone at `addr` wants `file`
    /// and cannot reach us; connect to it, and serve it as if it had
    /// connected. Plain, unless our buddy passed on its user hash and its
    /// connect options take obfuscation (aMule-org #2952), as for a direct
    /// callback. Nothing for a file we do not share.
    pub fn answer_callback(
        &mut self,
        addr: SocketAddrV4,
        file: Md4Hash,
        requester: Option<ed2k_types::kad::CallbackRequester>,
        now: Instant,
        new_conn: &mut dyn FnMut() -> ConnId,
    ) -> Vec<Action> {
        let shared = {
            let s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
            s.shared(&file).is_some()
        };
        if !shared {
            return Vec::new();
        }
        let Ok((session, hello)) = UploadSession::connect_on_request(self.ours.clone()) else {
            return Vec::new();
        };
        let conn = new_conn();
        self.peers.insert(
            conn,
            Peer {
                session,
                // Known once it answers.
                user_hash: Md4Hash([0; 16]),
                ip: IpAddr::V4(*addr.ip()),
                ident: IdentState::NotAvailable,
                ident_due: false,
                browse_waiting: Vec::new(),
                last_seen: now,
                hello: Some(hello),
                up_parts: None,
                up_complete_sources: 0,
                browse: None,
                chat_out: Vec::new(),
                v6_dial: false,
                given_up: None,
                connection: crate::download_queue::connection_route::ANSWERED_KAD_CALLBACK,
            },
        );
        let obfuscate_for = requester
            .filter(|r| r.connect_options & 0x01 != 0)
            .map(|r| r.user_hash);
        vec![Action::Connect {
            conn,
            addr: SocketAddr::V4(addr),
            obfuscate_for,
        }]
    }

    /// [`ForUploader::CallBackAgain`](crate::buddy::ForUploader): the
    /// callback dialled plain, again with the requester's hash, unless it
    /// is connected by then (aMule-org #2952).
    pub fn answer_callback_again(
        &mut self,
        addr: SocketAddrV4,
        file: Md4Hash,
        requester: ed2k_types::kad::CallbackRequester,
        now: Instant,
        new_conn: &mut dyn FnMut() -> ConnId,
    ) -> Vec<Action> {
        let ip = IpAddr::V4(*addr.ip());
        if self
            .peers
            .values()
            .any(|p| p.ip == ip && p.user_hash == requester.user_hash)
        {
            return Vec::new();
        }
        self.answer_callback(addr, file, Some(requester), now, new_conn)
    }

    /// `OP_DIRECTCALLBACKREQ` (we are firewalled, but take UDP): the peer at
    /// `addr` wants us to connect; do, obfuscated when it supports that,
    /// and serve it as if it had connected.
    /// `route`: the request answered, a
    /// [`crate::download_queue::connection_route`] (aMule-org #2561).
    #[allow(clippy::too_many_arguments)]
    pub fn answer_direct_callback(
        &mut self,
        addr: SocketAddr,
        user_hash: Md4Hash,
        connect_options: u8,
        now: Instant,
        new_conn: &mut dyn FnMut() -> ConnId,
        utp: bool,
        route: u8,
    ) -> Vec<Action> {
        let Ok((session, hello)) = UploadSession::connect_on_request(self.ours.clone()) else {
            return Vec::new();
        };
        let conn = new_conn();
        self.peers.insert(
            conn,
            Peer {
                session,
                user_hash,
                ip: addr.ip(),
                ident: IdentState::NotAvailable,
                ident_due: false,
                browse_waiting: Vec::new(),
                last_seen: now,
                hello: Some(hello),
                up_parts: None,
                up_complete_sources: 0,
                browse: None,
                chat_out: Vec::new(),
                v6_dial: false,
                given_up: None,
                connection: route
                    | if utp {
                        crate::download_queue::connection_route::UTP
                    } else {
                        0
                    },
            },
        );
        let obfuscate_for = (connect_options & 0x01 != 0).then_some(user_hash);
        vec![if utp {
            Action::ConnectUtp {
                conn,
                addr,
                obfuscate_for,
                peer: Some(user_hash).filter(|h| h.0 != [0; 16]),
            }
        } else {
            Action::Connect {
                conn,
                addr,
                obfuscate_for,
            }
        }]
    }

    /// `AddUpNextClient` for a peer that is not connected: connect to it;
    /// the slot is given when it answers our hello. If it cannot be
    /// reached, the slot ends and it leaves the queue (`AddDeadSource`).
    fn call_back(
        &mut self,
        user: Md4Hash,
        now: Instant,
        new_conn: &mut dyn FnMut() -> ConnId,
    ) -> Vec<Action> {
        let Some(cb) = self.callbacks.get(&user).copied() else {
            self.queue.ended(&user);
            return Vec::new();
        };
        let Ok((session, hello)) = UploadSession::connect(self.ours.clone()) else {
            self.queue.ended(&user);
            return Vec::new();
        };
        // At the IPv6 its hello advertised, while that answers (aMule-org
        // #1872).
        let promoted = self.advertised_dial(&user);
        let addr = promoted.unwrap_or(cb.addr);
        let conn = new_conn();
        self.peers.insert(
            conn,
            Peer {
                session,
                user_hash: user,
                ip: cb.addr.ip(),
                ident: IdentState::NotAvailable,
                ident_due: false,
                browse_waiting: Vec::new(),
                last_seen: now,
                hello: Some(hello),
                up_parts: None,
                up_complete_sources: 0,
                browse: None,
                chat_out: Vec::new(),
                v6_dial: promoted.is_some(),
                given_up: None,
                connection: dial_route(addr),
            },
        );
        vec![Action::Connect {
            conn,
            addr,
            obfuscate_for: cb.obfuscate.then_some(user),
        }]
    }

    /// Dial a LowID whose turn came at the IPv6 its hello advertised
    /// (aMule-org #1940): it is connected once it says hello, and the
    /// queue gives it the slot it waits for.
    fn dial_v6_for_slot(
        &mut self,
        user: Md4Hash,
        addr: SocketAddr,
        now: Instant,
        new_conn: &mut dyn FnMut() -> ConnId,
    ) -> Vec<Action> {
        let Some((ip, _, hello)) = self.queue.asker_of(&user) else {
            return Vec::new();
        };
        let obfuscate = self.obfuscate_for(&hello);
        let Ok((session, ours)) = UploadSession::connect_on_request(self.ours.clone()) else {
            return Vec::new();
        };
        let conn = new_conn();
        self.peers.insert(
            conn,
            Peer {
                session,
                user_hash: user,
                ip,
                ident: IdentState::NotAvailable,
                ident_due: false,
                browse_waiting: Vec::new(),
                last_seen: now,
                hello: Some(ours),
                up_parts: None,
                up_complete_sources: 0,
                browse: None,
                chat_out: Vec::new(),
                v6_dial: true,
                given_up: None,
                connection: dial_route(addr),
            },
        );
        vec![Action::Connect {
            conn,
            addr,
            obfuscate_for: obfuscate.then_some(user),
        }]
    }

    /// Share a file that just completed (hashed here; blocking).
    pub fn share_completed(&mut self, path: &std::path::Path) -> std::io::Result<()> {
        let h = SharedFiles::hash(path)?;
        let date = crate::shared::mtime(&std::fs::metadata(path)?);
        let mut s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
        s.share_completed(path, &h, date, unix_now());
        s.save(unix_now())
    }

    /// Save `known.met` and `clients.met`.
    pub fn save(&mut self) -> std::io::Result<()> {
        if let Some(c) = self.credits.as_mut() {
            c.save()?;
        }
        let mut s = self.shares.lock().unwrap_or_else(|e| e.into_inner());
        if s.is_dirty() {
            s.save(unix_now())?;
        }
        Ok(())
    }
}
