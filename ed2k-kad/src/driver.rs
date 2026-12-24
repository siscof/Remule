// SPDX-License-Identifier: GPL-2.0-or-later
//! The [`Kad`] node on a tokio UDP socket: one task owns the node and the
//! socket; the application talks to it through a [`KadHandle`].
//!
//! The socket can also be the application's ([`spawn_on`]): aMule has one
//! client UDP port for Kad and eD2k alike, so whoever owns it hands Kad
//! the datagrams that are not eD2k and sends what Kad sends.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use ed2k_codec::Tag;
use ed2k_formats::nodes_dat::NodesDat;
use ed2k_server::search::SearchParams;
use ed2k_types::{Md4Hash, UInt128};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::index::IndexStats;
use crate::node::{Datagram, Event, Kad, SearchError, Stats};

/// A picture of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub contacts: usize,
    pub verified: usize,
    /// By type: 0 (alive for hours) to 4 (not answering).
    pub by_type: [usize; 5],
    pub depth: u32,
    pub estimated_users: u32,
    pub connected: bool,
    pub searches: usize,
    pub external_port: Option<u16>,
    /// The outside UDP port peers reach us at, as Kad's nodes agree on it
    /// (`ExternalUdpPortForPeers`, aMule-org #2700); none while unmeasured,
    /// or when they saw different ports (a NAT that maps a port per
    /// destination).
    pub peer_udp_port: Option<u16>,
    /// The TCP firewall check's answer ([`Kad::is_firewalled`]).
    pub firewalled: bool,
    /// Our public IP as nodes tell it (unspecified if unknown).
    pub public_ip: Ipv4Addr,
    /// The UDP firewall test's answer (`IsFirewalledUDP(true)`: open until a
    /// test says otherwise, the last answer while testing), and whether it
    /// is verified.
    pub udp_firewalled: bool,
    pub udp_verified: bool,
    pub stats: Stats,
    pub index: IndexStats,
    /// The contacts over the ID space (`EC_TAG_STATS_KAD_DISTRIBUTION`).
    pub distribution: crate::distribution::Distribution,
}

/// The three index files (`load_index.dat`, `key_index.dat`, `src_index.dat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexFiles {
    pub load: Vec<u8>,
    pub keywords: Vec<u8>,
    pub sources: Vec<u8>,
}

/// Milliseconds of the Unix clock, for timing the lookups' requests.
pub fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Seconds of the Unix clock (the index files keep times in it).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

enum Command {
    Keyword(
        SearchParams,
        oneshot::Sender<Result<(u32, String), SearchError>>,
    ),
    Sources(Md4Hash, u64, oneshot::Sender<Result<u32, SearchError>>),
    Notes(Md4Hash, u64, oneshot::Sender<Result<u32, SearchError>>),
    StoreKeyword(
        UInt128,
        Vec<(UInt128, Vec<Tag>)>,
        oneshot::Sender<Result<u32, SearchError>>,
    ),
    StoreSource(
        Md4Hash,
        u64,
        Vec<Tag>,
        bool,
        oneshot::Sender<Result<u32, SearchError>>,
    ),
    StorePointer(Vec<Tag>, oneshot::Sender<Result<u32, SearchError>>),
    StoreNotes(
        Md4Hash,
        u64,
        Vec<Tag>,
        oneshot::Sender<Result<u32, SearchError>>,
    ),
    StoreCounts(oneshot::Sender<(usize, usize)>),
    StoreNotesCount(oneshot::Sender<usize>),
    Bootstrap(SocketAddrV4),
    FirewallAck(Ipv4Addr),
    RefreshBuddy(SocketAddrV4, Vec<u8>),
    FirewalledAck(SocketAddrV4),
    StopSearch(u32),
    /// Whether the lookup may be widened again; None when it is gone.
    RequestMore(u32, oneshot::Sender<Option<bool>>),
    ServingBuddy(bool),
    BuddyOpenSlotsFull(bool),
    BuddyIps(Vec<(Ipv4Addr, Md4Hash, bool)>),
    BuddyFailed(Ipv4Addr),
    FilterLan(bool),
    StrictAichPublishers(bool),
    NodeProtection(bool),
    Protocol10(bool),
    ConnectOptions(u8),
    DirectCallback(oneshot::Sender<Option<Option<u16>>>),
    UdpCheckRequest(Ipv4Addr, oneshot::Sender<(u16, u16, u32)>),
    UdpCheckEnded(Ipv4Addr, bool),
    AnswerUdpCheck {
        to: Ipv4Addr,
        internal: u16,
        external: u16,
        key: u32,
        known: bool,
    },
    BuddySearch(bool, bool, oneshot::Sender<Option<u32>>),
    Snapshot(oneshot::Sender<Snapshot>),
    Lookups(oneshot::Sender<Vec<crate::lookups::LookupReport>>),
    Nodes(oneshot::Sender<Option<NodesDat>>),
    Index(oneshot::Sender<Option<IndexFiles>>),
    AdoptIndex(Box<crate::index::Index>, oneshot::Sender<()>),
    PublishSeeds(oneshot::Sender<Option<Vec<u8>>>),
    PublishSeedsBusy(oneshot::Sender<Vec<UInt128>>),
}

/// Hands a running node the index read in the background.
#[derive(Debug, Clone)]
pub struct IndexAdopter(mpsc::Sender<Command>);

impl IndexAdopter {
    /// Hand the node the index; until then it neither takes publishes nor
    /// answers from it (aMule-org #1742). `false` once the node stopped.
    pub async fn adopt(&self, index: crate::index::Index) -> bool {
        let (tx, rx) = oneshot::channel();
        if self
            .0
            .send(Command::AdoptIndex(Box::new(index), tx))
            .await
            .is_err()
        {
            return false;
        }
        rx.await.is_ok()
    }
}

/// The application's side.
#[derive(Debug)]
pub struct KadHandle {
    cmd: mpsc::Sender<Command>,
    pub events: mpsc::Receiver<Event>,
    task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Command")
    }
}

impl Drop for KadHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Where the node's datagrams come from and go.
enum Transport {
    Socket(UdpSocket, Vec<u8>),
    Channels {
        incoming: mpsc::Receiver<(SocketAddrV4, Vec<u8>)>,
        outgoing: mpsc::UnboundedSender<Datagram>,
    },
}

impl Transport {
    /// The next datagram; `None` when the application's side is gone.
    async fn recv(&mut self) -> Option<(SocketAddrV4, Vec<u8>)> {
        match self {
            Transport::Socket(socket, buf) => loop {
                match socket.recv_from(buf).await {
                    Ok((n, SocketAddr::V4(from))) => return Some((from, buf[..n].to_vec())),
                    Ok(_) => {}
                    // Windows reports ICMP port-unreachable as a recv error: ignore.
                    Err(_) => {}
                }
            },
            Transport::Channels { incoming, .. } => incoming.recv().await,
        }
    }

    async fn send(&self, out: Vec<Datagram>) {
        match self {
            Transport::Socket(socket, _) => send_all(socket, out).await,
            Transport::Channels { outgoing, .. } => {
                for d in out {
                    let _ = outgoing.send(d);
                }
            }
        }
    }
}

/// Run the node on `socket`.
pub fn spawn(kad: Kad, socket: UdpSocket) -> KadHandle {
    start(kad, Transport::Socket(socket, vec![0u8; 16384]))
}

/// Run the node on the application's UDP port: datagrams for Kad come in
/// on `incoming`, Kad's go out on `outgoing`.
pub fn spawn_on(
    kad: Kad,
    incoming: mpsc::Receiver<(SocketAddrV4, Vec<u8>)>,
    outgoing: mpsc::UnboundedSender<Datagram>,
) -> KadHandle {
    start(kad, Transport::Channels { incoming, outgoing })
}

fn start(kad: Kad, transport: Transport) -> KadHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel(32);
    let (ev_tx, ev_rx) = mpsc::channel(1024);
    let task = tokio::spawn(run(kad, transport, cmd_rx, ev_tx));
    KadHandle {
        cmd: cmd_tx,
        events: ev_rx,
        task,
    }
}

impl KadHandle {
    async fn ask<T>(&self, make: impl FnOnce(oneshot::Sender<T>) -> Command) -> Option<T> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(make(tx)).await.ok()?;
        rx.await.ok()
    }

    /// Start a keyword search: its ID and the keyword it looks up.
    pub async fn search_keyword(&self, params: SearchParams) -> Result<(u32, String), SearchError> {
        self.ask(|tx| Command::Keyword(params, tx))
            .await
            .unwrap_or(Err(SearchError::AlreadySearching))
    }

    /// Look for others' notes of a file (see [`Kad::search_notes`]).
    pub async fn search_notes(&self, hash: Md4Hash, size: u64) -> Result<u32, SearchError> {
        self.ask(|tx| Command::Notes(hash, size, tx))
            .await
            .unwrap_or(Err(SearchError::AlreadySearching))
    }

    /// Start a source search.
    pub async fn search_sources(&self, hash: Md4Hash, size: u64) -> Result<u32, SearchError> {
        self.ask(|tx| Command::Sources(hash, size, tx))
            .await
            .unwrap_or(Err(SearchError::AlreadySearching))
    }

    /// `FINDPOINTER` (aMule-org #2568): look up a source's buddy pointer,
    /// a source search of size 0 at [`crate::node::pointer_key`] of its
    /// user hash. Its records come as [`crate::search::Found::Source`].
    pub async fn find_pointer(&self, user_hash: Md4Hash) -> Result<u32, SearchError> {
        let key = crate::node::pointer_key(user_hash).to_be_bytes();
        self.search_sources(Md4Hash(key), 0).await
    }

    /// Publish files under a keyword (see [`Kad::store_keyword`]).
    pub async fn store_keyword(
        &self,
        target: UInt128,
        files: Vec<(UInt128, Vec<Tag>)>,
    ) -> Result<u32, SearchError> {
        self.ask(|tx| Command::StoreKeyword(target, files, tx))
            .await
            .unwrap_or(Err(SearchError::AlreadySearching))
    }

    /// Publish ourselves as a source (see [`Kad::store_source`]).
    pub async fn store_source(
        &self,
        hash: Md4Hash,
        size: u64,
        tags: Vec<Tag>,
    ) -> Result<u32, SearchError> {
        self.ask(|tx| Command::StoreSource(hash, size, tags, false, tx))
            .await
            .unwrap_or(Err(SearchError::AlreadySearching))
    }

    /// [`KadHandle::store_source`] with the buddy pointer marker for keyed
    /// storers (see [`Kad::store_source_marked`]).
    pub async fn store_source_marked(
        &self,
        hash: Md4Hash,
        size: u64,
        tags: Vec<Tag>,
    ) -> Result<u32, SearchError> {
        self.ask(|tx| Command::StoreSource(hash, size, tags, true, tx))
            .await
            .unwrap_or(Err(SearchError::AlreadySearching))
    }

    /// Publish our buddy pointer (see [`Kad::store_pointer`]).
    pub async fn store_pointer(&self, tags: Vec<Tag>) -> Result<u32, SearchError> {
        self.ask(|tx| Command::StorePointer(tags, tx))
            .await
            .unwrap_or(Err(SearchError::AlreadySearching))
    }

    /// Keyword and source publishes running (see [`Kad::store_counts`]).
    pub async fn store_counts(&self) -> (usize, usize) {
        self.ask(Command::StoreCounts)
            .await
            .unwrap_or((usize::MAX, usize::MAX))
    }

    /// Publish our comment and rating of a file (see [`Kad::store_notes`]).
    pub async fn store_notes(
        &self,
        hash: Md4Hash,
        size: u64,
        tags: Vec<Tag>,
    ) -> Result<u32, SearchError> {
        self.ask(|tx| Command::StoreNotes(hash, size, tags, tx))
            .await
            .unwrap_or(Err(SearchError::AlreadySearching))
    }

    /// Notes publishes running (see [`Kad::store_notes_count`]).
    pub async fn store_notes_count(&self) -> usize {
        self.ask(Command::StoreNotesCount)
            .await
            .unwrap_or(usize::MAX)
    }

    /// [`Kad::udp_check_request`]: what `OP_FWCHECKUDPREQ` to `ip` carries.
    pub async fn udp_check_request(&self, ip: Ipv4Addr) -> Option<(u16, u16, u32)> {
        self.ask(|tx| Command::UdpCheckRequest(ip, tx)).await
    }

    /// [`Kad::udp_check_ended`]
    pub async fn udp_check_ended(&self, ip: Ipv4Addr, cancelled: bool) {
        let _ = self.cmd.send(Command::UdpCheckEnded(ip, cancelled)).await;
    }

    /// [`Kad::answer_udp_check`]
    pub async fn answer_udp_check(
        &self,
        to: Ipv4Addr,
        internal: u16,
        external: u16,
        key: u32,
        known: bool,
    ) {
        let _ = self
            .cmd
            .send(Command::AnswerUdpCheck {
                to,
                internal,
                external,
                key,
                known,
            })
            .await;
    }

    /// [`Kad::direct_callback`]
    pub async fn direct_callback(&self) -> Option<Option<u16>> {
        self.ask(Command::DirectCallback).await.flatten()
    }

    /// We serve a buddy (or no longer): Kad offers no more while we do.
    pub async fn set_serving_buddy(&self, serving: bool) {
        let _ = self.cmd.send(Command::ServingBuddy(serving)).await;
    }

    /// Every buddy slot not kept for NAT-T nodes is taken (or one is free
    /// again): Kad offers only to a node declaring a NAT-T transport while
    /// they are (aMule-org #2608).
    pub async fn set_buddy_open_slots_full(&self, full: bool) {
        let _ = self.cmd.send(Command::BuddyOpenSlotsFull(full)).await;
    }

    /// The addresses we serve as a buddy or have offered to, and the node
    /// at each: no other node there is offered.
    pub async fn set_buddy_ips(&self, ips: Vec<(Ipv4Addr, Md4Hash, bool)>) {
        let _ = self.cmd.send(Command::BuddyIps(ips)).await;
    }

    /// See [`Kad::buddy_failed`].
    pub async fn buddy_failed(&self, ip: Ipv4Addr) {
        let _ = self.cmd.send(Command::BuddyFailed(ip)).await;
    }

    /// `FilterLanIPs` changed: contacts on LAN addresses are kept out of
    /// the routing table and lookups from now on, or let in.
    pub async fn set_filter_lan(&self, on: bool) {
        let _ = self.cmd.send(Command::FilterLan(on)).await;
    }

    /// `KadNodeProtection` changed: off lifts the bans at once.
    pub async fn set_node_protection(&self, on: bool) {
        let _ = self.cmd.send(Command::NodeProtection(on)).await;
    }

    /// `KadStrictAichPublishers` changed: see
    /// [`Kad::strict_aich_publishers`].
    pub async fn set_strict_aich_publishers(&self, on: bool) {
        let _ = self.cmd.send(Command::StrictAichPublishers(on)).await;
    }

    /// `KadProtocol10` changed: see [`Kad::set_protocol10`].
    pub async fn set_protocol10(&self, on: bool) {
        let _ = self.cmd.send(Command::Protocol10(on)).await;
    }

    /// Our obfuscation preferences changed: see [`Kad::connect_options`].
    pub async fn set_connect_options(&self, options: u8) {
        let _ = self.cmd.send(Command::ConnectOptions(options)).await;
    }

    /// [`Kad::buddy_search`]: look for a buddy when it is time and we need
    /// one, and something is shared. The search's ID when one started.
    pub async fn buddy_search(&self, have_buddy: bool, shared: bool) -> Option<u32> {
        self.ask(|tx| Command::BuddySearch(have_buddy, shared, tx))
            .await
            .flatten()
    }

    pub async fn bootstrap(&self, to: SocketAddrV4) {
        let _ = self.cmd.send(Command::Bootstrap(to)).await;
    }

    /// [`Kad::refresh_buddy`]: our refresh to the buddy at `kad`, `block`
    /// after it.
    pub async fn refresh_buddy(&self, kad: SocketAddrV4, block: Vec<u8>) {
        let _ = self.cmd.send(Command::RefreshBuddy(kad, block)).await;
    }

    /// `OP_KAD_FWTCPCHECK_ACK` came from `ip` over TCP (see [`Kad::firewall_ack`]).
    pub async fn firewall_ack(&self, ip: Ipv4Addr) {
        let _ = self.cmd.send(Command::FirewallAck(ip)).await;
    }

    /// [`Kad::stop_search`]
    pub async fn stop_search(&self, id: u32) {
        let _ = self.cmd.send(Command::StopSearch(id)).await;
    }

    /// [`Kad::request_more`]: the lookup widened, if it can be; whether it
    /// can be again (None: no such lookup).
    pub async fn request_more(&self, id: u32) -> Option<bool> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd.send(Command::RequestMore(id, tx)).await;
        rx.await.ok().flatten()
    }

    /// [`Kad::firewalled_ack`]
    pub async fn firewalled_ack(&self, to: SocketAddrV4) {
        let _ = self.cmd.send(Command::FirewalledAck(to)).await;
    }

    pub async fn snapshot(&self) -> Option<Snapshot> {
        self.ask(Command::Snapshot).await
    }

    /// The lookups running and those ended lately (`GetLookupSnapshots`).
    pub async fn lookups(&self) -> Option<Vec<crate::lookups::LookupReport>> {
        self.ask(Command::Lookups).await
    }

    /// The index files to save: `None` while the saved ones are still
    /// being read, so they are left as they are (aMule-org #1742).
    pub async fn index_files(&self) -> Option<IndexFiles> {
        self.ask(Command::Index).await.flatten()
    }

    /// What hands the node the index read in the background.
    pub fn index_adopter(&self) -> IndexAdopter {
        IndexAdopter(self.cmd.clone())
    }

    /// The `kadseeds.dat` to save (`SavePublishSeeds`): `None` with nothing
    /// changed since the last one asked for.
    pub async fn publish_seeds(&self) -> Option<Vec<u8>> {
        self.ask(Command::PublishSeeds).await.flatten()
    }

    /// See [`Kad::publish_seeds_busy`].
    pub async fn publish_seeds_busy(&self) -> Vec<UInt128> {
        self.ask(Command::PublishSeedsBusy)
            .await
            .unwrap_or_default()
    }

    /// The nodes.dat to save (`None` below 25 contacts).
    pub async fn nodes(&self) -> Option<NodesDat> {
        self.ask(Command::Nodes).await.flatten()
    }
}

pub(crate) fn snapshot(kad: &mut Kad, now: u64) -> Snapshot {
    let mut by_type = [0; 5];
    let mut verified = 0;
    let mut contacts = 0;
    for c in kad.routing.contacts() {
        contacts += 1;
        by_type[c.kind.min(4) as usize] += 1;
        verified += c.ip_verified as usize;
    }
    Snapshot {
        contacts,
        verified,
        by_type,
        depth: kad.routing.depth(),
        estimated_users: kad.routing.estimate_users(),
        connected: kad.is_connected(now),
        searches: kad.searches().count(),
        external_port: kad.external_port,
        peer_udp_port: kad.extern_port.get(),
        firewalled: kad.is_firewalled(now),
        public_ip: Ipv4Addr::from(kad.public_ip()),
        udp_firewalled: {
            let tcp = kad.is_firewalled(now);
            kad.udp_firewall.is_firewalled(true, tcp, now)
        },
        udp_verified: kad.udp_firewall.peek().1,
        stats: kad.stats.clone(),
        index: kad.index.stats(),
        distribution: kad.routing.distribution(),
    }
}

async fn send_all(socket: &UdpSocket, out: Vec<Datagram>) {
    for d in out {
        // A failed send to one peer (unreachable, ...) is not fatal.
        let _ = socket.send_to(&d.bytes, d.to).await;
    }
}

async fn run(
    mut kad: Kad,
    mut socket: Transport,
    mut cmds: mpsc::Receiver<Command>,
    events: mpsc::Sender<Event>,
) {
    let now = unix_now;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            r = socket.recv() => {
                let Some((from, datagram)) = r else { return };
                kad.set_clock_ms(unix_now_ms());
                let out = kad.handle(from, &datagram, now());
                socket.send(out.send).await;
                for e in out.events {
                    let _ = events.send(e).await;
                }
            }
            _ = tick.tick() => {
                kad.set_clock_ms(unix_now_ms());
                let out = kad.tick(now());
                socket.send(out.send).await;
                for e in out.events {
                    let _ = events.send(e).await;
                }
            }
            c = cmds.recv() => {
                let Some(c) = c else { return };
                kad.set_clock_ms(unix_now_ms());
                let t = now();
                match c {
                    Command::Keyword(p, tx) => {
                        match kad.search_keyword(&p, t) {
                            Ok((id, word, out)) => {
                                socket.send(out).await;
                                let _ = tx.send(Ok((id, word)));
                            }
                            Err(e) => { let _ = tx.send(Err(e)); }
                        }
                    }
                    Command::Notes(h, size, tx) => match kad.search_notes(h, size, t) {
                        Ok((id, out)) => {
                            socket.send(out).await;
                            let _ = tx.send(Ok(id));
                        }
                        Err(e) => { let _ = tx.send(Err(e)); }
                    },
                    Command::Sources(h, size, tx) => match kad.search_sources(h, size, t) {
                        Ok((id, out)) => {
                            socket.send(out).await;
                            let _ = tx.send(Ok(id));
                        }
                        Err(e) => { let _ = tx.send(Err(e)); }
                    },
                    Command::StoreKeyword(target, files, tx) => match kad.store_keyword(target, files, t) {
                        Ok((id, out)) => {
                            socket.send(out).await;
                            let _ = tx.send(Ok(id));
                        }
                        Err(e) => { let _ = tx.send(Err(e)); }
                    },
                    Command::StorePointer(tags, tx) => match kad.store_pointer(tags, t) {
                        Ok((id, out)) => {
                            socket.send(out).await;
                            let _ = tx.send(Ok(id));
                        }
                        Err(e) => { let _ = tx.send(Err(e)); }
                    },
                    Command::StoreSource(h, size, tags, marked, tx) => match if marked {
                        kad.store_source_marked(h, size, tags, t)
                    } else {
                        kad.store_source(h, size, tags, t)
                    } {
                        Ok((id, out)) => {
                            socket.send(out).await;
                            let _ = tx.send(Ok(id));
                        }
                        Err(e) => { let _ = tx.send(Err(e)); }
                    },
                    Command::StoreNotes(h, size, tags, tx) => match kad.store_notes(h, size, tags, t) {
                        Ok((id, out)) => {
                            socket.send(out).await;
                            let _ = tx.send(Ok(id));
                        }
                        Err(e) => { let _ = tx.send(Err(e)); }
                    },
                    Command::StoreNotesCount(tx) => {
                        let _ = tx.send(kad.store_notes_count());
                    }
                    Command::StoreCounts(tx) => {
                        let _ = tx.send(kad.store_counts());
                    }
                    Command::Bootstrap(to) => {
                        let d = kad.bootstrap(to, t);
                        socket.send(vec![d]).await;
                    }
                    Command::RefreshBuddy(kad_ep, block) => {
                        if let Some(d) = kad.refresh_buddy(kad_ep, block, t) {
                            socket.send(vec![d]).await;
                        }
                    }
                    Command::FirewallAck(ip) => {
                        kad.firewall_ack(ip, t);
                    }
                    Command::StopSearch(id) => {
                        kad.stop_search(id);
                    }
                    Command::RequestMore(id, reply) => {
                        let again = match kad.request_more(id, t) {
                            Some((again, out)) => {
                                socket.send(out).await;
                                Some(again)
                            }
                            None => None,
                        };
                        let _ = reply.send(again);
                    }
                    Command::FirewalledAck(to) => {
                        let d = kad.firewalled_ack(to, t);
                        socket.send(vec![d]).await;
                    }
                    Command::ServingBuddy(serving) => kad.serving_buddy = serving,
                    Command::BuddyOpenSlotsFull(full) => kad.buddy_open_slots_full = full,
                    Command::BuddyIps(ips) => kad.buddy_ips = ips,
                    Command::BuddyFailed(ip) => kad.buddy_failed(ip, t),
                    Command::FilterLan(on) => kad.routing.filter_lan = on,
                    Command::StrictAichPublishers(on) => kad.strict_aich_publishers = on,
                    Command::NodeProtection(on) => kad.routing.safe_kad.set_enabled(on),
                    Command::Protocol10(on) => kad.set_protocol10(on),
                    Command::ConnectOptions(o) => kad.connect_options = o,
                    Command::DirectCallback(tx) => {
                        let _ = tx.send(kad.direct_callback(t));
                    }
                    Command::UdpCheckRequest(ip, tx) => {
                        let _ = tx.send(kad.udp_check_request(ip));
                    }
                    Command::UdpCheckEnded(ip, cancelled) => {
                        let out = kad.udp_check_ended(ip, cancelled, t);
                        socket.send(out.send).await;
                        for e in out.events {
                            let _ = events.send(e).await;
                        }
                    }
                    Command::AnswerUdpCheck { to, internal, external, key, known } => {
                        let out = kad.answer_udp_check(to, internal, external, key, known, t);
                        socket.send(out).await;
                    }
                    Command::BuddySearch(have, shared, tx) => {
                        let id = match kad.buddy_search(have, shared, t) {
                            Some((id, out)) => {
                                socket.send(out).await;
                                Some(id)
                            }
                            None => None,
                        };
                        let _ = tx.send(id);
                    }
                    Command::Snapshot(tx) => { let _ = tx.send(snapshot(&mut kad, t)); }
                    Command::Lookups(tx) => { let _ = tx.send(kad.lookups(t)); }
                    Command::Nodes(tx) => { let _ = tx.send(kad.nodes_to_save()); }
                    Command::PublishSeeds(tx) => {
                        let changed = std::mem::take(&mut kad.publish_seeds_changed);
                        let _ = tx.send(changed.then(|| {
                            crate::publish_seeds::write(&kad.publish_seeds, t as u32)
                        }));
                    }
                    Command::PublishSeedsBusy(tx) => {
                        let _ = tx.send(kad.publish_seeds_busy(t));
                    }
                    Command::Index(tx) => {
                        let _ = tx.send((!kad.index_loading).then(|| IndexFiles {
                            load: kad.index.write_load_file(t),
                            keywords: kad.index.write_keyword_file(t),
                            sources: kad.index.write_source_file(t),
                        }));
                    }
                    Command::AdoptIndex(index, tx) => {
                        kad.adopt_index(*index, t);
                        let _ = tx.send(());
                    }
                }
            }
        }
        for w in kad.take_wire() {
            let _ = events.send(Event::Wire(w)).await;
        }
    }
}
