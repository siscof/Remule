// SPDX-License-Identifier: GPL-2.0-or-later
//! What to publish, and when: shared files offered to the eD2k server
//! (`CSharedFileList::SendListToServer`) and published on Kad, under the
//! keywords of their names and with ourselves as a source
//! (`CSharedFileList::Publish`, `CPublishKeywordList`).
//!
//! The publisher only decides; the application sends: the files to offer
//! go into [`ed2k_server::packets::offer_files`], the Kad publishes into
//! [`ed2k_kad::Kad::store_keyword`] and [`ed2k_kad::Kad::store_source`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddrV4;

use ed2k_kad::node::{
    buddy_source_publish_tags, direct_callback_source_publish_tags, ipv6_only_source_publish_tags,
    keyword_publish_tags, source_publish_tags,
};

/// How others get to us, which decides how we publish ourselves as a
/// source (`DecideKadSourcePublish`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceRoute {
    /// Not firewalled: they connect (types 1 and 4).
    Open,
    /// TCP-firewalled, UDP open: they ask us over UDP to connect (type 6).
    DirectCallback { udp_port: Option<u16> },
    /// Firewalled with a Kad buddy: they ask it (types 3 and 5).
    Buddy { at: SocketAddrV4, id: UInt128 },
    /// Firewalled on IPv4 with no callback route, but advertising an
    /// IPv6: they dial that (type 7, aMule-org #1952, #2540). Not
    /// published without one.
    Ipv6Only,
    /// Firewalled with no buddy and no IPv6, the buddy pointer on
    /// (`EKadSourcePublish::PointerOnly`, aMule-org #2582): type 7 with
    /// only the pointer route, `bpv`, to storers whose key we hold. A
    /// downloader that reads it looks up our pointer, which names our next
    /// buddy as soon as we have one. It only fills files with no live
    /// record that has the pointer route; keywords and notes are not
    /// published on it.
    PointerOnly,
}
use ed2k_kad::search::keyword_target;
use ed2k_server::offer_files::{Advertisement, Publication};
use ed2k_server::packets::{offer_limit, OfferedFile};
use ed2k_server::search::kad_words;
use ed2k_types::ed2k::server_tcp::flags;
use ed2k_types::tags::FileType;
use ed2k_types::{Md4Hash, UInt128};

use ed2k_codec::Tag;
use ed2k_formats::known_met::priority;

use crate::shared::SharedFiles;

/// `KADEMLIAPUBLISHTIME`: seconds between two keyword (or two source)
/// publishes started.
pub const PUBLISH_INTERVAL: u64 = 2;
/// `KADEMLIAREPUBLISHTIMEK`: a keyword is published again after 24 hours.
pub const KEYWORD_REPUBLISH: u64 = 24 * 3600;
/// `KADEMLIAREPUBLISHTIMES`: a source after 5 hours.
pub const SOURCE_REPUBLISH: u64 = 5 * 3600;
/// `KADEMLIAREPUBLISHTIMEN`: notes after 24 hours.
pub const NOTES_REPUBLISH: u64 = 24 * 3600;
/// `KADEMLIATOTALSTORENOTES`: notes publishes running at once.
pub const MAX_NOTES_STORES: usize = 1;
/// `KADEMLIATOTALSTOREKEY`, `KADEMLIATOTALSTORESRC`: publishes running at once.
pub const MAX_KEYWORD_STORES: usize = 2;
pub const MAX_SOURCE_STORES: usize = 3;
/// `KadFilesPerSourceSlot`, `KadKeywordsPerKeywordSlot`: what one publish
/// slot republishes per interval (aMule-org #2650).
pub const FILES_PER_SOURCE_SLOT: usize = 1500;
pub const KEYWORDS_PER_KEYWORD_SLOT: usize = 4500;
/// `KAD_SOURCE_PUBLISH_SLOTS`, `KAD_KEYWORD_PUBLISH_SLOTS`: the least, the
/// default cap (`/eMule/KadMaxSourcePublishes`, `KadMaxKeywordPublishes`)
/// and the most it may be set to.
pub const SOURCE_SLOTS: (usize, usize, usize) = (3, 12, 32);
pub const KEYWORD_SLOTS: (usize, usize, usize) = (2, 8, 32);
/// `KadSourceSlotsPerStart`, `KadKeywordSlotsPerStart`: one start a tick
/// keeps about this many slots busy.
pub const SOURCE_SLOTS_PER_START: usize = 3;
pub const KEYWORD_SLOTS_PER_START: usize = 8;
/// Items looked at per tick for one that is due (`Publish`'s 100).
pub const CHECKS_PER_TICK: usize = 100;

/// `KadPublishSlotsNeeded`, capped at `max` (`CappedKadPublishSlots`).
pub fn publish_slots(
    items: usize,
    per_slot: usize,
    (min, _, most): (usize, usize, usize),
    max: usize,
) -> usize {
    items.div_ceil(per_slot).max(min).min(max.clamp(min, most))
}

/// `CKadPublishOrder`: items by when their republish is due, and how many
/// starts went by since one went to an item never published.
#[derive(Debug, Clone)]
pub struct DueOrder<K> {
    due: std::collections::BTreeSet<(u64, K)>,
    since_first: u32,
    filled: bool,
}

impl<K> Default for DueOrder<K> {
    fn default() -> Self {
        DueOrder {
            due: Default::default(),
            since_first: 0,
            filled: false,
        }
    }
}

/// `FirstPublishShare`: every 10th start goes to an item never published,
/// while one is left, so new items still go out when republishes fill
/// every slot.
pub const FIRST_PUBLISH_SHARE: u32 = 10;

impl<K: Ord + Clone> DueOrder<K> {
    pub fn add(&mut self, due: u64, key: K) {
        self.due.insert((due, key));
    }

    /// The most overdue item due by `now`, taken off.
    pub fn pop_due(&mut self, now: u64) -> Option<K> {
        let first = self.due.iter().next().filter(|(t, _)| *t <= now)?.clone();
        self.due.remove(&first);
        Some(first.1)
    }

    pub fn first_publish_turn(&self) -> bool {
        self.since_first + 1 >= FIRST_PUBLISH_SHARE
    }

    pub fn started(&mut self, first: bool) {
        self.since_first = if first { 0 } else { self.since_first + 1 };
    }
}

/// `CKadPublishCursor::StartPass`: `files` in hash order, the j-th at slot
/// j * T mod N.
pub fn publish_order(files: &HashSet<Md4Hash>) -> Vec<Md4Hash> {
    let mut sorted: Vec<Md4Hash> = files.iter().copied().collect();
    sorted.sort_unstable_by_key(|h| h.0);
    let n = sorted.len();
    if n == 0 {
        return sorted;
    }
    let gcd = |mut a: usize, mut b: usize| {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    let mut step = ((n as f64 * 0.618_033_988_7).round() as usize).max(1);
    while gcd(step, n) != 1 {
        step += 1;
    }
    let mut order = vec![Md4Hash([0; 16]); n];
    let mut slot = 0;
    for h in sorted {
        order[slot] = h;
        slot = (slot + step) % n;
    }
    order
}

/// `KadPublishStartsNow`: one start per `per_start` slots, never more than
/// are free.
pub fn starts_now(slots: usize, running: usize, per_start: usize) -> usize {
    if running >= slots {
        return 0;
    }
    (slots - running).min(slots.div_ceil(per_start))
}
/// Files per keyword publish (the rest rotate in next time).
pub const FILES_PER_KEYWORD: usize = 150;

/// `GuessAndRemoveExt`: the name without what looks like its extension, so
/// that "avi" is not published as a keyword.
fn strip_extension(name: &str) -> &str {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return name;
    };
    if ext == "gz" || ext == "bz2" {
        return match stem.rsplit_once('.') {
            Some((s, "tar")) => s,
            _ => stem,
        };
    }
    if ext.len() == 3 || matches!(ext, "7z" | "rm" | "jpeg" | "mpeg") {
        stem
    } else {
        name
    }
}

/// The Kad keywords of a file name (`CKnownFile::SetFileName`): its words
/// of three bytes or more, lower-cased, once each, the extension left out.
pub fn file_keywords(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    for w in kad_words(strip_extension(name)) {
        // GetWords without duplicates keeps the last place of each word.
        words.retain(|x| x != &w);
        words.push(w);
    }
    words
}

/// A Kad publish to start.
#[derive(Debug, Clone, PartialEq)]
pub enum KadPublish {
    /// Publish these files under the keyword `word`.
    Keyword {
        word: String,
        target: UInt128,
        files: Vec<(UInt128, Vec<Tag>)>,
    },
    /// Publish ourselves as a source of the file; `marked`: with the
    /// buddy pointer marker for keyed storers (aMule-org #2565).
    Source {
        hash: Md4Hash,
        size: u64,
        tags: Vec<Tag>,
        marked: bool,
    },
    /// Publish our buddy pointer (`STOREPOINTER`, aMule-org #2565).
    Pointer { tags: Vec<Tag> },
    /// Publish our comment and rating of the file.
    Notes {
        hash: Md4Hash,
        size: u64,
        tags: Vec<Tag>,
    },
}

#[derive(Debug, Clone)]
struct Keyword {
    files: Vec<Md4Hash>,
    next_publish: u64,
}

/// How many files the next `OP_OFFERFILES` may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferLimits {
    /// Files in the packet.
    pub packet: u32,
    /// Of those, files not offered on this connection before (the
    /// advertised budget); `None` without an advertisement.
    pub new_files: Option<u32>,
}

impl OfferLimits {
    /// `LegacyPacketLimit`: the server's soft and hard limits (0: not
    /// known), no budget.
    pub fn legacy(soft: u32, hard: u32) -> Self {
        OfferLimits {
            packet: offer_limit(soft, hard),
            new_files: None,
        }
    }

    /// From the server's advertisement: its packet and batch limits under
    /// the soft and hard limits the server and the server list now give
    /// (0: not known), `offered` files having been offered already.
    pub fn advertised(a: &Advertisement, offered: u32, live: [(u32, u32); 2]) -> Self {
        let [(soft, hard), (listed_soft, listed_hard)] = live;
        OfferLimits {
            packet: a.packet_limit(hard).min(a.packet_limit(listed_hard)),
            new_files: Some(a.batch_limit(offered, soft, hard).min(a.batch_limit(
                offered,
                listed_soft,
                listed_hard,
            ))),
        }
    }
}

/// What has been published, and what is next.
#[derive(Debug, Default)]
pub struct Publisher {
    /// What was published this session (aMule-org #2500).
    counts: PublishStats,
    /// How we publish ourselves as a source now.
    route_now: Option<SourceRoute>,
    /// Source publishes running, by Kad search ID.
    source_stores: HashMap<u32, SourceStore>,
    /// The buddy each acknowledged publish named (`m_kadSrcAckBuddyIP`):
    /// not saved, so none after a restart.
    ack_buddy: HashMap<Md4Hash, Option<std::net::SocketAddrV4>>,
    /// When each file's last acknowledged publish carrying `bpv` started
    /// (`m_kadSrcAckMarked`, aMule-org #2582): not saved either.
    ack_marked: HashMap<Md4Hash, u64>,
    /// The buddy each file's last source publish named (`m_lastBuddyIP`),
    /// none on another route: not saved, so none after a restart.
    published_buddy: HashMap<Md4Hash, Option<std::net::SocketAddrV4>>,
    /// `/eMule/KadBuddyPointer` (on by default): our buddy pointer, and
    /// the marker on our buddy records.
    pub buddy_pointer: bool,
    pointer: PointerState,
    /// The pointer publish running, by Kad search ID.
    pointer_store: Option<u32>,
    pointer_started_at: u64,
    /// The due source publishes whose records lead nowhere (never
    /// published, expired, or without `bpv`), counted at most every
    /// [`UNREACHED_RECOUNT`] seconds: while there are any, the files our
    /// pointer reaches wait (`m_kadUnreachedDue`, aMule-org #2582).
    unreached_due: u64,
    unreached_counted: Option<u64>,
    /// Offered to the server on this connection (`GetPublishedED2K`).
    offered: HashSet<Md4Hash>,
    /// Of those, the ones offered as incomplete (a download's parts): when
    /// it completes, it is offered again (`CompleteFile`'s republish, for
    /// the server's complete-sources count).
    offered_incomplete: HashSet<Md4Hash>,
    /// When each download with parts to give was last let be published
    /// as a Kad source, until its met says so too (the application keeps
    /// it there, from [`KadPublish::Source`]'s `partial`).
    partial_next_source: HashMap<Md4Hash, u64>,
    /// The connection's record, when the advertisement was asked for
    /// (`COfferFilesPublication`).
    publication: Publication,
    /// The keywords of the shared files.
    keywords: BTreeMap<String, Keyword>,
    keyword_cursor: Option<String>,
    next_keyword_time: u64,
    /// `CKadPublishCursor`: this pass's order of the files to publish as
    /// sources, and how far it got.
    source_order: Vec<Md4Hash>,
    source_pos: usize,
    /// `CKadPublishOrder`: the republishes by when they are due, most
    /// overdue first (aMule-org #2632); filled from the saved times at the
    /// first publish tick.
    source_due: DueOrder<Md4Hash>,
    keyword_due: DueOrder<String>,
    next_source_time: u64,
    notes_cursor: Option<Md4Hash>,
    next_notes_time: u64,
    /// `/eMule/KadMaxSourcePublishes`, `KadMaxKeywordPublishes`: the caps
    /// on the publish slots the library would want.
    pub max_source_slots: usize,
    pub max_keyword_slots: usize,
    /// `m_savedTimes`: when keywords not listed now are due again, as
    /// `kadkeywords.dat` kept them, by Kad ID; taken by a keyword when its
    /// first file is added.
    saved_times: HashMap<UInt128, u64>,
    /// The IPv6 we advertise, published with every source as eMuleAI's
    /// `ip6` tag.
    ipv6: Option<std::net::Ipv6Addr>,
    /// The files whose last source publish went to a node with no source
    /// store left this minute (`PublishSeedsBusy`, aMule-org #2524), as the
    /// Kad node told before this tick.
    pub seeds_busy: HashSet<Md4Hash>,
    /// The due files waiting for those nodes, with when each first waited.
    source_waits: BTreeMap<Md4Hash, u64>,
}

/// The statistics' Publishing node (aMule-org #2500): the files offered
/// to the connected server now, and this session's offer lists, files
/// offered and Kad source lookups started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PublishStats {
    pub offered_now: u64,
    pub offer_lists: u64,
    pub files_offered: u64,
    pub kad_lookups: u64,
    /// Kad source stores sent, and nodes that took them, this session.
    pub kad_stores_sent: u64,
    pub kad_stores_acked: u64,
    /// Shared files some node holds our source entry of now (acknowledged
    /// within [`SOURCE_REPUBLISH`], naming the route we have now), and
    /// those 5 or more nodes acknowledged.
    pub kad_published_now: u64,
    pub kad_published_well: u64,
    /// Shared files our pointer reaches now (aMule-org #2582): a node took
    /// their record with `bpv` less than 5 hours ago, whatever buddy and
    /// type it named, while a storer holds our pointer naming the buddy
    /// we have.
    pub kad_pointer_reachable: u64,
}

/// `KAD_POINTER_RETRY_SECONDS`: a pointer no storer took is tried again
/// this soon.
pub const POINTER_RETRY: u64 = 600;

/// `CountKadUnreachedDue`: how often the due files that lead nowhere are
/// counted again.
pub const UNREACHED_RECOUNT: u64 = 60;

/// Our buddy pointer's schedule (`SKadPointerState`): the buddy it names,
/// when it is due again, and when the last publish of it that a storer
/// took started (0: none), kept across a republish for the same buddy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PointerState {
    pub buddy: Option<std::net::SocketAddrV4>,
    pub next_due: u64,
    pub acknowledged: u64,
}

/// `IsKadAckLive`: a store taken at `t` (0: none) still held at `now`.
fn ack_live(t: u64, now: u64) -> bool {
    t != 0 && t <= now && now - t < SOURCE_REPUBLISH
}

/// A source publish running: its file, when it started, and the buddy
/// its records named.
#[derive(Debug, Clone, Copy)]
struct SourceStore {
    file: Md4Hash,
    started: u64,
    buddy: Option<std::net::SocketAddrV4>,
    /// It carried `bpv` to the storers whose key we hold.
    marked: bool,
}

/// The buddy a source record names on `route`, if any.
fn route_buddy(route: Option<SourceRoute>) -> Option<std::net::SocketAddrV4> {
    match route {
        Some(SourceRoute::Buddy { at, .. }) => Some(at),
        _ => None,
    }
}

/// `MaxKadSourceDeferral`: a due file waits for its last storing nodes at
/// most this long, while files due after it go first.
pub const MAX_SOURCE_DEFERRAL: u64 = 5 * 60;

/// `KadKeywordPublishTimes::FileName`
pub const KEYWORD_TIMES_FILE: &str = "kadkeywords.dat";
/// `KADKEYWORDS_VERSION`
pub const KEYWORD_TIMES_VERSION: u8 = 0x01;

/// `GetRealPrio`: upload priorities in their real order, lowest first.
fn real_priority(p: u32) -> u8 {
    match p {
        priority::VERY_LOW => 0,
        priority::LOW => 1,
        priority::NORMAL => 2,
        priority::HIGH => 3,
        priority::VERY_HIGH => 4,
        _ => 2,
    }
}

impl Publisher {
    pub fn new() -> Self {
        Publisher {
            max_source_slots: SOURCE_SLOTS.1,
            max_keyword_slots: KEYWORD_SLOTS.1,
            buddy_pointer: true,
            ..Default::default()
        }
    }

    /// The IPv6 we advertise from now on. `ShouldRepublishKadSources`: a
    /// change, a withdrawal too, makes the records out there wrong, so
    /// every shared file is published as a source again.
    pub fn set_ipv6(&mut self, ipv6: Option<std::net::Ipv6Addr>, shared: &mut SharedFiles) {
        if ipv6 == self.ipv6 {
            return;
        }
        self.ipv6 = ipv6;
        let hashes: Vec<Md4Hash> = shared.files().iter().map(|(f, _)| f.hash).collect();
        for h in hashes {
            if let Some(f) = shared.get_mut(&h) {
                f.kad_last_publish_src = 0;
            }
        }
        self.partial_next_source.clear();
        self.source_due = DueOrder::default();
    }

    /// What was published, the files offered now counted only while
    /// `connected` to a server (the offered flags outlive a disconnection).
    pub fn stats(&self, connected: bool, shared: Option<&SharedFiles>, now: u64) -> PublishStats {
        let (mut live, mut well, mut reachable) = (0, 0, 0);
        let pointer = self.pointer_live(self.route_now, now);
        // `KadSourceEntriesLive`: published at all now, acknowledged within
        // the time nodes keep an entry (not ahead of the clock), naming
        // the buddy we have now.
        if let (Some(_), Some(shared)) = (self.route_now, shared) {
            let buddy = route_buddy(self.route_now);
            for (f, _) in shared.files() {
                if self.reachable_by_pointer(pointer, &f.hash, now) {
                    reachable += 1;
                }
                let t = u64::from(f.kad_src_ack_time);
                if t != 0
                    && t <= now
                    && now - t < SOURCE_REPUBLISH
                    && self.ack_buddy.get(&f.hash).copied().flatten() == buddy
                {
                    live += 1;
                    if f.kad_src_ack_nodes >= 5 {
                        well += 1;
                    }
                }
            }
        }
        PublishStats {
            offered_now: if connected {
                self.offered.len() as u64
            } else {
                0
            },
            kad_published_now: live,
            kad_published_well: well,
            kad_pointer_reachable: reachable,
            ..self.counts
        }
    }

    /// `IsKadPointerLive`: a storer holds our pointer, and it names the
    /// buddy `route` goes through.
    fn pointer_live(&self, route: Option<SourceRoute>, now: u64) -> bool {
        route_buddy(route).is_some_and(|b| self.pointer.buddy == Some(b))
            && ack_live(self.pointer.acknowledged, now)
    }

    /// `KadSourceReachableByPointer`: with our pointer `live`, a node took
    /// the file's record with `bpv` less than 5 hours ago, whatever buddy
    /// and type it named: a downloader that reads it finds us.
    fn reachable_by_pointer(&self, live: bool, file: &Md4Hash, now: u64) -> bool {
        live && self.ack_marked.get(file).is_some_and(|&t| ack_live(t, now))
    }

    /// The pointer publish started as search `id`.
    pub fn kad_pointer_started(&mut self, id: u32) {
        self.pointer_store = Some(id);
    }

    /// Our buddy pointer's schedule.
    pub fn pointer_state(&self) -> PointerState {
        self.pointer
    }

    /// How we publish ourselves as a source now (`CurrentKadSourceRoute`).
    pub fn set_route(&mut self, route: Option<SourceRoute>) {
        self.route_now = route;
    }

    /// The Kad source publish of `file` started as search `id`.
    pub fn kad_store_started(&mut self, id: u32, file: Md4Hash, marked: bool, now: u64) {
        self.source_stores.insert(
            id,
            SourceStore {
                file,
                started: now,
                buddy: route_buddy(self.route_now),
                marked,
            },
        );
    }

    /// A Kad search ended (`RecordStoreAcknowledgements`): for a source
    /// publish, the stores it sent and the nodes that took them; the file
    /// remembers when (from the lookup's start: nodes keep the entry from
    /// when they stored it) and how many. False for another search.
    pub fn kad_store_done(
        &mut self,
        id: u32,
        sent: u32,
        acked: u32,
        shared: &mut SharedFiles,
    ) -> bool {
        if self.pointer_store == Some(id) {
            // `KadPointerFinished`: none took it, again soon. Taken, it
            // holds from when the publish started, as a source entry does.
            self.pointer_store = None;
            if acked == 0 {
                let soon = self.pointer_started_at + POINTER_RETRY;
                self.pointer.next_due = self.pointer.next_due.min(soon);
            } else {
                self.pointer.acknowledged = self.pointer_started_at;
            }
            return true;
        }
        let Some(s) = self.source_stores.remove(&id) else {
            return false;
        };
        self.counts.kad_stores_sent += u64::from(sent);
        self.counts.kad_stores_acked += u64::from(acked);
        if acked > 0 {
            if let Some(f) = shared.get_mut(&s.file) {
                f.kad_src_ack_time = s.started as u32;
                f.kad_src_ack_nodes = acked;
                self.ack_buddy.insert(s.file, s.buddy);
            }
            if s.marked {
                self.ack_marked.insert(s.file, s.started);
            } else {
                self.ack_marked.remove(&s.file);
            }
        }
        true
    }

    /// A Kad source publish started (`Lookups Started`).
    pub fn kad_lookup_started(&mut self) {
        self.counts.kad_lookups += 1;
    }

    /// A new server connection: everything is offered again.
    pub fn server_connected(&mut self) {
        self.offered.clear();
        self.offered_incomplete.clear();
        self.publication.reset();
    }

    /// The files offered on this connection, and when.
    pub fn publication(&self) -> &Publication {
        &self.publication
    }

    pub fn publication_mut(&mut self) -> &mut Publication {
        &mut self.publication
    }

    /// `RepublishOffered`: the files this connection was offered are
    /// offered again (an early batch was more than the server takes).
    pub fn republish_offered(&mut self) {
        let p = &self.publication;
        self.offered.retain(|h| !p.contains(h));
    }

    /// `SendListToServer`: the files not yet offered on this connection,
    /// as many as `limits` let one packet carry; files over 4 GB only to
    /// a server that supports them. Ordered by upload priority as aMule's
    /// sort leaves them (lowest first). They count as offered from here
    /// on, and with `record` go into the connection's record.
    pub fn server_offer(
        &mut self,
        shared: &SharedFiles,
        tcp_flags: u32,
        limits: OfferLimits,
        record: bool,
    ) -> Vec<OfferedFile> {
        let large_ok = tcp_flags & flags::LARGEFILES != 0;
        let publication = &self.publication;
        // The complete files, then the downloads with parts to give (aMule
        // offers its part files too, marked incomplete; their upload
        // priority is automatic, so high).
        let mut all: Vec<Candidate> = shared
            .files()
            .into_iter()
            .map(|(f, _)| Candidate {
                hash: f.hash,
                name: f.name.clone(),
                size: f.size,
                // A file with parts a check found corrupt is offered as
                // incomplete: peers are told we lack those parts.
                complete: matches!(
                    crate::shared::complete_file_parts(f),
                    ed2k_peer::PartStatus::Complete
                ),
                prio: if f.auto_priority {
                    priority::HIGH
                } else {
                    f.up_priority
                },
                media: f.media(),
            })
            .collect();
        all.extend(
            shared
                .partials()
                .filter(|p| shared.get(&p.info.hash).is_none())
                .map(|p| Candidate {
                    hash: p.info.hash,
                    name: p.info.name.clone(),
                    size: p.info.size,
                    complete: false,
                    prio: priority::HIGH,
                    media: Default::default(),
                }),
        );
        for f in all.iter().filter(|f| f.complete) {
            if self.offered_incomplete.remove(&f.hash) {
                self.offered.remove(&f.hash);
            }
        }
        let mut candidates: Vec<Candidate> = all
            .into_iter()
            .filter(|f| !self.offered.contains(&f.hash))
            .filter(|f| limits.new_files != Some(0) || publication.contains(&f.hash))
            .filter(|f| large_ok || f.size <= u64::from(u32::MAX))
            .collect();
        candidates.sort_by_key(|f| real_priority(f.prio));
        let mut new_files = 0;
        let chosen: Vec<_> = candidates
            .into_iter()
            .filter(|f| {
                let new = !self.publication.contains(&f.hash);
                let take = !new || limits.new_files.is_none_or(|n| new_files < n);
                new_files += u32::from(take && new);
                take
            })
            .take(limits.packet as usize)
            .collect();
        if !chosen.is_empty() {
            self.counts.offer_lists += 1;
            self.counts.files_offered += chosen.len() as u64;
        }
        chosen
            .into_iter()
            .map(|f| {
                self.offered.insert(f.hash);
                if !f.complete {
                    self.offered_incomplete.insert(f.hash);
                }
                if record {
                    self.publication.record(f.hash);
                }
                OfferedFile {
                    hash: f.hash,
                    file_type: FileType::of_name(&f.name),
                    name: f.name,
                    size: f.size,
                    complete: f.complete,
                    media: f.media,
                }
            })
            .collect()
    }

    /// Rebuild the keyword list from the shared files (`AddKeywords`,
    /// `PurgeUnreferencedKeywords`); when a keyword was published stays.
    pub fn update_keywords(&mut self, shared: &SharedFiles) {
        let mut fresh: BTreeMap<String, Keyword> = BTreeMap::new();
        for (f, _) in shared.files() {
            for w in file_keywords(&f.name) {
                fresh
                    .entry(w)
                    .or_insert_with(|| Keyword {
                        files: Vec::new(),
                        next_publish: 0,
                    })
                    .files
                    .push(f.hash);
            }
        }
        for (w, k) in fresh.iter_mut() {
            if let Some(old) = self.keywords.get(w) {
                k.next_publish = old.next_publish;
            } else if let Some(t) = self.saved_times.remove(&keyword_target(w)) {
                k.next_publish = t;
            }
        }
        self.keywords = fresh;
    }

    /// `KadKeywordPublishTimes::Read` (aMule-org #2510): when each keyword
    /// is due again, from `kadkeywords.dat` (a version byte, a count, then
    /// each keyword's Kad ID and time). Times already due are dropped, one
    /// more than a republish interval ahead is cut to it (a clock set back
    /// cannot hold a keyword longer). `false` for a damaged or newer file;
    /// what was read before is kept.
    pub fn load_keyword_times(&mut self, bytes: &[u8], now: u64) -> bool {
        let mut r = ed2k_codec::Reader::new(bytes);
        let read =
            |r: &mut ed2k_codec::Reader<'_>| -> Result<Vec<(UInt128, u32)>, ed2k_codec::Error> {
                let n = r.u32()?;
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push((r.uint128()?, r.u32()?));
                }
                Ok(v)
            };
        if r.u8().ok() != Some(KEYWORD_TIMES_VERSION) {
            return false;
        }
        let latest = now + KEYWORD_REPUBLISH;
        let (times, ok) = match read(&mut r) {
            Ok(v) => (v, true),
            Err(_) => (Vec::new(), false),
        };
        for (id, due) in times {
            let due = u64::from(due);
            if due > now {
                self.saved_times.insert(id, due.min(latest));
            }
        }
        ok
    }

    /// `SavePublishTimes`: `kadkeywords.dat` as aMule writes it, the times
    /// still ahead: those saved for keywords not listed now (their files
    /// may come back), then the keywords listed.
    pub fn keyword_times_file(&self, now: u64) -> Vec<u8> {
        let mut times: BTreeMap<UInt128, u64> = self
            .saved_times
            .iter()
            .filter(|(_, &t)| t > now)
            .map(|(&k, &t)| (k, t))
            .collect();
        for (w, k) in &self.keywords {
            if k.next_publish > now {
                times.insert(keyword_target(w), k.next_publish);
            }
        }
        let mut w = ed2k_codec::Writer::new();
        w.u8(KEYWORD_TIMES_VERSION).u32(times.len() as u32);
        for (k, t) in times {
            w.uint128(k).u32(t.min(u64::from(u32::MAX)) as u32);
        }
        w.into_bytes()
    }

    pub fn keyword_count(&self) -> usize {
        self.keywords.len()
    }

    /// The next keyword after the cursor, round the list.
    fn next_keyword(&mut self) -> Option<String> {
        let next = match &self.keyword_cursor {
            Some(c) => self
                .keywords
                .range::<String, _>((
                    std::ops::Bound::Excluded(c.clone()),
                    std::ops::Bound::Unbounded,
                ))
                .next()
                .or_else(|| self.keywords.iter().next()),
            None => self.keywords.iter().next(),
        }
        .map(|(w, _)| w.clone());
        self.keyword_cursor = next.clone();
        next
    }

    /// `NextKeywordPublish` (aMule-org #2632): a keyword never published
    /// on its turn, else the most overdue republish, else the next due in
    /// turn; each step looks at up to 100.
    fn pick_keyword(&mut self, now: u64) -> Option<String> {
        let checks = self.keywords.len().min(CHECKS_PER_TICK);
        if !self.keyword_due.filled {
            self.keyword_due.filled = true;
            for (w, k) in &self.keywords {
                if k.next_publish != 0 {
                    self.keyword_due.add(k.next_publish, w.clone());
                }
            }
        }
        if self.keyword_due.first_publish_turn() {
            for _ in 0..checks {
                let w = self.next_keyword()?;
                if self.keywords.get(&w).is_some_and(|k| k.next_publish == 0) {
                    return Some(w);
                }
            }
        }
        for _ in 0..checks {
            let Some(w) = self.keyword_due.pop_due(now) else {
                break;
            };
            if self
                .keywords
                .get(&w)
                .is_some_and(|k| k.next_publish != 0 && k.next_publish <= now)
            {
                return Some(w);
            }
        }
        for _ in 0..checks {
            let w = self.next_keyword()?;
            if self.keywords.get(&w).is_some_and(|k| now >= k.next_publish) {
                return Some(w);
            }
        }
        None
    }

    /// `NextKadSourcePublish` (aMule-org #2632), as [`Self::pick_keyword`]
    /// for the files to publish as sources; `time` tells a file's next
    /// publish time, 0 when never published.
    /// A due file that `defer` names is passed over, put off a minute in
    /// the due order (`DefersKadSourcePublish`, aMule-org #2582).
    fn pick_source(
        &mut self,
        files: &HashSet<Md4Hash>,
        time: &dyn Fn(&Self, &Md4Hash) -> u64,
        defer: &dyn Fn(&Self, &Md4Hash) -> bool,
        now: u64,
    ) -> Option<Md4Hash> {
        let checks = files.len().min(CHECKS_PER_TICK);
        if !self.source_due.filled {
            self.source_due.filled = true;
            for h in files {
                let t = time(self, h);
                if t != 0 {
                    self.source_due.add(t, *h);
                }
            }
        }
        if self.source_due.first_publish_turn() {
            for _ in 0..checks {
                let h = self.next_source(files)?;
                if time(self, &h) == 0 && !self.source_waits.contains_key(&h) && !defer(self, &h) {
                    return Some(h);
                }
            }
        }
        // `KadSourcePublishWaits`: a due file waits while a node it last
        // stored on has no source store left, at most MAX_SOURCE_DEFERRAL.
        let waits = |p: &Self, h: &Md4Hash, since: Option<u64>| {
            p.seeds_busy.contains(h) && since.is_none_or(|s| now - s < MAX_SOURCE_DEFERRAL)
        };
        let waiting: Vec<(Md4Hash, u64)> =
            self.source_waits.iter().map(|(h, s)| (*h, *s)).collect();
        for (h, since) in waiting {
            let t = time(self, &h);
            let due = files.contains(&h) && t <= now;
            if due && waits(self, &h, Some(since)) {
                continue;
            }
            self.source_waits.remove(&h);
            if due && defer(self, &h) {
                self.source_due.add(now + UNREACHED_RECOUNT, h);
            } else if due {
                return Some(h);
            }
        }
        for _ in 0..checks {
            let Some(h) = self.source_due.pop_due(now) else {
                break;
            };
            let t = time(self, &h);
            if files.contains(&h) && t != 0 && t <= now && !self.source_waits.contains_key(&h) {
                if waits(self, &h, None) {
                    self.source_waits.insert(h, now);
                    continue;
                }
                if defer(self, &h) {
                    self.source_due.add(now + UNREACHED_RECOUNT, h);
                    continue;
                }
                return Some(h);
            }
        }
        for _ in 0..checks {
            let h = self.next_source(files)?;
            if time(self, &h) <= now && !self.source_waits.contains_key(&h) {
                if waits(self, &h, None) {
                    self.source_waits.insert(h, now);
                    continue;
                }
                if defer(self, &h) {
                    continue;
                }
                return Some(h);
            }
        }
        None
    }

    /// `CKadPublishCursor::Next`: the next file of `files` in this pass's
    /// order (one gone since is passed over), a new pass when it is used
    /// up. Files close in hash order share leading bits, so their sources
    /// land on the same nodes, which take 2 a minute from one sender: a
    /// pass puts the j-th file in hash order at slot j * T mod N, T near N
    /// over the golden ratio and prime to N, so neighbours are 0.38 N
    /// apart, files within 3 places at least 0.14 N (aMule-org #2499).
    fn next_source(&mut self, files: &HashSet<Md4Hash>) -> Option<Md4Hash> {
        for _ in 0..2 {
            while self.source_pos < self.source_order.len() {
                let h = self.source_order[self.source_pos];
                self.source_pos += 1;
                if files.contains(&h) {
                    return Some(h);
                }
            }
            self.source_order = publish_order(files);
            self.source_pos = 0;
        }
        None
    }

    /// The notes part of `CSharedFileList::Publish`: at most every two
    /// seconds, the next shared file in turn, when we commented or rated
    /// it and its notes are due (`PublishNotes`, every 24 hours, kept in
    /// `known.met`). `comment` gives a file's comment and rating; `running`
    /// is the notes publishes still going. Call it only with a route back
    /// to us, as [`Publisher::kad_publish`] needs.
    pub fn kad_publish_notes(
        &mut self,
        shared: &mut SharedFiles,
        running: usize,
        comment: impl Fn(&Md4Hash) -> Option<(String, u8)>,
        now: u64,
    ) -> Option<KadPublish> {
        if running >= MAX_NOTES_STORES || now < self.next_notes_time {
            return None;
        }
        self.next_notes_time = now + PUBLISH_INTERVAL;
        let hashes: Vec<Md4Hash> = shared.files().iter().map(|(f, _)| f.hash).collect();
        let start = self
            .notes_cursor
            .and_then(|c| hashes.iter().position(|h| *h == c))
            .map_or(0, |i| i + 1);
        let hash = *hashes.get(start % hashes.len().max(1))?;
        self.notes_cursor = Some(hash);
        let f = shared.get_mut(&hash)?;
        if u64::from(f.kad_last_publish_notes) > now {
            return None;
        }
        let (text, rating) = comment(&hash).filter(|(c, r)| !c.is_empty() || *r != 0)?;
        f.kad_last_publish_notes = (now + NOTES_REPUBLISH) as u32;
        Some(KadPublish::Notes {
            hash,
            size: f.size,
            tags: ed2k_kad::node::notes_publish_tags(&f.name, rating, &text),
        })
    }

    /// `CSharedFileList::Publish`: the Kad publishes to start now.
    /// `running` are the keyword and source publishes still going
    /// (`Kad::store_counts`); `reachable` says whether others can connect
    /// to us on `tcp_port` (a firewalled client needs a buddy, not ported,
    /// and publishes nothing). Keyword and source publishes each start at
    /// most every two seconds, one keyword in turn every 24 hours, one file
    /// as a source in turn every 5 hours (kept in `known.met`).
    pub fn kad_publish(
        &mut self,
        shared: &mut SharedFiles,
        running: (usize, usize),
        route: Option<SourceRoute>,
        tcp_port: u16,
        crypt_options: u8,
        now: u64,
    ) -> Vec<KadPublish> {
        let mut out = Vec::new();
        // No route back to us: nothing (`PublishesToKad`).
        let Some(route) = route else {
            return out;
        };
        if shared.shared_count() == 0 && shared.partials().next().is_none() {
            return out;
        }
        // The slots grow with the library (aMule-org #2650); each tick
        // looks at up to 100 keywords and files for those due, starting
        // as many as the free slots allow (#2499).
        let kw_slots = publish_slots(
            self.keywords.len(),
            KEYWORDS_PER_KEYWORD_SLOT,
            KEYWORD_SLOTS,
            self.max_keyword_slots,
        );
        let kw_starts = starts_now(kw_slots, running.0, KEYWORD_SLOTS_PER_START);
        // `PublishesKadKeywords`: not on the pointer alone, which only
        // keeps our source records from going stale (aMule-org #2582).
        let kw_starts = if route == SourceRoute::PointerOnly {
            0
        } else {
            kw_starts
        };
        if kw_starts > 0 && now >= self.next_keyword_time {
            self.next_keyword_time = now + PUBLISH_INTERVAL;
            for _ in 0..kw_starts {
                let Some(word) = self.pick_keyword(now) else {
                    break;
                };
                let k = self.keywords.get_mut(&word).unwrap();
                if now >= k.next_publish {
                    let first = k.next_publish == 0;
                    // Rotate, so the next publish starts after these.
                    let n = k.files.len().min(FILES_PER_KEYWORD);
                    let files: Vec<Md4Hash> = k.files.iter().take(n).copied().collect();
                    let len = k.files.len().max(1);
                    k.files.rotate_left(n % len);
                    k.next_publish = now + KEYWORD_REPUBLISH;
                    self.keyword_due.add(now + KEYWORD_REPUBLISH, word.clone());
                    self.keyword_due.started(first);
                    let files: Vec<(UInt128, Vec<Tag>)> = files
                        .iter()
                        .filter_map(|h| shared.get(h))
                        .map(|(f, _)| {
                            // `HasProperAICHHashSet`: its root, when the
                            // whole hash set is known.
                            let aich = shared
                                .aich_set(&f.hash)
                                .and(f.aich_hash.as_deref())
                                .and_then(|s| s.parse::<ed2k_types::AichHash>().ok())
                                .map(|h| h.0);
                            // Its media metadata after the rest, as aMule
                            // adds it (`GetMetaDataVer() > 0`).
                            let mut tags = keyword_publish_tags(&f.name, f.size, 1, aich);
                            tags.extend(ed2k_codec::tag::media_kad_tags(&f.media()));
                            (UInt128::from_be_bytes(f.hash.0), tags)
                        })
                        .collect();
                    if !files.is_empty() {
                        out.push(KadPublish::Keyword {
                            target: keyword_target(&word),
                            word,
                            files,
                        });
                    }
                }
            }
        }
        let files_count = shared.shared_count() + shared.partials().count();
        let src_slots = publish_slots(
            files_count,
            FILES_PER_SOURCE_SLOT,
            SOURCE_SLOTS,
            self.max_source_slots,
        );
        let src_starts = starts_now(src_slots, running.1, SOURCE_SLOTS_PER_START);
        if src_starts > 0 && now >= self.next_source_time {
            self.next_source_time = now + PUBLISH_INTERVAL;
            // The shared files, then the downloads with parts to give
            // (`GetNextKadFile` walks the shared list, part files in it).
            let mut hashes: Vec<Md4Hash> = shared.files().iter().map(|(f, _)| f.hash).collect();
            let partial: Vec<(Md4Hash, u64, u64)> = shared
                .partials()
                .filter(|p| shared.get(&p.info.hash).is_none())
                .map(|p| (p.info.hash, p.info.size, u64::from(p.kad_next_source)))
                .collect();
            hashes.extend(partial.iter().map(|(h, ..)| *h));
            let set: HashSet<Md4Hash> = hashes.iter().copied().collect();
            // A file's next publish time (0: never published): a shared
            // file's from known.met; a download's, its met's or ours.
            let times: HashMap<Md4Hash, u64> = shared
                .files()
                .iter()
                .map(|(f, _)| (f.hash, u64::from(f.kad_last_publish_src)))
                .chain(partial.iter().map(|&(h, _, met)| (h, met)))
                .collect();
            // `CanPublishSource`: a file last published naming another
            // buddy, or one when we now have none (or the other way), is
            // due at once: its records lead to a route we no longer have.
            let buddy_now = route_buddy(Some(route));
            let route_changed =
                |p: &Self, h: &Md4Hash| p.published_buddy.get(h).copied().flatten() != buddy_now;
            let time = |p: &Self, h: &Md4Hash| {
                let t = times.get(h).copied().unwrap_or(0);
                let t = t.max(p.partial_next_source.get(h).copied().unwrap_or(0));
                if t > now && route_changed(p, h) {
                    1
                } else {
                    t
                }
            };
            let mut src_starts = src_starts;
            // `IsKadPointerDue`: through a buddy, at once when it is not
            // the one the pointer names, else every 5 hours; in a source
            // slot, ahead of the next file. Without a buddy nothing goes
            // and the last pointer expires on its storers.
            if let SourceRoute::Buddy { at, id } = route {
                if self.buddy_pointer
                    && (self.pointer.buddy != Some(at) || now >= self.pointer.next_due)
                {
                    // `KadPointerStarted`: a republish for the same buddy
                    // keeps the last acknowledgement, still held.
                    let acknowledged = if self.pointer.buddy == Some(at) {
                        self.pointer.acknowledged
                    } else {
                        0
                    };
                    self.pointer = PointerState {
                        buddy: Some(at),
                        next_due: now + SOURCE_REPUBLISH,
                        acknowledged,
                    };
                    self.pointer_started_at = now;
                    out.push(KadPublish::Pointer {
                        tags: ed2k_kad::node::pointer_publish_tags(tcp_port, crypt_options, at, id),
                    });
                    src_starts -= 1;
                }
            }
            // `CountKadUnreachedDue`: once a buddy is back and a storer
            // took our pointer, the due files whose records lead nowhere
            // go first; those the pointer reaches wait until none is left.
            let live = self.pointer_live(Some(route), now);
            if self
                .unreached_counted
                .is_none_or(|c| now.saturating_sub(c) >= UNREACHED_RECOUNT)
            {
                self.unreached_counted = Some(now);
                self.unreached_due = if live {
                    set.iter()
                        .filter(|h| {
                            time(self, h) <= now && !self.reachable_by_pointer(live, h, now)
                        })
                        .count() as u64
                } else {
                    0
                };
            }
            let unreached = self.unreached_due;
            let defer =
                |p: &Self, h: &Md4Hash| unreached != 0 && p.reachable_by_pointer(live, h, now);
            for _ in 0..src_starts {
                let Some(hash) = self.pick_source(&set, &time, &defer, now) else {
                    break;
                };
                let first = time(self, &hash) == 0;
                // `IsKadSourceFillDue` (aMule-org #2582): without a buddy,
                // type 7 only fills. A file whose record with the pointer
                // route is still live leads to us through it: it is not
                // republished before that record expires.
                let marked_until = self
                    .ack_marked
                    .get(&hash)
                    .map(|&t| t + SOURCE_REPUBLISH)
                    .filter(|&until| route == SourceRoute::PointerOnly && now < until);
                if let Some(until) = marked_until {
                    // Its record's route is the one we have: not due
                    // again before it expires.
                    self.published_buddy.insert(hash, buddy_now);
                    match shared.get_mut(&hash) {
                        Some(f) => {
                            f.kad_last_publish_src = f.kad_last_publish_src.max(until as u32);
                        }
                        None => {
                            let next = self.partial_next_source.entry(hash).or_insert(0);
                            *next = (*next).max(until);
                        }
                    }
                    self.source_due.add(until, hash);
                    continue;
                }
                let changed = route_changed(self, &hash);
                let due = match shared.get_mut(&hash) {
                    // `PublishSrc` / `CanPublishSource`.
                    Some(f) if u64::from(f.kad_last_publish_src) <= now || changed => {
                        f.kad_last_publish_src = (now + SOURCE_REPUBLISH) as u32;
                        Some(f.size)
                    }
                    Some(_) => None,
                    // A download: its met's time, or ours until the met
                    // has caught up.
                    None => {
                        partial
                            .iter()
                            .find(|(h, ..)| *h == hash)
                            .and_then(|&(_, size, met)| {
                                let next = self.partial_next_source.entry(hash).or_insert(0);
                                (*next <= now && met <= now || changed).then(|| {
                                    *next = now + SOURCE_REPUBLISH;
                                    size
                                })
                            })
                    }
                };
                if let Some(size) = due {
                    self.published_buddy.insert(hash, buddy_now);
                    self.source_due.add(now + SOURCE_REPUBLISH, hash);
                    self.source_due.started(first);
                    {
                        let mut tags = match route {
                            SourceRoute::Open => source_publish_tags(size, tcp_port, crypt_options),
                            SourceRoute::DirectCallback { udp_port } => {
                                direct_callback_source_publish_tags(
                                    tcp_port,
                                    udp_port,
                                    crypt_options,
                                )
                            }
                            SourceRoute::Buddy { at, id } => {
                                buddy_source_publish_tags(size, tcp_port, crypt_options, at, id)
                            }
                            SourceRoute::Ipv6Only if self.ipv6.is_some() => {
                                ipv6_only_source_publish_tags(tcp_port, crypt_options)
                            }
                            SourceRoute::Ipv6Only => continue,
                            SourceRoute::PointerOnly if self.buddy_pointer => {
                                ipv6_only_source_publish_tags(tcp_port, crypt_options)
                            }
                            SourceRoute::PointerOnly => continue,
                        };
                        // eMuleAI's `ip6`, with every kind of record.
                        if let Some(a) = self.ipv6 {
                            tags.push(ed2k_kad::node::ipv6_tag(a));
                        }
                        // `DecideKadSourcePublish`: firewalled, as reached
                        // through our buddy.
                        // `Type7CarriesKadPointer`: the pointer route on
                        // type 7 too, with our IPv6 or alone (#2582).
                        let marked = self.buddy_pointer
                            && matches!(
                                route,
                                SourceRoute::Buddy { .. }
                                    | SourceRoute::Ipv6Only
                                    | SourceRoute::PointerOnly
                            );
                        out.push(KadPublish::Source {
                            hash,
                            size,
                            tags,
                            marked,
                        });
                    }
                }
            }
        }
        out
    }
}

/// A file that may be offered to the server.
struct Candidate {
    hash: Md4Hash,
    name: String,
    size: u64,
    complete: bool,
    prio: u32,
    media: ed2k_types::tags::Media,
}
