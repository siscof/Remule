// SPDX-License-Identifier: GPL-2.0-or-later
//! Iterative lookups and searches (`CSearch`, `CSearchManager`).
//!
//! A lookup starts from the 50 closest contacts we know, asks up to
//! [`ALPHA_QUERY`] of them for contacts closer to the target, and keeps
//! asking the best new ones; every second ("jump start") it asks the next
//! closest untried one. When a contact that answered comes up again, a
//! keyword or source search sends it the actual search request
//! (`StorePacket`) — if it is close enough ([`SEARCH_TOLERANCE`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;

use ed2k_codec::{Tag, TagName, TagValue};
use ed2k_types::kad::FindType;
use ed2k_types::tags::kad as tag;
use ed2k_types::{Md4Hash, UInt128};

use crate::contact::{is_lan_ip, Contact, UdpKey};
use crate::routing::RoutingTable;

/// `ALPHA_QUERY`: requests in flight.
pub const ALPHA_QUERY: usize = 5;
/// `SEARCHTOLERANCE`: how far (in the top 32 bits) a node may be from the
/// target and still be asked for results.
pub const SEARCH_TOLERANCE: u32 = 16_777_216;
/// `SEARCH*_LIFETIME` (seconds) of every kind here.
pub const LIFETIME: u64 = 45;
/// `SEARCHNODECOMP_LIFETIME`
pub const NODECOMP_LIFETIME: u64 = 10;
/// `SEARCHNODECOMP_TOTAL`
pub const NODECOMP_TOTAL: u32 = 10;
/// `SEARCHKEYWORD_TOTAL` / `SEARCHFILE_TOTAL`
pub const RESULTS_TOTAL: u32 = 300;
/// `SEARCHNOTES_TOTAL`: notes answers before a notes search stops.
pub const NOTES_TOTAL: u32 = 50;
/// `SEARCHSTOREFILE_LIFETIME`, `SEARCHSTOREKEYWORD_LIFETIME`: seconds.
pub const STORE_LIFETIME: u64 = 140;
/// `SEARCHSTORENOTES_LIFETIME`
pub const STORE_NOTES_LIFETIME: u64 = 100;
/// `SEARCHSTOREFILE_TOTAL`, `SEARCHSTOREKEYWORD_TOTAL`: nodes that took a publish.
pub const STORE_TOTAL: u32 = 10;
/// `SEARCHFINDBUDDY_LIFETIME`: seconds.
pub const FINDBUDDY_LIFETIME: u64 = 100;
/// `SEARCHFINDBUDDY_TOTAL`: buddy requests sent.
pub const FINDBUDDY_TOTAL: u32 = 10;
/// Files per keyword publish, and per packet.
pub const STORE_KEYWORD_FILES: usize = 150;
pub const STORE_KEYWORD_PER_PACKET: usize = 50;
/// How long a publish waits on its requests, and a lookup before the node
/// sets its estimate.
pub const STALL_MS: u64 = 3000;
/// How long a request past its wait is still timed (`PENDING_SAMPLE_GRACE_MS`).
pub const PENDING_GRACE_MS: u64 = 10_000;

/// What is being looked for.
#[derive(Debug, Clone, PartialEq)]
pub enum SearchKind {
    /// `NODE`: a routing lookup; it ends with the first answer.
    Node,
    /// `NODECOMPLETE`: the lookup of our own ID.
    NodeComplete,
    /// Files for a keyword; `terms` narrow it (`SetSearchTermData`).
    Keyword { terms: Vec<u8> },
    /// Sources of a file of this size.
    Source { size: u64 },
    /// `NOTES`: others' comments and ratings of a file of this size.
    Notes { size: u64 },
    /// `STOREKEYWORD`: publish these files (ID and tags) under the keyword.
    StoreKeyword { files: Vec<(UInt128, Vec<Tag>)> },
    /// `STOREFILE`: publish ourselves as a source of the file. `tags` are
    /// the source tags; the file size is added for nodes of version 2 on.
    /// `marked`: the buddy pointer marker (`bpv`) goes too, to storers
    /// whose receiver key we hold (aMule-org #2565).
    StoreSource {
        tags: Vec<Tag>,
        size: u64,
        marked: bool,
    },
    /// `STOREPOINTER` (aMule-org #2565): our buddy pointer, stored at our
    /// user hash with every bit flipped, only to storers whose receiver
    /// key we hold (others drop it); no size, as it names no file.
    StorePointer { tags: Vec<Tag> },
    /// `STORENOTES`: publish our comment and rating of a file. `tags` are
    /// the note's tags; the file size is added for nodes of version 2 on.
    StoreNotes { tags: Vec<Tag>, size: u64 },
    /// `FINDBUDDY`: we are firewalled; ask the nodes close to our Kad ID
    /// with every bit flipped to be our buddy.
    FindBuddy,
    /// `NODEFWCHECKUDP`: a lookup of a random target whose answers only
    /// feed the UDP firewall test (nodes that do not know us).
    NodeFwCheckUdp,
}

impl SearchKind {
    fn request_count(&self) -> u8 {
        match self {
            SearchKind::Node | SearchKind::NodeComplete | SearchKind::NodeFwCheckUdp => {
                FindType::FindNode.into()
            }
            SearchKind::Keyword { .. } | SearchKind::Source { .. } | SearchKind::Notes { .. } => {
                FindType::FindValue.into()
            }
            SearchKind::StoreKeyword { .. }
            | SearchKind::StoreSource { .. }
            | SearchKind::StorePointer { .. }
            | SearchKind::StoreNotes { .. }
            | SearchKind::FindBuddy => FindType::Store.into(),
        }
    }

    fn is_store(&self) -> bool {
        matches!(
            self,
            SearchKind::StoreKeyword { .. }
                | SearchKind::StoreSource { .. }
                | SearchKind::StorePointer { .. }
                | SearchKind::StoreNotes { .. }
        )
    }

    /// `SEARCH*_LIFETIME`
    fn lifetime(&self) -> u64 {
        if matches!(self, SearchKind::StoreNotes { .. }) {
            STORE_NOTES_LIFETIME
        } else if self.is_store() {
            STORE_LIFETIME
        } else if matches!(self, SearchKind::FindBuddy) {
            FINDBUDDY_LIFETIME
        } else {
            LIFETIME
        }
    }
}

/// What a search wants sent.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// `KADEMLIA2_REQ` asking for `count` contacts close to the target.
    FindNodes { to: Contact, count: u8 },
    /// `KADEMLIA2_SEARCH_KEY_REQ`
    SearchKey { to: Contact, terms: Vec<u8> },
    /// `KADEMLIA2_SEARCH_SOURCE_REQ`
    SearchSource { to: Contact, size: u64 },
    /// `KADEMLIA2_SEARCH_NOTES_REQ`
    SearchNotes { to: Contact, size: u64 },
    /// `KADEMLIA2_PUBLISH_KEY_REQ` with up to 50 files.
    PublishKey {
        to: Contact,
        files: Vec<(UInt128, Vec<Tag>)>,
    },
    /// `KADEMLIA2_PUBLISH_SOURCE_REQ`
    PublishSource { to: Contact, tags: Vec<Tag> },
    /// `KADEMLIA2_PUBLISH_NOTES_REQ`
    PublishNotes { to: Contact, tags: Vec<Tag> },
    /// `KADEMLIA_FINDBUDDY_REQ`
    FindBuddy { to: Contact },
}

/// A file found by a keyword search (`ProcessResultKeyword`).
#[derive(Debug, Clone, PartialEq)]
pub struct KeywordResult {
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    pub file_type: String,
    pub format: String,
    pub artist: String,
    pub album: String,
    pub title: String,
    pub length: u32,
    pub bitrate: u32,
    pub codec: String,
    /// Sources (0 when the node says more than 65500).
    pub availability: u32,
    /// `TAG_PUBLISHINFO`: different names (8 bits), publishers (8), trust ×100 (16).
    pub publish_info: u32,
    /// The node that answered.
    pub from: Ipv4Addr,
    /// `TAG_KADAICHHASHRESULT`, with `KadProtocol10` and from a node that
    /// stores AICH hashes: the one root a third and at least two of the
    /// publishers agree on (`SelectCandidate`), as the node tells it. A
    /// candidate only: the node reports both counts.
    pub aich: Option<crate::aich::AichHash>,
}

/// A source found by a source search (`ProcessResultFile`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceResult {
    /// The source's user hash.
    pub user_hash: Md4Hash,
    /// 1: high ID, 3: firewalled with a buddy, 4/5/6: newer kinds.
    pub source_type: u8,
    pub ip: Ipv4Addr,
    pub tcp_port: u16,
    pub udp_port: u16,
    /// A firewalled source's buddy (types 3 and 5): its IP and Kad port...
    pub buddy_ip: Ipv4Addr,
    pub buddy_port: u16,
    /// ...and the ID callbacks for the source go by (`TAG_BUDDYHASH`, read
    /// in aMule's layout whatever the publisher wrote).
    pub buddy_id: Option<UInt128>,
    pub crypt_options: u8,
    /// eMuleAI's `ip6`: the source's own IPv6 (`DecodeIPv6HexTag`: exactly
    /// 32 hex characters, or none).
    pub ipv6: Option<std::net::Ipv6Addr>,
    /// The record carried `bpv` = [`POINTER_VERSION`] (aMule-org #2568,
    /// the first `bpv` only, as a storer reads it): a pointer at
    /// [`crate::node::pointer_key`] of the source names its current buddy.
    pub pointer: bool,
}

/// `ConvertBuddyIdLayout`: eMule (and emule-qt, eMuleAI) write a buddy ID
/// with each 4-byte group reversed against aMule's (`ToByteArray`); the
/// change is its own inverse.
pub fn buddy_id_other_layout(id: UInt128) -> UInt128 {
    let b = id.to_be_bytes();
    let mut o = [0u8; 16];
    for g in 0..4 {
        for i in 0..4 {
            o[g * 4 + i] = b[g * 4 + (3 - i)];
        }
    }
    UInt128::from_be_bytes(o)
}

/// `MatchesBuddyIdEitherLayout`
pub fn same_buddy_id(received: UInt128, expected: UInt128) -> bool {
    received == expected || received == buddy_id_other_layout(expected)
}

/// A 32-digit hex string (`CMD4Hash::Decode`), either case.
fn decode_hex16(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = (b[2 * i] as char).to_digit(16)?;
        let lo = (b[2 * i + 1] as char).to_digit(16)?;
        *o = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// A result.
#[derive(Debug, Clone, PartialEq)]
pub enum Found {
    Keyword(Box<KeywordResult>),
    Source(SourceResult),
    Note(NoteResult),
}

/// Someone's note of a file found by a notes search (`ProcessResultNotes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteResult {
    /// Who published it (their Kad ID).
    pub source: UInt128,
    /// From where, when the node said.
    pub ip: Ipv4Addr,
    /// The name they know the file by.
    pub name: String,
    /// 0 (none) to 5.
    pub rating: u8,
    pub comment: String,
}

/// `ProcessResultNotes`: the first name, the rating and the comment; a
/// note with neither a rating nor a comment says nothing.
pub fn note_result(answer: UInt128, tags: &[Tag]) -> Option<NoteResult> {
    let mut r = NoteResult {
        source: answer,
        ip: Ipv4Addr::UNSPECIFIED,
        name: String::new(),
        rating: 0,
        comment: String::new(),
    };
    for t in tags {
        let n = &t.name;
        if n.is(tag::SOURCEIP) {
            r.ip = Ipv4Addr::from(t.as_int().unwrap_or(0) as u32);
        } else if n.is(tag::FILENAME) {
            if r.name.is_empty() {
                r.name = str_of(t);
            }
        } else if n.is(tag::FILERATING) {
            r.rating = t.as_int().unwrap_or(0).min(5) as u8;
        } else if n.is(tag::DESCRIPTION) {
            r.comment = str_of(t);
        }
    }
    (r.rating != 0 || !r.comment.is_empty()).then_some(r)
}

/// `KADEMLIA_FIND_VALUE_MORE_REASKS`: the user's "More" asks again at
/// most this many times a search.
pub const MORE_REASKS: usize = 4;

/// One lookup.
#[derive(Debug, Clone)]
pub struct Search {
    pub id: u32,
    pub kind: SearchKind,
    pub target: UInt128,
    possible: BTreeMap<UInt128, Contact>,
    tried: BTreeMap<UInt128, Contact>,
    best: BTreeMap<UInt128, Contact>,
    responded: BTreeMap<UInt128, bool>,
    requested_more: HashSet<UInt128>,
    pub answers: u32,
    /// Search requests sent.
    pub requests: u32,
    pub created: u64,
    /// When the last answer came, in ms.
    last_response_ms: u64,
    /// The routing requests not answered yet, by the contact asked: when
    /// they went, in ms (aMule-org #2987's `m_pendingRequests`).
    pending: HashMap<UInt128, u64>,
    /// The node's clock in ms, set before each call; none: `now` seconds.
    pub clock_ms: Option<u64>,
    /// How long a lookup waits on its requests before asking the next
    /// node: [`crate::fast_kad::FastKad`]'s estimate, set by the node; a
    /// publish always waits 3 s.
    pub max_pending_ms: u64,
    /// The last answer's round-trip time, for the estimator: its IP and ms.
    pub rtt: Option<(u32, u32)>,
    stopping: bool,
    /// The closest node asked for results.
    pub closest_found: Option<UInt128>,
    /// The keyword a keyword search looks up, for its lookup report.
    pub keyword: String,
    /// What it asked and heard, for its lookup report.
    pub trace: crate::lookups::LookupTrace,
    /// The node's send budgets ([`crate::send_budget`]); none, nothing
    /// held back.
    pub budgets: Option<crate::send_budget::Shared>,
    /// Started from the nodes of the last publish ([`Search::add_seeds`]).
    pub seeded: bool,
    /// The distances of those seeds, all asked at once by [`Search::go`].
    seeds: Vec<UInt128>,
}

impl Search {
    pub fn new(id: u32, kind: SearchKind, target: UInt128, now: u64) -> Self {
        Search {
            id,
            kind,
            target,
            possible: BTreeMap::new(),
            tried: BTreeMap::new(),
            best: BTreeMap::new(),
            responded: BTreeMap::new(),
            requested_more: HashSet::new(),
            answers: 0,
            requests: 0,
            created: now,
            last_response_ms: 0,
            pending: HashMap::new(),
            clock_ms: None,
            max_pending_ms: STALL_MS,
            rtt: None,
            stopping: false,
            closest_found: None,
            keyword: String::new(),
            trace: Default::default(),
            budgets: None,
            seeded: false,
            seeds: Vec::new(),
        }
    }

    /// `AddPublishSeeds` (aMule-org #2524, #2550): a publish starts from the
    /// nodes that took the last one, before [`Search::go`]. They are near
    /// the target already, so all are asked at once, beside the closest
    /// contacts of the routing table.
    pub fn add_seeds(&mut self, routing: &RoutingTable, seeds: impl IntoIterator<Item = Contact>) {
        let mut seeds = seeds.into_iter().peekable();
        if seeds.peek().is_none() {
            return;
        }
        self.possible.extend(routing.closest_to(3, self.target, 50));
        for c in seeds {
            let d = c.id ^ self.target;
            self.seeds.push(d);
            self.possible.entry(d).or_insert(c);
        }
        self.seeded = !self.seeds.is_empty();
    }

    /// `KeepPublishSeeds`: the nodes within [`SEARCH_TOLERANCE`] that
    /// answered, the closest first, for the next publish; none when there
    /// are none, or when a seeded publish was acknowledged by fewer than
    /// [`crate::publish_seeds::MIN_SEEDED_ACKS`] nodes (its seeds have
    /// drifted; the next one looks it up afresh).
    pub fn publish_seeds(&self) -> Vec<crate::publish_seeds::Seed> {
        if self.seeded && self.answering_nodes() < crate::publish_seeds::MIN_SEEDED_ACKS {
            return Vec::new();
        }
        self.responded
            .keys()
            .take_while(|d| d.chunk(0) <= SEARCH_TOLERANCE)
            .filter_map(|d| self.tried.get(d))
            .take(crate::publish_seeds::MAX_SEEDS)
            .map(crate::publish_seeds::Seed::of)
            .collect()
    }

    /// The requests about to be sent, traced (`now` in seconds).
    /// `now` in ms: the node's clock when it set one.
    fn now_ms(&self, now: u64) -> u64 {
        self.clock_ms.unwrap_or(now * 1000)
    }

    fn traced(&mut self, actions: Vec<Action>, now: u64) -> Vec<Action> {
        let now_ms = self.now_ms(now);
        for a in &actions {
            if let Action::FindNodes { to, .. } = a {
                self.pending.insert(to.id, now_ms);
            }
            let (to, routing) = match a {
                Action::FindNodes { to, .. } => (to, true),
                Action::SearchKey { to, .. }
                | Action::SearchSource { to, .. }
                | Action::SearchNotes { to, .. }
                | Action::PublishKey { to, .. }
                | Action::PublishSource { to, .. }
                | Action::PublishNotes { to, .. }
                | Action::FindBuddy { to } => (to, false),
            };
            let at = (to.ip, to.udp_port);
            if routing {
                self.trace
                    .query(at, to.id, now * 1000, to.version, to.id ^ self.target);
            } else {
                self.trace.item_request(at);
            }
        }
        actions
    }

    /// A node answered a search request (`ProcessResultReply`).
    pub fn item_reply(&mut self, from_ip: u32, from_port: u16) {
        self.trace.item_reply((from_ip, from_port));
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping
    }

    /// Contacts asked so far.
    pub fn tried(&self) -> usize {
        self.tried.len()
    }

    /// `Go`
    pub fn go(&mut self, routing: &RoutingTable) -> Vec<Action> {
        if self.possible.is_empty() {
            self.possible = routing.closest_to(3, self.target, 50);
        }
        let n = match self.kind {
            SearchKind::Node => 1,
            _ => ALPHA_QUERY.min(self.possible.len()),
        };
        let first: Vec<(UInt128, Contact)> = self
            .possible
            .iter()
            .take(n)
            .map(|(d, c)| (*d, c.clone()))
            .collect();
        let mut out = Vec::new();
        for (d, c) in first {
            self.tried.insert(d, c.clone());
            out.extend(self.find_value(&c, false));
        }
        for d in std::mem::take(&mut self.seeds) {
            if self.tried.contains_key(&d) {
                continue;
            }
            let Some(c) = self.possible.get(&d).cloned() else {
                continue;
            };
            self.tried.insert(d, c.clone());
            out.extend(self.find_value(&c, false));
        }
        let created = self.created;
        self.traced(out, created)
    }

    /// `SendFindValue`
    fn find_value(&mut self, c: &Contact, more: bool) -> Option<Action> {
        if self.stopping || c.version < 2 {
            return None;
        }
        let mut count = self.kind.request_count();
        if more {
            self.requested_more.insert(c.id);
            count = FindType::FIND_VALUE_MORE.into();
        }
        // No requests left for it this minute: passed over, as if dead
        // (asked for more, it counts as asked, or it is picked again).
        if let Some(b) = &self.budgets {
            let mut b = b.lock().unwrap_or_else(|e| e.into_inner());
            let now = b.now;
            if !b.lookups.take(c.ip, now, 1) {
                return None;
            }
        }
        Some(Action::FindNodes {
            to: c.clone(),
            count,
        })
    }

    /// `CSearch::RequestMoreResults`, the user's "More": one node that has
    /// answered (the closest first), not asked so before, asked again for
    /// [`FindType::FIND_VALUE_MORE`] contacts instead of two, at most
    /// [`MORE_REASKS`] times a search, and only for a lookup that asks for
    /// values. None when there is no one left to ask.
    pub fn request_more(&mut self) -> Option<Action> {
        if self.stopping
            || self.kind.request_count() != u8::from(FindType::FindValue)
            || self.requested_more.len() >= MORE_REASKS
        {
            return None;
        }
        let c = self
            .responded
            .keys()
            .filter_map(|d| self.tried.get(d))
            .find(|c| !self.requested_more.contains(&c.id))?
            .clone();
        let a = self.find_value(&c, true);
        if let (Some(Action::FindNodes { to, .. }), Some(ms)) = (&a, self.clock_ms) {
            self.pending.insert(to.id, ms);
        }
        a
    }

    /// `CanReaskMore`: whether [`Search::request_more`] could still ask.
    pub fn can_reask_more(&self) -> bool {
        !self.stopping
            && self.kind.request_count() == u8::from(FindType::FindValue)
            && self.requested_more.len() < MORE_REASKS
    }

    /// `PrepareToStop`: no more requests; the search ends 15 s from `now`.
    pub fn stop_at(&mut self, now: u64) {
        if !self.stopping {
            self.created = (now + 15).saturating_sub(self.kind.lifetime());
            self.stopping = true;
        }
    }

    /// `CSearchManager::JumpStart` for this search: whether it is over,
    /// and what to send.
    pub fn tick(&mut self, now: u64) -> (bool, Vec<Action>) {
        let age_end = self.created + self.kind.lifetime();
        match self.kind {
            SearchKind::Node | SearchKind::NodeFwCheckUdp => {
                if age_end < now {
                    return (true, Vec::new());
                }
            }
            SearchKind::NodeComplete => {
                if age_end < now
                    || (self.created + NODECOMP_LIFETIME < now && self.answers > NODECOMP_TOTAL)
                {
                    return (true, Vec::new());
                }
            }
            SearchKind::Keyword { .. } | SearchKind::Source { .. } | SearchKind::Notes { .. } => {
                if age_end < now {
                    return (true, Vec::new());
                }
                let total = if matches!(self.kind, SearchKind::Notes { .. }) {
                    NOTES_TOTAL
                } else {
                    RESULTS_TOTAL
                };
                if self.answers > total || age_end - 20 < now {
                    self.stop_at(now);
                    return (false, Vec::new());
                }
            }
            SearchKind::StoreKeyword { .. }
            | SearchKind::StoreSource { .. }
            | SearchKind::StorePointer { .. }
            | SearchKind::StoreNotes { .. } => {
                if age_end < now {
                    return (true, Vec::new());
                }
                if self.answering_nodes() > STORE_TOTAL || age_end - 20 < now {
                    self.stop_at(now);
                    return (false, Vec::new());
                }
            }
            SearchKind::FindBuddy => {
                if age_end < now {
                    return (true, Vec::new());
                }
                if self.answers > FINDBUDDY_TOTAL || age_end - 20 < now {
                    self.stop_at(now);
                    return (false, Vec::new());
                }
            }
        }
        let out = self.jump_start(now);
        (false, self.traced(out, now))
    }

    /// `JumpStart`
    ///
    /// A lookup waits on its requests as long as recent answers suggest
    /// (aMule-org #2987), a publish 3 s. A request past that is no longer
    /// waited on, but its record stays [`PENDING_GRACE_MS`] longer: a late
    /// answer is the sample the estimator needs to grow again.
    fn jump_start(&mut self, now: u64) -> Vec<Action> {
        let now_ms = self.now_ms(now);
        let max = if self.kind.is_store() {
            STALL_MS
        } else {
            self.max_pending_ms
        };
        self.pending
            .retain(|_, sent| now_ms.saturating_sub(*sent) < max + PENDING_GRACE_MS);
        if self.last_response_ms + max > now_ms {
            return Vec::new();
        }
        if self.possible.is_empty() {
            self.stop_at(now);
            return Vec::new();
        }
        let find_value: u8 = FindType::FindValue.into();
        let fv = find_value as usize;
        // Nobody of the first ones answered: ask one that did for more contacts.
        if self.requested_more.is_empty()
            && self.kind.request_count() == find_value
            && self.tried.len() >= 3 * fv
            && !self
                .tried
                .keys()
                .take(fv)
                .any(|d| self.responded.contains_key(d))
        {
            let next = self
                .tried
                .iter()
                .skip(fv)
                .find(|(d, _)| self.responded.contains_key(*d))
                .map(|(_, c)| c.clone());
            if let Some(c) = next {
                return self.find_value(&c, true).into_iter().collect();
            }
        }
        let mut out = Vec::new();
        let stores_before = self.requests;
        while let Some((&d, c)) = self.possible.iter().next() {
            let c = c.clone();
            if !self.tried.contains_key(&d)
                && self.seeded
                && self.kind.is_store()
                && self.requests > stores_before
                && self.requests > STORE_TOTAL
            {
                // A seeded publish that just sent enough stores gives their
                // acknowledgements a full stall period before asking a node
                // past its seeds.
                self.last_response_ms = now_ms;
                break;
            }
            if let std::collections::btree_map::Entry::Vacant(e) = self.tried.entry(d) {
                e.insert(c.clone());
                out.extend(self.find_value(&c, false));
                break;
            }
            if self.responded.contains_key(&d) {
                out.extend(self.store_packet(d, &c));
            }
            self.possible.remove(&d);
        }
        out
    }

    /// `StorePacket`: the search request to a close node that answered.
    fn store_packet(&mut self, d: UInt128, from: &Contact) -> Option<Action> {
        if self.closest_found.is_none_or(|c| d < c) {
            self.closest_found = Some(d);
        }
        if d.chunk(0) > SEARCH_TOLERANCE && !is_lan_ip(from.ip) {
            return None;
        }
        if self.kind.is_store() {
            return self.store_to(from);
        }
        if matches!(self.kind, SearchKind::FindBuddy) {
            // A safeguard: no more than so many asked. Each request counts
            // as an answer (`m_answers++`).
            if self.answers > FINDBUDDY_TOTAL {
                return None;
            }
            // `IsFailedBuddyIP`: its buddy connection failed lately.
            if let Some(b) = &self.budgets {
                let b = b.lock().unwrap_or_else(|e| e.into_inner());
                if b.failed_buddies.get(&from.ip).is_some_and(|&t| b.now < t) {
                    return None;
                }
            }
            self.answers += 1;
            self.requests += 1;
            return Some(Action::FindBuddy { to: from.clone() });
        }
        // Kad1 nodes (before version 3) are not asked.
        if from.version < 3 {
            return None;
        }
        let a = match &self.kind {
            SearchKind::Keyword { terms } => Action::SearchKey {
                to: from.clone(),
                terms: terms.clone(),
            },
            SearchKind::Source { size } => Action::SearchSource {
                to: from.clone(),
                size: *size,
            },
            SearchKind::Notes { size } => Action::SearchNotes {
                to: from.clone(),
                size: *size,
            },
            _ => return None,
        };
        self.requests += 1;
        Some(a)
    }

    /// `StorePacket` for the store kinds: publish to a close node, until
    /// enough took it.
    fn store_to(&mut self, from: &Contact) -> Option<Action> {
        if self.answering_nodes() > STORE_TOTAL {
            return None;
        }
        // Kad2 publishing needs version 2.
        if from.version < 2 {
            return None;
        }
        // No stores left for it this minute: the next node in takes it.
        if let Some(b) = &self.budgets {
            let mut b = b.lock().unwrap_or_else(|e| e.into_inner());
            let now = b.now;
            let ok = match &self.kind {
                SearchKind::StoreKeyword { files } => b.keyword_stores.take(
                    from.ip,
                    now,
                    files
                        .len()
                        .min(STORE_KEYWORD_FILES)
                        .div_ceil(STORE_KEYWORD_PER_PACKET),
                ),
                SearchKind::StoreSource { .. } | SearchKind::StorePointer { .. } => {
                    b.source_stores.take(from.ip, now, 1)
                }
                _ => true,
            };
            if !ok {
                return None;
            }
        }
        let a = match &self.kind {
            SearchKind::StoreKeyword { files } => {
                if files.is_empty() {
                    return None;
                }
                let files: Vec<_> = files
                    .iter()
                    .take(STORE_KEYWORD_FILES)
                    .take(STORE_KEYWORD_PER_PACKET)
                    .cloned()
                    .collect();
                Action::PublishKey {
                    to: from.clone(),
                    files,
                }
            }
            SearchKind::StoreSource { tags, size, marked } => {
                let mut tags = tags.clone();
                if from.version >= 2 {
                    tags.push(Tag::new(
                        TagName::Str(tag::FILESIZE.to_vec()),
                        TagValue::int(*size),
                    ));
                }
                // `SendsKadPointer`: a storer without our key drops it. A
                // type 7 with no route but the pointer goes to none of
                // those (aMule-org #2582).
                if *marked && !from.udp_key.is_empty() {
                    tags.push(pointer_tag());
                } else if *marked && pointer_only(&tags) {
                    return None;
                }
                Action::PublishSource {
                    to: from.clone(),
                    tags,
                }
            }
            SearchKind::StorePointer { tags } => {
                if from.udp_key.is_empty() {
                    return None;
                }
                Action::PublishSource {
                    to: from.clone(),
                    tags: tags.clone(),
                }
            }
            SearchKind::StoreNotes { tags, size } => {
                let mut tags = tags.clone();
                tags.push(Tag::new(
                    TagName::Str(tag::FILESIZE.to_vec()),
                    TagValue::int(*size),
                ));
                Action::PublishNotes {
                    to: from.clone(),
                    tags,
                }
            }
            _ => return None,
        };
        self.requests += 1;
        Some(a)
    }

    /// `GetAnswers` (`AnsweringNodes`, aMule-org #2555): the nodes the
    /// answers stand for. A keyword store sends each node one packet per
    /// 50 files (at most 150), and each packet is answered.
    pub fn answering_nodes(&self) -> u32 {
        let packets = match &self.kind {
            SearchKind::StoreKeyword { files } => files
                .len()
                .min(STORE_KEYWORD_FILES)
                .div_ceil(STORE_KEYWORD_PER_PACKET)
                as u32,
            _ => 0,
        };
        self.answers.checked_div(packets).unwrap_or(self.answers)
    }

    /// A node answered a publish (`ProcessPublishResult`).
    pub fn publish_answered(&mut self) {
        if self.kind.is_store() {
            self.answers += 1;
        }
    }

    /// `ProcessResponse`: contacts from a `KADEMLIA2_RES` for this target.
    pub fn process_response(
        &mut self,
        from_ip: u32,
        from_port: u16,
        sender_key: UdpKey,
        results: Vec<Contact>,
        now: u64,
    ) -> Vec<Action> {
        let now_ms = self.now_ms(now);
        self.last_response_ms = now_ms;
        self.trace.reply((from_ip, from_port), now * 1000);
        let from = self
            .tried
            .iter()
            .find(|(_, c)| c.ip == from_ip && c.udp_port == from_port)
            .map(|(d, c)| (*d, c.id));
        // The answer closes its request, and its round-trip time goes to
        // the estimator.
        if let Some(sent) = from.and_then(|(_, id)| self.pending.remove(&id)) {
            self.rtt = Some((
                from_ip,
                u32::try_from(now_ms.saturating_sub(sent)).unwrap_or(u32::MAX),
            ));
        }
        let more = from.is_some_and(|(_, id)| self.requested_more.contains(&id));
        let limit = self.kind.request_count() as usize;
        let more_limit = u8::from(FindType::FIND_VALUE_MORE) as usize;
        if results.len() > limit && !(more && results.len() <= more_limit) {
            return Vec::new();
        }
        if let Some((d, _)) = from {
            if let Some(c) = self.tried.get_mut(&d) {
                if c.udp_key.is_empty() && !sender_key.is_empty() {
                    c.udp_key = sender_key;
                }
            }
        }
        if self.kind == SearchKind::Node {
            self.answers += 1;
            self.possible.clear();
            return Vec::new();
        }
        let Some((from_d, _)) = from else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut closer = false;
        let mut ips: HashSet<u32> = HashSet::from([from_ip]);
        let mut subnets: HashMap<u32, u32> = HashMap::from([(from_ip & 0xFFFF_FF00, 1)]);
        for c in results {
            let d = c.id ^ self.target;
            if d < from_d {
                closer = true;
            }
            if self.possible.contains_key(&d) || self.tried.contains_key(&d) {
                continue;
            }
            // At most one per IP and two per /24 from one answer.
            if !ips.insert(c.ip) {
                continue;
            }
            let sn = c.ip & 0xFFFF_FF00;
            if !is_lan_ip(c.ip) {
                let n = subnets.entry(sn).or_insert(0);
                if *n >= 2 {
                    continue;
                }
                *n += 1;
            } else {
                subnets.insert(sn, 1);
            }
            self.possible.insert(d, c.clone());
            self.trace.referral(
                (c.ip, c.udp_port),
                (from_ip, from_port),
                now * 1000,
                d < from_d,
                d,
            );
            if d < from_d {
                let top = if self.best.len() < ALPHA_QUERY {
                    true
                } else {
                    let worst = *self.best.keys().next_back().expect("not empty");
                    if d < worst {
                        self.best.remove(&worst);
                        true
                    } else {
                        false
                    }
                };
                if top {
                    self.best.insert(d, c.clone());
                    self.tried.insert(d, c.clone());
                    out.extend(self.find_value(&c, false));
                }
            }
        }
        self.responded.insert(from_d, closer);
        if self.kind == SearchKind::NodeComplete {
            self.answers += 1;
        }
        self.traced(out, now)
    }

    /// `ProcessResult`: one answer of a `KADEMLIA2_SEARCH_RES`, from the
    /// node at `from_ip`:`from_port`. With `protocol10`, a result's AICH
    /// tag is taken from a node we asked whose version is 0x09 or later
    /// (`ProcessResultKeyword`); from an older one, or one we cannot find,
    /// it is filtered.
    pub fn process_result(
        &mut self,
        answer: UInt128,
        tags: &[Tag],
        from_ip: u32,
        from_port: u16,
        protocol10: bool,
    ) -> Option<Found> {
        let aich_from = protocol10
            && self.tried.values().any(|c| {
                c.ip == from_ip
                    && c.udp_port == from_port
                    && c.version >= ed2k_types::kad::version::V9_50A
            });
        let found = match self.kind {
            SearchKind::Keyword { .. } => keyword_result(answer, tags, from_ip, aich_from)
                .map(|k| Found::Keyword(Box::new(k))),
            SearchKind::Source { .. } => source_result(answer, tags).map(Found::Source),
            SearchKind::Notes { .. } => note_result(answer, tags).map(Found::Note),
            _ => None,
        };
        if found.is_some() {
            self.answers += 1;
            self.trace.result((from_ip, from_port));
        }
        found
    }
}

fn str_of(t: &Tag) -> String {
    t.as_str().unwrap_or_default().to_owned()
}

/// `ProcessResultKeyword`: `None` without a name and a size. `aich_from`:
/// the answering node may send an AICH tag (see [`Search::process_result`]).
pub fn keyword_result(
    answer: UInt128,
    tags: &[Tag],
    from_ip: u32,
    aich_from: bool,
) -> Option<KeywordResult> {
    let mut r = KeywordResult {
        hash: Md4Hash(answer.to_be_bytes()),
        name: String::new(),
        size: 0,
        file_type: String::new(),
        format: String::new(),
        artist: String::new(),
        album: String::new(),
        title: String::new(),
        length: 0,
        bitrate: 0,
        codec: String::new(),
        availability: 0,
        publish_info: 0,
        from: Ipv4Addr::from(from_ip),
        aich: None,
    };
    let mut has_size = false;
    let mut aich_hashes = Vec::new();
    for t in tags {
        let n = &t.name;
        let int = t.as_int().unwrap_or(0);
        if n.is(tag::FILENAME) {
            r.name = str_of(t);
        } else if n.is(tag::FILESIZE) {
            if let Some(b) = t.as_bytes().filter(|b| b.len() == 8) {
                r.size = u64::from_le_bytes(b.try_into().ok()?);
                has_size = true;
            } else if let Some(v) = t.as_int() {
                r.size = v;
                has_size = true;
            }
        } else if n.is(tag::FILETYPE) {
            r.file_type = str_of(t);
        } else if n.is(tag::FILEFORMAT) {
            r.format = str_of(t);
        } else if n.is(tag::MEDIA_ARTIST) {
            r.artist = str_of(t);
        } else if n.is(tag::MEDIA_ALBUM) {
            r.album = str_of(t);
        } else if n.is(tag::MEDIA_TITLE) {
            r.title = str_of(t);
        } else if n.is(tag::MEDIA_LENGTH) {
            r.length = int as u32;
        } else if n.is(tag::MEDIA_BITRATE) {
            r.bitrate = int as u32;
        } else if n.is(tag::MEDIA_CODEC) {
            r.codec = str_of(t);
        } else if n.is(tag::SOURCES) {
            r.availability = if int > 65500 { 0 } else { int as u32 };
        } else if n.is(tag::PUBLISHINFO) {
            r.publish_info = int as u32;
        } else if aich_from && n.is(tag::KADAICHHASHRESULT) {
            // A corrupt one is ignored.
            if let TagValue::Bsob(b) = &t.value {
                aich_hashes = crate::aich::decode_result_tag(b).unwrap_or_default();
            }
        }
    }
    let publishers = (r.publish_info >> 16) & 0xFF;
    r.aich = crate::aich::select_candidate(&aich_hashes, publishers).map(|h| h.hash);
    (!r.name.is_empty() && has_size).then_some(r)
}

/// `ProcessResultFile`: `None` for a type aMule ignores (2, or unknown).
pub fn source_result(answer: UInt128, tags: &[Tag]) -> Option<SourceResult> {
    let mut r = SourceResult {
        user_hash: Md4Hash(answer.to_be_bytes()),
        source_type: 0,
        ip: Ipv4Addr::UNSPECIFIED,
        tcp_port: 0,
        udp_port: 0,
        buddy_ip: Ipv4Addr::UNSPECIFIED,
        buddy_port: 0,
        buddy_id: None,
        crypt_options: 0,
        ipv6: None,
        pointer: false,
    };
    let mut ip_seen = false;
    let mut pointer_seen = false;
    for t in tags {
        let n = &t.name;
        let int = t.as_int().unwrap_or(0);
        if n.is(tag::BUDDYPOINTER) {
            if !pointer_seen {
                r.pointer = t.as_int() == Some(u64::from(POINTER_VERSION));
            }
            pointer_seen = true;
        } else if n.is(tag::SOURCETYPE) {
            r.source_type = int as u8;
        } else if n.is(tag::SOURCEIP) {
            // The storer writes one, from the packet's address: another is
            // a publisher's, let through by a storer that keeps it
            // (aMule-org #2543). Such a result is skipped.
            if ip_seen {
                return None;
            }
            ip_seen = true;
            r.ip = Ipv4Addr::from(int as u32);
        } else if n.is(tag::SOURCEPORT) {
            r.tcp_port = int as u16;
        } else if n.is(tag::SOURCEUPORT) {
            r.udp_port = int as u16;
        } else if n.is(tag::SERVERIP) {
            // The buddy's `GetIP()`: network order, unlike the Kad IPs.
            r.buddy_ip = Ipv4Addr::from((int as u32).to_le_bytes());
        } else if n.is(tag::SERVERPORT) {
            r.buddy_port = int as u16;
        } else if n.is(tag::BUDDYHASH) {
            // Published in eMule's layout: turned into aMule's.
            if let TagValue::String(s) = &t.value {
                r.buddy_id =
                    decode_hex16(s).map(|b| buddy_id_other_layout(UInt128::from_be_bytes(b)));
            }
        } else if n.is(tag::ENCRYPTION) {
            r.crypt_options = int as u8;
        } else if n.is(tag::IPV6) {
            // The serving buddy's (`bi6`) is not dialled: buddies are
            // reached over IPv4 only.
            if let TagValue::String(s) = &t.value {
                r.ipv6 = decode_hex16(s)
                    .filter(|_| s.len() == 32)
                    .map(std::net::Ipv6Addr::from);
            }
        }
    }
    // Type 7: "reach me by the routes in my tags", here `ip6` or the
    // buddy pointer route (aMule-org #2582).
    match r.source_type {
        1 | 3 | 4 | 5 | 6 => Some(r),
        7 if (r.ipv6.is_some() || r.pointer) && r.tcp_port != 0 => Some(r),
        _ => None,
    }
}

/// `KadGetKeywordHash`: the target of a keyword, MD4 of its UTF-8.
pub fn keyword_target(word: &str) -> UInt128 {
    use md4::{Digest, Md4};
    UInt128::from_be_bytes(Md4::digest(word.as_bytes()).into())
}

/// A type 7 record with no `ip6`: the buddy pointer is its only route
/// (`EKadSourcePublish::PointerOnly`, aMule-org #2582).
fn pointer_only(tags: &[Tag]) -> bool {
    let type7 = tags
        .iter()
        .any(|t| t.name.is(tag::SOURCETYPE) && t.as_int() == Some(7));
    type7 && !tags.iter().any(|t| t.name.is(tag::IPV6))
}

/// `KAD_POINTER_VERSION`
pub const POINTER_VERSION: u8 = 1;

/// `TAG_BUDDYPOINTER`, our version.
pub fn pointer_tag() -> Tag {
    Tag::new(
        TagName::Str(ed2k_types::tags::kad::BUDDYPOINTER.to_vec()),
        TagValue::U8(POINTER_VERSION),
    )
}

#[cfg(test)]
mod more_tests {
    use super::*;

    /// A record with `bpv` = 1 is marked (aMule-org #2568); only the first
    /// `bpv` counts, as for a storer. Our pointer reads back as a type 3
    /// record naming our buddy.
    #[test]
    fn a_buddy_pointer_marks_its_record() {
        let buddy = std::net::SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672);
        let id = UInt128::new(0x0102_0304);
        let mut tags = crate::node::pointer_publish_tags(4662, 0x01, buddy, id);
        tags.push(Tag::new(
            TagName::Str(tag::SOURCEIP.to_vec()),
            TagValue::U32(0xCB00_7132),
        ));
        let user = UInt128::new(9);
        let r = source_result(user, &tags).unwrap();
        assert!(r.pointer);
        assert_eq!(r.source_type, 3);
        assert_eq!(r.ip, Ipv4Addr::new(203, 0, 113, 50));
        assert_eq!(
            (r.buddy_ip, r.buddy_port, r.buddy_id),
            (*buddy.ip(), 4672, Some(id))
        );
        let bpv = |v| Tag::new(TagName::Str(tag::BUDDYPOINTER.to_vec()), TagValue::U8(v));
        let mut other = tags.clone();
        other.retain(|t| !t.name.is(tag::BUDDYPOINTER));
        assert!(!source_result(user, &other).unwrap().pointer);
        other.insert(0, bpv(2));
        other.push(bpv(1));
        assert!(
            !source_result(user, &other).unwrap().pointer,
            "the first bpv counts"
        );
        // A type 7 with no `ip6` is kept for its pointer route (#2582).
        let mut t7 = crate::node::ipv6_only_source_publish_tags(4662, 0);
        assert!(source_result(user, &t7).is_none());
        t7.push(pointer_tag());
        assert!(source_result(user, &t7).is_some_and(|r| r.pointer && r.source_type == 7));
    }

    fn contact(n: u8) -> Contact {
        Contact::new(
            UInt128::new(u128::from(n)),
            0x0A00_0000 | u32::from(n),
            4672,
            4662,
            8,
            UdpKey::default(),
            true,
            0,
        )
    }

    /// Our buddy pointer, and the marker on our records, go only to
    /// storers whose receiver key we hold (aMule-org #2565).
    #[test]
    fn the_pointer_and_its_marker_go_only_to_keyed_storers() {
        let mut keyed = contact(2);
        keyed.udp_key = UdpKey::new(0x1234, 0x0A00_0001);
        let plain = contact(3);
        let tags_of = |a: Option<Action>| match a {
            Some(Action::PublishSource { tags, .. }) => Some(tags),
            _ => None,
        };
        let has_bpv = |t: &[Tag]| {
            t.iter()
                .any(|x| x.name.is(ed2k_types::tags::kad::BUDDYPOINTER))
        };
        let mut p = Search::new(
            1,
            SearchKind::StorePointer {
                tags: vec![pointer_tag()],
            },
            UInt128::new(0),
            0,
        );
        assert!(tags_of(p.store_to(&keyed)).is_some());
        assert!(tags_of(p.store_to(&plain)).is_none());
        let mut s = Search::new(
            2,
            SearchKind::StoreSource {
                tags: Vec::new(),
                size: 10,
                marked: true,
            },
            UInt128::new(0),
            0,
        );
        assert!(has_bpv(&tags_of(s.store_to(&keyed)).unwrap()));
        assert!(!has_bpv(&tags_of(s.store_to(&plain)).unwrap()));
        // A type 7 with only the pointer route goes to keyed storers only;
        // with our `ip6`, to every storer, `bpv` to the keyed (#2582).
        let type7 = |ip6: bool| {
            let mut t = crate::node::ipv6_only_source_publish_tags(4662, 0);
            if ip6 {
                t.push(crate::node::ipv6_tag("2a00:1::5".parse().unwrap()));
            }
            Search::new(
                3,
                SearchKind::StoreSource {
                    tags: t,
                    size: 10,
                    marked: true,
                },
                UInt128::new(0),
                0,
            )
        };
        let mut alone = type7(false);
        assert!(has_bpv(&tags_of(alone.store_to(&keyed)).unwrap()));
        assert!(tags_of(alone.store_to(&plain)).is_none());
        let mut v6 = type7(true);
        assert!(has_bpv(&tags_of(v6.store_to(&keyed)).unwrap()));
        assert!(!has_bpv(&tags_of(v6.store_to(&plain)).unwrap()));
    }

    /// The buddy hunt passes over a node whose buddy connection failed in
    /// the last hour (aMule-org #2238).
    #[test]
    fn the_buddy_hunt_skips_a_node_whose_connection_failed() {
        let budgets = crate::send_budget::Shared::default();
        let mut s = Search::new(1, SearchKind::FindBuddy, UInt128::new(0), 100);
        s.budgets = Some(budgets.clone());
        {
            let mut b = budgets.lock().unwrap();
            b.now = 100;
            b.failed_buddies.insert(contact(1).ip, 100 + 3600);
        }
        for n in 1..=2 {
            let c = contact(n);
            let d = c.id ^ s.target;
            s.tried.insert(d, c.clone());
            s.responded.insert(d, false);
            s.possible.insert(d, c);
        }
        let asked: Vec<UInt128> = s
            .jump_start(100)
            .into_iter()
            .filter_map(|a| match a {
                Action::FindBuddy { to } => Some(to.id),
                _ => None,
            })
            .collect();
        assert_eq!(asked, [contact(2).id]);
        // An hour on, asked again.
        budgets.lock().unwrap().now = 100 + 3600;
        let c = contact(1);
        let d = c.id ^ s.target;
        s.possible.insert(d, c);
        assert!(
            matches!(&s.jump_start(3700)[..], [Action::FindBuddy { to }] if to.id == contact(1).id)
        );
    }

    /// A seeded publish asks all its seeds at once; once enough took it, it
    /// waits for their acknowledgements before asking past them; and it
    /// keeps its seeds only when enough acknowledged.
    #[test]
    fn a_seeded_publish_asks_its_seeds_at_once() {
        let routing = RoutingTable::new(UInt128::new(u128::MAX), 0);
        let kind = SearchKind::StoreSource {
            tags: Vec::new(),
            size: 1,
            marked: false,
        };
        let mut s = Search::new(1, kind, UInt128::new(0), 0);
        s.add_seeds(&routing, (1..=12).map(contact));
        assert!(s.seeded);
        let asked = s.go(&routing);
        assert_eq!(asked.len(), 12, "every seed asked by the first go");
        for (d, _) in s.tried.clone() {
            s.responded.insert(d, false);
        }
        // A node past the seeds, not asked yet.
        let far = contact(200);
        s.possible.insert(far.id ^ s.target, far.clone());
        let stores = s.jump_start(10);
        assert_eq!(stores.len(), 12);
        assert!(stores
            .iter()
            .all(|a| matches!(a, Action::PublishSource { .. })));
        assert!(!s.tried.contains_key(&(far.id ^ s.target)), "it waits");
        assert!(s.jump_start(11).is_empty(), "a full stall period");
        let next = s.jump_start(13);
        assert!(matches!(&next[..], [Action::FindNodes { to, .. }] if to.id == far.id));
        // Few acknowledgements: the seeds have drifted.
        s.answers = 3;
        assert!(s.publish_seeds().is_empty());
        s.answers = 8;
        assert_eq!(s.publish_seeds().len(), 12);
        // Unseeded, the first lookup's answers are kept however few.
        s.seeded = false;
        s.answers = 1;
        assert_eq!(s.publish_seeds().len(), 12);
    }

    /// "More" asks the closest node that answered, each once, at most
    /// four times, for the wider count; a lookup that stores asks none.
    #[test]
    fn more_asks_the_nodes_that_answered() {
        let mut s = Search::new(1, SearchKind::Notes { size: 1 }, UInt128::new(0), 0);
        for n in 1..=6u8 {
            let c = contact(n);
            let d = c.id ^ s.target;
            s.tried.insert(d, c);
            s.responded.insert(d, false);
        }
        let mut asked = Vec::new();
        while let Some(Action::FindNodes { to, count }) = s.request_more() {
            assert_eq!(count, u8::from(FindType::FIND_VALUE_MORE));
            asked.push(to.id);
        }
        assert_eq!(
            asked,
            (1..=4u8)
                .map(|n| UInt128::new(u128::from(n)))
                .collect::<Vec<_>>()
        );
        assert!(!s.can_reask_more());
        let mut store = Search::new(2, SearchKind::FindBuddy, UInt128::new(0), 0);
        let c = contact(1);
        store.tried.insert(c.id, c.clone());
        store.responded.insert(c.id, false);
        assert!(store.request_more().is_none());
    }

    /// A lookup waits on its requests as long as the estimate says, a
    /// publish 3 s, and an answer's round trip is timed from its request
    /// (aMule-org #2987).
    #[test]
    fn a_lookup_waits_as_long_as_answers_suggest() {
        let mut s = Search::new(1, SearchKind::Source { size: 1 }, UInt128::new(0), 100);
        for n in 1..=4 {
            let c = contact(n);
            s.possible.insert(c.id ^ s.target, c);
        }
        s.clock_ms = Some(100_000);
        let asked = s.go(&RoutingTable::new(UInt128::new(9), 100));
        assert_eq!(asked.len(), 4);
        // The first answer, 350 ms on: its round trip, and the wait from it.
        s.clock_ms = Some(100_350);
        s.process_response(contact(1).ip, 4672, UdpKey::default(), Vec::new(), 100);
        assert_eq!(s.rtt.take(), Some((contact(1).ip, 350)));
        // An answer from no one asked is no sample.
        s.process_response(0x0B00_0001, 4672, UdpKey::default(), Vec::new(), 100);
        assert_eq!(s.rtt, None);
        let c = contact(5);
        s.possible.insert(c.id ^ s.target, c);
        s.max_pending_ms = 400;
        s.clock_ms = Some(100_700);
        assert!(s.jump_start(100).is_empty());
        s.clock_ms = Some(100_750);
        // The one that answered is asked for sources; the next node in.
        assert!(matches!(
            &s.jump_start(100)[..],
            [Action::SearchSource { to: a, .. }, Action::FindNodes { to: b, .. }]
                if a.id == contact(1).id && b.id == contact(5).id
        ));
        // Unanswered requests stay timed 10 s past the wait, then go.
        assert!(s.pending.contains_key(&contact(2).id));
        s.clock_ms = Some(100_000 + 400 + PENDING_GRACE_MS);
        s.jump_start(100);
        assert!(!s.pending.contains_key(&contact(2).id));
        // A publish waits 3 s whatever the estimate.
        let mut p = Search::new(
            2,
            SearchKind::StoreSource {
                tags: Vec::new(),
                size: 1,
                marked: false,
            },
            UInt128::new(0),
            100,
        );
        p.max_pending_ms = 400;
        p.clock_ms = Some(200_000);
        p.last_response_ms = 200_000;
        let c = contact(6);
        p.possible.insert(c.id ^ p.target, c);
        p.clock_ms = Some(202_999);
        assert!(p.jump_start(202).is_empty());
        p.clock_ms = Some(203_000);
        assert!(!p.jump_start(203).is_empty());
    }
}
