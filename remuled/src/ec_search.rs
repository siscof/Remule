// SPDX-License-Identifier: GPL-2.0-or-later
//! Searches over external connections (`CSearchList` and the search
//! requests of `ExternalConn.cpp`): the legacy single search (`0xffffffff`)
//! for clients that do not speak multi-search, and for those that do
//! (`EC_TAG_CAN_MULTI_SEARCH`, amuleapi and amulegui) searches by a
//! daemon-allocated `EC_TAG_SEARCH_ID`, several at once ([`Searches`]):
//! started, listed, polled one by one or all together, stopped and closed.
//!
//! [`SearchList`] keeps the search and its results without IO: what may be
//! started, the results merged as `CSearchList::AddToList` merges them, and
//! the progress EC reports. [`serve`] answers a request with it, starting
//! the server and Kad parts on the client's connections; the client feeds
//! it the server's answer and Kad's results as they come.
//!
//! A global (or all) search, once the connected server has answered (or
//! not, within 12 s), sweeps the other servers of the list over UDP, one
//! every 750 ms (`OnGlobalSearchTimer`): [`Searches::sweep`] says which to
//! ask with what, the client sends it, and the answers of servers asked
//! come back through [`Searches::udp_results`].
//!
//! Results are filtered by the file type asked for (by name, as
//! `GetFileTypeByName`), a search with a Kad lookup running can be widened
//! ("More": nodes that answered asked again for more contacts,
//! `RequestMoreResults`), a stopped search ends its Kad lookup
//! (`StopSearch`), and a peer's files are browsed as a search of their own.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use ed2k_formats::server_met::ServerInfo;

use ed2k_kad::driver::KadHandle;
use ed2k_kad::search::KeywordResult;
use ed2k_server::search::{encode_kad_search, encode_search, kad_words, SearchParams};
use ed2k_server::{SearchResult, ServerClient};
use ed2k_types::ed2k::server_tcp::flags::LARGEFILES;
use ed2k_types::ed2k::MAX_FILE_SIZE;
use ed2k_types::tags::FileType;
use ed2k_types::Md4Hash;
use remule_ec::codes::*;
use remule_ec::{Packet, Tag};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::ec::Control;

/// `SERVER_ANSWER_TIMEOUT_MS`: how long the server may take to answer.
pub const SERVER_ANSWER_TIMEOUT: Duration = Duration::from_secs(12);
/// The global search timer: one more server asked this often.
pub const SWEEP_EVERY: Duration = Duration::from_millis(750);
/// `MAX_EXTRA_PAGES` (aMule-org #3060): the pages asked for after the
/// first. A Lugdunum server answers two at once and holds back the next
/// ones for up to 15 s.
pub const MAX_EXTRA_PAGES: u8 = 2;
/// `PAGE_INTERVAL_MS`: the pause between an answer and the next page
/// request. Lugdunum answers one within a second with an empty page,
/// which says there are no more.
pub const PAGE_INTERVAL: Duration = Duration::from_secs(2);
/// `SEARCHKEYWORD_LIFETIME`: what the Kad progress ramp is measured against.
pub const KEYWORD_LIFETIME: Duration = Duration::from_secs(45);
/// `SEARCH_MAX_MIN_BITRATE_KBPS`, `SEARCH_MAX_MIN_DURATION_SECONDS`.
pub const MAX_MIN_BITRATE: u64 = 1_000_000;
pub const MAX_MIN_LENGTH: u64 = 86_400;

/// `SearchType`: its numbers are `EC_SEARCH_TYPE`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    #[default]
    Local = 0,
    Global = 1,
    Kad = 2,
    All = 5,
}

/// `SearchLifecycleState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    Idle = 0,
    Running = 1,
    Finished = 2,
}

/// `CSearchFile::DownloadStatus`, as EC sends it.
pub mod download_status {
    pub const NEW: u8 = 0;
    pub const DOWNLOADED: u8 = 1;
    pub const QUEUED: u8 = 2;
    pub const CANCELED: u8 = 3;
    /// Cancelled once, downloading again.
    pub const QUEUED_CANCELED: u8 = 4;
}

/// `CSearchSourceCount`: the eD2k counts add up, Kad's is the largest seen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    pub ed2k: u32,
    pub kad: u32,
}

impl Count {
    fn merge(&mut self, o: Count) {
        self.ed2k = self.ed2k.saturating_add(o.ed2k);
        self.kad = self.kad.max(o.kad);
    }

    pub fn total(self) -> u32 {
        self.ed2k.max(self.kad)
    }
}

/// One result (`CSearchFile`): a parent, or one of its differently named
/// children.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchFile {
    pub ecid: u32,
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    pub sources: Count,
    pub complete: Count,
    /// 0 when unrated.
    pub rating: u8,
    /// Clients that have it, as the server said (HighIDs only).
    pub clients: Vec<SocketAddrV4>,
    pub children: Vec<SearchFile>,
    /// A child's parent's ECID.
    pub parent: Option<u32>,
    /// Its media metadata, as the hit told it (`FT_MEDIA_*`).
    pub media: Media,
    /// What it tells of the file's AICH root: the Kad nodes' votes
    /// (`TAG_AICHHASH` on a Kad hit) and a server's or browsed peer's
    /// `FT_AICH_HASH`; a parent's holds its children's. Replayed into a
    /// download started from it (aMule-org #1713, #1738).
    pub aich: crate::aich_evidence::Evidence,
    /// Others' Kad notes of it (`m_kadNotes`), and those shown
    /// (`GetShownRatingAndComments`: `CommentFilter` applied).
    pub kad_notes: Vec<ed2k_kad::search::NoteResult>,
    pub notes_shown: Vec<remule_core::download_queue::FileRating>,
    /// A Kad notes search for it is running.
    pub kad_comment_searching: bool,
    /// The folder a browsed peer listed it in (`GetDirectory`), else empty.
    pub directory: String,
    /// The peer it came from, as the list or the browse told it
    /// (`m_clientID`, `m_clientPort`: both set, or neither).
    pub client: Option<(u32, u16)>,
}

/// A hit's media metadata (`FT_MEDIA_LENGTH`, `_BITRATE`, `_CODEC`,
/// `_ARTIST`, `_ALBUM`, `_TITLE`); 0 or empty when not told.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Media {
    pub length: u32,
    pub bitrate: u32,
    pub codec: String,
    pub artist: String,
    pub album: String,
    pub title: String,
}

impl Media {
    /// From a server's result tags.
    pub fn of_tags(tags: &[ed2k_codec::Tag]) -> Media {
        use ed2k_types::tags::FileTag;
        let mut m = Media::default();
        for t in tags {
            let id = match t.name.as_bytes() {
                [id] => FileTag::try_from(*id).ok(),
                _ => None,
            };
            let int = || t.as_int().unwrap_or(0).min(u32::MAX.into()) as u32;
            let text = || t.as_str().unwrap_or_default().to_owned();
            match id {
                Some(FileTag::MediaLength) => m.length = int(),
                Some(FileTag::MediaBitrate) => m.bitrate = int(),
                Some(FileTag::MediaCodec) => m.codec = text(),
                Some(FileTag::MediaArtist) => m.artist = text(),
                Some(FileTag::MediaAlbum) => m.album = text(),
                Some(FileTag::MediaTitle) => m.title = text(),
                _ => {}
            }
        }
        m
    }

    /// As a result's file tags (`FT_MEDIA_*`), each value told.
    pub fn file_tags(&self) -> Vec<ed2k_codec::Tag> {
        use ed2k_types::tags::FileTag;
        let mut out = Vec::new();
        for (id, v) in [
            (FileTag::MediaLength, self.length),
            (FileTag::MediaBitrate, self.bitrate),
        ] {
            if v != 0 {
                out.push(ed2k_codec::Tag::new(id as u8, ed2k_codec::TagValue::U32(v)));
            }
        }
        for (id, v) in [
            (FileTag::MediaCodec, &self.codec),
            (FileTag::MediaArtist, &self.artist),
            (FileTag::MediaAlbum, &self.album),
            (FileTag::MediaTitle, &self.title),
        ] {
            if !v.is_empty() {
                out.push(ed2k_codec::Tag::string(id as u8, v.as_str()));
            }
        }
        out
    }

    /// What `other` tells that this does not.
    fn fill_from(&mut self, other: &Media) {
        if self.length == 0 {
            self.length = other.length;
        }
        if self.bitrate == 0 {
            self.bitrate = other.bitrate;
        }
        for (mine, theirs) in [
            (&mut self.codec, &other.codec),
            (&mut self.artist, &other.artist),
            (&mut self.album, &other.album),
            (&mut self.title, &other.title),
        ] {
            if mine.is_empty() {
                mine.clone_from(theirs);
            }
        }
    }

    /// `AddMediaTagsPresent`: each value told, nothing for the rest.
    pub fn tags(&self) -> Vec<Tag> {
        let mut out = Vec::new();
        for (name, v) in [
            (EC_TAG_KNOWNFILE_MEDIA_LENGTH, self.length),
            (EC_TAG_KNOWNFILE_MEDIA_BITRATE, self.bitrate),
        ] {
            if v != 0 {
                out.push(Tag::int(name, v.into()));
            }
        }
        for (name, v) in [
            (EC_TAG_KNOWNFILE_MEDIA_CODEC, &self.codec),
            (EC_TAG_KNOWNFILE_MEDIA_ARTIST, &self.artist),
            (EC_TAG_KNOWNFILE_MEDIA_ALBUM, &self.album),
            (EC_TAG_KNOWNFILE_MEDIA_TITLE, &self.title),
        ] {
            if !v.is_empty() {
                out.push(Tag::string(name, v));
            }
        }
        out
    }
}

impl SearchFile {
    /// `MergeResults`.
    fn merge(&mut self, o: &SearchFile) {
        self.media.fill_from(&o.media);
        self.sources.merge(o.sources);
        self.complete.merge(o.complete);
        self.rating = match (self.rating, o.rating) {
            (0, r) => r,
            (r, 0) => r,
            (a, b) => ((u16::from(a) + u16::from(b)) / 2) as u8,
        };
        for c in &o.clients {
            if !self.clients.contains(c) {
                self.clients.push(*c);
            }
        }
        self.aich.merge(&o.aich);
    }

    /// `UpdateParent`: the counts of every child, the name of the one with
    /// the most sources.
    fn update_parent(&mut self) {
        let mut sources = Count::default();
        let mut complete = Count::default();
        let mut best = 0;
        let (mut rated, mut rating_total) = (0u32, 0u32);
        for (i, c) in self.children.iter().enumerate() {
            if c.sources.total() > self.children[best].sources.total() {
                best = i;
            }
            sources.merge(c.sources);
            complete.merge(c.complete);
            if c.rating != 0 {
                rated += 1;
                rating_total += u32::from(c.rating);
            }
            for a in &c.clients {
                if !self.clients.contains(a) {
                    self.clients.push(*a);
                }
            }
        }
        self.sources = sources;
        self.complete = complete;
        self.rating = rating_total.checked_div(rated).unwrap_or(0) as u8;
        self.name = self.children[best].name.clone();
    }

    /// `CEC_SearchFile_Tag(file, detail_level)`.
    pub fn tag(&self, detail: u8, status: u8) -> Tag {
        let mut t = Tag::int(EC_TAG_SEARCHFILE, self.ecid.into());
        let mut add = |c: Tag| t.children.push(c);
        add(Tag::int(
            EC_TAG_PARTFILE_SOURCE_COUNT,
            self.sources.total().into(),
        ));
        add(Tag::int(
            EC_TAG_PARTFILE_SOURCE_COUNT_XFER,
            self.complete.total().into(),
        ));
        add(Tag::int(
            EC_TAG_SEARCHFILE_ED2K_SOURCES,
            self.sources.ed2k.into(),
        ));
        add(Tag::int(
            EC_TAG_SEARCHFILE_KAD_SOURCES,
            self.sources.kad.into(),
        ));
        add(Tag::int(EC_TAG_PARTFILE_STATUS, status.into()));
        add(Tag::int(
            EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING,
            self.kad_comment_searching.into(),
        ));
        // Only with notes: an empty container reads as "no notes".
        if !self.notes_shown.is_empty() {
            let mut c = Tag::empty(EC_TAG_PARTFILE_COMMENTS);
            for r in &self.notes_shown {
                c.children.extend([
                    Tag::string(EC_TAG_PARTFILE_COMMENTS, &r.user_name),
                    Tag::string(EC_TAG_PARTFILE_COMMENTS, &r.file_name),
                    Tag::int(EC_TAG_PARTFILE_COMMENTS, r.rating.into()),
                    Tag::string(EC_TAG_PARTFILE_COMMENTS, &r.comment),
                ]);
            }
            add(c);
        }
        if detail != EC_DETAIL_UPDATE {
            add(Tag::string(EC_TAG_PARTFILE_NAME, &self.name));
            add(Tag::int(EC_TAG_PARTFILE_SIZE_FULL, self.size));
            add(Tag::hash(EC_TAG_PARTFILE_HASH, self.hash.0));
            if let Some(p) = self.parent {
                add(Tag::int(EC_TAG_SEARCH_PARENT, p.into()));
            }
            // A browsed peer's folder, only when it listed one.
            if !self.directory.is_empty() {
                add(Tag::string(EC_TAG_SEARCHFILE_DIRECTORY, &self.directory));
            }
            // The peer it came from, when known (`GetClientID`).
            if let Some((id, port)) = self.client {
                add(Tag::int(EC_TAG_SEARCHFILE_CLIENT_ID, id.into()));
                add(Tag::int(EC_TAG_SEARCHFILE_CLIENT_PORT, port.into()));
            }
            if self.rating != 0 {
                add(Tag::int(EC_TAG_KNOWNFILE_RATING, self.rating.into()));
            }
            for m in self.media.tags() {
                add(m);
            }
        }
        t
    }
}

/// What the client's connections allow (`StartNewSearch`'s checks).
#[derive(Debug, Clone, Copy, Default)]
pub struct Networks {
    pub ed2k_connected: bool,
    /// The server takes 64-bit sizes.
    pub large_files: bool,
    pub kad_running: bool,
}

/// What a start needs done on the networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub kind: Kind,
    /// The search request's payload, for the connected server.
    pub server: Option<Vec<u8>>,
    /// It holds a 64-bit size (`m_64bitSearchPacket`).
    pub server_64bit: bool,
    /// The Kad keyword search to start.
    pub kad: Option<SearchParams>,
    /// The type results must be of (`m_resultTypes`): the one asked for,
    /// unless none, "Any" or programs (whose search takes archives and
    /// disc images too).
    pub result_type: Option<FileType>,
}

/// The search and its results.
#[derive(Debug, Default)]
pub struct SearchList {
    results: Vec<SearchFile>,
    /// `m_searchType`.
    kind: Kind,
    /// `m_currentSearch != -1`.
    current: bool,
    /// `m_searchInProgress`: the eD2k part runs.
    ed2k_running: bool,
    ed2k_finished: bool,
    /// While waiting for the server's answer: until when.
    answer_due: Option<Instant>,
    /// The Kad lookup that feeds this search, while it runs.
    kad_id: Option<u32>,
    kad_finished: bool,
    started: Option<Instant>,
    /// Results must be of this type ([`Plan::result_type`]).
    result_type: Option<FileType>,
    /// The request kept for the other servers (`m_searchPacket`), and how
    /// far the sweep over them got.
    sweep: Option<Sweep>,
    /// The servers asked over UDP (`m_askedServers`): only their answers
    /// are taken.
    asked: HashSet<Ipv4Addr>,
    /// The key ranking the Kad AICH witnesses of its results.
    aich_key: crate::aich_evidence::Key,
    /// The request for the next page of the connected server's results
    /// (`m_pageRequest`, aMule-org #3060), and the page requests sent for
    /// this search (`m_pagesAsked`).
    page: Page,
    pages_asked: u8,
}

/// `PageRequest`: a page request due at a time, or sent and waited for
/// until one.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Page {
    #[default]
    None,
    Due(Instant),
    Sent(Instant),
}

/// What the connected server's answers to page requests need across
/// searches: it answers in order, so a page asked for by an earlier search
/// comes before the new search's first answer.
#[derive(Debug, Default)]
pub struct PageGuard {
    /// `m_pageAskedAt`: when the last page request went out, until an
    /// answer comes; kept when its search stops.
    asked_at: Option<Instant>,
    /// `m_skipAnswer`: the next answer is a page of an earlier search.
    skip_answer: bool,
}

impl PageGuard {
    /// A search request went to the server.
    fn search_sent(&mut self, now: Instant) {
        self.skip_answer = self
            .asked_at
            .is_some_and(|t| now.saturating_duration_since(t) < SERVER_ANSWER_TIMEOUT);
    }
}

/// The UDP sweep of a global search.
#[derive(Debug, Default)]
struct Sweep {
    payload: Vec<u8>,
    uses_64bit: bool,
    /// When the timer fires next; not set until the first look.
    next: Option<Instant>,
    /// The servers left (`m_serverQueue`), taken from the list at the
    /// first tick; and how many there were.
    queue: Option<VecDeque<ServerInfo>>,
    total: usize,
}

/// One server to ask over UDP, and with what.
#[derive(Debug, Clone)]
pub struct GlobalAsk {
    pub server: ServerInfo,
    pub packet: ed2k_codec::Packet,
}

/// `CreateSearchData`'s parser errors, one per line.
fn parser_error(e: impl std::fmt::Display) -> String {
    format!("{e}\n")
}

impl SearchList {
    /// A search read back from `StoredSearches.met`: over, with its
    /// results (a Kad part cannot outlive the restart).
    pub fn restored(kind: Kind, results: Vec<SearchFile>) -> SearchList {
        SearchList {
            results,
            kind,
            current: true,
            ed2k_finished: true,
            kad_finished: true,
            ..Default::default()
        }
    }

    /// A result's `CECID`: unique across every search, as aMule's are.
    fn ecid(&mut self) -> u32 {
        crate::ec_shared::next_ecid()
    }

    /// The eD2k part waits for the server's answer.
    pub fn ed2k_running(&self) -> bool {
        self.ed2k_running
    }

    /// `StopInFlightEd2kSearch`: another search takes the server; the
    /// results and any Kad part stay.
    pub fn stop_ed2k(&mut self) {
        if self.ed2k_running {
            self.finish_ed2k();
        }
        // The new search asks the servers now.
        self.asked.clear();
    }

    /// `GetSearchBarStatusById`: a finished search 0xfffe with a Kad part,
    /// else 0xffff; a running one its percent.
    pub fn bar_status(&self, now: Instant) -> u32 {
        self.bar_status_as(self.lifecycle(), now)
    }

    /// [`SearchList::bar_status`] for the search with this ID
    /// ([`SearchList::lifecycle_by_id`]).
    pub fn bar_status_by_id(&self, now: Instant) -> u32 {
        self.bar_status_as(self.lifecycle_by_id(), now)
    }

    fn bar_status_as(&self, l: Lifecycle, now: Instant) -> u32 {
        match l {
            Lifecycle::Finished if matches!(self.kind, Kind::Kad | Kind::All) => 0xfffe,
            Lifecycle::Finished => 0xffff,
            _ => self.percent_as(l, now).into(),
        }
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The Kad part still runs.
    pub fn kad_running(&self) -> bool {
        self.kad_id.is_some() && !(self.kind == Kind::Kad && self.kad_finished)
    }

    pub fn results(&self) -> &[SearchFile] {
        &self.results
    }

    /// `RemoveResults(0xffffffff)`: the bucket emptied, and the Kad lookup
    /// that fed it no longer counts.
    pub fn remove_results(&mut self) {
        self.results.clear();
        if self.kad_id.take().is_some() && self.kind == Kind::Kad {
            self.kad_finished = true;
        }
    }

    /// `StartNewSearch`'s checks and `CreateSearchData`: what to start, or
    /// why not. Nothing changes until [`SearchList::begin`].
    pub fn plan(&self, kind: Kind, params: &SearchParams, net: Networks) -> Result<Plan, String> {
        match kind {
            Kind::All if !net.ed2k_connected && !net.kad_running => {
                return Err("All search can't be done if neither eD2k nor Kad is available".into())
            }
            Kind::Kad if !net.kad_running => {
                return Err("Kad search can't be done if Kad is not running".into())
            }
            Kind::Local | Kind::Global if !net.ed2k_connected => {
                return Err("eD2k search can't be done if eD2k is not connected".into())
            }
            _ => {}
        }
        let mut start_kad = kind == Kind::Kad || (kind == Kind::All && net.kad_running);
        if start_kad && kad_words(&params.query).is_empty() {
            if kind == Kind::All && net.ed2k_connected {
                start_kad = false;
                info!("All search: no usable Kad keyword; continuing with eD2k.");
            } else {
                return Err("No keyword for Kad search - aborting".into());
            }
        }
        let (server, server_64bit) = if kind == Kind::Kad {
            (None, false)
        } else {
            let (p, b) = encode_search(params, net.large_files).map_err(parser_error)?;
            (Some(p), b)
        };
        if start_kad {
            encode_kad_search(params).map_err(parser_error)?;
        }
        Ok(Plan {
            kind,
            server: server.filter(|_| net.ed2k_connected),
            server_64bit,
            kad: start_kad.then(|| params.clone()),
            result_type: params.file_type.filter(|t| *t != FileType::Program),
        })
    }

    /// The search started: its Kad lookup's ID, if one runs.
    pub fn begin(&mut self, plan: &Plan, kad_id: Option<u32>, now: Instant) {
        // A Kad search beside a running eD2k one does not take over the
        // eD2k part's place.
        let keep_ed2k = plan.kind == Kind::Kad && self.ed2k_running;
        if !keep_ed2k {
            // `StartNewSearch`: a new sampling key; an All Search's eD2k
            // and Kad rows share it.
            self.aich_key = crate::aich_evidence::new_key();
            self.kind = plan.kind;
            self.current = true;
            self.result_type = plan.result_type;
        }
        if plan.kind == Kind::Kad {
            self.kad_finished = false;
        } else {
            // StopInFlightEd2kSearch, then the new one.
            self.ed2k_running = plan.server.is_some();
            self.ed2k_finished = !self.ed2k_running;
            self.answer_due = self.ed2k_running.then(|| now + SERVER_ANSWER_TIMEOUT);
            self.page = Page::None;
            self.pages_asked = 0;
            // StartNewSearch: m_askedServers.clear().
            self.asked.clear();
            self.sweep = match (&plan.server, plan.kind) {
                (Some(p), Kind::Global | Kind::All) => Some(Sweep {
                    payload: p.clone(),
                    uses_64bit: plan.server_64bit,
                    ..Default::default()
                }),
                _ => None,
            };
        }
        if kad_id.is_some() {
            self.kad_id = kad_id;
        }
        self.started = Some(now);
    }

    fn add(&mut self, mut f: SearchFile) {
        if f.size == 0 || f.size > MAX_FILE_SIZE {
            debug!("Dropped result with filesize {}: {}", f.size, f.name);
            return;
        }
        // `AddToList`: a result not of the type asked for is dropped (by
        // its name's extension, `GetFileTypeByName`).
        if let Some(want) = self.result_type {
            let got = FileType::of_name(&f.name);
            if got != Some(want) {
                debug!("Dropped result type {got:?} != {want:?}, file {}", f.name);
                return;
            }
        }
        let Some(i) = self
            .results
            .iter()
            .position(|r| r.hash == f.hash && r.size == f.size)
        else {
            self.results.push(f);
            return;
        };
        // AddChild: the same name merges; another name makes the group,
        // whose first child is the result received first.
        if self.results[i].children.is_empty() {
            if f.name == self.results[i].name {
                self.results[i].merge(&f);
                return;
            }
            let id = self.ecid();
            let parent = &mut self.results[i];
            let mut first = parent.clone();
            first.ecid = id;
            first.parent = Some(parent.ecid);
            parent.children.push(first);
        }
        let parent = &mut self.results[i];
        f.parent = Some(parent.ecid);
        // The group's evidence is every row's (`AddChild`).
        parent.aich.merge(&f.aich);
        match parent.children.iter_mut().find(|c| c.name == f.name) {
            Some(c) => c.merge(&f),
            None => parent.children.push(f),
        }
        parent.update_parent();
    }

    /// The server's `OP_SEARCHRESULT`, its last page, then
    /// `LocalSearchEnd`: a local search ends, a global one goes on to the
    /// other servers.
    pub fn server_results(&mut self, results: Vec<SearchResult>) {
        self.server_page(Ipv4Addr::UNSPECIFIED, results, false, Instant::now());
    }

    /// A page of the server's results, from the server at `from`, which
    /// reported the roots the results carry; `more` when its last byte
    /// says it has more (`ServerAnswered`, aMule-org #3060). The next page
    /// is asked for [`PAGE_INTERVAL`] later, up to [`MAX_EXTRA_PAGES`]; a
    /// local search ends once no page is to come. An answer that is
    /// neither the first nor one a page request waits for is kept, and
    /// asks for nothing more.
    pub fn server_page(
        &mut self,
        from: Ipv4Addr,
        results: Vec<SearchResult>,
        more: bool,
        now: Instant,
    ) {
        if !self.ed2k_running {
            return;
        }
        self.add_server_results(from, results);
        let first = self.answer_due.is_some();
        if !first && !matches!(self.page, Page::Sent(_)) {
            return;
        }
        self.page = Page::None;
        if more && self.pages_asked < MAX_EXTRA_PAGES {
            self.page = Page::Due(now + PAGE_INTERVAL);
        }
        if first {
            self.answer_due = None;
            self.local_end();
        } else if self.page == Page::None {
            self.pages_end();
        }
    }

    /// `OnPageTimer`: true when the page request that is due should go to
    /// the server now; one that cannot (not `connected` any more) or got
    /// no answer in time ends the pages.
    pub fn page_due(&mut self, now: Instant, connected: bool) -> bool {
        match self.page {
            Page::Due(t) if now >= t && connected => {
                self.pages_asked += 1;
                self.page = Page::Sent(now + SERVER_ANSWER_TIMEOUT);
                true
            }
            Page::Due(t) | Page::Sent(t) if now >= t => {
                self.page = Page::None;
                self.pages_end();
                false
            }
            _ => false,
        }
    }

    /// `PagesEnd`: no more pages will come. A local search ends; a global
    /// one ends with its sweep, which waits for the pages.
    fn pages_end(&mut self) {
        if self.ed2k_running && self.kind == Kind::Local {
            self.finish_ed2k();
        }
    }

    /// `ProcessUDPSearchAnswer`: a server asked over UDP answered. False
    /// when it is not this search's to take.
    pub fn udp_results(&mut self, from: Ipv4Addr, results: Vec<SearchResult>) -> bool {
        // CanFileServerAnswer, and WasServerAsked.
        if !self.current || self.kind == Kind::Kad || !self.asked.contains(&from) {
            return false;
        }
        self.add_server_results(from, results);
        true
    }

    /// `LocalSearchEnd`: a local search waits for its pages.
    fn local_end(&mut self) {
        if self.sweep.is_some() {
            // The timer starts: its first tick 750 ms after it is next looked at.
            self.answer_due = None;
        } else if self.page == Page::None {
            self.finish_ed2k();
        } else {
            self.answer_due = None;
        }
    }

    /// `OnGlobalSearchTimer`: when it is time, the next of `servers` that
    /// is not the connected one is asked, with the request it can read (or
    /// skipped when it cannot read a 64-bit size); none left (or no
    /// connected server), the search is over.
    pub fn sweep(
        &mut self,
        now: Instant,
        servers: &[ServerInfo],
        connected: Option<SocketAddrV4>,
    ) -> Option<GlobalAsk> {
        if !self.ed2k_running || self.answer_due.is_some() {
            return None;
        }
        let sw = self.sweep.as_mut()?;
        match sw.next {
            None => {
                sw.next = Some(now + SWEEP_EVERY);
                return None;
            }
            Some(t) if now < t => return None,
            Some(_) => sw.next = Some(now + SWEEP_EVERY),
        }
        if sw.queue.is_none() {
            sw.queue = Some(servers.iter().cloned().collect());
            sw.total = servers.len();
        }
        let queue = sw.queue.as_mut()?;
        if let Some(local) = connected {
            while let Some(server) = queue.pop_front() {
                let Some(ip) = server.ip else { continue };
                if ip == *local.ip() && server.port == local.port() {
                    // Asked already, over TCP.
                    continue;
                }
                let Some(packet) =
                    ed2k_server::udp::global_search(&sw.payload, sw.uses_64bit, server.udp_flags)
                else {
                    debug!(
                        "Skipped UDP search on server {ip}:{}: No large file support",
                        server.port
                    );
                    return None;
                };
                debug!(
                    "Sending {:#04x} to server {ip}:{}",
                    packet.opcode, server.port
                );
                self.asked.insert(ip);
                return Some(GlobalAsk { server, packet });
            }
        }
        // The connected server still has results for us: the timer
        // ticks again.
        if self.page != Page::None {
            return None;
        }
        // FinalizeGlobalSearch.
        self.finish_ed2k();
        None
    }

    fn add_server_results(&mut self, from: Ipv4Addr, results: Vec<SearchResult>) {
        // `CSearchFile`: a source the server told is kept only when it is
        // a good address (not a LowID); a browse's is its peer, kept.
        let results = results.into_iter().map(|mut r| {
            if ed2k_server::packets::is_low_id(r.client_id) {
                r.client_id = 0;
                r.client_port = 0;
            }
            (String::new(), r)
        });
        self.add_listed(results.collect(), from);
    }

    /// Results, each with the folder a browsed peer listed it in; `from`
    /// is the server or peer that told them.
    fn add_listed(&mut self, results: Vec<(String, SearchResult)>, from: Ipv4Addr) {
        for (directory, r) in results {
            let ecid = self.ecid();
            let ip = Ipv4Addr::from(r.client_id.to_le_bytes());
            let clients = if r.client_port != 0 && !ed2k_server::packets::is_low_id(r.client_id) {
                vec![SocketAddrV4::new(ip, r.client_port)]
            } else {
                Vec::new()
            };
            let media = Media::of_tags(&r.tags);
            // `CSearchFile`'s reading: an ID without a port, or a port
            // without an ID, is neither.
            let client =
                (r.client_id != 0 && r.client_port != 0).then_some((r.client_id, r.client_port));
            self.add(SearchFile {
                client,
                ecid,
                media,
                hash: r.hash,
                // `RepairSearchResultFilename`, as `CSearchFile` reads it.
                name: remule_core::mojibake::repair_search_result_filename(&r.name),
                size: r.size,
                sources: Count {
                    ed2k: r.sources,
                    kad: 0,
                },
                complete: Count {
                    ed2k: r.complete_sources,
                    kad: 0,
                },
                rating: r.rating,
                clients,
                children: Vec::new(),
                parent: None,
                aich: crate::aich_evidence::Evidence::of_ed2k_tags(&r.tags, from),
                kad_notes: Vec::new(),
                notes_shown: Vec::new(),
                kad_comment_searching: false,
                directory,
            });
        }
    }

    /// A Kad keyword result, if it is for this search.
    pub fn kad_result(&mut self, search: u32, k: KeywordResult) {
        if self.kad_id != Some(search) {
            return;
        }
        let ecid = self.ecid();
        let media = Media {
            length: k.length,
            bitrate: k.bitrate,
            codec: k.codec.clone(),
            artist: k.artist.clone(),
            album: k.album.clone(),
            title: k.title.clone(),
        };
        self.add(SearchFile {
            ecid,
            media,
            hash: k.hash,
            name: remule_core::mojibake::repair_search_result_filename(&k.name),
            size: k.size,
            sources: Count {
                ed2k: 0,
                kad: k.availability,
            },
            complete: Count::default(),
            rating: 0,
            clients: Vec::new(),
            children: Vec::new(),
            parent: None,
            aich: crate::aich_evidence::Evidence::of_kad(
                self.aich_key,
                k.from,
                k.aich.map(ed2k_types::AichHash),
            ),
            kad_notes: Vec::new(),
            notes_shown: Vec::new(),
            kad_comment_searching: false,
            directory: String::new(),
            client: None,
        });
    }

    /// A Kad lookup ended.
    pub fn kad_done(&mut self, search: u32) {
        if self.kad_id == Some(search) {
            self.kad_id = None;
            if self.kind == Kind::Kad {
                self.kad_finished = true;
            }
        }
    }

    /// `FinalizeLocalSearch` / `FinalizeGlobalSearch`.
    fn finish_ed2k(&mut self) {
        self.answer_due = None;
        // `StopPages`.
        self.page = Page::None;
        self.sweep = None;
        self.ed2k_running = false;
        self.ed2k_finished = true;
    }

    /// The server's answer is overdue.
    pub fn poll(&mut self, now: Instant) {
        if self.ed2k_running && self.answer_due.is_some_and(|t| now >= t) {
            // As if the answer had been empty: Lugdunum servers send
            // nothing when nothing matches.
            if self.kind == Kind::Local {
                info!("Search timed out: the server did not answer.");
            } else {
                debug!("The server did not answer the search, asking the other servers");
            }
            self.answer_due = None;
            self.local_end();
        }
    }

    /// The Kad lookup feeding the search, while one runs.
    pub fn kad_lookup(&self) -> Option<u32> {
        self.kad_id
            .filter(|_| !(self.kind == Kind::Kad && self.kad_finished))
    }

    /// `StopSearch()`: no more results, the results kept. The Kad lookup
    /// that fed it, if one ran, for Kad to stop
    /// (`CSearchManager::StopSearch`).
    pub fn stop(&mut self) -> Option<u32> {
        match self.kind {
            Kind::Global | Kind::All | Kind::Local => {
                self.finish_ed2k();
                self.current = false;
                if self.kind == Kind::All {
                    self.kad_id.take()
                } else {
                    None
                }
            }
            Kind::Kad => {
                self.kad_finished = true;
                self.current = false;
                self.kad_id.take()
            }
        }
    }

    /// `GetSearchProgress`: 0xffff a local search running, 0xfffe a Kad
    /// (or all) search over, else a percent.
    pub fn progress(&self, now: Instant) -> u32 {
        match self.kind {
            Kind::All => {
                let kad = self.kad_id.is_some();
                if !self.ed2k_running && !kad {
                    return 0xfffe;
                }
                let sweep = if self.ed2k_running { self.swept() } else { 100 };
                let ramp = if kad { self.ramp(now).min(99) } else { 100 };
                sweep.min(ramp)
            }
            Kind::Kad if self.kad_finished => 0xfffe,
            Kind::Kad => 0,
            _ if !self.ed2k_running => 0,
            Kind::Local => 0xffff,
            Kind::Global => self.swept(),
        }
    }

    /// The sweep's share done: 0 until it starts.
    fn swept(&self) -> u32 {
        match &self.sweep {
            Some(Sweep {
                queue: Some(q),
                total,
                ..
            }) if *total > 0 => (100 - q.len() * 100 / total) as u32,
            _ => 0,
        }
    }

    fn ramp(&self, now: Instant) -> u32 {
        let elapsed = self
            .started
            .map_or(0, |t| now.saturating_duration_since(t).as_secs());
        (elapsed * 100 / KEYWORD_LIFETIME.as_secs()) as u32
    }

    /// `GetSearchLifecycleState`.
    pub fn lifecycle(&self) -> Lifecycle {
        if !self.current {
            return Lifecycle::Idle;
        }
        match self.kind {
            Kind::Kad if self.kad_finished => Lifecycle::Finished,
            Kind::Kad => Lifecycle::Running,
            Kind::All if self.kad_id.is_some() => Lifecycle::Running,
            _ if self.ed2k_finished => Lifecycle::Finished,
            _ => Lifecycle::Running,
        }
    }

    /// `GetSearchLifecycleStateById` for this search: what
    /// [`SearchList::lifecycle`] says, but a search that was started and
    /// is current no more is finished, not idle, whatever it kept
    /// (aMule-org #1112: one that kept no results stayed idle, read as
    /// running at 0%). The ID-less, legacy reply keeps the scalar state.
    pub fn lifecycle_by_id(&self) -> Lifecycle {
        match self.lifecycle() {
            Lifecycle::Idle if self.started.is_some() => Lifecycle::Finished,
            l => l,
        }
    }

    /// `GetSearchLifecyclePercentById`.
    pub fn percent_by_id(&self, now: Instant) -> u8 {
        self.percent_as(self.lifecycle_by_id(), now)
    }

    /// `GetSearchLifecyclePercent`.
    pub fn percent(&self, now: Instant) -> u8 {
        self.percent_as(self.lifecycle(), now)
    }

    fn percent_as(&self, l: Lifecycle, now: Instant) -> u8 {
        match l {
            Lifecycle::Idle => 0,
            Lifecycle::Finished => 100,
            Lifecycle::Running => match self.kind {
                Kind::Kad => self.ramp(now).min(99) as u8,
                Kind::Global | Kind::All => self.progress(now).min(100) as u8,
                Kind::Local => 0,
            },
        }
    }

    /// The legacy `EC_OP_SEARCH_PROGRESS` reply.
    pub fn progress_reply(&self, now: Instant) -> Packet {
        let count = if self.current { self.results.len() } else { 0 };
        Packet::new(EC_OP_SEARCH_PROGRESS)
            .with(Tag::int(EC_TAG_SEARCH_STATUS, self.progress(now).into()))
            .with(Tag::int(
                EC_TAG_SEARCH_LIFECYCLE_STATE,
                self.lifecycle() as u64,
            ))
            .with(Tag::int(EC_TAG_SEARCH_LIFECYCLE_KIND, self.kind as u64))
            .with(Tag::int(EC_TAG_SEARCH_RESULT_COUNT, count as u64))
            .with(Tag::int(
                EC_TAG_SEARCH_LIFECYCLE_PERCENT,
                self.percent(now).into(),
            ))
    }

    /// `Get_EC_Response_Search_Results`: the parents, their children too
    /// when the request carries `EC_TAG_SEARCH_PARENT`, or those asked for
    /// by ECID.
    pub fn results_reply(&self, req: &Packet, status: &dyn Fn(&Md4Hash) -> u8) -> Packet {
        let detail = req
            .tag(EC_TAG_DETAIL_LEVEL)
            .map_or(EC_DETAIL_FULL, |t| t.as_int() as u8);
        let asked: Vec<u64> = req.tags_named(EC_TAG_SEARCHFILE).map(Tag::as_int).collect();
        let children = req.tag(EC_TAG_SEARCH_PARENT).is_some();
        let mut p = Packet::new(EC_OP_SEARCH_RESULTS);
        for f in &self.results {
            if !asked.is_empty() && !asked.contains(&u64::from(f.ecid)) {
                continue;
            }
            p = p.with(f.tag(detail, status(&f.hash)));
            if children {
                for c in &f.children {
                    p = p.with(c.tag(detail, status(&c.hash)));
                }
            }
        }
        p
    }

    /// `AddFileToDownloadByEcid` (parents and children), or
    /// `AddFileToDownloadByHash` (the first parent with that hash).
    pub fn find_for_download(
        &self,
        ecid: Option<u32>,
        hash: Option<Md4Hash>,
    ) -> Option<&SearchFile> {
        match ecid {
            Some(id) => self.results.iter().find_map(|f| {
                if f.ecid == id {
                    Some(f)
                } else {
                    f.children.iter().find(|c| c.ecid == id)
                }
            }),
            None => self.results.iter().find(|f| Some(f.hash) == hash),
        }
    }
}

/// A result to download, for the client to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToDownload {
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    pub sources: Vec<SocketAddrV4>,
    /// The AICH evidence of its group (`ApplyAICHEvidence` reads the
    /// parent's): not the clicked row's alone.
    pub aich: crate::aich_evidence::Evidence,
    /// The category asked for (`EC_TAG_PARTFILE_CAT`, read by name as
    /// `Get_EC_Response_Search_Results_Download` reads it); 0 the default.
    pub category: u32,
}

/// `EC_TAG_SEARCH_FILE_TYPE` to a server file type; "Any" or nothing is
/// none.
fn file_type(s: &str) -> Option<FileType> {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("any") {
        return None;
    }
    let long = [
        ("Document", FileType::Document),
        ("Program", FileType::Program),
        ("Archive", FileType::Archive),
        ("CD-Image", FileType::CdImage),
        ("CDImage", FileType::CdImage),
    ];
    FileType::ALL
        .into_iter()
        .find(|t| t.as_str().eq_ignore_ascii_case(s))
        .or_else(|| {
            long.iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(s))
                .map(|(_, t)| *t)
        })
}

/// `CEC_Search_Tag`'s fields, as `Get_EC_Response_Search` reads them.
pub fn search_params(t: &Tag) -> (u8, SearchParams) {
    let params = SearchParams {
        query: t.child_str(EC_TAG_SEARCH_NAME),
        file_type: file_type(&t.child_str(EC_TAG_SEARCH_FILE_TYPE)),
        min_size: t.child_int(EC_TAG_SEARCH_MIN_SIZE),
        max_size: t.child_int(EC_TAG_SEARCH_MAX_SIZE),
        availability: t.child_int(EC_TAG_SEARCH_AVAILABILITY),
        extension: t.child_str(EC_TAG_SEARCH_EXTENSION),
        min_bitrate: t.child_int(EC_TAG_SEARCH_MIN_BITRATE),
        min_length: t.child_int(EC_TAG_SEARCH_MIN_LENGTH),
        codec: t.child_str(EC_TAG_SEARCH_CODEC),
        title: t.child_str(EC_TAG_SEARCH_TITLE),
        album: t.child_str(EC_TAG_SEARCH_ALBUM),
        artist: t.child_str(EC_TAG_SEARCH_ARTIST),
    };
    (t.as_int() as u8, params)
}

/// The client's connections a search runs on.
pub struct Net<'a> {
    pub server: Option<&'a ServerClient>,
    pub kad: Option<&'a KadHandle>,
}

fn reply(op: u8, message: &str) -> Packet {
    Packet::new(op).with(Tag::string(EC_TAG_STRING, message))
}

/// What a start asks for: its kind, or the refusal.
fn kind_of(ty: u8, params: &SearchParams) -> Result<Kind, Packet> {
    Ok(match ty {
        EC_SEARCH_WEB => {
            return Err(reply(
                EC_OP_FAILED,
                "WebSearch from remote interface makes no sense.",
            ))
        }
        _ if params.min_bitrate > MAX_MIN_BITRATE || params.min_length > MAX_MIN_LENGTH => {
            return Err(reply(EC_OP_FAILED, "Invalid media search filter."))
        }
        EC_SEARCH_BROWSE => {
            return Err(reply(
                EC_OP_FAILED,
                "A browse is not a search that can be started.",
            ))
        }
        EC_SEARCH_GLOBAL => Kind::Global,
        EC_SEARCH_KAD => Kind::Kad,
        EC_SEARCH_ALL => Kind::All,
        _ => Kind::Local,
    })
}

/// `Get_EC_Response_Search` on the legacy sentinel: the bucket emptied,
/// then the search started (or why not).
async fn start(
    req: &Packet,
    list: &mut SearchList,
    others: &mut [ByIdSearch],
    pages: &mut PageGuard,
    net: &Net<'_>,
) -> Packet {
    let empty = Tag::empty(EC_TAG_SEARCH_TYPE);
    let (ty, params) = search_params(req.tags.first().unwrap_or(&empty));
    let kind = match kind_of(ty, &params) {
        Ok(k) => k,
        Err(p) => return p,
    };
    // Checked before anything running is touched: a search refused here
    // takes the server from no other search.
    if let Err(e) = SearchList::default().plan(kind, &params, networks(net)) {
        return reply(EC_OP_FAILED, &e);
    }
    // An eD2k search takes the server from a search by ID.
    if kind != Kind::Kad {
        for s in others {
            s.list.stop_ed2k();
        }
    }
    list.remove_results();
    match launch(list, kind, &params, pages, net).await {
        Ok(_) => reply(
            EC_OP_STRINGS,
            "Search in progress. Refetch results in a moment!",
        ),
        Err(e) => reply(EC_OP_FAILED, &e),
    }
}

/// What the networks allow a search.
fn networks(net: &Net<'_>) -> Networks {
    Networks {
        ed2k_connected: net.server.is_some(),
        large_files: net
            .server
            .is_some_and(|s| s.info().tcp_flags & LARGEFILES != 0),
        kad_running: net.kad.is_some(),
    }
}

/// `StartNewSearch` on `list`: checked, then the Kad part started and the
/// request sent to the server. Which parts started.
async fn launch(
    list: &mut SearchList,
    kind: Kind,
    params: &SearchParams,
    pages: &mut PageGuard,
    net: &Net<'_>,
) -> Result<Plan, String> {
    let networks = Networks {
        ed2k_connected: net.server.is_some(),
        large_files: net
            .server
            .is_some_and(|s| s.info().tcp_flags & LARGEFILES != 0),
        kad_running: net.kad.is_some(),
    };
    let mut plan = list.plan(kind, params, networks)?;
    let mut kad_id = None;
    if let (Some(p), Some(k)) = (plan.kad.clone(), net.kad) {
        match k.search_keyword(p).await {
            Ok((id, keyword)) => {
                debug!("Kad keyword search {id} for {keyword:?}");
                kad_id = Some(id);
            }
            Err(e) if kind == Kind::All && plan.server.is_some() => {
                info!("All search: Kad component could not start: {e}");
                plan.kad = None;
            }
            Err(e) => return Err(format!("Unexpected error while attempting Kad search: {e}")),
        }
    }
    list.begin(&plan, kad_id, Instant::now());
    if let (Some(payload), Some(s)) = (plan.server.clone(), net.server) {
        if let Err(e) = s.send(ed2k_server::packets::search_request(payload)).await {
            warn!("search request to the server: {e}");
        }
        pages.search_sent(Instant::now());
    }
    Ok(plan)
}

/// `Get_EC_Response_Search_Results_Download`.
pub(crate) fn downloads(req: &Packet, list: &Searches) -> (Packet, Vec<ToDownload>) {
    let mut out = Vec::new();
    let mut all_found = true;
    for t in &req.tags {
        // 32 bits, as part.met and the EC wire carry it (aMule-org #3034).
        let category = t
            .child(EC_TAG_PARTFILE_CAT)
            .map_or(0, |c| c.as_int() as u32);
        let found = match t.child(EC_TAG_SEARCHFILE) {
            Some(id) => list.find_for_download(Some(id.as_int() as u32), None),
            None => list.find_for_download(None, t.as_hash().map(Md4Hash)),
        };
        match found {
            Some(f) => out.push(ToDownload {
                hash: f.hash,
                name: f.name.clone(),
                size: f.size,
                sources: f.clients.clone(),
                aich: list.group_of(f).aich.clone(),
                category,
            }),
            None => all_found = false,
        }
    }
    if all_found {
        (Packet::new(EC_OP_STRINGS), out)
    } else {
        (
            reply(EC_OP_FAILED, "No open search holds this result."),
            out,
        )
    }
}

/// `kMaxEcSearches`: how many searches by ID are kept; the least recently
/// used goes first.
pub const MAX_EC_SEARCHES: usize = 20;

/// One search by ID (multi-search).
#[derive(Debug)]
struct ByIdSearch {
    id: u32,
    /// The query, as `GetSearchStringById` tells it (a browse: the peer's
    /// name).
    name: String,
    type_text: String,
    params: SearchParams,
    list: SearchList,
    /// A "View Files" browse of one peer (`RegisterBrowseSearch`), not a
    /// query.
    browse: Option<Browse>,
    /// When it started, seconds since 1970 (`m_searchStartTimes`).
    started_unix: u64,
}

/// `SearchType::BrowseSearch`, as `EC_TAG_SEARCH_LIFECYCLE_KIND` gives it.
pub const KIND_BROWSE: u64 = 4;

/// `EBrowseStatus`, as `EC_TAG_SEARCH_BROWSE_STATUS` gives it.
pub mod browse_status {
    pub const IN_PROGRESS: u8 = 1;
    pub const FINISHED: u8 = 2;
    pub const FAILED: u8 = 3;
}

/// A browse: whom, and how it stands.
#[derive(Debug, Clone, Copy)]
struct Browse {
    /// The friend's or client's ECID (`m_browsePeers`).
    peer: u32,
    addr: SocketAddrV4,
    status: u8,
}

impl ByIdSearch {
    /// Its kind, state, percent and bar (`EC_TAG_SEARCH_STATUS`): a
    /// browse runs until its list came or it failed.
    fn standing(&self, now: Instant) -> (u64, u64, u8, u32) {
        match self.browse {
            Some(b) if b.status == browse_status::IN_PROGRESS => {
                (KIND_BROWSE, Lifecycle::Running as u64, 0, 0)
            }
            Some(_) => (KIND_BROWSE, Lifecycle::Finished as u64, 100, 0xffff),
            None => (
                self.list.kind() as u64,
                self.list.lifecycle_by_id() as u64,
                self.list.percent_by_id(now),
                self.list.bar_status_by_id(now),
            ),
        }
    }
}

/// The searches: the legacy one (`0xffffffff`) and those by ID, as one
/// `CSearchList` holds them. Only one eD2k part runs at a time, whichever
/// search started last; each Kad part feeds its own search.
#[derive(Debug, Default)]
pub struct Searches {
    pub legacy: SearchList,
    /// `CommentFilter`, with `FilterComments` on.
    comment_filter: Option<String>,
    /// Most recently used first.
    by_id: Vec<ByIdSearch>,
    next_id: u32,
    /// `s_ecSearches.Current()`: the last started.
    current: u32,
    /// Changed since last saved (`m_storedSearchesDirty`).
    dirty: bool,
    /// The connected server's page answers (aMule-org #3060).
    pages: PageGuard,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A result read back (`CSearchFile::LoadFromFile`), with a new ECID; its
/// children name it as their parent.
fn restored_result(
    r: &ed2k_formats::stored_searches::StoredResult,
    parent: Option<u32>,
) -> SearchFile {
    let count = |n: u32| match (r.network_sources, r.kademlia) {
        (Some((e, k)), _) if n == r.sources => Count { ed2k: e, kad: k },
        (_, true) => Count { ed2k: 0, kad: n },
        _ => Count { ed2k: n, kad: 0 },
    };
    let ecid = crate::ec_shared::next_ecid();
    let children: Vec<SearchFile> = r
        .children
        .iter()
        .map(|c| restored_result(c, Some(ecid)))
        .collect();
    // Rebuilt from the rows: a parent's holds its children's.
    let mut aich = crate::aich_evidence::Evidence::of_ed2k_tags(&r.tags, Ipv4Addr::UNSPECIFIED);
    for c in &children {
        aich.merge(&c.aich);
    }
    SearchFile {
        ecid,
        hash: r.hash,
        name: r.name.clone(),
        size: r.size,
        sources: count(r.sources),
        complete: count(r.complete_sources),
        rating: r.rating.max(0) as u8,
        clients: r
            .clients
            .iter()
            .map(|c| SocketAddrV4::new(Ipv4Addr::from(c.ip.to_le_bytes()), c.port))
            .collect(),
        children,
        parent,
        media: Media::of_tags(&r.tags),
        aich,
        kad_notes: Vec::new(),
        notes_shown: Vec::new(),
        kad_comment_searching: false,
        directory: r.directory.clone(),
        client: (r.client_id != 0 || r.client_port != 0).then_some((r.client_id, r.client_port)),
    }
}

/// A result as `StoredSearches.met` keeps it (`CSearchFile::WriteToFile`).
fn stored_result(f: &SearchFile, kind: Kind) -> ed2k_formats::stored_searches::StoredResult {
    use ed2k_formats::stored_searches::{ResultClient, StoredResult};
    let mut r = StoredResult::new(f.hash, f.name.clone(), f.size);
    r.sources = f.sources.total();
    r.complete_sources = f.complete.total();
    // An All search's split by network, kept when it adds up.
    if kind == Kind::All && f.sources.ed2k.saturating_add(f.sources.kad) == r.sources {
        r.network_sources = Some((f.sources.ed2k, f.sources.kad));
    }
    r.rating = f.rating as i8;
    r.tags = f.media.file_tags();
    // A row's reported root; a parent's comes back from its children.
    if let (crate::aich_evidence::Ed2kRoot::Set { root, .. }, true) =
        (f.aich.ed2k, f.children.is_empty())
    {
        r.tags.push(ed2k_codec::Tag::string(
            ed2k_types::tags::FileTag::AichHash as u8,
            root.to_string().as_str(),
        ));
    }
    r.kademlia = kind == Kind::Kad || (f.sources.ed2k == 0 && f.sources.kad != 0);
    r.directory = f.directory.clone();
    if let Some((id, port)) = f.client {
        r.client_id = id;
        r.client_port = port;
    }
    r.clients = f
        .clients
        .iter()
        .map(|a| ResultClient {
            ip: u32::from_le_bytes(a.ip().octets()),
            port: a.port(),
            server_ip: 0,
            server_port: 0,
        })
        .collect();
    r.children = f.children.iter().map(|c| stored_result(c, kind)).collect();
    r
}

/// What a connection brings to a search request.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ctx {
    /// It speaks multi-search.
    pub multi: bool,
    /// It reads an id-less progress request as every search.
    pub union: bool,
    /// The last search it started (`m_currentSearchId`), 0 for none.
    pub current: u32,
    /// It reads a result missing from the union poll as unchanged
    /// (`EC_TAG_CAN_PARTIAL_SEARCH`).
    pub partial: bool,
}

impl Searches {
    /// A search by ID with this list, for tests that need one running
    /// without a network.
    #[cfg(test)]
    pub(crate) fn insert_by_id(&mut self, id: u32, list: SearchList) {
        self.by_id.insert(
            0,
            ByIdSearch {
                id,
                name: String::new(),
                type_text: String::new(),
                params: SearchParams::default(),
                list,
                browse: None,
                started_unix: unix_now(),
            },
        );
    }

    /// A search by ID's lifecycle, for tests.
    #[cfg(test)]
    pub(crate) fn restored_lifecycle(&self, id: u32) -> Option<Lifecycle> {
        self.by_id
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.list.lifecycle_by_id())
    }

    /// The ID the next search would take, for tests.
    #[cfg(test)]
    pub(crate) fn next_search_id(&self) -> u32 {
        self.next_id.wrapping_add(1).max(1)
    }

    /// A search request went to the server, as [`launch`] tells it.
    #[cfg(test)]
    pub(crate) fn search_request_sent(&mut self, now: Instant) {
        self.pages.search_sent(now);
    }

    /// Whether the search by this ID still waits for the server.
    #[cfg(test)]
    pub(crate) fn by_id_ed2k_running(&self, id: u32) -> bool {
        self.by_id
            .iter()
            .any(|s| s.id == id && s.list.ed2k_running())
    }

    fn all_mut(&mut self) -> impl Iterator<Item = &mut SearchList> {
        std::iter::once(&mut self.legacy).chain(self.by_id.iter_mut().map(|s| &mut s.list))
    }

    fn all(&self) -> impl Iterator<Item = &SearchList> {
        std::iter::once(&self.legacy).chain(self.by_id.iter().map(|s| &s.list))
    }

    /// Every result with this hash, parents and children, in every search
    /// (`GetAllSearchFilesByID`).
    fn each_with(&mut self, hash: &Md4Hash, mut f: impl FnMut(&mut SearchFile)) {
        for l in self.all_mut() {
            for r in &mut l.results {
                if r.hash == *hash {
                    f(r);
                }
                for c in r.children.iter_mut().filter(|c| c.hash == *hash) {
                    f(c);
                }
            }
        }
    }

    /// `RegisterBrowseSearch`: a new browse of the peer `peer` (a friend's
    /// or client's ECID) at `addr`, named by its nick; its ID.
    pub fn start_browse(&mut self, name: &str, peer: u32, addr: SocketAddrV4) -> u32 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.by_id.insert(
            0,
            ByIdSearch {
                id,
                name: name.to_owned(),
                type_text: String::new(),
                params: SearchParams::default(),
                list: SearchList::default(),
                browse: Some(Browse {
                    peer,
                    addr,
                    status: browse_status::IN_PROGRESS,
                }),
                started_unix: unix_now(),
            },
        );
        self.by_id.truncate(MAX_EC_SEARCHES);
        id
    }

    /// `browseInFlightId`: the browse of the peer at `addr` still running.
    pub fn browse_running(&self, addr: SocketAddrV4) -> Option<u32> {
        self.by_id
            .iter()
            .find(|s| {
                s.browse
                    .is_some_and(|b| b.addr == addr && b.status == browse_status::IN_PROGRESS)
            })
            .map(|s| s.id)
    }

    /// `ProcessSharedFileList`: the peer's list, filed under its browse;
    /// each file may be downloaded from it.
    pub fn browse_results(
        &mut self,
        id: u32,
        mut files: Vec<(String, SearchResult)>,
        from: SocketAddrV4,
    ) {
        let Some(s) = self.by_id.iter_mut().find(|s| s.id == id) else {
            return;
        };
        let Some(b) = s.browse.as_mut() else { return };
        b.status = browse_status::FINISHED;
        for (_, f) in &mut files {
            // `SetClientID` / `SetClientPort`: the browsed peer itself.
            f.client_id = u32::from_le_bytes(from.ip().octets());
            f.client_port = from.port();
        }
        s.list.add_listed(files, *from.ip());
    }

    /// A browse that got no list.
    pub fn browse_failed(&mut self, id: u32) {
        if let Some(b) = self
            .by_id
            .iter_mut()
            .find(|s| s.id == id)
            .and_then(|s| s.browse.as_mut())
        {
            b.status = browse_status::FAILED;
        }
    }

    /// `GetSearchFileByID`: a result's size, when some search has it.
    pub fn size_of(&self, hash: &Md4Hash) -> Option<u64> {
        self.all()
            .flat_map(|l| l.results.iter())
            .find(|r| r.hash == *hash)
            .map(|r| r.size)
    }

    /// `SetKadCommentSearchRunning` on every result with this hash.
    pub fn set_notes_searching(&mut self, hash: &Md4Hash, on: bool) {
        self.each_with(hash, |r| r.kad_comment_searching = on);
    }

    /// `AddNote` on every result with this hash. Whether any took it.
    pub fn add_kad_note(&mut self, hash: &Md4Hash, note: ed2k_kad::search::NoteResult) -> bool {
        let filter = self.comment_filter.clone();
        let mut any = false;
        self.each_with(hash, |r| {
            if remule_core::download_queue::add_note(&mut r.kad_notes, note.clone()) {
                any = true;
                r.notes_shown =
                    remule_core::download_queue::notes_comments(&r.kad_notes, filter.as_deref())
                        .collect();
            }
        });
        any
    }

    /// `CommentFilter` from now on (none: `FilterComments` off).
    pub fn set_comment_filter(&mut self, filter: Option<String>) {
        self.comment_filter = filter.clone();
        let reshow = |f: &mut SearchFile| {
            f.notes_shown =
                remule_core::download_queue::notes_comments(&f.kad_notes, filter.as_deref())
                    .collect();
        };
        for l in self.all_mut() {
            for r in &mut l.results {
                reshow(r);
                r.children.iter_mut().for_each(reshow);
            }
        }
    }

    /// The server's answer, for the search whose eD2k part waits for it.
    pub fn server_results(&mut self, results: Vec<SearchResult>) {
        self.server_results_from(Ipv4Addr::UNSPECIFIED, results);
    }

    /// [`Searches::server_results`] from the server at `from`.
    pub fn server_results_from(&mut self, from: Ipv4Addr, results: Vec<SearchResult>) {
        self.server_page(from, results, None, Instant::now());
    }

    /// `ProcessSearchAnswer`: a page of the server's results, `more` as
    /// its last byte tells, for the search whose eD2k part waits for it;
    /// dropped when it is a page an earlier search asked for.
    pub fn server_page(
        &mut self,
        from: Ipv4Addr,
        results: Vec<SearchResult>,
        more: Option<bool>,
        now: Instant,
    ) {
        self.pages.asked_at = None;
        if std::mem::take(&mut self.pages.skip_answer) {
            debug!("Dropped more search results of an earlier search");
            return;
        }
        self.dirty = true;
        if let Some(l) = self.all_mut().find(|l| l.ed2k_running()) {
            l.server_page(from, results, more == Some(true), now);
        }
    }

    /// The page timer: true when `OP_QUERY_MORE_RESULT` is to go to the
    /// connected server now (aMule-org #3060).
    pub fn page_request(&mut self, now: Instant, connected: bool) -> bool {
        let due = self.all_mut().any(|l| l.page_due(now, connected));
        if due {
            debug!("Asking the server for more search results");
            self.pages.asked_at = Some(now);
        }
        due
    }

    /// `ServerConnected`: a server logged us in; no answer to a request of
    /// an earlier connection can come now.
    pub fn server_connected(&mut self) {
        self.pages = PageGuard::default();
    }

    /// Results from a server asked over UDP, for the search that asked it.
    pub fn udp_results(&mut self, from: Ipv4Addr, results: Vec<SearchResult>) {
        self.dirty = true;
        for l in self.all_mut() {
            if l.udp_results(from, results.clone()) {
                return;
            }
        }
        debug!("Unrequested OP_GLOBSEARCHRES packet from {from}");
    }

    /// The global search timer of the search sweeping the servers.
    pub fn sweep(
        &mut self,
        now: Instant,
        servers: &[ServerInfo],
        connected: Option<SocketAddrV4>,
    ) -> Option<GlobalAsk> {
        self.all_mut()
            .find_map(|l| l.sweep(now, servers, connected))
    }

    pub fn kad_result(&mut self, search: u32, k: KeywordResult) {
        self.dirty = true;
        for l in self.all_mut() {
            if l.kad_id == Some(search) {
                l.kad_result(search, k);
                return;
            }
        }
    }

    pub fn kad_done(&mut self, search: u32) {
        for l in self.all_mut() {
            l.kad_done(search);
        }
    }

    pub fn poll(&mut self, now: Instant) {
        for l in self.all_mut() {
            l.poll(now);
        }
    }

    /// `LoadSearches`' commit: the stored searches back, finished, with
    /// their results and start parameters; new searches take IDs after
    /// theirs.
    pub fn restore(&mut self, stored: Vec<ed2k_formats::stored_searches::StoredSearch>) {
        for st in stored {
            let kind = match st.kind {
                1 => Kind::Global,
                2 => Kind::Kad,
                5 => Kind::All,
                _ => Kind::Local,
            };
            let p = st.params.clone().unwrap_or_default();
            let params = SearchParams {
                query: st.query.clone(),
                extension: p.extension,
                min_size: p.min_size,
                max_size: p.max_size,
                availability: p.availability.into(),
                min_bitrate: p.min_bitrate.into(),
                min_length: p.min_length.into(),
                codec: p.codec,
                title: p.title,
                album: p.album,
                artist: p.artist,
                ..SearchParams::default()
            };
            if st.id != 0xffff_ffff && st.id & 0x8000_0000 == 0 {
                self.next_id = self.next_id.max(st.id);
            }
            let results = st
                .results
                .iter()
                .map(|r| restored_result(r, None))
                .collect();
            self.by_id.push(ByIdSearch {
                id: st.id,
                name: st.query,
                type_text: p.file_type,
                params,
                list: SearchList::restored(kind, results),
                browse: None,
                started_unix: st.start_time,
            });
        }
        // Most recently used first, as kept.
        self.by_id
            .sort_by_key(|s| std::cmp::Reverse(s.started_unix));
        self.by_id.truncate(MAX_EC_SEARCHES);
    }

    /// `StoreSearchesIfDirty`'s question: changed since asked last.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// What `StoreSearches` writes: the searches by ID (browses left out),
    /// oldest first, the most recent [`MAX_SEARCHES`] with at most
    /// [`MAX_RESULTS`] results each.
    ///
    /// [`MAX_SEARCHES`]: ed2k_formats::stored_searches::MAX_SEARCHES
    /// [`MAX_RESULTS`]: ed2k_formats::stored_searches::MAX_RESULTS
    pub fn stored(&self) -> Vec<ed2k_formats::stored_searches::StoredSearch> {
        use ed2k_formats::stored_searches::{
            StoredParams, StoredSearch, MAX_RESULTS, MAX_SEARCHES,
        };
        let mut v: Vec<&ByIdSearch> = self.by_id.iter().filter(|s| s.browse.is_none()).collect();
        v.sort_by_key(|s| (s.started_unix, s.id));
        let skip = v.len().saturating_sub(MAX_SEARCHES);
        v.into_iter()
            .skip(skip)
            .map(|s| {
                let p = &s.params;
                StoredSearch {
                    id: s.id,
                    query: s.name.clone(),
                    kind: s.list.kind() as u8,
                    start_time: s.started_unix,
                    params: Some(StoredParams {
                        file_type: s.type_text.clone(),
                        extension: p.extension.clone(),
                        min_size: p.min_size,
                        max_size: p.max_size,
                        availability: p.availability.min(u32::MAX.into()) as u32,
                        min_bitrate: p.min_bitrate.min(u32::MAX.into()) as u32,
                        min_length: p.min_length.min(u32::MAX.into()) as u32,
                        codec: p.codec.clone(),
                        title: p.title.clone(),
                        album: p.album.clone(),
                        artist: p.artist.clone(),
                    }),
                    results: s
                        .list
                        .results()
                        .iter()
                        .take(MAX_RESULTS)
                        .map(|f| stored_result(f, s.list.kind()))
                        .collect(),
                }
            })
            .collect()
    }

    /// The searches by ID in ID order, as `GetKnownSearchIds` gives them.
    fn by_ids(&self) -> Vec<&ByIdSearch> {
        let mut v: Vec<&ByIdSearch> = self.by_id.iter().collect();
        v.sort_by_key(|s| s.id);
        v
    }

    /// The search by ID, marked recently used (`Touch`).
    fn touch(&mut self, id: u32) -> Option<&mut ByIdSearch> {
        let i = self.by_id.iter().position(|s| s.id == id)?;
        let s = self.by_id.remove(i);
        self.by_id.insert(0, s);
        self.by_id.first_mut()
    }

    fn default_id(&self, ctx: Ctx) -> u32 {
        if ctx.current != 0 {
            ctx.current
        } else {
            self.current
        }
    }

    /// The ID a request names, or the default one.
    fn asked(&self, req: &Packet, ctx: Ctx) -> u32 {
        req.tag(EC_TAG_SEARCH_ID)
            .map_or_else(|| self.default_id(ctx), |t| t.as_int() as u32)
    }

    /// `AppendSearchProgress`: one search's progress tags, after `out`'s.
    fn progress_tags(s: &ByIdSearch, out: &mut Vec<Tag>, now: Instant) {
        let l = &s.list;
        // `AppendSearchProgress` for a browse: the bar first, then its
        // status, and the lifecycle tags mapped from it.
        if let Some(b) = s.browse {
            let (_, state, percent, bar) = s.standing(now);
            out.extend([
                Tag::int(EC_TAG_SEARCH_STATUS, bar.into()),
                Tag::int(EC_TAG_SEARCH_BROWSE_STATUS, b.status.into()),
                Tag::int(EC_TAG_SEARCH_ID, s.id.into()),
                Tag::string(EC_TAG_SEARCH_NAME, &s.name),
                Tag::int(EC_TAG_SEARCH_RESULT_COUNT, l.results().len() as u64),
                Tag::int(EC_TAG_SEARCH_LIFECYCLE_STATE, state),
                Tag::int(EC_TAG_SEARCH_LIFECYCLE_PERCENT, percent.into()),
            ]);
            return;
        }
        out.extend([
            Tag::int(EC_TAG_SEARCH_STATUS, l.bar_status_by_id(now).into()),
            Tag::int(EC_TAG_SEARCH_ID, s.id.into()),
            Tag::string(EC_TAG_SEARCH_NAME, &s.name),
            Tag::int(EC_TAG_SEARCH_LIFECYCLE_STATE, l.lifecycle_by_id() as u64),
            Tag::int(EC_TAG_SEARCH_LIFECYCLE_KIND, l.kind() as u64),
            Tag::int(EC_TAG_SEARCH_RESULT_COUNT, l.results().len() as u64),
            Tag::int(EC_TAG_SEARCH_LIFECYCLE_PERCENT, l.percent_by_id(now).into()),
            Tag::int(EC_TAG_SEARCH_ED2K_ACTIVE, l.ed2k_running().into()),
            Tag::int(EC_TAG_SEARCH_KAD_ACTIVE, l.kad_running().into()),
        ]);
    }

    /// `Get_EC_Response_Search` by ID: a new search with a new ID, the
    /// running eD2k part of another stopped first (`StopInFlightEd2kSearch`);
    /// the least recently used dropped past [`MAX_EC_SEARCHES`].
    async fn start(&mut self, req: &Packet, net: &Net<'_>) -> (Packet, Option<u32>) {
        let empty = Tag::empty(EC_TAG_SEARCH_TYPE);
        let t = req.tags.first().unwrap_or(&empty);
        let (ty, params) = search_params(t);
        let echo_ref = |mut p: Packet| {
            if let Some(r) = req.tag(EC_TAG_SEARCH_REF) {
                p = p.with(Tag::int(EC_TAG_SEARCH_REF, r.as_int()));
            }
            p
        };
        let kind = match kind_of(ty, &params) {
            Ok(k) => k,
            Err(p) => return (echo_ref(p), None),
        };
        let mut list = SearchList::default();
        let networks = Networks {
            ed2k_connected: net.server.is_some(),
            large_files: net
                .server
                .is_some_and(|s| s.info().tcp_flags & LARGEFILES != 0),
            kad_running: net.kad.is_some(),
        };
        // Checked before anything running is touched.
        if let Err(e) = list.plan(kind, &params, networks) {
            return (echo_ref(reply(EC_OP_FAILED, &e)), None);
        }
        if kind != Kind::Kad {
            for l in self.all_mut() {
                l.stop_ed2k();
            }
        }
        if let Err(e) = launch(&mut list, kind, &params, &mut self.pages, net).await {
            return (echo_ref(reply(EC_OP_FAILED, &e)), None);
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.by_id.insert(
            0,
            ByIdSearch {
                id,
                name: params.query.clone(),
                type_text: t.child_str(EC_TAG_SEARCH_FILE_TYPE),
                params,
                list,
                browse: None,
                started_unix: unix_now(),
            },
        );
        self.by_id.truncate(MAX_EC_SEARCHES);
        self.current = id;
        self.dirty = true;
        let s = &self.by_id[0];
        let p = reply(
            EC_OP_STRINGS,
            "Search in progress. Refetch results in a moment!",
        )
        .with(Tag::int(EC_TAG_SEARCH_ID, id.into()))
        .with(Tag::int(
            EC_TAG_SEARCH_ED2K_ACTIVE,
            s.list.ed2k_running().into(),
        ))
        .with(Tag::int(
            EC_TAG_SEARCH_KAD_ACTIVE,
            s.list.kad_running().into(),
        ));
        (echo_ref(p), Some(id))
    }

    /// `Get_EC_Response_Search_List`: every search by ID, with what it was
    /// started with and how it stands.
    fn list_reply(&self, now: Instant) -> Packet {
        let mut p = Packet::new(EC_OP_SEARCH_LIST);
        for s in self.by_ids() {
            let l = &s.list;
            let (kind, state, percent, bar) = s.standing(now);
            let mut t = Tag::int(EC_TAG_SEARCH_ID, s.id.into())
                .with(Tag::int(EC_TAG_SEARCH_STATUS, bar.into()))
                .with(Tag::int(EC_TAG_SEARCH_ED2K_ACTIVE, l.ed2k_running().into()))
                .with(Tag::int(EC_TAG_SEARCH_KAD_ACTIVE, l.kad_running().into()))
                .with(Tag::string(EC_TAG_SEARCH_NAME, &s.name));
            if !s.type_text.is_empty() {
                t = t.with(Tag::string(EC_TAG_SEARCH_FILE_TYPE, &s.type_text));
            }
            if !s.params.extension.is_empty() {
                t = t.with(Tag::string(EC_TAG_SEARCH_EXTENSION, &s.params.extension));
            }
            t = t
                .with(Tag::int(EC_TAG_SEARCH_MIN_SIZE, s.params.min_size))
                .with(Tag::int(EC_TAG_SEARCH_MAX_SIZE, s.params.max_size))
                .with(Tag::int(EC_TAG_SEARCH_AVAILABILITY, s.params.availability))
                .with(Tag::int(EC_TAG_SEARCH_MIN_BITRATE, s.params.min_bitrate))
                .with(Tag::int(EC_TAG_SEARCH_MIN_LENGTH, s.params.min_length));
            for (name, v) in [
                (EC_TAG_SEARCH_CODEC, &s.params.codec),
                (EC_TAG_SEARCH_TITLE, &s.params.title),
                (EC_TAG_SEARCH_ALBUM, &s.params.album),
                (EC_TAG_SEARCH_ARTIST, &s.params.artist),
            ] {
                if !v.is_empty() {
                    t = t.with(Tag::string(name, v));
                }
            }
            // A browse names its peer: without it a GUI cannot make a
            // browse tab of it.
            if let Some(b) = s.browse {
                t = t.with(Tag::int(EC_TAG_CLIENT, b.peer.into()));
            }
            t = t
                .with(Tag::int(EC_TAG_SEARCH_LIFECYCLE_KIND, kind))
                .with(Tag::int(EC_TAG_SEARCH_LIFECYCLE_STATE, state))
                .with(Tag::int(
                    EC_TAG_SEARCH_RESULT_COUNT,
                    l.results().len() as u64,
                ))
                .with(Tag::int(EC_TAG_SEARCH_LIFECYCLE_PERCENT, percent.into()));
            p = p.with(t);
        }
        p
    }

    /// A request in multi-search mode.
    async fn serve_by_id(
        &mut self,
        req: &Packet,
        ctx: Ctx,
        net: &Net<'_>,
        status: &(dyn Fn(&Md4Hash) -> u8 + Sync),
    ) -> (Packet, Option<u32>) {
        let now = Instant::now();
        let expired = |op: u8, id: u32| {
            let mut p = Packet::new(op).with(Tag::empty(EC_TAG_SEARCH_EXPIRED));
            if id != 0 && op == EC_OP_SEARCH_PROGRESS {
                p = p.with(Tag::int(EC_TAG_SEARCH_ID, id.into()));
            }
            p
        };
        match req.opcode {
            EC_OP_SEARCH_START => self.start(req, net).await,
            EC_OP_SEARCH_LIST => (self.list_reply(now), None),
            // amulegui's union poll: every search's results, each with
            // its search's ID.
            EC_OP_SEARCH_RESULTS
                if req
                    .tag(EC_TAG_DETAIL_LEVEL)
                    .is_some_and(|t| t.as_int() == u64::from(EC_DETAIL_INC_UPDATE)) =>
            {
                let mut p = Packet::new(EC_OP_SEARCH_RESULTS);
                for s in self.by_ids() {
                    for f in s.list.results() {
                        for r in std::iter::once(f).chain(&f.children) {
                            let mut t = r.tag(EC_DETAIL_INC_UPDATE, status(&r.hash));
                            t.children
                                .insert(0, Tag::int(EC_TAG_SEARCH_ID, s.id.into()));
                            p = p.with(t);
                        }
                    }
                }
                (p, None)
            }
            EC_OP_SEARCH_RESULTS => {
                let id = self.asked(req, ctx);
                match self.touch(id) {
                    Some(s) => (s.list.results_reply(req, status), None),
                    None => (expired(EC_OP_SEARCH_RESULTS, id), None),
                }
            }
            EC_OP_SEARCH_PROGRESS if ctx.union => {
                let wanted: Vec<u32> = req
                    .tags_named(EC_TAG_SEARCH_ID)
                    .map(|t| t.as_int() as u32)
                    .collect();
                let ids: Vec<u32> = if wanted.is_empty() {
                    self.by_ids().iter().map(|s| s.id).collect()
                } else {
                    wanted
                };
                let mut p = Packet::new(EC_OP_SEARCH_PROGRESS);
                for id in ids {
                    if let Some(s) = self.touch(id) {
                        let mut t = Tag::int(EC_TAG_SEARCH_ID, id.into());
                        Self::progress_tags(s, &mut t.children, now);
                        p = p.with(t);
                    }
                }
                (p, None)
            }
            EC_OP_SEARCH_PROGRESS => {
                let id = self.asked(req, ctx);
                match self.touch(id) {
                    Some(s) => {
                        let mut p = Packet::new(EC_OP_SEARCH_PROGRESS);
                        Self::progress_tags(s, &mut p.tags, now);
                        (p, None)
                    }
                    None => (expired(EC_OP_SEARCH_PROGRESS, id), None),
                }
            }
            EC_OP_SEARCH_STOP => {
                let id = self.asked(req, ctx);
                let mut kad = None;
                if req.tag(EC_TAG_SEARCH_CLOSE).is_some() {
                    // A tab closed: stopped, its results freed.
                    if let Some(s) = self.by_id.iter_mut().find(|s| s.id == id) {
                        kad = s.list.stop();
                    }
                    self.by_id.retain(|s| s.id != id);
                    self.dirty = true;
                    if self.current == id {
                        self.current = 0;
                    }
                } else if let Some(s) = self.touch(id) {
                    kad = s.list.stop();
                }
                if let (Some(k), Some(handle)) = (kad, net.kad) {
                    handle.stop_search(k).await;
                }
                (Packet::new(EC_OP_MISC_DATA), None)
            }
            EC_OP_SEARCH_REQUEST_MORE => {
                // `RequestMoreResults`: the search's Kad lookup widened, if
                // it has one still running; whether it can be again.
                let id = self.asked(req, ctx);
                let kad = self.touch(id).and_then(|s| s.list.kad_lookup());
                let reaskable = match (kad, net.kad) {
                    (Some(k), Some(handle)) => handle.request_more(k).await.unwrap_or(false),
                    _ => false,
                };
                let mut p = Packet::new(EC_OP_MISC_DATA)
                    .with(Tag::int(EC_TAG_SEARCH_MORE_REASKABLE, reaskable.into()));
                if id != 0 {
                    p = p.with(Tag::int(EC_TAG_SEARCH_ID, id.into()));
                }
                (p, None)
            }
            _ => (Packet::new(EC_OP_FAILED), None),
        }
    }

    /// The group a result is in: its parent, or itself.
    pub(crate) fn group_of<'a>(&'a self, f: &'a SearchFile) -> &'a SearchFile {
        let Some(p) = f.parent else { return f };
        std::iter::once(&self.legacy)
            .chain(self.by_id.iter().map(|s| &s.list))
            .find_map(|l| l.results.iter().find(|r| r.ecid == p))
            .unwrap_or(f)
    }

    /// `AddFileToDownloadByEcid` / `ByHash` over every search.
    fn find_for_download(&self, ecid: Option<u32>, hash: Option<Md4Hash>) -> Option<&SearchFile> {
        std::iter::once(&self.legacy)
            .chain(self.by_id.iter().map(|s| &s.list))
            .find_map(|l| l.find_for_download(ecid, hash))
    }
}

/// A search request: the reply, the results to start downloading, and
/// the ID of a search it started. `status` says what became of a file
/// (`download_status`).
pub async fn serve(
    req: &Packet,
    searches: &mut Searches,
    ctx: Ctx,
    net: Net<'_>,
    status: &(dyn Fn(&Md4Hash) -> u8 + Sync),
) -> (Packet, Vec<ToDownload>, Option<u32>) {
    let now = Instant::now();
    if req.opcode == EC_OP_DOWNLOAD_SEARCH_RESULT {
        let (p, todo) = downloads(req, searches);
        return (p, todo, None);
    }
    if ctx.multi {
        let (p, started) = searches.serve_by_id(req, ctx, &net, status).await;
        return (p, Vec::new(), started);
    }
    let p = match req.opcode {
        EC_OP_SEARCH_START => {
            start(
                req,
                &mut searches.legacy,
                &mut searches.by_id,
                &mut searches.pages,
                &net,
            )
            .await
        }
        EC_OP_SEARCH_STOP => {
            if let (Some(k), Some(handle)) = (searches.legacy.stop(), net.kad) {
                handle.stop_search(k).await;
            }
            Packet::new(EC_OP_MISC_DATA)
        }
        EC_OP_SEARCH_RESULTS => searches.legacy.results_reply(req, status),
        EC_OP_SEARCH_PROGRESS => searches.legacy.progress_reply(now),
        EC_OP_SEARCH_REQUEST_MORE => {
            // The one search's Kad lookup, as amuled widens its default one.
            let reaskable = match (searches.legacy.kad_lookup(), net.kad) {
                (Some(k), Some(handle)) => handle.request_more(k).await.unwrap_or(false),
                _ => false,
            };
            let mut p = Packet::new(EC_OP_MISC_DATA)
                .with(Tag::int(EC_TAG_SEARCH_MORE_REASKABLE, reaskable.into()));
            if let Some(id) = req.tag(EC_TAG_SEARCH_ID) {
                p = p.with(Tag::int(EC_TAG_SEARCH_ID, id.as_int()));
            }
            p
        }
        // A legacy client has the one search, nothing to list.
        _ => Packet::new(EC_OP_SEARCH_LIST),
    };
    (p, Vec::new(), None)
}

/// The search opcodes.
pub fn is_search(op: u8) -> bool {
    matches!(
        op,
        EC_OP_SEARCH_START
            | EC_OP_SEARCH_STOP
            | EC_OP_SEARCH_RESULTS
            | EC_OP_SEARCH_PROGRESS
            | EC_OP_DOWNLOAD_SEARCH_RESULT
            | EC_OP_SEARCH_REQUEST_MORE
            | EC_OP_SEARCH_LIST
    )
}

/// Hand a search request to the client, which holds the search.
pub async fn forward(
    req: &Packet,
    ctx: Ctx,
    control: &mpsc::UnboundedSender<Control>,
) -> (Packet, Option<u32>) {
    let gone = || (reply(EC_OP_FAILED, "Already shutting down."), None);
    let (tx, rx) = oneshot::channel();
    if control
        .send(Control::Search {
            req: req.clone(),
            ctx,
            reply: tx,
        })
        .is_err()
    {
        return gone();
    }
    rx.await.unwrap_or_else(|_| gone())
}
