// SPDX-License-Identifier: GPL-2.0-or-later
//! The incremental update (`EC_OP_GET_UPDATE` at `EC_DETAIL_INC_UPDATE`), as
//! amulegui's remote containers read it (`CRemoteContainer::DoRequery`).
//!
//! The daemon sends each object (a client, a server, a friend) by its ECID,
//! with only the fields that changed since its last update to this
//! connection (`CValueMap`). [`Updates`] keeps the last value of every field
//! of every object, so each update reads as the whole list again. An object
//! missing from its container is gone.

use std::collections::{BTreeMap, HashMap};

use crate::client::Client;
use crate::codes::*;
use crate::model::{Hash, PartBars, PartFile, SharedFile};
use crate::rle::RleData;
use crate::tag::{Packet, Tag};
use crate::Error;

/// What the incremental updates told so far, by container and ECID.
#[derive(Debug, Default)]
pub struct Updates {
    objects: HashMap<(u16, u64), BTreeMap<u16, Tag>>,
    /// Each download's bars, sent as changes to what this connection
    /// decoded before (`PartFileEncoderData`), by ECID.
    bars: HashMap<u64, BarDecoder>,
    /// Each known file's part availability, likewise (`CKnownFile_Encoder`).
    shared_parts: HashMap<u64, (RleData, Vec<u8>)>,
}

/// `PartFileEncoderData`, the decoding side: one per download per
/// connection.
#[derive(Debug)]
struct BarDecoder {
    parts: RleData,
    gaps: RleData,
    reqs: RleData,
    bars: PartBars,
    /// A bar was sent.
    has_bars: bool,
    /// The source names told, by the ID the daemon gave each, with their
    /// counts (`SourcenameItemMap`).
    names: BTreeMap<u32, (String, u32)>,
}

impl Default for BarDecoder {
    fn default() -> Self {
        BarDecoder {
            parts: RleData::new(true),
            gaps: RleData::new(true),
            reqs: RleData::new(true),
            bars: PartBars::default(),
            has_bars: false,
            names: BTreeMap::new(),
        }
    }
}

/// Pairs of offsets, as the gaps and requested blocks are sent.
fn ranges(v: Vec<u64>) -> Vec<(u64, u64)> {
    v.as_chunks::<2>().0.iter().map(|&[s, e]| (s, e)).collect()
}

impl BarDecoder {
    /// `CPartFile` update in `CDownQueueRem::ProcessItemUpdate`: each bar
    /// sent is applied to what was decoded before.
    fn apply(&mut self, t: &Tag) {
        self.has_bars |= [
            EC_TAG_PARTFILE_GAP_STATUS,
            EC_TAG_PARTFILE_PART_STATUS,
            EC_TAG_PARTFILE_REQ_STATUS,
        ]
        .iter()
        .any(|&n| t.child(n).is_some());
        if let Some(g) = t.child(EC_TAG_PARTFILE_GAP_STATUS) {
            self.bars.gaps = ranges(self.gaps.decode_u64(&g.data));
        }
        if let Some(p) = t.child(EC_TAG_PARTFILE_PART_STATUS) {
            self.bars.part_frequency = self.parts.decode(&p.data).to_vec();
        }
        if let Some(r) = t.child(EC_TAG_PARTFILE_REQ_STATUS) {
            self.bars.requested = ranges(self.reqs.decode_u64(&r.data));
        }
        // Each name by its ID: a count of 0 drops it, a name with it is new.
        if let Some(n) = t.child(EC_TAG_PARTFILE_SOURCE_NAMES) {
            for item in &n.children {
                let id = item.as_int() as u32;
                let count = item.child_int(EC_TAG_PARTFILE_SOURCE_NAMES_COUNTS) as u32;
                if count == 0 {
                    self.names.remove(&id);
                } else {
                    let e = self.names.entry(id).or_default();
                    e.1 = count;
                    if let Some(name) = item.child(EC_TAG_PARTFILE_SOURCE_NAMES) {
                        e.0 = name.as_str().to_owned();
                    }
                }
            }
        }
    }

    /// The names, most told first.
    fn source_names(&self) -> Vec<(String, u32)> {
        let mut v: Vec<(String, u32)> = self.names.values().cloned().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    }
}

/// A friend, as the friend list shows it (`CEC_Friend_Tag`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Friend {
    pub ecid: u32,
    pub name: String,
    /// None while its user hash is not known (added by address).
    pub hash: Option<Hash>,
    pub ip: [u8; 4],
    pub port: u16,
    /// The client it is linked to, 0 for none.
    pub client: u32,
    pub connected: bool,
    pub friend_slot: bool,
}

impl Friend {
    pub fn address(&self) -> String {
        if self.ip == [0; 4] {
            String::new()
        } else {
            format!(
                "{}.{}.{}.{}:{}",
                self.ip[0], self.ip[1], self.ip[2], self.ip[3], self.port
            )
        }
    }
}

/// `EUploadState`, as `EC_TAG_CLIENT_UPLOAD_STATE` gives it.
pub mod upload_state {
    pub const UPLOADING: u8 = 0;
    pub const ON_QUEUE: u8 = 1;
    pub const BANNED: u8 = 6;
    pub const NONE: u8 = 8;
}

/// A client (a peer we upload to, one waiting in our queue, a source), as
/// the client lists show it (`CEC_UpDownClient_Tag`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Peer {
    pub ecid: u32,
    pub name: String,
    pub hash: Hash,
    pub ip: [u8; 4],
    /// Its IPv6 as text (`EC_TAG_CLIENT_USER_IPV6`), empty for none.
    pub ipv6: String,
    pub port: u16,
    /// `SO_*`, and the version as the client tells it.
    pub software: u8,
    pub version: String,
    pub upload_state: u8,
    pub download_state: u8,
    /// Unix time it is asked next while it waits (`GetNextAskTime`,
    /// `EC_TAG_CLIENT_NEXT_ASK_AT`); 0 for none, or a daemon that does
    /// not tell it.
    pub next_ask_at: u64,
    /// Bytes a second we send it.
    pub up_speed: u64,
    /// KiB a second it sends us.
    pub down_speed: f64,
    /// This session, and all sessions each way.
    pub session_up: u64,
    pub uploaded_total: u64,
    pub downloaded_total: u64,
    /// Its place in our upload queue (1 first), its score.
    pub waiting_position: u64,
    pub score: u64,
    /// Our place in its queue.
    pub remote_rank: u64,
    /// How many parts of the file it has (`EC_TAG_CLIENT_AVAILABLE_PARTS`,
    /// `GetAvailablePartCount`), when told.
    pub available_parts: Option<u64>,
    /// Its rank before the last one it told (`EC_TAG_CLIENT_OLD_REMOTE_QUEUE_RANK`).
    pub old_remote_rank: u64,
    /// The file it asks of us.
    pub upload_file: String,
    /// As a source: the download it is one for (its ECID, 0 for none),
    /// and the name it knows the file by.
    pub request_file: u32,
    pub remote_filename: String,
    pub country: String,
    pub is_friend: bool,
    pub connected: bool,
    /// Its ID (`GetUserIDHybrid`): its address, or a LowID below 2^24.
    pub user_id: u32,
    /// Where we learnt of it as a source (`ESourceFrom`).
    pub source_from: u8,
    /// Every channel it was seen on, one bit per `ESourceFrom`
    /// (aMule-org #2497); `None` from a daemon that does not tell it.
    pub source_origins: Option<u16>,
    /// How it is being contacted, packed as
    /// [`EC_TAG_CLIENT_CONTACT_ROUTE`] says (aMule-org #2495); `None`
    /// from a daemon that does not tell it.
    pub contact_route: Option<u8>,
    /// How its current or last connection came about, packed as
    /// [`EC_TAG_CLIENT_CONNECTION_ROUTE`] says (aMule-org #2561).
    pub connection_route: Option<u8>,
    /// The server it is on, when told.
    pub server_ip: [u8; 4],
    pub server_port: u16,
    pub server_name: String,
    /// Its secure identification (`EIdentState`), its obfuscation
    /// (`EObfuscationState`), whether it speaks the extended protocol, its
    /// Kad port (0: not on Kad), its operating system and mod.
    pub ident_state: u8,
    pub obfuscation: u8,
    pub ext_protocol: bool,
    pub kad_port: u16,
    pub os_info: String,
    pub mod_version: String,
    /// What it says it can do beyond eMule (`EC_TAG_CLIENT_MOD_CAPABILITIES`,
    /// the `EModMiscOptions` bits aMule knows).
    pub mod_capabilities: u32,
    /// It hides its shared files (`EC_TAG_CLIENT_DISABLE_VIEW_SHARED`):
    /// View files is not offered, as aMule greys `MP_SHOWLIST`.
    pub hides_shared: bool,
    /// It has a friend slot of ours (`EC_TAG_CLIENT_FRIEND_SLOT`).
    pub friend_slot: bool,
    /// What it sent us this session.
    pub transferred_down: u64,
    /// The DL/UP modifier its credits earn it (`GetCreditRatio`,
    /// `EC_TAG_CLIENT_SCORE_RATIO`), when told.
    pub score_ratio: Option<f64>,
    /// As a source: the parts it has of our download, one bit each, low
    /// bit first (`BitVector`; empty: every part), when told; the part it
    /// sends now and the one we ask next.
    pub part_status: Option<Vec<u8>>,
    pub last_downloading_part: u16,
    pub next_requested_part: u16,
    /// As a downloader: the shared file it asks for (its ECID) and the
    /// parts of it it has, when told.
    pub upload_file_id: u32,
    pub upload_part_status: Option<Vec<u8>>,
}

/// Bit `i` of a `BitVector` buffer; an empty buffer has them all.
pub fn part_bit(bits: &[u8], i: usize) -> bool {
    bits.is_empty() || bits.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0)
}

/// `CPeerCapabilities::GetDisplayText`: the capabilities named in bit
/// order, by `Table()`'s names; "" for none.
pub fn mod_capabilities_text(bits: u32) -> String {
    const TABLE: [(u32, &str); 5] = [
        (1 << 0, "Extended source exchange"),
        (1 << 1, "NAT traversal (uTP)"),
        (1 << 2, "IPv6"),
        (1 << 3, "Buddy info pull"),
        (1 << 4, "NAT traversal (QUIC)"),
    ];
    TABLE
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `ESourceFrom`, as the lists name it.
pub fn source_from_text(from: u8) -> &'static str {
    match from {
        1 => "Local server",
        2 => "Remote server",
        3 => "Kad",
        4 => "Source exchange",
        5 => "Passive",
        6 => "Link",
        7 => "Source seeds",
        8 => "Search result",
        _ => "",
    }
}

/// `ContactRouteToText` (aMule-org #2495): the route of a packed
/// [`EC_TAG_CLIENT_CONTACT_ROUTE`] byte as a noun phrase; `None` for no
/// route, and for one this build does not know.
pub fn contact_route_text(packed: u8) -> Option<&'static str> {
    Some(match packed & 0x0f {
        1 => "a direct connection",
        2 => "a direct callback",
        3 => "our server",
        4 => "the Kad buddy",
        5 => "the source's own server",
        6 => "a server hole punch",
        7 => "a NAT-T callback",
        _ => return None,
    })
}

/// `ContactRouteStatus` (aMule-org #2495): what the source list says
/// while a contact is in flight, with whether its route is one kept for
/// when the others failed, or one no hello has proved. A fallback is
/// unproven as well, so the two are never said together.
pub fn contact_route_status(packed: u8) -> Option<String> {
    let name = contact_route_text(packed)?;
    Some(if packed & 0x20 != 0 {
        format!("Connecting via {name}, on a fallback route")
    } else if packed & 0x10 != 0 {
        format!("Connecting via {name}, on an unproven route")
    } else {
        format!("Connecting via {name}")
    })
}

/// `ConnectionRouteToText` (aMule-org #2561): how a connection came
/// about, with its transport and family, "Kad buddy callback (TCP,
/// IPv4)"; `None` for none, and for a route this build does not know.
pub fn connection_route_text(packed: u8) -> Option<String> {
    let route = match packed & 0x0f {
        1 => "Direct",
        2 => "Incoming",
        3 => "Server callback",
        4 => "Kad buddy callback",
        5 => "Direct UDP callback",
        6 => "Callback by the source's server",
        7 => "Server hole punch",
        8 => "NAT-T callback",
        9 => "Answered server callback",
        10 => "Answered Kad buddy callback",
        11 => "Answered direct UDP callback",
        12 => "Answered NAT-T callback",
        13 => "Kad buddy rendezvous",
        14 => "Answered Kad buddy rendezvous",
        _ => return None,
    };
    let transport = match (packed >> 4) & 3 {
        1 => "uTP",
        2 => "QUIC",
        _ => "TCP",
    };
    let family = if packed & 0x40 != 0 { "IPv6" } else { "IPv4" };
    let proxy = if packed & 0x80 != 0 { ", proxy" } else { "" };
    Some(format!("{route} ({transport}, {family}{proxy})"))
}

/// `OriginsToText` (aMule-org #2497): every channel in `mask` joined in
/// `ESourceFrom` order, "Local server + Kad"; `primary` alone while the
/// mask names none (or the daemon sent none).
pub fn origins_text(mask: Option<u16>, primary: u8) -> String {
    let joined: Vec<&str> = (1..=8u8)
        .filter(|&f| mask.unwrap_or(0) & (1 << f) != 0)
        .map(source_from_text)
        .collect();
    if joined.is_empty() {
        source_from_text(primary).to_owned()
    } else {
        joined.join(" + ")
    }
}

/// `CClientRef::GetSecureIdentTextStatus`, from its `EIdentState`.
pub fn ident_text(state: u8) -> &'static str {
    match state {
        0 => "Not supported",
        1 => "Not complete",
        2 => "Verified - OK",
        3 => "Failed",
        4 => "Bad Guy",
        _ => "N/A",
    }
}

/// `EObfuscationState`, as `CClientDetailDialog` words it.
pub fn obfuscation_text(state: u8) -> &'static str {
    match state {
        1 => "Enabled",
        2 => "Supported",
        3 => "Not supported",
        4 => "Disabled",
        _ => "Unknown",
    }
}

/// `GetClientSoftware`'s name for an `SO_*` value.
pub fn software_name(software: u8) -> &'static str {
    match software {
        0 => "eMule",
        1 => "cDonkey",
        2 => "xMule",
        3 => "aMule",
        4 | 0x28 | 0x44 => "Shareaza",
        5 => "eMule Plus",
        6 => "Hydranode",
        0x0a | 0x34 | 0x98 => "MLdonkey",
        0x14 => "lphant",
        0x32 => "eDonkeyHybrid",
        0x33 => "eDonkey",
        0x35 => "Old eMule",
        _ => "Unknown",
    }
}

impl Peer {
    /// Its address; its IPv6 when it has no IPv4 (docs/IPv6.md).
    pub fn address(&self) -> String {
        if self.ip == [0; 4] && !self.ipv6.is_empty() {
            return format!("[{}]:{}", self.ipv6, self.port);
        }
        format!(
            "{}.{}.{}.{}:{}",
            self.ip[0], self.ip[1], self.ip[2], self.ip[3], self.port
        )
    }

    /// `GetClientSoftware` with its version, as the lists show them.
    pub fn software_text(&self) -> String {
        let name = software_name(self.software);
        if self.version.is_empty() {
            name.to_owned()
        } else {
            format!("{name} {}", self.version)
        }
    }

    /// `DownloadStateToStr`, as a source's state shows.
    /// How many parts it has: as the daemon counts them, else from its
    /// parts bar (an empty one: all of them, of `parts`).
    pub fn parts_had(&self, parts: u64) -> Option<u64> {
        self.available_parts.or_else(|| {
            self.part_status.as_ref().map(|b| {
                if b.is_empty() {
                    parts
                } else {
                    b.iter().map(|x| u64::from(x.count_ones())).sum()
                }
            })
        })
    }

    /// The place in its queue and how it moved, as amulegui's source list
    /// tells it (`ColumnUserQueueRankRemote`) for a peer whose queue we
    /// are on: "Queue Full", "On Queue: rank (change)", "On Queue"; the
    /// change, signed as aMule's `sint16` (0 for a first rank), for the
    /// colour (down, better: blue; up: red). None when not on its queue.
    pub fn queue_rank(&self) -> Option<(String, i16)> {
        if self.download_state != 1 {
            return None;
        }
        // `IsRemoteQueueFull`: sent as 0xffff.
        if self.remote_rank == 0xffff {
            return Some(("Queue Full".into(), 0));
        }
        let rank = self.remote_rank as u16;
        if rank == 0 {
            return Some(("On Queue".into(), 0));
        }
        let mut diff = rank.wrapping_sub(self.old_remote_rank as u16) as i16;
        if diff == rank as i16 {
            diff = 0;
        }
        Some((format!("On Queue: {rank} ({diff})"), diff))
    }

    /// The download state as the lists show it at `now` (Unix seconds): a
    /// source waiting for its next ask "Waiting to ask (hh:mm:ss)", as
    /// aMule-org shows it (#2551), the state's name otherwise.
    pub fn download_state_at(&self, now: u64) -> String {
        // While a contact is in flight its route says more than the
        // state, which has one word for every callback (aMule-org #2495).
        if matches!(self.download_state, 3 | 4 | 5 | 10) {
            if let Some(route) = self.contact_route.and_then(contact_route_status) {
                return route;
            }
        }
        if self.download_state == 13 && self.next_ask_at > now {
            let s = self.next_ask_at - now;
            return format!(
                "Waiting to ask ({:02}:{:02}:{:02})",
                s / 3600,
                s / 60 % 60,
                s % 60
            );
        }
        self.download_state_text().to_owned()
    }

    pub fn download_state_text(&self) -> &'static str {
        match self.download_state {
            0 => "Downloading",
            1 => "On Queue",
            2 => "Asking",
            3 => "Connecting",
            4 => "Connecting via server",
            5 => "Connecting via Kad",
            6 => "Receiving hashset",
            7 => "No needed parts",
            8 => "Too many connections",
            9 => "Too many Kad connections",
            10 => "Cannot connect LowID to LowID",
            11 => "Banned",
            12 => "Connection Error",
            14 => "Remote Queue Full",
            _ => "Unknown",
        }
    }

    /// `GetUploadStateDisplayString`, the states the lists tell apart.
    pub fn upload_state_text(&self) -> &'static str {
        match self.upload_state {
            upload_state::UPLOADING => "Uploading",
            upload_state::ON_QUEUE => "On Queue",
            upload_state::BANNED => "Banned",
            _ => "",
        }
    }
}

/// One update, read whole.
#[derive(Clone, Debug, Default)]
pub struct UpdateView {
    pub friends: Vec<Friend>,
    pub clients: Vec<Peer>,
    /// The servers by ECID, the handle `EC_OP_SERVER_SET_STATIC_PRIO`
    /// takes: each with its address.
    pub servers: Vec<ServerId>,
    /// The downloads and the shared files, as `download_queue` and
    /// `shared_files` give them (`Get_EC_Response_GetUpdate` sends every
    /// one; what is not sent is gone).
    pub downloads: Vec<PartFile>,
    pub shared: Vec<SharedFile>,
}

/// A server's ECID and address, from the incremental update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServerId {
    pub ecid: u32,
    pub ip: [u8; 4],
    pub port: u16,
}

impl Updates {
    /// An object's tag with every field it has been sent, the new ones over
    /// the old.
    fn merge(&mut self, container: u16, t: &Tag) -> Tag {
        let fields = self.objects.entry((container, t.as_int())).or_default();
        for c in &t.children {
            fields.insert(c.name, c.clone());
        }
        let mut whole = t.clone();
        whole.children = fields.values().cloned().collect();
        whole
    }

    /// The objects of one container in this update, each whole; those no
    /// longer in it are forgotten.
    fn container(&mut self, p: &Packet, name: u16) -> Vec<Tag> {
        let present: Vec<Tag> = p
            .tags
            .iter()
            .filter(|t| t.name == name)
            .flat_map(|t| t.children.iter().cloned())
            .collect();
        let ids: std::collections::HashSet<u64> = present.iter().map(Tag::as_int).collect();
        self.objects
            .retain(|(c, id), _| *c != name || ids.contains(id));
        present.iter().map(|t| self.merge(name, t)).collect()
    }

    /// The objects sent as top-level tags named `name` (the files), each
    /// whole; those no longer sent are forgotten.
    fn top(&mut self, p: &Packet, name: u16) -> Vec<Tag> {
        let mut c = Tag::empty(name);
        c.children = p.tags_named(name).cloned().collect();
        self.container(&Packet::new(0).with(c), name)
    }

    /// Read an update reply.
    pub fn read(&mut self, p: &Packet) -> UpdateView {
        // The bars and source names first: each is a change to the last
        // one decoded.
        let bar_tags = [
            EC_TAG_PARTFILE_SOURCE_NAMES,
            EC_TAG_PARTFILE_GAP_STATUS,
            EC_TAG_PARTFILE_PART_STATUS,
            EC_TAG_PARTFILE_REQ_STATUS,
        ];
        let sent: std::collections::HashSet<u64> =
            p.tags_named(EC_TAG_PARTFILE).map(Tag::as_int).collect();
        self.bars.retain(|id, _| sent.contains(id));
        for t in p.tags_named(EC_TAG_PARTFILE) {
            if bar_tags.iter().any(|&n| t.child(n).is_some()) {
                self.bars.entry(t.as_int()).or_default().apply(t);
            }
        }
        let known: std::collections::HashSet<u64> =
            p.tags_named(EC_TAG_KNOWNFILE).map(Tag::as_int).collect();
        self.shared_parts.retain(|id, _| known.contains(id));
        for t in p.tags_named(EC_TAG_KNOWNFILE) {
            if let Some(d) = t.child(EC_TAG_PARTFILE_PART_STATUS) {
                let e = self
                    .shared_parts
                    .entry(t.as_int())
                    .or_insert_with(|| (RleData::new(true), Vec::new()));
                e.1 = e.0.decode(&d.data).to_vec();
            }
        }
        let parts = self.top(p, EC_TAG_PARTFILE);
        // Shared: the known files, and the downloads shared already (with
        // a part complete), as amulegui's shared list takes them; each
        // with its availability once told.
        let shared = self
            .top(p, EC_TAG_KNOWNFILE)
            .iter()
            .map(|t| {
                let mut f = SharedFile::from_tag(t);
                f.availability = self.shared_parts.get(&t.as_int()).map(|e| e.1.clone());
                f
            })
            .chain(
                parts
                    .iter()
                    .filter(|t| t.child_int(EC_TAG_PARTFILE_SHARED) != 0)
                    .map(|t| {
                        let mut f = SharedFile::from_tag(t);
                        f.availability = self
                            .bars
                            .get(&t.as_int())
                            .filter(|d| !d.bars.part_frequency.is_empty())
                            .map(|d| d.bars.part_frequency.clone());
                        f
                    }),
            )
            .collect();
        UpdateView {
            downloads: parts
                .iter()
                .map(|t| {
                    let mut f = PartFile::from_tag(t);
                    if let Some(d) = self.bars.get(&t.as_int()) {
                        // Names alone are no bars.
                        f.bars = d.has_bars.then(|| d.bars.clone());
                        f.source_names = d.source_names();
                    }
                    f
                })
                .collect(),
            shared,
            friends: self
                .container(p, EC_TAG_FRIEND)
                .iter()
                .map(friend_of)
                .collect(),
            clients: self
                .container(p, EC_TAG_CLIENT)
                .iter()
                .map(peer_of)
                .collect(),
            servers: self
                .container(p, EC_TAG_SERVER)
                .iter()
                .map(|t| ServerId {
                    ecid: t.as_int() as u32,
                    // Low byte first, as EC carries addresses.
                    ip: (t.child_int(EC_TAG_SERVER_IP) as u32).to_le_bytes(),
                    port: t.child_int(EC_TAG_SERVER_PORT) as u16,
                })
                .collect(),
        }
    }
}

fn friend_of(t: &Tag) -> Friend {
    let ip = t.child_int(EC_TAG_FRIEND_IP) as u32;
    Friend {
        ecid: t.as_int() as u32,
        name: t.child_str(EC_TAG_FRIEND_NAME),
        hash: t
            .child(EC_TAG_FRIEND_HASH)
            .and_then(Tag::as_hash)
            .filter(|h| *h != [0; 16]),
        // Low byte first, as EC carries addresses.
        ip: ip.to_le_bytes(),
        port: t.child_int(EC_TAG_FRIEND_PORT) as u16,
        client: t.child_int(EC_TAG_FRIEND_CLIENT) as u32,
        connected: t.child_int(EC_TAG_CLIENT_CONNECTED) != 0,
        friend_slot: t.child_int(EC_TAG_FRIEND_FRIENDSLOT) != 0,
    }
}

fn peer_of(t: &Tag) -> Peer {
    let ip = t.child_int(EC_TAG_CLIENT_USER_IP) as u32;
    Peer {
        ecid: t.as_int() as u32,
        name: t.child_str(EC_TAG_CLIENT_NAME),
        hash: t
            .child(EC_TAG_CLIENT_HASH)
            .and_then(Tag::as_hash)
            .unwrap_or_default(),
        ip: ip.to_le_bytes(),
        ipv6: t.child_str(EC_TAG_CLIENT_USER_IPV6),
        port: t.child_int(EC_TAG_CLIENT_USER_PORT) as u16,
        software: t.child_int(EC_TAG_CLIENT_SOFTWARE) as u8,
        version: t.child_str(EC_TAG_CLIENT_SOFT_VER_STR),
        // A missing state reads as none, not as uploading (0).
        upload_state: t
            .child(EC_TAG_CLIENT_UPLOAD_STATE)
            .map_or(upload_state::NONE, |s| s.as_int() as u8),
        // Missing: `DS_NONE`, not downloading (0).
        download_state: t
            .child(EC_TAG_CLIENT_DOWNLOAD_STATE)
            .map_or(13, |s| s.as_int() as u8),
        next_ask_at: t.child_int(EC_TAG_CLIENT_NEXT_ASK_AT),
        up_speed: t.child_int(EC_TAG_CLIENT_UP_SPEED),
        down_speed: t.child_double(EC_TAG_CLIENT_DOWN_SPEED),
        session_up: t.child_int(EC_TAG_CLIENT_UPLOAD_SESSION),
        uploaded_total: t.child_int(EC_TAG_CLIENT_UPLOAD_TOTAL),
        downloaded_total: t.child_int(EC_TAG_CLIENT_DOWNLOAD_TOTAL),
        waiting_position: t.child_int(EC_TAG_CLIENT_WAITING_POSITION),
        score: t.child_int(EC_TAG_CLIENT_SCORE),
        remote_rank: t.child_int(EC_TAG_CLIENT_REMOTE_QUEUE_RANK),
        old_remote_rank: t.child_int(EC_TAG_CLIENT_OLD_REMOTE_QUEUE_RANK),
        available_parts: t.child(EC_TAG_CLIENT_AVAILABLE_PARTS).map(Tag::as_int),
        upload_file: t.child_str(EC_TAG_PARTFILE_NAME),
        request_file: t.child_int(EC_TAG_CLIENT_REQUEST_FILE) as u32,
        remote_filename: t.child_str(EC_TAG_CLIENT_REMOTE_FILENAME),
        country: t.child_str(EC_TAG_CLIENT_COUNTRY),
        is_friend: t.child_int(EC_TAG_CLIENT_IS_FRIEND) != 0,
        connected: t.child_int(EC_TAG_CLIENT_CONNECTED) != 0,
        user_id: t.child_int(EC_TAG_CLIENT_USER_ID) as u32,
        source_from: t.child_int(EC_TAG_CLIENT_FROM) as u8,
        source_origins: t.child(EC_TAG_CLIENT_FROM_MASK).map(|m| m.as_int() as u16),
        connection_route: t
            .child(EC_TAG_CLIENT_CONNECTION_ROUTE)
            .map(|m| m.as_int() as u8),
        contact_route: t
            .child(EC_TAG_CLIENT_CONTACT_ROUTE)
            .map(|m| m.as_int() as u8),
        server_ip: (t.child_int(EC_TAG_CLIENT_SERVER_IP) as u32).to_le_bytes(),
        server_port: t.child_int(EC_TAG_CLIENT_SERVER_PORT) as u16,
        server_name: t.child_str(EC_TAG_CLIENT_SERVER_NAME),
        ident_state: t
            .child(EC_TAG_CLIENT_IDENT_STATE)
            .map_or(u8::MAX, |s| s.as_int() as u8),
        obfuscation: t.child_int(EC_TAG_CLIENT_OBFUSCATION_STATUS) as u8,
        ext_protocol: t.child_int(EC_TAG_CLIENT_EXT_PROTOCOL) != 0,
        kad_port: t.child_int(EC_TAG_CLIENT_KAD_PORT) as u16,
        os_info: t.child_str(EC_TAG_CLIENT_OS_INFO),
        mod_version: t.child_str(EC_TAG_CLIENT_MOD_VERSION),
        mod_capabilities: t.child_int(EC_TAG_CLIENT_MOD_CAPABILITIES) as u32,
        hides_shared: t.child_int(EC_TAG_CLIENT_DISABLE_VIEW_SHARED) != 0,
        friend_slot: t.child_int(EC_TAG_CLIENT_FRIEND_SLOT) != 0,
        transferred_down: t.child_int(EC_TAG_PARTFILE_SIZE_XFER),
        score_ratio: t.child(EC_TAG_CLIENT_SCORE_RATIO).map(Tag::as_double),
        part_status: t.child(EC_TAG_CLIENT_PART_STATUS).map(|p| p.data.clone()),
        last_downloading_part: t
            .child(EC_TAG_CLIENT_LAST_DOWNLOADING_PART)
            .map_or(u16::MAX, |p| p.as_int() as u16),
        next_requested_part: t
            .child(EC_TAG_CLIENT_NEXT_REQUESTED_PART)
            .map_or(u16::MAX, |p| p.as_int() as u16),
        upload_file_id: t.child_int(EC_TAG_CLIENT_UPLOAD_FILE) as u32,
        upload_part_status: t
            .child(EC_TAG_CLIENT_UPLOAD_PART_STATUS)
            .map(|p| p.data.clone()),
    }
}

fn check(reply: Packet) -> Result<Packet, Error> {
    if reply.opcode == EC_OP_FAILED {
        Err(Error::Failed(
            reply.message().unwrap_or_else(|| "request failed".into()),
        ))
    } else {
        Ok(reply)
    }
}

impl Client {
    /// `EC_OP_GET_UPDATE` at `EC_DETAIL_INC_UPDATE`, read with what
    /// `updates` kept of the ones before.
    pub fn update(&mut self, updates: &mut Updates) -> Result<UpdateView, Error> {
        let reply =
            check(self.request(&Packet::new(EC_OP_GET_UPDATE).with_detail(EC_DETAIL_INC_UPDATE))?)?;
        Ok(updates.read(&reply))
    }

    /// A server made static or not (`EC_OP_SERVER_SET_STATIC_PRIO`, as
    /// amulegui's `SetStaticServer` sends it): by its ECID.
    pub fn server_set_static(&mut self, ecid: u32, on: bool) -> Result<(), Error> {
        let p = Packet::new(EC_OP_SERVER_SET_STATIC_PRIO)
            .with(Tag::int(EC_TAG_SERVER, ecid.into()))
            .with(Tag::int(EC_TAG_SERVER_STATIC, on.into()));
        check(self.request(&p)?).map(drop)
    }

    /// A server's priority (`SetServerPrio`): `SRV_PR_*`, 0 normal, 1
    /// high, 2 low.
    pub fn server_set_priority(&mut self, ecid: u32, prio: u32) -> Result<(), Error> {
        let p = Packet::new(EC_OP_SERVER_SET_STATIC_PRIO)
            .with(Tag::int(EC_TAG_SERVER, ecid.into()))
            .with(Tag::int(EC_TAG_SERVER_PRIO, prio.into()));
        check(self.request(&p)?).map(drop)
    }

    /// `EC_TAG_FRIEND_ADD`: a friend by its address (and name, if given).
    pub fn friend_add(&mut self, ip: [u8; 4], port: u16, name: &str) -> Result<(), Error> {
        self.friend_add_peer([0; 16], ip, port, name)
    }

    /// `EC_TAG_FRIEND_ADD` with the peer's user hash too, as amulegui adds
    /// one from a conversation (all zero when not known).
    pub fn friend_add_peer(
        &mut self,
        hash: Hash,
        ip: [u8; 4],
        port: u16,
        name: &str,
    ) -> Result<(), Error> {
        let p = Packet::new(EC_OP_FRIEND).with(
            Tag::empty(EC_TAG_FRIEND_ADD)
                .with(Tag::hash(EC_TAG_FRIEND_HASH, hash))
                .with(Tag::int(EC_TAG_FRIEND_IP, u32::from_le_bytes(ip).into()))
                .with(Tag::int(EC_TAG_FRIEND_PORT, port.into()))
                .with(Tag::string(EC_TAG_FRIEND_NAME, name)),
        );
        check(self.request(&p)?).map(drop)
    }

    /// `EC_TAG_FRIEND_ADD` with `EC_TAG_CLIENT`: a client of the lists
    /// made a friend (`AddFriend(client)`).
    pub fn friend_add_client(&mut self, client: u32) -> Result<(), Error> {
        let p = Packet::new(EC_OP_FRIEND)
            .with(Tag::empty(EC_TAG_FRIEND_ADD).with(Tag::int(EC_TAG_CLIENT, client.into())));
        check(self.request(&p)?).map(drop)
    }

    /// `EC_TAG_FRIEND_SHARED` with `EC_TAG_CLIENT` ("View files" on a
    /// client): the browse search's ID when the daemon tells it, else 0.
    pub fn client_browse(&mut self, client: u32) -> Result<u32, Error> {
        let p = Packet::new(EC_OP_FRIEND)
            .with(Tag::empty(EC_TAG_FRIEND_SHARED).with(Tag::int(EC_TAG_CLIENT, client.into())));
        let r = check(self.request(&p)?)?;
        Ok(r.tags
            .iter()
            .find(|t| t.name == EC_TAG_SEARCH_ID)
            .map_or(0, |t| t.as_int() as u32))
    }

    /// `EC_TAG_FRIEND_REMOVE`
    pub fn friend_remove(&mut self, ecid: u32) -> Result<(), Error> {
        let p = Packet::new(EC_OP_FRIEND)
            .with(Tag::empty(EC_TAG_FRIEND_REMOVE).with(Tag::int(EC_TAG_FRIEND, ecid.into())));
        check(self.request(&p)?).map(drop)
    }

    /// `EC_TAG_FRIEND_FRIENDSLOT`: give the friend slot (one friend holds
    /// it at most), or take it back.
    pub fn friend_slot(&mut self, ecid: u32, on: bool) -> Result<(), Error> {
        let p = Packet::new(EC_OP_FRIEND).with(
            Tag::int(EC_TAG_FRIEND_FRIENDSLOT, on.into())
                .with(Tag::int(EC_TAG_FRIEND, ecid.into())),
        );
        check(self.request(&p)?).map(drop)
    }

    /// `EC_TAG_FRIEND_SHARED` ("View Files"): browse the friend; the ID of
    /// the browse search when the daemon tells it (multi-search), else 0.
    pub fn friend_browse(&mut self, ecid: u32) -> Result<u32, Error> {
        let p = Packet::new(EC_OP_FRIEND)
            .with(Tag::empty(EC_TAG_FRIEND_SHARED).with(Tag::int(EC_TAG_FRIEND, ecid.into())));
        let r = check(self.request(&p)?)?;
        Ok(r.tags
            .iter()
            .find(|t| t.name == EC_TAG_SEARCH_ID)
            .map_or(0, |t| t.as_int() as u32))
    }
}

#[cfg(test)]
mod tests {

    /// A source waiting for its ask, as aMule-org shows it (#2551).
    #[test]
    fn a_waiting_source_reads_waiting_to_ask() {
        let p = super::Peer {
            download_state: 13,
            next_ask_at: 1_000 + 3_725,
            ..Default::default()
        };
        assert_eq!(p.download_state_at(1_000), "Waiting to ask (01:02:05)");
        assert_eq!(p.download_state_at(10_000), "Unknown");
    }

    use super::*;

    /// aMule-org #2497: the channels a source was seen on, joined in
    /// `ESourceFrom` order; its own origin while the daemon tells none.
    #[test]
    fn a_source_names_every_channel_it_was_seen_on() {
        assert_eq!(origins_text(Some(0b1010), 3), "Local server + Kad");
        assert_eq!(origins_text(Some(1 << 4), 4), "Source exchange");
        assert_eq!(origins_text(None, 3), "Kad", "an older daemon");
        assert_eq!(origins_text(Some(0), 6), "Link");
        let t = Tag::int(EC_TAG_CLIENT, 7)
            .with(Tag::int(EC_TAG_CLIENT_FROM, 1))
            .with(Tag::int(EC_TAG_CLIENT_FROM_MASK, 0b11010));
        let p = peer_of(&t);
        assert_eq!((p.source_from, p.source_origins), (1, Some(0b11010)));
        assert_eq!(peer_of(&Tag::int(EC_TAG_CLIENT, 7)).source_origins, None);
    }

    /// aMule-org #2561: how a connection came about, its transport and
    /// family; nothing for none or an unknown route.
    #[test]
    fn a_connection_is_named_by_how_it_came_about() {
        let t = Tag::int(EC_TAG_CLIENT, 7).with(Tag::int(EC_TAG_CLIENT_CONNECTION_ROUTE, 0x14));
        assert_eq!(peer_of(&t).connection_route, Some(0x14));
        let text = |b| connection_route_text(b);
        assert_eq!(text(0x14).unwrap(), "Kad buddy callback (uTP, IPv4)");
        assert_eq!(text(0x41).unwrap(), "Direct (TCP, IPv6)");
        assert_eq!(text(0x5D).unwrap(), "Kad buddy rendezvous (uTP, IPv6)");
        assert_eq!(
            text(0x2E).unwrap(),
            "Answered Kad buddy rendezvous (QUIC, IPv4)"
        );
        assert_eq!(text(0x82).unwrap(), "Incoming (TCP, IPv4, proxy)");
        assert_eq!(text(0), None);
        assert_eq!(text(0x0f), None);
    }

    /// aMule-org #2495: a source being contacted is named by its route and
    /// its condition; with no route, an unknown one or an older daemon,
    /// by its state.
    #[test]
    fn a_source_being_contacted_names_its_route() {
        let t = Tag::int(EC_TAG_CLIENT, 7)
            .with(Tag::int(EC_TAG_CLIENT_DOWNLOAD_STATE, 5))
            .with(Tag::int(EC_TAG_CLIENT_CONTACT_ROUTE, 0x34));
        let p = peer_of(&t);
        assert_eq!(p.contact_route, Some(0x34));
        assert_eq!(
            p.download_state_at(0),
            "Connecting via the Kad buddy, on a fallback route"
        );
        let at = |state, route| {
            Peer {
                download_state: state,
                contact_route: route,
                ..Default::default()
            }
            .download_state_at(0)
        };
        assert_eq!(
            at(4, Some(0x13)),
            "Connecting via our server, on an unproven route"
        );
        assert_eq!(at(3, Some(0x41)), "Connecting via a direct connection");
        assert_eq!(at(4, Some(0x0e)), "Connecting via server", "unknown route");
        assert_eq!(at(4, None), "Connecting via server", "an older daemon");
        assert_eq!(at(1, Some(0x01)), "On Queue", "not in flight");
    }

    /// The rank and its move as `ColumnUserQueueRankRemote` writes them.
    #[test]
    fn queue_rank_as_amulegui_tells_it() {
        let p = |state: u8, rank: u64, old: u64| Peer {
            download_state: state,
            remote_rank: rank,
            old_remote_rank: old,
            ..Default::default()
        };
        assert_eq!(p(0, 5, 3).queue_rank(), None);
        assert_eq!(p(1, 0xffff, 3).queue_rank().unwrap().0, "Queue Full");
        assert_eq!(p(1, 0, 0).queue_rank().unwrap().0, "On Queue");
        assert_eq!(
            p(1, 12, 15).queue_rank(),
            Some(("On Queue: 12 (-3)".into(), -3))
        );
        assert_eq!(
            p(1, 20, 15).queue_rank(),
            Some(("On Queue: 20 (5)".into(), 5))
        );
        // The parts: the daemon's count first, else the bar's.
        let q = Peer {
            part_status: Some(vec![0b1011]),
            ..Default::default()
        };
        assert_eq!(q.parts_had(4), Some(3));
        assert_eq!(
            Peer {
                available_parts: Some(2),
                ..q
            }
            .parts_had(4),
            Some(2)
        );
        let full = Peer {
            part_status: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(full.parts_had(4), Some(4));
        assert_eq!(Peer::default().parts_had(4), None);
        // A first rank (no old one) is no move.
        assert_eq!(p(1, 7, 0).queue_rank(), Some(("On Queue: 7 (0)".into(), 0)));
    }

    fn friend(ecid: u64, fields: Vec<Tag>) -> Tag {
        let mut t = Tag::int(EC_TAG_FRIEND, ecid);
        t.children = fields;
        t
    }

    fn update(friends: Vec<Tag>) -> Packet {
        let mut c = Tag::empty(EC_TAG_FRIEND);
        c.children = friends;
        Packet::new(EC_OP_SHARED_FILES).with(c)
    }

    /// The capabilities named in bit order; the bits aMule does not know
    /// left out.
    #[test]
    fn mod_capabilities_named_as_amule_names_them() {
        assert_eq!(mod_capabilities_text(0), "");
        assert_eq!(
            mod_capabilities_text(0b101),
            "Extended source exchange, IPv6"
        );
        assert_eq!(mod_capabilities_text(0x30), "NAT traversal (QUIC)");
        let p = peer_of(
            &Tag::int(EC_TAG_CLIENT, 1)
                .with(Tag::int(EC_TAG_CLIENT_MOD_CAPABILITIES, 0b1000))
                .with(Tag::int(EC_TAG_CLIENT_DISABLE_VIEW_SHARED, 1))
                .with(Tag::int(EC_TAG_CLIENT_FRIEND_SLOT, 1)),
        );
        assert_eq!(mod_capabilities_text(p.mod_capabilities), "Buddy info pull");
        assert!(p.hides_shared && p.friend_slot);
    }

    /// A peer's DL/UP modifier as the daemon tells it; none when not told.
    #[test]
    fn a_peers_modifier_is_read() {
        let p =
            peer_of(&Tag::int(EC_TAG_CLIENT, 1).with(Tag::double(EC_TAG_CLIENT_SCORE_RATIO, 2.5)));
        assert_eq!(p.score_ratio, Some(2.5));
        assert_eq!(peer_of(&Tag::int(EC_TAG_CLIENT, 2)).score_ratio, None);
    }

    /// Fields sent once are kept; a changed one replaces its old value; an
    /// object no longer listed is gone.
    #[test]
    fn updates_read_as_the_whole_list() {
        let mut u = Updates::default();
        let v = u.read(&update(vec![friend(
            7,
            vec![
                Tag::string(EC_TAG_FRIEND_NAME, "alice"),
                Tag::int(EC_TAG_FRIEND_IP, u32::from_le_bytes([10, 0, 0, 1]).into()),
                Tag::int(EC_TAG_FRIEND_PORT, 4662),
            ],
        )]));
        assert_eq!(v.friends[0].address(), "10.0.0.1:4662");
        // Only the slot changed: the name and address are still known.
        let v = u.read(&update(vec![friend(
            7,
            vec![Tag::int(EC_TAG_FRIEND_FRIENDSLOT, 1)],
        )]));
        let f = &v.friends[0];
        assert_eq!(
            (f.name.as_str(), f.port, f.friend_slot),
            ("alice", 4662, true)
        );
        // Nothing changed: listed with no fields, still whole.
        let v = u.read(&update(vec![friend(7, vec![])]));
        assert_eq!(v.friends[0].name, "alice");
        // Gone, then back with a new ECID: nothing of the old kept.
        let v = u.read(&update(vec![]));
        assert!(v.friends.is_empty());
        let v = u.read(&update(vec![friend(7, vec![])]));
        assert_eq!(v.friends[0].name, "");
    }

    /// Downloads and shared files are top-level tags: kept whole across
    /// updates that send only what changed, gone once no longer sent.
    #[test]
    fn files_read_from_the_update() {
        let mut u = Updates::default();
        let mut d = Tag::int(EC_TAG_PARTFILE, 4);
        d.children = vec![
            Tag::string(EC_TAG_PARTFILE_NAME, "a.iso"),
            Tag::int(EC_TAG_PARTFILE_SIZE_FULL, 100),
            Tag::int(EC_TAG_PARTFILE_SIZE_DONE, 10),
        ];
        let mut k = Tag::int(EC_TAG_KNOWNFILE, 5);
        k.children = vec![Tag::string(EC_TAG_PARTFILE_NAME, "b.txt")];
        let v = u.read(&Packet::new(EC_OP_SHARED_FILES).with(d).with(k.clone()));
        assert_eq!((v.downloads[0].ecid, v.downloads[0].completed), (4, 10));
        assert_eq!(v.shared.len(), 1);
        assert_eq!(v.shared[0].name, "b.txt");
        // Only the progress changed; the shared file is a bare ECID.
        let mut d = Tag::int(EC_TAG_PARTFILE, 4);
        d.children = vec![Tag::int(EC_TAG_PARTFILE_SIZE_DONE, 50)];
        let v = u.read(
            &Packet::new(EC_OP_SHARED_FILES)
                .with(d)
                .with(Tag::int(EC_TAG_KNOWNFILE, 5)),
        );
        assert_eq!(v.downloads[0].name, "a.iso");
        assert_eq!(v.downloads[0].progress(), 0.5);
        assert_eq!(v.shared[0].name, "b.txt");
        // A part complete: the download is shared too.
        let mut d = Tag::int(EC_TAG_PARTFILE, 4);
        d.children = vec![Tag::int(EC_TAG_PARTFILE_SHARED, 1)];
        let v = u.read(
            &Packet::new(EC_OP_SHARED_FILES)
                .with(d)
                .with(Tag::int(EC_TAG_KNOWNFILE, 5)),
        );
        let names: Vec<&str> = v.shared.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["b.txt", "a.iso"]);
        // The download is gone.
        let v = u.read(&Packet::new(EC_OP_SHARED_FILES).with(Tag::int(EC_TAG_KNOWNFILE, 5)));
        assert!(v.downloads.is_empty());
        assert_eq!(v.shared.len(), 1);
    }

    /// A client's software, state and address as the lists show them; a
    /// client with no state told is none, not uploading.
    #[test]
    fn clients_read_as_the_lists_show_them() {
        let mut u = Updates::default();
        let mut c = Tag::int(EC_TAG_CLIENT, 3);
        c.children = vec![
            Tag::string(EC_TAG_CLIENT_NAME, "peer"),
            Tag::int(EC_TAG_CLIENT_SOFTWARE, 3),
            Tag::string(EC_TAG_CLIENT_SOFT_VER_STR, "v2.3.3"),
            Tag::int(
                EC_TAG_CLIENT_USER_IP,
                u32::from_le_bytes([10, 0, 0, 9]).into(),
            ),
            Tag::int(EC_TAG_CLIENT_USER_PORT, 4662),
        ];
        let mut list = Tag::empty(EC_TAG_CLIENT);
        list.children = vec![c];
        let v = u.read(&Packet::new(EC_OP_SHARED_FILES).with(list));
        let p = &v.clients[0];
        assert_eq!(p.software_text(), "aMule v2.3.3");
        assert_eq!(p.address(), "10.0.0.9:4662");
        assert_eq!(p.upload_state, upload_state::NONE);
        assert_eq!(p.upload_state_text(), "");
        let mut q = p.clone();
        q.upload_state = upload_state::ON_QUEUE;
        assert_eq!(q.upload_state_text(), "On Queue");
    }

    /// A known file's availability is a change to the last one decoded,
    /// kept while nothing is sent, dropped once the file is gone.
    #[test]
    fn shared_availability_decoded_as_changes() {
        let mut enc = RleData::new(true);
        let mut send = |parts: &[u16]| {
            let mut d = Tag::int(EC_TAG_KNOWNFILE, 6).with(Tag::string(EC_TAG_PARTFILE_NAME, "a"));
            let (p, changed) = enc.encode_u16(parts);
            if changed {
                d.children.push(Tag::custom(EC_TAG_PARTFILE_PART_STATUS, p));
            }
            Packet::new(EC_OP_SHARED_FILES).with(d)
        };
        let mut u = Updates::default();
        assert_eq!(
            u.read(&send(&[0, 2])).shared[0].availability,
            Some(vec![0, 2])
        );
        assert_eq!(
            u.read(&send(&[1, 2])).shared[0].availability,
            Some(vec![1, 2])
        );
        assert_eq!(
            u.read(&send(&[1, 2])).shared[0].availability,
            Some(vec![1, 2])
        );
        assert!(u.read(&Packet::new(EC_OP_SHARED_FILES)).shared.is_empty());
        assert!(u.shared_parts.is_empty());
    }

    /// A download's bars are changes to the last ones decoded on this
    /// connection, as `CPartFile_Encoder` sends them: decoded once each,
    /// kept while nothing changes, started over once the file is gone.
    #[test]
    fn bars_decoded_as_changes() {
        let mut enc = (RleData::new(true), RleData::new(true), RleData::new(true));
        let mut send = |gaps: &[u64], parts: &[u16], reqs: &[u64]| {
            let mut d = Tag::int(EC_TAG_PARTFILE, 4);
            let (g, gc) = enc.0.encode_u64(gaps);
            let (p, pc) = enc.1.encode_u16(parts);
            let (r, rc) = enc.2.encode_u64(reqs);
            for (name, data, changed) in [
                (EC_TAG_PARTFILE_GAP_STATUS, g, gc),
                (EC_TAG_PARTFILE_PART_STATUS, p, pc),
                (EC_TAG_PARTFILE_REQ_STATUS, r, rc),
            ] {
                if changed {
                    d.children.push(Tag::custom(name, data));
                }
            }
            Packet::new(EC_OP_SHARED_FILES).with(d)
        };
        let mut u = Updates::default();
        let v = u.read(&send(&[0, 99, 200, 299], &[1, 0, 3], &[0, 9]));
        let b = v.downloads[0].bars.clone().unwrap();
        assert_eq!(b.gaps, [(0, 99), (200, 299)]);
        assert_eq!(b.part_frequency, [1, 0, 3]);
        assert_eq!(b.requested, [(0, 9)]);
        // Only the gaps changed (a diff against the last ones).
        let v = u.read(&send(&[50, 99, 200, 299], &[1, 0, 3], &[0, 9]));
        let b = v.downloads[0].bars.clone().unwrap();
        assert_eq!(b.gaps, [(50, 99), (200, 299)]);
        assert_eq!((b.part_frequency.len(), b.requested.len()), (3, 1));
        // Nothing sent: the same bars.
        let v = u.read(&Packet::new(EC_OP_SHARED_FILES).with(Tag::int(EC_TAG_PARTFILE, 4)));
        assert_eq!(v.downloads[0].bars, Some(b));
        // Gone: the decoder is dropped.
        u.read(&Packet::new(EC_OP_SHARED_FILES));
        assert!(u.bars.is_empty());
    }

    /// Source names are told by ID: a new one with its name, a changed
    /// count alone, one gone with a count of 0.
    #[test]
    fn source_names_kept_by_id() {
        let name = |id: u64, n: Option<&str>, count: u64| {
            let mut t = Tag::int(EC_TAG_PARTFILE_SOURCE_NAMES, id)
                .with(Tag::int(EC_TAG_PARTFILE_SOURCE_NAMES_COUNTS, count));
            if let Some(n) = n {
                t = t.with(Tag::string(EC_TAG_PARTFILE_SOURCE_NAMES, n));
            }
            t
        };
        let send = |items: Vec<Tag>| {
            let mut names = Tag::empty(EC_TAG_PARTFILE_SOURCE_NAMES);
            names.children = items;
            Packet::new(EC_OP_SHARED_FILES).with(Tag::int(EC_TAG_PARTFILE, 4).with(names))
        };
        let mut u = Updates::default();
        let v = u.read(&send(vec![
            name(1, Some("a.iso"), 1),
            name(2, Some("b.iso"), 3),
        ]));
        assert!(v.downloads[0].bars.is_none());
        assert_eq!(
            v.downloads[0].source_names,
            [("b.iso".to_owned(), 3), ("a.iso".to_owned(), 1)]
        );
        let v = u.read(&send(vec![name(1, None, 5), name(2, None, 0)]));
        assert_eq!(v.downloads[0].source_names, [("a.iso".to_owned(), 5)]);
        let v = u.read(&Packet::new(EC_OP_SHARED_FILES).with(Tag::int(EC_TAG_PARTFILE, 4)));
        assert_eq!(v.downloads[0].source_names.len(), 1);
    }
}

#[cfg(test)]
mod ipv6_tests {
    use super::*;

    /// A peer with no IPv4 is shown by its IPv6 (docs/IPv6.md).
    #[test]
    fn a_peer_without_ipv4_is_shown_by_its_ipv6() {
        let t = Tag::int(EC_TAG_CLIENT, 7)
            .with(Tag::int(EC_TAG_CLIENT_USER_IP, 0))
            .with(Tag::string(EC_TAG_CLIENT_USER_IPV6, "2a00:1::5"))
            .with(Tag::int(EC_TAG_CLIENT_USER_PORT, 4662));
        let p = peer_of(&t);
        assert_eq!(p.address(), "[2a00:1::5]:4662");
        let v4 = Peer {
            ip: [10, 0, 0, 1],
            ..p
        };
        assert_eq!(v4.address(), "10.0.0.1:4662");
    }
}
