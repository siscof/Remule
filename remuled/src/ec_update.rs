// SPDX-License-Identifier: GPL-2.0-or-later
//! What `amulegui` polls with: `EC_OP_GET_UPDATE` at `EC_DETAIL_INC_UPDATE`
//! (`Get_EC_Response_GetUpdate`), and the preferences it asks for once
//! logged in (`EC_OP_GET_PREFERENCES`, `CEC_Prefs_Packet`).
//!
//! An incremental update sends each object by its ECID with only the tags
//! whose values changed since this connection last saw it (`CValueMap`),
//! and a download's bars as a diff against what this connection last
//! decoded (`CPartFile_Encoder`, [`remule_ec::rle`]). Both live with the
//! connection: a new one starts from nothing.

use std::collections::HashMap;

use ed2k_formats::server_met::ServerInfo;
use remule_ec::codes::*;
use remule_ec::rle::RleData;
use remule_ec::{Packet, Tag};

use crate::ec::{Client, Download};
use crate::ec_shared::SharedBase;

/// `CValueMap`: the last value sent of each tag of one object.
#[derive(Debug, Default)]
pub struct ValueMap {
    last: HashMap<u16, Tag>,
}

impl ValueMap {
    /// `t` with only the children whose value differs from the last sent
    /// (all of them the first time); those are remembered.
    pub fn filter(&mut self, mut t: Tag) -> Tag {
        let children = std::mem::take(&mut t.children);
        for c in children {
            if self.last.get(&c.name) != Some(&c) {
                self.last.insert(c.name, c.clone());
                t.children.push(c);
            }
        }
        t
    }
}

/// `CPartFile_Encoder` / `CKnownFile_Encoder`: one object's bars as this
/// connection last decoded them.
#[derive(Debug)]
pub struct FileEncoder {
    parts: RleData,
    gaps: RleData,
    reqs: RleData,
    /// The source names this connection was told, by ID, with their counts
    /// (`m_sourcenameItemMap`), and the last ID given (`m_sourcenameID`).
    names: std::collections::BTreeMap<u32, (String, u32)>,
    name_id: u32,
}

impl Default for FileEncoder {
    fn default() -> Self {
        FileEncoder {
            parts: RleData::new(true),
            gaps: RleData::new(true),
            reqs: RleData::new(true),
            names: Default::default(),
            name_id: 0,
        }
    }
}

impl FileEncoder {
    /// `CPartFile_Encoder::Encode`: part availability (once known), the
    /// gaps and the requested blocks, each only when it changed; then the
    /// source names as changes to what the connection holds.
    pub fn encode_download(&mut self, d: &Download, parent: &mut Tag) {
        if !d.part_frequency.is_empty() {
            let (enc, changed) = self.parts.encode_u16(&d.part_frequency);
            if changed {
                parent
                    .children
                    .push(Tag::custom(EC_TAG_PARTFILE_PART_STATUS, enc));
            }
        }
        let flat = |r: &[(u64, u64)]| r.iter().flat_map(|&(s, e)| [s, e]).collect::<Vec<u64>>();
        let (enc, changed) = self.gaps.encode_u64(&flat(&d.gaps));
        if changed {
            parent
                .children
                .push(Tag::custom(EC_TAG_PARTFILE_GAP_STATUS, enc));
        }
        let (enc, changed) = self.reqs.encode_u64(&flat(&d.requested));
        if changed {
            parent
                .children
                .push(Tag::custom(EC_TAG_PARTFILE_REQ_STATUS, enc));
        }
        if let Some(t) = self.encode_names(&d.source_names) {
            parent.children.push(t);
        }
    }

    /// `CKnownFile_Encoder::Encode`: a shared file's part availability,
    /// once it has parts, only when it changed.
    pub fn encode_shared(&mut self, s: &SharedBase, parent: &mut Tag) {
        if !s.part_frequency.is_empty() {
            let (enc, changed) = self.parts.encode_u16(&s.part_frequency);
            if changed {
                parent
                    .children
                    .push(Tag::custom(EC_TAG_PARTFILE_PART_STATUS, enc));
            }
        }
    }

    /// The source names (`EC_TAG_PARTFILE_SOURCE_NAMES`): a name gone is
    /// told by its ID with a count of 0, a changed count by its ID and the
    /// count, a new name by a new ID with the name and its count. `None`
    /// when nothing changed.
    fn encode_names(&mut self, now: &[(String, u32)]) -> Option<Tag> {
        let count = |c: u32| Tag::int(EC_TAG_PARTFILE_SOURCE_NAMES_COUNTS, c.into());
        let mut left: std::collections::BTreeMap<&str, u32> =
            now.iter().map(|(n, c)| (n.as_str(), *c)).collect();
        let mut tag = Tag::empty(EC_TAG_PARTFILE_SOURCE_NAMES);
        self.names
            .retain(|&id, (name, known)| match left.remove(name.as_str()) {
                None => {
                    tag.children
                        .push(Tag::int(EC_TAG_PARTFILE_SOURCE_NAMES, id.into()).with(count(0)));
                    false
                }
                Some(c) => {
                    if *known != c {
                        tag.children
                            .push(Tag::int(EC_TAG_PARTFILE_SOURCE_NAMES, id.into()).with(count(c)));
                        *known = c;
                    }
                    true
                }
            });
        for (name, c) in left {
            self.name_id += 1;
            let id = self.name_id;
            tag.children.push(
                Tag::int(EC_TAG_PARTFILE_SOURCE_NAMES, id.into())
                    .with(Tag::string(EC_TAG_PARTFILE_SOURCE_NAMES, name))
                    .with(count(c)),
            );
            self.names.insert(id, (name.to_owned(), c));
        }
        (!tag.children.is_empty()).then_some(tag)
    }
}

/// A server as the update tells it: its ECID, its record, and the flags
/// it gave us when logged in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateServer {
    pub ecid: u32,
    pub info: ServerInfo,
    pub tcp_flags: u32,
    /// `IsStaticMember`.
    pub is_static: bool,
}

/// What the client gives for one update.
#[derive(Clone, Debug, Default)]
pub struct UpdateData {
    pub shared: Vec<SharedBase>,
    pub servers: Vec<UpdateServer>,
    pub friends: Vec<crate::friends::FriendView>,
    /// The clients: the upload slots, then the sources' peers.
    pub clients: Vec<Client>,
}

/// One connection's view: what it was sent of each object.
#[derive(Debug, Default)]
pub struct UpdateState {
    maps: HashMap<u32, ValueMap>,
    encoders: HashMap<u32, FileEncoder>,
    /// The files alive at the last update (`m_lastSentFileIds`), for the
    /// partial-update protocol's removals.
    last_sent: Vec<u32>,
    /// The clients of the last update, whose value maps go with them.
    last_clients: std::collections::HashSet<u32>,
    /// What the search results' union poll last told, by result ECID.
    search_maps: HashMap<u32, ValueMap>,
    /// The results a partial-search client was last told of
    /// (`m_lastSentSearchResultIds`).
    search_sent: std::collections::HashSet<u32>,
    /// The client takes its first update in pages and has not had the
    /// last one yet (`m_pagingFirstUpdate`).
    paging: bool,
}

/// New files per reply while a client loads the library
/// (`FIRST_UPDATE_PAGE`): one reply for a big library is one big tag tree.
pub const FIRST_UPDATE_PAGE: usize = 1000;

impl UpdateState {
    /// The client asked for its first update in pages.
    pub fn start_paging(&mut self) {
        self.paging = true;
    }

    /// `Get_EC_Response_Search_Results_Union`'s value maps: of each result
    /// in `reply` (every search's, each with its search's ID first), only
    /// the fields changed since this connection's last poll. To a client
    /// that does not speak partial search the search ID goes with every
    /// result; to one that does (`partial`), a result it holds goes without
    /// it, or not at all when nothing changed, and one it holds that is
    /// gone (its search closed or replaced) is named in an
    /// `EC_TAG_FILE_REMOVED`.
    pub fn search_union(&mut self, reply: Packet, partial: bool) -> Packet {
        let mut out = Packet::new(reply.opcode);
        let mut current = std::collections::HashSet::new();
        for mut t in reply.tags {
            if t.name != EC_TAG_SEARCHFILE {
                out = out.with(t);
                continue;
            }
            let ecid = t.as_int() as u32;
            current.insert(ecid);
            let known = partial && self.search_sent.contains(&ecid);
            let sid = t
                .children
                .iter()
                .position(|c| c.name == EC_TAG_SEARCH_ID)
                .map(|i| t.children.remove(i));
            let mut f = self.search_maps.entry(ecid).or_default().filter(t);
            if known && f.children.is_empty() {
                // Nothing about it changed: absence no longer means gone.
                continue;
            }
            if let (Some(sid), false) = (sid, known) {
                f.children.insert(0, sid);
            }
            out = out.with(f);
        }
        if partial {
            let mut gone: Vec<u32> = self.search_sent.difference(&current).copied().collect();
            gone.sort_unstable();
            for id in gone {
                out = out.with(Tag::int(EC_TAG_FILE_REMOVED, id.into()));
                // A stale map would diff away what a new result needs.
                self.search_maps.remove(&id);
            }
            self.search_sent = current;
        }
        out
    }
}

/// `CEC_Server_Tag(server, valuemap)`: every field, by ECID.
fn server_tag(s: &UpdateServer) -> Tag {
    let i = &s.info;
    let int = |n: u16, v: u64| Tag::int(n, v);
    let ip = i.ip.map_or(0, |ip| u32::from_le_bytes(ip.octets()));
    Tag::int(EC_TAG_SERVER, s.ecid.into())
        .with(Tag::string(EC_TAG_SERVER_NAME, &i.name))
        .with(Tag::string(EC_TAG_SERVER_DESC, &i.description))
        .with(Tag::string(EC_TAG_SERVER_VERSION, &i.version))
        .with(int(EC_TAG_SERVER_IP, ip.into()))
        .with(int(EC_TAG_SERVER_PORT, i.port.into()))
        .with(int(EC_TAG_SERVER_PING, i.ping.into()))
        .with(int(EC_TAG_SERVER_PRIO, i.preference.into()))
        .with(int(EC_TAG_SERVER_FAILED, i.failed.into()))
        .with(int(EC_TAG_SERVER_STATIC, u64::from(s.is_static)))
        .with(int(EC_TAG_SERVER_USERS, i.users.into()))
        .with(int(EC_TAG_SERVER_USERS_MAX, i.max_users.into()))
        .with(int(EC_TAG_SERVER_FILES, i.files.into()))
        .with(int(EC_TAG_SERVER_FILES_SOFT, i.soft_files.into()))
        .with(int(EC_TAG_SERVER_FILES_HARD, i.hard_files.into()))
        .with(int(EC_TAG_SERVER_TCP_FLAGS, s.tcp_flags.into()))
        .with(int(EC_TAG_SERVER_UDP_FLAGS, i.udp_flags.into()))
}

impl UpdateState {
    /// `Get_EC_Response_GetUpdate`: every download and shared file in ECID
    /// order with what changed (a file with nothing new is a bare ECID,
    /// which a client that infers removal from absence reads as "still
    /// there"), then every client (`CEC_UpDownClient_Tag` with what changed;
    /// one gone is left out, which tells it is gone, and its value map is
    /// dropped as `ForgetECObject` does), the servers and the friends. A
    /// file seen for the first time starts from nothing; one gone is
    /// forgotten.
    ///
    /// With the partial-update protocol (`partial`), a file with nothing new
    /// is left out instead, and each file of the last update that is gone
    /// is named with `EC_TAG_FILE_REMOVED`.
    ///
    /// While the first update goes in pages (aMule-org #2927), each reply
    /// holds at most [`FIRST_UPDATE_PAGE`] files the client does not have
    /// yet, downloads first; one with more to come says so with
    /// `EC_TAG_UPDATE_MORE` and leaves out the clients, servers and friends,
    /// which name the files by ID. A file held back is not in `last_sent`,
    /// so it is new again on the next page.
    pub fn reply(&mut self, downloads: &[Download], data: &UpdateData, partial: bool) -> Packet {
        enum Obj<'a> {
            Download(&'a Download),
            Shared(&'a SharedBase),
        }
        let mut files: Vec<(u32, Obj)> = downloads
            .iter()
            .map(|d| (d.ecid, Obj::Download(d)))
            .chain(data.shared.iter().map(|s| (s.ecid, Obj::Shared(s))))
            .collect();
        files.sort_by_key(|(id, _)| *id);
        files.dedup_by_key(|(id, _)| *id);

        // `UpdateEncoders`: encoders follow the files; a fresh one drops
        // the value map, so the file goes out in full.
        self.encoders
            .retain(|id, _| files.iter().any(|(f, _)| f == id));
        for (id, _) in &files {
            if !self.encoders.contains_key(id) {
                self.encoders.insert(*id, FileEncoder::default());
                self.maps.remove(id);
            }
        }

        // Files the client already has are never held back: they would
        // look removed.
        let sent: std::collections::HashSet<u32> = self.last_sent.iter().copied().collect();
        let paging = self.paging && partial;
        let is_new = |id: &u32| !sent.contains(id);
        let new_downloads = files
            .iter()
            .filter(|(id, o)| matches!(o, Obj::Download(_)) && is_new(id))
            .count();
        let mut download_room = FIRST_UPDATE_PAGE;
        let mut shared_room = FIRST_UPDATE_PAGE.saturating_sub(new_downloads);
        let mut more = false;
        let mut current = Vec::with_capacity(files.len());

        let mut p = Packet::new(EC_OP_SHARED_FILES);
        for (id, obj) in &files {
            if paging && is_new(id) {
                let room = match obj {
                    Obj::Download(_) => &mut download_room,
                    Obj::Shared(_) => &mut shared_room,
                };
                if *room == 0 {
                    more = true;
                    continue;
                }
                *room -= 1;
            }
            current.push(*id);
            let map = self.maps.entry(*id).or_default();
            let t = match obj {
                Obj::Download(d) => {
                    let full = crate::ec::partfile_tag(d, EC_DETAIL_INC_UPDATE)
                        // Partial downloads are not shared yet.
                        .with(Tag::int(EC_TAG_PARTFILE_SHARED, 0));
                    let mut t = map.filter(full);
                    self.encoders
                        .get_mut(id)
                        .expect("made above")
                        .encode_download(d, &mut t);
                    t
                }
                // A shared file's availability, from the peers that ask
                // for it.
                Obj::Shared(s) => {
                    let mut t = map.filter(crate::ec_shared::shared_tag(
                        EC_TAG_KNOWNFILE,
                        s,
                        EC_DETAIL_INC_UPDATE,
                    ));
                    self.encoders
                        .get_mut(id)
                        .expect("made above")
                        .encode_shared(s, &mut t);
                    t
                }
            };
            if partial && t.children.is_empty() {
                continue;
            }
            p = p.with(t);
        }
        if partial {
            let alive: std::collections::HashSet<u32> = files.iter().map(|(id, _)| *id).collect();
            for gone in self.last_sent.iter().filter(|id| !alive.contains(id)) {
                p = p.with(Tag::int(EC_TAG_FILE_REMOVED, (*gone).into()));
            }
            self.last_sent = current;
        }
        if more {
            // Clients wait for the last page: they name their files by ID.
            return p.with(Tag::empty(EC_TAG_UPDATE_MORE));
        }
        self.paging = false;
        let mut clients = Tag::empty(EC_TAG_CLIENT);
        let current: std::collections::HashSet<u32> = data.clients.iter().map(|c| c.ecid).collect();
        for gone in self.last_clients.difference(&current) {
            self.maps.remove(gone);
        }
        self.last_clients = current;
        for c in &data.clients {
            let map = self.maps.entry(c.ecid).or_default();
            clients
                .children
                .push(map.filter(crate::ec::client_tag(c, EC_DETAIL_INC_UPDATE)));
        }
        p = p.with(clients);
        let mut servers = Tag::empty(EC_TAG_SERVER);
        for s in &data.servers {
            let map = self.maps.entry(s.ecid).or_default();
            servers.children.push(map.filter(server_tag(s)));
        }
        let mut friends = Tag::empty(EC_TAG_FRIEND);
        for f in &data.friends {
            let map = self.maps.entry(f.ecid).or_default();
            friends
                .children
                .push(map.filter(crate::friends::friend_tag(f)));
        }
        p.with(servers).with(friends)
    }
}
