// SPDX-License-Identifier: GPL-2.0-or-later
//! The client list as EC tells it (`CClientList`, `CEC_UpDownClient_Tag`):
//! the peers we upload to, the peers waiting in our upload queue and the
//! peers that are sources of our downloads, one [`Client`] each, with one ECID each, kept while the peer
//! stays listed.
//!
//! aMule has one `CUpDownClient` object per peer, its ECID given when it is
//! made. Remule keeps the upload side and the download side apart, so a
//! peer is told by its user hash when it is known, else by its address,
//! and keeps its ECID when its hash becomes known.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddrV4};

use ed2k_peer::download::State;
use ed2k_peer::Hello;
use ed2k_types::Md4Hash;
use remule_core::download_queue::{Origin, SourcePeer, SourceState};
use remule_core::uploader::UploadView;

use crate::ec::{ds, us, Client, SourceSide};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PeerKey {
    Hash(Md4Hash),
    Addr(SocketAddrV4),
}

/// What [`ClientIds::view`] makes.
#[derive(Debug, Default)]
pub struct ClientsView {
    /// The peers with an upload slot (`GetUploadingList`), sources or not.
    pub uploads: Vec<Client>,
    /// The peers waiting in the upload queue (`GetWaitingList`), sources
    /// or not.
    pub waiting: Vec<Client>,
    /// The sources' peers neither with an upload slot nor waiting.
    pub sources: Vec<Client>,
    /// Each download's A4AF clients, by ECID (`GetA4AFList`).
    pub a4af: HashMap<Md4Hash, Vec<u32>>,
}

impl ClientsView {
    /// Into the status: the clients, each download's A4AF clients, and the
    /// upload queue's length (`GetWaitingUserCount`: the peers waiting).
    pub fn into_status(mut self, s: &mut crate::ec::Status) {
        for d in &mut s.downloads {
            d.a4af_ids = self.a4af.remove(&d.hash).unwrap_or_default();
        }
        s.upload_queue = self.waiting.len() as u32;
        s.uploads = self.uploads;
        s.waiting_clients = self.waiting;
        s.source_clients = self.sources;
    }
}

/// The ECIDs given in one view.
#[derive(Default)]
struct Seen {
    ids: HashMap<PeerKey, u32>,
    used: std::collections::HashSet<u32>,
}

/// The clients' ECIDs, kept while each is listed, and what each upload
/// slot had been sent a second ago (for its speed).
#[derive(Debug, Default)]
pub struct ClientIds {
    ids: HashMap<PeerKey, u32>,
    sent: HashMap<Md4Hash, u64>,
    /// What each source had sent us a second ago (for its speed).
    received: HashMap<std::net::SocketAddr, u64>,
}

/// Where the files a client is told with come from.
pub struct Files<'a> {
    /// A shared or downloaded file's ECID and name, for the upload side.
    pub upload: &'a mut dyn FnMut(&Md4Hash) -> (u32, String),
    /// A download's ECID, 0 when it has none.
    pub download: &'a dyn Fn(&Md4Hash) -> u32,
}

/// `GetUserIDHybrid`: a HighID turned round, a LowID as is.
fn id_hybrid(id: u32) -> u32 {
    if ed2k_server::packets::is_low_id(id) {
        id
    } else {
        id.swap_bytes()
    }
}

/// What a client tells of itself in its hello.
fn fill_hello(c: &mut Client, hello: &Hello) {
    let soft = ed2k_peer::software::identify(hello);
    c.name = hello.name.clone().unwrap_or_default();
    c.id_hybrid = id_hybrid(hello.id);
    c.soft = soft.soft;
    c.soft_version = soft.version;
    c.version_id = soft.version_id;
    c.mod_version = hello.mod_version.clone().unwrap_or_default();
    c.port = hello.port;
    c.kad_port = hello.kad_port;
    c.server = hello.server;
    c.ext_protocol = hello.emule_version.is_some();
    // `CPeerCapabilities::SetFromWire`: the reserved bits dropped.
    c.mod_capabilities = hello.mod_misc_options.unwrap_or(0) & 0x1F;
    // `m_fNoViewSharedFiles`: assumed until its misc options tell.
    c.no_view_shared = hello.misc1.is_none_or(|m| m.no_view_shared_files);
}

/// `GetObfuscationStatus`, we supporting and requesting obfuscation:
/// enabled (1) once a connection with it came up obfuscated, supported
/// (2) when it supports it, else not supported (3).
pub fn obfuscation_status(hello: Option<&Hello>, obfuscated: bool) -> u8 {
    if obfuscated {
        return 1;
    }
    match hello.and_then(|h| h.misc2) {
        Some(m) if m.supports_crypt => 2,
        _ => 3,
    }
}

/// `GetDownloadState`, as far as the queue tells it.
fn download_state(p: &SourcePeer, now: std::time::Instant) -> u8 {
    use remule_core::download_queue::contact_route as cr;
    // A callback asked for and not come yet: waited for as aMule waits
    // (`DS_WAITCALLBACK`, `DS_WAITCALLBACKKAD`, `DS_LOWTOLOWIP`), so the
    // list can name its route (aMule-org #2495).
    if p.awaiting_callback(now) {
        return match p.contact_route & cr::ROUTE_MASK {
            cr::KAD_BUDDY => ds::WAITCALLBACKKAD,
            cr::SERVER_HOLE_PUNCH | cr::NATT => ds::LOWTOLOWIP,
            _ => ds::WAITCALLBACK,
        };
    }
    match (p.session, p.state) {
        (Some(State::Downloading), _) => ds::DOWNLOADING,
        (Some(State::ReqHashSet), _) => ds::REQHASHSET,
        (_, SourceState::Idle) => ds::NONE,
        (_, SourceState::Connecting) => ds::CONNECTING,
        (_, SourceState::Connected) => ds::CONNECTED,
        (_, SourceState::OnQueue) => ds::ONQUEUE,
        (_, SourceState::NoNeededParts) => ds::NONEEDEDPARTS,
    }
}

/// `GetSourceFrom`.
fn source_from(o: Origin) -> u8 {
    o.source_from()
}

impl ClientIds {
    /// The ECID of the peer with this hash (when known) and address: the
    /// one it had, by hash, else by address; a new one otherwise.
    fn ecid(&mut self, seen: &mut Seen, hash: Option<Md4Hash>, addr: Option<SocketAddrV4>) -> u32 {
        let key = match (hash, addr) {
            (Some(h), _) => PeerKey::Hash(h),
            (None, Some(a)) => PeerKey::Addr(a),
            (None, None) => return crate::ec_shared::next_ecid(),
        };
        if let Some(&id) = seen.ids.get(&key) {
            return id;
        }
        let by_addr = addr.and_then(|a| self.ids.get(&PeerKey::Addr(a)));
        let id = self
            .ids
            .get(&key)
            .or(by_addr)
            .copied()
            .filter(|id| !seen.used.contains(id))
            .unwrap_or_else(crate::ec_shared::next_ecid);
        seen.ids.insert(key, id);
        seen.used.insert(id);
        id
    }

    /// The clients as EC tells them; called once a second. `slots` are the
    /// upload slots and the peers waiting for one (`on_queue`).
    pub fn view(
        &mut self,
        slots: Vec<UploadView>,
        peers: Vec<SourcePeer>,
        files: Files<'_>,
    ) -> ClientsView {
        let mut seen = Seen::default();
        let mut sent = HashMap::new();
        let mut uploads: Vec<Client> = Vec::with_capacity(slots.len());
        // The upload slots by address, for a source not known by hash.
        let mut slot_at: HashMap<std::net::SocketAddr, usize> = HashMap::new();
        let mut slot_of: HashMap<Md4Hash, usize> = HashMap::new();
        for v in slots {
            let hash = v.slot.user_hash;
            // What left on the wire, else what was handed over.
            let now = if v.on_queue {
                0
            } else {
                v.wire_sent.unwrap_or(v.slot.sent)
            };
            let before = self.sent.get(&hash).copied().unwrap_or(now);
            if !v.on_queue {
                sent.insert(hash, now);
            }
            let ip = match v.slot.ip {
                IpAddr::V4(a) => a,
                IpAddr::V6(_) => std::net::Ipv4Addr::UNSPECIFIED,
            };
            let (file_ecid, file_name) = (files.upload)(&v.slot.file);
            let mut c = Client {
                // As the peer said it (the queue keys a peer with no hash
                // by its address).
                user_hash: v.hello.as_ref().map_or(hash, |h| h.user_hash),
                ip: ip.octets(),
                ipv6: match v.slot.ip {
                    IpAddr::V6(a) => Some(a),
                    IpAddr::V4(_) => None,
                },
                speed: now.saturating_sub(before),
                session_up: now,
                uploaded_total: v.uploaded_total,
                waiting_position: v.rank,
                score: v.score,
                credit_ratio_milli: (v.credit_ratio * 1000.0).round() as u32,
                downloaded_total: v.downloaded_total,
                upload_state: if v.on_queue {
                    us::ONUPLOADQUEUE
                } else {
                    us::UPLOADING
                },
                ident: v.ident as u8,
                connected: v.connected,
                file_ecid,
                file_name,
                soft: ed2k_peer::software::so::UNKNOWN,
                // Until a hello tells (`m_fNoViewSharedFiles = true`).
                no_view_shared: true,
                obfuscation: obfuscation_status(v.hello.as_ref(), v.obfuscated),
                os_info: v.os_info.clone().unwrap_or_default(),
                upload_parts: v.up_parts.clone(),
                up_complete_sources: v.up_complete_sources,
                connection_route: v.connection_route,
                ..Default::default()
            };
            if let Some(h) = &v.hello {
                fill_hello(&mut c, h);
            }
            let addr = (c.port != 0).then(|| SocketAddrV4::new(ip, c.port));
            c.ecid = self.ecid(&mut seen, Some(hash), addr);
            if let Some(a) = addr {
                slot_at.insert(a.into(), uploads.len());
            }
            slot_of.insert(hash, uploads.len());
            uploads.push(c);
        }
        let mut sources = Vec::new();
        let mut a4af: HashMap<Md4Hash, Vec<u32>> = HashMap::new();
        let mut received = HashMap::new();
        for p in peers {
            let before = self
                .received
                .get(&p.addr)
                .copied()
                .unwrap_or(p.transferred_down);
            received.insert(p.addr, p.transferred_down);
            let side = SourceSide {
                transferred_down: p.transferred_down,
                next_requested_part: p.next_requested_part,
                last_downloading_part: p.last_downloading_part,
                down_speed: p.transferred_down.saturating_sub(before),
                state: download_state(&p, std::time::Instant::now()),
                from: source_from(p.origin),
                from_mask: p.origins,
                contact_route: p.contact_route,
                connection_route: p.connection_route,
                request_file: (files.download)(&p.file),
                remote_filename: p.file_name.clone().unwrap_or_default(),
                old_remote_rank: p.old_remote_rank.unwrap_or(0),
                remote_rank: if p.remote_queue_full {
                    0xffff
                } else {
                    p.remote_rank.unwrap_or(0)
                },
                parts: p.parts.clone(),
                next_ask_at: p.next_ask.map_or(0, |t| {
                    let unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    unix + t
                        .saturating_duration_since(std::time::Instant::now())
                        .as_secs()
                }),
            };
            let slot = p
                .user_hash
                .and_then(|h| slot_of.get(&h))
                .or_else(|| slot_at.get(&p.addr))
                .copied();
            let ecid = match slot {
                Some(i) => {
                    uploads[i].source = Some(side);
                    if p.obfuscated {
                        uploads[i].obfuscation = 1;
                    }
                    if let (true, Some(os)) = (uploads[i].os_info.is_empty(), &p.os_info) {
                        uploads[i].os_info = os.clone();
                    }
                    uploads[i].ecid
                }
                None => {
                    let mut c = Client {
                        user_hash: p.user_hash.unwrap_or_default(),
                        ip: remule_core::download_queue::v4_sock(p.addr).ip().octets(),
                        ipv6: match p.addr.ip() {
                            IpAddr::V6(a) => Some(a),
                            IpAddr::V4(_) => None,
                        },
                        port: p.addr.port(),
                        upload_state: us::NONE,
                        connected: p.session.is_some(),
                        source: Some(side),
                        soft: ed2k_peer::software::so::UNKNOWN,
                        // Until a hello tells (`m_fNoViewSharedFiles = true`).
                        no_view_shared: true,
                        obfuscation: obfuscation_status(p.hello.as_ref(), p.obfuscated),
                        os_info: p.os_info.clone().unwrap_or_default(),
                        ..Default::default()
                    };
                    if let Some(h) = &p.hello {
                        fill_hello(&mut c, h);
                    }
                    c.ecid = self.ecid(
                        &mut seen,
                        p.user_hash,
                        Some(remule_core::download_queue::v4_sock(p.addr)),
                    );
                    let ecid = c.ecid;
                    sources.push(c);
                    ecid
                }
            };
            for f in &p.a4af {
                a4af.entry(*f).or_default().push(ecid);
            }
        }
        self.ids = seen.ids;
        self.sent = sent;
        self.received = received;
        let (uploads, waiting) = uploads
            .into_iter()
            .partition(|c| c.upload_state == us::UPLOADING);
        ClientsView {
            uploads,
            waiting,
            sources,
            a4af,
        }
    }
}
