// SPDX-License-Identifier: GPL-2.0-or-later
//! The client list's ECIDs and views ([`crate::ec_clients`]).

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Instant;

use ed2k_crypto::credits::IdentState;
use ed2k_peer::download::State;
use ed2k_peer::Hello;
use ed2k_types::Md4Hash;
use remule_core::download_queue::{Origin, SourcePeer, SourceState};
use remule_core::upload_queue::SlotView;
use remule_core::uploader::UploadView;

use crate::ec::{ds, sf, us};
use crate::ec_clients::{ClientIds, ClientsView, Files};

const FILE_A: Md4Hash = Md4Hash([0xA0; 16]);
const FILE_B: Md4Hash = Md4Hash([0xB0; 16]);

fn slot(last: u8, sent: u64) -> UploadView {
    let hash = Md4Hash([last; 16]);
    UploadView {
        slot: SlotView {
            user_hash: hash,
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)),
            file: FILE_A,
            started: Instant::now(),
            sent,
        },
        conn: None,
        wire_sent: None,
        hello: Some(Hello::amule(hash, 0x0A00_0001, 4662, "uploader")),
        connected: true,
        ident: IdentState::NotAvailable,
        uploaded_total: 0,
        downloaded_total: 0,
        on_queue: false,
        rank: 0,
        score: 0,
        credit_ratio: 1.0,
        obfuscated: false,
        os_info: None,
        up_parts: None,
        up_complete_sources: 0,
        connection_route: 0,
    }
}

fn peer(last: u8, hash: Option<Md4Hash>) -> SourcePeer {
    SourcePeer {
        next_ask: None,
        addr: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, last), 4662).into(),
        user_hash: hash,
        hello: hash.map(|h| Hello::amule(h, 0x0A00_0001, 4662, "source")),
        origin: Origin::Kad,
        origins: Origin::Kad.bit(),
        file: FILE_A,
        a4af: vec![FILE_B],
        state: SourceState::OnQueue,
        session: None,
        remote_rank: Some(12),
        remote_queue_full: false,
        parts: Some(vec![true, false, true]),
        file_name: Some("film.mkv".into()),
        conn: None,
        obfuscated: false,
        transferred_down: 0,
        last_downloading_part: 1,
        next_requested_part: 2,
        old_remote_rank: Some(20),
        os_info: Some("Linux".into()),
        contact_route: 0,
        contact_at: None,
        connection_route: 0,
    }
}

fn view(ids: &mut ClientIds, slots: Vec<UploadView>, peers: Vec<SourcePeer>) -> ClientsView {
    ids.view(
        slots,
        peers,
        Files {
            upload: &mut |_| (7, "film.mkv".into()),
            download: &|h| if *h == FILE_A { 5 } else { 6 },
        },
    )
}

/// A source's peer is told with its download side; one with an upload
/// slot too is one client, with both sides; each download lists its A4AF
/// clients' ECIDs.
#[test]
fn sources_and_upload_slots_are_one_client_per_peer() {
    let mut ids = ClientIds::default();
    let v = view(
        &mut ids,
        vec![slot(1, 1000)],
        vec![peer(1, Some(Md4Hash([1; 16]))), peer(2, None)],
    );
    assert_eq!((v.uploads.len(), v.sources.len()), (1, 1));
    let both = &v.uploads[0];
    assert_eq!(both.upload_state, us::UPLOADING);
    assert_eq!((both.file_ecid, both.name.as_str()), (7, "uploader"));
    let s = both.source.as_ref().unwrap();
    assert_eq!(
        (s.state, s.from, s.request_file),
        (ds::ONQUEUE, sf::KADEMLIA, 5)
    );
    assert_eq!(
        (s.remote_rank, s.remote_filename.as_str()),
        (12, "film.mkv")
    );
    let only = &v.sources[0];
    assert_eq!(only.upload_state, us::NONE);
    assert_eq!((only.ip, only.port), ([10, 0, 0, 2], 4662));
    assert_ne!(only.ecid, both.ecid);
    let mut a4af = v.a4af[&FILE_B].clone();
    a4af.sort();
    let mut want = vec![both.ecid, only.ecid];
    want.sort();
    assert_eq!(a4af, want);
    assert!(!v.a4af.contains_key(&FILE_A));
}

/// A client keeps its ECID while it is listed, also when its hash becomes
/// known; one gone and back gets a new one. A full remote queue is rank
/// 0xffff; a downloading source is `DS_DOWNLOADING`.
#[test]
fn clients_keep_their_ecid_while_listed() {
    let mut ids = ClientIds::default();
    let first = view(&mut ids, vec![slot(1, 0)], vec![peer(2, None)]);
    let (up, src) = (first.uploads[0].ecid, first.sources[0].ecid);
    let mut p = peer(2, Some(Md4Hash([2; 16])));
    p.session = Some(State::Downloading);
    p.remote_queue_full = true;
    let again = view(&mut ids, vec![slot(1, 3000)], vec![p]);
    assert_eq!(again.uploads[0].ecid, up);
    assert_eq!(again.uploads[0].speed, 3000);
    assert_eq!(again.sources[0].ecid, src, "the hash came: same client");
    let side = again.sources[0].source.as_ref().unwrap();
    assert_eq!((side.state, side.remote_rank), (ds::DOWNLOADING, 0xffff));
    // Gone, then back: a new client.
    view(&mut ids, Vec::new(), Vec::new());
    let back = view(&mut ids, vec![slot(1, 0)], Vec::new());
    assert_ne!(back.uploads[0].ecid, up);
}

/// A peer not heard from yet is of unknown software (`SO_UNKNOWN`).
#[test]
fn a_peer_without_a_hello_is_of_unknown_software() {
    let mut ids = ClientIds::default();
    let v = view(&mut ids, Vec::new(), vec![peer(3, None)]);
    assert_eq!(v.sources[0].soft, ed2k_peer::software::so::UNKNOWN);
}

/// A peer waiting in our upload queue is a client on the queue
/// (`US_ONUPLOADQUEUE`), told by its last hello, with nothing sent and no
/// speed; one that is also a source is one client with both sides, and it
/// keeps its ECID when its slot comes.
#[test]
fn a_waiting_peer_is_a_client_on_the_queue() {
    let mut ids = ClientIds::default();
    let mut waiting = slot(3, 0);
    waiting.on_queue = true;
    waiting.connected = false;
    (waiting.rank, waiting.score, waiting.credit_ratio) = (2, 345, 2.5);
    let v = view(
        &mut ids,
        vec![slot(1, 500), waiting.clone()],
        vec![peer(3, Some(Md4Hash([3; 16]))), peer(4, None)],
    );
    assert_eq!(
        (v.uploads.len(), v.waiting.len(), v.sources.len()),
        (1, 1, 1)
    );
    assert_eq!(v.uploads[0].upload_state, us::UPLOADING);
    let w = &v.waiting[0];
    assert_eq!(w.upload_state, us::ONUPLOADQUEUE);
    // Its place, score and credit ratio, as the client tag tells them.
    assert_eq!(
        (w.waiting_position, w.score, w.credit_ratio_milli),
        (2, 345, 2500)
    );
    let t = crate::ec::client_tag(w, remule_ec::codes::EC_DETAIL_INC_UPDATE);
    use remule_ec::codes::*;
    assert_eq!(t.child_int(EC_TAG_CLIENT_WAITING_POSITION), 2);
    assert_eq!(t.child_int(EC_TAG_CLIENT_SCORE), 345);
    assert_eq!(t.child(EC_TAG_CLIENT_SCORE_RATIO).unwrap().as_double(), 2.5);
    assert_eq!(w.name, "uploader");
    let soft = ed2k_peer::software::identify(waiting.hello.as_ref().unwrap());
    assert_eq!((w.soft, w.version_id), (soft.soft, soft.version_id));
    assert_ne!(w.soft, ed2k_peer::software::so::UNKNOWN);
    assert_eq!((w.speed, w.session_up), (0, 0));
    assert_eq!((w.file_ecid, w.file_name.as_str()), (7, "film.mkv"));
    assert!(!w.connected);
    assert_eq!(
        w.source.as_ref().unwrap().request_file,
        5,
        "a source too: one client"
    );
    assert_eq!(v.sources[0].ip, [10, 0, 0, 4]);
    // Its slot comes: the same client, uploading, its speed from then on.
    let ecid = w.ecid;
    let v = view(&mut ids, vec![slot(1, 500), slot(3, 200)], Vec::new());
    assert!(v.waiting.is_empty());
    let up = v.uploads.iter().find(|c| c.ip == [10, 0, 0, 3]).unwrap();
    assert_eq!(
        (up.ecid, up.upload_state, up.speed),
        (ecid, us::UPLOADING, 0)
    );
    let v = view(&mut ids, vec![slot(1, 500), slot(3, 900)], Vec::new());
    assert_eq!(v.uploads[1].speed, 700);
}

/// The upload queue's length is the peers waiting in it: what the stats
/// tell (`EC_TAG_STATS_UL_QUEUE_LEN`) and the tree's waiting uploads.
#[test]
fn the_queue_length_is_the_peers_waiting() {
    let mut ids = ClientIds::default();
    let on_queue = |n| {
        let mut w = slot(n, 0);
        w.on_queue = true;
        w
    };
    let v = view(
        &mut ids,
        vec![slot(1, 500), on_queue(2), on_queue(3)],
        vec![peer(4, None)],
    );
    let mut s = crate::ec::Status::default();
    v.into_status(&mut s);
    assert_eq!(s.upload_queue, 2);
    assert_eq!(
        (
            s.uploads.len(),
            s.waiting_clients.len(),
            s.source_clients.len()
        ),
        (1, 2, 1)
    );
    let p = crate::ec::stats_reply(&s, remule_ec::codes::EC_DETAIL_FULL);
    assert_eq!(
        p.tag(remule_ec::codes::EC_TAG_STATS_UL_QUEUE_LEN)
            .unwrap()
            .as_int(),
        2
    );
}

/// `GetServerName`: the name our list gives a client's server, its
/// address when it has none, else "Unknown"; `GetVersion` as identified.
#[test]
fn a_client_tells_its_server_name_and_version() {
    use crate::ec::Client;
    use ed2k_formats::server_met::ServerInfo;
    use remule_ec::codes::*;
    let at = |n: u8| SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, n), 4661);
    let listed = |n: u8, name: &str| ServerInfo {
        ip: Some(*at(n).ip()),
        port: 4661,
        name: name.into(),
        ..Default::default()
    };
    let servers = [listed(1, "big server"), listed(2, "")];
    let client = |server| Client {
        server,
        version_id: 0x0003_0200,
        ..Default::default()
    };
    let mut clients = [
        client(Some(at(1))),
        client(Some(at(2))),
        client(Some(at(3))),
        client(None),
    ];
    Client::name_servers(&mut clients, &servers);
    let names: Vec<_> = clients.iter().map(|c| c.server_name.as_str()).collect();
    assert_eq!(names, ["big server", "10.0.0.2:4661", "Unknown", "Unknown"]);
    let t = crate::ec::client_tag(&clients[0], EC_DETAIL_INC_UPDATE);
    assert_eq!(t.child_str(EC_TAG_CLIENT_SERVER_NAME), "big server");
    assert_eq!(t.child_int(EC_TAG_CLIENT_VERSION), 0x0003_0200);
}

/// `GetObfuscationStatus`: enabled once a connection came up obfuscated,
/// supported when its hello says it supports it, else not supported; a
/// client that is both a slot and a source is enabled by either
/// connection.
#[test]
fn a_client_tells_its_obfuscation_status() {
    use crate::ec_clients::obfuscation_status;
    use ed2k_peer::hello::{CryptSettings, MiscOptions2};
    let mut h = Hello::amule(Md4Hash([1; 16]), 0x0A00_0001, 4662, "x");
    h.misc2 = Some(MiscOptions2::amule(
        8,
        CryptSettings {
            supported: true,
            requested: true,
            required: false,
        },
    ));
    assert_eq!(obfuscation_status(Some(&h), true), 1);
    assert_eq!(obfuscation_status(Some(&h), false), 2);
    h.misc2 = None;
    assert_eq!(obfuscation_status(Some(&h), false), 3);
    assert_eq!(obfuscation_status(None, false), 3);
    // In the client view: the slot plain, the same peer as a source over
    // an obfuscated connection.
    let mut ids = ClientIds::default();
    let mut p = peer(1, Some(Md4Hash([1; 16])));
    p.obfuscated = true;
    let v = view(&mut ids, vec![slot(1, 0)], vec![p]);
    assert_eq!(v.uploads[0].obfuscation, 1);
    let v = view(&mut ids, vec![slot(1, 0)], Vec::new());
    assert_eq!(v.uploads[0].obfuscation, 3);
}

/// `GetTransferredDown` and `GetDisplayKBpsDown`: what a source sent us,
/// and over the last second, in KiB/s.
#[test]
fn a_source_tells_what_it_sent_us() {
    use remule_ec::codes::*;
    let mut ids = ClientIds::default();
    let mut p = peer(4, None);
    p.state = SourceState::Connected;
    p.session = Some(State::Downloading);
    p.transferred_down = 10_240;
    let v = view(&mut ids, Vec::new(), vec![p.clone()]);
    let s = v.sources[0].source.as_ref().unwrap();
    assert_eq!(
        (s.transferred_down, s.down_speed),
        (10_240, 0),
        "no speed on first sight"
    );
    p.transferred_down = 10_240 + 20_480;
    let v = view(&mut ids, Vec::new(), vec![p]);
    let c = &v.sources[0];
    let t = crate::ec::client_tag(c, EC_DETAIL_FULL);
    assert_eq!(t.child_int(EC_TAG_PARTFILE_SIZE_XFER), 30_720);
    assert_eq!(t.child(EC_TAG_CLIENT_DOWN_SPEED).unwrap().as_double(), 20.0);
    // The parts: the next asked for, the last it sent.
    let t = crate::ec::client_tag(c, EC_DETAIL_INC_UPDATE);
    assert_eq!(t.child_int(EC_TAG_CLIENT_NEXT_REQUESTED_PART), 2);
    assert_eq!(t.child_int(EC_TAG_CLIENT_LAST_DOWNLOADING_PART), 1);
    // Its rank before the last it told; its OS.
    assert_eq!(t.child_int(EC_TAG_CLIENT_OLD_REMOTE_QUEUE_RANK), 20);
    assert_eq!(t.child_str(EC_TAG_CLIENT_OS_INFO), "Linux");
}

/// `IsFriend` and `GetFriendSlot`: a client our friend list has, by hash,
/// or by address for a friend whose hash is not known;
/// `HasDisabledSharedFiles`: what its hello's misc options say, true
/// until a hello tells.
#[test]
fn a_client_tells_friendship_and_shared_view() {
    use crate::ec::Client;
    use crate::friends::FriendView;
    use remule_ec::codes::*;
    let friend = |hash: [u8; 16], ip: [u8; 4], port, slot| FriendView {
        user_hash: hash,
        ip: u32::from_le_bytes(ip),
        port,
        friend_slot: slot,
        ..Default::default()
    };
    let friends = [
        friend([7; 16], [0; 4], 0, true),
        friend([0; 16], [10, 0, 0, 9], 4662, false),
    ];
    let client = |hash: u8, ip: [u8; 4], port| Client {
        user_hash: Md4Hash([hash; 16]),
        ip,
        port,
        ..Default::default()
    };
    let mut clients = [
        client(7, [1, 2, 3, 4], 1),
        client(8, [10, 0, 0, 9], 4662),
        client(9, [10, 0, 0, 9], 4663),
    ];
    Client::mark_friends(&mut clients, &friends);
    let marks: Vec<_> = clients
        .iter()
        .map(|c| (c.is_friend, c.friend_slot))
        .collect();
    assert_eq!(marks, [(true, true), (true, false), (false, false)]);
    let t = crate::ec::client_tag(&clients[0], EC_DETAIL_INC_UPDATE);
    assert_eq!(t.child_int(EC_TAG_CLIENT_IS_FRIEND), 1);
    assert_eq!(t.child_int(EC_TAG_CLIENT_FRIEND_SLOT), 1);

    // Its hello's misc options; none heard: hidden.
    let mut ids = ClientIds::default();
    let mut open = slot(1, 0);
    let mut misc = ed2k_peer::hello::MiscOptions1::amule();
    misc.no_view_shared_files = false;
    open.hello.as_mut().unwrap().misc1 = Some(misc);
    let mut quiet = slot(2, 0);
    quiet.hello = None;
    let v = view(&mut ids, vec![open, quiet], Vec::new());
    assert_eq!(
        (v.uploads[0].no_view_shared, v.uploads[1].no_view_shared),
        (false, true)
    );
}

/// `GetUpPartStatus`: what an uploading client has of the file it asks
/// us for, as a bit buffer, when it said.
#[test]
fn a_client_tells_what_it_has_of_our_file() {
    use remule_ec::codes::*;
    let mut ids = ClientIds::default();
    let mut s = slot(1, 0);
    s.up_parts = Some(vec![true, false, true]);
    let v = view(&mut ids, vec![s, slot(2, 0)], Vec::new());
    let t = crate::ec::client_tag(&v.uploads[0], EC_DETAIL_INC_UPDATE);
    let tag = t.child(EC_TAG_CLIENT_UPLOAD_PART_STATUS).unwrap();
    assert_eq!(tag.data, [0b101]);
    let t = crate::ec::client_tag(&v.uploads[1], EC_DETAIL_INC_UPDATE);
    assert!(
        !t.has(EC_TAG_CLIENT_UPLOAD_PART_STATUS),
        "not said: not sent"
    );
}

/// `GetModCapabilities().KnownBits()`: its `CT_MOD_MISCOPTIONS`, the
/// reserved bits dropped.
#[test]
fn a_client_tells_its_mod_capabilities() {
    use remule_ec::codes::*;
    let mut ids = ClientIds::default();
    let mut s = slot(1, 0);
    s.hello.as_mut().unwrap().mod_misc_options = Some(0xFFFF_FF25);
    let v = view(&mut ids, vec![s, slot(2, 0)], Vec::new());
    assert_eq!(v.uploads[0].mod_capabilities, 0x05);
    let t = crate::ec::client_tag(&v.uploads[0], EC_DETAIL_FULL);
    assert_eq!(t.child_int(EC_TAG_CLIENT_MOD_CAPABILITIES), 0x05);
    assert_eq!(v.uploads[1].mod_capabilities, 0);
}

/// `TransmitOnlyUploadingClients`: the incremental update lists only the
/// clients we upload to; otherwise those waiting and the sources too.
#[tokio::test]
async fn only_uploading_clients_are_sent_when_asked() {
    use crate::ec::{self, Control};
    use remule_ec::codes::*;
    let mut ids = ClientIds::default();
    let on_queue = |n| {
        let mut w = slot(n, 0);
        w.on_queue = true;
        w
    };
    let v = view(
        &mut ids,
        vec![slot(1, 500), on_queue(2)],
        vec![peer(4, None)],
    );
    let mut s = ec::Status::default();
    v.into_status(&mut s);
    let dir = std::env::temp_dir().join(format!("remuled-only-up-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let prefs = std::sync::Mutex::new(crate::prefs::PrefStore::load(
        &dir,
        &ed2k_formats::amule_conf::ConfFile::new(),
        &Default::default(),
    ));
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(c) = rx.recv().await {
            if let Control::Update(reply) = c {
                let _ = reply.send(Default::default());
            }
        }
    });
    let req = remule_ec::Packet::new(EC_OP_GET_UPDATE).with_detail(EC_DETAIL_INC_UPDATE);
    for (only, want) in [(false, 3), (true, 1)] {
        s.only_uploading_clients = only;
        let mut cv = ec::ConnView {
            log: crate::applog::global().cursor(),
            partial: false,
            chat_hash: false,
            search: Default::default(),
            update: Default::default(),
            prefs: &prefs,
            history: &history,
            version: "remuled test",
        };
        let (r, _) = ec::answer(&req, &s, false, &tx, &mut cv).await;
        let clients = r.tag(EC_TAG_CLIENT).map_or(0, |t| t.children.len());
        assert_eq!(clients, want, "only uploading: {only}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// aMule-org #2495: a source whose callback is awaited waits for it by
/// its route (a Kad buddy, a server, a hole punch), and tells the route;
/// once the 40 s are over, or for a dial, its own state is told.
#[test]
fn a_source_awaiting_a_callback_waits_by_its_route() {
    use remule_core::download_queue::contact_route as cr;
    let mut ids = ClientIds::default();
    let state = |ids: &mut ClientIds, route: u8, ago: u64| {
        let mut p = peer(4, None);
        p.state = SourceState::Idle;
        p.contact_route = route;
        p.contact_at = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(ago));
        let v = view(ids, Vec::new(), vec![p]);
        let s = v.sources[0].source.clone().unwrap();
        (s.state, s.contact_route)
    };
    let kad = cr::KAD_BUDDY | cr::UNPROVEN;
    assert_eq!(state(&mut ids, kad, 5), (ds::WAITCALLBACKKAD, kad));
    assert_eq!(state(&mut ids, cr::SERVER_CALLBACK, 5).0, ds::WAITCALLBACK);
    assert_eq!(state(&mut ids, cr::SERVER_HOLE_PUNCH, 5).0, ds::LOWTOLOWIP);
    assert_eq!(state(&mut ids, kad, 45).0, ds::NONE, "no longer awaited");
    assert_eq!(state(&mut ids, cr::DIAL, 5).0, ds::NONE);
}
