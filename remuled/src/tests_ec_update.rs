// SPDX-License-Identifier: GPL-2.0-or-later
//! `amulegui`'s incremental updates and the preferences it reads: what
//! changed and only that, the bars as diffs a client decodes, and a daemon
//! asked for both over EC.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use ed2k_formats::server_met::ServerInfo;
use ed2k_types::Md4Hash;
use remule_ec::codes::*;
use remule_ec::rle::RleData;
use remule_ec::srp::password_digest;
use remule_ec::{Client, ConnectOptions, Packet, Tag};

use crate::ec::{self, Download, ServerStatus, Status};
use crate::ec_shared::SharedBase;
use crate::ec_update::{UpdateData, UpdateServer, UpdateState, ValueMap};
use crate::test_ports::free_port;

fn download(ecid: u32, gaps: Vec<(u64, u64)>) -> Download {
    Download {
        ecid,
        hash: Md4Hash([ecid as u8; 16]),
        name: format!("film {ecid}.mkv"),
        size: 30_000_000,
        completed: 30_000_000 - gaps.iter().map(|(s, e)| e - s + 1).sum::<u64>(),
        status: ec::ps::EMPTY,
        part_met_id: ecid as u16,
        dir: "/T".into(),
        priority: 1,
        gaps,
        part_frequency: vec![0, 2, 1],
        ..Default::default()
    }
}

fn shared(ecid: u32) -> SharedBase {
    SharedBase {
        ecid,
        hash: Md4Hash([0xC0 | ecid as u8; 16]),
        name: "book.pdf".into(),
        size: 1234,
        ..Default::default()
    }
}

fn server(ecid: u32) -> UpdateServer {
    UpdateServer {
        is_static: false,
        ecid,
        info: ServerInfo {
            ip: Some(Ipv4Addr::new(1, 2, 3, 4)),
            port: 4661,
            name: "a server".into(),
            users: 10,
            ..Default::default()
        },
        tcp_flags: 0x19,
    }
}

fn names(t: &Tag) -> Vec<u16> {
    t.children.iter().map(|c| c.name).collect()
}

#[test]
fn a_value_map_passes_on_only_what_changed() {
    let mut m = ValueMap::default();
    let t = |a: u64, b: &str| {
        Tag::int(EC_TAG_PARTFILE, 1)
            .with(Tag::int(EC_TAG_PARTFILE_SIZE_DONE, a))
            .with(Tag::string(EC_TAG_PARTFILE_NAME, b))
    };
    let first = m.filter(t(5, "x"));
    assert_eq!(
        names(&first),
        [EC_TAG_PARTFILE_SIZE_DONE, EC_TAG_PARTFILE_NAME]
    );
    assert!(m.filter(t(5, "x")).children.is_empty());
    let second = m.filter(t(6, "x"));
    assert_eq!(names(&second), [EC_TAG_PARTFILE_SIZE_DONE]);
    assert_eq!(second.child_int(EC_TAG_PARTFILE_SIZE_DONE), 6);
    // The tag itself (its ECID) always goes.
    assert_eq!(second.as_int(), 1);
}

/// A client's view of one download's bars, as amulegui keeps it.
struct Bars {
    gaps: RleData,
    parts: RleData,
}

impl Bars {
    fn new() -> Self {
        Bars {
            gaps: RleData::new(true),
            parts: RleData::new(true),
        }
    }

    fn apply(&mut self, t: &Tag) -> (Option<Vec<u64>>, Option<Vec<u8>>) {
        (
            t.child(EC_TAG_PARTFILE_GAP_STATUS)
                .map(|g| self.gaps.decode_u64(&g.data)),
            t.child(EC_TAG_PARTFILE_PART_STATUS)
                .map(|p| self.parts.decode(&p.data).to_vec()),
        )
    }
}

#[test]
fn updates_carry_changes_by_ecid_and_bars_as_diffs() {
    let mut st = UpdateState::default();
    let data = UpdateData {
        shared: vec![shared(3)],
        servers: vec![server(9)],
        friends: Vec::new(),
        clients: Vec::new(),
    };
    let mut dl = vec![
        download(5, vec![(0, 29_999_999)]),
        download(2, vec![(100, 199)]),
    ];
    let p = st.reply(&dl, &data, false);
    assert_eq!(p.opcode, EC_OP_SHARED_FILES);
    // Files in ECID order, then clients, servers and friends.
    let tops: Vec<(u16, u64)> = p.tags.iter().map(|t| (t.name, t.as_int())).collect();
    assert_eq!(
        tops[..3],
        [
            (EC_TAG_PARTFILE, 2),
            (EC_TAG_KNOWNFILE, 3),
            (EC_TAG_PARTFILE, 5)
        ]
    );
    assert_eq!(
        p.tags[3..].iter().map(|t| t.name).collect::<Vec<_>>(),
        [EC_TAG_CLIENT, EC_TAG_SERVER, EC_TAG_FRIEND]
    );
    // The first time: everything, names included, and the bars.
    let f5 = &p.tags[2];
    assert_eq!(f5.child_str(EC_TAG_PARTFILE_NAME), "film 5.mkv");
    assert_eq!(f5.child_int(EC_TAG_PARTFILE_SHARED), 0);
    let mut bars = Bars::new();
    assert_eq!(
        bars.apply(f5),
        (Some(vec![0, 29_999_999]), Some(vec![0, 2, 1]))
    );
    // No blocks requested, from none: RLE_Data sees no change, no tag.
    assert!(!f5.has(EC_TAG_PARTFILE_REQ_STATUS));
    let srv = &p.tags[4].children[0];
    assert_eq!(srv.as_int(), 9);
    assert_eq!(srv.child_str(EC_TAG_SERVER_NAME), "a server");
    assert_eq!(
        srv.child_int(EC_TAG_SERVER_IP),
        u64::from(u32::from_le_bytes([1, 2, 3, 4]))
    );
    assert_eq!(srv.child_int(EC_TAG_SERVER_TCP_FLAGS), 0x19);
    assert_eq!(p.tags[1].child_str(EC_TAG_PARTFILE_NAME), "book.pdf");

    // Nothing changed: bare ECIDs, still listed.
    let p = st.reply(&dl, &data, false);
    for t in &p.tags[..3] {
        assert!(t.children.is_empty(), "{t:?}");
    }
    assert!(p.tags[4].children[0].children.is_empty());

    // Some of file 5 arrived: its sizes and its gap bar, as a diff the
    // client's decoder turns into the new gaps.
    dl[0] = download(5, vec![(9_728_000, 29_999_999)]);
    dl[0].transferred = 9_728_000;
    let p = st.reply(&dl, &data, false);
    let f5 = p.tags.iter().find(|t| t.as_int() == 5).unwrap();
    assert!(f5.has(EC_TAG_PARTFILE_SIZE_DONE));
    assert!(!f5.has(EC_TAG_PARTFILE_NAME));
    assert!(
        !f5.has(EC_TAG_PARTFILE_PART_STATUS),
        "availability unchanged"
    );
    assert_eq!(bars.apply(f5).0, Some(vec![9_728_000, 29_999_999]));

    // File 2 gone, file 7 new: 7 goes out whole; 2 is simply absent.
    dl.retain(|d| d.ecid != 2);
    dl.push(download(7, vec![(0, 9)]));
    let p = st.reply(&dl, &data, false);
    assert!(p
        .tags
        .iter()
        .all(|t| t.as_int() != 2 || t.name != EC_TAG_PARTFILE));
    let f7 = p.tags.iter().find(|t| t.as_int() == 7).unwrap();
    assert!(f7.has(EC_TAG_PARTFILE_NAME));
    // ... and if 2 came back under the same ECID, from nothing again.
    dl.push(download(2, vec![(100, 199)]));
    let p = st.reply(&dl, &data, false);
    let f2 = p.tags.iter().find(|t| t.as_int() == 2).unwrap();
    assert!(f2.has(EC_TAG_PARTFILE_NAME));
    let mut fresh = Bars::new();
    assert_eq!(fresh.apply(f2).0, Some(vec![100, 199]));
}

#[test]
fn the_connection_state_names_the_server_by_ecid_when_incremental() {
    let s = Status {
        server: Some(ServerStatus {
            ecid: 41,
            name: "x".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let t = ec::connstate_tag(&s, EC_DETAIL_INC_UPDATE);
    let srv = t.child(EC_TAG_SERVER).unwrap();
    assert_eq!((srv.as_int(), srv.children.len()), (41, 0));
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What amulegui does once logged in: the preferences, then incremental
/// updates, against a running daemon.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amulegui_s_first_requests_are_answered() {
    let d = TempDir(std::env::temp_dir().join(format!("remuled-ec-upd-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(&d.0).unwrap();
    let (port, ec_port) = (free_port(), free_port());
    let digest = password_digest("gui");
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nNick=gui test\nPort={port}\nConnectToKad=0\nConnectToED2K=0\nMaxUpload=40\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={digest}\n"
        ),
    )
    .unwrap();
    let loaded = crate::config::load(&d.0).unwrap();
    let user_hash = loaded.client.user_hash;
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", ec_port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, digest)).unwrap();
        let prefs = c
            .request(
                &Packet::new(EC_OP_GET_PREFERENCES)
                    .with_detail(EC_DETAIL_UPDATE)
                    .with(Tag::int(
                        EC_TAG_SELECT_PREFS,
                        (EC_PREFS_GENERAL | EC_PREFS_CONNECTIONS).into(),
                    )),
            )
            .unwrap();
        let g = prefs.tag(EC_TAG_PREFS_GENERAL).unwrap();
        assert_eq!(g.child_str(EC_TAG_USER_NICK), "gui test");
        assert_eq!(
            g.child(EC_TAG_USER_HASH).unwrap().as_hash(),
            Some(user_hash.0)
        );
        assert_eq!(
            prefs
                .tag(EC_TAG_PREFS_CONNECTIONS)
                .unwrap()
                .child_int(EC_TAG_CONN_MAX_UL),
            40
        );
        // A download to see.
        let link = format!("ed2k://|file|gui.iso|5000000|{}|/", "AB".repeat(16));
        c.request(&Packet::new(EC_OP_ADD_LINK).with(Tag::string(EC_TAG_STRING, &link)))
            .unwrap();
        let update = Packet::new(EC_OP_GET_UPDATE).with_detail(EC_DETAIL_INC_UPDATE);
        let mut first = None;
        for _ in 0..50 {
            let u = c.request(&update).unwrap();
            if u.tags.iter().any(|t| t.name == EC_TAG_PARTFILE) {
                first = Some(u);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let first = first.expect("the download never showed up");
        let f = first.tag(EC_TAG_PARTFILE).unwrap();
        assert_eq!(f.child_str(EC_TAG_PARTFILE_NAME), "gui.iso");
        let mut gaps = RleData::new(true);
        assert_eq!(
            gaps.decode_u64(&f.child(EC_TAG_PARTFILE_GAP_STATUS).unwrap().data),
            [0, 4_999_999]
        );
        // The next one: the same file, nothing new about it.
        let next = c.request(&update).unwrap();
        let f = next.tag(EC_TAG_PARTFILE).unwrap();
        assert!(!f.has(EC_TAG_PARTFILE_NAME), "{f:?}");
        assert!(!f.has(EC_TAG_PARTFILE_GAP_STATUS));
        // Any other detail level: refused, with aMule's reason; and the
        // file lists at the update's detail point to it.
        let r = c.request(&Packet::new(EC_OP_GET_UPDATE)).unwrap();
        assert_eq!(r.opcode, EC_OP_FAILED);
        assert_eq!(
            r.message().as_deref(),
            Some("GET_UPDATE requires incremental detail.")
        );
        for op in [EC_OP_GET_DLOAD_QUEUE, EC_OP_GET_SHARED_FILES] {
            let r = c
                .request(&Packet::new(op).with_detail(EC_DETAIL_INC_UPDATE))
                .unwrap();
            assert_eq!(r.opcode, EC_OP_FAILED);
            assert_eq!(
                r.message().as_deref(),
                Some("Use GET_UPDATE for incremental detail.")
            );
        }
        // An update still works after them.
        assert_ne!(c.request(&update).unwrap().opcode, EC_OP_FAILED);
        // A new connection starts from nothing.
        drop(c);
        let mut c2 = Client::connect(&ConnectOptions::new(
            "127.0.0.1",
            ec_port,
            password_digest("gui"),
        ))
        .unwrap();
        let again = c2.request(&update).unwrap();
        assert!(again
            .tag(EC_TAG_PARTFILE)
            .unwrap()
            .has(EC_TAG_PARTFILE_NAME));
        c2.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap();
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

#[test]
fn the_partial_update_protocol_leaves_out_what_is_unchanged_and_names_what_is_gone() {
    let mut st = UpdateState::default();
    let data = UpdateData {
        shared: vec![shared(3)],
        servers: Vec::new(),
        friends: Vec::new(),
        clients: Vec::new(),
    };
    let mut dl = vec![download(5, vec![(0, 9)]), download(2, vec![(0, 9)])];
    let files = |p: &Packet| {
        p.tags
            .iter()
            .filter(|t| t.name == EC_TAG_PARTFILE || t.name == EC_TAG_KNOWNFILE)
            .map(|t| t.as_int())
            .collect::<Vec<_>>()
    };
    let removed = |p: &Packet| {
        p.tags
            .iter()
            .filter(|t| t.name == EC_TAG_FILE_REMOVED)
            .map(|t| t.as_int())
            .collect::<Vec<_>>()
    };
    let p = st.reply(&dl, &data, true);
    assert_eq!(files(&p), [2, 3, 5]);
    // Nothing new: nothing at all, not even bare ECIDs.
    let p = st.reply(&dl, &data, true);
    assert!(files(&p).is_empty() && removed(&p).is_empty(), "{p:?}");
    // A download cancelled and the shared file deleted: named, once.
    dl.retain(|d| d.ecid != 2);
    let gone = UpdateData::default();
    let p = st.reply(&dl, &gone, true);
    assert_eq!(removed(&p), [2, 3]);
    assert!(files(&p).is_empty());
    let p = st.reply(&dl, &gone, true);
    assert!(removed(&p).is_empty());
    // Without it, as before: bare ECIDs, and no removals.
    let mut legacy = UpdateState::default();
    legacy.reply(&dl, &data, false);
    let p = legacy.reply(&dl, &data, false);
    assert_eq!(files(&p), [3, 5]);
    let p = legacy.reply(&[], &UpdateData::default(), false);
    assert!(removed(&p).is_empty());
}

/// aMule-org #2927: a client that asks for it takes its first update in
/// pages of 1,000 new files, downloads first; a page with more to come says
/// so and leaves out the clients, servers and friends; the files it holds
/// back go on the next page, and the pages end once all are sent.
#[test]
fn the_first_update_goes_in_pages_when_asked() {
    use crate::ec_update::FIRST_UPDATE_PAGE;
    let n = FIRST_UPDATE_PAGE as u32 + 500;
    let data = UpdateData {
        shared: (100..100 + n).map(shared).collect(),
        ..Default::default()
    };
    let dl = vec![download(5000, vec![(0, 9)]), download(5001, vec![(0, 9)])];
    let kinds = |p: &Packet, name| p.tags.iter().filter(|t| t.name == name).count();
    let more = |p: &Packet| kinds(p, EC_TAG_UPDATE_MORE) == 1;

    let mut st = UpdateState::default();
    st.start_paging();
    let p = st.reply(&dl, &data, true);
    assert_eq!(kinds(&p, EC_TAG_PARTFILE), 2, "downloads first");
    assert_eq!(kinds(&p, EC_TAG_KNOWNFILE), FIRST_UPDATE_PAGE - 2);
    assert!(more(&p));
    assert_eq!(
        kinds(&p, EC_TAG_CLIENT),
        0,
        "clients wait for the last page"
    );
    assert_eq!(kinds(&p, EC_TAG_FILE_REMOVED), 0);
    let p = st.reply(&dl, &data, true);
    assert_eq!(kinds(&p, EC_TAG_KNOWNFILE), 502);
    assert_eq!(
        kinds(&p, EC_TAG_PARTFILE),
        0,
        "what the client has, unchanged"
    );
    assert_eq!(kinds(&p, EC_TAG_FILE_REMOVED), 0, "held back is not gone");
    assert!(!more(&p));
    assert_eq!(kinds(&p, EC_TAG_CLIENT), 1);
    // Paging is over: a big change later goes in one reply.
    let all = UpdateData {
        shared: (9000..9000 + n).map(shared).collect(),
        ..Default::default()
    };
    let p = st.reply(&dl, &all, true);
    assert_eq!(kinds(&p, EC_TAG_KNOWNFILE), n as usize);
    assert!(!more(&p));

    // A client that did not ask: one reply, as before.
    let mut one = UpdateState::default();
    let p = one.reply(&dl, &data, true);
    assert_eq!(kinds(&p, EC_TAG_KNOWNFILE), n as usize);
    assert!(!more(&p));
}

/// Source names as `CPartFile_Encoder` sends them: new names with a new
/// ID, the name and the count; afterwards only changes, a changed count by
/// ID, a name gone by ID with a count of 0; nothing when nothing changed.
#[test]
fn source_names_are_sent_as_changes() {
    use crate::ec_update::FileEncoder;
    let mut enc = FileEncoder::default();
    let names = |t: &Tag| -> Vec<(u64, String, u64)> {
        t.children
            .iter()
            .find(|c| c.name == EC_TAG_PARTFILE_SOURCE_NAMES)
            .map(|n| {
                n.children
                    .iter()
                    .map(|c| {
                        (
                            c.as_int(),
                            c.child_str(EC_TAG_PARTFILE_SOURCE_NAMES),
                            c.child_int(EC_TAG_PARTFILE_SOURCE_NAMES_COUNTS),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut d = download(1, vec![(0, 9)]);
    let mut poll = |d: &Download| {
        let mut t = Tag::int(EC_TAG_PARTFILE, 1);
        enc.encode_download(d, &mut t);
        names(&t)
    };
    d.source_names = vec![("a.mkv".into(), 2), ("b.mkv".into(), 1)];
    assert_eq!(poll(&d), [(1, "a.mkv".into(), 2), (2, "b.mkv".into(), 1)]);
    assert!(poll(&d).is_empty());
    d.source_names = vec![("a.mkv".into(), 3), ("c.mkv".into(), 1)];
    assert_eq!(
        poll(&d),
        [
            (1, String::new(), 3),
            (2, String::new(), 0),
            (3, "c.mkv".into(), 1)
        ]
    );
    d.source_names.clear();
    assert_eq!(poll(&d), [(1, String::new(), 0), (3, String::new(), 0)]);
    assert!(poll(&d).is_empty());
}

fn client(ecid: u32, rank: u16) -> ec::Client {
    ec::Client {
        ecid,
        user_hash: Md4Hash([ecid as u8; 16]),
        name: format!("peer {ecid}"),
        ip: [10, 0, 0, ecid as u8],
        port: 4662,
        upload_state: ec::us::NONE,
        connected: true,
        source: Some(ec::SourceSide {
            next_ask_at: 0,
            state: ec::ds::ONQUEUE,
            from: ec::sf::KADEMLIA,
            from_mask: 1 << ec::sf::KADEMLIA,
            contact_route: 0,
            connection_route: 0,
            request_file: 5,
            remote_filename: "film.mkv".into(),
            remote_rank: rank,
            parts: Some(vec![true, false, true]),
            transferred_down: 0,
            down_speed: 0,
            next_requested_part: 0xffff,
            last_downloading_part: 0,
            old_remote_rank: 0,
        }),
        ..Default::default()
    }
}

fn clients_of(p: &Packet) -> &Tag {
    p.tag(EC_TAG_CLIENT).expect("the clients")
}

/// `Get_EC_Response_GetUpdate`'s clients: each as `CEC_UpDownClient_Tag`
/// at `EC_DETAIL_INC_UPDATE` by its ECID, all its fields the first time,
/// then only what changed; a client gone is left out and, back, goes out
/// in full again (its value map was forgotten, `ForgetECObject`).
#[test]
fn updates_carry_the_clients_by_ecid_with_what_changed() {
    let mut st = UpdateState::default();
    let mut data = UpdateData {
        clients: vec![client(40, 12), client(41, 3)],
        ..Default::default()
    };
    let p = st.reply(&[], &data, false);
    let c = clients_of(&p);
    let ids: Vec<u64> = c.children.iter().map(Tag::as_int).collect();
    assert_eq!(ids, [40, 41]);
    let t = &c.children[0];
    assert_eq!(t.name, EC_TAG_CLIENT);
    assert_eq!(t.child_str(EC_TAG_CLIENT_NAME), "peer 40");
    assert_eq!(t.child_int(EC_TAG_CLIENT_REQUEST_FILE), 5);
    assert_eq!(t.child_str(EC_TAG_CLIENT_REMOTE_FILENAME), "film.mkv");
    assert_eq!(t.child_int(EC_TAG_CLIENT_DOWNLOAD_STATE), 1);
    assert_eq!(t.child_int(EC_TAG_CLIENT_UPLOAD_STATE), 8);
    assert_eq!(t.child_int(EC_TAG_CLIENT_FROM), 3);
    assert_eq!(t.child_int(EC_TAG_CLIENT_REMOTE_QUEUE_RANK), 12);
    assert_eq!(t.child_int(EC_TAG_CLIENT_AVAILABLE_PARTS), 2);
    // Parts 0 and 2, a bit each from the low one.
    assert_eq!(t.child(EC_TAG_CLIENT_PART_STATUS).unwrap().data, [0b101]);
    // Sent at this level whatever the state.
    assert!(t.has(EC_TAG_CLIENT_DOWN_SPEED));
    assert!(t.has(EC_TAG_CLIENT_SCORE_RATIO));
    // Nothing new: bare ECIDs.
    let p = st.reply(&[], &data, false);
    let c = clients_of(&p);
    assert_eq!(c.children.len(), 2);
    assert!(c.children.iter().all(|t| t.children.is_empty()), "{c:?}");
    // A new rank and a full source: only those.
    data.clients[0].source.as_mut().unwrap().remote_rank = 7;
    data.clients[1].source.as_mut().unwrap().parts = Some(vec![true; 3]);
    let p = st.reply(&[], &data, false);
    let c = clients_of(&p);
    assert_eq!(names(&c.children[0]), [EC_TAG_CLIENT_REMOTE_QUEUE_RANK]);
    assert_eq!(c.children[0].child_int(EC_TAG_CLIENT_REMOTE_QUEUE_RANK), 7);
    assert_eq!(
        names(&c.children[1]),
        [EC_TAG_CLIENT_AVAILABLE_PARTS, EC_TAG_CLIENT_PART_STATUS]
    );
    assert!(c.children[1]
        .child(EC_TAG_CLIENT_PART_STATUS)
        .unwrap()
        .data
        .is_empty());
    // 41 gone: left out. Back: in full.
    let back = data.clients.pop().unwrap();
    let p = st.reply(&[], &data, false);
    let ids: Vec<u64> = clients_of(&p).children.iter().map(Tag::as_int).collect();
    assert_eq!(ids, [40]);
    data.clients.push(back);
    let p = st.reply(&[], &data, false);
    let again = &clients_of(&p).children[1];
    assert_eq!(again.as_int(), 41);
    assert_eq!(again.child_str(EC_TAG_CLIENT_NAME), "peer 41");
}

/// A download's A4AF sources go as their clients' ECIDs
/// (`EC_TAG_PARTFILE_A4AF_SOURCES`), and again only when they change.
#[test]
fn a_downloads_a4af_sources_are_its_clients_ecids() {
    let mut st = UpdateState::default();
    let data = UpdateData::default();
    let mut d = download(5, vec![(0, 9)]);
    d.a4af_ids = vec![40, 41];
    let p = st.reply(std::slice::from_ref(&d), &data, false);
    let a4af = p
        .tag(EC_TAG_PARTFILE)
        .unwrap()
        .child(EC_TAG_PARTFILE_A4AF_SOURCES)
        .unwrap();
    let ids: Vec<(u16, u64)> = a4af.children.iter().map(|t| (t.name, t.as_int())).collect();
    assert_eq!(ids, [(EC_TAG_ECID, 40), (EC_TAG_ECID, 41)]);
    let p = st.reply(std::slice::from_ref(&d), &data, false);
    assert!(!p
        .tag(EC_TAG_PARTFILE)
        .unwrap()
        .has(EC_TAG_PARTFILE_A4AF_SOURCES));
    d.a4af_ids = vec![41];
    let p = st.reply(std::slice::from_ref(&d), &data, false);
    let a4af = p
        .tag(EC_TAG_PARTFILE)
        .unwrap()
        .child(EC_TAG_PARTFILE_A4AF_SOURCES)
        .unwrap();
    assert_eq!(a4af.children.len(), 1);
}

/// A shared file's availability (`CKnownFile_Encoder`): its parts bar
/// the first time, then only when it changed.
#[test]
fn a_shared_files_availability_is_sent_as_its_parts_bar() {
    let mut st = UpdateState::default();
    let mut data = UpdateData {
        shared: vec![SharedBase {
            part_frequency: vec![0, 0],
            ..shared(3)
        }],
        servers: Vec::new(),
        friends: Vec::new(),
        clients: Vec::new(),
    };
    let first = st.reply(&[], &data, false);
    let f = first.tags.iter().find(|t| t.as_int() == 3).unwrap();
    assert!(f.has(EC_TAG_PARTFILE_PART_STATUS), "the bar at first");
    let again = st.reply(&[], &data, false);
    let f = again.tags.iter().find(|t| t.as_int() == 3).unwrap();
    assert!(!f.has(EC_TAG_PARTFILE_PART_STATUS), "unchanged");
    data.shared[0].part_frequency = vec![2, 1];
    let changed = st.reply(&[], &data, false);
    let f = changed.tags.iter().find(|t| t.as_int() == 3).unwrap();
    assert!(f.has(EC_TAG_PARTFILE_PART_STATUS), "changed");
}

/// `m_AvailPartFrequency`: each part counted over the clients whose list
/// has every part, the others left out.
#[test]
fn part_frequency_counts_the_clients_with_each_part() {
    use crate::ec_shared::{part_count, part_frequency};
    let a = [true, false, true];
    let b = [true, true, true];
    let short = [true];
    let f = part_frequency([&a[..], &b[..], &short[..]], 3);
    assert_eq!(f, [2, 1, 2]);
    assert_eq!(part_count(1), 1);
    assert_eq!(part_count(9_728_000), 1);
    assert_eq!(part_count(9_728_001), 2);
}

/// The search results' union poll, diffed per connection: the first poll
/// tells every field, the next only what changed; the search ID always.
#[test]
fn the_search_union_tells_only_what_changed() {
    let union = |sources: u64| {
        Packet::new(EC_OP_SEARCH_RESULTS).with(
            Tag::int(EC_TAG_SEARCHFILE, 77)
                .with(Tag::int(EC_TAG_SEARCH_ID, 3))
                .with(Tag::string(EC_TAG_PARTFILE_NAME, "a.avi"))
                .with(Tag::int(EC_TAG_PARTFILE_SOURCE_COUNT, sources)),
        )
    };
    let mut st = crate::ec_update::UpdateState::default();
    let first = st.search_union(union(3), false);
    assert_eq!(first.tags[0].children.len(), 3);
    let same = st.search_union(union(3), false);
    let t = &same.tags[0];
    assert_eq!(t.as_int(), 77, "the result still told");
    assert_eq!(t.children.len(), 1);
    assert_eq!(t.children[0].name, EC_TAG_SEARCH_ID);
    let more = st.search_union(union(4), false);
    let names: Vec<u16> = more.tags[0].children.iter().map(|c| c.name).collect();
    assert_eq!(names, [EC_TAG_SEARCH_ID, EC_TAG_PARTFILE_SOURCE_COUNT]);
}

/// With partial search: an unchanged result is left out, a changed one
/// comes without its search ID, and a gone one is named removed.
#[test]
fn a_partial_search_union_skips_and_names_removals() {
    let result = |ecid: u64, sources: u64| {
        Tag::int(EC_TAG_SEARCHFILE, ecid)
            .with(Tag::int(EC_TAG_SEARCH_ID, 3))
            .with(Tag::int(EC_TAG_PARTFILE_SOURCE_COUNT, sources))
    };
    let union = |tags: Vec<Tag>| {
        let mut p = Packet::new(EC_OP_SEARCH_RESULTS);
        for t in tags {
            p = p.with(t);
        }
        p
    };
    let mut st = crate::ec_update::UpdateState::default();
    let first = st.search_union(union(vec![result(1, 3), result(2, 5)]), true);
    assert_eq!(first.tags.len(), 2);
    let idle = st.search_union(union(vec![result(1, 3), result(2, 5)]), true);
    assert!(idle.tags.is_empty(), "nothing changed: nothing sent");
    let next = st.search_union(union(vec![result(1, 4)]), true);
    assert_eq!(next.tags.len(), 2);
    let changed = &next.tags[0];
    assert_eq!(changed.as_int(), 1);
    let names: Vec<u16> = changed.children.iter().map(|c| c.name).collect();
    assert_eq!(names, [EC_TAG_PARTFILE_SOURCE_COUNT], "no search ID again");
    assert_eq!(
        (next.tags[1].name, next.tags[1].as_int()),
        (EC_TAG_FILE_REMOVED, 2)
    );
    // Back again: told whole, with its search ID.
    let back = st.search_union(union(vec![result(1, 4), result(2, 5)]), true);
    assert_eq!(back.tags.len(), 1);
    assert_eq!(back.tags[0].children.len(), 2);
}
