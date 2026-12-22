// SPDX-License-Identifier: GPL-2.0-or-later
//! External connections: the EC password as aMule 3.3 loads and migrates
//! it, `[ExternalConnect]`, the replies, and an EC client driving a
//! running daemon.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use ed2k_formats::amule_conf::ConfFile;
use ed2k_types::{Md4Hash, UInt128};
use remule_ec::codes::*;
use remule_ec::srp::{password_digest, Verifier};
use remule_ec::{Client, ConnectOptions, Packet, Tag};

use crate::config;
use crate::ec::{self, Control, Download, DownloadIds, KadStatus, ServerStatus, Status};
use crate::test_ports::free_port;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("remuled-ec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SECRET: &str = "5ebe2294ecd0e0f08eab7690d2a6ee69"; // md5("secret")

fn conf_text(dir: &TempDir) -> String {
    std::fs::read_to_string(dir.0.join("amule.conf")).unwrap()
}

/// Write `text` as amule.conf and load the credential from it.
fn credential(dir: &TempDir, text: &str) -> (Result<Option<Verifier>, String>, Vec<String>) {
    std::fs::write(dir.0.join("amule.conf"), text).unwrap();
    let mut conf = ConfFile::parse(text);
    let mut notes = Vec::new();
    let r = config::ec_credential(&dir.0, &mut conf, &mut notes);
    (r, notes)
}

#[test]
fn the_ec_password_is_migrated_as_amule_does() {
    let d = TempDir::new("migrate");
    // A legacy digest: a verifier for it, saved, and the digest removed.
    let text = format!("[ExternalConnect]\nAcceptExternalConnections=1\nECPassword={SECRET}\n");
    let (v, notes) = credential(&d, &text);
    let v = v.unwrap().unwrap();
    assert!(v.matches(SECRET));
    assert!(notes.is_empty(), "{notes:?}");
    let saved = conf_text(&d);
    assert!(!saved.contains("ECPassword="), "{saved}");
    assert!(
        saved.contains(&format!("ECPasswordVerifier={}", v.encode())),
        "{saved}"
    );
    assert!(saved.contains("AcceptExternalConnections=1"), "{saved}");
    // Loaded again: the same verifier, the file untouched.
    let (again, _) = credential(&d, &saved);
    assert_eq!(again.unwrap().unwrap(), v);
    assert_eq!(conf_text(&d), saved);

    // A downgraded core left the key empty: cleaned, the verifier kept.
    let (r, _) = credential(&d, &format!("{saved}ECPassword=\n"));
    assert_eq!(r.unwrap().unwrap(), v);
    assert_eq!(conf_text(&d), saved);
    // ... or changed the password there: the newer one wins, with a note.
    let other = password_digest("other");
    let (r, notes) = credential(&d, &format!("{saved}ECPassword={other}\n"));
    let w = r.unwrap().unwrap();
    assert!(w.matches(&other) && !w.matches(SECRET));
    assert!(
        notes[0].starts_with("Migrating a changed legacy ECPassword"),
        "{notes:?}"
    );
    assert!(!conf_text(&d).contains("ECPassword="));
    // ... or kept the same one: nothing changes but the cleanup.
    let (r, notes) = credential(&d, &format!("{saved}ECPassword={SECRET}\n"));
    assert_eq!(r.unwrap().unwrap(), v);
    assert!(notes.is_empty());

    // No password at all.
    let (r, _) = credential(&d, "[ExternalConnect]\nAcceptExternalConnections=1\n");
    assert_eq!(r.unwrap(), None);
    // The empty password's digest, or junk, is refused and left alone.
    let empty = password_digest("");
    for bad in [empty.as_str(), "nothex"] {
        let text = format!("[ExternalConnect]\nECPassword={bad}\n");
        let (r, _) = credential(&d, &text);
        assert!(r.unwrap_err().starts_with("ECPassword contains an invalid"));
        assert_eq!(conf_text(&d), text);
    }
    // A bad verifier never falls back to the digest.
    let text = format!("[ExternalConnect]\nECPasswordVerifier=v1:junk\nECPassword={SECRET}\n");
    let (r, _) = credential(&d, &text);
    assert_eq!(
        r.unwrap_err(),
        "Invalid or unsupported ECPasswordVerifier; refusing external connections."
    );
    assert_eq!(conf_text(&d), text);
}

#[test]
fn external_connect_is_read_as_amule_reads_it() {
    let d = TempDir::new("settings");
    let load = |text: &str| {
        std::fs::write(
            d.0.join("amule.conf"),
            format!("[eMule]\nConnectToKad=0\nConnectToED2K=0\n{text}"),
        )
        .unwrap();
        config::load(&d.0).unwrap()
    };
    let l = load("");
    assert!(l.client.ec.is_none());
    assert!(l
        .info
        .contains(&"External connections disabled in config file".to_string()));
    let l = load("[ExternalConnect]\nAcceptExternalConnections=1\n");
    assert!(l.client.ec.is_none());
    assert!(l
        .notes
        .contains(&"External connections disabled due to empty password!".to_string()));
    let l = load(&format!(
        "[ExternalConnect]\nAcceptExternalConnections=1\nECAddress=\nECPort=4999\n\
         ECPassword={SECRET}\nAuthFailureThreshold=3\nAuthLockoutSeconds=60\n\
         ECNetworkInterface= lo \n"
    ));
    let ec = l.client.ec.unwrap();
    assert_eq!(ec.addr, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 4999));
    assert_eq!(ec.interface.as_deref(), Some("lo"));
    assert_eq!(
        (
            ec.limits.window_seconds,
            ec.limits.threshold,
            ec.limits.lockout_seconds
        ),
        (60, 3, 60)
    );
    let v = ec.credentials.password.unwrap();
    assert!(v.matches(SECRET));
    // A verifier, at aMule's default address.
    let l = load(&format!(
        "[ExternalConnect]\nAcceptExternalConnections=1\nECPasswordVerifier={}\n",
        v.encode()
    ));
    assert_eq!(l.client.ec.as_ref().unwrap().credentials.password, Some(v));
    assert_eq!(
        l.client.ec.as_ref().unwrap().interface,
        None,
        "any by default"
    );
    assert_eq!(
        l.client.ec.unwrap().addr,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4712)
    );
}

fn busy() -> Status {
    Status {
        ipv6: Some((10, Some("2a00:1::5".parse().unwrap()))),
        only_uploading_clients: false,
        media_available: false,
        ed2k_enabled: true,
        kad_enabled: true,
        server: Some(ServerStatus {
            ecid: 77,
            addr: Some(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 4661)),
            name: "Big Server".into(),
            description: "the one".into(),
            version: String::new(),
            users: 1000,
            files: 50_000,
            tcp_flags: 0x19,
        }),
        connecting: false,
        ed2k_id: 2_241_576,
        ed2k_since: Some(1_700_000_000),
        kad: Some(KadStatus {
            connected: true,
            firewalled: true,
            udp_firewalled: true,
            id: UInt128::new(0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10),
            public_ip: Ipv4Addr::new(5, 6, 7, 8),
            users: 123_456,
            files: 13_333_248,
            nodes: 147,
            since: Some(1_700_000_010),
            indexed: Some([11, 22, 3, 4]),
            distribution: None,
        }),
        ul_speed: 2048,
        dl_speed: 4096,
        ul_limit: 100 * 1024,
        dl_limit: 0,
        session_sent: 10,
        session_received: 20,
        total_sent: 2900,
        total_received: 20,
        uptime: 3600,
        shared_files: 7,
        connections: 3,
        sources: 9,
        source_origins: Vec::new(),
        sources_gained_origin: 0,
        source_exchange: Default::default(),
        ipv6_stats: Default::default(),
        source_routes: Default::default(),
        kad_pointer: Default::default(),
        traffic_up: Default::default(),
        traffic_down: Default::default(),
        upload_queue: 0,
        banned: 0,
        kad_receiver_keys: Default::default(),
        buddy: Default::default(),
        overhead: Default::default(),
        overhead_rate: (0, 0),
        downloads: Vec::new(),
        uploads: Vec::new(),
        waiting_clients: Vec::new(),
        source_clients: Vec::new(),
        applied: 0,
        temp_free: Some(5_000_000_000),
        incoming_free: None,
    }
}

fn kids(t: &Tag) -> Vec<u16> {
    t.children.iter().map(|c| c.name).collect()
}

#[test]
fn the_connection_state_is_told_as_amule_tells_it() {
    let s = busy();
    let t = ec::connstate_tag(&s, EC_DETAIL_CMD);
    // eD2k connected, Kad connected, firewalled, running.
    assert_eq!(t.as_int(), 0x01 | 0x04 | 0x08 | 0x10);
    assert_eq!(
        kids(&t),
        [
            EC_TAG_NETWORKS_ENABLED,
            EC_TAG_SERVER,
            EC_TAG_ED2K_ID,
            EC_TAG_ED2K_CONNECTED_SINCE,
            EC_TAG_CLIENT_ID,
            EC_TAG_KAD_ID,
            EC_TAG_KAD_CONNECTED_SINCE,
            EC_TAG_IPV6_STATE,
            EC_TAG_IPV6_PUBLIC_IP
        ]
    );
    // Our IPv6: Unverified, and the address chosen.
    assert_eq!(t.child_int(EC_TAG_IPV6_STATE), 10);
    assert_eq!(
        t.child(EC_TAG_IPV6_PUBLIC_IP).unwrap().as_str(),
        "2a00:1::5"
    );
    assert_eq!(t.child_int(EC_TAG_NETWORKS_ENABLED), 3);
    let server = t.child(EC_TAG_SERVER).unwrap();
    assert_eq!(server.as_ipv4(), Some(([1, 2, 3, 4], 4661)));
    // amulecmd's detail: the name only.
    assert_eq!(kids(server), [EC_TAG_SERVER_NAME]);
    assert_eq!(server.child_str(EC_TAG_SERVER_NAME), "Big Server");
    // Firewalled on Kad: the eD2k LowID is our ID.
    assert_eq!(t.child_int(EC_TAG_CLIENT_ID), 2_241_576);
    let kad_id = t.child(EC_TAG_KAD_ID).unwrap();
    assert_eq!(kad_id.ty, EC_TAGTYPE_UINT128);
    assert_eq!(kad_id.data[0..2], [0x01, 0x02]);
    // The GUI's detail: the whole server.
    let full = ec::connstate_tag(&s, EC_DETAIL_FULL);
    assert_eq!(
        kids(full.child(EC_TAG_SERVER).unwrap()),
        [
            EC_TAG_SERVER_DESC,
            EC_TAG_SERVER_USERS,
            EC_TAG_SERVER_FILES,
            EC_TAG_SERVER_TCP_FLAGS,
            EC_TAG_SERVER_NAME
        ]
    );

    // Reachable on Kad: Kad's IP is our ID.
    let mut open = busy();
    open.kad.as_mut().unwrap().firewalled = false;
    assert_eq!(open.client_id(), u32::from_le_bytes([5, 6, 7, 8]));
    // Only Kad, firewalled: 1. Nothing: 0, and while connecting the eD2k
    // ID says so.
    let mut kad_only = busy();
    kad_only.server = None;
    assert_eq!(kad_only.client_id(), 1);
    let idle = Status {
        connecting: true,
        ..Default::default()
    };
    let t = ec::connstate_tag(&idle, EC_DETAIL_CMD);
    assert_eq!(t.as_int(), 0x02);
    assert_eq!(t.child_int(EC_TAG_ED2K_ID), 0xFFFF_FFFF);
    assert_eq!(t.child_int(EC_TAG_CLIENT_ID), 0);
    assert!(!t.has(EC_TAG_KAD_ID));
}

#[test]
fn statistics_follow_the_detail_level() {
    let s = busy();
    let cmd = ec::stats_reply(&s, EC_DETAIL_CMD);
    assert_eq!(cmd.opcode, EC_OP_STATS);
    let get = |p: &Packet, n: u16| p.tag(n).map(Tag::as_int);
    assert_eq!(get(&cmd, EC_TAG_STATS_UL_SPEED), Some(2048));
    assert_eq!(get(&cmd, EC_TAG_STATS_DL_SPEED), Some(4096));
    assert_eq!(get(&cmd, EC_TAG_STATS_UL_SPEED_LIMIT), Some(100 * 1024));
    assert_eq!(get(&cmd, EC_TAG_STATS_ED2K_USERS), Some(1000));
    assert_eq!(get(&cmd, EC_TAG_STATS_KAD_USERS), Some(123_456));
    assert_eq!(get(&cmd, EC_TAG_STATS_KAD_NODES), Some(147));
    assert_eq!(get(&cmd, EC_TAG_STATS_KAD_FILES), Some(13_333_248));
    assert_eq!(
        get(&cmd, EC_TAG_STATS_KAD_IP_ADDRESS),
        Some(u32::from_le_bytes([5, 6, 7, 8]).into())
    );
    // The UDP firewall test's answer (`IsFirewalledUDP(true)`).
    assert_eq!(get(&cmd, EC_TAG_STATS_KAD_FIREWALLED_UDP), Some(1));
    let mut open = busy();
    open.kad.as_mut().unwrap().udp_firewalled = false;
    let p = ec::stats_reply(&open, EC_DETAIL_CMD);
    assert_eq!(get(&p, EC_TAG_STATS_KAD_FIREWALLED_UDP), Some(0));
    // The index's totals, as `CIndexed` keeps them.
    assert_eq!(get(&cmd, EC_TAG_STATS_KAD_INDEXED_SOURCES), Some(11));
    assert_eq!(get(&cmd, EC_TAG_STATS_KAD_INDEXED_KEYWORDS), Some(22));
    assert_eq!(get(&cmd, EC_TAG_STATS_KAD_INDEXED_NOTES), Some(3));
    assert_eq!(get(&cmd, EC_TAG_STATS_KAD_INDEXED_LOAD), Some(4));
    // Before the node runs: none.
    let mut idle = busy();
    idle.kad.as_mut().unwrap().indexed = None;
    let p = ec::stats_reply(&idle, EC_DETAIL_CMD);
    assert_eq!(get(&p, EC_TAG_STATS_KAD_INDEXED_SOURCES), None);
    // The session and totals only at the GUI's levels.
    assert_eq!(get(&cmd, EC_TAG_STATS_UPTIME_SECONDS), None);
    let full = ec::stats_reply(&s, EC_DETAIL_FULL);
    assert_eq!(get(&full, EC_TAG_STATS_UPTIME_SECONDS), Some(3600));
    assert_eq!(get(&full, EC_TAG_STATS_TOTAL_SENT_BYTES), Some(2900));
    assert_eq!(get(&full, EC_TAG_STATS_SHARED_FILE_COUNT), Some(7));
    // The free space told when known, left out when not.
    assert_eq!(
        get(&full, EC_TAG_STATS_TEMP_FREE_SPACE),
        Some(5_000_000_000)
    );
    assert_eq!(get(&full, EC_TAG_STATS_INCOMING_FREE_SPACE), None);
    assert_eq!(get(&cmd, EC_TAG_STATS_TEMP_FREE_SPACE), None);
    assert_eq!(get(&full, EC_TAG_STATS_UL_SPEED), Some(2048));
    // UPDATE: nothing but the connection state; it always comes last.
    let upd = ec::stats_reply(&s, EC_DETAIL_UPDATE);
    assert_eq!(upd.tags.len(), 1);
    for p in [cmd, full, upd] {
        assert_eq!(p.tags.last().unwrap().name, EC_TAG_CONNSTATE);
    }
    // Kad not connected: no Kad block.
    let mut off = busy();
    off.kad = None;
    let p = ec::stats_reply(&off, EC_DETAIL_CMD);
    assert_eq!(get(&p, EC_TAG_STATS_KAD_IP_ADDRESS), None);
}

/// `answer` with a client that does what it is told: links are taken
/// unless they say "bad", file commands succeed unless they are for 0xEE..
async fn ask(req: Packet, s: &Status, shutting_down: bool) -> (Packet, bool, Vec<String>) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let client = tokio::spawn(async move {
        let mut seen = Vec::new();
        while let Some(c) = rx.recv().await {
            match c {
                Control::Shutdown => seen.push("shutdown".to_string()),
                Control::AddLink { link, reply, .. } => {
                    let _ = reply.send(!link.contains("bad"));
                    seen.push(format!("link {link}"));
                }
                Control::File { file, op, reply } => {
                    let _ = reply.send(if file == Md4Hash([0xEE; 16]) {
                        Err("disk full".into())
                    } else {
                        Ok(())
                    });
                    seen.push(format!("{op:?} {file}"));
                }
                Control::Search { req, .. } => seen.push(format!("search {:#x}", req.opcode)),
                Control::Servers { request, reply } => {
                    let _ = reply.send(Packet::new(EC_OP_NOOP));
                    seen.push(format!("servers {:#x}", request.opcode));
                }
                Control::Shared(_) => seen.push("shared".to_string()),
                Control::KadNotes(h) => seen.push(format!("kad notes {h}")),
                Control::Upnp(on) => seen.push(format!("upnp {on}")),
                Control::Proxy(p) => seen.push(format!(
                    "proxy {}",
                    p.map_or("none".to_owned(), |p| format!("{}:{}", p.host, p.port))
                )),
                Control::Update(reply) => {
                    let _ = reply.send(Default::default());
                    seen.push("update".to_string());
                }
                Control::StatsTree(reply) => {
                    let _ = reply.send(Default::default());
                    seen.push("stats tree".to_string());
                }
                Control::IpFilterReload => seen.push("ipfilter reload".to_string()),
                Control::MediaRefresh { hashes, reply } => {
                    seen.push(format!("media refresh {}", hashes.len()));
                    // A file of 0xEE is no media file; all is three.
                    let n = match hashes.as_slice() {
                        [] => 3,
                        [h] if h.0 == [0xEE; 16] => 0,
                        h => h.len() as u32,
                    };
                    let _ = reply.send(n);
                }
                Control::Ban { ip, ban } => {
                    seen.push(format!("{} {ip}", if ban { "ban" } else { "unban" }))
                }
                Control::ReverifyDays(d) => seen.push(format!("reverify {d}")),
                Control::Nick(n) => seen.push(format!("nick {n}")),
                Control::Incoming(d) => seen.push(format!("incoming {}", d.display())),
                Control::CategoryDirs(d) => seen.push(format!("category dirs {d:?}")),
                Control::Switches(s) => seen.push(format!("switches {s:?}")),
                Control::Tuning(t) => seen.push(format!("tuning {t:?}")),
                Control::IpFilterSettings(f) => seen.push(format!("ipfilter settings {f:?}")),
                Control::Networks { ed2k, kad, .. } => seen.push(format!("networks {ed2k} {kad}")),
                Control::Ports { tcp, udp, reply } => {
                    seen.push(format!("ports {tcp} {udp}"));
                    let _ = reply.send(Ok(()));
                }
                Control::Limits { up_kbps, down_kbps } => {
                    seen.push(format!("limits {up_kbps}/{down_kbps}"))
                }
                Control::KadLookups(reply) => {
                    let _ = reply.send(Vec::new());
                    seen.push("kad lookups".to_string());
                }
                Control::ClientHistory(reply) => {
                    let _ = reply.send(Vec::new());
                    seen.push("client history".to_string());
                }
                Control::Chat { req, reply, .. } => {
                    let _ = reply.send(Packet::new(EC_OP_NOOP));
                    seen.push(format!("chat {:#x}", req.opcode));
                }
                Control::Friend { req, reply, .. } => {
                    let _ = reply.send(Packet::new(EC_OP_NOOP));
                    seen.push(format!("friend {:#x}", req.opcode));
                }
                Control::CategoryRemoved(c, done) => {
                    let _ = done.send(());
                    seen.push(format!("category removed {c}"));
                }
                Control::IpFilterUpdate(url) => seen.push(format!("ipfilter update {url}")),
                Control::NodesUpdate(url) => seen.push(format!("nodes update {url}")),
            }
        }
        seen
    });
    // aMule's default for media metadata: on.
    let mut store = crate::prefs::PrefStore::default();
    store.set_media_enabled(true);
    let prefs = std::sync::Mutex::new(store);
    let history = std::sync::Mutex::new(crate::graphs::History::new());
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
    let (r, stops) = ec::answer(&req, s, shutting_down, &tx, &mut cv).await;
    drop(tx);
    (r, stops, client.await.unwrap())
}

#[tokio::test]
async fn requests_are_answered_as_process_request2_does() {
    let s = busy();
    let (r, stops, seen) = ask(Packet::new(EC_OP_SHUTDOWN), &s, false).await;
    assert_eq!((r.opcode, stops), (EC_OP_NOOP, true));
    assert_eq!(seen, ["shutdown"]);
    let (r, stops, seen) = ask(Packet::new(EC_OP_SHUTDOWN), &s, true).await;
    assert_eq!((r.opcode, stops), (EC_OP_FAILED, false));
    assert!(seen.is_empty());
    assert_eq!(r.message().unwrap(), "Already shutting down.");
    // No detail level: FULL.
    let (r, ..) = ask(Packet::new(EC_OP_STAT_REQ), &s, false).await;
    assert!(r.tag(EC_TAG_STATS_UPTIME_SECONDS).is_some());
    let (r, ..) = ask(
        Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD),
        &s,
        false,
    )
    .await;
    assert_eq!(r.opcode, EC_OP_MISC_DATA);
    assert_eq!(r.tags[0].name, EC_TAG_CONNSTATE);
    // The Kad buddy counters, only when asked for.
    let (r, ..) = ask(Packet::new(EC_OP_STAT_REQ), &s, false).await;
    assert!(r.tag(EC_TAG_KAD_BUDDY).is_none());
    let (r, ..) = ask(
        Packet::new(EC_OP_STAT_REQ).with(Tag::empty(EC_TAG_KAD_BUDDY)),
        &s,
        false,
    )
    .await;
    // With the rendezvous and direct NAT-T counters (aMule-org #2765).
    assert_eq!(r.tag(EC_TAG_KAD_BUDDY).unwrap().children.len(), 46 + 24);
    // The contact distribution, only when asked for: empty before the
    // routing table is told, then as encoded.
    assert!(r.tag(EC_TAG_STATS_KAD_DISTRIBUTION).is_none());
    let dist = || Packet::new(EC_OP_STAT_REQ).with(Tag::empty(EC_TAG_STATS_KAD_DISTRIBUTION));
    let (r, ..) = ask(dist(), &s, false).await;
    assert_eq!(
        r.tag(EC_TAG_STATS_KAD_DISTRIBUTION).unwrap().data,
        ed2k_kad::distribution::Distribution::default().encode()
    );
    let mut d = ed2k_kad::distribution::Distribution::default();
    d.add(0x8000_0000, true);
    d.subnets = 1;
    d.local_id = Some(7);
    let mut told = busy();
    told.kad.as_mut().unwrap().distribution = Some(d.encode());
    let (r, ..) = ask(dist(), &told, false).await;
    let got = &r.tag(EC_TAG_STATS_KAD_DISTRIBUTION).unwrap().data;
    assert_eq!(ed2k_kad::distribution::Distribution::decode(got), Some(d));
    // The IP filter: reloaded; updated from the URL given, or from the
    // configured one (none here: nothing to fetch).
    let (r, _, seen) = ask(Packet::new(EC_OP_IPFILTER_RELOAD), &s, false).await;
    assert_eq!(
        (r.opcode, seen),
        (EC_OP_NOOP, vec!["ipfilter reload".to_string()])
    );
    let (r, _, seen) = ask(
        Packet::new(EC_OP_IPFILTER_UPDATE)
            .with(Tag::string(EC_TAG_STRING, "http://x/ipfilter.dat")),
        &s,
        false,
    )
    .await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(seen, ["ipfilter update http://x/ipfilter.dat"]);
    let (_, _, seen) = ask(
        Packet::new(EC_OP_IPFILTER_UPDATE).with(Tag::string(EC_TAG_STRING, "")),
        &s,
        false,
    )
    .await;
    assert!(seen.is_empty());
    // Chat goes to the client, which keeps the sessions.
    let (r, _, seen) = ask(Packet::new(EC_OP_GET_CHAT_SESSIONS), &s, false).await;
    assert_eq!(
        (r.opcode, seen),
        (EC_OP_NOOP, vec!["chat 0x63".to_string()])
    );
    let (r, ..) = ask(Packet::new(0x7F), &s, false).await;
    assert_eq!(r.opcode, EC_OP_FAILED);
    assert_eq!(
        r.message().unwrap(),
        "Invalid opcode (wrong protocol version?)"
    );
}

fn download(ecid: u32, hash: u8, status: u8) -> Download {
    Download {
        ecid,
        hash: Md4Hash([hash; 16]),
        name: format!("file {hash}.iso"),
        size: 10_000_000,
        completed: 2_500_000,
        transferred: 2_600_000,
        sources: 5,
        not_current: 3,
        transferring: 0,
        status,
        stopped: false,
        speed: 0,
        part_met_id: 7,
        dir: "/tmp/Temp".into(),
        priority: 11,
        up_priority: 12,
        category: 0,
        last_seen_complete: 0,
        lost_to_corruption: 0,
        saved_by_ich: 0,
        comments: Vec::new(),
        kad_comment_searching: false,
        gained_by_compression: 0,
        last_received: 1_700_000_500,
        dl_active_time: 3_600,
        available_parts: 2,
        gaps: Vec::new(),
        requested: Vec::new(),
        part_frequency: Vec::new(),
        source_names: Vec::new(),
        a4af: 0,
        a4af_auto: false,
        a4af_ids: Vec::new(),
    }
}

#[test]
fn downloads_are_told_as_cec_partfile_tag_tells_them() {
    let d = download(3, 0xAB, ec::ps::EMPTY);
    let cmd = ec::partfile_tag(&d, EC_DETAIL_CMD);
    assert_eq!((cmd.name, cmd.as_int()), (EC_TAG_PARTFILE, 3));
    // What amulecmd's `show dl` reads.
    assert_eq!(
        cmd.child(EC_TAG_PARTFILE_HASH).unwrap().as_hash(),
        Some([0xAB; 16])
    );
    assert_eq!(cmd.child_str(EC_TAG_PARTFILE_NAME), "file 171.iso");
    assert_eq!(cmd.child_int(EC_TAG_PARTFILE_SIZE_FULL), 10_000_000);
    assert_eq!(cmd.child_int(EC_TAG_PARTFILE_SIZE_DONE), 2_500_000);
    assert_eq!(cmd.child_int(EC_TAG_PARTFILE_SIZE_XFER), 2_600_000);
    assert_eq!(cmd.child_int(EC_TAG_PARTFILE_SOURCE_COUNT), 5);
    assert_eq!(cmd.child_int(EC_TAG_PARTFILE_SOURCE_COUNT_NOT_CURRENT), 3);
    assert_eq!(cmd.child_int(EC_TAG_PARTFILE_STATUS), 1);
    assert_eq!(cmd.child_int(EC_TAG_PARTFILE_PRIO), 11);
    assert_eq!(cmd.child_int(EC_TAG_KNOWNFILE_PRIO), 12);
    assert_eq!(cmd.child_int(EC_TAG_PARTFILE_PARTMETID), 7);
    assert_eq!(cmd.child_str(EC_TAG_KNOWNFILE_FILENAME), "007.part");
    assert_eq!(cmd.child_str(EC_TAG_KNOWNFILE_PATH), "/tmp/Temp");
    // The name as `CPath::Cleanup(false)` writes it: spaces as %20.
    assert_eq!(
        cmd.child_str(EC_TAG_PARTFILE_ED2K_LINK),
        format!("ed2k://|file|file%20171.iso|10000000|{}|/", "AB".repeat(16))
    );
    // UPDATE: no names, no sizes unless it is transferring, no met ID.
    let upd = ec::partfile_tag(&d, EC_DETAIL_UPDATE);
    for gone in [
        EC_TAG_PARTFILE_NAME,
        EC_TAG_PARTFILE_HASH,
        EC_TAG_PARTFILE_SIZE_DONE,
        EC_TAG_PARTFILE_PARTMETID,
    ] {
        assert!(!upd.has(gone), "{gone:#x}");
    }
    assert!(upd.has(EC_TAG_PARTFILE_STATUS));
    let busy = Download {
        transferring: 2,
        speed: 4096,
        gained_by_compression: 7_777,
        ..d.clone()
    };
    let upd = ec::partfile_tag(&busy, EC_DETAIL_UPDATE);
    assert_eq!(upd.child_int(EC_TAG_PARTFILE_SPEED), 4096);
    // The sources' comments, four children each, even in an update; ICH's
    // count of parts saved.
    let rated = Download {
        comments: vec![remule_core::download_queue::FileRating {
            user_name: "bob".into(),
            file_name: "f.iso".into(),
            rating: 4,
            comment: "great".into(),
        }],
        saved_by_ich: 2,
        ..d.clone()
    };
    let upd = ec::partfile_tag(&rated, EC_DETAIL_UPDATE);
    let c = upd.child(EC_TAG_PARTFILE_COMMENTS).unwrap();
    assert_eq!(c.children.len(), 4);
    assert_eq!(c.children[0].as_str(), "bob");
    assert_eq!(c.children[2].as_int(), 4);
    assert_eq!(c.children[3].as_str(), "great");
    assert_eq!(upd.child_int(EC_TAG_PARTFILE_SAVED_ICH), 2);
    // What compressed blocks saved (`GetGainDueToCompression`).
    let full = ec::partfile_tag(&busy, EC_DETAIL_FULL);
    assert_eq!(full.child_int(EC_TAG_PARTFILE_GAINED_COMPRESSION), 7_777);
    // When data last came in, the time spent downloading, the parts some
    // source has; the speed in KiB/s.
    assert_eq!(full.child_int(EC_TAG_PARTFILE_LAST_RECV), 1_700_000_500);
    assert_eq!(full.child_int(EC_TAG_PARTFILE_DOWNLOAD_ACTIVE), 3_600);
    assert_eq!(full.child_int(EC_TAG_PARTFILE_AVAILABLE_PARTS), 2);
    assert_eq!(
        full.child(EC_TAG_PARTFILE_SPEED_SMOOTHED)
            .unwrap()
            .as_double(),
        4.0
    );

    // The queue: all of them, or those asked for by ECID.
    let s = Status {
        downloads: vec![download(1, 1, 0), download(2, 2, 0), download(3, 3, 0)],
        ..Default::default()
    };
    let all = ec::download_queue_reply(&Packet::new(EC_OP_GET_DLOAD_QUEUE), &s);
    assert_eq!((all.opcode, all.tags.len()), (EC_OP_DLOAD_QUEUE, 3));
    let some = ec::download_queue_reply(
        &Packet::new(EC_OP_GET_DLOAD_QUEUE)
            .with(Tag::int(EC_TAG_PARTFILE, 3))
            .with(Tag::int(EC_TAG_PARTFILE, 1)),
        &s,
    );
    let ids: Vec<u64> = some.tags.iter().map(Tag::as_int).collect();
    assert_eq!(ids, [1, 3]);
}

#[test]
fn download_ids_and_speeds_last_while_the_download_does() {
    use remule_core::download_queue::FileProgress;
    use remule_core::part_file::Status as S;
    let p = |hash: u8, transferred: u64, status: S, paused: bool, done: bool| FileProgress {
        hash: Md4Hash([hash; 16]),
        name: "x".into(),
        size: 100,
        completed: 0,
        sources: 0,
        queued: 0,
        connected: 0,
        downloading: 0,
        done,
        paused,
        stopped: paused,
        insufficient: false,
        status,
        transferred,
        part_met_name: "012.part".into(),
        priority: 1,
        auto_priority: true,
        up_priority: 2,
        auto_up_priority: false,
        category: 0,
        last_seen_complete: 0,
        lost_to_corruption: 0,
        saved_by_ich: 0,
        comments: Vec::new(),
        kad_comment_searching: false,
        gained_by_compression: 0,
        last_changed: 0,
        dl_active_time: 0,
        gaps: Vec::new(),
        requested: Vec::new(),
        part_frequency: Vec::new(),
        source_names: Vec::new(),
        a4af: 0,
        a4af_auto: false,
    };
    let mut ids = DownloadIds::default();
    let temp = std::path::Path::new("T");
    let v = ids.view(
        &[
            p(1, 0, S::Empty, false, false),
            p(2, 50, S::Ready, true, false),
        ],
        temp,
    );
    // One counter for every ECID in the process: distinct, never 0.
    let (one, two) = (v[0].ecid, v[1].ecid);
    assert!(one != 0 && two != 0 && one != two);
    assert_eq!((v[0].status, v[1].status), (ec::ps::EMPTY, ec::ps::PAUSED));
    assert_eq!(
        (v[0].priority, v[0].up_priority, v[0].part_met_id),
        (11, 2, 12)
    );
    assert_eq!(v[1].speed, 0, "no speed on first sight");
    // A second later: the bytes since are the speed; IDs stay.
    let v = ids.view(
        &[
            p(1, 3000, S::Ready, false, false),
            p(2, 50, S::Ready, true, false),
        ],
        temp,
    );
    assert_eq!(
        (v[0].ecid, v[0].speed, v[0].status),
        (one, 3000, ec::ps::READY)
    );
    // Paused for want of disk space: `PS_INSUFFICIENT`.
    let short = FileProgress {
        insufficient: true,
        ..p(2, 50, S::Ready, true, false)
    };
    let v = ids.view(&[short], temp);
    assert_eq!(v[0].status, ec::ps::INSUFFICIENT);
    // Gone, and back: a new ID. Finished: complete.
    let v = ids.view(&[p(2, 50, S::Complete, false, true)], temp);
    assert_eq!((v[0].ecid, v[0].status), (two, ec::ps::COMPLETE));
    let v = ids.view(&[p(1, 0, S::Empty, false, false)], temp);
    assert!(v[0].ecid != one && v[0].ecid != two);
    // `GetNotCurrentSourcesCount`: neither queued nor sending.
    let mut busy = p(1, 3000, S::Ready, false, false);
    (busy.sources, busy.queued, busy.downloading) = (7, 2, 1);
    let v = ids.view(&[busy], temp);
    assert_eq!((v[0].sources, v[0].not_current), (7, 4));
}

/// `EC_OP_RENAME_FILE`: a download in progress is renamed by the
/// downloader, with aMule's refusals; anything else is a shared file's.
#[tokio::test]
async fn a_download_is_renamed_as_rename_file_renames_it() {
    let s = Status {
        downloads: vec![
            download(1, 1, ec::ps::EMPTY),
            download(2, 2, ec::ps::COMPLETE),
            download(3, 3, ec::ps::COMPLETING),
            download(4, 0xEE, ec::ps::READY),
        ],
        ..Default::default()
    };
    let rename = |b: u8, name: &str| {
        Packet::new(EC_OP_RENAME_FILE)
            .with(Tag::hash(EC_TAG_KNOWNFILE, [b; 16]))
            .with(Tag::string(EC_TAG_PARTFILE_NAME, name))
    };
    let (r, _, seen) = ask(rename(1, "new name.iso"), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(
        seen,
        [format!("Rename(\"new name.iso\") {}", "01".repeat(16))]
    );
    for (b, name, why) in [
        (1, "", "Invalid file name."),
        (1, "../out.iso", "Unable to rename file."),
        (1, "dir/out.iso", "Unable to rename file."),
        (3, "x.iso", "Unable to rename file."),
    ] {
        let (r, _, seen) = ask(rename(b, name), &s, false).await;
        assert_eq!(
            (r.opcode, r.message().unwrap().as_str()),
            (EC_OP_FAILED, why)
        );
        assert!(seen.is_empty(), "{name}: nothing forwarded");
    }
    // The downloader's own refusal is the reply.
    let (r, ..) = ask(rename(0xEE, "x.iso"), &s, false).await;
    assert_eq!(r.message().unwrap(), "disk full");
    // A complete download, or no download: a shared file's rename.
    for b in [2, 9] {
        let (_, _, seen) = ask(rename(b, "x.iso"), &s, false).await;
        assert_eq!(seen, ["shared"]);
    }
    // `EC_OP_SHARED_FILE_SEARCH_KAD_NOTES`: answered at once, the lookup
    // handed to the client; without a file hash, nothing.
    let (r, _, seen) = ask(
        Packet::new(EC_OP_SHARED_FILE_SEARCH_KAD_NOTES).with(Tag::hash(EC_TAG_KNOWNFILE, [1; 16])),
        &s,
        false,
    )
    .await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(seen, [format!("kad notes {}", "01".repeat(16))]);
    let (r, _, seen) = ask(Packet::new(EC_OP_SHARED_FILE_SEARCH_KAD_NOTES), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert!(seen.is_empty());
}

#[tokio::test]
async fn partfile_commands_check_their_targets() {
    let s = Status {
        downloads: vec![
            download(1, 1, ec::ps::EMPTY),
            download(2, 2, ec::ps::COMPLETE),
            download(3, 0xEE, ec::ps::READY),
        ],
        ..Default::default()
    };
    let cmd = |op: u8, tags: Vec<Tag>| {
        let mut p = Packet::new(op);
        p.tags = tags;
        p
    };
    let h = |b: u8| Tag::hash(EC_TAG_PARTFILE, [b; 16]);
    // Each named file, in order.
    let (r, _, seen) = ask(cmd(EC_OP_PARTFILE_PAUSE, vec![h(1)]), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(seen, [format!("Pause {}", "01".repeat(16))]);
    let (r, _, seen) = ask(cmd(EC_OP_PARTFILE_RESUME, vec![h(1), h(2)]), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(seen.len(), 2);
    // The A4AF commands: swap here, swap away, flip auto, set auto.
    let one = "01".repeat(16);
    for (op, tags, want) in [
        (
            EC_OP_PARTFILE_SWAP_A4AF_THIS,
            vec![h(1)],
            format!("SwapA4afHere {one}"),
        ),
        (
            EC_OP_PARTFILE_SWAP_A4AF_OTHERS,
            vec![h(1)],
            format!("SwapA4afOthers {one}"),
        ),
        (
            EC_OP_PARTFILE_SWAP_A4AF_THIS_AUTO,
            vec![h(1)],
            format!("A4afAuto(None) {one}"),
        ),
        (
            EC_OP_PARTFILE_SET_A4AF_AUTO,
            vec![h(1).with(Tag::int(EC_TAG_PARTFILE_A4AFAUTO, 1))],
            format!("A4afAuto(Some(true)) {one}"),
        ),
        (
            EC_OP_PARTFILE_SET_A4AF_AUTO,
            vec![h(1).with(Tag::int(EC_TAG_PARTFILE_A4AFAUTO, 0))],
            format!("A4afAuto(Some(false)) {one}"),
        ),
    ] {
        let (r, _, seen) = ask(cmd(op, tags), &s, false).await;
        assert_eq!(r.opcode, EC_OP_NOOP);
        assert_eq!(seen, [want]);
    }
    // Not a hash, or an unknown one: stop there.
    let (r, _, seen) = ask(
        cmd(EC_OP_PARTFILE_STOP, vec![Tag::int(EC_TAG_PARTFILE, 1)]),
        &s,
        false,
    )
    .await;
    assert_eq!(r.message().unwrap(), "Invalid partfile command target.");
    assert!(seen.is_empty());
    let (r, _, seen) = ask(cmd(EC_OP_PARTFILE_STOP, vec![h(9), h(1)]), &s, false).await;
    assert_eq!(
        r.message().unwrap(),
        format!("FileHash not found: {}", "09".repeat(16))
    );
    assert!(seen.is_empty());
    // An ECID that does not match: the GUI's view is stale.
    let (r, ..) = ask(
        cmd(
            EC_OP_PARTFILE_PAUSE,
            vec![h(1).with(Tag::int(EC_TAG_ECID, 2))],
        ),
        &s,
        false,
    )
    .await;
    assert_eq!(
        r.message().unwrap(),
        "The selected download has changed. Refresh and try again."
    );
    // Cancelling: a finished one is skipped (and said), the rest go on.
    let (r, _, seen) = ask(cmd(EC_OP_PARTFILE_DELETE, vec![h(2), h(1)]), &s, false).await;
    assert_eq!(
        r.message().unwrap(),
        "Cannot cancel a hashing or finished download: file 2.iso"
    );
    assert_eq!(seen, [format!("Delete {}", "01".repeat(16))]);
    // ... with the name and folder the client saw, if it says them.
    let (r, _, seen) = ask(
        cmd(
            EC_OP_PARTFILE_DELETE,
            vec![h(1).with(Tag::string(EC_TAG_PARTFILE_NAME, "other.iso"))],
        ),
        &s,
        false,
    )
    .await;
    assert_eq!(
        r.message().unwrap(),
        "The selected download has changed or is completing. Refresh and try again."
    );
    assert!(seen.is_empty());
    // The client's own failure is the reply.
    let (r, ..) = ask(cmd(EC_OP_PARTFILE_PAUSE, vec![h(0xEE)]), &s, false).await;
    assert_eq!(r.message().unwrap(), "disk full");

    // Links: one reply for all.
    let link = |l: &str| Tag::string(EC_TAG_STRING, l);
    let (r, _, seen) = ask(
        cmd(EC_OP_ADD_LINK, vec![link("ed2k://a"), link("ed2k://b")]),
        &s,
        false,
    )
    .await;
    assert_eq!((r.opcode, seen.len()), (EC_OP_NOOP, 2));
    let (r, ..) = ask(cmd(EC_OP_ADD_LINK, vec![link("bad")]), &s, false).await;
    assert_eq!(r.message().unwrap(), "Invalid link or already on list.");
    let (r, ..) = ask(
        cmd(
            EC_OP_ADD_LINK,
            vec![link("ed2k://a"), link("bad"), link("bad 2")],
        ),
        &s,
        false,
    )
    .await;
    assert_eq!(
        r.message().unwrap(),
        "2 of 3 links failed (invalid or already on list)."
    );
}

/// The daemon, run from an aMule config directory with a legacy EC
/// password: an EC client logs in, reads the statistics and the connection
/// state, and shuts it down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ec_client_drives_the_daemon() {
    let d = TempDir::new("drive");
    let (port, ec_port) = (free_port(), free_port());
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={port}\nConnectToKad=0\nConnectToED2K=0\nMaxUpload=50\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\n\
             ECPassword={SECRET}\n"
        ),
    )
    .unwrap();
    let loaded = config::load(&d.0).unwrap();
    assert!(!conf_text(&d).contains("ECPassword="), "migrated");
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    let mut tries = 0;
    while tokio::net::TcpStream::connect(("127.0.0.1", ec_port))
        .await
        .is_err()
    {
        tries += 1;
        assert!(tries < 100, "the daemon never listened for EC");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Let the first status refresh land.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let replies = tokio::task::spawn_blocking(move || {
        // The wrong password first.
        let wrong = Client::connect(&ConnectOptions::new(
            "127.0.0.1",
            ec_port,
            password_digest("nope"),
        ));
        assert!(wrong.is_err());
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        assert!(c.info().version.starts_with("remuled "), "{:?}", c.info());
        let stats = c
            .request(&Packet::new(EC_OP_STAT_REQ).with_detail(EC_DETAIL_FULL))
            .unwrap();
        let state = c
            .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
            .unwrap();
        let bye = c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap();
        (stats, state, bye)
    })
    .await
    .unwrap();
    let (stats, state, bye) = replies;
    assert_eq!(stats.opcode, EC_OP_STATS);
    assert_eq!(
        stats.tag(EC_TAG_STATS_UL_SPEED_LIMIT).map(Tag::as_int),
        Some(50 * 1024)
    );
    assert!(stats.tag(EC_TAG_STATS_UPTIME_SECONDS).unwrap().as_int() >= 1);
    let cs = state.tag(EC_TAG_CONNSTATE).unwrap();
    // Neither network: nothing connected, nothing enabled.
    assert_eq!(cs.as_int(), 0);
    assert_eq!(cs.child_int(EC_TAG_NETWORKS_ENABLED), 0);
    assert_eq!(bye.opcode, EC_OP_NOOP);
    // The daemon stops, and saves as on any shutdown.
    let s = tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    assert_eq!(s.completed, 0);
}

/// Downloads over EC, as `amulecmd` drives them: a link added, listed,
/// paused, resumed and cancelled, with the files on disk following.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ec_client_adds_pauses_and_cancels_a_download() {
    let d = TempDir::new("downloads");
    let (port, ec_port) = (free_port(), free_port());
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={port}\nConnectToKad=0\nConnectToED2K=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\n\
             ECPassword={SECRET}\n"
        ),
    )
    .unwrap();
    let loaded = config::load(&d.0).unwrap();
    let temp = loaded.client.temp.clone();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    let mut tries = 0;
    while tokio::net::TcpStream::connect(("127.0.0.1", ec_port))
        .await
        .is_err()
    {
        tries += 1;
        assert!(tries < 100, "the daemon never listened for EC");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let hash = Md4Hash([0x4D; 16]);
    let temp2 = temp.clone();
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let mut ask = |p: Packet| c.request(&p).unwrap();
        // The queue as `show dl` asks for it, right after the change: a
        // change is answered once the view shows it.
        let queue_until = |ask: &mut dyn FnMut(Packet) -> Packet, ok: &dyn Fn(&Packet) -> bool| {
            for _ in 0..1 {
                let q = ask(Packet::new(EC_OP_GET_DLOAD_QUEUE));
                if ok(&q) {
                    return q;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            panic!("the queue never got there");
        };
        let link = format!("ed2k://|file|Some%20Film.mkv|123456789|{hash}|/");
        let add = |l: &str| Packet::new(EC_OP_ADD_LINK).with(Tag::string(EC_TAG_STRING, l));
        assert_eq!(ask(add(&link)).opcode, EC_OP_NOOP);
        let q = queue_until(&mut ask, &|q| q.tags.len() == 1);
        let f = &q.tags[0];
        assert_eq!(f.child_str(EC_TAG_PARTFILE_NAME), "Some Film.mkv");
        assert_eq!(f.child_int(EC_TAG_PARTFILE_SIZE_FULL), 123_456_789);
        assert_eq!(
            f.child_int(EC_TAG_PARTFILE_STATUS),
            u64::from(ec::ps::EMPTY)
        );
        assert_eq!(f.child_int(EC_TAG_PARTFILE_PARTMETID), 1);
        let met = temp2.join("001.part.met");
        assert!(met.is_file());
        // The same file again: taken (it is being downloaded), still one.
        // A link that is no link, and one in another protocol: refused.
        assert_eq!(ask(add(&link)).opcode, EC_OP_NOOP);
        let r = ask(add("ed2k://|file|broken|"));
        assert_eq!(r.message().unwrap(), "Invalid link or already on list.");
        let r = ask(add("http://example.org/x"));
        assert_eq!(r.opcode, EC_OP_FAILED);

        // Paused: so the queue says, and so the met says.
        let target = || Tag::hash(EC_TAG_PARTFILE, hash.0);
        assert_eq!(
            ask(Packet::new(EC_OP_PARTFILE_PAUSE).with(target())).opcode,
            EC_OP_NOOP
        );
        queue_until(&mut ask, &|q| {
            q.tags[0].child_int(EC_TAG_PARTFILE_STATUS) == u64::from(ec::ps::PAUSED)
        });
        assert!(remule_core::PartFile::open(&met).unwrap().is_paused());
        // Resumed.
        assert_eq!(
            ask(Packet::new(EC_OP_PARTFILE_RESUME).with(target())).opcode,
            EC_OP_NOOP
        );
        queue_until(&mut ask, &|q| {
            q.tags[0].child_int(EC_TAG_PARTFILE_STATUS) == u64::from(ec::ps::EMPTY)
        });
        assert!(!remule_core::PartFile::open(&met).unwrap().is_paused());
        // Priority high: shown at once, kept in the met.
        let prio = |v: u64| {
            Packet::new(EC_OP_PARTFILE_PRIO_SET)
                .with(target().with(Tag::int(EC_TAG_PARTFILE_PRIO, v)))
        };
        assert_eq!(ask(prio(2)).opcode, EC_OP_NOOP);
        queue_until(&mut ask, &|q| {
            q.tags[0].child_int(EC_TAG_PARTFILE_PRIO) == 2
        });
        assert_eq!(
            remule_core::PartFile::open(&met)
                .unwrap()
                .info()
                .down_priority,
            2
        );
        // Automatic: sent back as high plus 10.
        assert_eq!(ask(prio(5)).opcode, EC_OP_NOOP);
        queue_until(&mut ask, &|q| {
            q.tags[0].child_int(EC_TAG_PARTFILE_PRIO) == 12
        });
        // The one category there is, and one there is not.
        let cat = |v: u64| {
            Packet::new(EC_OP_PARTFILE_SET_CAT)
                .with(target().with(Tag::int(EC_TAG_PARTFILE_CAT, v)))
        };
        assert_eq!(ask(cat(0)).opcode, EC_OP_NOOP);
        assert_eq!(ask(cat(3)).message().unwrap(), "No such category: 3");
        // Renamed: shown at once, kept in the met; never to a path.
        let rename = |n: &str| {
            Packet::new(EC_OP_RENAME_FILE)
                .with(Tag::hash(EC_TAG_KNOWNFILE, hash.0))
                .with(Tag::string(EC_TAG_PARTFILE_NAME, n))
        };
        assert_eq!(ask(rename("Other Film.mkv")).opcode, EC_OP_NOOP);
        queue_until(&mut ask, &|q| {
            q.tags[0].child_str(EC_TAG_PARTFILE_NAME) == "Other Film.mkv"
        });
        assert_eq!(
            remule_core::PartFile::open(&met).unwrap().name(),
            "Other Film.mkv"
        );
        let r = ask(rename("../Other Film.mkv"));
        assert_eq!(r.message().unwrap(), "Unable to rename file.");
        // Cancelled: gone from the queue and the disk.
        assert_eq!(
            ask(Packet::new(EC_OP_PARTFILE_DELETE).with(target())).opcode,
            EC_OP_NOOP
        );
        queue_until(&mut ask, &|q| q.tags.is_empty());
        assert!(!met.exists());
        assert!(!temp2.join("001.part").exists());
        // A magnet with an ed2k hash, as amuleapi passes it on.
        let magnet = format!(
            "magnet:?xt=urn:ed2k:{}&xl=4096&dn=magnet%20file.bin",
            "AB".repeat(16)
        );
        assert_eq!(ask(add(&magnet)).opcode, EC_OP_NOOP);
        queue_until(&mut ask, &|q| {
            q.tags.len() == 1 && q.tags[0].child_str(EC_TAG_PARTFILE_NAME) == "magnet file.bin"
        });
        assert_eq!(
            ask(add("magnet:?xt=urn:btih:abc&xl=1")).message().unwrap(),
            "Invalid link or already on list."
        );
        // An unknown one now.
        let r = ask(Packet::new(EC_OP_PARTFILE_PAUSE).with(target()));
        assert_eq!(r.message().unwrap(), format!("FileHash not found: {hash}"));
        assert_eq!(ask(Packet::new(EC_OP_SHUTDOWN)).opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// The log over EC: new lines on the GUI's stats poll, the whole log, the
/// last line, a reset; the server's messages.
#[tokio::test]
async fn the_log_is_read_as_amules_is() {
    let log = crate::applog::global();
    let s = busy();
    log.push(tracing::Level::INFO, "an EC log test line");
    // One connection's view: what is new, once.
    let prefs = std::sync::Mutex::new(crate::prefs::PrefStore::default());
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: log.cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let stats = || Packet::new(EC_OP_STAT_REQ).with_detail(EC_DETAIL_INC_UPDATE);
    let (r, _) = ec::answer(&stats(), &s, false, &tx, &mut cv).await;
    let lines = r.tag(EC_TAG_STATS_LOGGER_MESSAGE).expect("the new lines");
    assert!(lines
        .children
        .iter()
        .any(|l| l.as_str().ends_with("INFO  an EC log test line\n")));
    assert_eq!(
        r.tags[3].name, EC_TAG_STATS_LOGGER_MESSAGE,
        "after the banned count"
    );
    let (r, _) = ec::answer(&stats(), &s, false, &tx, &mut cv).await;
    assert!(r.tag(EC_TAG_STATS_LOGGER_MESSAGE).is_none(), "nothing new");
    // amulecmd's level gets none.
    log.push(tracing::Level::INFO, "another");
    let (r, _) = ec::answer(
        &Packet::new(EC_OP_STAT_REQ).with_detail(EC_DETAIL_CMD),
        &s,
        false,
        &tx,
        &mut cv,
    )
    .await;
    assert!(r.tag(EC_TAG_STATS_LOGGER_MESSAGE).is_none());

    let (r, ..) = ask(Packet::new(EC_OP_GET_LOG), &s, false).await;
    assert_eq!(r.opcode, EC_OP_LOG);
    assert!(r.message().unwrap().contains("an EC log test line\n"));
    let (r, ..) = ask(Packet::new(EC_OP_GET_LAST_LOG_ENTRY), &s, false).await;
    assert!(r.message().unwrap().ends_with("INFO  another"), "{r:?}");
    let (r, ..) = ask(
        Packet::new(EC_OP_ADDLOGLINE)
            .with(Tag::string(EC_TAG_STRING, "from a client"))
            .with(Tag::empty(EC_TAG_LOG_TO_STATUS)),
        &s,
        false,
    )
    .await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert!(log.text().contains("!") && log.text().contains("WARN  from a client"));

    // The debug log is the one log, as `GetDebugLog` reads it.
    let (r, ..) = ask(Packet::new(EC_OP_GET_DEBUGLOG), &s, false).await;
    assert_eq!(r.opcode, EC_OP_DEBUGLOG);
    assert!(r.message().unwrap().contains("an EC log test line\n"));
    let (r, ..) = ask(
        Packet::new(EC_OP_ADDDEBUGLOGLINE).with(Tag::string(EC_TAG_STRING, "a debug line")),
        &s,
        false,
    )
    .await;
    assert_eq!(r.opcode, EC_OP_NOOP);

    log.server_message("hello from the server");
    let (r, ..) = ask(Packet::new(EC_OP_GET_SERVERINFO), &s, false).await;
    assert_eq!(r.opcode, EC_OP_SERVERINFO);
    assert!(r.message().unwrap().contains("hello from the server\n"));
    let (r, ..) = ask(Packet::new(EC_OP_CLEAR_SERVERINFO), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    let (r, ..) = ask(Packet::new(EC_OP_GET_SERVERINFO), &s, false).await;
    assert_eq!(r.message().unwrap(), "");

    // A reset: the log starts over, and this connection with it.
    let (r, ..) = ask(Packet::new(EC_OP_RESET_LOG), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    let (r, _) = ec::answer(&stats(), &s, false, &tx, &mut cv).await;
    let lines = r.tag(EC_TAG_STATS_LOGGER_MESSAGE).unwrap();
    assert!(lines.children[0].as_str().ends_with("Log has been reset\n"));
    let (r, ..) = ask(Packet::new(EC_OP_RESET_DEBUGLOG), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    let (r, ..) = ask(Packet::new(EC_OP_GET_DEBUGLOG), &s, false).await;
    assert!(!r.message().unwrap().contains("an EC log test line"));
}

/// `EC_OP_GET_ULOAD_QUEUE` (amulecmd's `show ul`): each peer with an
/// upload slot as `CEC_UpDownClient_Tag`, its ECID the tag's value, with
/// what amulecmd prints (name, file name, transferred, speed); the file
/// The Kad lookups, as `AddLookupDiagnosticsTags` writes them: asked of
/// the Kad node; none while it is off.
#[tokio::test]
async fn kad_lookups_are_told_as_amule_tells_them() {
    use ed2k_kad::lookups::{LookupReport, ReportPeer, ReportReferral, TracePeer};
    let (r, _, seen) = ask(
        Packet::new(EC_OP_GET_KAD_LOOKUPS),
        &Status::default(),
        false,
    )
    .await;
    assert_eq!((r.opcode, r.tags.len()), (EC_OP_GET_KAD_LOOKUPS, 0));
    assert_eq!(seen, ["kad lookups"]);
    let report = LookupReport {
        kind: 3,
        target: format!("{:032X}", 0xAB),
        keyword: "ubuntu".into(),
        active: true,
        overdue: 1,
        omitted_peers: 0,
        evicted_referrals: 2,
        peers: vec![ReportPeer {
            address: (0x0A00_0001, 4672),
            peer: TracePeer {
                id: UInt128::new(5),
                distance: UInt128::new(6),
                version: 9,
                requests: 2,
                replies: 1,
                item_requests: 1,
                item_replies: 1,
                results: 3,
                round_trip: 1000,
                ..Default::default()
            },
        }],
        referrals: vec![ReportReferral {
            source: (0x0A00_0001, 4672),
            peer: (0x0A00_0002, 4672),
            elapsed: 2000,
            distance: UInt128::new(7),
            closer: true,
        }],
    };
    let p = ec::kad_lookups_reply(&[report]);
    let t = &p.tags[0];
    assert_eq!(t.name, EC_TAG_KAD_LOOKUP);
    assert_eq!(t.child_str(EC_TAG_KAD_LOOKUP_KEYWORD), "ubuntu");
    assert_eq!(
        t.child_str(EC_TAG_KAD_LOOKUP_TARGET),
        format!("{:032X}", 0xAB)
    );
    assert_eq!(
        (
            t.child_int(EC_TAG_KAD_LOOKUP_TYPE),
            t.child_int(EC_TAG_KAD_LOOKUP_ACTIVE),
            t.child_int(EC_TAG_KAD_LOOKUP_OVERDUE),
            t.child_int(EC_TAG_KAD_LOOKUP_EVICTED_REFERRALS)
        ),
        (3, 1, 1, 2)
    );
    let peer = t.child(EC_TAG_KAD_LOOKUP_PEER).unwrap();
    assert_eq!(peer.child_int(EC_TAG_KAD_LOOKUP_PEER_IP), 0x0A00_0001);
    assert_eq!(peer.child_int(EC_TAG_KAD_LOOKUP_PEER_RESULTS), 3);
    assert_eq!(peer.child_int(EC_TAG_KAD_LOOKUP_PEER_RTT), 1000);
    assert_eq!(
        peer.child(EC_TAG_KAD_LOOKUP_PEER_ID).unwrap().data,
        UInt128::new(5).to_be_bytes()
    );
    let referral = t.child(EC_TAG_KAD_LOOKUP_REFERRAL).unwrap();
    assert_eq!(
        referral.child_int(EC_TAG_KAD_LOOKUP_REFERRAL_PEER_IP),
        0x0A00_0002
    );
    assert_eq!(referral.child_int(EC_TAG_KAD_LOOKUP_REFERRAL_CLOSER), 1);
}

/// A source swapped to another download, by ECID and hash; what went
/// wrong told as aMule tells it.
#[tokio::test]
async fn a_client_is_swapped_to_another_file() {
    let s = Status {
        downloads: vec![
            download(1, 1, ec::ps::READY),
            download(3, 0xEE, ec::ps::READY),
        ],
        source_clients: vec![ec::Client {
            ecid: 9,
            ip: [10, 0, 0, 9],
            port: 4662,
            ..Default::default()
        }],
        ..Default::default()
    };
    let swap = |ecid: u64, file: u8| {
        Packet::new(EC_OP_CLIENT_SWAP_TO_ANOTHER_FILE)
            .with(Tag::int(EC_TAG_CLIENT, ecid))
            .with(Tag::hash(EC_TAG_PARTFILE, [file; 16]))
    };
    let (r, _, seen) = ask(swap(9, 1), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(
        seen,
        [format!("SwapPeer(10.0.0.9:4662) {}", "01".repeat(16))]
    );
    for (req, why) in [
        (swap(8, 1), "Client not found."),
        (swap(9, 2), "File not found."),
        (swap(9, 0xEE), "Client could not be swapped to that file."),
    ] {
        let (r, ..) = ask(req, &s, false).await;
        assert_eq!(r.opcode, EC_OP_FAILED);
        assert_eq!(r.message().as_deref(), Some(why));
    }
}

/// `EC_OP_REFRESH_MEDIA_METADATA` with a helper: every shared file (how
/// many were taken told in `EC_TAG_KNOWNFILE_MEDIA_QUEUED`), or those
/// named; one named that is no media file refused with aMule's reason.
/// Without a helper, unavailable.
#[tokio::test]
async fn media_metadata_is_refreshed_where_a_helper_is() {
    let mut s = Status::default();
    let ask_refresh = |hashes: &[u8]| {
        let mut p = Packet::new(EC_OP_REFRESH_MEDIA_METADATA);
        for h in hashes {
            p = p.with(Tag::hash(EC_TAG_KNOWNFILE, [*h; 16]));
        }
        p
    };
    let (r, ..) = ask(ask_refresh(&[]), &s, false).await;
    assert_eq!(r.opcode, EC_OP_FAILED);
    assert!(r.message().unwrap().contains("unavailable"), "{r:?}");
    s.media_available = true;
    let (r, _, seen) = ask(ask_refresh(&[]), &s, false).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(
        r.tag(EC_TAG_KNOWNFILE_MEDIA_QUEUED).map(Tag::as_int),
        Some(3)
    );
    assert_eq!(seen, ["media refresh 0"]);
    let (r, ..) = ask(ask_refresh(&[1, 2]), &s, false).await;
    assert_eq!(
        r.tag(EC_TAG_KNOWNFILE_MEDIA_QUEUED).map(Tag::as_int),
        Some(2)
    );
    let (r, ..) = ask(ask_refresh(&[0xEE]), &s, false).await;
    assert_eq!(r.opcode, EC_OP_FAILED);
    assert!(r.message().unwrap().starts_with("File is not eligible"));
}

/// A client banned for uploads, and its ban lifted, by ECID, as aMule's
/// `EC_OP_CLIENT_BAN` and `_UNBAN` take it; an ECID that names no client
/// fails as aMule's does. The server says it takes them.
#[tokio::test]
async fn a_client_is_banned_by_ecid() {
    let s = Status {
        waiting_clients: vec![ec::Client {
            ecid: 9,
            ip: [10, 0, 0, 9],
            port: 4662,
            ..Default::default()
        }],
        ..Default::default()
    };
    for (op, word) in [(EC_OP_CLIENT_BAN, "ban"), (EC_OP_CLIENT_UNBAN, "unban")] {
        let (r, _, seen) = ask(Packet::new(op).with(Tag::int(EC_TAG_CLIENT, 9)), &s, false).await;
        assert_eq!(r.opcode, EC_OP_NOOP);
        assert_eq!(seen, [format!("{word} 10.0.0.9")]);
        let (r, ..) = ask(Packet::new(op).with(Tag::int(EC_TAG_CLIENT, 8)), &s, false).await;
        assert_eq!(r.opcode, EC_OP_FAILED);
        assert_eq!(r.message().as_deref(), Some("Client not found."));
    }
}

/// left out at the update detail level; only the ECIDs asked for, when
/// some are.
#[tokio::test]
async fn the_upload_slots_are_told_as_client_tags() {
    let up = |ecid: u32, name: &str| ec::Client {
        ecid,
        user_hash: Md4Hash([ecid as u8; 16]),
        name: name.into(),
        id_hybrid: 0x0A00_0001,
        soft: 3,
        soft_version: "v2.3.3".into(),
        ip: [10, 0, 0, 1],
        port: 4662,
        speed: 2048,
        session_up: 100_000,
        uploaded_total: 1_000_000,
        connected: true,
        ext_protocol: true,
        file_ecid: 77,
        file_name: "film.mkv".into(),
        ..Default::default()
    };
    let s = Status {
        uploads: vec![up(5, "peer five"), up(6, "peer six")],
        ..Default::default()
    };
    let (r, ..) = ask(Packet::new(EC_OP_GET_ULOAD_QUEUE), &s, false).await;
    assert_eq!((r.opcode, r.tags.len()), (EC_OP_ULOAD_QUEUE, 2));
    let t = &r.tags[0];
    assert_eq!((t.name, t.as_int()), (EC_TAG_CLIENT, 5));
    assert_eq!(t.child_str(EC_TAG_CLIENT_NAME), "peer five");
    assert_eq!(t.child_str(EC_TAG_PARTFILE_NAME), "film.mkv");
    assert_eq!(t.child_int(EC_TAG_CLIENT_UPLOAD_FILE), 77);
    assert_eq!(t.child_int(EC_TAG_CLIENT_UP_SPEED), 2048);
    assert_eq!(t.child_int(EC_TAG_CLIENT_UPLOAD_SESSION), 100_000);
    assert_eq!(t.child_int(EC_TAG_CLIENT_UPLOAD_TOTAL), 1_000_000);
    assert_eq!(t.child_int(EC_TAG_CLIENT_SOFTWARE), 3);
    assert_eq!(t.child_str(EC_TAG_CLIENT_SOFT_VER_STR), "v2.3.3");
    assert_eq!(
        t.child_int(EC_TAG_CLIENT_USER_IP),
        u64::from(u32::from_le_bytes([10, 0, 0, 1]))
    );
    assert_eq!(t.child_int(EC_TAG_CLIENT_UPLOAD_STATE), 0);
    assert_eq!(t.child_int(EC_TAG_CLIENT_CONNECTED), 1);
    // What amulecmd needs to print a line.
    assert!(t.has(EC_TAG_PARTFILE_SIZE_XFER));
    // Update detail: no file.
    let (r, ..) = ask(
        Packet::new(EC_OP_GET_ULOAD_QUEUE).with_detail(EC_DETAIL_UPDATE),
        &s,
        false,
    )
    .await;
    assert!(!r.tags[0].has(EC_TAG_PARTFILE_NAME));
    // Only those asked for.
    let (r, ..) = ask(
        Packet::new(EC_OP_GET_ULOAD_QUEUE).with(Tag::int(EC_TAG_CLIENT, 6)),
        &s,
        false,
    )
    .await;
    assert_eq!(r.tags.len(), 1);
    assert_eq!(r.tags[0].child_str(EC_TAG_CLIENT_NAME), "peer six");
}

/// What the buddies counted, as `MakeKadBuddyTag` tells it; what remule
/// does not do reads 0.
pub(crate) fn buddy_status() -> ec::BuddyStatus {
    use ed2k_kad::node::BuddyStats as KadBuddy;
    use remule_core::buddy::{BuddyStats, BuddyView};
    ec::BuddyStatus {
        kad: KadBuddy {
            requests_received: 11,
            refreshes_sent: 0,
            requests_offered: 12,
            requests_refused_firewalled: 13,
            requests_refused_full: 14,
            requests_refused_same_ip: 58,
            requests_rate_limited: 15,
            requests_natt: 61,
            callbacks_rate_limited: 16,
            callback_requests_peak: 17,
            searches: 18,
            searches_held: 3,
            requests_sent: 19,
            offers_received: 20,
            needed_secs: 21,
            without_buddy_secs: 22,
        },
        links: BuddyView {
            stats: BuddyStats {
                offers_expired: 31,
                offers_superseded: 32,
                offers_duplicate: 59,
                offers_evicted: 60,
                served_started: 33,
                served_refreshed: 0,
                relays_for_departed: 0,
                served_ended: 34,
                served_timed_out: 35,
                served_ended_ms: 36_000,
                callbacks: 37,
                callback_bytes: 38,
                callbacks_no_buddy: 39,
                callbacks_mismatched: 40,
                callbacks_throttled: 57,
                reasks: 41,
                reask_bytes: 42,
                reasks_no_buddy: 43,
                rendezvous_relayed: 0,
                own_rendezvous_received: 62,
                own_rendezvous_malformed: 63,
                rendezvous_no_shared_transport: 0,
                reasks_mismatched: 44,
                reasks_malformed: 45,
                peak_relay_bytes_per_minute: 46,
                callbacks_over_budget: 55,
                reasks_over_budget: 56,
                own_connect_attempts: 47,
                own_connect_failures: 48,
                own_connected: 49,
                own_ended: 50,
                own_timed_out: 51,
                own_ended_ms: 52_000,
                own_callbacks_received: 53,
                own_callbacks_without_fields: 0,
                own_reasks_received: 54,
            },
            pending: 2,
            served_now: 1,
            served_linked_ms: 4_500,
            own_linked_ms: 0,
            status: 2,
            buddy: Some((Ipv4Addr::new(192, 0, 2, 50), 4672)),
        },
        natt: {
            use crate::natt_stats::{NattCounts, Requested, Served};
            let served = |b| Served {
                received: b,
                no_shared_transport: b + 1,
                accepted: b + 2,
                connected: b + 3,
            };
            let requested = |b| Requested {
                started: b,
                sent: b + 1,
                punched: b + 2,
                fallback_dials: b + 3,
                connected: b + 4,
                timed_out: b + 5,
                no_rendezvous: b + 6,
                failed: b + 7,
            };
            NattCounts {
                server_punch_attempts: 1,
                server_punch_successes: 2,
                nat_callback_attempts: 3,
                nat_callback_successes: 4,
                kad_served: served(100),
                kad_requested: requested(110),
                direct_served: served(120),
                direct_requested: requested(130),
            }
        },
    }
}

#[test]
fn the_kad_buddy_tag_carries_the_counters() {
    let t = ec::kad_buddy_tag(&buddy_status());
    assert_eq!(t.children.len(), 46 + 24);
    for (name, want) in [
        (EC_TAG_KAD_BUDDY_PENDING, 2),
        (EC_TAG_KAD_BUDDY_SERVING_REQUESTS, 11),
        (EC_TAG_KAD_BUDDY_SERVING_OFFERED, 12),
        (EC_TAG_KAD_BUDDY_SERVING_REFUSED_FIREWALLED, 13),
        (EC_TAG_KAD_BUDDY_SERVING_REFUSED_FULL, 14),
        (EC_TAG_KAD_BUDDY_SERVING_REFUSED_CONFLICT, 0),
        (EC_TAG_KAD_BUDDY_SERVING_REFUSED_SAME_IP, 58),
        (EC_TAG_KAD_BUDDY_SERVING_RATE_LIMITED, 15),
        (EC_TAG_KAD_BUDDY_SERVING_OFFERS_EXPIRED, 31),
        (EC_TAG_KAD_BUDDY_SERVING_OFFERS_SUPERSEDED, 32),
        (EC_TAG_KAD_BUDDY_SERVING_OFFERS_DUPLICATE, 59),
        (EC_TAG_KAD_BUDDY_SERVING_OFFERS_EVICTED, 60),
        (EC_TAG_KAD_BUDDY_SERVING_STARTED, 33),
        (EC_TAG_KAD_BUDDY_SERVING_RELEASED_EXTRA, 0),
        (EC_TAG_KAD_BUDDY_SERVING_ENDED, 34),
        (EC_TAG_KAD_BUDDY_SERVING_TIMED_OUT, 35),
        // The ended links' 36 s and the one now, 4.5 s.
        (EC_TAG_KAD_BUDDY_SERVING_SECONDS, 40),
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACKS, 37),
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACK_BYTES, 38),
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_NO_BUDDY, 39),
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_MISMATCHED, 40),
        // Kad's 16 and the 57 one sender asked again within the minute.
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_RATE_LIMITED, 73),
        (EC_TAG_KAD_BUDDY_SERVING_REASKS, 41),
        (EC_TAG_KAD_BUDDY_SERVING_REASK_BYTES, 42),
        (EC_TAG_KAD_BUDDY_SERVING_REASKS_NO_BUDDY, 43),
        (EC_TAG_KAD_BUDDY_SERVING_REASKS_MISMATCHED, 44),
        (EC_TAG_KAD_BUDDY_SERVING_REASKS_MALFORMED, 45),
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_OVER_BUDGET, 55),
        (EC_TAG_KAD_BUDDY_SERVING_REASKS_OVER_BUDGET, 56),
        (EC_TAG_KAD_BUDDY_SERVING_RELAY_BYTES_PEAK, 46),
        (EC_TAG_KAD_BUDDY_SERVING_CALLBACK_REQUESTS_PEAK, 17),
        (EC_TAG_KAD_BUDDY_OWN_SEARCHES, 18),
        (EC_TAG_KAD_BUDDY_OWN_SEARCHES_HELD, 3),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTS, 19),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTS_SKIPPED, 0),
        (EC_TAG_KAD_BUDDY_OWN_OFFERS, 20),
        (EC_TAG_KAD_BUDDY_OWN_CONNECT_ATTEMPTS, 47),
        (EC_TAG_KAD_BUDDY_OWN_CONNECT_FAILURES, 48),
        (EC_TAG_KAD_BUDDY_OWN_CONNECTED, 49),
        (EC_TAG_KAD_BUDDY_OWN_ENDED, 50),
        (EC_TAG_KAD_BUDDY_OWN_TIMED_OUT, 51),
        (EC_TAG_KAD_BUDDY_OWN_SECONDS, 52),
        (EC_TAG_KAD_BUDDY_OWN_CALLBACKS, 53),
        (EC_TAG_KAD_BUDDY_OWN_REASKS, 54),
        (EC_TAG_KAD_BUDDY_OWN_NEEDED_SECONDS, 21),
        (EC_TAG_KAD_BUDDY_OWN_MISSING_SECONDS, 22),
        // The rendezvous and the direct NAT-T path (aMule-org #2765).
        (EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_RECEIVED, 62),
        (EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_MALFORMED, 63),
        (EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_NO_SHARED_TRANSPORT, 101),
        (EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_ACCEPTED, 102),
        (EC_TAG_KAD_BUDDY_OWN_RENDEZVOUS_CONNECTED, 103),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_STARTED, 110),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_SENT, 111),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_PUNCHED, 112),
        (
            EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_FALLBACK_DIALS,
            113,
        ),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_CONNECTED, 114),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_TIMED_OUT, 115),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_NO_RENDEZVOUS, 116),
        (EC_TAG_KAD_BUDDY_OWN_REQUESTED_RENDEZVOUS_FAILED, 117),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_SERVED_RECEIVED, 120),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_SERVED_NO_SHARED_TRANSPORT, 121),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_SERVED_ACCEPTED, 122),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_SERVED_CONNECTED, 123),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_STARTED, 130),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_SENT, 131),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_PUNCHED, 132),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_FALLBACK_DIALS, 133),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_CONNECTED, 134),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_TIMED_OUT, 135),
        (EC_TAG_KAD_BUDDY_NATT_DIRECT_REQUESTED_FAILED, 137),
    ] {
        assert_eq!(t.child_int(name), want, "{name:#x}");
    }
}

/// The full statistics tell the buddy: linked, its IP and UDP port, how
/// many we serve, of one at most.
#[test]
fn the_stats_tell_the_buddy() {
    let mut s = busy();
    s.buddy = buddy_status();
    let p = ec::stats_reply(&s, EC_DETAIL_FULL);
    assert_eq!(p.tag(EC_TAG_STATS_BUDDY_STATUS).unwrap().as_int(), 2);
    assert_eq!(
        p.tag(EC_TAG_STATS_BUDDY_IP).unwrap().as_int(),
        u64::from(u32::from_le_bytes([192, 0, 2, 50]))
    );
    assert_eq!(p.tag(EC_TAG_STATS_BUDDY_PORT).unwrap().as_int(), 4672);
    assert_eq!(p.tag(EC_TAG_STATS_BUDDY_SERVED).unwrap().as_int(), 1);
    assert_eq!(p.tag(EC_TAG_STATS_BUDDY_SERVED_LIMIT).unwrap().as_int(), 1);
}

/// The overhead rates: bytes per second over the last 5 seconds, crypt
/// bytes left out; Kad's counts go in with the links'.
#[test]
fn overhead_rates_and_kad_overhead() {
    use remule_net::overhead::{Kind, Totals};
    let mut r = ec::OverheadRate::default();
    let mut t = Totals::default();
    assert_eq!(r.sample(&t), (0, 0));
    for _ in 0..10 {
        t.up.add(Kind::Other, 100);
        t.down.add(Kind::Server, 30);
        t.up.crypt += 1_000;
        assert!(matches!(r.sample(&t), (100, 30)));
    }
    // Quiet again: the window empties second by second.
    let rates: Vec<_> = (0..6).map(|_| r.sample(&t)).collect();
    assert_eq!(rates[0], (80, 24));
    assert_eq!(rates[5], (0, 0));

    let kad = ed2k_kad::node::Overhead {
        sent: 50,
        sent_packets: 2,
        received: 90,
        received_packets: 3,
        crypt_sent: 4,
        crypt_received: 5,
    };
    let mut carried = ec::KadCarried::default();
    let stats = ed2k_kad::node::Stats {
        overhead: kad,
        ..Default::default()
    };
    carried.add(&stats);
    carried.add(&stats);
    let all = ec::with_kad_overhead(t, &carried.overhead);
    let k = Kind::Kad as usize;
    assert_eq!((all.up.bytes[k], all.up.packets[k]), (100, 4));
    assert_eq!((all.down.bytes[k], all.down.packets[k]), (180, 6));
    assert_eq!((all.up.crypt, all.down.crypt), (10_008, 10));
    assert_eq!(all.up.total(), (1_100, 14));

    // The stats tell the rates.
    let mut s = busy();
    s.overhead_rate = (120, 45);
    let p = ec::stats_reply(&s, EC_DETAIL_FULL);
    assert_eq!(p.tag(EC_TAG_STATS_UP_OVERHEAD).unwrap().as_int(), 120);
    assert_eq!(p.tag(EC_TAG_STATS_DOWN_OVERHEAD).unwrap().as_int(), 45);
}

/// `SetKademliaFiles`: users times the files each shares, by the servers'
/// average (`GetAvgFile`, once they count over 500,000 users) or the
/// keywords Kad indexes, the larger, and at least 108.
#[test]
fn kad_files_are_estimated_as_amule_estimates_them() {
    use ed2k_formats::server_met::ServerInfo;
    let server = |users, files, soft_files| ServerInfo {
        users,
        files,
        soft_files,
        ..Default::default()
    };
    // Too few users: no server average; nor from servers without a
    // file limit over 1000.
    assert_eq!(
        crate::ec_servers::avg_file(&[server(400_000, 9_000_000, 2000)]),
        0
    );
    assert_eq!(
        crate::ec_servers::avg_file(&[server(600_000, 9_000_000, 500)]),
        0
    );
    let busy = [
        server(300_000, 30_000_000, 5000),
        server(300_000, 30_000_000, 5000),
    ];
    assert_eq!(crate::ec_servers::avg_file(&busy), 100 + 50);
    // The larger of the two, at least 108.
    assert_eq!(ec::kad_files(0, 0, 1000), 108_000);
    assert_eq!(ec::kad_files(150, 120, 1000), 150_000);
    assert_eq!(ec::kad_files(0, 400, 1000), 400_000);
}

/// `VerifyLocalData` on a file still downloading: not checked (and said
/// so in the log); nothing is asked of the shared files.
#[tokio::test]
async fn a_download_is_not_verified() {
    let log = crate::applog::global();
    let s = Status {
        downloads: vec![download(1, 0x31, ec::ps::READY)],
        ..Default::default()
    };
    let prefs = std::sync::Mutex::new(crate::prefs::PrefStore::default());
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: log.cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let req = Packet::new(EC_OP_VERIFY_LOCAL_DATA).with(Tag::hash(EC_TAG_KNOWNFILE, [0x31; 16]));
    let (r, _) = ec::answer(&req, &s, false, &tx, &mut cv).await;
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert!(rx.try_recv().is_err(), "not handed to the shared files");
    // A file not downloading goes on to the shared files.
    let req = Packet::new(EC_OP_VERIFY_LOCAL_DATA).with(Tag::hash(EC_TAG_KNOWNFILE, [0x77; 16]));
    ec::answer(&req, &s, false, &tx, &mut cv).await;
    let got = rx.try_recv();
    assert!(matches!(got, Ok(ec::Control::Shared(_))), "{got:?}");
}

/// `ECNetworkInterface`: the EC listener is bound to the interface (here
/// the loopback one, on Linux) and still takes connections on it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_ec_listener_binds_to_its_interface() {
    let d = TempDir::new("ec-iface");
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nConnectToKad=0\nConnectToED2K=0\n[ExternalConnect]\n\
             AcceptExternalConnections=1\nECAddress=127.0.0.1\nECPort=0\n\
             ECPassword={SECRET}\nECNetworkInterface=lo\n"
        ),
    )
    .unwrap();
    let ec = config::load(&d.0).unwrap().client.ec.unwrap();
    let l = crate::ec::listen(&ec).await.unwrap();
    let at = l.local_addr().unwrap();
    assert_eq!(at.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
    let _c = tokio::net::TcpStream::connect(at).await.unwrap();
    l.accept().await.unwrap();
}

/// A proxy changed in the preferences is handed to the client, which uses
/// it from the next connection on; unchanged, nothing.
#[tokio::test]
async fn a_changed_proxy_is_passed_on() {
    let set = |host: &str| {
        Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                .with(Tag::int(EC_TAG_PROXY_ENABLE, 1))
                .with(Tag::string(EC_TAG_PROXY_HOST, host))
                .with(Tag::int(EC_TAG_PROXY_PORT, 1080)),
        )
    };
    let (_, _, seen) = ask(set("proxy.lan"), &Status::default(), false).await;
    assert!(
        seen.contains(&"proxy proxy.lan:1080".to_owned()),
        "{seen:?}"
    );
    let (_, _, seen) = ask(
        Packet::new(EC_OP_SET_PREFERENCES)
            .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_PROXY_PORT, 1080))),
        &Status::default(),
        false,
    )
    .await;
    assert!(!seen.iter().any(|s| s.starts_with("proxy")), "{seen:?}");
}

/// `UPnPEnabled` turned on or off in the preferences is handed to the
/// client, which starts or stops the forwards.
#[tokio::test]
async fn upnp_turned_on_or_off_is_passed_on() {
    let set = |on: u64| {
        Packet::new(EC_OP_SET_PREFERENCES)
            .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_CONN_UPNP_ENABLED, on)))
    };
    let (_, _, seen) = ask(set(1), &Status::default(), false).await;
    assert!(seen.contains(&"upnp true".to_owned()), "{seen:?}");
    // Off as it was: nothing.
    let (_, _, seen) = ask(set(0), &Status::default(), false).await;
    assert!(!seen.iter().any(|s| s.starts_with("upnp")), "{seen:?}");
}

/// The EC password changed over EC, as amuled changes it: the old one no
/// longer logs in, the new one does, and `amule.conf` keeps its verifier.
/// Two remote-control groups, or the digest of an empty password, are
/// refused with nothing applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ec_password_is_changed_over_ec() {
    let d = TempDir::new("ecpass");
    let (port, ec_port) = (free_port(), free_port());
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={port}\nConnectToKad=0\nConnectToED2K=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\n\
             ECPassword={SECRET}\n"
        ),
    )
    .unwrap();
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    let mut tries = 0;
    while tokio::net::TcpStream::connect(("127.0.0.1", ec_port))
        .await
        .is_err()
    {
        tries += 1;
        assert!(tries < 100, "the daemon never listened for EC");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let before = conf_text(&d);
    let new = password_digest("changed");
    let digest = remule_ec::srp::unhex_digest(&new).unwrap();
    let empty = remule_ec::srp::unhex_digest(&password_digest("")).unwrap();
    let set = |d: [u8; 16]| {
        Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_REMOTECTRL).with(Tag::hash(EC_TAG_EXTERNALCONN_PASSWD, d)),
        )
    };
    let (dup, bad, ok) = tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let dup = c
            .request(&set(digest).with(Tag::empty(EC_TAG_PREFS_REMOTECTRL)))
            .unwrap();
        let bad = c.request(&set(empty)).unwrap();
        let ok = c.request(&set(digest)).unwrap();
        (dup, bad, ok)
    })
    .await
    .unwrap();
    assert_eq!(dup.opcode, EC_OP_FAILED);
    assert_eq!(
        dup.tag(EC_TAG_STRING).map(Tag::as_str).as_deref(),
        Some("Duplicate remote-control preference groups are not allowed.")
    );
    assert_eq!(bad.opcode, EC_OP_FAILED);
    assert_ne!(ok.opcode, EC_OP_FAILED, "{ok:?}");
    let after = conf_text(&d);
    assert_ne!(before, after, "the new verifier is saved");
    let verifier = after
        .lines()
        .find_map(|l| l.strip_prefix("ECPasswordVerifier="))
        .unwrap()
        .to_owned();
    assert!(Verifier::decode(&verifier).unwrap().matches(&new));
    tokio::task::spawn_blocking(move || {
        assert!(Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).is_err());
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, &new)).unwrap();
        c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap();
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `EC_OP_CLEAR_COMPLETED`: only the completed downloads named are taken
/// off the list; one still downloading or unknown is left alone, and the
/// answer is NOOP, as aMule's.
#[tokio::test]
async fn completed_downloads_are_cleared_as_amule_clears_them() {
    let mut s = busy();
    s.downloads = vec![
        download(1, 0xAA, ec::ps::COMPLETE),
        download(2, 0xBB, ec::ps::READY),
    ];
    let req = Packet::new(EC_OP_CLEAR_COMPLETED)
        .with(Tag::int(EC_TAG_ECID, 1))
        .with(Tag::int(EC_TAG_ECID, 2))
        .with(Tag::int(EC_TAG_ECID, 99));
    let (reply, _, seen) = ask(req, &s, false).await;
    assert_eq!(reply.opcode, EC_OP_NOOP);
    assert_eq!(seen, [format!("Clear {}", Md4Hash([0xAA; 16]))]);
}

/// A waiting source's next ask goes out as `EC_TAG_CLIENT_NEXT_ASK_AT`
/// (aMule-org #2551), only while one is scheduled.
#[test]
fn a_waiting_sources_next_ask_is_told() {
    let mut c = ec::Client {
        ecid: 3,
        source: Some(ec::SourceSide {
            state: ec::ds::NONE,
            next_ask_at: 1_800_000_123,
            ..Default::default()
        }),
        ..Default::default()
    };
    let t = ec::client_tag(&c, EC_DETAIL_FULL);
    assert_eq!(t.child_int(EC_TAG_CLIENT_NEXT_ASK_AT), 1_800_000_123);
    c.source.as_mut().unwrap().next_ask_at = 0;
    assert!(ec::client_tag(&c, EC_DETAIL_FULL)
        .child(EC_TAG_CLIENT_NEXT_ASK_AT)
        .is_none());
}

/// aMule-org #2497: a source's channels go with it, one bit per
/// `ESourceFrom`.
#[test]
fn a_sources_channels_are_told() {
    let c = ec::Client {
        ecid: 4,
        source: Some(ec::SourceSide {
            from: ec::sf::LOCAL_SERVER,
            from_mask: (1 << ec::sf::LOCAL_SERVER) | (1 << ec::sf::KADEMLIA),
            contact_route: 0x14,
            connection_route: 0x51,
            ..Default::default()
        }),
        ..Default::default()
    };
    let t = ec::client_tag(&c, EC_DETAIL_FULL);
    assert_eq!(
        t.child_int(EC_TAG_CLIENT_FROM),
        u64::from(ec::sf::LOCAL_SERVER)
    );
    assert_eq!(t.child_int(EC_TAG_CLIENT_FROM_MASK), 0b1010);
    // Its contact route, packed (aMule-org #2495).
    assert_eq!(t.child_int(EC_TAG_CLIENT_CONTACT_ROUTE), 0x14);
    // And how its connection came about (aMule-org #2561): its upload
    // side's while it has one.
    assert_eq!(t.child_int(EC_TAG_CLIENT_CONNECTION_ROUTE), 0x51);
    let up = ec::Client {
        connection_route: 0x0a,
        ..c.clone()
    };
    let t = ec::client_tag(&up, EC_DETAIL_FULL);
    assert_eq!(t.child_int(EC_TAG_CLIENT_CONNECTION_ROUTE), 0x0a);
}
