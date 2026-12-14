// SPDX-License-Identifier: GPL-2.0-or-later
//! Servers and networks over EC: the server tags, every reply of the
//! server and network requests and what the client loop is told to do,
//! the list saved to `server.met`, and EC clients driving a running daemon
//! against scripted servers and a Kad node.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ed2k_codec::TagValue;
use ed2k_formats::server_met::{ServerInfo, ServerMet, ServerRecord};
use ed2k_types::tags::ServerTag;
use remule_ec::codes::*;
use remule_ec::{Client, ConnectOptions, Packet, Tag};

use crate::config;
use crate::ec_servers::{self, Ctx, Effect, ServerList};
use crate::server_conn::{Attempt, Connector, Next};
use crate::test_ports::free_port;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("remuled-ecsrv-{name}-{}", std::process::id()));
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

fn a(n: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, n], 4661))
}

fn info(n: u8) -> ServerInfo {
    ServerInfo {
        ip: Some(Ipv4Addr::new(10, 0, 0, n)),
        port: 4661,
        name: format!("server {n}"),
        description: "a test".into(),
        version: "17.15".into(),
        users: 1000,
        files: 2000,
        max_users: 5000,
        ping: 30,
        preference: 1,
        failed: 2,
        udp_flags: 0x3FB,
        ..Default::default()
    }
}

fn met(servers: &[ServerInfo]) -> ServerMet {
    ServerMet {
        version: 0xE0,
        servers: servers.iter().map(ServerInfo::to_record).collect(),
        legacy_counts: false,
    }
}

fn kids(t: &Tag) -> Vec<u16> {
    t.children.iter().map(|c| c.name).collect()
}

#[test]
fn servers_are_told_as_cec_server_tag_tells_them() {
    let s = info(1);
    // amulecmd: the address and the name.
    let cmd = ec_servers::server_tag(&s, false, 0x19, EC_DETAIL_CMD);
    assert_eq!(cmd.as_ipv4(), Some(([10, 0, 0, 1], 4661)));
    assert_eq!(kids(&cmd), [EC_TAG_SERVER_NAME]);
    // The GUI: everything that is not zero or empty, the name last.
    let full = ec_servers::server_tag(&s, false, 0x19, EC_DETAIL_FULL);
    assert_eq!(
        kids(&full),
        [
            EC_TAG_SERVER_PING,
            EC_TAG_SERVER_PRIO,
            EC_TAG_SERVER_FAILED,
            EC_TAG_SERVER_VERSION,
            EC_TAG_SERVER_DESC,
            EC_TAG_SERVER_USERS,
            EC_TAG_SERVER_USERS_MAX,
            EC_TAG_SERVER_FILES,
            EC_TAG_SERVER_TCP_FLAGS,
            EC_TAG_SERVER_UDP_FLAGS,
            EC_TAG_SERVER_NAME,
        ]
    );
    assert_eq!(full.child_int(EC_TAG_SERVER_USERS_MAX), 5000);
    assert_eq!(full.child_int(EC_TAG_SERVER_TCP_FLAGS), 0x19);
    // Updates: ping and failures only.
    let upd = ec_servers::server_tag(&s, false, 0x19, EC_DETAIL_UPDATE);
    assert_eq!(kids(&upd), [EC_TAG_SERVER_PING, EC_TAG_SERVER_FAILED]);
    // Normal priority, no failures, no name: left out.
    let bare = ServerInfo {
        ip: Some(Ipv4Addr::new(10, 0, 0, 9)),
        port: 4242,
        ..Default::default()
    };
    assert!(ec_servers::server_tag(&bare, false, 0, EC_DETAIL_FULL)
        .children
        .is_empty());
}

/// The handler's world: three servers known, the second one logged into.
struct World {
    list: ServerList,
    connector: Connector,
    ed2k: bool,
    kad: bool,
    kad_running: bool,
    kad_connected: bool,
    live: Option<ed2k_server::session::ServerInfo>,
    config: PathBuf,
    server_met_busy: bool,
}

impl World {
    fn new() -> World {
        let addrs = [a(1), a(2), a(3)];
        let list = ServerList::new(&addrs, Some(&met(&[info(1), info(2), info(3)])));
        let mut connector = Connector::new(addrs.to_vec(), false, true);
        connector.connect_to(a(2));
        connector.logged_in();
        World {
            list,
            connector,
            ed2k: true,
            kad: true,
            kad_running: true,
            kad_connected: true,
            live: Some(ed2k_server::session::ServerInfo {
                name: Some("Live Name".into()),
                users: 77,
                files: 88,
                tcp_flags: 0x19,
                ..Default::default()
            }),
            config: PathBuf::from("no-such-config-dir"),
            server_met_busy: false,
        }
    }

    fn ask(&mut self, req: Packet) -> (Packet, Vec<Effect>) {
        ec_servers::handle(
            &req,
            &mut Ctx {
                list: &mut self.list,
                connector: &mut self.connector,
                ed2k: self.ed2k,
                kad: self.kad,
                kad_running: self.kad_running,
                kad_connected: self.kad_connected,
                live: self.live.as_ref(),
                ip_filter: None,
                filter_lan: true,
                now: Instant::now(),
                config: &self.config,
                server_met_busy: self.server_met_busy,
                // ECID n is the server at 10.0.0.n.
                ecid: &|id| match a(id as u8) {
                    SocketAddr::V4(v) => Some(v),
                    SocketAddr::V6(_) => None,
                },
            },
        )
    }
}

/// `EC_OP_SERVER_UPDATE_FROM_URL`: one http(s) URL, or none for each of
/// `addresses.dat`'s (read afresh: valid ones, each once); refused with
/// aMule's reasons, and the busy flag while a download runs.
#[test]
fn a_server_list_is_fetched_from_a_url_or_addresses_dat() {
    let mut w = World::new();
    let update = |tags: Vec<Tag>| {
        let mut p = Packet::new(EC_OP_SERVER_UPDATE_FROM_URL);
        p.tags = tags;
        p
    };
    let url = |u: &str| Tag::string(EC_TAG_STRING, u);
    let (r, e) = w.ask(update(vec![url("http://example.org/server.met")]));
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(
        e,
        [Effect::UpdateServerMet(vec![
            "http://example.org/server.met".into()
        ])]
    );
    for bad in [
        vec![url("ftp://example.org/server.met")],
        vec![url("http:// example.org/x")],
        vec![url("not a url")],
        vec![Tag::int(EC_TAG_STRING, 5)],
        vec![url("http://a/1"), url("http://a/2")],
    ] {
        let (r, e) = w.ask(update(bad));
        assert_eq!(
            (r.opcode, message(&r)),
            (EC_OP_FAILED, "Invalid URL".to_owned())
        );
        assert!(e.is_empty());
    }
    // No URL and no addresses.dat.
    let (r, e) = w.ask(update(Vec::new()));
    assert_eq!(message(&r), "No server list sources configured");
    assert!(e.is_empty());
    // addresses.dat's, valid ones once each.
    let d = TempDir::new("addresses");
    std::fs::write(
        d.0.join("addresses.dat"),
        "http://one.example/server.met\r\n  https://two.example/s.met  \n\nftp://x/y\nhttp://one.example/server.met\n",
    )
    .unwrap();
    w.config = d.0.clone();
    let (r, e) = w.ask(update(vec![url("")]));
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(
        e,
        [Effect::UpdateServerMet(vec![
            "http://one.example/server.met".into(),
            "https://two.example/s.met".into()
        ])]
    );
    // One at a time.
    w.server_met_busy = true;
    let (r, e) = w.ask(update(Vec::new()));
    assert_eq!(
        message(&r),
        "A server list download is already in progress."
    );
    assert_eq!(r.tag(EC_TAG_SERVER_UPDATE_BUSY).unwrap().as_int(), 1);
    assert!(e.is_empty());
}

/// A downloaded list merges as `LoadServerMet` merges one: new usable
/// servers added (and tried by the connector), known ones renamed and
/// given a description, unusable addresses left out.
#[test]
fn a_downloaded_server_list_is_merged() {
    let mut w = World::new();
    let mut known = info(1);
    known.name = "renamed".into();
    known.description = "now described".into();
    let mut fresh = info(7);
    fresh.name = String::new();
    let mut bad = info(8);
    bad.ip = Some(Ipv4Addr::new(0, 1, 2, 3));
    let mut portless = info(9);
    portless.port = 0;
    let added = ec_servers::merge_met(
        &mut w.list,
        &met(&[known, fresh, bad, portless]),
        &mut w.connector,
        None,
        false,
    );
    assert_eq!(added, 1);
    assert!(w.list.changed());
    let names: Vec<&str> = w.list.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        ["renamed", "server 2", "server 3", "Server 10.0.0.7"]
    );
    assert_eq!(w.list.entries()[0].description, "now described");
}

/// `EC_OP_KAD_BOOTSTRAP_FROM_IP`: the node in Kad's order (most significant
/// byte first), unless Kad is disabled.
#[test]
fn kad_is_bootstrapped_from_a_node() {
    let mut w = World::new();
    let req = Packet::new(EC_OP_KAD_BOOTSTRAP_FROM_IP)
        .with(Tag::int(EC_TAG_BOOTSTRAP_IP, 0xC633_6407))
        .with(Tag::int(EC_TAG_BOOTSTRAP_PORT, 4672));
    let (r, e) = w.ask(req.clone());
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(
        e,
        [Effect::BootstrapKad(SocketAddrV4::new(
            Ipv4Addr::new(198, 51, 100, 7),
            4672
        ))]
    );
    w.kad = false;
    let (r, e) = w.ask(req);
    assert_eq!(message(&r), "Kad is disabled in preferences.");
    assert!(e.is_empty());
}

fn message(p: &Packet) -> String {
    p.message().unwrap_or_default()
}

fn srv(n: u8) -> Tag {
    Tag::ipv4(EC_TAG_SERVER, [10, 0, 0, n], 4661)
}

#[test]
fn the_server_list_is_every_server_with_the_live_one_updated() {
    let mut w = World::new();
    let (r, e) = w.ask(Packet::new(EC_OP_GET_SERVER_LIST).with_detail(EC_DETAIL_FULL));
    assert!(e.is_empty());
    assert_eq!(r.opcode, EC_OP_SERVER_LIST);
    let names: Vec<String> = r
        .tags
        .iter()
        .map(|t| t.child_str(EC_TAG_SERVER_NAME))
        .collect();
    assert_eq!(names, ["server 1", "Live Name", "server 3"]);
    // What the logged-in server says of itself: its counts and flags.
    assert_eq!(r.tags[1].child_int(EC_TAG_SERVER_USERS), 77);
    assert_eq!(r.tags[1].child_int(EC_TAG_SERVER_TCP_FLAGS), 0x19);
    assert!(!r.tags[0].has(EC_TAG_SERVER_TCP_FLAGS));
    // Kad only: empty.
    w.ed2k = false;
    let (r, _) = w.ask(Packet::new(EC_OP_GET_SERVER_LIST));
    assert!(r.tags.is_empty());
}

#[test]
fn servers_are_added_and_removed_as_the_server_list_does_it() {
    let mut w = World::new();
    let add = |addr: &str, name: &str| {
        Packet::new(EC_OP_SERVER_ADD)
            .with(Tag::string(EC_TAG_SERVER_ADDRESS, addr))
            .with(Tag::string(EC_TAG_SERVER_NAME, name))
    };
    // Refused: no port, a LAN or invalid address (LAN addresses
    // filtered), one already in the list. (A host name is a dynamic-IP
    // server: see below.)
    for bad in [
        "8.8.8.8:0",
        "8.8.8.8:x",
        "192.168.1.1:4661",
        "0.0.0.0:4661",
        "10.0.0.1:4661",
    ] {
        let (r, e) = w.ask(add(bad, "x"));
        assert_eq!(
            (r.opcode, message(&r)),
            (EC_OP_FAILED, "Server not added".into()),
            "{bad}"
        );
        assert!(e.is_empty());
    }
    assert!(!w.list.changed());
    // No colon: StrToULong of the whole text, so 8.8.8.8 is on port 8, as
    // aMule reads it.
    let (r, _) = w.ask(add("8.8.8.8", "eight"));
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(w.list.entries().last().unwrap().port, 8);
    let (r, _) = w.ask(add("8.8.4.4:4242", ""));
    assert_eq!(r.opcode, EC_OP_NOOP);
    // No name given: the address is its name; it goes last, and is tried.
    let last = w.list.entries().last().unwrap();
    assert_eq!((last.name.as_str(), last.port), ("8.8.4.4:4242", 4242));
    assert!(w.list.changed());
    assert_eq!(
        w.connector.servers().last(),
        Some(&SocketAddr::from(([8, 8, 4, 4], 4242)))
    );

    // Removing: it must be named and known, and not the one we are on.
    let (r, _) = w.ask(Packet::new(EC_OP_SERVER_REMOVE));
    assert_eq!(message(&r), "need to define server to be removed");
    let (r, _) = w.ask(Packet::new(EC_OP_SERVER_REMOVE).with(srv(9)));
    assert_eq!(message(&r), "server not found: [10.0.0.9:4661]");
    let (r, _) = w.ask(Packet::new(EC_OP_SERVER_REMOVE).with(srv(2)));
    assert_eq!(
        message(&r),
        "You are connected to the server you are trying to delete. please disconnect first."
    );
    assert_eq!(w.list.deleted(), 0, "nothing removed yet");
    let (r, e) = w.ask(Packet::new(EC_OP_SERVER_REMOVE).with(srv(3)));
    assert_eq!((r.opcode, e), (EC_OP_NOOP, vec![]));
    assert!(w
        .list
        .find(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 3), 4661))
        .is_none());
    assert!(!w.connector.servers().contains(&a(3)));
    // Counted deleted (`theStats::DeleteServer`), once.
    assert_eq!(w.list.deleted(), 1);
    w.list
        .remove(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 3), 4661));
    assert_eq!(w.list.deleted(), 1);
}

#[test]
fn connecting_and_disconnecting_tell_the_client_what_to_do() {
    let mut w = World::new();
    // Disconnect: hang up, nothing follows.
    let (r, e) = w.ask(Packet::new(EC_OP_SERVER_DISCONNECT));
    assert_eq!((r.opcode, e), (EC_OP_NOOP, vec![Effect::Disconnect]));
    let (_, e) = w.ask(Packet::new(EC_OP_SERVER_DISCONNECT));
    assert!(e.is_empty());
    // One server: that one alone.
    let (r, e) = w.ask(Packet::new(EC_OP_SERVER_CONNECT).with(srv(3)));
    assert_eq!(r.opcode, EC_OP_NOOP);
    let to3 = Next::Connect(Attempt {
        addr: a(3),
        obfuscated: false,
    });
    assert_eq!(e, [Effect::CancelAttempt, Effect::Follow(to3)]);
    let (r, _) = w.ask(Packet::new(EC_OP_SERVER_CONNECT).with(srv(7)));
    assert_eq!(message(&r), "server not found: [10.0.0.7:4661]");
    // Any: a sweep from the top, hanging up on the one we are on first.
    w.connector.logged_in();
    let (_, e) = w.ask(Packet::new(EC_OP_SERVER_CONNECT));
    let to1 = Next::Connect(Attempt {
        addr: a(1),
        obfuscated: false,
    });
    assert_eq!(
        e,
        [
            Effect::CancelAttempt,
            Effect::Disconnect,
            Effect::Follow(to1)
        ]
    );
    w.ed2k = false;
    let (r, e) = w.ask(Packet::new(EC_OP_SERVER_CONNECT));
    assert_eq!(message(&r), "eD2k is disabled in preferences.");
    assert!(e.is_empty());
}

#[test]
fn both_networks_answer_in_words() {
    let strings = |p: &Packet| -> Vec<String> { p.tags.iter().map(Tag::as_str).collect() };
    // Connected to both: already.
    let mut w = World::new();
    let (r, e) = w.ask(Packet::new(EC_OP_CONNECT));
    assert_eq!(r.opcode, EC_OP_STRINGS);
    assert_eq!(
        strings(&r),
        ["Already connected to eD2k.", "Already connected to Kad."]
    );
    assert!(e.is_empty());
    // Disconnected from both, then nothing to do.
    let (r, e) = w.ask(Packet::new(EC_OP_DISCONNECT));
    assert_eq!(
        strings(&r),
        ["Disconnected from eD2k.", "Disconnected from Kad."]
    );
    assert_eq!(e, [Effect::Disconnect, Effect::StopKad]);
    w.kad_running = false;
    w.kad_connected = false;
    let (r, e) = w.ask(Packet::new(EC_OP_DISCONNECT));
    assert_eq!((r.opcode, e), (EC_OP_NOOP, vec![]));
    // Connecting both.
    let (r, e) = w.ask(Packet::new(EC_OP_CONNECT));
    assert_eq!(
        strings(&r),
        ["Connecting to eD2k...", "Connecting to Kad..."]
    );
    assert_eq!(e.last(), Some(&Effect::StartKad));
    assert!(e.contains(&Effect::Follow(Next::Connect(Attempt {
        addr: a(1),
        obfuscated: false
    }))));
    // Neither enabled.
    w.ed2k = false;
    w.kad = false;
    let (r, _) = w.ask(Packet::new(EC_OP_CONNECT));
    assert_eq!(message(&r), "All networks are disabled.");
    // Kad alone.
    let (r, _) = w.ask(Packet::new(EC_OP_KAD_START));
    assert_eq!(message(&r), "Kad is disabled in preferences.");
    w.kad = true;
    let (r, e) = w.ask(Packet::new(EC_OP_KAD_START));
    assert_eq!((r.opcode, e), (EC_OP_NOOP, vec![Effect::StartKad]));
    let (r, e) = w.ask(Packet::new(EC_OP_KAD_STOP));
    assert_eq!((r.opcode, e), (EC_OP_NOOP, vec![]));
    w.kad_running = true;
    let (_, e) = w.ask(Packet::new(EC_OP_KAD_START));
    assert!(e.is_empty(), "already running");
    let (_, e) = w.ask(Packet::new(EC_OP_KAD_STOP));
    assert_eq!(e, [Effect::StopKad]);
    // An empty list: nothing to connect to.
    let mut empty = World::new();
    empty.list = ServerList::default();
    empty.connector = Connector::new(Vec::new(), false, true);
    let (_, e) = empty.ask(Packet::new(EC_OP_SERVER_CONNECT));
    assert_eq!(e, [Effect::CancelAttempt, Effect::Follow(Next::Idle)]);
}

#[test]
fn a_changed_list_is_saved_and_an_unchanged_one_left_alone() {
    let d = TempDir::new("save");
    let file = d.0.join("server.met");
    std::fs::write(&file, met(&[info(1), info(2)]).write()).unwrap();
    let before = std::fs::read(&file).unwrap();
    let mut list = ServerList::load(&d.0, &[a(2), a(1)]);
    // In the order they are tried, with what server.met says.
    assert_eq!(list.entries()[0].name, "server 2");
    list.save_if_changed(&d.0);
    assert_eq!(std::fs::read(&file).unwrap(), before);

    let mut w = World::new();
    w.list = list;
    let (r, _) = w.ask(
        Packet::new(EC_OP_SERVER_ADD)
            .with(Tag::string(EC_TAG_SERVER_ADDRESS, "8.8.8.8:4661"))
            .with(Tag::string(EC_TAG_SERVER_NAME, "Google")),
    );
    assert_eq!(r.opcode, EC_OP_NOOP);
    w.list.save_if_changed(&d.0);
    let saved = ServerMet::read(&std::fs::read(&file).unwrap()).unwrap();
    let got: Vec<(String, u32)> = saved
        .servers
        .iter()
        .map(ServerInfo::from_record)
        .map(|s| (s.name, s.users))
        .collect();
    // server 2 is the one logged into: its live counts went in.
    assert_eq!(
        got,
        [
            ("Live Name".to_string(), 77),
            ("server 1".to_string(), 1000),
            ("Google".to_string(), 0)
        ]
    );
    assert!(!w.list.changed());

    // A removal alone is a change too.
    let mut w = World::new();
    let (r, _) = w.ask(Packet::new(EC_OP_SERVER_REMOVE).with(srv(3)));
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert!(w.list.changed());
    w.list.save_if_changed(&d.0);
    let saved = ServerMet::read(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(saved.servers.len(), 2);
}

/// A scripted eD2k server: each login is answered with a HighID; the
/// connection stays up until the client hangs up.
async fn server(listener: tokio::net::TcpListener) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 5];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                let len = u32::from_le_bytes(head[1..5].try_into().unwrap()) as usize;
                let mut body = vec![0u8; len];
                if len == 0 || s.read_exact(&mut body).await.is_err() {
                    return;
                }
                if body[0] == 0x01 {
                    let mut p = vec![0xE3, 5, 0, 0, 0, 0x40];
                    p.extend_from_slice(&[127, 0, 0, 1]);
                    if s.write_all(&p).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
}

fn record(port: u16, name: &str) -> ServerRecord {
    ServerRecord {
        ip: Ipv4Addr::LOCALHOST,
        port,
        tags: vec![ed2k_codec::Tag::new(
            ServerTag::ServerName.value(),
            TagValue::String(name.into()),
        )],
    }
}

/// Ask for the connection state until its eD2k bits and server port say
/// what `want` wants.
fn state_until(c: &mut Client, want: impl Fn(u64, Option<u16>) -> bool) {
    for _ in 0..100 {
        let r = c
            .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
            .unwrap();
        let cs = r.tag(EC_TAG_CONNSTATE).unwrap();
        let port = cs
            .child(EC_TAG_SERVER)
            .and_then(Tag::as_ipv4)
            .map(|(_, p)| p);
        if want(cs.as_int() & 0x03, port) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the connection state never got there");
}

async fn wait_for_ec(port: u16) {
    let mut tries = 0;
    while tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_err()
    {
        tries += 1;
        assert!(tries < 100, "the daemon never listened for EC");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `amulecmd` against a daemon with two servers known and one added: the
/// list shown, a server picked, refused removal while on it, disconnect,
/// remove, connect to any, the network commands, and `server.met` saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ec_client_drives_the_servers() {
    let d = TempDir::new("drive");
    let mut ports = Vec::new();
    for _ in 0..3 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(l.local_addr().unwrap().port());
        tokio::spawn(server(l));
    }
    let (alpha, beta, gamma) = (ports[0], ports[1], ports[2]);
    let ec_port = free_port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nConnectToKad=0\nConnectToED2K=1\nAutoconnect=0\nFilterLanIPs=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port()
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0xE0,
        servers: vec![record(alpha, "Alpha"), record(beta, "Beta")],
        legacy_counts: false,
    };
    std::fs::write(d.0.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;

    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let names = |c: &mut Client| -> Vec<String> {
            let r = c
                .request(&Packet::new(EC_OP_GET_SERVER_LIST).with_detail(EC_DETAIL_CMD))
                .unwrap();
            assert_eq!(r.opcode, EC_OP_SERVER_LIST);
            r.tags
                .iter()
                .map(|t| t.child_str(EC_TAG_SERVER_NAME))
                .collect()
        };
        let at = |p: u16| Tag::ipv4(EC_TAG_SERVER, [127, 0, 0, 1], p);
        assert_eq!(names(&mut c), ["Alpha", "Beta"]);
        // Not connected (Autoconnect off).
        state_until(&mut c, |bits, _| bits == 0);

        let add = Packet::new(EC_OP_SERVER_ADD)
            .with(Tag::string(
                EC_TAG_SERVER_ADDRESS,
                &format!("127.0.0.1:{gamma}"),
            ))
            .with(Tag::string(EC_TAG_SERVER_NAME, "Gamma"));
        assert_eq!(c.request(&add).unwrap().opcode, EC_OP_NOOP);
        let again = c.request(&add).unwrap();
        assert_eq!(again.message().unwrap(), "Server not added");
        assert_eq!(names(&mut c), ["Alpha", "Beta", "Gamma"]);

        // Beta picked: logged in there.
        let r = c
            .request(&Packet::new(EC_OP_SERVER_CONNECT).with(at(beta)))
            .unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        state_until(&mut c, |bits, p| bits == 1 && p == Some(beta));
        let r = c
            .request(&Packet::new(EC_OP_SERVER_REMOVE).with(at(beta)))
            .unwrap();
        assert!(r
            .message()
            .unwrap()
            .starts_with("You are connected to the server"));
        // Disconnected, and it stays so; then removed.
        let r = c.request(&Packet::new(EC_OP_SERVER_DISCONNECT)).unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        state_until(&mut c, |bits, _| bits == 0);
        std::thread::sleep(Duration::from_millis(1500));
        state_until(&mut c, |bits, _| bits == 0);
        let r = c
            .request(&Packet::new(EC_OP_SERVER_REMOVE).with(at(beta)))
            .unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        assert_eq!(names(&mut c), ["Alpha", "Gamma"]);

        // amulecmd's connect: any server, the first that logs in (two are
        // tried at once without `SafeServerConnect`).
        let r = c.request(&Packet::new(EC_OP_CONNECT)).unwrap();
        assert_eq!(r.opcode, EC_OP_STRINGS);
        assert_eq!(r.message().unwrap(), "Connecting to eD2k...");
        state_until(&mut c, |bits, p| {
            bits == 1 && (p == Some(alpha) || p == Some(gamma))
        });
        let r = c.request(&Packet::new(EC_OP_CONNECT)).unwrap();
        assert_eq!(r.message().unwrap(), "Already connected to eD2k.");
        let r = c.request(&Packet::new(EC_OP_DISCONNECT)).unwrap();
        assert_eq!(r.message().unwrap(), "Disconnected from eD2k.");
        state_until(&mut c, |bits, _| bits == 0);
        assert_eq!(
            c.request(&Packet::new(EC_OP_DISCONNECT)).unwrap().opcode,
            EC_OP_NOOP
        );
        let r = c.request(&Packet::new(EC_OP_KAD_START)).unwrap();
        assert_eq!(r.message().unwrap(), "Kad is disabled in preferences.");
        let r = c
            .request(&Packet::new(EC_OP_SERVER_CONNECT).with(Tag::ipv4(
                EC_TAG_SERVER,
                [1, 2, 3, 4],
                5,
            )))
            .unwrap();
        assert_eq!(r.message().unwrap(), "server not found: [1.2.3.4:5]");
        assert_eq!(
            c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap().opcode,
            EC_OP_NOOP
        );
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    // Changed, so saved: Beta gone, Gamma added.
    let saved = ServerMet::read(&std::fs::read(d.0.join("server.met")).unwrap()).unwrap();
    let got: Vec<(String, u16)> = saved
        .servers
        .iter()
        .map(ServerInfo::from_record)
        .map(|s| (s.name, s.port))
        .collect();
    assert_eq!(
        got,
        [("Alpha".to_string(), alpha), ("Gamma".to_string(), gamma)]
    );
}

/// Kad stopped and started again over EC: the connection state follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ec_client_stops_and_starts_kad() {
    use ed2k_formats::nodes_dat::{Contact, Format, KadUdpKey, NodesDat};
    let d = TempDir::new("kad");
    let ec_port = free_port();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nUDPPort={udp}\nConnectToKad=1\nConnectToED2K=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port()
        ),
    )
    .unwrap();
    let nodes = NodesDat {
        format: Format::V2,
        declared_count: 1,
        contacts: vec![Contact {
            id: ed2k_types::UInt128::new(0x1234),
            ip: Ipv4Addr::new(127, 0, 0, 1),
            udp_port: 1,
            tcp_port: 1,
            version: 8,
            udp_key: Some(KadUdpKey { key: 0, ip: 0 }),
            verified: Some(1),
        }],
        trailing: Vec::new(),
    };
    std::fs::write(d.0.join("nodes.dat"), nodes.write()).unwrap();
    let loaded = config::load(&d.0).unwrap();
    assert!(loaded.client.kad.is_some());
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        // Kad running: bit 0x10, and our Kad ID.
        let running_until = |c: &mut Client, on: bool| {
            for _ in 0..100 {
                let r = c
                    .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
                    .unwrap();
                let cs = r.tag(EC_TAG_CONNSTATE).unwrap();
                if (cs.as_int() & 0x10 != 0) == on && cs.has(EC_TAG_KAD_ID) == on {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            panic!("Kad never got to running={on}");
        };
        running_until(&mut c, true);
        let stop = Packet::new(EC_OP_KAD_STOP);
        assert_eq!(c.request(&stop).unwrap().opcode, EC_OP_NOOP);
        running_until(&mut c, false);
        assert_eq!(c.request(&stop).unwrap().opcode, EC_OP_NOOP);
        let start = Packet::new(EC_OP_KAD_START);
        assert_eq!(c.request(&start).unwrap().opcode, EC_OP_NOOP);
        running_until(&mut c, true);
        // eD2k off, Kad running but not connected: Kad is told to connect.
        let r = c.request(&Packet::new(EC_OP_CONNECT)).unwrap();
        assert_eq!(r.message().unwrap(), "Connecting to Kad...");
        let bye = Packet::new(EC_OP_SHUTDOWN);
        assert_eq!(c.request(&bye).unwrap().opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    // Kad's state was saved when it stopped; eD2k is off, so no server.met.
    assert!(d.0.join("preferencesKad.dat").is_file());
    assert!(!d.0.join("server.met").exists());
}

/// A web server that answers every request with `body`.
async fn web(listener: tokio::net::TcpListener, body: Vec<u8>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let body = body.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(&body).await;
        });
    }
}

/// `EC_OP_SERVER_UPDATE_FROM_URL` through a running daemon: the list
/// fetched over HTTP is merged (a new server added, a known one renamed)
/// and saved, then a server is connected to (`HTTP_ServerMet`: Alpha does
/// not answer, Delta logs us in); `EC_OP_KAD_UPDATE_FROM_URL` replaces
/// `nodes.dat` and remembers the URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_and_node_lists_are_fetched_over_http() {
    let d = TempDir::new("fetch");
    let ec_port = free_port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nUDPPort={}\nConnectToKad=0\nConnectToED2K=1\nAutoconnect=0\nFilterLanIPs=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port(),
            free_port()
        ),
    )
    .unwrap();
    let alpha = free_port();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let delta = l.local_addr().unwrap().port();
    tokio::spawn(server(l));
    let met = |servers: Vec<ServerRecord>| {
        ServerMet {
            version: 0xE0,
            servers,
            legacy_counts: false,
        }
        .write()
    };
    std::fs::write(d.0.join("server.met"), met(vec![record(alpha, "Alpha")])).unwrap();
    // Served gzipped, as list sites often do.
    let served = {
        use std::io::Write;
        let plain = met(vec![record(alpha, "Alpha Renamed"), record(delta, "Delta")]);
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&plain).unwrap();
        e.finish().unwrap()
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let met_url = format!(
        "http://127.0.0.1:{}/server.met",
        l.local_addr().unwrap().port()
    );
    tokio::spawn(web(l, served));
    let nodes = b"not really a nodes.dat".to_vec();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nodes_url = format!(
        "http://127.0.0.1:{}/nodes.dat",
        l.local_addr().unwrap().port()
    );
    tokio::spawn(web(l, nodes.clone()));
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;

    let dir = d.0.clone();
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let names = |c: &mut Client| -> Vec<String> {
            let r = c
                .request(&Packet::new(EC_OP_GET_SERVER_LIST).with_detail(EC_DETAIL_CMD))
                .unwrap();
            r.tags
                .iter()
                .map(|t| t.child_str(EC_TAG_SERVER_NAME))
                .collect()
        };
        assert_eq!(names(&mut c), ["Alpha"]);
        let r = c
            .request(
                &Packet::new(EC_OP_SERVER_UPDATE_FROM_URL)
                    .with(Tag::string(EC_TAG_STRING, &met_url)),
            )
            .unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        let mut got = Vec::new();
        for _ in 0..100 {
            got = names(&mut c);
            if got.len() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(got, ["Alpha Renamed", "Delta"]);
        // Not connected before (Autoconnect off): now logged into Delta.
        state_until(&mut c, |bits, p| bits == 1 && p == Some(delta));

        let r = c
            .request(
                &Packet::new(EC_OP_KAD_UPDATE_FROM_URL)
                    .with(Tag::string(EC_TAG_STRING, &nodes_url)),
            )
            .unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        let mut replaced = false;
        for _ in 0..100 {
            if std::fs::read(dir.join("nodes.dat")).is_ok_and(|b| b == nodes) {
                replaced = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(replaced, "nodes.dat was not replaced");
        assert_eq!(
            c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap().opcode,
            EC_OP_NOOP
        );
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    // The merged list was saved, and the nodes URL remembered.
    let saved = ServerMet::read(&std::fs::read(d.0.join("server.met")).unwrap()).unwrap();
    assert_eq!(saved.servers.len(), 2);
    let conf = std::fs::read_to_string(d.0.join("amule.conf")).unwrap();
    assert!(conf.contains("KadNodesUrl=http://127.0.0.1:"), "{conf}");
}

/// `staticservers.dat` (`LoadStaticServers`): `host:port,priority,name`,
/// comments and malformed lines skipped, an out-of-range priority normal,
/// an empty name the address; a host name kept for a dynamic-IP server
/// (and left out of the order until it is resolved).
#[test]
fn static_servers_are_read_as_amule_reads_them() {
    let d = TempDir::new("statics-read");
    std::fs::write(
        d.0.join("staticservers.dat"),
        "# comment\n/ another\n\n10.0.0.1:4661,1,First\n10.0.0.2:4662,,  \n\
         10.0.0.3:4663,7,Third\nexample.org:4661,0,Named\n10.0.0.4:4664,0\n10.0.0.5:0,0,No port\n",
    )
    .unwrap();
    let got = ec_servers::read_static_servers(&d.0);
    let v4 = |n: u8, p: u16| SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, n), p);
    let st = |host: &str, port: u16, preference: u32, name: &str| ec_servers::StaticServer {
        host: host.into(),
        port,
        preference,
        name: name.into(),
    };
    assert_eq!(
        got,
        [
            st("10.0.0.1", 4661, 1, "First"),
            st("10.0.0.2", 4662, 0, "10.0.0.2:4662"),
            st("10.0.0.3", 4663, 0, "Third"),
            st("example.org", 4661, 0, "Named"),
        ]
    );
    assert_eq!(got[3].addr(), None);
    // In the order to try: high priority first, statics after the others
    // of theirs.
    let order = config::with_statics(&met(&[info(9)]), &got, true);
    let want: Vec<SocketAddr> = [v4(9, 4661), v4(1, 4661), v4(2, 4662), v4(3, 4663)]
        .into_iter()
        .map(SocketAddr::V4)
        .collect();
    assert_eq!(order, want);
    // `Scoresystem` off: the list's order, statics after the others.
    let order = config::with_statics(&met(&[info(9)]), &got, false);
    let want: Vec<SocketAddr> = [v4(9, 4661), v4(1, 4661), v4(2, 4662), v4(3, 4663)]
        .into_iter()
        .map(SocketAddr::V4)
        .collect();
    assert_eq!(order, want);
}

/// Static servers in the list: marked from `staticservers.dat`, shown with
/// `EC_TAG_SERVER_STATIC`, set and unset by ECID with
/// `EC_OP_SERVER_SET_STATIC_PRIO` (the file rewritten), their priority set
/// too; one the user removes is written out of the file.
#[test]
fn static_servers_are_kept_shown_and_set() {
    let d = TempDir::new("statics");
    std::fs::write(
        d.0.join("staticservers.dat"),
        "10.0.0.3:4661,1,Static Three\n",
    )
    .unwrap();
    let addrs = [a(1), a(2), a(3)];
    std::fs::write(
        d.0.join("server.met"),
        met(&[info(1), info(2), info(3)]).write(),
    )
    .unwrap();
    let mut w = World::new();
    w.list = ServerList::load(&d.0, &addrs);
    w.config = d.0.clone();
    let v4 = |n: u8| SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, n), 4661);
    assert!(w.list.is_static(v4(3)) && !w.list.is_static(v4(1)));
    assert_eq!(w.list.find(v4(3)).unwrap().name, "Static Three");
    assert_eq!(w.list.find(v4(3)).unwrap().preference, 1);
    let statics = |w: &mut World| -> Vec<bool> {
        let (r, _) = w.ask(Packet::new(EC_OP_GET_SERVER_LIST).with_detail(EC_DETAIL_FULL));
        r.tags
            .iter()
            .map(|t| t.child_int(EC_TAG_SERVER_STATIC) == 1)
            .collect()
    };
    assert_eq!(statics(&mut w), [false, false, true]);

    // Server 1 made static and low priority.
    let set = Packet::new(EC_OP_SERVER_SET_STATIC_PRIO)
        .with(Tag::int(EC_TAG_SERVER, 1))
        .with(Tag::int(EC_TAG_SERVER_STATIC, 1))
        .with(Tag::int(EC_TAG_SERVER_PRIO, 2));
    let (r, _) = w.ask(set);
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(statics(&mut w), [true, false, true]);
    assert_eq!(w.list.find(v4(1)).unwrap().preference, 2);
    // Written when made static, before the priority changed (as in aMule:
    // SetStaticServer saves, SetServerPrio does not).
    let file = std::fs::read_to_string(d.0.join("staticservers.dat")).unwrap();
    assert_eq!(
        file,
        "10.0.0.1:4661,1,server 1\n10.0.0.3:4661,1,Static Three\n"
    );
    // Unset; an unknown ECID changes nothing.
    let unset = Packet::new(EC_OP_SERVER_SET_STATIC_PRIO)
        .with(Tag::int(EC_TAG_SERVER, 1))
        .with(Tag::int(EC_TAG_SERVER_STATIC, 0));
    w.ask(unset);
    let (r, _) = w.ask(
        Packet::new(EC_OP_SERVER_SET_STATIC_PRIO)
            .with(Tag::int(EC_TAG_SERVER, 99))
            .with(Tag::int(EC_TAG_SERVER_STATIC, 1)),
    );
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(statics(&mut w), [false, false, true]);
    // Removed by the user: gone from the file too.
    let (r, _) = w.ask(Packet::new(EC_OP_SERVER_REMOVE).with(srv(3)));
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(
        std::fs::read_to_string(d.0.join("staticservers.dat")).unwrap(),
        ""
    );
}

/// `AutoConnectStaticOnly`: a sweep tries the static servers only, and
/// none starts without one.
#[test]
fn static_only_connecting_tries_the_static_servers() {
    let t = Instant::now();
    let mut c = Connector::new(vec![a(1), a(2), a(3)], false, true);
    c.set_static_only(true);
    assert_eq!(c.start(t), Next::Idle);
    c.set_static(a(2), true);
    let tried = |n: Next| match n {
        Next::Connect(at) => Some(at.addr),
        _ => None,
    };
    assert_eq!(tried(c.start(t)), Some(a(2)));
    assert!(matches!(c.failed(t), Next::RetryAt(_)));
    c.set_static_only(false);
    assert_eq!(tried(c.start(t)), Some(a(1)));
}

/// Dynamic-IP servers: kept by host name from `server.met` (`ST_DYNIP`,
/// no IP yet), `staticservers.dat` and `EC_OP_SERVER_ADD`; resolved, then
/// tried at their address; a new address takes the old one's place; the
/// static file written with the name.
#[test]
fn dynamic_ip_servers_are_kept_by_name_and_resolved() {
    let d = TempDir::new("dynip");
    let mut named = info(5);
    named.ip = Some(Ipv4Addr::UNSPECIFIED);
    named.dyn_ip = "Dyn.Example.org".into();
    named.name = "Dynamic".into();
    std::fs::write(d.0.join("server.met"), met(&[info(1), named]).write()).unwrap();
    std::fs::write(
        d.0.join("staticservers.dat"),
        "static.example.org:4242,0,Static Dyn\n",
    )
    .unwrap();
    let mut w = World::new();
    w.list = ServerList::load(&d.0, &[a(1)]);
    w.config = d.0.clone();
    let mut unresolved = w.list.unresolved();
    unresolved.sort();
    assert_eq!(
        unresolved,
        [
            ("Dyn.Example.org".to_string(), 4661),
            ("static.example.org".to_string(), 4242)
        ]
    );
    // Added over EC by name: looked up; the same name again is refused.
    let add = |host: &str| {
        Packet::new(EC_OP_SERVER_ADD)
            .with(Tag::string(EC_TAG_SERVER_ADDRESS, host))
            .with(Tag::string(EC_TAG_SERVER_NAME, "Added"))
    };
    let (r, e) = w.ask(add("added.example.org:4663"));
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(e, [Effect::Resolve("added.example.org".into(), 4663)]);
    let (r, e) = w.ask(add("ADDED.example.org:4663"));
    assert_eq!(message(&r), "Server not added");
    assert!(e.is_empty());
    assert_eq!(w.list.unresolved().len(), 3);

    // Resolved: given its IP; findable and pingable by address.
    let ip = Ipv4Addr::new(198, 51, 100, 9);
    assert_eq!(w.list.resolved("dyn.example.org", 4661, ip), Some(None));
    assert_eq!(w.list.resolved("dyn.example.org", 4661, ip), None);
    let at = SocketAddrV4::new(ip, 4661);
    assert_eq!(w.list.find(at).unwrap().name, "Dynamic");
    let moved = Ipv4Addr::new(198, 51, 100, 10);
    assert_eq!(
        w.list.resolved("dyn.example.org", 4661, moved),
        Some(Some(at))
    );
    // The connector keeps its place.
    let mut c = Connector::new(vec![a(1), SocketAddr::V4(at)], false, true);
    c.replace(
        SocketAddr::V4(at),
        SocketAddr::V4(SocketAddrV4::new(moved, 4661)),
    );
    assert_eq!(
        c.servers()[1],
        SocketAddr::V4(SocketAddrV4::new(moved, 4661))
    );

    // The static one, resolved: static, and written back by name.
    let sip = Ipv4Addr::new(198, 51, 100, 11);
    w.list.resolved("static.example.org", 4242, sip);
    let sa = SocketAddrV4::new(sip, 4242);
    assert!(w.list.is_static(sa));
    w.list.save_statics(&d.0);
    assert_eq!(
        std::fs::read_to_string(d.0.join("staticservers.dat")).unwrap(),
        "static.example.org:4242,0,Static Dyn\n"
    );
    // Saved with its name in server.met (ST_DYNIP).
    w.list.save_if_changed(&d.0);
    let saved = ServerMet::read(&std::fs::read(d.0.join("server.met")).unwrap()).unwrap();
    let dyns: Vec<String> = saved
        .servers
        .iter()
        .map(ServerInfo::from_record)
        .map(|s| s.dyn_ip)
        .filter(|d| !d.is_empty())
        .collect();
    assert_eq!(dyns.len(), 3);
}

/// A server added over EC by host name (`localhost`) through a running
/// daemon: listed at once, resolved, then logged into.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_added_by_name_is_resolved_and_connected_to() {
    let d = TempDir::new("dyn-daemon");
    let ec_port = free_port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nUDPPort={}\nConnectToKad=0\nConnectToED2K=1\nAutoconnect=0\nFilterLanIPs=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port(),
            free_port()
        ),
    )
    .unwrap();
    // Alpha answers nothing.
    let alpha = free_port();
    std::fs::write(
        d.0.join("server.met"),
        ServerMet {
            version: 0xE0,
            servers: vec![record(alpha, "Alpha")],
            legacy_counts: false,
        }
        .write(),
    )
    .unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let beta = l.local_addr().unwrap().port();
    tokio::spawn(server(l));
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let add = Packet::new(EC_OP_SERVER_ADD)
            .with(Tag::string(
                EC_TAG_SERVER_ADDRESS,
                &format!("localhost:{beta}"),
            ))
            .with(Tag::string(EC_TAG_SERVER_NAME, "Beta"));
        assert_eq!(c.request(&add).unwrap().opcode, EC_OP_NOOP);
        // Listed by name; its address once resolved.
        let mut found = None;
        for _ in 0..100 {
            let r = c
                .request(&Packet::new(EC_OP_GET_SERVER_LIST).with_detail(EC_DETAIL_CMD))
                .unwrap();
            found = r
                .tags
                .iter()
                .find(|t| t.child_str(EC_TAG_SERVER_NAME) == "Beta")
                .and_then(Tag::as_ipv4);
            if found.is_some_and(|(ip, _)| ip != [0; 4]) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(found, Some(([127, 0, 0, 1], beta)));
        let r = c.request(&Packet::new(EC_OP_CONNECT)).unwrap();
        assert_eq!(r.message().unwrap(), "Connecting to eD2k...");
        state_until(&mut c, |bits, p| bits == 1 && p == Some(beta));
        assert_eq!(
            c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap().opcode,
            EC_OP_NOOP
        );
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    // Kept by name in server.met.
    let saved = ServerMet::read(&std::fs::read(d.0.join("server.met")).unwrap()).unwrap();
    assert!(saved
        .servers
        .iter()
        .map(ServerInfo::from_record)
        .any(|s| s.dyn_ip == "localhost" && s.port == beta));
}

/// `~CServerList`: with eD2k on, `server.met` is written at shutdown even
/// when nothing changed (here: one written with the old `0x0E` header
/// comes back with aMule's `0xE0`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_list_is_written_at_every_shutdown() {
    let d = TempDir::new("save-at-exit");
    let ec_port = free_port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nUDPPort={}\nConnectToKad=0\nConnectToED2K=1\nAutoconnect=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port(),
            free_port()
        ),
    )
    .unwrap();
    let old = ServerMet {
        version: 0x0E,
        servers: vec![record(free_port(), "Alpha")],
        legacy_counts: false,
    }
    .write();
    assert_eq!(old[0], 0x0E);
    std::fs::write(d.0.join("server.met"), &old).unwrap();
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        assert_eq!(
            c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap().opcode,
            EC_OP_NOOP
        );
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    let now = std::fs::read(d.0.join("server.met")).unwrap();
    assert_eq!(now[0], 0xE0);
    assert_eq!(ServerMet::read(&now).unwrap().servers.len(), 1);
}

/// A server that, after the login, says its own host name
/// (`[emDynIP: ...]`) and answers `OP_GETSERVERLIST` with `told`.
async fn telling_server(listener: tokio::net::TcpListener, told: Vec<SocketAddrV4>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let packet = |op: u8, payload: &[u8]| {
        let mut p = vec![0xE3];
        p.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
        p.push(op);
        p.extend_from_slice(payload);
        p
    };
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let told = told.clone();
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 5];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                let len = u32::from_le_bytes(head[1..5].try_into().unwrap()) as usize;
                let mut body = vec![0u8; len];
                if len == 0 || s.read_exact(&mut body).await.is_err() {
                    return;
                }
                let reply = match body[0] {
                    // Login: a message naming its host, then the ID.
                    0x01 => {
                        let text = b"welcome [emDynIP: dyn.example.org]";
                        let mut m = (text.len() as u16).to_le_bytes().to_vec();
                        m.extend_from_slice(text);
                        let mut out = packet(0x38, &m);
                        out.extend(packet(0x40, &[127, 0, 0, 1]));
                        out
                    }
                    // OP_GETSERVERLIST
                    0x14 => {
                        let mut l = vec![told.len() as u8];
                        for a in &told {
                            l.extend_from_slice(&a.ip().octets());
                            l.extend_from_slice(&a.port().to_le_bytes());
                        }
                        packet(0x32, &l)
                    }
                    _ => continue,
                };
                if s.write_all(&reply).await.is_err() {
                    return;
                }
            }
        });
    }
}

/// With `AddServerListFromServer`, the server logged into is asked for its
/// list (`OP_GETSERVERLIST`); the usable servers it names are added,
/// named after their address, and the list saved; its own
/// `[emDynIP: ...]` is kept as its host name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_tells_its_list_and_its_name() {
    let d = TempDir::new("told");
    let ec_port = free_port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nUDPPort={}\nConnectToKad=0\nConnectToED2K=1\nAutoconnect=1\nFilterLanIPs=0\n\
             AddServerListFromServer=1\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port(),
            free_port()
        ),
    )
    .unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alpha = l.local_addr().unwrap().port();
    let other = free_port();
    let told = vec![
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, other),
        // Unusable, and already listed: not added.
        SocketAddrV4::new(Ipv4Addr::new(0, 1, 2, 3), 4661),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, alpha),
    ];
    tokio::spawn(telling_server(l, told));
    std::fs::write(
        d.0.join("server.met"),
        ServerMet {
            version: 0xE0,
            servers: vec![record(alpha, "Alpha")],
            legacy_counts: false,
        }
        .write(),
    )
    .unwrap();
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        state_until(&mut c, |bits, p| bits == 1 && p == Some(alpha));
        let mut names = Vec::new();
        for _ in 0..100 {
            let r = c
                .request(&Packet::new(EC_OP_GET_SERVER_LIST).with_detail(EC_DETAIL_CMD))
                .unwrap();
            names = r
                .tags
                .iter()
                .map(|t| t.child_str(EC_TAG_SERVER_NAME))
                .collect();
            if names.len() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(names, ["Alpha".to_string(), format!("127.0.0.1:{other}")]);
        assert_eq!(
            c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap().opcode,
            EC_OP_NOOP
        );
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    let saved = ServerMet::read(&std::fs::read(d.0.join("server.met")).unwrap()).unwrap();
    let got: Vec<(u16, String)> = saved
        .servers
        .iter()
        .map(ServerInfo::from_record)
        .map(|s| (s.port, s.dyn_ip))
        .collect();
    assert_eq!(
        got,
        [
            (alpha, "dyn.example.org".to_string()),
            (other, String::new())
        ]
    );
}

/// `[emDynIP: ...]` on a static server: its mark follows the new name, and
/// `staticservers.dat` is written with it.
#[test]
fn a_static_server_keeps_its_mark_when_it_names_itself() {
    let d = TempDir::new("dyn-static");
    std::fs::write(d.0.join("staticservers.dat"), "10.0.0.1:4661,0,One\n").unwrap();
    std::fs::write(d.0.join("server.met"), met(&[info(1)]).write()).unwrap();
    let mut list = ServerList::load(&d.0, &[a(1)]);
    let at = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4661);
    assert!(list.is_static(at));
    list.set_dyn_ip(at, "one.example.org");
    assert!(list.is_static(at));
    assert_eq!(list.find(at).unwrap().dyn_ip, "one.example.org");
    assert!(list.changed());
    list.save_statics(&d.0);
    assert_eq!(
        std::fs::read_to_string(d.0.join("staticservers.dat")).unwrap(),
        "one.example.org:4661,0,One\n"
    );
}

/// `EC_OP_ADD_LINK` with the other kinds of link (`AddED2KLink`): a server
/// link lists the server (named after its IP; one with a host name or
/// already listed refused), a server-list link fetches and merges that
/// list; and with `AddNewFilesPaused` a file link's download starts paused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_and_server_list_links_and_paused_downloads() {
    let d = TempDir::new("links");
    let ec_port = free_port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nUDPPort={}\nConnectToKad=0\nConnectToED2K=1\nAutoconnect=0\nFilterLanIPs=0\n\
             AddNewFilesPaused=1\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port(),
            free_port(),
        ),
    )
    .unwrap();
    let alpha = free_port();
    let listed = |servers: Vec<ServerRecord>| {
        ServerMet {
            version: 0xE0,
            servers,
            legacy_counts: false,
        }
        .write()
    };
    std::fs::write(d.0.join("server.met"), listed(vec![record(alpha, "Alpha")])).unwrap();
    let delta = free_port();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let list_url = format!(
        "http://127.0.0.1:{}/server.met",
        l.local_addr().unwrap().port()
    );
    tokio::spawn(web(l, listed(vec![record(delta, "Delta")])));
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let mut add = |link: &str| {
            c.request(&Packet::new(EC_OP_ADD_LINK).with(Tag::string(EC_TAG_STRING, link)))
                .unwrap()
                .opcode
        };
        let gamma = free_port();
        assert_eq!(
            add(&format!("ed2k://|server|127.0.0.1|{gamma}|/")),
            EC_OP_NOOP
        );
        assert_ne!(
            add(&format!("ed2k://|server|127.0.0.1|{gamma}|/")),
            EC_OP_NOOP
        );
        assert_ne!(add("ed2k://|server|example.org|4661|/"), EC_OP_NOOP);
        assert_eq!(add(&format!("ed2k://|serverlist|{list_url}|/")), EC_OP_NOOP);
        let file = format!("ed2k://|file|paused.bin|1000|{}|/", "42".repeat(16));
        assert_eq!(add(&file), EC_OP_NOOP);
        let mut names = Vec::new();
        for _ in 0..100 {
            let r = c
                .request(&Packet::new(EC_OP_GET_SERVER_LIST).with_detail(EC_DETAIL_CMD))
                .unwrap();
            names = r
                .tags
                .iter()
                .map(|t| t.child_str(EC_TAG_SERVER_NAME))
                .collect::<Vec<_>>();
            if names.len() == 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(names, ["Alpha", "127.0.0.1", "Delta"]);
        let mut status = 0;
        for _ in 0..100 {
            let q = c.request(&Packet::new(EC_OP_GET_DLOAD_QUEUE)).unwrap();
            if let Some(t) = q.tags.first() {
                status = t.child_int(EC_TAG_PARTFILE_STATUS);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(status, u64::from(crate::ec::ps::PAUSED));
        assert_eq!(
            c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap().opcode,
            EC_OP_NOOP
        );
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `FilterServers` after the IP filter changed: the servers it now blocks
/// leave the list, counted filtered and deleted, one known by its host
/// name spared; when the one we are logged into goes, we hang up and
/// connect to another.
#[test]
fn a_changed_ip_filter_drops_the_servers_it_blocks() {
    use ed2k_formats::ipfilter::{IpFilter, IpFilterFile};
    use remule_core::ip_filter::AddressFilter;

    let addrs = [a(1), a(2), a(3)];
    let mut by_name = info(3);
    by_name.dyn_ip = "server3.example".into();
    let mut list = ServerList::new(&addrs, Some(&met(&[info(1), info(2), by_name])));
    let mut connector = Connector::new(addrs.to_vec(), false, true);
    connector.connect_to(a(2));
    connector.logged_in();
    let none = AddressFilter::new(IpFilter::default(), 127, true, true);
    let now = Instant::now();
    assert!(ec_servers::filter_servers(&mut list, &mut connector, &none, now).is_empty());
    assert_eq!(list.entries().len(), 3);
    // 10.0.0.2 and .3 blocked: .2 goes (ours: hang up, try .1); .3 is
    // known by name and stays.
    let file = IpFilterFile::parse(b"10.0.0.2 - 10.0.0.3 , 100 , test\n");
    let filter = AddressFilter::new(IpFilter::build(&[&file]), 127, true, true);
    let e = ec_servers::filter_servers(&mut list, &mut connector, &filter, now);
    let to1 = Next::Connect(Attempt {
        addr: a(1),
        obfuscated: false,
    });
    assert_eq!(
        e,
        [
            Effect::CancelAttempt,
            Effect::Disconnect,
            Effect::Follow(to1)
        ]
    );
    let left: Vec<_> = list.entries().iter().map(|s| s.ip).collect();
    assert_eq!(
        left,
        [
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            Some(Ipv4Addr::new(10, 0, 0, 3))
        ]
    );
    assert_eq!((list.deleted(), filter.filtered_servers()), (1, 1));
    // Not logged into one of them: nothing more to do.
    let file = IpFilterFile::parse(b"10.0.0.1 - 10.0.0.1 , 100 , test\n");
    let filter = AddressFilter::new(IpFilter::build(&[&file]), 127, true, true);
    let e = ec_servers::filter_servers(&mut list, &mut connector, &filter, now);
    assert!(e.is_empty(), "{e:?}");
    assert_eq!(list.entries().len(), 1);
}

/// `SendListToServer`'s legacy limit: the server list's soft and hard
/// limits of the server we are on, 0 when it does not know them.
#[test]
fn a_servers_file_limits_come_from_the_list() {
    let mut known = info(1);
    known.soft_files = 300;
    known.hard_files = 400;
    let addrs: Vec<SocketAddr> = vec!["10.0.0.1:4661".parse().unwrap()];
    let list = ServerList::new(&addrs, Some(&met(&[known])));
    assert_eq!(
        list.file_limits("10.0.0.1:4661".parse().unwrap()),
        (300, 400)
    );
    assert_eq!(list.file_limits("10.0.0.9:4661".parse().unwrap()), (0, 0));
    // What the server advertises replaces them.
    let mut list = list;
    list.set_file_limits("10.0.0.1:4661".parse().unwrap(), 1000, 2000);
    assert_eq!(
        list.file_limits("10.0.0.1:4661".parse().unwrap()),
        (1000, 2000)
    );
    assert!(list.changed());
    let l = remule_core::publish::OfferLimits::legacy(300, 400);
    assert_eq!(l.packet, 200);
    assert_eq!(
        remule_core::publish::OfferLimits::legacy(300, 50).packet,
        49
    );
}

/// `ApplyNetworkChange`: eD2k switched off in the preferences hangs up on
/// the server, and the server requests are refused from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ed2k_switched_off_disconnects() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let d = TempDir::new("ed2k-off");
    let ec_port = free_port();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nConnectToKad=0\nConnectToED2K=1\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port()
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![ServerRecord {
            ip: Ipv4Addr::LOCALHOST,
            port: server_port,
            tags: Vec::new(),
        }],
        legacy_counts: false,
    };
    std::fs::write(d.0.join("server.met"), met.write()).unwrap();
    // The server: a HighID for the login, then it tells when we hang up.
    let (closed_tx, closed) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let mut answered = false;
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) if !answered => {
                    answered = true;
                    let _ = s.write_all(&[0xE3, 5, 0, 0, 0, 0x40, 127, 0, 0, 1]).await;
                }
                Ok(_) => {}
            }
        }
        let _ = closed_tx.send(());
    });
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    let c = tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        // Logged in: an ID in the connection state.
        for _ in 0..100 {
            let r = c
                .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
                .unwrap();
            if r.tag(EC_TAG_CONNSTATE)
                .is_some_and(|t| t.as_int() & 0x01 != 0)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let off = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_NETWORK_ED2K, 0)));
        assert_eq!(c.request(&off).unwrap().opcode, EC_OP_NOOP);
        c
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), closed)
        .await
        .expect("the server connection stayed up")
        .unwrap();
    tokio::task::spawn_blocking(move || {
        let mut c = c;
        let r = c.request(&Packet::new(EC_OP_SERVER_CONNECT)).unwrap();
        assert_eq!(r.opcode, EC_OP_FAILED);
        let bye = Packet::new(EC_OP_SHUTDOWN);
        assert_eq!(c.request(&bye).unwrap().opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `ApplyNetworkChange`: eD2k switched on in a daemon started without it
/// reads `server.met`, and a server can then be connected to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ed2k_switched_on_reads_the_servers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let d = TempDir::new("ed2k-on");
    let ec_port = free_port();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nConnectToKad=0\nConnectToED2K=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port()
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![ServerRecord {
            ip: Ipv4Addr::LOCALHOST,
            port: server_port,
            tags: Vec::new(),
        }],
        legacy_counts: false,
    };
    std::fs::write(d.0.join("server.met"), met.write()).unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let mut answered = false;
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if !answered {
                answered = true;
                let _ = s.write_all(&[0xE3, 5, 0, 0, 0, 0x40, 127, 0, 0, 1]).await;
            }
        }
    });
    let loaded = config::load(&d.0).unwrap();
    assert!(loaded.client.servers.is_empty());
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let list = |c: &mut Client| {
            c.request(&Packet::new(EC_OP_GET_SERVER_LIST))
                .unwrap()
                .tags
                .len()
        };
        assert_eq!(list(&mut c), 0, "eD2k off");
        // `EC_TAG_NETWORKS_ENABLED`: eD2k 0x01, Kad 0x02, as now set.
        let networks = |c: &mut Client| {
            c.request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
                .unwrap()
                .tag(EC_TAG_CONNSTATE)
                .unwrap()
                .child_int(EC_TAG_NETWORKS_ENABLED)
        };
        assert_eq!(networks(&mut c), 0);
        let on = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_NETWORK_ED2K, 1)));
        assert_eq!(c.request(&on).unwrap().opcode, EC_OP_NOOP);
        let mut n = 0;
        for _ in 0..50 {
            n = list(&mut c);
            if n == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(n, 1, "server.met read");
        // The connection state follows within a tick.
        let mut on = 0;
        for _ in 0..30 {
            on = networks(&mut c);
            if on == 0x01 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(on, 0x01);
        let r = c.request(&Packet::new(EC_OP_SERVER_CONNECT)).unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        let mut connected = false;
        for _ in 0..100 {
            let r = c
                .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
                .unwrap();
            if r.tag(EC_TAG_CONNSTATE)
                .is_some_and(|t| t.as_int() & 0x01 != 0)
            {
                connected = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(connected, "logged into the server");
        let bye = Packet::new(EC_OP_SHUTDOWN);
        assert_eq!(c.request(&bye).unwrap().opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `ApplyNetworkChange`: Kad switched off in the preferences stops it, and
/// it cannot be started until switched on again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kad_switched_off_stops_it() {
    use ed2k_formats::nodes_dat::{Contact, Format, KadUdpKey, NodesDat};
    let d = TempDir::new("kad-off");
    let ec_port = free_port();
    let udp = free_port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nUDPPort={udp}\nConnectToKad=1\nConnectToED2K=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port()
        ),
    )
    .unwrap();
    let nodes = NodesDat {
        format: Format::V2,
        declared_count: 1,
        contacts: vec![Contact {
            id: ed2k_types::UInt128::new(0x1234),
            ip: Ipv4Addr::new(127, 0, 0, 1),
            udp_port: 1,
            tcp_port: 1,
            version: 8,
            udp_key: Some(KadUdpKey { key: 0, ip: 0 }),
            verified: Some(1),
        }],
        trailing: Vec::new(),
    };
    std::fs::write(d.0.join("nodes.dat"), nodes.write()).unwrap();
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let running_until = |c: &mut Client, on: bool| {
            for _ in 0..100 {
                let r = c
                    .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
                    .unwrap();
                if (r.tag(EC_TAG_CONNSTATE).unwrap().as_int() & 0x10 != 0) == on {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            panic!("Kad never got to running={on}");
        };
        let kad = |on: u64| {
            Packet::new(EC_OP_SET_PREFERENCES)
                .with_detail(EC_DETAIL_FULL)
                .with(
                    Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                        .with(Tag::int(EC_TAG_NETWORK_KADEMLIA, on)),
                )
        };
        running_until(&mut c, true);
        assert_eq!(c.request(&kad(0)).unwrap().opcode, EC_OP_NOOP);
        running_until(&mut c, false);
        let start = Packet::new(EC_OP_KAD_START);
        let r = c.request(&start).unwrap();
        assert_eq!(r.opcode, EC_OP_FAILED);
        assert_eq!(r.message().unwrap(), "Kad is disabled in preferences.");
        // Switched on, Kad is not started by itself, but may be.
        assert_eq!(c.request(&kad(1)).unwrap().opcode, EC_OP_NOOP);
        std::thread::sleep(Duration::from_millis(300));
        running_until(&mut c, false);
        assert_eq!(c.request(&start).unwrap().opcode, EC_OP_NOOP);
        running_until(&mut c, true);
        // The client UDP port disabled: Kad runs on, but once stopped is
        // not started again (`StartKad`: "cannot be used if UDP port is
        // disabled").
        let no_udp = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_CONN_UDP_DISABLE, 1)));
        assert_eq!(c.request(&no_udp).unwrap().opcode, EC_OP_NOOP);
        std::thread::sleep(Duration::from_millis(300));
        running_until(&mut c, true);
        assert_eq!(
            c.request(&Packet::new(EC_OP_KAD_STOP)).unwrap().opcode,
            EC_OP_NOOP
        );
        running_until(&mut c, false);
        assert_eq!(c.request(&start).unwrap().opcode, EC_OP_NOOP);
        std::thread::sleep(Duration::from_millis(500));
        running_until(&mut c, false);
        let bye = Packet::new(EC_OP_SHUTDOWN);
        assert_eq!(c.request(&bye).unwrap().opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `RebindP2PSockets`: the P2P TCP port changed over EC is listened on at
/// once, the old one let go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_tcp_port_is_listened_on_at_once() {
    let d = TempDir::new("tcp-rebind");
    let ec_port = free_port();
    let old = free_port();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={old}\nConnectToKad=0\nConnectToED2K=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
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
    wait_for_ec(ec_port).await;
    let new = free_port();
    let accepts = |port: u16| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
    tokio::task::spawn_blocking(move || {
        assert!(accepts(old));
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let set = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(
                Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                    .with(Tag::int(EC_TAG_CONN_TCP_PORT, new.into())),
            );
        assert_eq!(c.request(&set).unwrap().opcode, EC_OP_NOOP);
        let mut moved = false;
        for _ in 0..50 {
            if accepts(new) && !accepts(old) {
                moved = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(moved, "still on {old}");
        // Its own port again: no refusal.
        assert_eq!(c.request(&set).unwrap().opcode, EC_OP_NOOP);
        let bye = Packet::new(EC_OP_SHUTDOWN);
        assert_eq!(c.request(&bye).unwrap().opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `RebindP2PSockets`: the client UDP port changed over EC is bound at
/// once, the old one let go, and Kad runs on the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_udp_port_is_bound_at_once() {
    use ed2k_formats::nodes_dat::{Contact, Format, KadUdpKey, NodesDat};
    let d = TempDir::new("udp-rebind");
    let ec_port = free_port();
    // Ports outside the ephemeral range (`test_ports`), so no other test
    // takes them meanwhile.
    let (old, new) = (free_port(), free_port());
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nUDPPort={old}\nConnectToKad=1\nConnectToED2K=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port()
        ),
    )
    .unwrap();
    let nodes = NodesDat {
        format: Format::V2,
        declared_count: 1,
        contacts: vec![Contact {
            id: ed2k_types::UInt128::new(0x1234),
            ip: Ipv4Addr::new(127, 0, 0, 1),
            udp_port: 1,
            tcp_port: 1,
            version: 8,
            udp_key: Some(KadUdpKey { key: 0, ip: 0 }),
            verified: Some(1),
        }],
        trailing: Vec::new(),
    };
    std::fs::write(d.0.join("nodes.dat"), nodes.write()).unwrap();
    let loaded = config::load(&d.0).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    wait_for_ec(ec_port).await;
    // Whether a port is held can be told on Unix only: Windows lets
    // another socket bind a UDP port the daemon holds.
    let held = |port: u16| std::net::UdpSocket::bind(("0.0.0.0", port)).is_err();
    tokio::task::spawn_blocking(move || {
        assert!(cfg!(not(unix)) || held(old));
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let set = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(
                Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                    .with(Tag::int(EC_TAG_CONN_UDP_PORT, new.into())),
            );
        assert_eq!(c.request(&set).unwrap().opcode, EC_OP_NOOP);
        let mut moved = false;
        for _ in 0..50 {
            if cfg!(not(unix)) || (held(new) && !held(old)) {
                moved = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(moved, "still on {old}");
        // Kad running again.
        let mut kad = false;
        for _ in 0..50 {
            let r = c
                .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
                .unwrap();
            if r.tag(EC_TAG_CONNSTATE).unwrap().as_int() & 0x10 != 0 {
                kad = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(kad, "Kad running on the new port");
        // The TCP port moved too: Kad, which names it to others, runs again.
        let tcp = free_port();
        let set = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(
                Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                    .with(Tag::int(EC_TAG_CONN_TCP_PORT, tcp.into())),
            );
        assert_eq!(c.request(&set).unwrap().opcode, EC_OP_NOOP);
        let mut kad = false;
        for _ in 0..50 {
            let accepting = std::net::TcpStream::connect(("127.0.0.1", tcp)).is_ok();
            let r = c
                .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
                .unwrap();
            if accepting && r.tag(EC_TAG_CONNSTATE).unwrap().as_int() & 0x10 != 0 {
                kad = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(kad, "Kad running after the TCP port moved");
        let bye = Packet::new(EC_OP_SHUTDOWN);
        assert_eq!(c.request(&bye).unwrap().opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `ApplyNetworkChange` with `Serverlist` on: eD2k switched on in a
/// daemon started without it updates the server list from
/// `addresses.dat`'s URLs too (`StartAutoUpdate`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ed2k_switched_on_updates_the_server_list() {
    let d = TempDir::new("ed2k-on-auto");
    let ec_port = free_port();
    let web_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = web_l.local_addr().unwrap().port();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![ServerRecord {
            ip: Ipv4Addr::new(198, 51, 100, 7),
            port: 4661,
            tags: Vec::new(),
        }],
        legacy_counts: false,
    };
    tokio::spawn(web(web_l, met.write()));
    std::fs::write(
        d.0.join("addresses.dat"),
        format!("http://127.0.0.1:{web_port}/server.met\n"),
    )
    .unwrap();
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={}\nConnectToKad=0\nConnectToED2K=0\nServerlist=1\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\nECPassword={SECRET}\n",
            free_port()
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
    wait_for_ec(ec_port).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let list = |c: &mut Client| {
            c.request(&Packet::new(EC_OP_GET_SERVER_LIST))
                .unwrap()
                .tags
                .len()
        };
        let on = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_NETWORK_ED2K, 1)));
        assert_eq!(c.request(&on).unwrap().opcode, EC_OP_NOOP);
        let mut n = 0;
        for _ in 0..100 {
            n = list(&mut c);
            if n == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(n, 1, "the server list's server added");
        let bye = Packet::new(EC_OP_SHUTDOWN);
        assert_eq!(c.request(&bye).unwrap().opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}
