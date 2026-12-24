// SPDX-License-Identifier: GPL-2.0-or-later
//! Kad's TCP firewall check in the running daemon, against scripted Kad
//! nodes on other loopback addresses (127.0.0.x: each node is its own IP,
//! as the check counts nodes by IP).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ed2k_codec::Packet;
use ed2k_crypto::udp::{self, OwnKeys};
use ed2k_kad::packets::{Hello as KadHello, KadPacket};
use ed2k_peer::Hello;
use ed2k_types::ed2k::client_tcp::{Extended, Standard};
use ed2k_types::{Md4Hash, Protocol, UInt128};
use remule_net::{establish, Bandwidth, ConnConfig, Handshake, PacketReader, Priority};
use tokio::net::{TcpSocket, UdpSocket};

use crate::client::{self, ClientConfig, KadSettings};
use crate::test_ports::free_port as free_tcp_port;
use crate::test_ports::free_port as free_udp_port;

/// A directory under the system's temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("remuled-{name}-{}", std::process::id()));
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

fn lo(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, n)
}

/// A scripted Kad node at 127.0.0.`n`.
struct Node {
    sock: UdpSocket,
    id: UInt128,
    hash: Md4Hash,
}

impl Node {
    async fn new(n: u8) -> Node {
        Node {
            sock: UdpSocket::bind((lo(n), 0)).await.unwrap(),
            id: UInt128::new(0x1111_0000 + u128::from(n)),
            hash: Md4Hash([n; 16]),
        }
    }

    fn ip(&self) -> Ipv4Addr {
        match self.sock.local_addr().unwrap() {
            SocketAddr::V4(a) => *a.ip(),
            _ => unreachable!(),
        }
    }

    async fn send(&self, p: &KadPacket, to: SocketAddrV4) {
        self.sock.send_to(&p.to_datagram(), to).await.unwrap();
    }

    /// The next packet, decrypted with our Kad ID if need be; `None` after
    /// `wait`.
    async fn recv(&self, wait: Duration) -> Option<KadPacket> {
        let mut buf = vec![0u8; 4096];
        let (n, from) = tokio::time::timeout(wait, async {
            loop {
                // Windows reports ICMP port-unreachable as a recv error.
                if let Ok(r) = self.sock.recv_from(&mut buf).await {
                    return r;
                }
            }
        })
        .await
        .ok()?;
        let bytes = &buf[..n];
        let plain = if bytes[0] == 0xE4 || bytes[0] == 0xE5 {
            bytes.to_vec()
        } else {
            let SocketAddr::V4(from) = from else {
                return None;
            };
            let own = OwnKeys {
                user_hash: self.hash,
                sender_ip: (*from.ip()).into(),
                kad_id: Some(self.id),
                verify_key: None,
            };
            udp::decrypt_client(bytes, &own)?.payload
        };
        KadPacket::parse(&plain).ok()
    }

    /// Say hello to `to` and learn, from its answer, its Kad ID and the
    /// verify key it gives us (the receiver key our packets must carry).
    async fn greet(&self, to: SocketAddrV4) -> Option<(UInt128, u32)> {
        self.send(&self.hello(), to).await;
        let mut buf = vec![0u8; 4096];
        for _ in 0..10 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), self.sock.recv_from(&mut buf))
                    .await
                    .ok()?
                    .ok()?;
            let own = OwnKeys {
                user_hash: self.hash,
                sender_ip: (*to.ip()).into(),
                kad_id: Some(self.id),
                verify_key: None,
            };
            let Some(d) = udp::decrypt_client(&buf[..n], &own) else {
                continue;
            };
            if let Ok(KadPacket::HelloRes(h)) = KadPacket::parse(&d.payload) {
                return Some((h.id, d.verify.sender));
            }
        }
        None
    }

    /// `p`, obfuscated for the node `id` at `to`, carrying `key` as the
    /// receiver key.
    async fn send_keyed(&self, p: &KadPacket, to: SocketAddrV4, id: UInt128, key: u32) {
        let bytes = udp::encrypt_client(
            &p.to_datagram(),
            &udp::ClientKey::KadId(id),
            udp::VerifyKeys {
                receiver: key,
                sender: 0,
            },
            &mut rand::thread_rng(),
        );
        self.sock.send_to(&bytes, to).await.unwrap();
    }

    fn hello(&self) -> KadPacket {
        KadPacket::HelloReq(KadHello {
            id: self.id,
            tcp_port: 4662,
            version: 9,
            udp_port: None,
            misc_options: 0,
        })
    }
}

/// Peer packets until one passes `want`, within 10 s.
async fn until<R>(r: &mut PacketReader<R>, want: impl Fn(&Packet) -> bool) -> Result<Packet, String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match r.recv().await {
                Ok(Some(p)) if want(&p) => return Ok(p),
                Ok(Some(_)) => {}
                Ok(None) => return Err("closed".to_owned()),
                Err(e) => return Err(e.to_string()),
            }
        }
    })
    .await
    .map_err(|_| "timed out".to_owned())?
}

fn is(p: &Packet, protocol: Protocol, opcode: u8) -> bool {
    p.protocol == u8::from(protocol) && p.opcode == opcode
}

fn cfg() -> ConnConfig {
    ConnConfig::new(Arc::new(Bandwidth::new(0, 0)))
}

/// Node `n` says hello and is asked to check the daemon: it tells the
/// daemon its IP, connects to its TCP port (obfuscated or not), exchanges
/// hellos and acks. Returns whether the daemon's hello answer said it was
/// TCP-firewalled.
async fn check_the_daemon(n: &Node, udp: SocketAddrV4, tcp_port: u16, daemon: Md4Hash) -> bool {
    // The first hello may come before the daemon's Kad listens: again, up
    // to three times (Kad takes three hellos a minute from an IP).
    let mut firewalled = None;
    let mut ask = None;
    for _ in 0..3 {
        n.send(&n.hello(), udp).await;
        while let Some(p) = n.recv(Duration::from_secs(2)).await {
            match p {
                KadPacket::HelloRes(h) => firewalled = Some(h.tcp_firewalled()),
                KadPacket::Firewalled2Req {
                    tcp_port,
                    user_hash,
                    connect_options,
                } => ask = Some((tcp_port, user_hash, connect_options)),
                _ => {}
            }
            if firewalled.is_some() && ask.is_some() {
                break;
            }
        }
        if ask.is_some() {
            break;
        }
    }
    let (port, user_hash, options) = ask.expect("asked to check the daemon");
    assert_eq!(port, tcp_port);
    assert_eq!(Md4Hash(user_hash.to_be_bytes()), daemon);
    assert_eq!(options & 0x03, 0x03, "crypt supported and requested");
    n.send(
        &KadPacket::FirewalledRes {
            ip: u32::from(Ipv4Addr::LOCALHOST),
        },
        udp,
    )
    .await;

    // Over TCP from our own address, obfuscated by one node, plain by the other.
    let s = TcpSocket::new_v4().unwrap();
    s.bind(SocketAddr::from((n.ip(), 0))).unwrap();
    let stream = s
        .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, tcp_port)))
        .await
        .unwrap();
    let hs = if n.ip().octets()[3].is_multiple_of(2) {
        Handshake::Client {
            target: daemon,
            max_padding: 0,
        }
    } else {
        Handshake::Plain
    };
    let (mut r, mut w) = establish(stream, hs, cfg()).await.unwrap();
    let hello = Hello::amule(n.hash, 0, 4662, "checker").to_hello().unwrap();
    w.send(&hello, Priority::Control).await.unwrap();
    until(&mut r, |p| {
        is(p, Protocol::Edonkey, Standard::HelloAnswer.into())
    })
    .await
    .expect("the daemon's hello answer");
    let ack = Packet::new(Protocol::Emule, Extended::KadFwTcpCheckAck, Vec::new());
    w.send(&ack, Priority::Control).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    firewalled.expect("a hello answer")
}

/// Other nodes check the daemon's TCP port: after two got through, its Kad
/// hellos say it takes TCP connections. And a node that asks the daemon to
/// check its own port gets its IP back over UDP and, on its TCP port, the
/// daemon's hello then `OP_KAD_FWTCPCHECK_ACK`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_runs_the_kad_firewall_check() {
    let d = TempDir::new("firewall");
    let kad_dir = d.0.join("kad");
    std::fs::create_dir_all(&kad_dir).unwrap();
    // An empty nodes.dat (version 2, no contacts): the nodes come to it.
    std::fs::write(
        kad_dir.join("nodes.dat"),
        [0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0],
    )
    .unwrap();
    let tcp_port = free_tcp_port();
    let udp_port = free_udp_port();
    let user_hash = Md4Hash([0x44; 16]);
    let c = ClientConfig {
        temp: d.0.join("temp"),
        incoming: d.0.join("incoming"),
        config: d.0.join("config"),
        overhead: Default::default(),
        bans: Default::default(),
        reverify_days: 0,
        user_hash,
        identity: client::load_identity(&d.0.join("cryptkey.dat")).unwrap(),
        sec_ident: true,
        servers: Vec::new(),
        obfuscate_server: false,
        obfuscate_given_ports: false,
        autoconnect: false,
        reconnect: false,
        static_only: false,
        score: true,
        add_servers_from_server: false,
        add_servers_from_client: false,
        new_files_paused: false,
        new_auto_down: true,
        alloc_full: false,
        sparse: true,
        min_free_space: 0,
        online_sig: false,
        online_sig_dir: PathBuf::new(),
        online_sig_every: Duration::from_secs(5),
        dead_server_retries: None,
        kad: Some(KadSettings {
            dir: kad_dir,
            nodes: None,
            bootstrap: Vec::new(),
            warmup: crate::client::KAD_WARMUP,
        }),
        tcp_port,
        udp_port,
        udp_disabled: false,
        nick: "daemon".into(),
        max_connections: 50,
        max_download: 0,
        max_upload: 0,
        slot_allocation: 10,
        queue_size: 5000,
        max_sources_per_file: 300,
        upload: true,
        share: Vec::new(),
        share_hidden: false,
        auto_rescan: false,
        media_metadata: false,
        kad_max_publishes: (12, 8),
        follow_symlinks: true,
        ipfilter_auto_update: None,
        share_exclude: Default::default(),
        kad_strict_aich: false,
        kad_node_protection: true,
        kad_buddy_pointer: true,
        accelerated_publication: false,
        remember_searches: false,
        sleep_mode: Default::default(),
        helpers: Default::default(),
        crypt_padding: remule_net::conn::DEFAULT_MAX_PADDING,
        kad_udp_key: 1,
        drop_slow_sources: false,
        kad_protocol10: true,
        src_seeds: false,
        endgame: true,
        see_shares: 2,
        chat: Default::default(),
        verbose: false,
        log_level: 1,
        verbose_logfile: false,
        advertise_ipv6: 0,
        natt_utp_first: false,
        debug_categories: Vec::new(),
        user_events: Default::default(),
        test_ips: Default::default(),
        egress: Default::default(),
        obfuscation: Default::default(),
        safe_connect: false,
        smart_id: Default::default(),
        server_keepalive: Duration::ZERO,
        kad_reask: Duration::from_secs(30 * 60),
        kad_max_searches: 30,
        max_served_buddies: 8,
        new_auto_up: true,
        reachable: false,
        allow_lan: true,
        reask: Duration::from_secs(900),
        ip_filter: None,
        stop_when_done: false,
        status_every: Duration::from_secs(3600),
        ec: None,
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(c, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));
    let udp = SocketAddrV4::new(Ipv4Addr::LOCALHOST, udp_port);

    // Two nodes check it; it says it is firewalled until they got through.
    for n in [2, 3] {
        let node = Node::new(n).await;
        assert!(
            check_the_daemon(&node, udp, tcp_port, user_hash).await,
            "firewalled before the acks"
        );
    }
    let mut open = false;
    for n in 4..10 {
        let node = Node::new(n).await;
        node.send(&node.hello(), udp).await;
        while let Some(p) = node.recv(Duration::from_secs(1)).await {
            if let KadPacket::HelloRes(h) = p {
                open = !h.tcp_firewalled();
                break;
            }
        }
        if open {
            break;
        }
    }
    assert!(
        open,
        "two acks got through, yet the daemon says it is firewalled"
    );

    // A node asks the daemon to check its port.
    let asker = Node::new(20).await;
    let listener = tokio::net::TcpListener::bind((asker.ip(), 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let check = KadPacket::Firewalled2Req {
        tcp_port: port,
        user_hash: UInt128::from_be_bytes(asker.hash.0),
        connect_options: 0x03,
    };
    // Without the receiver key the daemon gave it, the check is dropped
    // (aMule-org #2536): it would dial whatever address it claims.
    asker.send(&check, udp).await;
    while let Some(p) = asker.recv(Duration::from_secs(1)).await {
        assert!(
            !matches!(p, KadPacket::FirewalledRes { .. }),
            "answered unkeyed"
        );
    }
    let (daemon_id, key) = asker.greet(udp).await.expect("the daemon says hello");
    asker.send_keyed(&check, udp, daemon_id, key).await;
    let mut told = None;
    while let Some(p) = asker.recv(Duration::from_secs(5)).await {
        if let KadPacket::FirewalledRes { ip } = p {
            told = Some(Ipv4Addr::from(ip));
            break;
        }
    }
    assert_eq!(told, Some(asker.ip()));
    let (stream, from) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("the daemon connects back")
        .unwrap();
    assert_eq!(from.ip(), Ipv4Addr::LOCALHOST);
    let hs = Handshake::Incoming {
        own_hash: asker.hash,
        max_padding: 0,
        require: true,
    };
    let (mut r, mut w) = establish(stream, hs, cfg()).await.expect("obfuscated");
    let hello = until(&mut r, |p| is(p, Protocol::Edonkey, Standard::Hello.into()))
        .await
        .expect("the daemon's hello");
    let Ok(ed2k_peer::PeerPacket::Hello(h)) =
        ed2k_peer::PeerPacket::parse(hello, Default::default())
    else {
        panic!("not a hello")
    };
    assert_eq!(h.user_hash, user_hash);
    // The Kad version it speaks (`GetAdvertisedKadVersion`), and, Kad
    // being connected, its Kad port (`CT_EMULE_UDPPORTS`).
    assert_eq!(
        h.misc2.map(|m| m.kad_version),
        Some(ed2k_types::kad::version::PROTOCOL10),
        "KadProtocol10 on"
    );
    assert_eq!((h.kad_port, h.udp_port), (udp_port, udp_port));
    // Kad version 9 in its hello answer: the ack comes over TCP.
    let mut answer = Hello::amule(asker.hash, 0, port, "asker");
    answer.misc2 = Some(ed2k_peer::hello::MiscOptions2::amule(
        9,
        ed2k_peer::hello::CryptSettings::default(),
    ));
    w.send(&answer.to_hello_answer().unwrap(), Priority::Control)
        .await
        .unwrap();
    until(&mut r, |p| {
        is(p, Protocol::Emule, Extended::KadFwTcpCheckAck.into())
    })
    .await
    .expect("the ack");

    // A node before Kad version 7 asks with the Kad 1 request: told its
    // IP, connected to (plain: no user hash), and acked over UDP.
    let old = Node::new(21).await;
    let listener = tokio::net::TcpListener::bind((old.ip(), 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    old.send(&KadPacket::FirewalledReq { tcp_port: port }, udp)
        .await;
    let mut told = None;
    while let Some(p) = old.recv(Duration::from_secs(5)).await {
        if let KadPacket::FirewalledRes { ip } = p {
            told = Some(Ipv4Addr::from(ip));
            break;
        }
    }
    assert_eq!(told, Some(old.ip()));
    let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("the daemon connects back")
        .unwrap();
    let hs = Handshake::Incoming {
        own_hash: old.hash,
        max_padding: 0,
        require: false,
    };
    let (mut r, mut w) = establish(stream, hs, cfg()).await.unwrap();
    until(&mut r, |p| is(p, Protocol::Edonkey, Standard::Hello.into()))
        .await
        .expect("the daemon's hello");
    let answer = Hello::amule(old.hash, 0, port, "old")
        .to_hello_answer()
        .unwrap();
    w.send(&answer, Priority::Control).await.unwrap();
    let mut acked = false;
    while let Some(p) = old.recv(Duration::from_secs(5)).await {
        if p == KadPacket::FirewalledAckRes {
            acked = true;
            break;
        }
    }
    assert!(acked, "KADEMLIA_FIREWALLED_ACK_RES over UDP");

    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}
