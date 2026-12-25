// SPDX-License-Identifier: GPL-2.0-or-later
//! Chat messages reaching a running client ([`crate::chat`]).

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed2k_codec::Packet;
use ed2k_peer::Hello;
use ed2k_types::ed2k::client_tcp::Standard;
use ed2k_types::{Md4Hash, Protocol};
use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
use tokio::sync::mpsc;

use crate::chat::ChatPrefs;
use crate::download_queue::{DownloadQueue, QueueConfig, Report};
use crate::downloader::{run_with, Command, DownloaderConfig, Tuning};
use crate::shared::SharedFiles;
use crate::tests_part_file::TempDir;
use crate::upload_queue::{UploadConfig, UploadQueue};
use crate::uploader::Uploader;

pub(crate) struct Client {
    pub cmd: mpsc::UnboundedSender<Command>,
    pub reports: mpsc::UnboundedReceiver<Report>,
    pub port: u16,
    pub bans: Arc<crate::bans::BanList>,
    _dir: TempDir,
}

/// A client uploading to whoever connects, with this message filter.
pub(crate) async fn client(name: &str, chat: ChatPrefs) -> Client {
    let dir = TempDir::new(name);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hello = Hello::amule(Md4Hash([0xA1; 16]), 5, port, "us");
    let shares = SharedFiles::load(&dir.0.join("config")).unwrap();
    let uploader = Uploader::new(
        hello.clone(),
        None,
        Arc::new(Mutex::new(shares)),
        UploadQueue::new(UploadConfig::default()),
        None,
    );
    let mut qc = QueueConfig::new(hello, dir.0.join("incoming"));
    qc.filter_lan = false;
    let bans = qc.bans.clone();
    let mut dc = DownloaderConfig::new(Arc::new(Bandwidth::unlimited()));
    dc.tick = Duration::from_millis(50);
    dc.chat = chat;
    let (cmd, cmd_rx) = mpsc::unbounded_channel();
    let (rep, reports) = mpsc::unbounded_channel();
    tokio::spawn(run_with(
        DownloadQueue::new(qc),
        Some(uploader),
        dc,
        Some(listener),
        cmd_rx,
        rep,
    ));
    Client {
        cmd,
        reports,
        port,
        bans,
        _dir: dir,
    }
}

/// An `OP_MESSAGE` carrying `text`.
pub(crate) fn message(text: &str) -> Packet {
    let mut b = (text.len() as u16).to_le_bytes().to_vec();
    b.extend_from_slice(text.as_bytes());
    Packet::new(Protocol::Edonkey, Standard::Message, b)
}

/// A peer that connects, says hello as `hello`, sends `packets`, and
/// returns what it got back within a moment.
pub(crate) async fn chat_with(port: u16, hello: &Hello, packets: &[Packet]) -> Vec<Packet> {
    let stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let cfg = ConnConfig::new(Arc::new(Bandwidth::unlimited()));
    let (mut r, mut w) = establish(stream, Handshake::Plain, cfg).await.unwrap();
    w.send(&hello.to_hello().unwrap(), Priority::Standard)
        .await
        .unwrap();
    for p in packets {
        w.send(p, Priority::Standard).await.unwrap();
    }
    let mut got = Vec::new();
    while let Ok(Ok(Some(p))) = tokio::time::timeout(Duration::from_millis(500), r.recv()).await {
        got.push(p);
    }
    got
}

/// The next chat line reported, if one comes soon.
pub(crate) async fn next_chat(reports: &mut mpsc::UnboundedReceiver<Report>) -> Option<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, reports.recv()).await {
            Ok(Some(Report::Chat(line))) => return Some(line),
            Ok(Some(_)) => {}
            _ => return None,
        }
    }
}

pub(crate) fn peer(name: &str) -> Hello {
    Hello::amule(Md4Hash([0x42; 16]), 7, 4662, name)
}

/// A message is logged; with every message filtered it is logged as
/// filtered and its sender banned, from the change on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_reach_the_log_or_get_their_sender_banned() {
    let mut c = client(
        "chat-log",
        ChatPrefs {
            captchas: false,
            ..ChatPrefs::default()
        },
    )
    .await;
    chat_with(c.port, &peer("bob"), &[message("hello there")]).await;
    assert_eq!(
        next_chat(&mut c.reports).await.as_deref(),
        Some("New message from 'bob' (IP:127.0.0.1): hello there")
    );
    assert!(!c
        .bans
        .is_banned(Ipv4Addr::LOCALHOST, std::time::Instant::now()));

    c.cmd
        .send(Command::SetTuning(Tuning {
            chat: ChatPrefs {
                filter_all: true,
                captchas: false,
                ..ChatPrefs::default()
            },
            ..Tuning::default()
        }))
        .unwrap();
    chat_with(c.port, &peer("bob"), &[message("again")]).await;
    assert_eq!(
        next_chat(&mut c.reports).await.as_deref(),
        Some("Message filtered from 'bob' (IP:127.0.0.1)")
    );
    assert!(c
        .bans
        .is_banned(Ipv4Addr::LOCALHOST, std::time::Instant::now()));
}

/// `MessageUseCaptchas`: a peer that takes captchas is sent one for its
/// first message, which is not logged yet; one that does not is told it
/// cannot chat with us.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_message_gets_a_captcha_back() {
    use ed2k_types::ed2k::client_tcp::Extended;
    let mut c = client("chat-captcha", ChatPrefs::default()).await;
    let got = chat_with(c.port, &peer("bob"), &[message("hello")]).await;
    let req = got
        .iter()
        .find(|p| p.opcode == u8::from(Extended::ChatCaptchaReq))
        .expect("a captcha");
    assert_eq!(&req.payload[..3], b"\0BM");

    let mut old = Hello::amule(Md4Hash([0x43; 16]), 8, 4662, "old");
    old.misc2.as_mut().unwrap().captcha = false;
    let got = chat_with(c.port, &old, &[message("hello")]).await;
    let notice = got
        .iter()
        .find(|p| crate::chat::is_message(p))
        .expect("told");
    assert_eq!(
        crate::chat::read_message(notice, true).as_deref(),
        Some(crate::chat::NO_CAPTCHA_NOTICE)
    );
    // Neither was logged.
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(300), next_chat(&mut c.reports))
            .await
            .ok()
            .flatten(),
        None
    );
}

/// `RebindP2PSockets`: a new listener takes the connections, the old port
/// none, and the hellos answered carry the new ports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_listener_takes_connections_and_hellos_carry_its_ports() {
    let c = client("rebind", ChatPrefs::default()).await;
    let old = c.port;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    c.cmd
        .send(Command::SetListener {
            listener: Some(l),
            port,
        })
        .unwrap();
    c.cmd.send(Command::SetUdpPort(4999)).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = chat_with(port, &peer("p"), &[]).await;
    let answer = got
        .into_iter()
        .find_map(
            |p| match ed2k_peer::PeerPacket::parse(p, Default::default()) {
                Ok(ed2k_peer::PeerPacket::HelloAnswer(h)) => Some(h),
                _ => None,
            },
        )
        .expect("a hello answer on the new port");
    assert_eq!((answer.port, answer.udp_port), (port, 4999));
    assert!(
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, old))
            .await
            .is_err(),
        "the old port let go"
    );
}

/// `UseSecIdent` switched off, then on: the hellos answered stop, then
/// start again, offering secure identification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secure_identification_is_offered_as_switched() {
    let c = client("secident", ChatPrefs::default()).await;
    let offered = |got: Vec<Packet>| {
        got.into_iter()
            .find_map(
                |p| match ed2k_peer::PeerPacket::parse(p, Default::default()) {
                    Ok(ed2k_peer::PeerPacket::HelloAnswer(h)) => h.misc1.map(|m| m.secure_ident),
                    _ => None,
                },
            )
            .expect("a hello answer")
    };
    c.cmd.send(Command::SetIdentity(None)).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(offered(chat_with(c.port, &peer("p"), &[]).await), 0);
    use rand::SeedableRng;
    let ck =
        ed2k_formats::cryptkey_dat::CryptKey::generate(&mut rand::rngs::StdRng::seed_from_u64(1))
            .unwrap();
    let id = Arc::new(ed2k_peer::secident::Identity {
        key: ck.private_key().unwrap(),
        public: ck.public_key().unwrap(),
    });
    c.cmd.send(Command::SetIdentity(Some(id))).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(offered(chat_with(c.port, &peer("q"), &[]).await), 3);
}

/// `OP_KAD_FWTCPCHECK_ACK` counts only over a plain TCP connection the
/// checker opened to us; over one we opened it proves nothing of our port
/// and is ignored (aMule-org #2634).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_firewall_check_ack_counts_only_over_the_checkers_connection() {
    use ed2k_types::ed2k::client_tcp::Extended;

    let ack = || Packet::new(Protocol::Emule, Extended::KadFwTcpCheckAck, Vec::new());
    let mut c = client("fw-ack", ChatPrefs::default()).await;
    chat_with(c.port, &peer("checker"), &[ack()]).await;
    let acked = |reports: &mut mpsc::UnboundedReceiver<Report>| {
        let mut got = (false, false);
        while let Ok(r) = reports.try_recv() {
            match r {
                Report::KadFirewallAck { ip } => {
                    assert_eq!(ip, Ipv4Addr::LOCALHOST);
                    got.0 = true;
                }
                Report::Log(l) if l.contains("firewall check ack") => got.1 = true,
                _ => {}
            }
        }
        got
    };
    assert_eq!(acked(&mut c.reports), (true, false), "the checker dialled");

    // Over a connection of ours (a browse): ignored. No user hash: the
    // checker's connection, the same peer's, may not have been dropped
    // yet, and a browse asks on an open one (aMule-org #1117).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    c.cmd
        .send(Command::Browse {
            id: 1,
            addr: match addr {
                std::net::SocketAddr::V4(a) => a,
                _ => unreachable!(),
            },
            user: None,
            obfuscate: false,
        })
        .unwrap();
    let (stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let cfg = ConnConfig::new(Arc::new(Bandwidth::unlimited()));
    let (mut r, mut w) = establish(stream, Handshake::Plain, cfg).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), r.recv()).await;
    w.send(
        &peer("checker").to_hello_answer().unwrap(),
        Priority::Standard,
    )
    .await
    .unwrap();
    w.send(&ack(), Priority::Standard).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(acked(&mut c.reports), (false, true), "we dialled");
}
