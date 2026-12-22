// SPDX-License-Identifier: GPL-2.0-or-later
//! The download queue against scripted seeders: first without IO, every
//! packet through the real encoder and parser; then on tokio over real
//! TCP connections, obfuscated and plain.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed2k_codec::Packet;
use ed2k_hash::aich::AichTree;
use ed2k_hash::FileHashes;
use ed2k_peer::hello::{CryptSettings, MiscOptions2};
use ed2k_peer::packets::{self, AichRecovery, MultiAnswer, MultiRequest, ParseContext};
use ed2k_peer::sources::{AnswerBuilder, ExchangedSource};
use ed2k_peer::udp::UdpPacket;
use ed2k_peer::{Hello, PartStatus, PeerPacket};
use ed2k_types::ed2k::{EMBLOCKSIZE, PARTSIZE};
use ed2k_types::Md4Hash;

use crate::download_queue::{
    crypt, v4_sock, Action, ConnId, DownloadQueue, Endpoint, Origin, QueueConfig, Report,
    SourceState, UdpOut,
};
use crate::tests_part_file::{data, hashes, parts, TempDir};
use crate::PartFile;

const SIZE: u64 = 2 * PARTSIZE + 12_345;

fn ip_id(ip: Ipv4Addr) -> u32 {
    u32::from_le_bytes(ip.octets())
}

/// An uploader as far as a download needs one.
#[derive(Clone)]
struct Seeder {
    hello: Hello,
    data: Arc<Vec<u8>>,
    hashes: Arc<FileHashes>,
    name: String,
    parts: PartStatus,
    /// Sources to give when asked.
    exchange: Vec<ExchangedSource>,
    /// Queue the downloader instead of giving it a slot.
    queue_first: bool,
    /// Answer the file request with "no such file".
    no_file: bool,
    /// Flip a byte at these offsets, once each.
    corrupt: Arc<Mutex<HashSet<u64>>>,
    /// Never send the blocks asked for.
    stall: bool,
    /// Send the blocks of only this many requests, then stall.
    requests_left: Option<Arc<Mutex<usize>>>,
    /// Its rating and comment, sent with the file name (`OP_FILEDESC`).
    comment: Option<(u8, String)>,
    /// Answer an AICH recovery request too short to hold its data.
    aich_short: bool,
    /// Leave a source request unanswered, as a peer that knows no other.
    silent_sources: bool,
}

impl Seeder {
    fn new(ip: Ipv4Addr, port: u16, d: Arc<Vec<u8>>, h: Arc<FileHashes>, have: PartStatus) -> Self {
        // A user hash of its own: address and port.
        let mut uh = [0u8; 16];
        uh[..4].copy_from_slice(&ip.octets());
        uh[4..6].copy_from_slice(&port.to_le_bytes());
        uh[15] = 0x5E;
        let mut hello = Hello::amule(Md4Hash(uh), ip_id(ip), port, "seeder");
        hello.misc2 = Some(MiscOptions2::amule(
            0,
            CryptSettings {
                supported: true,
                requested: false,
                required: false,
            },
        ));
        Seeder {
            hello,
            data: d,
            hashes: h,
            name: "test file.bin".into(),
            parts: have,
            exchange: Vec::new(),
            queue_first: false,
            no_file: false,
            corrupt: Arc::default(),
            stall: false,
            requests_left: None,
            comment: None,
            aich_short: false,
            silent_sources: false,
        }
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            addr: SocketAddrV4::new(Ipv4Addr::from(self.hello.id.to_le_bytes()), self.hello.port)
                .into(),
            user_hash: Some(self.hello.user_hash),
            crypt: crypt::SUPPORTED,
            buddy: None,
            direct_udp: None,
            natt: None,
            utp: false,
            low_id: None,
            low_server: None,
            kad_pointer: None,
        }
    }

    fn file(&self) -> Md4Hash {
        self.hashes.ed2k
    }

    /// What the seeder answers to one packet from the downloader.
    fn answer(&self, p: Packet) -> Vec<Packet> {
        let ctx = ParseContext {
            unicode: true,
            extended_requests_version: 2,
        };
        let file = self.file();
        match PeerPacket::parse(p, ctx).unwrap() {
            PeerPacket::Hello(_) => vec![self.hello.to_hello_answer().unwrap()],
            PeerPacket::MultiPacket { hash, requests, .. } => {
                assert_eq!(hash, file);
                if self.no_file {
                    return vec![packets::no_such_file(hash)];
                }
                let mut answers = Vec::new();
                let mut out = Vec::new();
                for r in requests {
                    match r {
                        MultiRequest::FileName(_) => {
                            answers.push(MultiAnswer::FileName(self.name.clone()))
                        }
                        MultiRequest::FileStatus => {
                            answers.push(MultiAnswer::FileStatus(self.parts.clone()))
                        }
                        MultiRequest::AichFileHash => {
                            answers.push(MultiAnswer::AichFileHash(self.hashes.aich_root.unwrap()))
                        }
                        MultiRequest::Sources2 { .. } if self.silent_sources => {}
                        MultiRequest::Sources2 { version, .. } => {
                            let mut b = AnswerBuilder::new(hash, true, 3, version);
                            self.exchange.iter().for_each(|s| b.add(s));
                            out.extend(b.finish());
                        }
                        _ => {}
                    }
                }
                let mut v = vec![packets::multi_packet_answer(hash, &answers, true)];
                if let Some((rating, text)) = &self.comment {
                    let mut w = ed2k_codec::Writer::new();
                    w.u8(*rating).string(
                        text,
                        ed2k_codec::StrEncoding::Utf8,
                        ed2k_codec::LenField::U32,
                    );
                    v.push(Packet::new(
                        ed2k_types::Protocol::Emule,
                        ed2k_types::ed2k::client_tcp::Extended::FileDesc,
                        w.into_bytes(),
                    ));
                }
                v.extend(out);
                v
            }
            PeerPacket::HashSetRequest(h) => {
                vec![packets::hash_set_answer(h, &self.hashes.part_hashes)]
            }
            PeerPacket::StartUploadReq(_) => {
                if self.queue_first {
                    vec![packets::queue_ranking(3)]
                } else {
                    vec![packets::accept_upload_req()]
                }
            }
            PeerPacket::RequestParts { .. } if self.stall => Vec::new(),
            PeerPacket::RequestParts { .. }
                if self.requests_left.as_ref().is_some_and(|n| {
                    let mut n = n.lock().unwrap();
                    let stop = *n == 0;
                    *n = n.saturating_sub(1);
                    stop
                }) =>
            {
                Vec::new()
            }
            PeerPacket::RequestParts { hash, ranges } => ranges
                .into_iter()
                .map(|r| {
                    assert!(self.parts.has((r.start / PARTSIZE) as usize));
                    let mut piece = self.data[r.start as usize..r.end as usize].to_vec();
                    let mut bad = self.corrupt.lock().unwrap();
                    for off in bad.clone() {
                        if r.contains(&off) {
                            piece[(off - r.start) as usize] ^= 0xFF;
                            bad.remove(&off);
                        }
                    }
                    packets::sending_part(hash, r.start, &piece)
                })
                .collect(),
            PeerPacket::AichRequest { hash, .. } if self.aich_short => {
                let mut cut = hash.0.to_vec();
                cut.extend([0; 12]);
                vec![Packet::new(ed2k_types::Protocol::Emule, 0x9Cu8, cut)]
            }
            PeerPacket::AichRequest { hash, part, root } => {
                let mut tree = AichTree::from_blocks(SIZE, &self.hashes.aich_blocks).unwrap();
                let data = tree.part_recovery_data(u64::from(part) * PARTSIZE).unwrap();
                vec![packets::aich_answer(&AichRecovery {
                    hash,
                    part,
                    root,
                    data,
                })]
            }
            PeerPacket::PublicIpReq => {
                vec![packets::public_ip_answer(Ipv4Addr::new(203, 0, 113, 200))]
            }
            _ => Vec::new(),
        }
    }
}

fn ours() -> Hello {
    let mut h = Hello::amule(
        Md4Hash([0x77; 16]),
        ip_id(Ipv4Addr::new(10, 99, 0, 1)),
        4662,
        "remule",
    );
    h.misc2 = Some(MiscOptions2::amule(0, CryptSettings::default()));
    h
}

fn config(dir: &TempDir) -> QueueConfig {
    let mut c = QueueConfig::new(ours(), dir.incoming());
    c.filter_lan = false;
    c.reask = Duration::from_secs(5);
    c.flush_every = Duration::from_secs(2);
    c
}

/// Bytes on the wire and back, as the network would deliver them.
fn wire(p: Packet) -> Packet {
    Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap()
}

/// The queue and its scripted peers, no network.
struct World {
    q: DownloadQueue,
    seeders: HashMap<SocketAddr, Seeder>,
    conns: HashMap<ConnId, SocketAddr>,
    reports: Vec<Report>,
    now: Instant,
    /// Addresses that refuse connections.
    unreachable: HashSet<SocketAddr>,
    /// Datagrams sent.
    udp: Vec<UdpOut>,
    /// Datagrams sent over IPv6.
    udp6: Vec<crate::download_queue::UdpOut6>,
    /// Every address dialled.
    dials: Vec<SocketAddr>,
}

impl World {
    fn new(q: DownloadQueue) -> Self {
        World {
            q,
            seeders: HashMap::new(),
            conns: HashMap::new(),
            reports: Vec::new(),
            now: Instant::now(),
            unreachable: HashSet::new(),
            udp: Vec::new(),
            udp6: Vec::new(),
            dials: Vec::new(),
        }
    }

    fn add_seeder(&mut self, s: Seeder) {
        self.seeders.insert(s.endpoint().addr, s);
    }

    fn run(&mut self, mut work: VecDeque<Action>) {
        while let Some(a) = work.pop_front() {
            match a {
                Action::Connect { conn, addr, .. } | Action::ConnectUtp { conn, addr, .. } => {
                    self.dials.push(addr);
                    if self.unreachable.contains(&addr) || !self.seeders.contains_key(&addr) {
                        work.extend(self.q.closed(conn, self.now));
                    } else {
                        self.conns.insert(conn, addr);
                        work.extend(self.q.connected(conn, self.now));
                    }
                }
                Action::Send { conn, packets } => {
                    let Some(addr) = self.conns.get(&conn) else {
                        continue;
                    };
                    let seeder = self.seeders[addr].clone();
                    for p in packets {
                        for reply in seeder.answer(wire(p)) {
                            work.extend(self.q.packet(conn, wire(reply), self.now));
                        }
                    }
                }
                Action::Close { conn } => {
                    self.conns.remove(&conn);
                }
                Action::SendUdp(d) => self.udp.push(d),
                Action::SendUdp6(d) => self.udp6.push(d),
                Action::Report(r) => self.reports.push(r),
            }
        }
    }

    fn tick(&mut self) {
        self.now += Duration::from_secs(1);
        let a = self.q.tick(self.now);
        self.run(a.into());
    }

    fn add_source(&mut self, file: Md4Hash, ep: Endpoint) {
        let a = self.q.add_source(file, ep, Origin::Manual, self.now);
        self.run(a.into());
    }

    /// Tick until `done` holds, at most `n` times.
    fn tick_until(&mut self, n: usize, done: impl Fn(&World) -> bool) {
        for _ in 0..n {
            if done(self) {
                return;
            }
            self.tick();
        }
        assert!(done(self), "not done after {n} ticks: {:#?}", self.reports);
    }

    fn completed(&self) -> bool {
        self.reports
            .iter()
            .any(|r| matches!(r, Report::Completed { .. }))
    }
}

fn setup(name: &str) -> (TempDir, Arc<Vec<u8>>, Arc<FileHashes>, DownloadQueue) {
    let dir = TempDir::new(name);
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut q = DownloadQueue::new(config(&dir));
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    (dir, d, h, q)
}

fn seeder_at(last: u8, d: &Arc<Vec<u8>>, h: &Arc<FileHashes>, have: PartStatus) -> Seeder {
    Seeder::new(
        Ipv4Addr::new(10, last, 0, 2),
        4662,
        d.clone(),
        h.clone(),
        have,
    )
}

#[test]
fn a_file_downloads_from_one_seeder() {
    let (dir, d, h, q) = setup("q-one");
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(10, World::completed);

    let path = dir.incoming().join("test file.bin");
    assert!(w.reports.contains(&Report::Completed {
        file: h.ed2k,
        path: path.clone()
    }));
    assert_eq!(std::fs::read(path).unwrap(), *d);
    assert!(w.q.all_done());
    assert_eq!(w.q.stats().received, SIZE);
    assert!(w.reports.contains(&Report::DownloadStarted {
        file: h.ed2k,
        addr: ep.addr
    }));
    // Hung up once done.
    assert!(w.conns.is_empty());
    assert_eq!(w.q.stats().connections, 0);
}

/// The incoming folder changed while running: a download completed after
/// that goes to the new one (`GetIncomingDir` read at completion).
#[test]
fn a_download_completes_into_a_changed_incoming_folder() {
    let (dir, d, h, mut q) = setup("q-new-incoming");
    let moved = dir.incoming().join("moved");
    std::fs::create_dir_all(&moved).unwrap();
    q.set_incoming(moved.clone());
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(10, World::completed);
    let path = moved.join("test file.bin");
    assert!(w.reports.contains(&Report::Completed {
        file: h.ed2k,
        path: path.clone()
    }));
    assert_eq!(std::fs::read(path).unwrap(), *d);
}

/// `StartNextFile`: a completed download resumes the paused one of the
/// highest priority (the first added among equals), and says so; off, it
/// resumes none.
#[test]
fn a_completed_download_starts_the_next_paused_one() {
    use ed2k_formats::part_met::priority;
    for on in [false, true] {
        let (dir, d, h, mut q) = setup(if on { "q-next-on" } else { "q-next-off" });
        let paused = |name: &str, n: u8, prio: u32| {
            let mut f = PartFile::create(&dir.temp(), name, Md4Hash([n; 16]), 100).unwrap();
            f.set_down_priority(prio, false);
            f.set_paused(true);
            f
        };
        q.add_file(paused("low.bin", 0x51, priority::LOW));
        q.add_file(paused("high1.bin", 0x52, priority::HIGH));
        q.add_file(paused("high2.bin", 0x53, priority::HIGH));
        let mut t = tuning();
        t.start_next_file = on;
        q.set_tuning(&t);
        let mut w = World::new(q);
        let s = seeder_at(1, &d, &h, PartStatus::Complete);
        let ep = s.endpoint();
        w.add_seeder(s);
        w.add_source(h.ed2k, ep);
        w.tick_until(10, World::completed);
        let started: Vec<_> = w
            .reports
            .iter()
            .filter_map(|r| match r {
                Report::NextStarted { file } => Some(*file),
                _ => None,
            })
            .collect();
        let resumed: Vec<_> =
            w.q.files()
                .filter(|f| f.hash() != h.ed2k && !f.is_paused())
                .map(|f| f.hash())
                .collect();
        if on {
            assert_eq!(started, [Md4Hash([0x52; 16])]);
            assert_eq!(resumed, [Md4Hash([0x52; 16])]);
        } else {
            assert!(started.is_empty() && resumed.is_empty());
        }
    }
}

/// `StartNextFileSameCat`: the next paused download is taken from the
/// finished one's category when it has one, else from any.
#[test]
fn the_next_download_comes_from_the_same_category_first() {
    use ed2k_formats::part_met::priority;
    let dir = TempDir::new("q-next-cat");
    let paused = |name: &str, n: u8, prio: u32, cat: u32| {
        let mut f = PartFile::create(&dir.temp(), name, Md4Hash([n; 16]), 100).unwrap();
        f.set_down_priority(prio, false);
        f.set_category(cat);
        f.set_paused(true);
        f
    };
    let next = |same_cat: bool, cat: u32| {
        let mut q = DownloadQueue::new(config(&dir));
        q.add_file(paused("a.bin", 1, priority::HIGH, 0));
        q.add_file(paused("b.bin", 2, priority::LOW, 1));
        q.add_file(paused("c.bin", 3, priority::NORMAL, 1));
        let mut t = tuning();
        t.start_next_file = true;
        t.start_next_same_cat = same_cat;
        q.set_tuning(&t);
        let mut out = Vec::new();
        q.start_next_file(cat, &mut out);
        match out.as_slice() {
            [Action::Report(Report::NextStarted { file })] => file.0[0],
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(next(true, 1), 3);
    assert_eq!(next(true, 2), 1, "none in it: any category");
    assert_eq!(next(false, 1), 1);
}

/// `StartNextFileAlpha`: the first paused download by name, case ignored,
/// whatever the priorities; the higher priority among the same names.
#[test]
fn the_next_download_by_name() {
    use ed2k_formats::part_met::priority;
    let dir = TempDir::new("q-next-alpha");
    let mut q = DownloadQueue::new(config(&dir));
    for (name, n, prio) in [
        ("Zebra.bin", 1, priority::HIGH),
        ("apple.bin", 2, priority::LOW),
        ("Apple.bin", 3, priority::NORMAL),
    ] {
        let mut f = PartFile::create(&dir.temp(), name, Md4Hash([n; 16]), 100).unwrap();
        f.set_down_priority(prio, false);
        f.set_paused(true);
        q.add_file(f);
    }
    let mut t = tuning();
    t.start_next_file = true;
    t.start_next_alpha = true;
    q.set_tuning(&t);
    let mut out = Vec::new();
    q.start_next_file(0, &mut out);
    assert!(matches!(
        out.as_slice(),
        [Action::Report(Report::NextStarted { file })] if file.0[0] == 3
    ));
    // By priority without it.
    t.start_next_alpha = false;
    q.set_tuning(&t);
    out.clear();
    q.start_next_file(0, &mut out);
    assert!(matches!(
        out.as_slice(),
        [Action::Report(Report::NextStarted { file })] if file.0[0] == 1
    ));
}

/// `GetCatPath`: a download in a category completes into that category's
/// folder, made if missing.
#[test]
fn a_download_completes_into_its_category_folder() {
    let dir = TempDir::new("q-category-dir");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut q = DownloadQueue::new(config(&dir));
    let mut pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    pf.set_category(1);
    assert!(q.add_file(pf));
    let films = dir.incoming().join("films");
    q.set_category_dirs(vec![std::path::PathBuf::new(), films.clone()]);
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(10, World::completed);
    let path = films.join("test file.bin");
    assert!(w.reports.contains(&Report::Completed {
        file: h.ed2k,
        path: path.clone()
    }));
    assert_eq!(std::fs::read(path).unwrap(), *d);
}

/// `CSharedFileList::RenameFile` for a download: the name is saved in its
/// met at once and the file completes under it; a finished one is left
/// alone, an unknown one is not found.
#[test]
fn a_renamed_download_keeps_and_completes_under_its_new_name() {
    let (dir, d, h, mut q) = setup("q-rename");
    assert_eq!(q.rename(&Md4Hash([9; 16]), "x.bin"), None);
    assert_eq!(q.rename(&h.ed2k, "new name.bin"), Some(true));
    let met = q.files().next().unwrap().met_path().to_owned();
    assert_eq!(PartFile::open(&met).unwrap().name(), "new name.bin");
    assert_eq!(q.progress()[0].name, "new name.bin");

    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(10, World::completed);
    let path = dir.incoming().join("new name.bin");
    assert_eq!(std::fs::read(&path).unwrap(), *d);
    assert!(!dir.incoming().join("test file.bin").exists());
    // Complete: refused, and its name kept.
    assert_eq!(w.q.rename(&h.ed2k, "later.bin"), Some(false));
    assert_eq!(w.q.files().next().unwrap().name(), "new name.bin");
}

#[test]
fn source_exchange_finds_the_rest() {
    let (_dir, d, h, q) = setup("q-sx");
    let mut w = World::new(q);
    let full = seeder_at(2, &d, &h, PartStatus::Complete);
    let mut partial = seeder_at(1, &d, &h, parts(3, &[0]));
    let fe = full.endpoint();
    partial.exchange.push(ExchangedSource {
        id: ip_id(v4ip(fe.addr)),
        port: fe.addr.port(),
        server: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        user_hash: fe.user_hash,
        crypt_options: Some(crypt::SUPPORTED),
    });
    let pe = partial.endpoint();
    w.add_seeder(partial);
    w.add_seeder(full);
    // Only the partial seeder is known.
    w.add_source(h.ed2k, pe);
    w.tick_until(20, World::completed);
    assert!(w.reports.contains(&Report::SourceAdded {
        file: h.ed2k,
        addr: fe.addr,
        origin: Origin::SourceExchange
    }));
}

#[test]
fn a_queued_source_calls_back_with_a_slot() {
    let (_dir, d, h, q) = setup("q-callback");
    let mut w = World::new(q);
    let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
    s.queue_first = true;
    let ep = s.endpoint();
    let addr = ep.addr;
    w.add_seeder(s.clone());
    w.add_source(h.ed2k, ep);
    w.tick();
    assert!(w.reports.contains(&Report::Queued {
        file: h.ed2k,
        addr: ep.addr,
        rank: Some(3)
    }));
    use crate::download_queue::connection_route as cr;
    assert_eq!(w.q.source_peers()[0].connection_route, cr::DIAL);
    // The seeder hangs up; we stay in its queue.
    let (&conn, _) = w.conns.iter().next().unwrap();
    w.conns.remove(&conn);
    let a = w.q.closed(conn, w.now);
    w.run(a.into());
    assert_eq!(w.q.sources_of(&h.ed2k)[0].2, SourceState::OnQueue);

    // Later it connects to us with a slot: hello, then the accept.
    let conn = w.q.incoming();
    w.conns.insert(conn, addr);
    s.queue_first = false;
    w.seeders.insert(addr, s.clone());
    let mut hello = s.hello.clone();
    hello.misc2 = s.hello.misc2;
    // A route set for another stream names only that one.
    let other = w.q.incoming();
    w.q.set_incoming_route(other, cr::KAD_BUDDY_RENDEZVOUS | cr::UTP);
    let a = w.q.packet(conn, wire(hello.to_hello().unwrap()), w.now);
    // It came unasked (aMule-org #2561).
    assert_eq!(w.q.source_peers()[0].connection_route, cr::INBOUND);
    // The other came by a rendezvous (aMule-org #2975): taken once.
    assert_eq!(
        w.q.take_incoming_route(other),
        Some(cr::KAD_BUDDY_RENDEZVOUS | cr::UTP)
    );
    assert_eq!(w.q.take_incoming_route(other), None);
    w.q.forget(other);
    w.run(a.into());
    let a = w.q.packet(conn, wire(packets::accept_upload_req()), w.now);
    w.run(a.into());
    w.tick_until(10, World::completed);
}

#[test]
fn sources_that_fail_are_dropped_for_a_while() {
    let (dir, d, h, q) = setup("q-dead");
    let mut w = World::new(q);
    let mut nofile = seeder_at(1, &d, &h, PartStatus::Complete);
    nofile.no_file = true;
    let a = nofile.endpoint();
    let b = seeder_at(2, &d, &h, PartStatus::Complete).endpoint();
    w.add_seeder(nofile);
    w.unreachable.insert(b.addr);
    w.add_source(h.ed2k, a);
    w.add_source(h.ed2k, b);
    w.tick();
    let dropped: Vec<_> = w
        .reports
        .iter()
        .filter_map(|r| match r {
            Report::SourceDropped { addr, why, .. } => Some((*addr, why.clone())),
            _ => None,
        })
        .collect();
    assert!(
        dropped.contains(&(a.addr, "does not have the file".into())),
        "{dropped:?}"
    );
    assert!(
        dropped.contains(&(b.addr, "could not connect".into())),
        "{dropped:?}"
    );
    assert_eq!(w.q.source_count(&h.ed2k), 0);
    // Another download: the unreachable one is dead for it too (the client
    // list's), the one that lacked the first file is not (that download's).
    let other = Md4Hash([0x99; 16]);
    assert!(w
        .q
        .add_file(PartFile::create(&dir.temp(), "other.bin", other, SIZE).unwrap()));
    assert_eq!(
        refused(&w.q.add_source(other, b, Origin::Kad, w.now)),
        Some("on the dead source list")
    );
    assert!(!w.q.add_source(other, a, Origin::Kad, w.now).is_empty());
    // Not taken back until the dead delay is over.
    assert_eq!(
        refused(&w.q.add_source(h.ed2k, b, Origin::Kad, w.now)),
        Some("on the dead source list")
    );
    let later =
        w.now + crate::dead_sources::DeadSources::delay(false, false) + Duration::from_secs(1);
    w.q.tick(later);
    assert!(!w.q.add_source(h.ed2k, b, Origin::Kad, later).is_empty());
}

#[test]
fn bad_and_duplicate_sources_are_refused() {
    let (dir, _d, h, mut q) = setup("q-filter");
    let now = Instant::now();
    let ep = |a: [u8; 4], port| Endpoint::new(SocketAddrV4::new(Ipv4Addr::from(a), port));
    // Each refusal logged with its reason (aMule-org #2314).
    for bad in [
        ep([0, 0, 0, 0], 4662),
        ep([1, 2, 3, 4], 0),
        ep([224, 0, 0, 1], 4662),
    ] {
        assert_eq!(
            refused(&q.add_source(h.ed2k, bad, Origin::Kad, now)),
            Some("invalid, or a LAN address while LAN addresses are filtered")
        );
    }
    assert!(q
        .add_source(Md4Hash([1; 16]), ep([1, 2, 3, 4], 4662), Origin::Kad, now)
        .is_empty());
    // Ourselves.
    assert_eq!(
        refused(&q.add_source(h.ed2k, ep([10, 99, 0, 1], 4662), Origin::Kad, now)),
        Some("our own address")
    );
    assert_eq!(
        q.add_source(h.ed2k, ep([1, 2, 3, 4], 4662), Origin::Kad, now)
            .len(),
        1
    );
    assert!(q
        .add_source(h.ed2k, ep([1, 2, 3, 4], 4662), Origin::Server, now)
        .is_empty());
    assert_eq!(q.source_count(&h.ed2k), 1);

    // LAN addresses, when filtered.
    let mut c = config(&dir);
    c.filter_lan = true;
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", Md4Hash([5; 16]), 100).unwrap());
    assert_eq!(
        refused(&q.add_source(
            Md4Hash([5; 16]),
            ep([192, 168, 1, 2], 4662),
            Origin::Kad,
            now
        )),
        Some("invalid, or a LAN address while LAN addresses are filtered")
    );
    assert!(
        refused(&q.add_source(Md4Hash([5; 16]), ep([127, 0, 0, 1], 4662), Origin::Kad, now))
            .is_some()
    );
    // `FilterLanIPs` turned off while running: taken from then on.
    q.set_tuning(&crate::downloader::Tuning {
        filter_lan: false,
        ..Default::default()
    });
    q.add_source(
        Md4Hash([5; 16]),
        ep([192, 168, 1, 2], 4662),
        Origin::Kad,
        now,
    );
    assert_eq!(q.source_count(&Md4Hash([5; 16])), 1);
}

/// `MaxSourcesPerFile` and `SourceReaskMinutes` changed while running:
/// the queue follows them from then on.
#[test]
fn the_source_limit_follows_a_change() {
    let (_dir, _d, h, mut q) = setup("q-max-sources");
    let now = Instant::now();
    let ep = |i: u8| Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(30, 0, 0, i), 4662));
    let mut t = tuning();
    t.max_sources_per_file = 2;
    q.set_tuning(&t);
    for i in 1..=3 {
        q.add_source(h.ed2k, ep(i), Origin::Kad, now);
    }
    assert_eq!(q.source_count(&h.ed2k), 2);
    t.max_sources_per_file = 3;
    q.set_tuning(&t);
    q.add_source(h.ed2k, ep(3), Origin::Kad, now);
    assert_eq!(q.source_count(&h.ed2k), 3);
    // `SourceReaskMinutes` too: the reasks from then on wait that long.
    t.reask = Duration::from_secs(40 * 60);
    q.set_tuning(&t);
    assert_eq!(q.config().reask, Duration::from_secs(40 * 60));
}

/// The settings of a queue made with [`config`], as a client changes them.
fn tuning() -> crate::downloader::Tuning {
    crate::downloader::Tuning {
        filter_lan: false,
        reask: Duration::from_secs(5),
        max_connections: 50,
        ..Default::default()
    }
}

#[test]
fn sources_the_ip_filter_blocks_are_refused() {
    use crate::ip_filter::AddressFilter;
    use ed2k_formats::ipfilter::{IpFilter, IpFilterFile};

    let dir = TempDir::new("q-ipfilter");
    let now = Instant::now();
    let ep = |a: [u8; 4]| Endpoint::new(SocketAddrV4::new(Ipv4Addr::from(a), 4662));
    // Level 100 is blocked at the default 127; level 200 is not.
    let list = IpFilterFile::parse(
        b"1.2.3.0 - 1.2.3.255 , 100 , blocked\n5.6.7.0 - 5.6.7.255 , 200 , allowed\n",
    );
    let filter = |clients| {
        let mut c = config(&dir);
        c.ip_filter = Some(Arc::new(AddressFilter::new(
            IpFilter::build(&[&list]),
            127,
            clients,
            true,
        )));
        let mut q = DownloadQueue::new(c);
        q.add_file(PartFile::create(&dir.temp(), "x", Md4Hash([5; 16]), 100).unwrap());
        q
    };
    let mut q = filter(true);
    assert!(q.blocks(Ipv4Addr::new(1, 2, 3, 4)));
    assert!(
        refused(&q.add_source(Md4Hash([5; 16]), ep([1, 2, 3, 4]), Origin::Server, now)).is_some()
    );
    assert_eq!(
        q.add_source(Md4Hash([5; 16]), ep([5, 6, 7, 8]), Origin::Server, now)
            .len(),
        1
    );
    assert_eq!(
        q.add_source(Md4Hash([5; 16]), ep([1, 2, 4, 1]), Origin::Kad, now)
            .len(),
        1
    );
    assert_eq!(q.source_count(&Md4Hash([5; 16])), 2);
    // With IpFilterClients off, nothing is blocked.
    let mut q = filter(false);
    assert!(!q.blocks(Ipv4Addr::new(1, 2, 3, 4)));
    assert_eq!(
        q.add_source(Md4Hash([5; 16]), ep([1, 2, 3, 4]), Origin::Server, now)
            .len(),
        1
    );
}

#[test]
fn connections_respect_the_limits() {
    let (dir, _d, h, _) = setup("q-limits");
    let mut c = config(&dir);
    c.max_connections = 4;
    c.max_new_per_tick = 3;
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "y", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    for i in 1..=10u8 {
        let mut ep = Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(20, 0, 0, i), 4662));
        if i == 1 {
            ep.user_hash = Some(Md4Hash([i; 16]));
            ep.crypt = crypt::SUPPORTED;
        }
        q.add_source(h.ed2k, ep, Origin::Kad, now);
    }
    let connects = |a: &[Action]| {
        a.iter()
            .filter_map(|a| match a {
                Action::Connect { obfuscate_for, .. } => Some(*obfuscate_for),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let first = connects(&q.tick(now));
    assert_eq!(first.len(), 3);
    // The one with a user hash that supports obfuscation gets it.
    assert_eq!(first.iter().filter(|o| o.is_some()).count(), 1);
    assert_eq!(connects(&q.tick(now + Duration::from_secs(1))).len(), 1);
    assert!(connects(&q.tick(now + Duration::from_secs(2))).is_empty());
    assert_eq!(q.stats().connections, 4);
    // `MaxConnections` raised while running: room for two more.
    let mut t = tuning();
    t.max_connections = 6;
    q.set_tuning(&t);
    assert_eq!(connects(&q.tick(now + Duration::from_secs(3))).len(), 2);
    assert!(connects(&q.tick(now + Duration::from_secs(4))).is_empty());
}

#[test]
fn a_corrupt_part_is_recovered_through_aich() {
    let (_dir, d, h, mut q) = setup("q-aich");
    // `AICHTrust`, as the preferences hand it over.
    q.set_tuning(&crate::downloader::Tuning {
        aich_trust_every_hash: true,
        ..tuning()
    });
    assert!(q.file(&h.ed2k).unwrap().trusts_every_aich_hash());
    let mut w = World::new(q);
    // The first seeder has parts 0 and 1 and spoils one byte of part 0.
    let first = seeder_at(1, &d, &h, parts(3, &[0, 1]));
    first.corrupt.lock().unwrap().insert(5);
    let fe = first.endpoint();
    w.add_seeder(first);
    w.add_source(h.ed2k, fe);
    w.tick_until(20, |w| {
        w.reports
            .iter()
            .any(|r| matches!(r, Report::AichRecovered { .. }))
    });
    assert!(w.reports.contains(&Report::PartCorrupt {
        file: h.ed2k,
        part: 0
    }));
    assert!(w.reports.contains(&Report::AichRecovered {
        file: h.ed2k,
        part: 0,
        bytes: PARTSIZE - u64::from(EMBLOCKSIZE)
    }));
    // A second seeder has the last part; the bad block is fetched again.
    let full = seeder_at(2, &d, &h, PartStatus::Complete);
    let full_ep = full.endpoint();
    w.add_seeder(full);
    w.add_source(h.ed2k, full_ep);
    w.tick_until(40, World::completed);
    assert!(w.reports.contains(&Report::PartVerified {
        file: h.ed2k,
        part: 0
    }));
}

/// aMule-org #3019: a source whose AICH answer is too short for its data
/// does not hold the recovery up: another source is asked, and the part
/// is recovered from it.
#[test]
fn a_short_aich_answer_has_another_source_asked() {
    let (_dir, d, h, mut q) = setup("q-aich-short");
    q.set_tuning(&crate::downloader::Tuning {
        aich_trust_every_hash: true,
        ..tuning()
    });
    let mut w = World::new(q);
    // Part 0 only from the first, which spoils it and cannot recover it;
    // the second has only the last part, and stays connected, never
    // sending it, but has the hash tree.
    let mut first = seeder_at(1, &d, &h, parts(3, &[0, 1]));
    first.corrupt.lock().unwrap().insert(5);
    first.aich_short = true;
    let mut other = seeder_at(2, &d, &h, parts(3, &[2]));
    other.stall = true;
    for s in [first, other] {
        let ep = s.endpoint();
        w.add_seeder(s);
        w.add_source(h.ed2k, ep);
    }
    w.tick_until(30, |w| {
        w.reports
            .iter()
            .any(|r| matches!(r, Report::AichRecovered { .. }))
    });
    assert!(w.reports.contains(&Report::PartCorrupt {
        file: h.ed2k,
        part: 0
    }));
    assert!(w.reports.contains(&Report::AichRecovered {
        file: h.ed2k,
        part: 0,
        bytes: PARTSIZE - u64::from(EMBLOCKSIZE)
    }));
}

/// `CCorruptionBlackBox`: a seeder that spoils every block it sends of
/// a part is found out once AICH tells the blocks apart, banned, and
/// dropped as a source ("Upload of corrupted data").
#[test]
fn a_sender_of_corrupt_data_is_banned_and_dropped() {
    let (_dir, d, h, mut q) = setup("q-blackbox");
    q.set_tuning(&crate::downloader::Tuning {
        aich_trust_every_hash: true,
        ..tuning()
    });
    let mut w = World::new(q);
    let evil = seeder_at(1, &d, &h, parts(3, &[0]));
    {
        let mut bad = evil.corrupt.lock().unwrap();
        for b in 0..PARTSIZE.div_ceil(u64::from(EMBLOCKSIZE)) {
            bad.insert(b * u64::from(EMBLOCKSIZE) + 7);
        }
    }
    let ep = evil.endpoint();
    w.add_seeder(evil);
    w.add_source(h.ed2k, ep);
    w.tick_until(20, |w| {
        w.reports
            .iter()
            .any(|r| matches!(r, Report::CorruptSender { .. }))
    });
    let verdict = w
        .reports
        .iter()
        .find_map(|r| match r {
            Report::CorruptSender { verdict, .. } => Some(*verdict),
            _ => None,
        })
        .expect("judged");
    assert_eq!((verdict.sender, verdict.ban), (v4ip(ep.addr), true));
    assert!(w.q.config().bans.is_banned(v4ip(ep.addr), w.now));
    assert!(w.reports.contains(&Report::SourceDropped {
        file: h.ed2k,
        addr: ep.addr,
        why: "Upload of corrupted data".into(),
    }));
    assert!(w.q.sources_of(&h.ed2k).is_empty());
}

// ---- over TCP ----

/// Serve `seeder` on a local port until the test ends.
async fn serve(seeder: Seeder, listener: tokio::net::TcpListener) {
    use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
    let bw = Arc::new(Bandwidth::unlimited());
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let s = seeder.clone();
        let cfg = ConnConfig::new(bw.clone());
        tokio::spawn(async move {
            let hs = Handshake::Incoming {
                own_hash: s.hello.user_hash,
                max_padding: 16,
                require: false,
            };
            let Ok((mut r, mut w)) = establish(stream, hs, cfg).await else {
                return;
            };
            while let Ok(Some(p)) = r.recv().await {
                for reply in s.answer(p) {
                    if w.send(&reply, Priority::Standard).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_downloader_fetches_a_file_over_tcp() {
    use tokio::sync::mpsc;

    use crate::downloader::{run, Command, DownloaderConfig};

    let dir = TempDir::new("q-tcp");
    let d = Arc::new(data(SIZE, 33));
    let h = Arc::new(hashes(&d));

    // Two seeders on 127.0.0.1: the first has part 0 and passes on the
    // second, which has everything. The first is reached obfuscated.
    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (p1, p2) = (
        l1.local_addr().unwrap().port(),
        l2.local_addr().unwrap().port(),
    );
    let localhost = Ipv4Addr::LOCALHOST;
    let mut s1 = Seeder::new(localhost, p1, d.clone(), h.clone(), parts(3, &[0]));
    s1.hello.user_hash = Md4Hash([0x51; 16]);
    let mut s2 = Seeder::new(localhost, p2, d.clone(), h.clone(), PartStatus::Complete);
    s2.hello.user_hash = Md4Hash([0x52; 16]);
    s1.exchange.push(ExchangedSource {
        id: ip_id(localhost),
        port: p2,
        server: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        user_hash: None,
        crypt_options: Some(0),
    });
    let first = s1.endpoint();
    tokio::spawn(serve(s1, l1));
    tokio::spawn(serve(s2, l2));

    let mut cfg = config(&dir);
    cfg.ours.id = ip_id(Ipv4Addr::new(10, 99, 0, 1));
    let queue = DownloadQueue::new(cfg);
    let mut dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    dl.tick = Duration::from_millis(50);
    dl.stop_when_done = true;
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (rep_tx, mut rep_rx) = mpsc::unbounded_channel();
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    cmd_tx.send(Command::AddFile(Box::new(pf))).unwrap();
    cmd_tx
        .send(Command::AddSources {
            file: h.ed2k,
            sources: vec![first],
            origin: Origin::Manual,
        })
        .unwrap();

    let queue = tokio::time::timeout(
        Duration::from_secs(120),
        run(queue, dl, None, cmd_rx, rep_tx),
    )
    .await
    .expect("download timed out");
    assert!(queue.all_done());
    let mut reports = Vec::new();
    while let Ok(r) = rep_rx.try_recv() {
        reports.push(r);
    }
    assert!(reports.iter().any(|r| matches!(
        r,
        Report::SourceAdded {
            origin: Origin::SourceExchange,
            ..
        }
    )));
    let path = dir.incoming().join("test file.bin");
    assert!(reports.contains(&Report::Completed {
        file: h.ed2k,
        path: path.clone()
    }));
    assert_eq!(std::fs::read(path).unwrap(), *d);
}

#[test]
fn a_peer_with_two_files_gets_one_connection() {
    let (dir, _d, h, _) = setup("q-onepeer");
    let mut q = DownloadQueue::new(config(&dir));
    let other = Md4Hash([0x42; 16]);
    q.add_file(PartFile::create(&dir.temp(), "a", h.ed2k, SIZE).unwrap());
    q.add_file(PartFile::create(&dir.temp(), "b", other, 1000).unwrap());
    let now = Instant::now();
    let ep = Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(20, 0, 0, 1), 4662));
    q.add_source(h.ed2k, ep, Origin::Kad, now);
    q.add_source(other, ep, Origin::Kad, now);
    let connects = |a: Vec<Action>| {
        a.iter()
            .filter(|a| matches!(a, Action::Connect { .. }))
            .count()
    };
    assert_eq!(connects(q.tick(now)), 1);
    assert_eq!(connects(q.tick(now + Duration::from_secs(1))), 0);
}

/// aMule-org #2551's budget is per client: two peers behind one address
/// (other ports) are asked at once, neither holding the other back.
#[test]
fn peers_behind_one_address_have_their_own_ask_budget() {
    let (dir, _d, h, _) = setup("q-askbudget");
    let mut q = DownloadQueue::new(config(&dir));
    let other = Md4Hash([0x43; 16]);
    q.add_file(PartFile::create(&dir.temp(), "a", h.ed2k, SIZE).unwrap());
    q.add_file(PartFile::create(&dir.temp(), "b", other, 1000).unwrap());
    let now = Instant::now();
    let ip = Ipv4Addr::new(20, 0, 0, 1);
    for (file, port) in [(h.ed2k, 4662), (other, 4663)] {
        q.add_source(
            file,
            Endpoint::new(SocketAddrV4::new(ip, port)),
            Origin::Kad,
            now,
        );
    }
    let connects = q
        .tick(now)
        .iter()
        .filter(|a| matches!(a, Action::Connect { .. }))
        .count();
    assert_eq!(connects, 2);
}

/// The served side of a NAT-T rendezvous only accepts: a uTP stream another
/// client opened reaches the upload side, which serves it the whole file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_utp_stream_opened_to_us_is_served() {
    use std::sync::Mutex;

    use remule_net::utp::UtpCarrier;
    use tokio::sync::mpsc;

    use crate::downloader::{run, run_with, Command, DownloaderConfig};
    use crate::shared::{mtime, ScanOptions, SharedFiles};
    use crate::upload_queue::{UploadConfig, UploadQueue};
    use crate::uploader::Uploader;

    let dir = TempDir::new("q-utp-served");
    let content = data(SIZE, 56);
    let share_dir = dir.0.join("share");
    std::fs::create_dir_all(&share_dir).unwrap();
    std::fs::write(share_dir.join("served.bin"), &content).unwrap();
    let mut shares = SharedFiles::load(&dir.0.join("config-a")).unwrap();
    let r = shares.scan(
        &ScanOptions {
            dirs: vec![share_dir.clone()],
            ..Default::default()
        },
        1,
    );
    for p in &r.to_hash {
        let h = SharedFiles::hash(p).unwrap();
        shares.add_hashed(p, &h, mtime(&std::fs::metadata(p).unwrap()), 1);
    }
    let h = hashes(&content);

    // Two carriers joined in memory: the sharer at `served`, the
    // downloader at `opener`; the sharer expects the opener, as a
    // rendezvous makes it.
    let served: SocketAddr = "203.0.113.2:4672".parse().unwrap();
    let opener: SocketAddr = "198.51.100.1:4672".parse().unwrap();
    let (a, mut out_a) = UtpCarrier::new(served.port()).unwrap();
    let (b, mut out_b) = UtpCarrier::new(opener.port()).unwrap();
    let (a, b) = (Arc::new(a), Arc::new(b));
    a.expect(opener.ip(), Duration::from_secs(600));
    {
        let (to_b, to_a) = (b.clone(), a.clone());
        tokio::spawn(async move {
            while let Some((dg, _)) = out_a.recv().await {
                to_b.deliver(served, &dg, false);
            }
        });
        tokio::spawn(async move {
            while let Some((dg, _)) = out_b.recv().await {
                to_a.deliver(opener, &dg, false);
            }
        });
    }

    let a_hello = Hello::amule(Md4Hash([0xA2; 16]), 5, 4662, "served");
    let uploader = Uploader::new(
        a_hello.clone(),
        None,
        Arc::new(Mutex::new(shares)),
        UploadQueue::new(UploadConfig::default()),
        None,
    );
    let mut a_cfg = QueueConfig::new(a_hello, dir.0.join("incoming-a"));
    a_cfg.filter_lan = false;
    a_cfg.paranoid = false;
    let mut a_dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    a_dl.tick = Duration::from_millis(50);
    a_dl.utp = Some(a.clone());
    let (a_cmd, a_cmd_rx) = mpsc::unbounded_channel();
    let (a_rep, _a_reports) = mpsc::unbounded_channel();
    let sharer = tokio::spawn(run_with(
        DownloadQueue::new(a_cfg),
        Some(uploader),
        a_dl,
        None,
        a_cmd_rx,
        a_rep,
    ));

    let mut cfg = config(&dir);
    cfg.ours.id = 7;
    let mut dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    dl.tick = Duration::from_millis(50);
    dl.stop_when_done = true;
    dl.utp = Some(b.clone());
    let (cmd, cmd_rx) = mpsc::unbounded_channel();
    let (rep, mut reports) = mpsc::unbounded_channel();
    let pf = PartFile::create(&dir.temp(), "served.bin", h.ed2k, SIZE).unwrap();
    cmd.send(Command::AddFile(Box::new(pf))).unwrap();
    let SocketAddr::V4(at) = served else {
        unreachable!()
    };
    let mut source = Endpoint::new(at);
    source.utp = true;
    cmd.send(Command::AddSources {
        file: h.ed2k,
        sources: vec![source],
        origin: Origin::Manual,
    })
    .unwrap();
    let queue = tokio::time::timeout(
        Duration::from_secs(120),
        run(DownloadQueue::new(cfg), dl, None, cmd_rx, rep),
    )
    .await
    .expect("download timed out");
    assert!(queue.all_done());
    let path = dir.incoming().join("served.bin");
    let mut done = false;
    while let Ok(r) = reports.try_recv() {
        done |= r
            == Report::Completed {
                file: h.ed2k,
                path: path.clone(),
            };
    }
    assert!(done);
    assert_eq!(std::fs::read(path).unwrap(), content);
    a_cmd.send(Command::Shutdown).unwrap();
    let _ = sharer.await;
}

/// Two remule clients over TCP: one shares a file from disk, the other
/// downloads it from the first. Uploads, the upload queue and secure
/// ident on one side, the download queue on the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_remule_downloads_from_another() {
    use std::sync::Mutex;

    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use tokio::sync::mpsc;

    use crate::downloader::{run, run_with, Command, DownloaderConfig};
    use crate::shared::{mtime, ScanOptions, SharedFiles};
    use crate::upload_queue::{UploadConfig, UploadQueue};
    use crate::uploader::Uploader;

    let dir = TempDir::new("q-share");
    let content = data(SIZE, 55);
    let share_dir = dir.0.join("share");
    std::fs::create_dir_all(&share_dir).unwrap();
    std::fs::write(share_dir.join("shared.bin"), &content).unwrap();

    // The sharing client.
    let mut shares = SharedFiles::load(&dir.0.join("config-a")).unwrap();
    let r = shares.scan(
        &ScanOptions {
            dirs: vec![share_dir.clone()],
            ..Default::default()
        },
        1,
    );
    for p in &r.to_hash {
        let h = SharedFiles::hash(p).unwrap();
        shares.add_hashed(p, &h, mtime(&std::fs::metadata(p).unwrap()), 1);
    }
    let h = hashes(&content);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut a_hello = Hello::amule(
        Md4Hash([0xA1; 16]),
        ip_id(Ipv4Addr::LOCALHOST),
        port,
        "sharer",
    );
    a_hello.misc2 = Some(MiscOptions2::amule(0, CryptSettings::default()));
    let ck = ed2k_formats::cryptkey_dat::CryptKey::generate(&mut StdRng::seed_from_u64(1)).unwrap();
    let identity = Arc::new(ed2k_peer::secident::Identity {
        key: ck.private_key().unwrap(),
        public: ck.public_key().unwrap(),
    });
    let uploader = Uploader::new(
        a_hello.clone(),
        Some(identity),
        Arc::new(Mutex::new(shares)),
        UploadQueue::new(UploadConfig::default()),
        Some(crate::credits::Credits::load(&dir.0.join("config-a"), 1).unwrap()),
    );
    let mut a_cfg = QueueConfig::new(a_hello, dir.0.join("incoming-a"));
    a_cfg.filter_lan = false;
    // The downloader claims 10.99.0.1 but comes from loopback.
    a_cfg.paranoid = false;
    let mut a_dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    a_dl.tick = Duration::from_millis(50);
    let (a_cmd, a_cmd_rx) = mpsc::unbounded_channel();
    let (a_rep, mut a_reports) = mpsc::unbounded_channel();
    let sharer = tokio::spawn(run_with(
        DownloadQueue::new(a_cfg),
        Some(uploader),
        a_dl,
        Some(listener),
        a_cmd_rx,
        a_rep,
    ));

    // The downloading client.
    let mut cfg = config(&dir);
    cfg.ours.id = ip_id(Ipv4Addr::new(10, 99, 0, 1));
    let mut dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    dl.tick = Duration::from_millis(50);
    dl.stop_when_done = true;
    let (cmd, cmd_rx) = mpsc::unbounded_channel();
    let (rep, mut reports) = mpsc::unbounded_channel();
    let pf = PartFile::create(&dir.temp(), "shared.bin", h.ed2k, SIZE).unwrap();
    cmd.send(Command::AddFile(Box::new(pf))).unwrap();
    cmd.send(Command::AddSources {
        file: h.ed2k,
        sources: vec![Endpoint::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))],
        origin: Origin::Manual,
    })
    .unwrap();
    let downloading = tokio::spawn(tokio::time::timeout(
        Duration::from_secs(120),
        run(DownloadQueue::new(cfg), dl, None, cmd_rx, rep),
    ));
    // Meanwhile the sharer tells who it uploads to: the peer's hello, its
    // connection, and the file data actually written to it.
    let mut seen = None;
    while !downloading.is_finished() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        a_cmd.send(Command::Uploads(tx)).unwrap();
        if let Some(u) = rx
            .await
            .unwrap()
            .into_iter()
            .find(|u| u.wire_sent.unwrap_or(0) > 0)
        {
            seen = Some(u);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let u = seen.expect("never saw the upload with data on the wire");
    assert_eq!(u.slot.file, h.ed2k);
    assert!(u.conn.is_some() && u.connected);
    assert_eq!(
        u.hello.and_then(|h| h.user_hash.into()),
        Some(Md4Hash([0x77; 16]))
    );
    assert!(
        u.wire_sent.unwrap() <= u.slot.sent,
        "on the wire, at most what was handed over"
    );
    let queue = downloading.await.unwrap().expect("download timed out");
    assert!(queue.all_done());
    let path = dir.incoming().join("shared.bin");
    let mut got = Vec::new();
    while let Ok(r) = reports.try_recv() {
        got.push(r);
    }
    assert!(got.contains(&Report::Completed {
        file: h.ed2k,
        path: path.clone()
    }));
    assert_eq!(std::fs::read(path).unwrap(), content);

    // The sharer gave a slot, and keeps the credit in clients.met.
    a_cmd.send(Command::Shutdown).unwrap();
    let (_, up) = sharer.await.unwrap();
    let up = up.unwrap();
    assert!(up.sent_total() >= SIZE, "{}", up.sent_total());
    let mut started = false;
    while let Ok(r) = a_reports.try_recv() {
        started |= matches!(r, Report::UploadStarted { file, .. } if file == h.ed2k);
    }
    assert!(started);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let credits = crate::credits::Credits::load(&dir.0.join("config-a"), now).unwrap();
    assert!(credits
        .get(&Md4Hash([0x77; 16]))
        .is_some_and(|c| c.uploaded >= SIZE));
}

/// `PauseFile`, `StopFile`, `ResumeFile` and cancelling, as the EC
/// partfile commands use them.
#[test]
fn downloads_pause_stop_resume_and_go() {
    let (dir, d, h, q) = setup("q-pause");
    let mut w = World::new(q);
    // A seeder that queues us keeps its connection open.
    let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
    s.queue_first = true;
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick();
    assert_eq!(w.q.stats().connections, 1);

    // Paused: hung up, saved paused, nothing more asked; the source kept.
    let mut out = Vec::new();
    assert!(w.q.pause(&h.ed2k, w.now, &mut out));
    assert!(out.iter().any(|a| matches!(a, Action::Close { .. })));
    w.run(out.into());
    assert_eq!(w.q.stats().connections, 0);
    assert_eq!(w.q.source_count(&h.ed2k), 1);
    let met = w.q.file(&h.ed2k).unwrap().met_path().to_owned();
    assert!(PartFile::open(&met).unwrap().is_paused());
    for _ in 0..10 {
        w.tick();
    }
    assert_eq!(w.q.stats().connections, 0);
    let p = &w.q.progress()[0];
    assert!(p.paused && !p.stopped);

    // Resumed: asked again, saved unpaused.
    assert!(w.q.resume(&h.ed2k));
    assert!(!PartFile::open(&met).unwrap().is_paused());
    w.tick_until(10, |w| w.q.stats().connections == 1);

    // Stopped: paused, and its sources gone; new ones are refused.
    let mut out = Vec::new();
    assert!(w.q.stop(&h.ed2k, w.now, &mut out));
    w.run(out.into());
    assert_eq!(w.q.source_count(&h.ed2k), 0);
    assert!(w.q.is_stopped(&h.ed2k));
    w.add_source(h.ed2k, ep);
    assert_eq!(w.q.source_count(&h.ed2k), 0);
    // Resumed, it takes sources again, at once (no dead-list wait).
    assert!(w.q.resume(&h.ed2k));
    w.add_source(h.ed2k, ep);
    assert_eq!(w.q.source_count(&h.ed2k), 1);

    // A file loaded paused is stopped, as aMule loads it.
    let mut out = Vec::new();
    w.q.pause(&h.ed2k, w.now, &mut out);
    let mut q2 = DownloadQueue::new(config(&dir));
    assert!(q2.add_file(PartFile::open(&met).unwrap()));
    assert!(q2.is_stopped(&h.ed2k));

    // Cancelled: out of the queue, its sources and connections gone.
    assert!(w.q.resume(&h.ed2k));
    w.tick_until(10, |w| w.q.stats().connections == 1);
    let mut out = Vec::new();
    let f = w.q.remove(&h.ed2k, w.now, &mut out).unwrap();
    w.run(out.into());
    assert_eq!(f.hash(), h.ed2k);
    assert!(w.q.file(&h.ed2k).is_none());
    assert_eq!((w.q.stats().connections, w.q.stats().sources), (0, 0));
    f.delete().unwrap();
    assert!(!met.exists());
    // Unknown files.
    let other = Md4Hash([9; 16]);
    let mut out = Vec::new();
    assert!(!w.q.pause(&other, w.now, &mut out));
    assert!(!w.q.stop(&other, w.now, &mut out));
    assert!(!w.q.resume(&other));
    assert!(w.q.remove(&other, w.now, &mut out).is_none());
}

#[test]
fn a_reloaded_ip_filter_is_seen_by_everything_sharing_it() {
    use crate::ip_filter::AddressFilter;
    use ed2k_formats::ipfilter::{IpFilter, IpFilterFile};
    let list = |text: &str| {
        let f = IpFilterFile::parse(text.as_bytes());
        IpFilter::build(&[&f])
    };
    let shared = Arc::new(AddressFilter::new(list(""), 127, true, true));
    let other = shared.clone();
    let ip = std::net::Ipv4Addr::new(10, 1, 2, 3);
    assert!(!other.blocks_client(ip));
    shared.replace(AddressFilter::new(
        list("10.0.0.0 - 10.255.255.255 , 0 , test\n"),
        127,
        true,
        false,
    ));
    assert!(other.blocks_client(ip), "the same filter, reloaded");
    assert!(!other.blocks_server(ip), "servers not filtered now");
    assert_eq!(other.ban_count(), 1);
}

#[test]
fn a_deleted_category_moves_its_downloads_to_the_default_one() {
    let dir = TempDir::new("queue-category");
    let mut q = DownloadQueue::new(config(&dir));
    for (h, cat) in [(1u8, 0u32), (2, 1), (3, 2), (4, 3)] {
        let mut f = PartFile::create(&dir.temp(), "x", Md4Hash([h; 16]), 100).unwrap();
        f.set_category(cat);
        q.add_file(f);
    }
    q.remove_category(2);
    let cat = |h: u8| {
        q.files()
            .find(|f| f.hash() == Md4Hash([h; 16]))
            .unwrap()
            .info()
            .category
    };
    assert_eq!((cat(1), cat(2), cat(3), cat(4)), (0, 1, 0, 2));
}

/// `LoadPartFile`: a download in a category that does not exist (one
/// imported, say) is put back in none once the categories are known.
#[test]
fn a_download_in_no_such_category_is_put_in_none() {
    let dir = TempDir::new("queue-no-category");
    let mut q = DownloadQueue::new(config(&dir));
    for (h, cat) in [(1u8, 1u32), (2, 5)] {
        let mut f = PartFile::create(&dir.temp(), "x", Md4Hash([h; 16]), 100).unwrap();
        f.set_category(cat);
        q.add_file(f);
    }
    q.set_category_dirs(vec![std::path::PathBuf::new(), std::path::PathBuf::new()]);
    let cat = |h: u8| {
        q.files()
            .find(|f| f.hash() == Md4Hash([h; 16]))
            .unwrap()
            .info()
            .category
    };
    assert_eq!((cat(1), cat(2)), (1, 0));
}

/// `CPartFile::Process` for a queued source, `UDPReaskForDownload` and the
/// answers to it: the reask goes out over UDP (obfuscated, laid out for the
/// source's UDP version) 20 s before the TCP one is due, once; an answer
/// with a rank puts the TCP reask off; unanswered, TCP asks; "file not
/// found" drops the source.
#[test]
fn a_queued_source_is_reasked_over_udp_first() {
    let dir = TempDir::new("q-udp-reask");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.reask = Duration::from_secs(60);
    c.ours.udp_port = 4672;
    let mut q = DownloadQueue::new(c);
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let mut w = World::new(q);
    let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
    s.queue_first = true;
    s.hello.udp_port = 4672;
    let ep = s.endpoint();
    let udp_addr = SocketAddrV4::new(v4ip(ep.addr), 4672);
    w.add_seeder(s.clone());
    w.add_source(h.ed2k, ep);
    w.tick();
    // Queued; the seeder hangs up.
    let (&conn, _) = w.conns.iter().next().unwrap();
    w.conns.remove(&conn);
    let a = w.q.closed(conn, w.now);
    w.run(a.into());
    let asked = w.now;
    let connects = |w: &World| w.conns.len();

    // Nothing until 40 s (60 - 20) have passed, then one ping.
    while w.now < asked + Duration::from_secs(40) {
        w.tick();
        assert!(w.udp.is_empty(), "too early");
    }
    w.tick();
    assert_eq!(w.udp.len(), 1);
    let ping = w.udp[0].clone();
    assert_eq!(ping.to, udp_addr);
    assert_eq!(ping.obfuscate_for, Some(s.hello.user_hash));
    // aMule's UDP version 4: our parts and the complete sources it knows.
    assert_eq!(
        UdpPacket::parse(&ping.payload, Some(4)).unwrap(),
        UdpPacket::ReaskFilePing {
            file: h.ed2k,
            parts: Some(parts(3, &[])),
            complete_sources: Some(1),
        }
    );
    // Once only while it is unanswered.
    for _ in 0..5 {
        w.tick();
    }
    assert_eq!(w.udp.len(), 1);

    // The answer, rank 2: no TCP reask at 60 s, the clock starts again.
    let ack = UdpPacket::ReaskAck {
        parts: Some(PartStatus::Complete),
        rank: 2,
    };
    let rank_before = w.q.source_peers()[0].remote_rank;
    let a = w.q.udp_packet(udp_addr, &ack.to_datagram(4), w.now);
    w.run(a.into());
    // `SetRemoteQueueRank`: the rank before is kept.
    let p = &w.q.source_peers()[0];
    assert_eq!((p.remote_rank, p.old_remote_rank), (Some(2), rank_before));
    assert!(w.reports.contains(&Report::Queued {
        file: h.ed2k,
        addr: ep.addr,
        rank: Some(2)
    }));
    let acked = w.now;
    // From another port, or unasked: ignored.
    let a = w.q.udp_packet(udp_addr, &ack.to_datagram(4), w.now);
    assert!(a.is_empty());
    while w.now < asked + Duration::from_secs(65) {
        w.tick();
        assert_eq!(connects(&w), 0, "TCP reask despite the UDP answer");
    }
    // The next ping 40 s after the answer, left unanswered: TCP at 60 s.
    while w.udp.len() < 2 {
        w.tick();
    }
    assert!(w.now >= acked + Duration::from_secs(40));
    while connects(&w) == 0 {
        w.tick();
        assert!(w.now <= acked + Duration::from_secs(62), "no TCP reask");
    }
    assert!(w.now > acked + Duration::from_secs(60));
    let (&conn, _) = w.conns.iter().next().unwrap();
    w.conns.remove(&conn);
    let a = w.q.closed(conn, w.now);
    w.run(a.into());

    // Next time the file is gone: the source is dropped.
    while w.udp.len() < 3 {
        w.tick();
    }
    let a =
        w.q.udp_packet(udp_addr, &UdpPacket::FileNotFound.to_datagram(4), w.now);
    w.run(a.into());
    assert!(w.q.sources_of(&h.ed2k).is_empty());
    assert!(w.reports.iter().any(|r| matches!(r,
        Report::SourceDropped { why, .. } if why.contains("not found"))));
}

/// An IPv6 source is reasked at its IPv6 only while we reask over IPv6
/// (our advertised IPv6 is the one we send from), also while we are a
/// LowID on IPv4; its answer from that IPv6 is taken (aMule-org #2804,
/// #2830).
#[test]
fn an_ipv6_source_is_reasked_over_udp_at_its_ipv6() {
    let run = |udp6: bool| {
        let dir = TempDir::new("q-udp6-reask");
        let d = Arc::new(data(SIZE, 22));
        let h = Arc::new(hashes(&d));
        let mut c = config(&dir);
        c.reask = Duration::from_secs(60);
        c.ours.udp_port = 4672;
        c.ours.id = 5; // LowID on IPv4
        c.ipv6 = true;
        let mut q = DownloadQueue::new(c);
        q.set_udp6(udp6);
        let pf = PartFile::create(&dir.temp(), "v6.bin", h.ed2k, SIZE).unwrap();
        assert!(q.add_file(pf));
        let mut w = World::new(q);
        let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
        s.queue_first = true;
        s.hello.udp_port = 4672;
        let mut ep = s.endpoint();
        ep.addr = "[2a00:1::5]:4662".parse().unwrap();
        w.seeders.insert(ep.addr, s.clone());
        w.add_source(h.ed2k, ep);
        w.tick();
        let (&conn, _) = w.conns.iter().next().unwrap();
        w.conns.remove(&conn);
        let a = w.q.closed(conn, w.now);
        w.run(a.into());
        for _ in 0..45 {
            w.tick();
        }
        assert!(w.udp.is_empty());
        (w, h, ep)
    };
    let (w, ..) = run(false);
    assert!(w.udp6.is_empty(), "reasked over IPv6 while off");
    let (mut w, h, ep) = run(true);
    assert_eq!(w.udp6.len(), 1, "{:?}", w.reports);
    let to: std::net::SocketAddrV6 = "[2a00:1::5]:4672".parse().unwrap();
    assert_eq!(w.udp6[0].to, to);
    let ack = UdpPacket::ReaskAck {
        parts: Some(PartStatus::Complete),
        rank: 3,
    };
    let a = w.q.udp_packet(to, &ack.to_datagram(4), w.now);
    w.run(a.into());
    assert!(w.reports.contains(&Report::Queued {
        file: h.ed2k,
        addr: ep.addr,
        rank: Some(3)
    }));
}

/// A source known by IPv4 whose hello advertised a global IPv6 is dialled
/// there next while we dial IPv6, keeping its IPv4 identity; once that
/// IPv6 brings no hello it is dialled at its IPv4 at once and from then on.
/// Not on our /64 while LAN addresses are filtered, nor while we dial no
/// IPv6 (aMule-org #1872, #1938, #2867).
#[test]
fn a_source_is_dialled_at_the_ipv6_its_hello_advertised() {
    let v6: std::net::Ipv6Addr = "2a00:1::5".parse().unwrap();
    let run = |ipv6: bool, ours: &str, answers: bool| {
        let dir = TempDir::new("q-adv6");
        let d = Arc::new(data(SIZE, 23));
        let h = Arc::new(hashes(&d));
        let mut c = config(&dir);
        c.reask = Duration::from_secs(60);
        c.ipv6 = ipv6;
        c.filter_lan = true;
        c.ours.ipv6 = Some(ours.parse().unwrap());
        let mut q = DownloadQueue::new(c);
        let pf = PartFile::create(&dir.temp(), "adv6.bin", h.ed2k, SIZE).unwrap();
        assert!(q.add_file(pf));
        let mut w = World::new(q);
        let mut s = Seeder::new(
            Ipv4Addr::new(198, 51, 100, 9),
            4662,
            d.clone(),
            h.clone(),
            PartStatus::Complete,
        );
        s.queue_first = true;
        s.hello.ipv6 = Some(v6);
        let ep = s.endpoint();
        w.add_seeder(s.clone());
        let at6 = SocketAddr::from((v6, 4662));
        if answers {
            w.seeders.insert(at6, s);
        }
        w.add_source(h.ed2k, ep);
        w.tick();
        // The first dial goes to its IPv4: no hello yet.
        let (&conn, &addr) = w.conns.iter().next().unwrap();
        assert_eq!(addr, ep.addr);
        w.conns.remove(&conn);
        let a = w.q.closed(conn, w.now);
        w.run(a.into());
        for _ in 0..140 {
            w.tick();
            for &conn in w.conns.clone().keys() {
                w.conns.remove(&conn);
                let a = w.q.closed(conn, w.now);
                w.run(a.into());
            }
        }
        let dialled = w.dials[1..].to_vec();
        (dialled, ep, at6, w)
    };
    // Unanswered at its IPv6: its IPv4 at once, the source kept.
    let (dialled, ep, _, w) = run(true, "2a00:2::1", false);
    let at6 = SocketAddr::from((v6, 4662));
    assert_eq!(dialled, vec![at6, ep.addr, ep.addr], "{:?}", w.reports);
    assert_eq!(w.q.source_peers().len(), 1);
    // Answered there: dialled at its IPv6, still its IPv4 identity.
    let (dialled, ep, at6, w) = run(true, "2a00:2::1", true);
    assert_eq!(dialled, vec![at6, at6]);
    assert_eq!(w.q.source_peers()[0].addr, ep.addr);
    // On our /64, or while we dial no IPv6: its IPv4.
    for (ipv6, ours) in [(true, "2a00:1::77"), (false, "2a00:2::1")] {
        let (dialled, ep, ..) = run(ipv6, ours, true);
        assert_eq!(dialled, vec![ep.addr, ep.addr], "{ipv6} {ours}");
    }
}

/// A new IPv6 of ours is told to a connected source that said hello with
/// one, once per address (aMule-org #1901); its own new IPv6 replaces the
/// one its hello advertised, an address that is not global does not
/// (aMule-org #1851).
#[test]
fn ipv6_changes_are_told_and_taken() {
    let dir = TempDir::new("q-ipv6-change");
    let d = Arc::new(data(SIZE, 24));
    let h = Arc::new(hashes(&d));
    let mut q = DownloadQueue::new(config(&dir));
    let pf = PartFile::create(&dir.temp(), "chg.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let mut w = World::new(q);
    let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
    s.queue_first = true;
    s.hello.ipv6 = Some("2a00:1::5".parse().unwrap());
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick();
    let (&conn, _) = w.conns.iter().next().unwrap();
    let ours: std::net::Ipv6Addr = "2a00:2::1".parse().unwrap();
    let told = |a: &[Action]| -> Vec<std::net::Ipv6Addr> {
        a.iter()
            .filter_map(|a| match a {
                Action::Send { conn: c, packets } if *c == conn => Some(packets),
                _ => None,
            })
            .flatten()
            .filter_map(|p| match PeerPacket::parse(p.clone(), Default::default()) {
                Ok(PeerPacket::ChangeClientIp(ip)) => ip,
                _ => None,
            })
            .collect()
    };
    assert_eq!(told(&w.q.set_our_ipv6(Some(ours))), vec![ours]);
    assert!(told(&w.q.set_our_ipv6(None)).is_empty());
    assert!(told(&w.q.set_our_ipv6(Some(ours))).is_empty());
    let next: std::net::Ipv6Addr = "2a00:2::2".parse().unwrap();
    assert_eq!(told(&w.q.set_our_ipv6(Some(next))), vec![next]);

    for (ip, want) in [("fe80::1", "2a00:1::5"), ("2a00:1::6", "2a00:1::6")] {
        let ip: std::net::Ipv6Addr = ip.parse().unwrap();
        let p = wire(ed2k_peer::packets::change_client_ip(ip));
        w.q.packet(conn, p, w.now);
        let got = w.q.source_peers()[0].hello.as_ref().and_then(|h| h.ipv6);
        assert_eq!(got, Some(want.parse().unwrap()));
    }
}

/// A source asked for sources that never answers is reasked over UDP, not
/// asked for sources again over TCP each time: the 40 minutes count from the
/// request (aMule-org #3026).
#[test]
fn a_source_that_never_answers_a_source_request_is_reasked_over_udp() {
    let dir = TempDir::new("q-udp-silent");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.reask = Duration::from_secs(60);
    c.ours.udp_port = 4672;
    let mut q = DownloadQueue::new(c);
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let mut w = World::new(q);
    let mut s = seeder_at(1, &d, &h, parts(3, &[0, 1]));
    s.queue_first = true;
    s.silent_sources = true;
    s.hello.udp_port = 4672;
    let ep = s.endpoint();
    let udp_addr = SocketAddrV4::new(v4ip(ep.addr), 4672);
    w.add_seeder(s.clone());
    w.add_source(h.ed2k, ep);
    w.tick();
    let (&conn, _) = w.conns.iter().next().unwrap();
    w.conns.remove(&conn);
    let a = w.q.closed(conn, w.now);
    w.run(a.into());
    let asked = w.now;
    while w.udp.is_empty() {
        w.tick();
        assert!(w.conns.is_empty(), "asked over TCP again");
        assert!(w.now <= asked + Duration::from_secs(45), "no UDP reask");
    }
    assert_eq!(w.udp[0].to, udp_addr);
}

/// A reask's answer from another port counts when only one source has the
/// IP (aMule-org #2874); `OP_QUEUEFULL` from an uploader that ranked us is no
/// answer, and the TCP ask follows (aMule-org #2832).
#[test]
fn reask_answers_from_another_port_and_a_queue_full_while_ranked() {
    let dir = TempDir::new("q-udp-answers");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.reask = Duration::from_secs(60);
    c.ours.udp_port = 4672;
    let mut q = DownloadQueue::new(c);
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let mut w = World::new(q);
    let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
    s.queue_first = true;
    s.hello.udp_port = 4672;
    let ep = s.endpoint();
    let moved = SocketAddrV4::new(v4ip(ep.addr), 5555);
    w.add_seeder(s.clone());
    w.add_source(h.ed2k, ep);
    w.tick();
    let (&conn, _) = w.conns.iter().next().unwrap();
    w.conns.remove(&conn);
    let a = w.q.closed(conn, w.now);
    w.run(a.into());
    assert!(!w.q.source_peers()[0].remote_queue_full, "ranked");
    while w.udp.is_empty() {
        w.tick();
    }
    // The answer from another port: taken.
    let ack = UdpPacket::ReaskAck {
        parts: Some(PartStatus::Complete),
        rank: 2,
    };
    let a = w.q.udp_packet(moved, &ack.to_datagram(4), w.now);
    w.run(a.into());
    assert_eq!(w.q.source_peers()[0].remote_rank, Some(2));
    let acked = w.now;
    // The next reask answered "queue full" though it ranked us: the TCP
    // ask still comes at 60 s.
    while w.udp.len() < 2 {
        w.tick();
    }
    let a =
        w.q.udp_packet(moved, &UdpPacket::QueueFull.to_datagram(4), w.now);
    w.run(a.into());
    assert!(!w.q.source_peers()[0].remote_queue_full);
    while w.conns.is_empty() {
        w.tick();
        assert!(w.now <= acked + Duration::from_secs(62), "no TCP ask");
    }
}

/// A hello that names no IPv4 buddy drops the route a Kad record gave;
/// one that names it moves it to the address named (aMule-org #2856).
#[test]
fn a_hello_without_a_buddy_drops_the_buddy_route() {
    use crate::download_queue::BuddyRoute;
    use ed2k_types::UInt128;
    for named in [
        None,
        Some(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 4673)),
    ] {
        let dir = TempDir::new("q-buddy-hello");
        let d = Arc::new(data(SIZE, 21));
        let h = Arc::new(hashes(&d));
        let mut q = DownloadQueue::new(config(&dir));
        let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
        assert!(q.add_file(pf));
        let mut w = World::new(q);
        let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
        s.queue_first = true;
        s.hello.buddy = named.map(|a| (u32::from_le_bytes(a.ip().octets()), a.port()));
        let mut ep = s.endpoint();
        ep.buddy = Some(BuddyRoute {
            kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
            id: UInt128::new(0xABCD),
        });
        w.add_seeder(s.clone());
        w.add_source(h.ed2k, ep);
        let conn = w.q.incoming();
        w.conns.insert(conn, ep.addr);
        let a = w.q.packet(conn, wire(s.hello.to_hello().unwrap()), w.now);
        w.run(a.into());
        let route = w.q.source_endpoints(&h.ed2k)[0].buddy;
        assert_eq!(route.map(|r| r.kad), named, "{named:?}");
    }
}

/// A Kad result for a source already known from elsewhere is not added
/// again, but the copy kept takes its buddy route (aMule-org #2462); one it
/// has already is kept, the other address kept beside it: tried once
/// callbacks through the first went unanswered in both layouts.
#[test]
fn a_known_source_takes_the_buddy_of_its_kad_copy() {
    use crate::download_queue::BuddyRoute;
    use ed2k_types::UInt128;
    let dir = TempDir::new("q-buddy-dup");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut q = DownloadQueue::new(config(&dir));
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let ep = s.endpoint();
    assert!(ep.user_hash.is_some() && ep.buddy.is_none());
    w.add_source(h.ed2k, ep);
    let route = |n| BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, n), 4672),
        id: UInt128::new(0xABCD),
    };
    let mut kad = ep;
    kad.buddy = Some(route(7));
    w.add_source(h.ed2k, kad);
    let kept = w.q.source_endpoints(&h.ed2k);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].buddy, Some(route(7)));
    kad.buddy = Some(route(8));
    w.add_source(h.ed2k, kad);
    assert_eq!(w.q.source_endpoints(&h.ed2k)[0].buddy, Some(route(7)));
    w.q.set_reachable(true);
    let asked = |w: &World| -> Vec<SocketAddrV4> {
        w.udp
            .iter()
            .filter(|u| {
                matches!(
                    ed2k_kad::packets::KadPacket::parse(&u.payload),
                    Ok(ed2k_kad::packets::KadPacket::CallbackReq { .. })
                )
            })
            .map(|u| u.to)
            .collect()
    };
    w.tick_until(40, |w| asked(w).len() >= 3);
    let to = asked(&w);
    assert_eq!(&to[..3], [route(7).kad, route(7).kad, route(8).kad]);
    // aMule-org #2491: one copy added the route, one was kept as a
    // fallback, and that fallback was the next route tried.
    let r = w.q.stats().routes;
    assert_eq!(
        (r.merge_took_route, r.merge_kept_fallback, r.next_route),
        (1, 1, 1)
    );
    assert_eq!(r.reached_after_failure, 0);
}

/// No UDP reask without a UDP port of ours, or as a LowID (others cannot
/// answer what they cannot reach).
#[test]
fn no_udp_reask_without_a_port_or_as_a_low_id() {
    for (udp_port, id) in [(0u16, None), (4672, Some(5000u32))] {
        let dir = TempDir::new("q-udp-none");
        let d = Arc::new(data(SIZE, 21));
        let h = Arc::new(hashes(&d));
        let mut c = config(&dir);
        c.reask = Duration::from_secs(60);
        c.ours.udp_port = udp_port;
        if let Some(id) = id {
            c.ours.id = id;
        }
        let mut q = DownloadQueue::new(c);
        let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
        assert!(q.add_file(pf));
        let mut w = World::new(q);
        let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
        s.queue_first = true;
        s.hello.udp_port = 4672;
        let ep = s.endpoint();
        w.add_seeder(s);
        w.add_source(h.ed2k, ep);
        w.tick();
        let (&conn, _) = w.conns.iter().next().unwrap();
        w.conns.remove(&conn);
        let a = w.q.closed(conn, w.now);
        w.run(a.into());
        for _ in 0..70 {
            w.tick();
        }
        assert!(w.udp.is_empty());
    }
}

/// A firewalled Kad source (type 3): not connected to; its buddy is asked
/// over Kad to have it connect (`KADEMLIA_CALLBACK_REQ`, unobfuscated),
/// only while others can reach us; an unanswered request makes the next
/// carry the buddy ID in the other layout; when the source connects, it
/// is downloaded from.
#[test]
fn a_firewalled_source_is_asked_through_its_buddy() {
    use crate::download_queue::BuddyRoute;
    use ed2k_kad::packets::KadPacket;
    use ed2k_kad::search::buddy_id_other_layout;
    use ed2k_types::UInt128;
    let (_dir, d, h, q) = setup("q-buddy-source");
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let route = BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: UInt128::new(0x0102_0304_0506_0708),
    };
    let mut ep = s.endpoint();
    ep.buddy = Some(route);
    w.add_seeder(s.clone());
    // Not reachable: nothing asked, no connection.
    w.add_source(h.ed2k, ep);
    w.tick();
    assert!(w.udp.is_empty() && w.conns.is_empty());
    // Reachable: at the next reask, the buddy is asked.
    w.q.set_reachable(true);
    w.tick_until(10, |w| !w.udp.is_empty());
    assert!(
        w.conns.is_empty(),
        "a firewalled source is not connected to"
    );
    let req = w.udp[0].clone();
    assert_eq!((req.to, req.obfuscate_for), (route.kad, None));
    assert_eq!(
        KadPacket::parse(&req.payload).unwrap(),
        KadPacket::CallbackReq {
            buddy_id: route.id,
            file: UInt128::from_be_bytes(h.ed2k.0),
            tcp_port: 4662,
            requester: ed2k_types::kad::CallbackRequester::new(
                w.q.config().obfuscation.connect_options(),
                w.q.config().ours.user_hash,
            ),
        }
    );
    assert_eq!(
        req.payload.len(),
        2 + 55,
        "with our fields (aMule-org #2952)"
    );
    // Unanswered: the next one tries the other layout.
    w.tick_until(10, |w| w.udp.len() >= 2);
    let KadPacket::CallbackReq { buddy_id, .. } = KadPacket::parse(&w.udp[1].payload).unwrap()
    else {
        panic!()
    };
    assert_eq!(buddy_id, buddy_id_other_layout(route.id));
    // The source connects to us: downloaded from as any callback.
    let conn = w.q.incoming();
    let addr = ep.addr;
    w.conns.insert(conn, addr);
    let a = w.q.packet(conn, wire(s.hello.to_hello().unwrap()), w.now);
    // The connection is named as the callback it answers (aMule-org
    // #2561).
    use crate::download_queue::connection_route as cr;
    assert_eq!(
        w.q.source_peers()[0].connection_route,
        cr::KAD_BUDDY_CALLBACK
    );
    w.run(a.into());
    w.tick_until(20, World::completed);
}

/// A firewalled Kad source that requires obfuscation: our crypt fields go
/// to its buddy first, in a reask with a zero file hash and `0xAD`, then
/// the `0x52`. An `OP_FILENOTFOUND` from the source within 30 s answers
/// the fields and keeps it; a later one drops it (aMule-org #2952).
#[test]
fn our_crypt_fields_go_to_a_buddy_before_the_callback() {
    use crate::download_queue::{crypt, BuddyRoute};
    use ed2k_kad::packets::KadPacket;
    use ed2k_peer::natt::KadCallbackCrypt;
    use ed2k_peer::udp::UdpPacket;
    use ed2k_types::UInt128;
    let (_dir, d, h, mut q) = setup("q-buddy-crypt-fields");
    q.set_reachable(true);
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let route = BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: UInt128::new(0x0102),
    };
    let mut ep = s.endpoint();
    ep.buddy = Some(route);
    ep.crypt = crypt::SUPPORTED | crypt::REQUESTED | crypt::REQUIRED;
    w.add_source(h.ed2k, ep);
    w.tick_until(10, |w| w.udp.len() >= 2);
    assert!(w.udp.iter().all(|u| u.to == route.kad));
    let Ok(UdpPacket::ReaskCallbackUdp { buddy_id, ping }) =
        UdpPacket::parse(&w.udp[0].payload, None)
    else {
        panic!("{:?}", w.udp[0])
    };
    assert_eq!(buddy_id, route.id.to_be_bytes());
    let f = KadCallbackCrypt::parse(&ping).expect("our fields");
    assert_eq!(f.requester.user_hash, w.q.config().ours.user_hash);
    assert_eq!((f.file, f.tcp_port), (h.ed2k, 4662));
    assert!(matches!(
        KadPacket::parse(&w.udp[1].payload),
        Ok(KadPacket::CallbackReq { .. })
    ));
    // A target without the extension answers the fields: kept.
    let std::net::IpAddr::V4(ip) = ep.addr.ip() else {
        panic!()
    };
    let from = SocketAddrV4::new(ip, 4672);
    w.q.test_udp_pending(ep.addr, 4672);
    let fnf = UdpPacket::FileNotFound.to_datagram(4);
    assert!(w.q.udp_packet(from, &fnf, w.now).is_empty());
    assert_eq!(w.q.source_count(&h.ed2k), 1);
    // A second is a reask's answer: dropped.
    w.q.udp_packet(from, &fnf, w.now);
    assert_eq!(w.q.source_count(&h.ed2k), 0);
}

/// Neither side requires obfuscation: no fields go first.
#[test]
fn no_crypt_fields_when_neither_side_requires_obfuscation() {
    use crate::download_queue::BuddyRoute;
    use ed2k_kad::packets::KadPacket;
    use ed2k_types::UInt128;
    let (_dir, d, h, mut q) = setup("q-buddy-no-crypt-fields");
    q.set_reachable(true);
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let mut ep = s.endpoint();
    ep.buddy = Some(BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: UInt128::new(0x0102),
    });
    w.add_source(h.ed2k, ep);
    w.tick_until(10, |w| !w.udp.is_empty());
    assert!(matches!(
        KadPacket::parse(&w.udp[0].payload),
        Ok(KadPacket::CallbackReq { .. })
    ));
}

/// An unanswered Kad callback is followed within the round, not at the
/// next reask: the other layout to the same buddy 65 s on (eMule drops a
/// second request from an IP within a minute), then the fallback buddy at
/// once, then its other layout; then nothing until the reask
/// (aMule-org #2553).
#[test]
fn an_unanswered_buddy_callback_is_retried_within_the_round() {
    use crate::download_queue::BuddyRoute;
    use ed2k_kad::packets::KadPacket;
    use ed2k_kad::search::buddy_id_other_layout;
    use ed2k_types::UInt128;
    let dir = TempDir::new("q-buddy-retry");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.reask = Duration::from_secs(30 * 60);
    c.reachable = true;
    let mut q = DownloadQueue::new(c);
    assert!(q.add_file(PartFile::create(&dir.temp(), "f.bin", h.ed2k, SIZE).unwrap()));
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let a = BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: UInt128::new(0x0102),
    };
    let b = BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 8), 4672),
        id: UInt128::new(0x0304),
    };
    let mut ep = s.endpoint();
    ep.buddy = Some(a);
    w.add_source(h.ed2k, ep);
    ep.buddy = Some(b);
    w.add_source(h.ed2k, ep);
    let start = w.now;
    let mut sent = Vec::new();
    let mut routes = Vec::new();
    for _ in 0..400 {
        w.tick();
        for u in w.udp.drain(..) {
            if let Ok(KadPacket::CallbackReq { buddy_id, .. }) = KadPacket::parse(&u.payload) {
                sent.push(((w.now - start).as_secs(), u.to, buddy_id));
                // The route each went on, as the source list names it
                // (aMule-org #2495): no hello proved it, and the last two
                // are on the fallback.
                let p = &w.q.source_peers()[0];
                routes.push(p.contact_route);
                assert!(p.awaiting_callback(w.now));
                assert!(!p.awaiting_callback(w.now + Duration::from_secs(41)));
            }
        }
    }
    use crate::download_queue::contact_route as cr;
    let kad = cr::KAD_BUDDY | cr::UNPROVEN;
    assert_eq!(routes, [kad, kad, kad | cr::FALLBACK, kad | cr::FALLBACK]);
    let at: Vec<u64> = sent.iter().map(|s| s.0).collect();
    let to: Vec<(SocketAddrV4, UInt128)> = sent.iter().map(|s| (s.1, s.2)).collect();
    assert_eq!(
        to,
        [
            (a.kad, a.id),
            (a.kad, buddy_id_other_layout(a.id)),
            (b.kad, b.id),
            (b.kad, buddy_id_other_layout(b.id)),
        ],
        "{sent:?}"
    );
    assert!(at[1] - at[0] >= 65 && at[1] - at[0] <= 67, "{at:?}");
    assert!(at[2] - at[1] <= 2, "another buddy at once: {at:?}");
    assert!(at[3] - at[2] >= 65 && at[3] - at[2] <= 67, "{at:?}");
}

/// A source whose Kad record carried the buddy pointer route (aMule-org
/// #2568): its buddy is asked in its one layout; once that goes
/// unanswered, its pointer is looked up, and the buddy a record from the
/// same source IP names is asked at once. A record from another IP is
/// refused; once the lookup ends with nothing more, the round is over.
#[test]
fn a_marked_source_asks_the_buddy_its_pointer_names() {
    use crate::download_queue::BuddyRoute;
    use crate::kad_pointer::Verdict;
    use ed2k_kad::packets::KadPacket;
    use ed2k_kad::search::SourceResult;
    use ed2k_types::UInt128;
    let dir = TempDir::new("q-buddy-pointer");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.reask = Duration::from_secs(30 * 60);
    c.reachable = true;
    let mut q = DownloadQueue::new(c);
    assert!(q.add_file(PartFile::create(&dir.temp(), "f.bin", h.ed2k, SIZE).unwrap()));
    let mut w = World::new(q);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let a = BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: UInt128::new(0x0102),
    };
    let record_ip = Ipv4Addr::new(203, 0, 113, 50);
    let user = s.hello.user_hash;
    let mut ep = s.endpoint();
    ep.buddy = Some(a);
    ep.kad_pointer = Some(record_ip);
    w.add_source(h.ed2k, ep);
    let start = w.now;
    let mut sent = Vec::new();
    let mut looked = None;
    let pointer = |ip: Ipv4Addr, buddy: u8| SourceResult {
        user_hash: user,
        source_type: 3,
        ip,
        tcp_port: 4662,
        udp_port: 0,
        buddy_ip: Ipv4Addr::new(198, 51, 100, buddy),
        buddy_port: 4672,
        buddy_id: Some(UInt128::new(u128::from(buddy))),
        crypt_options: 0,
        ipv6: None,
        pointer: true,
    };
    for _ in 0..400 {
        w.tick();
        for u in w.udp.drain(..) {
            if let Ok(KadPacket::CallbackReq { buddy_id, .. }) = KadPacket::parse(&u.payload) {
                sent.push(((w.now - start).as_secs(), u.to, buddy_id));
            }
        }
        let asks = w
            .reports
            .iter()
            .filter(|r| **r == Report::FindKadPointer { user_hash: user })
            .count();
        if asks == 1 && looked.is_none() {
            looked = Some((w.now - start).as_secs());
            assert!(w.q.kad_pointer_running(user));
            let now = w.now;
            assert_eq!(
                w.q.kad_pointer_record(user, &pointer(Ipv4Addr::new(203, 0, 113, 51), 9), now),
                Verdict::OtherSourceIp
            );
            assert_eq!(
                w.q.kad_pointer_record(user, &pointer(record_ip, 8), now),
                Verdict::Accepted
            );
        }
        if looked.is_some_and(|t| (w.now - start).as_secs() == t + 100) {
            let now = w.now;
            assert!(w
                .q
                .kad_pointer_done(user, now)
                .is_some_and(|o| o.buddies == 1));
        }
        assert!(asks <= 1, "one lookup a round");
    }
    let to: Vec<(SocketAddrV4, UInt128)> = sent.iter().map(|s| (s.1, s.2)).collect();
    let b = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 8), 4672);
    assert_eq!(to, [(a.kad, a.id), (b, UInt128::new(8))], "{sent:?}");
    let looked = looked.expect("its pointer is looked up");
    assert!(
        (65..=67).contains(&(looked - sent[0].0)),
        "{sent:?} {looked}"
    );
    assert!(
        sent[1].0 - looked <= 2,
        "the pointer's buddy at once: {sent:?}"
    );
    // aMule-org #2582: one lookup, which found a buddy.
    let p = w.q.stats().pointer;
    assert_eq!((p.lookups, p.found, p.missed, p.busy), (1, 1, 0, 0));
}

/// A type 7 record with only the pointer route (aMule-org #2582): a
/// source with no buddy, never dialled. Its pointer is looked up before
/// any callback, and the buddy it names is asked. A lookup that gives no
/// buddy keeps it for 4 reasks; then it goes.
#[test]
fn a_type_7_with_the_pointer_route_is_reached_through_its_pointer() {
    use ed2k_kad::packets::KadPacket;
    use ed2k_kad::search::SourceResult;
    use ed2k_types::UInt128;
    let dir = TempDir::new("q-pointer-only");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.reask = Duration::from_secs(10 * 60);
    c.reachable = true;
    let mut q = DownloadQueue::new(c);
    assert!(q.add_file(PartFile::create(&dir.temp(), "f.bin", h.ed2k, SIZE).unwrap()));
    let mut w = World::new(q);
    let ip = Ipv4Addr::new(203, 0, 113, 50);
    let rec = |user: u8, source_type: u8, pointer: bool, buddy: u8| SourceResult {
        user_hash: Md4Hash([user; 16]),
        source_type,
        ip,
        tcp_port: 4662,
        udp_port: 0,
        buddy_ip: Ipv4Addr::new(198, 51, 100, buddy),
        buddy_port: if buddy == 0 { 0 } else { 4672 },
        buddy_id: (buddy != 0).then(|| UInt128::new(u128::from(buddy))),
        crypt_options: 0,
        ipv6: None,
        pointer,
    };
    assert!(Endpoint::from_kad(&rec(1, 7, false, 0)).is_none());
    let ep = Endpoint::from_kad(&rec(1, 7, true, 0)).unwrap();
    assert_eq!((ep.buddy, ep.kad_pointer), (None, Some(ip)));
    w.add_source(h.ed2k, ep);
    let ep = Endpoint::from_kad(&rec(2, 7, true, 0)).unwrap();
    w.add_source(
        h.ed2k,
        Endpoint {
            addr: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 51), 4662).into(),
            kad_pointer: Some(Ipv4Addr::new(203, 0, 113, 51)),
            ..ep
        },
    );
    let looks = |w: &World, u: u8| {
        w.reports
            .iter()
            .filter(|r| {
                **r == Report::FindKadPointer {
                    user_hash: Md4Hash([u; 16]),
                }
            })
            .count()
    };
    w.tick_until(5, |w| looks(w, 1) == 1 && looks(w, 2) == 1);
    assert_eq!((looks(&w, 1), looks(&w, 2)), (1, 1));
    // The first one's pointer names a buddy; the second's gives none.
    let now = w.now;
    w.q.kad_pointer_record(Md4Hash([1; 16]), &rec(1, 3, true, 8), now);
    let mut sent = Vec::new();
    for _ in 0..3 {
        w.tick();
        for u in w.udp.drain(..) {
            if let Ok(KadPacket::CallbackReq { buddy_id, .. }) = KadPacket::parse(&u.payload) {
                sent.push((u.to, buddy_id));
            }
        }
    }
    let b = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 8), 4672);
    assert_eq!(sent, [(b, UInt128::new(8))]);
    // It calls back: reached through a pointer (aMule-org #2582). Not a
    // seeder of the world's: what we send it goes nowhere.
    let conn = w.q.incoming();
    let hello = Hello::amule(Md4Hash([1; 16]), 0x0100_0000, 4662, "pointer");
    let now = w.now;
    let a = w.q.packet(conn, wire(hello.to_hello().unwrap()), now);
    w.run(a.into());
    assert_eq!(w.q.stats().pointer.reached, 1);
    let now = w.now;
    assert!(w
        .q
        .kad_pointer_done(Md4Hash([2; 16]), now)
        .is_some_and(|o| o.buddies == 0));
    let dropped = |w: &World| {
        w.reports.iter().any(
            |r| matches!(r, Report::SourceDropped { why, .. } if why.contains("buddy pointer")),
        )
    };
    // Each reask looks again once the miss has expired: 4 in all.
    for _ in 0..(5 * 600) {
        w.tick();
        let now = w.now;
        if w.q.kad_pointer_running(Md4Hash([2; 16])) {
            w.q.kad_pointer_done(Md4Hash([2; 16]), now);
        }
        if dropped(&w) {
            break;
        }
    }
    assert!(dropped(&w));
    assert_eq!(looks(&w, 2), 4);
    let p = w.q.stats().pointer;
    let started = (looks(&w, 1) + looks(&w, 2)) as u64;
    assert_eq!((p.lookups, p.missed, p.busy, p.reached), (started, 4, 0, 1));
    assert!(w.dials.is_empty(), "never dialled: {:?}", w.dials);
}

/// With no public IP while on a server, each IPv4 source is asked which
/// IP it sees us at (`OP_PUBLICIP_REQ`); the answers of two /16s agreeing
/// make it ours (aMule-org #2573), and then nobody is asked.
#[test]
fn two_sources_in_two_slash_16s_tell_us_our_ip() {
    let dir = TempDir::new("q-public-ip");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.server = Some(("198.51.100.50:4661".parse().unwrap(), false));
    let mut q = DownloadQueue::new(c);
    assert!(q.add_file(PartFile::create(&dir.temp(), "ip.bin", h.ed2k, SIZE).unwrap()));
    let mut w = World::new(q);
    let us = Ipv4Addr::new(203, 0, 113, 200);
    let agreed = |w: &World| {
        w.reports
            .iter()
            .filter(|r| **r == Report::PublicIpAgreed(us))
            .count()
    };
    // They queue us: no download ends the connections.
    let mut one = Seeder::new(
        Ipv4Addr::new(203, 0, 113, 9),
        4662,
        d.clone(),
        h.clone(),
        PartStatus::Complete,
    );
    one.queue_first = true;
    w.add_seeder(one.clone());
    w.add_source(h.ed2k, one.endpoint());
    for _ in 0..5 {
        w.tick();
    }
    assert_eq!(agreed(&w), 0, "one /16 is not enough");
    let mut two = Seeder::new(
        Ipv4Addr::new(8, 8, 4, 4),
        4662,
        d.clone(),
        h.clone(),
        PartStatus::Complete,
    );
    two.queue_first = true;
    w.add_seeder(two.clone());
    w.add_source(h.ed2k, two.endpoint());
    w.tick_until(20, |w| agreed(w) == 1);
    assert_eq!(w.q.config().our_public_ip, Some(us));
}

/// A Kad source that takes UDP but not TCP (type 6, direct callback flag
/// set): not connected to; asked over UDP to connect to us
/// (`OP_DIRECTCALLBACKREQ`: our TCP port, user hash, connect options),
/// only while we can be reached. Without the flag it is not taken.
#[test]
fn a_udp_only_source_is_asked_to_call_back() {
    use ed2k_kad::search::SourceResult;
    let kad = |crypt| SourceResult {
        user_hash: Md4Hash([0x66; 16]),
        source_type: 6,
        ip: Ipv4Addr::new(10, 1, 0, 2),
        tcp_port: 4662,
        udp_port: 4672,
        buddy_ip: Ipv4Addr::UNSPECIFIED,
        buddy_port: 0,
        buddy_id: None,
        crypt_options: crypt,
        ipv6: None,
        pointer: false,
    };
    assert!(Endpoint::from_kad(&kad(0x01)).is_none());
    let ep = Endpoint::from_kad(&kad(0x09)).unwrap();
    assert_eq!(ep.direct_udp, Some(4672));
    assert_eq!(
        ep.natt,
        Some((4672, 0)),
        "its NAT-T endpoint, no transport declared"
    );
    assert_eq!(
        Endpoint::from_kad(&kad(0xC9)).unwrap().natt,
        Some((4672, 0xC0))
    );

    let (_dir, _d, h, q) = setup("q-direct-callback");
    let mut w = World::new(q);
    w.add_source(h.ed2k, ep);
    w.tick();
    assert!(
        w.udp.is_empty() && w.conns.is_empty(),
        "not reachable: nothing"
    );
    // Reachable, but without a UDP port of ours (0 here): nothing either.
    w.q.set_reachable(true);
    assert_eq!(w.q.config().ours.udp_port, 0);
    for _ in 0..10 {
        w.tick();
    }
    assert!(w.udp.is_empty() && w.conns.is_empty());
}

#[test]
fn a_udp_only_source_gets_the_request() {
    use ed2k_kad::search::SourceResult;
    let dir = TempDir::new("q-direct-callback-2");
    let d = Arc::new(data(SIZE, 21));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.ours.udp_port = 4672;
    c.reachable = true;
    let mut q = DownloadQueue::new(c);
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let mut w = World::new(q);
    let ep = Endpoint::from_kad(&SourceResult {
        user_hash: Md4Hash([0x66; 16]),
        source_type: 6,
        ip: Ipv4Addr::new(10, 1, 0, 2),
        tcp_port: 4662,
        udp_port: 4673,
        buddy_ip: Ipv4Addr::UNSPECIFIED,
        buddy_port: 0,
        buddy_id: None,
        crypt_options: 0x09,
        ipv6: None,
        pointer: false,
    })
    .unwrap();
    w.add_source(h.ed2k, ep);
    w.tick();
    assert!(w.conns.is_empty());
    assert_eq!(w.udp.len(), 1);
    let u = &w.udp[0];
    assert_eq!(u.to, SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 2), 4673));
    assert_eq!(u.obfuscate_for, Some(Md4Hash([0x66; 16])));
    assert_eq!(
        UdpPacket::parse(&u.payload, None).unwrap(),
        UdpPacket::DirectCallbackReq {
            tcp_port: 4662,
            user_hash: w.q.config().ours.user_hash,
            connect_options: 0x03,
        }
    );
}

/// A firewalled source we wait in the queue of is reasked through its Kad
/// buddy (`OP_REASKCALLBACKUDP`: the buddy ID raw, then the ping),
/// unobfuscated, even as a LowID; its answer comes straight from it.
#[test]
fn a_firewalled_source_is_reasked_through_its_buddy() {
    for open in [false, true] {
        use crate::download_queue::BuddyRoute;
        use ed2k_types::UInt128;
        let dir = TempDir::new("q-buddy-reask");
        let d = Arc::new(data(SIZE, 21));
        let h = Arc::new(hashes(&d));
        let mut c = config(&dir);
        c.reask = Duration::from_secs(60);
        c.ours.udp_port = 4672;
        c.ours.id = 5000; // a LowID
                          // A LowID's answer gets in only with Kad's UDP open (aMule-org #2849).
        c.kad_udp_open = open;
        let mut q = DownloadQueue::new(c);
        let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
        assert!(q.add_file(pf));
        let mut w = World::new(q);
        let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
        s.queue_first = true;
        s.hello.udp_port = 4672;
        let route = BuddyRoute {
            kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
            id: UInt128::new(0xABCD),
        };
        // A firewalled peer names its buddy in its hello.
        s.hello.buddy = Some((
            u32::from_le_bytes(route.kad.ip().octets()),
            route.kad.port(),
        ));
        let mut ep = s.endpoint();
        ep.buddy = Some(route);
        w.add_seeder(s.clone());
        // As if it had called back and queued us: it connects to us.
        w.add_source(h.ed2k, ep);
        let conn = w.q.incoming();
        let addr = ep.addr;
        w.conns.insert(conn, addr);
        let a = w.q.packet(conn, wire(s.hello.to_hello().unwrap()), w.now);
        w.run(a.into());
        w.conns.remove(&conn);
        let a = w.q.closed(conn, w.now);
        w.run(a.into());
        assert_eq!(w.q.sources_of(&h.ed2k)[0].2, SourceState::OnQueue);
        let udp_before = w.udp.len();
        for _ in 0..45 {
            w.tick();
        }
        let relayed: Vec<_> = w.udp[udp_before..]
            .iter()
            .filter(|u| u.to == route.kad && u.payload.get(1) == Some(&0x94))
            .collect();
        if !open {
            assert!(relayed.is_empty(), "{relayed:?}");
            continue;
        }
        assert_eq!(relayed.len(), 1, "{:?}", &w.udp[udp_before..]);
        assert_eq!(relayed[0].obfuscate_for, None);
        let UdpPacket::ReaskCallbackUdp { buddy_id, ping } =
            UdpPacket::parse(&relayed[0].payload, None).unwrap()
        else {
            panic!()
        };
        assert_eq!(buddy_id, route.id.to_be_bytes());
        assert_eq!(&ping[..16], &h.ed2k.0);
        // Its answer, from its own address and UDP port.
        let from = SocketAddrV4::new(v4ip(ep.addr), 4672);
        let ack = UdpPacket::ReaskAck {
            parts: Some(PartStatus::Complete),
            rank: 4,
        };
        let a = w.q.udp_packet(from, &ack.to_datagram(4), w.now);
        w.run(a.into());
        assert!(w.reports.contains(&Report::Queued {
            file: h.ed2k,
            addr: ep.addr,
            rank: Some(4)
        }));
    }
}

/// What each source calls the file (`SetClientFilename`, from its file
/// name answer) is kept, and the progress counts the names.
#[test]
fn the_names_sources_give_the_file_are_counted() {
    let (_dir, d, h, q) = setup("q-names");
    let mut w = World::new(q);
    for (last, name) in [(1, "film.mkv"), (2, "film.mkv"), (3, "Film (1).mkv")] {
        let mut s = seeder_at(last, &d, &h, PartStatus::Complete);
        s.name = name.into();
        s.queue_first = true;
        let ep = s.endpoint();
        w.add_seeder(s);
        w.add_source(h.ed2k, ep);
    }
    w.tick_until(10, |w| {
        w.q.progress()
            .first()
            .is_some_and(|p| p.source_names.iter().map(|(_, c)| c).sum::<u32>() == 3)
    });
    assert_eq!(
        w.q.progress()[0].source_names,
        [("Film (1).mkv".to_string(), 1), ("film.mkv".to_string(), 2)]
    );
}

/// A4AF: a peer that is a source of two files is asked for one; its source
/// of the other is "asked for another file". Swapping to a file, or away
/// from it to the peer's other file, changes which; a file with A4AF auto
/// pulls its A4AF sources over every 15 minutes from a file without it; a
/// paused file takes no swaps.
#[test]
fn a4af_sources_are_counted_and_swapped() {
    let (dir, _d, h, _) = setup("q-a4af");
    let mut q = DownloadQueue::new(config(&dir));
    let (a, b) = (h.ed2k, Md4Hash([0x42; 16]));
    q.add_file(PartFile::create(&dir.temp(), "a", a, SIZE).unwrap());
    q.add_file(PartFile::create(&dir.temp(), "b", b, 1000).unwrap());
    let now = Instant::now();
    let ep = Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(20, 0, 0, 1), 4662));
    q.add_source(a, ep, Origin::Kad, now);
    q.add_source(b, ep, Origin::Kad, now);
    let a4af = |q: &DownloadQueue| {
        let p = q.progress();
        let of = |f: Md4Hash| p.iter().find(|x| x.hash == f).unwrap().a4af;
        (of(a), of(b))
    };
    assert_eq!(a4af(&q), (0, 0), "nobody asked yet");
    // One connection: whichever file it is for, the other's source waits.
    q.tick(now);
    let first = if a4af(&q) == (0, 1) { a } else { b };
    let other = if first == a { b } else { a };
    assert!(matches!(a4af(&q), (0, 1) | (1, 0)));
    // Swapped to the other file.
    assert!(q.swap_a4af_to(&other, now));
    let want = if other == a { (0, 1) } else { (1, 0) };
    assert_eq!(a4af(&q), want);
    // Not back to the file it was swapped away from, for 15 minutes
    // (`PURGESOURCESWAPSTOP`).
    assert!(q.swap_a4af_others(&other, now));
    assert_eq!(a4af(&q), want, "suspended");
    let now = now + crate::download_queue::SWAP_SUSPENSION;
    // Then away from it again, to the peer's other file.
    assert!(q.swap_a4af_others(&other, now));
    assert_eq!(a4af(&q), if first == a { (0, 1) } else { (1, 0) });
    // A4AF auto on `other`: pulled over at its next check, once its own
    // suspension is over.
    assert!(q.set_a4af_auto(&other, true));
    assert_eq!(q.a4af_auto(&other), Some(true));
    q.tick(now + Duration::from_secs(1));
    assert_eq!(
        a4af(&q),
        if first == a { (0, 1) } else { (1, 0) },
        "suspended"
    );
    // (Its next check, 15 minutes after the last.)
    let now = now + crate::download_queue::SWAP_SUSPENSION + Duration::from_secs(1);
    q.tick(now);
    assert_eq!(a4af(&q), want);
    // Paused, a file takes no swaps (and an unknown one is refused).
    q.set_a4af_auto(&other, false);
    let now = now + crate::download_queue::SWAP_SUSPENSION;
    assert!(q.swap_a4af_others(&other, now));
    let before = a4af(&q);
    assert!(q.pause(&other, now, &mut Vec::new()));
    assert!(q.swap_a4af_to(&other, now));
    assert_eq!(a4af(&q), before);
    assert!(!q.swap_a4af_to(&Md4Hash([9; 16]), now));
}

/// One peer swapped to another file it is a source of ("Swap to this
/// file"); not to a file it is no source of, nor to one not here.
#[test]
fn one_peer_is_swapped_to_another_file() {
    let (dir, _d, h, _) = setup("q-swap-peer");
    let mut q = DownloadQueue::new(config(&dir));
    let (a, b) = (h.ed2k, Md4Hash([0x42; 16]));
    q.add_file(PartFile::create(&dir.temp(), "a", a, SIZE).unwrap());
    q.add_file(PartFile::create(&dir.temp(), "b", b, 1000).unwrap());
    let now = Instant::now();
    let addr = SocketAddrV4::new(Ipv4Addr::new(20, 0, 0, 1), 4662);
    let ep = Endpoint::new(addr);
    q.add_source(a, ep, Origin::Kad, now);
    q.add_source(b, ep, Origin::Kad, now);
    let a4af = |q: &DownloadQueue| {
        let p = q.progress();
        let of = |f: Md4Hash| p.iter().find(|x| x.hash == f).unwrap().a4af;
        (of(a), of(b))
    };
    q.tick(now);
    let first = if a4af(&q) == (0, 1) { a } else { b };
    let other = if first == a { b } else { a };
    assert_eq!(q.swap_peer_to(addr.into(), &other, now), Some(true));
    assert_eq!(a4af(&q), if other == a { (0, 1) } else { (1, 0) });
    let stranger = SocketAddrV4::new(Ipv4Addr::new(20, 0, 0, 2), 4662);
    assert_eq!(q.swap_peer_to(stranger.into(), &first, now), Some(false));
    assert_eq!(q.swap_peer_to(addr.into(), &Md4Hash([9; 16]), now), None);
}

/// The sources' peers as the client list shows them: one per peer, with
/// its hello, the file it is asked for, its state, its rank in the
/// peer's queue, its parts of the file and what it calls the file.
#[test]
fn source_peers_tell_their_hello_state_rank_and_parts() {
    let (_dir, d, h, q) = setup("q-peers");
    let mut w = World::new(q);
    let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
    s.queue_first = true;
    s.name = "film.mkv".into();
    let ep = s.endpoint();
    let hash = s.hello.user_hash;
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(10, |w| {
        w.q.source_peers()
            .first()
            .is_some_and(|p| p.remote_rank.is_some() && p.file_name.is_some())
    });
    let peers = w.q.source_peers();
    assert_eq!(peers.len(), 1);
    let p = &peers[0];
    assert_eq!((p.addr, p.file), (ep.addr, h.ed2k));
    assert_eq!(p.user_hash, Some(hash));
    assert_eq!(p.hello.as_ref().unwrap().name.as_deref(), Some("seeder"));
    assert_eq!(p.state, SourceState::OnQueue);
    assert_eq!(p.remote_rank, Some(3));
    assert_eq!(p.file_name.as_deref(), Some("film.mkv"));
    let parts = p.parts.as_ref().unwrap();
    assert_eq!(parts.len() as u64, ed2k_peer::part_status::part_count(SIZE));
    assert!(parts.iter().all(|b| *b));
    assert!(p.a4af.is_empty());
    // `UpdateClientMeta`: its hello reported for its history, as a link's
    // source, the visit counted once.
    let met: Vec<_> = w
        .reports
        .iter()
        .filter_map(|r| match r {
            Report::PeerMet {
                user,
                meta,
                count_session,
                ..
            } if *user == hash => Some((meta, *count_session)),
            _ => None,
        })
        .collect();
    assert!(!met.is_empty());
    assert_eq!(met.iter().filter(|(_, c)| *c).count(), 1);
    assert!(met[0].1);
    let (meta, _) = met[0];
    assert_eq!(meta.name, "seeder");
    assert_eq!(meta.source_from, 6);
    assert_eq!(meta.ip, u32::from_le_bytes(v4ip(ep.addr).octets()));
    assert_eq!(meta.port, ep.addr.port());
}

/// A peer that is a source of two files shows once, for the file it is
/// asked for, with the other as its A4AF file.
#[test]
fn a_source_of_two_files_is_one_peer_with_an_a4af_file() {
    let (dir, _d, h, _) = setup("q-peers-a4af");
    let mut q = DownloadQueue::new(config(&dir));
    let (a, b) = (h.ed2k, Md4Hash([0x42; 16]));
    q.add_file(PartFile::create(&dir.temp(), "a", a, SIZE).unwrap());
    q.add_file(PartFile::create(&dir.temp(), "b", b, 1000).unwrap());
    let now = Instant::now();
    let ep = Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(20, 0, 0, 1), 4662));
    q.add_source(a, ep, Origin::Kad, now);
    q.add_source(b, ep, Origin::Kad, now);
    q.tick(now);
    let peers = q.source_peers();
    assert_eq!(peers.len(), 1);
    let p = &peers[0];
    let other = if p.file == a { b } else { a };
    assert_eq!(p.a4af, [other]);
    assert_eq!((p.origin, p.state), (Origin::Kad, SourceState::Connecting));
    assert_eq!((p.user_hash, p.parts.as_ref()), (None, None));
}

/// A banned peer is not taken as a source (`CPartFile::AddSources`), nor
/// let in (`refuses`); once its ban lapses it is.
#[test]
fn banned_peers_are_refused() {
    use crate::bans::{BanList, BAN_TIME};

    let dir = TempDir::new("q-bans");
    let now = Instant::now();
    let bans = Arc::new(BanList::default());
    let mut c = config(&dir);
    c.bans = bans.clone();
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", Md4Hash([5; 16]), 100).unwrap());
    let ip = Ipv4Addr::new(5, 6, 7, 8);
    bans.ban(ip, now);
    assert!(q.refuses(ip, now));
    assert!(!q.blocks(ip), "not the IP filter's");
    let ep = Endpoint::new(SocketAddrV4::new(ip, 4662));
    assert!(refused(&q.add_source(Md4Hash([5; 16]), ep, Origin::Server, now)).is_some());
    let later = now + BAN_TIME;
    assert!(!q.refuses(ip, later));
    assert_eq!(
        q.add_source(Md4Hash([5; 16]), ep, Origin::Server, later)
            .len(),
        1
    );
}

/// A source banned after it was taken is dropped when its turn comes
/// (`TryToConnect`), not connected to.
#[test]
fn a_source_banned_later_is_dropped() {
    use crate::bans::BanList;
    use crate::download_queue::{Action, Report};

    let dir = TempDir::new("q-banned-later");
    let now = Instant::now();
    let bans = Arc::new(BanList::default());
    let mut c = config(&dir);
    c.bans = bans.clone();
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", Md4Hash([5; 16]), 100).unwrap());
    let ip = Ipv4Addr::new(5, 6, 7, 8);
    let ep = Endpoint::new(SocketAddrV4::new(ip, 4662));
    assert!(!q
        .add_source(Md4Hash([5; 16]), ep, Origin::Server, now)
        .is_empty());
    bans.ban(ip, now);
    let a = q.tick(now);
    assert!(
        !a.iter().any(|a| matches!(a, Action::Connect { .. })),
        "{a:?}"
    );
    assert!(a.iter().any(|a| matches!(
        a,
        Action::Report(Report::SourceDropped { why, .. }) if why == "banned"
    )));
    assert_eq!(q.source_count(&Md4Hash([5; 16])), 0);
}

/// Our Kad port goes into the hellos while Kad is connected, and out again.
#[test]
fn our_hello_tells_the_kad_port() {
    let dir = TempDir::new("q-kad-port");
    let mut q = DownloadQueue::new(config(&dir));
    assert_eq!(q.config().ours.kad_port, 0);
    q.set_kad_port(4672);
    assert_eq!(q.config().ours.kad_port, 4672);
    let hello = q.config().ours.to_hello().unwrap();
    let Ok(ed2k_peer::PeerPacket::Hello(h)) =
        ed2k_peer::PeerPacket::parse(hello, Default::default())
    else {
        panic!()
    };
    assert_eq!(h.kad_port, 4672);
    q.set_kad_port(0);
    assert_eq!(q.config().ours.kad_port, 0);
}

/// A new nick is in the hellos from then on (`CT_NAME`).
#[test]
fn our_hello_tells_a_new_nick() {
    let dir = TempDir::new("q-nick");
    let mut q = DownloadQueue::new(config(&dir));
    q.set_nick("someone else");
    let hello = q.config().ours.to_hello().unwrap();
    let Ok(ed2k_peer::PeerPacket::Hello(h)) =
        ed2k_peer::PeerPacket::parse(hello, Default::default())
    else {
        panic!()
    };
    assert_eq!(h.name.as_deref(), Some("someone else"));
}

/// Our buddy in our hellos (`CT_EMULE_BUDDYIP`, `CT_EMULE_BUDDYUDP`), in
/// the byte order of our ID; told when it changes.
#[test]
fn our_hello_tells_our_buddy() {
    let dir = TempDir::new("q-hello-buddy");
    let mut q = DownloadQueue::new(config(&dir));
    let buddy = (Ipv4Addr::new(198, 51, 100, 7), 4672);
    assert!(q.set_hello_buddy(Some(buddy)));
    assert!(!q.set_hello_buddy(Some(buddy)), "unchanged");
    let hello = q.config().ours.to_hello().unwrap();
    let Ok(ed2k_peer::PeerPacket::Hello(h)) =
        ed2k_peer::PeerPacket::parse(hello, Default::default())
    else {
        panic!()
    };
    let (ip, port) = h.buddy.expect("the buddy tags");
    assert_eq!((Ipv4Addr::from(ip.to_le_bytes()), port), buddy);
    assert!(q.set_hello_buddy(None));
    assert_eq!(q.config().ours.buddy, None);
}

/// `GetTransferredDown`: each source counts the file data it sent us.
#[test]
fn a_source_counts_what_it_sent() {
    let (_dir, d, h, q) = setup("q-received");
    let mut w = World::new(q);
    // The second part only: the download does not finish, the source stays.
    let s = seeder_at(1, &d, &h, PartStatus::Parts(vec![false, true, false]));
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(10, |w| w.q.stats().received >= PARTSIZE);
    let received = w.q.stats().received;
    let peers = w.q.source_peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].transferred_down, received);
    // The part its blocks were of (`m_lastDownloadingPart`).
    assert_eq!(peers[0].last_downloading_part, 1);
}

/// `GetNextRequestedPart`: the first pending block outside the part being
/// downloaded, else the last pending one's part; 0xffff with none.
#[test]
fn the_next_requested_part() {
    use crate::download_queue::next_requested_part;
    assert_eq!(next_requested_part(&[], 3), 0xffff);
    assert_eq!(next_requested_part(&[3, 3, 4, 5], 3), 4);
    assert_eq!(next_requested_part(&[3, 3], 3), 3);
    assert_eq!(next_requested_part(&[1, 3], 3), 1);
}

/// `SetActive` / `GetDlActiveTime`: while connected, a download counts the
/// time it is neither paused nor stopped, in whole seconds; not connected,
/// nothing.
#[test]
fn downloads_count_their_active_time() {
    let dir = TempDir::new("q-active");
    let mut q = DownloadQueue::new(config(&dir));
    let h = Md4Hash([5; 16]);
    q.add_file(PartFile::create(&dir.temp(), "x", h, 100).unwrap());
    let t0 = Instant::now();
    let active = |q: &DownloadQueue| q.file(&h).unwrap().dl_active_time();
    // Not connected: nothing counts.
    q.set_our_id(0, None);
    q.tick(t0);
    q.tick(t0 + Duration::from_secs(10));
    assert_eq!(active(&q), 0);
    // Connected (a server login): from the next tick on.
    q.set_our_id(0x0200_000A, None);
    q.tick(t0 + Duration::from_secs(10));
    q.tick(t0 + Duration::from_millis(12_500));
    assert_eq!(active(&q), 2);
    q.tick(t0 + Duration::from_secs(13));
    assert_eq!(active(&q), 3, "the half second carried over");
    // Paused: no more.
    let mut out = Vec::new();
    q.pause(&h, t0 + Duration::from_secs(13), &mut out);
    q.tick(t0 + Duration::from_secs(20));
    assert_eq!(active(&q), 3);
}

#[test]
fn paranoid_filtering_spots_a_hello_from_another_address() {
    use crate::downloader::paranoid_mismatch;
    let ip = Ipv4Addr::new(10, 99, 0, 1);
    let hello = ours().to_hello().unwrap();
    let from = |a: Ipv4Addr| SocketAddr::V4(SocketAddrV4::new(a, 4662));
    assert!(!paranoid_mismatch(&hello, Some(&from(ip))));
    assert!(paranoid_mismatch(
        &hello,
        Some(&from(Ipv4Addr::new(10, 99, 0, 2)))
    ));
    assert!(!paranoid_mismatch(&hello, None));
    // A LowID says nothing of its address.
    let mut low = ours();
    low.id = 42;
    let low = low.to_hello().unwrap();
    assert!(!paranoid_mismatch(
        &low,
        Some(&from(Ipv4Addr::new(10, 99, 0, 2)))
    ));
}

#[test]
fn preview_parts_first_for_archives_and_videos_when_asked() {
    let dir = TempDir::new("q-preview");
    let mut q = DownloadQueue::new(config(&dir));
    let video = PartFile::create(&dir.temp(), "film.avi", Md4Hash([1; 16]), SIZE).unwrap();
    let text = PartFile::create(&dir.temp(), "notes.txt", Md4Hash([2; 16]), SIZE).unwrap();
    q.add_file(video);
    q.add_file(text);
    let preview = |q: &DownloadQueue, b| q.file(&Md4Hash([b; 16])).unwrap().preview_priority();
    assert!(!preview(&q, 1));
    q.set_tuning(&crate::downloader::Tuning {
        preview_prio: true,
        ..tuning()
    });
    assert!(preview(&q, 1));
    assert!(!preview(&q, 2), "not for a document");
    // Renamed to an archive, it now qualifies.
    q.rename(&Md4Hash([2; 16]), "notes.zip");
    assert!(preview(&q, 2));
    // A download added afterwards follows it too.
    let iso = PartFile::create(&dir.temp(), "clip.mkv", Md4Hash([3; 16]), SIZE).unwrap();
    q.add_file(iso);
    assert!(preview(&q, 3));
    q.set_tuning(&tuning());
    assert!(!preview(&q, 1));
}

#[test]
fn downloads_buffer_as_much_as_the_preferences_say() {
    let (_dir, _d, h, mut q) = setup("q-buffer");
    assert_eq!(
        q.file(&h.ed2k).unwrap().buffer_limit(),
        crate::part_file::DEFAULT_BUFFER_LIMIT
    );
    q.set_tuning(&crate::downloader::Tuning {
        file_buffer: 5 * 15000,
        ..tuning()
    });
    assert_eq!(q.file(&h.ed2k).unwrap().buffer_limit(), 5 * 15000);
}

#[test]
fn filtering_peers_again_drops_the_sources_now_blocked() {
    use crate::ip_filter::AddressFilter;
    use ed2k_formats::ipfilter::{IpFilter, IpFilterFile};

    let dir = TempDir::new("q-filter-queues");
    let now = Instant::now();
    let ep = |a: [u8; 4]| Endpoint::new(SocketAddrV4::new(Ipv4Addr::from(a), 4662));
    let list = IpFilterFile::parse(b"1.2.3.0 - 1.2.3.255 , 100 , blocked\n");
    let filter = Arc::new(AddressFilter::new(
        IpFilter::build(&[&list]),
        127,
        false,
        true,
    ));
    let mut c = config(&dir);
    c.ip_filter = Some(filter.clone());
    let mut q = DownloadQueue::new(c);
    let file = Md4Hash([5; 16]);
    q.add_file(PartFile::create(&dir.temp(), "x", file, 100).unwrap());
    // Taken while peers were not filtered.
    q.add_source(file, ep([1, 2, 3, 4]), Origin::Server, now);
    q.add_source(file, ep([5, 6, 7, 8]), Origin::Server, now);
    assert_eq!(q.source_count(&file), 2);
    // `IpFilterClients` on: `FilterQueues` drops the blocked one.
    filter.set_clients(true);
    let mut out = Vec::new();
    q.filter_clients(now, &mut out);
    assert_eq!(q.source_count(&file), 1);
    assert!(out.iter().any(|a| matches!(
        a,
        Action::Report(Report::SourceDropped { addr, why, .. })
            if addr.ip() == std::net::IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)) && why == "Filtered by IPFilter"
    )));
}

#[test]
fn connections_opened_in_five_seconds_are_bounded() {
    let (dir, _d, h, _) = setup("q-per-five");
    let mut c = config(&dir);
    c.max_new_per_tick = 100;
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "y", h.ed2k, SIZE).unwrap());
    q.set_tuning(&crate::downloader::Tuning {
        max_conn_per_five: 3,
        ..tuning()
    });
    let now = Instant::now();
    for i in 1..=20u8 {
        let ep = Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(20, 0, 0, i), 4662));
        q.add_source(h.ed2k, ep, Origin::Kad, now);
    }
    let connects = |a: &[Action]| {
        a.iter()
            .filter(|a| matches!(a, Action::Connect { .. }))
            .count()
    };
    // Nothing open, nothing averaged: the whole allowance at first.
    assert_eq!(q.conn_per_five_modifier(), 1.0);
    // `TooManySockets` once more than 3 were opened, less as the
    // connections being opened spike above their average of none
    // (`GetMaxConperFiveModifier`: 1 - spike / (2.5 × 3)): the third leaves
    // room for 1.8, so 3 in all.
    assert_eq!(connects(&q.tick(now)), 3);
    assert_eq!(connects(&q.tick(now + Duration::from_secs(2))), 0);
    // Five seconds on, the count starts again, the 3 still open now a spike
    // over their average: 2 more, then the spike is 0.6 of the allowance.
    assert_eq!(connects(&q.tick(now + Duration::from_secs(5))), 2);
    assert!((q.conn_per_five_modifier() - 0.6).abs() < 1e-4);
}

#[test]
fn downloads_pause_without_disk_space_and_resume_with_it() {
    use ed2k_types::ed2k::PARTSIZE;
    let dir = TempDir::new("q-disk-space");
    let mut q = DownloadQueue::new(config(&dir));
    let now = Instant::now();
    let a = Md4Hash([1; 16]);
    let b = Md4Hash([2; 16]);
    let c = Md4Hash([3; 16]);
    q.add_file(PartFile::create(&dir.temp(), "a", a, 1000).unwrap());
    q.add_file(PartFile::create(&dir.temp(), "b", b, 2000).unwrap());
    q.add_file(PartFile::create(&dir.temp(), "c", c, 1000).unwrap());
    let mut out = Vec::new();
    q.pause(&c, now, &mut out);
    let insufficient = |q: &DownloadQueue| {
        let mut v: Vec<Md4Hash> = q
            .progress()
            .into_iter()
            .filter(|f| f.insufficient)
            .map(|f| f.hash)
            .collect();
        v.sort();
        v
    };
    // Plenty of space: nothing happens.
    let mut out = Vec::new();
    q.check_disk_space(10 * PARTSIZE, 0, now, &mut out);
    assert!(out.is_empty() && insufficient(&q).is_empty());
    // Less than the minimum, at least a part: the running ones pause, the
    // one paused by the user stays as it was.
    q.check_disk_space(PARTSIZE - 1, 0, now, &mut out);
    assert_eq!(insufficient(&q), vec![a, b]);
    assert!(q.file(&a).unwrap().is_paused());
    assert_eq!(
        out.iter()
            .filter(|a| matches!(a, Action::Report(Report::OutOfDiskSpace { .. })))
            .count(),
        2
    );
    // Space for the first only (1000 bytes past the minimum): it resumes,
    // the second waits.
    let mut out = Vec::new();
    q.check_disk_space(PARTSIZE + 1500, 100, now, &mut out);
    assert_eq!(insufficient(&q), vec![b]);
    assert!(!q.file(&a).unwrap().is_paused());
    assert!(out
        .iter()
        .any(|x| matches!(x, Action::Report(Report::DiskSpaceAgain { file }) if *file == a)));
    // Room for both now, the first still needing its 1000.
    q.check_disk_space(PARTSIZE + 3000, 0, now, &mut out);
    assert!(insufficient(&q).is_empty());
    assert!(q.file(&c).unwrap().is_paused(), "the user's pause kept");
}

#[test]
fn a_sources_server_is_reported_from_its_hello() {
    let (_dir, d, h, q) = setup("q-peer-server");
    let mut w = World::new(q);
    let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
    let server = SocketAddrV4::new(Ipv4Addr::new(45, 1, 2, 3), 4661);
    s.hello.server = Some(server);
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(10, World::completed);
    assert!(w.reports.contains(&Report::PeerServer(server)));
}

/// `UseSrcSeeds`: at shutdown a rare download's HighID sources are saved
/// next to its `.part.met`, and a queue started from it takes them again
/// as source seeds (`SF_SOURCE_SEEDS`); off, nothing is written.
#[test]
fn source_seeds_survive_a_restart() {
    let (dir, _d, h, mut q) = setup("q-seeds");
    let now = Instant::now();
    let src = |n: u8| {
        let mut ep = Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(10, n, 0, 2), 4662));
        ep.user_hash = Some(Md4Hash([n; 16]));
        ep.crypt = crypt::SUPPORTED;
        ep
    };
    for n in 1..=3 {
        q.add_source(h.ed2k, src(n), Origin::Server, now);
    }
    // A firewalled one, reached through a buddy: a LowID, not saved.
    let mut fw = src(4);
    fw.buddy = Some(crate::download_queue::BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(10, 9, 9, 9), 4672),
        id: ed2k_types::UInt128::new(9),
    });
    q.add_source(h.ed2k, fw, Origin::Kad, now);
    let met = dir.temp().join("001.part.met");
    let seeds = dir.temp().join("001.part.met.seeds");
    assert!(met.is_file());

    // Off (aMule's default): nothing saved.
    q.shutdown(now);
    assert!(!seeds.exists());
    let mut t = tuning();
    t.src_seeds = true;
    q.set_tuning(&t);
    q.shutdown(now);
    assert!(seeds.is_file());

    let mut c = config(&dir);
    c.src_seeds = true;
    let mut q = DownloadQueue::new(c);
    assert!(q.add_file(PartFile::open(&met).unwrap()));
    let reports = q.load_seeds(now);
    assert_eq!(reports.len(), 3, "{reports:?}");
    let mut got = q.sources_of(&h.ed2k);
    got.sort_by_key(|(a, _, _)| *a);
    let want: Vec<_> = (1..=3)
        .map(|n| (src(n).addr, Origin::SourceSeeds, SourceState::Idle))
        .collect();
    assert_eq!(got, want);
    assert_eq!(Origin::SourceSeeds.source_from(), 7);
    assert_eq!(q.stats().by_origin, [0, 0, 0, 0, 3]);

    // A damaged file is deleted, as aMule deletes it.
    std::fs::write(&seeds, [0, 5, 1]).unwrap();
    let mut q = DownloadQueue::new(config(&dir));
    q.add_file(PartFile::open(&met).unwrap());
    assert!(q.load_seeds(now).is_empty());
    assert!(!seeds.exists());
}

/// A download with more than 20 sources is not seeded; of a rare one, at
/// most ten, those connected first.
#[test]
fn only_rare_downloads_are_seeded() {
    let (dir, _d, h, mut q) = setup("q-seeds-rare");
    let now = Instant::now();
    let mut t = tuning();
    t.src_seeds = true;
    q.set_tuning(&t);
    for n in 1..=21 {
        let ep = Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(10, n, 0, 2), 4662));
        q.add_source(h.ed2k, ep, Origin::Server, now);
    }
    q.save_seeds(1_800_000_000);
    let seeds = dir.temp().join("001.part.met.seeds");
    assert!(!seeds.exists(), "21 sources: not rare");

    let (dir, _d, h, mut q) = setup("q-seeds-ten");
    for n in 1..=15 {
        let ep = Endpoint::new(SocketAddrV4::new(Ipv4Addr::new(10, n, 0, 2), 4662));
        q.add_source(h.ed2k, ep, Origin::Server, now);
    }
    q.save_seeds(1_800_000_000);
    let b = std::fs::read(dir.temp().join("001.part.met.seeds")).unwrap();
    let back = crate::source_seeds::read(&b, 1_800_000_000)
        .unwrap()
        .unwrap();
    assert_eq!(back.len(), 10);
    // None connected: the newest first.
    assert_eq!(back[0].id, u32::from_le_bytes([10, 15, 0, 2]));
}

/// Five parts, so that the last four are the endgame.
const ENDGAME_SIZE: u64 = 4 * PARTSIZE + 12_345;

/// A seeder that never sends what it was asked for, then a fast one: with
/// `Endgame`, the fast one takes the stalled blocks at the end and the
/// file completes; without, it stops and the file waits on the slow one.
fn endgame_run(on: bool) -> (TempDir, World, Md4Hash, SocketAddrV4) {
    endgame_run_with(on, false)
}

fn endgame_run_with(on: bool, drop_slow: bool) -> (TempDir, World, Md4Hash, SocketAddrV4) {
    let dir = TempDir::new(match (on, drop_slow) {
        (true, _) => "q-endgame",
        (false, false) => "q-no-endgame",
        (false, true) => "q-drop-slow",
    });
    let d = Arc::new(data(ENDGAME_SIZE, 23));
    let h = Arc::new(hashes(&d));
    let mut c = config(&dir);
    c.endgame = on;
    c.drop_slow_sources = drop_slow;
    let mut q = DownloadQueue::new(c);
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, ENDGAME_SIZE).unwrap();
    assert!(q.add_file(pf));
    let mut w = World::new(q);
    let mut slow = seeder_at(1, &d, &h, PartStatus::Complete);
    slow.stall = true;
    let slow_ep = slow.endpoint();
    w.add_seeder(slow);
    w.add_source(h.ed2k, slow_ep);
    let fast = seeder_at(2, &d, &h, PartStatus::Complete);
    let fast_ep = fast.endpoint();
    w.add_seeder(fast);
    // The slow one's speed, worked out at a tick: nothing.
    w.tick();
    w.add_source(h.ed2k, fast_ep);
    (dir, w, h.ed2k, v4_sock(slow_ep.addr))
}

#[test]
fn the_endgame_takes_a_slow_sources_blocks() {
    let (_dir, mut w, file, slow) = endgame_run(true);
    w.tick_until(5, World::completed);
    assert_eq!(w.q.stats().received, ENDGAME_SIZE);
    let slow_state =
        w.q.sources_of(&file)
            .into_iter()
            .find(|s| s.0 == SocketAddr::V4(slow));
    assert!(
        slow_state.is_none_or(|s| s.2 == SourceState::NoNeededParts),
        "{slow_state:?}"
    );
}

/// `DropSlowSources`: with the endgame off, a slower source's blocks are
/// taken all the same.
#[test]
fn dropping_slow_sources_takes_their_blocks_without_the_endgame() {
    let (_dir, mut w, _, _) = endgame_run_with(false, true);
    w.tick_until(5, World::completed);
    assert_eq!(w.q.stats().received, ENDGAME_SIZE);
}

#[test]
fn without_the_endgame_a_slow_source_keeps_its_blocks() {
    let (_dir, mut w, file, slow) = endgame_run(false);
    for _ in 0..30 {
        w.tick();
    }
    assert!(!w.completed());
    assert!(w.q.stats().received < ENDGAME_SIZE);
    // aMule #1651: the fast one, out of blocks this near the end, is
    // requeued (asked again at the reask time), not parked with nothing
    // needed (twice that).
    let fast =
        w.q.sources_of(&file)
            .into_iter()
            .find(|s| s.0 != SocketAddr::V4(slow));
    assert_eq!(fast.map(|s| s.2), Some(SourceState::OnQueue), "{fast:?}");
}

/// `IsClientCryptLayerSupported` off: a source that requires obfuscation
/// is not taken, the others are connected to plain, and our hello says
/// none of it.
#[test]
fn without_obfuscation_support_sources_that_require_it_are_refused() {
    let (dir, d, h, _) = setup("q-no-crypt");
    let mut q = DownloadQueue::new(config(&dir));
    q.set_obfuscation(c_obf(false));
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let misc2 = q.config().ours.misc2.unwrap();
    assert!(!misc2.supports_crypt && !misc2.requests_crypt && !misc2.requires_crypt);
    let s = seeder_at(1, &d, &h, PartStatus::Complete);
    let mut needs = s.endpoint();
    needs.crypt = crypt::SUPPORTED | crypt::REQUESTED | crypt::REQUIRED;
    let now = Instant::now();
    assert_eq!(
        refused(&q.add_source(h.ed2k, needs, Origin::Manual, now)),
        Some("encryption settings do not match")
    );
    assert_eq!(q.source_count(&h.ed2k), 0);
    let mut asks = s.endpoint();
    asks.crypt = crypt::SUPPORTED | crypt::REQUESTED;
    let mut out = q.add_source(h.ed2k, asks, Origin::Manual, now);
    out.extend(q.tick(now));
    assert!(
        out.iter().any(|a| matches!(
            a,
            Action::Connect {
                obfuscate_for: None,
                ..
            }
        )),
        "{out:?}"
    );
    // Supported again: obfuscated, as the source asks.
    q.set_obfuscation(c_obf(true));
    assert!(q.config().ours.misc2.unwrap().supports_crypt);
}

fn c_obf(supported: bool) -> crate::obfuscation::Obfuscation {
    crate::obfuscation::Obfuscation {
        supported,
        ..Default::default()
    }
}

/// `IsCryptLayerRequested` off: only a source that asks for obfuscation
/// gets it, and our hello no longer asks.
#[test]
fn without_requesting_obfuscation_only_sources_that_ask_get_it() {
    let (_dir, d, h, mut q) = setup("q-no-crypt-request");
    q.set_obfuscation(crate::obfuscation::Obfuscation {
        requested: false,
        ..Default::default()
    });
    let misc2 = q.config().ours.misc2.unwrap();
    assert!(misc2.supports_crypt && !misc2.requests_crypt);
    let now = Instant::now();
    let mut connects = |last: u8, theirs: u8| {
        let mut ep = seeder_at(last, &d, &h, PartStatus::Complete).endpoint();
        ep.crypt = theirs;
        let mut out = q.add_source(h.ed2k, ep, Origin::Manual, now);
        out.extend(q.tick(now));
        out.into_iter()
            .find_map(|a| match a {
                Action::Connect {
                    addr,
                    obfuscate_for,
                    ..
                } if addr == ep.addr => Some(obfuscate_for.is_some()),
                _ => None,
            })
            .unwrap()
    };
    assert!(!connects(1, crypt::SUPPORTED), "plain: neither asks");
    assert!(connects(2, crypt::SUPPORTED | crypt::REQUESTED), "it asks");
}

/// `IsClientCryptLayerRequired`: a source that cannot obfuscate, or whose
/// user hash is not known, is not taken; our hello requires it.
#[test]
fn with_obfuscation_required_plain_sources_are_refused() {
    let (_dir, d, h, mut q) = setup("q-crypt-required");
    q.set_obfuscation(crate::obfuscation::Obfuscation {
        required: true,
        ..Default::default()
    });
    assert!(q.config().ours.misc2.unwrap().requires_crypt);
    let now = Instant::now();
    let mut ep = seeder_at(1, &d, &h, PartStatus::Complete).endpoint();
    ep.crypt = 0;
    q.add_source(h.ed2k, ep, Origin::Manual, now);
    ep.crypt = crypt::SUPPORTED;
    ep.user_hash = None;
    q.add_source(h.ed2k, ep, Origin::Manual, now);
    assert_eq!(q.source_count(&h.ed2k), 0);
    ep.user_hash = Some(Md4Hash([9; 16]));
    q.add_source(h.ed2k, ep, Origin::Manual, now);
    assert_eq!(q.source_count(&h.ed2k), 1);
}

/// `WriteBufferLimitMiB`: what every download keeps buffered is bounded
/// by the shared budget, flushed early from an eighth of it; with a
/// budget far below a part the download still goes on to the end, block
/// requests held while it is spent and resumed as it drains.
#[test]
fn the_write_budget_bounds_what_waits_to_be_written() {
    let part1 = || PartStatus::Parts(vec![false, true, false]);
    let run = |name: &str, budget: u64| {
        let dir = TempDir::new(name);
        let d = Arc::new(data(SIZE, 21));
        let h = Arc::new(hashes(&d));
        let mut c = config(&dir);
        c.file_buffer = 1 << 30;
        c.write_buffer_limit = budget;
        let mut q = DownloadQueue::new(c);
        let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
        assert!(q.add_file(pf));
        let mut w = World::new(q);
        let mut s = seeder_at(1, &d, &h, part1());
        // Half a part or so: it stays buffered.
        s.requests_left = Some(Arc::new(Mutex::new(5)));
        let ep = s.endpoint();
        w.add_seeder(s);
        w.add_source(h.ed2k, ep);
        // The data comes at the second tick, before the stalled source
        // is given up.
        w.tick();
        w.tick();
        assert!(w.q.stats().received > 1 << 20);
        (dir, w)
    };
    let (_d1, w) = run(
        "q-budget-big",
        crate::download_queue::DEFAULT_WRITE_BUFFER_LIMIT,
    );
    assert!(w.q.buffered_bytes() > 1 << 20, "{}", w.q.buffered_bytes());
    let (_d2, w) = run("q-budget-small", 64 << 10);
    assert!(w.q.buffered_bytes() < 64 << 10, "{}", w.q.buffered_bytes());

    // The whole file with a small budget.
    let (dir, d, h, _) = setup("q-budget-whole");
    let mut c = config(&dir);
    c.file_buffer = 1 << 30;
    c.write_buffer_limit = 64 << 10;
    let mut q = DownloadQueue::new(c);
    let pf = PartFile::create(&dir.temp(), "whole.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let mut w = World::new(q);
    let s = seeder_at(2, &d, &h, PartStatus::Complete);
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(30, World::completed);
    assert_eq!(std::fs::read(dir.incoming().join("whole.bin")).unwrap(), *d);
}

/// `CheckFreeDiskSpace` before each write: with too little space where
/// the download lies, what it buffered stays buffered and it is paused as
/// insufficient (`PauseForSpace`), not failed; with room, it writes.
#[test]
fn a_write_without_room_pauses_the_download() {
    use crate::part_file::{free_space_allows, FreeSpaceProbe};
    use ed2k_types::ed2k::PARTSIZE;
    // `FreeSpaceAllows`.
    assert!(!free_space_allows(None, 1, 0), "unknown");
    assert!(!free_space_allows(Some(PARTSIZE - 1), 1, 0), "below a part");
    assert!(free_space_allows(Some(PARTSIZE), PARTSIZE, 0), "unchecked");
    assert!(free_space_allows(
        Some(3 * PARTSIZE),
        PARTSIZE,
        2 * PARTSIZE
    ));
    assert!(!free_space_allows(
        Some(3 * PARTSIZE),
        PARTSIZE + 1,
        2 * PARTSIZE
    ));

    let free = Arc::new(Mutex::new(0u64));
    let run = |name: &str| {
        let dir = TempDir::new(name);
        let d = Arc::new(data(SIZE, 21));
        let h = Arc::new(hashes(&d));
        let mut c = config(&dir);
        let f = free.clone();
        c.free_space = Some(FreeSpaceProbe(Arc::new(move |_| Some(*f.lock().unwrap()))));
        let mut q = DownloadQueue::new(c);
        let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
        assert!(q.add_file(pf));
        let mut w = World::new(q);
        let mut s = seeder_at(1, &d, &h, PartStatus::Parts(vec![false, true, false]));
        s.requests_left = Some(Arc::new(Mutex::new(5)));
        let ep = s.endpoint();
        w.add_seeder(s);
        w.add_source(h.ed2k, ep);
        w.tick();
        w.tick();
        (dir, h.ed2k, w)
    };
    let (_d, file, w) = run("q-no-room");
    assert!(w.q.buffered_bytes() > 0, "kept");
    assert!(w.reports.contains(&Report::OutOfDiskSpace { file }));
    let p = w.q.progress().into_iter().find(|f| f.hash == file).unwrap();
    assert!(p.insufficient, "paused for space, not failed");

    *free.lock().unwrap() = 100 * PARTSIZE;
    let (_d, file, w) = run("q-room");
    assert!(!w.reports.contains(&Report::OutOfDiskSpace { file }));
    let p = w.q.progress().into_iter().find(|f| f.hash == file).unwrap();
    assert!(!p.insufficient);
}

/// `OP_FILEDESC`: a source's rating and comment of the file are listed
/// with the download (a rating above 5 taken as none, the comment cut to
/// 50 characters); with `FilterComments`, those holding a `CommentFilter`
/// keyword are left out.
#[test]
fn sources_comments_are_listed_and_filtered() {
    use crate::download_queue::FileRating;
    let (_dir, d, h, q) = setup("q-comments");
    let mut w = World::new(q);
    let long = "x".repeat(60);
    for (n, rating, text) in [
        (1u8, 4u8, "great file"),
        (2, 9, "BUY NOW cheap"),
        (3, 0, long.as_str()),
    ] {
        let mut s = seeder_at(n, &d, &h, PartStatus::Parts(vec![false, true, false]));
        s.queue_first = true;
        s.comment = Some((rating, text.to_owned()));
        let ep = s.endpoint();
        w.add_seeder(s);
        w.add_source(h.ed2k, ep);
    }
    w.tick();
    let comments = |w: &World| -> Vec<FileRating> {
        let mut c = w.q.progress().remove(0).comments;
        c.sort_by_key(|r| r.comment.clone());
        c
    };
    let c = comments(&w);
    assert_eq!(c.len(), 3, "{c:?}");
    assert_eq!(
        (c[0].rating, c[0].comment.as_str()),
        (0, "BUY NOW cheap"),
        "rating 9 is none"
    );
    assert_eq!((c[1].rating, c[1].comment.as_str()), (4, "great file"));
    assert_eq!(c[1].user_name, "seeder");
    assert_eq!(c[1].file_name, "test file.bin");
    assert_eq!(c[2].comment.chars().count(), 50, "cut");

    w.q.set_tuning(&crate::downloader::Tuning {
        comment_filter: Some(" spam, cheap ".into()),
        ..tuning()
    });
    let c = comments(&w);
    assert_eq!(c.len(), 2);
    assert!(c.iter().all(|r| !r.comment.contains("cheap")));
}

/// `AddNote` and `GetKadNotesComments`: a download's Kad notes are listed
/// after its sources' comments, named by the publisher's IP ("Kad user"
/// without one), one per publisher, the comment filter applied; the
/// search's running flag goes with the download.
#[test]
fn kad_notes_are_listed_with_the_comments() {
    use ed2k_kad::search::NoteResult;
    use ed2k_types::UInt128;
    use std::net::Ipv4Addr;
    let (_dir, _d, h, mut q) = setup("q-kad-notes");
    let note = |id: u128, ip: [u8; 4], rating: u8, comment: &str| NoteResult {
        source: UInt128::new(id),
        ip: Ipv4Addr::from(ip),
        name: "theirs.bin".into(),
        rating,
        comment: comment.into(),
    };
    assert!(!q.progress()[0].kad_comment_searching);
    q.set_kad_notes_searching(h.ed2k, true);
    assert!(q.progress()[0].kad_comment_searching);
    assert!(q.add_kad_note(h.ed2k, note(1, [10, 0, 0, 1], 5, "superb")));
    assert!(q.add_kad_note(h.ed2k, note(2, [0, 0, 0, 0], 2, "cheap copy")));
    // The same publisher again, by ID or by IP: kept once.
    assert!(!q.add_kad_note(h.ed2k, note(1, [10, 0, 0, 9], 1, "again")));
    assert!(!q.add_kad_note(h.ed2k, note(3, [10, 0, 0, 1], 1, "again")));
    // Not a download: nothing.
    assert!(!q.add_kad_note(
        ed2k_types::Md4Hash([0x77; 16]),
        note(4, [1, 2, 3, 4], 1, "x")
    ));
    let c = q.progress().remove(0).comments;
    let shown: Vec<_> = c
        .iter()
        .map(|r| {
            (
                r.user_name.as_str(),
                r.file_name.as_str(),
                r.rating,
                r.comment.as_str(),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("Kad user", "theirs.bin", 2, "cheap copy"),
            ("10.0.0.1", "theirs.bin", 5, "superb"),
        ],
        "newest first"
    );
    q.set_tuning(&crate::downloader::Tuning {
        comment_filter: Some("cheap".into()),
        ..tuning()
    });
    assert_eq!(q.progress()[0].comments.len(), 1, "filtered");
    q.set_kad_notes_searching(h.ed2k, false);
    assert!(!q.progress()[0].kad_comment_searching);
}

/// Why `add_source` refused a source (`LogDroppedSource`), if it did.
fn refused(actions: &[Action]) -> Option<&'static str> {
    actions.iter().find_map(|a| match a {
        Action::Report(Report::SourceRefused { why, .. }) => Some(*why),
        _ => None,
    })
}

/// aMule #1854 (`CanCancelDownload`): a download may be cancelled until it
/// completes; a finished one, never.
#[test]
fn a_finished_download_cannot_be_cancelled() {
    let (_dir, mut w, file, _) = endgame_run(true);
    assert_eq!(w.q.can_cancel(&file), Some(true));
    w.tick_until(5, World::completed);
    assert_eq!(w.q.can_cancel(&file), Some(false));
    assert_eq!(w.q.can_cancel(&Md4Hash([9; 16])), None);
}

/// aMule-org #2551: early asks to one uploader (another of its files,
/// seconds apart) go out while our copy of its aggressiveness score stays
/// at 6 or less, so it never reaches the ban at 10; later ones wait until
/// they are no longer early.
#[test]
fn early_asks_stay_under_the_uploaders_ban() {
    use crate::bans::{Aggressiveness, MIN_REQUEST_TIME};
    use crate::download_queue::ask_allowed;
    let t = Instant::now();
    let mut a = Aggressiveness::default();
    let mut sent = 0;
    for i in 0..10u64 {
        let now = t + Duration::from_secs(i);
        if ask_allowed(&a, now) {
            assert!(!a.request(now), "never at the ban");
            sent += 1;
        }
    }
    assert_eq!(sent, 4, "the first, then three early ones (3, 6, 9)");
    assert!(a.score() < 10);
    let later = t + MIN_REQUEST_TIME + Duration::from_secs(10);
    assert!(ask_allowed(&a, later), "no longer early");
}

/// A source waiting for its next ask tells when that is (aMule-org
/// #2551's `GetNextAskTime`): its reask time after the last ask, or later
/// when its uploader's budget holds an early request back.
#[test]
fn a_waiting_source_tells_its_next_ask() {
    use crate::bans::MIN_REQUEST_TIME;
    let (dir, _d, h, _) = setup("q-nextask");
    let mut q = DownloadQueue::new(config(&dir));
    q.add_file(PartFile::create(&dir.temp(), "a", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    let addr = SocketAddrV4::new(Ipv4Addr::new(20, 0, 0, 9), 4662);
    q.add_source(h.ed2k, Endpoint::new(addr), Origin::Kad, now);
    assert_eq!(q.source_peers()[0].next_ask, None, "never asked: at once");
    let reask = config(&dir).reask;
    let asked = now - reask + Duration::from_secs(60);
    q.test_asked(addr.into(), asked, 1);
    assert_eq!(q.source_peers()[0].next_ask, Some(asked + reask));
    // Four quick requests (score 9): held until not early.
    q.test_asked(addr.into(), asked, 4);
    let held = q.source_peers()[0].next_ask.unwrap();
    assert!(held >= asked + Duration::from_secs(3) + MIN_REQUEST_TIME - Duration::from_secs(1));
    assert!(held > asked + reask);
}

/// The IPv4 address of a test source's address.
fn v4ip(a: SocketAddr) -> Ipv4Addr {
    match a.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(_) => panic!("an IPv4 test source"),
    }
}

/// aMule-org docs/IPv6.md: a native IPv6 source is taken and dialled only
/// while our listener takes IPv6, only at a globally routable address
/// (`IsGloballyRoutableIPv6`), not at our own advertised IPv6, and not where
/// the IPv6 rules of the IP filter block it.
#[test]
fn ipv6_sources_are_dialled_where_we_take_ipv6() {
    use crate::ip_filter::AddressFilter;
    use ed2k_formats::ipfilter::{IpFilter, IpFilterFile};

    let dir = TempDir::new("q-ipv6");
    let now = Instant::now();
    let file = Md4Hash([5; 16]);
    let v6 = |s: &str| Endpoint::new(s.parse::<SocketAddr>().unwrap());
    let queue = |ipv6: bool| {
        let mut c = config(&dir);
        c.ipv6 = ipv6;
        c.ours.ipv6 = Some("2a00:1::99".parse().unwrap());
        c.ip_filter = Some(Arc::new(AddressFilter::new(
            IpFilter::build(&[&IpFilterFile::parse(b"2a00:bad::/32,0,blocked\n")]),
            127,
            true,
            true,
        )));
        let mut q = DownloadQueue::new(c);
        q.add_file(PartFile::create(&dir.temp(), "x", file, 100).unwrap());
        q
    };
    let mut off = queue(false);
    assert!(refused(&off.add_source(file, v6("[2a00:1::5]:4662"), Origin::Kad, now)).is_some());
    let mut q = queue(true);
    for bad in [
        "[::1]:4662",
        "[fe80::1]:4662",
        "[fd00::1]:4662",
        "[2001:db8::1]:4662",
        "[2001::1]:4662",
        "[2002:102:304::1]:4662",
        "[2a00:1::5]:0",
        "[2a00:1::99]:4662",
        "[2a00:bad::1]:4662",
    ] {
        assert!(
            refused(&q.add_source(file, v6(bad), Origin::Kad, now)).is_some(),
            "{bad}"
        );
    }
    let at: SocketAddr = "[2a00:1::5]:4662".parse().unwrap();
    assert_eq!(
        q.add_source(file, v6("[2a00:1::5]:4662"), Origin::Kad, now)
            .len(),
        1
    );
    let a = q.tick(now);
    assert!(
        a.iter()
            .any(|a| matches!(a, Action::Connect { addr, .. } if *addr == at)),
        "{a:?}"
    );
    // The test hook lets ::1 through, for remule-to-remule over loopback.
    let mut c = config(&dir);
    c.ipv6 = true;
    c.ipv6_any_scope = true;
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "y", file, 100).unwrap());
    assert_eq!(
        q.add_source(file, v6("[::1]:4662"), Origin::Kad, now).len(),
        1
    );
}

/// IPv6 source records from servers are counted as taken or ignored
/// (aMule-org #2477).
#[test]
fn ipv6_server_sources_are_counted() {
    let dir = TempDir::new("q-ipv6-count");
    let file = Md4Hash([6; 16]);
    let mut c = config(&dir);
    c.ipv6 = true;
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", file, 100).unwrap());
    let now = Instant::now();
    let v6 = |s: &str| Endpoint::new(s.parse::<SocketAddr>().unwrap());
    q.add_source(file, v6("[2a00:1::5]:4662"), Origin::Server, now);
    q.add_source(file, v6("[fe80::1]:4662"), Origin::Server, now);
    q.add_source(file, v6("[2a00:1::6]:4662"), Origin::Kad, now);
    let s = q.stats().ipv6;
    assert_eq!(
        (s.server_sources_accepted, s.server_sources_ignored),
        (1, 1)
    );
}

#[test]
fn globally_routable_ipv6() {
    use crate::download_queue::is_global_ipv6;
    for (a, ok) in [
        ("2a00:1450::1", true),
        ("2600::1", true),
        ("3ffe::1", true),
        ("2001:200::1", true),
        ("2001:1ff::1", false),
        ("2001:db8::1", false),
        ("2002::1", false),
        ("3fff:fff::1", false),
        ("3fff:1000::1", true),
        ("fd00::1", false),
        ("fe80::1", false),
        ("::1", false),
        ("::ffff:1.2.3.4", false),
        ("ff02::1", false),
    ] {
        assert_eq!(is_global_ipv6(a.parse().unwrap()), ok, "{a}");
    }
}

/// aMule-org docs/IPv6.md, remule to remule over loopback: a source at
/// `[::1]` is dialled and the whole file comes from it, though its hello
/// gives an IPv4 ID (a native IPv6 peer has no IPv4 to match).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_downloader_fetches_a_file_over_ipv6() {
    use tokio::sync::mpsc;

    use crate::downloader::{run, Command, DownloaderConfig};

    let Ok(l) = tokio::net::TcpListener::bind("[::1]:0").await else {
        return;
    };
    let dir = TempDir::new("q-tcp6");
    let d = Arc::new(data(SIZE, 34));
    let h = Arc::new(hashes(&d));
    let port = l.local_addr().unwrap().port();
    let mut s = Seeder::new(
        Ipv4Addr::new(198, 51, 100, 7),
        port,
        d.clone(),
        h.clone(),
        PartStatus::Complete,
    );
    s.hello.user_hash = Md4Hash([0x56; 16]);
    let mut source = s.endpoint();
    source.addr = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    tokio::spawn(serve(s, l));

    let mut cfg = config(&dir);
    cfg.ours.id = ip_id(Ipv4Addr::new(10, 99, 0, 1));
    cfg.ipv6 = true;
    cfg.ipv6_any_scope = true;
    let queue = DownloadQueue::new(cfg);
    let mut dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    dl.tick = Duration::from_millis(50);
    dl.stop_when_done = true;
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (rep_tx, mut rep_rx) = mpsc::unbounded_channel();
    let pf = PartFile::create(&dir.temp(), "v6 file.bin", h.ed2k, SIZE).unwrap();
    cmd_tx.send(Command::AddFile(Box::new(pf))).unwrap();
    cmd_tx
        .send(Command::AddSources {
            file: h.ed2k,
            sources: vec![source],
            origin: Origin::Manual,
        })
        .unwrap();
    let queue = tokio::time::timeout(
        Duration::from_secs(120),
        run(queue, dl, None, cmd_rx, rep_tx),
    )
    .await
    .expect("download timed out");
    assert!(queue.all_done());
    let path = dir.incoming().join("v6 file.bin");
    let mut done = false;
    while let Ok(r) = rep_rx.try_recv() {
        done |= r
            == Report::Completed {
                file: h.ed2k,
                path: path.clone(),
            };
    }
    assert!(done);
    assert_eq!(std::fs::read(path).unwrap(), *d);
}

/// aMule-org docs/IPv6.md: a hello over IPv6 is reported with how the
/// peer sees us; one that dialled us (OP_HELLO) is inbound, the answer to
/// our dial is not; IPv4 and IPv4-mapped peers are not reported.
#[test]
fn hellos_over_ipv6_are_reported() {
    use crate::downloader::ipv6_hello;
    let mut h = ours();
    h.your_ip = Some("2a00:1::5".parse().unwrap());
    let hello = h.to_hello().unwrap();
    let answer = h.to_hello_answer().unwrap();
    let v6: SocketAddr = "[2a09::1]:4662".parse().unwrap();
    assert_eq!(
        ipv6_hello(&hello, Some(v6)),
        Some(Report::Ipv6Hello {
            peer: v6.ip(),
            inbound: true,
            your_ip: h.your_ip,
        })
    );
    assert!(matches!(
        ipv6_hello(&answer, Some(v6)),
        Some(Report::Ipv6Hello { inbound: false, .. })
    ));
    assert_eq!(
        ipv6_hello(&hello, Some("1.2.3.4:4662".parse().unwrap())),
        None
    );
    assert_eq!(
        ipv6_hello(&hello, Some("[::ffff:1.2.3.4]:4662".parse().unwrap())),
        None
    );
    assert_eq!(ipv6_hello(&hello, None), None);
}

/// IPv6_Server_Sources.md: a sentinel record is a source at its IPv6,
/// whatever its LowID-shaped id; an IPv4 LowID needs a callback.
#[test]
fn a_servers_ipv6_sentinel_is_a_source_at_its_ipv6() {
    use ed2k_server::packets::{Source, IPV6_SENTINEL};
    let v6: std::net::Ipv6Addr = "2a00:1::5".parse().unwrap();
    let s = Source {
        id: IPV6_SENTINEL,
        port: 4662,
        crypt_options: Some(0x83),
        user_hash: Some(Md4Hash([7; 16])),
        ipv6: Some(v6),
    };
    let ep = Endpoint::from_server(&s).unwrap();
    assert_eq!(ep.addr, SocketAddr::from((v6, 4662)));
    assert_eq!((ep.user_hash, ep.crypt), (Some(Md4Hash([7; 16])), 0x03));
    let low = Source {
        id: 5,
        ipv6: None,
        ..s
    };
    assert!(Endpoint::from_server(&low).is_none());
}

/// `ShouldContactKadSourceOverIPv6`: a source firewalled on IPv4 that
/// publishes `ip6` is dialled at it when it has no buddy (type 7, or 3/5
/// without one), or while we are LowID; never with no ID of ours; a HighID
/// of ours keeps the buddy route.
#[test]
fn kad_sources_firewalled_on_ipv4_are_dialled_at_their_ipv6() {
    use ed2k_kad::search::SourceResult;
    let v6: std::net::Ipv6Addr = "2a00:1::5".parse().unwrap();
    let src = |source_type: u8, buddy: bool| SourceResult {
        user_hash: Md4Hash([0x66; 16]),
        source_type,
        ip: Ipv4Addr::new(10, 1, 0, 2),
        tcp_port: 4662,
        udp_port: 4672,
        buddy_ip: if buddy {
            Ipv4Addr::new(10, 9, 9, 9)
        } else {
            Ipv4Addr::UNSPECIFIED
        },
        buddy_port: if buddy { 4672 } else { 0 },
        buddy_id: buddy.then(|| ed2k_types::UInt128::new(7)),
        crypt_options: 0x01,
        ipv6: Some(v6),
        pointer: false,
    };
    let at = SocketAddr::from((v6, 4662));
    let high = 0x0403_0201;
    let low = 5;
    assert_eq!(
        Endpoint::from_kad_as(&src(7, false), high, true)
            .unwrap()
            .addr,
        at
    );
    assert_eq!(
        Endpoint::from_kad_as(&src(3, false), high, true)
            .unwrap()
            .addr,
        at
    );
    assert!(Endpoint::from_kad_as(&src(3, true), high, true)
        .unwrap()
        .buddy
        .is_some());
    assert_eq!(
        Endpoint::from_kad_as(&src(3, true), low, true)
            .unwrap()
            .addr,
        at
    );
    // We cannot dial IPv6: the buddy route stays, and a buddyless type 7
    // has no route.
    assert!(Endpoint::from_kad_as(&src(3, true), low, false)
        .unwrap()
        .buddy
        .is_some());
    assert!(Endpoint::from_kad_as(&src(7, false), low, false).is_none());
    assert!(Endpoint::from_kad_as(&src(7, false), 0, true).is_none());
    assert!(Endpoint::from_kad_as(&src(3, true), 0, true)
        .unwrap()
        .buddy
        .is_some());
    // A HighID source keeps its IPv4.
    assert_eq!(
        Endpoint::from_kad_as(&src(1, false), low, true)
            .unwrap()
            .addr,
        SocketAddr::from((Ipv4Addr::new(10, 1, 0, 2), 4662))
    );
}

/// A source reached over uTP (as NAT traversal will reach one): the
/// downloader dials its UDP endpoint through the carrier and the whole file
/// comes from it through a lossy link, the stream plain (its datagrams
/// carry the obfuscation), the frames to it keyed with its hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_downloader_fetches_a_file_over_utp() {
    use remule_net::utp::UtpCarrier;
    use tokio::sync::mpsc;

    use crate::downloader::{run, Command, DownloaderConfig};

    let dir = TempDir::new("q-utp");
    let d = Arc::new(data(SIZE, 35));
    let h = Arc::new(hashes(&d));
    let ours: SocketAddr = "198.51.100.1:4672".parse().unwrap();
    let theirs: SocketAddr = "203.0.113.2:4672".parse().unwrap();
    let (mine, mut out_a) = UtpCarrier::new(ours.port()).unwrap();
    let (seed, mut out_b) = UtpCarrier::new(theirs.port()).unwrap();
    let (mine, seed) = (Arc::new(mine), Arc::new(seed));
    seed.expect(ours.ip(), Duration::from_secs(600));
    {
        let (to_b, to_a) = (seed.clone(), mine.clone());
        tokio::spawn(async move {
            let mut n = 0u32;
            while let Some((dg, _)) = out_a.recv().await {
                n += 1;
                if !n.is_multiple_of(20) {
                    to_b.deliver(ours, &dg, false);
                }
            }
        });
        tokio::spawn(async move {
            while let Some((dg, _)) = out_b.recv().await {
                to_a.deliver(theirs, &dg, false);
            }
        });
    }
    let mut s = Seeder::new(
        Ipv4Addr::new(203, 0, 113, 2),
        4662,
        d.clone(),
        h.clone(),
        PartStatus::Complete,
    );
    s.hello.user_hash = Md4Hash([0x57; 16]);
    let mut source = s.endpoint();
    source.addr = theirs;
    source.utp = true;
    tokio::spawn(async move {
        use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
        while let Ok((stream, _)) = seed.accept().await {
            let s = s.clone();
            tokio::spawn(async move {
                let hs = Handshake::Incoming {
                    own_hash: s.hello.user_hash,
                    max_padding: 16,
                    require: false,
                };
                let cfg = ConnConfig::new(Arc::new(Bandwidth::unlimited()));
                let Ok((mut r, mut w)) = establish(stream, hs, cfg).await else {
                    return;
                };
                while let Ok(Some(p)) = r.recv().await {
                    for reply in s.answer(p) {
                        if w.send(&reply, Priority::Standard).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });

    let mut cfg = config(&dir);
    cfg.ours.id = ip_id(Ipv4Addr::new(10, 99, 0, 1));
    let queue = DownloadQueue::new(cfg);
    let mut dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    dl.tick = Duration::from_millis(50);
    dl.stop_when_done = true;
    dl.utp = Some(mine.clone());
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (rep_tx, mut rep_rx) = mpsc::unbounded_channel();
    let pf = PartFile::create(&dir.temp(), "utp file.bin", h.ed2k, SIZE).unwrap();
    cmd_tx.send(Command::AddFile(Box::new(pf))).unwrap();
    cmd_tx
        .send(Command::AddSources {
            file: h.ed2k,
            sources: vec![source],
            origin: Origin::Manual,
        })
        .unwrap();
    let queue = tokio::time::timeout(
        Duration::from_secs(120),
        run(queue, dl, None, cmd_rx, rep_tx),
    )
    .await
    .expect("download timed out");
    assert!(queue.all_done());
    let path = dir.incoming().join("utp file.bin");
    let mut done = false;
    while let Ok(r) = rep_rx.try_recv() {
        done |= r
            == Report::Completed {
                file: h.ed2k,
                path: path.clone(),
            };
    }
    assert!(done);
    assert_eq!(mine.key_of(theirs), Some(Md4Hash([0x57; 16])));
    assert_eq!(std::fs::read(path).unwrap(), *d);
}

/// NAT_T_Protocol.md, ed2k-server LowID hole punch: a LowID source of a
/// server that runs the punch is kept, named by its ID; while we are LowID
/// each due round asks for a punch, rounds backing off; the `0x61` for it
/// dials its UDP endpoint over uTP, keyed with the vouched hash; a HighID
/// of ours asks for none.
/// While we are LowID and our server's IPv6 callback is ours, a LowID
/// source of it is asked to dial our IPv6 first in its round; the hole
/// punch follows once the 10 s answer window passes, and the next round
/// starts with the IPv6 callback again. Without the punch the IPv6
/// callback is the round (aMule-org #2620).
#[test]
fn lowid_sources_are_asked_for_the_ipv6_callback_first() {
    use crate::download_queue::IPV6_CALLBACK_ANSWER;
    use ed2k_server::packets::Source;
    for punch in [true, false] {
        let (dir, _d, h, _q) = setup("q-v6-callback");
        let src = Source {
            id: 5,
            port: 4662,
            crypt_options: None,
            user_hash: None,
            ipv6: None,
        };
        let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
        let ep = Endpoint::from_server_as(&src, Some(srv)).unwrap();
        let mut c = config(&dir);
        c.ours.id = 77;
        c.server = Some((srv, punch));
        c.reask = Duration::from_secs(60);
        let mut q = DownloadQueue::new(c);
        q.set_ipv6_callback(true);
        q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
        let now = Instant::now();
        q.add_source(h.ed2k, ep, Origin::Server, now);
        let asks = |a: &[Action]| -> Vec<&'static str> {
            a.iter()
                .filter_map(|a| match a {
                    Action::Report(Report::Ipv6CallbackRequest { low_id: 5 }) => Some("v6"),
                    Action::Report(Report::HolePunchRequest { low_id: 5 }) => Some("punch"),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(asks(&q.tick(now)), ["v6"]);
        assert!(asks(&q.tick(now + Duration::from_secs(5))).is_empty());
        let after = now + IPV6_CALLBACK_ANSWER + Duration::from_secs(1);
        let want: &[&str] = if punch { &["punch"] } else { &[] };
        assert_eq!(asks(&q.tick(after)), want, "punch {punch}");
        let reask = q.config().reask;
        assert_eq!(
            asks(&q.tick(after + reask + Duration::from_secs(1))),
            ["v6"]
        );
    }
}

/// A named refusal of our IPv6 callback: the source's hole punch goes at
/// once; one that has not opted in is asked no IPv6 callback again, and
/// "not offered" ends them all for the server session (aMule-org #2620,
/// #2652).
#[test]
fn ipv6_callback_refusals_are_acted_on() {
    use ed2k_server::packets::Source;
    for reason in [6u8, 1, 5] {
        let (dir, _d, h, _q) = setup("q-v6-refused");
        let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
        let mut c = config(&dir);
        c.ours.id = 77;
        c.server = Some((srv, true));
        c.reask = Duration::from_secs(60);
        let mut q = DownloadQueue::new(c);
        q.set_ipv6_callback(true);
        q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
        let now = Instant::now();
        for id in [5, 7] {
            let src = Source {
                id,
                port: 4662,
                crypt_options: None,
                user_hash: None,
                ipv6: None,
            };
            q.add_source(
                h.ed2k,
                Endpoint::from_server_as(&src, Some(srv)).unwrap(),
                Origin::Server,
                now,
            );
        }
        let asks = |a: &[Action]| -> Vec<(u32, &'static str)> {
            let mut v: Vec<_> = a
                .iter()
                .filter_map(|a| match a {
                    Action::Report(Report::Ipv6CallbackRequest { low_id }) => Some((*low_id, "v6")),
                    Action::Report(Report::HolePunchRequest { low_id }) => Some((*low_id, "punch")),
                    _ => None,
                })
                .collect();
            v.sort();
            v
        };
        assert_eq!(asks(&q.tick(now)), [(5, "v6"), (7, "v6")]);
        q.server_callback_refused(5, reason, now + Duration::from_secs(1));
        assert_eq!(asks(&q.tick(now + Duration::from_secs(2))), [(5, "punch")]);
        let next = now + Duration::from_secs(80);
        let want: Vec<(u32, &str)> = match reason {
            6 => vec![(5, "punch"), (7, "v6")],
            1 => vec![(5, "punch"), (7, "punch")],
            _ => vec![(5, "v6"), (7, "v6")],
        };
        // 7's IPv4 steps after its answer window; then the next round.
        assert_eq!(asks(&q.tick(now + Duration::from_secs(12))), [(7, "punch")]);
        assert_eq!(asks(&q.tick(next)), want, "reason {reason}");
    }
}

/// aMule-org #2656: while both are LowID, a source of our server that a
/// Kad rendezvous can reach as well gets its server punch first; once the
/// punch's 60 s answer window is over without a stream, that round asks
/// its buddy, and the next round starts with the server again. A punch
/// held back leads to no rendezvous.
#[test]
fn a_punch_round_goes_on_to_the_kad_rendezvous() {
    use crate::download_queue::{BuddyRoute, PUNCH_ANSWER_WINDOW};
    use ed2k_server::packets::Source;
    let (dir, _d, h, _q) = setup("q-punch-rendezvous");
    let src = Source {
        id: 5,
        port: 4662,
        crypt_options: None,
        user_hash: None,
        ipv6: None,
    };
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let mut ep = Endpoint::from_server_as(&src, Some(srv)).unwrap();
    ep.buddy = Some(BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: ed2k_types::UInt128::new(0x0102),
    });
    ep.user_hash = Some(Md4Hash([0x5A; 16]));
    ep.natt = Some((4672, 0));
    let mut c = config(&dir);
    c.ours.id = 77;
    c.server = Some((srv, true));
    c.reachable = false;
    c.natt_transports = 0x80;
    // aMule's reask, longer than the punch's answer window.
    c.reask = Duration::from_secs(29 * 60);
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    q.add_source(h.ed2k, ep, Origin::Server, now);
    let steps = |a: &[Action]| -> Vec<&'static str> {
        a.iter()
            .filter_map(|a| match a {
                Action::Report(Report::HolePunchRequest { low_id: 5 }) => Some("punch"),
                Action::Report(Report::KadRendezvous { .. }) => Some("rendezvous"),
                _ => None,
            })
            .collect()
    };
    assert_eq!(steps(&q.tick(now)), ["punch"], "the server first");
    let s = Duration::from_secs(1);
    assert!(steps(&q.tick(now + PUNCH_ANSWER_WINDOW - s)).is_empty());
    assert_eq!(steps(&q.tick(now + PUNCH_ANSWER_WINDOW)), ["rendezvous"]);
    assert!(steps(&q.tick(now + PUNCH_ANSWER_WINDOW + s)).is_empty());
    let reask = q.config().reask;
    // Counted from the rendezvous, its last ask.
    let t2 = now + PUNCH_ANSWER_WINDOW + reask + s;
    assert_eq!(steps(&q.tick(t2)), ["punch"], "the next round");
    // That punch was held back: no rendezvous comes of it.
    q.hole_punch_held(5);
    assert!(steps(&q.tick(t2 + PUNCH_ANSWER_WINDOW)).is_empty());
}

#[test]
fn lowid_sources_are_reached_by_the_servers_hole_punch() {
    use ed2k_server::packets::Source;
    let (dir, _d, h, _q) = setup("q-holepunch");
    let src = Source {
        id: 5,
        port: 4662,
        crypt_options: None,
        user_hash: None,
        ipv6: None,
    };
    assert!(Endpoint::from_server(&src).is_none());
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let ep = Endpoint::from_server_as(&src, Some(srv)).unwrap();
    assert_eq!((ep.low_id, ep.low_server), (Some(5), Some(srv)));
    assert!(
        ep.addr.ip().to_string().starts_with("0."),
        "named within 0.0.0.0/8"
    );
    let mut c = config(&dir);
    c.ours.id = 77;
    c.server = Some((srv, true));
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    q.add_source(h.ed2k, ep, Origin::Server, now);
    assert_eq!(q.source_count(&h.ed2k), 1);
    let asks = |a: &[Action]| {
        a.iter()
            .filter(|a| matches!(a, Action::Report(Report::HolePunchRequest { low_id: 5 })))
            .count()
    };
    assert_eq!(asks(&q.tick(now)), 1);
    assert_eq!(
        asks(&q.tick(now + Duration::from_secs(1))),
        0,
        "one per round"
    );
    let reask = q.config().reask;
    assert_eq!(asks(&q.tick(now + reask + Duration::from_secs(1))), 1);
    // The third round waits twice the reask time.
    let t2 = now + reask + Duration::from_secs(1);
    assert_eq!(asks(&q.tick(t2 + reask + Duration::from_secs(1))), 0);
    assert_eq!(asks(&q.tick(t2 + reask * 2 + Duration::from_secs(1))), 1);
    // The server's answer: a uTP dial, keyed with the vouched hash.
    let udp: SocketAddr = "192.0.2.7:4672".parse().unwrap();
    let a = q.hole_punch_info(5, udp, Md4Hash([0x5A; 16]), Some(0x01), now);
    assert!(
        matches!(a[..], [Action::ConnectUtp { addr, obfuscate_for: Some(h), .. }] if addr == udp && h == Md4Hash([0x5A; 16])),
        "{a:?}"
    );
    assert!(
        q.hole_punch_info(5, udp, Md4Hash([0x5A; 16]), None, now)
            .is_empty(),
        "already dialling"
    );
    assert!(q
        .hole_punch_info(6, udp, Md4Hash([0x5A; 16]), None, now)
        .is_empty());
    // A HighID of ours asks for no punch.
    let mut c = config(&dir);
    c.ours.id = 0x0403_0201;
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "y", h.ed2k, SIZE).unwrap());
    q.add_source(h.ed2k, ep, Origin::Server, now);
    assert_eq!(asks(&q.tick(now)), 0);
}

/// `TryToConnect` while we are HighID: a LowID source of our server is
/// kept, each reask asks the server to have it call us back
/// (`OP_CALLBACKREQUEST`), none for a source of another server; it
/// connects to us, its hello naming it by its ID, and the file comes.
#[test]
fn a_highid_has_lowid_sources_call_back_through_the_server() {
    use ed2k_server::packets::Source;
    let dir = TempDir::new("q-server-callback");
    let d = Arc::new(data(SIZE, 37));
    let h = Arc::new(hashes(&d));
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let mut c = config(&dir);
    c.ours.id = 0x0403_0201;
    c.server = Some((srv, false));
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "cb.bin", h.ed2k, SIZE).unwrap());
    let low = |id| {
        let src = Source {
            id,
            port: 4662,
            crypt_options: None,
            user_hash: None,
            ipv6: None,
        };
        Endpoint::from_server_as(&src, Some(srv)).unwrap()
    };
    let mut other = low(6);
    other.low_server = Some("198.51.100.51:4661".parse().unwrap());
    let mut w = World::new(q);
    w.add_source(h.ed2k, low(5));
    w.add_source(h.ed2k, other);
    w.tick();
    let asks = |w: &World, id| {
        w.reports
            .iter()
            .filter(|r| **r == Report::CallbackRequest { low_id: id })
            .count()
    };
    assert_eq!((asks(&w, 5), asks(&w, 6)), (1, 0));
    assert!(w.conns.is_empty(), "nothing dialled");
    w.tick();
    assert_eq!(asks(&w, 5), 1, "one per round");
    // It calls back, its hello's ID our source's.
    let mut s = Seeder::new(
        Ipv4Addr::new(203, 0, 113, 9),
        4662,
        d.clone(),
        h.clone(),
        PartStatus::Complete,
    );
    s.hello.id = 5;
    let addr = s.endpoint().addr;
    assert!(w.q.wants_incoming(&s.hello));
    w.add_seeder(s.clone());
    let conn = w.q.incoming();
    w.conns.insert(conn, addr);
    let a = w.q.packet(conn, wire(s.hello.to_hello().unwrap()), w.now);
    w.run(a.into());
    assert!(w.reports.contains(&Report::LowIdConnected { low_id: 5 }));
    w.tick_until(20, World::completed);
}

/// A LowID source whose hello advertised an IPv6 is dialled there at its
/// next ask, before a server callback; unanswered, the callback is asked
/// at once (aMule-org #1940).
#[test]
fn a_lowid_source_is_dialled_at_its_advertised_ipv6_first() {
    use ed2k_server::packets::Source;
    let dir = TempDir::new("q-lowid-adv6");
    let d = Arc::new(data(SIZE, 38));
    let h = Arc::new(hashes(&d));
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let mut c = config(&dir);
    c.ours.id = 0x0403_0201;
    c.server = Some((srv, false));
    c.ipv6 = true;
    c.reask = Duration::from_secs(60);
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "cb6.bin", h.ed2k, SIZE).unwrap());
    let src = Source {
        id: 5,
        port: 4662,
        crypt_options: None,
        user_hash: None,
        ipv6: None,
    };
    let mut w = World::new(q);
    w.add_source(h.ed2k, Endpoint::from_server_as(&src, Some(srv)).unwrap());
    w.tick();
    let asks = |w: &World| {
        w.reports
            .iter()
            .filter(|r| **r == Report::CallbackRequest { low_id: 5 })
            .count()
    };
    assert_eq!(asks(&w), 1);
    let v6: std::net::Ipv6Addr = "2a00:1::9".parse().unwrap();
    let mut s = Seeder::new(
        Ipv4Addr::new(203, 0, 113, 9),
        4662,
        d.clone(),
        h.clone(),
        PartStatus::Complete,
    );
    s.hello.id = 5;
    s.hello.ipv6 = Some(v6);
    s.queue_first = true;
    let addr = s.endpoint().addr;
    w.add_seeder(s.clone());
    let conn = w.q.incoming();
    w.conns.insert(conn, addr);
    let a = w.q.packet(conn, wire(s.hello.to_hello().unwrap()), w.now);
    w.run(a.into());
    w.conns.remove(&conn);
    let a = w.q.closed(conn, w.now);
    w.run(a.into());
    let before = w.dials.len();
    for _ in 0..70 {
        w.tick();
    }
    assert_eq!(w.dials[before..], [SocketAddr::from((v6, 4662))]);
    assert_eq!(asks(&w), 2, "the callback right after");
}

/// A LowID of our server is known by no IPv4 of its own: it is reasked
/// over UDP only at the IPv6 its hello advertised, while we reask over
/// IPv6, and its answer from there is taken (aMule-org #2827).
#[test]
fn a_lowid_source_is_reasked_at_its_ipv6_alias() {
    use ed2k_server::packets::Source;
    let run = |udp6: bool| {
        let dir = TempDir::new("q-lowid-alias");
        let d = Arc::new(data(SIZE, 39));
        let h = Arc::new(hashes(&d));
        let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
        let mut c = config(&dir);
        c.ours.id = 0x0403_0201;
        c.ours.udp_port = 4672;
        c.server = Some((srv, false));
        c.reask = Duration::from_secs(60);
        // Enough sources: none asked for more over TCP.
        c.max_sources_per_file = 1;
        let mut q = DownloadQueue::new(c);
        q.set_udp6(udp6);
        q.add_file(PartFile::create(&dir.temp(), "al.bin", h.ed2k, SIZE).unwrap());
        let src = Source {
            id: 5,
            port: 4662,
            crypt_options: None,
            user_hash: None,
            ipv6: None,
        };
        let mut w = World::new(q);
        w.add_source(h.ed2k, Endpoint::from_server_as(&src, Some(srv)).unwrap());
        w.tick();
        let mut s = Seeder::new(
            Ipv4Addr::new(203, 0, 113, 9),
            4662,
            d.clone(),
            h.clone(),
            PartStatus::Complete,
        );
        s.hello.id = 5;
        s.hello.udp_port = 4672;
        s.hello.ipv6 = Some("2a00:1::9".parse().unwrap());
        s.queue_first = true;
        let addr = s.endpoint().addr;
        w.add_seeder(s.clone());
        let conn = w.q.incoming();
        w.conns.insert(conn, addr);
        let a = w.q.packet(conn, wire(s.hello.to_hello().unwrap()), w.now);
        w.run(a.into());
        w.conns.remove(&conn);
        let a = w.q.closed(conn, w.now);
        w.run(a.into());
        for _ in 0..45 {
            w.tick();
        }
        (w, h)
    };
    let (w, _) = run(false);
    assert!(w.udp.is_empty() && w.udp6.is_empty(), "{:?}", w.udp);
    let (mut w, h) = run(true);
    assert!(w.udp.is_empty(), "{:?}", w.udp);
    let to: std::net::SocketAddrV6 = "[2a00:1::9]:4672".parse().unwrap();
    assert_eq!(w.udp6.iter().map(|d| d.to).collect::<Vec<_>>(), [to]);
    let ack = UdpPacket::ReaskAck {
        parts: Some(PartStatus::Complete),
        rank: 4,
    };
    let a = w.q.udp_packet(to, &ack.to_datagram(4), w.now);
    w.run(a.into());
    assert!(
        w.reports
            .iter()
            .any(|r| matches!(r, Report::Queued { file, rank: Some(4), .. } if *file == h.ed2k)),
        "{:?}",
        w.reports
    );
}

/// `OP_CALLBACK_FAIL` names no request: with one callback out, the source
/// it was for is given up at once; with two, each waits for its time; one
/// whose 40 s passed is no longer out (aMule-org #2617).
#[test]
fn a_refused_server_callback_gives_up_its_source() {
    use ed2k_server::packets::Source;
    let dir = TempDir::new("q-callback-fail");
    let d = Arc::new(data(SIZE, 37));
    let h = Arc::new(hashes(&d));
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let low = |id| {
        let src = Source {
            id,
            port: 4662,
            crypt_options: None,
            user_hash: None,
            ipv6: None,
        };
        Endpoint::from_server_as(&src, Some(srv)).unwrap()
    };
    let world = |ids: &[u32]| {
        let mut c = config(&dir);
        c.ours.id = 0x0403_0201;
        c.server = Some((srv, false));
        let mut q = DownloadQueue::new(c);
        let _ = std::fs::remove_file(dir.temp().join("cb.bin.part"));
        q.add_file(PartFile::create(&dir.temp(), "cb.bin", h.ed2k, SIZE).unwrap());
        let mut w = World::new(q);
        for &id in ids {
            w.add_source(h.ed2k, low(id));
        }
        w.tick();
        w
    };
    let mut w = world(&[5]);
    assert_eq!(w.q.source_endpoints(&h.ed2k).len(), 1);
    let now = w.now;
    w.q.server_callback_failed(now);
    assert!(w.q.source_endpoints(&h.ed2k).is_empty(), "given up");
    let mut w = world(&[5, 7]);
    let now = w.now;
    w.q.server_callback_failed(now);
    assert_eq!(w.q.source_endpoints(&h.ed2k).len(), 2, "whose is it?");
    let mut w = world(&[5]);
    let later = w.now + crate::download_queue::SERVER_CALLBACK_WAIT;
    w.q.server_callback_failed(later);
    assert_eq!(w.q.source_endpoints(&h.ed2k).len(), 1, "no longer out");

    // One with a Kad buddy too is not given up: its buddy is asked at
    // once, and the server no more (aMule-org #2469).
    use crate::download_queue::BuddyRoute;
    use ed2k_kad::packets::KadPacket;
    let mut c = config(&dir);
    c.ours.id = 0x0403_0201;
    c.server = Some((srv, false));
    c.reachable = true;
    let mut q = DownloadQueue::new(c);
    let _ = std::fs::remove_file(dir.temp().join("cb.bin.part"));
    q.add_file(PartFile::create(&dir.temp(), "cb.bin", h.ed2k, SIZE).unwrap());
    let mut w = World::new(q);
    let mut ep = low(5);
    let buddy = BuddyRoute {
        kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: ed2k_types::UInt128::new(0x0102),
    };
    ep.buddy = Some(buddy);
    let callbacks = |w: &World| {
        w.reports
            .iter()
            .filter(|r| matches!(r, Report::CallbackRequest { .. }))
            .count()
    };
    w.add_source(h.ed2k, ep);
    w.tick();
    assert_eq!(callbacks(&w), 1, "the server first");
    let now = w.now;
    w.q.server_callback_failed(now);
    assert_eq!(w.q.source_endpoints(&h.ed2k).len(), 1, "kept");
    assert_eq!(w.q.stats().routes.next_route, 1);
    w.tick();
    let asked = w.udp.iter().any(|u| {
        u.to == buddy.kad
            && matches!(
                KadPacket::parse(&u.payload),
                Ok(KadPacket::CallbackReq { .. })
            )
    });
    assert!(asked, "its buddy next");
    assert_eq!(callbacks(&w), 1);
}

/// `ProcessCallbackRequested`: a HighID's `OP_CALLBACKREQUESTED` is dialled
/// with the hash and crypt options it came with, plainly without a hash,
/// and not at all to a port 0, a banned IP, an address no source could
/// have, or plainly while obfuscation is required.
#[test]
fn a_servers_callback_request_is_dialled() {
    use crate::downloader::server_callback;
    let (dir, _d, _h, q) = setup("q-callback-requested");
    let now = Instant::now();
    let to: SocketAddr = "203.0.113.4:4662".parse().unwrap();
    let hash = Md4Hash([0x44; 16]);
    assert_eq!(
        server_callback(&q, to, Some(hash), 0x03, now),
        Some((hash, 0x03))
    );
    assert_eq!(
        server_callback(&q, to, None, 0x03, now),
        Some((Md4Hash([0; 16]), 0))
    );
    let zero: SocketAddr = "203.0.113.4:0".parse().unwrap();
    assert_eq!(server_callback(&q, zero, Some(hash), 0x03, now), None);
    // aMule-org #1864: no address a source could not have, loopback and
    // LAN ones while those are filtered.
    let mut c = config(&dir);
    c.filter_lan = true;
    let q = DownloadQueue::new(c);
    for bad in [
        "127.0.0.1:4662",
        "192.168.1.5:4662",
        "0.1.2.3:4662",
        "224.0.0.9:4662",
    ] {
        let bad: SocketAddr = bad.parse().unwrap();
        assert_eq!(
            server_callback(&q, bad, Some(hash), 0x03, now),
            None,
            "{bad}"
        );
    }
    let mut c = config(&dir);
    c.filter_lan = false;
    let lan = DownloadQueue::new(c);
    let home: SocketAddr = "192.168.1.5:4662".parse().unwrap();
    assert!(server_callback(&lan, home, Some(hash), 0x03, now).is_some());
    let mut c = config(&dir);
    c.obfuscation.required = true;
    let q = DownloadQueue::new(c);
    assert_eq!(server_callback(&q, to, None, 0x03, now), None);
    assert_eq!(server_callback(&q, to, Some(hash), 0x00, now), None);
    assert_eq!(
        server_callback(&q, to, Some(hash), 0x07, now),
        Some((hash, 0x07))
    );
    let c = config(&dir);
    c.bans.ban(to.ip(), now);
    let q = DownloadQueue::new(c);
    assert_eq!(server_callback(&q, to, Some(hash), 0x03, now), None);
}

/// The hole punch's source punched from a port its NAT moved: our dial to
/// the named port, still in its handshake, gives way to one to the port
/// the punch came from.
#[test]
fn a_moved_source_is_dialled_where_it_punched_from() {
    use ed2k_server::packets::Source;
    let (dir, _d, h, _q) = setup("q-redial");
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let src = Source {
        id: 5,
        port: 4662,
        crypt_options: None,
        user_hash: None,
        ipv6: None,
    };
    let mut c = config(&dir);
    c.ours.id = 77;
    c.server = Some((srv, true));
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    q.add_source(
        h.ed2k,
        Endpoint::from_server_as(&src, Some(srv)).unwrap(),
        Origin::Server,
        now,
    );
    let named: SocketAddr = "192.0.2.7:4672".parse().unwrap();
    let moved: SocketAddr = "192.0.2.7:40001".parse().unwrap();
    let hash = Md4Hash([0x5A; 16]);
    let a = q.hole_punch_info(5, named, hash, Some(0x01), now);
    let [Action::ConnectUtp { conn: first, .. }] = a[..] else {
        panic!("{a:?}")
    };
    let a = q.hole_punch_redial(5, moved, hash, Some(0x01), now);
    assert!(
        matches!(a[..], [Action::Close { conn }, Action::ConnectUtp { addr, obfuscate_for: Some(k), .. }] if conn == first && addr == moved && k == hash),
        "{a:?}"
    );
    assert!(
        q.hole_punch_redial(6, moved, hash, None, now).is_empty(),
        "another LowID"
    );
    // That dial fails: the LowID source stays for its next round.
    let [_, Action::ConnectUtp { conn, .. }] = a[..] else {
        panic!()
    };
    q.closed(conn, now);
    assert_eq!(
        q.source_count(&h.ed2k),
        1,
        "a failed punch dial keeps the source"
    );
}

/// While we cannot be reached and serve uTP, a firewalled Kad source with a
/// buddy is asked for a Kad buddy rendezvous (none when its record
/// declares only transports we do not serve, nor without NAT-T of ours);
/// the rendezvous's dial binds it by its user hash, replacing a dial still
/// in its handshake.
#[test]
fn a_firewalled_kad_source_is_asked_for_a_rendezvous() {
    use ed2k_kad::search::SourceResult;
    use ed2k_types::UInt128;
    let kad = |crypt| SourceResult {
        user_hash: Md4Hash([0x66; 16]),
        source_type: 3,
        ip: Ipv4Addr::new(198, 51, 100, 66),
        tcp_port: 4662,
        udp_port: 4672,
        buddy_ip: Ipv4Addr::new(198, 51, 100, 1),
        buddy_port: 4672,
        buddy_id: Some(UInt128::new(0x77)),
        crypt_options: crypt,
        ipv6: None,
        pointer: false,
    };
    let asks = |crypt, natt| {
        let (dir, _d, h, _q) = setup("q-kad-rendezvous");
        let mut c = config(&dir);
        c.natt_transports = natt;
        let mut q = DownloadQueue::new(c);
        q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
        let now = Instant::now();
        q.add_source(
            h.ed2k,
            Endpoint::from_kad(&kad(crypt)).unwrap(),
            Origin::Kad,
            now,
        );
        let reports: Vec<Report> = q
            .tick(now)
            .into_iter()
            .filter_map(|a| match a {
                Action::Report(r @ Report::KadRendezvous { .. }) => Some(r),
                _ => None,
            })
            .collect();
        (q, reports, h.ed2k, dir)
    };
    let (mut q, r, file, _dir) = asks(0x81, 0x80);
    assert_eq!(
        r,
        vec![Report::KadRendezvous {
            user_hash: Md4Hash([0x66; 16]),
            udp: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 66), 4672),
            crypt: 0x01,
            buddy: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4672),
            buddy_id: UInt128::new(0x77).to_be_bytes(),
            file,
        }]
    );
    assert!(asks(0x01, 0x80).1.len() == 1, "a record that declares none");
    assert!(asks(0x41, 0x80).1.is_empty(), "QUIC only");
    assert!(asks(0x81, 0).1.is_empty(), "no NAT-T of ours");
    let now = Instant::now();
    let at: SocketAddr = "198.51.100.66:4672".parse().unwrap();
    let a = q.dial_kad_source(Md4Hash([0x66; 16]), at, 0x01, now);
    let [Action::ConnectUtp {
        conn: first,
        addr,
        obfuscate_for: Some(k),
        ..
    }] = a[..]
    else {
        panic!("{a:?}")
    };
    assert_eq!((addr, k), (at, Md4Hash([0x66; 16])));
    // Named a Kad buddy rendezvous (aMule-org #2664).
    {
        use crate::download_queue::connection_route as cr;
        let p = q.source_peers();
        let p = p
            .iter()
            .find(|p| p.user_hash == Some(Md4Hash([0x66; 16])))
            .unwrap();
        assert_eq!(p.connection_route, cr::KAD_BUDDY_RENDEZVOUS | cr::UTP);
        // Over QUIC when that carried it.
        q.over_quic(first);
        let p = q.source_peers();
        let p = p
            .iter()
            .find(|p| p.user_hash == Some(Md4Hash([0x66; 16])))
            .unwrap();
        assert_eq!(p.connection_route, cr::KAD_BUDDY_RENDEZVOUS | cr::QUIC);
    }
    let moved: SocketAddr = "198.51.100.66:40000".parse().unwrap();
    let a = q.dial_kad_source(Md4Hash([0x66; 16]), moved, 0x01, now);
    assert!(
        matches!(a[..], [Action::Close { conn }, Action::ConnectUtp { addr, .. }] if conn == first && addr == moved),
        "{a:?}"
    );
    assert!(q
        .dial_kad_source(Md4Hash([0x67; 16]), at, 0, now)
        .is_empty());
    // The rendezvous dial fails: the source stays, and a later round asks
    // for a rendezvous again.
    let Action::ConnectUtp { conn: second, .. } = a[1] else {
        panic!()
    };
    q.closed(second, now);
    assert_eq!(
        q.source_count(&file),
        1,
        "a failed rendezvous dial keeps the source"
    );
    let later = now + q.config().reask * 3;
    let again = q
        .tick(later)
        .into_iter()
        .filter(|a| matches!(a, Action::Report(Report::KadRendezvous { .. })))
        .count();
    assert_eq!(again, 1);
}

/// Type 6: a direct callback request sharing a NAT-T bit with ours is a
/// direct NAT-T request (no TCP dial-back), others the stock one, nothing
/// while reachable or throttled; and while we cannot be reached, a type 6
/// source whose record declares a transport we serve is asked directly.
#[test]
fn the_direct_natt_path() {
    use crate::downloader::{direct_callback_kind, DirectCallback};
    use ed2k_kad::search::SourceResult;
    assert_eq!(
        direct_callback_kind(false, false, 0x81, 0x80),
        DirectCallback::Natt
    );
    assert_eq!(
        direct_callback_kind(false, false, 0x41, 0x80),
        DirectCallback::DialBack
    );
    // That one declared NAT-T bits we do not serve: counted as such; a
    // stock request, or one we share a bit with, is not.
    use crate::downloader::natt_without_shared_transport as unshared;
    assert!(unshared(0x41, 0x80));
    assert!(unshared(0x81, 0));
    assert!(!unshared(0x01, 0x80));
    assert!(!unshared(0xC1, 0x80));
    assert_eq!(
        direct_callback_kind(false, false, 0x81, 0),
        DirectCallback::DialBack
    );
    assert_eq!(
        direct_callback_kind(true, false, 0x81, 0x80),
        DirectCallback::Ignore
    );
    assert_eq!(
        direct_callback_kind(false, true, 0x81, 0x80),
        DirectCallback::Ignore
    );
    let kad = |crypt| SourceResult {
        user_hash: Md4Hash([0x66; 16]),
        source_type: 6,
        ip: Ipv4Addr::new(198, 51, 100, 6),
        tcp_port: 4662,
        udp_port: 4672,
        buddy_ip: Ipv4Addr::UNSPECIFIED,
        buddy_port: 0,
        buddy_id: None,
        crypt_options: crypt,
        ipv6: None,
        pointer: false,
    };
    let asks = |crypt| {
        let (dir, _d, h, _q) = setup("q-direct-natt");
        let mut c = config(&dir);
        c.natt_transports = 0x80;
        let mut q = DownloadQueue::new(c);
        q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
        let now = Instant::now();
        q.add_source(
            h.ed2k,
            Endpoint::from_kad(&kad(crypt)).unwrap(),
            Origin::Kad,
            now,
        );
        q.tick(now)
            .into_iter()
            .filter_map(|a| match a {
                Action::Report(r @ Report::DirectNatt { .. }) => Some(r),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        asks(0x89),
        vec![Report::DirectNatt {
            user_hash: Md4Hash([0x66; 16]),
            udp: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 6), 4672),
            crypt: 0x01,
            transports: 0x80,
        }]
    );
    assert!(asks(0x09).is_empty(), "declares no NAT-T transport");
    assert!(asks(0x49).is_empty(), "QUIC only");
}

/// An `OP_FILENOTFOUND` from a firewalled Kad source's address but another
/// port (its NAT moved it: the client's rendezvous does not take it) does
/// not drop the source, which we never asked over UDP.
#[test]
fn a_stray_file_not_found_keeps_a_natt_source() {
    use ed2k_kad::search::SourceResult;
    use ed2k_types::UInt128;
    let (dir, _d, h, _q) = setup("q-stray-fnf");
    let mut c = config(&dir);
    c.natt_transports = 0x80;
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    let src = SourceResult {
        user_hash: Md4Hash([0x66; 16]),
        source_type: 3,
        ip: Ipv4Addr::new(198, 51, 100, 66),
        tcp_port: 4662,
        udp_port: 4672,
        buddy_ip: Ipv4Addr::new(198, 51, 100, 1),
        buddy_port: 4672,
        buddy_id: Some(UInt128::new(0x77)),
        crypt_options: 0x81,
        ipv6: None,
        pointer: false,
    };
    q.add_source(h.ed2k, Endpoint::from_kad(&src).unwrap(), Origin::Kad, now);
    q.tick(now);
    q.udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 66), 40000),
        &[0xC5, 0x92],
        now,
    );
    assert_eq!(q.source_count(&h.ed2k), 1);
}

/// LowID sources of other servers: a source-exchange LowID kept bound to
/// its server when that server takes the cross-server callback (only while
/// we are firewalled with NAT-T); one LowID on two servers is two sources,
/// each on its own dead-list key.
#[test]
fn lowid_sources_of_other_servers_are_kept_apart() {
    let (dir, _d, h, _q) = setup("q-foreign-lowid");
    let a: SocketAddr = "198.51.100.10:4661".parse().unwrap();
    let b: SocketAddr = "198.51.100.11:4661".parse().unwrap();
    let sx = |server: SocketAddr| ExchangedSource {
        id: 5,
        port: 4662,
        server: match server {
            SocketAddr::V4(s) => s,
            _ => unreachable!(),
        },
        user_hash: None,
        crypt_options: Some(0x01),
    };
    assert!(Endpoint::from_exchange(&sx(a)).is_none());
    let ep = Endpoint::from_exchange_as(&sx(a), |s| s == a).unwrap();
    assert_eq!((ep.low_id, ep.low_server), (Some(5), Some(a)));
    assert!(Endpoint::from_exchange_as(&sx(b), |s| s == a).is_none());
    let mut c = config(&dir);
    c.natt_transports = 0x80;
    c.ours.id = 77;
    c.foreign_servers = [a, b].into_iter().collect();
    let mut q = DownloadQueue::new(c);
    assert!(q.keeps_low_id_of(a));
    assert!(!q.keeps_low_id_of("198.51.100.12:4661".parse().unwrap()));
    q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    q.add_source(h.ed2k, ep, Origin::SourceExchange, now);
    q.add_source(
        h.ed2k,
        Endpoint::from_exchange_as(&sx(b), |_| true).unwrap(),
        Origin::SourceExchange,
        now,
    );
    assert_eq!(q.source_count(&h.ed2k), 2, "LowID 5 on two servers");
    q.add_source(
        h.ed2k,
        Endpoint::from_exchange_as(&sx(a), |_| true).unwrap(),
        Origin::SourceExchange,
        now,
    );
    assert_eq!(q.source_count(&h.ed2k), 2, "the same one again");
    // Each round asks its own server for a cross-server callback.
    let mut asked: Vec<SocketAddr> = q
        .tick(now)
        .into_iter()
        .filter_map(|a| match a {
            Action::Report(Report::CrossServerRequest {
                low_id: 5,
                server,
                crypt: 1,
                ..
            }) => Some(server),
            _ => None,
        })
        .collect();
    asked.sort();
    assert_eq!(asked, vec![a, b]);
    // The answer from b dials b's source, not a's.
    let udp: SocketAddr = "192.0.2.9:4672".parse().unwrap();
    let d = q.cross_server_dial(b, 5, udp, Md4Hash([0x55; 16]), Some(1), now);
    assert!(
        matches!(d[..], [Action::ConnectUtp { addr, .. }] if addr == udp),
        "{d:?}"
    );
    assert!(
        q.cross_server_dial(b, 5, udp, Md4Hash([0x55; 16]), Some(1), now)
            .is_empty(),
        "already dialling"
    );
    assert_eq!(
        q.cross_server_dial(a, 5, udp, Md4Hash([0x55; 16]), Some(1), now)
            .len(),
        1
    );
    // Reachable, or without NAT-T: not kept.
    q.set_reachable(true);
    q.set_our_id(0x0403_0201, None);
    assert!(!q.keeps_low_id_of(a));
}

/// A cross-server request the pacer held is asked again 30 s later, not a
/// whole reask later.
#[test]
fn a_held_cross_server_request_comes_round_in_30_s() {
    let (dir, _d, h, _q) = setup("q-cross-held");
    let a: SocketAddr = "198.51.100.10:4661".parse().unwrap();
    let mut c = config(&dir);
    c.natt_transports = 0x80;
    c.ours.id = 77;
    c.foreign_servers = [a].into_iter().collect();
    c.max_new_per_tick = 100;
    c.reask = Duration::from_secs(15 * 60);
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    for i in 0..8u32 {
        let sx = ExchangedSource {
            id: 2 * i + 1,
            port: 4662,
            server: match a {
                SocketAddr::V4(s) => s,
                _ => unreachable!(),
            },
            user_hash: None,
            crypt_options: None,
        };
        q.add_source(
            h.ed2k,
            Endpoint::from_exchange_as(&sx, |_| true).unwrap(),
            Origin::SourceExchange,
            now,
        );
    }
    let asked = |q: &mut DownloadQueue, t| -> Vec<u32> {
        q.tick(t)
            .into_iter()
            .filter_map(|a| match a {
                Action::Report(Report::CrossServerRequest { low_id, .. }) => Some(low_id),
                _ => None,
            })
            .collect()
    };
    let first = asked(&mut q, now);
    assert_eq!(first.len(), 8);
    // The pacer let five go; the other three were held.
    for id in &first[5..] {
        q.cross_server_held(a, *id, now);
    }
    assert!(asked(&mut q, now + Duration::from_secs(20)).is_empty());
    let mut again = asked(
        &mut q,
        now + crate::download_queue::CROSS_SERVER_RETRY + Duration::from_secs(1),
    );
    again.sort();
    let mut held = first[5..].to_vec();
    held.sort();
    assert_eq!(again, held);
}

/// `LocalAdvertisedModMiscOptions`: the uTP NAT-T bit in our hello only
/// while we are LowID with uTP; the hello carries it.
#[test]
fn our_hello_declares_utp_only_while_firewalled() {
    use crate::downloader::{mod_misc_options, MOD_MISCOPT_NAT_TRAVERSAL};
    assert_eq!(
        mod_misc_options(77, true, 0x80),
        Some(MOD_MISCOPT_NAT_TRAVERSAL)
    );
    assert_eq!(mod_misc_options(0x0403_0201, false, 0x80), None, "a HighID");
    assert_eq!(mod_misc_options(0, true, 0x80), None, "reachable over Kad");
    assert_eq!(
        mod_misc_options(0, false, 0x80),
        Some(MOD_MISCOPT_NAT_TRAVERSAL),
        "Kad-only, firewalled"
    );
    assert_eq!(mod_misc_options(77, false, 0), None, "no uTP");
    assert_eq!(mod_misc_options(77, true, 0xC0), Some(0x12), "uTP and QUIC");
    assert_eq!(mod_misc_options(77, true, 0x40), Some(0x10), "QUIC alone");
    let mut h = ours();
    h.mod_misc_options = mod_misc_options(77, true, 0x80);
    let ed2k_peer::packets::PeerPacket::Hello(back) =
        ed2k_peer::packets::PeerPacket::parse(wire(h.to_hello().unwrap()), Default::default())
            .unwrap()
    else {
        panic!()
    };
    assert_eq!(back.mod_misc_options, Some(0x02));
}

/// Our hello says we pass a requester's fields on as a Kad buddy (bit 12,
/// aMule-org #2952), with the NAT-T bits when they apply.
#[test]
fn our_hello_declares_the_kad_callback_fields() {
    use crate::downloader::{hello_mod_misc_options, MOD_MISCOPT_KADCALLBACK_CRYPT};
    assert_eq!(MOD_MISCOPT_KADCALLBACK_CRYPT, 0x1000);
    // With Extended Source Exchange, its unknown tags skipped (bits 0 and
    // 5, aMule-org #2473).
    assert_eq!(
        hello_mod_misc_options(0x0403_0201, true, 0x80),
        Some(0x1021)
    );
    assert_eq!(hello_mod_misc_options(77, true, 0x80), Some(0x1023));
}

/// The hole punch when the requester's own dial is lost (its SYN met the
/// target's NAT before the target's punch opened it): the target dials
/// back, its hello names it by its LowID on our server, the stream takes
/// the source over from our dial still in its handshake, and the whole file
/// comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lowid_source_dialling_back_delivers_the_file() {
    use ed2k_server::packets::Source;
    use remule_net::utp::UtpCarrier;
    use tokio::sync::mpsc;

    use crate::downloader::{run, Command, DownloaderConfig};

    let dir = TempDir::new("q-dialback");
    let d = Arc::new(data(SIZE, 36));
    let h = Arc::new(hashes(&d));
    let ours: SocketAddr = "198.51.100.1:4672".parse().unwrap();
    let theirs: SocketAddr = "203.0.113.2:4672".parse().unwrap();
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let (mine, mut out_a) = UtpCarrier::new(ours.port()).unwrap();
    let (seed, mut out_b) = UtpCarrier::new(theirs.port()).unwrap();
    let (mine, seed) = (Arc::new(mine), Arc::new(seed));
    // Both sides expect each other, as a 0x61 makes them.
    seed.expect(ours.ip(), Duration::from_secs(600));
    mine.expect(theirs.ip(), Duration::from_secs(600));
    {
        let (to_b, to_a) = (seed.clone(), mine.clone());
        tokio::spawn(async move {
            while let Some((dg, _)) = out_a.recv().await {
                // Our SYNs never reach the target.
                if dg.first() != Some(&0x41) {
                    to_b.deliver(ours, &dg, false);
                }
            }
        });
        tokio::spawn(async move {
            while let Some((dg, _)) = out_b.recv().await {
                to_a.deliver(theirs, &dg, false);
            }
        });
    }
    let mut s = Seeder::new(
        Ipv4Addr::new(203, 0, 113, 2),
        4662,
        d.clone(),
        h.clone(),
        PartStatus::Complete,
    );
    s.hello.user_hash = Md4Hash([0x58; 16]);
    s.hello.id = 5;
    let src = Source {
        id: 5,
        port: 4662,
        crypt_options: None,
        user_hash: None,
        ipv6: None,
    };
    let source = Endpoint::from_server_as(&src, Some(srv)).unwrap();

    let mut cfg = config(&dir);
    cfg.ours.id = 77;
    cfg.server = Some((srv, true));
    let queue = DownloadQueue::new(cfg);
    let mut dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    dl.tick = Duration::from_millis(50);
    dl.stop_when_done = true;
    dl.utp = Some(mine.clone());
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (rep_tx, mut rep_rx) = mpsc::unbounded_channel();
    let pf = PartFile::create(&dir.temp(), "dialback.bin", h.ed2k, SIZE).unwrap();
    cmd_tx.send(Command::AddFile(Box::new(pf))).unwrap();
    cmd_tx
        .send(Command::AddSources {
            file: h.ed2k,
            sources: vec![source],
            origin: Origin::Server,
        })
        .unwrap();
    // The server's answer: we dial (in vain), then the target dials back.
    cmd_tx
        .send(Command::HolePunchInfo {
            low_id: 5,
            udp: theirs,
            hash: s.hello.user_hash,
            crypt: Some(0x01),
        })
        .unwrap();
    tokio::spawn(async move {
        use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
        tokio::time::sleep(Duration::from_millis(500)).await;
        let stream = seed.dial(ours).await.unwrap();
        let cfg = ConnConfig::new(Arc::new(Bandwidth::unlimited()));
        let (mut r, mut w) = establish(stream, Handshake::Plain, cfg).await.unwrap();
        w.send(&s.hello.to_hello().unwrap(), Priority::Standard)
            .await
            .unwrap();
        while let Ok(Some(p)) = r.recv().await {
            for reply in s.answer(p) {
                if w.send(&reply, Priority::Standard).await.is_err() {
                    return;
                }
            }
        }
    });
    let queue = tokio::time::timeout(
        Duration::from_secs(120),
        run(queue, dl, None, cmd_rx, rep_tx),
    )
    .await
    .expect("download timed out");
    assert!(queue.all_done());
    let path = dir.incoming().join("dialback.bin");
    let mut done = false;
    let mut utp_up = false;
    while let Ok(r) = rep_rx.try_recv() {
        done |= r
            == Report::Completed {
                file: h.ed2k,
                path: path.clone(),
            };
        utp_up |= matches!(r, Report::UtpConnected { peer } if peer == theirs);
    }
    assert!(done && utp_up);
    assert_eq!(std::fs::read(path).unwrap(), *d);
}

/// The NAT callback, where both sides dial (the target on the forward, the
/// requester on the reverse): two uTP streams cross, the source is held by
/// one of them, the other gives way, and the whole file comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_sides_dialling_at_once_deliver_the_file() {
    use ed2k_server::packets::Source;
    use remule_net::utp::UtpCarrier;
    use tokio::sync::mpsc;

    use crate::downloader::{run, Command, DownloaderConfig};

    let dir = TempDir::new("q-both-dial");
    let d = Arc::new(data(SIZE, 36));
    let h = Arc::new(hashes(&d));
    let ours: SocketAddr = "198.51.100.1:4672".parse().unwrap();
    let theirs: SocketAddr = "203.0.113.2:4672".parse().unwrap();
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let (mine, mut out_a) = UtpCarrier::new(ours.port()).unwrap();
    let (seed, mut out_b) = UtpCarrier::new(theirs.port()).unwrap();
    let (mine, seed) = (Arc::new(mine), Arc::new(seed));
    // Both sides expect each other, as a 0x61 makes them.
    seed.expect(ours.ip(), Duration::from_secs(600));
    mine.expect(theirs.ip(), Duration::from_secs(600));
    {
        let (to_b, to_a) = (seed.clone(), mine.clone());
        tokio::spawn(async move {
            while let Some((dg, _)) = out_a.recv().await {
                to_b.deliver(ours, &dg, false);
            }
        });
        tokio::spawn(async move {
            while let Some((dg, _)) = out_b.recv().await {
                to_a.deliver(theirs, &dg, false);
            }
        });
    }
    let mut s = Seeder::new(
        Ipv4Addr::new(203, 0, 113, 2),
        4662,
        d.clone(),
        h.clone(),
        PartStatus::Complete,
    );
    s.hello.user_hash = Md4Hash([0x58; 16]);
    s.hello.id = 5;
    let src = Source {
        id: 5,
        port: 4662,
        crypt_options: None,
        user_hash: None,
        ipv6: None,
    };
    let source = Endpoint::from_server_as(&src, Some(srv)).unwrap();

    let mut cfg = config(&dir);
    cfg.ours.id = 77;
    cfg.server = Some((srv, true));
    let queue = DownloadQueue::new(cfg);
    let mut dl = DownloaderConfig::new(Arc::new(remule_net::Bandwidth::unlimited()));
    dl.tick = Duration::from_millis(50);
    dl.stop_when_done = true;
    dl.utp = Some(mine.clone());
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (rep_tx, mut rep_rx) = mpsc::unbounded_channel();
    let pf = PartFile::create(&dir.temp(), "bothdial.bin", h.ed2k, SIZE).unwrap();
    cmd_tx.send(Command::AddFile(Box::new(pf))).unwrap();
    cmd_tx
        .send(Command::AddSources {
            file: h.ed2k,
            sources: vec![source],
            origin: Origin::Server,
        })
        .unwrap();
    // The NAT callback: the target's forward and ours come together, and
    // both sides dial at once.
    cmd_tx
        .send(Command::HolePunchInfo {
            low_id: 5,
            udp: theirs,
            hash: s.hello.user_hash,
            crypt: Some(0x01),
        })
        .unwrap();
    // The target takes and serves our dial too: two streams come up, and
    // whichever brings the first hello holds the source.
    let served_ours = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let (seed, s, served) = (seed.clone(), s.clone(), served_ours.clone());
        tokio::spawn(async move {
            use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
            let (stream, _) = seed.accept().await.unwrap();
            served.store(true, std::sync::atomic::Ordering::SeqCst);
            let cfg = ConnConfig::new(Arc::new(Bandwidth::unlimited()));
            let (mut r, mut w) = establish(stream, Handshake::Plain, cfg).await.unwrap();
            while let Ok(Some(p)) = r.recv().await {
                for reply in s.answer(p) {
                    if w.send(&reply, Priority::Standard).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
    tokio::spawn(async move {
        use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
        let stream = seed.dial(ours).await.unwrap();
        let cfg = ConnConfig::new(Arc::new(Bandwidth::unlimited()));
        let (mut r, mut w) = establish(stream, Handshake::Plain, cfg).await.unwrap();
        w.send(&s.hello.to_hello().unwrap(), Priority::Standard)
            .await
            .unwrap();
        while let Ok(Some(p)) = r.recv().await {
            for reply in s.answer(p) {
                if w.send(&reply, Priority::Standard).await.is_err() {
                    return;
                }
            }
        }
    });
    let queue = tokio::time::timeout(
        Duration::from_secs(120),
        run(queue, dl, None, cmd_rx, rep_tx),
    )
    .await
    .expect("download timed out");
    assert!(queue.all_done());
    let path = dir.incoming().join("bothdial.bin");
    let mut done = false;
    let mut utp_up = false;
    while let Ok(r) = rep_rx.try_recv() {
        done |= r
            == Report::Completed {
                file: h.ed2k,
                path: path.clone(),
            };
        utp_up |= matches!(r, Report::UtpConnected { peer } if peer == theirs);
    }
    assert!(done && utp_up);
    assert!(
        served_ours.load(std::sync::atomic::Ordering::SeqCst),
        "our dial came up beside the target's"
    );
    assert_eq!(std::fs::read(path).unwrap(), *d);
}

/// A send that fails leaves what the peer sent before it to be read
/// (aMule-org #3018); a close of ours ends the reading at once; a peer that
/// sends nothing more is given up after the grace.
#[tokio::test]
async fn a_failed_send_leaves_the_rest_to_read() {
    use crate::downloader::read_to_the_end;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let got = AtomicUsize::new(0);
    let read = async {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            got.fetch_add(1, Ordering::Relaxed);
        }
    };
    read_to_the_end(async { true }, read, Duration::from_secs(30)).await;
    assert_eq!(got.load(Ordering::Relaxed), 20, "the rest read");

    let got = AtomicUsize::new(0);
    let read = async {
        loop {
            tokio::time::sleep(Duration::from_millis(1)).await;
            got.fetch_add(1, Ordering::Relaxed);
        }
    };
    read_to_the_end(async { false }, read, Duration::from_secs(30)).await;
    assert_eq!(got.load(Ordering::Relaxed), 0, "our close ends it");

    let t = Instant::now();
    read_to_the_end(
        async { true },
        std::future::pending(),
        Duration::from_millis(50),
    )
    .await;
    assert!(t.elapsed() >= Duration::from_millis(50));
}

/// An Extended Source Exchange record as a source (aMule-org #2473): a
/// HighID on its ID; a LowID through its buddy, else its direct callback,
/// else its server when that server is kept; a refused buddy address, or
/// no route of its own, keeps none.
#[test]
fn extended_source_exchange_records_become_sources() {
    use crate::download_queue::{BuddyRoute, Endpoint};
    use ed2k_peer::ext_sx::Record;
    use ed2k_types::UInt128;
    let own = Ipv4Addr::new(198, 51, 100, 9);
    let low = Record {
        hybrid_id: 5,
        port: 4662,
        callback_ip: own,
        kad_port: 4672,
        udp_port: 4673,
        buddy_ip: Ipv4Addr::new(198, 51, 100, 7),
        buddy_port: 4672,
        buddy_id: Some([0x42; 16]),
        user_hash: Some(Md4Hash([0x5A; 16])),
        connect_options: Some(0x09),
        ..Default::default()
    };
    let none = |_: SocketAddr| false;
    let ep = Endpoint::from_ext_record(&low, true, none).unwrap();
    assert_eq!(ep.addr, SocketAddr::from((own, 4662)));
    assert_eq!(
        ep.buddy,
        Some(BuddyRoute {
            kad: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
            id: UInt128::from_be_bytes([0x42; 16]),
        })
    );
    assert_eq!((ep.user_hash, ep.crypt), (low.user_hash, 0x01));
    // The buddy on our LAN, refused: its direct callback.
    let lan_buddy = Record {
        buddy_ip: Ipv4Addr::new(192, 168, 1, 2),
        ..low
    };
    let ep = Endpoint::from_ext_record(&lan_buddy, true, none).unwrap();
    assert_eq!((ep.buddy, ep.direct_udp), (None, Some(4672)));
    // Neither: its server, only when kept.
    let server = Record {
        buddy_id: None,
        connect_options: None,
        server_ip: Ipv4Addr::new(192, 0, 2, 1),
        server_port: 4661,
        ..low
    };
    let at = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4661));
    assert!(Endpoint::from_ext_record(&server, true, none).is_none());
    let ep = Endpoint::from_ext_record(&server, true, |s| s == at).unwrap();
    assert_eq!((ep.low_id, ep.low_server), (Some(5), Some(at)));
    // A HighID: its ID is its address.
    let ip = Ipv4Addr::new(203, 0, 113, 50);
    let high = Record {
        hybrid_id: u32::from_be_bytes(ip.octets()),
        port: 4662,
        ..low
    };
    let ep = Endpoint::from_ext_record(&high, true, none).unwrap();
    assert_eq!((ep.addr, ep.buddy), (SocketAddr::from((ip, 4662)), None));
    // A buddy ID and nothing of its own.
    let bare = Record {
        callback_ip: Ipv4Addr::UNSPECIFIED,
        ..low
    };
    assert!(Endpoint::from_ext_record(&bare, true, none).is_none());
}

/// A peer's source request for a file we download is answered with the
/// sources that have us queued and a part it lacks; not again within 40
/// minutes for a rare file; not for a file we do not download
/// (`AnswerSourceRequest`, `CPartFile::CreateSrcInfoPacket`).
#[test]
fn a_source_request_is_answered_from_our_sources() {
    use ed2k_peer::sources::parse_answer;
    use ed2k_peer::PeerPacket;
    let (_dir, d, h, q) = setup("q-answer-sources");
    let mut w = World::new(q);
    let mut s = seeder_at(1, &d, &h, PartStatus::Complete);
    s.queue_first = true;
    let ep = s.endpoint();
    w.add_seeder(s);
    w.add_source(h.ed2k, ep);
    w.tick_until(10, |w| {
        w.reports.iter().any(|r| matches!(r, Report::Queued { .. }))
    });
    let want = |user: u8, parts: Option<PartStatus>, file| Report::SourcesWanted {
        conn: 99,
        user: Md4Hash([user; 16]),
        file,
        version: 4,
        peer_sx2: true,
        peer_sx1: 3,
        peer_mod_misc: 0,
        up_parts: parts,
    };
    let now = w.now;
    let p =
        w.q.answer_sources(&want(1, None, h.ed2k), now)
            .expect("an answer");
    let Ok(PeerPacket::AnswerSources2 {
        version,
        hash,
        body,
    }) = PeerPacket::parse(p, Default::default())
    else {
        panic!()
    };
    assert_eq!((version, hash), (4, h.ed2k));
    let got = parse_answer(&body, true, version).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(
        SocketAddr::from((got[0].ip().unwrap(), got[0].port)),
        ep.addr
    );
    assert_eq!(got[0].user_hash, ep.user_hash);
    // The same peer again: too soon; after 40 minutes, a rare file's.
    assert!(w.q.answer_sources(&want(1, None, h.ed2k), now).is_none());
    let later = now + Duration::from_secs(41 * 60);
    assert!(w.q.answer_sources(&want(1, None, h.ed2k), later).is_some());
    // A peer that has every part needs none of them.
    assert!(w
        .q
        .answer_sources(&want(2, Some(PartStatus::Complete), h.ed2k), now)
        .is_none());
    // Not a file we download.
    assert!(w
        .q
        .answer_sources(&want(3, None, Md4Hash([9; 16])), now)
        .is_none());

    // Both hellos declare Extended Source Exchange, and it asks for its
    // version: records (aMule-org #2473).
    use ed2k_peer::ext_sx::{read_answer, MOD_MISCOPT_EXTENDED_XS};
    let ext = |user: u8| Report::SourcesWanted {
        conn: 99,
        user: Md4Hash([user; 16]),
        file: h.ed2k,
        version: 1,
        peer_sx2: true,
        peer_sx1: 3,
        peer_mod_misc: MOD_MISCOPT_EXTENDED_XS,
        up_parts: None,
    };
    // Not while our hello does not declare it: a classic v1 answer.
    let p = w.q.answer_sources(&ext(4), now).unwrap();
    let Ok(PeerPacket::AnswerSources2 { version, body, .. }) =
        PeerPacket::parse(p, Default::default())
    else {
        panic!()
    };
    assert_eq!(parse_answer(&body, true, version).unwrap().len(), 1);
    w.q.set_mod_misc_options(crate::downloader::hello_mod_misc_options(
        0x0403_0201,
        true,
        0,
    ));
    let p = w.q.answer_sources(&ext(5), now).unwrap();
    let Ok(PeerPacket::AnswerSources2 { version, body, .. }) =
        PeerPacket::parse(p, Default::default())
    else {
        panic!()
    };
    assert_eq!(version, 1);
    let (records, err) = read_answer(&body);
    assert!(err.is_none());
    assert_eq!(records.len(), 1);
    let SocketAddr::V4(at) = ep.addr else {
        panic!()
    };
    assert_eq!(records[0].ed2k_id(), u32::from_le_bytes(at.ip().octets()));
    assert_eq!(records[0].port, at.port());
    // A peer that does not skip unknown tags gets no user hash.
    assert_eq!(records[0].user_hash, None);

    // An SX1 request from a peer without SX1.
    let old = Report::SourcesWanted {
        conn: 99,
        user: Md4Hash([6; 16]),
        file: h.ed2k,
        version: 0,
        peer_sx2: false,
        peer_sx1: 0,
        peer_mod_misc: 0,
        up_parts: None,
    };
    assert!(w.q.answer_sources(&old, now).is_none());
    // aMule-org #2500: what every request got, counted.
    use crate::download_queue::SxStats;
    assert_eq!(
        w.q.stats().sx,
        SxStats {
            requests: 8,
            answered: 4,
            too_soon: 1,
            no_sources: 1,
            unknown_file: 1,
            unsupported: 1,
            sources_sent: 4,
            extended_answers: 1,
            extended_sources: 1,
            low_id_buddy_sources: 0,
        }
    );
}

/// aMule-org #2497: a source found again on another channel merges into
/// the first copy, which keeps its own origin, and remembers every
/// channel it was seen on.
#[test]
fn a_source_remembers_every_channel_it_was_seen_on() {
    let dir = TempDir::new("q-origins");
    let d = Arc::new(data(SIZE, 22));
    let h = Arc::new(hashes(&d));
    let mut q = DownloadQueue::new(config(&dir));
    let pf = PartFile::create(&dir.temp(), "test file.bin", h.ed2k, SIZE).unwrap();
    assert!(q.add_file(pf));
    let now = Instant::now();
    let ep = seeder_at(1, &d, &h, PartStatus::Complete).endpoint();
    q.add_source(h.ed2k, ep, Origin::Server, now);
    let peer = |q: &DownloadQueue| q.source_peers().into_iter().next().unwrap();
    assert_eq!(peer(&q).origins, Origin::Server.bit());
    q.add_source(h.ed2k, ep, Origin::Kad, now);
    q.add_source(h.ed2k, ep, Origin::Kad, now);
    let p = peer(&q);
    assert_eq!(q.source_peers().len(), 1);
    assert_eq!(p.origin, Origin::Server, "the first channel");
    assert_eq!(p.origins, Origin::Server.bit() | Origin::Kad.bit());
    assert_eq!(p.origins, 0b1010, "bits 1 (local server) and 3 (Kad)");
    // aMule-org #2501: one source gained another channel, once.
    assert_eq!(q.stats().gained_origin, 1);
    q.add_source(h.ed2k, ep, Origin::SourceExchange, now);
    assert_eq!(q.stats().gained_origin, 2);
}

/// aMule-org #2469: a server record whose ID reads as a LowID but is an
/// IPv4 the source is known at (an IP ending in .0) is that HighID: it
/// merges into the copy known there, which keeps its dial; with no such
/// copy it is a LowID of its server.
#[test]
fn a_server_id_that_is_a_known_ip_is_that_highid() {
    use ed2k_server::packets::Source;
    let dir = TempDir::new("q-dot-zero");
    let d = Arc::new(data(SIZE, 41));
    let h = Arc::new(hashes(&d));
    let srv: SocketAddr = "198.51.100.50:4661".parse().unwrap();
    let mut c = config(&dir);
    c.server = Some((srv, false));
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "z.bin", h.ed2k, SIZE).unwrap());
    let known = SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 0), 4662);
    let now = Instant::now();
    assert!(!q
        .add_source(h.ed2k, Endpoint::new(known), Origin::Kad, now)
        .is_empty());
    let record = |id| Source {
        id,
        port: 4662,
        crypt_options: None,
        user_hash: None,
        ipv6: None,
    };
    // 1.2.3.0 as an ID: below 0x01000000.
    let id = u32::from_le_bytes([1, 2, 3, 0]);
    assert!(id < 0x0100_0000);
    let ep = Endpoint::from_server_as(&record(id), Some(srv)).unwrap();
    assert!(ep.low_id.is_some());
    q.add_source(h.ed2k, ep, Origin::Server, now);
    assert_eq!(q.source_endpoints(&h.ed2k).len(), 1, "merged");
    assert_eq!(q.stats().gained_origin, 1, "seen on the server too");
    // Another such ID with no copy there: a LowID of its server.
    let other = u32::from_le_bytes([1, 2, 4, 0]);
    let ep = Endpoint::from_server_as(&record(other), Some(srv)).unwrap();
    q.add_source(h.ed2k, ep, Origin::Server, now);
    assert_eq!(q.source_endpoints(&h.ed2k).len(), 2);
}

/// aMule-org #2732: under "require obfuscation", a LowID source of another
/// server with no crypt options and no user hash (its UDP source answer) is
/// kept while the cross-server callback can reach it, now or once the key
/// comes, and asked for there; its server's answer is dialled obfuscated,
/// never plain. Another such source, of a server the callback cannot
/// reach, is still refused.
#[test]
fn under_require_a_cross_server_source_waits_for_its_answer() {
    let (dir, _d, h, _q) = setup("q-require-cross");
    let a: SocketAddr = "198.51.100.10:4661".parse().unwrap();
    let b: SocketAddr = "198.51.100.11:4661".parse().unwrap();
    let far: SocketAddr = "198.51.100.12:4661".parse().unwrap();
    let sx = |server: SocketAddr, id| ExchangedSource {
        id,
        port: 4662,
        server: match server {
            SocketAddr::V4(s) => s,
            _ => unreachable!(),
        },
        user_hash: None,
        crypt_options: None,
    };
    let mut c = config(&dir);
    c.natt_transports = 0x80;
    c.ours.id = 77;
    c.obfuscation = crate::obfuscation::Obfuscation {
        required: true,
        ..Default::default()
    };
    c.foreign_servers = [a].into_iter().collect();
    c.foreign_keyless = [b].into_iter().collect();
    let mut q = DownloadQueue::new(c);
    q.add_file(PartFile::create(&dir.temp(), "x", h.ed2k, SIZE).unwrap());
    let now = Instant::now();
    for (server, id) in [(a, 5), (b, 7), (far, 9)] {
        let ep = Endpoint::from_exchange_as(&sx(server, id), |_| true).unwrap();
        assert_eq!(ep.crypt, 0);
        q.add_source(h.ed2k, ep, Origin::SourceExchange, now);
    }
    assert_eq!(
        q.source_count(&h.ed2k),
        2,
        "a's and b's kept, far's refused"
    );
    let asked: Vec<SocketAddr> = q
        .tick(now)
        .into_iter()
        .filter_map(|a| match a {
            Action::Report(Report::CrossServerRequest { server, .. }) => Some(server),
            _ => None,
        })
        .collect();
    assert_eq!(asked, vec![a], "b waits for its key");
    let udp: SocketAddr = "192.0.2.9:4672".parse().unwrap();
    // An answer that would need a plain dial: none.
    assert!(q
        .cross_server_dial(a, 5, udp, Md4Hash([0x55; 16]), Some(0), now)
        .is_empty());
    let d = q.cross_server_dial(a, 5, udp, Md4Hash([0x55; 16]), Some(0x03), now);
    assert!(
        matches!(&d[..], [Action::ConnectUtp { obfuscate_for: Some(k), .. }] if *k == Md4Hash([0x55; 16])),
        "{d:?}"
    );
    // Named by its route (aMule-org #2975).
    use crate::download_queue::connection_route as cr;
    let dialled = q
        .source_peers()
        .into_iter()
        .find(|p| p.state == SourceState::Connecting);
    assert_eq!(
        dialled.map(|p| p.connection_route),
        Some(cr::FOREIGN_SERVER_CALLBACK | cr::UTP)
    );
}
