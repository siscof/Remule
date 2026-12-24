// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests: contacts, the routing table's rules, packets, results, and a
//! simulated network of nodes exchanging real (obfuscated) datagrams.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};

use ed2k_codec::{Tag, TagName, TagValue};
use ed2k_crypto::udp::{self, OwnKeys};
use ed2k_server::search::SearchParams;
use ed2k_types::tags::kad as tag;
use ed2k_types::{Md4Hash, UInt128};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::contact::{is_good_ip_port, is_lan_ip, Contact, UdpKey};
use crate::node::{Config, Datagram, Event, Kad};
use crate::packets::{ContactRecord, Hello, KadPacket, SearchAnswer};
use crate::routing::{RoutingTable, K};
use crate::search::{keyword_result, keyword_target, source_result, Found};

fn ip(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from(Ipv4Addr::new(a, b, c, d))
}

// ---------------------------------------------------------------- contacts

#[test]
fn ip_rules_are_amules() {
    assert!(is_good_ip_port(ip(8, 8, 8, 8), 4672, true));
    assert!(!is_good_ip_port(ip(8, 8, 8, 8), 0, true));
    // Loopback and link local only with the LAN addresses filtered: the
    // rules the download queue's sources follow (`ed2k_types::ip`).
    for local in [ip(127, 0, 0, 1), ip(169, 254, 1, 1)] {
        assert!(is_good_ip_port(local, 4672, false));
        assert!(!is_good_ip_port(local, 4672, true));
    }
    for bad in [
        ip(0, 1, 2, 3),
        ip(192, 0, 2, 7),
        ip(224, 0, 0, 1),
        ip(250, 1, 1, 1),
    ] {
        assert!(
            !is_good_ip_port(bad, 4672, false),
            "{}",
            Ipv4Addr::from(bad)
        );
    }
    // 14/8 and 24/8 are ordinary, and the blocks RFC 3330 reserved that
    // have been allocated since.
    for good in [
        ip(14, 1, 1, 1),
        ip(39, 1, 1, 1),
        ip(128, 0, 1, 1),
        ip(191, 255, 1, 1),
        ip(223, 255, 255, 1),
    ] {
        assert!(is_good_ip_port(good, 1, true), "{}", Ipv4Addr::from(good));
    }
    assert!(
        is_lan_ip(ip(192, 168, 1, 1))
            && is_lan_ip(ip(172, 31, 0, 1))
            && !is_lan_ip(ip(172, 32, 0, 1))
    );
    assert!(!is_good_ip_port(ip(10, 0, 0, 1), 1, true));
    assert!(is_good_ip_port(ip(10, 0, 0, 1), 1, false));
}

#[test]
fn contact_types() {
    let mut c = Contact::new(
        UInt128::new(1),
        ip(8, 8, 8, 8),
        1,
        1,
        8,
        UdpKey::default(),
        true,
        1000,
    );
    assert_eq!(c.kind, 3);
    c.update_type(1000);
    assert_eq!((c.kind, c.expires), (2, 1000 + 3600));
    c.checking_type(1005); // within 10 s of the last change: no
    assert_eq!(c.kind, 2);
    c.checking_type(1020);
    assert_eq!((c.kind, c.expires), (3, 1020 + 120));
    c.update_type(1000 + 2 * 3600);
    assert_eq!((c.kind, c.expires), (0, 1000 + 4 * 3600));
}

// ---------------------------------------------------------------- routing

/// Contacts at distinct /24s, IDs at a given distance from `me`.
fn add_n(t: &mut RoutingTable, n: u32, dist: impl Fn(u32) -> u128, now: u64) -> usize {
    let mut added = 0;
    for i in 0..n {
        let id = UInt128::new(dist(i)) ^ t.me();
        let mut v = true;
        added += t.add(
            id,
            ip(20, (i >> 8) as u8, i as u8, 1),
            4672,
            4662,
            8,
            UdpKey::default(),
            &mut v,
            false,
            false,
            now,
        ) as usize;
    }
    added
}

/// The Kad node protection at the routing table (aMule-org #2987): a node
/// that changes its proved ID within the hour is refused, a second change
/// bans its address and sweeps it out of the table; a mention that
/// contradicts a proved ID is refused too; off, all go in.
#[test]
fn the_routing_table_refuses_nodes_that_keep_changing_their_id() {
    let now = 100_000;
    let me = UInt128::new(1);
    let hello = |t: &mut RoutingTable, id: u128, ip: u32, port: u16, from_hello: bool, now: u64| {
        let mut v = true;
        t.add(
            UInt128::new(id),
            ip,
            port,
            4662,
            9,
            UdpKey::default(),
            &mut v,
            false,
            from_hello,
            now,
        )
    };
    let a = ip(20, 0, 0, 1);
    let mut t = RoutingTable::new(me, now);
    assert!(hello(&mut t, 0xA0 << 100, a, 4672, true, now));
    assert!(t.verify(UInt128::new(0xA0 << 100), a, now));
    // A mention of another ID there contradicts the proved one.
    assert!(!hello(&mut t, 0xB0 << 100, a, 4672, false, now + 1));
    // Its own hello with another ID, within the hour: refused, problematic.
    assert!(!hello(&mut t, 0xB0 << 100, a, 4672, true, now + 2));
    assert!(t.safe_kad.is_problematic(a, 4672, now + 2));
    assert!(t.take_new_bans().is_empty());
    // A third ID: banned, and out of the table at the next sweep.
    assert!(!hello(&mut t, 0xC0 << 100, a, 4672, true, now + 3));
    assert_eq!(t.take_new_bans(), vec![a]);
    assert!(t.get(UInt128::new(0xA0 << 100)).is_some());
    t.small_timer(now + 61);
    assert!(t.get(UInt128::new(0xA0 << 100)).is_none(), "swept");
    assert!(!hello(&mut t, 0xA0 << 100, a, 4672, true, now + 62));

    // Off: no checks.
    let mut t = RoutingTable::new(me, now);
    t.safe_kad.set_enabled(false);
    assert!(hello(&mut t, 0xA0 << 100, a, 4672, true, now));
    assert!(t.verify(UInt128::new(0xA0 << 100), a, now));
    assert!(!hello(&mut t, 0xB0 << 100, a, 4672, true, now + 2));
    assert!(!hello(&mut t, 0xC0 << 100, a, 4672, true, now + 3));
    assert_eq!(t.safe_kad.tracked_count(), 0);
    assert!(t.take_new_bans().is_empty());
    t.small_timer(now + 61);
    assert!(t.get(UInt128::new(0xA0 << 100)).is_some(), "kept");
}

/// Distances spread over all bits (a multiplicative hash of i).
fn spread(i: u32) -> u128 {
    (i as u128 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835)
}

#[test]
fn bins_split_near_us_and_fill_far_away() {
    let me = UInt128::new(0x1234_5678_9ABC_DEF0_1234_5678_9ABC_DEF0);
    let mut t = RoutingTable::new(me, 1000);
    // Far contacts (top bit set): the far half of the root holds K at
    // level 1, but splits go on down to KBASE.
    let added = add_n(&mut t, 200, |i| (1u128 << 127) | spread(i), 1000);
    assert!(added > K && added < 200, "{added}");
    // Near contacts: the near side keeps splitting.
    let near = add_n(&mut t, 200, |i| (i as u128 + 1) << 20, 1000);
    assert!(near > 3 * K, "{near}");
    assert_eq!(t.len(), added + near);
    assert!(t.depth() >= 4);
    // Closest-to is ordered by distance to the target and only verified ones.
    let target = me ^ UInt128::new(5 << 20);
    let c = t.closest_to(3, target, 5);
    assert_eq!(c.len(), 5);
    assert!(c.keys().zip(c.keys().skip(1)).all(|(a, b)| a < b));
    let closest = t.contacts().map(|x| x.id ^ target).min().unwrap();
    assert_eq!(*c.keys().next().unwrap(), closest);
}

#[test]
fn ip_and_subnet_limits() {
    let me = UInt128::new(7);
    let mut t = RoutingTable::new(me, 0);
    let mut v = true;
    let k = UdpKey::default();
    assert!(t.add(
        UInt128::new(1 << 120),
        ip(20, 1, 1, 1),
        1,
        1,
        8,
        k,
        &mut v,
        false,
        false,
        0
    ));
    // Same IP, another ID: one per IP.
    assert!(!t.add(
        UInt128::new(2 << 120),
        ip(20, 1, 1, 1),
        2,
        1,
        8,
        k,
        &mut v,
        false,
        false,
        0
    ));
    // Two per /24 in a bin.
    assert!(t.add(
        UInt128::new(3 << 120),
        ip(20, 1, 1, 2),
        1,
        1,
        8,
        k,
        &mut v,
        false,
        false,
        0
    ));
    assert!(!t.add(
        UInt128::new(4 << 120),
        ip(20, 1, 1, 3),
        1,
        1,
        8,
        k,
        &mut v,
        false,
        false,
        0
    ));
    // LAN addresses are exempt (when not filtered).
    t.filter_lan = false;
    for i in 0..4 {
        assert!(t.add(
            UInt128::new((10 + i) << 120),
            ip(192, 168, 0, 10 + i as u8),
            1,
            1,
            8,
            k,
            &mut v,
            false,
            false,
            0
        ));
    }
    // Ourselves never.
    assert!(!t.add(me, ip(30, 1, 1, 1), 1, 1, 8, k, &mut v, false, false, 0));
    // DNS port without obfuscation.
    assert!(!t.add(
        UInt128::new(99 << 120),
        ip(30, 1, 1, 1),
        53,
        1,
        5,
        k,
        &mut v,
        false,
        false,
        0
    ));
}

#[test]
fn updates_need_the_same_key() {
    let mut t = RoutingTable::new(UInt128::new(7), 0);
    let id = UInt128::new(1 << 120);
    let mut v = false;
    t.add(
        id,
        ip(20, 1, 1, 1),
        1,
        1,
        8,
        UdpKey::new(55, 0),
        &mut v,
        false,
        false,
        0,
    );
    // A wrong key: no update (not even its IP).
    assert!(!t.add(
        id,
        ip(20, 2, 2, 2),
        1,
        1,
        8,
        UdpKey::new(56, 0),
        &mut v,
        true,
        false,
        10
    ));
    assert_eq!(t.get(id).unwrap().ip, ip(20, 1, 1, 1));
    // The right key: updated, and alive.
    let mut v = true;
    assert!(t.add(
        id,
        ip(20, 2, 2, 2),
        7,
        1,
        8,
        UdpKey::new(55, 0),
        &mut v,
        true,
        false,
        10
    ));
    let c = t.get(id).unwrap();
    assert_eq!(
        (c.ip, c.udp_port, c.kind, c.ip_verified),
        (ip(20, 2, 2, 2), 7, 2, true)
    );
}

#[test]
fn small_timer_checks_the_oldest_and_drops_the_dead() {
    let mut t = RoutingTable::new(UInt128::new(7), 0);
    add_n(&mut t, 3, |i| (i as u128 + 1) << 125, 0);
    // First pass: expiries are set to now, nothing is due yet.
    assert!(t.small_timer(100).is_empty());
    // A minute on, the oldest gets a hello and is "being checked" (type 4).
    let hello = t.small_timer(160);
    assert_eq!(hello.len(), 1);
    assert_eq!(t.get(hello[0].id).unwrap().kind, 4);
    // It never answers: once its 2 minutes are up it is dropped.
    for now in [220, 280, 340] {
        t.small_timer(now);
    }
    assert!(t.get(hello[0].id).is_none());
    assert_eq!(t.len(), 2);
}

#[test]
fn big_timer_looks_up_inside_the_zone() {
    let me = UInt128::new(0xFF << 120);
    let mut t = RoutingTable::new(me, 0);
    add_n(&mut t, 60, |i| (i as u128 + 1) << 100, 0);
    let target = t.big_timer(100, rand::random(), false).unwrap();
    // Some zone wanted a lookup, and not again for an hour.
    let mut more = 0;
    while t.big_timer(100, rand::random(), false).is_some() {
        more += 1;
    }
    assert!(more > 0);
    assert!(t.big_timer(200, 0, false).is_none());
    assert_ne!(target, me);
    // Heard nothing for a while: a lookup at every call (every 10 s in the
    // node) until something answers, the zones' hours notwithstanding.
    for _ in 0..5 {
        assert!(t.big_timer(300, rand::random(), true).is_some());
    }
    assert!(t.big_timer(300, 0, false).is_none());
}

#[test]
fn small_timer_skips_the_hello_for_old_contacts() {
    let mut t = RoutingTable::new(UInt128::new(7), 0);
    let mut v = true;
    t.add(
        UInt128::new(1 << 125),
        ip(20, 0, 0, 1),
        4672,
        4662,
        5,
        UdpKey::default(),
        &mut v,
        false,
        false,
        0,
    );
    t.small_timer(100);
    assert!(t.small_timer(160).is_empty());
    assert_eq!(
        t.contacts().next().unwrap().kind,
        4,
        "aged out all the same"
    );
}

#[test]
fn consolidate_merges_thin_leaves() {
    let me = UInt128::new(0);
    let mut t = RoutingTable::new(me, 0);
    add_n(
        &mut t,
        11,
        |i| ((i % 2) as u128) << 127 | ((i as u128 + 1) << 90),
        0,
    );
    assert!(t.depth() >= 1);
    // Drop all but two by letting them die.
    for c in t.contacts().cloned().collect::<Vec<_>>().iter().skip(2) {
        t.get_mut(c.id).unwrap().kind = 4;
        t.get_mut(c.id).unwrap().expires = 1;
    }
    t.small_timer(10_000);
    let merged = t.consolidate(10_000);
    assert!(merged >= 1);
    assert_eq!(t.depth(), 0);
}

// ---------------------------------------------------------------- packets

#[test]
fn packets_round_trip() {
    let id = UInt128::new(0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10);
    let c = ContactRecord {
        id,
        ip: ip(1, 2, 3, 4),
        udp_port: 4672,
        tcp_port: 4662,
        version: 8,
    };
    let hello = Hello {
        id,
        tcp_port: 4662,
        version: 8,
        udp_port: Some(4673),
        misc_options: 0x03,
    };
    let answer = SearchAnswer {
        answer: id,
        tags: vec![
            Tag::new(
                TagName::Str(tag::FILENAME.to_vec()),
                TagValue::String("a.iso".into()),
            ),
            Tag::new(TagName::Str(tag::FILESIZE.to_vec()), TagValue::int(1 << 33)),
        ],
    };
    for p in [
        KadPacket::BootstrapReq,
        KadPacket::BootstrapRes {
            id,
            tcp_port: 1,
            version: 8,
            contacts: vec![c; 3],
        },
        KadPacket::HelloReq(hello.clone()),
        KadPacket::HelloRes(Hello {
            misc_options: 0,
            udp_port: None,
            ..hello
        }),
        KadPacket::HelloResAck { id },
        KadPacket::Req {
            count: 2,
            target: id,
            receiver: UInt128::new(9),
        },
        KadPacket::Res {
            target: id,
            contacts: vec![c; 11],
        },
        KadPacket::SearchKeyReq {
            target: id,
            start: 0,
            terms: Some(vec![1, 3, 0, b'i', b's', b'o']),
        },
        KadPacket::SearchSourceReq {
            target: id,
            start: 0,
            size: 1234,
        },
        KadPacket::SearchRes {
            sender: id,
            target: id,
            results: vec![answer; 3],
        },
        KadPacket::Ping,
        KadPacket::Pong { port: 4672 },
        KadPacket::FirewalledReq { tcp_port: 4662 },
        KadPacket::Firewalled2Req {
            tcp_port: 4662,
            user_hash: id,
            connect_options: 3,
        },
        KadPacket::FirewalledRes { ip: ip(1, 2, 3, 4) },
        KadPacket::FirewalledAckRes,
    ] {
        let d = p.to_datagram();
        assert_eq!(KadPacket::parse(&d).unwrap(), p, "{p:?}");
    }
    // The firewall check's packets as aMule writes them.
    let d = KadPacket::Firewalled2Req {
        tcp_port: 4662,
        user_hash: id,
        connect_options: 3,
    }
    .to_datagram();
    assert_eq!(d.len(), 2 + 19);
    assert_eq!(&d[..4], [0xE4, 0x53, 0x36, 0x12]);
    assert_eq!(d[20], 3);
    assert_eq!(
        KadPacket::FirewalledRes { ip: ip(1, 2, 3, 4) }.to_datagram(),
        [0xE4, 0x58, 4, 3, 2, 1]
    );
    assert_eq!(KadPacket::FirewalledAckRes.to_datagram(), [0xE4, 0x59]);
    assert_eq!(
        KadPacket::FirewalledReq { tcp_port: 1 }.to_datagram(),
        [0xE4, 0x50, 1, 0]
    );
    // Kad 1 sizes are exact.
    assert!(KadPacket::parse(&[0xE4, 0x58, 4, 3, 2]).is_err());
    assert!(KadPacket::parse(&[0xE4, 0x59, 0]).is_err());
    // KADEMLIA2_REQ: <count><target as WriteUInt128><receiver>.
    let d = KadPacket::Req {
        count: 2,
        target: id,
        receiver: id,
    }
    .to_datagram();
    assert_eq!(&d[..4], [0xE4, 0x21, 0x02, 0x04]);
    assert_eq!(
        &d[3..7],
        [0x04, 0x03, 0x02, 0x01],
        "first word, little-endian"
    );
    // A big answer is packed.
    let big = KadPacket::Res {
        target: id,
        contacts: vec![c; 11],
    }
    .to_datagram();
    assert_eq!(big[0], 0xE5);
    // A wrong contact count is refused.
    let mut bad = KadPacket::Res {
        target: id,
        contacts: vec![c; 2],
    }
    .payload();
    bad[16] = 3;
    let mut dg = vec![0xE4, 0x29];
    dg.extend(bad);
    assert!(KadPacket::parse(&dg).is_err());
}

#[test]
fn keyword_hash() {
    // RFC 1320: MD4("abc").
    assert_eq!(
        keyword_target("abc").to_be_bytes(),
        *b"\xa4\x48\x01\x7a\xaf\x21\xd8\x52\x5f\xc1\x0a\xe8\x7a\xa6\x72\x9d"
    );
}

#[test]
fn results() {
    let s = |n: &[u8], v: &str| Tag::new(TagName::Str(n.to_vec()), TagValue::String(v.into()));
    let i = |n: &[u8], v: u64| Tag::new(TagName::Str(n.to_vec()), TagValue::int(v));
    let h = UInt128::from_be_bytes([0xAB; 16]);
    let r = keyword_result(
        h,
        &[
            s(tag::FILENAME, "x.avi"),
            i(tag::FILESIZE, 700),
            i(tag::SOURCES, 70000),
            s(tag::FILETYPE, "Video"),
        ],
        ip(1, 2, 3, 4),
        false,
    )
    .unwrap();
    assert_eq!(
        (
            r.name.as_str(),
            r.size,
            r.availability,
            r.file_type.as_str()
        ),
        ("x.avi", 700, 0, "Video")
    );
    assert_eq!(r.hash, Md4Hash([0xAB; 16]));
    // A 64-bit size as an 8-byte BSOB.
    let big = Tag::new(
        TagName::Str(tag::FILESIZE.to_vec()),
        TagValue::Bsob((5u64 << 32).to_le_bytes().to_vec()),
    );
    assert_eq!(
        keyword_result(h, &[s(tag::FILENAME, "y"), big], 0, false)
            .unwrap()
            .size,
        5 << 32
    );
    // No name or no size: nothing.
    assert!(keyword_result(h, &[i(tag::FILESIZE, 1)], 0, false).is_none());
    let src = source_result(
        h,
        &[
            i(tag::SOURCETYPE, 1),
            i(tag::SOURCEIP, ip(9, 8, 7, 6) as u64),
            i(tag::SOURCEPORT, 4662),
            i(tag::SOURCEUPORT, 4672),
            i(tag::ENCRYPTION, 3),
        ],
    )
    .unwrap();
    assert_eq!(
        (src.ip, src.tcp_port, src.crypt_options),
        (Ipv4Addr::new(9, 8, 7, 6), 4662, 3)
    );
    assert!(source_result(h, &[i(tag::SOURCETYPE, 2)]).is_none());
}

// ---------------------------------------------------------------- a network

pub(crate) struct Net {
    pub(crate) nodes: Vec<Kad>,
    pub(crate) addrs: Vec<SocketAddrV4>,
    queue: VecDeque<(SocketAddrV4, Datagram)>,
    pub(crate) now: u64,
    /// Search requests seen: (receiver index, packet).
    pub(crate) requests: Vec<(usize, KadPacket, SocketAddrV4)>,
}

impl Net {
    pub(crate) fn new(ids: &[UInt128], rng: &mut StdRng) -> Net {
        let now = 1000;
        let mut nodes = Vec::new();
        let mut addrs = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            let cfg = Config {
                kad_id: *id,
                udp_key_secret: rng.gen(),
                user_hash: Md4Hash(rng.gen()),
                tcp_port: 4662,
                udp_port: 4672,
                tcp_firewalled: false,
                udp_firewalled: false,
            };
            nodes.push(Kad::new(cfg, now));
            addrs.push(SocketAddrV4::new(
                Ipv4Addr::new(20, (i / 200) as u8, (i % 200) as u8, 1),
                4672,
            ));
        }
        Net {
            nodes,
            addrs,
            queue: VecDeque::new(),
            now,
            requests: Vec::new(),
        }
    }

    fn index(&self, a: SocketAddrV4) -> Option<usize> {
        self.addrs.iter().position(|x| *x == a)
    }

    pub(crate) fn post(&mut self, from: usize, ds: Vec<Datagram>) {
        for d in ds {
            self.queue.push_back((self.addrs[from], d));
        }
    }

    /// Peek at what a node receives (decrypting it as the node would).
    fn peek(&mut self, to: usize, from: SocketAddrV4, bytes: &[u8]) {
        let n = &self.nodes[to];
        let plain = if bytes[0] == 0xE4 || bytes[0] == 0xE5 {
            Some(bytes.to_vec())
        } else {
            let own = OwnKeys {
                user_hash: n.config().user_hash,
                sender_ip: (*from.ip()).into(),
                kad_id: Some(n.config().kad_id),
                verify_key: Some(udp::udp_verify_key(n.config().udp_key_secret, *from.ip())),
            };
            udp::decrypt_client(bytes, &own).map(|d| d.payload)
        };
        let p = KadPacket::parse(&plain.expect("decrypts")).expect("parses");
        if matches!(
            p,
            KadPacket::SearchKeyReq { .. } | KadPacket::SearchSourceReq { .. }
        ) {
            self.requests.push((to, p, from));
        }
    }

    pub(crate) fn deliver(&mut self) -> Vec<(usize, Event)> {
        let mut events = Vec::new();
        while let Some((from, d)) = self.queue.pop_front() {
            let Some(to) = self.index(d.to) else { continue };
            self.peek(to, from, &d.bytes);
            let out = self.nodes[to].handle(from, &d.bytes, self.now);
            events.extend(out.events.into_iter().map(|e| (to, e)));
            self.post(to, out.send);
        }
        events
    }

    pub(crate) fn run(&mut self, secs: u64) -> Vec<(usize, Event)> {
        let mut events = Vec::new();
        for _ in 0..secs {
            self.now += 1;
            for i in 0..self.nodes.len() {
                let out = self.nodes[i].tick(self.now);
                events.extend(out.events.into_iter().map(|e| (i, e)));
                self.post(i, out.send);
            }
            events.extend(self.deliver());
        }
        events
    }
}

#[test]
fn a_simulated_network_finds_the_keyword_node_and_reads_its_answer() {
    let mut rng = StdRng::seed_from_u64(42);
    let target = keyword_target("ubuntu");
    let mut ids: Vec<UInt128> = (0..60).map(|_| UInt128::new(rng.gen())).collect();
    // Node 59 holds the keyword: its ID is within the search tolerance.
    ids[59] = target ^ UInt128::new(12345);
    let mut net = Net::new(&ids, &mut rng);
    // Everyone knows a few others (verified, as from a nodes.dat).
    for i in 0..net.nodes.len() {
        for _ in 0..8 {
            let j = rng.gen_range(0..ids.len() - 1); // nobody knows node 59 directly
            if j == i {
                continue;
            }
            let a = net.addrs[j];
            let mut v = true;
            net.nodes[i].routing.add(
                ids[j],
                u32::from(*a.ip()),
                a.port(),
                4662,
                8,
                UdpKey::default(),
                &mut v,
                false,
                false,
                1000,
            );
        }
    }
    let mut v = true;
    let a59 = net.addrs[59];
    for k in [3, 17, 33] {
        net.nodes[k].routing.add(
            ids[59],
            u32::from(*a59.ip()),
            a59.port(),
            4662,
            8,
            UdpKey::default(),
            &mut v,
            false,
            false,
            1000,
        );
    }
    // Let the network get to know itself: contacts answer hellos (and
    // become type 2, which nodes hand out), lookups spread them.
    let before: usize = net.nodes.iter().map(|n| n.routing.len()).sum();
    let events = net.run(300);
    assert!(events.iter().any(|(_, e)| *e == Event::Connected));
    let after: usize = net.nodes.iter().map(|n| n.routing.len()).sum();
    assert!(
        after > before * 3 / 2,
        "routing tables grew: {before} -> {after}"
    );

    // Node 0 searches "ubuntu iso": keyword "ubuntu", terms "iso".
    let now = net.now;
    let (sid, word, out) = net.nodes[0]
        .search_keyword(&SearchParams::new("ubuntu iso"), now)
        .unwrap();
    assert_eq!(word, "ubuntu");
    net.post(0, out);
    net.deliver();
    net.run(10);
    let req = net.requests.iter().find(|(to, ..)| *to == 59).cloned();
    let (_, p, from) = req.expect("the keyword node was asked");
    let KadPacket::SearchKeyReq {
        target: t, terms, ..
    } = p
    else {
        unreachable!()
    };
    assert_eq!(t, target);
    assert_eq!(terms.unwrap()[..3], [1, 3, 0]);
    // Node 59 answers, obfuscated for node 0 with the key node 0 gave it.
    let res = KadPacket::SearchRes {
        sender: ids[59],
        target,
        results: vec![SearchAnswer {
            answer: UInt128::from_be_bytes([7; 16]),
            tags: vec![
                Tag::new(
                    TagName::Str(tag::FILENAME.to_vec()),
                    TagValue::String("ubuntu-24.04.iso".into()),
                ),
                Tag::new(
                    TagName::Str(tag::FILESIZE.to_vec()),
                    TagValue::int(6_000_000_000),
                ),
                Tag::new(TagName::Str(tag::SOURCES.to_vec()), TagValue::int(12)),
            ],
        }],
    };
    let d = net.nodes[59].send_to_test(&res, from, 8, Some(ids[0]), net.now);
    net.post(59, vec![d]);
    let events = net.deliver();
    let found = events.iter().find_map(|(i, e)| match e {
        Event::Found {
            search,
            found: Found::Keyword(k),
        } if *i == 0 && *search == sid => Some(k.clone()),
        _ => None,
    });
    let k = found.expect("node 0 got the result");
    assert_eq!(
        (k.name.as_str(), k.size, k.availability),
        ("ubuntu-24.04.iso", 6_000_000_000, 12)
    );
    // Its lookup report: the keyword node asked, answering one result.
    let keyword_lookup = |net: &Net| {
        net.nodes[0]
            .lookups(net.now)
            .into_iter()
            .find(|r| r.keyword == "ubuntu")
            .expect("the keyword lookup is reported")
    };
    let r = keyword_lookup(&net);
    assert_eq!((r.kind, r.active), (3, true));
    assert_eq!(r.target, target.to_string());
    let a59 = net.addrs[59];
    let p = r
        .peers
        .iter()
        .find(|p| p.address == (u32::from(*a59.ip()), a59.port()))
        .expect("the keyword node is traced");
    assert!(p.peer.requests >= 1 && p.peer.item_requests >= 1);
    assert_eq!((p.peer.item_replies, p.peer.results), (1, 1));
    assert!(!r.referrals.is_empty(), "nodes told of others");
    // The search ends after its 45 s, and is reported as ended.
    let events = net.run(50);
    assert!(events.iter().any(|(i, e)| *i == 0
        && matches!(e, Event::SearchDone { search, answers: 1, .. } if *search == sid)));
    assert!(!keyword_lookup(&net).active);
}

#[test]
fn answers_hello_req_and_ping_and_ignores_the_unrequested() {
    let mut rng = StdRng::seed_from_u64(1);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let (a, b) = (net.addrs[0], net.addrs[1]);
    // Hello from 1 to 0 (unobfuscated: 0's ID unknown to it).
    let hello = KadPacket::HelloReq(Hello {
        id: ids[1],
        tcp_port: 4662,
        version: 8,
        udp_port: None,
        misc_options: 0,
    });
    let out = net.nodes[0].handle(b, &hello.to_datagram(), 1001);
    // The answer, (a firewall check running) a check request, and (our
    // external port unknown) a ping.
    assert_eq!(out.send.len(), 3);
    let sent: Vec<KadPacket> = out
        .send
        .iter()
        .map(|d| read_as(&net.nodes[1], net.addrs[0], &d.bytes))
        .collect();
    assert!(sent.contains(&KadPacket::Ping));
    assert!(sent
        .iter()
        .any(|p| matches!(p, KadPacket::Firewalled2Req { .. })));
    assert!(net.nodes[0].routing.get(ids[1]).is_some());
    // Ping: pong with the port it came from.
    let out = net.nodes[0].handle(b, &KadPacket::Ping.to_datagram(), 1002);
    assert_eq!(
        KadPacket::parse(&out.send[0].bytes).unwrap(),
        KadPacket::Pong { port: 4672 }
    );
    // An answer nobody asked for is dropped.
    let res = KadPacket::Res {
        target: ids[0],
        contacts: vec![],
    };
    let out = net.nodes[0].handle(b, &res.to_datagram(), 1003);
    assert!(out.send.is_empty());
    assert_eq!(net.nodes[0].stats.unrequested, 1);
    // A UDP-firewalled sender is answered but not added.
    let fw = KadPacket::HelloReq(Hello {
        id: UInt128::new(5),
        tcp_port: 1,
        version: 8,
        udp_port: None,
        misc_options: 1,
    });
    let out = net.nodes[1].handle(a, &fw.to_datagram(), 1004);
    // The answer, a check request and the external-port ping.
    assert_eq!(out.send.len(), 3);
    assert!(net.nodes[1].routing.get(UInt128::new(5)).is_none());
}

/// With `trace_wire`, every datagram each way is recorded with its key:
/// a hello keyed on the receiver's Kad ID, answered keyed on ours and
/// carrying the verify key we gave, which we see as valid.
#[test]
fn the_wire_trace_tells_how_each_datagram_was_obfuscated() {
    use crate::node::{Wire, WireForm};
    use ed2k_types::kad::v2::Opcode;
    let mut rng = StdRng::seed_from_u64(7);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    for n in &mut net.nodes {
        n.trace_wire = true;
    }
    let (a, b) = (net.addrs[0], net.addrs[1]);
    let hello = KadPacket::HelloReq(Hello {
        id: ids[1],
        tcp_port: 4662,
        version: 9,
        udp_port: None,
        misc_options: 0,
    });
    // Node 1 knows node 0's ID: keyed on it.
    let d = net.nodes[1].send_to_test(&hello, a, 9, Some(ids[0]), net.now);
    net.post(1, vec![d]);
    net.deliver();
    let w1 = net.nodes[1].take_wire();
    let w0 = net.nodes[0].take_wire();
    assert_eq!(
        w1[0],
        Wire {
            incoming: false,
            peer: a,
            opcode: Opcode::HelloReq as u8,
            form: WireForm::KadId,
            receiver_key_valid: false,
        }
    );
    // Node 0 had given node 1 no verify key yet.
    assert_eq!(
        w0[0],
        Wire {
            incoming: true,
            peer: b,
            opcode: Opcode::HelloReq as u8,
            form: WireForm::KadId,
            receiver_key_valid: false,
        }
    );
    // The answer, keyed on node 1's ID, with node 1's verify key in it.
    let res = w0
        .iter()
        .find(|w| !w.incoming && w.opcode == Opcode::HelloRes as u8)
        .expect("node 0 answered");
    assert_eq!((res.peer, res.form), (b, WireForm::KadId));
    let got = w1
        .iter()
        .find(|w| w.incoming && w.opcode == Opcode::HelloRes as u8)
        .expect("node 1 read the answer");
    assert_eq!(got.form, WireForm::KadId);
    assert!(got.receiver_key_valid);
    // The counters agree; the trace is drained.
    let s = &net.nodes[0].stats;
    assert_eq!(
        (s.obfuscated_in, s.obfuscated_out),
        (
            w0.iter()
                .filter(|w| w.incoming && w.form != WireForm::Plain)
                .count() as u64,
            w0.iter()
                .filter(|w| !w.incoming && w.form != WireForm::Plain)
                .count() as u64
        )
    );
    assert!(net.nodes[0].take_wire().is_empty());
    // Off by default.
    let mut quiet = Net::new(&ids, &mut rng);
    let d = quiet.nodes[1].send_to_test(&hello, quiet.addrs[0], 9, Some(ids[0]), 0);
    quiet.post(1, vec![d]);
    quiet.deliver();
    assert!(quiet.nodes[0].take_wire().is_empty());
    assert!(quiet.nodes[0].stats.obfuscated_in > 0);
}

/// A packet `to` receives from `from`, decrypted as it would.
fn read_as(to: &Kad, from: SocketAddrV4, bytes: &[u8]) -> KadPacket {
    let plain = if bytes[0] == 0xE4 || bytes[0] == 0xE5 {
        bytes.to_vec()
    } else {
        let own = OwnKeys {
            user_hash: to.config().user_hash,
            sender_ip: (*from.ip()).into(),
            kad_id: Some(to.config().kad_id),
            verify_key: Some(udp::udp_verify_key(to.config().udp_key_secret, *from.ip())),
        };
        udp::decrypt_client(bytes, &own).expect("decrypts").payload
    };
    KadPacket::parse(&plain).expect("parses")
}

/// Node `i` says hello to node 0; what node 0 sends back is delivered, and
/// node `i`'s answers to that too. The events of node `i`.
fn hello_to_0(net: &mut Net, i: usize) -> Vec<Event> {
    let hello = KadPacket::HelloReq(Hello {
        id: net.nodes[i].config().kad_id,
        tcp_port: 4662,
        version: 9,
        udp_port: None,
        misc_options: 0,
    });
    // Obfuscated for node 0's Kad ID, as a node that knows it sends it: it
    // carries our verify key, which node 0's firewall check must return.
    let to = net.nodes[0].config().kad_id;
    let d = net.nodes[i].send_to_test(&hello, net.addrs[0], 9, Some(to), net.now);
    net.post(i, vec![d]);
    net.deliver()
        .into_iter()
        .filter(|(n, e)| *n == i && *e != Event::Connected)
        .map(|(_, e)| e)
        .collect()
}

/// The TCP firewall check (`CFirewallRecheck` through the UDP listener):
/// nodes that say hello are asked to check us and tell us our IP; two that
/// reach our TCP port make us open; each counts once; an hour later the
/// check runs again, and with nobody getting through we are firewalled
/// again.
#[test]
fn the_tcp_firewall_check() {
    use crate::firewall::GRACE;
    use ed2k_types::kad::KADEMLIAFIREWALLCHECKS;

    let mut rng = StdRng::seed_from_u64(7);
    let ids: Vec<UInt128> = (0..10).map(|_| UInt128::new(rng.gen())).collect();
    let mut net = Net::new(&ids, &mut rng);
    let us = net.addrs[0];
    let our_hash = net.nodes[0].config().user_hash;
    assert!(net.nodes[0].is_firewalled(net.now));

    // Node 1 says hello: it is asked, tells us our IP, and asks its
    // application to connect to our TCP port (crypt supported and requested).
    let ev = hello_to_0(&mut net, 1);
    assert_eq!(
        ev,
        [Event::FirewallCheck {
            tcp: SocketAddrV4::new(*us.ip(), 4662),
            user_hash: our_hash,
            connect_options: 0x03,
            udp: us,
        }]
    );
    assert_eq!(net.nodes[0].public_ip(), u32::from(*us.ip()));
    assert!(net.nodes[0].is_firewalled(net.now));

    // Three more: the check has its answers.
    for i in 2..=KADEMLIAFIREWALLCHECKS as usize {
        assert_eq!(hello_to_0(&mut net, i).len(), 1);
    }
    // Once it has them, nobody else is asked.
    assert!(hello_to_0(&mut net, 5).is_empty());

    // Acks over TCP: an unasked node and a repeat count for nothing.
    let ip_of = |i: usize| *net.addrs[i].ip();
    let now = net.now;
    assert!(!net.nodes[0].firewall_ack(ip_of(6), now));
    assert!(net.nodes[0].firewall_ack(ip_of(1), now));
    assert!(!net.nodes[0].firewall_ack(ip_of(1), now));
    assert!(net.nodes[0].is_firewalled(now));
    assert!(net.nodes[0].tick(now).events.is_empty());
    assert!(net.nodes[0].firewall_ack(ip_of(2), now));
    assert!(!net.nodes[0].is_firewalled(now));
    assert_eq!(net.nodes[0].tick(now).events, [Event::Firewalled(false)]);

    // Our hellos now say we take TCP connections (misc options: UDP
    // firewalled only, as node 0 is not).
    let hello = KadPacket::HelloReq(Hello {
        id: ids[7],
        tcp_port: 4662,
        version: 9,
        udp_port: None,
        misc_options: 0,
    });
    let out = net.nodes[0].handle(net.addrs[7], &hello.to_datagram(), now);
    assert_eq!(out.send.len(), 1, "nobody is asked any more");
    match read_as(&net.nodes[7], us, &out.send[0].bytes) {
        KadPacket::HelloRes(h) => assert!(!h.tcp_firewalled()),
        p => panic!("{p:?}"),
    }

    // A late or unasked IP answer changes nothing.
    let res = KadPacket::FirewalledRes { ip: 0x0102_0304 };
    let before = net.nodes[0].stats.unrequested;
    net.nodes[0].handle(net.addrs[8], &res.to_datagram(), now);
    assert_eq!(net.nodes[0].public_ip(), u32::from(*us.ip()));
    assert_eq!(net.nodes[0].stats.unrequested, before);

    // An hour later: a recheck. Open until it has its answers, and firewalled
    // a grace period after them when nobody got through.
    net.now += crate::firewall::RECHECK_INTERVAL;
    // (Nothing heard for that hour: the connection is lost meanwhile.)
    assert_eq!(net.nodes[0].tick(net.now).events, [Event::LostConnection]);
    for i in 1..=KADEMLIAFIREWALLCHECKS as usize {
        assert_eq!(hello_to_0(&mut net, i).len(), 1);
        assert!(!net.nodes[0].is_firewalled(net.now));
    }
    let answered = net.now;
    let ev = net.nodes[0].tick(answered + GRACE - 1).events;
    assert!(ev.is_empty(), "{ev:?}");
    assert_eq!(
        net.nodes[0].tick(answered + GRACE).events,
        [Event::Firewalled(true)]
    );
}

/// A node that takes no TCP connections neither asks nor answers.
#[test]
fn no_firewall_check_without_tcp() {
    let mut rng = StdRng::seed_from_u64(8);
    let ids: Vec<UInt128> = (0..2).map(|_| UInt128::new(rng.gen())).collect();
    let mut net = Net::new(&ids, &mut rng);
    for n in &mut net.nodes {
        *n = Kad::new(
            Config {
                tcp_firewalled: true,
                ..n.config().clone()
            },
            net.now,
        );
    }
    let hello = KadPacket::HelloReq(Hello {
        id: ids[1],
        tcp_port: 4662,
        version: 9,
        udp_port: None,
        misc_options: 0,
    });
    let out = net.nodes[0].handle(net.addrs[1], &hello.to_datagram(), net.now);
    // The hello answer and a ping for our external port; no check request.
    let sent: Vec<KadPacket> = out
        .send
        .iter()
        .map(|d| read_as(&net.nodes[1], net.addrs[0], &d.bytes))
        .collect();
    assert!(matches!(
        &sent[..],
        [KadPacket::HelloRes(_), KadPacket::Ping]
    ));
    let ask = KadPacket::Firewalled2Req {
        tcp_port: 4662,
        user_hash: UInt128::new(1),
        connect_options: 0,
    };
    let out = net.nodes[0].handle(net.addrs[1], &ask.to_datagram(), net.now);
    assert!(out.send.is_empty() && out.events.is_empty());
    assert!(net.nodes[0].is_firewalled(net.now + 3600));
}

#[test]
fn nodes_dat_round_trip() {
    let mut rng = StdRng::seed_from_u64(9);
    let cfg = Config {
        kad_id: UInt128::new(rng.gen()),
        udp_key_secret: 1,
        user_hash: Md4Hash([0; 16]),
        tcp_port: 1,
        udp_port: 1,
        tcp_firewalled: true,
        udp_firewalled: true,
    };
    let mut kad = Kad::new(cfg.clone(), 1000);
    add_n(&mut kad.routing, 100, spread, 1000);
    let n = kad.routing.len();
    let file = kad.nodes_to_save().expect("enough contacts");
    let bytes = file.write();
    let back = ed2k_formats::nodes_dat::NodesDat::read(&bytes).unwrap();
    let mut kad2 = Kad::new(cfg, 1000);
    assert_eq!(kad2.load_nodes(&back, 1000), back.contacts.len());
    assert!(back.contacts.len() >= 25 && back.contacts.len() <= n);
}

/// `SendLegacyChallenge` / `IsLegacyChallenge`: a pre-v7 node saying hello
/// unproven is sent a plain `KADEMLIA2_REQ` for a random target; an answer
/// with another target proves nothing, the right one verifies it. One
/// challenge per IP while it waits; a v7 node gets a keyed ping instead.
#[test]
fn legacy_challenges_verify_old_nodes() {
    use crate::node::CHALLENGE_TIME;
    let mut rng = StdRng::seed_from_u64(9);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let b = net.addrs[1];
    let old = |version| {
        KadPacket::HelloReq(Hello {
            id: ids[1],
            tcp_port: 4662,
            version,
            udp_port: None,
            misc_options: 0,
        })
    };
    let out = net.nodes[0].handle(b, &old(6).to_datagram(), 1000);
    let challenges: Vec<(UInt128, UInt128, u8)> = out
        .send
        .iter()
        .filter_map(|d| match KadPacket::parse(&d.bytes) {
            Ok(KadPacket::Req {
                count,
                target,
                receiver,
            }) => Some((target, receiver, count)),
            _ => None,
        })
        .collect();
    // Plain (it parses as is), for the contact's ID, KADEMLIA_FIND_VALUE.
    assert_eq!(challenges.len(), 1);
    let (challenge, receiver, count) = challenges[0];
    assert_eq!((receiver, count), (ids[1], 0x02));
    assert!(!net.nodes[0].routing.get(ids[1]).unwrap().ip_verified);

    // A second hello while it waits: no second challenge.
    let out = net.nodes[0].handle(b, &old(6).to_datagram(), 1001);
    assert!(!out
        .send
        .iter()
        .any(|d| matches!(KadPacket::parse(&d.bytes), Ok(KadPacket::Req { .. }))));

    // The wrong target: nothing verified. It used up the request it
    // answered (`CHECK_TRACKED_PACKET`), as in aMule.
    let wrong = KadPacket::Res {
        target: UInt128::new(12345),
        contacts: vec![],
    };
    net.nodes[0].handle(b, &wrong.to_datagram(), 1002);
    assert!(!net.nodes[0].routing.get(ids[1]).unwrap().ip_verified);
    // Once that challenge expires, a new hello brings a new one, and the
    // right answer to it verifies the contact.
    let later = 1000 + CHALLENGE_TIME + 1;
    let out = net.nodes[0].handle(b, &old(6).to_datagram(), later);
    let (challenge2, ..) = out
        .send
        .iter()
        .find_map(|d| match KadPacket::parse(&d.bytes) {
            Ok(KadPacket::Req {
                target, receiver, ..
            }) => Some((target, receiver)),
            _ => None,
        })
        .expect("a new challenge once the first expired");
    assert_ne!(challenge2, challenge);
    let right = KadPacket::Res {
        target: challenge2,
        contacts: vec![],
    };
    net.nodes[0].handle(b, &right.to_datagram(), later + 1);
    assert!(net.nodes[0].routing.get(ids[1]).unwrap().ip_verified);

    // Version 7: a ping, no challenge.
    let mut net = Net::new(&ids, &mut rng);
    let out = net.nodes[0].handle(b, &old(7).to_datagram(), 1000);
    let parsed: Vec<KadPacket> = out
        .send
        .iter()
        .map(|d| read_as(&net.nodes[1], net.addrs[0], &d.bytes))
        .collect();
    assert!(parsed.contains(&KadPacket::Ping));
    assert!(!parsed.iter().any(|p| matches!(p, KadPacket::Req { .. })));
    // Version 8 proves itself with the ACK: no challenge (a ping only to
    // learn our external port).
    let mut net = Net::new(&ids, &mut rng);
    let out = net.nodes[0].handle(b, &old(8).to_datagram(), 1000);
    assert!(!out.send.iter().any(|d| matches!(
        read_as(&net.nodes[1], net.addrs[0], &d.bytes),
        KadPacket::Req { .. }
    )));
}

/// A pre-v7 node's answer to our hello is challenged too (it can be
/// spoofed by whoever knows we said hello).
#[test]
fn an_old_nodes_hello_answer_is_challenged() {
    let mut rng = StdRng::seed_from_u64(10);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let b = net.addrs[1];
    let hello = KadPacket::HelloReq(Hello {
        id: ids[0],
        tcp_port: 4662,
        version: 9,
        udp_port: None,
        misc_options: 0,
    });
    let _ = net.nodes[0].send_to_test(&hello, b, 6, None, 1000);
    let res = KadPacket::HelloRes(Hello {
        id: ids[1],
        tcp_port: 4662,
        version: 6,
        udp_port: None,
        misc_options: 0,
    });
    let out = net.nodes[0].handle(b, &res.to_datagram(), 1001);
    assert!(out.send.iter().any(|d| matches!(
        KadPacket::parse(&d.bytes),
        Ok(KadPacket::Req { receiver, .. }) if receiver == ids[1]
    )));
}

/// The buddy packets on the wire (`KADEMLIA_FINDBUDDY_REQ/RES`,
/// `KADEMLIA_CALLBACK_REQ`): Kad 1 opcodes under the Kad 2 header; an
/// offer's connect options only when present.
#[test]
fn buddy_packets_round_trip() {
    let a = UInt128::new(0x0123_4567_89AB_CDEF_0011_2233_4455_6677);
    let b = UInt128::new(42);
    for p in [
        KadPacket::FindBuddyReq {
            block: Vec::new(),
            buddy_id: a,
            user_hash: b,
            tcp_port: 4662,
            connect_options: None,
        },
        KadPacket::FindBuddyReq {
            block: Vec::new(),
            buddy_id: a,
            user_hash: b,
            tcp_port: 4662,
            connect_options: Some(0x81),
        },
        KadPacket::FindBuddyRes {
            buddy_id: a,
            user_hash: b,
            tcp_port: 4662,
            connect_options: Some(3),
        },
        KadPacket::FindBuddyRes {
            buddy_id: a,
            user_hash: b,
            tcp_port: 4662,
            connect_options: None,
        },
        KadPacket::CallbackReq {
            buddy_id: a,
            file: b,
            tcp_port: 4711,
            requester: None,
        },
    ] {
        let d = p.to_datagram();
        assert_eq!(d[0], 0xE4);
        assert_eq!(KadPacket::parse(&d).unwrap(), p);
    }
    assert_eq!(
        KadPacket::FindBuddyReq {
            block: Vec::new(),
            buddy_id: a,
            user_hash: b,
            tcp_port: 1,
            connect_options: None,
        }
        .to_datagram()[1],
        0x51
    );
    // Shorter than 34 bytes: refused.
    assert!(KadPacket::parse(&[0xE4, 0x52, 1, 2, 3]).is_err());
}

/// A firewalled node finds a buddy: five minutes after start it searches
/// toward its Kad ID with every bit flipped; the open node there offers
/// (and says so to its application), the firewalled one hears the offer.
/// A firewalled or already serving node does not offer; an offer for
/// another ID, or unasked, is not taken.
#[test]
fn a_firewalled_node_finds_a_buddy() {
    let mut rng = StdRng::seed_from_u64(77);
    let mut ids: Vec<UInt128> = (0..30).map(|_| UInt128::new(rng.gen())).collect();
    let target = UInt128::new(u128::MAX) ^ ids[0];
    // Node 5 is close to node 0's buddy target; node 6 too, but serving.
    ids[5] = target ^ UInt128::new(777);
    ids[6] = target ^ UInt128::new(999);
    let mut net = Net::new(&ids, &mut rng);
    let mut c = net.nodes[0].config().clone();
    c.tcp_firewalled = true;
    net.nodes[0] = Kad::new(c, net.now);
    net.nodes[6].serving_buddy = true;
    // Everyone but node 0 can be reached over TCP.
    for n in &mut net.nodes[1..] {
        n.assume_tcp_open();
    }
    let addrs = net.addrs.clone();
    for i in 0..net.nodes.len() {
        for (j, &a) in addrs.iter().enumerate() {
            if i == j || (i + j) % 3 != 0 && j != 5 && j != 6 {
                continue;
            }
            let mut v = true;
            net.nodes[i].routing.add(
                ids[j],
                u32::from(*a.ip()),
                a.port(),
                4662,
                8,
                UdpKey::default(),
                &mut v,
                false,
                false,
                1000,
            );
        }
    }
    net.run(60);
    // Not before five minutes, nor with a buddy.
    assert!(net.nodes[0].buddy_search(false, true, net.now).is_none());
    net.run(250);
    assert!(net.nodes[0].buddy_search(true, true, net.now).is_none());
    let now = net.now;
    // Nothing shared: held (counted once), still due (aMule-org #2459).
    assert!(net.nodes[0].buddy_search(false, false, now).is_none());
    assert!(net.nodes[0].buddy_search(false, false, now).is_none());
    assert_eq!(net.nodes[0].stats.buddy.searches_held, 1);
    let (_, out) = net.nodes[0]
        .buddy_search(false, true, now)
        .expect("a buddy search");
    // The first of a hunt looks up our BuddyID.
    let own = UInt128::new(u128::MAX) ^ net.nodes[0].config().kad_id;
    assert!(net.nodes[0]
        .searches()
        .any(|s| matches!(s.kind, crate::search::SearchKind::FindBuddy) && s.target == own));
    // Once: the next waits 10 minutes.
    assert!(net.nodes[0].buddy_search(false, true, now).is_none());
    // An open node that is not firewalled does not search.
    assert!(net.nodes[1].buddy_search(false, true, now).is_none());
    net.post(0, out);
    let mut events = net.deliver();
    events.extend(net.run(30));
    let offer = events.iter().find_map(|(i, e)| match e {
        Event::BuddyOffer { tcp, user_hash, .. } if *i == 0 => Some((*tcp, *user_hash)),
        _ => None,
    });
    let (tcp, user_hash) = offer.expect("an offer");
    assert_eq!(tcp, SocketAddrV4::new(*net.addrs[5].ip(), 4662));
    assert_eq!(user_hash, net.nodes[5].config().user_hash);
    let request = events.iter().find_map(|(i, e)| match e {
        Event::BuddyRequest {
            buddy_id,
            user_hash,
            tcp,
            ..
        } if *i == 5 => Some((*buddy_id, *user_hash, *tcp)),
        _ => None,
    });
    assert_eq!(
        request,
        Some((
            target,
            net.nodes[0].config().user_hash,
            SocketAddrV4::new(*net.addrs[0].ip(), 4662)
        ))
    );
    assert!(!events
        .iter()
        .any(|(i, e)| *i == 6 && matches!(e, Event::BuddyRequest { .. })));
    // Our refresh to the buddy that offered (aMule-org #2457): keyed with
    // its offer's key, never within 45 s of our last 0x51.
    let later = net.now + crate::node::BUDDY_REFRESH_GAP;
    assert!(
        net.nodes[0]
            .refresh_buddy(net.addrs[5], Vec::new(), later)
            .is_none(),
        "an unkeyed offer: none"
    );
    net.nodes[0].note_offer_key_for_test(net.addrs[5], crate::contact::UdpKey::new(0x1234, 1));
    assert!(
        net.nodes[0]
            .refresh_buddy(net.addrs[5], Vec::new(), net.now)
            .is_none(),
        "within 45 s of the search's 0x51"
    );
    let d = net.nodes[0]
        .refresh_buddy(net.addrs[5], vec![0x02, 1, 7], later)
        .expect("a refresh");
    assert_eq!(d.to, net.addrs[5]);
    // The block rides after the 35 bytes, read back by the buddy.
    let plain = KadPacket::FindBuddyReq {
        buddy_id: UInt128::new(1),
        user_hash: UInt128::new(2),
        tcp_port: 3,
        connect_options: Some(0x81),
        block: vec![0x02, 1, 7],
    };
    assert_eq!(KadPacket::parse(&plain.to_datagram()).unwrap(), plain);
    assert_eq!(net.nodes[0].stats.buddy.refreshes_sent, 1);
    assert!(net.nodes[0]
        .refresh_buddy(net.addrs[5], Vec::new(), later + 1)
        .is_none());

    // An offer nobody asked for, or for someone else: ignored.
    let stray = KadPacket::FindBuddyRes {
        buddy_id: target,
        user_hash: UInt128::new(1),
        tcp_port: 1,
        connect_options: None,
    };
    let out = net.nodes[0].handle(net.addrs[9], &stray.to_datagram(), net.now);
    assert!(out.events.is_empty());
    // A firewalled node does not offer.
    let req = KadPacket::FindBuddyReq {
        block: Vec::new(),
        buddy_id: UInt128::new(5),
        user_hash: UInt128::new(6),
        tcp_port: 7,
        connect_options: None,
    };
    let out = net.nodes[0].handle(net.addrs[9], &req.to_datagram(), net.now);
    assert!(out.send.is_empty() && out.events.is_empty());

    // The counters (`CBuddyStats`): our search, its requests and the one
    // offer for our ID (not the stray); the request we refused,
    // firewalled; the one node 5 answered; node 6 refused all, serving.
    let b = &net.nodes[0].stats.buddy;
    assert_eq!((b.searches, b.offers_received), (1, 1));
    assert!(b.requests_sent >= 2, "{b:?}");
    assert_eq!((b.requests_received, b.requests_refused_firewalled), (1, 1));
    // Connected and firewalled with no buddy: every second of it needed
    // one, and went without.
    assert!(
        b.needed_secs > 0 && b.without_buddy_secs == b.needed_secs,
        "{b:?}"
    );
    let b5 = &net.nodes[5].stats.buddy;
    assert_eq!((b5.requests_received, b5.requests_offered), (1, 1));
    let b6 = &net.nodes[6].stats.buddy;
    assert_eq!(b6.requests_offered, 0);
    assert_eq!(b6.requests_refused_full, b6.requests_received);
    // An open node does not need a buddy.
    assert_eq!(net.nodes[1].stats.buddy.needed_secs, 0);

    // A node 5 serves, or offered to, holds its address: another node
    // there is refused, the same one asking again is offered
    // (`EIncomingBuddy::SameIP`, aMule-org #2457).
    let at = net.addrs[9];
    net.nodes[5].buddy_ips = vec![(*at.ip(), Md4Hash([0x44; 16]), false)];
    let req = |hash: u8| KadPacket::FindBuddyReq {
        block: Vec::new(),
        buddy_id: UInt128::new(5),
        user_hash: UInt128::from_be_bytes([hash; 16]),
        tcp_port: 7,
        connect_options: None,
    };
    let out = net.nodes[5].handle(at, &req(0x55).to_datagram(), net.now);
    assert!(out.send.is_empty() && out.events.is_empty());
    assert_eq!(net.nodes[5].stats.buddy.requests_refused_same_ip, 1);
    let out = net.nodes[5].handle(at, &req(0x44).to_datagram(), net.now);
    assert_eq!(out.send.len(), 1);
    assert_eq!(net.nodes[5].stats.buddy.requests_offered, 2);
    // One declaring a NAT-T transport is counted as such (`requestsNatT`).
    assert_eq!(net.nodes[5].stats.buddy.requests_natt, 0);
    let natt = KadPacket::FindBuddyReq {
        block: Vec::new(),
        buddy_id: UInt128::new(5),
        user_hash: UInt128::from_be_bytes([0x44; 16]),
        tcp_port: 7,
        connect_options: Some(0x80),
    };
    net.now += 600;
    net.nodes[5].handle(at, &natt.to_datagram(), net.now);
    assert_eq!(net.nodes[5].stats.buddy.requests_natt, 1);
    // aMule-org #2608: with the open slots taken, only a request declaring
    // a NAT-T transport is offered one.
    net.nodes[5].buddy_open_slots_full = true;
    net.now += 600;
    let full = net.nodes[5].stats.buddy.requests_refused_full;
    let out = net.nodes[5].handle(at, &req(0x44).to_datagram(), net.now);
    assert!(out.send.is_empty());
    assert_eq!(net.nodes[5].stats.buddy.requests_refused_full, full + 1);
    net.now += 600;
    let offered = net.nodes[5].stats.buddy.requests_offered;
    let out = net.nodes[5].handle(at, &natt.to_datagram(), net.now);
    assert_eq!(out.send.len(), 1);
    assert_eq!(net.nodes[5].stats.buddy.requests_offered, offered + 1);
}

/// `KADEMLIA_CALLBACK_REQ` with the requester's fields (aMule-org #2952):
/// 55 bytes, a zero slot after the legacy 34; a partial extension or an
/// all-zero hash reads as the legacy request.
#[test]
fn a_callback_request_carries_the_requester() {
    use ed2k_types::kad::CallbackRequester;
    let r = CallbackRequester::new(0x07, Md4Hash([0x5A; 16]));
    let req = KadPacket::CallbackReq {
        buddy_id: UInt128::new(1),
        file: UInt128::new(2),
        tcp_port: 4662,
        requester: r,
    };
    let d = req.to_datagram();
    assert_eq!(d.len(), 2 + 55);
    assert_eq!(&d[2 + 34..2 + 38], &[0; 4]);
    assert_eq!(KadPacket::parse(&d).unwrap(), req);
    let legacy = |d: &[u8]| match KadPacket::parse(d).unwrap() {
        KadPacket::CallbackReq { requester, .. } => requester,
        _ => panic!(),
    };
    assert_eq!(legacy(&d[..2 + 50]), None);
    let mut zero = d.clone();
    zero[2 + 39..].fill(0);
    assert_eq!(legacy(&zero), None);
}

/// `KADEMLIA_CALLBACK_REQ` reaches the application with the asker's
/// address and TCP port.
#[test]
fn callback_requests_reach_the_application() {
    let mut rng = StdRng::seed_from_u64(78);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let req = KadPacket::CallbackReq {
        buddy_id: UInt128::new(99),
        file: UInt128::from_be_bytes([7; 16]),
        tcp_port: 4711,
        requester: None,
    };
    let out = net.nodes[0].handle(net.addrs[1], &req.to_datagram(), 1000);
    // (The first packet also says Kad is connected.)
    let events: Vec<Event> = out
        .events
        .into_iter()
        .filter(|e| *e != Event::Connected)
        .collect();
    assert_eq!(
        events,
        vec![Event::CallbackRequest {
            buddy_id: UInt128::new(99),
            file: Md4Hash([7; 16]),
            from: SocketAddrV4::new(*net.addrs[1].ip(), 4711),
            requester: None,
        }]
    );
    // The most from one IP in a minute (`callbackRequestsPerClient`).
    // Sixteen at once pass (one for each buddy we may serve,
    // aMule-org #2457); the seventeenth is over the flood limit, counted
    // either way.
    for i in 0..15 {
        let out = net.nodes[0].handle(net.addrs[1], &req.to_datagram(), 1000);
        assert_eq!(out.events.len(), 1, "{i}");
    }
    let out = net.nodes[0].handle(net.addrs[1], &req.to_datagram(), 1000);
    assert!(out.events.is_empty());
    assert_eq!(net.nodes[0].stats.buddy.callback_requests_peak, 17);
    assert_eq!(net.nodes[0].stats.buddy.callbacks_rate_limited, 1);
    // Buddy requests: two a minute; the third is not handled.
    let find = KadPacket::FindBuddyReq {
        block: Vec::new(),
        buddy_id: UInt128::new(5),
        user_hash: UInt128::new(6),
        tcp_port: 7,
        connect_options: None,
    };
    for t in 1020..1023 {
        net.nodes[0].handle(net.addrs[1], &find.to_datagram(), t);
    }
    let b = &net.nodes[0].stats.buddy;
    assert_eq!((b.requests_received, b.requests_rate_limited), (2, 1));
    net.nodes[0].handle(net.addrs[1], &req.to_datagram(), 1070);
    assert_eq!(
        net.nodes[0].stats.buddy.callback_requests_peak, 17,
        "a new minute keeps the peak"
    );
}

/// The source storer (aMule-org #2542, #2543): a publisher's own
/// `TAG_SOURCEIP` is dropped (also one named "\xFE\0", which aMule reads
/// as it), the address stored being the packet's; a known tag sent twice is
/// kept once. A result with two source IPs is skipped by a searcher.
#[test]
fn a_source_publish_keeps_one_of_each_tag_and_our_ip() {
    use crate::packets::SizedTag;
    use crate::search::source_result;
    use ed2k_types::tags::kad as t;
    let mut rng = StdRng::seed_from_u64(23);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    // Our own ID: as close as a publish can be.
    let file = ids[0];
    let named =
        |n: &[u8], v: u64| SizedTag::new(Tag::new(TagName::Str(n.to_vec()), TagValue::int(v)));
    let mut spoof_name = t::SOURCEIP.to_vec();
    spoof_name.push(0);
    let tags = vec![
        named(t::SOURCETYPE, 1),
        named(t::SOURCEPORT, 4662),
        named(t::SOURCEIP, 0x0102_0304),
        named(&spoof_name, 0x0102_0304),
        named(t::ENCRYPTION, 3),
        named(t::ENCRYPTION, 3),
        named(t::FILESIZE, 1000),
    ];
    let req = KadPacket::PublishSourceReq {
        file,
        source: ids[1],
        tags,
    };
    let to = net.nodes[0].config().kad_id;
    let d = net.nodes[1].send_to_test(&req, net.addrs[0], 9, Some(to), net.now);
    net.nodes[0].handle(net.addrs[1], &d.bytes, net.now);
    let found = net.nodes[0].index.source_results(file, 0, 0, net.now);
    assert_eq!(found.len(), 1, "stored");
    let tags = &found[0].tags;
    let count = |n: &[u8]| {
        tags.iter()
            .filter(|x| x.name.as_bytes().starts_with(n))
            .count()
    };
    assert_eq!(count(t::SOURCEIP), 1, "{tags:?}");
    assert_eq!(count(t::ENCRYPTION), 1, "{tags:?}");
    let r = source_result(UInt128::new(1), tags).unwrap();
    assert_eq!(r.ip, *net.addrs[1].ip(), "the packet's address");
    let mut twice = tags.clone();
    twice.push(Tag::new(
        TagName::Str(t::SOURCEIP.to_vec()),
        TagValue::int(0x0102_0304),
    ));
    assert!(source_result(UInt128::new(1), &twice).is_none());
}

/// A type 7 source publish is stored only with a valid receiver key
/// (aMule-org #2540).
#[test]
fn a_type_7_publish_needs_a_receiver_key() {
    use crate::node::ipv6_only_source_publish_tags;
    use crate::packets::SizedTag;
    let mut rng = StdRng::seed_from_u64(29);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let (a, b) = (net.addrs[0], net.addrs[1]);
    let file = ids[0];
    let mut tags: Vec<SizedTag> = ipv6_only_source_publish_tags(4662, 3)
        .into_iter()
        .map(SizedTag::new)
        .collect();
    tags.push(SizedTag::new(crate::node::ipv6_tag(
        "2a00:1::5".parse().unwrap(),
    )));
    let req = KadPacket::PublishSourceReq {
        file,
        source: ids[1],
        tags,
    };
    let d = net.nodes[1].send_to_test(&req, a, 9, Some(ids[0]), net.now);
    net.nodes[0].handle(b, &d.bytes, net.now);
    assert!(net.nodes[0]
        .index
        .source_results(file, 0, 0, net.now)
        .is_empty());
    let key = UdpKey::new(
        net.nodes[0].verify_key(u32::from(*b.ip())),
        net.nodes[1].public_ip(),
    );
    let d = net.nodes[1].packet_for_test(&req, a, 9, Some(ids[0]), key, net.now);
    net.nodes[0].handle(b, &d.bytes, net.now);
    assert_eq!(
        net.nodes[0].index.source_results(file, 0, 0, net.now).len(),
        1
    );
}

/// A firewalled source published through its buddy (`TAG_SOURCETYPE` 3,
/// `TAG_SERVERIP`/`PORT`, `TAG_BUDDYHASH`) reads back as published: the
/// buddy's IP in network order, the ID in aMule's layout though written
/// in eMule's.
#[test]
fn buddy_sources_round_trip() {
    use crate::node::buddy_source_publish_tags;
    use crate::search::{buddy_id_other_layout, source_result};
    use ed2k_types::tags::kad as t;
    let buddy = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672);
    let id = UInt128::from_be_bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    let tags = buddy_source_publish_tags(1000, 4662, 3, buddy, id);
    let ip_tag = tags.iter().find(|x| x.name.is(t::SERVERIP)).unwrap();
    assert_eq!(
        ip_tag.as_int(),
        Some(u64::from(u32::from_le_bytes([198, 51, 100, 7])))
    );
    let hash = tags.iter().find(|x| x.name.is(t::BUDDYHASH)).unwrap();
    assert_eq!(
        hash.value,
        TagValue::String("0403020108070605 0C0B0A09100F0E0D".replace(' ', ""))
    );
    // As an index answers it: the sender's IP added.
    let mut answered = tags.clone();
    answered.push(Tag::new(
        TagName::Str(t::SOURCEIP.to_vec()),
        TagValue::int(u64::from(u32::from(Ipv4Addr::new(192, 0, 2, 50)))),
    ));
    let r = source_result(UInt128::new(77), &answered).unwrap();
    assert_eq!(r.source_type, 3);
    assert_eq!((r.buddy_ip, r.buddy_port), (*buddy.ip(), 4672));
    assert_eq!(r.buddy_id, Some(id));
    assert_eq!((r.ip, r.tcp_port), (Ipv4Addr::new(192, 0, 2, 50), 4662));
    // Large files are type 5; a lower-case hash reads too.
    assert!(matches!(
        buddy_source_publish_tags(5 << 30, 1, 0, buddy, id)[0].value,
        TagValue::U8(5)
    ));
    let mut lower = answered.clone();
    let i = lower.iter().position(|x| x.name.is(t::BUDDYHASH)).unwrap();
    lower[i].value = TagValue::String(
        buddy_id_other_layout(id)
            .to_be_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    );
    assert_eq!(
        source_result(UInt128::new(77), &lower).unwrap().buddy_id,
        Some(id)
    );
}

/// A source search with only one node known, that node close to the
/// target: it answers the lookup with nothing closer, and is then asked
/// for sources (`JumpStart` -> `StorePacket`).
#[test]
fn a_lone_close_node_is_asked_for_sources() {
    let mut rng = StdRng::seed_from_u64(81);
    let file = Md4Hash([0x5A; 16]);
    let target = UInt128::from_be_bytes(file.0);
    let ids = [UInt128::new(rng.gen()), target ^ UInt128::new(3)];
    let mut net = Net::new(&ids, &mut rng);
    let a1 = net.addrs[1];
    let mut v = true;
    net.nodes[0].routing.add(
        ids[1],
        u32::from(*a1.ip()),
        a1.port(),
        4662,
        9,
        UdpKey::default(),
        &mut v,
        false,
        false,
        1000,
    );
    let (_, out) = net.nodes[0].search_sources(file, 1000, net.now).unwrap();
    net.post(0, out);
    net.deliver();
    net.run(10);
    assert!(
        net.requests
            .iter()
            .any(|(to, p, _)| *to == 1 && matches!(p, KadPacket::SearchSourceReq { .. })),
        "{:?}",
        net.requests
    );
}

/// A round of the UDP firewall test in the node: on connecting it looks up
/// a random target; the nodes named in the answers that it does not know go
/// to the tester, which (the external port settled) has one asked over TCP;
/// that node's `KADEMLIA2_FIREWALLUDP` (`answer_udp_check`) to our port
/// says open. A test that ends without it counts as failed.
#[test]
fn a_udp_firewall_round() {
    let mut rng = StdRng::seed_from_u64(91);
    let ids: Vec<UInt128> = (0..4).map(|_| UInt128::new(rng.gen())).collect();
    let mut net = Net::new(&ids, &mut rng);
    let link = |net: &mut Net, i: usize, j: usize| {
        let a = net.addrs[j];
        let mut v = true;
        net.nodes[i].routing.add(
            ids[j],
            u32::from(*a.ip()),
            a.port(),
            4662,
            8,
            UdpKey::default(),
            &mut v,
            false,
            false,
            1000,
        );
    };
    // Node 0 knows node 1 only; node 1 knows 2 and 3.
    link(&mut net, 0, 1);
    link(&mut net, 1, 2);
    link(&mut net, 1, 3);
    // Contacts it has had for a while (type 2): those it hands out.
    for j in [2, 3] {
        net.nodes[1].routing.get_mut(ids[j]).unwrap().kind = 2;
    }
    // Our external port, as two nodes saw it.
    net.nodes[0].extern_port.answer(4672, 1, 0);
    net.nodes[0].extern_port.answer(4672, 2, 0);
    assert!(!net.nodes[0].extern_port.finding(false));
    // The first packet: connected; the lookup goes to node 1.
    let out = net.nodes[0].handle(net.addrs[1], &KadPacket::Ping.to_datagram(), net.now);
    let reqs: Vec<_> = out
        .send
        .iter()
        .filter(|d| d.to == net.addrs[1])
        .filter(|d| {
            matches!(
                read_as(&net.nodes[1], net.addrs[0], &d.bytes),
                KadPacket::Req { .. }
            )
        })
        .cloned()
        .collect();
    assert_eq!(reqs.len(), 1, "the lookup asks node 1");
    net.post(0, reqs);
    let events = net.deliver();
    let checks: Vec<SocketAddrV4> = events
        .iter()
        .filter_map(|(i, e)| match e {
            Event::UdpFirewallCheck { tcp } if *i == 0 => Some(*tcp),
            _ => None,
        })
        .collect();
    assert_eq!(checks.len(), 2, "{events:?}");
    // Neither went into node 0's routing table.
    assert!(net.nodes[0].routing.get(ids[2]).is_none());
    let tested = checks[0];
    let n = net
        .addrs
        .iter()
        .position(|a| a.ip() == tested.ip())
        .unwrap();
    assert!(n == 2 || n == 3);
    assert!(!net.nodes[0].udp_firewall.peek().1, "not verified yet");
    let now = net.now;
    let snap = crate::driver::snapshot(&mut net.nodes[0], now);
    assert!(!snap.udp_firewalled, "open until a test says otherwise");
    // The TCP half: node 0 asks with its ports and key; node n answers.
    let (internal, external, key) = net.nodes[0].udp_check_request(*tested.ip());
    assert_eq!((internal, external), (4672, 4672));
    let from0 = *net.addrs[0].ip();
    let answer = net.nodes[n].answer_udp_check(from0, internal, external, key, false, net.now);
    assert_eq!(answer.len(), 1, "one port: one packet");
    net.post(n, answer);
    let events = net.deliver();
    assert!(
        events.contains(&(0, Event::UdpFirewalled(false))),
        "{events:?}"
    );
    assert_eq!(
        net.nodes[0].udp_firewall.peek(),
        (false, true),
        "open, verified"
    );
    assert!(!net.nodes[0].udp_firewalled(net.now));
    let now = net.now;
    let snap = crate::driver::snapshot(&mut net.nodes[0], now);
    assert_eq!((snap.udp_firewalled, snap.udp_verified), (false, true));

    // A node that knows us (a transfer with us, say) answers with an
    // error: proves nothing.
    let key1 = net.nodes[0].udp_check_request(*net.addrs[1].ip()).2;
    let answer = net.nodes[1].answer_udp_check(from0, 4672, 0, key1, true, net.now);
    assert_eq!(
        read_as(&net.nodes[0], net.addrs[1], &answer[0].bytes),
        KadPacket::FirewallUdp {
            error: 1,
            incoming_port: 4672
        }
    );
}

/// The UDP firewall round's lookup waits for a verified contact to ask: a
/// bootstrap's first packet comes before one, and the next packet starts it
/// (aMule-org #2983), not the hourly recheck.
#[test]
fn the_udp_firewall_lookup_waits_for_a_contact() {
    let mut rng = StdRng::seed_from_u64(92);
    let ids: Vec<UInt128> = (0..2).map(|_| UInt128::new(rng.gen())).collect();
    let mut net = Net::new(&ids, &mut rng);
    let lookups = |net: &Net, out: &crate::node::Output| {
        out.send
            .iter()
            .filter(|d| d.to == net.addrs[1])
            .filter(|d| {
                matches!(
                    read_as(&net.nodes[1], net.addrs[0], &d.bytes),
                    KadPacket::Req { .. }
                )
            })
            .count()
    };
    let out = net.nodes[0].handle(net.addrs[1], &KadPacket::Ping.to_datagram(), net.now);
    assert_eq!(lookups(&net, &out), 0, "nobody to ask yet");
    assert!(net.nodes[0].udp_firewall.wants_search());
    let a = net.addrs[1];
    let mut v = true;
    net.nodes[0].routing.add(
        ids[1],
        u32::from(*a.ip()),
        a.port(),
        4662,
        8,
        UdpKey::default(),
        &mut v,
        false,
        false,
        1000,
    );
    let out = net.nodes[0].handle(net.addrs[1], &KadPacket::Ping.to_datagram(), net.now);
    assert_eq!(lookups(&net, &out), 1, "the next packet starts it");
    assert!(!net.nodes[0].udp_firewall.wants_search());
}

/// `DirectCallbackAvailable` / `NeedsBuddy`: TCP-firewalled, but the UDP
/// test says open: sources go out as type 6, and no buddy is looked for.
#[test]
fn udp_open_means_direct_callbacks_and_no_buddy() {
    // A TCP-firewalled node, connected, five minutes on.
    let node = |seed: u64| {
        let mut rng = StdRng::seed_from_u64(seed);
        let ids: Vec<UInt128> = (0..2).map(|_| UInt128::new(rng.gen())).collect();
        let mut net = Net::new(&ids, &mut rng);
        let mut c = net.nodes[0].config().clone();
        c.tcp_firewalled = true;
        net.nodes[0] = Kad::new(c, net.now);
        net.nodes[0].handle(net.addrs[1], &KadPacket::Ping.to_datagram(), net.now);
        (net, ids)
    };
    let (mut plain, _) = node(95);
    let later = plain.now + 400;
    assert_eq!(plain.nodes[0].direct_callback(later), None);
    assert!(
        plain.nodes[0].buddy_search(false, true, later).is_some(),
        "needs a buddy"
    );

    let (mut net, ids) = node(96);
    let t = &mut net.nodes[0].udp_firewall;
    t.add_possible(Contact::new(
        ids[1],
        u32::from(*net.addrs[1].ip()),
        4672,
        4662,
        8,
        UdpKey::default(),
        false,
        0,
    ));
    let c = t.next_client(true, |_| false, |_| false).unwrap();
    t.result(true, false, c.ip, 4672, 4672, later);
    assert_eq!(net.nodes[0].direct_callback(later), Some(Some(4672)));
    assert!(
        net.nodes[0].buddy_search(false, true, later).is_none(),
        "no buddy needed"
    );
}

/// A type 6 publish reads back as a source with its UDP port and the
/// direct callback bit.
#[test]
fn direct_callback_sources_round_trip() {
    use crate::node::direct_callback_source_publish_tags;
    use crate::search::source_result;
    use ed2k_types::tags::kad as t;
    let mut tags = direct_callback_source_publish_tags(4662, Some(4672), 0x03);
    tags.push(Tag::new(
        TagName::Str(t::SOURCEIP.to_vec()),
        TagValue::int(u64::from(u32::from(Ipv4Addr::new(192, 0, 2, 50)))),
    ));
    let r = source_result(UInt128::new(5), &tags).unwrap();
    assert_eq!(
        (r.source_type, r.tcp_port, r.udp_port, r.crypt_options),
        (6, 4662, 4672, 0x0B)
    );
}

/// The IP filter (`CIPFilter::IsFiltered` in `CRoutingZone::Add` and the
/// `KADEMLIA2_RES` handler): a blocked address is not taken into the
/// routing table, whether added directly or named in a lookup's answer.
#[test]
fn the_ip_filter_keeps_contacts_out() {
    use crate::routing::AddressCheck;
    let mut rng = StdRng::seed_from_u64(97);
    let ids: Vec<UInt128> = (0..4).map(|_| UInt128::new(rng.gen())).collect();
    let mut net = Net::new(&ids, &mut rng);
    let blocked = u32::from(*net.addrs[2].ip());
    net.nodes[0].routing.ip_filter =
        Some(AddressCheck(std::sync::Arc::new(move |ip| ip == blocked)));
    let add = |net: &mut Net, i: usize, j: usize| {
        let a = net.addrs[j];
        let mut v = true;
        net.nodes[i].routing.add(
            ids[j],
            u32::from(*a.ip()),
            a.port(),
            4662,
            8,
            UdpKey::default(),
            &mut v,
            false,
            false,
            1000,
        )
    };
    assert!(!add(&mut net, 0, 2), "blocked");
    assert!(add(&mut net, 0, 1));
    // Node 1 knows 2 and 3, and hands them out.
    add(&mut net, 1, 2);
    add(&mut net, 1, 3);
    for j in [2, 3] {
        net.nodes[1].routing.get_mut(ids[j]).unwrap().kind = 2;
    }
    let (_, out) = net.nodes[0].find_node(ids[3], false, net.now).unwrap();
    net.post(0, out);
    net.run(5);
    assert!(
        net.nodes[0].routing.get(ids[2]).is_none(),
        "named in an answer, still kept out"
    );
    assert!(net.nodes[0].routing.get(ids[3]).is_some());
}

/// Each of the seven requests aMule counts (`AddKadReceiverKeyObservation`)
/// is counted valid when it carries the verify key we gave its sender, else
/// missing; other packets are not counted.
#[test]
fn receiver_keys_are_counted_per_request() {
    use crate::node::{ReceiverKeyCount, ReceiverKeyHandler as H};
    let mut rng = StdRng::seed_from_u64(11);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let (a, b) = (net.addrs[0], net.addrs[1]);
    // The key node 0 gives node 1 (as its answers to node 1 carry it).
    let key = UdpKey::new(
        net.nodes[0].verify_key(u32::from(*b.ip())),
        net.nodes[1].public_ip(),
    );
    // A hello is not counted.
    let hello = KadPacket::HelloReq(Hello {
        id: ids[1],
        tcp_port: 4662,
        version: 9,
        udp_port: None,
        misc_options: 0,
    });
    let d = net.nodes[1].packet_for_test(&hello, a, 9, Some(ids[0]), key, net.now);
    net.nodes[0].handle(b, &d.bytes, net.now);
    assert_eq!(net.nodes[0].stats.packets_in, 1);
    assert_eq!(
        net.nodes[0].stats.receiver_keys,
        [ReceiverKeyCount::default(); H::COUNT]
    );

    let buddy = KadPacket::FindBuddyReq {
        block: Vec::new(),
        buddy_id: UInt128::new(1),
        user_hash: UInt128::new(2),
        tcp_port: 4662,
        connect_options: None,
    };
    // Keyed with node 0's key: valid.
    let d = net.nodes[1].packet_for_test(&buddy, a, 9, Some(ids[0]), key, net.now);
    net.nodes[0].handle(b, &d.bytes, net.now);
    // Plain: missing; so is a callback request.
    net.nodes[0].handle(b, &buddy.to_datagram(), net.now);
    let callback = KadPacket::CallbackReq {
        buddy_id: UInt128::new(1),
        file: UInt128::new(3),
        tcp_port: 4662,
        requester: None,
    };
    net.nodes[0].handle(b, &callback.to_datagram(), net.now);
    let k = &net.nodes[0].stats.receiver_keys;
    assert_eq!(
        k[H::FindBuddy as usize],
        ReceiverKeyCount {
            valid: 1,
            missing: 1
        }
    );
    assert_eq!(
        k[H::Callback as usize],
        ReceiverKeyCount {
            valid: 0,
            missing: 1
        }
    );
    assert_eq!(k.iter().map(|c| c.valid + c.missing).sum::<u64>(), 3);
}

/// What Kad costs, as aMule counts it: a packet sent by its payload, a
/// packet received by the datagram's size, and what obfuscation added.
#[test]
fn kad_counts_its_overhead() {
    let mut rng = StdRng::seed_from_u64(11);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let hello = KadPacket::HelloReq(Hello {
        id: ids[1],
        tcp_port: 4662,
        version: 9,
        udp_port: None,
        misc_options: 0,
    });
    let plain = hello.to_datagram().len() as u64;
    let d = net.nodes[1].send_to_test(&hello, net.addrs[0], 9, Some(ids[0]), net.now);
    let wire = d.bytes.len() as u64;
    assert!(wire > plain, "obfuscated");
    let o = net.nodes[1].stats.overhead;
    assert_eq!(
        (o.sent, o.sent_packets, o.crypt_sent),
        (plain - 2, 1, wire - plain)
    );
    let (from, now) = (net.addrs[1], net.now);
    let out = net.nodes[0].handle(from, &d.bytes, now);
    let o = net.nodes[0].stats.overhead;
    assert_eq!(
        (o.received, o.received_packets, o.crypt_received),
        (wire, 1, wire - plain)
    );
    // Node 0 answered, and counted that.
    assert_eq!(o.sent_packets, out.send.len() as u64);
    assert!(o.sent_packets >= 1);
}

/// `RefreshServedBuddy` (aMule-org #2457): a node we serve repeats its
/// `0x51` keyed, so its IP is proven: handed to the application with its
/// Kad port and transports, not answered and not counted as a request.
/// Plain, or from a node we only offered to, it is a request again.
#[test]
fn a_served_node_refreshes_its_buddy_request() {
    let mut rng = StdRng::seed_from_u64(29);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let (a, b) = (net.addrs[0], net.addrs[1]);
    let key = UdpKey::new(
        net.nodes[0].verify_key(u32::from(*b.ip())),
        net.nodes[1].public_ip(),
    );
    let hash = Md4Hash([0x44; 16]);
    let req = KadPacket::FindBuddyReq {
        block: Vec::new(),
        buddy_id: UInt128::new(1),
        user_hash: UInt128::from_be_bytes(hash.0),
        tcp_port: 4662,
        connect_options: Some(0x43),
    };
    net.nodes[0].serving_buddy = true;
    net.nodes[0].buddy_ips = vec![(*b.ip(), hash, true)];
    let keyed = net.nodes[1].packet_for_test(&req, a, 9, Some(ids[0]), key, net.now);
    let out = net.nodes[0].handle(b, &keyed.bytes, net.now);
    assert!(out.send.is_empty());
    let events: Vec<_> = out
        .events
        .into_iter()
        .filter(|e| !matches!(e, Event::Connected))
        .collect();
    assert_eq!(
        events,
        [Event::BuddyRefresh {
            user_hash: hash,
            kad: b,
            transports: 0x40,
            block: Vec::new(),
        }]
    );
    assert_eq!(net.nodes[0].stats.buddy.requests_received, 0);
    // Plain: a request again.
    let out = net.nodes[0].handle(b, &req.to_datagram(), net.now);
    assert!(!out
        .events
        .iter()
        .any(|e| matches!(e, Event::BuddyRefresh { .. })));
    assert_eq!(net.nodes[0].stats.buddy.requests_received, 1);
    // Only offered to: a request again.
    net.nodes[0].buddy_ips = vec![(*b.ip(), hash, false)];
    net.now += 600;
    let keyed = net.nodes[1].packet_for_test(&req, a, 9, Some(ids[0]), key, net.now);
    let out = net.nodes[0].handle(b, &keyed.bytes, net.now);
    assert!(!out
        .events
        .iter()
        .any(|e| matches!(e, Event::BuddyRefresh { .. })));
    assert_eq!(net.nodes[0].stats.buddy.requests_received, 2);
}

/// A node flooding us with packets keyed with our verify key (`MassiveFlood`)
/// is banned, and the application told, so the whole client bans it.
#[test]
fn a_flooding_node_is_banned_and_told() {
    let mut rng = StdRng::seed_from_u64(13);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let (a, b) = (net.addrs[0], net.addrs[1]);
    let key = UdpKey::new(
        net.nodes[0].verify_key(u32::from(*b.ip())),
        net.nodes[1].public_ip(),
    );
    let mut banned = Vec::new();
    for _ in 0..12 {
        let d = net.nodes[1].packet_for_test(&KadPacket::Ping, a, 9, Some(ids[0]), key, net.now);
        let out = net.nodes[0].handle(b, &d.bytes, net.now);
        banned.extend(
            out.events
                .into_iter()
                .filter(|e| matches!(e, Event::Banned(_))),
        );
    }
    assert_eq!(banned, vec![Event::Banned(*b.ip())]);
    assert_eq!(net.nodes[0].stats.bans, 1);
}

/// `ProcessFirewalledRequest`: a Kad 1 check (a node before version 7) is
/// answered with its IP and handed to the application, which connects
/// back and has Kad ack over UDP (`KADEMLIA_FIREWALLED_ACK_RES`, plain).
#[test]
fn kad_1_firewall_checks_are_answered() {
    let mut rng = StdRng::seed_from_u64(17);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let (a, b) = (net.addrs[0], net.addrs[1]);
    let req = KadPacket::FirewalledReq { tcp_port: 4711 };
    let now = net.now;
    let out = net.nodes[0].handle(b, &req.to_datagram(), now);
    let events: Vec<_> = out
        .events
        .into_iter()
        .filter(|e| *e != Event::Connected)
        .collect();
    assert_eq!(
        events,
        [Event::FirewallCheck {
            tcp: SocketAddrV4::new(*b.ip(), 4711),
            user_hash: Md4Hash::default(),
            connect_options: 0,
            udp: b,
        }]
    );
    let res: Vec<_> = out
        .send
        .iter()
        .filter(|d| d.to == b)
        .map(|d| read_as(&net.nodes[1], a, &d.bytes))
        .collect();
    assert_eq!(
        res,
        [KadPacket::FirewalledRes {
            ip: u32::from(*b.ip())
        }]
    );
    let ack = net.nodes[0].firewalled_ack(b, now);
    assert_eq!(ack.to, b);
    assert_eq!(
        KadPacket::parse(&ack.bytes).unwrap(),
        KadPacket::FirewalledAckRes
    );
    // A TCP-firewalled node does not check others.
    let mut cfg = net.nodes[0].config().clone();
    cfg.tcp_firewalled = true;
    let mut closed = Kad::new(cfg, now);
    let out = closed.handle(b, &req.to_datagram(), now);
    assert!(!out
        .events
        .iter()
        .any(|e| matches!(e, Event::FirewallCheck { .. })));
    // A Kad 2 check without our receiver key is dropped (aMule-org #2536):
    // it would have us dial whatever address it claims to come from.
    let plain2 = KadPacket::Firewalled2Req {
        tcp_port: 4711,
        user_hash: UInt128::new(1),
        connect_options: 3,
    };
    let out = net.nodes[0].handle(b, &plain2.to_datagram(), now);
    assert!(out.send.iter().all(|d| d.to != b) || out.send.is_empty());
    assert!(!out
        .events
        .iter()
        .any(|e| matches!(e, Event::FirewallCheck { .. })));
}

/// `HasLostConnection`: nothing heard for `DISCONNECT_DELAY` after having
/// had contact is told once; new contact makes it tellable again.
#[test]
fn a_lost_connection_is_told_once() {
    use crate::node::DISCONNECT_DELAY;
    let mut rng = StdRng::seed_from_u64(19);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let b = net.addrs[1];
    let lost = |out: &crate::node::Output| out.events.contains(&Event::LostConnection);
    // Never connected: nothing to lose.
    let t0 = net.now;
    assert!(!lost(&net.nodes[0].tick(t0 + DISCONNECT_DELAY + 1)));
    net.nodes[0].handle(b, &KadPacket::Ping.to_datagram(), t0);
    assert!(net.nodes[0].is_connected(t0));
    assert!(!lost(&net.nodes[0].tick(t0 + DISCONNECT_DELAY - 1)));
    assert!(lost(&net.nodes[0].tick(t0 + DISCONNECT_DELAY)));
    assert!(!net.nodes[0].is_connected(t0 + DISCONNECT_DELAY));
    assert!(!lost(&net.nodes[0].tick(t0 + DISCONNECT_DELAY + 60)));
    // Contact again, then lost again.
    let t1 = t0 + DISCONNECT_DELAY + 120;
    net.nodes[0].handle(b, &KadPacket::Ping.to_datagram(), t1);
    assert!(lost(&net.nodes[0].tick(t1 + DISCONNECT_DELAY)));
}

/// `StopSearch`: a stopped keyword lookup is gone at once; it asks no one
/// more and tells no end.
#[test]
fn a_stopped_search_ends_at_once() {
    let mut rng = StdRng::seed_from_u64(23);
    let ids = [UInt128::new(rng.gen()), UInt128::new(rng.gen())];
    let mut net = Net::new(&ids, &mut rng);
    let a = net.addrs[1];
    let mut v = true;
    net.nodes[0].routing.add(
        ids[1],
        u32::from(*a.ip()),
        a.port(),
        4662,
        8,
        UdpKey::default(),
        &mut v,
        false,
        false,
        1000,
    );
    let now = net.now;
    let (sid, _, _) = net.nodes[0]
        .search_keyword(&SearchParams::new("ubuntu iso"), now)
        .unwrap();
    assert_eq!(net.nodes[0].searches().count(), 1);
    assert!(net.nodes[0].stop_search(sid));
    assert!(!net.nodes[0].stop_search(sid), "stopped once");
    assert_eq!(net.nodes[0].searches().count(), 0);
    let events = net.run(60);
    assert!(!events
        .iter()
        .any(|(i, e)| *i == 0 && matches!(e, Event::SearchDone { search, .. } if *search == sid)));
}

/// `ProcessResultKeyword` with `KadProtocol10`: a result's AICH root is
/// taken from a node that may send it, when one hash alone is reported
/// by at least two publishers and a third of them (`SelectCandidate`);
/// otherwise, or from a node that may not, none.
#[test]
fn a_keyword_results_aich_root_is_a_checked_candidate() {
    let s = |n: &[u8], v: &str| Tag::new(TagName::Str(n.to_vec()), TagValue::String(v.into()));
    let i = |n: &[u8], v: u64| Tag::new(TagName::Str(n.to_vec()), TagValue::int(v));
    let h = UInt128::from_be_bytes([0xAB; 16]);
    let result_tag = |hashes: &[(u8, u8)]| {
        let mut b = vec![hashes.len() as u8];
        for &(pop, fill) in hashes {
            b.push(pop);
            b.extend_from_slice(&[fill; 20]);
        }
        Tag::new(
            TagName::Str(tag::KADAICHHASHRESULT.to_vec()),
            TagValue::Bsob(b),
        )
    };
    let run = |publishers: u64, hashes: &[(u8, u8)], from_ok: bool| {
        keyword_result(
            h,
            &[
                s(tag::FILENAME, "x.avi"),
                i(tag::FILESIZE, 700),
                i(tag::PUBLISHINFO, publishers << 16),
                result_tag(hashes),
            ],
            0,
            from_ok,
        )
        .unwrap()
        .aich
    };
    assert_eq!(run(4, &[(2, 9)], true), Some([9; 20]));
    assert_eq!(
        run(4, &[(2, 9)], false),
        None,
        "a node that may not send it"
    );
    assert_eq!(
        run(7, &[(2, 9)], true),
        Some([9; 20]),
        "7 / 2 is 3, as aMule divides"
    );
    assert_eq!(run(8, &[(2, 9)], true), None, "less than a third");
    assert_eq!(run(1, &[(1, 9)], true), None, "one publisher");
    assert_eq!(run(4, &[(2, 9), (2, 8)], true), None, "competing hashes");
    assert_eq!(run(0, &[(2, 9)], true), None, "no publisher count");
}

/// `AnsweringNodes` (aMule-org #2555): a keyword store is answered once per
/// packet of 50 files (at most three), so its answers are divided by its
/// packets before they are held against the ten nodes it wants; other
/// publishes count each answer.
#[test]
fn keyword_store_answers_count_nodes() {
    use crate::search::{Search, SearchKind};
    let files = |n: u128| {
        (0..n)
            .map(|i| (UInt128::new(i), Vec::new()))
            .collect::<Vec<_>>()
    };
    for (n, answers, nodes) in [
        (1, 7, 7),
        (50, 7, 7),
        (51, 14, 7),
        (150, 21, 7),
        (151, 21, 7),
    ] {
        let mut s = Search::new(
            1,
            SearchKind::StoreKeyword { files: files(n) },
            UInt128::new(1),
            0,
        );
        for _ in 0..answers {
            s.publish_answered();
        }
        assert_eq!(s.answering_nodes(), nodes, "{n} files");
    }
    let mut s = Search::new(
        1,
        SearchKind::StoreSource {
            tags: Vec::new(),
            size: 1,
            marked: false,
        },
        UInt128::new(1),
        0,
    );
    s.publish_answered();
    s.publish_answered();
    assert_eq!(s.answering_nodes(), 2);
}

/// eMuleAI's `ip6` tag: 32 hex characters each way; a type 7 source needs
/// it; a malformed one is no address.
#[test]
fn a_sources_ip6_tag_is_read_and_written() {
    use crate::search::source_result;
    use ed2k_codec::{Tag, TagName, TagValue};
    use ed2k_types::tags::kad as t;
    let a: std::net::Ipv6Addr = "2a00:1::5".parse().unwrap();
    let tag = crate::node::ipv6_tag(a);
    assert_eq!(
        tag.value,
        TagValue::String("2A000001000000000000000000000005".into())
    );
    let base = |ty: u8, ip6: Option<Tag>| {
        let mut v = vec![
            Tag::new(TagName::Str(t::SOURCETYPE.to_vec()), TagValue::U8(ty)),
            Tag::new(TagName::Str(t::SOURCEPORT.to_vec()), TagValue::U16(4662)),
        ];
        v.extend(ip6);
        v
    };
    let id = ed2k_types::UInt128::new(1);
    let r = source_result(id, &base(7, Some(tag.clone()))).unwrap();
    assert_eq!(r.ipv6, Some(a));
    assert!(source_result(id, &base(7, None)).is_none());
    let short = Tag::new(
        TagName::Str(t::IPV6.to_vec()),
        TagValue::String("2A00".into()),
    );
    assert_eq!(source_result(id, &base(3, Some(short))).unwrap().ipv6, None);
}

/// aMule-org #2749: while Kad uses an outside UDP port, a ping a minute
/// keeps the NAT's mapping; a pong with another port measures it again,
/// a ping every 15 s, and two agreeing answers move it.
#[test]
fn an_outside_port_is_kept_and_followed() {
    let mut rng = StdRng::seed_from_u64(92);
    let ids: Vec<UInt128> = (0..2).map(|_| UInt128::new(rng.gen())).collect();
    let mut net = Net::new(&ids, &mut rng);
    let t = net.now + 3600;
    let a = net.addrs[1];
    let mut v = true;
    net.nodes[0].routing.add(
        ids[1],
        u32::from(*a.ip()),
        a.port(),
        4662,
        8,
        UdpKey::default(),
        &mut v,
        false,
        false,
        t,
    );
    net.nodes[0].routing.get_mut(ids[1]).unwrap().kind = 2;
    let pings = |net: &Net, out: &crate::node::Output| {
        out.send
            .iter()
            .filter(|d| d.to == net.addrs[1])
            .filter(|d| {
                matches!(
                    read_as(&net.nodes[1], net.addrs[0], &d.bytes),
                    KadPacket::Ping
                )
            })
            .count()
    };
    net.nodes[0].extern_port.answer(30000, 1, t);
    net.nodes[0].extern_port.answer(30000, 2, t);
    // Not behind an outside port: no keepalive.
    net.nodes[0].udp_firewall.set_done(false);
    let out = net.nodes[0].tick(t);
    assert_eq!(pings(&net, &out), 0);
    net.nodes[0].udp_firewall.set_done(true);
    assert!(net.nodes[0].uses_outside_port());
    let out = net.nodes[0].tick(t + crate::node::EXTERN_KEEPALIVE);
    assert_eq!(pings(&net, &out), 1, "a ping a minute");
    let out = net.nodes[0].tick(t + crate::node::EXTERN_KEEPALIVE + 30);
    assert_eq!(pings(&net, &out), 0, "not more");
    // Its pong names another port: measured again, the old port kept.
    let pong = KadPacket::Pong { port: 31000 }.to_datagram();
    let at = t + crate::node::EXTERN_KEEPALIVE + 31;
    net.nodes[0].handle(net.addrs[1], &pong, at);
    assert!(net.nodes[0].extern_port.finding(false));
    assert_eq!(net.nodes[0].extern_port.get(), Some(30000));
    let out = net.nodes[0].tick(at + 15);
    assert_eq!(pings(&net, &out), 1, "measuring: every 15 s");
}

/// aMule-org #2700: the port our Kad rendezvous names is the outside port
/// Kad's nodes agree on; none before they do, nor when each saw another.
#[test]
fn the_port_for_peers_is_the_agreed_outside_port() {
    let mut rng = StdRng::seed_from_u64(93);
    let ids: Vec<UInt128> = (0..1).map(|_| UInt128::new(rng.gen())).collect();
    let mut net = Net::new(&ids, &mut rng);
    let t = net.now;
    let port = |net: &mut Net| crate::driver::snapshot(&mut net.nodes[0], t).peer_udp_port;
    assert_eq!(port(&mut net), None);
    net.nodes[0].extern_port.answer(30000, 1, t);
    assert_eq!(port(&mut net), None, "one answer");
    net.nodes[0].extern_port.answer(30000, 2, t);
    assert_eq!(port(&mut net), Some(30000));
    // A NAT that maps a port per destination: three different ports.
    let mut net = Net::new(&ids, &mut rng);
    for (i, p) in [30001u16, 30002, 30003].into_iter().enumerate() {
        net.nodes[0].extern_port.answer(p, i as u32 + 1, t);
    }
    assert_eq!(port(&mut net), None);
}
