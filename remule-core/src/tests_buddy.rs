// SPDX-License-Identifier: GPL-2.0-or-later
//! Kad buddies, the TCP side ([`crate::buddy`]).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use ed2k_codec::Packet;
use ed2k_peer::packets::{buddy_ping, buddy_pong, callback};
use ed2k_peer::{BuddyCallback, Hello, PeerPacket};
use ed2k_types::{Md4Hash, UInt128};

use crate::buddy::{other_layout, same_buddy_id, Buddies, ForUploader, PING_INTERVAL};

fn size(p: &Packet) -> u64 {
    p.payload.len() as u64 + 6
}
use crate::download_queue::{Action, ConnId, Report};

fn ours() -> Hello {
    Hello::amule(Md4Hash([0x11; 16]), 0x0100_000A, 4662, "remule")
}

fn wire(p: Packet) -> Packet {
    Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap()
}

fn sent(actions: &[Action]) -> Vec<PeerPacket> {
    actions
        .iter()
        .flat_map(|a| match a {
            Action::Send { packets, .. } => packets.clone(),
            _ => Vec::new(),
        })
        .map(|p| PeerPacket::parse(wire(p), Default::default()).unwrap())
        .collect()
}

/// The reports, but for the taken addresses Kad is told of
/// ([`all_reports`]).
fn reports(actions: &[Action]) -> Vec<Report> {
    all_reports(actions)
        .into_iter()
        .filter(|r| !matches!(r, Report::BuddyIpsTaken(_)))
        .collect()
}

fn all_reports(actions: &[Action]) -> Vec<Report> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Report(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn buddy_ids_match_in_either_layout() {
    let id = UInt128::from_be_bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    let emule = other_layout(id);
    assert_eq!(
        emule.to_be_bytes(),
        [4, 3, 2, 1, 8, 7, 6, 5, 12, 11, 10, 9, 16, 15, 14, 13]
    );
    assert_eq!(other_layout(emule), id);
    assert!(same_buddy_id(id, id) && same_buddy_id(emule, id));
    assert!(!same_buddy_id(UInt128::new(5), id));
}

/// We are firewalled: the first offer is taken (obfuscated when the node
/// supports it), hello, hello answer, the link is up; a ping every ten
/// minutes, a pong renews it; a callback for our buddy ID (either layout)
/// is for the upload side, another is not; silence ends it.
#[test]
fn our_buddy() {
    let t0 = Instant::now();
    let kad_id = UInt128::new(0x1234_5678);
    let our_buddy_id = UInt128::new(u128::MAX) ^ kad_id;
    let mut b = Buddies::new(ours());
    b.set_kad_id(Some(kad_id));
    let addr = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4662);
    let theirs = Md4Hash([0x22; 16]);
    let conn: ConnId = 7;
    let a = b.offer(addr, 4672, theirs, 0x03, conn, t0);
    assert!(matches!(
        &a[..],
        [Action::Connect { conn: c, addr: SocketAddr::V4(to), obfuscate_for: Some(h) }]
            if *c == conn && *to == addr && *h == theirs
    ));
    assert!(b.has_own() && b.owns(conn) && b.own_buddy().is_none());
    // A second offer meanwhile: not taken.
    assert!(b.offer(addr, 4672, theirs, 0, 8, t0).is_empty());

    assert!(matches!(
        sent(&b.connected(conn, t0))[..],
        [PeerPacket::Hello(_)]
    ));
    let answer = Hello::amule(theirs, 0x0700_A8C0, 4662, "buddy");
    let (a, cb) = b.packet(conn, wire(answer.to_hello_answer().unwrap()), t0);
    assert!(cb.is_empty());
    assert_eq!(
        reports(&a),
        vec![Report::BuddyLinked {
            addr: addr.into(),
            kad_port: 4672,
            serving: false
        }]
    );
    assert_eq!(b.own_buddy(), Some(addr));
    // What our hellos tell of it: its IP and client UDP port.
    assert_eq!(b.own_buddy_udp(), Some((*addr.ip(), answer.udp_port)));
    let v = b.view(t0);
    assert_eq!(
        (v.status, v.buddy),
        (2, Some((*addr.ip(), answer.udp_port)))
    );
    assert_eq!(
        (v.stats.own_connect_attempts, v.stats.own_connected),
        (1, 1)
    );

    // Pings every ten minutes.
    assert!(b
        .tick(t0 + PING_INTERVAL - Duration::from_secs(1))
        .is_empty());
    let t1 = t0 + PING_INTERVAL;
    assert!(matches!(sent(&b.tick(t1))[..], [PeerPacket::BuddyPing]));
    b.packet(conn, wire(buddy_pong()), t1);

    // Callbacks: ours in both layouts; a stranger's ID is dropped.
    let requester = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4711);
    // The second with the requester's fields, which come along
    // (aMule-org #2952).
    let fields = ed2k_types::kad::CallbackRequester::new(0x03, Md4Hash([0x5A; 16]));
    for (id, fields) in [(our_buddy_id, None), (other_layout(our_buddy_id), fields)] {
        let c = callback(&BuddyCallback {
            buddy_id: id,
            file: Md4Hash([7; 16]),
            ip: *requester.ip(),
            tcp_port: requester.port(),
            requester: fields,
            tail: Vec::new(),
        });
        let (_, cb) = b.packet(conn, wire(c), t1);
        assert_eq!(
            cb,
            vec![ForUploader::CallBack {
                addr: requester,
                file: Md4Hash([7; 16]),
                requester: fields,
            }]
        );
    }
    let c = callback(&BuddyCallback {
        buddy_id: UInt128::new(9),
        file: Md4Hash([7; 16]),
        ip: *requester.ip(),
        tcp_port: requester.port(),
        requester: None,
        tail: Vec::new(),
    });
    assert!(b.packet(conn, wire(c), t1).1.is_empty());
    assert_eq!(b.view(t1).stats.own_callbacks_received, 2);
    assert_eq!(b.view(t1).own_linked_ms, PING_INTERVAL.as_millis() as u64);

    // 25 minutes of silence: closed, lost, free for another offer.
    let a = b.tick(t1 + Duration::from_secs(25 * 60));
    assert!(a
        .iter()
        .any(|x| matches!(x, Action::Close { conn: c } if *c == conn)));
    assert!(matches!(
        &reports(&a)[..],
        [Report::BuddyLost { serving: false, .. }]
    ));
    assert!(!b.has_own());
    let s = b.view(t1).stats;
    assert_eq!(
        (s.own_ended, s.own_timed_out, s.own_connect_failures),
        (1, 1, 0)
    );
    assert_eq!(
        s.own_ended_ms,
        (PING_INTERVAL + Duration::from_secs(25 * 60)).as_millis() as u64
    );
    assert_eq!(b.view(t1).status, 0);
    // An offer that never comes up is given up after two minutes.
    let t2 = t1 + Duration::from_secs(30 * 60);
    b.offer(addr, 4672, theirs, 0, 9, t2);
    assert_eq!((b.view(t2).status, b.view(t2).buddy), (1, None));
    assert!(b.tick(t2 + Duration::from_secs(119)).is_empty());
    let a = b.tick(t2 + Duration::from_secs(120));
    assert!(a.iter().any(|x| matches!(x, Action::Close { conn: 9 })));
    assert!(!b.has_own());
    let s = b.view(t2).stats;
    assert_eq!(
        (s.own_connect_attempts, s.own_connect_failures, s.own_ended),
        (2, 1, 1)
    );
}

/// We serve: the node we offered to connects within two minutes and is
/// answered; pings are answered at most every three minutes; a callback
/// request for its ID (either layout) is passed on with the ID we know
/// it by and the asker's address; others are not.
#[test]
fn a_buddy_we_serve() {
    let t0 = Instant::now();
    let mut b = Buddies::new(ours());
    let fw_ip = Ipv4Addr::new(192, 0, 2, 50);
    let fw = Hello::amule(Md4Hash([0x33; 16]), 1234, 4662, "firewalled");
    let buddy_id = UInt128::new(0xABCD_EF01_2345_6789);
    b.expect(buddy_id, fw.user_hash, fw_ip, 0, t0);
    assert!(!b.serving());
    // Someone else, or from elsewhere: not it.
    let other = Hello::amule(Md4Hash([0x44; 16]), 1, 4662, "other");
    assert!(!b.wants_incoming(&other, fw_ip, t0));
    assert!(!b.wants_incoming(&fw, Ipv4Addr::new(1, 2, 3, 4), t0));
    // Too late.
    assert!(!b.wants_incoming(&fw, fw_ip, t0 + Duration::from_secs(121)));
    // With a HighID it needs no buddy (aMule-org #2457).
    let mut high = fw.clone();
    high.id = 0x0900_000A;
    assert!(!b.wants_incoming(&high, fw_ip, t0));
    assert!(b.accept(9, &high, fw_ip, t0).is_empty());
    assert!(b.wants_incoming(&fw, fw_ip, t0 + Duration::from_secs(30)));

    let conn: ConnId = 3;
    assert_eq!(b.view(t0).pending, 1);
    let a = b.accept(conn, &fw, fw_ip, t0);
    assert!(matches!(sent(&a)[..], [PeerPacket::HelloAnswer(_)]));
    let v = b.view(t0);
    assert_eq!((v.pending, v.served_now, v.status), (0, 1, 2));
    assert_eq!(v.buddy, Some((fw_ip, fw.udp_port)));
    assert_eq!(v.stats.served_started, 1);
    assert_eq!(
        reports(&a),
        vec![Report::BuddyLinked {
            addr: SocketAddrV4::new(fw_ip, 4662).into(),
            kad_port: 0,
            serving: true
        }]
    );
    assert!(!b.serving(), "one of eight slots taken");
    assert!(b.owns(conn));

    let (a, _) = b.packet(conn, wire(buddy_ping()), t0);
    assert!(matches!(sent(&a)[..], [PeerPacket::BuddyPong]));
    let (a, _) = b.packet(conn, wire(buddy_ping()), t0 + Duration::from_secs(60));
    assert!(a.is_empty(), "a second ping within three minutes");
    let (a, _) = b.packet(conn, wire(buddy_ping()), t0 + Duration::from_secs(180));
    assert!(matches!(sent(&a)[..], [PeerPacket::BuddyPong]));

    let asker = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4711);
    let second = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 4711);
    for (id, from) in [(buddy_id, asker), (other_layout(buddy_id), second)] {
        let a = b.relay(id, Md4Hash([5; 16]), from, None, t0);
        assert_eq!(
            sent(&a),
            vec![PeerPacket::Callback(BuddyCallback {
                buddy_id,
                file: Md4Hash([5; 16]),
                ip: *from.ip(),
                tcp_port: 4711,
                requester: None,
                tail: Vec::new(),
            })]
        );
    }
    // One a minute from a sender for this buddy (aMule-org #2457).
    let again = t0 + Duration::from_secs(59);
    assert!(b
        .relay(buddy_id, Md4Hash([6; 16]), asker, None, again)
        .is_empty());
    assert_eq!(b.view(again).stats.callbacks_throttled, 1);
    assert!(b
        .relay(UInt128::new(1), Md4Hash([5; 16]), asker, None, t0)
        .is_empty());
    let one = size(&callback(&BuddyCallback {
        buddy_id,
        file: Md4Hash([5; 16]),
        ip: *asker.ip(),
        tcp_port: 4711,
        requester: None,
        tail: Vec::new(),
    }));
    let s = b.view(t0).stats;
    assert_eq!((s.callbacks, s.callback_bytes), (2, 2 * one));
    assert_eq!((s.callbacks_mismatched, s.callbacks_no_buddy), (1, 0));
    assert_eq!(s.peak_relay_bytes_per_minute, 2 * one);
    // The requester's connect options and user hash go on with it
    // (aMule-org #2952).
    let third = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 11), 4711);
    let r = ed2k_types::kad::CallbackRequester::new(0x03, Md4Hash([0x5A; 16]));
    let a = b.relay(buddy_id, Md4Hash([5; 16]), third, r, t0);
    let [PeerPacket::Callback(c)] = &sent(&a)[..] else {
        panic!("{a:?}")
    };
    assert_eq!(c.requester, r);

    let t1 = t0 + Duration::from_secs(200);
    assert_eq!(b.view(t1).served_linked_ms, 200_000);
    let a = b.closed(conn, t1);
    assert!(matches!(
        &reports(&a)[..],
        [Report::BuddyLost { serving: true, .. }]
    ));
    assert!(!b.serving());
    let s = b.view(t1).stats;
    assert_eq!(
        (s.served_ended, s.served_ended_ms, s.served_timed_out),
        (1, 200_000, 0)
    );
    // No buddy served now: dropped as such, named as one that left
    // (aMule-org #2443).
    let a = b.relay(buddy_id, Md4Hash([5; 16]), asker, None, t1);
    assert!(sent(&a).is_empty());
    assert!(matches!(
        &reports(&a)[..],
        [Report::BuddyRelayForDeparted { left_secs: 0, .. }]
    ));
    assert_eq!(b.view(t1).stats.callbacks_no_buddy, 1);
}

/// Offers whose node never connects expire; one IP has one offer or
/// served node at a time, and an offer accepted leaves the others
/// (aMule-org #2457).
#[test]
fn offers_expire_and_one_ip_has_one() {
    let t0 = Instant::now();
    let mut b = Buddies::new(ours());
    let ip = |n| Ipv4Addr::new(192, 0, 2, n);
    b.expect(UInt128::new(1), Md4Hash([1; 16]), ip(50), 0, t0);
    let t1 = t0 + Duration::from_secs(121);
    b.tick(t1);
    assert_eq!(
        (b.view(t1).pending, b.view(t1).stats.offers_expired),
        (0, 1)
    );
    b.expect(UInt128::new(2), Md4Hash([2; 16]), ip(50), 0, t1);
    b.expect(UInt128::new(3), Md4Hash([3; 16]), ip(50), 0, t1);
    b.expect(UInt128::new(4), Md4Hash([4; 16]), ip(51), 0, t1);
    assert_eq!(b.view(t1).pending, 2, "the second from .50 refused");
    let hello = |n| Hello::amule(Md4Hash([n; 16]), 1, 4662, "fw");
    assert!(!b.wants_incoming(&hello(3), ip(50), t1));
    b.accept(5, &hello(2), ip(50), t1);
    let s = b.view(t1);
    assert_eq!((s.pending, s.served_now), (1, 1), "the other offer stays");
    // .50 is served: no other node from it.
    b.expect(UInt128::new(6), Md4Hash([6; 16]), ip(50), 0, t1);
    assert_eq!(b.view(t1).pending, 1);
    b.accept(7, &hello(4), ip(51), t1);
    assert_eq!(b.view(t1).served_now, 2);
}

/// What one served buddy is passed on is held to 64 KiB a minute, and a
/// reask larger than its format can carry is dropped (aMule-org #2457).
#[test]
fn relays_to_a_served_buddy_are_capped() {
    use crate::buddy::{MAX_REASK_RELAY_SIZE, RELAY_BYTES_PER_MINUTE};
    let t0 = Instant::now();
    let mut b = Buddies::new(ours());
    let ip = Ipv4Addr::new(192, 0, 2, 50);
    let fw = Hello::amule(Md4Hash([0x33; 16]), 1234, 4662, "firewalled");
    let id = UInt128::new(0xABCD);
    b.expect(id, fw.user_hash, ip, 0, t0);
    b.accept(3, &fw, ip, t0);
    let asker = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4672);
    let ping = vec![1u8; 8000];
    let one = 8000 + 6 + 6;
    let fit = (RELAY_BYTES_PER_MINUTE / one) as usize;
    for i in 0..fit {
        assert_eq!(
            b.relay_reask(asker, id.to_be_bytes(), &ping, t0).len(),
            1,
            "{i}"
        );
    }
    assert!(b.relay_reask(asker, id.to_be_bytes(), &ping, t0).is_empty());
    let s = b.view(t0).stats;
    assert_eq!((s.reasks_over_budget, s.callbacks_over_budget), (1, 0));
    // A new minute.
    let t1 = t0 + Duration::from_secs(60);
    assert_eq!(b.relay_reask(asker, id.to_be_bytes(), &ping, t1).len(), 1);
    let big = vec![1u8; MAX_REASK_RELAY_SIZE - 16 + 1];
    assert!(b.relay_reask(asker, id.to_be_bytes(), &big, t1).is_empty());
    assert_eq!(b.view(t1).stats.reasks_malformed, 1);
    let most = vec![1u8; MAX_REASK_RELAY_SIZE - 16];
    assert_eq!(b.relay_reask(asker, id.to_be_bytes(), &most, t1).len(), 1);
}

/// `EffectiveServedBuddyLimit`: the setting in its range, at most a tenth
/// of the connection limit, at least one.
#[test]
fn the_served_buddy_limit_follows_the_connection_limit() {
    use crate::buddy::effective_served_limit as limit;
    assert_eq!(limit(8, 500), 8);
    assert_eq!(limit(16, 500), 16);
    assert_eq!(limit(99, 500), 16);
    assert_eq!(limit(1, 500), 4);
    assert_eq!(limit(8, 40), 4);
    assert_eq!(limit(8, 5), 1);
}

/// Up to `KadMaxServedBuddies` nodes are served, offers counted against
/// the free slots; Kad is told when they are all taken, and when one frees
/// (aMule-org #2457).
#[test]
fn buddy_slots_fill_and_free() {
    let t0 = Instant::now();
    let mut b = Buddies::new(ours());
    let full = |a: &[Action]| {
        reports(a)
            .into_iter()
            .filter_map(|r| match r {
                Report::BuddySlotsFull(f) => Some(f),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert!(full(&b.set_max_served(4)).is_empty());
    let at = |n: u8| t0 + Duration::from_secs(n.into());
    let offer = |b: &mut Buddies, n: u8| {
        b.expect(
            UInt128::new(n.into()),
            Md4Hash([n; 16]),
            Ipv4Addr::new(192, 0, 2, n),
            // The fourth served takes the slot kept for NAT-T nodes.
            if n >= 5 { 0x80 } else { 0 },
            at(n),
        )
    };
    // A pending offer holds no slot, but as many are kept as we serve: a
    // fifth drops the oldest (`EvictOldestBuddyOffer`).
    for n in 1..=5u8 {
        assert!(full(&offer(&mut b, n)).is_empty());
    }
    assert_eq!(b.view(at(5)).pending, 4);
    assert_eq!(b.view(at(5)).stats.offers_evicted, 1);
    let hello = |n| Hello::amule(Md4Hash([n; 16]), 1, 4662, "fw");
    assert!(b
        .accept(1, &hello(1), Ipv4Addr::new(192, 0, 2, 1), at(6))
        .is_empty());
    for n in 2..=4u8 {
        let a = b.accept(n.into(), &hello(n), Ipv4Addr::new(192, 0, 2, n), at(6));
        assert!(full(&a).is_empty(), "{n}");
    }
    assert!(!b.serving(), "three served, one offered");
    offer(&mut b, 6);
    // The fourth slot is taken: the other offer is withdrawn.
    let a = b.accept(5, &hello(5), Ipv4Addr::new(192, 0, 2, 5), at(7));
    assert_eq!(full(&a), [true]);
    assert!(b.serving());
    let v = b.view(at(7));
    assert_eq!((v.pending, v.stats.offers_superseded), (0, 1));
    // No offer while full.
    offer(&mut b, 7);
    assert_eq!(b.view(at(7)).pending, 0);
    // A link ends: free again.
    let a = b.closed(2, at(8));
    assert_eq!(full(&a), [false]);
    assert!(full(&b.set_max_served(16)).is_empty());
}

/// aMule-org #2608: a third of the slots, rounded down, is kept for nodes
/// that declared a NAT-T transport; another node takes only an open slot,
/// and Kad is told when those are all taken. A NAT-T node takes any slot.
#[test]
fn a_third_of_the_buddy_slots_is_kept_for_natt_nodes() {
    let t0 = Instant::now();
    let mut b = Buddies::new(ours());
    b.set_max_served(6);
    assert_eq!(b.reserved_natt_slots(), 2);
    let open_full = |a: &[Action]| {
        reports(a)
            .into_iter()
            .filter_map(|r| match r {
                Report::BuddyOpenSlotsFull(f) => Some(f),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let hello = |n| Hello::amule(Md4Hash([n; 16]), 1, 4662, "fw");
    let serve = |b: &mut Buddies, n: u8, transports: u8| {
        let ip = Ipv4Addr::new(192, 0, 2, n);
        let mut a = b.expect(UInt128::new(n.into()), Md4Hash([n; 16]), ip, transports, t0);
        a.extend(b.accept(n.into(), &hello(n), ip, t0));
        a
    };
    // A NAT-T node takes a kept slot first.
    assert!(open_full(&serve(&mut b, 1, 0x40)).is_empty());
    for n in 2..=4u8 {
        assert!(open_full(&serve(&mut b, n, 0)).is_empty(), "{n}");
        assert!(b.admits(false));
    }
    // The fourth open slot is taken.
    assert_eq!(open_full(&serve(&mut b, 5, 0)), [true]);
    assert!(!b.admits(false) && b.admits(true) && !b.serving());
    // Another node is neither offered nor taken.
    let ip = Ipv4Addr::new(192, 0, 2, 6);
    b.expect(UInt128::new(6), Md4Hash([6; 16]), ip, 0, t0);
    assert!(b.accept(6, &hello(6), ip, t0).is_empty());
    // A NAT-T node fills the last kept slot.
    // Full, it is Kad's full flag that holds.
    assert_eq!(open_full(&serve(&mut b, 7, 0xC0)), [false]);
    assert!(b.serving());
    // An open slot frees: another node may come again.
    assert!(open_full(&b.closed(2, t0 + Duration::from_secs(1))).is_empty());
    assert!(b.admits(false));
}

/// A reask for the firewalled node we serve (`OP_REASKCALLBACKUDP`, its ID
/// in either layout) goes on over TCP with the asker's address
/// (`OP_REASKCALLBACKTCP`); another ID's does not. On the firewalled side,
/// that comes out as a ping from the asker, for the upload side.
#[test]
fn reasks_through_a_buddy() {
    use ed2k_peer::packets::reask_callback_tcp;
    let t0 = Instant::now();
    // The buddy.
    let mut b = Buddies::new(ours());
    let fw_ip = Ipv4Addr::new(192, 0, 2, 50);
    let fw = Hello::amule(Md4Hash([0x33; 16]), 1234, 4662, "firewalled");
    let buddy_id = UInt128::new(0x1111_2222_3333_4444);
    b.expect(buddy_id, fw.user_hash, fw_ip, 0, t0);
    b.accept(3, &fw, fw_ip, t0);
    let asker = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4672);
    let ping = [[9u8; 16].as_slice(), &[0, 0, 1, 0]].concat();
    for id in [buddy_id, other_layout(buddy_id)] {
        let a = b.relay_reask(asker, id.to_be_bytes(), &ping, t0);
        assert_eq!(
            sent(&a),
            vec![PeerPacket::ReaskCallbackTcp {
                from: asker,
                ping: ping.clone()
            }]
        );
    }
    assert!(b.relay_reask(asker, [1; 16], &ping, t0).is_empty());
    b.reask_malformed();
    let s = b.view(t0).stats;
    let one = size(&reask_callback_tcp(asker, &ping));
    assert_eq!((s.reasks, s.reask_bytes), (2, 2 * one));
    assert_eq!((s.reasks_mismatched, s.reasks_malformed), (1, 1));

    // The firewalled side.
    let mut f = Buddies::new(ours());
    f.set_kad_id(Some(UInt128::new(5)));
    let addr = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4662);
    f.offer(addr, 4672, Md4Hash([0x22; 16]), 0, 7, t0);
    let answer = Hello::amule(Md4Hash([0x22; 16]), 0x0700_A8C0, 4662, "buddy");
    f.packet(7, wire(answer.to_hello_answer().unwrap()), t0);
    let (_, work) = f.packet(7, wire(reask_callback_tcp(asker, &ping)), t0);
    let mut datagram = vec![0xC5, 0x90];
    datagram.extend_from_slice(&ping);
    assert_eq!(
        work,
        vec![ForUploader::Reask {
            from: asker,
            datagram
        }]
    );
    assert_eq!(f.view(t0).stats.own_reasks_received, 1);
}

/// A Kad buddy rendezvous request through us: passed on rebuilt when the
/// node we serve and the asker share a NAT-T transport, or either declared
/// none; dropped with a failure frame (reason 1) when they share none, and
/// with reason 3 when we serve no node with that ID. A plain reask to the
/// wrong ID gets no frame; frames go to an address at most every 3 s.
#[test]
fn rendezvous_requests_through_a_buddy() {
    use ed2k_peer::natt::{self, failure, Rendezvous};
    let t0 = Instant::now();
    let fw_ip = Ipv4Addr::new(192, 0, 2, 50);
    let fw = Hello::amule(Md4Hash([0x33; 16]), 1234, 4662, "firewalled");
    let buddy_id = UInt128::new(0x1111_2222_3333_4444);
    let serving = |transports| {
        let mut b = Buddies::new(ours());
        b.expect(buddy_id, fw.user_hash, fw_ip, transports, t0);
        b.accept(3, &fw, fw_ip, t0);
        b
    };
    let asker = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4672);
    let r = |opts| Rendezvous {
        user_hash: Md4Hash([0x44; 16]),
        connect_options: opts,
        file: Md4Hash([0x55; 16]),
        tail: Some((Ipv4Addr::new(203, 0, 113, 9), 4672, 1)),
        requester_udp6: None,
    };
    // Shared uTP: passed on, rebuilt (a `0x01` element that is not an
    // IPv6 endpoint is dropped).
    let mut b = serving(natt::transport::UTP);
    let mut ping = r(0x81).ping();
    ping.extend_from_slice(&[0x01, 0x02, 0xAA, 0xBB]);
    let a = b.relay_reask(asker, buddy_id.to_be_bytes(), &ping, t0);
    assert_eq!(
        sent(&a),
        vec![PeerPacket::ReaskCallbackTcp {
            from: asker,
            ping: r(0x81).ping()
        }]
    );
    // A requester's IPv6 element is carried in the rebuilt request.
    let mut b = serving(natt::transport::UTP);
    let v6 = Rendezvous {
        requester_udp6: Some("[2001:db8::5]:4672".parse().unwrap()),
        ..r(0x81)
    };
    let a = b.relay_reask(asker, buddy_id.to_be_bytes(), &v6.ping(), t0);
    assert_eq!(
        sent(&a),
        vec![PeerPacket::ReaskCallbackTcp {
            from: asker,
            ping: v6.ping()
        }]
    );
    // An element of a type we do not know is passed on as received, after
    // the rebuilt `0x01` (aMule-org #2936).
    let mut b = serving(natt::transport::UTP);
    let mut ping = v6.ping();
    ping.extend_from_slice(&[0x07, 0x02, 0xAA, 0xBB]);
    let a = b.relay_reask(asker, buddy_id.to_be_bytes(), &ping, t0);
    assert_eq!(
        sent(&a),
        vec![PeerPacket::ReaskCallbackTcp { from: asker, ping }]
    );
    // The served node declared none: passed on as before.
    let mut b = serving(0);
    assert_eq!(
        sent(&b.relay_reask(asker, buddy_id.to_be_bytes(), &r(0x41).ping(), t0)).len(),
        1
    );
    // QUIC asker, uTP node: a failure frame, keyed with the asker's hash.
    let mut b = serving(natt::transport::UTP);
    let a = b.relay_reask(asker, buddy_id.to_be_bytes(), &r(0x41).ping(), t0);
    let [Action::SendUdp(d)] = &a[..] else {
        panic!("{a:?}")
    };
    assert_eq!(d.to, asker);
    assert_eq!(d.obfuscate_for, Some(Md4Hash([0x44; 16])));
    assert_eq!(
        natt::parse_failure(&d.payload[2..]),
        Some((buddy_id.to_be_bytes(), failure::NO_SHARED_TRANSPORT))
    );
    assert!(
        b.relay_reask(asker, buddy_id.to_be_bytes(), &r(0x41).ping(), t0)
            .is_empty(),
        "one per 3 s"
    );
    // Another ID: reason 3, for a rendezvous only.
    let a = b.relay_reask(asker, [1; 16], &r(0x80).ping(), t0 + Duration::from_secs(3));
    let [Action::SendUdp(d)] = &a[..] else {
        panic!("{a:?}")
    };
    assert_eq!(
        natt::parse_failure(&d.payload[2..]),
        Some(([1; 16], failure::NO_SUCH_NODE))
    );
    let reask = [[9u8; 16].as_slice(), &[0, 0, 1, 0]].concat();
    assert!(b
        .relay_reask(asker, [1; 16], &reask, t0 + Duration::from_secs(9))
        .is_empty());
    // Serving none: reason 3 too.
    let mut none = Buddies::new(ours());
    let a = none.relay_reask(asker, [1; 16], &r(0x80).ping(), t0);
    assert!(matches!(&a[..], [Action::SendUdp(_)]));
}

/// The served node: a rendezvous our buddy forwards is handed on as one,
/// never as a reask (which would answer `OP_FILENOTFOUND`); a zero file
/// hash without `0xA0` is dropped.
#[test]
fn our_buddy_forwards_a_rendezvous() {
    use ed2k_peer::natt::Rendezvous;
    use ed2k_peer::packets::reask_callback_tcp;
    let t0 = Instant::now();
    let asker = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4672);
    let mut f = Buddies::new(ours());
    f.set_kad_id(Some(UInt128::new(5)));
    let addr = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4662);
    f.offer(addr, 4672, Md4Hash([0x22; 16]), 0, 7, t0);
    let answer = Hello::amule(Md4Hash([0x22; 16]), 0x0700_A8C0, 4662, "buddy");
    f.packet(7, wire(answer.to_hello_answer().unwrap()), t0);
    let request = Rendezvous {
        user_hash: Md4Hash([0x44; 16]),
        connect_options: 0x81,
        file: Md4Hash([0x55; 16]),
        tail: None,
        requester_udp6: None,
    };
    let (_, work) = f.packet(7, wire(reask_callback_tcp(asker, &request.ping())), t0);
    assert_eq!(
        work,
        vec![ForUploader::Rendezvous {
            from: asker,
            request
        }]
    );
    let zero = [0u8; 20];
    let (_, work) = f.packet(7, wire(reask_callback_tcp(asker, &zero)), t0);
    assert!(work.is_empty());
    let s = f.view(t0).stats;
    // The zero file hash without one is a malformed rendezvous.
    assert_eq!(
        (
            s.own_rendezvous_received,
            s.own_rendezvous_malformed,
            s.own_reasks_received
        ),
        (2, 1, 0)
    );
}

/// The request the requester builds, through a buddy that serves its
/// target, reaches the served node as a rendezvous with our hash, file and
/// uTP, no endpoint hint asked; a buddy serving no node with that ID
/// answers with the very buddy ID bytes we sent.
#[test]
fn a_rendezvous_request_end_to_end() {
    use crate::buddy::rendezvous_request;
    use ed2k_peer::natt::{self, transport};
    use ed2k_peer::udp::UdpPacket;
    let t0 = Instant::now();
    let buddy_addr = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4672);
    let buddy_id = UInt128::new(0x1111_2222_3333_4444);
    let out = rendezvous_request(
        buddy_addr,
        buddy_id.to_be_bytes(),
        Md4Hash([0x55; 16]),
        Md4Hash([0x44; 16]),
        0x03,
        transport::UTP,
        None,
        4672,
        None,
    );
    assert_eq!((out.to, out.obfuscate_for), (buddy_addr, None));
    let Ok(UdpPacket::ReaskCallbackUdp { buddy_id: id, ping }) =
        UdpPacket::parse(&out.payload, None)
    else {
        panic!()
    };
    assert_eq!(id, buddy_id.to_be_bytes());
    // The buddy, serving the source (which declared uTP).
    let fw_ip = Ipv4Addr::new(192, 0, 2, 50);
    let fw = Hello::amule(Md4Hash([0x33; 16]), 1234, 4662, "firewalled");
    let mut b = Buddies::new(ours());
    b.expect(buddy_id, fw.user_hash, fw_ip, transport::UTP, t0);
    b.accept(3, &fw, fw_ip, t0);
    let me = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 40000);
    let a = b.relay_reask(me, id, &ping, t0);
    let [Action::Send { packets, .. }] = &a[..] else {
        panic!("{a:?}")
    };
    // The served node, whose buddy that is.
    let mut f = Buddies::new(ours());
    f.set_kad_id(Some(UInt128::new(5)));
    let addr = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4662);
    f.offer(addr, 4672, Md4Hash([0x22; 16]), 0, 7, t0);
    let answer = Hello::amule(Md4Hash([0x22; 16]), 0x0700_A8C0, 4662, "buddy");
    f.packet(7, wire(answer.to_hello_answer().unwrap()), t0);
    let (_, work) = f.packet(7, wire(packets[0].clone()), t0);
    let [ForUploader::Rendezvous { from, request }] = &work[..] else {
        panic!("{work:?}")
    };
    assert_eq!(*from, me);
    assert_eq!(
        (request.user_hash, request.file),
        (Md4Hash([0x44; 16]), Md4Hash([0x55; 16]))
    );
    assert_eq!(request.transports(), transport::UTP);
    assert_eq!(
        request.connect_options & 0x20,
        0x20,
        "an endpoint hint asked"
    );
    assert_eq!(request.tail, Some((Ipv4Addr::UNSPECIFIED, 4672, 1)));
    let quic = rendezvous_request(
        buddy_addr,
        [1; 16],
        Md4Hash([0x55; 16]),
        Md4Hash([0x44; 16]),
        0x03,
        0xC0,
        None,
        4672,
        Some("[2001:db8::9]:4672".parse().unwrap()),
    );
    let Ok(UdpPacket::ReaskCallbackUdp { ping: qp, .. }) = UdpPacket::parse(&quic.payload, None)
    else {
        panic!()
    };
    assert_eq!(
        ed2k_peer::natt::Rendezvous::parse(&qp)
            .unwrap()
            .tail
            .unwrap()
            .2,
        2,
        "QUIC served: named in the tail"
    );
    assert_eq!(
        ed2k_peer::natt::Rendezvous::parse(&qp)
            .unwrap()
            .requester_udp6,
        Some("[2001:db8::9]:4672".parse().unwrap()),
        "our IPv6 source named (aMule-org #2934)"
    );
    // An asker the filter refuses gets no failure frame (aMule-org #2943).
    let mut refused = Buddies::new(ours());
    assert!(refused
        .relay_reask_from(me, false, id, &ping, t0)
        .is_empty());
    // A buddy serving no node with that ID: the same bytes come back.
    let mut none = Buddies::new(ours());
    let a = none.relay_reask(me, id, &ping, t0);
    let [Action::SendUdp(d)] = &a[..] else {
        panic!("{a:?}")
    };
    assert_eq!(
        natt::parse_failure(&d.payload[2..]),
        Some((buddy_id.to_be_bytes(), natt::failure::NO_SUCH_NODE))
    );
}

/// Kad is told the addresses we serve or have offered to, and the node at
/// each, whenever they change: it offers no other node there
/// (`EIncomingBuddy::SameIP`, aMule-org #2457).
#[test]
fn kad_is_told_the_addresses_buddies_hold() {
    let t0 = Instant::now();
    let mut b = Buddies::new(ours());
    let taken = |a: &[Action]| {
        all_reports(a)
            .into_iter()
            .filter_map(|r| match r {
                Report::BuddyIpsTaken(ips) => Some(ips),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let (ip, hash) = (Ipv4Addr::new(192, 0, 2, 7), Md4Hash([7; 16]));
    let a = b.expect(UInt128::new(7), hash, ip, 0, t0);
    assert_eq!(taken(&a), [vec![(ip, hash, false)]]);
    // The same node again: nothing new to tell.
    let a = b.expect(UInt128::new(7), hash, ip, 0, t0);
    assert!(taken(&a).is_empty());
    // Served now: that address and node, served (aMule-org #2457).
    let a = b.accept(1, &Hello::amule(hash, 1, 4662, "fw"), ip, t0);
    assert_eq!(taken(&a), [vec![(ip, hash, true)]]);
    // Its keyed refresh: its Kad port and transports as it says them now;
    // another node's, or one at another IP, is not ours to take.
    let kad = SocketAddrV4::new(ip, 4672);
    assert_eq!(b.refresh(hash, kad, 0x40), Some((0, 0)));
    assert_eq!(b.refresh(hash, kad, 0x80), Some((4672, 0x40)));
    assert_eq!(b.refresh(Md4Hash([8; 16]), kad, 0), None);
    let elsewhere = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 8), 4672);
    assert_eq!(b.refresh(hash, elsewhere, 0), None);
    assert_eq!(b.view(t0).stats.served_refreshed, 2);
    assert_eq!(b.view(t0).served_now, 1);
    // The link ends: free.
    let a = b.closed(1, t0);
    assert_eq!(taken(&a), [Vec::new()]);
}

/// The served node: an `0xAD` our buddy forwards brings the crypt fields
/// for a callback that comes without them in the next 10 s; one that comes
/// within 10 s of a callback we dialled plain dials it again with them. A
/// later one, or for another address, does neither (aMule-org #2952).
#[test]
fn an_0xad_brings_the_fields_for_a_kad_callback() {
    use ed2k_peer::natt::KadCallbackCrypt;
    use ed2k_peer::packets::reask_callback_tcp;
    use ed2k_types::kad::CallbackRequester;
    let t0 = Instant::now();
    let mut f = Buddies::new(ours());
    f.set_kad_id(Some(UInt128::new(5)));
    let buddy = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4662);
    f.offer(buddy, 4672, Md4Hash([0x22; 16]), 0, 7, t0);
    let answer = Hello::amule(Md4Hash([0x22; 16]), 0x0700_A8C0, 4662, "buddy");
    f.packet(7, wire(answer.to_hello_answer().unwrap()), t0);
    let our_buddy_id = UInt128::new(u128::MAX) ^ UInt128::new(5);
    let file = Md4Hash([7; 16]);
    let requester = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4711);
    let fields = CallbackRequester::new(0x03, Md4Hash([0x5A; 16])).unwrap();
    // The buddy saw the requester's UDP port; the fields name its TCP one.
    let ad = |tcp_port| {
        let f = KadCallbackCrypt {
            requester: fields,
            file,
            tcp_port,
        };
        wire(reask_callback_tcp(
            SocketAddrV4::new(*requester.ip(), 4672),
            &f.ping(),
        ))
    };
    let plain = || {
        wire(callback(&BuddyCallback {
            buddy_id: our_buddy_id,
            file,
            ip: *requester.ip(),
            tcp_port: requester.port(),
            requester: None,
            tail: Vec::new(),
        }))
    };
    let dialled = |requester_fields| {
        vec![ForUploader::CallBack {
            addr: requester,
            file,
            requester: requester_fields,
        }]
    };

    // The `0xAD` first: it is no reask, and the callback takes its fields.
    let (_, work) = f.packet(7, ad(requester.port()), t0);
    assert!(work.is_empty());
    let (_, work) = f.packet(7, plain(), t0 + Duration::from_secs(9));
    assert_eq!(work, dialled(Some(fields)));
    assert_eq!(f.view(t0).stats.own_reasks_received, 0);
    // Used once: the next callback is plain.
    let t1 = t0 + Duration::from_secs(20);
    let (_, work) = f.packet(7, plain(), t1);
    assert_eq!(work, dialled(None));
    // Its `0xAD` after it: dialled again, with the hash.
    let (_, work) = f.packet(7, ad(requester.port()), t1 + Duration::from_secs(10));
    assert_eq!(
        work,
        vec![ForUploader::CallBackAgain {
            addr: requester,
            file,
            requester: fields,
        }]
    );
    // Too late for the callback, or another port: kept for a callback.
    let t2 = t1 + Duration::from_secs(60);
    f.packet(7, plain(), t2);
    let (_, work) = f.packet(7, ad(requester.port()), t2 + Duration::from_secs(11));
    assert!(work.is_empty());
    // The fields that one brought went stale in 10 s.
    let t3 = t2 + Duration::from_secs(60);
    assert_eq!(f.packet(7, plain(), t3).1, dialled(None));
    let (_, work) = f.packet(7, ad(4712), t3);
    assert!(work.is_empty());
    let (_, work) = f.packet(7, plain(), t3 + Duration::from_secs(1));
    assert_eq!(work, dialled(None));
}

/// Requiring obfuscation, a callback without the requester's hash is not
/// dialled plain: through a buddy that does not relay the fields it waits
/// 3 s for an `0xAD`, through one that does (bit 12) it is dropped
/// (aMule-org #2952).
#[test]
fn requiring_obfuscation_a_callback_waits_for_its_fields() {
    use ed2k_peer::hello::{CryptSettings, MiscOptions2};
    use ed2k_peer::natt::KadCallbackCrypt;
    use ed2k_peer::packets::reask_callback_tcp;
    use ed2k_types::kad::CallbackRequester;
    let t0 = Instant::now();
    let mut o = ours();
    o.misc2 = Some(MiscOptions2::amule(
        0,
        CryptSettings {
            supported: true,
            requested: true,
            required: true,
        },
    ));
    let file = Md4Hash([7; 16]);
    let requester = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4711);
    let fields = CallbackRequester::new(0x07, Md4Hash([0x5A; 16])).unwrap();
    let our_buddy_id = UInt128::new(u128::MAX) ^ UInt128::new(5);
    let linked = |relays: bool| {
        let mut f = Buddies::new(o.clone());
        f.set_kad_id(Some(UInt128::new(5)));
        let buddy = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4662);
        f.offer(buddy, 4672, Md4Hash([0x22; 16]), 0x01, 7, t0);
        let mut answer = Hello::amule(Md4Hash([0x22; 16]), 0x0700_A8C0, 4662, "buddy");
        answer.mod_misc_options =
            relays.then_some(crate::downloader::MOD_MISCOPT_KADCALLBACK_CRYPT);
        f.packet(7, wire(answer.to_hello_answer().unwrap()), t0);
        f
    };
    let plain = || {
        wire(callback(&BuddyCallback {
            buddy_id: our_buddy_id,
            file,
            ip: *requester.ip(),
            tcp_port: requester.port(),
            requester: None,
            tail: Vec::new(),
        }))
    };
    let ad = || {
        let f = KadCallbackCrypt {
            requester: fields,
            file,
            tcp_port: requester.port(),
        };
        wire(reask_callback_tcp(
            SocketAddrV4::new(*requester.ip(), 4672),
            &f.ping(),
        ))
    };

    let mut f = linked(false);
    assert!(f.packet(7, plain(), t0).1.is_empty(), "held");
    let (_, work) = f.packet(7, ad(), t0 + Duration::from_secs(2));
    assert_eq!(
        work,
        vec![ForUploader::CallBack {
            addr: requester,
            file,
            requester: Some(fields),
        }]
    );
    // No `0xAD` within 3 s: let go, and counted.
    let t1 = t0 + Duration::from_secs(30);
    assert!(f.packet(7, plain(), t1).1.is_empty());
    f.tick(t1 + Duration::from_secs(4));
    assert_eq!(f.view(t1).stats.own_callbacks_without_fields, 1);
    assert!(f.packet(7, ad(), t1 + Duration::from_secs(5)).1.is_empty());

    let mut f = linked(true);
    assert!(f.packet(7, plain(), t0).1.is_empty());
    assert_eq!(f.view(t0).stats.own_callbacks_without_fields, 1);
}

/// aMule-org #2443: a buddy we served that left is remembered, so a
/// callback request or reask still coming for its BuddyID (either
/// layout) is counted and named with its address and when it left, at
/// most ten a minute; an unknown ID is not; after 5 h it is forgotten.
#[test]
fn relays_for_a_buddy_that_left_are_named() {
    let t0 = Instant::now();
    let mut b = Buddies::new(ours());
    let fw_ip = Ipv4Addr::new(192, 0, 2, 50);
    let fw = Hello::amule(Md4Hash([0x33; 16]), 1234, 4662, "firewalled");
    let buddy_id = UInt128::new(0xABCD_EF01_2345_6789);
    b.expect(buddy_id, fw.user_hash, fw_ip, 0, t0);
    b.accept(3, &fw, fw_ip, t0);
    b.closed(3, t0);
    let asker = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4711);
    let later = t0 + Duration::from_secs(90);
    let named = |a: &[Action]| {
        all_reports(a)
            .into_iter()
            .filter(|r| matches!(r, Report::BuddyRelayForDeparted { .. }))
            .collect::<Vec<_>>()
    };
    let a = b.relay(other_layout(buddy_id), Md4Hash([5; 16]), asker, None, later);
    assert_eq!(
        named(&a),
        [Report::BuddyRelayForDeparted {
            addr: SocketAddrV4::new(fw_ip, 4662),
            what: "callback request",
            left_secs: 90,
        }]
    );
    assert!(named(&b.relay(UInt128::new(1), Md4Hash([5; 16]), asker, None, later)).is_empty());
    for _ in 0..12 {
        b.relay(buddy_id, Md4Hash([5; 16]), asker, None, later);
    }
    assert_eq!(b.view(later).stats.relays_for_departed, 13);
    let a = b.relay(buddy_id, Md4Hash([5; 16]), asker, None, later);
    assert!(named(&a).is_empty(), "ten a minute logged");
    let gone = t0 + crate::buddy::DEPARTED_KEPT;
    b.relay(buddy_id, Md4Hash([5; 16]), asker, None, gone);
    assert_eq!(b.view(gone).stats.relays_for_departed, 14, "forgotten");
}

/// aMule-org #2663: a rendezvous that asks for an endpoint hint gets one
/// from our buddy, naming the served node's IPv4 with the port its `0x51`
/// came from, and a punch; none without the ask, the port or a file, nor
/// to an asker the filters refuse.
#[test]
fn a_buddy_hints_the_served_nodes_endpoint() {
    use ed2k_peer::natt::{transport, EndpointHint, Rendezvous, ASKS_ENDPOINT_HINT};
    let t0 = Instant::now();
    let fw_ip = Ipv4Addr::new(81, 2, 69, 160);
    let mut fw = Hello::amule(Md4Hash([0x33; 16]), 1234, 4662, "firewalled");
    fw.misc2 = Some(ed2k_peer::hello::MiscOptions2 {
        supports_crypt: true,
        ..Default::default()
    });
    let buddy_id = UInt128::new(0x1111_2222_3333_4444);
    let serving = |port| {
        let mut b = Buddies::new(ours());
        b.expect(buddy_id, fw.user_hash, fw_ip, transport::UTP, t0);
        b.note_request_port(&fw.user_hash, port);
        b.accept(3, &fw, fw_ip, t0);
        b
    };
    let asker = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4672);
    let r = |opts, file| Rendezvous {
        user_hash: Md4Hash([0x44; 16]),
        connect_options: opts,
        file: Md4Hash([file; 16]),
        tail: Some((Ipv4Addr::new(203, 0, 113, 9), 4672, 1)),
        requester_udp6: None,
    };
    let udps = |a: &[Action]| -> Vec<crate::download_queue::UdpOut> {
        a.iter()
            .filter_map(|a| match a {
                Action::SendUdp(d) => Some(d.clone()),
                _ => None,
            })
            .collect()
    };
    let mut b = serving(40000);
    let ask = r(0x81 | ASKS_ENDPOINT_HINT, 0x55);
    let a = b.relay_reask(asker, buddy_id.to_be_bytes(), &ask.ping(), t0);
    let u = udps(&a);
    assert_eq!(u.len(), 2, "{a:?}");
    assert!(u
        .iter()
        .all(|d| d.to == asker && d.obfuscate_for == Some(Md4Hash([0x44; 16]))));
    assert_eq!(
        EndpointHint::parse(&u[0].payload[2..]),
        Some(EndpointHint {
            target: Md4Hash([0x44; 16]),
            buddy_id: buddy_id.to_be_bytes(),
            file: Md4Hash([0x55; 16]),
            udp: SocketAddrV4::new(fw_ip, 40000),
            options: 0x01 | transport::UTP,
        })
    );
    assert_eq!(u[1].payload, [0xC5, 0xA1]);
    // None unasked, without the port, without a file, or refused.
    let mut b = serving(40000);
    let a = b.relay_reask(asker, buddy_id.to_be_bytes(), &r(0x81, 0x55).ping(), t0);
    assert!(udps(&a).is_empty());
    let mut b = serving(0);
    assert!(udps(&b.relay_reask(asker, buddy_id.to_be_bytes(), &ask.ping(), t0)).is_empty());
    let mut b = serving(40000);
    let no_file = r(0x81 | ASKS_ENDPOINT_HINT, 0);
    assert!(udps(&b.relay_reask(asker, buddy_id.to_be_bytes(), &no_file.ping(), t0)).is_empty());
    let mut b = serving(40000);
    let a = b.relay_reask_from(asker, false, buddy_id.to_be_bytes(), &ask.ping(), t0);
    assert!(udps(&a).is_empty());
    assert_eq!(sent(&a).len(), 1, "still relayed");
    // aMule-org #2709: while we require obfuscation, none to an asker
    // that cannot take it; obfuscated to one that can.
    let requiring = || {
        let mut o = ours();
        o.misc2 = Some(ed2k_peer::hello::MiscOptions2 {
            supports_crypt: true,
            requests_crypt: true,
            requires_crypt: true,
            ..Default::default()
        });
        let mut b = Buddies::new(o);
        b.expect(buddy_id, fw.user_hash, fw_ip, transport::UTP, t0);
        b.note_request_port(&fw.user_hash, 40000);
        b.accept(3, &fw, fw_ip, t0);
        b
    };
    let plain_ask = r(0x80 | ASKS_ENDPOINT_HINT, 0x55);
    let a = requiring().relay_reask(asker, buddy_id.to_be_bytes(), &plain_ask.ping(), t0);
    assert!(udps(&a).is_empty(), "{a:?}");
    let a = requiring().relay_reask(asker, buddy_id.to_be_bytes(), &ask.ping(), t0);
    assert_eq!(udps(&a).len(), 2, "{a:?}");

    // aMule-org #2989: the served block after the hint, for a requester
    // whose request had a 0x03 (its 0x02 only for one that named its own
    // IPv6); the 0x03 goes no further; a refresh within 3 s that moves
    // the port hints again.
    use ed2k_peer::natt::{udp6_element, EXT_READS_HINT_BLOCK, EXT_SERVED_UDP6};
    let served6: std::net::SocketAddrV6 = "[2001:db8::50]:4672".parse().unwrap();
    let block = udp6_element(EXT_SERVED_UDP6, served6);
    let mut b = serving(40000);
    let kad = SocketAddrV4::new(fw_ip, 40000);
    assert!(b
        .refreshed(fw.user_hash, kad, transport::UTP, block.clone(), t0)
        .is_empty());
    let v6ask = Rendezvous {
        requester_udp6: Some("[2001:db8::9]:4672".parse().unwrap()),
        ..ask
    };
    let mut ping = v6ask.ping();
    ping.extend_from_slice(&[EXT_READS_HINT_BLOCK, 0]);
    let a = b.relay_reask(asker, buddy_id.to_be_bytes(), &ping, t0);
    let u = udps(&a);
    assert_eq!(
        &u[0].payload[2 + 56..],
        &block[..],
        "the 0x02 after the 56 bytes"
    );
    let [PeerPacket::ReaskCallbackTcp { ping: relayed, .. }] = &sent(&a)[..] else {
        panic!()
    };
    assert_eq!(*relayed, v6ask.ping(), "no 0x03 passed on");
    let moved = SocketAddrV4::new(fw_ip, 40001);
    let t1 = t0 + std::time::Duration::from_secs(2);
    let again = udps(&b.refreshed(fw.user_hash, moved, transport::UTP, block.clone(), t1));
    assert_eq!(again.len(), 2);
    assert_eq!(
        EndpointHint::parse(&again[0].payload[2..]).unwrap().udp,
        moved
    );
    let t2 = t0 + std::time::Duration::from_secs(4);
    assert!(
        b.refreshed(fw.user_hash, kad, transport::UTP, block, t2)
            .is_empty(),
        "past 3 s"
    );
}

/// aMule-org #2729: while we require obfuscation, a buddy offer from a node
/// we could reach only plain is not taken; the next, obfuscated one is.
#[test]
fn under_require_a_plain_buddy_offer_is_not_taken() {
    let t0 = Instant::now();
    let mut o = ours();
    o.misc2 = Some(ed2k_peer::hello::MiscOptions2 {
        supports_crypt: true,
        requests_crypt: true,
        requires_crypt: true,
        ..Default::default()
    });
    let mut b = Buddies::new(o);
    let addr = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4662);
    let theirs = Md4Hash([0x22; 16]);
    assert!(b.offer(addr, 4672, theirs, 0, 7, t0).is_empty());
    assert!(!b.has_own());
    let a = b.offer(addr, 4672, theirs, 0x01, 8, t0);
    assert!(matches!(
        &a[..],
        [Action::Connect { obfuscate_for: Some(h), .. }] if *h == theirs
    ));
    // Without "require", a plain offer is taken.
    let mut b = Buddies::new(ours());
    assert_eq!(b.offer(addr, 4672, theirs, 0, 9, t0).len(), 1);
}
