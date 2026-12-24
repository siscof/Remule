// SPDX-License-Identifier: GPL-2.0-or-later
//! The upload queue, credits, and a whole upload from shared files on disk
//! into a part file on disk.

use std::collections::VecDeque;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use ed2k_crypto::credits::IdentState;
use ed2k_formats::known_met::priority;
use ed2k_types::Md4Hash;

use crate::credits::Credits;
use crate::tests_part_file::{data, TempDir};
use crate::upload_queue::{Answer, Asker, QueueAction, UdpReask, UploadConfig, UploadQueue};

fn asker(n: u8) -> Asker {
    Asker {
        user_hash: Md4Hash([n; 16]),
        ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)),
        low_id: false,
        score_ratio: 1.0,
        old_emule: false,
        udp_port: 4672,
        udp_version: 4,
        crypt_udp: false,
        hello: None,
        friend_slot: false,
    }
}

const FILE: Md4Hash = Md4Hash([0xF1; 16]);

/// Two slots: 20 KiB/s at 10 KiB/s each.
fn two_slots() -> UploadQueue {
    UploadQueue::new(UploadConfig {
        max_upload_kbps: 20,
        ..Default::default()
    })
}

fn ask(q: &mut UploadQueue, a: Asker, now: Instant) -> Answer {
    q.request(a, FILE, priority::NORMAL, false, 0, now)
}

#[test]
fn slot_counts_follow_the_limit() {
    let q = UploadQueue::new(UploadConfig::default());
    assert_eq!(q.max_slots(0), 20);
    assert_eq!(q.max_slots(1024 * 1024), 1024 / 10 + 2);
    assert_eq!(q.max_slots(100 << 20), 250);
    let limited = |kbps| {
        UploadQueue::new(UploadConfig {
            max_upload_kbps: kbps,
            ..Default::default()
        })
        .max_slots(0)
    };
    assert_eq!(limited(100), 10);
    assert_eq!(limited(15), 2);
    assert_eq!(limited(5), 2);
}

/// A `SlotAllocation` changed while running: the slot count follows it
/// (at least 1 KiB/s each).
#[test]
fn slot_counts_follow_a_changed_allocation() {
    let mut q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 100,
        ..Default::default()
    });
    assert_eq!(q.max_slots(0), 10);
    let alloc = |kbps| crate::downloader::Tuning {
        slot_allocation_kbps: kbps,
        ..Default::default()
    };
    q.set_tuning(&alloc(25));
    assert_eq!(q.max_slots(0), 4);
    q.set_tuning(&alloc(0));
    assert_eq!(q.config().slot_allocation_kbps, 1);
    assert_eq!(q.max_slots(0), 100);
}

/// `ExtraUploadSlots` (aMule-org #2902, #2914): at 100 KiB/s, 10 KiB/s
/// each, 10 slots; once all 10 are held and the last five seconds' upload
/// stays below 95% of the limit for 5 seconds, one more opens every 2
/// seconds, up to half again (15). Off, or with the line full, the slots
/// stay at 10.
#[test]
fn extra_slots_open_while_the_upload_is_below_the_limit() {
    let run = |extra: bool, fill: bool| {
        let mut q = UploadQueue::new(UploadConfig {
            max_upload_kbps: 100,
            extra_slots: extra,
            ..Default::default()
        });
        let t = Instant::now();
        for n in 1..=30 {
            ask(&mut q, asker(n), t);
        }
        let mut counts = Vec::new();
        for s in 1..=40u64 {
            let now = t + Duration::from_secs(s);
            if fill {
                // The first slot alone fills the line.
                q.sent(&Md4Hash([1; 16]), 100 * 1024, now);
            }
            q.process(0, now);
            counts.push(q.slot_count());
        }
        counts
    };
    let extra = run(true, false);
    // The base slots one a second (all 10 held at the ninth second), then
    // 5 seconds underfilled, then the extra ones two seconds apart.
    assert_eq!(extra[8], 10, "{extra:?}");
    assert_eq!(extra[13], 10, "{extra:?}");
    assert_eq!(extra[14], 11, "{extra:?}");
    assert_eq!(extra[15], 11, "{extra:?}");
    assert_eq!(extra[16], 12, "{extra:?}");
    assert_eq!(*extra.last().unwrap(), 15, "{extra:?}");
    assert_eq!(*run(false, false).iter().max().unwrap(), 10);
    assert_eq!(*run(true, true).iter().max().unwrap(), 10);
}

/// One second at the limit among quiet ones leaves the upload underfilled,
/// read over five seconds (aMule-org #2914): the extra slots still open,
/// where the last second alone would have started the wait again.
#[test]
fn a_single_full_second_does_not_hold_the_extra_slots_back() {
    let mut q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 100,
        extra_slots: true,
        ..Default::default()
    });
    let t = Instant::now();
    for n in 1..=30 {
        ask(&mut q, asker(n), t);
    }
    let mut counts = Vec::new();
    for s in 1..=30u64 {
        let now = t + Duration::from_secs(s);
        if s % 4 == 0 {
            // A burst: the whole limit in one second, now and then.
            q.sent(&Md4Hash([1; 16]), 100 * 1024, now);
        }
        q.process(0, now);
        counts.push(q.slot_count());
    }
    assert!(*counts.last().unwrap() > 10, "{counts:?}");
}

/// Once the line fills, the extra slots close one per 5 seconds, so the
/// rate can settle, not all within a second (aMule-org #2924).
#[test]
fn extra_slots_drain_one_per_five_seconds() {
    let mut q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 100,
        extra_slots: true,
        slot_bytes: 50 * 1024,
        ..Default::default()
    });
    let t = Instant::now();
    for n in 1..=30 {
        ask(&mut q, asker(n), t);
    }
    // Quiet: up to the cap of 15.
    let mut s = 1u64;
    while q.slot_count() < 15 {
        q.process(0, t + Duration::from_secs(s));
        s += 1;
        assert!(s < 60, "the extra slots never opened");
    }
    // Now every slot sends 20 KiB a second: the line is full and each one
    // is past its data share within three seconds.
    let mut kicks = Vec::new();
    for k in 0..20u64 {
        let now = t + Duration::from_secs(s + k);
        let held: Vec<Md4Hash> = q.slots().iter().map(|v| v.user_hash).collect();
        for n in held {
            if let Some(QueueAction::TakeSlot(_)) = q.sent(&n, 20 * 1024, now) {
                kicks.push(k);
            }
        }
        q.process(0, now);
    }
    let in_first_ten = kicks.iter().filter(|k| **k < 10).count();
    assert!(in_first_ten <= 3, "kicked at {kicks:?}");
    assert!(!kicks.is_empty(), "no extra slot ever closed");
}

/// A banned peer first in line keeps its place but gets no slot: the next
/// one does (aMule-org #2554).
#[test]
fn a_banned_peer_is_passed_over_for_a_slot() {
    let mut q = two_slots();
    let t = Instant::now();
    assert_eq!(ask(&mut q, asker(1), t), Answer::Slot);
    assert_eq!(ask(&mut q, asker(2), t), Answer::Queued(1));
    assert_eq!(ask(&mut q, asker(3), t), Answer::Queued(2));
    let banned = |ip: &IpAddr| *ip == IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let t1 = t + Duration::from_secs(2);
    assert_eq!(
        q.process_skipping(0, t1, &banned),
        [QueueAction::GiveSlot(Md4Hash([3; 16]))]
    );
    assert_eq!(q.waiting_count(), 1, "still waiting");
}

#[test]
fn the_first_gets_a_slot_the_others_wait_their_turn() {
    let mut q = two_slots();
    let t = Instant::now();
    assert_eq!(ask(&mut q, asker(1), t), Answer::Slot);
    // Within the second, the next one waits even with a slot free.
    assert_eq!(ask(&mut q, asker(2), t), Answer::Queued(1));
    assert_eq!(ask(&mut q, asker(3), t), Answer::Queued(2));
    assert!(q.process(0, t).is_empty());
    // A second later the free slot goes to the one that waited longest.
    let t1 = t + Duration::from_secs(2);
    assert_eq!(q.process(0, t1), [QueueAction::GiveSlot(Md4Hash([2; 16]))]);
    assert_eq!(q.slot_count(), 2);
    // Full: nobody else.
    assert!(q.process(0, t1 + Duration::from_secs(5)).is_empty());
    // Asking again keeps the place.
    assert_eq!(ask(&mut q, asker(3), t1), Answer::Queued(1));
    assert_eq!(ask(&mut q, asker(1), t1), Answer::Slot);
}

#[test]
fn scores_weigh_waiting_credits_and_priority() {
    let mut q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 10,
        ..Default::default()
    });
    let t = Instant::now();
    ask(&mut q, asker(9), t); // takes a slot
    ask(&mut q, asker(9), t);
    let _ = q.process(0, t);
    // 1 waits 100 s; 2 waits 60 s with credits worth 2.
    let mut a1 = asker(1);
    a1.score_ratio = 1.0;
    q.request(a1, FILE, priority::NORMAL, false, 0, t);
    let mut a2 = asker(2);
    a2.score_ratio = 2.0;
    q.request(
        a2,
        FILE,
        priority::NORMAL,
        false,
        0,
        t + Duration::from_secs(40),
    );
    let now = t + Duration::from_secs(100);
    assert_eq!(q.rank(&Md4Hash([2; 16]), now), Some(1));
    // A file of very high priority beats a long wait.
    q.request(
        asker(3),
        FILE,
        priority::VERY_HIGH,
        false,
        0,
        t + Duration::from_secs(60),
    );
    assert_eq!(q.rank(&Md4Hash([3; 16]), now), Some(2));
    q.request(
        asker(4),
        FILE,
        priority::POWERSHARE,
        false,
        0,
        now - Duration::from_secs(1),
    );
    assert_eq!(q.rank(&Md4Hash([4; 16]), now), Some(1));
    // An old eMule counts half.
    let mut old = asker(5);
    old.old_emule = true;
    q.request(old, FILE, priority::NORMAL, false, 0, t);
    assert!(q.rank(&Md4Hash([5; 16]), now).unwrap() > q.rank(&Md4Hash([1; 16]), now).unwrap());
}

#[test]
fn full_slots_rotate_after_ten_megabytes() {
    let mut q = two_slots();
    let t = Instant::now();
    ask(&mut q, asker(1), t);
    ask(&mut q, asker(2), t);
    let t = t + Duration::from_secs(2);
    q.process(0, t);
    assert_eq!(q.slot_count(), 2);
    // Nobody waits: no rotation, whatever was sent.
    assert_eq!(q.sent(&Md4Hash([1; 16]), 11 << 20, t), None);
    ask(&mut q, asker(3), t);
    q.process(0, t + Duration::from_secs(2));
    let h1 = Md4Hash([1; 16]);
    assert_eq!(q.sent(&h1, 1, t), Some(QueueAction::TakeSlot(h1)));
    assert!(!q.has_slot(&h1));
    // One per round; the waiting peer gets the slot next.
    assert_eq!(q.sent(&Md4Hash([2; 16]), 11 << 20, t), None);
    let actions = q.process(0, t + Duration::from_secs(4));
    assert_eq!(actions, [QueueAction::GiveSlot(Md4Hash([3; 16]))]);
}

/// The friend slot (`GetFriendSlot`): the friend goes first however
/// late it came, and is never sent back to wait.
#[test]
fn the_friend_slot_goes_first_and_stays() {
    let mut q = two_slots();
    let t = Instant::now();
    ask(&mut q, asker(1), t);
    ask(&mut q, asker(2), t);
    let t = t + Duration::from_secs(2);
    q.process(0, t);
    // Two wait, the friend last.
    ask(&mut q, asker(3), t);
    let mut friend = asker(4);
    friend.friend_slot = true;
    let t = t + Duration::from_secs(60);
    ask(&mut q, friend, t);
    let f = Md4Hash([4; 16]);
    assert_eq!(q.rank(&f, t), Some(1), "first in line");
    // A slot comes free: the friend's.
    let h1 = Md4Hash([1; 16]);
    q.process(0, t + Duration::from_secs(2));
    assert_eq!(q.sent(&h1, 11 << 20, t), Some(QueueAction::TakeSlot(h1)));
    let actions = q.process(0, t + Duration::from_secs(4));
    assert_eq!(actions, [QueueAction::GiveSlot(f)]);
    // However much it takes, it keeps it.
    q.process(0, t + Duration::from_secs(6));
    assert_eq!(q.sent(&f, 100 << 20, t + Duration::from_secs(6)), None);
    assert!(q.has_slot(&f));
}

#[test]
fn unreachable_peers_wait_for_their_turn() {
    let mut q = two_slots();
    let t = Instant::now();
    ask(&mut q, asker(1), t);
    // A LowID and a HighID wait, both gone.
    let mut low = asker(2);
    low.low_id = true;
    q.request(low.clone(), FILE, priority::NORMAL, false, 0, t);
    q.request(
        asker(3),
        FILE,
        priority::NORMAL,
        false,
        0,
        t + Duration::from_secs(1),
    );
    q.set_connected(&low.user_hash, false);
    q.set_connected(&Md4Hash([3; 16]), false);
    // The LowID is first but cannot be reached: it is asked to connect
    // (aMule-org #2368), and the HighID is called back.
    let actions = q.process(0, t + Duration::from_secs(3));
    assert_eq!(
        actions,
        [
            QueueAction::AskToConnect(low.user_hash),
            QueueAction::CallBack(Md4Hash([3; 16]))
        ]
    );
    // When the LowID connects again it gets its turn, one over the count.
    assert_eq!(
        q.request(
            low,
            FILE,
            priority::NORMAL,
            false,
            0,
            t + Duration::from_secs(4)
        ),
        Answer::Slot
    );
    assert_eq!(q.slot_count(), 3);
}

/// A LowID whose turn came while it is away is asked to connect once
/// between two of its requests, and no more than two are on their way at
/// once (aMule-org #2368).
#[test]
fn an_away_lowid_is_asked_to_connect_once_per_request() {
    let mut q = two_slots();
    let t = Instant::now();
    ask(&mut q, asker(1), t);
    let lows: Vec<Asker> = (2..=4)
        .map(|n| {
            let mut a = asker(n);
            a.low_id = true;
            a
        })
        .collect();
    for (i, low) in lows.iter().enumerate() {
        q.request(
            low.clone(),
            FILE,
            priority::NORMAL,
            false,
            0,
            t + Duration::from_secs(i as u64),
        );
        q.set_connected(&low.user_hash, false);
    }
    let asked = |a: &[QueueAction]| {
        a.iter()
            .filter_map(|x| match x {
                QueueAction::AskToConnect(h) => Some(*h),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let at = |s| t + Duration::from_secs(s);
    let first = asked(&q.process(0, at(5)));
    assert_eq!(first, [lows[0].user_hash, lows[1].user_hash], "two at once");
    assert_eq!(
        asked(&q.process(0, at(7))),
        [],
        "the two still on their way"
    );
    // Their 30 s over: the third, not the first two again.
    assert_eq!(asked(&q.process(0, at(40))), [lows[2].user_hash]);
    assert_eq!(asked(&q.process(0, at(80))), []);
    // A UDP reask of the first: asked again at its next turn.
    q.udp_reask(lows[0].ip, 4672, FILE, at(81));
    assert_eq!(asked(&q.process(0, at(82))), [lows[0].user_hash]);
}

#[test]
fn limits_on_addresses_and_queue_size() {
    let mut q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 10,
        queue_size: 6,
        ..Default::default()
    });
    let t = Instant::now();
    ask(&mut q, asker(1), t);
    // Three waiting from one address, not a fourth.
    for i in 0..4u8 {
        let mut a = asker(50 + i);
        a.ip = IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9));
        let ans = ask(&mut q, a, t);
        assert_eq!(ans == Answer::Refused, i == 3, "{i}");
    }
    ask(&mut q, asker(2), t);
    ask(&mut q, asker(3), t);
    ask(&mut q, asker(4), t);
    assert_eq!(q.waiting_count(), 6);
    assert_eq!(ask(&mut q, asker(5), t), Answer::Refused);
    // A bigger `QueueSizePref` while running: room for it now.
    q.set_tuning(&crate::downloader::Tuning {
        queue_size: 7,
        ..Default::default()
    });
    assert_eq!(ask(&mut q, asker(5), t), Answer::Queued(7));
    assert_eq!(ask(&mut q, asker(6), t), Answer::Refused);
    // Peers that stop asking are dropped after an hour.
    q.process(0, t + Duration::from_secs(3601));
    assert_eq!(q.waiting_count(), 0);
}

/// One address holds two slots while others can use them, and spare ones
/// up to ten when nobody else can (aMule-org #2043, #2092).
#[test]
fn an_address_over_its_cap_gets_only_spare_slots_up_to_ten() {
    let mut q = UploadQueue::new(UploadConfig::default());
    let t = Instant::now();
    let at = |s: u64| t + Duration::from_secs(s);
    let x = |n: u8| Asker {
        ip: IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)),
        ..asker(100 + n)
    };
    let given = |a: &[QueueAction]| {
        a.iter()
            .filter_map(|a| match a {
                QueueAction::GiveSlot(h) => Some(h.0[0] % 100),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(ask(&mut q, x(1), at(0)), Answer::Slot);
    assert_eq!(ask(&mut q, x(2), at(2)), Answer::Slot);
    // Asked within a second of the last slot: it waits, the only one.
    assert!(matches!(ask(&mut q, x(3), at(2)), Answer::Queued(_)));
    assert_eq!(given(&q.process(0, at(4))), [3], "a spare slot");
    // Another address waits too: it goes first.
    assert!(matches!(ask(&mut q, x(4), at(4)), Answer::Queued(_)));
    let a2 = ask(&mut q, asker(2), at(4));
    assert!(matches!(a2, Answer::Queued(_)), "{a2:?}");
    assert_eq!(given(&q.process(0, at(6))), [2], "the other address first");
    assert_eq!(given(&q.process(0, at(8))), [4], "then the spare one");
    let mut s = 8;
    for n in 5..=11u8 {
        assert!(matches!(ask(&mut q, x(n), at(s)), Answer::Queued(_)));
        s += 2;
        let want: &[u8] = if n <= 10 { &[n] } else { &[] };
        assert_eq!(given(&q.process(0, at(s))), want, "{n}: ten at most");
    }
    assert_eq!(q.slot_count(), 11);
}

/// Addresses of one IPv6 /64 count as one for the queue and slot caps
/// (aMule-org #2043): a host cannot rotate inside its own prefix.
#[test]
fn one_ipv6_slash_64_is_one_address_for_the_caps() {
    let mut q = UploadQueue::new(UploadConfig::default());
    let t = Instant::now();
    let v6 = |n: u8| Asker {
        ip: format!("2a01:db8:5:6::{n}").parse().unwrap(),
        ..asker(100 + n)
    };
    // Others wait, so nobody is let straight in.
    ask(&mut q, asker(1), t);
    ask(&mut q, asker(2), t);
    for n in 1..=4u8 {
        let a = ask(&mut q, v6(n), t);
        assert_eq!(a == Answer::Refused, n == 4, "{n}: {a:?}");
    }
    let mut other = v6(9);
    other.ip = "2a01:db8:5:7::9".parse().unwrap();
    assert!(
        matches!(ask(&mut q, other, t), Answer::Queued(_)),
        "another /64"
    );
}

#[test]
fn a_slot_ends_with_its_connection() {
    let mut q = two_slots();
    let t = Instant::now();
    ask(&mut q, asker(1), t);
    let h = Md4Hash([1; 16]);
    assert_eq!(q.slot_file(&h), Some(FILE));
    q.set_connected(&h, false);
    assert!(!q.has_slot(&h));
    ask(&mut q, asker(2), t + Duration::from_secs(5));
    assert!(q.ended(&Md4Hash([2; 16])));
    assert!(!q.ended(&Md4Hash([2; 16])));
}

#[test]
fn ended_slots_are_counted_successful_or_failed() {
    use crate::upload_queue::SessionStats;
    let mut q = two_slots();
    let t = Instant::now();
    let (h1, h2) = (Md4Hash([1; 16]), Md4Hash([2; 16]));
    // The first gets a slot at once, the second a second later.
    ask(&mut q, asker(1), t);
    ask(&mut q, asker(2), t);
    q.process(0, t + Duration::from_secs(2));
    assert_eq!(q.slot_count(), 2);
    // One sent something and ends 90.5 s on; the other sent nothing.
    q.sent(&h1, 1000, t + Duration::from_secs(10));
    assert!(q.ended_at(&h1, t + Duration::from_millis(90_500)));
    q.set_connected(&h2, false);
    assert!(
        !q.ended_at(&h1, t + Duration::from_secs(100)),
        "counted once"
    );
    assert_eq!(
        q.session_stats(),
        SessionStats {
            successful: 1,
            failed: 1,
            upload_secs: 90,
        }
    );
    // A slot given back for others to have their turn ended too.
    let t = t + Duration::from_secs(200);
    ask(&mut q, asker(1), t);
    ask(&mut q, asker(2), t);
    q.process(0, t + Duration::from_secs(2));
    ask(&mut q, asker(3), t + Duration::from_secs(4));
    q.process(0, t + Duration::from_secs(6));
    assert_eq!(
        q.sent(&h1, 11 << 20, t + Duration::from_secs(30)),
        Some(QueueAction::TakeSlot(h1))
    );
    assert_eq!(q.session_stats().successful, 2);
    assert_eq!(q.session_stats().upload_secs, 90 + 30);
    assert_eq!(q.transferred_up(&h1), 1000 + (11 << 20));
    // A slot that sends nothing still counts successful for a peer sent
    // something before (`GetTransferredUp`: every slot this run), and
    // its time with it; one never sent anything fails.
    let before = q.session_stats();
    let t = t + Duration::from_secs(5_000);
    q.remove(&Md4Hash([3; 16]));
    q.remove(&h2);
    // It waits again since its slot was given back; its turn comes.
    ask(&mut q, asker(1), t);
    q.process(0, t);
    assert!(q.has_slot(&h1));
    assert!(q.ended_at(&h1, t + Duration::from_secs(7)));
    assert_eq!(q.session_stats().successful, before.successful + 1);
    assert_eq!(q.session_stats().upload_secs, before.upload_secs + 7);
    assert_eq!(q.transferred_up(&h2), 0);
}

#[test]
fn credits_are_kept_in_clients_met() {
    let dir = TempDir::new("credits");
    let cfg = dir.0.join("config");
    let now = 1_800_000_000;
    let mut c = Credits::load(&cfg, now).unwrap();
    assert!(c.is_empty());
    let (a, b, idle) = (Md4Hash([1; 16]), Md4Hash([2; 16]), Md4Hash([3; 16]));
    c.add_downloaded(&a, 5 << 20, now);
    c.add_uploaded(&a, 1 << 20, now);
    c.add_uploaded(&b, 100, now - 200 * 86_400);
    assert!(c.set_public_key(&a, &[7; 76], now));
    assert!(!c.set_public_key(&a, &[8; 76], now));
    assert!(c.public_key(&idle).is_none());
    let _ = c.score_ratio(&idle, IdentState::NotAvailable, true);
    c.save().unwrap();

    // Loaded again: b is too old and is dropped.
    let c = Credits::load(&cfg, now).unwrap();
    assert_eq!(c.len(), 1);
    let r = c.get(&a).unwrap();
    assert_eq!((r.downloaded, r.uploaded), (5 << 20, 1 << 20));
    assert_eq!(c.public_key(&a), Some(vec![7; 76]));
    // 5 MiB down against 1 up: min(10, sqrt(5 + 2)) ≈ 2.6.
    let ratio = c.score_ratio(&a, IdentState::Identified, true);
    assert!((ratio - 7f32.sqrt()).abs() < 0.01, "{ratio}");
    // Not identified while we could check: no credit.
    assert_eq!(c.score_ratio(&a, IdentState::Failed, true), 1.0);
}

/// A remule download fetching a file a remule upload session shares, both
/// on disk, the queue deciding the slot, every packet through the codec.
#[test]
fn a_shared_file_uploads_into_a_part_file() {
    use ed2k_codec::Packet;
    use ed2k_peer::download::{Event as DownEvent, Session};
    use ed2k_peer::hello::{CryptSettings, MiscOptions2};
    use ed2k_peer::upload::{Event as UpEvent, UploadSession};
    use ed2k_peer::{Hello, PeerPacket};
    use ed2k_types::ed2k::PARTSIZE;

    use crate::shared::{mtime, ScanOptions, SharedFiles};
    use crate::{Completion, PartFile, SourceView};

    let dir = TempDir::new("upload-e2e");
    let size = 2 * PARTSIZE + 77_777;
    let content = data(size, 99);
    let src = dir.0.join("share");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("book.txt"), &content).unwrap();
    let mut shares = SharedFiles::load(&dir.0.join("config")).unwrap();
    let r = shares.scan(
        &ScanOptions {
            dirs: vec![src.clone()],
            ..Default::default()
        },
        1,
    );
    let p = &r.to_hash[0];
    let h = SharedFiles::hash(p).unwrap();
    shares.add_hashed(p, &h, mtime(&fs::metadata(p).unwrap()), 1);

    let mut queue = two_slots();
    let mut pf = PartFile::create(&dir.temp(), "book.txt", h.ed2k, size).unwrap();
    let hello = |b: u8, id: u32| {
        let mut x = Hello::amule(Md4Hash([b; 16]), id, 4662, "peer");
        x.misc2 = Some(MiscOptions2::amule(0, CryptSettings::default()));
        x
    };
    let wire = |p: Packet, ctx| {
        PeerPacket::parse(Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap(), ctx).unwrap()
    };
    let now = Instant::now();
    let mut last = None;
    let (mut down, first) = {
        let view = SourceView {
            file: &mut pf,
            last_part: &mut last,
            wants_sources: false,
            sender: None,
        };
        Session::connect(hello(0x11, 0x0100_000A), &view, now).unwrap()
    };
    let PeerPacket::Hello(peer_hello) = wire(first, Default::default()) else {
        panic!()
    };
    let downloader = Asker {
        user_hash: peer_hello.user_hash,
        ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        low_id: false,
        score_ratio: 1.0,
        old_emule: false,
        udp_port: 0,
        udp_version: 0,
        crypt_udp: false,
        hello: None,
        friend_slot: false,
    };
    let (mut up, out) = UploadSession::accepted(hello(0x22, 0x0200_000A), peer_hello).unwrap();
    let mut to_down: VecDeque<Packet> = out.send.into();
    let mut uploaded = 0u64;
    let mut done = false;
    while let Some(p) = to_down.pop_front() {
        let mut view = SourceView {
            file: &mut pf,
            last_part: &mut last,
            wants_sources: false,
            sender: None,
        };
        let out = down.handle(wire(p, down.parse_context()), &mut view, now);
        done |= out.events.contains(&DownEvent::NoNeededParts);
        for p in out.send {
            let out = up.handle(wire(p, up.parse_context()), &shares);
            to_down.extend(out.send);
            for e in out.events {
                match e {
                    UpEvent::UploadRequested(file) => {
                        match queue.request(
                            downloader.clone(),
                            file,
                            priority::NORMAL,
                            true,
                            0,
                            now,
                        ) {
                            Answer::Slot => to_down.push_back(up.accept()),
                            Answer::Queued(r) => to_down.push_back(up.queue_rank(r)),
                            Answer::Refused => {}
                        }
                    }
                    UpEvent::BlocksRequested { hash, blocks } => {
                        for b in blocks {
                            let bytes = shares.read_block(&hash, b.clone()).unwrap();
                            uploaded += bytes.len() as u64;
                            let _ = queue.sent(&downloader.user_hash, bytes.len() as u64, now);
                            to_down.extend(up.block_packets(b, &bytes, 0, "book.txt"));
                        }
                    }
                    UpEvent::UploadEnded => {
                        queue.ended(&downloader.user_hash);
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(done, "the download did not finish");
    assert!(uploaded >= size);
    assert_eq!(queue.slot_count(), 0);
    let incoming = dir.incoming();
    let Completion::Done(path) = pf.complete(&incoming).unwrap() else {
        panic!("not complete");
    };
    assert_eq!(fs::read(path).unwrap(), content);
}

/// A peer that downloads from an [`Uploader`](crate::uploader::Uploader):
/// our download session on a part file, packets through the codec.
struct Downloader {
    pf: crate::PartFile,
    last: Option<u16>,
    session: Option<ed2k_peer::download::Session>,
    queued: bool,
}

impl Downloader {
    fn view(&mut self) -> crate::SourceView<'_> {
        crate::SourceView {
            file: &mut self.pf,
            last_part: &mut self.last,
            wants_sources: false,
            sender: None,
        }
    }

    /// Hand `actions` for `conn` to the session, its answers back to the
    /// uploader, until both are quiet. Returns the other actions.
    fn pump(
        &mut self,
        up: &mut crate::uploader::Uploader,
        conn: u64,
        actions: Vec<crate::download_queue::Action>,
        now: Instant,
    ) -> Vec<crate::download_queue::Action> {
        use crate::download_queue::Action;
        use ed2k_codec::Packet;
        use ed2k_peer::download::Event as DownEvent;
        use ed2k_peer::PeerPacket;
        let mut todo: VecDeque<Action> = actions.into();
        let mut rest = Vec::new();
        while let Some(a) = todo.pop_front() {
            match a {
                Action::Send { conn: c, packets } if c == conn => {
                    for p in packets {
                        let mut session = self.session.take().expect("a session");
                        let p = Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap();
                        let p = PeerPacket::parse(p, session.parse_context()).unwrap();
                        let out = session.handle(p, &mut self.view(), now);
                        self.queued |= out
                            .events
                            .iter()
                            .any(|e| matches!(e, DownEvent::Queued { .. }));
                        self.session = Some(session);
                        for p in out.send {
                            let p = Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap();
                            todo.extend(up.packet(conn, p, now));
                        }
                    }
                }
                // Who it is, for the friend list: not this helper's concern.
                Action::Report(crate::download_queue::Report::PeerHello { .. }) => {}
                a => rest.push(a),
            }
        }
        rest
    }
}

/// Our uploader with two slots, both taken, sharing one file; and a
/// downloader for it.
fn callback_setup(dir: &TempDir) -> (crate::uploader::Uploader, Downloader, Vec<u8>, Instant) {
    callback_setup_as(dir, None, None)
}

/// [`callback_setup`] with our key and `clients.met`.
fn callback_setup_as(
    dir: &TempDir,
    identity: Option<std::sync::Arc<ed2k_peer::secident::Identity>>,
    credits: Option<Credits>,
) -> (crate::uploader::Uploader, Downloader, Vec<u8>, Instant) {
    use std::sync::{Arc, Mutex};

    use ed2k_peer::hello::{CryptSettings, MiscOptions2};
    use ed2k_peer::Hello;
    use ed2k_types::ed2k::PARTSIZE;

    use crate::shared::{mtime, ScanOptions, SharedFiles};

    let size = 2 * PARTSIZE + 4_321;
    let content = data(size, 31);
    let src = dir.0.join("share");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("book.txt"), &content).unwrap();
    let mut shares = SharedFiles::load(&dir.0.join("config")).unwrap();
    let r = shares.scan(
        &ScanOptions {
            dirs: vec![src.clone()],
            ..Default::default()
        },
        1,
    );
    let p = &r.to_hash[0];
    let h = SharedFiles::hash(p).unwrap();
    shares.add_hashed(p, &h, mtime(&fs::metadata(p).unwrap()), 1);

    let t0 = Instant::now();
    let mut queue = two_slots();
    assert_eq!(ask(&mut queue, asker(1), t0), Answer::Slot);
    assert_eq!(
        ask(&mut queue, asker(2), t0 + Duration::from_secs(2)),
        Answer::Slot
    );
    let mut ours = Hello::amule(Md4Hash([0x22; 16]), 0x0200_000A, 4662, "sharer");
    ours.misc2 = Some(MiscOptions2::amule(0, CryptSettings::default()));
    let up = crate::uploader::Uploader::new(
        ours,
        identity,
        Arc::new(Mutex::new(shares)),
        queue,
        credits,
    );
    let pf = crate::PartFile::create(&dir.temp(), "book.txt", h.ed2k, size).unwrap();
    let d = Downloader {
        pf,
        last: None,
        session: None,
        queued: false,
    };
    (up, d, content, t0 + Duration::from_secs(4))
}

fn downloader_hello() -> ed2k_peer::Hello {
    use ed2k_peer::hello::{CryptSettings, MiscOptions2};
    // A HighID at 10.0.0.9, listening on 4711.
    let mut h = ed2k_peer::Hello::amule(Md4Hash([0x11; 16]), 0x0900_000A, 4711, "getter");
    h.misc2 = Some(MiscOptions2::amule(0, CryptSettings::default()));
    h
}

/// The downloader asks, waits in the queue, and its connection goes idle.
fn queue_then_go_idle(up: &mut crate::uploader::Uploader, d: &mut Downloader, now: Instant) {
    queue_then_go_idle_as(up, d, downloader_hello(), now)
}

/// [`queue_then_go_idle`], the downloader saying `ours` in its hello.
fn queue_then_go_idle_as(
    up: &mut crate::uploader::Uploader,
    d: &mut Downloader,
    ours: ed2k_peer::Hello,
    now: Instant,
) {
    use crate::download_queue::Action;
    use ed2k_codec::Packet;
    use ed2k_peer::download::Session;
    use ed2k_peer::PeerPacket;

    let (session, hello) = {
        let view = d.view();
        Session::connect(ours, &view, now).unwrap()
    };
    d.session = Some(session);
    let p = Packet::parse_tcp(&hello.to_tcp_bytes().unwrap()).unwrap();
    let PeerPacket::Hello(h) = PeerPacket::parse(p, Default::default()).unwrap() else {
        panic!()
    };
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    let actions = up.accept(1, h, ip, now);
    let rest = d.pump(up, 1, actions, now);
    assert!(rest.is_empty(), "{rest:?}");
    assert!(d.queued, "not queued");
    assert_eq!(up.queue().waiting_count(), 1);

    // Nothing for CONNECTION_TIMEOUT: closed, its place kept.
    assert!(up
        .tick(now + Duration::from_secs(30), &mut || 99)
        .is_empty());
    let a = up.tick(now + Duration::from_secs(41), &mut || 99);
    assert!(matches!(a[..], [Action::Close { conn: 1 }]), "{a:?}");
    assert!(!up.owns(1));
    let mut s = d.session.take().unwrap();
    let _ = s.closed(&mut d.view());
    d.session = Some(s);
    assert_eq!(up.queue().waiting_count(), 1);
}

/// A LowID waiting peer that takes direct UDP callbacks is asked with one
/// `OP_DIRECTCALLBACKREQ` to its Kad port when its turn comes, no server
/// needed (aMule-org #2574).
#[test]
fn a_kad_only_lowid_waiter_is_asked_for_a_direct_callback() {
    use crate::download_queue::Action;
    use ed2k_peer::udp::UdpPacket;

    let dir = TempDir::new("upload-direct-callback");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    up.set_ports(None, Some(4672));
    let mut hello = downloader_hello();
    hello.id = 5;
    hello.kad_port = 4673;
    hello.misc2.as_mut().unwrap().direct_udp_callback = true;
    queue_then_go_idle_as(&mut up, &mut d, hello, now);
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let direct = |a: &[Action]| {
        a.iter()
            .filter_map(|a| match a {
                Action::SendUdp(u) => match UdpPacket::parse(&u.payload, None) {
                    Ok(UdpPacket::DirectCallbackReq {
                        tcp_port,
                        user_hash,
                        ..
                    }) => Some((u.to, tcp_port, user_hash)),
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let a = up.tick(now + Duration::from_secs(45), &mut || 7);
    assert_eq!(
        direct(&a),
        [("10.0.0.9:4673".parse().unwrap(), 4662, Md4Hash([0x22; 16]))],
        "{a:?}"
    );
    assert!(
        !a.iter().any(|a| matches!(a, Action::Connect { .. })),
        "{a:?}"
    );
}

/// A LowID waiting peer whose hello advertised an IPv6 is dialled there
/// when its turn comes, while we dial IPv6; when that brings no hello it is
/// asked to call back at the next tick, and dialled there no more
/// (aMule-org #1940).
#[test]
fn a_lowid_waiter_is_dialled_at_its_advertised_ipv6() {
    use crate::download_queue::Action;
    use ed2k_peer::udp::UdpPacket;

    let dir = TempDir::new("upload-adv6");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    up.set_ports(None, Some(4672));
    up.set_dial_ipv6(true);
    let mut hello = downloader_hello();
    hello.id = 5;
    hello.kad_port = 4673;
    hello.misc2.as_mut().unwrap().direct_udp_callback = true;
    let v6: std::net::Ipv6Addr = "2a00:1::7".parse().unwrap();
    hello.ipv6 = Some(v6);
    let port = hello.port;
    queue_then_go_idle_as(&mut up, &mut d, hello, now);
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let a = up.tick(now + Duration::from_secs(45), &mut || 7);
    let dials: Vec<_> = a
        .iter()
        .filter_map(|a| match a {
            Action::Connect { conn, addr, .. } => Some((*conn, *addr)),
            _ => None,
        })
        .collect();
    assert_eq!(
        dials,
        [(7, std::net::SocketAddr::from((v6, port)))],
        "{a:?}"
    );
    assert!(!a.iter().any(|a| matches!(a, Action::SendUdp(_))), "{a:?}");
    up.closed(7);
    let a = up.tick(now + Duration::from_secs(46), &mut || 8);
    assert!(
        a.iter().any(|a| matches!(a, Action::SendUdp(u)
            if matches!(UdpPacket::parse(&u.payload, None), Ok(UdpPacket::DirectCallbackReq { .. })))),
        "{a:?}"
    );
    assert!(
        !a.iter().any(|a| matches!(a, Action::Connect { .. })),
        "{a:?}"
    );
}

/// A Kad buddy callback is dialled plain, unless our buddy passed on the
/// requester's user hash and its connect options take obfuscation
/// (aMule-org #2952).
#[test]
fn a_buddy_callback_with_the_requester_s_hash_is_dialled_obfuscated() {
    use crate::download_queue::Action;
    use ed2k_types::kad::CallbackRequester;

    let dir = TempDir::new("upload-kad-callback");
    let (mut up, d, _, now) = callback_setup(&dir);
    let file = d.pf.hash();
    let addr = std::net::SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4711);
    let hash = Md4Hash([0x5A; 16]);
    for (n, fields, want) in [
        (11, None, None),
        (12, CallbackRequester::new(0x00, hash), None),
        (13, CallbackRequester::new(0x01, hash), Some(hash)),
    ] {
        let a = up.answer_callback(addr, file, fields, now, &mut || n);
        let [Action::Connect { obfuscate_for, .. }] = a[..] else {
            panic!("{a:?}")
        };
        assert_eq!(obfuscate_for, want, "{fields:?}");
    }
}

/// A LowID waiting peer we also download from, with no direct callback and
/// not on our server, is asked through its Kad buddy when its turn comes,
/// for the file it is our source of; its buddy IP not again within 65 s
/// (aMule-org #2583).
#[test]
fn a_lowid_waiter_we_download_from_is_called_back_through_its_buddy() {
    use crate::download_queue::{Action, BuddyRoute};
    use ed2k_kad::packets::KadPacket;

    let dir = TempDir::new("upload-buddy-callback");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    let mut hello = downloader_hello();
    hello.id = 5;
    queue_then_go_idle_as(&mut up, &mut d, hello, now);
    let route = BuddyRoute {
        kad: std::net::SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: ed2k_types::UInt128::new(0x0102),
    };
    let theirs = Md4Hash([0x44; 16]);
    up.set_buddy_routes([(Md4Hash([0x11; 16]), (route, theirs))].into());
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let asks = |a: &[Action]| {
        a.iter()
            .filter_map(|a| match a {
                Action::SendUdp(u) => match KadPacket::parse(&u.payload) {
                    Ok(KadPacket::CallbackReq {
                        buddy_id,
                        file,
                        tcp_port,
                        requester,
                    }) => Some((
                        u.to,
                        buddy_id,
                        file,
                        tcp_port,
                        requester.map(|r| r.user_hash),
                    )),
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let a = up.tick(now + Duration::from_secs(45), &mut || 7);
    assert_eq!(
        asks(&a),
        [(
            route.kad,
            route.id,
            ed2k_types::UInt128::from_be_bytes(theirs.0),
            4662,
            Some(Md4Hash([0x22; 16]))
        )],
        "{a:?}"
    );
}

/// `OP_PUBLICIP_REQ` is answered with the IP we see the peer at.
#[test]
fn a_public_ip_request_is_answered_with_the_peer_s_ip() {
    use crate::download_queue::Action;
    use ed2k_peer::PeerPacket;

    let dir = TempDir::new("upload-public-ip");
    let (mut up, _, _, now) = callback_setup(&dir);
    up.accept(
        1,
        downloader_hello(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
        now,
    );
    let a = up.packet(1, ed2k_peer::packets::public_ip_req(), now);
    let [Action::Send {
        conn: 1,
        ref packets,
    }] = a[..]
    else {
        panic!("{a:?}")
    };
    let p = ed2k_codec::Packet::parse_tcp(&packets[0].to_tcp_bytes().unwrap()).unwrap();
    assert_eq!(
        PeerPacket::parse(p, Default::default()).unwrap(),
        PeerPacket::PublicIpAnswer(Some(Ipv4Addr::new(10, 0, 0, 9)))
    );
}

#[test]
fn a_waiting_peer_is_called_back_when_a_slot_frees() {
    use crate::download_queue::{Action, Report};
    use crate::Completion;
    use ed2k_codec::Packet;
    use ed2k_peer::download::Session;
    use ed2k_peer::PeerPacket;
    use std::net::SocketAddr;

    let dir = TempDir::new("upload-callback");
    let (mut up, mut d, content, now) = callback_setup(&dir);
    // Checked every day: the file, never verified, is checked once as it
    // is uploaded (`MaybeScheduleVerification`).
    let verifying = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    up.set_reverify(1, verifying.clone());
    queue_then_go_idle(&mut up, &mut d, now);
    let parts = d.session.as_ref().unwrap().peer_parts().cloned();

    // A slot frees: we dial the peer where it said it listens.
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let now = now + Duration::from_secs(45);
    let a = up.tick(now, &mut || 7);
    let [Action::Connect {
        conn: 7,
        addr,
        obfuscate_for: None,
    }] = a[..]
    else {
        panic!("{a:?}")
    };
    assert_eq!(addr, "10.0.0.9:4711".parse::<SocketAddr>().unwrap());
    assert!(up.owns(7));
    assert_eq!(up.queue().slot_count(), 2);

    // Connected: our hello; it takes us for the source it waits on.
    let a = up.connected(7, now);
    let [Action::Send {
        conn: 7,
        ref packets,
    }] = a[..]
    else {
        panic!("{a:?}")
    };
    let p = Packet::parse_tcp(&packets[0].to_tcp_bytes().unwrap()).unwrap();
    let PeerPacket::Hello(h) = PeerPacket::parse(p, Default::default()).unwrap() else {
        panic!()
    };
    let (session, out) = {
        let view = d.view();
        Session::accepted(downloader_hello(), h, &view, parts, now).unwrap()
    };
    d.session = Some(session);
    let mut actions = Vec::new();
    for p in out.send {
        let p = Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap();
        actions.extend(up.packet(7, p, now));
    }
    // The hello answer gives it the slot, and the file goes over.
    let rest = d.pump(&mut up, 7, actions, now);
    let file = d.pf.hash();
    let due: Vec<_> = rest
        .iter()
        .filter(|a| matches!(a, Action::Report(Report::VerifyDue(f)) if *f == file))
        .collect();
    assert_eq!(due.len(), 1, "once, however many blocks");
    assert!(verifying.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
        rest.iter().any(|a| matches!(
            a,
            Action::Report(Report::UploadStarted { user, file: f })
                if *user == Md4Hash([0x11; 16]) && *f == file
        )),
        "{rest:?}"
    );
    assert!(up.sent_total() >= content.len() as u64);
    assert_eq!(up.queue().waiting_count(), 0);
    let Completion::Done(path) = d.pf.complete(&dir.incoming()).unwrap() else {
        panic!("not complete");
    };
    assert_eq!(fs::read(path).unwrap(), content);
    // The file's statistics (`CStatisticFile`): one request (it waited),
    // one slot given (the callback), all its bytes; all time's too.
    let shares = up.shares().lock().unwrap();
    let st = shares.session_stats(&file);
    assert_eq!(
        (st.requests, st.accepts, st.transferred),
        (1, 1, content.len() as u64)
    );
    let (f, _) = shares.get(&file).unwrap();
    assert_eq!(
        (
            f.all_time_requests,
            f.all_time_accepts,
            f.all_time_transferred
        ),
        (1, 1, content.len() as u64)
    );
}

#[test]
fn an_unreachable_peer_loses_its_slot() {
    use crate::download_queue::Action;

    let dir = TempDir::new("upload-callback-fail");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    queue_then_go_idle(&mut up, &mut d, now);
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let now = now + Duration::from_secs(45);
    let a = up.tick(now, &mut || 7);
    assert!(matches!(a[..], [Action::Connect { conn: 7, .. }]));
    // The connection fails.
    up.closed(7);
    assert!(!up.owns(7));
    assert_eq!(up.queue().slot_count(), 1);
    assert_eq!(up.queue().waiting_count(), 0);

    // A dial that connects but never answers our hello times out.
    let dir = TempDir::new("upload-callback-mute");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    queue_then_go_idle(&mut up, &mut d, now);
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let now = now + Duration::from_secs(45);
    let _ = up.tick(now, &mut || 7);
    let _ = up.connected(7, now);
    let a = up.tick(now + Duration::from_secs(41), &mut || 8);
    assert!(
        a.iter().any(|a| matches!(a, Action::Close { conn: 7 })),
        "{a:?}"
    );
    assert_eq!(up.queue().slot_count(), 1);
}

#[test]
fn the_credit_history_carries_the_metadata_block() {
    use ed2k_formats::clients_met::{ClientMeta, ClientsMet, CreditRecord, MetaEntry};
    let dir = crate::tests_part_file::TempDir::new("credit-history");
    let now = 1_800_000_000;
    let mut a = CreditRecord::new(Md4Hash([1; 16]));
    a.uploaded = 10;
    a.last_seen = now;
    let mut b = CreditRecord::new(Md4Hash([2; 16]));
    b.downloaded = 20;
    b.last_seen = now;
    let meta = MetaEntry {
        key: a.key,
        meta: ClientMeta {
            name: "a".into(),
            first_seen: now - 100,
            sessions: 3,
            ..Default::default()
        },
    };
    let met = ClientsMet::save(&[a.clone(), b.clone()], &[meta]);
    std::fs::write(dir.0.join("clients.met"), met.write()).unwrap();
    let credits = crate::credits::Credits::load(&dir.0, now).unwrap();
    let h = credits.history();
    assert_eq!(h.len(), 2);
    assert_eq!(h[0].0.key, a.key);
    assert_eq!(h[0].1.as_ref().unwrap().sessions, 3);
    assert_eq!((h[1].0.downloaded, h[1].1.is_none()), (20, true));
}

/// A reask from the IPv6 a waiting peer advertised in its own hello is
/// its, at its UDP port, when only one waiting peer advertised that IPv6
/// (aMule-org #2827, #3026).
#[test]
fn a_udp_reask_from_an_advertised_ipv6_is_matched() {
    let t0 = Instant::now();
    let mut q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 20,
        queue_size: 100,
        ..Default::default()
    });
    let v6: std::net::Ipv6Addr = "2a00:1::3".parse().unwrap();
    let with_v6 = |n| {
        let mut a = asker(n);
        let mut h = downloader_hello();
        h.ipv6 = Some(v6);
        a.hello = Some(h);
        a
    };
    for n in 1..=3 {
        ask(
            &mut q,
            with_v6(n).clone(),
            t0 + Duration::from_secs(u64::from(n) * 2),
        );
    }
    assert_eq!(q.waiting_count(), 1);
    let t = t0 + Duration::from_secs(60);
    let from = IpAddr::V6(v6);
    assert!(matches!(
        q.udp_reask(from, 4672, FILE, t),
        UdpReask::Waiting { user, .. } if user == Md4Hash([3; 16])
    ));
    // Another port: not its.
    assert!(matches!(
        q.udp_reask(from, 5000, FILE, t),
        UdpReask::Unknown { .. }
    ));
    // Two waiting peers advertised it: neither.
    ask(&mut q, with_v6(4), t0 + Duration::from_secs(10));
    assert_eq!(q.udp_reask(from, 4672, FILE, t), UdpReask::Ambiguous);
}

/// `OP_REASKFILEPING` as `CClientUDPSocket::ProcessPacket` takes it: the
/// waiting peer found by IP and UDP port (or IP alone when it is the only
/// one there), its place kept and its rank given; another file gets no
/// answer; a stranger hears the queue is full only when it nearly is.
#[test]
fn udp_reasks_find_the_waiting_peer() {
    let t0 = Instant::now();
    let mut q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 20,
        queue_size: 100,
        purge_after: Duration::from_secs(3600),
        ..Default::default()
    });
    // Two slots taken, then 3 and 4 wait.
    for n in 1..=4 {
        ask(&mut q, asker(n), t0 + Duration::from_secs(u64::from(n) * 2));
    }
    assert_eq!(q.waiting_count(), 2);
    let ip = |n| IpAddr::V4(Ipv4Addr::new(10, 0, 0, n));
    let t = t0 + Duration::from_secs(60);
    assert_eq!(
        q.udp_reask(ip(4), 4672, FILE, t),
        UdpReask::Waiting {
            user: Md4Hash([4; 16]),
            rank: 2,
            udp_version: 4,
            crypt_udp: false
        }
    );
    // From another port of a lone waiter's IP: still it, the port updated.
    assert!(matches!(
        q.udp_reask(ip(3), 5000, FILE, t),
        UdpReask::Waiting { rank: 1, .. }
    ));
    assert!(matches!(
        q.udp_reask(ip(3), 5000, FILE, t),
        UdpReask::Waiting { rank: 1, .. }
    ));
    assert_eq!(
        q.udp_reask(ip(3), 5000, Md4Hash([9; 16]), t),
        UdpReask::OtherFile {
            user: Md4Hash([3; 16]),
            crypt_udp: false
        }
    );
    // Strangers: room enough, then 50 or fewer places left.
    assert_eq!(
        q.udp_reask(ip(9), 4672, FILE, t),
        UdpReask::Unknown { queue_full: false }
    );
    q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 20,
        queue_size: 49,
        ..Default::default()
    });
    assert_eq!(
        q.udp_reask(ip(9), 4672, FILE, t),
        UdpReask::Unknown { queue_full: true }
    );
    // Two waiting from one address, asking from a third port.
    let mut q = UploadQueue::new(UploadConfig {
        max_upload_kbps: 20,
        queue_size: 100,
        ..Default::default()
    });
    for n in 1..=2 {
        ask(&mut q, asker(n), t0);
    }
    for (n, port) in [(5u8, 1000u16), (6, 2000)] {
        let mut a = asker(n);
        a.ip = ip(7);
        a.udp_port = port;
        ask(&mut q, a, t0);
    }
    assert_eq!(q.udp_reask(ip(7), 3000, FILE, t), UdpReask::Ambiguous);
    assert!(matches!(
        q.udp_reask(ip(7), 2000, FILE, t),
        UdpReask::Waiting { user, .. } if user == Md4Hash([6; 16])
    ));
}

/// A peer waiting in the queue is listed (`GetWaitingList`) with the hello
/// it last sent, also once its connection has closed (aMule keeps its
/// client object), apart from the slots.
#[test]
fn a_waiting_peer_is_listed_with_its_last_hello() {
    let dir = TempDir::new("upload-waiting-list");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    queue_then_go_idle(&mut up, &mut d, now);
    assert_eq!(up.uploads().len(), 2);
    assert!(up.uploads().iter().all(|u| !u.on_queue));
    let w = up.waiting(now);
    assert_eq!(w.len(), 1);
    let w = &w[0];
    assert!(w.on_queue && !w.connected && w.conn.is_none());
    // Gone, so no connection to name (aMule-org #2561).
    assert_eq!(w.connection_route, 0);
    assert_eq!(w.slot.user_hash, Md4Hash([0x11; 16]));
    assert_eq!(w.slot.ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    assert_eq!(w.slot.file, d.pf.hash());
    assert_eq!(w.slot.sent, 0);
    // First in the queue; no credits yet: a ratio of 1.
    assert_eq!((w.rank, w.credit_ratio), (1, 1.0));
    // Its score grows with its wait (`CalculateScoreInternal`).
    let later = up.waiting(now + Duration::from_secs(600));
    assert!(later[0].score > w.score, "{} {}", later[0].score, w.score);
    let hello = w.hello.as_ref().expect("its hello kept");
    assert_eq!((hello.name.as_deref(), hello.port), (Some("getter"), 4711));
    // The queue alone tells the same.
    let q = up.queue().waiting(now);
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].hello.as_ref(), Some(hello));
    assert_eq!(up.queue().hello_of(&Md4Hash([0x11; 16])), Some(hello));
    assert_eq!(up.queue().hello_of(&Md4Hash([0x12; 16])), None);
}

/// `CheckForAggressive`: a peer that asks again within `MIN_REQUESTTIME`
/// scores 3 each time and is banned at 10: its fifth quick request goes
/// unanswered and it leaves the queue. One we download from is spared.
#[test]
fn an_aggressive_peer_is_banned() {
    use std::net::SocketAddrV4;
    use std::sync::Arc;

    use ed2k_peer::udp::UdpPacket;

    use crate::bans::BanList;

    for downloading in [false, true] {
        let dir = TempDir::new("upload-aggressive");
        let (mut up, mut d, _, now) = callback_setup(&dir);
        let bans = Arc::new(BanList::default());
        up.set_bans(bans.clone());
        let user = Md4Hash([0x11; 16]);
        if downloading {
            up.set_downloading([user].into());
        }
        // Its first request, over TCP.
        queue_then_go_idle(&mut up, &mut d, now);
        let v = up
            .queue()
            .hello_of(&user)
            .and_then(|h| h.misc1)
            .map_or(0, |m| m.udp_version);
        let ping = UdpPacket::ReaskFilePing {
            file: d.pf.hash(),
            parts: None,
            complete_sources: None,
        }
        .to_datagram(v);
        let ip = Ipv4Addr::new(10, 0, 0, 9);
        let from = SocketAddrV4::new(ip, 4672);
        // A minute apart: 3, 6, 9, answered.
        for i in 1..=3 {
            let a = up.udp_reask(from, &ping, now + Duration::from_secs(60 * i));
            assert_eq!(a.len(), 1, "answered: {a:?}");
        }
        let at = now + Duration::from_secs(240);
        let a = up.udp_reask(from, &ping, at);
        assert_eq!(bans.is_banned(ip, at), !downloading);
        if downloading {
            assert_eq!(a.len(), 1);
            assert_eq!(up.queue().waiting_count(), 1);
            continue;
        }
        assert!(a.is_empty(), "{a:?}");
        assert_eq!(up.queue().waiting_count(), 0);
        assert_eq!(bans.count(at), 1);
        // Banned, it gets nothing more.
        let at = at + Duration::from_secs(1_000);
        assert!(up.udp_reask(from, &ping, at).is_empty());
    }
}

/// A ban on the IPv6 a peer advertised in its own hello holds when it asks
/// over IPv4; lifting its IPv4 ban lifts that one too (aMule-org #2589).
#[test]
fn a_ban_holds_under_the_advertised_ipv6() {
    use std::net::SocketAddrV4;
    use std::sync::Arc;

    use ed2k_peer::udp::UdpPacket;

    use crate::bans::BanList;

    let dir = TempDir::new("upload-ban-v6");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    let bans = Arc::new(BanList::default());
    up.set_bans(bans.clone());
    let v6: std::net::Ipv6Addr = "2a00:1::9".parse().unwrap();
    let mut hello = downloader_hello();
    hello.ipv6 = Some(v6);
    queue_then_go_idle_as(&mut up, &mut d, hello, now);
    let user = Md4Hash([0x11; 16]);
    let v = up
        .queue()
        .hello_of(&user)
        .and_then(|h| h.misc1)
        .map_or(0, |m| m.udp_version);
    let ping = UdpPacket::ReaskFilePing {
        file: d.pf.hash(),
        parts: None,
        complete_sources: None,
    }
    .to_datagram(v);
    let ip = Ipv4Addr::new(10, 0, 0, 9);
    let from = SocketAddrV4::new(ip, 4672);
    let at = now + Duration::from_secs(60);
    assert_eq!(up.udp_reask(from, &ping, at).len(), 1);
    bans.ban(v6, at);
    bans.ban(ip, at);
    assert!(up.unban(ip));
    assert!(!bans.is_banned(v6, at), "lifted under its IPv6 too");
    bans.ban(v6, at);
    let at = at + Duration::from_secs(60);
    assert!(up.udp_reask(from, &ping, at).is_empty());
    assert_eq!(up.queue().waiting_count(), 0);
}

/// `OP_AICHREQUEST` counts as aggressive too: each answer reads a hash set
/// from disk. A peer that has asked for an upload and then sends four
/// AICH requests in quick succession (3, 6, 9, 12) is banned at the fourth,
/// unanswered.
#[test]
fn aich_requests_count_as_aggressive() {
    use std::sync::Arc;

    use crate::bans::BanList;
    use crate::download_queue::Action;
    use ed2k_codec::Packet;
    use ed2k_peer::PeerPacket;

    let dir = TempDir::new("upload-aich-aggressive");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    let bans = Arc::new(BanList::default());
    up.set_bans(bans.clone());
    queue_then_go_idle(&mut up, &mut d, now);
    // It connects again.
    let hello = ed2k_peer::Hello::to_hello(&downloader_hello()).unwrap();
    let PeerPacket::Hello(h) = PeerPacket::parse(hello, Default::default()).unwrap() else {
        panic!()
    };
    let ip = Ipv4Addr::new(10, 0, 0, 9);
    let t = now + Duration::from_secs(60);
    up.accept(2, h, IpAddr::V4(ip), t);
    let ask = |up: &mut crate::uploader::Uploader, at| {
        let p: Packet =
            ed2k_peer::packets::aich_request(d.pf.hash(), 0, ed2k_types::AichHash([7; 20]));
        up.packet(2, p, at)
    };
    let answered = |a: &[Action]| a.iter().any(|a| matches!(a, Action::Send { conn: 2, .. }));
    for i in 1..=3 {
        let a = ask(&mut up, t + Duration::from_secs(i));
        assert!(answered(&a), "{a:?}");
    }
    assert!(!bans.is_banned(ip, t));
    let a = ask(&mut up, t + Duration::from_secs(4));
    assert!(!answered(&a), "{a:?}");
    assert!(bans.is_banned(ip, t + Duration::from_secs(4)));
}

/// `EC_OP_CLIENT_BAN` and `_UNBAN`: a ban asked for hangs up on the peer
/// and starts its two hours; lifting it also forgets how aggressive the
/// peer was, so its next quick request is answered, not banned again. An
/// address not banned has nothing to lift.
#[test]
fn a_client_is_banned_and_unbanned_as_asked() {
    use std::sync::Arc;

    use crate::bans::BanList;
    use crate::download_queue::Action;
    use ed2k_codec::Packet;
    use ed2k_peer::PeerPacket;

    let dir = TempDir::new("upload-ban-asked");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    let bans = Arc::new(BanList::default());
    up.set_bans(bans.clone());
    queue_then_go_idle(&mut up, &mut d, now);
    let hello = || {
        let p = ed2k_peer::Hello::to_hello(&downloader_hello()).unwrap();
        let PeerPacket::Hello(h) = PeerPacket::parse(p, Default::default()).unwrap() else {
            panic!()
        };
        h
    };
    let ip = Ipv4Addr::new(10, 0, 0, 9);
    let t = now + Duration::from_secs(60);
    up.accept(2, hello(), IpAddr::V4(ip), t);
    let file = d.pf.hash();
    let ask = |up: &mut crate::uploader::Uploader, conn, at| {
        let p: Packet = ed2k_peer::packets::aich_request(file, 0, ed2k_types::AichHash([7; 20]));
        let a = up.packet(conn, p, at);
        a.iter()
            .any(|a| matches!(a, Action::Send { conn: c, .. } if *c == conn))
    };
    // Three quick requests: one more would ban it.
    for i in 1..=3 {
        assert!(ask(&mut up, 2, t + Duration::from_secs(i)));
    }
    assert!(!up.unban(ip), "not banned: nothing to lift");
    let at = t + Duration::from_secs(5);
    let a = up.ban(ip, at);
    assert!(
        a.iter().any(|a| matches!(a, Action::Close { conn: 2 })),
        "{a:?}"
    );
    assert!(bans.is_banned(ip, at));
    assert!(bans.is_banned(ip, at + crate::bans::BAN_TIME - Duration::from_secs(1)));
    assert!(up.unban(ip));
    assert!(!bans.is_banned(ip, at));
    // It connects again and asks at once: answered.
    up.accept(3, hello(), IpAddr::V4(ip), at);
    assert!(ask(&mut up, 3, at + Duration::from_secs(1)));
    assert!(!bans.is_banned(ip, at + Duration::from_secs(1)));
}

/// A peer with no identity (the bare eMule marker for a user hash) is
/// keyed in the upload queue by where it is, so that two of them are two
/// clients (aMule-org #2797, #2566); one with a hash by its hash. No
/// credits are kept for it.
#[test]
fn peers_without_a_user_hash_wait_apart() {
    use crate::uploader::Uploader;
    let mut marker = [0u8; 16];
    marker[5] = 0x0E;
    marker[14] = 0x6F;
    let hello =
        |hash: [u8; 16], port: u16| ed2k_peer::Hello::amule(Md4Hash(hash), 0x0900_000A, port, "x");
    let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let ka = Uploader::queue_key(&hello(marker, 4662), a);
    let kb = Uploader::queue_key(&hello(marker, 4662), b);
    assert_ne!(ka, kb);
    assert!(!ka.is_bad_user_hash());
    assert_eq!(
        ka,
        Uploader::queue_key(&hello(marker, 4662), a),
        "the same again"
    );
    assert_ne!(
        ka,
        Uploader::queue_key(&hello(marker, 4663), a),
        "another port"
    );
    assert_eq!(
        Uploader::queue_key(&hello([7; 16], 4662), a),
        Md4Hash([7; 16])
    );
    // Both wait, apart.
    let mut q = two_slots();
    let t = Instant::now();
    let asker_at = |key: Md4Hash, ip: IpAddr| Asker {
        user_hash: key,
        ip,
        ..asker(1)
    };
    ask(&mut q, asker(9), t);
    ask(&mut q, asker_at(ka, a), t);
    ask(&mut q, asker_at(kb, b), t);
    assert_eq!(q.waiting_count(), 2);

    let dir = TempDir::new("credits-no-hash");
    let mut c = crate::credits::Credits::load(&dir.0, 1).unwrap();
    c.add_uploaded(&Md4Hash(marker), 1000, 1);
    c.add_downloaded(&Md4Hash([0; 16]), 1000, 1);
    assert!(c.is_empty());
}

/// `UpdateAutoUpPriority`: high with at most one client for the file,
/// normal up to 20, low beyond; a shared file on automatic priority
/// follows its clients.
#[test]
fn automatic_upload_priority_follows_the_clients() {
    use crate::upload_queue::auto_up_priority;
    use ed2k_formats::known_met::priority;
    assert_eq!(auto_up_priority(0), priority::HIGH);
    assert_eq!(auto_up_priority(1), priority::HIGH);
    assert_eq!(auto_up_priority(2), priority::NORMAL);
    assert_eq!(auto_up_priority(20), priority::NORMAL);
    assert_eq!(auto_up_priority(21), priority::LOW);

    let dir = TempDir::new("upload-auto-priority");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    queue_then_go_idle(&mut up, &mut d, now);
    let file = d.pf.hash();
    // One client for it (waiting): high, whatever it was.
    assert_eq!(up.queue().queued_for(&file), 1);
    {
        let mut s = up.shares().lock().unwrap();
        let f = s.get_mut(&file).unwrap();
        assert!(f.auto_priority);
        f.up_priority = priority::LOW;
    }
    up.tick(now + Duration::from_secs(50), &mut || 99);
    let s = up.shares().lock().unwrap();
    assert_eq!(s.get(&file).unwrap().0.up_priority, priority::HIGH);
}

/// `GetUpPartStatus`: what a peer has of the file it asks us for, as its
/// file request said, a flag per part of that file.
#[test]
fn an_upload_peer_tells_what_it_has() {
    use ed2k_codec::Packet;
    use ed2k_peer::download::Session;
    use ed2k_peer::PeerPacket;

    let dir = TempDir::new("upload-up-parts");
    let (mut up, mut d, _, now) = callback_setup(&dir);
    let (session, hello) = {
        let view = d.view();
        Session::connect(downloader_hello(), &view, now).unwrap()
    };
    d.session = Some(session);
    let p = Packet::parse_tcp(&hello.to_tcp_bytes().unwrap()).unwrap();
    let PeerPacket::Hello(h) = PeerPacket::parse(p, Default::default()).unwrap() else {
        panic!()
    };
    let actions = up.accept(1, h, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), now);
    d.pump(&mut up, 1, actions, now);
    let w = up.waiting(now);
    assert_eq!(w.len(), 1);
    // A new download: none of its three parts yet.
    assert_eq!(w[0].up_parts, Some(vec![false; 3]));
}

/// `UpdateMeta`: a peer met is in the history with what its hello told,
/// first seen once, each session counted, an empty name keeping the one
/// before; saved, as aMule saves it, only with traffic.
#[test]
fn peers_met_are_in_the_history() {
    use crate::credits::{Credits, MetaUpdate};
    let dir = TempDir::new("credits-meta");
    let mut c = Credits::load(&dir.0, 1_700_000_000).unwrap();
    let (a, b) = (Md4Hash([0xA; 16]), Md4Hash([0xB; 16]));
    let u = MetaUpdate {
        name: "peer a".into(),
        ip: u32::from_le_bytes([10, 0, 0, 1]),
        port: 4662,
        version: 7,
        ..Default::default()
    };
    c.update_meta(&a, &u, 1_700_000_100, true);
    let unnamed = MetaUpdate {
        name: String::new(),
        port: 4663,
        ..u.clone()
    };
    c.update_meta(&a, &unnamed, 1_700_000_200, true);
    c.update_meta(&b, &u, 1_700_000_300, true);
    let h = c.history();
    assert_eq!(h.len(), 2);
    let ma = h
        .iter()
        .find(|(r, _)| r.key == a)
        .unwrap()
        .1
        .clone()
        .unwrap();
    assert_eq!(
        (
            ma.name.as_str(),
            ma.first_seen,
            ma.sessions,
            ma.last_port,
            ma.version
        ),
        ("peer a", 1_700_000_100, 2, 4663, 7)
    );
    // Only a peer with traffic is saved, with its metadata.
    c.add_uploaded(&a, 1000, 1_700_000_400);
    c.save().unwrap();
    let back = Credits::load(&dir.0, 1_700_000_500).unwrap().history();
    assert_eq!(back.len(), 1);
    let m = back[0].1.clone().expect("its metadata");
    assert_eq!((m.name.as_str(), m.sessions), ("peer a", 2));
}

/// `SeeShare`: by default nobody browses our shares (the hello says so
/// and the ask is denied); open to everybody, the list comes back.
#[test]
fn shares_are_browsed_as_see_share_says() {
    use crate::download_queue::Action;
    use crate::uploader::{SEE_SHARES_EVERYBODY, SEE_SHARES_NOBODY};
    use ed2k_codec::{Packet, Reader};
    use ed2k_types::ed2k::client_tcp::Standard;
    use ed2k_types::Protocol;

    let dir = TempDir::new("upload-browse");
    let (mut up, _, _, now) = callback_setup(&dir);
    up.set_see_shares(SEE_SHARES_NOBODY);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    let hello_out = up.accept(1, downloader_hello(), ip, now);
    let our_hello = hello_out
        .iter()
        .find_map(|a| match a {
            Action::Send { packets, .. } => Some(packets[0].clone()),
            _ => None,
        })
        .unwrap();
    let parsed = ed2k_peer::PeerPacket::parse(
        Packet::parse_tcp(&our_hello.to_tcp_bytes().unwrap()).unwrap(),
        Default::default(),
    )
    .unwrap();
    let ed2k_peer::PeerPacket::HelloAnswer(h) = parsed else {
        panic!("{parsed:?}")
    };
    assert!(h.misc1.unwrap().no_view_shared_files);

    let ask = || Packet::new(Protocol::Edonkey, Standard::AskSharedFiles, Vec::new());
    let answer = |a: Vec<Action>| {
        a.iter()
            .find_map(|a| match a {
                Action::Send { packets, .. } => Some(packets[0].clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{a:?}"))
    };
    let logged = |a: &[Action]| -> Vec<String> {
        a.iter()
            .filter_map(|a| match a {
                Action::Report(crate::download_queue::Report::Log(l)) => Some(l.clone()),
                _ => None,
            })
            .collect()
    };
    let out = up.packet(1, ask(), now);
    // aMule's line: the nick and the HighID as a number (10.0.0.9).
    assert_eq!(
        logged(&out),
        ["User getter (167772169) requested your sharedfiles-list -> Denied"]
    );
    let denied = answer(out);
    assert_eq!(denied.opcode, u8::from(Standard::AskSharedDeniedAns));

    up.set_see_shares(SEE_SHARES_EVERYBODY);
    let list = answer(up.packet(1, ask(), now));
    assert_eq!(list.opcode, u8::from(Standard::AskSharedFilesAnswer));
    let mut r = Reader::new(&list.payload);
    assert_eq!(r.u32().unwrap(), 1, "the one shared file");
    r.hash().unwrap();
    // Our HighID and port.
    assert_eq!(r.u32().unwrap(), 0x0200_000A);
    assert_eq!(r.u16().unwrap(), 4662);
    let tags = r.u32().unwrap();
    assert!(tags >= 2, "name and size at least");
    // The folders, by their public names, then the downloads' pseudo-folder.
    let dirs = Packet::new(Protocol::Edonkey, Standard::AskSharedDirs, Vec::new());
    let dirs = answer(up.packet(1, dirs, now));
    assert_eq!(dirs.opcode, u8::from(Standard::AskSharedDirsAns));
    let mut r = Reader::new(&dirs.payload);
    assert_eq!(r.u32().unwrap(), 2);
    let read = |r: &mut Reader| r.string(true, ed2k_codec::LenField::U16, false).unwrap();
    assert_eq!(read(&mut r), "share");
    assert_eq!(read(&mut r), ed2k_peer::packets::INCOMPLETE_SHARED_FILES);
    // One folder's files.
    let in_dir = |name: &str| {
        let mut w = ed2k_codec::Writer::new();
        w.string(
            name,
            ed2k_codec::StrEncoding::Utf8,
            ed2k_codec::LenField::U16,
        );
        Packet::new(
            Protocol::Edonkey,
            Standard::AskSharedFilesDir,
            w.into_bytes(),
        )
    };
    let out = up.packet(1, in_dir("share"), now);
    assert_eq!(
        logged(&out),
        ["User getter (167772169) requested your sharedfiles-list for directory 'share' -> accepted"]
    );
    let files = answer(out);
    assert_eq!(files.opcode, u8::from(Standard::AskSharedFilesDirAns));
    let mut r = Reader::new(&files.payload);
    assert_eq!(read(&mut r), "share");
    assert_eq!(r.u32().unwrap(), 1, "book.txt");
    for unknown in ["nowhere", ed2k_peer::packets::INCOMPLETE_SHARED_FILES] {
        let none = answer(up.packet(1, in_dir(unknown), now));
        let mut r = Reader::new(&none.payload);
        assert_eq!(read(&mut r), unknown);
        assert_eq!(r.u32().unwrap(), 0);
    }
    // A download with a part to give: listed with the incomplete files,
    // and in the whole list, as aMule lists its part files.
    up.shares()
        .lock()
        .unwrap()
        .set_partial(vec![crate::shared::PartialShare {
            info: ed2k_peer::upload::SharedInfo {
                hash: Md4Hash([0x77; 16]),
                name: "coming.iso".into(),
                size: 20_000_000,
                part_hashes: Vec::new(),
                parts: ed2k_peer::PartStatus::Parts(vec![true, false, false]),
                aich_root: None,
                comment: None,
            },
            path: dir.temp().join("001.part"),
            kad_next_source: 0,
        }]);
    let inc = answer(up.packet(1, in_dir(ed2k_peer::packets::INCOMPLETE_SHARED_FILES), now));
    let mut r = Reader::new(&inc.payload);
    assert_eq!(read(&mut r), ed2k_peer::packets::INCOMPLETE_SHARED_FILES);
    assert_eq!(r.u32().unwrap(), 1, "coming.iso");
    assert_eq!(r.hash().unwrap(), Md4Hash([0x77; 16]));
    let list = answer(up.packet(1, ask(), now));
    assert_eq!(
        Reader::new(&list.payload).u32().unwrap(),
        2,
        "book.txt and coming.iso"
    );
    // Closed again: the folder views are denied too.
    up.set_see_shares(SEE_SHARES_NOBODY);
    let denied = answer(up.packet(1, in_dir("share"), now));
    assert_eq!(denied.opcode, u8::from(Standard::AskSharedDeniedAns));
}

/// `GetPublicSharedDirName`: the last component, with those of shared
/// folders above it; a name taken already numbered.
#[test]
fn shared_folders_get_amules_public_names() {
    use crate::shared::public_dir_names;
    use std::path::{PathBuf, MAIN_SEPARATOR as SEP};
    // A root of this system's kind, and its separator, as aMule uses them.
    let root = if cfg!(windows) { "C:\\" } else { "/" };
    let p = |parts: &[&str]| parts.iter().fold(PathBuf::from(root), |d, c| d.join(c));
    let mut trailing = p(&["other", "music"]).into_os_string();
    trailing.push(SEP.to_string());
    let names: Vec<String> = public_dir_names(&[
        p(&["home", "u", "share"]),
        p(&["home", "u", "share", "sub"]),
        p(&["media", "disk", "music"]),
        PathBuf::from(trailing),
        p(&["top"]),
    ])
    .into_iter()
    .map(|(n, _)| n)
    .collect();
    let sub = format!("share{SEP}sub");
    assert_eq!(names, ["share", sub.as_str(), "music", "music_2", "top"]);
    // aMule-org #3020: a root with no public name is left out (`/`); a
    // drive keeps its letter.
    let roots: Vec<String> = public_dir_names(&[PathBuf::from(root)])
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    let expected: &[&str] = if cfg!(windows) { &["C:"] } else { &[] };
    assert_eq!(roots, expected);
}

/// `AddServersFromClient`: the server a peer downloading from us says it
/// is on is reported for the server list, as a source's is.
#[test]
fn a_downloaders_server_is_reported() {
    use crate::download_queue::{Action, Report};
    let dir = TempDir::new("upload-peer-server");
    let (mut up, _, _, now) = callback_setup(&dir);
    let mut hello = downloader_hello();
    let server = std::net::SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 4242);
    hello.server = Some(server);
    let out = up.accept(1, hello, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), now);
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Report(Report::PeerServer(s)) if *s == server)),
        "{out:?}"
    );
    // Who it is, for a friend's record (`CFriend::LinkClient`).
    assert!(out.iter().any(|a| matches!(
        a,
        Action::Report(Report::PeerHello { user, name, ip, port })
            if *user == Md4Hash([0x11; 16]) && name == "getter"
                && *ip == Ipv4Addr::new(10, 0, 0, 9) && *port == 4711
    )));
    let out = up.accept(
        2,
        downloader_hello(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
        now,
    );
    assert!(!out
        .iter()
        .any(|a| matches!(a, Action::Report(Report::PeerServer(_)))));
}

/// `SeeShare` at friends (`vsfaFriends`): a friend sees our shares, anyone
/// else is denied.
#[test]
fn friends_browse_our_shares_when_see_share_says_friends() {
    use crate::download_queue::Action;
    use crate::friends::{Friend, Friends};
    use crate::uploader::SEE_SHARES_FRIENDS;
    use ed2k_codec::Packet;
    use ed2k_types::ed2k::client_tcp::Standard;
    use ed2k_types::Protocol;

    let dir = TempDir::new("upload-browse-friends");
    let (mut up, _, _, now) = callback_setup(&dir);
    let friends = Friends::default();
    up.set_friends(friends.clone());
    up.set_see_shares(SEE_SHARES_FRIENDS);
    up.accept(
        1,
        downloader_hello(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
        now,
    );
    let ask = || Packet::new(Protocol::Edonkey, Standard::AskSharedFiles, Vec::new());
    let opcode = |a: Vec<Action>| {
        a.iter()
            .find_map(|a| match a {
                Action::Send { packets, .. } => Some(packets[0].opcode),
                _ => None,
            })
            .unwrap()
    };
    assert_eq!(
        opcode(up.packet(1, ask(), now)),
        u8::from(Standard::AskSharedDeniedAns),
        "not a friend"
    );
    friends.set(vec![Friend {
        user_hash: Some(Md4Hash([0x11; 16])),
        ip: Ipv4Addr::UNSPECIFIED,
        port: 0,
        slot: false,
    }]);
    assert_eq!(
        opcode(up.packet(1, ask(), now)),
        u8::from(Standard::AskSharedFilesAnswer),
        "a friend, by hash"
    );
}

/// A friend we have the key of must prove its hash before it sees our
/// shares (aMule-org #3020): without a signature to come it is denied, with
/// one asked for its request waits.
#[test]
fn a_friend_with_a_known_key_must_prove_its_hash_to_browse() {
    use crate::download_queue::Action;
    use crate::friends::{Friend, Friends};
    use crate::uploader::SEE_SHARES_FRIENDS;
    use ed2k_codec::Packet;
    use ed2k_types::ed2k::client_tcp::Standard;
    use ed2k_types::Protocol;
    use rand::SeedableRng;

    let ask = || Packet::new(Protocol::Edonkey, Standard::AskSharedFiles, Vec::new());
    let answers = |a: &[Action]| -> Vec<u8> {
        a.iter()
            .flat_map(|a| match a {
                Action::Send { packets, .. } => packets.iter().map(|p| p.opcode).collect(),
                _ => Vec::new(),
            })
            .collect()
    };
    let friend = Md4Hash([0x11; 16]);
    let ck =
        ed2k_formats::cryptkey_dat::CryptKey::generate(&mut rand::rngs::StdRng::seed_from_u64(3))
            .unwrap();
    let identity = std::sync::Arc::new(ed2k_peer::secident::Identity {
        key: ck.private_key().unwrap(),
        public: ck.public_key().unwrap(),
    });
    for with_identity in [false, true] {
        let dir = TempDir::new("upload-browse-proof");
        let mut credits = Credits::load(&dir.0.join("config"), 1).unwrap();
        assert!(credits.set_public_key(&friend, &[7; 76], 1));
        let (mut up, _, _, now) =
            callback_setup_as(&dir, with_identity.then(|| identity.clone()), Some(credits));
        let friends = Friends::default();
        friends.set(vec![Friend {
            user_hash: Some(friend),
            ip: Ipv4Addr::UNSPECIFIED,
            port: 0,
            slot: false,
        }]);
        up.set_friends(friends);
        up.set_see_shares(SEE_SHARES_FRIENDS);
        up.accept(
            1,
            downloader_hello(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            now,
        );
        let a = up.packet(1, ask(), now);
        let sent = answers(&a);
        assert!(
            !sent.contains(&u8::from(Standard::AskSharedFilesAnswer)),
            "{a:?}"
        );
        assert_eq!(
            sent.contains(&u8::from(Standard::AskSharedDeniedAns)),
            !with_identity,
            "denied without a signature to come, held with one"
        );
    }
}

/// Text for a friend we have the key of waits for its signature
/// (aMule-org #3032): with one to come nothing goes out yet; a peer that
/// is no friend gets it at once.
#[test]
fn text_for_a_friend_with_a_known_key_waits_for_its_signature() {
    use crate::download_queue::Action;
    use crate::friends::{Friend, Friends};
    use ed2k_types::ed2k::client_tcp::Standard;
    use rand::SeedableRng;

    let messages = |a: &[Action]| -> usize {
        a.iter()
            .map(|a| match a {
                Action::Send { packets, .. } => packets
                    .iter()
                    .filter(|p| p.opcode == u8::from(Standard::Message))
                    .count(),
                _ => 0,
            })
            .sum()
    };
    let friend = Md4Hash([0x11; 16]);
    let ck =
        ed2k_formats::cryptkey_dat::CryptKey::generate(&mut rand::rngs::StdRng::seed_from_u64(3))
            .unwrap();
    let identity = std::sync::Arc::new(ed2k_peer::secident::Identity {
        key: ck.private_key().unwrap(),
        public: ck.public_key().unwrap(),
    });
    for is_friend in [true, false] {
        let dir = TempDir::new("upload-chat-proof");
        let mut credits = Credits::load(&dir.0.join("config"), 1).unwrap();
        assert!(credits.set_public_key(&friend, &[7; 76], 1));
        let (mut up, _, _, now) = callback_setup_as(&dir, Some(identity.clone()), Some(credits));
        let friends = Friends::default();
        if is_friend {
            friends.set(vec![Friend {
                user_hash: Some(friend),
                ip: Ipv4Addr::UNSPECIFIED,
                port: 0,
                slot: false,
            }]);
        }
        up.set_friends(friends);
        up.accept(
            1,
            downloader_hello(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            now,
        );
        let a = up.chat(friend, None, false, "hi", now, &mut || 2).unwrap();
        assert_eq!(
            messages(&a),
            usize::from(!is_friend),
            "a friend waits for its signature: {a:?}"
        );
    }
}

/// `RequestSharedFileList`: we browse a peer (here another uploader of
/// ours): our hello, then `OP_ASKSHAREDFILES` once it answers, then its
/// list as a report and the connection closed; a refusal, or a
/// connection gone first, fails the browse.
#[test]
fn a_peers_shares_are_browsed() {
    use crate::download_queue::{Action, Report};
    use crate::uploader::{SEE_SHARES_EVERYBODY, SEE_SHARES_NOBODY};
    use ed2k_codec::Packet;
    use std::net::SocketAddrV4;

    let sends = |a: &[Action]| -> Vec<Packet> {
        a.iter()
            .filter_map(|a| match a {
                Action::Send { packets, .. } => Some(packets.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    };
    let reports = |a: &[Action]| -> Vec<Report> {
        a.iter()
            .filter_map(|a| match a {
                Action::Report(r @ (Report::Browsed { .. } | Report::BrowseFailed { .. })) => {
                    Some(r.clone())
                }
                _ => None,
            })
            .collect()
    };
    let dir_a = TempDir::new("browse-us");
    let dir_b = TempDir::new("browse-them");
    let (mut us, _, _, now) = callback_setup(&dir_a);
    let (mut them, _, content, _) = callback_setup(&dir_b);
    them.set_see_shares(SEE_SHARES_EVERYBODY);
    let at = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 4662);

    let a = us.browse(5, at, None, false, now, &mut || 1);
    assert!(matches!(
        a[..],
        [Action::Connect {
            conn: 1,
            obfuscate_for: None,
            ..
        }]
    ));
    let hello = sends(&us.connected(1, now)).remove(0);
    let ed2k_peer::PeerPacket::Hello(h) =
        ed2k_peer::PeerPacket::parse(hello, Default::default()).unwrap()
    else {
        panic!()
    };
    // Back and forth until both are quiet: its hello answer, our ask for
    // its folders (it tells an eMule version), its folders, our ask for
    // each, their files.
    let mut to_us = sends(&them.accept(2, h, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), now));
    let mut done = Vec::new();
    let mut asked_dirs = false;
    while !to_us.is_empty() {
        let mut to_them = Vec::new();
        for p in to_us.drain(..) {
            let a = us.packet(1, p, now);
            to_them.extend(sends(&a));
            done.extend(a);
        }
        for p in to_them {
            asked_dirs |=
                p.opcode == u8::from(ed2k_types::ed2k::client_tcp::Standard::AskSharedDirs);
            to_us.extend(sends(&them.packet(2, p, now)));
        }
    }
    assert!(asked_dirs, "asked for its folders");
    match &reports(&done)[..] {
        [Report::Browsed { id: 5, files, .. }] => {
            assert_eq!(files.0.len(), 1);
            let (dir, f) = &files.0[0];
            assert_eq!(f.size, content.len() as u64);
            assert!(!dir.is_empty(), "listed in its folder");
        }
        other => panic!("{other:?}"),
    }
    assert!(done.iter().any(|a| matches!(a, Action::Close { conn: 1 })));
    us.closed(1);
    assert!(!us.owns(1));

    // Refused.
    them.set_see_shares(SEE_SHARES_NOBODY);
    us.browse(6, at, None, false, now, &mut || 3);
    let hello = sends(&us.connected(3, now)).remove(0);
    let ed2k_peer::PeerPacket::Hello(h) =
        ed2k_peer::PeerPacket::parse(hello, Default::default()).unwrap()
    else {
        panic!()
    };
    let mut asked = Vec::new();
    for p in sends(&them.accept(4, h, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), now)) {
        asked.extend(sends(&us.packet(3, p, now)));
    }
    let mut done = Vec::new();
    for p in asked {
        for q in sends(&them.packet(4, p, now)) {
            done.extend(us.packet(3, q, now));
        }
    }
    assert!(matches!(
        &reports(&done)[..],
        [Report::BrowseFailed { id: 6, .. }]
    ));

    // Obfuscated for the peer's hash when asked; never without the hash.
    let h = Md4Hash([0x44; 16]);
    let a = us.browse(8, at, Some(h), true, now, &mut || 11);
    assert!(matches!(a[..], [Action::Connect { obfuscate_for: Some(x), .. }] if x == h));
    let a = us.browse(9, at, None, true, now, &mut || 12);
    assert!(matches!(
        a[..],
        [Action::Connect {
            obfuscate_for: None,
            ..
        }]
    ));

    // Connected, and then nothing: closed for silence, and failed.
    us.browse(10, at, None, false, now, &mut || 13);
    us.connected(13, now);
    let later = now + ed2k_types::ed2k::CONNECTION_TIMEOUT + Duration::from_secs(1);
    let a = us.tick(later, &mut || 99);
    // (Those left dialling above go the same way.)
    assert!(
        reports(&a)
            .iter()
            .any(|r| matches!(r, Report::BrowseFailed { id: 10, .. })),
        "{a:?}"
    );
    assert!(a.iter().any(|x| matches!(x, Action::Close { conn: 13 })));

    // The connection goes before any answer.
    us.browse(7, at, None, false, now, &mut || 9);
    assert!(matches!(
        &reports(&us.closed(9))[..],
        [Report::BrowseFailed { id: 7, .. }]
    ));
}

/// `SendChatMessage`: to a peer we are not connected to, on a connection
/// opened to it and sent once it says hello; then straight on it.
#[test]
fn a_chat_message_reaches_a_peer() {
    use crate::download_queue::Action;
    use ed2k_codec::Packet;
    use ed2k_types::Md4Hash;
    use std::net::SocketAddrV4;

    let sends = |a: &[Action]| -> Vec<Packet> {
        a.iter()
            .filter_map(|a| match a {
                Action::Send { packets, .. } => Some(packets.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    };
    let dir_a = TempDir::new("chat-us");
    let dir_b = TempDir::new("chat-them");
    let (mut us, _, _, now) = callback_setup(&dir_a);
    let (mut them, _, _, _) = callback_setup(&dir_b);
    let user = Md4Hash([9; 16]);
    assert!(
        us.chat(user, None, false, "hi", now, &mut || 1).is_none(),
        "nowhere to send it"
    );
    let at = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 4662);
    let a = us
        .chat(user, Some(at), false, "hi", now, &mut || 1)
        .unwrap();
    assert!(matches!(a[..], [Action::Connect { conn: 1, .. }]));
    let hello = sends(&us.connected(1, now)).remove(0);
    let ed2k_peer::PeerPacket::Hello(h) =
        ed2k_peer::PeerPacket::parse(hello, Default::default()).unwrap()
    else {
        panic!()
    };
    let mut to_them = Vec::new();
    for p in sends(&them.accept(2, h, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), now)) {
        to_them.extend(sends(&us.packet(1, p, now)));
    }
    let is_message = |p: &Packet| crate::chat::is_message(p);
    assert_eq!(to_them.iter().filter(|p| is_message(p)).count(), 1);
    let m = to_them.iter().find(|p| is_message(p)).unwrap();
    assert_eq!(crate::chat::read_message(m, true).as_deref(), Some("hi"));
    // Connected now: sent at once.
    let a = us.chat(user, None, false, "again", now, &mut || 9).unwrap();
    match &a[..] {
        [Action::Send { conn: 1, packets }] => {
            assert_eq!(
                crate::chat::read_message(&packets[0], true).as_deref(),
                Some("again")
            )
        }
        other => panic!("{other:?}"),
    }
}

/// aMule shares its part files: a peer downloads from us the part we have
/// of a file we are still downloading, checked, and nothing else.
#[test]
fn a_downloads_checked_part_uploads_to_a_peer() {
    use ed2k_codec::Packet;
    use ed2k_peer::download::{Event as DownEvent, Session};
    use ed2k_peer::hello::{CryptSettings, MiscOptions2};
    use ed2k_peer::upload::{Event as UpEvent, UploadSession};
    use ed2k_peer::{Hello, PeerPacket};
    use ed2k_types::ed2k::PARTSIZE;

    use crate::shared::SharedFiles;
    use crate::tests_part_file::{hashes, parts};
    use crate::{PartFile, SourceView};

    let dir = TempDir::new("upload-partial");
    let size = 2 * PARTSIZE + 77_777;
    let content = data(size, 41);
    let h = hashes(&content);
    // Ours: part 1 downloaded and checked, the rest missing.
    let mut ours = PartFile::create(&dir.temp(), "book.txt", h.ed2k, size).unwrap();
    assert!(ours.set_hash_set(h.part_hashes.clone()));
    let mut last = None;
    loop {
        let blocks = ours.reserve_blocks(&mut last, &parts(3, &[1]), 3);
        if blocks.is_empty() {
            break;
        }
        for b in blocks {
            ours.write(b.start, &content[b.start as usize..b.end as usize])
                .unwrap();
            ours.release_block(b);
        }
    }
    ours.flush().unwrap();
    let mut q = crate::download_queue::DownloadQueue::new(crate::download_queue::QueueConfig::new(
        Hello::amule(Md4Hash([1; 16]), 1, 1, "x"),
        dir.0.join("incoming"),
    ));
    assert!(q.add_file(ours));
    let mut shares = SharedFiles::load(&dir.0.join("config")).unwrap();
    shares.set_partial(q.partial_shares());

    // Theirs: an empty download of the same file.
    let their_temp = dir.0.join("their-temp");
    fs::create_dir_all(&their_temp).unwrap();
    let mut pf = PartFile::create(&their_temp, "book.txt", h.ed2k, size).unwrap();
    let mut queue = two_slots();
    let hello = |b: u8, id: u32| {
        let mut x = Hello::amule(Md4Hash([b; 16]), id, 4662, "peer");
        x.misc2 = Some(MiscOptions2::amule(0, CryptSettings::default()));
        x
    };
    let wire = |p: Packet, ctx| {
        PeerPacket::parse(Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap(), ctx).unwrap()
    };
    let now = Instant::now();
    let mut their_last = None;
    let (mut down, first) = {
        let view = SourceView {
            file: &mut pf,
            last_part: &mut their_last,
            wants_sources: false,
            sender: None,
        };
        Session::connect(hello(0x11, 0x0100_000A), &view, now).unwrap()
    };
    let PeerPacket::Hello(peer_hello) = wire(first, Default::default()) else {
        panic!()
    };
    let downloader = Asker {
        user_hash: peer_hello.user_hash,
        ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        low_id: false,
        score_ratio: 1.0,
        old_emule: false,
        udp_port: 0,
        udp_version: 0,
        crypt_udp: false,
        hello: None,
        friend_slot: false,
    };
    let (mut up, out) = UploadSession::accepted(hello(0x22, 0x0200_000A), peer_hello).unwrap();
    let mut to_down: VecDeque<Packet> = out.send.into();
    let mut uploaded = 0u64;
    let mut done = false;
    while let Some(p) = to_down.pop_front() {
        let mut view = SourceView {
            file: &mut pf,
            last_part: &mut their_last,
            wants_sources: false,
            sender: None,
        };
        let out = down.handle(wire(p, down.parse_context()), &mut view, now);
        done |= out.events.contains(&DownEvent::NoNeededParts);
        for p in out.send {
            let out = up.handle(wire(p, up.parse_context()), &shares);
            to_down.extend(out.send);
            for e in out.events {
                match e {
                    UpEvent::UploadRequested(file) => {
                        match queue.request(
                            downloader.clone(),
                            file,
                            priority::NORMAL,
                            true,
                            0,
                            now,
                        ) {
                            Answer::Slot => to_down.push_back(up.accept()),
                            Answer::Queued(r) => to_down.push_back(up.queue_rank(r)),
                            Answer::Refused => {}
                        }
                    }
                    UpEvent::BlocksRequested { hash, blocks } => {
                        for b in blocks {
                            let bytes = shares.read_block(&hash, b.clone()).unwrap();
                            uploaded += bytes.len() as u64;
                            to_down.extend(up.block_packets(b, &bytes, 0, "book.txt"));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(done, "the download did not end with nothing more needed");
    assert_eq!(uploaded, PARTSIZE, "part 1, and only it");
    pf.flush().unwrap();
    assert_eq!(pf.part_status(), parts(3, &[1]));
}

/// `SuspendUpload(file, false)`: a peer whose file cannot be read for now
/// (a download completing) loses its slot but keeps its place in the queue.
#[test]
fn a_suspended_upload_goes_back_in_the_queue() {
    let t0 = Instant::now();
    let mut queue = two_slots();
    assert_eq!(ask(&mut queue, asker(1), t0), Answer::Slot);
    assert_eq!(queue.slot_count(), 1);
    assert!(queue.suspend(&asker(1).user_hash, t0 + Duration::from_secs(1)));
    assert_eq!(queue.slot_count(), 0);
    assert_eq!(queue.waiting_count(), 1, "waiting, not dropped");
    assert!(
        !queue.suspend(&asker(1).user_hash, t0 + Duration::from_secs(2)),
        "no slot now"
    );
}

/// aMule-org #2683: a client found on Kad keeps that origin when it comes
/// back only to download from us (its hello names none, `SF_NONE`).
#[test]
fn a_known_clients_origin_outlives_a_visit_as_a_downloader() {
    use crate::credits::{Credits, MetaUpdate};
    let dir = TempDir::new("credits-origin");
    let mut c = Credits::load(&dir.0, 1_700_000_000).unwrap();
    let a = Md4Hash([0xA; 16]);
    let found = MetaUpdate {
        source_from: 2,
        ..Default::default()
    };
    c.update_meta(&a, &found, 1_700_000_100, true);
    c.update_meta(&a, &MetaUpdate::default(), 1_700_000_200, true);
    let origin = c.history()[0].1.as_ref().unwrap().source_from;
    assert_eq!(origin, 2);
}

/// In a NAT callback both sides dial. Our dial-back, unanswered, is no
/// client connected under the peer's hash, so the peer's own stream (the
/// one it may have kept) is not refused for it (`AttachToAlreadyKnown`);
/// once the peer answers ours, it is.
#[test]
fn an_unanswered_dial_back_is_no_connected_client() {
    use std::sync::{Arc, Mutex};

    use crate::shared::SharedFiles;
    use crate::uploader::Uploader;

    let dir = TempDir::new("natt-unanswered");
    let ip = Ipv4Addr::new(10, 77, 0, 2);
    let now = Instant::now();
    let ours = ed2k_peer::Hello::amule(Md4Hash([0x22; 16]), 3, 4663, "ours");
    let shares = SharedFiles::load(&dir.0.join("config")).unwrap();
    let mut u = Uploader::new(ours, None, Arc::new(Mutex::new(shares)), two_slots(), None);
    let h = Md4Hash([0x11; 16]);
    let mut ids = 0;
    u.answer_direct_callback(
        std::net::SocketAddr::from((ip, 4672)),
        h,
        0,
        now,
        &mut || {
            ids += 1;
            ids
        },
        true,
        crate::download_queue::connection_route::SERVER_HOLE_PUNCH,
    );
    u.connected(1, now);
    assert!(u.connected_as(&h).is_empty(), "unanswered");
    let answer = ed2k_peer::Hello::amule(h, 1, 4662, "theirs")
        .to_hello_answer()
        .unwrap();
    u.packet(1, answer, now);
    assert_eq!(u.connected_as(&h), vec![(IpAddr::V4(ip), 4662, false)]);
}

/// Two streams to one peer, as a NAT callback leaves them: our dial-back
/// (conn 5) and the peer's own (conn 6), the peer asking on ours and then
/// keeping its own.
fn two_streams(dir: &TempDir) -> (crate::uploader::Uploader, Md4Hash, Instant) {
    let (mut up, d, _, now) = callback_setup(dir);
    let file = d.pf.hash();
    let ip = Ipv4Addr::new(10, 0, 0, 9);
    let peer = downloader_hello();
    up.answer_direct_callback(
        std::net::SocketAddr::from((ip, 4711)),
        peer.user_hash,
        0,
        now,
        &mut || 5,
        true,
        crate::download_queue::connection_route::ANSWERED_DIRECT_CALLBACK,
    );
    up.connected(5, now);
    let a = up.accept(6, peer.clone(), IpAddr::V4(ip), now);
    assert!(up.owns(6), "the peer's stream taken: {a:?}");
    up.packet(5, peer.to_hello_answer().unwrap(), now);
    // Both slots are held: it waits.
    up.packet(5, ed2k_peer::packets::start_upload_req(file), now);
    assert_eq!(up.queue().waiting_count(), 1);
    // Its connection is named: our answer to its direct callback request
    // (over uTP), or the stream it opened (aMule-org #2561).
    use crate::download_queue::connection_route as cr;
    let route = up.waiting(now)[0].connection_route;
    assert!(
        [cr::ANSWERED_DIRECT_CALLBACK | cr::UTP, cr::INBOUND].contains(&route),
        "{route:#x}"
    );
    (up, file, now)
}

fn accepted_on(actions: &[crate::download_queue::Action]) -> Vec<crate::download_queue::ConnId> {
    use crate::download_queue::Action;
    let accept = ed2k_peer::packets::accept_upload_req();
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send { conn, packets } if packets.contains(&accept) => Some(*conn),
            _ => None,
        })
        .collect()
}

/// The slot goes on the stream the peer was heard from last, not the one
/// it asked on and then gave up; for the file it asked for.
#[test]
fn a_slot_goes_on_the_stream_the_peer_kept() {
    use crate::download_queue::{Action, Report};

    let dir = TempDir::new("natt-slot-kept");
    let (mut up, file, now) = two_streams(&dir);
    let later = now + Duration::from_secs(1);
    up.packet(6, ed2k_peer::packets::hash_set_request(file), later);
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let a = up.tick(later + Duration::from_secs(1), &mut || 99);
    assert_eq!(accepted_on(&a), [6], "{a:?}");
    assert!(a.iter().any(|x| matches!(
        x,
        Action::Report(Report::UploadStarted { file: f, .. }) if *f == file
    )));
}

/// A slot given on the stream the peer then gives up moves, when that
/// stream closes, to the one it kept, told again there.
#[test]
fn a_slot_moves_to_the_kept_stream_when_the_other_closes() {
    let dir = TempDir::new("natt-slot-moves");
    let (mut up, file, now) = two_streams(&dir);
    // The peer still on ours when the slot comes.
    let later = now + Duration::from_millis(500);
    up.packet(5, ed2k_peer::packets::hash_set_request(file), later);
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let a = up.tick(now + Duration::from_secs(1), &mut || 99);
    assert_eq!(accepted_on(&a), [5], "{a:?}");
    let a = up.closed(5);
    assert_eq!(accepted_on(&a), [6], "{a:?}");
    // Closing the stream that holds it, with no other: nothing to move.
    assert!(accepted_on(&up.closed(6)).is_empty());
}

/// A callback dialled plain is dialled again, obfuscated, once an `0xAD`
/// brings the requester's hash, unless the requester is connected by then
/// (aMule-org #2952).
#[test]
fn a_plain_kad_callback_is_dialled_again_with_the_hash() {
    use crate::download_queue::Action;
    use ed2k_types::kad::CallbackRequester;

    let dir = TempDir::new("upload-kad-callback-again");
    let (mut up, d, _, now) = callback_setup(&dir);
    let file = d.pf.hash();
    let addr = std::net::SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 4711);
    // The requester connected meanwhile, with that hash.
    let p = ed2k_codec::Packet::parse_tcp(
        &downloader_hello()
            .to_hello()
            .unwrap()
            .to_tcp_bytes()
            .unwrap(),
    )
    .unwrap();
    let ed2k_peer::PeerPacket::Hello(h) =
        ed2k_peer::PeerPacket::parse(p, Default::default()).unwrap()
    else {
        panic!()
    };
    up.accept(1, h, IpAddr::V4(*addr.ip()), now);
    let known = CallbackRequester::new(0x01, Md4Hash([0x11; 16])).unwrap();
    assert!(up
        .answer_callback_again(addr, file, known, now, &mut || 21)
        .is_empty());
    // Another node there is dialled, obfuscated.
    let fields = CallbackRequester::new(0x01, Md4Hash([0x5A; 16])).unwrap();
    let a = up.answer_callback_again(addr, file, fields, now, &mut || 22);
    let [Action::Connect { obfuscate_for, .. }] = a[..] else {
        panic!("{a:?}")
    };
    assert_eq!(obfuscate_for, Some(fields.user_hash));
}

/// `GetObfuscationStatus` for a peer's history (aMule-org #1961): enabled
/// only on an obfuscated connection that one side asked for, else what
/// the peer and our settings allow.
#[test]
fn a_history_records_the_live_obfuscation() {
    use crate::credits::{
        MetaUpdate, OBST_DISABLED, OBST_ENABLED, OBST_NOT_SUPPORTED, OBST_SUPPORTED,
    };
    use crate::obfuscation::Obfuscation;
    let ours = Obfuscation::default();
    let quiet = Obfuscation {
        requested: false,
        ..ours
    };
    let off = Obfuscation {
        supported: false,
        requested: false,
        required: false,
    };
    let peer = |obfuscation, requests_crypt| MetaUpdate {
        obfuscation,
        requests_crypt,
        ..Default::default()
    };
    for (meta, ours, live, want) in [
        (peer(OBST_SUPPORTED, false), ours, true, OBST_ENABLED),
        (peer(OBST_SUPPORTED, false), ours, false, OBST_SUPPORTED),
        (peer(OBST_SUPPORTED, true), quiet, true, OBST_ENABLED),
        (peer(OBST_SUPPORTED, false), quiet, true, OBST_SUPPORTED),
        (
            peer(OBST_NOT_SUPPORTED, false),
            ours,
            false,
            OBST_NOT_SUPPORTED,
        ),
        (peer(OBST_SUPPORTED, true), off, true, OBST_DISABLED),
    ] {
        let mut m = meta.clone();
        m.settle_obfuscation(&ours, live);
        assert_eq!(m.obfuscation, want, "{meta:?} {ours:?} live {live}");
    }
}

/// A peer already connected is browsed over that connection, not a new
/// one a LowID could not take, which stays open after (aMule-org #1117).
#[test]
fn a_connected_peer_is_browsed_over_its_connection() {
    use crate::download_queue::{Action, Report};
    use crate::uploader::SEE_SHARES_EVERYBODY;
    use ed2k_codec::Packet;
    use std::net::SocketAddrV4;

    let sends = |a: &[Action]| -> Vec<Packet> {
        a.iter()
            .filter_map(|a| match a {
                Action::Send { packets, .. } => Some(packets.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    };
    let dir_a = TempDir::new("browse-open-us");
    let dir_b = TempDir::new("browse-open-them");
    let (mut us, _, _, now) = callback_setup(&dir_a);
    let (mut them, _, _, _) = callback_setup(&dir_b);
    them.set_see_shares(SEE_SHARES_EVERYBODY);
    let at = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 4662);
    // It connects to us (here to browse us; its ask is not let through).
    them.browse(
        1,
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4662),
        None,
        false,
        now,
        &mut || 1,
    );
    let hello = sends(&them.connected(1, now)).remove(0);
    let ed2k_peer::PeerPacket::Hello(h) =
        ed2k_peer::PeerPacket::parse(hello, Default::default()).unwrap()
    else {
        panic!()
    };
    let their_hash = h.user_hash;
    let exchange = |us: &mut crate::uploader::Uploader,
                    them: &mut crate::uploader::Uploader,
                    mut to_them: Vec<Packet>| {
        let mut done = Vec::new();
        while !to_them.is_empty() {
            let mut to_us = Vec::new();
            for p in to_them.drain(..) {
                to_us.extend(sends(&them.packet(1, p, now)));
            }
            for p in to_us {
                let a = us.packet(2, p, now);
                to_them.extend(sends(&a));
                done.extend(a);
            }
        }
        done
    };
    for p in sends(&us.accept(2, h, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)), now)) {
        them.packet(1, p, now);
    }
    assert!(us.owns(2));

    let a = us.browse(7, at, Some(their_hash), false, now, &mut || 99);
    assert!(
        !a.iter().any(|x| matches!(x, Action::Connect { .. })),
        "{a:?}"
    );
    let asks = sends(&a);
    assert_eq!(asks.len(), 1, "{a:?}");
    let done = exchange(&mut us, &mut them, asks);
    assert!(
        done.iter()
            .any(|x| matches!(x, Action::Report(Report::Browsed { id: 7, .. }))),
        "{done:?}"
    );
    assert!(!done.iter().any(|x| matches!(x, Action::Close { conn: 2 })));
    assert!(us.owns(2));
}

/// The peer asking on its other stream while the slot runs on ours: the
/// slot moves there, the transfer on ours ends quietly, and ours closes
/// a few seconds later unless the peer uses it again (aMule-org #2686).
#[test]
fn a_slot_taken_on_the_other_stream_ends_the_first() {
    use crate::download_queue::Action;
    let dir = TempDir::new("natt-slot-swap");
    let (mut up, file, now) = two_streams(&dir);
    let later = now + Duration::from_millis(500);
    up.packet(5, ed2k_peer::packets::hash_set_request(file), later);
    up.queue_mut().ended(&Md4Hash([1; 16]));
    let a = up.tick(now + Duration::from_secs(1), &mut || 99);
    assert_eq!(accepted_on(&a), [5], "{a:?}");
    // It asks on its own stream.
    let t = now + Duration::from_secs(2);
    let a = up.packet(6, ed2k_peer::packets::start_upload_req(file), t);
    assert_eq!(accepted_on(&a), [6], "{a:?}");
    // Ours stays a moment, then closes.
    let a = up.tick(t + Duration::from_secs(1), &mut || 99);
    assert!(
        !a.iter().any(|x| matches!(x, Action::Close { conn: 5 })),
        "{a:?}"
    );
    let a = up.tick(t + crate::uploader::GIVEN_UP_GRACE, &mut || 99);
    assert!(
        a.iter().any(|x| matches!(x, Action::Close { conn: 5 })),
        "{a:?}"
    );
    assert!(up.owns(6) && !up.owns(5));
}
