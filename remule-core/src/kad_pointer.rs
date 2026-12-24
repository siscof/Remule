//! The receiving side of the Kad buddy pointer (aMule-org #2568,
//! `CKadPointerCache`, emule-qt ipv6-spec 5.6.1): once callbacks through
//! the buddies a marked record names go unanswered, the pointer at
//! [`ed2k_kad::node::pointer_key`] of the source is looked up, and the
//! buddies it names are asked in turn. One lookup serves every copy of the
//! source.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use ed2k_kad::search::SourceResult;
use ed2k_types::Md4Hash;

use crate::download_queue::BuddyRoute;

/// `KAD_POINTER_MAX_BUDDIES`: the buddies of a pointer tried; storers a
/// republish missed keep older ones.
pub const MAX_BUDDIES: usize = 3;
/// `KAD_POINTER_LOOKUP_SECONDS`: how long a lookup runs
/// (`SEARCHFILE_LIFETIME`).
pub const LOOKUP: Duration = Duration::from_secs(45);
/// `KAD_POINTER_HIT_SECONDS`: how long a lookup that found a pointer is
/// reused.
pub const HIT: Duration = Duration::from_secs(3600);
/// `KAD_POINTER_MAX_RUNNING`: lookups at once at most, as eMuleQt does.
pub const MAX_RUNNING: usize = 5;
/// `KAD_POINTER_MAX_MISSES` (aMule-org #2582): lookups in a row a source
/// with no route but its pointer is kept for when they give no buddy,
/// about an hour at the default reask: the median time a LowID spends
/// without a buddy.
pub const MAX_MISSES: u8 = 4;

/// `EKadPointerVerdict`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    NotTypeThree,
    OtherSource,
    OtherSourceIp,
    NoBuddyRoute,
}

/// `CheckKadPointerRecord` (5.6.1, 5.6.2): a pointer is used only as a
/// type 3 record under the source ID, with a buddy address and a buddy ID
/// that is not all zero, from the public IP of the record that sent us
/// looking. Anyone can store a record under any key; the storer records
/// the IP it came from, and only that is checked. A record with more than
/// one source IP never gets here ([`ed2k_kad::search::source_result`]).
pub fn check(r: &SourceResult, user_hash: Md4Hash, record_ip: Ipv4Addr) -> Verdict {
    if r.source_type != 3 {
        return Verdict::NotTypeThree;
    }
    if r.user_hash != user_hash {
        return Verdict::OtherSource;
    }
    if r.ip != record_ip {
        return Verdict::OtherSourceIp;
    }
    match r.buddy_id {
        Some(id)
            if id.to_be_bytes() != [0; 16] && !r.buddy_ip.is_unspecified() && r.buddy_port != 0 =>
        {
            Verdict::Accepted
        }
        _ => Verdict::NoBuddyRoute,
    }
}

/// `EKadPointerStep`: what a source whose buddies failed does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// No lookup is current: start one, and wait.
    Look,
    /// The lookup runs and has found nothing usable yet.
    Wait,
    /// Ask this buddy; next time look from `next`, past it.
    Use { buddy: BuddyRoute, next: u8 },
    /// Nothing left from the pointer: the buddy route has failed.
    Exhausted,
}

#[derive(Debug)]
struct Entry {
    running: bool,
    /// Until then a running lookup is waited for, a finished one reused.
    expires: Instant,
    record_ip: Ipv4Addr,
    buddies: Vec<BuddyRoute>,
    accepted: u32,
    refused: u32,
}

/// What a finished lookup found (`SOutcome`), for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Outcome {
    pub buddies: usize,
    pub accepted: u32,
    pub refused: u32,
}

/// `CKadPointerCache`: pointer lookups by source user hash. A found
/// pointer is kept an hour, a miss for the source reask interval: a
/// downloader only comes back at its next reask, so a shorter one buys
/// nothing.
#[derive(Debug, Default)]
pub struct PointerCache {
    entries: HashMap<Md4Hash, Entry>,
}

impl PointerCache {
    /// `Next`: the step for a source at `next` in the buddy list, skipping
    /// the buddy it just asked. A source gets each buddy once a round; once
    /// the lookup ended and the list is used up, it is exhausted until the
    /// entry expires.
    pub fn next(&self, user: Md4Hash, next: u8, asked: SocketAddrV4, now: Instant) -> Step {
        let Some(e) = self.entries.get(&user).filter(|e| now < e.expires) else {
            return if next == 0 {
                Step::Look
            } else {
                Step::Exhausted
            };
        };
        for (i, b) in e.buddies.iter().enumerate().skip(next.into()) {
            if b.kad != asked {
                return Step::Use {
                    buddy: *b,
                    next: i as u8 + 1,
                };
            }
        }
        if e.running {
            Step::Wait
        } else {
            Step::Exhausted
        }
    }

    /// Whether another lookup may start now.
    pub fn can_start(&self, now: Instant) -> bool {
        self.running(now) < MAX_RUNNING
    }

    /// Lookups started and not yet finished. One whose end never came (Kad
    /// went away) stops counting once its time is up.
    pub fn running(&self, now: Instant) -> usize {
        self.entries
            .values()
            .filter(|e| e.running && now < e.expires)
            .count()
    }

    /// `Started`: a lookup for a source whose record came from `record_ip`.
    /// Its end is waited for twice its run, then it counts as a miss.
    pub fn started(&mut self, user: Md4Hash, record_ip: Ipv4Addr, now: Instant) {
        self.entries.insert(
            user,
            Entry {
                running: true,
                expires: now + 2 * LOOKUP,
                record_ip,
                buddies: Vec::new(),
                accepted: 0,
                refused: 0,
            },
        );
    }

    /// The lookup running for `user`, if any.
    pub fn is_running(&self, user: Md4Hash) -> bool {
        self.entries.get(&user).is_some_and(|e| e.running)
    }

    /// `Add`: a record the lookup returned. A buddy is listed once, in the
    /// order storers answer. Whether it named a buddy not listed before.
    pub fn add(&mut self, user: Md4Hash, r: &SourceResult) -> (Verdict, bool) {
        let Some(e) = self.entries.get_mut(&user).filter(|e| e.running) else {
            return (Verdict::OtherSource, false);
        };
        let verdict = check(r, user, e.record_ip);
        if verdict != Verdict::Accepted {
            e.refused += 1;
            return (verdict, false);
        }
        e.accepted += 1;
        let kad = SocketAddrV4::new(r.buddy_ip, r.buddy_port);
        if e.buddies.len() >= MAX_BUDDIES || e.buddies.iter().any(|b| b.kad == kad) {
            return (verdict, false);
        }
        e.buddies.push(BuddyRoute {
            kad,
            id: r.buddy_id.unwrap_or_default(),
        });
        (verdict, true)
    }

    /// `Finished`: the lookup ended. A miss is kept `miss`, a hit an hour.
    pub fn finished(&mut self, user: Md4Hash, now: Instant, miss: Duration) -> Option<Outcome> {
        let e = self.entries.get_mut(&user).filter(|e| e.running)?;
        e.running = false;
        e.expires = now + if e.buddies.is_empty() { miss } else { HIT };
        Some(Outcome {
            buddies: e.buddies.len(),
            accepted: e.accepted,
            refused: e.refused,
        })
    }

    /// `Spent` (aMule-org #2582): a source asked every buddy a found
    /// pointer names and none passed on its callback. The pointer is stale,
    /// as when the publisher has a new buddy since: the hit ends now, so
    /// the next reask of any copy of the source looks it up again. Whether
    /// a hit was ended.
    pub fn spent(&mut self, user: Md4Hash, now: Instant) -> bool {
        match self.entries.get_mut(&user) {
            Some(e) if !e.running && !e.buddies.is_empty() && now < e.expires => {
                e.expires = now;
                true
            }
            _ => false,
        }
    }

    /// `Prune`: drops what has expired.
    pub fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, e| now < e.expires);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed2k_types::UInt128;

    fn record(user: Md4Hash, ip: Ipv4Addr, buddy: u8) -> SourceResult {
        SourceResult {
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
        }
    }

    fn at(buddy: u8) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, buddy), 4672)
    }

    /// `CheckKadPointerRecord`: a type 3 record of the source, from the
    /// marked record's IP, with a whole buddy route.
    #[test]
    fn only_a_type_three_record_of_the_source_from_its_ip_is_taken() {
        let user = Md4Hash([1; 16]);
        let ip = Ipv4Addr::new(203, 0, 113, 50);
        let ok = record(user, ip, 7);
        assert_eq!(check(&ok, user, ip), Verdict::Accepted);
        let mut r = ok.clone();
        r.source_type = 5;
        assert_eq!(check(&r, user, ip), Verdict::NotTypeThree);
        assert_eq!(check(&ok, Md4Hash([2; 16]), ip), Verdict::OtherSource);
        assert_eq!(
            check(&ok, user, Ipv4Addr::new(203, 0, 113, 51)),
            Verdict::OtherSourceIp
        );
        for f in [
            |r: &mut SourceResult| r.buddy_id = None,
            |r: &mut SourceResult| r.buddy_id = Some(UInt128::new(0)),
            |r: &mut SourceResult| r.buddy_ip = Ipv4Addr::UNSPECIFIED,
            |r: &mut SourceResult| r.buddy_port = 0,
        ] {
            let mut r = ok.clone();
            f(&mut r);
            assert_eq!(check(&r, user, ip), Verdict::NoBuddyRoute);
        }
    }

    /// `KadPointerCacheTest`: up to three distinct buddies, each once a
    /// round, the one just asked skipped; a hit kept an hour, a miss for
    /// the reask interval; at most five lookups at once.
    #[test]
    fn the_cache_hands_out_each_buddy_once() {
        let t = Instant::now();
        let user = Md4Hash([1; 16]);
        let ip = Ipv4Addr::new(203, 0, 113, 50);
        let mut c = PointerCache::default();
        assert_eq!(c.next(user, 0, at(1), t), Step::Look);
        assert_eq!(c.next(user, 1, at(1), t), Step::Exhausted);
        c.started(user, ip, t);
        assert_eq!(c.next(user, 0, at(1), t), Step::Wait);
        for b in [1, 2, 2, 3, 4, 5] {
            c.add(user, &record(user, ip, b));
        }
        let Step::Use { buddy, next } = c.next(user, 0, at(1), t) else {
            panic!()
        };
        assert_eq!(
            (buddy.kad, next),
            (at(2), 2),
            "the one just asked is skipped"
        );
        let Step::Use { buddy, next } = c.next(user, next, at(2), t) else {
            panic!()
        };
        assert_eq!((buddy.kad, buddy.id, next), (at(3), UInt128::new(3), 3));
        assert_eq!(c.next(user, next, at(3), t), Step::Wait, "three at most");
        let o = c.finished(user, t, Duration::from_secs(900)).unwrap();
        assert_eq!((o.buddies, o.accepted, o.refused), (3, 6, 0));
        assert_eq!(c.next(user, 3, at(3), t), Step::Exhausted);
        // A hit whose buddies all failed is looked up again (#2582).
        let mut spent = PointerCache::default();
        spent.started(user, ip, t);
        assert!(!spent.spent(user, t), "a running lookup");
        spent.add(user, &record(user, ip, 1));
        spent.finished(user, t, Duration::from_secs(900));
        assert!(spent.spent(user, t + Duration::from_secs(5)));
        assert_eq!(
            spent.next(user, 0, at(1), t + Duration::from_secs(5)),
            Step::Look
        );
        assert!(matches!(
            c.next(user, 0, at(9), t + HIT - Duration::from_secs(1)),
            Step::Use { .. }
        ));
        assert_eq!(c.next(user, 0, at(9), t + HIT), Step::Look);

        let miss = Md4Hash([2; 16]);
        c.started(miss, ip, t);
        assert_eq!(
            c.add(miss, &record(miss, Ipv4Addr::new(1, 2, 3, 4), 1)),
            (Verdict::OtherSourceIp, false)
        );
        assert!(c.finished(miss, t, Duration::from_secs(900)).is_some());
        assert_eq!(
            c.next(miss, 0, at(9), t + Duration::from_secs(899)),
            Step::Exhausted
        );
        assert_eq!(
            c.next(miss, 0, at(9), t + Duration::from_secs(900)),
            Step::Look
        );

        for n in 0..MAX_RUNNING as u8 {
            assert!(c.can_start(t));
            c.started(Md4Hash([10 + n; 16]), ip, t);
        }
        assert!(!c.can_start(t));
        assert!(c.can_start(t + 2 * LOOKUP), "a lookup whose end never came");
        c.prune(t + HIT);
        assert!(c.is_empty());
    }
}
