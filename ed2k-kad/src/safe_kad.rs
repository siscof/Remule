// SPDX-License-Identifier: GPL-2.0-or-later
//! `CSafeKad` (`kademlia/net/SafeKad.cpp`), the Kad node protection that
//! aMule turns on by default since aMule-org #2987: a node may change its
//! Kad ID at most once an hour. A refused change between two verified
//! identities marks its address problematic, a second one within five
//! minutes bans the address from Kad for four hours. Off, it accepts every
//! node and forgets what it recorded.
//!
//! Times are seconds; nothing here sends or logs: the callers say what a
//! ban is worth.

use std::collections::{BTreeMap, BTreeSet};

use ed2k_types::UInt128;

/// `MAX_TRACKED_NODES`
pub const MAX_TRACKED_NODES: usize = 10_000;
/// `MAX_PROBLEMATIC_NODES`
pub const MAX_PROBLEMATIC_NODES: usize = 10_000;
/// `MAX_BANNED_ADDRESSES`
pub const MAX_BANNED_ADDRESSES: usize = 1_000;
/// `MIN_ID_CHANGE_INTERVAL`: a node may change its ID once an hour.
pub const MIN_ID_CHANGE_INTERVAL: u64 = 3600;
/// `MAX_BAN_TIME`
pub const MAX_BAN_TIME: u64 = 4 * 3600;
/// `MAX_PROBLEMATIC_TIME`: a problematic address arms the ban this long.
pub const MAX_PROBLEMATIC_TIME: u64 = 300;
/// `MIN_PORT_VERIFIABLE_VERSION`: below it the handshake cannot prove the
/// port, and an unverified identity change is refused outright.
pub const MIN_PORT_VERIFIABLE_VERSION: u8 = 0x08;
/// `NODE_MAX_REFERENCE_AGE`
const NODE_MAX_REFERENCE_AGE: u64 = 3600;
/// `BAN_MAX_REFERENCE_AGE`: no shorter than a ban.
const BAN_MAX_REFERENCE_AGE: u64 = MAX_BAN_TIME;
/// `PROBLEMATIC_MAX_REFERENCE_AGE`
const PROBLEMATIC_MAX_REFERENCE_AGE: u64 = 300;
/// `CLEANUP_INTERVAL`
const CLEANUP_INTERVAL: u64 = 600;

/// `CKadAgedMap`: entries with the time each was last referenced, the
/// oldest found at once.
#[derive(Debug, Clone)]
struct AgedMap<K: Ord + Copy, E> {
    map: BTreeMap<K, (E, u64)>,
    age: BTreeSet<(u64, K)>,
}

impl<K: Ord + Copy, E> Default for AgedMap<K, E> {
    fn default() -> Self {
        AgedMap {
            map: BTreeMap::new(),
            age: BTreeSet::new(),
        }
    }
}

impl<K: Ord + Copy, E: Clone> AgedMap<K, E> {
    fn get(&self, k: &K) -> Option<(E, u64)> {
        self.map.get(k).cloned()
    }

    fn set(&mut self, k: K, e: E, referenced: u64) {
        if let Some((_, old)) = self.map.insert(k, (e, referenced)) {
            self.age.remove(&(old, k));
        }
        self.age.insert((referenced, k));
    }

    fn erase(&mut self, k: &K) {
        if let Some((_, t)) = self.map.remove(k) {
            self.age.remove(&(t, *k));
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn oldest(&self) -> Option<(u64, K)> {
        self.age.first().copied()
    }

    /// Drops what nothing referenced within `horizon`.
    fn expire(&mut self, now: u64, horizon: u64) {
        while let Some((t, k)) = self.oldest() {
            if now.saturating_sub(t) <= horizon {
                break;
            }
            self.erase(&k);
        }
    }

    /// Room for one more, the oldest dropped.
    fn make_room(&mut self, max: usize) {
        if self.len() >= max {
            if let Some((_, k)) = self.oldest() {
                self.erase(&k);
            }
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.age.clear();
    }
}

/// `sTracked`
#[derive(Debug, Clone, Copy)]
struct Tracked {
    last_id: UInt128,
    /// The last rotation that escalated; `last_id` while there is none.
    escalated_id: UInt128,
    last_id_change: u64,
    id_verified: bool,
}

/// An address: IP (host order) and Kad UDP port.
type Addr = (u32, u16);

/// `CSafeKad`
#[derive(Debug, Clone)]
pub struct SafeKad {
    enabled: bool,
    tracked: AgedMap<Addr, Tracked>,
    /// When each address first failed.
    problematic: AgedMap<Addr, u64>,
    /// When each IP was banned.
    banned: AgedMap<u32, u64>,
    last_cleanup: u64,
}

impl Default for SafeKad {
    fn default() -> Self {
        SafeKad {
            enabled: true,
            tracked: AgedMap::default(),
            problematic: AgedMap::default(),
            banned: AgedMap::default(),
            last_cleanup: 0,
        }
    }
}

impl SafeKad {
    /// `SetEnabled`: off accepts every node and forgets what was recorded,
    /// bans included.
    pub fn set_enabled(&mut self, on: bool) {
        self.enabled = on;
        if !on {
            self.clear();
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// `Clear`
    pub fn clear(&mut self) {
        self.tracked.clear();
        self.problematic.clear();
        self.banned.clear();
        self.last_cleanup = 0;
    }

    /// `TrackNode`: the identity the node at this address claims. False if
    /// the change was refused; the second value: whether it ended in a new
    /// ban.
    pub fn track_node(
        &mut self,
        ip: u32,
        port: u16,
        id: UInt128,
        verified: bool,
        now: u64,
    ) -> (bool, bool) {
        if !self.enabled {
            return (true, false);
        }
        if self.is_banned(ip, now) {
            return (false, false);
        }
        let addr = (ip, port);
        let Some((mut t, referenced)) = self.tracked.get(&addr) else {
            self.cleanup(now);
            self.tracked.make_room(MAX_TRACKED_NODES);
            self.tracked.set(
                addr,
                Tracked {
                    last_id: id,
                    escalated_id: id,
                    last_id_change: now,
                    id_verified: verified,
                },
                now,
            );
            return (true, false);
        };
        let mut accepted = true;
        let mut newly_banned = false;
        if id != t.last_id {
            if t.id_verified && !verified {
                accepted = false;
            } else if !t.id_verified && verified {
                t.last_id = id;
                t.escalated_id = id;
                t.last_id_change = now;
            } else if now.saturating_sub(t.last_id_change) < MIN_ID_CHANGE_INTERVAL {
                accepted = false;
                // Repeating the same change counts once.
                if verified && id != t.escalated_id {
                    t.escalated_id = id;
                    newly_banned = self.escalate(ip, port, now);
                }
            } else {
                t.last_id = id;
                t.escalated_id = id;
                t.last_id_change = now;
            }
        }
        let referenced = if accepted || t.id_verified {
            now
        } else {
            referenced
        };
        t.id_verified |= verified;
        if self.is_banned(ip, now) {
            self.tracked.erase(&addr);
        } else {
            self.tracked.set(addr, t, referenced);
        }
        (accepted, newly_banned)
    }

    /// `Escalate`: problematic the first time, banned if it was already.
    fn escalate(&mut self, ip: u32, port: u16, now: u64) -> bool {
        if self.is_problematic(ip, port, now) {
            return self.ban(ip, now);
        }
        self.track_problematic(ip, port, now);
        false
    }

    /// `TrackProblematicNode`: the address misbehaved.
    pub fn track_problematic(&mut self, ip: u32, port: u16, now: u64) {
        if self.is_banned(ip, now) {
            return;
        }
        let addr = (ip, port);
        let failed = match self.problematic.get(&addr) {
            Some((failed, _)) => failed,
            None => {
                self.cleanup(now);
                self.problematic.make_room(MAX_PROBLEMATIC_NODES);
                now
            }
        };
        self.problematic.set(addr, failed, now);
    }

    /// `BanAddress`: true only for an address not banned already.
    pub fn ban(&mut self, ip: u32, now: u64) -> bool {
        self.cleanup(now);
        let new = self.banned.get(&ip).is_none();
        if new {
            self.banned.make_room(MAX_BANNED_ADDRESSES);
        }
        self.banned.set(ip, now, now);
        self.drop_all_ports_of(ip);
        new
    }

    fn ports_of<E: Clone>(m: &AgedMap<Addr, E>, ip: u32) -> Vec<u16> {
        m.map
            .range((ip, 0)..=(ip, u16::MAX))
            .map(|(a, _)| a.1)
            .collect()
    }

    fn drop_all_ports_of(&mut self, ip: u32) {
        for port in Self::ports_of(&self.tracked, ip) {
            self.tracked.erase(&(ip, port));
        }
        for port in Self::ports_of(&self.problematic, ip) {
            self.problematic.erase(&(ip, port));
        }
    }

    /// `IsBanned`
    pub fn is_banned(&mut self, ip: u32, now: u64) -> bool {
        let Some((at, _)) = self.banned.get(&ip) else {
            return false;
        };
        if now.saturating_sub(at) > MAX_BAN_TIME {
            self.banned.erase(&ip);
            return false;
        }
        self.banned.set(ip, at, now);
        true
    }

    /// `IsProblematic`
    pub fn is_problematic(&mut self, ip: u32, port: u16, now: u64) -> bool {
        let addr = (ip, port);
        if let Some((failed, _)) = self.problematic.get(&addr) {
            if now.saturating_sub(failed) > MAX_PROBLEMATIC_TIME {
                self.problematic.erase(&addr);
            } else {
                self.problematic.set(addr, failed, now);
                return true;
            }
        }
        self.is_banned(ip, now)
    }

    /// `IsBadNode`, for a node's own claim (its hello): true when it must
    /// not be used or added. Records the claim. `one_per_ip` refuses a
    /// second port at an address with a tracked node. The second value:
    /// whether it ended in a new ban.
    #[allow(clippy::too_many_arguments)]
    pub fn is_bad_node(
        &mut self,
        ip: u32,
        port: u16,
        id: UInt128,
        kad_version: u8,
        verified: bool,
        one_per_ip: bool,
        now: u64,
    ) -> (bool, bool) {
        if !self.enabled {
            return (false, false);
        }
        if now.saturating_sub(self.last_cleanup) > CLEANUP_INTERVAL {
            self.cleanup(now);
        }
        let addr = (ip, port);
        if self.is_banned(ip, now) {
            self.tracked.erase(&addr);
            return (true, false);
        }
        if let Some((mut t, _)) = self.tracked.get(&addr) {
            if t.last_id == id {
                t.id_verified |= verified;
                self.tracked.set(addr, t, now);
                return (false, false);
            }
            if (t.id_verified || kad_version < MIN_PORT_VERIFIABLE_VERSION) && !verified {
                return (true, false);
            }
            let (accepted, newly) = self.track_node(ip, port, id, verified, now);
            return (!accepted || self.is_banned(ip, now), newly);
        }
        if one_per_ip && Self::ports_of(&self.tracked, ip).iter().any(|&p| p != port) {
            return (true, false);
        }
        self.track_node(ip, port, id, verified, now);
        (false, false)
    }

    /// `ContradictsProvedIdentity`, for a mention (a response, a bootstrap
    /// list, `nodes.dat`): true when the address is banned or a verified
    /// record there holds another ID. Records nothing, but refreshes a
    /// matching verified record.
    pub fn contradicts_proved_identity(
        &mut self,
        ip: u32,
        port: u16,
        id: UInt128,
        now: u64,
    ) -> bool {
        if self.is_banned(ip, now) {
            return true;
        }
        let addr = (ip, port);
        match self.tracked.get(&addr) {
            Some((t, _)) if t.id_verified => {
                if t.last_id != id {
                    return true;
                }
                self.tracked.set(addr, t, now);
                false
            }
            _ => false,
        }
    }

    /// `Cleanup`
    pub fn cleanup(&mut self, now: u64) {
        self.last_cleanup = now;
        self.tracked.expire(now, NODE_MAX_REFERENCE_AGE);
        self.banned.expire(now, BAN_MAX_REFERENCE_AGE);
        self.problematic.expire(now, PROBLEMATIC_MAX_REFERENCE_AGE);
    }

    pub fn tracked_count(&self) -> usize {
        self.tracked.len()
    }

    pub fn problematic_count(&self) -> usize {
        self.problematic.len()
    }

    pub fn banned_count(&self) -> usize {
        self.banned.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: u32 = 0x0A00_0001;

    fn id(n: u128) -> UInt128 {
        UInt128::new(n)
    }

    #[test]
    fn a_verified_id_change_within_the_hour_is_refused_then_banned() {
        let mut s = SafeKad::default();
        let t = 10_000;
        assert_eq!(
            s.is_bad_node(IP, 4672, id(1), 9, true, false, t),
            (false, false)
        );
        // A change within the hour: refused, problematic.
        assert_eq!(
            s.is_bad_node(IP, 4672, id(2), 9, true, false, t + 10),
            (true, false)
        );
        assert!(s.is_problematic(IP, 4672, t + 10));
        // The same change again counts once.
        assert_eq!(
            s.is_bad_node(IP, 4672, id(2), 9, true, false, t + 20),
            (true, false)
        );
        assert!(!s.is_banned(IP, t + 20));
        // Another one while problematic: banned, every port of it.
        assert_eq!(
            s.is_bad_node(IP, 4672, id(3), 9, true, false, t + 30),
            (true, true)
        );
        assert!(s.is_banned(IP, t + 30));
        assert_eq!(
            s.is_bad_node(IP, 5000, id(9), 9, true, false, t + 40),
            (true, false)
        );
        assert!(s.contradicts_proved_identity(IP, 4672, id(1), t + 40));
        // Four hours on, the ban is over.
        assert!(!s.is_banned(IP, t + 30 + MAX_BAN_TIME + 1));
    }

    #[test]
    fn an_hour_on_an_id_may_change() {
        let mut s = SafeKad::default();
        let t = 10_000;
        assert!(!s.is_bad_node(IP, 4672, id(1), 9, true, false, t).0);
        assert!(
            !s.is_bad_node(IP, 4672, id(2), 9, true, false, t + MIN_ID_CHANGE_INTERVAL)
                .0
        );
        assert!(!s.contradicts_proved_identity(IP, 4672, id(2), t + MIN_ID_CHANGE_INTERVAL));
    }

    #[test]
    fn an_unverified_claim_never_replaces_a_verified_one() {
        let mut s = SafeKad::default();
        let t = 10_000;
        assert!(!s.is_bad_node(IP, 4672, id(1), 9, true, false, t).0);
        assert!(s.is_bad_node(IP, 4672, id(2), 9, false, false, t + 10).0);
        // An unverified record gives way to a verified claim at once.
        let ip2 = IP + 1;
        assert!(!s.is_bad_node(ip2, 4672, id(1), 9, false, false, t).0);
        assert!(!s.is_bad_node(ip2, 4672, id(2), 9, true, false, t + 1).0);
        assert!(s.contradicts_proved_identity(ip2, 4672, id(1), t + 2));
        // An old node's unverified change is refused outright.
        let ip3 = IP + 2;
        assert!(!s.is_bad_node(ip3, 4672, id(1), 7, false, false, t).0);
        assert!(s.is_bad_node(ip3, 4672, id(2), 7, false, false, t + 10).0);
    }

    #[test]
    fn one_node_per_ip_and_mentions_record_nothing() {
        let mut s = SafeKad::default();
        let t = 10_000;
        assert!(!s.contradicts_proved_identity(IP, 4672, id(1), t));
        assert_eq!(s.tracked_count(), 0);
        assert!(!s.is_bad_node(IP, 4672, id(1), 9, true, true, t).0);
        assert!(s.is_bad_node(IP, 4673, id(2), 9, true, true, t).0);
        assert!(!s.is_bad_node(IP, 4673, id(2), 9, true, false, t).0);
    }

    #[test]
    fn off_accepts_everything_and_forgets() {
        let mut s = SafeKad::default();
        assert!(s.ban(IP, 100));
        assert!(!s.ban(IP, 101), "a repeat is no new ban");
        s.set_enabled(false);
        assert!(!s.is_banned(IP, 102));
        assert!(!s.is_bad_node(IP, 4672, id(1), 9, true, false, 103).0);
        assert!(!s.is_bad_node(IP, 4672, id(2), 9, true, false, 104).0);
        assert_eq!(s.track_node(IP, 4672, id(3), true, 105), (true, false));
        assert_eq!(s.tracked_count(), 0);
    }

    #[test]
    fn unreferenced_records_are_dropped() {
        let mut s = SafeKad::default();
        assert!(!s.is_bad_node(IP, 4672, id(1), 9, true, false, 100).0);
        s.track_problematic(IP + 1, 1, 100);
        s.cleanup(100 + NODE_MAX_REFERENCE_AGE + 1);
        assert_eq!((s.tracked_count(), s.problematic_count()), (0, 0));
    }
}
