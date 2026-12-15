// SPDX-License-Identifier: GPL-2.0-or-later
//! Sources not to be asked again for a while (`CDeadSourceList`,
//! `CDeadSourceKey`, `SourceRetryPolicy::DeadSourceDelay`).
//!
//! aMule keeps one list per download (a source that said it lacks the
//! file) and one for all of them (a source that could not be reached, gave
//! no answer or was banned). A source found again while it is on a list is
//! dropped. Entries last 45 minutes on a download's list and 30 on the
//! global one, a quarter of an hour more for a LowID; the list is cleaned
//! of expired entries at most once an hour, as entries are added.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// `CLEANUPTIME`
const CLEANUP_EVERY: Duration = Duration::from_secs(60 * 60);

/// `CDeadSourceKey`: who a source is, as far as being dead goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadKey {
    /// `GetUserIDHybrid`: the IP for a HighID, else its LowID.
    pub id: u32,
    pub tcp_port: u16,
    /// 0 when not known.
    pub kad_port: u16,
    /// The server a LowID is on (0 for a HighID).
    pub server_ip: u32,
}

impl DeadKey {
    /// A source at this IP and TCP port (a HighID).
    pub fn high_id(ip: std::net::Ipv4Addr, tcp_port: u16) -> DeadKey {
        DeadKey {
            id: u32::from_le_bytes(ip.octets()),
            tcp_port,
            kad_port: 0,
            server_ip: 0,
        }
    }

    /// `IsLowID`
    pub fn is_low_id(&self) -> bool {
        self.id < 0x0100_0000
    }

    /// `Matches`: the same ID and TCP or Kad port, and for a LowID the
    /// same server.
    pub fn matches(&self, other: &DeadKey) -> bool {
        self.id == other.id
            && (self.tcp_port == other.tcp_port || self.kad_port == other.kad_port)
            && (!self.is_low_id() || self.server_ip == other.server_ip)
    }
}

/// `CDeadSourceList`
#[derive(Debug)]
pub struct DeadSources {
    global: bool,
    /// By ID, as aMule's multimap orders them; each with when it expires.
    entries: HashMap<u32, Vec<(DeadKey, Instant)>>,
    last_cleanup: Instant,
}

impl DeadSources {
    /// A download's list, or (`global`) the client list's.
    pub fn new(global: bool, now: Instant) -> DeadSources {
        DeadSources {
            global,
            entries: HashMap::new(),
            last_cleanup: now,
        }
    }

    /// `DeadSourceDelay`: 30 minutes on the global list, 45 on a
    /// download's, a quarter of an hour more for a LowID.
    pub fn delay(global: bool, low_id: bool) -> Duration {
        Duration::from_secs(((if global { 30 } else { 45 }) + if low_id { 15 } else { 0 }) * 60)
    }

    /// `AddDeadSource`: dead from now; again, from now anew.
    pub fn add(&mut self, key: DeadKey, now: Instant) {
        let until = now + Self::delay(self.global, key.is_low_id());
        let list = self.entries.entry(key.id).or_default();
        match list.iter_mut().find(|(k, _)| k.matches(&key)) {
            Some(e) => *e = (key, until),
            None => list.push((key, until)),
        }
        if now.duration_since(self.last_cleanup) > CLEANUP_EVERY {
            self.cleanup(now);
        }
    }

    /// `IsDeadSource`: on the list and not expired (an expired entry is
    /// taken off).
    pub fn is_dead(&mut self, key: &DeadKey, now: Instant) -> bool {
        let Some(list) = self.entries.get_mut(&key.id) else {
            return false;
        };
        let Some(i) = list.iter().position(|(k, _)| k.matches(key)) else {
            return false;
        };
        if list[i].1 > now {
            return true;
        }
        list.remove(i);
        if list.is_empty() {
            self.entries.remove(&key.id);
        }
        false
    }

    /// `GetDeadSourcesCount`
    pub fn len(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `CleanUp`: the expired entries gone.
    pub fn cleanup(&mut self, now: Instant) {
        self.last_cleanup = now;
        self.entries.retain(|_, list| {
            list.retain(|(_, until)| *until >= now);
            !list.is_empty()
        });
    }

    /// Everything forgotten.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn high(port: u16) -> DeadKey {
        DeadKey::high_id(Ipv4Addr::new(1, 2, 3, 4), port)
    }

    #[test]
    fn delays_are_amules() {
        assert_eq!(
            DeadSources::delay(false, false),
            Duration::from_secs(45 * 60)
        );
        assert_eq!(
            DeadSources::delay(false, true),
            Duration::from_secs(60 * 60)
        );
        assert_eq!(
            DeadSources::delay(true, false),
            Duration::from_secs(30 * 60)
        );
        assert_eq!(DeadSources::delay(true, true), Duration::from_secs(45 * 60));
    }

    #[test]
    fn a_source_is_dead_until_its_time_is_up() {
        let t = Instant::now();
        let mut d = DeadSources::new(true, t);
        d.add(high(4662), t);
        assert!(d.is_dead(&high(4662), t + Duration::from_secs(60)));
        assert!(d.is_dead(&high(4662), t + Duration::from_secs(29 * 60)));
        // Expired: no longer dead, and taken off.
        assert!(!d.is_dead(&high(4662), t + Duration::from_secs(31 * 60)));
        assert!(d.is_empty());
        // A download's list keeps it 45 minutes.
        let mut f = DeadSources::new(false, t);
        f.add(high(4662), t);
        assert!(f.is_dead(&high(4662), t + Duration::from_secs(44 * 60)));
    }

    #[test]
    fn keys_match_as_amules_do() {
        let a = DeadKey {
            kad_port: 4672,
            ..high(4662)
        };
        // Another TCP port, the same Kad port: the same source.
        let b = DeadKey { tcp_port: 1, ..a };
        assert!(a.matches(&b));
        // Another IP, or both ports other: not.
        assert!(!a.matches(&DeadKey { id: 9, ..a }));
        assert!(!a.matches(&DeadKey {
            tcp_port: 1,
            kad_port: 2,
            ..a
        }));
        // A LowID: only on the same server.
        let low = DeadKey {
            id: 1234,
            tcp_port: 4662,
            kad_port: 0,
            server_ip: 7,
        };
        assert!(low.is_low_id() && !a.is_low_id());
        assert!(low.matches(&low));
        assert!(!low.matches(&DeadKey {
            server_ip: 8,
            ..low
        }));
        let t = Instant::now();
        let mut d = DeadSources::new(false, t);
        d.add(low, t);
        assert!(
            d.is_dead(&low, t + Duration::from_secs(59 * 60)),
            "an hour for a LowID"
        );
    }

    #[test]
    fn adding_again_restarts_the_time_and_cleanup_runs_hourly() {
        let t = Instant::now();
        let mut d = DeadSources::new(true, t);
        d.add(high(1), t);
        d.add(high(1), t + Duration::from_secs(20 * 60));
        assert_eq!(d.len(), 1);
        assert!(d.is_dead(&high(1), t + Duration::from_secs(45 * 60)));
        // Over an hour on, a new entry sweeps the expired ones away.
        d.add(high(2), t + Duration::from_secs(61 * 60));
        assert_eq!(d.len(), 1);
    }
}
