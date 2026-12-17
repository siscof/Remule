// SPDX-License-Identifier: GPL-2.0-or-later
//! Banned peers (`CClientList::AddBannedClient`, `IsBannedClient`,
//! `RemoveBannedClient` on `CBanRecord`): an address banned for two hours
//! (`CLIENTBANTIME`) is hung up on when it connects, its datagrams are
//! dropped, it is not taken as a source and gets no upload.
//!
//! aMule bans a peer that asks for uploads too often
//! ([`Aggressiveness`], `CheckForAggressive`) and a Kad node that floods
//! (`IncomingPacket::MassiveFlood`); remule does too. Its other reasons
//! (a changed or stolen user hash, corrupt data, chat spam) need what
//! remule does not keep yet.
//!
//! One list for the whole client, shared: the queue, the uploader, the
//! UDP port and Kad's flood bans all use it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// `CLIENTBANTIME`
pub const BAN_TIME: Duration = Duration::from_secs(2 * 3600);

/// `MIN_REQUESTTIME`: asking again sooner than this is aggressive.
pub const MIN_REQUEST_TIME: Duration = Duration::from_millis(590_000);

/// The banned addresses, each with when its ban started.
#[derive(Debug, Default)]
pub struct BanList {
    banned: Mutex<HashMap<IpAddr, Instant>>,
}

impl BanList {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Instant>> {
        self.banned.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `CBanRecord::Ban`: ban `ip` from `now`, or start its ban again.
    /// `true` when it was not banned. The unspecified address is refused.
    pub fn ban(&self, ip: impl Into<IpAddr>, now: Instant) -> bool {
        let ip = ip.into();
        if ip.is_unspecified() {
            return false;
        }
        let mut b = self.lock();
        let new = !b.get(&ip).is_some_and(|&t| live(t, now));
        b.insert(ip, now);
        new
    }

    /// `IsBannedClient`: a lapsed ban is dropped.
    pub fn is_banned(&self, ip: impl Into<IpAddr>, now: Instant) -> bool {
        let ip = ip.into();
        let mut b = self.lock();
        match b.get(&ip) {
            Some(&t) if live(t, now) => true,
            Some(_) => {
                b.remove(&ip);
                false
            }
            None => false,
        }
    }

    /// `RemoveBannedClient`: `true` when there was a ban to lift.
    pub fn unban(&self, ip: impl Into<IpAddr>) -> bool {
        self.lock().remove(&ip.into()).is_some()
    }

    /// `GetBannedCount`: the addresses banned now (aMule's count keeps a
    /// lapsed ban until the address is looked up again; this drops it).
    pub fn count(&self, now: Instant) -> usize {
        let mut b = self.lock();
        b.retain(|_, &mut t| live(t, now));
        b.len()
    }
}

fn live(start: Instant, now: Instant) -> bool {
    now.saturating_duration_since(start) < BAN_TIME
}

/// `m_Aggressiveness` and `m_LastFileRequest` of one peer:
/// `CheckForAggressive` on each upload request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Aggressiveness {
    last_request: Option<Instant>,
    score: u32,
}

impl Aggressiveness {
    /// A request at `now`: `true` when the score reached 10, the peer to
    /// be banned (aMule spares one already banned, or one it downloads
    /// from: the caller's to check). Asking again within
    /// [`MIN_REQUEST_TIME`] adds 3; a polite request takes 1 off.
    pub fn request(&mut self, now: Instant) -> bool {
        let Some(last) = self.last_request else {
            self.last_request = Some(now);
            return false;
        };
        let evil = if now.saturating_duration_since(last) < MIN_REQUEST_TIME {
            self.score += 3;
            self.score >= 10
        } else {
            self.score = self.score.saturating_sub(1);
            false
        };
        self.last_request = Some(now);
        evil
    }

    /// `UnBan`: the score starts over.
    pub fn reset(&mut self) {
        self.score = 0;
    }

    pub fn score(&self) -> u32 {
        self.score
    }

    /// When it last asked.
    pub fn last_request(&self) -> Option<Instant> {
        self.last_request
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A ban lasts two hours; banning again starts it over without
    /// counting the address twice; the unspecified address is refused.
    #[test]
    fn bans_last_two_hours() {
        let b = BanList::default();
        let t = Instant::now();
        let ip = Ipv4Addr::new(198, 51, 100, 7);
        assert!(b.ban(ip, t));
        assert!(!b.ban(ip, t + Duration::from_secs(3600)), "a refresh");
        assert_eq!(b.count(t + Duration::from_secs(3600)), 1);
        assert!(b.is_banned(ip, t + BAN_TIME));
        assert!(!b.is_banned(ip, t + Duration::from_secs(3600) + BAN_TIME));
        assert_eq!(b.count(t), 0, "the lapsed ban is gone");
        assert!(!b.ban(Ipv4Addr::UNSPECIFIED, t));
        assert!(b.ban(ip, t));
        assert!(b.unban(ip));
        assert!(!b.unban(ip));
        assert!(!b.is_banned(ip, t));
        // A lapsed one counts as new when banned again.
        b.ban(ip, t);
        assert!(b.ban(ip, t + BAN_TIME));
    }

    /// 3 for each request within `MIN_REQUESTTIME` of the last, 1 off for
    /// a polite one; banned at 10.
    #[test]
    fn aggressiveness() {
        let mut a = Aggressiveness::default();
        let t = Instant::now();
        let s = Duration::from_secs;
        assert!(!a.request(t));
        assert!(!a.request(t + s(10)));
        assert!(!a.request(t + s(20)));
        assert_eq!(a.score(), 6);
        // Polite: after 590 s.
        assert!(!a.request(t + s(20 + 590)));
        assert_eq!(a.score(), 5);
        assert!(!a.request(t + s(620)));
        assert!(a.request(t + s(630)), "11");
        a.reset();
        assert_eq!(a.score(), 0);
    }

    /// A ban is per sender address, IPv6 too (aMule-org #2430).
    #[test]
    fn ipv6_senders_are_banned_by_address() {
        let b = BanList::default();
        let t = Instant::now();
        let a: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let other: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
        assert!(b.ban(a, t));
        assert!(b.is_banned(a, t));
        assert!(!b.is_banned(other, t), "its neighbour is not");
        assert!(b.unban(a));
    }
}
