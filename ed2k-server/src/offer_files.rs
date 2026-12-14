// SPDX-License-Identifier: GPL-2.0-or-later
//! Accelerated publication to a server (OfferFilesPolicy.cpp).
//!
//! A client that logs in with `offerfiles_v` = 1 asks the server to say,
//! in its first `OP_SERVERIDENT`, how fast it takes `OP_OFFERFILES`: the
//! version, the most files per batch, the shortest interval between batches
//! and its soft and hard file limits. Five 32-bit integer tags, all present
//! once, or the advertisement is void and the legacy pacing applies.

use std::collections::HashSet;

use ed2k_codec::{Tag, TagValue};
use ed2k_types::tags::ServerTag;
use ed2k_types::Md4Hash;

/// `ED2KREPUBLISHTIME`: the legacy pacing, a batch a minute.
pub const LEGACY_INTERVAL_MS: u32 = 60_000;

/// `COfferFilesAdvertisement`: what the server's ident says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Advertisement {
    /// Version, batch max, min interval (ms), soft limit, hard limit.
    values: [u32; 5],
    seen: u8,
    invalid: bool,
}

pub use crate::packets::offer_limit as legacy_packet_limit;

impl Advertisement {
    /// `AddTag`: one tag of the ident. Unknown tags are ignored; one of
    /// the five seen twice, or not a 32-bit integer, voids the whole.
    pub fn add_tag(&mut self, tag: &Tag) {
        let field = if tag.name.is_id(ServerTag::SoftFiles as u8) {
            3
        } else if tag.name.is_id(ServerTag::HardFiles as u8) {
            4
        } else if tag.name.is(b"offerfiles_v") {
            0
        } else if tag.name.is(b"offerfiles_batch_max") {
            1
        } else if tag.name.is(b"offerfiles_min_interval_ms") {
            2
        } else {
            return;
        };
        let bit = 1u8 << field;
        match tag.value {
            TagValue::U32(v) if self.seen & bit == 0 => self.values[field] = v,
            TagValue::U32(v) => {
                self.values[field] = v;
                self.invalid = true;
            }
            _ => self.invalid = true,
        }
        self.seen |= bit;
    }

    /// `IsValid`: all five, version 1, a batch and an interval, a soft
    /// limit and a hard limit above the batch.
    pub fn is_valid(&self) -> bool {
        !self.invalid
            && self.seen == 31
            && self.values[0] == 1
            && self.values[1] > 0
            && self.values[2] > 0
            && self.soft_limit() > 0
            && self.hard_limit() > self.values[1]
    }

    pub fn advertised_batch_limit(&self) -> u32 {
        self.values[1]
    }

    pub fn advertised_interval_ms(&self) -> u32 {
        self.values[2]
    }

    pub fn soft_limit(&self) -> u32 {
        self.values[3]
    }

    pub fn hard_limit(&self) -> u32 {
        self.values[4]
    }

    /// `PacketLimit`: files in one packet, the batch max under the hard
    /// limit and 200, and under the server's current hard limit (`live`,
    /// 0 when not known). 0 when void.
    pub fn packet_limit(&self, live_hard: u32) -> u32 {
        if !self.is_valid() {
            return 0;
        }
        let limit = self.values[1].min(self.hard_limit() - 1).min(200);
        if live_hard != 0 {
            limit.min(live_hard - 1)
        } else {
            limit
        }
    }

    /// `BatchLimit`: new files the next batch may carry, `already` having
    /// been offered on this connection. Current limits only restrict.
    pub fn batch_limit(&self, already: u32, live_soft: u32, live_hard: u32) -> u32 {
        if !self.is_valid() || already >= self.soft_limit() {
            return 0;
        }
        let mut limit = (self.soft_limit() - already).min(self.packet_limit(live_hard));
        if live_soft != 0 {
            limit = limit.min(live_soft.saturating_sub(already));
        }
        limit
    }

    /// `IntervalMs`: at least 500 ms between batches (400 files a second
    /// at most); a minute when void.
    pub fn interval_ms(&self) -> u32 {
        if self.is_valid() {
            self.values[2].max(500)
        } else {
            LEGACY_INTERVAL_MS
        }
    }

    /// `PublicationIntervalMs`: the server's interval when accelerated,
    /// else never faster than the legacy one.
    pub fn publication_interval_ms(&self, accelerated: bool, legacy_ms: u32) -> u32 {
        if accelerated {
            self.interval_ms()
        } else {
            self.interval_ms().max(legacy_ms)
        }
    }
}

/// `COfferFilesPublication`: what one connection was offered, kept only
/// when the advertisement was asked for. Times are in milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Publication {
    limits: Option<[u32; 4]>,
    offered: HashSet<Md4Hash>,
    last_sent: Option<u64>,
    largest_early_batch: u32,
}

impl Publication {
    /// `Record`: a file offered on this connection.
    pub fn record(&mut self, hash: Md4Hash) {
        self.offered.insert(hash);
    }

    pub fn contains(&self, hash: &Md4Hash) -> bool {
        self.offered.contains(hash)
    }

    /// `Count`: the files offered on this connection.
    pub fn count(&self) -> u32 {
        self.offered.len().min(u32::MAX as usize) as u32
    }

    /// `Due`: nothing sent yet, or `interval` gone since.
    pub fn due(&self, now: u64, interval: u32) -> bool {
        self.last_sent
            .is_none_or(|t| now.saturating_sub(t) >= u64::from(interval))
    }

    /// `Sent`: a batch went out.
    pub fn sent(&mut self, now: u64) {
        self.last_sent = Some(now);
    }

    /// `SentBeforeAdvertisement`: a batch of `records` went out before the
    /// server said how many it takes.
    pub fn sent_before_advertisement(&mut self, records: u32) {
        self.largest_early_batch = self.largest_early_batch.max(records);
    }

    /// `EarlyBatchExceeds`: such a batch was larger than the server takes.
    pub fn early_batch_exceeds(&self, batch_limit: u32) -> bool {
        self.largest_early_batch > batch_limit
    }

    /// `UpdateLimits`: the server's soft and hard limits, from the
    /// connection and from the server list; true when they changed.
    pub fn update_limits(
        &mut self,
        soft: u32,
        hard: u32,
        listed_soft: u32,
        listed_hard: u32,
    ) -> bool {
        let limits = [soft, hard, listed_soft, listed_hard];
        if self.limits == Some(limits) {
            return false;
        }
        self.limits = Some(limits);
        true
    }

    pub fn reset(&mut self) {
        *self = Publication::default();
    }
}

/// `kIdentWaitMs`: how long after the ID an asked-for advertisement is
/// waited for before publishing anyway.
pub const IDENT_WAIT_MS: u64 = 5000;

/// `COfferFilesConnectionPolicy`: whether the advertisement was asked for,
/// came, and what it said. Times are in milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionPolicy {
    snapshot: Advertisement,
    requested: bool,
    id_at: Option<u64>,
    seen: bool,
    pending: bool,
    valid: bool,
}

impl ConnectionPolicy {
    /// `BeginLogin`: a login goes out, asking for the advertisement or not.
    pub fn begin_login(&mut self, request_v1: bool) {
        *self = ConnectionPolicy {
            requested: request_v1,
            ..Default::default()
        };
    }

    /// `IdAssigned`: the server gave us an ID (the first time counts).
    pub fn id_assigned(&mut self, now: u64) {
        self.id_at.get_or_insert(now);
    }

    /// `CanPublish`: not asked for, or answered, or not come within
    /// [`IDENT_WAIT_MS`] of the ID.
    pub fn can_publish(&self, now: u64) -> bool {
        !self.requested
            || (self.seen && !self.pending)
            || (!self.seen
                && self
                    .id_at
                    .is_some_and(|t| now >= t && now - t >= IDENT_WAIT_MS))
    }

    pub fn requested(&self) -> bool {
        self.requested
    }

    /// `AwaitingAdvertisement`: asked for and not come yet.
    pub fn awaiting_advertisement(&self) -> bool {
        self.requested && !self.seen
    }

    /// `BeginAdvertisement`: an ident came; true when it is the first one
    /// after asking (a second while the first is pending voids both).
    pub fn begin_advertisement(&mut self) -> bool {
        if !self.requested {
            return false;
        }
        if self.seen {
            if self.pending {
                self.reject_advertisement();
            }
            return false;
        }
        self.seen = true;
        self.pending = true;
        true
    }

    /// `RejectAdvertisement`: the ident was bad; the legacy pacing applies.
    pub fn reject_advertisement(&mut self) {
        if self.seen && !self.pending {
            return;
        }
        self.seen = true;
        self.pending = false;
        self.valid = false;
        self.snapshot = Advertisement::default();
    }

    /// `Commit`: the first ident read whole.
    pub fn commit(&mut self, advertisement: &Advertisement) {
        if self.pending {
            self.snapshot = advertisement.clone();
            self.valid = advertisement.is_valid();
            self.pending = false;
        }
    }

    pub fn reset(&mut self) {
        *self = ConnectionPolicy::default();
    }

    /// `Get`: the advertisement, when a valid one came.
    pub fn get(&self) -> Option<&Advertisement> {
        self.valid.then_some(&self.snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(name: &str, v: u32) -> Tag {
        Tag::new(name, TagValue::U32(v))
    }

    fn id(name: ServerTag, v: u32) -> Tag {
        Tag::new(name as u8, TagValue::U32(v))
    }

    fn advertisement(batch: u32, interval: u32, soft: u32, hard: u32) -> Advertisement {
        let mut a = Advertisement::default();
        for t in [
            tag("offerfiles_v", 1),
            tag("offerfiles_batch_max", batch),
            tag("offerfiles_min_interval_ms", interval),
            id(ServerTag::SoftFiles, soft),
            id(ServerTag::HardFiles, hard),
        ] {
            a.add_tag(&t);
        }
        a
    }

    #[test]
    fn a_whole_advertisement_is_valid() {
        let a = advertisement(100, 1000, 5000, 6000);
        assert!(a.is_valid());
        assert_eq!(a.advertised_batch_limit(), 100);
        assert_eq!(a.advertised_interval_ms(), 1000);
        assert_eq!((a.soft_limit(), a.hard_limit()), (5000, 6000));
        // Other tags (the server's name) change nothing.
        let mut b = a.clone();
        b.add_tag(&Tag::string(ServerTag::ServerName as u8, "srv"));
        assert_eq!(a, b);
    }

    #[test]
    fn a_missing_repeated_or_mistyped_tag_voids_it() {
        let mut a = Advertisement::default();
        a.add_tag(&tag("offerfiles_v", 1));
        a.add_tag(&tag("offerfiles_batch_max", 10));
        a.add_tag(&tag("offerfiles_min_interval_ms", 10));
        a.add_tag(&id(ServerTag::SoftFiles, 100));
        assert!(!a.is_valid(), "no hard limit");
        let mut b = advertisement(10, 10, 100, 200);
        b.add_tag(&tag("offerfiles_batch_max", 10));
        assert!(!b.is_valid(), "a tag twice");
        let mut c = Advertisement::default();
        for t in [
            Tag::new("offerfiles_v", TagValue::U8(1)),
            tag("offerfiles_batch_max", 10),
            tag("offerfiles_min_interval_ms", 10),
            id(ServerTag::SoftFiles, 100),
            id(ServerTag::HardFiles, 200),
        ] {
            c.add_tag(&t);
        }
        assert!(!c.is_valid(), "a version that is not a 32-bit integer");
    }

    #[test]
    fn its_values_must_make_sense() {
        assert!(advertisement(10, 10, 100, 200).is_valid());
        assert!(!advertisement(0, 10, 100, 200).is_valid(), "no batch");
        assert!(!advertisement(10, 0, 100, 200).is_valid(), "no interval");
        assert!(!advertisement(10, 10, 0, 200).is_valid(), "no soft limit");
        assert!(!advertisement(10, 10, 100, 10).is_valid(), "hard <= batch");
        let mut v2 = Advertisement::default();
        for t in [
            tag("offerfiles_v", 2),
            tag("offerfiles_batch_max", 10),
            tag("offerfiles_min_interval_ms", 10),
            id(ServerTag::SoftFiles, 100),
            id(ServerTag::HardFiles, 200),
        ] {
            v2.add_tag(&t);
        }
        assert!(!v2.is_valid(), "another version");
    }

    #[test]
    fn packets_carry_at_most_200_under_the_hard_limits() {
        assert_eq!(advertisement(500, 10, 5000, 6000).packet_limit(0), 200);
        assert_eq!(advertisement(50, 10, 5000, 6000).packet_limit(0), 50);
        assert_eq!(advertisement(150, 10, 5000, 151).packet_limit(0), 150);
        assert_eq!(advertisement(150, 10, 5000, 6000).packet_limit(31), 30);
        assert_eq!(Advertisement::default().packet_limit(0), 0);
    }

    #[test]
    fn a_batch_stays_under_the_soft_limit() {
        let a = advertisement(100, 10, 250, 6000);
        assert_eq!(a.batch_limit(0, 0, 0), 100);
        assert_eq!(a.batch_limit(200, 0, 0), 50);
        assert_eq!(a.batch_limit(250, 0, 0), 0);
        // A current soft limit below the advertised one restricts.
        assert_eq!(a.batch_limit(0, 30, 0), 30);
        assert_eq!(a.batch_limit(40, 30, 0), 0);
        // A higher one does not widen.
        assert_eq!(a.batch_limit(200, 10_000, 0), 50);
        assert_eq!(a.batch_limit(0, 0, 21), 20);
    }

    #[test]
    fn intervals_are_at_least_half_a_second() {
        let a = advertisement(100, 100, 250, 6000);
        assert_eq!(a.interval_ms(), 500);
        assert_eq!(advertisement(100, 2000, 250, 6000).interval_ms(), 2000);
        assert_eq!(Advertisement::default().interval_ms(), 60_000);
        assert_eq!(a.publication_interval_ms(true, LEGACY_INTERVAL_MS), 500);
        assert_eq!(a.publication_interval_ms(false, LEGACY_INTERVAL_MS), 60_000);
        let slow = advertisement(100, 90_000, 250, 6000);
        assert_eq!(
            slow.publication_interval_ms(false, LEGACY_INTERVAL_MS),
            90_000
        );
    }

    #[test]
    fn an_answered_advertisement_lets_publishing_start() {
        let mut p = ConnectionPolicy::default();
        assert!(p.can_publish(0), "not asked for: at once");
        p.begin_login(true);
        assert!(p.requested() && p.awaiting_advertisement());
        p.id_assigned(1000);
        assert!(!p.can_publish(1000), "waiting for the ident");
        assert!(p.begin_advertisement());
        assert!(!p.can_publish(1000), "read, not committed");
        p.commit(&advertisement(100, 1000, 5000, 6000));
        assert!(p.can_publish(1000) && !p.awaiting_advertisement());
        assert_eq!(p.get().map(Advertisement::soft_limit), Some(5000));
        // A later ident is not an advertisement.
        assert!(!p.begin_advertisement());
        assert!(p.get().is_some());
    }

    #[test]
    fn no_advertisement_within_five_seconds_of_the_id_publishes_anyway() {
        let mut p = ConnectionPolicy::default();
        p.begin_login(true);
        assert!(!p.can_publish(10_000), "no ID yet");
        p.id_assigned(1000);
        p.id_assigned(3000);
        assert!(!p.can_publish(5999));
        assert!(p.can_publish(6000), "five seconds after the first ID");
        assert!(p.get().is_none());
    }

    #[test]
    fn a_bad_or_void_advertisement_falls_back_to_legacy() {
        let mut p = ConnectionPolicy::default();
        p.begin_login(true);
        assert!(p.begin_advertisement());
        p.reject_advertisement();
        assert!(p.can_publish(0) && p.get().is_none());
        // A commit after the rejection changes nothing.
        p.commit(&advertisement(100, 1000, 5000, 6000));
        assert!(p.get().is_none());

        let mut q = ConnectionPolicy::default();
        q.begin_login(true);
        q.begin_advertisement();
        q.commit(&advertisement(0, 1000, 5000, 6000));
        assert!(q.can_publish(0) && q.get().is_none(), "committed but void");

        // Not asked for: an ident is not taken as one.
        let mut r = ConnectionPolicy::default();
        r.begin_login(false);
        assert!(!r.begin_advertisement());
        r.commit(&advertisement(100, 1000, 5000, 6000));
        assert!(r.get().is_none());
    }

    #[test]
    fn a_publication_counts_files_and_paces_batches() {
        let mut p = Publication::default();
        assert!(p.due(0, 1000), "nothing sent yet");
        p.record(Md4Hash([1; 16]));
        p.record(Md4Hash([1; 16]));
        p.record(Md4Hash([2; 16]));
        assert_eq!(p.count(), 2);
        assert!(p.contains(&Md4Hash([2; 16])));
        p.sent(5000);
        assert!(!p.due(5999, 1000));
        assert!(p.due(6000, 1000));
        p.sent_before_advertisement(150);
        p.sent_before_advertisement(20);
        assert!(p.early_batch_exceeds(100));
        assert!(!p.early_batch_exceeds(150));
        assert!(p.update_limits(1, 2, 0, 0));
        assert!(!p.update_limits(1, 2, 0, 0));
        assert!(p.update_limits(1, 2, 3, 0));
        p.reset();
        assert_eq!(p, Publication::default());
    }
}
