// SPDX-License-Identifier: GPL-2.0-or-later
//! Accelerated publication to a server (OfferFilesPolicy.cpp).
//!
//! A client that logs in with `offerfiles_v` = 1 asks the server to say,
//! in its first `OP_SERVERIDENT`, how fast it takes `OP_OFFERFILES`: the
//! version, the most files per batch, the shortest interval between batches
//! and its soft and hard file limits. Five 32-bit integer tags, all present
//! once, or the advertisement is void and the legacy pacing applies.

use ed2k_codec::{Tag, TagValue};
use ed2k_types::tags::ServerTag;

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
}
