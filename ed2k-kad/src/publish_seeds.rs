// SPDX-License-Identifier: GPL-2.0-or-later
//! `KadPublishSeeds` (aMule-org #2524, #2550): the nodes near a file (or a
//! keyword) that took its last publish. The next publish asks them all at
//! once, beside the usual routing-table contacts: most still hold it, and
//! their replies bring in any closer node, so the lookup needs fewer
//! requests and finishes sooner. Kept 30 hours, in `kadseeds.dat`.

use std::collections::BTreeMap;

use ed2k_codec::{Reader, Writer};
use ed2k_types::UInt128;

use crate::contact::{Contact, UdpKey};

/// `FileName`
pub const FILE_NAME: &str = "kadseeds.dat";
/// `MaxSeeds`: per target.
pub const MAX_SEEDS: usize = 20;
/// `MaxAge`
pub const MAX_AGE: u32 = 30 * 3600;
/// `KADSEEDS_VERSION`
const VERSION: u8 = 0x01;
/// `MinSeededAcks`: a seeded publish with fewer acknowledgements drops its
/// seeds, so the next one is a full lookup.
pub const MIN_SEEDED_ACKS: u32 = 8;

/// `Seed`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    pub id: UInt128,
    /// aMule order, as [`Contact::ip`].
    pub ip: u32,
    pub udp_port: u16,
    pub tcp_port: u16,
    pub version: u8,
    pub key: UdpKey,
    pub verified: bool,
}

impl Seed {
    pub fn of(c: &Contact) -> Self {
        Seed {
            id: c.id,
            ip: c.ip,
            udp_port: c.udp_port,
            tcp_port: c.tcp_port,
            version: c.version,
            key: c.udp_key,
            verified: c.ip_verified,
        }
    }

    pub fn contact(&self, now: u64) -> Contact {
        Contact::new(
            self.id,
            self.ip,
            self.udp_port,
            self.tcp_port,
            self.version,
            self.key,
            self.verified,
            now,
        )
    }
}

/// `Entry`: when it was saved (Unix seconds), and its seeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub saved: u32,
    pub seeds: Vec<Seed>,
}

impl Entry {
    /// `IsCurrent`
    pub fn is_current(&self, now: u32) -> bool {
        self.saved <= now && now - self.saved <= MAX_AGE
    }
}

/// `Seeds`, by target.
pub type Seeds = BTreeMap<UInt128, Entry>;

/// `Write`: the current entries.
pub fn write(seeds: &Seeds, now: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(VERSION);
    let current: Vec<_> = seeds.iter().filter(|(_, e)| e.is_current(now)).collect();
    w.u32(current.len() as u32);
    for (target, e) in current {
        let n = e.seeds.len().min(MAX_SEEDS);
        w.uint128(*target).u32(e.saved).u8(n as u8);
        for s in &e.seeds[..n] {
            w.uint128(s.id)
                .u32(s.ip)
                .u16(s.udp_port)
                .u16(s.tcp_port)
                .u8(s.version)
                .u32(s.key.key)
                .u32(s.key.ip)
                .u8(s.verified.into());
        }
    }
    w.into_bytes()
}

/// `Read`: the current entries with seeds; `false` with the file damaged or
/// newer, keeping what was read.
pub fn read(bytes: &[u8], now: u32, seeds: &mut Seeds) -> bool {
    let mut r = Reader::new(bytes);
    let mut go = || -> Result<bool, ed2k_codec::Error> {
        if r.u8()? != VERSION {
            return Ok(false);
        }
        for _ in 0..r.u32()? {
            let target = r.uint128()?;
            let mut e = Entry {
                saved: r.u32()?,
                seeds: Vec::new(),
            };
            for _ in 0..r.u8()? {
                let s = Seed {
                    id: r.uint128()?,
                    ip: r.u32()?,
                    udp_port: r.u16()?,
                    tcp_port: r.u16()?,
                    version: r.u8()?,
                    key: {
                        let key = r.u32()?;
                        UdpKey::new(key, r.u32()?)
                    },
                    verified: r.u8()? != 0,
                };
                if s.ip != 0 && s.udp_port != 0 && e.seeds.len() < MAX_SEEDS {
                    e.seeds.push(s);
                }
            }
            if e.is_current(now) && !e.seeds.is_empty() {
                seeds.insert(target, e);
            }
        }
        Ok(true)
    };
    go().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(n: u8) -> Seed {
        Seed {
            id: UInt128::new(u128::from(n) << 120),
            ip: 0x0A00_0000 | u32::from(n),
            udp_port: 4672,
            tcp_port: 4662,
            version: 9,
            key: UdpKey::new(7, 8),
            verified: n.is_multiple_of(2),
        }
    }

    #[test]
    fn seeds_round_trip_and_old_ones_go() {
        let now = 1_000_000;
        let mut s = Seeds::new();
        s.insert(
            UInt128::new(1),
            Entry {
                saved: now - 10,
                seeds: (1..=25).map(seed).collect(),
            },
        );
        s.insert(
            UInt128::new(2),
            Entry {
                saved: now - MAX_AGE - 1,
                seeds: vec![seed(1)],
            },
        );
        let bytes = write(&s, now);
        let mut back = Seeds::new();
        assert!(read(&bytes, now, &mut back));
        assert_eq!(back.len(), 1, "the old entry left out");
        assert_eq!(
            back[&UInt128::new(1)].seeds,
            (1..=20).map(seed).collect::<Vec<_>>()
        );
        // Read later: too old by then.
        let mut later = Seeds::new();
        assert!(read(&bytes, now + MAX_AGE, &mut later));
        assert!(later.is_empty());
        // Cut off: what was read is kept, and the file said damaged.
        let mut cut = Seeds::new();
        assert!(!read(&bytes[..bytes.len() - 1], now, &mut cut));
        let mut newer = Seeds::new();
        assert!(!read(&[2, 0, 0, 0, 0], now, &mut newer));
    }
}
