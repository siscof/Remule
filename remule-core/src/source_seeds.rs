// SPDX-License-Identifier: GPL-2.0-or-later
//! Source seeds (`CPartFile::SaveSourceSeeds` / `LoadSourceSeeds`,
//! `UseSrcSeeds`): a few sources of a rare download, written next to its
//! `.part.met` as `.part.met.seeds` at shutdown and taken again at the
//! next start, as they are the hardest to find and likely still there.
//!
//! ```text
//! v3: <0 1><count 1>(<hybrid ID 4><port 2><user hash 16><crypt options 1>)[count]<time 4>
//! v2: <count 1>(<ID 4><port 2>)[count]<time 4>
//! v1: <count 1>(<ID 4><port 2>)[count]
//! ```
//!
//! aMule writes v3 (the leading 0 keeps v2 readers off it), the ID in the
//! "hybrid" form source exchange v3 uses (a high ID byte-swapped). Seeds
//! older than two hours are not taken; v1 has no time and always is.

use ed2k_codec::{Reader, Writer};
use ed2k_types::Md4Hash;

/// `MAX_SAVED_SOURCES`.
pub const MAX_SAVED: usize = 10;
/// Only a download with at most this many sources is seeded.
pub const RARE_UP_TO: usize = 20;
/// Seeds older than this (`MIN2S(120)`) are not taken.
pub const MAX_AGE_SECS: u32 = 120 * 60;
/// The seeds file's suffix after the `.part.met` name.
pub const SUFFIX: &str = ".seeds";

/// One seed: a HighID source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seed {
    /// The eD2k ID: the IPv4 address, low byte first.
    pub id: u32,
    pub port: u16,
    /// v3.
    pub user_hash: Option<Md4Hash>,
    /// v3: the obfuscation flags.
    pub crypt_options: Option<u8>,
}

/// `IsLowID`
fn is_low_id(id: u32) -> bool {
    id < 0x0100_0000
}

/// The file aMule writes for `seeds` (at most [`MAX_SAVED`] of them) at
/// `now` (Unix seconds).
pub fn write(seeds: &[Seed], now: u32) -> Vec<u8> {
    let seeds = &seeds[..seeds.len().min(MAX_SAVED)];
    let mut w = Writer::new();
    w.u8(0).u8(seeds.len() as u8);
    for s in seeds {
        w.u32(s.id.swap_bytes())
            .u16(s.port)
            .hash(s.user_hash.unwrap_or(Md4Hash([0; 16])))
            .u8(s.crypt_options.unwrap_or(0));
    }
    w.u32(now);
    w.into_bytes()
}

/// A seeds file that could not be read: aMule deletes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadSeeds;

/// The seeds of a file read at `now`: `None` when they are too old to
/// take.
pub fn read(bytes: &[u8], now: u32) -> Result<Option<Vec<Seed>>, BadSeeds> {
    let mut r = Reader::new(bytes);
    let bad = |_| BadSeeds;
    let mut count = r.u8().map_err(bad)?;
    let v3 = count == 0;
    if v3 {
        count = r.u8().map_err(bad)?;
    }
    let mut seeds = Vec::with_capacity(count.into());
    for _ in 0..count {
        let raw = r.u32().map_err(bad)?;
        let port = r.u16().map_err(bad)?;
        let (user_hash, crypt_options) = if v3 {
            (Some(r.hash().map_err(bad)?), Some(r.u8().map_err(bad)?))
        } else {
            (None, None)
        };
        // v3: hybrid, a low ID as is (`AddClientSources`, SX v4); before,
        // swapped whatever it is.
        let id = if v3 && is_low_id(raw) {
            raw
        } else {
            raw.swap_bytes()
        };
        seeds.push(Seed {
            id,
            port,
            user_hash,
            crypt_options,
        });
    }
    if r.is_eof() {
        // v1: no time, always taken.
        return Ok(Some(seeds));
    }
    let saved = r.u32().map_err(bad)?;
    Ok((saved.saturating_add(MAX_AGE_SECS) >= now).then_some(seeds))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u32 = 1_800_000_000;

    fn seed(ip: [u8; 4], port: u16, hash: u8, crypt: u8) -> Seed {
        Seed {
            id: u32::from_le_bytes(ip),
            port,
            user_hash: Some(Md4Hash([hash; 16])),
            crypt_options: Some(crypt),
        }
    }

    /// The bytes aMule writes: a 0, the count, each source with its hybrid
    /// ID, then the time.
    #[test]
    fn written_as_amule_writes_them() {
        let b = write(&[seed([1, 2, 3, 4], 4662, 0xAA, 3)], NOW);
        let mut want = vec![0, 1];
        // 1.2.3.4 as eD2k ID is 0x04030201; hybrid, 0x01020304, little-endian.
        want.extend_from_slice(&[4, 3, 2, 1]);
        want.extend_from_slice(&4662u16.to_le_bytes());
        want.extend_from_slice(&[0xAA; 16]);
        want.push(3);
        want.extend_from_slice(&NOW.to_le_bytes());
        assert_eq!(b, want);
    }

    #[test]
    fn they_read_back_while_fresh() {
        let seeds = [
            seed([1, 2, 3, 4], 4662, 1, 0),
            seed([5, 6, 7, 8], 5000, 2, 7),
        ];
        let b = write(&seeds, NOW);
        assert_eq!(read(&b, NOW).unwrap().unwrap(), seeds);
        assert_eq!(read(&b, NOW + MAX_AGE_SECS).unwrap().unwrap(), seeds);
        assert_eq!(read(&b, NOW + MAX_AGE_SECS + 1).unwrap(), None, "too old");
    }

    #[test]
    fn at_most_ten_are_written() {
        let seeds: Vec<Seed> = (0..15).map(|i| seed([9, 9, 9, i], 4662, i, 0)).collect();
        let back = read(&write(&seeds, NOW), NOW).unwrap().unwrap();
        assert_eq!(back, seeds[..MAX_SAVED]);
    }

    /// v1 and v2: the count first, ID and port only, the ID swapped.
    #[test]
    fn older_layouts_are_read() {
        let mut v1 = vec![1];
        v1.extend_from_slice(&[4, 3, 2, 1]);
        v1.extend_from_slice(&4662u16.to_le_bytes());
        let want = Seed {
            id: u32::from_le_bytes([1, 2, 3, 4]),
            port: 4662,
            user_hash: None,
            crypt_options: None,
        };
        assert_eq!(read(&v1, NOW).unwrap().unwrap(), [want]);
        let mut v2 = v1.clone();
        v2.extend_from_slice(&(NOW - MAX_AGE_SECS - 1).to_le_bytes());
        assert_eq!(read(&v2, NOW).unwrap(), None);
    }

    #[test]
    fn a_truncated_file_is_bad() {
        let b = write(&[seed([1, 2, 3, 4], 4662, 1, 0)], NOW);
        for n in [0, 1, 2, 10, b.len() - 2] {
            assert_eq!(read(&b[..n], NOW), Err(BadSeeds), "{n} bytes");
        }
    }
}
