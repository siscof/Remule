// SPDX-License-Identifier: GPL-2.0-or-later
//! IP to country (`CIP2Country`, `CMaxMindDBDatabase`): a MaxMind DB
//! (`.mmdb`) country database, such as DB-IP's free one aMule fetches by
//! default, read whole and asked for an IPv4 address's ISO country code
//! (`country` → `iso_code`), as `MMDB_lookup_string` and `MMDB_get_value`
//! answer it.
//!
//! The format (MaxMind DB 2.0): a binary search tree of `node_count`
//! nodes, each two records of `record_size` bits; 16 zero bytes; the data
//! section; then, after the last `\xAB\xCD\xEFMaxMind.com`, the metadata,
//! a map in the data section's encoding.

use std::net::Ipv4Addr;

const METADATA_MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";

/// A value of the data section (what a country lookup needs of it).
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Str(String),
    Uint(u64),
    Map(Vec<(String, Value)>),
    Array(Vec<Value>),
    Other,
}

impl Value {
    fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// An open country database.
#[derive(Debug)]
pub struct GeoIp {
    bytes: Vec<u8>,
    node_count: u32,
    record_size: u16,
    /// Where the data section starts.
    data: usize,
    /// The node IPv4 lookups start from: the root of an IPv4 database,
    /// else the one 96 zero bits down an IPv6 one (`::a.b.c.d`).
    v4_start: u32,
}

/// Why a file is not a database (`MMDB_open` failing).
#[derive(Debug, PartialEq, Eq)]
pub struct NotMmdb(pub &'static str);

impl std::fmt::Display for NotMmdb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for NotMmdb {}

impl GeoIp {
    /// Read a database. One that opens but knows no country for an address
    /// any country database knows (`8.8.8.8`) is refused too, as aMule
    /// refuses it.
    pub fn open(bytes: Vec<u8>) -> Result<GeoIp, NotMmdb> {
        let at = find_last(&bytes, METADATA_MARKER).ok_or(NotMmdb("no MaxMind DB metadata"))?;
        let meta_start = at + METADATA_MARKER.len();
        let (meta, _) = decode(&bytes, meta_start, meta_start, 0)
            .ok_or(NotMmdb("unreadable MaxMind DB metadata"))?;
        let uint = |k: &str| match meta.get(k) {
            Some(Value::Uint(n)) => Some(*n),
            _ => None,
        };
        let node_count = u32::try_from(uint("node_count").ok_or(NotMmdb("no node count"))?)
            .map_err(|_| NotMmdb("bad node count"))?;
        let record_size = uint("record_size").ok_or(NotMmdb("no record size"))? as u16;
        let ip_version = uint("ip_version").ok_or(NotMmdb("no IP version"))?;
        if !matches!(record_size, 24 | 28 | 32) {
            return Err(NotMmdb("unsupported record size"));
        }
        let tree_size = node_count as usize * usize::from(record_size) / 4;
        let data = tree_size + 16;
        if data > at {
            return Err(NotMmdb("search tree past the end"));
        }
        let mut db = GeoIp {
            bytes,
            node_count,
            record_size,
            data,
            v4_start: 0,
        };
        if ip_version == 6 {
            let mut node = 0;
            for _ in 0..96 {
                if node >= node_count {
                    break;
                }
                node = db
                    .record(node, 0)
                    .ok_or(NotMmdb("search tree past the end"))?;
            }
            db.v4_start = node;
        }
        if db.country(Ipv4Addr::new(8, 8, 8, 8)).is_none() {
            return Err(NotMmdb("no country data"));
        }
        Ok(db)
    }

    /// Record `side` (0 left, 1 right) of node `node`.
    fn record(&self, node: u32, side: u8) -> Option<u32> {
        let size = usize::from(self.record_size);
        let base = node as usize * size / 4;
        let b = self.bytes.get(base..base + size / 4)?;
        Some(match (size, side) {
            (24, 0) => u32::from_be_bytes([0, b[0], b[1], b[2]]),
            (24, _) => u32::from_be_bytes([0, b[3], b[4], b[5]]),
            (28, 0) => u32::from_be_bytes([b[3] >> 4, b[0], b[1], b[2]]),
            (28, _) => u32::from_be_bytes([b[3] & 0x0F, b[4], b[5], b[6]]),
            (32, 0) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            (_, _) => u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        })
    }

    /// The ISO code of the country `ip` is in, if the database says.
    pub fn country(&self, ip: Ipv4Addr) -> Option<String> {
        let bits = u32::from(ip);
        let mut node = self.v4_start;
        for i in 0..32 {
            if node >= self.node_count {
                break;
            }
            node = self.record(node, ((bits >> (31 - i)) & 1) as u8)?;
        }
        // Equal to the node count: not found; above: data.
        if node <= self.node_count {
            return None;
        }
        let at = self.data + (node - self.node_count) as usize - 16;
        let (v, _) = decode(&self.bytes, self.data, at, 0)?;
        match v.get("country")?.get("iso_code")? {
            Value::Str(s) if !s.is_empty() => Some(s.clone()),
            _ => None,
        }
    }
}

fn find_last(hay: &[u8], needle: &[u8]) -> Option<usize> {
    // The metadata is in the last 128 KiB.
    let from = hay.len().saturating_sub(128 * 1024);
    hay[from..]
        .windows(needle.len())
        .rposition(|w| w == needle)
        .map(|i| from + i)
}

fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |n, &x| (n << 8) | u64::from(x))
}

/// Decode the value at `at`; `base` is where pointers count from (the
/// data section, or the metadata). Returns it and where the next starts.
fn decode(bytes: &[u8], base: usize, at: usize, depth: u8) -> Option<(Value, usize)> {
    if depth > 32 {
        return None;
    }
    let ctrl = *bytes.get(at)?;
    let mut pos = at + 1;
    let mut kind = ctrl >> 5;
    if kind == 1 {
        // A pointer: its size in bits 3-4, the value's top bits in 0-2.
        let ss = (ctrl >> 3) & 3;
        let vvv = u64::from(ctrl & 7);
        let (n, add) = match ss {
            0 => (1, 0),
            1 => (2, 2048),
            2 => (3, 526_336),
            _ => (4, 0),
        };
        let b = bytes.get(pos..pos + n)?;
        let p = if ss == 3 {
            be(b)
        } else {
            ((vvv << (8 * n)) | be(b)) + add
        };
        let (v, _) = decode(bytes, base, base + p as usize, depth + 1)?;
        return Some((v, pos + n));
    }
    if kind == 0 {
        kind = 7 + *bytes.get(pos)?;
        pos += 1;
    }
    let mut size = usize::from(ctrl & 0x1F);
    if size >= 29 {
        let n = size - 28;
        let b = bytes.get(pos..pos + n)?;
        pos += n;
        size = match n {
            1 => 29 + b[0] as usize,
            2 => 285 + be(b) as usize,
            _ => 65_821 + be(b) as usize,
        };
    }
    let take = |pos: usize, size: usize| bytes.get(pos..pos + size);
    Some(match kind {
        // UTF-8 string
        2 => (
            Value::Str(String::from_utf8_lossy(take(pos, size)?).into_owned()),
            pos + size,
        ),
        // u16, u32, u64, u128 (the low 64 bits), i32
        5 | 6 | 9 | 10 | 8 => {
            let b = take(pos, size)?;
            // A u128's low 64 bits are all a country database needs.
            (Value::Uint(be(&b[b.len().saturating_sub(8)..])), pos + size)
        }
        // map
        7 => {
            let mut m = Vec::with_capacity(size.min(64));
            for _ in 0..size {
                let (k, next) = decode(bytes, base, pos, depth + 1)?;
                let (v, next) = decode(bytes, base, next, depth + 1)?;
                pos = next;
                if let Value::Str(k) = k {
                    m.push((k, v));
                }
            }
            (Value::Map(m), pos)
        }
        // array
        11 => {
            let mut a = Vec::with_capacity(size.min(64));
            for _ in 0..size {
                let (v, next) = decode(bytes, base, pos, depth + 1)?;
                pos = next;
                a.push(v);
            }
            (Value::Array(a), pos)
        }
        // bool: its value is its size
        14 => (Value::Other, pos),
        // double, bytes, float
        3 | 4 | 15 => (Value::Other, pos + size),
        _ => return None,
    })
}

/// A small database, for tests: IPv4, 24-bit records, each network given
/// with its country code (none inside another).
#[doc(hidden)]
pub fn test_database(networks: &[(Ipv4Addr, u8, &str)]) -> Vec<u8> {
    // The data: one record per network.
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    let str_ = |out: &mut Vec<u8>, s: &str| {
        out.push(0x40 | s.len() as u8);
        out.extend_from_slice(s.as_bytes());
    };
    for (_, _, code) in networks {
        offsets.push(data.len() as u32);
        data.push(0xE1); // map of 1
        str_(&mut data, "country");
        data.push(0xE1);
        str_(&mut data, "iso_code");
        str_(&mut data, code);
    }
    // The tree: a node per prefix bit; free records not found.
    let mut nodes: Vec<[u32; 2]> = vec![[u32::MAX; 2]];
    let mut leaves: Vec<(usize, usize, usize)> = Vec::new();
    for (i, (ip, len, _)) in networks.iter().enumerate() {
        let bits = u32::from(*ip);
        let mut node = 0usize;
        for b in 0..*len {
            let side = ((bits >> (31 - b)) & 1) as usize;
            if b + 1 == *len {
                leaves.push((node, side, i));
            } else {
                if nodes[node][side] == u32::MAX {
                    nodes.push([u32::MAX; 2]);
                    nodes[node][side] = (nodes.len() - 1) as u32;
                }
                node = nodes[node][side] as usize;
            }
        }
    }
    let count = nodes.len() as u32;
    for row in nodes.iter_mut() {
        for r in row.iter_mut() {
            if *r == u32::MAX {
                *r = count;
            }
        }
    }
    for (node, side, i) in leaves {
        nodes[node][side] = count + 16 + offsets[i];
    }
    let mut out = Vec::new();
    for [l, r] in nodes {
        out.extend_from_slice(&l.to_be_bytes()[1..]);
        out.extend_from_slice(&r.to_be_bytes()[1..]);
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&data);
    out.extend_from_slice(METADATA_MARKER);
    out.push(0xE3); // map of 3
    let uint = |out: &mut Vec<u8>, k: &str, v: u32| {
        str_(out, k);
        out.push(0xC4); // u32 of 4 bytes
        out.extend_from_slice(&v.to_be_bytes());
    };
    uint(&mut out, "node_count", count);
    uint(&mut out, "record_size", 24);
    uint(&mut out, "ip_version", 4);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn countries_are_looked_up_as_libmaxminddb_does() {
        let db = GeoIp::open(test_database(&[
            (Ipv4Addr::new(8, 8, 8, 0), 24, "US"),
            (Ipv4Addr::new(85, 0, 0, 0), 8, "DE"),
            (Ipv4Addr::new(86, 128, 0, 0), 9, "ES"),
        ]))
        .unwrap();
        assert_eq!(db.country(Ipv4Addr::new(8, 8, 8, 8)).as_deref(), Some("US"));
        assert_eq!(
            db.country(Ipv4Addr::new(85, 1, 2, 3)).as_deref(),
            Some("DE")
        );
        assert_eq!(
            db.country(Ipv4Addr::new(86, 200, 1, 1)).as_deref(),
            Some("ES")
        );
        assert_eq!(db.country(Ipv4Addr::new(8, 8, 9, 1)), None, "not listed");
        assert_eq!(db.country(Ipv4Addr::new(1, 1, 1, 1)), None);
    }

    #[test]
    fn what_is_not_a_country_database_is_refused() {
        assert_eq!(
            GeoIp::open(b"GeoIP legacy .dat".to_vec()).unwrap_err(),
            NotMmdb("no MaxMind DB metadata")
        );
        // A database without 8.8.8.8 (`no country data`).
        let db = test_database(&[(Ipv4Addr::new(85, 0, 0, 0), 8, "DE")]);
        assert_eq!(GeoIp::open(db).unwrap_err(), NotMmdb("no country data"));
    }

    #[test]
    fn pointers_and_long_sizes_decode() {
        // A map whose value is a pointer to a string earlier on.
        let mut b = vec![0x42, b'U', b'S']; // "US" at 0
        let at = b.len();
        b.push(0xE1);
        b.extend_from_slice(&[0x48]);
        b.extend_from_slice(b"iso_code");
        b.extend_from_slice(&[0x20, 0x00]); // pointer to 0
        let (v, _) = decode(&b, 0, at, 0).unwrap();
        assert_eq!(v.get("iso_code"), Some(&Value::Str("US".into())));
        // A 40-byte string: size 29 + 11.
        let mut s = vec![0x5D, 11];
        s.extend_from_slice(&[b'a'; 40]);
        assert_eq!(decode(&s, 0, 0, 0).unwrap().0, Value::Str("a".repeat(40)));
    }
}
