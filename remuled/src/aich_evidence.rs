// SPDX-License-Identifier: GPL-2.0-or-later
//! The AICH evidence a search gathers for a file (`CKadAICHVotes`,
//! `CSearchFile::CEd2kAICHRoot`, aMule-org #1713, #1738, #1739): the roots
//! Kad nodes told, one vote per /20, and the root a server or a browsed peer
//! reported. A download started from the result replays it into its vote
//! pool once (`ApplyAICHEvidence`).
//!
//! The Kad votes keep at most [`MAX_WITNESSES`] /20s, ranked by an
//! HMAC-SHA256 of the subnet under a key secret to the search, so which are
//! kept does not depend on the order answers come in or are merged in, and
//! cannot be steered by whoever answers. A /20 that tells two roots becomes
//! a tombstone: it keeps its slot and votes for neither.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use ed2k_hash::aich::signing_key_v4;
use ed2k_types::AichHash;
use hmac::{Hmac, Mac};
use rand::RngCore;
use remule_core::part_file::PartFile;
use sha2::Sha256;

/// The /20s kept (`kMaxWitnesses`).
pub const MAX_WITNESSES: usize = 64;

/// A search's sampling key (`CKadAICHVotes::Key`).
pub type Key = [u8; 32];

/// A fresh sampling key, from the process's random source (`GenerateKey`).
pub fn new_key() -> Key {
    let mut k = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut k);
    k
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Witness {
    rank: [u8; 32],
    /// `None`: the /20 told more than one root.
    root: Option<AichHash>,
}

/// The roots Kad nodes told for a file, by /20 (`CKadAICHVotes`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KadVotes {
    key: Key,
    /// By /20 ([`signing_key_v4`]).
    entries: BTreeMap<u32, Witness>,
}

impl KadVotes {
    pub fn new(key: Key) -> Self {
        KadVotes {
            key,
            entries: BTreeMap::new(),
        }
    }

    fn rank(&self, subnet: u32) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("any key length");
        mac.update(&subnet.to_le_bytes());
        mac.finalize().into_bytes().into()
    }

    fn admit(&mut self, subnet: u32, w: Witness) {
        if let Some(held) = self.entries.get_mut(&subnet) {
            if w.root.is_none() || held.root != w.root {
                held.root = None;
            }
            return;
        }
        if self.entries.len() >= MAX_WITNESSES {
            let Some((&worst, _)) = self
                .entries
                .iter()
                .max_by(|a, b| (&a.1.rank, a.0).cmp(&(&b.1.rank, b.0)))
            else {
                return;
            };
            if (&w.rank, &subnet) >= (&self.entries[&worst].rank, &worst) {
                return;
            }
            self.entries.remove(&worst);
        }
        self.entries.insert(subnet, w);
    }

    /// `Add`: the node at `responder` told `root`.
    pub fn add(&mut self, responder: Ipv4Addr, root: AichHash) {
        if responder.is_unspecified() {
            return;
        }
        let subnet = signing_key_v4(responder);
        // A /20 already in keeps its rank: only a new one is hashed.
        let rank = match self.entries.get(&subnet) {
            Some(w) => w.rank,
            None => self.rank(subnet),
        };
        self.admit(
            subnet,
            Witness {
                rank,
                root: Some(root),
            },
        );
    }

    /// `Merge`: another row's votes. With none of its own yet, a row takes
    /// the key of the first it merges (an eD2k row of an All Search heads
    /// a group without a key); votes under another key are not merged, as
    /// re-ranking a cut sample could lose those that should be kept.
    pub fn merge(&mut self, other: &KadVotes) {
        if other.entries.is_empty() {
            return;
        }
        if self.entries.is_empty() {
            self.key = other.key;
        } else if self.key != other.key {
            tracing::debug!("Kad AICH evidence belongs to a different search key; skipping merge");
            return;
        }
        for (&s, w) in &other.entries {
            self.admit(s, w.clone());
        }
    }

    /// `Get`: the votes, by /20; tombstones vote for nothing.
    pub fn votes(&self) -> Vec<(u32, AichHash)> {
        self.entries
            .iter()
            .filter_map(|(&s, w)| w.root.map(|r| (s, r)))
            .collect()
    }

    /// The /20s held, tombstones included.
    pub fn slots(&self) -> usize {
        self.entries.len()
    }
}

/// The root a server or a browsed peer reported (`CEd2kAICHRoot`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Ed2kRoot {
    #[default]
    None,
    /// Reported by `from` (unknown: unspecified).
    Set { root: AichHash, from: Ipv4Addr },
    /// Two reporters disagreed: none, for good.
    Conflict,
}

impl Ed2kRoot {
    pub fn merge(&mut self, other: Ed2kRoot) {
        match (*self, other) {
            (_, Ed2kRoot::None) | (Ed2kRoot::Conflict, _) => {}
            (_, Ed2kRoot::Conflict) => *self = Ed2kRoot::Conflict,
            (Ed2kRoot::None, o) => *self = o,
            (Ed2kRoot::Set { root, from }, Ed2kRoot::Set { root: r, from: f }) => {
                if root != r {
                    *self = Ed2kRoot::Conflict;
                } else if !f.is_unspecified()
                    && (from.is_unspecified() || u32::from(f) < u32::from(from))
                {
                    // Agreeing reporters: one kept whatever the order.
                    *self = Ed2kRoot::Set { root, from: f };
                }
            }
        }
    }
}

/// What a result knows of its file's AICH root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Evidence {
    pub kad: KadVotes,
    pub ed2k: Ed2kRoot,
}

impl Evidence {
    /// A server's or a browsed peer's result: its `FT_AICH_HASH`, if any.
    pub fn of_ed2k_tags(tags: &[ed2k_codec::Tag], from: Ipv4Addr) -> Evidence {
        let root = tags
            .iter()
            .find(|t| t.name.as_bytes() == [ed2k_types::tags::FileTag::AichHash as u8])
            .and_then(|t| t.as_str())
            .and_then(|s| s.parse::<AichHash>().ok());
        Evidence {
            kad: KadVotes::default(),
            ed2k: root.map_or(Ed2kRoot::None, |root| Ed2kRoot::Set { root, from }),
        }
    }

    /// A Kad hit: the root `responder` told, under the search's `key`.
    pub fn of_kad(key: Key, responder: Ipv4Addr, root: Option<AichHash>) -> Evidence {
        let mut kad = KadVotes::new(key);
        if let Some(r) = root {
            kad.add(responder, r);
        }
        Evidence {
            kad,
            ed2k: Ed2kRoot::None,
        }
    }

    pub fn merge(&mut self, other: &Evidence) {
        self.kad.merge(&other.kad);
        self.ed2k.merge(other.ed2k);
    }

    pub fn is_empty(&self) -> bool {
        self.kad.slots() == 0 && self.ed2k == Ed2kRoot::None
    }

    /// `ApplyAICHEvidence`, once, as the download is made. An undisputed
    /// reported root is trusted at once, as an eD2k result's always was,
    /// after the Kad votes agreeing with it, which would otherwise put it
    /// below the bar; one the Kad votes dispute is one vote from its
    /// reporter, so a source confirming it helps it rather than handing
    /// the root to the Kad plurality. True if there was any.
    pub fn apply(&self, f: &mut PartFile) -> bool {
        let votes = self.kad.votes();
        let reported = match self.ed2k {
            Ed2kRoot::Set { root, from } => Some((root, from)),
            _ => None,
        };
        let disputed = reported.is_some_and(|(root, _)| votes.iter().any(|(_, r)| *r != root));
        if let Some((root, from)) = reported {
            if disputed && !from.is_unspecified() {
                f.aich_hash_received(root, signing_key_v4(from), false);
            }
        }
        for &(subnet, root) in &votes {
            f.aich_hash_received(root, subnet, true);
        }
        if let Some((root, _)) = reported.filter(|_| !disputed) {
            f.trust_aich_root(root);
        }
        reported.is_some() || !votes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(b: u8) -> AichHash {
        AichHash([b; 20])
    }

    fn ip(a: u8, b: u8, c: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, 1)
    }

    /// A /20 telling two roots keeps its slot and votes for neither,
    /// whatever came first (aMule-org #1713).
    #[test]
    fn a_subnet_telling_two_roots_votes_for_neither() {
        let mut v = KadVotes::new([1; 32]);
        v.add(ip(10, 0, 1), root(1));
        v.add(ip(10, 0, 2), root(2)); // the same /20
        v.add(ip(20, 0, 0), root(1));
        assert_eq!(v.slots(), 2);
        assert_eq!(v.votes(), vec![(signing_key_v4(ip(20, 0, 0)), root(1))]);
        // A third answer does not bring it back.
        v.add(ip(10, 0, 3), root(1));
        assert_eq!(v.votes().len(), 1);
    }

    /// At most 64 /20s are kept, the same ones whatever the order they
    /// come or are merged in.
    #[test]
    fn the_witnesses_kept_do_not_depend_on_order() {
        let key = [7; 32];
        let ips: Vec<Ipv4Addr> = (0..200u32).map(|i| Ipv4Addr::from((i + 1) << 12)).collect();
        let mut a = KadVotes::new(key);
        for &i in &ips {
            a.add(i, root(1));
        }
        let mut b = KadVotes::new(key);
        for &i in ips.iter().rev() {
            b.add(i, root(1));
        }
        assert_eq!(a.slots(), MAX_WITNESSES);
        assert_eq!(a, b);
        // Merged in halves, too.
        let (mut h1, mut h2) = (KadVotes::new(key), KadVotes::new(key));
        for (n, &i) in ips.iter().enumerate() {
            if n % 2 == 0 {
                h1.add(i, root(1))
            } else {
                h2.add(i, root(1))
            }
        }
        let mut m = KadVotes::default();
        m.merge(&h2);
        m.merge(&h1);
        assert_eq!(m, a);
        // Another search's votes are not merged.
        let mut other = KadVotes::new([8; 32]);
        other.add(ip(99, 0, 0), root(2));
        m.merge(&other);
        assert_eq!(m, a);
    }

    /// An undisputed reported root is trusted at once; one the Kad votes
    /// dispute is one vote among theirs (aMule-org #1738).
    #[test]
    fn a_reported_root_is_trusted_unless_kad_disputes_it() {
        use remule_core::part_file::AichStatus;
        let dir = std::env::temp_dir().join(format!("remuled-aichev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = |n: u8| {
            PartFile::create(&dir, &format!("f{n}"), ed2k_types::Md4Hash([n; 16]), 1000).unwrap()
        };
        let server = ip(1, 2, 3);
        let mut e = Evidence {
            kad: KadVotes::new([1; 32]),
            ed2k: Ed2kRoot::Set {
                root: root(1),
                from: server,
            },
        };
        e.kad.add(ip(10, 0, 0), root(1));
        let mut f = file(1);
        assert!(e.apply(&mut f));
        assert_eq!(
            (f.aich_status(), f.aich_root()),
            (AichStatus::Trusted, Some(root(1)))
        );

        // Two Kad /20s say otherwise: the server's root is one vote, with
        // the Kad /20 agreeing, two against two; not trusted.
        e.kad.add(ip(20, 0, 0), root(2));
        e.kad.add(ip(30, 0, 0), root(2));
        let mut f = file(2);
        assert!(e.apply(&mut f));
        assert_eq!(
            (f.aich_status(), f.aich_root()),
            (AichStatus::Untrusted, Some(root(1)))
        );
        // A third: the plurality.
        e.kad.add(ip(40, 0, 0), root(2));
        let mut f = file(4);
        e.apply(&mut f);
        assert_eq!(
            (f.aich_status(), f.aich_root()),
            (AichStatus::Untrusted, Some(root(2)))
        );

        // Nothing told: nothing applied.
        let mut f = file(3);
        assert!(!Evidence::default().apply(&mut f));
        assert_eq!(f.aich_status(), AichStatus::Empty);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two servers reporting different roots leave none; agreeing ones
    /// keep the lowest reporter, whatever the order.
    #[test]
    fn reported_roots_merge_whatever_the_order() {
        let a = Ed2kRoot::Set {
            root: root(1),
            from: ip(9, 0, 0),
        };
        let b = Ed2kRoot::Set {
            root: root(1),
            from: ip(5, 0, 0),
        };
        let c = Ed2kRoot::Set {
            root: root(2),
            from: ip(7, 0, 0),
        };
        let (mut x, mut y) = (a, b);
        x.merge(b);
        y.merge(a);
        assert_eq!(x, y);
        assert_eq!(x, b);
        x.merge(c);
        assert_eq!(x, Ed2kRoot::Conflict);
        x.merge(a);
        assert_eq!(x, Ed2kRoot::Conflict);
    }
}
