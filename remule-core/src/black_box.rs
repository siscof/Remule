// SPDX-License-Identifier: GPL-2.0-or-later
//! The corruption black box (`CCorruptionBlackBox`): which client sent
//! which bytes of a download, so that once a part is found corrupt the
//! clients who sent it can be told apart from those whose data checked
//! out, and one that sent too much bad data banned.
//!
//! Here, what is recorded: each transfer, as a range of a part and the
//! address it came from, ranges from the same sender that touch merged.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use ed2k_types::ed2k::{EMBLOCKSIZE, PARTSIZE};

/// `CCBBRecord`: bytes `start..=end` of a part (offsets within it) and
/// who sent them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub start: u32,
    pub end: u32,
    pub sender: Ipv4Addr,
}

impl Record {
    /// `Merge`: the range grown by one from the same sender that touches
    /// it, before or after; whether it was.
    fn merge(&mut self, start: u32, end: u32, sender: Ipv4Addr) -> bool {
        if self.sender != sender {
            return false;
        }
        if self.end.checked_add(1) == Some(start) {
            self.end = end;
            true
        } else if end.checked_add(1) == Some(self.start) {
            self.start = start;
            true
        } else {
            false
        }
    }
}

/// `CBB_BANTHRESHOLD`: the share of corrupt data, in percent, above which
/// a sender is banned.
pub const BAN_THRESHOLD: u64 = 32;

/// `EvaluateData`'s finding on one sender of corrupt data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub sender: Ipv4Addr,
    /// Its corrupt bytes, and all it sent that was checked.
    pub bad: u64,
    pub total: u64,
    /// Over the threshold: to be banned; else only suspect.
    pub ban: bool,
}

/// A download's black box.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlackBox {
    /// The records not yet verified, by part.
    records: BTreeMap<u16, Vec<Record>>,
    /// Bytes each client sent that checked out, and that did not.
    good: HashMap<Ipv4Addr, u64>,
    bad: HashMap<Ipv4Addr, u64>,
}

impl BlackBox {
    /// `TransferredData`: bytes `start..=end` of the file came from
    /// `sender`; a range over a part's end is split there.
    pub fn transferred(&mut self, start: u64, end: u64, sender: Ipv4Addr) {
        if start > end {
            return;
        }
        let part = (start / PARTSIZE) as u16;
        let base = u64::from(part) * PARTSIZE;
        let rel_start = (start - base) as u32;
        let rel_end = if end - base >= PARTSIZE {
            self.transferred(base + PARTSIZE, end, sender);
            (PARTSIZE - 1) as u32
        } else {
            (end - base) as u32
        };
        let list = self.records.entry(part).or_default();
        if !list.iter_mut().any(|r| r.merge(rel_start, rel_end, sender)) {
            list.push(Record {
                start: rel_start,
                end: rel_end,
                sender,
            });
        }
    }

    /// `VerifiedData`: bytes `start..=end` of `part` checked, `ok` or
    /// corrupt. Each record's bytes within the range count for its sender
    /// (a corrupt one at least a block, `EMBLOCKSIZE`, as aMule counts
    /// them) and leave the records; what lies outside stays.
    pub fn verified(&mut self, ok: bool, part: u16, start: u32, end: u32) {
        if start > end {
            return;
        }
        let Some(list) = self.records.get_mut(&part) else {
            return;
        };
        let mut kept = Vec::with_capacity(list.len());
        for r in list.drain(..) {
            let (from, to) = (r.start.max(start), r.end.min(end));
            if from > to {
                kept.push(r);
                continue;
            }
            let data = u64::from(to - from) + 1;
            if ok {
                *self.good.entry(r.sender).or_default() += data;
            } else {
                *self.bad.entry(r.sender).or_default() += data.max(u64::from(EMBLOCKSIZE));
            }
            if r.start < start {
                kept.push(Record {
                    end: start - 1,
                    ..r
                });
            }
            if r.end > end {
                kept.push(Record {
                    start: end + 1,
                    ..r
                });
            }
        }
        *list = kept;
        if list.is_empty() {
            self.records.remove(&part);
        }
    }

    /// `EvaluateData`: each sender of corrupt data, banned when more than
    /// [`BAN_THRESHOLD`] percent of what it sent was corrupt, suspect
    /// otherwise; in address order.
    pub fn evaluate(&self) -> Vec<Verdict> {
        let mut out: Vec<Verdict> = self
            .bad
            .iter()
            .filter(|(_, &bad)| bad > 0)
            .map(|(&sender, &bad)| {
                let good = self.good.get(&sender).copied().unwrap_or(0);
                let total = bad + good;
                Verdict {
                    sender,
                    bad,
                    total,
                    ban: bad * 100 / total > BAN_THRESHOLD,
                }
            })
            .collect();
        out.sort_by_key(|v| v.sender);
        out
    }

    /// Bytes `sender` sent that checked out, and that did not.
    pub fn tally(&self, sender: Ipv4Addr) -> (u64, u64) {
        (
            self.good.get(&sender).copied().unwrap_or(0),
            self.bad.get(&sender).copied().unwrap_or(0),
        )
    }

    /// The records of `part` not yet verified.
    pub fn records(&self, part: u16) -> &[Record] {
        self.records.get(&part).map_or(&[], Vec::as_slice)
    }

    /// `Free`: everything forgotten (the download completed).
    pub fn free(&mut self) {
        *self = BlackBox::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// Touching ranges from one sender merge; another's stays apart.
    #[test]
    fn transfers_are_recorded_by_sender() {
        let mut bb = BlackBox::default();
        bb.transferred(0, 99, A);
        bb.transferred(100, 199, A);
        bb.transferred(200, 299, B);
        bb.transferred(300, 399, A);
        assert_eq!(
            bb.records(0),
            [
                Record {
                    start: 0,
                    end: 199,
                    sender: A
                },
                Record {
                    start: 200,
                    end: 299,
                    sender: B
                },
                Record {
                    start: 300,
                    end: 399,
                    sender: A
                },
            ]
        );
    }

    /// Verified bytes count for their senders and leave the records; a
    /// corrupt record counts at least a block; what lies outside stays.
    #[test]
    fn verified_bytes_count_for_their_senders() {
        let mut bb = BlackBox::default();
        bb.transferred(0, 999, A);
        bb.transferred(1000, 1999, B);
        bb.verified(true, 0, 500, 1499);
        assert_eq!(bb.tally(A), (500, 0));
        assert_eq!(bb.tally(B), (500, 0));
        assert_eq!(
            bb.records(0)
                .iter()
                .map(|r| (r.start, r.end))
                .collect::<Vec<_>>(),
            [(0, 499), (1500, 1999)]
        );
        bb.verified(false, 0, 0, 499);
        assert_eq!(
            bb.tally(A),
            (500, u64::from(EMBLOCKSIZE)),
            "a block at least"
        );
        bb.verified(true, 0, 1500, 1999);
        assert!(bb.records(0).is_empty());
    }

    /// Over a third of corrupt data bans; less is only suspect.
    #[test]
    fn a_sender_of_too_much_bad_data_is_banned() {
        let block = u64::from(EMBLOCKSIZE);
        let mut bb = BlackBox::default();
        // A: one bad block of four; B: all bad.
        bb.transferred(0, 3 * block - 1, A);
        bb.transferred(3 * block, 4 * block - 1, A);
        bb.transferred(4 * block, 5 * block - 1, B);
        bb.verified(true, 0, 0, (3 * block - 1) as u32);
        bb.verified(false, 0, (3 * block) as u32, (5 * block - 1) as u32);
        let v = bb.evaluate();
        assert_eq!(v.len(), 2);
        assert_eq!(
            (v[0].sender, v[0].bad, v[0].total, v[0].ban),
            (A, block, 4 * block, false)
        );
        assert_eq!((v[1].sender, v[1].ban), (B, true));
    }

    /// A range over a part's end is cut there, the rest in the next part.
    #[test]
    fn a_transfer_over_a_part_end_is_split() {
        let mut bb = BlackBox::default();
        bb.transferred(PARTSIZE - 10, PARTSIZE + 9, A);
        assert_eq!(
            bb.records(0),
            [Record {
                start: (PARTSIZE - 10) as u32,
                end: (PARTSIZE - 1) as u32,
                sender: A
            }]
        );
        assert_eq!(
            bb.records(1),
            [Record {
                start: 0,
                end: 9,
                sender: A
            }]
        );
    }
}
