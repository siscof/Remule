// SPDX-License-Identifier: GPL-2.0-or-later
//! The corruption black box (`CCorruptionBlackBox`): which client sent
//! which bytes of a download, so that once a part is found corrupt the
//! clients who sent it can be told apart from those whose data checked
//! out, and one that sent too much bad data banned.
//!
//! Here, what is recorded: each transfer, as a range of a part and the
//! address it came from, ranges from the same sender that touch merged.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use ed2k_types::ed2k::PARTSIZE;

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

/// A download's black box.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlackBox {
    /// The records not yet verified, by part.
    records: BTreeMap<u16, Vec<Record>>,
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
