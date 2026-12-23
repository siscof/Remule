// SPDX-License-Identifier: GPL-2.0-or-later
//! What we send each node, kept under what it takes (`CKadSendBudgets`,
//! aMule-org #2533). Receivers drop a `KADEMLIA2_REQ` beyond 10 a minute
//! from one IP, a `PUBLISH_KEY_REQ` beyond 3 and a `PUBLISH_SOURCE_REQ`
//! beyond 2; files whose hashes sit close together share their storing
//! nodes, so publishing them together sent one node more than it takes,
//! and each dropped store made the lookup store on more nodes.
//!
//! What was sent each IP over the last 60 s is counted. A lookup passes
//! over a node with no requests left, as if it were dead, and a publish
//! one with no stores left, storing on the next one in. The lookup budget
//! is 7: eMule 0.70b looks up the wrong per-opcode entry, so all our
//! requests may share one bucket, and after a `HELLO_REQ` it drops the
//! 7th in a burst.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

/// The window the receivers count in, seconds.
pub const WINDOW: u64 = 60;
/// `KADEMLIA2_REQ` a minute to one IP.
pub const LOOKUPS: usize = 7;
/// `KADEMLIA2_PUBLISH_KEY_REQ` a minute to one IP.
pub const KEYWORD_STORES: usize = 3;
/// `KADEMLIA2_PUBLISH_SOURCE_REQ` a minute to one IP.
pub const SOURCE_STORES: usize = 2;

/// `CPerIPBudget`: sends to each IP within the window.
#[derive(Debug, Clone)]
pub struct PerIp {
    limit: usize,
    sent: HashMap<u32, VecDeque<u64>>,
    /// Sends passed over for want of budget.
    pub skipped: u64,
}

impl PerIp {
    pub fn new(limit: usize) -> Self {
        PerIp {
            limit,
            sent: HashMap::new(),
            skipped: 0,
        }
    }

    fn prune(&mut self, ip: u32, now: u64) -> usize {
        let Some(q) = self.sent.get_mut(&ip) else {
            return 0;
        };
        while q.front().is_some_and(|&t| now.saturating_sub(t) >= WINDOW) {
            q.pop_front();
        }
        let n = q.len();
        if n == 0 {
            self.sent.remove(&ip);
        }
        n
    }

    /// `Allows`: `packets` more to `ip` now stay within the limit.
    pub fn allows(&mut self, ip: u32, now: u64, packets: usize) -> bool {
        self.prune(ip, now) + packets <= self.limit
    }

    /// `Sent`: `packets` went to `ip` now.
    pub fn sent(&mut self, ip: u32, now: u64, packets: usize) {
        let q = self.sent.entry(ip).or_default();
        q.extend(std::iter::repeat_n(now, packets));
    }

    /// Checked and, when it allows, counted; else counted as skipped.
    pub fn take(&mut self, ip: u32, now: u64, packets: usize) -> bool {
        if self.allows(ip, now, packets) {
            self.sent(ip, now, packets);
            true
        } else {
            self.skipped += 1;
            false
        }
    }
}

/// `CKadSendBudgets`: one for lookups, one for each kind of store.
#[derive(Debug, Clone)]
pub struct Budgets {
    pub lookups: PerIp,
    pub keyword_stores: PerIp,
    pub source_stores: PerIp,
    /// The time the node last told (seconds): searches count with it.
    pub now: u64,
    /// Nodes whose buddy connection failed, until when: not asked to be
    /// our buddy again meanwhile (aMule-org #2238). A node that answers
    /// over UDP but refuses the TCP connection is otherwise asked on every
    /// hunt, the nearest nodes being the same each time.
    pub failed_buddies: HashMap<u32, u64>,
}

/// How long a node whose buddy connection failed is passed over.
pub const FAILED_BUDDY_FOR: u64 = 3600;

impl Default for Budgets {
    fn default() -> Self {
        Budgets {
            lookups: PerIp::new(LOOKUPS),
            keyword_stores: PerIp::new(KEYWORD_STORES),
            source_stores: PerIp::new(SOURCE_STORES),
            now: 0,
            failed_buddies: HashMap::new(),
        }
    }
}

/// The node's budgets, shared with its searches.
pub type Shared = Arc<Mutex<Budgets>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_counts_a_minute_per_ip() {
        let mut b = PerIp::new(2);
        assert!(b.take(1, 100, 1) && b.take(1, 110, 1));
        assert!(!b.take(1, 120, 1), "the third within the minute");
        assert_eq!(b.skipped, 1);
        assert!(b.take(2, 120, 1), "another IP");
        assert!(b.take(1, 160, 1), "the first has left the window");
        assert!(!b.allows(1, 160, 1));
        assert!(!PerIp::new(3).allows(9, 0, 4), "three packets at most");
    }
}
