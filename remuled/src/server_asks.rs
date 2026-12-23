// SPDX-License-Identifier: GPL-2.0-or-later
//! Asking the connected server for sources over TCP within a budget
//! (aMule-org #2110), without IO.
//!
//! Lugdunum 17.15 answers at most 7 TCP source requests per 28 s from one
//! IP and drops the rest without a reply; a dropped download is not asked
//! again for `SERVERREASKTIME` (800 s). So each file asked spends from a
//! budget of 5 at once, one more every 20 s: any 28 s carries at most 6.4
//! requests, and the long run stays at 180 an hour. A download never
//! asked goes to the front, so it is not stuck behind a large batch added
//! earlier.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ed2k_types::Md4Hash;

use crate::global_sources::Refill;

/// Requests in a burst.
pub const BURST: u32 = 5;
/// One more request this often.
pub const PER_REQUEST: Duration = Duration::from_secs(20);

/// The downloads waiting to be asked about, and the budget.
#[derive(Debug, Clone)]
pub struct ServerAsks {
    budget: Refill,
    queue: VecDeque<(Md4Hash, u64)>,
}

impl Default for ServerAsks {
    fn default() -> Self {
        ServerAsks {
            budget: Refill::new(BURST, PER_REQUEST),
            queue: VecDeque::new(),
        }
    }
}

impl ServerAsks {
    /// A download never asked: first.
    pub fn ask_first(&mut self, hash: Md4Hash, size: u64) {
        self.queue.retain(|(h, _)| *h != hash);
        self.queue.push_front((hash, size));
    }

    /// A download due again (`SERVERREASKTIME`): after those waiting, once.
    pub fn ask(&mut self, hash: Md4Hash, size: u64) {
        if !self.queue.iter().any(|(h, _)| *h == hash) {
            self.queue.push_back((hash, size));
        }
    }

    /// Another server: nothing asked of the last one carries over, and
    /// the new one has its own budget.
    pub fn clear(&mut self) {
        *self = ServerAsks::default();
    }

    /// The downloads to ask about now, as far as the budget goes.
    pub fn due(&mut self, now: Instant) -> Vec<(Md4Hash, u64)> {
        let n = (self.budget.available(now) as usize).min(self.queue.len());
        if n == 0 {
            return Vec::new();
        }
        self.budget.spend(now, n as u32);
        self.queue.drain(..n).collect()
    }

    /// Downloads waiting.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> Md4Hash {
        Md4Hash([n; 16])
    }

    /// aMule-org #2110: 5 at once, then one every 20 s, so any 28 s
    /// carries at most 7 (Lugdunum's limit); a new download goes first.
    #[test]
    fn source_asks_keep_to_the_servers_pace() {
        let mut a = ServerAsks::default();
        for n in 0..20 {
            a.ask(h(n), 1);
        }
        a.ask(h(3), 1);
        assert_eq!(a.len(), 20, "each once");
        let t = Instant::now();
        assert_eq!(a.due(t).len(), 5);
        assert!(a.due(t + Duration::from_secs(19)).is_empty());
        // A new download goes before the rest.
        a.ask_first(h(99), 7);
        let next = a.due(t + PER_REQUEST);
        assert_eq!(next, [(h(99), 7)]);
        assert_eq!(a.due(t + 2 * PER_REQUEST), [(h(5), 1)]);
        // In any 28 s window, never more than 7.
        let mut a = ServerAsks::default();
        for n in 0..100 {
            a.ask(h(n), 1);
        }
        let mut sent: Vec<u64> = Vec::new();
        for s in 0..600u64 {
            for _ in a.due(t + Duration::from_secs(s)) {
                sent.push(s);
            }
        }
        for w in sent.windows(8) {
            assert!(w[7] - w[0] >= 28, "8 within 28 s: {w:?}");
        }
        // A resumed download already waiting moves to the front, once.
        let mut b = ServerAsks::default();
        b.ask(h(1), 1);
        b.ask(h(2), 2);
        b.ask_first(h(2), 2);
        assert_eq!(b.due(t), [(h(2), 2), (h(1), 1)]);
        // Another server starts afresh.
        a.clear();
        assert!(a.is_empty());
        a.ask(h(1), 1);
        assert_eq!(a.due(t + Duration::from_secs(601)).len(), 1);
    }
}
