// SPDX-License-Identifier: GPL-2.0-or-later
//! What each Kad lookup asked and heard (`CLookupTrace`), and the reports
//! made of it for a GUI (`MakeLookupReports`, `EC_OP_GET_KAD_LOOKUPS`):
//! the lookups running now and the last few that ended.
//!
//! Times are milliseconds, as aMule's ticks; this node's clock counts whole
//! seconds, so round trips are whole seconds too.

use std::collections::{BTreeMap, VecDeque};

use ed2k_types::UInt128;

use crate::search::{Search, SearchKind};

/// A node: its IP (aMule order) and UDP port.
pub type Address = (u32, u16);

/// `CLookupTrace::MaxPeers`, `MaxEvents`.
pub const MAX_PEERS: usize = 128;
pub const MAX_EVENTS: usize = 256;
/// `MaxLookupHistory`: the ended lookups kept, and the running ones told.
pub const MAX_HISTORY: usize = 16;
/// A routing request unanswered this long is overdue (ms).
pub const OVERDUE_MS: u64 = 3000;

/// `CLookupTrace::Peer`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TracePeer {
    pub id: UInt128,
    pub distance: UInt128,
    pub version: u8,
    /// When the last routing request went (ms).
    pub sent: u64,
    pub requests: u32,
    pub replies: u32,
    pub results: u32,
    pub item_requests: u32,
    pub item_replies: u32,
    pub round_trip: u64,
    pub pending: bool,
}

/// `CLookupTrace::Event`: a node told of another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referral {
    pub peer: Address,
    pub source: Address,
    tick: u64,
    pub closer: bool,
    pub distance: UInt128,
}

/// `CLookupTrace`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LookupTrace {
    peers: BTreeMap<Address, TracePeer>,
    events: VecDeque<Referral>,
    omitted_peers: u32,
    evicted_referrals: u32,
}

impl LookupTrace {
    /// A routing request sent.
    pub fn query(&mut self, peer: Address, id: UInt128, tick: u64, version: u8, distance: UInt128) {
        if !self.peers.contains_key(&peer) && self.peers.len() == MAX_PEERS {
            self.omitted_peers += 1;
            return;
        }
        let row = self.peers.entry(peer).or_default();
        row.id = id;
        row.distance = distance;
        row.version = version;
        row.sent = tick;
        row.requests += 1;
        row.pending = true;
    }

    /// Its answer.
    pub fn reply(&mut self, peer: Address, tick: u64) -> bool {
        match self.peers.get_mut(&peer) {
            Some(row) if row.pending => {
                row.replies += 1;
                row.round_trip = tick.saturating_sub(row.sent);
                row.pending = false;
                true
            }
            _ => false,
        }
    }

    /// A node named in an answer from `source`.
    pub fn referral(
        &mut self,
        peer: Address,
        source: Address,
        tick: u64,
        closer: bool,
        distance: UInt128,
    ) {
        if !self.peers.contains_key(&source) {
            return;
        }
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
            self.evicted_referrals += 1;
        }
        self.events.push_back(Referral {
            peer,
            source,
            tick,
            closer,
            distance,
        });
    }

    /// The search or publish request sent.
    pub fn item_request(&mut self, peer: Address) {
        if let Some(row) = self.peers.get_mut(&peer) {
            row.item_requests += 1;
        }
    }

    /// An answer to it.
    pub fn item_reply(&mut self, peer: Address) {
        if let Some(row) = self.peers.get_mut(&peer).filter(|r| r.item_requests > 0) {
            row.item_replies += 1;
        }
    }

    /// One record in an answer.
    pub fn result(&mut self, peer: Address) {
        if let Some(row) = self.peers.get_mut(&peer).filter(|r| r.item_requests > 0) {
            row.results += 1;
        }
    }

    /// Routing requests unanswered for `ceiling` ms as of `now`.
    pub fn overdue(&self, now: u64, ceiling: u64) -> u32 {
        self.peers
            .values()
            .filter(|r| r.pending && now >= r.sent && now - r.sent >= ceiling)
            .count() as u32
    }
}

/// `LookupType`.
pub fn lookup_type(kind: &SearchKind) -> u32 {
    match kind {
        SearchKind::Node => 0,
        SearchKind::NodeComplete => 1,
        SearchKind::Source { .. } => 2,
        SearchKind::Keyword { .. } => 3,
        SearchKind::Notes { .. } => 4,
        SearchKind::StoreSource { .. } | SearchKind::StorePointer { .. } => 5,
        SearchKind::StoreKeyword { .. } => 6,
        SearchKind::StoreNotes { .. } => 7,
        SearchKind::FindBuddy => 8,
        SearchKind::NodeFwCheckUdp => 11,
    }
}

/// A peer of a [`LookupReport`] (`LookupPeer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPeer {
    pub address: Address,
    pub peer: TracePeer,
}

/// A referral of a [`LookupReport`], its time since the lookup started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportReferral {
    pub source: Address,
    pub peer: Address,
    pub elapsed: u64,
    pub distance: UInt128,
    pub closer: bool,
}

/// `LookupReport`: one lookup as a GUI shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupReport {
    pub kind: u32,
    /// `ToHexString`.
    pub target: String,
    pub keyword: String,
    pub active: bool,
    pub overdue: u32,
    pub omitted_peers: u32,
    pub evicted_referrals: u32,
    pub peers: Vec<ReportPeer>,
    pub referrals: Vec<ReportReferral>,
}

/// A lookup's report: running (as of `now`, ms) or ended at `finished`.
pub fn report(s: &Search, active: bool, now: u64, finished: u64) -> LookupReport {
    let t = &s.trace;
    let started = s.created * 1000;
    LookupReport {
        kind: lookup_type(&s.kind),
        target: s.target.to_string(),
        keyword: s.keyword.clone(),
        active,
        overdue: t.overdue(if active { now } else { finished }, OVERDUE_MS),
        omitted_peers: t.omitted_peers,
        evicted_referrals: t.evicted_referrals,
        peers: t
            .peers
            .iter()
            .map(|(a, p)| ReportPeer {
                address: *a,
                peer: p.clone(),
            })
            .collect(),
        referrals: t
            .events
            .iter()
            .map(|e| ReportReferral {
                source: e.source,
                peer: e.peer,
                elapsed: e.tick.saturating_sub(started),
                distance: e.distance,
                closer: e.closer,
            })
            .collect(),
    }
}

/// `s_recentLookups`: the lookups that ended, newest last.
#[derive(Debug, Clone, Default)]
pub struct Recent(VecDeque<LookupReport>);

impl Recent {
    /// A lookup that ended at `now` (seconds).
    pub fn ended(&mut self, s: &Search, now: u64) {
        let ms = now * 1000;
        if self.0.len() == MAX_HISTORY {
            self.0.pop_front();
        }
        self.0.push_back(report(s, false, ms, ms));
    }

    /// `GetLookupSnapshots` and `MakeLookupReports`: the newest running
    /// lookups (at most [`MAX_HISTORY`]), then the ended ones, newest first.
    pub fn reports<'a>(
        &self,
        running: impl Iterator<Item = &'a Search>,
        now: u64,
    ) -> Vec<LookupReport> {
        let mut running: Vec<&Search> = running.collect();
        running.sort_by(|a, b| b.created.cmp(&a.created).then(b.id.cmp(&a.id)));
        running.truncate(MAX_HISTORY);
        running
            .into_iter()
            .map(|s| report(s, true, now * 1000, 0))
            .chain(self.0.iter().rev().cloned())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Address = (0x0A00_0001, 4672);
    const B: Address = (0x0A00_0002, 4672);

    /// As `CLookupTrace` counts: a reply only to a pending request, items
    /// only after an item request, referrals only from a node asked.
    #[test]
    fn the_trace_counts_as_amules() {
        let mut t = LookupTrace::default();
        let id = UInt128::new(7);
        t.query(A, id, 1000, 9, UInt128::new(3));
        assert!(!t.reply(B, 1500));
        assert_eq!(t.overdue(4000, OVERDUE_MS), 1);
        assert!(t.reply(A, 1500));
        assert!(!t.reply(A, 1600), "not pending any more");
        assert_eq!(t.overdue(4000, OVERDUE_MS), 0);
        t.result(A);
        t.item_reply(A);
        t.item_request(A);
        t.item_reply(A);
        t.result(A);
        t.result(A);
        let p = &t.peers[&A];
        assert_eq!(
            (
                p.requests,
                p.replies,
                p.round_trip,
                p.item_requests,
                p.item_replies,
                p.results
            ),
            (1, 1, 500, 1, 1, 2)
        );
        t.referral(B, A, 1200, true, UInt128::new(1));
        t.referral(A, B, 1200, true, UInt128::new(1));
        assert_eq!(t.events.len(), 1);
        for i in 0..MAX_EVENTS {
            t.referral(B, A, 2000 + i as u64, false, UInt128::new(1));
        }
        assert_eq!((t.events.len(), t.evicted_referrals), (MAX_EVENTS, 1));
        for i in 0..MAX_PEERS as u32 {
            t.query((i + 100, 1), id, 0, 0, id);
        }
        assert_eq!((t.peers.len(), t.omitted_peers), (MAX_PEERS, 1));
    }

    /// Running lookups first, newest first; then those ended, newest first,
    /// sixteen kept.
    #[test]
    fn reports_list_running_then_ended_lookups() {
        let mut recent = Recent::default();
        for i in 0..20 {
            let mut s = Search::new(i, SearchKind::Node, UInt128::new(i.into()), 10);
            s.keyword = format!("k{i}");
            recent.ended(&s, 20);
        }
        let mut a = Search::new(
            30,
            SearchKind::Keyword { terms: Vec::new() },
            UInt128::new(1),
            5,
        );
        a.keyword = "older".into();
        let b = Search::new(31, SearchKind::Notes { size: 1 }, UInt128::new(2), 6);
        let r = recent.reports([&a, &b].into_iter(), 7);
        assert_eq!(r.len(), 2 + MAX_HISTORY);
        assert_eq!((r[0].kind, r[0].active), (4, true));
        assert_eq!((r[1].kind, r[1].keyword.as_str()), (3, "older"));
        assert_eq!(r[1].target, format!("{:032X}", 1));
        assert_eq!((r[2].active, r[2].keyword.as_str()), (false, "k19"));
        assert_eq!(r.last().unwrap().keyword, "k4");
    }
}
