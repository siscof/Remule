// SPDX-License-Identifier: GPL-2.0-or-later
//! Our public IPv4 as peers report it in `OP_PUBLICIP_ANSWER`
//! (`PublicIPAnswerPolicy.h`, aMule-org #2573).
//!
//! Once our IP is set we stop asking, so one peer must not decide it: an
//! answer is one vote for the answering peer's /16 as our socket sees it,
//! never for what the peer declares, and an IP is adopted only when two
//! /16s agree. A peer at a non-public address is on our side of the NAT
//! and sees our LAN address, so it does not vote.

use std::net::Ipv4Addr;

use ed2k_types::ip::is_good_ip;

/// `PUBLIC_IP_ANSWER_QUORUM`: answering /16s that must agree.
pub const QUORUM: usize = 2;
/// `PUBLIC_IP_ANSWER_MAX_VOTES`: /16s remembered, the oldest going first.
pub const MAX_VOTES: usize = 8;

/// `CPublicIPAnswerQuorum`
#[derive(Debug, Default, Clone)]
pub struct PublicIpVotes {
    /// (the answerer's /16, the IP it saw us at), oldest first.
    votes: Vec<([u8; 2], Ipv4Addr)>,
}

impl PublicIpVotes {
    /// An answer from `answerer` that we are at `claimed`; `our_id` our
    /// client ID (0: none). The IP to adopt once two /16s agree.
    pub fn add(&mut self, answerer: Ipv4Addr, claimed: Ipv4Addr, our_id: u32) -> Option<Ipv4Addr> {
        // An answer equal to our LowID is the peer echoing our ID, not the
        // address it sees.
        let echo =
            our_id != 0 && our_id < 0x0100_0000 && u32::from_le_bytes(claimed.octets()) == our_id;
        if !is_good_ip(answerer, true) || !is_good_ip(claimed, true) || echo {
            return None;
        }
        let o = answerer.octets();
        let net = [o[0], o[1]];
        self.votes.retain(|(n, _)| *n != net);
        if self.votes.len() >= MAX_VOTES {
            self.votes.remove(0);
        }
        self.votes.push((net, claimed));
        let agreeing = self.votes.iter().filter(|(_, ip)| *ip == claimed).count();
        if agreeing < QUORUM {
            return None;
        }
        self.votes.clear();
        Some(claimed)
    }

    /// Anything set or cleared our IP, or the server gave a new ID.
    pub fn reset(&mut self) {
        self.votes.clear();
    }

    pub fn len(&self) -> usize {
        self.votes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.votes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_slash_16s_must_agree() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let mut v = PublicIpVotes::default();
        let us = ip("203.0.113.9");
        assert_eq!(v.add(ip("198.51.100.1"), us, 0), None);
        // The same /16 again: still one vote.
        assert_eq!(v.add(ip("198.51.7.7"), us, 0), None);
        assert_eq!(v.len(), 1);
        // Another /16 that disagrees, then one that agrees.
        assert_eq!(v.add(ip("8.8.8.8"), ip("203.0.113.10"), 0), None);
        assert_eq!(v.add(ip("9.9.9.9"), us, 0), Some(us));
        assert!(v.is_empty(), "adopted: the votes go");
        // A LAN answerer, a LAN claim, or our LowID echoed: no vote.
        assert_eq!(v.add(ip("192.168.1.2"), us, 0), None);
        assert_eq!(v.add(ip("8.8.8.8"), ip("10.0.0.1"), 0), None);
        let low = u32::from_le_bytes(ip("5.0.0.0").octets());
        assert_eq!(v.add(ip("8.8.8.8"), ip("5.0.0.0"), low), None);
        assert_eq!(v.len(), 0);
        // At most eight /16s, the oldest going first.
        for n in 1..=9u8 {
            v.add(Ipv4Addr::new(20, n, 0, 1), Ipv4Addr::new(30, 0, 0, n), 0);
        }
        assert_eq!(v.len(), MAX_VOTES);
        v.reset();
        assert!(v.is_empty());
    }
}
