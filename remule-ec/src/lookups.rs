// SPDX-License-Identifier: GPL-2.0-or-later
//! Kad lookup diagnostics (`EC_OP_GET_KAD_LOOKUPS`), read as
//! `DecodeLookupDiagnosticsTags` reads them and told as
//! `FormatLookupDiagnostics` tells them.

use crate::codes::*;
use crate::tag::{Packet, Tag};

/// A node a lookup asked (`LookupPeer`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LookupPeer {
    /// aMule order: the first octet in the top byte.
    pub ip: u32,
    pub port: u16,
    pub id: [u8; 16],
    pub distance: [u8; 16],
    pub version: u8,
    pub requests: u64,
    pub replies: u64,
    /// Milliseconds.
    pub round_trip: u64,
    pub item_requests: u64,
    pub item_replies: u64,
    pub results: u64,
    pub pending: bool,
}

/// A node told of another (`LookupReferral`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LookupReferral {
    pub source: (u32, u16),
    pub peer: (u32, u16),
    /// Milliseconds since the lookup started.
    pub elapsed: u64,
    pub distance: [u8; 16],
    pub closer: bool,
}

/// One lookup (`LookupReport`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lookup {
    /// `LookupType`.
    pub kind: u64,
    pub target: String,
    pub keyword: String,
    pub active: bool,
    pub overdue: u64,
    pub omitted_peers: u64,
    pub evicted_referrals: u64,
    pub peers: Vec<LookupPeer>,
    pub referrals: Vec<LookupReferral>,
}

fn id(t: &Tag, name: u16) -> [u8; 16] {
    t.child(name)
        .and_then(|c| c.data.as_slice().try_into().ok())
        .unwrap_or_default()
}

/// The lookups of a reply; `None` for another reply.
pub fn from_packet(p: &Packet) -> Option<Vec<Lookup>> {
    if p.opcode != EC_OP_GET_KAD_LOOKUPS {
        return None;
    }
    let lookups = p
        .tags
        .iter()
        .filter(|t| t.name == EC_TAG_KAD_LOOKUP)
        .map(|t| Lookup {
            kind: t.child_int(EC_TAG_KAD_LOOKUP_TYPE),
            target: t.child_str(EC_TAG_KAD_LOOKUP_TARGET),
            keyword: t.child_str(EC_TAG_KAD_LOOKUP_KEYWORD),
            active: t.child_int(EC_TAG_KAD_LOOKUP_ACTIVE) != 0,
            overdue: t.child_int(EC_TAG_KAD_LOOKUP_OVERDUE),
            omitted_peers: t.child_int(EC_TAG_KAD_LOOKUP_OMITTED_PEERS),
            evicted_referrals: t.child_int(EC_TAG_KAD_LOOKUP_EVICTED_REFERRALS),
            peers: t
                .children
                .iter()
                .filter(|c| c.name == EC_TAG_KAD_LOOKUP_PEER)
                .map(|c| LookupPeer {
                    ip: c.child_int(EC_TAG_KAD_LOOKUP_PEER_IP) as u32,
                    port: c.child_int(EC_TAG_KAD_LOOKUP_PEER_PORT) as u16,
                    id: id(c, EC_TAG_KAD_LOOKUP_PEER_ID),
                    distance: id(c, EC_TAG_KAD_LOOKUP_PEER_DISTANCE),
                    version: c.child_int(EC_TAG_KAD_LOOKUP_PEER_VERSION) as u8,
                    requests: c.child_int(EC_TAG_KAD_LOOKUP_PEER_REQUESTS),
                    replies: c.child_int(EC_TAG_KAD_LOOKUP_PEER_REPLIES),
                    round_trip: c.child_int(EC_TAG_KAD_LOOKUP_PEER_RTT),
                    item_requests: c.child_int(EC_TAG_KAD_LOOKUP_PEER_ITEM_REQUESTS),
                    item_replies: c.child_int(EC_TAG_KAD_LOOKUP_PEER_ITEM_REPLIES),
                    results: c.child_int(EC_TAG_KAD_LOOKUP_PEER_RESULTS),
                    pending: c.child_int(EC_TAG_KAD_LOOKUP_PEER_PENDING) != 0,
                })
                .collect(),
            referrals: t
                .children
                .iter()
                .filter(|c| c.name == EC_TAG_KAD_LOOKUP_REFERRAL)
                .map(|c| LookupReferral {
                    source: (
                        c.child_int(EC_TAG_KAD_LOOKUP_REFERRAL_SOURCE_IP) as u32,
                        c.child_int(EC_TAG_KAD_LOOKUP_REFERRAL_SOURCE_PORT) as u16,
                    ),
                    peer: (
                        c.child_int(EC_TAG_KAD_LOOKUP_REFERRAL_PEER_IP) as u32,
                        c.child_int(EC_TAG_KAD_LOOKUP_REFERRAL_PEER_PORT) as u16,
                    ),
                    elapsed: c.child_int(EC_TAG_KAD_LOOKUP_REFERRAL_ELAPSED),
                    distance: id(c, EC_TAG_KAD_LOOKUP_REFERRAL_DISTANCE),
                    closer: c.child_int(EC_TAG_KAD_LOOKUP_REFERRAL_CLOSER) != 0,
                })
                .collect(),
        })
        .collect();
    Some(lookups)
}

/// `SearchType`.
pub fn kind_name(kind: u64) -> String {
    match kind {
        0 => "Node",
        1 => "Complete node",
        2 => "File",
        3 => "Keyword",
        4 => "Notes",
        5 => "Publish file",
        6 => "Publish keyword",
        7 => "Publish notes",
        8 => "Find buddy",
        9 => "Find source",
        10 => "Special node",
        11 => "UDP firewall check",
        k => return format!("type {k}"),
    }
    .to_owned()
}

fn address((ip, port): (u32, u16)) -> String {
    let [a, b, c, d] = ip.to_be_bytes();
    format!("{a}.{b}.{c}.{d}:{port}")
}

fn hex(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// `DescribeLookup`.
pub fn describe(l: &Lookup) -> String {
    let mut text = format!(
        "Lookup {} ({}, {}): {} peers, {} overdue routing requests, {} omitted peers, {} evicted referrals\n",
        l.target,
        kind_name(l.kind),
        if l.active { "active lookup" } else { "finished lookup" },
        l.peers.len(),
        l.overdue,
        l.omitted_peers,
        l.evicted_referrals
    );
    if !l.keyword.is_empty() {
        text += &format!("  Keyword: {}\n", l.keyword);
    }
    for p in &l.peers {
        text += &format!(
            "  {} [{}], distance {}, Kad version {} ({}): {} routing requests, {} replies, \
             last RTT {} ms, {} item requests, {} result packets, {} result records\n",
            address((p.ip, p.port)),
            hex(&p.id),
            hex(&p.distance),
            p.version,
            if p.pending {
                "awaiting reply"
            } else {
                "reply received"
            },
            p.requests,
            p.replies,
            p.round_trip,
            p.item_requests,
            p.item_replies,
            p.results
        );
    }
    for r in &l.referrals {
        text += &format!(
            "  +{} ms: {} referred {} (distance {}, {})\n",
            r.elapsed,
            address(r.source),
            address(r.peer),
            hex(&r.distance),
            if r.closer {
                "closer to target"
            } else {
                "no closer to target"
            }
        );
    }
    text + "\n"
}

/// `FormatLookupDiagnostics`: every lookup, after a note on reading them.
pub fn format(lookups: &[Lookup]) -> String {
    let mut text = String::from(
        "Overdue means a routing request unanswered for at least 3 seconds; late replies \
         may still arrive. Result records are received records, not unique files. Only \
         bounded recent history is retained.\n\n",
    );
    for l in lookups {
        text += &describe(l);
    }
    if lookups.is_empty() {
        text += "No Kad lookup history available.";
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups_are_read_and_told_as_amule_tells_them() {
        let p = Packet::new(EC_OP_GET_KAD_LOOKUPS).with(
            Tag::empty(EC_TAG_KAD_LOOKUP)
                .with(Tag::string(EC_TAG_KAD_LOOKUP_TARGET, "00AB"))
                .with(Tag::int(EC_TAG_KAD_LOOKUP_TYPE, 3))
                .with(Tag::string(EC_TAG_KAD_LOOKUP_KEYWORD, "ubuntu"))
                .with(Tag::int(EC_TAG_KAD_LOOKUP_ACTIVE, 1))
                .with(Tag::int(EC_TAG_KAD_LOOKUP_OVERDUE, 0))
                .with(Tag::int(EC_TAG_KAD_LOOKUP_OMITTED_PEERS, 0))
                .with(Tag::int(EC_TAG_KAD_LOOKUP_EVICTED_REFERRALS, 0))
                .with(
                    Tag::empty(EC_TAG_KAD_LOOKUP_PEER)
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_IP, 0x0A00_0001))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_PORT, 4672))
                        .with(Tag::custom(EC_TAG_KAD_LOOKUP_PEER_ID, vec![1; 16]))
                        .with(Tag::custom(EC_TAG_KAD_LOOKUP_PEER_DISTANCE, vec![2; 16]))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_VERSION, 9))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_REQUESTS, 1))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_REPLIES, 1))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_RTT, 1000))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_ITEM_REQUESTS, 1))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_ITEM_REPLIES, 1))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_RESULTS, 2))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_PEER_PENDING, 0)),
                )
                .with(
                    Tag::empty(EC_TAG_KAD_LOOKUP_REFERRAL)
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_REFERRAL_SOURCE_IP, 0x0A00_0001))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_REFERRAL_SOURCE_PORT, 4672))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_REFERRAL_PEER_IP, 0x0A00_0002))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_REFERRAL_PEER_PORT, 4673))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_REFERRAL_ELAPSED, 250))
                        .with(Tag::custom(
                            EC_TAG_KAD_LOOKUP_REFERRAL_DISTANCE,
                            vec![3; 16],
                        ))
                        .with(Tag::int(EC_TAG_KAD_LOOKUP_REFERRAL_CLOSER, 1)),
                ),
        );
        let l = from_packet(&p).unwrap();
        assert_eq!(l.len(), 1);
        let text = describe(&l[0]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "Lookup 00AB (Keyword, active lookup): 1 peers, 0 overdue routing requests, \
             0 omitted peers, 0 evicted referrals"
        );
        assert_eq!(lines[1], "  Keyword: ubuntu");
        assert_eq!(
            lines[2],
            format!(
                "  10.0.0.1:4672 [{}], distance {}, Kad version 9 (reply received): 1 routing \
                 requests, 1 replies, last RTT 1000 ms, 1 item requests, 1 result packets, 2 \
                 result records",
                "01".repeat(16),
                "02".repeat(16)
            )
        );
        assert_eq!(
            lines[3],
            format!(
                "  +250 ms: 10.0.0.1:4672 referred 10.0.0.2:4673 (distance {}, closer to target)",
                "03".repeat(16)
            )
        );
        assert!(format(&[]).ends_with("No Kad lookup history available."));
        assert!(from_packet(&Packet::new(EC_OP_FAILED)).is_none());
    }
}
