// SPDX-License-Identifier: GPL-2.0-or-later
//! Extended Source Exchange (`ExtSourceExchange.h`, aMule-org #2473), the
//! source exchange of eMuleAI and emule-qt: an SX2 answer with version
//! byte [`VERSION`] from a peer that declares [`MOD_MISCOPT_EXTENDED_XS`],
//! whose records are `<id 4><port 2><tag count 1><tags>`, with no fixed
//! tail. Its tags carry a LowID's routes, agreed on aMule-org #2456: its
//! buddy, its direct callback address, its IPv6.

use std::net::{Ipv4Addr, Ipv6Addr};

use ed2k_codec::{Reader, StrEncoding, Tag, TagError, TagName, TagValue, Writer};
use ed2k_types::Md4Hash;

/// `SOURCEEXCHANGEEXT_VERSION`
pub const VERSION: u8 = 1;

/// Bit 0 of `CT_MOD_MISCOPTIONS`: the peer reads and writes ExtSX.
pub const MOD_MISCOPT_EXTENDED_XS: u32 = 1 << 0;
/// Bit 5: the peer skips tags it does not know, so it may get every one;
/// without it, only the [`safe_for_every_reader`] ones (eMuleAI/eMuleAI#171).
pub const MOD_MISCOPT_EXTXS_SKIP_TAGS: u32 = 1 << 5;

/// The record tags (`ClientTags.h`).
pub mod tag {
    /// `<hash>` the buddy's IPv6.
    pub const SERVING_BUDDY_IPV6: u8 = 0xA0;
    /// `<hash>` the source's IPv6.
    pub const IP_V6: u8 = 0xAE;
    /// `<uint32>` a LowID's own IPv4, for a UDP callback.
    pub const ADDRESS: u8 = 0xB0;
    pub const SERVER_IP: u8 = 0xBA;
    pub const SERVER_TCP: u8 = 0xBB;
    pub const USER_HASH: u8 = 0xBC;
    /// `<uint8>` connect options, as in the SX v4 record.
    pub const CONNECT_OPTIONS: u8 = 0xBE;
    /// `<hash>` the buddy ID, in `CUInt128::ToByteArray` order.
    pub const SERVING_BUDDY_ID: u8 = 0xBF;
    /// `<uint32>` Kad port << 16 | UDP port.
    pub const UDP_PORTS: u8 = 0xF9;
    pub const BUDDY_IP: u8 = 0xFC;
    pub const BUDDY_UDP: u8 = 0xFD;
}

/// The ID eMuleAI gives a peer with no IPv4: no address, the record's IPv6
/// is its only route.
pub const IPV6_SENTINEL_ID: u32 = 0xFFFF_FFFF;

/// `IsLowID`
fn is_low_id(id: u32) -> bool {
    id < 0x0100_0000
}

/// One source (`ExtSX::SRecord`). The unspecified IPv4 and port 0 are
/// none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The hybrid ID: a HighID's address most significant byte first, a
    /// LowID as is.
    pub hybrid_id: u32,
    pub port: u16,
    pub server_ip: Ipv4Addr,
    pub server_port: u16,
    pub ipv6: Option<Ipv6Addr>,
    pub user_hash: Option<Md4Hash>,
    pub connect_options: Option<u8>,
    // A LowID's route.
    pub callback_ip: Ipv4Addr,
    pub udp_port: u16,
    pub kad_port: u16,
    pub buddy_ip: Ipv4Addr,
    pub buddy_ipv6: Option<Ipv6Addr>,
    pub buddy_port: u16,
    /// In `CUInt128::ToByteArray` order, as `0xBF` carries it.
    pub buddy_id: Option<[u8; 16]>,
}

impl Default for Record {
    fn default() -> Self {
        Record {
            hybrid_id: 0,
            port: 0,
            server_ip: Ipv4Addr::UNSPECIFIED,
            server_port: 0,
            ipv6: None,
            user_hash: None,
            connect_options: None,
            callback_ip: Ipv4Addr::UNSPECIFIED,
            udp_port: 0,
            kad_port: 0,
            buddy_ip: Ipv4Addr::UNSPECIFIED,
            buddy_ipv6: None,
            buddy_port: 0,
            buddy_id: None,
        }
    }
}

/// An IPv4 as the ed2k protocol carries it, in network order.
fn v4(v: u32) -> Ipv4Addr {
    Ipv4Addr::from(v.to_le_bytes())
}

fn v4_int(ip: Ipv4Addr) -> u32 {
    u32::from_le_bytes(ip.octets())
}

/// The tags eMuleAI reads (`IsTagSafeForEveryReader`). On any other it
/// drops the rest of the answer.
pub fn safe_for_every_reader(id: u8) -> bool {
    matches!(
        id,
        tag::ADDRESS
            | tag::UDP_PORTS
            | tag::BUDDY_IP
            | tag::BUDDY_UDP
            | tag::SERVING_BUDDY_IPV6
            | tag::SERVING_BUDDY_ID
            | tag::SERVER_IP
            | tag::SERVER_TCP
            | tag::IP_V6
    )
}

impl Record {
    pub fn is_low_id(&self) -> bool {
        is_low_id(self.hybrid_id)
    }

    /// The eD2k ID: a HighID's address low byte first.
    pub fn ed2k_id(&self) -> u32 {
        if self.is_low_id() {
            self.hybrid_id
        } else {
            self.hybrid_id.swap_bytes()
        }
    }

    /// `ReadRecord`: unknown tags, and known ones of the wrong type, are
    /// skipped; a malformed or truncated record is an error.
    pub fn read(r: &mut Reader<'_>) -> Result<Record, TagError> {
        // htonl(hybrid ID), for HighIDs and LowIDs alike.
        let mut rec = Record {
            hybrid_id: r.u32()?.swap_bytes(),
            port: r.u16()?,
            ..Default::default()
        };
        let count = r.u8()?;
        for _ in 0..count {
            let t = Tag::read_ed2k(r, true, true)?;
            let TagName::Id(id) = t.name else {
                continue;
            };
            let int = t.as_int().map(|v| v as u32);
            let hash = match t.value {
                TagValue::Hash(h) => Some(h),
                _ => None,
            };
            match (id, int, hash) {
                (tag::SERVER_IP, Some(v), _) => rec.server_ip = v4(v),
                (tag::SERVER_TCP, Some(v), _) => rec.server_port = v as u16,
                (tag::IP_V6, _, Some(h)) => rec.ipv6 = Some(Ipv6Addr::from(h.0)),
                (tag::USER_HASH, _, Some(h)) => rec.user_hash = Some(h),
                (tag::CONNECT_OPTIONS, Some(v), _) => rec.connect_options = Some(v as u8),
                (tag::ADDRESS, Some(v), _) => rec.callback_ip = v4(v),
                (tag::UDP_PORTS, Some(v), _) => {
                    rec.kad_port = (v >> 16) as u16;
                    rec.udp_port = v as u16;
                }
                (tag::BUDDY_IP, Some(v), _) => rec.buddy_ip = v4(v),
                (tag::SERVING_BUDDY_IPV6, _, Some(h)) => rec.buddy_ipv6 = Some(Ipv6Addr::from(h.0)),
                (tag::BUDDY_UDP, Some(v), _) => rec.buddy_port = v as u16,
                (tag::SERVING_BUDDY_ID, _, Some(h)) => rec.buddy_id = Some(h.0),
                _ => {}
            }
        }
        Ok(rec)
    }

    /// `WriteRecord`: to a peer that does not skip unknown tags, only the
    /// [`safe_for_every_reader`] ones.
    pub fn write(&self, w: &mut Writer, peer_skips_unknown_tags: bool) {
        let mut tags: Vec<Tag> = Vec::new();
        let int = |id: u8, v: u32| Tag::int(TagName::Id(id), v.into());
        let hash = |id: u8, h: [u8; 16]| Tag::new(TagName::Id(id), TagValue::Hash(Md4Hash(h)));
        if self.is_low_id() {
            if !self.callback_ip.is_unspecified() {
                tags.push(int(tag::ADDRESS, v4_int(self.callback_ip)));
                tags.push(int(
                    tag::UDP_PORTS,
                    (u32::from(self.kad_port) << 16) | u32::from(self.udp_port),
                ));
            }
            if self.buddy_port != 0
                && (!self.buddy_ip.is_unspecified() || self.buddy_ipv6.is_some())
            {
                if !self.buddy_ip.is_unspecified() {
                    tags.push(int(tag::BUDDY_IP, v4_int(self.buddy_ip)));
                }
                if let Some(a) = self.buddy_ipv6 {
                    tags.push(hash(tag::SERVING_BUDDY_IPV6, a.octets()));
                }
                tags.push(int(tag::BUDDY_UDP, self.buddy_port.into()));
            }
            if let Some(id) = self.buddy_id {
                tags.push(hash(tag::SERVING_BUDDY_ID, id));
            }
        }
        if !self.server_ip.is_unspecified() {
            tags.push(int(tag::SERVER_IP, v4_int(self.server_ip)));
            tags.push(int(tag::SERVER_TCP, self.server_port.into()));
        }
        if let Some(a) = self.ipv6 {
            tags.push(hash(tag::IP_V6, a.octets()));
        }
        if let Some(h) = self.user_hash {
            tags.push(hash(tag::USER_HASH, h.0));
        }
        if let Some(o) = self.connect_options {
            tags.push(int(tag::CONNECT_OPTIONS, o.into()));
        }
        if !peer_skips_unknown_tags {
            tags.retain(|t| matches!(t.name, TagName::Id(id) if safe_for_every_reader(id)));
        }
        w.u32(self.hybrid_id.swap_bytes())
            .u16(self.port)
            .u8(tags.len() as u8);
        for t in &tags {
            // Integers and hashes: always writable.
            let _ = t.write_ed2k(w, StrEncoding::Utf8);
        }
    }

    /// `ReadSentinelAsIPv6Only`: a sentinel record becomes what emule-qt
    /// sends for the same source, LowID 1 with no IPv4 route.
    pub fn read_sentinel_as_ipv6_only(&mut self) {
        if self.hybrid_id == IPV6_SENTINEL_ID {
            *self = Record {
                hybrid_id: 1,
                port: self.port,
                ipv6: self.ipv6,
                user_hash: self.user_hash,
                connect_options: self.connect_options,
                ..Default::default()
            };
        }
    }

    /// `WriteNoIPv4AsSentinel`: a source of ours with no IPv4 identity (ID
    /// 0) goes out as eMuleAI writes one, when it has an IPv6.
    pub fn write_no_ipv4_as_sentinel(&mut self) {
        if self.hybrid_id == 0 && self.ipv6.is_some() {
            *self = Record {
                hybrid_id: IPV6_SENTINEL_ID,
                port: self.port,
                ipv6: self.ipv6,
                user_hash: self.user_hash,
                connect_options: self.connect_options,
                ..Default::default()
            };
        }
    }

    /// `SanitizeRoute`: drops the addresses we must not use or pass on. A
    /// HighID is dialled on its ID and keeps no LowID route.
    pub fn sanitize(
        &mut self,
        accept_v4: impl Fn(Ipv4Addr) -> bool,
        accept_v6: impl Fn(Ipv6Addr) -> bool,
    ) {
        if self.ipv6.is_some_and(|a| !accept_v6(a)) {
            self.ipv6 = None;
        }
        let none = Ipv4Addr::UNSPECIFIED;
        if !self.is_low_id() {
            self.callback_ip = none;
            self.udp_port = 0;
            self.kad_port = 0;
            self.buddy_ip = none;
            self.buddy_ipv6 = None;
            self.buddy_port = 0;
            self.buddy_id = None;
            return;
        }
        if !self.callback_ip.is_unspecified() && !accept_v4(self.callback_ip) {
            self.callback_ip = none;
        }
        if self.callback_ip.is_unspecified() {
            self.udp_port = 0;
            self.kad_port = 0;
        }
        if !self.buddy_ip.is_unspecified() && !accept_v4(self.buddy_ip) {
            self.buddy_ip = none;
        }
        if self.buddy_ipv6.is_some_and(|a| !accept_v6(a)) {
            self.buddy_ipv6 = None;
        }
        if self.buddy_port == 0 || (self.buddy_ip.is_unspecified() && self.buddy_ipv6.is_none()) {
            self.buddy_ip = none;
            self.buddy_ipv6 = None;
            self.buddy_port = 0;
        }
    }

    /// `HasDirectCallback`: bit 3 of the connect options; the callback
    /// goes to the Kad port and is keyed to the user hash.
    pub fn has_direct_callback(&self) -> bool {
        !self.callback_ip.is_unspecified()
            && self.kad_port != 0
            && self.user_hash.is_some()
            && self.connect_options.is_some_and(|o| o & 0x08 != 0)
    }

    /// `MatchesKnownSourceByBuddyID`: without a user hash nothing else
    /// names a Kad LowID.
    pub fn matches_by_buddy_id(&self) -> bool {
        self.user_hash.is_none() && self.buddy_id.is_some()
    }

    /// `HasLowIDRoute`: a way to reach a LowID. A buddy ID alone is one: a
    /// Kad search near it finds the buddy.
    pub fn has_low_id_route(&self) -> bool {
        has_server_route(self.server_ip, self.server_port)
            || self.buddy_id.is_some()
            || self.has_direct_callback()
    }

    /// `ShouldOfferRecord`: whether to send one of our sources, sanitized
    /// and with only a buddy ID learned from Kad. A HighID always goes.
    pub fn should_offer(&self, peer_skips_unknown_tags: bool, peer_declares_natt: bool) -> bool {
        if self.hybrid_id == IPV6_SENTINEL_ID {
            return self.ipv6.is_some();
        }
        // No server or Kad gives out ID 0.
        if self.hybrid_id == 0 {
            return false;
        }
        if !self.is_low_id() {
            return true;
        }
        let buddy_route = self.buddy_id.is_some() && self.buddy_port != 0;
        // Without the user hash and connect options a peer cannot do the
        // direct callback.
        buddy_route
            || (peer_skips_unknown_tags && self.has_direct_callback())
            || (peer_declares_natt && has_server_route(self.server_ip, self.server_port))
    }
}

/// `HasServerRoute`: a LowID's own server.
pub fn has_server_route(ip: Ipv4Addr, port: u16) -> bool {
    !ip.is_unspecified() && port != 0
}

/// `AddExtendedSources`: the records of an answer's body after the file
/// hash; records have no fixed size, so the ones read before a bad one
/// are kept. The error says why the rest was not read.
pub fn read_answer(body: &[u8]) -> (Vec<Record>, Option<TagError>) {
    let mut r = Reader::new(body);
    let count = match r.u16() {
        Ok(c) => c,
        Err(e) => return (Vec::new(), Some(e.into())),
    };
    let mut out = Vec::new();
    for _ in 0..count {
        match Record::read(&mut r) {
            Ok(mut rec) => {
                rec.read_sentinel_as_ipv6_only();
                out.push(rec);
            }
            Err(e) => return (out, Some(e)),
        }
    }
    (out, None)
}

/// An Extended Source Exchange answer (`CSourceExchangePacket` with
/// `extended`): `OP_ANSWERSOURCES2` at [`VERSION`], packed above 354 bytes
/// as any answer.
#[derive(Debug, Clone)]
pub struct AnswerBuilder {
    hash: Md4Hash,
    skips_unknown_tags: bool,
    data: Writer,
    count: usize,
}

impl AnswerBuilder {
    /// For a peer that skips unknown tags (`MOD_MISCOPT_EXTXS_SKIP_TAGS`)
    /// or not.
    pub fn new(hash: Md4Hash, skips_unknown_tags: bool) -> Self {
        AnswerBuilder {
            hash,
            skips_unknown_tags,
            data: Writer::new(),
            count: 0,
        }
    }

    /// `AddExtendedSource`
    pub fn add(&mut self, r: &Record) {
        r.write(&mut self.data, self.skips_unknown_tags);
        self.count += 1;
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn is_full(&self) -> bool {
        self.count >= crate::sources::MAX_SOURCES_PER_ANSWER
    }

    /// `None` without sources, which is not sent.
    pub fn finish(self) -> Option<ed2k_codec::Packet> {
        if self.count == 0 {
            return None;
        }
        let mut w = Writer::new();
        w.u8(VERSION).hash(self.hash).u16(self.count as u16);
        let mut payload = w.into_bytes();
        payload.extend_from_slice(&self.data.into_bytes());
        let mut p = ed2k_codec::Packet::new(
            ed2k_types::Protocol::Emule,
            ed2k_types::ed2k::client_tcp::Extended::AnswerSources2,
            payload,
        );
        if p.payload.len() > 354 {
            p.pack();
        }
        Some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lowid() -> Record {
        Record {
            hybrid_id: 7,
            port: 4662,
            callback_ip: Ipv4Addr::new(203, 0, 113, 9),
            kad_port: 4672,
            udp_port: 4673,
            buddy_ip: Ipv4Addr::new(198, 51, 100, 7),
            buddy_port: 4672,
            buddy_id: Some([0x42; 16]),
            server_ip: Ipv4Addr::new(192, 0, 2, 1),
            server_port: 4661,
            ipv6: Some("2001:db8::1".parse().unwrap()),
            user_hash: Some(Md4Hash([0x5A; 16])),
            connect_options: Some(0x0B),
            ..Default::default()
        }
    }

    fn roundtrip(rec: &Record, skips: bool) -> Record {
        let mut w = Writer::new();
        rec.write(&mut w, skips);
        let b = w.into_bytes();
        let mut r = Reader::new(&b);
        let back = Record::read(&mut r).unwrap();
        assert_eq!(r.remaining(), 0);
        back
    }

    /// Every field comes back from a peer that skips unknown tags; one that
    /// does not gets the nine eMuleAI reads, so no user hash or connect
    /// options.
    #[test]
    fn a_record_round_trips() {
        let rec = lowid();
        assert_eq!(roundtrip(&rec, true), rec);
        let safe = roundtrip(&rec, false);
        assert_eq!(
            safe,
            Record {
                user_hash: None,
                connect_options: None,
                ..rec
            }
        );
        // The ID on the wire is htonl(hybrid): a LowID's bytes reversed.
        let mut w = Writer::new();
        rec.write(&mut w, true);
        assert_eq!(&w.into_bytes()[..4], &[0, 0, 0, 7]);
    }

    /// A HighID keeps no LowID route; its ID on the wire is the eD2k ID.
    #[test]
    fn a_highid_is_dialled_on_its_id() {
        let ip = Ipv4Addr::new(203, 0, 113, 50);
        let ed2k = u32::from_le_bytes(ip.octets());
        let mut rec = Record {
            hybrid_id: ed2k.swap_bytes(),
            ..lowid()
        };
        assert!(!rec.is_low_id());
        assert_eq!(rec.ed2k_id(), ed2k);
        let mut w = Writer::new();
        rec.write(&mut w, true);
        assert_eq!(&w.into_bytes()[..4], &ip.octets());
        let back = roundtrip(&rec, true);
        assert_eq!(
            (back.buddy_id, back.callback_ip),
            (None, Ipv4Addr::UNSPECIFIED)
        );
        rec.sanitize(|_| true, |_| true);
        assert_eq!((rec.buddy_port, rec.kad_port), (0, 0));
        assert!(rec.should_offer(false, false));
    }

    /// Refused addresses go, and a buddy port without an address with them.
    #[test]
    fn sanitize_drops_refused_addresses() {
        let mut rec = lowid();
        rec.sanitize(|ip| ip != Ipv4Addr::new(198, 51, 100, 7), |_| false);
        assert_eq!((rec.buddy_ip, rec.buddy_port), (Ipv4Addr::UNSPECIFIED, 0));
        assert_eq!(rec.ipv6, None);
        assert_eq!(
            rec.buddy_id,
            Some([0x42; 16]),
            "a Kad search finds the buddy"
        );
        assert!(rec.has_low_id_route());
        let mut rec = lowid();
        rec.sanitize(|ip| ip != Ipv4Addr::new(203, 0, 113, 9), |_| true);
        assert_eq!((rec.kad_port, rec.udp_port), (0, 0));
        assert!(!rec.has_direct_callback());
    }

    /// Routes, and what is offered to whom.
    #[test]
    fn routes_and_offers() {
        let rec = lowid();
        assert!(rec.has_direct_callback() && rec.has_low_id_route());
        assert!(!rec.matches_by_buddy_id());
        let bare = Record {
            hybrid_id: 7,
            ..Default::default()
        };
        assert!(!bare.has_low_id_route());
        assert!(!bare.should_offer(true, true));
        let by_buddy = Record {
            buddy_id: Some([1; 16]),
            ..bare
        };
        assert!(by_buddy.matches_by_buddy_id() && by_buddy.has_low_id_route());
        // A buddy ID without its endpoint is not offered.
        assert!(!by_buddy.should_offer(true, false));
        let with_port = Record {
            buddy_port: 4672,
            ..by_buddy
        };
        assert!(with_port.should_offer(false, false));
        let direct = Record {
            buddy_id: None,
            buddy_ip: Ipv4Addr::UNSPECIFIED,
            buddy_port: 0,
            server_ip: Ipv4Addr::UNSPECIFIED,
            ..rec
        };
        assert!(direct.should_offer(true, false) && !direct.should_offer(false, false));
        let server = Record {
            server_ip: Ipv4Addr::new(192, 0, 2, 1),
            server_port: 4661,
            ..bare
        };
        assert!(server.should_offer(false, true) && !server.should_offer(true, false));
        assert!(!Record::default().should_offer(true, true), "ID 0");
    }

    /// The sentinel reads as LowID 1 with its IPv6 only, and a source of
    /// ours with no IPv4 is written as one.
    #[test]
    fn the_ipv6_sentinel() {
        let mut rec = Record {
            hybrid_id: IPV6_SENTINEL_ID,
            ..lowid()
        };
        rec.read_sentinel_as_ipv6_only();
        assert_eq!(
            rec,
            Record {
                hybrid_id: 1,
                port: 4662,
                ipv6: lowid().ipv6,
                user_hash: lowid().user_hash,
                connect_options: lowid().connect_options,
                ..Default::default()
            }
        );
        let mut ours = Record {
            hybrid_id: 0,
            ..lowid()
        };
        ours.write_no_ipv4_as_sentinel();
        assert_eq!(ours.hybrid_id, IPV6_SENTINEL_ID);
        assert!(ours.should_offer(false, false));
        assert_eq!(ours.buddy_id, None);
    }

    /// The records read before a bad one are kept; an unknown tag is read
    /// past.
    #[test]
    fn an_answer_keeps_what_came_before_a_bad_record() {
        let mut w = Writer::new();
        w.u16(3);
        lowid().write(&mut w, true);
        // A record with an unknown tag (a string), then a truncated one.
        w.u32(7u32.swap_bytes()).u16(1).u8(1);
        Tag::new(TagName::Id(0x01), TagValue::String("x".into()))
            .write_ed2k(&mut w, StrEncoding::Utf8)
            .unwrap();
        w.u32(9u32.swap_bytes()).u16(1).u8(2);
        let b = w.into_bytes();
        let (recs, err) = read_answer(&b);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0], lowid());
        assert_eq!((recs[1].hybrid_id, recs[1].port), (7, 1));
        assert!(err.is_some());
    }
}
