// SPDX-License-Identifier: GPL-2.0-or-later
//! NAT traversal's datagrams on the client UDP socket (aMule-org's
//! NAT_T_Protocol.md, "Wire values" and "Datagram envelope"): a frame is
//! `0xB2` (`OP_UDPRESERVEDPROT2`), a type byte, then its payload. It is
//! obfuscated as any client datagram is, with the receiver's user hash.

use std::net::Ipv4Addr;

use ed2k_types::Md4Hash;

/// `OP_UDPRESERVEDPROT2`: the protocol byte of a NAT-T frame. Not an eD2k
/// opcode; the next byte selects the frame.
pub const PROTOCOL: u8 = 0xB2;

/// `OP_NATT_FRAME_*`: the type after [`PROTOCOL`].
pub mod frame {
    /// A uTP datagram.
    pub const UTP: u8 = 0x00;
    /// A QUIC datagram.
    pub const QUIC: u8 = 0x01;
    /// Capability request (`EAQC`).
    pub const CAPS: u8 = 0x02;
    pub const CAPS_ACK: u8 = 0x03;
    /// A NAT-T request that will not be served.
    pub const FAILED: u8 = 0x04;
    /// eMuleQt's IPv6 handoff.
    pub const IPV6_HANDOFF: u8 = 0x11;
    /// The user hash to obfuscate datagrams to the sender with.
    pub const KEY: u8 = 0xFF;
}

/// The NAT-T transports in connect options (Kad records, `0xA0`, the
/// `0x51`'s 35th byte), as eMuleAI writes them.
pub mod transport {
    pub const UTP: u8 = 0x80;
    pub const QUIC: u8 = 0x40;
    /// Both.
    pub const MASK: u8 = UTP | QUIC;
}

/// Why a NAT-T request will not be served (the failure frame).
pub mod failure {
    /// No NAT-T transport is shared.
    pub const NO_SHARED_TRANSPORT: u8 = 1;
    /// Refused for now: a limit held the request back.
    pub const REFUSED_FOR_NOW: u8 = 2;
    /// The buddy serves no node with that ID now.
    pub const NO_SUCH_NODE: u8 = 3;
}

/// A failure frame: `<ID 16><reason 1>` (`BuildNatTFailure`), the ID the
/// serving buddy's ID in a buddy's frame, the sender's user hash in the
/// others.
pub fn failure_frame(id: [u8; 16], reason: u8) -> Vec<u8> {
    let mut p = id.to_vec();
    p.push(reason);
    frame(frame::FAILED, &p)
}

/// A failure frame's ID and reason; surplus bytes are read past, a short
/// one or a zero ID dropped.
pub fn parse_failure(payload: &[u8]) -> Option<([u8; 16], u8)> {
    let id: [u8; 16] = payload.get(..16)?.try_into().ok()?;
    let reason = *payload.get(16)?;
    (id != [0; 16]).then_some((id, reason))
}

/// `OP_RENDEZVOUS`: the control opcode a Kad buddy rendezvous request
/// carries where a reask has its opcode, after 16 zero bytes for the file
/// hash.
pub const RENDEZVOUS: u8 = 0xA0;

/// A Kad buddy rendezvous request (NAT_T_Protocol.md, Kad buddy
/// rendezvous): `<0 16><0xA0><user hash 16><connect options 1><file hash
/// 16>[<IPv4 4><UDP port 2><transport 1>]`, inside an
/// `OP_REASKCALLBACKUDP` after the buddy ID, and an
/// `OP_REASKCALLBACKTCP` after the requester's endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rendezvous {
    pub user_hash: Md4Hash,
    /// Crypt bits, NAT-T transports ([`transport`]), `0x20` for an
    /// endpoint hint.
    pub connect_options: u8,
    pub file: Md4Hash,
    /// The requester's own word: its public IPv4 (zero when unknown), the
    /// UDP port it is seen from, and the transport it names (1 uTP, 2
    /// QUIC).
    pub tail: Option<(Ipv4Addr, u16, u8)>,
}

impl Rendezvous {
    /// The ping (the bytes after the buddy ID) when it is a rendezvous
    /// request; the extension block after the tail is not read.
    pub fn parse(ping: &[u8]) -> Option<Rendezvous> {
        if ping.len() < 50 || ping[..16] != [0; 16] || ping[16] != RENDEZVOUS {
            return None;
        }
        let d = &ping[17..];
        let tail = (d.len() >= 40).then(|| {
            (
                Ipv4Addr::new(d[33], d[34], d[35], d[36]),
                u16::from_le_bytes([d[37], d[38]]),
                d[39],
            )
        });
        Some(Rendezvous {
            user_hash: Md4Hash(d[..16].try_into().unwrap()),
            connect_options: d[16],
            file: Md4Hash(d[17..33].try_into().unwrap()),
            tail,
        })
    }

    /// Its ping bytes.
    pub fn ping(&self) -> Vec<u8> {
        let mut v = vec![0u8; 16];
        v.push(RENDEZVOUS);
        v.extend_from_slice(&self.user_hash.0);
        v.push(self.connect_options);
        v.extend_from_slice(&self.file.0);
        if let Some((ip, port, t)) = self.tail {
            v.extend_from_slice(&ip.octets());
            v.extend_from_slice(&port.to_le_bytes());
            v.push(t);
        }
        v
    }

    /// The NAT-T transports the requester declared: its connect options'
    /// bits, else the one its tail names (eMuleQt's way). 0: none.
    pub fn transports(&self) -> u8 {
        let bits = self.connect_options & transport::MASK;
        if bits != 0 {
            return bits;
        }
        match self.tail.map(|(_, _, t)| t) {
            Some(1) => transport::UTP,
            Some(2) => transport::QUIC,
            _ => 0,
        }
    }
}

/// The most a uTP or QUIC frame carries: with the envelope and the 8-byte
/// obfuscation header the datagram fits the IPv6 minimum link, 1232 bytes.
pub const MAX_PAYLOAD: usize = 1222;

/// A NAT-T frame read: its type and payload. `None` for a datagram that is
/// not one (another protocol, or no type byte).
pub fn split(datagram: &[u8]) -> Option<(u8, &[u8])> {
    match datagram {
        [PROTOCOL, ty, rest @ ..] => Some((*ty, rest)),
        _ => None,
    }
}

/// A frame of type `ty` around `payload`.
pub fn frame(ty: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 2);
    v.push(PROTOCOL);
    v.push(ty);
    v.extend_from_slice(payload);
    v
}

/// A key frame's hash: at least 16 bytes, the rest ignored, never all
/// zero (eMuleAI's format).
pub fn key_frame_hash(payload: &[u8]) -> Option<Md4Hash> {
    let h: [u8; 16] = payload.get(..16)?.try_into().ok()?;
    (h != [0; 16]).then_some(Md4Hash(h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_split_and_built() {
        let f = frame(frame::UTP, &[1, 2, 3]);
        assert_eq!(f, [0xB2, 0x00, 1, 2, 3]);
        assert_eq!(split(&f), Some((frame::UTP, &[1u8, 2, 3][..])));
        assert_eq!(split(&[0xB2]), None);
        assert_eq!(split(&[0xC5, 0x00]), None);
        let mut key = vec![7u8; 16];
        key.push(9);
        assert_eq!(key_frame_hash(&key), Some(Md4Hash([7; 16])));
        assert_eq!(key_frame_hash(&[0; 16]), None);
        assert_eq!(key_frame_hash(&[7; 15]), None);
    }

    #[test]
    fn failure_frames_and_rendezvous_requests() {
        let f = failure_frame([9; 16], failure::NO_SUCH_NODE);
        assert_eq!(f.len(), 19);
        let (ty, p) = split(&f).unwrap();
        assert_eq!(ty, frame::FAILED);
        assert_eq!(parse_failure(p), Some(([9; 16], 3)));
        let mut longer = p.to_vec();
        longer.push(0xEE);
        assert_eq!(
            parse_failure(&longer),
            Some(([9; 16], 3)),
            "surplus read past"
        );
        assert_eq!(parse_failure(&p[..16]), None);
        assert_eq!(parse_failure(&[0; 17]), None);

        let r = Rendezvous {
            user_hash: Md4Hash([1; 16]),
            connect_options: 0x81,
            file: Md4Hash([2; 16]),
            tail: Some((Ipv4Addr::new(203, 0, 113, 9), 4672, 1)),
        };
        let ping = r.ping();
        assert_eq!(ping.len(), 16 + 1 + 16 + 1 + 16 + 7);
        assert_eq!(Rendezvous::parse(&ping), Some(r));
        assert_eq!(r.transports(), transport::UTP);
        let qt = Rendezvous {
            connect_options: 0x01,
            tail: Some((Ipv4Addr::UNSPECIFIED, 0, 2)),
            ..r
        };
        assert_eq!(
            qt.transports(),
            transport::QUIC,
            "eMuleQt names it in the tail"
        );
        let bare = Rendezvous {
            tail: None,
            connect_options: 0x01,
            ..r
        };
        assert_eq!(Rendezvous::parse(&bare.ping()), Some(bare));
        assert_eq!(bare.transports(), 0);
        // A reask (a file hash, no 0xA0) is not one.
        let mut reask = vec![3u8; 16];
        reask.extend_from_slice(&[0; 40]);
        assert_eq!(Rendezvous::parse(&reask), None);
    }
}
