// SPDX-License-Identifier: GPL-2.0-or-later
//! NAT traversal's datagrams on the client UDP socket (aMule-org's
//! NAT_T_Protocol.md, "Wire values" and "Datagram envelope"): a frame is
//! `0xB2` (`OP_UDPRESERVEDPROT2`), a type byte, then its payload. It is
//! obfuscated as any client datagram is, with the receiver's user hash.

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
}
