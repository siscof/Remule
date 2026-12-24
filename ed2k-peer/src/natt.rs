// SPDX-License-Identifier: GPL-2.0-or-later
//! NAT traversal's datagrams on the client UDP socket (aMule-org's
//! NAT_T_Protocol.md, "Wire values" and "Datagram envelope"): a frame is
//! `0xB2` (`OP_UDPRESERVEDPROT2`), a type byte, then its payload. It is
//! obfuscated as any client datagram is, with the receiver's user hash.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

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

/// `CONNECT_OPT_NATT_ENDPOINT_HINT` (eMuleAI): a rendezvous request's
/// connect options bit asking the buddy for an endpoint hint.
pub const ASKS_ENDPOINT_HINT: u8 = 0x20;

/// `OP_NATT_ENDPOINT_HINT` (aMule-org #2663): the served node's endpoint,
/// from its buddy to a requester whose rendezvous asked for one: its IPv4
/// with the UDP port its `0x51` or last refresh came from (its NAT's
/// outside port), its crypt bits and NAT-T transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointHint {
    pub target: Md4Hash,
    pub buddy_id: [u8; 16],
    pub file: Md4Hash,
    pub udp: std::net::SocketAddrV4,
    pub options: u8,
}

impl EndpointHint {
    /// Its client datagram, `0xC5 0xAA` and 56 bytes, version 1.
    pub fn to_datagram(&self) -> Vec<u8> {
        let mut v = vec![0xC5, 0xAA, 1];
        v.extend_from_slice(&self.target.0);
        v.extend_from_slice(&self.buddy_id);
        v.extend_from_slice(&self.file.0);
        v.extend_from_slice(&self.udp.ip().octets());
        v.extend_from_slice(&self.udp.port().to_le_bytes());
        v.push(self.options);
        v
    }

    /// Its payload (after `0xC5 0xAA`): version 1, at least 56 bytes (a
    /// block may follow), a nonzero target and port.
    pub fn parse(p: &[u8]) -> Option<EndpointHint> {
        if p.len() < 56 || p[0] != 1 {
            return None;
        }
        let target = Md4Hash(p[1..17].try_into().unwrap());
        let ip = Ipv4Addr::new(p[49], p[50], p[51], p[52]);
        let port = u16::from_le_bytes([p[53], p[54]]);
        (target.0 != [0; 16] && port != 0).then(|| EndpointHint {
            target,
            buddy_id: p[17..33].try_into().unwrap(),
            file: Md4Hash(p[33..49].try_into().unwrap()),
            udp: std::net::SocketAddrV4::new(ip, port),
            options: p[55],
        })
    }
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
    /// eMuleQt's extension block after the tail (ModderMule/emule-qt#265):
    /// its `0x01` (`kExtRequesterUdp6`) element, the requester's IPv6 UDP
    /// endpoint, when global with a nonzero port. The only element kept.
    pub requester_udp6: Option<SocketAddrV6>,
}

/// `OP_KADCALLBACK_CRYPT`: the control opcode of a reask that carries a
/// Kad callback requester's crypt fields, for a buddy that does not relay
/// them in its `OP_CALLBACK` (aMule-org #2952).
pub const KADCALLBACK_CRYPT: u8 = 0xAD;

/// A Kad callback requester's crypt fields in a reask (NAT_T_Protocol.md,
/// Obfuscated Kad buddy callbacks): `<0 16><0xAD><user hash 16><crypt
/// options 1><file hash 16><0 4><TCP port 2><tail>`, inside an
/// `OP_REASKCALLBACKUDP` after the buddy ID and an `OP_REASKCALLBACKTCP`
/// after the requester's endpoint. The zero slot is read past; no tail
/// element is defined, so none is read or sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KadCallbackCrypt {
    pub requester: ed2k_types::kad::CallbackRequester,
    pub file: Md4Hash,
    /// The requester's TCP port: with the IP the buddy saw, the address
    /// its `OP_CALLBACK` names.
    pub tcp_port: u16,
}

impl KadCallbackCrypt {
    /// The ping (the bytes after the buddy ID) when it carries the fields;
    /// a zero hash or port names nobody.
    pub fn parse(ping: &[u8]) -> Option<KadCallbackCrypt> {
        if ping.len() < 56 || ping[..16] != [0; 16] || ping[16] != KADCALLBACK_CRYPT {
            return None;
        }
        let d = &ping[17..];
        let requester =
            ed2k_types::kad::CallbackRequester::new(d[16], Md4Hash(d[..16].try_into().unwrap()))?;
        let tcp_port = u16::from_le_bytes([d[37], d[38]]);
        (tcp_port != 0).then_some(KadCallbackCrypt {
            requester,
            file: Md4Hash(d[17..33].try_into().unwrap()),
            tcp_port,
        })
    }

    /// Its ping bytes.
    pub fn ping(&self) -> Vec<u8> {
        let mut v = vec![0u8; 16];
        v.push(KADCALLBACK_CRYPT);
        v.extend_from_slice(&self.requester.user_hash.0);
        v.push(self.requester.connect_options);
        v.extend_from_slice(&self.file.0);
        v.extend_from_slice(&[0; 4]);
        v.extend_from_slice(&self.tcp_port.to_le_bytes());
        v
    }
}

/// `kExtRequesterUdp6`: the extension element naming the requester's IPv6
/// UDP endpoint, `<IPv6 16><port 2>`.
pub const EXT_REQUESTER_UDP6: u8 = 0x01;

/// A global unicast IPv6 (2000::/3) with no scope and a nonzero port.
fn usable_udp6(a: Ipv6Addr, port: u16) -> bool {
    a.segments()[0] & 0xE000 == 0x2000 && port != 0
}

/// The extension block: the first valid `0x01` element; an element that
/// runs past the end, or a lone byte at the end, voids the whole block.
fn ext_requester_udp6(mut d: &[u8]) -> Option<SocketAddrV6> {
    let mut found = None;
    while !d.is_empty() {
        if d.len() < 2 {
            return None;
        }
        let (ty, len) = (d[0], d[1] as usize);
        let value = d.get(2..2 + len)?;
        if found.is_none() && ty == EXT_REQUESTER_UDP6 && len == 18 {
            let a = Ipv6Addr::from(<[u8; 16]>::try_from(&value[..16]).unwrap());
            let port = u16::from_le_bytes([value[16], value[17]]);
            if usable_udp6(a, port) {
                found = Some(SocketAddrV6::new(a, port, 0, 0));
            }
        }
        d = &d[2 + len..];
    }
    found
}

/// `kExtServedUdp6`: the served node's IPv6 UDP endpoint, in its block
/// after a refresh and after an endpoint hint (aMule-org #2989).
pub const EXT_SERVED_UDP6: u8 = 0x02;
/// `kExtReadsHintBlock`: empty, in a rendezvous request: the requester
/// reads a block after an endpoint hint. For the buddy only.
pub const EXT_READS_HINT_BLOCK: u8 = 0x03;
/// The most a served node's block takes after a hint (it goes over UDP
/// to an address nobody verified).
pub const MAX_SERVED_BLOCK: usize = 128;

/// An IPv6 endpoint element, `<type><18><IPv6 16><port 2 LE>`.
pub fn udp6_element(ty: u8, a: SocketAddrV6) -> Vec<u8> {
    let mut v = vec![ty, 18];
    v.extend_from_slice(&a.ip().octets());
    v.extend_from_slice(&a.port().to_le_bytes());
    v
}

/// A block's elements, `(type, value)`; `None` when one runs past the end
/// or a lone byte ends it.
pub fn elements(mut d: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while !d.is_empty() {
        let len = *d.get(1)? as usize;
        let value = d.get(2..2 + len)?;
        out.push((d[0], value));
        d = &d[2 + len..];
    }
    Some(out)
}

/// The first usable IPv6 endpoint of type `ty` in a block (a global
/// unicast with a nonzero port).
pub fn udp6_of(block: &[u8], ty: u8) -> Option<SocketAddrV6> {
    elements(block)?.into_iter().find_map(|(t, v)| {
        if t != ty || v.len() != 18 {
            return None;
        }
        let a = Ipv6Addr::from(<[u8; 16]>::try_from(&v[..16]).unwrap());
        let port = u16::from_le_bytes([v[16], v[17]]);
        usable_udp6(a, port).then(|| SocketAddrV6::new(a, port, 0, 0))
    })
}

/// Whether a rendezvous ping's extension block has an element of type
/// `ty` (its `0x03`, say).
pub fn has_element(ping: &[u8], ty: u8) -> bool {
    ping.get(17 + 40..)
        .and_then(elements)
        .is_some_and(|e| e.iter().any(|(t, _)| *t == ty))
}

/// The block a buddy appends to its hint (aMule-org #2989), from the
/// served node's last refresh block: its `0x02` checked and first, only
/// for a requester that named its own IPv6; elements of other types as
/// received; the unknown ones dropped past [`MAX_SERVED_BLOCK`].
pub fn hint_block(served: &[u8], requester_v6: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if let (true, Some(a)) = (requester_v6, udp6_of(served, EXT_SERVED_UDP6)) {
        out = udp6_element(EXT_SERVED_UDP6, a);
    }
    let rest: Vec<u8> = elements(served)
        .unwrap_or_default()
        .into_iter()
        .filter(|(t, _)| *t != EXT_SERVED_UDP6)
        .flat_map(|(t, v)| [&[t, v.len() as u8][..], v].concat())
        .collect();
    if out.len() + rest.len() <= MAX_SERVED_BLOCK {
        out.extend(rest);
    }
    out
}

/// The most unknown extension bytes a buddy passes on.
pub const MAX_PASSED_EXTENSION: usize = 256;

/// The elements of a rendezvous ping's extension block that are not ours
/// to check (any type but `0x01`), as received, for a buddy to pass on
/// after the `0x01` it rebuilt (aMule-org #2936): empty when the ping has
/// no tail, or its block is malformed or past
/// [`MAX_PASSED_EXTENSION`] bytes. The served node checks them.
pub fn unknown_elements(ping: &[u8]) -> Vec<u8> {
    let Some(mut d) = ping.get(17 + 40..) else {
        return Vec::new();
    };
    if ping.len() < 50
        || ping[..16] != [0; 16]
        || ping[16] != RENDEZVOUS
        || d.len() > MAX_PASSED_EXTENSION
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    while !d.is_empty() {
        let Some(&len) = d.get(1) else {
            return Vec::new();
        };
        let Some(element) = d.get(..2 + len as usize) else {
            return Vec::new();
        };
        // Not the `0x01` rebuilt, nor the `0x03`, which is for the buddy.
        if element[0] != EXT_REQUESTER_UDP6 && element[0] != EXT_READS_HINT_BLOCK {
            out.extend_from_slice(element);
        }
        d = &d[element.len()..];
    }
    out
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
        let requester_udp6 = tail.and_then(|_| ext_requester_udp6(&d[40..]));
        Some(Rendezvous {
            user_hash: Md4Hash(d[..16].try_into().unwrap()),
            connect_options: d[16],
            file: Md4Hash(d[17..33].try_into().unwrap()),
            tail,
            requester_udp6,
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
            // The extension block follows the tail: its one element we carry.
            if let Some(a) = self.requester_udp6 {
                v.push(EXT_REQUESTER_UDP6);
                v.push(18);
                v.extend_from_slice(&a.ip().octets());
                v.extend_from_slice(&a.port().to_le_bytes());
            }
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

/// The ALPN of a NAT-T QUIC connection.
pub const QUIC_ALPN: &[u8] = b"ed2k-ai-natt-quic-v1";
/// The TLS server name a dial sends; nobody checks it (eMuleAI and eMuleQt
/// send `emuleai-natt`).
pub const QUIC_SERVER_NAME: &str = "amule";

/// CAPS options: what a peer serves.
pub mod caps {
    pub const DIRECT_CALLBACK: u8 = 0x08;
    pub const QUIC: u8 = 0x40;
    pub const UTP: u8 = 0x80;
}

/// An EAQC capability frame (CAPS `0x02`, CAPS_ACK `0x03`): `EAQC`, version
/// 1, options, the sender's hash, the hash it expects of the recipient (0:
/// anyone), and a file hash. 54 bytes; a receiver reads those and ignores
/// what follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eaqc {
    pub options: u8,
    pub sender: Md4Hash,
    pub expected: Md4Hash,
    pub file: Md4Hash,
}

pub const EAQC_SIZE: usize = 54;

impl Eaqc {
    pub fn encode(&self) -> [u8; EAQC_SIZE] {
        let mut f = [0u8; EAQC_SIZE];
        f[..4].copy_from_slice(b"EAQC");
        f[4] = 1;
        f[5] = self.options;
        f[6..22].copy_from_slice(&self.sender.0);
        f[22..38].copy_from_slice(&self.expected.0);
        f[38..54].copy_from_slice(&self.file.0);
        f
    }

    /// `DecodeEaqcFrame`: `None` when short, of another magic or version,
    /// or expecting another recipient than `ours`.
    pub fn decode(d: &[u8], ours: Md4Hash) -> Option<Eaqc> {
        if d.len() < EAQC_SIZE || &d[..4] != b"EAQC" || d[4] != 1 {
            return None;
        }
        let h = |i: usize| Md4Hash(d[i..i + 16].try_into().unwrap());
        let expected = h(22);
        if expected.0 != [0; 16] && expected != ours {
            return None;
        }
        Some(Eaqc {
            options: d[5],
            sender: h(6),
            expected,
            file: h(38),
        })
    }

    /// The CAPS_ACK to `self`: our options and hash, its sender expected,
    /// its file echoed.
    pub fn ack(&self, ours: Md4Hash, options: u8) -> Eaqc {
        Eaqc {
            options,
            sender: ours,
            expected: self.sender,
            file: self.file,
        }
    }
}

/// The EAQN1 proof each side writes first on the QUIC stream it opens:
/// `EAQN1`, its own hash, the hash of the peer it means (0: anyone).
pub const PROOF_SIZE: usize = 37;

pub fn proof(ours: Md4Hash, peer: Option<Md4Hash>) -> [u8; PROOF_SIZE] {
    let mut p = [0u8; PROOF_SIZE];
    p[..5].copy_from_slice(b"EAQN1");
    p[5..21].copy_from_slice(&ours.0);
    if let Some(h) = peer {
        p[21..37].copy_from_slice(&h.0);
    }
    p
}

/// `ValidateEaqn1Proof`: the peer's proof, meaning us or anyone, and from
/// `expected` when we know whom we meet. The sender's hash when valid.
pub fn check_proof(p: &[u8], ours: Md4Hash, expected: Option<Md4Hash>) -> Option<Md4Hash> {
    if p.len() < PROOF_SIZE || &p[..5] != b"EAQN1" {
        return None;
    }
    let target = &p[21..37];
    if target != [0; 16] && target != ours.0 {
        return None;
    }
    let sender = Md4Hash(p[5..21].try_into().unwrap());
    expected.is_none_or(|e| e == sender).then_some(sender)
}

/// The IPv6 handoff (`0xB2 0x11`, eMuleQt's `sendHandoff`) a served node
/// sends the requester whose rendezvous named its IPv6 endpoint: version
/// 1, flags (caps `0x04`, answer `0x02`, HasIPv6 `0x01` with our IPv6),
/// our client ID (LE), our hash, connect options (our crypt bits, as
/// eMuleQt writes them, aMule-org #2962, and the transports we run over
/// IPv6: QUIC and uTP since aMule-org #2963), our TCP port (LE), and our
/// IPv6.
pub fn handoff_frame(
    client_id: u32,
    ours: Md4Hash,
    options: u8,
    tcp_port: u16,
    ipv6: Option<Ipv6Addr>,
) -> Vec<u8> {
    let mut p = vec![1, 0x04 | 0x02 | if ipv6.is_some() { 0x01 } else { 0 }];
    p.extend_from_slice(&client_id.to_le_bytes());
    p.extend_from_slice(&ours.0);
    p.push(options & (0x07 | transport::QUIC | transport::UTP));
    p.extend_from_slice(&tcp_port.to_le_bytes());
    if let Some(a) = ipv6 {
        p.extend_from_slice(&a.octets());
    }
    frame(frame::IPV6_HANDOFF, &p)
}

/// An IPv6 handoff read ([`handoff_frame`]'s layout): the served node's
/// client ID, hash, connect options (its crypt bits, and with
/// [`Handoff::caps`] the NAT-T transports it runs over IPv6), TCP port,
/// and its IPv6 when it named one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handoff {
    /// The caps flag (`0x04`): the options name its IPv6 transports.
    pub caps: bool,
    pub client_id: u32,
    pub user_hash: Md4Hash,
    pub options: u8,
    pub tcp_port: u16,
    pub ipv6: Option<Ipv6Addr>,
}

impl Handoff {
    /// A `0x11` frame's payload, read strictly (aMule-org #2934): version
    /// 1, the exact size its HasIPv6 flag gives, a nonzero hash; the caps
    /// and answer flags are optional, as eMuleQt sends them.
    pub fn parse(p: &[u8]) -> Option<Handoff> {
        let [1, flags, rest @ ..] = p else {
            return None;
        };
        let has_ipv6 = flags & 0x01 != 0;
        if rest.len() != 23 + if has_ipv6 { 16 } else { 0 } {
            return None;
        }
        let user_hash = Md4Hash(rest[4..20].try_into().unwrap());
        if user_hash.0 == [0; 16] {
            return None;
        }
        Some(Handoff {
            caps: flags & 0x04 != 0,
            client_id: u32::from_le_bytes(rest[..4].try_into().unwrap()),
            user_hash,
            options: rest[20],
            tcp_port: u16::from_le_bytes([rest[21], rest[22]]),
            ipv6: has_ipv6.then(|| Ipv6Addr::from(<[u8; 16]>::try_from(&rest[23..39]).unwrap())),
        })
    }

    /// The NAT-T transports it names (all, without the caps flag: it names
    /// none then, and the dial decides as before).
    pub fn transports(&self) -> u8 {
        if self.caps {
            self.options & transport::MASK
        } else {
            transport::MASK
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

    /// aMule-org #2989: the served block after a hint, its `0x02` first
    /// and only for a requester with IPv6, others as received, bounded.
    #[test]
    fn the_served_block_after_a_hint() {
        let v6: SocketAddrV6 = "[2001:db8::5]:4672".parse().unwrap();
        let other = vec![0x09, 2, 1, 2];
        let served = [other.clone(), udp6_element(EXT_SERVED_UDP6, v6)].concat();
        assert_eq!(udp6_of(&served, EXT_SERVED_UDP6), Some(v6));
        assert_eq!(
            hint_block(&served, true),
            [udp6_element(EXT_SERVED_UDP6, v6), other.clone()].concat()
        );
        assert_eq!(hint_block(&served, false), other);
        let big = [
            udp6_element(EXT_SERVED_UDP6, v6),
            vec![0x09, 120],
            vec![0; 120],
        ]
        .concat();
        assert_eq!(
            hint_block(&big, true),
            udp6_element(EXT_SERVED_UDP6, v6),
            "the unknown dropped"
        );
        assert_eq!(hint_block(&[0x09], true), Vec::<u8>::new(), "malformed");
        let local = udp6_element(EXT_SERVED_UDP6, "[fe80::1]:4672".parse().unwrap());
        assert_eq!(hint_block(&local, true), Vec::<u8>::new(), "not global");
    }

    /// An endpoint hint round trip; a short one, another version, a zero
    /// target or port refused; a block after it read past.
    #[test]
    fn an_endpoint_hint() {
        let h = EndpointHint {
            target: Md4Hash([7; 16]),
            buddy_id: [8; 16],
            file: Md4Hash([9; 16]),
            udp: "203.0.113.5:40000".parse().unwrap(),
            options: 0x81,
        };
        let d = h.to_datagram();
        assert_eq!((d.len(), &d[..3]), (2 + 56, &[0xC5u8, 0xAA, 1][..]));
        assert_eq!(EndpointHint::parse(&d[2..]), Some(h));
        assert_eq!(
            EndpointHint::parse(&[&d[2..], &[2, 0][..]].concat()),
            Some(h)
        );
        assert_eq!(EndpointHint::parse(&d[2..57]), None);
        let mut v = d[2..].to_vec();
        v[0] = 2;
        assert_eq!(EndpointHint::parse(&v), None);
        let zero = EndpointHint {
            udp: "203.0.113.5:0".parse().unwrap(),
            ..h
        };
        assert_eq!(EndpointHint::parse(&zero.to_datagram()[2..]), None);
    }

    /// The extension block: the first valid `0x01` kept, others dropped, a
    /// malformed block voided; carried by the rebuilt request; the handoff.
    #[test]
    fn the_extension_block_and_the_handoff() {
        let v6: SocketAddrV6 = "[2001:db8::5]:4672".parse().unwrap();
        let base = Rendezvous {
            user_hash: Md4Hash([1; 16]),
            connect_options: 0x41,
            file: Md4Hash([2; 16]),
            tail: Some((Ipv4Addr::UNSPECIFIED, 0, 2)),
            requester_udp6: Some(v6),
        };
        let ping = base.ping();
        assert_eq!(Rendezvous::parse(&ping), Some(base));
        let el = |ty: u8, a: &str, port: u16| {
            let mut e = vec![ty, 18];
            e.extend_from_slice(&a.parse::<Ipv6Addr>().unwrap().octets());
            e.extend_from_slice(&port.to_le_bytes());
            e
        };
        let tail_only = Rendezvous {
            requester_udp6: None,
            ..base
        }
        .ping();
        let with = |ext: Vec<u8>| {
            Rendezvous::parse(&[tail_only.clone(), ext].concat())
                .unwrap()
                .requester_udp6
        };
        assert_eq!(
            with([vec![0x07, 1, 9], el(1, "2001:db8::5", 4672)].concat()),
            Some(v6),
            "another element first"
        );
        assert_eq!(with(el(1, "fe80::1", 4672)), None, "not global");
        assert_eq!(with(el(1, "2001:db8::5", 0)), None, "port 0");
        assert_eq!(
            with([el(1, "2001:db8::5", 4672), vec![0x09]].concat()),
            None,
            "a lone byte voids it"
        );
        assert_eq!(
            with([el(1, "2001:db8::5", 4672), vec![0x09, 5, 1]].concat()),
            None,
            "past the end voids it"
        );
        // Unknown elements, as received, for the buddy to pass on.
        let unknown = [vec![0x07, 1, 9], vec![0x09, 0]].concat();
        let full = [
            tail_only.clone(),
            el(1, "2001:db8::5", 4672),
            unknown.clone(),
        ]
        .concat();
        assert_eq!(unknown_elements(&full), unknown);
        assert_eq!(
            unknown_elements(&[full.clone(), vec![0x09]].concat()),
            Vec::<u8>::new(),
            "malformed"
        );
        let big = [tail_only.clone(), vec![0x07, 255], vec![0; 255]].concat();
        assert_eq!(unknown_elements(&big), Vec::<u8>::new(), "past 256 bytes");
        let at_most = [tail_only.clone(), vec![0x07, 254], vec![0; 254]].concat();
        assert_eq!(unknown_elements(&at_most).len(), 256);
        assert_eq!(unknown_elements(&tail_only), Vec::<u8>::new());
        let f = handoff_frame(7, Md4Hash([3; 16]), 0xC1, 4662, Some(*v6.ip()));
        // Read back, strictly.
        let h = Handoff::parse(&f[2..]).unwrap();
        assert_eq!(
            h,
            Handoff {
                caps: true,
                client_id: 7,
                user_hash: Md4Hash([3; 16]),
                options: 0xC1,
                tcp_port: 4662,
                ipv6: Some(*v6.ip())
            }
        );
        assert_eq!(h.transports(), 0xC0);
        let bare = handoff_frame(7, Md4Hash([3; 16]), 0x40, 4662, None);
        assert_eq!(Handoff::parse(&bare[2..]).unwrap().ipv6, None);
        assert_eq!(Handoff::parse(&f[2..f.len() - 1]), None, "short");
        assert_eq!(Handoff::parse(&[&f[2..], &[0][..]].concat()), None, "long");
        assert_eq!(
            Handoff::parse(&bare[2..bare.len()]).map(|h| h.client_id),
            Some(7)
        );
        let mut v2 = f[2..].to_vec();
        v2[0] = 2;
        assert_eq!(Handoff::parse(&v2), None, "version");
        let zero = handoff_frame(7, Md4Hash([0; 16]), 0x40, 4662, None);
        assert_eq!(Handoff::parse(&zero[2..]), None, "no hash");
        // eMuleQt up to 0.8.9: no caps flag, no transport list.
        let mut old = bare[2..].to_vec();
        old[1] = 0x02;
        assert_eq!(Handoff::parse(&old).unwrap().transports(), transport::MASK);
        assert_eq!(&f[..4], &[0xB2, 0x11, 1, 0x07]);
        assert_eq!(f.len(), 2 + 41);
        assert_eq!(f[2 + 22], 0xC1, "QUIC, uTP and the crypt bits");
        assert_eq!(
            handoff_frame(7, Md4Hash([3; 16]), 0x3F, 4662, None)[2 + 22],
            0x07,
            "no other bit"
        );
        assert_eq!(
            handoff_frame(7, Md4Hash([3; 16]), 0x40, 4662, None)[3],
            0x06
        );
    }

    #[test]
    fn eaqc_frames_and_proofs() {
        let ours = Md4Hash([1; 16]);
        let caps = Eaqc {
            options: caps::QUIC | caps::UTP,
            sender: Md4Hash([2; 16]),
            expected: ours,
            file: Md4Hash([0; 16]),
        };
        let wire = caps.encode();
        assert_eq!(&wire[..6], &[0x45, 0x41, 0x51, 0x43, 1, 0xC0]);
        let mut longer = wire.to_vec();
        longer.extend_from_slice(&[9, 9]);
        assert_eq!(Eaqc::decode(&longer, ours), Some(caps), "the rest ignored");
        assert_eq!(Eaqc::decode(&wire, Md4Hash([3; 16])), None, "for another");
        let any = Eaqc {
            expected: Md4Hash([0; 16]),
            ..caps
        };
        assert_eq!(
            Eaqc::decode(&any.encode(), Md4Hash([3; 16])),
            Some(any),
            "wildcard"
        );
        assert_eq!(Eaqc::decode(&wire[..53], ours), None);
        let ack = caps.ack(ours, caps::UTP);
        assert_eq!(
            (ack.sender, ack.expected, ack.options),
            (ours, Md4Hash([2; 16]), 0x80)
        );
        let p = proof(Md4Hash([2; 16]), Some(ours));
        assert_eq!(&p[..5], b"EAQN1");
        assert_eq!(
            check_proof(&p, ours, Some(Md4Hash([2; 16]))),
            Some(Md4Hash([2; 16]))
        );
        assert_eq!(check_proof(&p, ours, None), Some(Md4Hash([2; 16])));
        assert_eq!(
            check_proof(&p, ours, Some(Md4Hash([4; 16]))),
            None,
            "another peer"
        );
        assert_eq!(
            check_proof(&p, Md4Hash([5; 16]), None),
            None,
            "meant for another"
        );
        assert_eq!(
            check_proof(&proof(Md4Hash([2; 16]), None), Md4Hash([5; 16]), None),
            Some(Md4Hash([2; 16]))
        );
        assert_eq!(check_proof(&p[..36], ours, None), None);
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
            requester_udp6: None,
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

    /// The `0xAD` fields as NAT_T_Protocol.md lays them out: 56 bytes
    /// after the buddy ID, the zero slot before the port, a tail read past;
    /// a zero hash or port, a short one or a rendezvous is not one.
    #[test]
    fn kad_callback_crypt_fields() {
        let f = KadCallbackCrypt {
            requester: ed2k_types::kad::CallbackRequester::new(0x03, Md4Hash([0x5A; 16])).unwrap(),
            file: Md4Hash([7; 16]),
            tcp_port: 4662,
        };
        let ping = f.ping();
        assert_eq!(ping.len(), 56);
        assert_eq!(ping[16], 0xAD);
        assert_eq!(&ping[17..33], &[0x5A; 16]);
        assert_eq!(ping[33], 0x03);
        assert_eq!(&ping[34..50], &[7; 16]);
        assert_eq!(&ping[50..54], &[0; 4]);
        assert_eq!(&ping[54..], &4662u16.to_le_bytes());
        assert_eq!(KadCallbackCrypt::parse(&ping), Some(f));
        let mut tail = ping.clone();
        tail.extend_from_slice(&[1, 0]);
        assert_eq!(KadCallbackCrypt::parse(&tail), Some(f));
        assert_eq!(KadCallbackCrypt::parse(&ping[..55]), None);
        let mut no_port = ping.clone();
        no_port[54..].fill(0);
        assert_eq!(KadCallbackCrypt::parse(&no_port), None);
        let mut nobody = ping.clone();
        nobody[17..33].fill(0);
        assert_eq!(KadCallbackCrypt::parse(&nobody), None);
        let mut rendezvous = ping;
        rendezvous[16] = RENDEZVOUS;
        assert_eq!(KadCallbackCrypt::parse(&rendezvous), None);
    }
}
