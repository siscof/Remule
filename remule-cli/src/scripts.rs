// SPDX-License-Identifier: GPL-2.0-or-later
//! aMule's small helper scripts (src/utils/scripts), as remule commands:
//! `id2ip` (an eD2k ID to the address it stands for) and
//! `kadnodescreate.pl` (a `nodes.dat` from contacts given by hand).

use std::net::Ipv4Addr;

use ed2k_formats::nodes_dat::{Contact, Format, NodesDat};
use ed2k_types::UInt128;

/// `id2ip`: an ID below 16777216 is a LowID; above 2^32, not an address;
/// else the IP whose bytes it holds, low byte first (the network order
/// eD2k sends it in).
pub fn id2ip(arg: &str) -> String {
    match arg.trim().parse::<u64>() {
        Ok(n) if n < 16_777_216 => format!("{arg} -> LowID"),
        Ok(n) if n > 1u64 << 32 => format!("{arg} -> Invalid IP"),
        Ok(n) => {
            let b = (n as u32).to_le_bytes();
            format!("{arg} -> {}.{}.{}.{}", b[0], b[1], b[2], b[3])
        }
        Err(_) => format!("{arg} -> Invalid IP"),
    }
}

/// One `hash:ip:TCPport:UDPport:type` contact (`kadnodescreate.pl`'s
/// checks: a 32-character hex hash, a dotted IP, ports below 65535, a
/// one-digit type, here the contact's Kad version).
pub fn parse_contact(s: &str) -> Result<Contact, String> {
    let f: Vec<&str> = s.split(':').collect();
    let [hash, ip, tcp, udp, kind] = f[..] else {
        return Err(format!("Malformed contact line, can't continue: {s}"));
    };
    if hash.len() != 32 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Malformed hash, can't continue: {hash}"));
    }
    let id = u128::from_str_radix(hash, 16)
        .map_err(|_| format!("Malformed hash, can't continue: {hash}"))?;
    let ip: Ipv4Addr = ip
        .parse()
        .ok()
        .filter(|i: &Ipv4Addr| !i.is_unspecified())
        .ok_or_else(|| format!("Malformed ip, can't continue: {ip}"))?;
    let port = |p: &str, what: &str| -> Result<u16, String> {
        p.parse::<u16>()
            .ok()
            .filter(|&n| n != 0 && n < 65535)
            .ok_or_else(|| format!("Malformed {what} port, can't continue: {p}"))
    };
    let tcp_port = port(tcp, "tcp")?;
    let udp_port = port(udp, "udp")?;
    let version = match kind.as_bytes() {
        [d] if d.is_ascii_digit() => d - b'0',
        _ => return Err(format!("Malformed contact type, can't continue: {kind}")),
    };
    Ok(Contact {
        id: UInt128::new(id),
        ip,
        udp_port,
        tcp_port,
        version,
        udp_key: None,
        verified: None,
    })
}

/// The `nodes.dat` for the contacts. The script wrote the oldest layout,
/// which today's aMule refuses (it does not say which Kad version a
/// contact speaks); this is version 1, the type taken as that version.
pub fn nodes_dat(contacts: Vec<Contact>) -> Vec<u8> {
    NodesDat {
        format: Format::V1,
        declared_count: contacts.len() as u32,
        contacts,
        trailing: Vec::new(),
    }
    .write()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_told_as_id2ip_tells_them() {
        assert_eq!(id2ip("1234"), "1234 -> LowID");
        assert_eq!(id2ip("16909060"), "16909060 -> 4.3.2.1");
        assert_eq!(id2ip("5000000000"), "5000000000 -> Invalid IP");
        assert_eq!(id2ip("x"), "x -> Invalid IP");
    }

    #[test]
    fn contacts_make_a_nodes_dat_amule_reads() {
        let c = parse_contact("0123456789abcdef0123456789ABCDEF:10.1.2.3:4662:4672:8").unwrap();
        assert_eq!((c.tcp_port, c.udp_port, c.version), (4662, 4672, 8));
        assert_eq!(c.ip, Ipv4Addr::new(10, 1, 2, 3));
        assert!(parse_contact("abc:10.1.2.3:1:2:8")
            .unwrap_err()
            .contains("hash"));
        assert!(parse_contact(&format!("{}:1.2.3:1:2:8", "a".repeat(32)))
            .unwrap_err()
            .contains("ip"));
        assert!(
            parse_contact(&format!("{}:1.2.3.4:65535:2:8", "a".repeat(32)))
                .unwrap_err()
                .contains("tcp")
        );
        assert!(parse_contact(&format!("{}:1.2.3.4:1:2:10", "a".repeat(32)))
            .unwrap_err()
            .contains("type"));
        let bytes = nodes_dat(vec![c]);
        let back = NodesDat::read(&bytes).unwrap();
        assert_eq!(back.format, Format::V1);
        assert_eq!(back.contacts, [c]);
    }
}
