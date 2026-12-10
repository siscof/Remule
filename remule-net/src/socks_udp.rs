// SPDX-License-Identifier: GPL-2.0-or-later
//! UDP through a SOCKS5 proxy (RFC 1928, `CDatagramSocketProxy`): each
//! datagram goes to the proxy's relay behind a header naming where it is
//! for, and comes back from it behind one naming where it came from.
//!
//! The header: `RSV RSV FRAG ATYP DST.ADDR DST.PORT`, ten bytes for an IPv4
//! address, twenty-two for an IPv6 one. Fragments are not reassembled, as in
//! aMule: a fragmented datagram is dropped.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

/// `PROXY_UDP_OVERHEAD_IPV4`
pub const OVERHEAD_IPV4: usize = 10;
/// `PROXY_UDP_OVERHEAD_IPV6`
pub const OVERHEAD_IPV6: usize = 22;

const ATYP_IPV4: u8 = 1;
const ATYP_IPV6: u8 = 4;

/// `CDatagramSocketProxy::SendTo`: `payload` for `to`, behind its header.
pub fn wrap(to: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(OVERHEAD_IPV4 + payload.len());
    d.extend_from_slice(&[0, 0, 0, ATYP_IPV4]);
    d.extend_from_slice(&to.ip().octets());
    d.extend_from_slice(&to.port().to_be_bytes());
    d.extend_from_slice(payload);
    d
}

/// `ParseSocks5UDPDatagram`: where a relayed datagram came from and its
/// payload; `None` for one that is fragmented, too short or of another
/// address type. An IPv4-mapped IPv6 address reads as IPv4.
pub fn unwrap(datagram: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if datagram.len() < 4 || datagram[..3] != [0, 0, 0] {
        return None;
    }
    let (ip, offset) = match datagram[3] {
        ATYP_IPV4 if datagram.len() >= OVERHEAD_IPV4 => {
            let b: [u8; 4] = datagram[4..8].try_into().ok()?;
            (std::net::IpAddr::V4(Ipv4Addr::from(b)), OVERHEAD_IPV4)
        }
        ATYP_IPV6 if datagram.len() >= OVERHEAD_IPV6 => {
            let b: [u8; 16] = datagram[4..20].try_into().ok()?;
            let v6 = Ipv6Addr::from(b);
            let ip = match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => std::net::IpAddr::V6(v6),
            };
            (ip, OVERHEAD_IPV6)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([datagram[offset - 2], datagram[offset - 1]]);
    Some((SocketAddr::new(ip, port), &datagram[offset..]))
}

/// `Socks5ExpectedRelay`: where relayed datagrams come from, the address
/// the UDP ASSOCIATE answer names, or the proxy's own when it named none
/// (0.0.0.0: "the address you reached the proxy at").
pub fn expected_relay(bound: SocketAddrV4, proxy: Ipv4Addr) -> SocketAddrV4 {
    if bound.ip().is_unspecified() {
        SocketAddrV4::new(proxy, bound.port())
    } else {
        bound
    }
}

/// `IsFromSocks5Relay`: whether a datagram came from the relay; anything
/// else reaching our port could forge the header and its source.
pub fn from_relay(source: SocketAddr, relay: SocketAddrV4) -> bool {
    let ip = match source {
        SocketAddr::V4(a) => *a.ip(),
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };
    source.port() == relay.port() && (relay.ip().is_unspecified() || ip == *relay.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_goes_behind_its_header() {
        let to: SocketAddrV4 = "1.2.3.4:4672".parse().unwrap();
        let d = wrap(to, b"hello");
        assert_eq!(d[..10], [0, 0, 0, 1, 1, 2, 3, 4, 0x12, 0x40]);
        assert_eq!(&d[10..], b"hello");
        let (from, payload) = unwrap(&d).unwrap();
        assert_eq!(from, SocketAddr::V4(to));
        assert_eq!(payload, b"hello");
    }

    #[test]
    fn ipv6_and_mapped_sources_are_read() {
        let mut d = vec![0, 0, 0, 4];
        d.extend_from_slice(&"::ffff:5.6.7.8".parse::<Ipv6Addr>().unwrap().octets());
        d.extend_from_slice(&4662u16.to_be_bytes());
        d.extend_from_slice(b"x");
        assert_eq!(
            unwrap(&d).unwrap(),
            ("5.6.7.8:4662".parse().unwrap(), &b"x"[..])
        );
        let mut d = vec![0, 0, 0, 4];
        d.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        d.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            unwrap(&d).unwrap().0,
            "[2001:db8::1]:1".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn fragments_short_and_unknown_datagrams_are_dropped() {
        let ok = wrap("1.2.3.4:1".parse().unwrap(), b"p");
        let mut frag = ok.clone();
        frag[2] = 1;
        assert!(unwrap(&frag).is_none(), "a fragment");
        assert!(unwrap(&ok[..9]).is_none(), "too short");
        let mut name = ok.clone();
        name[3] = 3;
        assert!(unwrap(&name).is_none(), "a domain name");
        let mut rsv = ok;
        rsv[0] = 1;
        assert!(unwrap(&rsv).is_none(), "reserved bytes set");
        // A header and no payload is a datagram with none.
        let empty = wrap("1.2.3.4:1".parse().unwrap(), b"");
        assert_eq!(unwrap(&empty).unwrap().1, b"");
    }

    #[test]
    fn only_the_relay_is_listened_to() {
        let relay: SocketAddrV4 = "10.0.0.1:1080".parse().unwrap();
        assert!(from_relay("10.0.0.1:1080".parse().unwrap(), relay));
        assert!(from_relay("[::ffff:10.0.0.1]:1080".parse().unwrap(), relay));
        assert!(!from_relay("10.0.0.2:1080".parse().unwrap(), relay));
        assert!(!from_relay("10.0.0.1:1081".parse().unwrap(), relay));
        // An unspecified relay pins the port only.
        let any: SocketAddrV4 = "0.0.0.0:1080".parse().unwrap();
        assert!(from_relay("9.9.9.9:1080".parse().unwrap(), any));
        assert_eq!(
            expected_relay(any, Ipv4Addr::new(10, 0, 0, 5)),
            "10.0.0.5:1080".parse().unwrap()
        );
        assert_eq!(expected_relay(relay, Ipv4Addr::new(10, 0, 0, 5)), relay);
    }
}
