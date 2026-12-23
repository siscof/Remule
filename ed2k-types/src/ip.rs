// SPDX-License-Identifier: GPL-2.0-or-later
//! `IsGoodIP` and `IsLanIP` (NetworkFunctions.cpp): which IPv4 addresses a
//! peer, a Kad contact or a server may have. One table for Kad's routing
//! table and lookups, the download queue's sources and the server list, so
//! they cannot drift apart.
//!
//! One difference from aMule: loopback and link-local are refused only
//! while LAN addresses are filtered. aMule refuses them always, but for a
//! server on this machine (`IsGoodServerIP`); here several clients on one
//! host can reach each other over 127.0.0.1 once LAN addresses are let in.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// (first octets, prefix length) of a range.
type Range = ([u8; 4], u32);

/// `reserved_ranges`: special-purpose blocks from the IANA registry
/// (RFC 6890), and multicast. RFC 3330 also listed 39/8, 128.0/16,
/// 191.255/16 and 223.255.255/24 as reserved, but they have been allocated
/// since (39/8 holds Chinese and Pakistani broadband), and aMule-org accepts
/// them (#2532).
///
/// Left out on purpose, as aMule leaves them out: 100.64.0.0/10 (shared
/// address space) and TEST-NET-2 and -3 (198.51.100.0/24, 203.0.113.0/24):
/// a test network of many clients on one host numbers them from these, and
/// they then treat each other as Internet peers (aMule-org #2513).
const RESERVED: [Range; 7] = [
    ([0, 0, 0, 0], 8),      // "This network" (RFC 791)
    ([192, 0, 0, 0], 24),   // IETF protocol assignments (RFC 6890)
    ([192, 0, 2, 0], 24),   // TEST-NET-1 (RFC 5737)
    ([192, 88, 99, 0], 24), // 6to4 relay anycast, deprecated (RFC 7526)
    ([198, 18, 0, 0], 15),  // benchmarking (RFC 2544)
    ([224, 0, 0, 0], 4),    // multicast (RFC 5771)
    ([240, 0, 0, 0], 4),    // reserved, and the broadcast address (RFC 1112)
];

/// `lan_ranges`: the RFC 1918 private networks.
const LAN: [Range; 3] = [
    ([10, 0, 0, 0], 8),
    ([172, 16, 0, 0], 12),
    ([192, 168, 0, 0], 16),
];

/// Refused with the LAN ones while those are filtered: loopback
/// (RFC 1122) and link local (RFC 3927).
const LOCAL: [Range; 2] = [([127, 0, 0, 0], 8), ([169, 254, 0, 0], 16)];

fn in_range(ip: Ipv4Addr, (net, bits): Range) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    u32::from(ip) & mask == u32::from_be_bytes(net) & mask
}

/// `IsLanIP`: an RFC 1918 private address.
pub fn is_lan_ip(ip: Ipv4Addr) -> bool {
    LAN.iter().any(|&r| in_range(ip, r))
}

/// `IsGoodIP`: not reserved, and neither LAN, loopback nor link local
/// while LAN addresses are filtered.
pub fn is_good_ip(ip: Ipv4Addr, filter_lan: bool) -> bool {
    !RESERVED.iter().any(|&r| in_range(ip, r))
        && !(filter_lan && (is_lan_ip(ip) || LOCAL.iter().any(|&r| in_range(ip, r))))
}

/// IPv6 prefixes whose /64 is shared by construction, so each address in
/// them is its own scope (`AggregatesAtDelegatedPrefix`): the first 48
/// bits, and the prefix length.
const SHARED_V6: [([u16; 3], u32); 6] = [
    // IPv4-compatible, the unspecified address and loopback among them.
    ([0, 0, 0], 96),
    // Well-known and local-use NAT64: every host behind one translator.
    ([0x0064, 0xff9b, 0], 96),
    ([0x0064, 0xff9b, 1], 48),
    // Teredo: a /64 is one server's whole client population.
    ([0x2001, 0, 0], 32),
    // Link local and deprecated site local (fe80::/10, fec0::/10 share
    // the first 9 bits).
    ([0xfe80, 0, 0], 9),
    // Multicast.
    ([0xff00, 0, 0], 8),
];

/// `RateLimitScope`: what a per-peer limit is counted against. IPv4 per
/// address; IPv6 per /64, the smallest prefix a subscriber is delegated
/// (one host could rotate addresses inside it), except where a /64 is
/// shared by construction (link local, NAT64, Teredo, multicast); an
/// IPv4-mapped address counts as its IPv4.
pub fn rate_limit_scope(ip: IpAddr) -> IpAddr {
    let v6 = match ip {
        IpAddr::V4(_) => return ip,
        IpAddr::V6(v6) => v6,
    };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }
    let bits = u128::from(v6);
    let shared = SHARED_V6.iter().any(|&(p, len)| {
        let prefix =
            (u128::from(p[0]) << 112) | (u128::from(p[1]) << 96) | (u128::from(p[2]) << 80);
        let mask = u128::MAX << (128 - len);
        bits & mask == prefix & mask
    });
    if shared {
        return ip;
    }
    IpAddr::V6(Ipv6Addr::from(bits & (u128::MAX << 64)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv6_slash_64_is_one_scope_where_a_subscriber_holds_it() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let scope = |s: &str| rate_limit_scope(ip(s));
        assert_eq!(scope("10.0.0.1"), ip("10.0.0.1"));
        assert_eq!(scope("::ffff:10.0.0.1"), ip("10.0.0.1"), "mapped: its IPv4");
        assert_eq!(scope("2a01:db8:1:2:aaaa::1"), ip("2a01:db8:1:2::"));
        assert_eq!(scope("2a01:db8:1:2:bbbb::9"), scope("2a01:db8:1:2:aaaa::1"));
        assert_ne!(scope("2a01:db8:1:3::1"), scope("2a01:db8:1:2::1"));
        assert_eq!(
            scope("fd00::1:2"),
            ip("fd00::"),
            "unique local subnets at /64"
        );
        for own in [
            "fe80::1",
            "fec0::1",
            "64:ff9b::a00:1",
            "64:ff9b:1::5",
            "2001:0:4136:e378::1",
            "ff02::1",
            "::1",
            "::",
        ] {
            assert_eq!(scope(own), ip(own), "{own}: per address");
        }
    }

    #[test]
    fn reserved_ranges_are_refused_whatever_the_lan_filter() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        for bad in [
            "0.1.2.3",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_good_ip(ip(bad), false), "{bad}");
            assert!(!is_good_ip(ip(bad), true), "{bad}");
        }
        // Allocated since RFC 3330, and the test networks left in on purpose.
        for good in [
            "39.1.2.3",
            "128.0.1.1",
            "191.255.1.1",
            "223.255.255.1",
            "198.20.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "100.64.0.1",
            "8.8.8.8",
        ] {
            assert!(is_good_ip(ip(good), true), "{good}");
        }
        for lan in ["10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.1"] {
            assert!(is_lan_ip(ip(lan)));
            assert!(
                is_good_ip(ip(lan), false) && !is_good_ip(ip(lan), true),
                "{lan}"
            );
        }
        assert!(!is_lan_ip(ip("172.32.0.1")));
        // Loopback and link local go with the LAN addresses, but are not
        // LAN to Kad's per-subnet limits.
        for local in ["127.0.0.1", "169.254.9.9"] {
            assert!(!is_lan_ip(ip(local)));
            assert!(
                is_good_ip(ip(local), false) && !is_good_ip(ip(local), true),
                "{local}"
            );
        }
    }
}
