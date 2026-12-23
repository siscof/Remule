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

use std::net::Ipv4Addr;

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

#[cfg(test)]
mod tests {
    use super::*;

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
