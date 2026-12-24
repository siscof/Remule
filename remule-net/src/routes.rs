// SPDX-License-Identifier: GPL-2.0-or-later
//! The default IPv6 router of an address's interface, for PCP (aMule-org
//! #2556, `PCPGateway`): the PCP server is the router at port 5351.
//!
//! Linux reads the routes from `/proc/net/ipv6_route` and the interfaces'
//! indexes from `/proc/net/if_inet6`; Windows asks `GetIpForwardTable2` and
//! `GetUnicastIpAddressTable`. Other systems find none (aMule reads macOS's
//! routing sysctl; remule does not yet).

use std::net::{Ipv6Addr, SocketAddrV6};

/// The PCP server's port (RFC 6887).
pub const PCP_PORT: u16 = 5351;

/// A default route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub gateway: Ipv6Addr,
    pub interface: u32,
    pub metric: u32,
}

/// A local address and its interface's index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Local {
    pub addr: Ipv6Addr,
    pub interface: u32,
}

/// `SelectGateway`: the default route of the interface that holds
/// `selected` (the lowest index when several do), the lowest metric first,
/// then the lowest address; a link-local router scoped to that interface.
pub fn select_gateway(
    routes: &[Route],
    locals: &[Local],
    selected: Ipv6Addr,
) -> Option<SocketAddrV6> {
    if selected.is_unspecified() || selected.is_multicast() {
        return None;
    }
    let index = locals
        .iter()
        .filter(|l| l.addr == selected && l.interface != 0)
        .map(|l| l.interface)
        .min()?;
    let best = routes
        .iter()
        .filter(|r| {
            r.interface == index && !r.gateway.is_unspecified() && !r.gateway.is_multicast()
        })
        .min_by_key(|r| (r.metric, r.gateway.octets()))?;
    let link_local = best.gateway.segments()[0] & 0xffc0 == 0xfe80;
    Some(SocketAddrV6::new(
        best.gateway,
        PCP_PORT,
        0,
        if link_local { index } else { 0 },
    ))
}

/// `DiscoverGateway`: the PCP server for `selected`, an address of ours.
pub fn default_router(selected: Ipv6Addr) -> Option<SocketAddrV6> {
    let (routes, locals) = platform()?;
    select_gateway(&routes, &locals, selected)
}

/// `/proc/net/ipv6_route`: destination and its prefix length, source and
/// its prefix length, next hop, metric, use and reference counts, flags,
/// device, in hex. Only default routes that are up and go through a
/// router; `index` names each device's interface index.
pub fn parse_ipv6_route(text: &str, index: impl Fn(&str) -> Option<u32>) -> Vec<Route> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    const RTF_REJECT: u32 = 0x200;
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() != 10 || f[1] != "00" {
                return None;
            }
            let flags = u32::from_str_radix(f[8], 16).ok()?;
            if flags & (RTF_UP | RTF_GATEWAY) != RTF_UP | RTF_GATEWAY || flags & RTF_REJECT != 0 {
                return None;
            }
            Some(Route {
                gateway: Ipv6Addr::from(u128::from_str_radix(f[4], 16).ok()?),
                metric: u32::from_str_radix(f[5], 16).ok()?,
                interface: index(f[9])?,
            })
        })
        .collect()
}

/// `/proc/net/if_inet6`'s addresses with their interface index (its
/// second field), and each device's index.
pub fn parse_if_inet6_indexes(text: &str) -> (Vec<Local>, Vec<(String, u32)>) {
    let mut locals = Vec::new();
    let mut devices: Vec<(String, u32)> = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() != 6 || f[0].len() != 32 {
            continue;
        }
        let (Ok(a), Ok(i)) = (
            u128::from_str_radix(f[0], 16),
            u32::from_str_radix(f[1], 16),
        ) else {
            continue;
        };
        locals.push(Local {
            addr: Ipv6Addr::from(a),
            interface: i,
        });
        if !devices.iter().any(|(d, _)| d == f[5]) {
            devices.push((f[5].to_owned(), i));
        }
    }
    (locals, devices)
}

#[cfg(target_os = "linux")]
fn platform() -> Option<(Vec<Route>, Vec<Local>)> {
    let inet6 = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
    let routes = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
    let (locals, devices) = parse_if_inet6_indexes(&inet6);
    let routes = parse_ipv6_route(&routes, |d| {
        devices.iter().find(|(n, _)| n == d).map(|(_, i)| *i)
    });
    Some((routes, locals))
}

#[cfg(windows)]
fn platform() -> Option<(Vec<Route>, Vec<Local>)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, GetUnicastIpAddressTable, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;
    let mut routes = Vec::new();
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: the table GetIpForwardTable2 allocates, freed below.
    if unsafe { GetIpForwardTable2(AF_INET6, &mut table) } != 0 || table.is_null() {
        return None;
    }
    // SAFETY: `NumEntries` rows follow the table's header.
    unsafe {
        let rows = std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        for i in 0..(*table).NumEntries as usize {
            let r = &*rows.add(i);
            if r.DestinationPrefix.PrefixLength != 0
                || r.DestinationPrefix.Prefix.si_family != AF_INET6
                || r.NextHop.si_family != AF_INET6
                || r.InterfaceIndex == 0
                || r.ValidLifetime == 0
            {
                continue;
            }
            routes.push(Route {
                gateway: Ipv6Addr::from(r.NextHop.Ipv6.sin6_addr.u.Byte),
                interface: r.InterfaceIndex,
                metric: r.Metric,
            });
        }
        FreeMibTable(table.cast());
    }
    let mut locals = Vec::new();
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: as above.
    if unsafe { GetUnicastIpAddressTable(AF_INET6, &mut table) } != 0 || table.is_null() {
        return None;
    }
    // SAFETY: as above.
    unsafe {
        let rows = std::ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
        for i in 0..(*table).NumEntries as usize {
            let r = &*rows.add(i);
            if r.Address.si_family == AF_INET6 {
                locals.push(Local {
                    addr: Ipv6Addr::from(r.Address.Ipv6.sin6_addr.u.Byte),
                    interface: r.InterfaceIndex,
                });
            }
        }
        FreeMibTable(table.cast());
    }
    Some((routes, locals))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn platform() -> Option<(Vec<Route>, Vec<Local>)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn the_kernels_default_routes_are_read() {
        let inet6 = "\
2a0012340000000000000000000000ff 02 40 00 00     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
2a005678000000000000000000000001 03 40 00 00     wlan0
00000000000000000000000000000001 01 80 10 80       lo
";
        let (locals, devices) = parse_if_inet6_indexes(inet6);
        assert_eq!(locals.len(), 4);
        assert_eq!(
            devices,
            [("eth0".into(), 2), ("wlan0".into(), 3), ("lo".into(), 1)]
        );
        let routes = "\
2a001234000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000abc 00000400 00000003 00000000 00000003     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000def 00000600 00000003 00000000 00000003    wlan0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000111 00000400 00000003 00000000 00000003    gone0
";
        let r = parse_ipv6_route(routes, |d| {
            devices.iter().find(|(n, _)| n == d).map(|(_, i)| *i)
        });
        assert_eq!(
            r,
            [
                Route {
                    gateway: ip("fe80::abc"),
                    interface: 2,
                    metric: 0x400
                },
                Route {
                    gateway: ip("fe80::def"),
                    interface: 3,
                    metric: 0x600
                },
            ]
        );
        assert_eq!(
            select_gateway(&r, &locals, ip("2a00:1234::ff")),
            Some(SocketAddrV6::new(ip("fe80::abc"), 5351, 0, 2))
        );
        assert_eq!(
            select_gateway(&r, &locals, ip("2a00:5678::1")),
            Some(SocketAddrV6::new(ip("fe80::def"), 5351, 0, 3))
        );
    }

    #[test]
    fn the_lowest_metric_then_address_is_chosen() {
        let locals = [Local {
            addr: ip("2a00::1"),
            interface: 4,
        }];
        let routes = [
            Route {
                gateway: ip("2a00::fe"),
                interface: 4,
                metric: 10,
            },
            Route {
                gateway: ip("2a00::fd"),
                interface: 4,
                metric: 10,
            },
            Route {
                gateway: ip("fe80::1"),
                interface: 4,
                metric: 20,
            },
            Route {
                gateway: ip("2a00::1"),
                interface: 5,
                metric: 1,
            },
            Route {
                gateway: ip("ff02::1"),
                interface: 4,
                metric: 1,
            },
        ];
        // A global router carries no scope.
        assert_eq!(
            select_gateway(&routes, &locals, ip("2a00::1")),
            Some(SocketAddrV6::new(ip("2a00::fd"), 5351, 0, 0))
        );
        // An address not ours, or none: no router.
        assert_eq!(select_gateway(&routes, &locals, ip("2a00::2")), None);
        assert_eq!(
            select_gateway(&routes, &locals, Ipv6Addr::UNSPECIFIED),
            None
        );
        assert_eq!(select_gateway(&[], &locals, ip("2a00::1")), None);
    }

    /// The real lookup does not fail, whatever this host has.
    #[test]
    fn this_hosts_router_is_looked_up() {
        let _ = default_router(ip("2a00::1"));
    }
}
