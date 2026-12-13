// SPDX-License-Identifier: GPL-2.0-or-later
//! Our interfaces' IPv6 addresses (aMule-org's `DetectNetworkInterfaces`),
//! for choosing the one to advertise: each with its interface, whether it
//! is an RFC 4941 temporary or a deprecated address, and whether its
//! interface is the one IPv6 traffic leaves through.
//!
//! Linux reads the flags from `/proc/net/if_inet6`; Windows from
//! `GetAdaptersAddresses` (a random suffix is a temporary address); other
//! Unix systems list the addresses with `getifaddrs` and no flags.

use std::net::{Ipv6Addr, SocketAddr};

/// One IPv6 address of an interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Address {
    pub interface: String,
    pub addr: Ipv6Addr,
    pub temporary: bool,
    pub deprecated: bool,
    /// Its interface holds the address the system picks for global IPv6.
    pub default_route: bool,
}

/// `DefaultRouteIPv6Source`: the source address the system picks for
/// global IPv6 traffic. A UDP connect selects the route and sends nothing;
/// the target is a documentation address only the default route covers.
pub fn default_route_source() -> Option<Ipv6Addr> {
    let s = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    s.connect((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9))
        .ok()?;
    match s.local_addr().ok()? {
        SocketAddr::V6(a) if !a.ip().is_unspecified() => Some(*a.ip()),
        _ => None,
    }
}

/// Every IPv6 address of every interface but loopback, the default route's
/// interface marked.
pub fn ipv6_addresses() -> Vec<Ipv6Address> {
    let mut out = platform();
    if let Some(src) = default_route_source() {
        if let Some(iface) = out
            .iter()
            .find(|a| a.addr == src)
            .map(|a| a.interface.clone())
        {
            for a in &mut out {
                a.default_route = a.interface == iface;
            }
        }
    }
    out
}

/// `/proc/net/if_inet6`: 32 hex digits, then index, prefix length, scope
/// and flags in hex, then the device. Tentative addresses (still in
/// duplicate address detection) are left out; loopback too.
pub fn parse_if_inet6(text: &str) -> Vec<Ipv6Address> {
    const TEMPORARY: u32 = 0x01;
    const DEPRECATED: u32 = 0x20;
    const TENTATIVE: u32 = 0x40;
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() != 6 || f[0].len() != 32 || f[5] == "lo" {
                return None;
            }
            let addr = Ipv6Addr::from(u128::from_str_radix(f[0], 16).ok()?);
            let flags = u32::from_str_radix(f[4], 16).ok()?;
            (flags & TENTATIVE == 0 && !addr.is_loopback()).then(|| Ipv6Address {
                interface: f[5].to_owned(),
                addr,
                temporary: flags & TEMPORARY != 0,
                deprecated: flags & DEPRECATED != 0,
                default_route: false,
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn platform() -> Vec<Ipv6Address> {
    std::fs::read_to_string("/proc/net/if_inet6")
        .map(|t| parse_if_inet6(&t))
        .unwrap_or_default()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn platform() -> Vec<Ipv6Address> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return out;
    }
    let mut p = list;
    while !p.is_null() {
        // SAFETY: a node of the list getifaddrs returned.
        let i = unsafe { &*p };
        p = i.ifa_next;
        if i.ifa_addr.is_null()
            || i.ifa_name.is_null()
            || i.ifa_flags & (libc::IFF_LOOPBACK as libc::c_uint) != 0
        {
            continue;
        }
        // SAFETY: a non-null sockaddr from getifaddrs.
        if i32::from(unsafe { (*i.ifa_addr).sa_family }) != libc::AF_INET6 {
            continue;
        }
        // SAFETY: an AF_INET6 address is a sockaddr_in6.
        let sin6 = unsafe { &*(i.ifa_addr as *const libc::sockaddr_in6) };
        // SAFETY: a NUL-terminated interface name.
        let name = unsafe { std::ffi::CStr::from_ptr(i.ifa_name) };
        out.push(Ipv6Address {
            interface: name.to_string_lossy().into_owned(),
            addr: Ipv6Addr::from(sin6.sin6_addr.s6_addr),
            temporary: false,
            deprecated: false,
            default_route: false,
        });
    }
    // SAFETY: the list getifaddrs returned.
    unsafe { libc::freeifaddrs(list) };
    out
}

#[cfg(windows)]
fn platform() -> Vec<Ipv6Address> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        IpDadStateDeprecated, IpDadStateTentative, IpSuffixOriginRandom, AF_INET6, SOCKADDR_IN6,
    };
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut ret = ERROR_BUFFER_OVERFLOW;
    for _ in 0..3 {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `buf` holds `size` bytes, 8-aligned.
        ret = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET6),
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if ret != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    let mut out = Vec::new();
    if ret != 0 {
        return out;
    }
    let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !a.is_null() {
        // SAFETY: a node of the list GetAdaptersAddresses wrote into `buf`.
        let ad = unsafe { &*a };
        a = ad.Next;
        if ad.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        // SAFETY: a NUL-terminated wide string in `buf`.
        let name = unsafe {
            let mut n = 0;
            while *ad.FriendlyName.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ad.FriendlyName, n))
        };
        let mut u = ad.FirstUnicastAddress;
        while !u.is_null() {
            // SAFETY: a node of the adapter's unicast list in `buf`.
            let ua = unsafe { &*u };
            u = ua.Next;
            let sa = ua.Address.lpSockaddr;
            // SAFETY: a socket address in `buf`, read by its family.
            if sa.is_null() || unsafe { (*sa).sa_family } != AF_INET6 {
                continue;
            }
            if ua.DadState == IpDadStateTentative {
                continue;
            }
            // SAFETY: an AF_INET6 address is a SOCKADDR_IN6.
            let bytes = unsafe { (*(sa as *const SOCKADDR_IN6)).sin6_addr.u.Byte };
            out.push(Ipv6Address {
                interface: name.clone(),
                addr: Ipv6Addr::from(bytes),
                temporary: ua.SuffixOrigin == IpSuffixOriginRandom,
                deprecated: ua.DadState == IpDadStateDeprecated,
                default_route: false,
            });
        }
    }
    out
}

#[cfg(not(any(unix, windows)))]
fn platform() -> Vec<Ipv6Address> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernels_list_is_read_with_its_flags() {
        let text = "\
2a0012340000000000000000000000ff 02 40 00 01     eth0
2a001234000000000000000000000005 02 40 00 80     eth0
2a001234000000000000000000000006 02 40 00 a0     eth0
2a001234000000000000000000000007 02 40 00 c0     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
00000000000000000000000000000001 01 80 10 80       lo
bad line
";
        let l = parse_if_inet6(text);
        let got: Vec<_> = l
            .iter()
            .map(|a| (a.addr.to_string(), a.temporary, a.deprecated))
            .collect();
        assert_eq!(
            got,
            [
                ("2a00:1234::ff".to_string(), true, false),
                ("2a00:1234::5".to_string(), false, false),
                ("2a00:1234::6".to_string(), false, true),
                ("fe80::1".to_string(), false, false),
            ]
        );
        assert!(l.iter().all(|a| a.interface == "eth0"));
    }

    /// The real list never has loopback, and does not fail.
    #[test]
    fn this_hosts_addresses_are_listed() {
        assert!(ipv6_addresses().iter().all(|a| !a.addr.is_loopback()));
    }
}
