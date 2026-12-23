// SPDX-License-Identifier: GPL-2.0-or-later
//! The IP filter as the client applies it: `CIPFilter::IsFiltered` with the
//! `FilterLevel`, `IpFilterClients` and `IpFilterServers` preferences.
//!
//! The lists themselves (`ipfilter.dat`, `ipfilter_static.dat`) are read and
//! resolved by [`ed2k_formats::ipfilter`].

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use ed2k_formats::ipfilter::IpFilter;

/// aMule's default `FilterLevel`: ranges below 127 are blocked.
pub const DEFAULT_LEVEL: u32 = 127;

/// A loaded filter and how to apply it. Shared by everything that checks
/// addresses, and reloaded in place ([`AddressFilter::replace`]).
#[derive(Debug)]
pub struct AddressFilter {
    inner: RwLock<Inner>,
    /// Peers and servers blocked so far (`theStats::AddFilteredClient`,
    /// `AddFilteredServer`): every check that blocked counts, as in aMule.
    filtered_clients: AtomicU64,
    filtered_servers: AtomicU64,
}

#[derive(Debug, Clone)]
struct Inner {
    filter: IpFilter,
    level: u32,
    clients: bool,
    servers: bool,
}

impl Clone for AddressFilter {
    fn clone(&self) -> Self {
        AddressFilter {
            inner: RwLock::new(self.read().clone()),
            filtered_clients: AtomicU64::new(self.filtered_clients()),
            filtered_servers: AtomicU64::new(self.filtered_servers()),
        }
    }
}

impl AddressFilter {
    /// `level`: a range is blocked when its level is below this
    /// (`FilterLevel`); `clients` and `servers`: whether peers and servers
    /// are filtered at all (`IpFilterClients`, `IpFilterServers`).
    pub fn new(filter: IpFilter, level: u32, clients: bool, servers: bool) -> Self {
        AddressFilter {
            inner: RwLock::new(Inner {
                filter,
                level,
                clients,
                servers,
            }),
            filtered_clients: AtomicU64::new(0),
            filtered_servers: AtomicU64::new(0),
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    /// A reloaded filter in place of this one (`OnIPFilterEvent`), for
    /// everything that shares it. What was counted blocked is kept.
    pub fn replace(&self, other: AddressFilter) {
        let new = other.read().clone();
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = new;
    }

    /// `SetFilteringClients`: whether peers are filtered.
    pub fn set_clients(&self, on: bool) {
        self.inner
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clients = on;
    }

    /// Whether peers are filtered (`IpFilterClients`).
    pub fn filters_clients(&self) -> bool {
        self.read().clients
    }

    /// `SetIPFilterLevel`: ranges below this level are blocked from now on.
    pub fn set_level(&self, level: u32) {
        self.inner.write().unwrap_or_else(|e| e.into_inner()).level = level;
    }

    /// The level below which ranges are blocked (`FilterLevel`).
    pub fn level(&self) -> u32 {
        self.read().level
    }

    /// `SetFilteringServers`: whether servers are filtered.
    pub fn set_servers(&self, on: bool) {
        self.inner
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .servers = on;
    }

    /// Whether servers are filtered (`IpFilterServers`).
    pub fn filters_servers(&self) -> bool {
        self.read().servers
    }

    /// `IsFiltered(ip, false)`: a peer, as a source or connecting to us.
    /// IPv6 peers by the IPv6 rules (aMule-org #1422).
    pub fn blocks_client(&self, ip: impl Into<IpAddr>) -> bool {
        let f = self.read();
        let blocked = f.clients && f.filter.is_filtered(ip.into(), f.level);
        if blocked {
            self.filtered_clients.fetch_add(1, Ordering::Relaxed);
        }
        blocked
    }

    /// `IsFiltered(ip, true)`: a server.
    pub fn blocks_server(&self, ip: impl Into<IpAddr>) -> bool {
        let f = self.read();
        let blocked = f.servers && f.filter.is_filtered(ip.into(), f.level);
        if blocked {
            self.filtered_servers.fetch_add(1, Ordering::Relaxed);
        }
        blocked
    }

    /// Peers blocked so far, each check counted (the statistics'
    /// "Filtered" clients, `s_filtered`).
    pub fn filtered_clients(&self) -> u64 {
        self.filtered_clients.load(Ordering::Relaxed)
    }

    /// Servers blocked so far, each check counted (`s_filteredServers`).
    pub fn filtered_servers(&self) -> u64 {
        self.filtered_servers.load(Ordering::Relaxed)
    }

    /// Ranges blocked at this level (`BanCount`).
    pub fn ban_count(&self) -> usize {
        let f = self.read();
        f.filter.ban_count(f.level)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed2k_formats::ipfilter::IpFilterFile;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// aMule-org #1422: an IPv6 peer is checked against the IPv6 rules,
    /// an IPv4-mapped one against the IPv4 ranges.
    #[test]
    fn ipv6_peers_are_filtered_by_the_ipv6_rules() {
        let list = IpFilterFile::parse(b"2001:db8::/32,0,test\n10.0.0.0 - 10.0.0.255 , 0 , v4\n");
        let f = AddressFilter::new(IpFilter::build(&[&list]), DEFAULT_LEVEL, true, true);
        let a = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        assert!(f.blocks_client(a("2001:db8::7")));
        assert!(!f.blocks_client(a("2001:db9::7")));
        assert!(f.blocks_server(a("2001:db8::7")));
        assert!(f.blocks_client(a("::ffff:10.0.0.9")));
        assert!(f.blocks_client(Ipv4Addr::new(10, 0, 0, 9)));
        // A 6to4 or Teredo address by the IPv4 host it carries (Teredo's
        // inverted): 10.0.0.9 blocked, 10.0.1.9 not.
        assert!(f.blocks_client(a("2002:a00:9::1")));
        assert!(!f.blocks_client(a("2002:a00:109::1")));
        assert!(f.blocks_client(a("2001:0:4136:e378:8000:63bf:f5ff:fff6")));
        assert!(!f.blocks_client(a("2001:0:4136:e378:8000:63bf:f5ff:fef6")));
    }

    fn filter(clients: bool, servers: bool) -> AddressFilter {
        let f = IpFilterFile::parse(b"10.0.0.0 - 10.255.255.255 , 0 , test\n");
        AddressFilter::new(IpFilter::build(&[&f]), DEFAULT_LEVEL, clients, servers)
    }

    #[test]
    fn each_blocking_check_is_counted() {
        let f = filter(true, true);
        let blocked = Ipv4Addr::new(10, 1, 2, 3);
        let free = Ipv4Addr::new(11, 1, 2, 3);
        assert!(f.blocks_client(blocked));
        assert!(f.blocks_client(blocked), "a check again counts again");
        assert!(!f.blocks_client(free));
        assert!(f.blocks_server(blocked));
        assert!(!f.blocks_server(free));
        assert_eq!((f.filtered_clients(), f.filtered_servers()), (2, 1));
        // A reload keeps what was counted; a copy starts from it.
        f.replace(filter(false, false));
        assert!(
            !f.blocks_client(blocked),
            "clients not filtered: not counted"
        );
        assert!(!f.blocks_server(blocked));
        assert_eq!((f.filtered_clients(), f.filtered_servers()), (2, 1));
        let copy = f.clone();
        assert_eq!((copy.filtered_clients(), copy.filtered_servers()), (2, 1));
    }

    #[test]
    fn peers_and_servers_are_filtered_as_the_switches_now_say() {
        let f = filter(false, false);
        let blocked = Ipv4Addr::new(10, 1, 2, 3);
        assert!(!f.blocks_client(blocked) && !f.blocks_server(blocked));
        f.set_clients(true);
        assert!(f.filters_clients() && f.blocks_client(blocked));
        assert!(!f.filters_servers() && !f.blocks_server(blocked));
        f.set_servers(true);
        assert!(f.blocks_server(blocked));
        f.set_clients(false);
        assert!(!f.blocks_client(blocked));
    }

    #[test]
    fn a_new_level_blocks_from_then_on() {
        let f = AddressFilter::new(
            IpFilter::build(&[&IpFilterFile::parse(
                b"10.0.0.0 - 10.255.255.255 , 150 , test
",
            )]),
            DEFAULT_LEVEL,
            true,
            true,
        );
        let ip = Ipv4Addr::new(10, 1, 2, 3);
        assert!(!f.blocks_client(ip), "150 is not below 127");
        assert_eq!(f.ban_count(), 0);
        f.set_level(200);
        assert_eq!(f.level(), 200);
        assert!(f.blocks_client(ip) && f.blocks_server(ip));
        assert_eq!(f.ban_count(), 1);
    }
}
