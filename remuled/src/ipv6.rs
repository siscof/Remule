// SPDX-License-Identifier: GPL-2.0-or-later
//! Our IPv6 for peers (aMule-org `RefreshLocalPublicIPv6Addresses`,
//! `CurrentAdvertisedIPv6Facts`, `AdvertisedIPv6ForPeers`): the interfaces
//! looked at every five minutes, what peers say and the inbound hellos
//! weighed, and the address our hellos carry decided
//! ([`remule_core::ipv6_advert`]).

use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use ed2k_server::session::Ipv6Verdict;
use remule_core::ipv6_advert::{choose, Corroboration, Facts, LocalIpv6, Mode, ReachabilityProof};
use remule_net::interfaces::Ipv6Address;

/// Roughly every five minutes: notices a renumber or a rotated privacy
/// address on a session that never reconnects.
pub const REFRESH_EVERY: Duration = Duration::from_secs(5 * 60);

/// How the interfaces are listed (a test gives its own).
pub type Lister = fn() -> Vec<Ipv6Address>;

/// What decides our advertised IPv6.
#[derive(Debug)]
pub struct Advertiser {
    list: Lister,
    start: Instant,
    pinned: Option<String>,
    /// `AdvertiseIPv6Mode`, followed at once.
    pub mode: Mode,
    /// `AddressFamilies` 1.
    family_permitted: bool,
    /// Our listener is the IPv6 wildcard.
    listener_v6: bool,
    choice: Option<Ipv6Addr>,
    corroboration: Corroboration,
    proof: ReachabilityProof,
    next_refresh: Option<Instant>,
    /// What our hellos carry now.
    advertised: Option<Ipv6Addr>,
    /// The connected server: whether it probes, and its verdict on the
    /// address it has from us.
    server: Option<(bool, Option<(Ipv6Addr, Ipv6Verdict)>)>,
}

impl Advertiser {
    pub fn new(
        list: Lister,
        pinned: Option<String>,
        mode: Mode,
        family_permitted: bool,
        listener_v6: bool,
    ) -> Self {
        Advertiser {
            list,
            start: Instant::now(),
            pinned,
            mode,
            family_permitted,
            listener_v6,
            choice: None,
            corroboration: Corroboration::default(),
            proof: ReachabilityProof::default(),
            next_refresh: None,
            advertised: None,
            server: None,
        }
    }

    fn ms(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.start).as_millis() as u64
    }

    /// `RefreshLocalPublicIPv6Addresses`: our addresses again; a new
    /// choice ends the verdicts and the proof, which were about the old.
    pub fn refresh(&mut self, now: Instant) {
        let local: Vec<LocalIpv6> = (self.list)()
            .into_iter()
            .map(|a| LocalIpv6 {
                interface: a.interface,
                addr: a.addr,
                temporary: a.temporary,
                deprecated: a.deprecated,
                default_route: a.default_route,
            })
            .collect();
        let ms = self.ms(now);
        self.corroboration
            .set_local(local.iter().map(|a| a.addr), ms);
        let choice = choose(&local, self.pinned.as_deref());
        if choice != self.choice {
            self.corroboration.forget_verdicts();
            self.proof.clear();
            self.choice = choice;
        }
        self.next_refresh = Some(now + REFRESH_EVERY);
    }

    /// A hello over IPv6 ([`remule_core::download_queue::Report::Ipv6Hello`]).
    pub fn on_hello(
        &mut self,
        peer: IpAddr,
        inbound: bool,
        your_ip: Option<Ipv6Addr>,
        now: Instant,
    ) {
        let ms = self.ms(now);
        if let Some(claimed) = your_ip {
            if self.corroboration.add_claim(peer, claimed, inbound, ms) {
                tracing::debug!("Peers reaching us over IPv6 see us in {claimed}/64");
            }
        }
        if inbound {
            let local = self.facts(now, false).usable_local();
            self.proof.note_hello(peer, local, ms);
        }
    }

    /// The server we are on (none: none): whether it probes, and its
    /// verdict on the address it has from us.
    pub fn set_server(&mut self, server: Option<(bool, Option<(Ipv6Addr, Ipv6Verdict)>)>) {
        self.server = server;
    }

    /// `CurrentAdvertisedIPv6Facts`. A verdict counts only about the
    /// address chosen now.
    pub fn facts(&self, now: Instant, proxy: bool) -> Facts {
        let ms = self.ms(now);
        let verdict = self
            .server
            .and_then(|(_, v)| v)
            .filter(|(a, _)| Some(*a) == self.choice)
            .map(|(_, v)| v);
        Facts {
            server_probes: self.server.is_some_and(|(p, _)| p),
            server_verified: verdict == Some(Ipv6Verdict::Verified),
            server_probe_failed: verdict == Some(Ipv6Verdict::Failed),
            choice: self.choice,
            contradicted: self
                .choice
                .is_some_and(|c| self.corroboration.is_vetoed(c, ms)),
            mode: self.mode,
            proved_by_inbound_hello: self.proof.is_proven(ms),
            family_permitted: self.family_permitted,
            proxy_enabled: proxy,
            listener_accepts_ipv6: self.listener_v6,
        }
    }

    /// The listener moved: whether it takes IPv6 now.
    pub fn set_listener_v6(&mut self, v6: bool) {
        self.listener_v6 = v6;
    }

    /// The interfaces looked at when due, and the decision made again:
    /// the address our hellos are to carry when it changed.
    pub fn poll(&mut self, now: Instant, proxy: bool) -> Option<Option<Ipv6Addr>> {
        if self.next_refresh.is_none_or(|t| now >= t) {
            self.refresh(now);
        }
        let new = self.facts(now, proxy).advertised();
        if new == self.advertised {
            return None;
        }
        match new {
            Some(a) => tracing::info!("Advertising our IPv6 address {a} to peers"),
            None => tracing::info!("No longer advertising an IPv6 address to peers"),
        }
        self.advertised = new;
        Some(new)
    }

    /// Our IPv6 pinhole was lost (aMule-org #2722): what an inbound hello
    /// proved is proved no more.
    pub fn pinhole_lost(&mut self) {
        self.proof.clear();
    }

    /// What our hellos carry now.
    pub fn advertised(&self) -> Option<Ipv6Addr> {
        self.advertised
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one() -> Vec<Ipv6Address> {
        vec![Ipv6Address {
            interface: "eth0".into(),
            addr: "2a00:1::5".parse().unwrap(),
            temporary: false,
            deprecated: false,
            default_route: true,
        }]
    }

    /// When verified: nothing until a peer outside our /48 dials us; then
    /// the address, withdrawn behind a proxy; Always at once; Never not.
    #[test]
    fn the_address_follows_the_evidence_and_the_mode() {
        let t = Instant::now();
        let mut a = Advertiser::new(one, None, Mode::Verified, true, true);
        assert_eq!(a.poll(t, false), None);
        a.on_hello("2a09::1".parse().unwrap(), false, None, t);
        assert_eq!(a.poll(t, false), None, "a hello answer proves nothing");
        a.on_hello("2a09::1".parse().unwrap(), true, None, t);
        let ours: Ipv6Addr = "2a00:1::5".parse().unwrap();
        assert_eq!(a.poll(t, false), Some(Some(ours)));
        assert_eq!(a.poll(t, false), None);
        assert_eq!(a.poll(t, true), Some(None), "a proxy withdraws it");
        a.mode = Mode::Never;
        assert_eq!(a.poll(t, false), None);
        a.mode = Mode::Always;
        assert_eq!(a.poll(t, false), Some(Some(ours)));
        let mut off = Advertiser::new(one, None, Mode::Always, false, true);
        assert_eq!(off.poll(t, false), None);
        let mut v4 = Advertiser::new(one, None, Mode::Always, true, false);
        assert_eq!(v4.poll(t, false), None);
        let mut pinned = Advertiser::new(one, Some("wlan0".into()), Mode::Always, true, true);
        assert_eq!(pinned.poll(t, false), None);
    }

    /// A probing server is given the address to test, and its verdict on
    /// that address decides When verified; a verdict about another
    /// address counts for nothing.
    #[test]
    fn the_servers_probe_verifies_the_address() {
        let t = Instant::now();
        let ours: Ipv6Addr = "2a00:1::5".parse().unwrap();
        let mut a = Advertiser::new(one, None, Mode::Verified, true, true);
        assert_eq!(a.poll(t, false), None);
        a.set_server(Some((true, None)));
        assert_eq!(a.facts(t, false).for_server(), Some(ours));
        a.set_server(Some((
            true,
            Some(("2a00:1::9".parse().unwrap(), Ipv6Verdict::Verified)),
        )));
        assert_eq!(a.poll(t, false), None);
        a.set_server(Some((true, Some((ours, Ipv6Verdict::Verified)))));
        assert_eq!(a.poll(t, false), Some(Some(ours)));
        a.set_server(Some((true, Some((ours, Ipv6Verdict::Failed)))));
        assert_eq!(a.poll(t, false), Some(None));
        a.set_server(None);
        assert_eq!(a.facts(t, false).for_server(), None);
    }
}
