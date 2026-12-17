// SPDX-License-Identifier: GPL-2.0-or-later
//! Which IPv6 address we tell peers is ours, and when (aMule-org's
//! `AdvertisedIPv6.h`, `PublicIPv6Corroboration.h`, `IPv6ReachabilityProof.h`;
//! docs/IPv6.md, "Advertising our address to peers").
//!
//! Peers that know our IPv6 dial only it (eMuleAI keeps it for the session,
//! with no IPv4 fallback), so an address a firewall drops costs connections
//! we have today. It is advertised only when the user declares it reachable
//! or there is evidence it is, and never against peers that see us arrive
//! from a prefix we do not hold (IPv6 NAT).
//!
//! Everything here is pure: the caller passes the time as milliseconds of a
//! monotonic clock.

use std::net::{IpAddr, Ipv6Addr};

use crate::download_queue::is_global_ipv6;

/// One IPv6 address of one of our interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalIpv6 {
    pub interface: String,
    pub addr: Ipv6Addr,
    /// An RFC 4941 privacy address, rotated away by the system.
    pub temporary: bool,
    /// Past its preferred lifetime: kept for existing connections only.
    pub deprecated: bool,
    /// Its interface is the one IPv6 traffic leaves through.
    pub default_route: bool,
}

/// `ChooseAdvertisedIPv6`: a globally routable, not deprecated address of
/// the pinned interface (any, without a pin); a stable one before a
/// temporary one (aMule-org #1814), then one on the interface outbound IPv6
/// leaves through, then the lowest, so every refresh agrees.
pub fn choose(local: &[LocalIpv6], pinned: Option<&str>) -> Option<Ipv6Addr> {
    local
        .iter()
        .filter(|a| pinned.is_none_or(|p| a.interface == p))
        .filter(|a| !a.deprecated && is_global_ipv6(a.addr))
        .min_by_key(|a| (a.temporary, !a.default_route, a.addr.octets()))
        .map(|a| a.addr)
}

/// `EIPv6AdvertisingMode`, `/eMule/AdvertiseIPv6Mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Once reachability is verified (0, the default).
    #[default]
    Verified,
    /// The user declares inbound IPv6 reachable (1).
    Always,
    /// Never (2).
    Never,
}

impl Mode {
    /// `NormalizeIPv6AdvertisingMode`: an unknown value is the default.
    pub fn from_pref(v: u8) -> Mode {
        match v {
            1 => Mode::Always,
            2 => Mode::Never,
            _ => Mode::Verified,
        }
    }
}

/// `EIPv6AdvertisingState`, in its wire order (`EC_TAG_STATS_IPV6_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Ipv4Only,
    ProxyEnabled,
    ListenerIpv4Only,
    NoGlobalIp,
    Never,
    Contradicted,
    ProbeFailed,
    VerifiedByServer,
    VerifiedByInboundConnection,
    WaitingForProbe,
    Unverified,
    AlwaysProbeFailed,
    Always,
}

/// `SAdvertisedIPv6Facts`: what the decision is made from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// [`choose`] at the last interface refresh.
    pub choice: Option<Ipv6Addr>,
    /// Peers see us arrive from a /64 we do not hold
    /// ([`Corroboration::is_vetoed`]).
    pub contradicted: bool,
    pub mode: Mode,
    /// The server's dial-back probe reached us.
    pub server_verified: bool,
    /// The server probed and could not reach us.
    pub server_probe_failed: bool,
    /// The connected server announces the dial-back probe.
    pub server_probes: bool,
    /// [`ReachabilityProof::is_proven`].
    pub proved_by_inbound_hello: bool,
    /// `AddressFamilies` is 1.
    pub family_permitted: bool,
    pub proxy_enabled: bool,
    /// The ed2k listener is the IPv6 wildcard.
    pub listener_accepts_ipv6: bool,
}

impl Facts {
    /// `IsIPv6DeclaredReachable`: Always is the user's word; otherwise a
    /// server's verdict or an inbound hello, a failed probe outranking both.
    pub fn declared_reachable(&self) -> bool {
        match self.mode {
            Mode::Never => false,
            Mode::Always => true,
            Mode::Verified => {
                !self.server_probe_failed && (self.server_verified || self.proved_by_inbound_hello)
            }
        }
    }

    fn permitted(&self) -> bool {
        self.family_permitted && !self.proxy_enabled && self.listener_accepts_ipv6
    }

    /// `DecideAdvertisedIPv6`: the address our hellos carry, or none.
    pub fn advertised(&self) -> Option<Ipv6Addr> {
        let reachable = self.declared_reachable() && !self.contradicted;
        self.choice.filter(|_| reachable && self.permitted())
    }

    /// `ServerAddressToSend`: a server that probes is given the address to
    /// test before it is proved; any other, what peers would be.
    pub fn for_server(&self) -> Option<Ipv6Addr> {
        if !self.server_probes {
            return self.advertised();
        }
        self.choice
            .filter(|_| self.permitted() && !self.contradicted && self.mode != Mode::Never)
    }

    /// `UsableLocalIPv6`: the chosen address while our sockets can use it
    /// (outbound IPv6 leaves from it), advertised or not.
    pub fn usable_local(&self) -> Option<Ipv6Addr> {
        self.choice.filter(|_| self.listener_accepts_ipv6)
    }

    /// `DescribeAdvertisedIPv6`: why it is or is not advertised, the first
    /// reason that withdraws it winning.
    pub fn state(&self) -> State {
        if !self.family_permitted {
            return State::Ipv4Only;
        }
        if self.proxy_enabled {
            return State::ProxyEnabled;
        }
        if !self.listener_accepts_ipv6 {
            return State::ListenerIpv4Only;
        }
        if self.choice.is_none() {
            return State::NoGlobalIp;
        }
        if self.mode == Mode::Never {
            return State::Never;
        }
        if self.contradicted {
            return State::Contradicted;
        }
        if self.mode == Mode::Always {
            return if self.server_probe_failed {
                State::AlwaysProbeFailed
            } else {
                State::Always
            };
        }
        if self.declared_reachable() {
            return if self.server_verified {
                State::VerifiedByServer
            } else {
                State::VerifiedByInboundConnection
            };
        }
        if self.server_probe_failed {
            return State::ProbeFailed;
        }
        if self.server_probes {
            State::WaitingForProbe
        } else {
            State::Unverified
        }
    }
}

/// `kIPv6ReachabilityProofLifetimeMs`: an inbound hello proves us for a day.
pub const PROOF_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;

/// `CIPv6ReachabilityProof`: the last inbound hello that reached our chosen
/// address from outside our /48.
#[derive(Debug, Clone, Default)]
pub struct ReachabilityProof {
    at: Option<u64>,
}

impl ReachabilityProof {
    /// A completed inbound hello from `peer` while `local` is our chosen
    /// address: proof when both are IPv6 and in different /48s.
    pub fn note_hello(&mut self, peer: IpAddr, local: Option<Ipv6Addr>, now_ms: u64) {
        if let (IpAddr::V6(p), Some(l)) = (peer, local) {
            if p.to_ipv4_mapped().is_none() && prefix(p, 48) != prefix(l, 48) {
                self.at = Some(now_ms);
            }
        }
    }

    pub fn clear(&mut self) {
        self.at = None;
    }

    pub fn is_proven(&self, now_ms: u64) -> bool {
        self.at
            .is_some_and(|t| now_ms >= t && now_ms - t < PROOF_LIFETIME_MS)
    }
}

fn prefix(a: Ipv6Addr, bits: u32) -> u128 {
    let v = u128::from(a);
    if bits == 0 {
        0
    } else {
        v & (u128::MAX << (128 - bits))
    }
}

/// `PUBLIC_IPV6_CORROBORATION_THRESHOLD`: observers that must agree.
pub const THRESHOLD: usize = 3;
/// `PUBLIC_IPV6_CORROBORATION_MAX_OBSERVERS`: remembered per /64, above the
/// threshold so one expiring does not undo a quorum others keep.
pub const MAX_OBSERVERS: usize = 8;
/// `PUBLIC_IPV6_CORROBORATION_WINDOW_MS`: how long a vote lives.
pub const WINDOW_MS: u64 = 30 * 60 * 1000;
/// `PUBLIC_IPV6_CONTRADICTION_MAX_OBSERVERS`.
pub const MAX_CONTRADICTIONS: usize = 16;
/// `PUBLIC_IPV6_VETO_CEILING_MS`: a veto lasts at most a day after it was
/// last confirmed.
pub const VETO_CEILING_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone)]
struct Candidate {
    prefix: u128,
    /// (the observer's /48, when last seen)
    observers: Vec<(u128, u64)>,
    /// A quorum formed and nothing ended it since.
    verdict: bool,
}

#[derive(Debug, Clone)]
struct Contradiction {
    /// The observer's /32.
    scope: u128,
    prefix: u128,
    last_seen: u64,
}

/// `CPublicIPv6Corroboration`: what peers claim our public IPv6 is
/// (`CT_MOD_YOUR_IP`'s hash form). A claim for an address we hold is a
/// vote, counted once per observer /48 and only from a peer that dialled us;
/// a claim in a /64 we do not hold is evidence against ours, counted once
/// per observer /32. A quorum of such evidence, with nothing confirming our
/// /64, vetoes advertising for up to a day. Peers never make us adopt a
/// foreign address: only addresses we hold count as ours.
#[derive(Debug, Clone, Default)]
pub struct Corroboration {
    local: Vec<Ipv6Addr>,
    candidates: Vec<Candidate>,
    contradictions: Vec<Contradiction>,
    /// (the contradicting /64, when last confirmed)
    veto: Option<(u128, u64)>,
}

fn global_unicast(a: Ipv6Addr) -> bool {
    a.octets()[0] & 0xE0 == 0x20
}

fn live(last: u64, now: u64) -> bool {
    now >= last && now - last <= WINDOW_MS
}

impl Corroboration {
    /// `SetLocalAddresses`: the addresses we hold now (anything not global
    /// unicast is dropped). Votes and contradictions about /64s that changed
    /// hands are dropped with them.
    pub fn set_local(&mut self, local: impl IntoIterator<Item = Ipv6Addr>, now_ms: u64) {
        self.local.clear();
        for a in local {
            if global_unicast(a) && !self.local.contains(&a) {
                self.local.push(a);
            }
        }
        let held: Vec<u128> = self.local.iter().map(|a| prefix(*a, 64)).collect();
        self.candidates.retain(|c| held.contains(&c.prefix));
        self.contradictions.retain(|c| !held.contains(&c.prefix));
        if self.veto.is_some_and(|(p, _)| held.contains(&p)) {
            self.veto = None;
        }
        self.expire(now_ms);
    }

    fn holds(&self, a: Ipv6Addr) -> bool {
        self.local.contains(&a)
    }

    fn holds_in(&self, p64: u128) -> bool {
        self.local.iter().any(|a| prefix(*a, 64) == p64)
    }

    /// `IsOnLocalNetwork`: one of ours, or in a /64 we hold.
    pub fn is_on_local_network(&self, a: Ipv6Addr) -> bool {
        self.holds(a) || self.holds_in(prefix(a, 64))
    }

    /// `AddClaim`: `observed_from` said, in its hello, that it sees us at
    /// `claimed`; `inbound` when it dialled us. `true` when this brings the
    /// claimed /64 to the quorum.
    pub fn add_claim(
        &mut self,
        observed_from: IpAddr,
        claimed: Ipv6Addr,
        inbound: bool,
        now_ms: u64,
    ) -> bool {
        self.expire(now_ms);
        let IpAddr::V6(from) = observed_from else {
            return false;
        };
        if !is_global_ipv6(from) || !global_unicast(claimed) {
            return false;
        }
        let scope = prefix(from, 48);
        if scope == prefix(claimed, 48) {
            return false;
        }
        let p64 = prefix(claimed, 64);
        if !self.holds(claimed) {
            if !self.holds_in(p64) {
                self.add_contradiction(prefix(from, 32), p64, now_ms);
            }
            return false;
        }
        if !inbound {
            return false;
        }
        let i = match self.candidates.iter().position(|c| c.prefix == p64) {
            Some(i) => i,
            None => {
                self.candidates.push(Candidate {
                    prefix: p64,
                    observers: Vec::new(),
                    verdict: false,
                });
                self.candidates.len() - 1
            }
        };
        let c = &mut self.candidates[i];
        let before = c.observers.len();
        if let Some(o) = c.observers.iter_mut().find(|o| o.0 == scope) {
            o.1 = now_ms;
        } else if c.observers.len() < MAX_OBSERVERS {
            c.observers.push((scope, now_ms));
        }
        let after = c.observers.len();
        if after >= THRESHOLD {
            c.verdict = true;
            self.veto = None;
        }
        before < THRESHOLD && after >= THRESHOLD
    }

    /// `IsPrefixCorroborated`: `a` is ours and its /64 has a quorum, or had
    /// one that nothing has ended.
    pub fn is_corroborated(&self, a: Ipv6Addr, now_ms: u64) -> bool {
        if !self.holds(a) {
            return false;
        }
        self.candidates
            .iter()
            .find(|c| c.prefix == prefix(a, 64))
            .is_some_and(|c| c.verdict || live_votes(c, now_ms) >= THRESHOLD)
    }

    /// `IsPrefixVetoed`: peers contradict `a`, and nothing confirms its /64.
    pub fn is_vetoed(&self, a: Ipv6Addr, now_ms: u64) -> bool {
        let confirmed = self
            .candidates
            .iter()
            .find(|c| c.prefix == prefix(a, 64))
            .is_some_and(|c| c.verdict || live_votes(c, now_ms) > 0);
        if confirmed {
            return false;
        }
        self.contradicting_quorum(now_ms).is_some()
            || self
                .veto
                .is_some_and(|(_, t)| now_ms >= t && now_ms - t <= VETO_CEILING_MS)
    }

    /// `ForgetVerdicts`: the address we advertise changed; the verdicts and
    /// the veto were about the old one. The votes stay.
    pub fn forget_verdicts(&mut self) {
        for c in &mut self.candidates {
            c.verdict = false;
        }
        self.candidates.retain(|c| !c.observers.is_empty());
        self.veto = None;
    }

    fn contradicting_quorum(&self, now_ms: u64) -> Option<u128> {
        self.contradictions.iter().map(|c| c.prefix).find(|p| {
            self.contradictions
                .iter()
                .filter(|o| o.prefix == *p && live(o.last_seen, now_ms))
                .count()
                >= THRESHOLD
        })
    }

    fn add_contradiction(&mut self, scope: u128, p64: u128, now_ms: u64) {
        let i = match self.contradictions.iter().position(|c| c.scope == scope) {
            Some(i) => i,
            None if self.contradictions.len() >= MAX_CONTRADICTIONS => self
                .contradictions
                .iter()
                .enumerate()
                .min_by_key(|(_, c)| c.last_seen)
                .map(|(i, _)| i)
                .unwrap_or(0),
            None => {
                self.contradictions.push(Contradiction {
                    scope,
                    prefix: p64,
                    last_seen: now_ms,
                });
                self.contradictions.len() - 1
            }
        };
        self.contradictions[i] = Contradiction {
            scope,
            prefix: p64,
            last_seen: now_ms,
        };
        if let Some(p) = self.contradicting_quorum(now_ms) {
            self.veto = Some((p, now_ms));
        }
    }

    fn expire(&mut self, now_ms: u64) {
        for c in &mut self.candidates {
            c.observers.retain(|o| live(o.1, now_ms));
        }
        self.candidates
            .retain(|c| c.verdict || !c.observers.is_empty());
        self.contradictions.retain(|c| live(c.last_seen, now_ms));
    }
}

fn live_votes(c: &Candidate, now_ms: u64) -> usize {
    c.observers.iter().filter(|o| live(o.1, now_ms)).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn local(iface: &str, addr: &str, temporary: bool, route: bool) -> LocalIpv6 {
        LocalIpv6 {
            interface: iface.into(),
            addr: a(addr),
            temporary,
            deprecated: false,
            default_route: route,
        }
    }

    /// aMule-org #1814: a stable address before a privacy one; the
    /// interface outbound IPv6 leaves through next; the lowest last. Never
    /// a deprecated or non-global one, and only the pinned interface's.
    #[test]
    fn the_address_is_chosen_as_amule_chooses_it() {
        let mut l = vec![
            local("eth0", "2a00:1::ffff", true, true),
            local("wlan0", "2a00:2::9", false, false),
            local("eth0", "2a00:1::5", false, true),
            local("eth0", "fd00::1", false, true),
            local("eth0", "fe80::1", false, true),
        ];
        assert_eq!(choose(&l, None), Some(a("2a00:1::5")));
        assert_eq!(choose(&l, Some("wlan0")), Some(a("2a00:2::9")));
        l[2].deprecated = true;
        assert_eq!(
            choose(&l, None),
            Some(a("2a00:2::9")),
            "stable off-route before temporary"
        );
        l[1].temporary = true;
        assert_eq!(choose(&l, None), Some(a("2a00:1::ffff")));
        assert_eq!(choose(&l, Some("lo")), None);
        assert_eq!(choose(&l[3..], None), None);
    }

    fn facts() -> Facts {
        Facts {
            choice: Some(a("2a00:1::5")),
            family_permitted: true,
            listener_accepts_ipv6: true,
            ..Facts::default()
        }
    }

    /// The decision and its displayed state, in aMule-org's order.
    #[test]
    fn the_address_is_advertised_on_evidence_or_declaration() {
        let f = facts();
        assert_eq!((f.advertised(), f.state()), (None, State::Unverified));
        assert_eq!(f.usable_local(), Some(a("2a00:1::5")));
        let probing = Facts {
            server_probes: true,
            ..f.clone()
        };
        assert_eq!(probing.state(), State::WaitingForProbe);
        assert_eq!(probing.advertised(), None);
        assert_eq!(
            probing.for_server(),
            Some(a("2a00:1::5")),
            "the server tests it"
        );
        let verified = Facts {
            server_verified: true,
            ..probing.clone()
        };
        assert_eq!(verified.advertised(), Some(a("2a00:1::5")));
        assert_eq!(verified.state(), State::VerifiedByServer);
        let inbound = Facts {
            proved_by_inbound_hello: true,
            ..f.clone()
        };
        assert_eq!(inbound.state(), State::VerifiedByInboundConnection);
        let failed = Facts {
            server_probe_failed: true,
            ..inbound.clone()
        };
        assert_eq!(
            (failed.advertised(), failed.state()),
            (None, State::ProbeFailed)
        );
        let always = Facts {
            mode: Mode::Always,
            ..failed.clone()
        };
        assert_eq!(always.advertised(), Some(a("2a00:1::5")));
        assert_eq!(always.state(), State::AlwaysProbeFailed);
        let contradicted = Facts {
            contradicted: true,
            ..always.clone()
        };
        assert_eq!(contradicted.advertised(), None);
        assert_eq!(contradicted.state(), State::Contradicted);
        let never = Facts {
            mode: Mode::Never,
            ..verified.clone()
        };
        assert_eq!((never.advertised(), never.for_server()), (None, None));
        assert_eq!(never.state(), State::Never);
        for (f, s) in [
            (
                Facts {
                    choice: None,
                    ..always.clone()
                },
                State::NoGlobalIp,
            ),
            (
                Facts {
                    listener_accepts_ipv6: false,
                    ..always.clone()
                },
                State::ListenerIpv4Only,
            ),
            (
                Facts {
                    proxy_enabled: true,
                    ..always.clone()
                },
                State::ProxyEnabled,
            ),
            (
                Facts {
                    family_permitted: false,
                    ..always.clone()
                },
                State::Ipv4Only,
            ),
        ] {
            assert_eq!((f.advertised(), f.for_server(), f.state()), (None, None, s));
        }
        assert_eq!(State::Always as u8, 12);
    }

    #[test]
    fn an_inbound_hello_from_another_48_proves_us_for_a_day() {
        let mut p = ReachabilityProof::default();
        let ours = Some(a("2a00:1:2:3::5"));
        p.note_hello("2a00:1:2:9::1".parse().unwrap(), ours, 0);
        assert!(!p.is_proven(0), "our own /48");
        p.note_hello("10.0.0.1".parse().unwrap(), ours, 0);
        p.note_hello("2a00:9::1".parse().unwrap(), None, 0);
        assert!(!p.is_proven(0));
        p.note_hello("2a00:9::1".parse().unwrap(), ours, 1000);
        assert!(p.is_proven(1000));
        assert!(!p.is_proven(1000 + PROOF_LIFETIME_MS));
        p.clear();
        assert!(!p.is_proven(1000));
    }

    fn peer(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2a01, n, 0, 0, 0, 0, 0, 1))
    }

    /// `PublicIPv6CorroborationTest`'s core: three observers from distinct
    /// /48s that dialled us confirm our /64; claims for a /64 we do not
    /// hold, from three /32s, veto it, until a vote for ours suspends the
    /// veto; a renumber clears what was about the old prefix.
    #[test]
    fn peers_corroborate_and_contradict_our_prefix() {
        let ours = a("2a00:1:2:3::5");
        let mut c = Corroboration::default();
        c.set_local([ours, a("fe80::1"), a("2a00:1:2:3::ffff")], 0);
        // Not ours, but in our /64: neither vote nor contradiction.
        assert!(!c.add_claim(peer(1), a("2a00:1:2:3::77"), true, 0));
        // Ours, from a peer we dialled: not a vote.
        assert!(!c.add_claim(peer(1), ours, false, 0));
        // An IPv4 observer, or one in our /48: ignored.
        assert!(!c.add_claim("1.2.3.4".parse().unwrap(), ours, true, 0));
        assert!(!c.add_claim("2a00:1:2:9::1".parse().unwrap(), ours, true, 0));
        assert!(!c.add_claim(peer(1), ours, true, 0));
        // The same /48 again counts once.
        assert!(!c.add_claim(
            IpAddr::V6(Ipv6Addr::new(0x2a01, 1, 0, 7, 0, 0, 0, 1)),
            ours,
            true,
            0
        ));
        assert!(!c.add_claim(peer(2), ours, true, 0));
        assert!(!c.is_corroborated(ours, 0));
        assert!(
            c.add_claim(peer(3), a("2a00:1:2:3::ffff"), true, 0),
            "one /64"
        );
        assert!(c.is_corroborated(ours, 0));
        assert!(
            c.is_corroborated(ours, 10 * WINDOW_MS),
            "the verdict outlives the votes"
        );

        // Contradictions: three /32s seeing us in a foreign /64.
        let mut c = Corroboration::default();
        c.set_local([ours], 0);
        let nat = a("2a02:9:9:9::1");
        let from32 = |n: u16| IpAddr::V6(Ipv6Addr::new(0x2a03, n, 1, 0, 0, 0, 0, 1));
        c.add_claim(from32(1), nat, false, 0);
        c.add_claim(
            IpAddr::V6(Ipv6Addr::new(0x2a03, 1, 2, 0, 0, 0, 0, 1)),
            nat,
            false,
            0,
        );
        c.add_claim(from32(2), nat, false, 0);
        assert!(!c.is_vetoed(ours, 0), "two /32s only");
        c.add_claim(from32(3), nat, false, 0);
        assert!(c.is_vetoed(ours, 0));
        assert!(
            c.is_vetoed(ours, 2 * WINDOW_MS),
            "the veto outlives the claims"
        );
        assert!(!c.is_vetoed(ours, 2 * VETO_CEILING_MS));
        // A live vote for ours suspends it.
        c.add_claim(peer(1), ours, true, 10);
        assert!(!c.is_vetoed(ours, 10));
        assert!(c.is_vetoed(ours, 10 + 2 * WINDOW_MS));
        // Coming to hold the contradicting /64 ends it.
        c.set_local([ours, nat], 20);
        assert!(!c.is_vetoed(ours, 20));
        // A renumber drops the votes for the old /64.
        c.set_local([a("2a00:7::5")], 30);
        assert!(!c.is_corroborated(ours, 30));
        assert!(c.is_on_local_network(a("2a00:7::9")));
        assert!(!c.is_on_local_network(ours));
    }
}
