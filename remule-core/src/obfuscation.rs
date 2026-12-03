// SPDX-License-Identifier: GPL-2.0-or-later
//! The obfuscation preferences (`/Obfuscation/IsClientCryptLayerSupported`,
//! `IsCryptLayerRequested` and `IsClientCryptLayerRequired`) and what
//! aMule decides with them.
//!
//! As aMule reads them, a request counts only when obfuscation is
//! supported, and a requirement only when it is requested
//! (`thePrefs::IsClientCryptLayerRequested`, `…Required`).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use ed2k_peer::hello::{CryptSettings, MiscOptions2};
use ed2k_peer::Hello;

/// Where a plain connection is let in even when obfuscation is required
/// (`MustRefusePlainConnection` with `isTestConnection`): the server we
/// are logging into (`AwaitingTestFromIP`) and the Kad nodes asked to
/// check our port (`IsKadFirewallCheckIP`), each until a Unix time.
pub type TestIps = Arc<Mutex<HashMap<Ipv4Addr, u64>>>;

/// Whether `ip` may connect to test us at `now` (Unix seconds).
pub fn is_test_ip(ips: &TestIps, ip: Ipv4Addr, now: u64) -> bool {
    let mut ips = ips.lock().unwrap_or_else(|e| e.into_inner());
    ips.retain(|_, until| *until > now);
    ips.contains_key(&ip)
}

/// `ip` may test us until `until` (Unix seconds).
pub fn add_test_ip(ips: &TestIps, ip: Ipv4Addr, until: u64) {
    let mut ips = ips.lock().unwrap_or_else(|e| e.into_inner());
    let e = ips.entry(ip).or_insert(until);
    *e = (*e).max(until);
}

/// Connect options as servers, Kad and source exchange carry them
/// (`SetConnectOptions`, `GetMyConnectOptions`).
pub mod bits {
    pub const SUPPORTED: u8 = 0x01;
    pub const REQUESTED: u8 = 0x02;
    pub const REQUIRED: u8 = 0x04;
}

/// The three preferences, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Obfuscation {
    pub supported: bool,
    pub requested: bool,
    pub required: bool,
}

impl Default for Obfuscation {
    /// aMule's defaults: supported and requested, not required.
    fn default() -> Self {
        Obfuscation {
            supported: true,
            requested: true,
            required: false,
        }
    }
}

impl Obfuscation {
    /// `IsClientCryptLayerSupported`
    pub fn supported(&self) -> bool {
        self.supported
    }

    /// `IsClientCryptLayerRequested`: only when supported.
    pub fn requested(&self) -> bool {
        self.supported() && self.requested
    }

    /// `IsClientCryptLayerRequired`: only when requested.
    pub fn required(&self) -> bool {
        self.requested() && self.required
    }

    /// The bits of our hello (`CT_EMULE_MISCOPTIONS2`).
    pub fn hello(&self) -> CryptSettings {
        CryptSettings {
            supported: self.supported(),
            requested: self.requested(),
            required: self.required(),
        }
    }

    /// Our hello's bits set to these, the rest of it kept.
    pub fn apply(&self, ours: &mut Hello) {
        let c = self.hello();
        let m = ours
            .misc2
            .get_or_insert_with(|| MiscOptions2::amule(0, CryptSettings::default()));
        m.supports_crypt = c.supported;
        m.requests_crypt = c.requested;
        m.requires_crypt = c.required;
    }

    /// `GetMyConnectOptions(true, false)`: the connect options we
    /// publish and send.
    pub fn connect_options(&self) -> u8 {
        let bit = |on: bool, b: u8| if on { b } else { 0 };
        bit(self.supported(), bits::SUPPORTED)
            | bit(self.requested(), bits::REQUESTED)
            | bit(self.required(), bits::REQUIRED)
    }

    /// `WantsStreamObfuscation` and `ShouldReceiveCryptUDPPackets`: talk
    /// to a peer with these connect options obfuscated (its user hash
    /// known): both support it and either asks.
    pub fn obfuscate_to(&self, theirs: u8) -> bool {
        self.supported()
            && theirs & bits::SUPPORTED != 0
            && (theirs & bits::REQUESTED != 0 || self.requested())
    }

    /// The same for a peer whose hello we have.
    pub fn obfuscate_to_peer(&self, supports: bool, requests: bool) -> bool {
        self.supported() && supports && (requests || self.requested())
    }

    /// How a connection to us starts: not supported, an obfuscated one is
    /// not even recognised (`ECS_NONE`); required, a plain one is refused
    /// unless it may be a `test` (`MustRefusePlainConnection`).
    pub fn incoming(
        &self,
        own_hash: ed2k_types::Md4Hash,
        max_padding: u8,
        test: bool,
    ) -> remule_net::conn::Handshake {
        if !self.supported() {
            return remule_net::conn::Handshake::Plain;
        }
        remule_net::conn::Handshake::Incoming {
            own_hash,
            max_padding,
            require: self.required() && !test,
        }
    }

    /// `CheckContactPreconditions`, `IsRedialAllowed`: a peer we cannot
    /// talk to, it requiring obfuscation we do not support or we requiring
    /// it and it not supporting it.
    pub fn refuses_peer(&self, supports: bool, requires: bool) -> bool {
        (requires && !self.supported()) || (self.required() && !supports)
    }

    /// The source filter of `CheckAndAddSource`: as
    /// [`Obfuscation::refuses_peer`], a source without a user hash
    /// counting as one that cannot obfuscate.
    pub fn refuses_source(&self, theirs: u8, has_hash: bool) -> bool {
        let requires = theirs & bits::REQUIRED != 0;
        let supports = theirs & bits::SUPPORTED != 0;
        (requires && (!self.supported() || !has_hash))
            || (self.required() && (!supports || !has_hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(supported: bool, requested: bool, required: bool) -> Obfuscation {
        Obfuscation {
            supported,
            requested,
            required,
        }
    }

    #[test]
    fn each_counts_only_with_the_one_before() {
        assert_eq!(Obfuscation::default().connect_options(), 0x03);
        assert_eq!(o(true, true, true).connect_options(), 0x07);
        assert_eq!(o(false, true, true).connect_options(), 0);
        assert_eq!(o(true, false, true).connect_options(), 0x01);
        assert!(!o(true, false, true).required());
        let h = o(false, true, true).hello();
        assert!(!h.supported && !h.requested && !h.required);
    }

    #[test]
    fn obfuscated_when_both_support_it_and_one_asks() {
        let def = Obfuscation::default();
        assert!(def.obfuscate_to(bits::SUPPORTED));
        assert!(!def.obfuscate_to(0));
        let shy = o(true, false, false);
        assert!(!shy.obfuscate_to(bits::SUPPORTED));
        assert!(shy.obfuscate_to(bits::SUPPORTED | bits::REQUESTED));
        assert!(!o(false, true, false).obfuscate_to(0x07));
        assert!(shy.obfuscate_to_peer(true, true));
        assert!(!shy.obfuscate_to_peer(true, false));
    }

    #[test]
    fn plain_connections_are_refused_when_required_but_from_testers() {
        use remule_net::conn::Handshake;
        let us = ed2k_types::Md4Hash([1; 16]);
        let require = |o: Obfuscation, test| match o.incoming(us, 8, test) {
            Handshake::Incoming { require, .. } => Some(require),
            _ => None,
        };
        assert_eq!(require(Obfuscation::default(), false), Some(false));
        assert_eq!(require(o(true, true, true), false), Some(true));
        assert_eq!(require(o(true, true, true), true), Some(false), "a test");
        assert_eq!(require(o(false, true, true), false), None, "plain only");

        let ips = TestIps::default();
        let server = Ipv4Addr::new(1, 2, 3, 4);
        add_test_ip(&ips, server, 100);
        assert!(is_test_ip(&ips, server, 99));
        assert!(!is_test_ip(&ips, Ipv4Addr::new(1, 2, 3, 5), 99));
        assert!(!is_test_ip(&ips, server, 100), "lapsed");
        assert!(ips.lock().unwrap().is_empty(), "and forgotten");
    }

    #[test]
    fn incompatible_peers_and_sources_are_refused() {
        let off = o(false, false, false);
        assert!(off.refuses_peer(true, true));
        assert!(!off.refuses_peer(true, false));
        let strict = o(true, true, true);
        assert!(strict.refuses_peer(false, false));
        assert!(!strict.refuses_peer(true, false));
        assert!(!Obfuscation::default().refuses_peer(false, false));
        // A source that requires it, without its user hash.
        assert!(Obfuscation::default().refuses_source(0x07, false));
        assert!(!Obfuscation::default().refuses_source(0x07, true));
        assert!(strict.refuses_source(0, true));
        assert!(strict.refuses_source(0x01, false));
        assert!(!strict.refuses_source(0x01, true));
    }
}
