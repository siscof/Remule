// SPDX-License-Identifier: GPL-2.0-or-later
//! The obfuscation preferences (`/Obfuscation/IsClientCryptLayerSupported`,
//! `IsCryptLayerRequested` and `IsClientCryptLayerRequired`) and what
//! aMule decides with them.
//!
//! As aMule reads them, a request counts only when obfuscation is
//! supported, and a requirement only when it is requested
//! (`thePrefs::IsClientCryptLayerRequested`, `…Required`).

use ed2k_peer::hello::{CryptSettings, MiscOptions2};
use ed2k_peer::Hello;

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
