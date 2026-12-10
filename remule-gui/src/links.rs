// SPDX-License-Identifier: GPL-2.0-or-later
//! A shared file's ed2k link with this client as a source, or with its
//! AICH root, as `CamuleAppCommon::CreateED2kLink` writes them for the
//! shared files' "Copy eD2k link to clipboard (...)" entries.

use remule_ec::model::{ConnState, Hash};

/// What the links name this client by, read from the daemon at login.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// `YourHostname`; empty when none is set.
    pub hostname: String,
    /// The TCP port peers reach us on.
    pub port: u16,
    pub user_hash: Option<Hash>,
    /// Protocol obfuscation supported, asked for, required.
    pub crypt: (bool, bool, bool),
    /// The line's download capacity, KiB/s (`MaxGraphDownloadRate`), for
    /// the tray icon's bar.
    pub download_capacity: u32,
}

/// How the link names us as a source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// By our address (`theApp->GetID()`).
    Address,
    /// By `YourHostname`.
    Hostname,
}

/// One of the shared files' copy entries: a source or not, the crypt
/// options or not, the AICH root or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind {
    pub source: Option<Source>,
    pub crypt: bool,
    pub aich: bool,
}

impl Kind {
    pub const SOURCE: Kind = Kind {
        source: Some(Source::Address),
        crypt: false,
        aich: false,
    };
    pub const SOURCE_CRYPT: Kind = Kind {
        source: Some(Source::Address),
        crypt: true,
        aich: false,
    };
    pub const HOSTNAME: Kind = Kind {
        source: Some(Source::Hostname),
        crypt: false,
        aich: false,
    };
    pub const HOSTNAME_CRYPT: Kind = Kind {
        source: Some(Source::Hostname),
        crypt: true,
        aich: false,
    };
    pub const AICH: Kind = Kind {
        source: None,
        crypt: false,
        aich: true,
    };
    pub const AICH_SOURCE: Kind = Kind {
        source: Some(Source::Address),
        crypt: false,
        aich: true,
    };
}

/// `CreateMagnetLink` for a known file: its AICH root added when it has
/// one, as aMule adds it.
pub fn magnet(name: &str, hash: &Hash, size: u64, aich: &str) -> String {
    let mut m = remule_ec::model::magnet_link(name, hash, size);
    if !aich.is_empty() {
        m += &format!("&xt=urn:aich:{aich}");
    }
    m
}

/// The plain file link in what the daemon tells (`EC_TAG_PARTFILE_ED2K_LINK`):
/// amuled adds `|sources,IP:PORT|/` to it while we have a HighID
/// (`GetED2kLinkForEC`), where aMule's own copy and export entries give
/// it plain. A file name cannot hold `|`, so the first `|/` ends it.
pub fn plain(link: &str) -> &str {
    link.find("|/").map_or(link, |i| &link[..i + 2])
}

/// Whether others can reach us, so that we can name ourselves a source
/// (`!IsFirewalled()`): an eD2k HighID, or Kad connected and open.
pub fn reachable(conn: &ConnState) -> bool {
    (conn.ed2k_connected() && !conn.low_id()) || (conn.kad_connected() && !conn.kad_firewalled())
}

/// `CreateED2kLink`: `base` (the daemon's plain link, ending `|/`) with
/// `h=ROOT|` before its end when asked and the file has a root, then
/// `|sources,WHO:PORT[:CRYPT[:HASH]]|/` when asked and we are reachable
/// (left off otherwise, as aMule leaves it off).
pub fn link(base: &str, aich: &str, kind: Kind, id: &Identity, conn: &ConnState) -> String {
    let base = plain(base);
    let mut url = base.strip_suffix('/').unwrap_or(base).to_owned();
    if kind.aich && !aich.is_empty() {
        url += &format!("h={aich}|");
    }
    url.push('/');
    let Some(source) = kind.source else {
        return url;
    };
    if !reachable(conn) {
        return url;
    }
    url += "|sources,";
    match source {
        Source::Hostname => url += &id.hostname,
        // The ID's low byte first: its address as it is on the wire.
        Source::Address => {
            url += &std::net::Ipv4Addr::from(conn.client_id.to_le_bytes()).to_string()
        }
    }
    url += &format!(":{}", id.port);
    if kind.crypt {
        let (supported, requested, required) = id.crypt;
        let byte = u8::from(required) << 2
            | u8::from(requested) << 1
            | u8::from(supported)
            | if supported { 0x80 } else { 0 };
        url += &format!(":{byte}");
        if byte & 0x80 != 0 {
            if let Some(h) = &id.user_hash {
                url += ":";
                url += &remule_ec::model::hash_hex(h).to_uppercase();
            }
        }
    }
    url + "|/"
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "ed2k://|file|a b.iso|1000|0123456789ABCDEF0123456789ABCDEF|/";

    fn high() -> ConnState {
        ConnState {
            bits: 0x01,
            ed2k_id: u32::from_le_bytes([192, 0, 2, 7]),
            client_id: u32::from_le_bytes([192, 0, 2, 7]),
            ..Default::default()
        }
    }

    fn me() -> Identity {
        Identity {
            hostname: "me.example.org".into(),
            port: 4662,
            user_hash: Some([0xab; 16]),
            crypt: (true, true, false),
            download_capacity: 0,
        }
    }

    /// Our address and port after the link, as eMule reads a source.
    #[test]
    fn a_source_link_names_our_address() {
        assert_eq!(
            link(BASE, "", Kind::SOURCE, &me(), &high()),
            format!("{BASE}|sources,192.0.2.7:4662|/")
        );
    }

    /// The crypt options as a byte (0x80 when supported, then required,
    /// asked for, supported), and our user hash when supported.
    #[test]
    fn the_crypt_options_follow_the_port() {
        assert_eq!(
            link(BASE, "", Kind::SOURCE_CRYPT, &me(), &high()),
            format!("{BASE}|sources,192.0.2.7:4662:131:{}|/", "AB".repeat(16))
        );
        let plain = Identity {
            crypt: (false, false, false),
            ..me()
        };
        assert_eq!(
            link(BASE, "", Kind::SOURCE_CRYPT, &plain, &high()),
            format!("{BASE}|sources,192.0.2.7:4662:0|/")
        );
    }

    /// By our host name instead of our address.
    #[test]
    fn a_hostname_link_names_our_host() {
        assert_eq!(
            link(BASE, "", Kind::HOSTNAME, &me(), &high()),
            format!("{BASE}|sources,me.example.org:4662|/")
        );
        assert_eq!(
            link(BASE, "", Kind::HOSTNAME_CRYPT, &me(), &high()),
            format!(
                "{BASE}|sources,me.example.org:4662:131:{}|/",
                "AB".repeat(16)
            )
        );
    }

    /// The AICH root before the link's end; none without one.
    #[test]
    fn an_aich_link_carries_the_root() {
        assert_eq!(
            link(BASE, "ROOT32", Kind::AICH, &me(), &high()),
            BASE.replace("|/", "|h=ROOT32|/")
        );
        assert_eq!(link(BASE, "", Kind::AICH, &me(), &high()), BASE);
        assert_eq!(
            link(BASE, "ROOT32", Kind::AICH_SOURCE, &me(), &high()),
            BASE.replace("|/", "|h=ROOT32|/|sources,192.0.2.7:4662|/")
        );
        assert!(magnet("a", &[1; 16], 5, "ROOT32").ends_with("&xl=5&xt=urn:aich:ROOT32"));
        assert!(magnet("a", &[1; 16], 5, "").ends_with("&xl=5"));
    }

    /// amuled's link carries our source already: it is built on the plain
    /// one, never twice, and the AICH root goes before it.
    #[test]
    fn the_daemons_own_source_is_dropped() {
        let told = format!("{BASE}|sources,192.0.2.7:4662|/");
        assert_eq!(plain(&told), BASE);
        assert_eq!(plain(BASE), BASE);
        assert_eq!(
            link(&told, "", Kind::SOURCE, &me(), &high()),
            format!("{BASE}|sources,192.0.2.7:4662|/")
        );
        assert_eq!(
            link(&told, "R", Kind::AICH, &me(), &high()),
            BASE.replace("|/", "|h=R|/")
        );
    }

    /// Unreachable (a LowID, no Kad), the source is left off.
    #[test]
    fn a_firewalled_client_names_no_source() {
        let mut low = high();
        low.ed2k_id = 42;
        assert_eq!(link(BASE, "", Kind::SOURCE, &me(), &low), BASE);
        // Kad open makes up for the LowID.
        low.bits |= 0x04;
        assert!(reachable(&low));
    }
}
