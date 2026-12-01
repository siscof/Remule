// SPDX-License-Identifier: GPL-2.0-or-later
//! Which client software a peer runs, and its version, as aMule tells them
//! from the hello (`CUpDownClient::ReGetClientSoft`, `GetHashType`,
//! `GetSoftName`, `FormatClientVersion`, `FormatClientSoftware`).
//!
//! Not told apart here: MLdonkey and eDonkey Hybrid by the four bytes some
//! of them put after the hello (`m_bIsML`, `m_bIsHybrid`), which the hello
//! parser does not keep; and the eMule version byte of `OP_EMULEINFO`,
//! which remule does not read (peers that send `CT_EMULE_VERSION`, as every
//! current client does, are told apart all the same).

use crate::hello::Hello;

/// `SO_*` codes (`enum EClientSoftware`).
pub mod so {
    pub const EMULE: u8 = 0;
    pub const CDONKEY: u8 = 1;
    pub const LXMULE: u8 = 2;
    pub const AMULE: u8 = 3;
    pub const SHAREAZA: u8 = 4;
    pub const EMULEPLUS: u8 = 5;
    pub const HYDRANODE: u8 = 6;
    pub const NEW2_MLDONKEY: u8 = 0x0a;
    pub const LPHANT: u8 = 0x14;
    pub const NEW2_SHAREAZA: u8 = 0x28;
    pub const EDONKEYHYBRID: u8 = 0x32;
    pub const EDONKEY: u8 = 0x33;
    pub const MLDONKEY: u8 = 0x34;
    pub const OLDEMULE: u8 = 0x35;
    pub const UNKNOWN: u8 = 0x36;
    pub const NEW_SHAREAZA: u8 = 0x44;
    pub const NEW_MLDONKEY: u8 = 0x98;
    pub const COMPAT_UNK: u8 = 0xFF;
}

/// What a peer runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Software {
    /// `m_clientSoft`: an `SO_*` code.
    pub soft: u8,
    /// `m_clientSoftString`: its name, or its mod's.
    pub name: String,
    /// `m_clientVerString`: its version, as shown (`v2.3.3`, `v0.50a`).
    pub version: String,
    /// `m_fullClientVerString`: name, mod and version together.
    pub full: String,
    /// `m_nClientVersion` as `ReGetClientSoft` leaves it
    /// (`MAKE_CLIENT_VERSION`, eDonkey's scaled): what the statistics key a
    /// version by.
    pub version_id: u32,
}

/// `MAKE_CLIENT_VERSION`.
pub const fn make_client_version(major: u32, minor: u32, update: u32) -> u32 {
    major * 100 * 10 * 100 + minor * 100 * 10 + update * 100
}

/// `GetSoftName`.
pub fn soft_name(soft: u8) -> &'static str {
    match soft {
        so::OLDEMULE | so::EMULE => "eMule",
        so::CDONKEY => "cDonkey",
        so::LXMULE => "(l/x)Mule",
        so::AMULE => "aMule",
        so::SHAREAZA | so::NEW_SHAREAZA | so::NEW2_SHAREAZA => "Shareaza",
        so::EMULEPLUS => "eMule+",
        so::HYDRANODE => "HydraNode",
        so::MLDONKEY => "Old MLDonkey",
        so::NEW_MLDONKEY | so::NEW2_MLDONKEY => "New MLDonkey",
        so::LPHANT => "lphant",
        so::EDONKEYHYBRID => "eDonkeyHybrid",
        so::EDONKEY => "eDonkey",
        so::UNKNOWN => "Unknown",
        so::COMPAT_UNK => "eMule Compatible",
        _ => "",
    }
}

/// `GetSoftName(ident, modVersion)`: a mod's name stands for anything but
/// eMule.
fn soft_name_with_mod(soft: u8, mod_version: &str) -> String {
    if soft != so::EMULE && soft != so::OLDEMULE && !mod_version.is_empty() {
        mod_version.to_owned()
    } else {
        soft_name(soft).to_owned()
    }
}

/// `FormatClientVersion`.
pub fn format_version(soft: u8, major: u32, minor: u32, update: u32) -> String {
    let letter = |n: u32| char::from_u32('a' as u32 + n).unwrap_or('?');
    match soft {
        so::AMULE
        | so::LXMULE
        | so::HYDRANODE
        | so::MLDONKEY
        | so::NEW_MLDONKEY
        | so::NEW2_MLDONKEY => format!("v{major}.{minor}.{update}"),
        so::EDONKEYHYBRID if update == 0 => format!("v{major}.{minor}"),
        so::EDONKEYHYBRID => format!("v{major}.{minor}.{update}"),
        so::LPHANT => format!(" v{}.{minor:02}{}", major.wrapping_sub(1), letter(update)),
        so::EMULEPLUS => {
            let mut out = format!("v{major}");
            if minor != 0 {
                out += &format!(".{minor}");
            }
            if update != 0 {
                out.push(letter(update - 1));
            }
            out
        }
        _ => format!("v{major}.{minor}{}", letter(update)),
    }
}

/// `FormatClientSoftware`: the name, the mod (unless the name is it or
/// already names it), then the version.
pub fn format_software(name: &str, mod_version: &str, version: &str) -> String {
    let mut label = name.to_owned();
    if !mod_version.is_empty()
        && name != mod_version
        && !(name.starts_with(&format!("{mod_version} (")) && name.ends_with(')'))
    {
        label += &format!(" ({mod_version})");
    }
    if !version.is_empty() {
        if !label.is_empty() {
            label.push(' ');
        }
        label += version;
    }
    label
}

/// `GetHashType`: what the user hash's marker bytes say.
fn hash_type(hash: &[u8; 16]) -> u8 {
    match (hash[5], hash[14]) {
        (13, 110) => so::OLDEMULE,
        (14, 111) => so::EMULE,
        (b'M', b'L') => so::MLDONKEY,
        _ => so::UNKNOWN,
    }
}

/// `ReGetClientSoft`, from a peer's hello.
pub fn identify(hello: &Hello) -> Software {
    let name = hello.name.as_deref().unwrap_or("");
    let mod_version = hello.mod_version.as_deref().unwrap_or("");
    if name.is_empty() {
        return Software {
            soft: so::UNKNOWN,
            name: "Unknown".into(),
            version: "Unknown".into(),
            full: "Unknown".into(),
            version_id: 0,
        };
    }
    // CT_EMULE_VERSION: the compatible client in the top byte, the version
    // below; m_byEmuleVersion 0x99 then.
    let (compatible, emule_version, client_version) = match hello.emule_version {
        Some(v) => ((v >> 24) as u8, 0x99u8, v & 0x00FF_FFFF),
        None => (0, 0, hello.version.unwrap_or(0)),
    };
    let (soft, soft_string, version, version_id) = if hash_type(&hello.user_hash.0) == so::EMULE {
        let mut soft = compatible;
        let mut soft_string = soft_name_with_mod(soft, mod_version);
        let lower_mod = mod_version.to_lowercase();
        if soft == so::EMULE && (lower_mod.contains("xmule") || name.contains("xmule.")) {
            soft = so::LXMULE;
            soft_string = if mod_version.is_empty() {
                "xMule (Fake eMule)".into()
            } else {
                format!("{mod_version} (Fake eMule)")
            };
        }
        if soft_string.is_empty() {
            if compatible != 0 {
                soft = so::COMPAT_UNK;
                soft_string = format!("{}({compatible:#x})", soft_name(soft));
            } else {
                soft = so::EMULE;
                soft_string = "eMule".into();
            }
        }
        let (version, version_id) = if emule_version == 0 {
            (String::new(), make_client_version(0, 0, 0))
        } else if emule_version != 0x99 {
            let min = u32::from(emule_version >> 4) * 10 + u32::from(emule_version & 0x0f);
            let v = match soft {
                so::AMULE => format!("1.x (based on eMule v0.{min})"),
                so::LPHANT => "< v0.05".into(),
                _ => format!("v0.{min}"),
            };
            (v, make_client_version(0, min, 0))
        } else {
            let major = (client_version >> 17) & 0x7f;
            let minor = (client_version >> 10) & 0x7f;
            let update = (client_version >> 7) & 0x07;
            (
                format_version(soft, major, minor, update),
                make_client_version(major, minor, update),
            )
        };
        (soft, soft_string, version, version_id)
    } else if hash_type(&hello.user_hash.0) == so::MLDONKEY {
        (
            so::MLDONKEY,
            soft_name(so::MLDONKEY).to_owned(),
            format!("v0.{client_version}"),
            make_client_version(0, client_version, 0),
        )
    } else if hash_type(&hello.user_hash.0) == so::OLDEMULE {
        (
            so::OLDEMULE,
            soft_name(so::OLDEMULE).to_owned(),
            format!("v0.{client_version}"),
            make_client_version(0, client_version, 0),
        )
    } else {
        let v = client_version.wrapping_mul(10);
        (
            so::EDONKEY,
            soft_name(so::EDONKEY).to_owned(),
            format!("v{}.{}", v / 100_000, (v / 1000) % 100),
            v,
        )
    };
    let full = format_software(&soft_string, mod_version, &version);
    Software {
        soft,
        name: soft_string,
        version,
        full,
        version_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hello::ed2k_version;
    use ed2k_types::Md4Hash;

    /// A hash with eMule's marker bytes (what eMule and aMule make).
    fn emule_hash() -> Md4Hash {
        let mut h = [7u8; 16];
        h[5] = 14;
        h[14] = 111;
        Md4Hash(h)
    }

    #[test]
    fn clients_are_told_apart_as_amule_tells_them() {
        // aMule 2.3.3 (CT_EMULE_VERSION with SO_AMULE on top).
        let mut h = Hello::amule(emule_hash(), 0x0100_000A, 4662, "peer");
        h.emule_version = Some((u32::from(so::AMULE) << 24) | ed2k_version(2, 3, 3));
        let s = identify(&h);
        assert_eq!(
            (s.soft, s.name.as_str(), s.version.as_str()),
            (so::AMULE, "aMule", "v2.3.3")
        );
        assert_eq!(s.full, "aMule v2.3.3");
        assert_eq!(s.version_id, make_client_version(2, 3, 3));
        // eMule 0.50a: the update as a letter.
        h.emule_version = Some(ed2k_version(0, 50, 0));
        let s = identify(&h);
        assert_eq!((s.soft, s.full.as_str()), (so::EMULE, "eMule v0.50a"));
        // A mod: its name on top of eMule's, eMule kept as the name.
        h.mod_version = Some("MorphXT v12.7".into());
        assert_eq!(identify(&h).full, "eMule (MorphXT v12.7) v0.50a");
        // An unknown compatible client.
        h.mod_version = None;
        h.emule_version = Some((0x77 << 24) | ed2k_version(1, 0, 0));
        let s = identify(&h);
        assert_eq!(
            (s.soft, s.name.as_str()),
            (so::COMPAT_UNK, "eMule Compatible(0x77)")
        );
        // An xMule passing itself off as eMule.
        h.emule_version = Some(ed2k_version(0, 50, 0));
        h.name = Some("me xmule.sf.net".into());
        assert_eq!(identify(&h).name, "xMule (Fake eMule)");
        // No eMule marker in the hash: eDonkey, its version scaled.
        let mut d = Hello::amule(Md4Hash([1; 16]), 0x0100_000A, 4662, "old");
        d.emule_version = None;
        d.version = Some(10_502);
        let s = identify(&d);
        assert_eq!((s.soft, s.version.as_str()), (so::EDONKEY, "v1.5"));
        // No name: unknown.
        d.name = None;
        assert_eq!(identify(&d).soft, so::UNKNOWN);
    }

    #[test]
    fn versions_are_written_as_each_client_writes_them() {
        assert_eq!(format_version(so::AMULE, 2, 3, 3), "v2.3.3");
        assert_eq!(format_version(so::EMULE, 0, 50, 0), "v0.50a");
        assert_eq!(format_version(so::EMULEPLUS, 1, 0, 2), "v1b");
        assert_eq!(format_version(so::EMULEPLUS, 1, 2, 0), "v1.2");
        assert_eq!(format_version(so::EDONKEYHYBRID, 50, 1, 0), "v50.1");
        assert_eq!(format_version(so::LPHANT, 1, 5, 2), " v0.05c");
        assert_eq!(format_software("aMule", "", "v2.3.3"), "aMule v2.3.3");
        assert_eq!(
            format_software("xMule (Fake eMule)", "xMule", "v0.50a"),
            "xMule (Fake eMule) v0.50a"
        );
    }
}
