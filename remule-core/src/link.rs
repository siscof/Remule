// SPDX-License-Identifier: GPL-2.0-or-later
//! ed2k file links (`CED2KFileLink`, ED2KLink.cpp):
//!
//! ```text
//! ed2k://|file|NAME|SIZE|HASH|[h=AICH|][p=PARTHASH:...|][/|sources,IP:PORT,...|]/
//! ```
//!
//! The name is URL-encoded (`%20` and friends); optional fields after the
//! hash may come in any order and unknown ones are skipped.

use std::net::SocketAddrV4;

use ed2k_types::ed2k::MAX_FILE_SIZE;
use ed2k_types::{AichHash, Md4Hash};

/// A parsed file link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLink {
    pub name: String,
    pub size: u64,
    pub hash: Md4Hash,
    pub aich: Option<AichHash>,
    /// Sources given with the link (`|sources,IP:PORT,...|`).
    pub sources: Vec<SocketAddrV4>,
    /// The part hashes given with it (`p=HASH:HASH...`), not checked
    /// here: the download checks them against the file hash.
    pub part_hashes: Vec<Md4Hash>,
}

/// `%XX` decoding, as `UnescapeHTML` (bytes, then UTF-8, Latin-1 if not).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out.clone()).unwrap_or_else(|_| out.iter().map(|&c| char::from(c)).collect())
}

/// Any `ed2k://` link (`CED2KLink::CreateLinkFromUrl`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    File(FileLink),
    /// `ed2k://|server|IP|PORT|/`; a host name reads as `0.0.0.0`, as
    /// `StringIPtoUint32` reads it.
    Server(SocketAddrV4),
    /// `ed2k://|serverlist|URL|/`: a server list to fetch.
    ServerList(String),
}

/// `CED2KLink::CreateLinkFromUrl`: [`parse_link`], and once more with its
/// `%7C`s made `|` when it fails as given (aMule-org #876): Chromium will
/// not hand over an ed2k:// URL with a literal `|`, so links are published
/// with the delimiters encoded. A link that parses as given is never
/// touched, so a `%7C` that spells a `|` inside a name stays in the name.
pub fn parse_any(link: &str) -> Result<Link, String> {
    parse_link(link).or_else(|e| {
        let restored = restore_encoded_pipes(link);
        if restored == link {
            Err(e)
        } else {
            parse_link(&restored)
        }
    })
}

/// `RestoreEncodedPipes`: `%7C` and `%7c` made `|`.
pub fn restore_encoded_pipes(link: &str) -> String {
    link.replace("%7C", "|").replace("%7c", "|")
}

/// `CED2KLink::ParseLink`: a file, server or server-list link, its kind in
/// any case.
pub fn parse_link(link: &str) -> Result<Link, String> {
    let t = link.trim();
    let kind = t
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("ed2k://|"))
        .and_then(|_| t[8..].split('|').next())
        .filter(|_| t.ends_with('/'))
        .ok_or_else(|| "Not a valid ed2k-URI".to_owned())?
        .to_ascii_lowercase();
    let body = &t[8 + kind.len()..];
    match kind.as_str() {
        "file" => parse(t).map(Link::File),
        // ed2k://|server|([^|]+)|([0-9]+)|/
        "server" => {
            let bad = || "Not a valid server link.".to_owned();
            let mut f = body.strip_prefix('|').ok_or_else(bad)?.split('|');
            let (ip, port, end) = (
                f.next().ok_or_else(bad)?,
                f.next().ok_or_else(bad)?,
                f.next(),
            );
            if ip.is_empty()
                || port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || !end.is_some_and(|e| e.starts_with('/'))
            {
                return Err(bad());
            }
            let port: u64 = port.parse().unwrap_or(u64::MAX);
            if port == 0 || port > 0xFFFF {
                return Err("Bad port number".to_owned());
            }
            let ip = unescape(ip)
                .parse()
                .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
            Ok(Link::Server(SocketAddrV4::new(ip, port as u16)))
        }
        // ed2k://|serverlist|(.*)|/
        "serverlist" => {
            let inner = body
                .strip_prefix('|')
                .and_then(|b| b.rfind("|/").map(|i| &b[..i]))
                .ok_or_else(|| "Not a valid server-list link.".to_owned())?;
            let address = unescape(inner);
            if address.chars().any(|c| c < ' ' || c == '\u{7f}') {
                return Err("Control character in server-list address.".to_owned());
            }
            Ok(Link::ServerList(address))
        }
        _ => Err("Not a valid ed2k-URI".to_owned()),
    }
}

/// Parse an `ed2k://|file|...` link.
pub fn parse(link: &str) -> Result<FileLink, String> {
    let bad = |why: &str| format!("{link:?}: {why}");
    // The scheme in any case, as aMule takes it.
    let link_t = link.trim();
    let rest = link_t
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("ed2k://"))
        .map(|_| &link_t[7..])
        .ok_or_else(|| bad("not an ed2k:// link"))?;
    let fields: Vec<&str> = rest.split('|').collect();
    if fields.len() < 5 || !fields[0].is_empty() || !fields[1].eq_ignore_ascii_case("file") {
        return Err(bad("not a file link (ed2k://|file|NAME|SIZE|HASH|/)"));
    }
    let name = unescape(fields[2]);
    if name.is_empty() {
        return Err(bad("empty name"));
    }
    let size: u64 = fields[3].parse().map_err(|_| bad("bad size"))?;
    if size == 0 || size > MAX_FILE_SIZE {
        return Err(bad("size out of range"));
    }
    let hash: Md4Hash = fields[4].parse().map_err(|_| bad("bad hash"))?;
    let mut aich = None;
    let mut sources = Vec::new();
    let mut part_hashes = Vec::new();
    for f in &fields[5..] {
        if let Some(list) = f.strip_prefix("p=") {
            part_hashes = list
                .split(':')
                .map(|h| h.trim().parse::<Md4Hash>())
                .collect::<Result<_, _>>()
                .map_err(|_| bad("Invalid hash in part-hashes list"))?;
        } else if let Some(h) = f.strip_prefix("h=") {
            aich = Some(h.parse().map_err(|_| bad("bad AICH hash"))?);
        } else if let Some(list) = f.strip_prefix("sources,") {
            sources.extend(
                list.split(',')
                    .filter_map(|s| s.parse::<SocketAddrV4>().ok()),
            );
        }
    }
    Ok(FileLink {
        name,
        size,
        hash,
        aich,
        sources,
        part_hashes,
    })
}

/// `IsMagnet`: `magnet:`, in any case.
pub fn is_magnet(uri: &str) -> bool {
    uri.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("magnet:"))
}

/// The value with its `%XX` escapes of ASCII characters decoded
/// (`DecodeAsciiEscapes`); anything else is left as it is.
fn decode_ascii_escapes(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && b.len() - i > 2 {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                if h < 8 {
                    out.push(h * 16 + l);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn starts_with_no_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// `CMagnetED2KConverter`: the ed2k link a magnet stands for, when it
/// carries an ed2k hash (`xt=urn:ed2k:` or `urn:ed2khash:`) and a size
/// (`xl`). The name (`dn`, kept escaped for the link parser) defaults to
/// `FileName.ext`; a well-formed `urn:aich:` becomes `h=`.
pub fn magnet_to_ed2k(uri: &str) -> Option<String> {
    if !is_magnet(uri) {
        return None;
    }
    let query = uri.find('?').map_or("", |i| &uri[i + 1..]);
    let fields: Vec<(&str, &str)> = query.split('&').filter_map(|f| f.split_once('=')).collect();
    let get = |name: &str| fields.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);
    let xts: Vec<String> = fields
        .iter()
        .filter(|(k, _)| *k == "xt")
        .map(|(_, v)| decode_ascii_escapes(v))
        .collect();
    let has_urn = xts
        .iter()
        .any(|u| starts_with_no_case(u, "urn:ed2k:") || starts_with_no_case(u, "urn:ed2khash:"));
    let len = decode_ascii_escapes(get("xl")?);
    if !has_urn {
        return None;
    }
    let dn = get("dn").unwrap_or("FileName.ext");
    if dn.contains('|') {
        return None;
    }
    let mut hash = None;
    let mut aich = None;
    for u in &xts {
        if hash.is_none() && starts_with_no_case(u, "urn:ed2k:") {
            hash = Some(&u[9..]);
        } else if hash.is_none() && starts_with_no_case(u, "urn:ed2khash:") {
            hash = Some(&u[13..]);
        } else if aich.is_none() && starts_with_no_case(u, "urn:aich:") {
            aich = Some(u[9..].to_ascii_uppercase());
        }
    }
    let mut link = format!("ed2k://|file|{dn}|{len}|{}|", hash?);
    if let Some(a) = aich.filter(|a| {
        a.len() == 32
            && a.bytes()
                .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))
    }) {
        link += &format!("h={a}|");
    }
    link.push('/');
    Some(link)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_scheme_is_read_in_any_case() {
        let h = "3f1c2a9d8e7b6a5f4e3d2c1b0a998866";
        let l = super::parse(&format!("ED2K://|FILE|x.bin|5|{h}|/")).unwrap();
        assert_eq!((l.name.as_str(), l.size), ("x.bin", 5));
        assert!(super::parse("ED2:/|file|x|5|y|/").is_err());
    }

    #[test]
    fn magnets_with_an_ed2k_hash_become_ed2k_links() {
        use super::magnet_to_ed2k as m;
        let h = "3f1c2a9d8e7b6a5f4e3d2c1b0a998877";
        assert_eq!(
            m(&format!(
                "magnet:?xt=urn:ed2k:{h}&xl=1048576&dn=some%20file.bin"
            ))
            .as_deref(),
            Some(format!("ed2k://|file|some%20file.bin|1048576|{h}|/").as_str())
        );
        // Escaped, the other urn, no name, an AICH root in lower case.
        let aich = "abcdefghijklmnopqrstuvwxyz234567";
        assert_eq!(
            m(&format!(
                "MAGNET:?xt=urn%3Aed2khash%3A{h}&xl=5&xt=urn:aich:{aich}"
            ))
            .as_deref(),
            Some(
                format!(
                    "ed2k://|file|FileName.ext|5|{h}|h={}|/",
                    aich.to_uppercase()
                )
                .as_str()
            )
        );
        // No size, no ed2k hash, a pipe in the name, not a magnet: none.
        for bad in [
            format!("magnet:?xt=urn:ed2k:{h}"),
            "magnet:?xt=urn:btih:abc&xl=5".to_owned(),
            format!("magnet:?xt=urn:ed2k:{h}&xl=5&dn=a|b"),
            "ed2k://|file|x|1|y|/".to_owned(),
        ] {
            assert_eq!(m(&bad), None, "{bad}");
        }
        // A malformed AICH root is dropped, the rest kept.
        assert_eq!(
            m(&format!("magnet:?xt=urn:ed2k:{h}&xl=5&xt=urn:aich:short")).as_deref(),
            Some(format!("ed2k://|file|FileName.ext|5|{h}|/").as_str())
        );
    }

    use super::*;

    #[test]
    fn links_parse() {
        let l = parse("ed2k://|file|My%20File.iso|9728000|31D6CFE0D16AE931B73C59D7E0C089C0|h=LOUTZHNQZ74T6UVVEHLUEDSD63W2E6CP|/").unwrap();
        assert_eq!(l.name, "My File.iso");
        assert_eq!(l.size, 9_728_000);
        assert_eq!(l.hash.to_string(), "31D6CFE0D16AE931B73C59D7E0C089C0");
        assert_eq!(
            l.aich.unwrap().to_string(),
            "LOUTZHNQZ74T6UVVEHLUEDSD63W2E6CP"
        );
        let l = parse(
            "ed2k://|file|a.txt|5|31d6cfe0d16ae931b73c59d7e0c089c0|/|sources,1.2.3.4:4662,bad|/",
        )
        .unwrap();
        assert_eq!(l.sources, ["1.2.3.4:4662".parse().unwrap()]);
        assert_eq!(
            parse("ed2k://|file|%C3%A9t%C3%A9.mp3|1|31D6CFE0D16AE931B73C59D7E0C089C0|/")
                .unwrap()
                .name,
            "été.mp3"
        );
        for bad in [
            "http://x",
            "ed2k://|server|1.2.3.4|4661|/",
            "ed2k://|file|x|0|31D6CFE0D16AE931B73C59D7E0C089C0|/",
            "ed2k://|file|x|10|nothex|/",
            "ed2k://|file||10|31D6CFE0D16AE931B73C59D7E0C089C0|/",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// Server and server-list links, as `CED2KServerLink` and
    /// `CED2KServerListLink` read them.
    #[test]
    fn server_and_server_list_links() {
        let v4 = |a, b, c, d, p| SocketAddrV4::new(std::net::Ipv4Addr::new(a, b, c, d), p);
        assert_eq!(
            parse_any("ed2k://|server|1.2.3.4|4661|/"),
            Ok(Link::Server(v4(1, 2, 3, 4, 4661)))
        );
        assert_eq!(
            parse_any("ED2K://|Server|1.2.3.4|4661|/"),
            Ok(Link::Server(v4(1, 2, 3, 4, 4661)))
        );
        // A host name: no IP (refused when added).
        assert_eq!(
            parse_any("ed2k://|server|example.org|4661|/"),
            Ok(Link::Server(v4(0, 0, 0, 0, 4661)))
        );
        assert_eq!(
            parse_any("ed2k://|server|1.2.3.4|0|/"),
            Err("Bad port number".into())
        );
        assert_eq!(
            parse_any("ed2k://|server|1.2.3.4|70000|/"),
            Err("Bad port number".into())
        );
        assert!(parse_any("ed2k://|server|1.2.3.4|x|/").is_err());
        assert!(parse_any("ed2k://|server||4661|/").is_err());
        assert_eq!(
            parse_any("ed2k://|serverlist|http://example.org/server.met|/"),
            Ok(Link::ServerList("http://example.org/server.met".into()))
        );
        assert_eq!(
            parse_any("ed2k://|serverlist|http://example.org/a%20b.met|/"),
            Ok(Link::ServerList("http://example.org/a b.met".into()))
        );
        assert!(parse_any("ed2k://|serverlist|http://x/%0A|/").is_err());
        assert!(parse_any("ed2k://|nonsense|x|/").is_err());
        assert!(parse_any("http://example.org/").is_err());
        assert!(matches!(
            parse_any("ed2k://|file|a.bin|10|0123456789ABCDEF0123456789ABCDEF|/"),
            Ok(Link::File(_))
        ));
    }

    /// A link with its delimiters percent-encoded parses as the plain one
    /// (aMule-org #876); a `%7C` inside the name of a link that parses as
    /// given stays in the name.
    #[test]
    fn encoded_pipes_are_restored_only_when_the_link_fails() {
        let h = "31D6CFE0D16AE931B73C59D7E0C089C0";
        let plain = parse_any(&format!("ed2k://|file|a.iso|9728000|{h}|/")).unwrap();
        for encoded in [
            format!("ed2k://%7Cfile%7Ca.iso%7C9728000%7C{h}%7C/"),
            format!("ed2k://%7cfile%7ca.iso%7c9728000%7c{h}%7c/"),
        ] {
            assert_eq!(parse_any(&encoded).unwrap(), plain, "{encoded}");
        }
        let Link::File(f) = parse_any(&format!("ed2k://|file|a%7Cb.iso|1|{h}|/")).unwrap() else {
            panic!("a file link");
        };
        assert_eq!(f.name, "a|b.iso");
        assert_eq!(
            parse_any("ed2k://%7Cserver%7C1.2.3.4%7C4661%7C/").unwrap(),
            Link::Server("1.2.3.4:4661".parse().unwrap())
        );
        assert!(parse_any("ed2k://%7Cnothing%7C/").is_err());
    }
}
