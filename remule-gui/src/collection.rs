// SPDX-License-Identifier: GPL-2.0-or-later
//! eMule collections (`.emulecollection`) in their binary form, read as
//! aMule's `CMuleCollection::ParseBinary` reads them: each file that has a
//! name, a size and a hash becomes its ed2k link.
//!
//! The two forms are told apart by the first four bytes, and a binary one
//! is never searched for links as text: a hostile file could hide a link
//! in a field the binary parser rejects (`OpenBuffer`).

/// `MAX_BLOB_BYTES`: the author key's largest size.
const MAX_BLOB: u32 = 64 * 1024;
/// The most files a collection may list.
const MAX_FILES: u32 = 1024;

/// Whether these bytes are a binary collection: a version of 1 or 2 first
/// (`LooksLikeBinary`). A text one starts "ed2k" or with a BOM.
pub fn is_binary(data: &[u8]) -> bool {
    matches!(data.get(..4), Some(v) if matches!(u32::from_le_bytes([v[0], v[1], v[2], v[3]]), 1 | 2))
}

/// The links of a binary collection; None when it does not parse (every
/// entry dropped with it, as aMule drops them).
pub fn links(data: &[u8]) -> Option<Vec<String>> {
    let mut r = Reader { data, at: 0 };
    let version = r.u32()?;
    if version != 1 && version != 2 {
        return None;
    }
    let header_tags = r.u32()?;
    if header_tags > 3 {
        return None;
    }
    for _ in 0..header_tags {
        let ty = r.u8()?;
        // The tag's name as a length-1 string (FT-value given).
        if r.u16()? != 1 {
            return None;
        }
        match r.u8()? {
            // FT_FILENAME, FT_COLLECTIONAUTHOR
            0x01 | 0x31 => {
                r.string(ty)?;
            }
            // FT_COLLECTIONAUTHORKEY
            0x32 => {
                let n = r.u32()?;
                if n > MAX_BLOB {
                    return None;
                }
                r.take(n as usize)?;
            }
            // An unknown payload: what follows could not be found.
            _ => return None,
        }
    }
    let files = r.u32()?;
    if files > MAX_FILES {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..files {
        let tags = r.u32()?;
        if tags > 6 {
            return None;
        }
        let (mut hash, mut size, mut name, mut root) = (None, 0u64, Vec::new(), Vec::new());
        for _ in 0..tags {
            let ty = r.u8()?;
            match r.u8()? {
                // FT_FILEHASH
                0x28 => hash = Some(r.take(16)?.to_vec()),
                // FT_AICH_FILEHASH, always a long string.
                0x27 => root = r.string(0x02)?,
                // FT_FILESIZE, in the width its type gives.
                0x02 => {
                    size = match ty {
                        0x83 => u64::from(r.u32()?),
                        0x88 => u64::from(r.u16()?),
                        0x89 => u64::from(r.u8()?),
                        0x8b => r.u64()?,
                        _ => return None,
                    }
                }
                // FT_FILENAME, FT_FILECOMMENT
                0x01 => name = r.string(ty ^ 0x80)?,
                0xF6 => {
                    r.string(ty ^ 0x80)?;
                }
                // FT_FILERATING, a byte.
                0xF7 if ty == 0x89 => {
                    r.u8()?;
                }
                _ => return None,
            }
        }
        // Without a hash it would name the all-zero file; a name with a
        // control character or a pipe would forge fields.
        let (Some(hash), false, true) = (hash, name.is_empty(), size > 0) else {
            continue;
        };
        if !safe(&name) {
            continue;
        }
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        let mut link = format!(
            "ed2k://|file|{}|{size}|{hex}",
            String::from_utf8_lossy(&name)
        );
        if !root.is_empty() && safe(&root) {
            link += &format!("|h={}", String::from_utf8_lossy(&root));
        }
        link += "|/";
        out.push(link);
    }
    Some(out)
}

/// The links of a collection in either form (`OpenBuffer`): a binary one
/// as [`links`] reads it, never searched as text; a text one's links, a
/// byte-order mark skipped. None for a binary one that does not parse.
pub fn links_of(data: &[u8]) -> Option<Vec<String>> {
    if is_binary(data) {
        return links(data);
    }
    let text = String::from_utf8_lossy(data);
    Some(crate::app::links_in(text.trim_start_matches('\u{feff}')))
}

/// Whether a file is named as a collection (`.emulecollection`).
pub fn is_collection_name(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".emulecollection")
}

/// `OnExportCollection`'s file: a text collection, the links a line
/// each, UTF-8 without a byte-order mark (eMule would read the mark into
/// the first link).
pub fn text(links: &[String]) -> Vec<u8> {
    links.join("\n").into_bytes()
}

/// The name an export is offered under: timestamped (UTC), so exports
/// sit side by side.
pub fn export_name(now: u64) -> String {
    let stamp: String = crate::fmt::date(now)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let (day, time) = stamp.split_at(stamp.len().min(8));
    format!("remule-shared-{day}-{time}{:02}.emulecollection", now % 60)
}

/// Where an export goes: `path` with `.emulecollection` added when left
/// off.
pub fn export_path(path: &str) -> std::path::PathBuf {
    let path = path.trim();
    if path.to_ascii_lowercase().ends_with(".emulecollection") {
        path.into()
    } else {
        format!("{path}.emulecollection").into()
    }
}

/// The collection written; a file left half-written is removed, as
/// aMule drops a truncated export.
pub fn save(path: &std::path::Path, links: &[String]) -> Result<(), String> {
    std::fs::write(path, text(links)).map_err(|e| {
        let _ = std::fs::remove_file(path);
        format!(
            "Failed to write the collection file '{}': {e}",
            path.display()
        )
    })
}

/// `IsSafeLinkField`: no control character, DEL or pipe.
fn safe(field: &[u8]) -> bool {
    field.iter().all(|&c| c >= 0x20 && c != 0x7F && c != b'|')
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.data.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    /// `ReadString`: 1 to 16 bytes for the short types (0x11 to 0x20), a
    /// 16-bit length for 0x02, and nothing for any other type.
    fn string(&mut self, ty: u8) -> Option<Vec<u8>> {
        match ty {
            0x11..=0x20 => Some(self.take(usize::from(ty - 0x10))?.to_vec()),
            0x02 => {
                let n = self.u16()?;
                Some(self.take(usize::from(n))?.to_vec())
            }
            _ => Some(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A collection as eMule writes one: a version, its header tags, and
    /// the files' tags.
    struct W(Vec<u8>);

    impl W {
        fn u32(mut self, v: u32) -> Self {
            self.0.extend(v.to_le_bytes());
            self
        }
        fn bytes(mut self, b: &[u8]) -> Self {
            self.0.extend(b);
            self
        }
        /// A long string tag: its type, then the length and the bytes.
        fn long_string(self, ty: u8, name: u8, s: &str) -> Self {
            let len = (s.len() as u16).to_le_bytes();
            self.bytes(&[ty, name]).bytes(&len).bytes(s.as_bytes())
        }
    }

    fn file(name: &str, size: u32, hash: u8, aich: Option<&str>) -> W {
        let tags = 3 + u32::from(aich.is_some());
        let mut w = W(Vec::new())
            .u32(tags)
            .long_string(0x82, 0x01, name)
            .bytes(&[0x83, 0x02])
            .u32(size)
            .bytes(&[0x89, 0x28])
            .bytes(&[hash; 16]);
        if let Some(a) = aich {
            w = w.long_string(0x82, 0x27, a);
        }
        w
    }

    fn collection(files: &[W]) -> Vec<u8> {
        // Version 2, one header tag: the collection's name, a short string.
        let mut w = W(Vec::new())
            .u32(2)
            .u32(1)
            .bytes(&[0x13])
            .bytes(&1u16.to_le_bytes())
            .bytes(&[0x01])
            .bytes(b"abc")
            .u32(files.len() as u32);
        for f in files {
            w = w.bytes(&f.0);
        }
        w.0
    }

    /// An export reads back as the links it was given.
    #[test]
    fn an_export_reads_back() {
        let links = vec![
            "ed2k://|file|a.iso|1|00000000000000000000000000000001|/".to_owned(),
            "ed2k://|file|b.iso|2|00000000000000000000000000000002|/".to_owned(),
        ];
        let data = text(&links);
        assert!(!is_binary(&data));
        assert_eq!(
            crate::app::links_in(&String::from_utf8(data).unwrap()),
            links
        );
        assert_eq!(
            export_path("/t/x"),
            std::path::PathBuf::from("/t/x.emulecollection")
        );
        assert_eq!(
            export_path("/t/x.emuleCollection"),
            std::path::PathBuf::from("/t/x.emuleCollection")
        );
        assert_eq!(
            export_name(86_400 + 3_661),
            "remule-shared-19700102-010101.emulecollection"
        );
    }

    /// Each file a link, with its AICH root when given.
    #[test]
    fn a_binary_collection_gives_its_links() {
        let data = collection(&[
            file("a.iso", 1000, 0xab, None),
            file("b.mkv", 20, 0x01, Some("ROOTHASH")),
        ]);
        assert!(is_binary(&data));
        assert_eq!(
            links(&data).unwrap(),
            [
                format!("ed2k://|file|a.iso|1000|{}|/", "ab".repeat(16)),
                format!("ed2k://|file|b.mkv|20|{}|h=ROOTHASH|/", "01".repeat(16)),
            ]
        );
    }

    /// A name that would forge a field is dropped, the rest kept; a cut
    /// file fails whole; text is not binary.
    #[test]
    fn hostile_or_broken_ones_give_nothing_wrong() {
        let data = collection(&[file("x|y.iso", 5, 1, None), file("ok.iso", 5, 2, None)]);
        assert_eq!(links(&data).unwrap().len(), 1);
        assert_eq!(links(&data[..data.len() - 3]), None);
        assert!(!is_binary(b"ed2k://|file|a|1|00|/"));
        // An unknown header tag: nothing after it can be read.
        let bad = W(Vec::new())
            .u32(1)
            .u32(1)
            .bytes(&[0x82])
            .bytes(&1u16.to_le_bytes())
            .bytes(&[0x77])
            .0;
        assert_eq!(links(&bad), None);
    }
}
