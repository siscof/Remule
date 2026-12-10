// SPDX-License-Identifier: GPL-2.0-or-later
//! eMule collections (`CMuleCollection`): a `.emulecollection` file is a
//! list of files to download, either eMule's binary form (a version, a
//! few header tags, then each file's tags) or plain text, one ed2k link a
//! line. Either way it reads as the ed2k links of its files.
//!
//! The binary form is told by its first four bytes (version 1 or 2); a
//! file that looks binary is never read as text, so a link hidden in a
//! file name the binary reader refused is not found by the text reader.
//! Everything is bounded as aMule bounds it: the file (4 MiB), the files
//! in it (1024), a header blob (64 KiB), the tags of the header (3) and of
//! a file (6).

use std::path::Path;

/// `MAX_COLLECTION_BYTES`: a larger file is no collection.
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
/// `MAX_BLOB_BYTES`: the author's key at most this long.
const MAX_BLOB: u32 = 64 * 1024;
/// At most this many files (aMule's "soft limit").
const MAX_FILES: u32 = 1024;

/// `IsSafeLinkField`: nothing that would break a link onto another line
/// (a control character) or into another field (`|`).
fn safe_field(field: &[u8]) -> bool {
    !field.iter().any(|&c| c < 0x20 || c == 0x7F || c == b'|')
}

/// The links read, as aMule reads them: UTF-8, or each byte a character
/// when not (`FromUTF8`, else `From8BitData`).
fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

/// A reader that fails, as a stream does, once it runs short.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.data.len() < n {
            return None;
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.bytes(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn u64(&mut self) -> Option<u64> {
        self.bytes(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }

    /// `ReadString`: of the length its type gives (`0x11`..=`0x20`
    /// short strings, `0x02` with a length before it); any other type
    /// reads nothing.
    fn string(&mut self, tag_type: u8) -> Option<&'a [u8]> {
        match tag_type {
            0x11..=0x20 => self.bytes(usize::from(tag_type - 0x10)),
            0x02 => {
                let n = self.u16()?;
                self.bytes(usize::from(n))
            }
            _ => Some(&[]),
        }
    }
}

/// `ParseBinary`: None when the structure is wrong anywhere.
fn parse_binary(data: &[u8]) -> Option<Vec<String>> {
    let mut r = Reader { data };
    let version = r.u32()?;
    if version != 1 && version != 2 {
        return None;
    }
    let header_tags = r.u32()?;
    if header_tags > 3 {
        return None;
    }
    for _ in 0..header_tags {
        let tag_type = r.u8()?;
        // The tag's name: one byte, given by length.
        if r.u16()? != 1 {
            return None;
        }
        match r.u8()? {
            // FT_FILENAME, FT_COLLECTIONAUTHOR
            0x01 | 0x31 => {
                r.string(tag_type)?;
            }
            // FT_COLLECTIONAUTHORKEY
            0x32 => {
                let n = r.u32()?;
                if n > MAX_BLOB {
                    return None;
                }
                r.bytes(n as usize)?;
            }
            // An unknown tag's payload cannot be skipped.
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
        let mut hash: Option<[u8; 16]> = None;
        let mut size = 0u64;
        let mut name: &[u8] = &[];
        let mut root: &[u8] = &[];
        for _ in 0..tags {
            let tag_type = r.u8()?;
            match r.u8()? {
                // FT_FILEHASH
                0x28 => hash = Some(r.bytes(16)?.try_into().unwrap()),
                // FT_AICH_FILEHASH
                0x27 => root = r.string(0x02)?,
                // FT_FILESIZE
                0x02 => {
                    size = match tag_type {
                        0x83 => u64::from(r.u32()?),
                        0x88 => u64::from(r.u16()?),
                        0x89 => u64::from(r.u8()?),
                        0x8b => r.u64()?,
                        _ => return None,
                    }
                }
                // FT_FILENAME
                0x01 => name = r.string(tag_type ^ 0x80)?,
                // FT_FILECOMMENT
                0xF6 => {
                    r.string(tag_type ^ 0x80)?;
                }
                // FT_FILERATING, a byte
                0xF7 if tag_type == 0x89 => {
                    r.u8()?;
                }
                _ => return None,
            }
        }
        // A file without a hash, a size or a safe name is left out.
        let Some(hash) = hash else { continue };
        if name.is_empty() || size == 0 || !safe_field(name) {
            continue;
        }
        let mut link = format!("ed2k://|file|{}|{size}|", text(name));
        for b in hash {
            link.push_str(&format!("{b:02x}"));
        }
        if !root.is_empty() && safe_field(root) {
            link.push_str("|h=");
            link.push_str(&text(root));
        }
        link.push_str("|/");
        out.push(link);
    }
    Some(out)
}

/// `ParseText`: each line (LF, a CR before it dropped) of more than 50
/// bytes that starts as a file link and ends as one.
fn parse_text(data: &[u8]) -> Vec<String> {
    data.split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| l.len() > 50 && l.starts_with(b"ed2k://|file|") && l.ends_with(b"|/"))
        .map(text)
        .collect()
}

/// `OpenBuffer`: the links of a collection; None when it is none or
/// holds no file.
pub fn parse(data: &[u8]) -> Option<Vec<String>> {
    // A UTF-8 byte-order mark before a text collection.
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    if data.is_empty() {
        return None;
    }
    let binary =
        data.len() >= 4 && matches!(u32::from_le_bytes(data[..4].try_into().unwrap()), 1 | 2);
    let links = if binary {
        parse_binary(data)?
    } else {
        parse_text(data)
    };
    (!links.is_empty()).then_some(links)
}

/// `Open`: the links of the collection at `path`; None when it cannot be
/// read, is empty or larger than [`MAX_BYTES`], or is no collection.
pub fn open(path: &Path) -> Option<Vec<String>> {
    let len = std::fs::metadata(path).ok()?.len();
    if len == 0 || len > MAX_BYTES {
        return None;
    }
    parse(&std::fs::read(path).ok()?)
}

/// Whether `path` is named as a collection (`.emulecollection`, in any
/// case), as aMule tells one passed to it.
pub fn is_collection_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("emulecollection"))
}

/// A text collection of `links`, one a line, as aMule's "Export to
/// emulecollection" writes it (and eMule and aMule read it back).
pub fn write_text(links: &[String]) -> String {
    let mut s = String::new();
    for l in links {
        s.push_str(l);
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: [u8; 16] = [0xAB; 16];

    /// A binary collection: one header tag (its name), then the files.
    fn binary(files: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(2u32.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        b.push(0x13); // a 3-byte string
        b.extend(1u16.to_le_bytes());
        b.push(0x01);
        b.extend(b"col");
        b.extend((files.len() as u32).to_le_bytes());
        for f in files {
            b.extend(f);
        }
        b
    }

    fn file(name: &[u8], size: u32, hash: bool, root: Option<&[u8]>) -> Vec<u8> {
        let mut f = Vec::new();
        let tags = 2 + u32::from(hash) + u32::from(root.is_some());
        f.extend(tags.to_le_bytes());
        f.push(0x82); // a string, with a length
        f.push(0x01);
        f.extend((name.len() as u16).to_le_bytes());
        f.extend(name);
        f.push(0x83);
        f.push(0x02);
        f.extend(size.to_le_bytes());
        if hash {
            f.push(0x81);
            f.push(0x28);
            f.extend(HASH);
        }
        if let Some(r) = root {
            f.push(0x82);
            f.push(0x27);
            f.extend((r.len() as u16).to_le_bytes());
            f.extend(r);
        }
        f
    }

    /// A binary collection gives each file's link, with its AICH root.
    #[test]
    fn a_binary_collection_gives_its_links() {
        let data = binary(&[
            file(b"a b.iso", 1000, true, Some(b"ROOT")),
            file("é.txt".as_bytes(), 5, true, None),
        ]);
        assert_eq!(
            parse(&data).unwrap(),
            [
                format!("ed2k://|file|a b.iso|1000|{}|h=ROOT|/", "ab".repeat(16)),
                format!("ed2k://|file|é.txt|5|{}|/", "ab".repeat(16)),
            ]
        );
    }

    /// Files without a hash or with a name that would forge a line or a
    /// field are left out; nothing left is no collection.
    #[test]
    fn unsafe_or_hashless_files_are_left_out() {
        let data = binary(&[
            file(b"nohash", 10, false, None),
            file(b"evil\ned2k://|file|x|1|00|/", 10, true, None),
            file(b"pipe|d", 10, true, None),
            file(b"ok", 10, true, Some(b"bad|root")),
        ]);
        assert_eq!(
            parse(&data).unwrap(),
            [format!("ed2k://|file|ok|10|{}|/", "ab".repeat(16))]
        );
        assert_eq!(parse(&binary(&[file(b"nohash", 10, false, None)])), None);
    }

    /// Wrong or short structure refuses the whole; a binary file is not
    /// read as text.
    #[test]
    fn a_broken_binary_collection_is_refused() {
        let good = binary(&[file(b"name", 10, true, None)]);
        assert_eq!(parse(&good[..good.len() - 1]), None, "short");
        let mut too_many = binary(&[]);
        too_many.truncate(too_many.len() - 4);
        too_many.extend(1025u32.to_le_bytes());
        assert_eq!(parse(&too_many), None);
        // A link in the text of a broken binary file is not found.
        let mut hidden = binary(&[]);
        hidden.truncate(hidden.len() - 4);
        hidden.extend(1u32.to_le_bytes());
        hidden.extend(b"\ned2k://|file|hidden.bin|1000|00000000000000000000000000000000|/\n");
        assert_eq!(parse(&hidden), None);
    }

    /// A text collection: its link lines, a BOM and CRs dropped.
    #[test]
    fn a_text_collection_gives_its_link_lines() {
        let a = format!("ed2k://|file|one.iso|1000|{}|/", "ab".repeat(16));
        let b = format!("ed2k://|file|two.iso|2000|{}|h=X|/", "cd".repeat(16));
        let data = format!("\u{FEFF}{a}\r\n\nnot a link\r\ned2k://|file|short|/\n{b}");
        assert_eq!(parse(data.as_bytes()).unwrap(), [a.clone(), b]);
        assert_eq!(parse(b"\xEF\xBB\xBF"), None);
        assert_eq!(parse(b"just text\n"), None);
        assert_eq!(
            parse(write_text(std::slice::from_ref(&a)).as_bytes()).unwrap(),
            [a]
        );
    }

    #[test]
    fn collections_are_told_by_name() {
        assert!(is_collection_path("/x/My Files.emuleCollection"));
        assert!(!is_collection_path(
            "ed2k://|file|a.emulecollection|1|00|/x"
        ));
        assert!(!is_collection_path("a.txt"));
    }
}
