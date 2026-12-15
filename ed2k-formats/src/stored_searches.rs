// SPDX-License-Identifier: GPL-2.0-or-later
//! `StoredSearches.met`: the searches aMule keeps across restarts, and
//! their results (`CSearchList::StoreSearches`, `LoadSearches`;
//! `CSearchFile::WriteToFile`, `LoadFromFile`).

use ed2k_codec::{Reader, Tag, TagError, TagValue, Writer};
use ed2k_types::tags::FileTag;
use ed2k_types::Md4Hash;

/// `ED2K_SOURCES_TAG`, `KAD_SOURCES_TAG`: an All search's sources by
/// network.
pub const ED2K_SOURCES_TAG: &str = "AllSearchEd2kSources";
pub const KAD_SOURCES_TAG: &str = "AllSearchKadSources";

/// A peer a result names (`ClientStruct`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultClient {
    pub ip: u32,
    pub port: u16,
    pub server_ip: u32,
    pub server_port: u16,
}

/// One search result as stored (`CSearchFile`), with its children (the
/// same file under other names).
#[derive(Debug, Clone, PartialEq)]
pub struct StoredResult {
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    pub sources: u32,
    pub complete_sources: u32,
    /// An All search's sources from eD2k and from Kad, kept only when they
    /// add up to `sources`.
    pub network_sources: Option<(u32, u32)>,
    /// 0: not rated.
    pub rating: i8,
    /// The other tags (media, AICH hash and the rest).
    pub tags: Vec<Tag>,
    pub kademlia: bool,
    /// A browse's folder.
    pub directory: String,
    pub client_id: u32,
    pub client_port: u16,
    pub client_server_ip: u32,
    pub client_server_port: u16,
    pub kad_publish_info: u32,
    pub clients: Vec<ResultClient>,
    pub children: Vec<StoredResult>,
}

/// Why a stored result was refused.
#[derive(Debug, PartialEq)]
pub enum ResultError {
    Tag(TagError),
    /// A result without a name.
    NoName,
    /// A child result with children of its own.
    Nested,
}

impl From<TagError> for ResultError {
    fn from(e: TagError) -> Self {
        ResultError::Tag(e)
    }
}

impl std::fmt::Display for ResultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResultError::Tag(e) => write!(f, "{e}"),
            ResultError::NoName => f.write_str("a result without a name"),
            ResultError::Nested => f.write_str("a child result with children of its own"),
        }
    }
}

impl From<ed2k_codec::Error> for ResultError {
    fn from(e: ed2k_codec::Error) -> Self {
        ResultError::Tag(e.into())
    }
}

impl StoredResult {
    /// A result with its name, size and hash, nothing else.
    pub fn new(hash: Md4Hash, name: impl Into<String>, size: u64) -> StoredResult {
        StoredResult {
            hash,
            name: name.into(),
            size,
            sources: 0,
            complete_sources: 0,
            network_sources: None,
            rating: 0,
            tags: Vec::new(),
            kademlia: false,
            directory: String::new(),
            client_id: 0,
            client_port: 0,
            client_server_ip: 0,
            client_server_port: 0,
            kad_publish_info: 0,
            clients: Vec::new(),
            children: Vec::new(),
        }
    }

    /// `AddTagUnique`: a tag of the same name and type replaced in place,
    /// else added.
    fn add_tag_unique(&mut self, tag: Tag) {
        match self
            .tags
            .iter_mut()
            .find(|t| t.name == tag.name && t.value.tag_type() == tag.value.tag_type())
        {
            Some(t) => *t = tag,
            None => self.tags.push(tag),
        }
    }

    /// `CSearchFile::LoadFromFile`. A child (`allow_children` false) may not
    /// have children of its own.
    pub fn read(r: &mut Reader<'_>, allow_children: bool) -> Result<StoredResult, ResultError> {
        let mut out = StoredResult::new(r.hash()?, String::new(), 0);
        let (mut ed2k, mut kad) = (None, None);
        let count = r.u32()?;
        for _ in 0..count {
            let tag = Tag::read_ed2k(r, true, true)?;
            if tag.name.is(ED2K_SOURCES_TAG.as_bytes()) || tag.name.is(KAD_SOURCES_TAG.as_bytes()) {
                if let Some(v) = tag.as_int().filter(|&v| v <= u64::from(u32::MAX)) {
                    if tag.name.is(ED2K_SOURCES_TAG.as_bytes()) {
                        ed2k = Some(v as u32);
                    } else {
                        kad = Some(v as u32);
                    }
                }
                continue;
            }
            let id = |t: FileTag| tag.name.is_id(t as u8);
            if id(FileTag::Filename) {
                out.name = tag.as_str().unwrap_or_default().to_owned();
            } else if id(FileTag::Filesize) {
                out.size = tag.as_int().unwrap_or_default();
            } else if id(FileTag::Sources) {
                out.sources = tag.as_int().unwrap_or_default() as u32;
            } else if id(FileTag::CompleteSources) {
                out.complete_sources = tag.as_int().unwrap_or_default() as u32;
            } else if id(FileTag::FileRating) {
                out.rating = tag.as_int().unwrap_or_default() as i8;
            } else {
                out.add_tag_unique(tag);
            }
        }
        if out.name.is_empty() {
            return Err(ResultError::NoName);
        }
        out.kademlia = r.u8()? != 0;
        // The split by network only when it adds up.
        if let (Some(e), Some(k)) = (ed2k, kad) {
            if u64::from(e) + u64::from(k) == u64::from(out.sources) {
                out.network_sources = Some((e, k));
            }
        }
        out.directory = r.string(true, ed2k_codec::io::LenField::U16, false)?;
        out.client_id = r.u32()?;
        out.client_port = r.u16()?;
        out.client_server_ip = r.u32()?;
        out.client_server_port = r.u16()?;
        out.kad_publish_info = r.u32()?;
        let clients = r.u16()?;
        for _ in 0..clients {
            out.clients.push(ResultClient {
                ip: r.u32()?,
                port: r.u16()?,
                server_ip: r.u32()?,
                server_port: r.u16()?,
            });
        }
        let children = r.u16()?;
        if children > 0 && !allow_children {
            return Err(ResultError::Nested);
        }
        for _ in 0..children {
            out.children.push(StoredResult::read(r, false)?);
        }
        Ok(out)
    }

    /// `CSearchFile::WriteToFile`: the name, the size (always as a 64-bit
    /// tag), sources and complete sources, the split by network, the rating
    /// when set, then the other tags; the rest of the fields; children.
    pub fn write(&self, w: &mut Writer) {
        w.hash(self.hash);
        let others: Vec<&Tag> = self.tags.iter().filter(|t| t.can_write_to_file()).collect();
        let count = 4
            + if self.network_sources.is_some() { 2 } else { 0 }
            + u32::from(self.rating != 0)
            + others.len() as u32;
        w.u32(count);
        let u32_tag = |id: FileTag, v: u32| Tag::new(id as u8, TagValue::U32(v));
        let mut tags = vec![
            Tag::string(FileTag::Filename as u8, self.name.clone()),
            Tag::new(FileTag::Filesize as u8, TagValue::U64(self.size)),
            u32_tag(FileTag::Sources, self.sources),
            u32_tag(FileTag::CompleteSources, self.complete_sources),
        ];
        if let Some((e, k)) = self.network_sources {
            tags.push(Tag::new(ED2K_SOURCES_TAG, TagValue::U32(e)));
            tags.push(Tag::new(KAD_SOURCES_TAG, TagValue::U32(k)));
        }
        if self.rating != 0 {
            tags.push(u32_tag(FileTag::FileRating, self.rating as u8 as u32));
        }
        for t in tags.iter().chain(others) {
            // Every tag here is one write_kad writes.
            t.write_kad(w).expect("a result tag is writable");
        }
        w.u8(u8::from(self.kademlia));
        w.string(
            &self.directory,
            ed2k_codec::io::StrEncoding::Utf8,
            ed2k_codec::io::LenField::U16,
        );
        w.u32(self.client_id)
            .u16(self.client_port)
            .u32(self.client_server_ip)
            .u16(self.client_server_port)
            .u32(self.kad_publish_info);
        w.u16(self.clients.len() as u16);
        for c in &self.clients {
            w.u32(c.ip).u16(c.port).u32(c.server_ip).u16(c.server_port);
        }
        w.u16(self.children.len() as u16);
        for c in &self.children {
            c.write(w);
        }
    }
}

/// `STOREDSEARCHES_VERSION`
pub const VERSION: u8 = 0x01;
/// `MAX_STORED_SEARCHES`: the most recent this many are saved.
pub const MAX_SEARCHES: usize = 20;
/// `MAX_STORED_RESULTS_PER_SEARCH`
pub const MAX_RESULTS: usize = 5000;
/// `kStoredSearchesParamsMarker`, "SMPR": the start parameters' block.
const PARAMS_MARKER: u32 = 0x534D_5052;

/// `CSearchParams`: what the search was started with beyond its words
/// (zero and empty are "not set").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredParams {
    pub file_type: String,
    pub extension: String,
    pub min_size: u64,
    pub max_size: u64,
    pub availability: u32,
    pub min_bitrate: u32,
    pub min_length: u32,
    pub codec: String,
    pub title: String,
    pub album: String,
    pub artist: String,
}

const P_FILE_TYPE: &str = "search.file_type";
const P_EXTENSION: &str = "search.extension";
const P_MIN_SIZE: &str = "search.min_size_bytes";
const P_MAX_SIZE: &str = "search.max_size_bytes";
const P_AVAILABILITY: &str = "search.min_source_count";
const P_MIN_BITRATE: &str = "search.min_bitrate_kbps";
const P_MIN_LENGTH: &str = "search.min_length";
const P_CODEC: &str = "search.codec";
const P_TITLE: &str = "search.title";
const P_ALBUM: &str = "search.album";
const P_ARTIST: &str = "search.artist";

impl StoredParams {
    /// `WriteSearchParams`: a tag list, only the values that are set.
    fn write(&self, w: &mut Writer) {
        let mut tags = Vec::new();
        let mut text = |name: &str, v: &str| {
            if !v.is_empty() {
                tags.push(Tag::string(name, v));
            }
        };
        text(P_FILE_TYPE, &self.file_type);
        text(P_EXTENSION, &self.extension);
        let mut ints = Vec::new();
        for (name, v) in [
            (P_MIN_SIZE, self.min_size),
            (P_MAX_SIZE, self.max_size),
            (P_AVAILABILITY, self.availability.into()),
            (P_MIN_BITRATE, self.min_bitrate.into()),
            (P_MIN_LENGTH, self.min_length.into()),
        ] {
            if v != 0 {
                ints.push(Tag::int(name, v));
            }
        }
        // In aMule's order: type, extension, the numbers, then the media.
        tags.extend(ints);
        for (name, v) in [
            (P_CODEC, &self.codec),
            (P_TITLE, &self.title),
            (P_ALBUM, &self.album),
            (P_ARTIST, &self.artist),
        ] {
            if !v.is_empty() {
                tags.push(Tag::string(name, v.as_str()));
            }
        }
        w.u8(tags.len() as u8);
        for t in &tags {
            t.write_kad(w).expect("a parameter tag is writable");
        }
    }

    /// `ReadSearchParams`: unknown names are skipped; a known one of the
    /// wrong type is an error.
    fn read(r: &mut Reader<'_>) -> Result<StoredParams, String> {
        let mut p = StoredParams::default();
        let n = r.u8().map_err(|e| e.to_string())?;
        for _ in 0..n {
            let t = Tag::read_ed2k(r, true, true).map_err(|e| e.to_string())?;
            let name = String::from_utf8_lossy(t.name.as_bytes()).into_owned();
            let text = || {
                t.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("Search parameter tag '{name}' is not a string"))
            };
            let int = || {
                t.as_int()
                    .ok_or_else(|| format!("Search parameter tag '{name}' is not an integer"))
            };
            let int32 = || {
                int().and_then(|v| {
                    u32::try_from(v)
                        .map_err(|_| format!("Search parameter tag '{name}' is out of range"))
                })
            };
            match name.as_str() {
                P_FILE_TYPE => p.file_type = text()?,
                P_EXTENSION => p.extension = text()?,
                P_MIN_SIZE => p.min_size = int()?,
                P_MAX_SIZE => p.max_size = int()?,
                P_AVAILABILITY => p.availability = int32()?,
                P_MIN_BITRATE => p.min_bitrate = int32()?,
                P_MIN_LENGTH => p.min_length = int32()?,
                P_CODEC => p.codec = text()?,
                P_TITLE => p.title = text()?,
                P_ALBUM => p.album = text()?,
                P_ARTIST => p.artist = text()?,
                _ => {}
            }
        }
        Ok(p)
    }
}

/// One stored search.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredSearch {
    pub id: u32,
    pub query: String,
    /// `SearchType`, as aMule numbers it.
    pub kind: u8,
    /// When it started, seconds since 1970.
    pub start_time: u64,
    /// What it was started with, when that was recorded.
    pub params: Option<StoredParams>,
    pub results: Vec<StoredResult>,
}

/// What `LoadSearches` made of a file: the searches, and a note when the
/// parameters' block was damaged (the searches are kept without them).
#[derive(Debug, Default, PartialEq)]
pub struct Loaded {
    pub searches: Vec<StoredSearch>,
    pub warning: Option<String>,
}

/// `LoadSearches`. A wrong version, a count beyond twice the caps or a bad
/// record loses the whole file, as in aMule; a damaged parameters' block
/// only the parameters, and an unknown trailing block nothing.
pub fn read(bytes: &[u8]) -> Result<Loaded, String> {
    let mut r = Reader::new(bytes);
    let corrupt = || "Stored search list corrupted, contains invalid header.".to_owned();
    let bad = |e: String| format!("Invalid entry in stored search list, file may be corrupt: {e}");
    if r.u8().map_err(|_| corrupt())? != VERSION {
        return Err(corrupt());
    }
    let count = r.u32().map_err(|_| corrupt())? as usize;
    if count > MAX_SEARCHES * 2 {
        return Err(corrupt());
    }
    let mut out = Loaded::default();
    for _ in 0..count {
        let id = r.u32().map_err(|e| bad(e.to_string()))?;
        let query = r
            .string(true, ed2k_codec::io::LenField::U16, false)
            .map_err(|e| bad(e.to_string()))?;
        let kind = r.u8().map_err(|e| bad(e.to_string()))?;
        let start_time = r.u64().map_err(|e| bad(e.to_string()))?;
        let n = r.u32().map_err(|e| bad(e.to_string()))? as usize;
        if n > MAX_RESULTS * 2 {
            return Err(corrupt());
        }
        let mut results = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            results.push(StoredResult::read(&mut r, true).map_err(|e| bad(e.to_string()))?);
        }
        out.searches.push(StoredSearch {
            id,
            query,
            kind,
            start_time,
            params: None,
            results,
        });
    }
    // A trailing block: the parameters, or a layout this build does not
    // know, skipped.
    if !r.is_eof() && r.u32().ok() == Some(PARAMS_MARKER) {
        if let Err(e) = read_params(&mut r, &mut out.searches) {
            out.searches.iter_mut().for_each(|s| s.params = None);
            out.warning = Some(bad(e));
        }
    }
    Ok(out)
}

/// `ReadStoredSearchParams`
fn read_params(r: &mut Reader<'_>, searches: &mut [StoredSearch]) -> Result<(), String> {
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    if n > searches.len() {
        return Err(format!(
            "Parameter block holds {n} forms for {} searches",
            searches.len()
        ));
    }
    for _ in 0..n {
        let id = r.u32().map_err(|e| e.to_string())?;
        let p = StoredParams::read(r)?;
        let s = searches
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| format!("Parameter block references unknown search id {id}"))?;
        s.params = Some(p);
    }
    Ok(())
}

/// `StoreSearches`' bytes for these searches, oldest first: the caps are
/// the caller's (the most recent [`MAX_SEARCHES`], [`MAX_RESULTS`] each).
pub fn write(searches: &[StoredSearch]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(VERSION).u32(searches.len() as u32);
    for s in searches {
        w.u32(s.id);
        w.string(
            &s.query,
            ed2k_codec::io::StrEncoding::Utf8,
            ed2k_codec::io::LenField::U16,
        );
        w.u8(s.kind).u64(s.start_time).u32(s.results.len() as u32);
        for r in &s.results {
            r.write(&mut w);
        }
    }
    let with_params: Vec<&StoredSearch> = searches.iter().filter(|s| s.params.is_some()).collect();
    if !with_params.is_empty() {
        w.u32(PARAMS_MARKER).u32(with_params.len() as u32);
        for s in with_params {
            w.u32(s.id);
            if let Some(p) = &s.params {
                p.write(&mut w);
            }
        }
    }
    w.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result() -> StoredResult {
        let mut r = StoredResult::new(Md4Hash([7; 16]), "a file.avi", 5_000_000_000);
        r.sources = 12;
        r.complete_sources = 3;
        r.network_sources = Some((10, 2));
        r.rating = 4;
        r.tags.push(Tag::string(FileTag::MediaCodec as u8, "xvid"));
        r.kademlia = true;
        r.client_id = 0x0100_007F;
        r.client_port = 4662;
        r.clients.push(ResultClient {
            ip: 1,
            port: 2,
            server_ip: 3,
            server_port: 4,
        });
        let mut child = StoredResult::new(Md4Hash([7; 16]), "another name.avi", 5_000_000_000);
        child.sources = 1;
        r.children.push(child);
        r
    }

    fn bytes(r: &StoredResult) -> Vec<u8> {
        let mut w = Writer::new();
        r.write(&mut w);
        w.into_bytes()
    }

    #[test]
    fn a_result_round_trips() {
        let r = result();
        let b = bytes(&r);
        let back = StoredResult::read(&mut Reader::new(&b), true).unwrap();
        assert_eq!(back, r);
        // As aMule writes it: hash, tag count, name tag first.
        assert_eq!(b[..16], [7; 16]);
        assert_eq!(b[16..20], 8u32.to_le_bytes());
        assert_eq!(b[20..24], [2, 1, 0, 1], "a string tag named FT_FILENAME");
        // The size: a 64-bit tag even when it would fit 32 bits.
        let small = StoredResult::new(Md4Hash([1; 16]), "x", 10);
        let sb = bytes(&small);
        let size_at = 20 + 4 + 2 + 1;
        assert_eq!(sb[size_at], 0x0B, "TAGTYPE_UINT64");
    }

    #[test]
    fn a_split_that_does_not_add_up_is_dropped() {
        let mut r = result();
        r.network_sources = Some((1, 1));
        let back = StoredResult::read(&mut Reader::new(&bytes(&r)), true).unwrap();
        assert_eq!(back.network_sources, None);
    }

    #[test]
    fn nameless_and_nested_results_are_refused() {
        let nameless = StoredResult::new(Md4Hash([1; 16]), "", 1);
        assert_eq!(
            StoredResult::read(&mut Reader::new(&bytes(&nameless)), true),
            Err(ResultError::NoName)
        );
        // A child with a child.
        let mut r = result();
        let mut grandchild = r.clone();
        grandchild.children.clear();
        r.children[0].children.push(grandchild);
        assert_eq!(
            StoredResult::read(&mut Reader::new(&bytes(&r)), true),
            Err(ResultError::Nested)
        );
        // A tag of the same name and type twice: kept once, the last.
        let mut twice = StoredResult::new(Md4Hash([1; 16]), "x", 1);
        twice.tags.push(Tag::string(FileTag::MediaCodec as u8, "a"));
        twice.tags.push(Tag::string(FileTag::MediaCodec as u8, "b"));
        let back = StoredResult::read(&mut Reader::new(&bytes(&twice)), true).unwrap();
        assert_eq!(back.tags, [Tag::string(FileTag::MediaCodec as u8, "b")]);
    }

    fn search(id: u32, params: Option<StoredParams>) -> StoredSearch {
        StoredSearch {
            id,
            query: format!("words {id}"),
            kind: 1,
            start_time: 1_700_000_000 + u64::from(id),
            params,
            results: vec![result()],
        }
    }

    #[test]
    fn a_file_round_trips_with_its_parameters() {
        let params = StoredParams {
            file_type: "Video".into(),
            min_size: 1 << 20,
            availability: 3,
            codec: "xvid".into(),
            ..Default::default()
        };
        let searches = vec![search(1, Some(params)), search(0x8000_0002, None)];
        let b = write(&searches);
        assert_eq!(b[0], VERSION);
        let back = read(&b).unwrap();
        assert_eq!(back.searches, searches);
        assert_eq!(back.warning, None);
        // Without any parameters, no block.
        let plain = vec![search(1, None)];
        let pb = write(&plain);
        assert_eq!(read(&pb).unwrap().searches, plain);
        assert!(!pb.ends_with(&PARAMS_MARKER.to_le_bytes()));
    }

    #[test]
    fn damage_costs_what_amule_loses() {
        // A wrong version, or a count past twice the cap: nothing.
        let mut b = write(&[search(1, None)]);
        b[0] = 2;
        assert!(read(&b).is_err());
        let mut w = Writer::new();
        w.u8(VERSION).u32(41);
        assert!(read(&w.into_bytes()).is_err());
        // A damaged parameters block: the searches, without parameters.
        let mut b = write(&[search(1, Some(StoredParams::default()))]);
        let n = b.len();
        b[n - 5..n - 1].copy_from_slice(&99u32.to_le_bytes());
        let l = read(&b).unwrap();
        assert_eq!(l.searches.len(), 1);
        assert_eq!(l.searches[0].params, None);
        assert!(l.warning.is_some());
        // An unknown trailing block: skipped.
        let mut b = write(&[search(1, None)]);
        b.extend_from_slice(&[1, 2, 3, 4, 5]);
        assert_eq!(read(&b).unwrap().searches.len(), 1);
        // A known parameter of the wrong type spoils the block.
        let mut w = Writer::new();
        w.u8(1);
        Tag::int(P_CODEC, 5).write_kad(&mut w).unwrap();
        assert!(StoredParams::read(&mut Reader::new(&w.into_bytes())).is_err());
    }
}
