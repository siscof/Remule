// SPDX-License-Identifier: GPL-2.0-or-later
//! The shared files and what is known about them (`CSharedFileList`,
//! `CKnownFileList`; SharedFileList.cpp, KnownFileList.cpp).
//!
//! `known.met` remembers every file ever hashed, under its name, size and
//! modification time; `known2_64.met` keeps their AICH hash sets. A scan of
//! the shared directories matches each file against `known.met` (name, size
//! and time must all agree) and lists the ones to hash; once hashed, a file
//! is recorded in both and shared. Both files are written as aMule writes
//! them, so remule and aMule can use the same config directory in turn.
//!
//! As in aMule: directories are not walked recursively (each shared
//! directory is listed), empty files are not shared, the temp, config and
//! home directories are never shared, and when the same content is found
//! twice the first path wins. Hashing is left to the caller
//! ([`SharedFiles::hash`] is blocking), so it can run off the main task.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use ed2k_formats::known2_met::{AichHashSet, Known2Met};
use ed2k_formats::known_met::{priority, KnownFile, KnownMet, VERSION};
use ed2k_hash::FileHashes;
use ed2k_types::Md4Hash;

/// `known.met`
pub const KNOWN_MET: &str = "known.met";
/// `known2_64.met`
pub const KNOWN2_MET: &str = "known2_64.met";

/// A file's modification time as aMule stores it: seconds, 32 bits.
pub fn mtime(meta: &fs::Metadata) -> u32 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as u32)
}

/// What to share.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// The shared directories, the incoming directory among them.
    pub dirs: Vec<PathBuf>,
    /// Never shared, whatever `dirs` says (`IsReservedDir`): the temp
    /// directory, the config directory, the home directory.
    pub reserved: Vec<PathBuf>,
    /// Share files whose names start with a dot (`ShareHiddenFiles`).
    pub hidden: bool,
    /// `FollowSymlinksInShares` off (`wxDIR_NO_FOLLOW`): links in the
    /// shared folders are left out.
    pub no_follow_symlinks: bool,
    /// Files left out by name (`ExcludeSharePatterns`).
    pub exclude: crate::share_exclude::ShareExclude,
}

/// What a scan found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanResult {
    /// Files known from `known.met`, now shared.
    pub known: usize,
    /// Files to hash, then give to [`SharedFiles::add_hashed`].
    pub to_hash: Vec<PathBuf>,
    /// Directories left out, and why.
    pub skipped: Vec<(PathBuf, String)>,
    /// New or changed files held back until they stop changing
    /// ([`SharedFiles::settle_next_scan`]).
    pub settling: usize,
}

/// A file a walk found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFile {
    pub path: PathBuf,
    pub name: String,
    pub date: u32,
    pub size: u64,
}

/// What a walk of the shared folders found on disk, before it is matched
/// against `known.met`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanListing {
    /// The folders shared (sorted, reserved ones left out).
    pub dirs: Vec<PathBuf>,
    pub files: Vec<ListedFile>,
    /// Directories left out, and why.
    pub skipped: Vec<(PathBuf, String)>,
    /// Every entry the walk read, listed or left out.
    pub seen: HashSet<PathBuf>,
}

impl ScanListing {
    /// The walk (`AddFilesFromDirectory` over each folder): the regular,
    /// non-empty files of each, hidden ones only with `hidden`, those
    /// `exclude` names and, without following links, links left out.
    /// Reads the disk only: no shared list is held meanwhile.
    pub fn read(opts: &ScanOptions) -> ScanListing {
        let mut out = ScanListing::default();
        let mut dirs = opts.dirs.clone();
        dirs.sort();
        dirs.dedup();
        out.dirs = dirs
            .iter()
            .filter(|d| !opts.reserved.iter().any(|r| same_dir(r, d)))
            .cloned()
            .collect();
        for dir in dirs {
            if opts.reserved.iter().any(|r| same_dir(r, &dir)) {
                out.skipped.push((dir, "reserved directory".into()));
                continue;
            }
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) => {
                    out.skipped.push((dir, e.to_string()));
                    continue;
                }
            };
            let mut paths: Vec<PathBuf> =
                entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            paths.sort();
            out.seen.extend(paths.iter().cloned());
            for path in paths {
                let Some(name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned)
                else {
                    continue;
                };
                if !opts.hidden && name.starts_with('.') {
                    continue;
                }
                // `AddPathToShares`: "Excluded from shares by filter".
                if opts.exclude.matches(&name) {
                    continue;
                }
                if opts.no_follow_symlinks
                    && fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink())
                {
                    continue;
                }
                // Follows links, as a stat does; a broken link fails here.
                let Ok(meta) = fs::metadata(&path) else {
                    continue;
                };
                if !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                out.files.push(ListedFile {
                    date: mtime(&meta),
                    size: meta.len(),
                    name,
                    path,
                });
            }
        }
        out
    }
}

/// `KNOWN_DUPLICATE_TTL_SECS`: a record not seen by a scan for this long
/// (30 days) is dropped from `known.met`; a hash's last record goes to
/// `knownhistory.met`.
pub const KNOWN_TTL: u32 = 30 * 24 * 60 * 60;

/// `KNOWN_DUPLICATE_HASH_CAP`: older records kept per hash at most (those
/// a scan found this session not counted); the newest file times stay.
pub const DUPLICATE_CAP: usize = 8;

/// What a prune of `known.met` dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Hashes whose every record went (now in `knownhistory.met`).
    pub live: usize,
    /// Older records of a hash, unseen too long or of a hash that went.
    pub duplicates_ttl: usize,
    /// Older records over [`DUPLICATE_CAP`] for their hash.
    pub duplicates_cap: usize,
}

/// The shared files.
#[derive(Debug)]
pub struct SharedFiles {
    dir: PathBuf,
    /// Every known file, in `known.met` order.
    records: Vec<KnownFile>,
    /// The record that answers for each hash: the last one, as aMule's map
    /// keeps the last record loaded.
    by_hash: HashMap<Md4Hash, usize>,
    known2: Known2Met,
    /// Shared files: where each is.
    shared: HashMap<Md4Hash, PathBuf>,
    dirty: bool,
    /// Each file's upload statistics this session (`CStatisticFile`).
    session: HashMap<Md4Hash, FileStats>,
    /// `UAPPref`: files shared from now on start at automatic priority.
    new_auto_up: bool,
    /// `ExcludeSharePatterns`, for the files shared outside a scan.
    exclude: crate::share_exclude::ShareExclude,
    /// The folders the last scan shared (`shareddir_list` and the
    /// incoming and category folders), for peers browsing them.
    dirs: Vec<PathBuf>,
    /// The user's comment and rating of files (`GetFileComment`,
    /// `GetFileRating`), told to the peers that download them.
    comments: HashMap<Md4Hash, (String, u8)>,
    /// `knownhistory.met`: files `known.met` no longer keeps, still known
    /// to have been had (`m_history`).
    history: std::collections::BTreeSet<Md4Hash>,
    /// Older records of a hash (`m_duplicateFileList`) a scan this
    /// session found on disk (`m_pinnedDuplicates`): by hash, name and
    /// time.
    pinned: std::collections::HashSet<(Md4Hash, String, u32)>,
    /// A full scan has run this session (`m_initialShareScanComplete`).
    scanned: bool,
    /// The downloads with parts to give (aMule shares its part files):
    /// what peers are told of each, and where its data is.
    partial: HashMap<Md4Hash, PartialShare>,
    /// Downloads completing: a read of one is to wait, not to fail.
    completing: std::collections::HashSet<Md4Hash>,
    /// `AutoRescanSharedDirs` (aMule-org #3030): in a scan the folder
    /// watcher starts, a new or changed file is hashed only once it has
    /// stopped changing ([`settle_wait`]); meanwhile it is not shared. A
    /// reload the user asks for hashes it at once.
    settle: bool,
    /// How often each path was hashed this session: its wait doubles each
    /// time.
    hash_counts: HashMap<PathBuf, u32>,
    /// The files the last scan held back, and when (Unix seconds) each may
    /// be hashed.
    settling: HashMap<PathBuf, u32>,
}

/// `kSettleMs`: how long a changed file must stay unchanged before it is
/// hashed again; doubled after each new hash of it, up to [`SETTLE_MAX`].
pub const SETTLE_FIRST: u32 = 10;
/// The longest wait.
pub const SETTLE_MAX: u32 = 3600;

/// The wait of a file hashed `count` times already this session.
pub fn settle_wait(count: u32) -> u32 {
    SETTLE_FIRST
        .checked_shl(count)
        .filter(|w| *w <= SETTLE_MAX && count < 32)
        .unwrap_or(SETTLE_MAX)
}

/// [`SharedFiles::read_block`]'s word for a download completing: its
/// uploads wait for it (`ErrorKind::WouldBlock`).
pub const COMPLETING: &str = "completing";

/// A download shared as far as it goes.
#[derive(Debug, Clone)]
pub struct PartialShare {
    pub info: ed2k_peer::upload::SharedInfo,
    /// The `.part` the parts are read from.
    pub path: PathBuf,
    /// When it may be published as a Kad source again (its met's).
    pub kad_next_source: u32,
}

/// A file's upload statistics for a session (`CStatisticFile`): peers
/// that asked for it, slots given for it, and bytes sent of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileStats {
    pub requests: u32,
    pub accepts: u32,
    pub transferred: u64,
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// Why a rename was refused.
#[derive(Debug)]
pub enum RenameError {
    /// The new name has a folder in it, or is none (`IsBareFileName`).
    NotBare,
    NotShared,
    Io(io::Error),
}

/// `CPath::IsBareFileName`: one path component, not `.` or `..`.
pub fn is_bare_file_name(name: &str) -> bool {
    if name.is_empty() || name.contains(['/', '\\', '\0']) {
        return false;
    }
    // On Windows a colon makes a drive-relative path ("C:x") or names a
    // stream ("a.bin:s"); elsewhere it is an ordinary character.
    if cfg!(windows) && name.contains(':') {
        return false;
    }
    // Exactly one plain component: not ".", "..", a root or a prefix.
    let mut c = Path::new(name).components();
    matches!(
        (c.next(), c.next()),
        (Some(std::path::Component::Normal(n)), None) if n == name
    )
}

/// Write `data` to `path` through a temporary file (`CFile::write_safe`).
pub fn write_safe(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)
}

/// `GetPublicSharedDirName`: a folder's name for peers is its last
/// component, with those of the shared folders it lies in before it
/// (`share/sub` for `/home/u/share/sub` when `/home/u/share` is shared
/// too); a name taken already gets `_2`, `_3`, ... (at most 200).
pub fn public_dir_names(dirs: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let shared = |p: &Path| dirs.iter().any(|d| same_dir(d, p));
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for dir in dirs {
        let mut rest = dir.to_string_lossy().into_owned();
        while rest.len() > 1 && rest.ends_with(std::path::MAIN_SEPARATOR) {
            rest.pop();
        }
        let mut name = String::new();
        while let Some(i) = rest.rfind(std::path::MAIN_SEPARATOR) {
            name = format!("{}{name}", &rest[i..]);
            rest.truncate(i);
            if !shared(Path::new(&rest)) {
                break;
            }
        }
        let name = match name.strip_prefix(std::path::MAIN_SEPARATOR) {
            Some(n) => n.to_owned(),
            // A root folder (`C:` on Windows).
            None => rest,
        };
        // `/` has no public name: left out of the list (aMule-org #3020).
        if name.is_empty() {
            continue;
        }
        let taken = |n: &str| out.iter().any(|(t, _)| t == n);
        let unique = if !taken(&name) {
            Some(name)
        } else {
            (2..=200).map(|i| format!("{name}_{i}")).find(|n| !taken(n))
        };
        if let Some(n) = unique {
            out.push((n, dir.clone()));
        }
    }
    out
}

impl SharedFiles {
    /// Load `known.met` and `known2_64.met` from the config directory
    /// `dir`. Missing files are empty; from a damaged file, what could be
    /// read is kept, as aMule does.
    pub fn load(dir: &Path) -> io::Result<SharedFiles> {
        let mut s = SharedFiles {
            dir: dir.to_owned(),
            records: Vec::new(),
            by_hash: HashMap::new(),
            known2: Known2Met::default(),
            shared: HashMap::new(),
            dirty: false,
            session: HashMap::new(),
            new_auto_up: true,
            exclude: Default::default(),
            dirs: Vec::new(),
            comments: HashMap::new(),
            history: Default::default(),
            pinned: Default::default(),
            scanned: false,
            partial: HashMap::new(),
            completing: Default::default(),
            settle: false,
            hash_counts: HashMap::new(),
            settling: HashMap::new(),
        };
        if let Ok(b) = fs::read(dir.join(ed2k_formats::canceled_met::HISTORY_FILE_NAME)) {
            if let Ok(h) = ed2k_formats::canceled_met::CanceledMet::read(&b) {
                s.history = h.set();
            }
        }
        match fs::read(dir.join(KNOWN_MET)) {
            Ok(b) => {
                let records = match KnownMet::read(&b) {
                    Ok(m) => m.records,
                    Err(e) => {
                        s.dirty = true;
                        e.salvaged
                    }
                };
                for rec in records {
                    if let Ok(mut f) = KnownFile::from_record(&rec) {
                        // Written before `FT_LASTSEEN`: the file's time
                        // stands in for it.
                        if f.last_seen == 0 {
                            f.last_seen = f.date;
                        }
                        s.push(f);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        match fs::read(dir.join(KNOWN2_MET)) {
            Ok(b) => {
                s.known2 = match Known2Met::read(&b) {
                    Ok(k) => k,
                    Err(e) => Known2Met { sets: e.salvaged },
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(s)
    }

    fn push(&mut self, f: KnownFile) {
        self.by_hash.insert(f.hash, self.records.len());
        self.records.push(f);
    }

    /// `CKnownFileList::WasKnown`: a file had once, shared or not now:
    /// in `known.met`, or in its history (`knownhistory.met`).
    pub fn was_known(&self, hash: &Md4Hash) -> bool {
        self.by_hash.contains_key(hash) || self.history.contains(hash)
    }

    /// How many files `known.met` holds.
    pub fn known_count(&self) -> usize {
        self.records.len()
    }

    /// `FindKnownFile`: the record for a file of this name, time and size.
    pub fn find_known(&self, name: &str, date: u32, size: u64) -> Option<&KnownFile> {
        self.records
            .iter()
            .rev()
            .find(|f| f.date == date && f.size == size && f.name == name)
    }

    /// `FindSharedFiles`: the folders walked and the files matched
    /// against `known.met`, at once ([`ScanListing::read`] then
    /// [`SharedFiles::apply_listing`]).
    pub fn scan(&mut self, opts: &ScanOptions, now: u32) -> ScanResult {
        let listing = ScanListing::read(opts);
        self.apply_listing(listing, now)
    }

    /// What a walk of the folders found ([`ScanListing::read`], done
    /// without the shared list, which peers and clients keep using
    /// meanwhile, aMule-org #2731) matched against `known.met`: the
    /// files known shared, the others to hash.
    pub fn apply_listing(&mut self, listing: ScanListing, now: u32) -> ScanResult {
        // Shared while the walk ran (a download completed, a file renamed
        // over EC) where the walk did not look: kept, if still there.
        let during: Vec<(Md4Hash, PathBuf)> = self
            .shared
            .iter()
            .filter(|(_, p)| !listing.seen.contains(*p))
            .map(|(h, p)| (*h, p.clone()))
            .collect();
        self.shared.clear();
        let mut result = ScanResult {
            skipped: listing.skipped,
            ..Default::default()
        };
        self.settling.clear();
        let settle = std::mem::take(&mut self.settle);
        self.dirs = listing.dirs;
        for f in listing.files {
            let found = self
                .records
                .iter()
                .rposition(|r| r.date == f.date && r.size == f.size && r.name == f.name);
            match found {
                Some(i) => {
                    // `FindKnownFile`: the record found is seen now;
                    // an older record of the hash is kept this session.
                    self.records[i].last_seen = now;
                    let hash = self.records[i].hash;
                    if self.by_hash.get(&hash) != Some(&i) {
                        self.pinned.insert((hash, f.name.clone(), f.date));
                    }
                    // The first copy found stays.
                    self.shared.entry(hash).or_insert(f.path);
                    result.known += 1;
                }
                None => {
                    // Its size and date unchanged for its wait, counted
                    // from the last change (its date): else held back, and
                    // looked at again when due.
                    let wait = settle_wait(self.hash_counts.get(&f.path).copied().unwrap_or(0));
                    let due = f.date.saturating_add(wait).max(if f.date > now {
                        now.saturating_add(wait)
                    } else {
                        0
                    });
                    if settle && self.scanned && due > now {
                        result.settling += 1;
                        self.settling.insert(f.path, due);
                    } else {
                        result.to_hash.push(f.path);
                    }
                }
            }
        }
        for (h, p) in during {
            let in_dirs = p
                .parent()
                .is_some_and(|d| self.dirs.iter().any(|s| same_dir(s, d)));
            if in_dirs && p.is_file() && self.by_hash.contains_key(&h) {
                self.shared.entry(h).or_insert(p);
            }
        }
        self.dirty |= result.known > 0;
        self.scanned = true;
        result
    }

    /// The next scan is the folder watcher's: new or changed files wait until they stop changing.
    pub fn settle_next_scan(&mut self) {
        self.settle = true;
    }

    /// A file held back by the last scan may be hashed now: time for
    /// another scan. Told once for each (the scan to come looks at it
    /// again).
    pub fn take_settle_due(&mut self, now: u32) -> bool {
        let before = self.settling.len();
        self.settling.retain(|_, due| *due > now);
        self.settling.len() < before
    }

    /// A file changed while it was hashed: its hash is not taken, and it
    /// waits as any changed file does.
    pub fn changed_while_hashing(&mut self, path: &Path, now: u32) {
        let wait = settle_wait(self.hash_counts.get(path).copied().unwrap_or(0));
        self.settling
            .insert(path.to_owned(), now.saturating_add(wait));
    }

    /// `UAPPref` (`GetNewAutoUp`): whether the files shared from now on
    /// start at automatic upload priority, or at normal.
    pub fn set_new_auto_up(&mut self, on: bool) {
        self.new_auto_up = on;
    }

    /// `ExcludeSharePatterns` for the files shared outside a scan: a
    /// completed download ([`SharedFiles::share_completed`]) and a renamed
    /// file. A scan takes [`ScanOptions::exclude`].
    pub fn set_exclude(&mut self, exclude: crate::share_exclude::ShareExclude) {
        self.exclude = exclude;
    }

    /// A download that completed (`SafeAddKFile`): known from now on, and
    /// shared unless its name is left out by `ExcludeSharePatterns`
    /// (incomplete, it was shared whatever its name). Whether it is shared.
    pub fn share_completed(
        &mut self,
        path: &Path,
        hashes: &FileHashes,
        date: u32,
        now: u32,
    ) -> bool {
        let hash = self.add_hashed(path, hashes, date, now);
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if self.exclude.matches(name) {
            self.unshare(&hash);
            return false;
        }
        true
    }

    /// Hash a file (`CHashingTask`). Blocking.
    pub fn hash(path: &Path) -> io::Result<FileHashes> {
        let f = fs::File::open(path)?;
        ed2k_hash::hash_reader(io::BufReader::with_capacity(1 << 20, f))
    }

    /// A file was hashed (`SafeAddKFile` after `CHashingTask`): record it
    /// in `known.met` and `known2_64.met`, and share it. `date` is its
    /// modification time when hashing started. A file known under another
    /// name or time takes over the record, keeping its statistics.
    pub fn add_hashed(&mut self, path: &Path, hashes: &FileHashes, date: u32, now: u32) -> Md4Hash {
        *self.hash_counts.entry(path.to_owned()).or_default() += 1;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let aich = hashes.aich_root.map(|r| r.to_string());
        match self.by_hash.get(&hashes.ed2k).copied() {
            Some(i) => {
                let f = &mut self.records[i];
                f.name = name;
                f.date = date;
                f.size = hashes.size;
                f.part_hashes = hashes.part_hashes.clone();
                f.last_seen = now;
                if aich.is_some() {
                    f.aich_hash = aich;
                }
            }
            None => self.push(KnownFile {
                date,
                hash: hashes.ed2k,
                part_hashes: hashes.part_hashes.clone(),
                name,
                size: hashes.size,
                up_priority: priority::NORMAL,
                auto_priority: self.new_auto_up,
                aich_hash: aich,
                last_seen: now,
                shared_since: now,
                ..Default::default()
            }),
        }
        if let Some(root) = hashes.aich_root {
            self.known2.append(AichHashSet {
                root,
                block_hashes: hashes.aich_blocks.clone(),
            });
        }
        self.shared
            .entry(hashes.ed2k)
            .or_insert_with(|| path.to_owned());
        self.dirty = true;
        hashes.ed2k
    }

    /// Stop sharing a file (it was deleted or its directory unshared). It
    /// stays in `known.met`.
    pub fn unshare(&mut self, hash: &Md4Hash) -> bool {
        self.shared.remove(hash).is_some()
    }

    /// `CSharedFileList::RenameFile` for a complete file: renamed on disk
    /// in its own folder, then in `known.met`. `new_name` must be a plain
    /// file name, and nothing may be there under it already.
    pub fn rename(&mut self, hash: &Md4Hash, new_name: &str) -> Result<PathBuf, RenameError> {
        if !is_bare_file_name(new_name) {
            return Err(RenameError::NotBare);
        }
        let old = self.shared.get(hash).ok_or(RenameError::NotShared)?.clone();
        let new = old.with_file_name(new_name);
        if new == old {
            return Ok(new);
        }
        // Never out of its folder, whatever the name parsed to.
        if new.parent() != old.parent() {
            return Err(RenameError::NotBare);
        }
        // Taken by another file; on a filesystem that ignores case, a new
        // case of its own name is not.
        let same_file = || match (fs::canonicalize(&new), fs::canonicalize(&old)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if fs::symlink_metadata(&new).is_ok() && !same_file() {
            return Err(RenameError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a file of that name is already there",
            )));
        }
        fs::rename(&old, &new).map_err(RenameError::Io)?;
        if let Some(f) = self.get_mut(hash) {
            f.name = new_name.to_owned();
        }
        // `RenameFile`: a file renamed to a name left out is no longer
        // shared.
        if self.exclude.matches(new_name) {
            self.shared.remove(hash);
        } else {
            self.shared.insert(*hash, new.clone());
        }
        Ok(new)
    }

    /// A shared file: what is known about it and where it is.
    pub fn get(&self, hash: &Md4Hash) -> Option<(&KnownFile, &Path)> {
        let path = self.shared.get(hash)?;
        let i = *self.by_hash.get(hash)?;
        Some((&self.records[i], path))
    }

    pub fn get_mut(&mut self, hash: &Md4Hash) -> Option<&mut KnownFile> {
        if !self.shared.contains_key(hash) {
            return None;
        }
        let i = *self.by_hash.get(hash)?;
        self.dirty = true;
        Some(&mut self.records[i])
    }

    /// `CStatisticFile::AddRequest`: a peer asked for `hash` (this session
    /// and all time). Nothing for a file not shared.
    pub fn add_request(&mut self, hash: &Md4Hash) {
        if let Some(f) = self.get_mut(hash) {
            f.all_time_requests = f.all_time_requests.saturating_add(1);
            self.session.entry(*hash).or_default().requests += 1;
        }
    }

    /// `AddAccepted`: a slot was given for `hash`.
    pub fn add_accepted(&mut self, hash: &Md4Hash) {
        if let Some(f) = self.get_mut(hash) {
            f.all_time_accepts = f.all_time_accepts.saturating_add(1);
            self.session.entry(*hash).or_default().accepts += 1;
        }
    }

    /// `AddTransferred`: `bytes` of `hash` were sent at `now` (unix time),
    /// its last upload (`SetLastUpload`).
    pub fn add_transferred(&mut self, hash: &Md4Hash, bytes: u64, now: u32) {
        if let Some(f) = self.get_mut(hash) {
            f.all_time_transferred = f.all_time_transferred.saturating_add(bytes);
            f.last_uploaded = now;
            self.session.entry(*hash).or_default().transferred += bytes;
        }
    }

    /// `hash`'s upload statistics this session.
    pub fn session_stats(&self, hash: &Md4Hash) -> FileStats {
        self.session.get(hash).copied().unwrap_or_default()
    }

    /// The shared files, by name.
    pub fn files(&self) -> Vec<(&KnownFile, &Path)> {
        let mut v: Vec<_> = self.shared.keys().filter_map(|h| self.get(h)).collect();
        v.sort_by(|a, b| a.0.name.cmp(&b.0.name).then(a.1.cmp(b.1)));
        v
    }

    /// `GetPublicSharedDirName` for every shared folder: the names peers
    /// browsing our folders see, each paired with its folder.
    pub fn public_dirs(&self) -> Vec<(String, PathBuf)> {
        public_dir_names(&self.dirs)
    }

    /// The shared files directly in `dir`.
    pub fn files_in(&self, dir: &Path) -> Vec<(&KnownFile, &Path)> {
        self.files()
            .into_iter()
            .filter(|(_, p)| p.parent().is_some_and(|d| same_dir(d, dir)))
            .collect()
    }

    /// The folders the last scan shared, sorted.
    pub fn dirs(&self) -> &[PathBuf] {
        &self.dirs
    }

    pub fn shared_count(&self) -> usize {
        self.shared.len()
    }

    /// The AICH hash set of a shared file, from `known2_64.met`.
    pub fn aich_set(&self, hash: &Md4Hash) -> Option<&AichHashSet> {
        let (f, _) = self.get(hash)?;
        let root = f.aich_hash.as_deref()?.parse().ok()?;
        self.known2.find(&root).filter(|s| s.fits_size(f.size))
    }

    /// What "Verify Local Data" checks a shared file against: where it is
    /// and the hashes it was shared under.
    pub fn verify_target(&self, hash: &Md4Hash) -> Option<crate::verify::VerifyTarget> {
        let (f, path) = self.get(hash)?;
        Some(crate::verify::VerifyTarget {
            path: path.to_owned(),
            size: f.size,
            file_hash: f.hash,
            part_hashes: f.part_hashes.clone(),
            aich_blocks: self.aich_set(hash).map(|s| s.block_hashes.clone()),
        })
    }

    /// Record a finished check (`CVerifyLocalDataEvent`): only on the file
    /// it was made on, still shared from `path` at `size`. False when it
    /// is no longer that file.
    pub fn record_verify(
        &mut self,
        hash: &Md4Hash,
        path: &Path,
        size: u64,
        date: u32,
        (md4, aich): (String, String),
    ) -> bool {
        match self.get(hash) {
            Some((f, p)) if p == path && f.size == size => {}
            _ => return false,
        }
        let Some(f) = self.get_mut(hash) else {
            return false;
        };
        f.verify_date = date;
        f.verify_corrupt_md4 = md4;
        f.verify_corrupt_aich = aich;
        true
    }

    /// Whether `known.met` needs writing.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// `PruneDuplicates`, once a scan has run this session: a hash whose
    /// answering record no scan has seen for [`KNOWN_TTL`] and that is not
    /// shared is forgotten (all its records), and kept in
    /// `knownhistory.met`; an older record of a hash goes when unseen as
    /// long, unless a scan found it this session; past [`DUPLICATE_CAP`]
    /// of them, the oldest files' go.
    pub fn prune(&mut self, now: u32) -> Pruned {
        let mut out = Pruned::default();
        if !self.scanned {
            return out;
        }
        let cutoff = now.saturating_sub(KNOWN_TTL);
        let dead: std::collections::HashSet<Md4Hash> = self
            .by_hash
            .iter()
            .filter(|(h, &i)| !self.shared.contains_key(*h) && self.records[i].last_seen < cutoff)
            .map(|(h, _)| *h)
            .collect();
        let mut keep = vec![true; self.records.len()];
        for (i, f) in self.records.iter().enumerate() {
            if self.by_hash.get(&f.hash) == Some(&i) {
                if dead.contains(&f.hash) {
                    keep[i] = false;
                    out.live += 1;
                }
                continue;
            }
            if self.pinned.contains(&(f.hash, f.name.clone(), f.date)) {
                continue;
            }
            if dead.contains(&f.hash) || f.last_seen < cutoff {
                keep[i] = false;
                out.duplicates_ttl += 1;
            }
        }
        // The cap on what is left of each hash's older records.
        let mut buckets: HashMap<Md4Hash, Vec<usize>> = HashMap::new();
        for (i, f) in self.records.iter().enumerate() {
            if keep[i]
                && self.by_hash.get(&f.hash) != Some(&i)
                && !self.pinned.contains(&(f.hash, f.name.clone(), f.date))
            {
                buckets.entry(f.hash).or_default().push(i);
            }
        }
        for (_, mut b) in buckets {
            if b.len() <= DUPLICATE_CAP {
                continue;
            }
            b.sort_by_key(|&i| std::cmp::Reverse(self.records[i].date));
            for &i in &b[DUPLICATE_CAP..] {
                keep[i] = false;
                out.duplicates_cap += 1;
            }
        }
        if out == Pruned::default() {
            return out;
        }
        let records = std::mem::take(&mut self.records);
        self.by_hash.clear();
        for (f, k) in records.into_iter().zip(keep) {
            if k {
                self.push(f);
            }
        }
        if !dead.is_empty() {
            self.history.extend(dead.iter().copied());
            let met = ed2k_formats::canceled_met::CanceledMet::from_set(&self.history);
            let _ = write_safe(
                &self.dir.join(ed2k_formats::canceled_met::HISTORY_FILE_NAME),
                &met.write(),
            );
        }
        self.dirty = true;
        out
    }

    /// `CKnownFileList::Save` and the AICH hash sets: write both files,
    /// each through a temporary file, the list pruned first as of `now`
    /// (Unix time).
    pub fn save(&mut self, now: u32) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        self.prune(now);
        let mut met = KnownMet {
            version: VERSION,
            records: self.records.iter().map(KnownFile::to_record).collect(),
            skipped: Vec::new(),
        };
        met.version = met.canonical_version();
        write_safe(&self.dir.join(KNOWN_MET), &met.write())?;
        write_safe(&self.dir.join(KNOWN2_MET), &self.known2.write())?;
        self.dirty = false;
        Ok(())
    }
}

/// `WriteCompleteFilePartStatus`: a complete file has every part, except
/// those its last check found corrupt. Those are withheld from peers: not
/// advertised, and a request for them is refused.
pub(crate) fn complete_file_parts(f: &KnownFile) -> ed2k_peer::PartStatus {
    let corrupt =
        crate::verify::corrupt_parts(&f.verify_corrupt_md4, &f.verify_corrupt_aich, f.size);
    if f.verify_date == 0 || corrupt.is_empty() {
        return ed2k_peer::PartStatus::Complete;
    }
    let count = ed2k_peer::part_status::ed2k_part_count(f.size);
    ed2k_peer::PartStatus::Parts((0..count).map(|i| !corrupt.contains(&(i as u16))).collect())
}

impl SharedFiles {
    /// The downloads shared as far as they go, all of them replaced (the
    /// download queue tells them now and then). A complete shared file
    /// answers before a download of the same hash.
    pub fn set_partial(&mut self, partial: Vec<PartialShare>) {
        self.partial = partial.into_iter().map(|p| (p.info.hash, p)).collect();
    }

    /// The downloads completing (`PerformFileComplete`): until each is a
    /// shared file, a block of it is [`COMPLETING`] to read.
    pub fn set_completing(&mut self, hashes: Vec<Md4Hash>) {
        self.completing = hashes.into_iter().collect();
    }

    /// A download shared as far as it goes, when it is one.
    pub fn partial(&self, hash: &Md4Hash) -> Option<&PartialShare> {
        self.partial.get(hash)
    }

    /// The downloads shared as far as they go.
    pub fn partials(&self) -> impl Iterator<Item = &PartialShare> {
        self.partial.values()
    }

    /// What the upload session needs to know about a shared file, or a
    /// download with parts to give.
    pub fn shared_info(&self, hash: &Md4Hash) -> Option<ed2k_peer::upload::SharedInfo> {
        let Some((f, _)) = self.get(hash) else {
            return self.partial.get(hash).map(|p| p.info.clone());
        };
        Some(ed2k_peer::upload::SharedInfo {
            hash: f.hash,
            name: f.name.clone(),
            size: f.size,
            part_hashes: f.part_hashes.clone(),
            parts: complete_file_parts(f),
            aich_root: f.aich_hash.as_deref().and_then(|s| s.parse().ok()),
            comment: self.comments.get(hash).cloned(),
        })
    }

    /// `SetFileCommentRating`: the user's comment and rating of a file
    /// (neither: none), for the peers that download it.
    pub fn set_comment(&mut self, hash: Md4Hash, comment: String, rating: u8) {
        if comment.is_empty() && rating == 0 {
            self.comments.remove(&hash);
        } else {
            self.comments.insert(hash, (comment, rating));
        }
    }

    /// Read `range` of a shared file, for an upload (`CUploadDiskIOThread`).
    /// Blocking.
    pub fn read_block(&self, hash: &Md4Hash, range: std::ops::Range<u64>) -> io::Result<Vec<u8>> {
        let path = self.block_path(hash, &range)?;
        crate::read_pool::read_range(&path, range)
    }

    /// Where `range` of a shared file is to be read from, for an upload
    /// (the coordinator's preparing of a read), with
    /// [`SharedFiles::read_block`]'s checks and errors; no disk touched.
    pub fn block_path(&self, hash: &Md4Hash, range: &std::ops::Range<u64>) -> io::Result<PathBuf> {
        let range = range.clone();
        let (size, path) = match self.get(hash) {
            Some((f, path)) => (f.size, path.to_owned()),
            // A download: only from parts it has, checked, on disk.
            None => match self.partial.get(hash) {
                Some(p) if p.info.has_range(&range) => (p.info.size, p.path.clone()),
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "not in a part we have",
                    ))
                }
                // Completing: to be read again once shared whole.
                None if self.completing.contains(hash) => {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, COMPLETING))
                }
                None => return Err(io::Error::new(io::ErrorKind::NotFound, "not shared")),
            },
        };
        if range.start > range.end || range.end > size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "outside the file",
            ));
        }
        Ok(path)
    }
}

impl ed2k_peer::upload::Shares for SharedFiles {
    fn shared(&self, hash: &Md4Hash) -> Option<ed2k_peer::upload::SharedInfo> {
        self.shared_info(hash)
    }
}
