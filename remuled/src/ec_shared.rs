// SPDX-License-Identifier: GPL-2.0-or-later
//! Shared files over external connections: what `amulecmd`'s `show
//! shared` and `reload shared` use, and the shared-file tag downloads are
//! built on.
//!
//! * `EC_OP_GET_SHARED_FILES`: one `EC_TAG_KNOWNFILE` per shared file
//!   (`Get_EC_Response_GetSharedFiles`, `CEC_SharedFile_Tag`), or those
//!   asked for by ECID.
//! * `EC_OP_SHAREDFILES_RELOAD`: the shared folders listed again, new files
//!   hashed (`CSharedFileList::Reload`); answered at once, as aMule
//!   schedules it.
//! * `EC_OP_SHARED_SET_PRIO`: a file's upload priority, or automatic.
//! * `EC_OP_SHARED_FILE_SET_COMMENT`: the user's comment and rating of a
//!   file, kept in `amule.conf` as aMule keeps them.
//! * `EC_OP_RENAME_FILE`: a complete shared file renamed on disk, in its
//!   own folder (a download in progress is renamed by the downloader,
//!   from [`crate::ec`]).
//! * `EC_OP_VERIFY_LOCAL_DATA`: a shared file checked against its hashes
//!   (`CVerifyLocalDataTask`), answered at once; the outcome is logged.
//! * `EC_OP_SET_SHARED_DIRS`: the shared folders replaced and saved, a
//!   widening change checked against the allowed roots, then a reload.
//! * `EC_OP_GET_SHARED_DIRS`: the shared folders as configured
//!   (`Get_EC_Response_GetSharedDirs`).
//!
//! The list is read when asked for, from the client's [`SharedFiles`], not
//! kept in the per-second view: a library can hold tens of thousands of
//! files.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ed2k_formats::amule_conf::ConfFile;
use ed2k_formats::known_met::{priority, KnownFile};
use ed2k_types::Md4Hash;
use remule_core::shared::{mtime, ScanOptions, SharedFiles};
use remule_ec::codes::*;
use remule_ec::{Packet, Tag};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

use crate::ec::Control;

/// `CECID`: one counter for every object EC names, whatever its kind, for
/// the life of the process. Never 0.
pub fn next_ecid() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed).wrapping_add(1).max(1)
}

/// What `CEC_SharedFile_Tag` tells of a file, downloads and shared files
/// alike.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedBase {
    pub ecid: u32,
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    /// `EC_TAG_KNOWNFILE_FILENAME`: `NNN.part` for a download, the folder
    /// for a shared file.
    pub file_name: String,
    /// `EC_TAG_KNOWNFILE_PATH`: the folder it is in.
    pub dir: String,
    /// `PR_*`, plus 10 when automatic.
    pub up_priority: u8,
    /// Its upload activity now: the clients it is the upload file of,
    /// waiting or with a slot (`GetQueuedCount`), those uploading
    /// (`GetTransferringClientCount`) and their speed together
    /// (`GetUploadDatarate`).
    pub on_queue: u32,
    pub uploading: u32,
    pub upload_speed: u64,
    /// Its complete sources, and the low and high guesses
    /// ([`complete_sources`]).
    pub complete_sources: (u16, u16, u16),
    /// This session's upload statistics (`CStatisticFile`), and all time's.
    pub requests: u32,
    pub accepts: u32,
    pub transferred: u64,
    pub requests_all: u32,
    pub accepts_all: u32,
    pub transferred_all: u64,
    /// Base32, empty when unknown.
    pub aich: String,
    pub last_upload: u32,
    pub shared_since: u32,
    /// The last "verify local data": date and the two corrupt lists.
    pub verify: Option<(u32, String, String)>,
    /// The user's own comment and rating (0 to 5, 0 for none).
    pub comment: String,
    pub rating: u8,
    /// Its media metadata, as `known.met` keeps it (`FT_MEDIA_*`).
    pub media: crate::ec_search::Media,
    /// Others' ratings and comments (`GetRatingAndComments`): a
    /// download's sources', then the Kad notes found.
    pub others: Vec<remule_core::download_queue::FileRating>,
    /// A Kad notes search for it is running.
    pub kad_comment_searching: bool,
    /// How many of the clients asking for it have each part
    /// (`m_AvailPartFrequency`), one count per part: told as its parts bar.
    pub part_frequency: Vec<u16>,
}

/// `CreateED2kLink(file, false)`: `ed2k://|file|NAME|SIZE|HASH|/`, the
/// name as `CPath::Cleanup(false)` writes it: no `/` or control
/// characters, spaces as `%20`.
pub fn ed2k_link(name: &str, size: u64, hash: &Md4Hash) -> String {
    format!(
        "ed2k://|file|{}|{}|{}|/",
        ed2k_hash::cleanup_name(name),
        size,
        hash
    )
}

/// `CEC_SharedFile_Tag(file, detail_level, NULL, name)`: a tag named
/// `name` (`EC_TAG_KNOWNFILE`, or `EC_TAG_PARTFILE` for a download, which
/// adds its own after), with others' comments (`GetRatingAndComments`)
/// and whether a Kad notes search for it runs.
pub fn shared_tag(name: u16, b: &SharedBase, detail: u8) -> Tag {
    let int = |n: u16, v: u64| Tag::int(n, v);
    let mut t = Tag::int(name, b.ecid.into());
    let mut add = |c: Tag| t.children.push(c);
    add(int(EC_TAG_KNOWNFILE_REQ_COUNT, b.requests.into()));
    add(int(EC_TAG_KNOWNFILE_REQ_COUNT_ALL, b.requests_all.into()));
    add(int(EC_TAG_KNOWNFILE_ACCEPT_COUNT, b.accepts.into()));
    add(int(EC_TAG_KNOWNFILE_ACCEPT_COUNT_ALL, b.accepts_all.into()));
    add(int(EC_TAG_KNOWNFILE_XFERRED, b.transferred));
    add(int(EC_TAG_KNOWNFILE_XFERRED_ALL, b.transferred_all));
    add(Tag::string(EC_TAG_KNOWNFILE_AICH_MASTERHASH, &b.aich));
    add(int(EC_TAG_KNOWNFILE_PRIO, b.up_priority.into()));
    let (count, lo, hi) = b.complete_sources;
    add(int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES_LOW, lo.into()));
    add(int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES_HIGH, hi.into()));
    add(int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES, count.into()));
    if name == EC_TAG_KNOWNFILE {
        // Hashing is done before a file is listed.
        add(int(EC_TAG_KNOWNFILE_HASHED_PART_COUNT, 0));
    }
    add(int(EC_TAG_KNOWNFILE_ON_QUEUE, b.on_queue.into()));
    add(int(EC_TAG_KNOWNFILE_UPLOAD_SPEED, b.upload_speed));
    add(int(EC_TAG_KNOWNFILE_UPLOADING_COUNT, b.uploading.into()));
    add(int(EC_TAG_KNOWNFILE_LAST_UPLOAD, b.last_upload.into()));
    // Only for a file verified once.
    if let Some((date, md4, aich)) = &b.verify {
        add(int(EC_TAG_KNOWNFILE_VERIFY_DATE, (*date).into()));
        add(Tag::string(EC_TAG_KNOWNFILE_VERIFY_CORRUPT_MD4, md4));
        add(Tag::string(EC_TAG_KNOWNFILE_VERIFY_CORRUPT_AICH, aich));
    }
    // The comments, four children each, read by position: user, file
    // name, rating, comment.
    let mut comments = Tag::empty(EC_TAG_PARTFILE_COMMENTS);
    for r in &b.others {
        comments.children.extend([
            Tag::string(EC_TAG_PARTFILE_COMMENTS, &r.user_name),
            Tag::string(EC_TAG_PARTFILE_COMMENTS, &r.file_name),
            Tag::int(EC_TAG_PARTFILE_COMMENTS, r.rating.into()),
            Tag::string(EC_TAG_PARTFILE_COMMENTS, &r.comment),
        ]);
    }
    add(comments);
    add(int(
        EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING,
        b.kad_comment_searching.into(),
    ));
    if detail != EC_DETAIL_UPDATE {
        add(Tag::string(EC_TAG_PARTFILE_NAME, &b.name));
        add(Tag::hash(EC_TAG_PARTFILE_HASH, b.hash.0));
        add(Tag::string(EC_TAG_KNOWNFILE_FILENAME, &b.file_name));
        add(Tag::string(EC_TAG_KNOWNFILE_PATH, &b.dir));
        add(int(EC_TAG_KNOWNFILE_SHARED_SINCE, b.shared_since.into()));
        add(int(EC_TAG_PARTFILE_SIZE_FULL, b.size));
        add(Tag::string(
            EC_TAG_PARTFILE_ED2K_LINK,
            &ed2k_link(&b.name, b.size, &b.hash),
        ));
        add(Tag::string(EC_TAG_KNOWNFILE_COMMENT, &b.comment));
        add(int(EC_TAG_KNOWNFILE_RATING, b.rating.into()));
        // `AddMediaTagsPresent`: what is known of it, nothing for the rest.
        for m in b.media.tags() {
            add(m);
        }
    }
    t
}

/// `CKnownFile::UpdatePartsInfo`: a shared file's complete sources, low
/// and high guesses, from `clients`, the parts each has of it (all of one
/// size, a flag per part) and the complete sources each knows of. The
/// count is how many of them have the rarest part; the guesses weigh it
/// against what they say, as aMule does below and above 20 of them.
pub fn complete_sources(clients: &[(&[bool], u16)]) -> (u16, u16, u16) {
    let parts = clients.first().map_or(0, |(p, _)| p.len());
    let mut freq = vec![0u16; parts];
    let mut count: Vec<u16> = Vec::with_capacity(clients.len() + 1);
    for (p, told) in clients.iter().filter(|(p, _)| p.len() == parts) {
        for (i, _) in p.iter().enumerate().filter(|(_, b)| **b) {
            freq[i] = freq[i].saturating_add(1);
        }
        count.push(*told);
    }
    let mut complete = freq.iter().copied().min().unwrap_or(0);
    count.push(complete);
    count.sort_unstable();
    let n = count.len();
    let (i, j, k) = (n >> 1, (n * 3) >> 2, (n * 7) >> 3);
    let (lo, hi);
    if n < 20 {
        lo = count[i].max(complete);
        complete = lo;
        hi = count[j].max(complete);
    } else {
        lo = complete;
        complete = count[j].max(lo);
        hi = count[k].max(complete);
    }
    (complete, lo, hi)
}

/// `PR_*` as EC sends it: plus 10 when automatic.
pub fn ec_priority(p: u32, auto: bool) -> u8 {
    (p as u8).saturating_add(if auto { 10 } else { 0 })
}

/// A shared file's base, from its `known.met` record and where it is.
pub fn shared_base(ecid: u32, f: &KnownFile, path: &Path) -> SharedBase {
    let dir = path
        .parent()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    SharedBase {
        ecid,
        hash: f.hash,
        name: f.name.clone(),
        size: f.size,
        file_name: dir.clone(),
        dir,
        up_priority: ec_priority(f.up_priority, f.auto_priority),
        // The activity comes from `SharedState::set_activity`, the session's
        // statistics from `SharedFiles::session_stats`.
        on_queue: 0,
        uploading: 0,
        upload_speed: 0,
        complete_sources: (0, 0, 0),
        requests: 0,
        accepts: 0,
        transferred: 0,
        requests_all: f.all_time_requests,
        accepts_all: f.all_time_accepts,
        transferred_all: f.all_time_transferred,
        aich: f.aich_hash.clone().unwrap_or_default(),
        last_upload: f.last_uploaded,
        shared_since: f.shared_since,
        verify: (f.verify_date != 0).then(|| {
            (
                f.verify_date,
                f.verify_corrupt_md4.clone(),
                f.verify_corrupt_aich.clone(),
            )
        }),
        comment: String::new(),
        rating: 0,
        media: crate::ec_search::Media::of_tags(&f.other_tags),
        others: Vec::new(),
        kad_comment_searching: false,
        // Zeros until clients ask (`SharedState::set_activity`).
        part_frequency: vec![0; part_count(f.size)],
    }
}

/// `GetPartCount`: the parts of a file of `size` bytes.
pub fn part_count(size: u64) -> usize {
    size.div_ceil(ed2k_types::ed2k::PARTSIZE) as usize
}

/// `m_AvailPartFrequency`: for each of `parts` parts, how many of the
/// clients have it, counting those whose parts list is that long only (as
/// `UpdatePartsInfo` counts a client's `GetUpPartCount`).
pub fn part_frequency<'a>(clients: impl IntoIterator<Item = &'a [bool]>, parts: usize) -> Vec<u16> {
    let mut freq = vec![0u16; parts];
    for p in clients.into_iter().filter(|p| p.len() == parts) {
        for (n, _) in freq.iter_mut().zip(p).filter(|(_, b)| **b) {
            *n = n.saturating_add(1);
        }
    }
    freq
}

/// The shared folders as configured: explicit, and recursive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedDirs {
    pub explicit: Vec<String>,
    pub recursive: Vec<String>,
}

/// What a shared-file request asks of the client.
#[derive(Debug)]
pub enum SharedRequest {
    /// Every shared file.
    List(oneshot::Sender<Vec<SharedBase>>),
    /// `RequestReload`.
    Reload,
    /// `RequestFolderRescan` (aMule-org #2839): a look again at one shared
    /// folder and those below it; `false` when it is not shared.
    ReloadFolder {
        path: std::path::PathBuf,
        reply: oneshot::Sender<bool>,
    },
    /// Upload priorities (`PR_AUTO` for automatic) by hash.
    SetPriority {
        files: Vec<(Md4Hash, u8)>,
        reply: oneshot::Sender<()>,
    },
    /// The configured folders.
    Dirs(oneshot::Sender<SharedDirs>),
    /// `Get_EC_Response_SetSharedDirs`: the folders to share (each with
    /// its recursive flag), saved, then a reload; the folders refused, each
    /// with its reason.
    SetDirs {
        dirs: Vec<(String, bool)>,
        reply: oneshot::Sender<Vec<(String, u8)>>,
    },
    /// `DeleteFileFromDisk`: a complete shared file off the disk and out
    /// of the list, if it is still the one the client saw.
    Delete {
        hash: Md4Hash,
        ecid: u32,
        dir: String,
        name: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// `SetFileCommentRating`: the user's comment and rating of a shared
    /// file, kept in `amule.conf`.
    /// The reply: whether the file is known. A rating above 5 is not
    /// kept.
    SetComment {
        hash: Md4Hash,
        comment: String,
        rating: u64,
        reply: oneshot::Sender<bool>,
    },
    /// `RenameFile`: a complete shared file renamed on disk.
    Rename {
        hash: Md4Hash,
        name: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// `VerifyLocalData`: a shared file read back and checked against its
    /// hashes, off the client's loop; the outcome is logged.
    Verify(Md4Hash),
}

/// Ask the client; `None` when it is gone.
async fn ask<T>(
    control: &mpsc::UnboundedSender<Control>,
    make: impl FnOnce(oneshot::Sender<T>) -> SharedRequest,
) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    control.send(Control::Shared(make(tx))).ok()?;
    rx.await.ok()
}

fn detail(req: &Packet) -> u8 {
    req.tag(EC_TAG_DETAIL_LEVEL)
        .map_or(EC_DETAIL_FULL, |t| t.as_int() as u8)
}

/// `EC_OP_SHARED_FILES`: the files asked for by ECID, else all.
pub fn shared_files_reply(req: &Packet, files: &[SharedBase]) -> Packet {
    let detail = detail(req);
    let asked: Vec<u64> = req.tags_named(EC_TAG_KNOWNFILE).map(Tag::as_int).collect();
    let mut p = Packet::new(EC_OP_SHARED_FILES);
    for f in files {
        if asked.is_empty() || asked.contains(&u64::from(f.ecid)) {
            p = p.with(shared_tag(EC_TAG_KNOWNFILE, f, detail));
        }
    }
    p
}

/// `Get_EC_Response_GetSharedDirs`.
pub fn shared_dirs_reply(d: &SharedDirs) -> Packet {
    let mut p = Packet::new(EC_OP_GET_SHARED_DIRS);
    for dir in &d.explicit {
        p = p.with(Tag::string(EC_TAG_SHAREDDIR, dir));
    }
    for dir in &d.recursive {
        p = p
            .with(Tag::string(EC_TAG_SHAREDDIR, dir).with(Tag::int(EC_TAG_SHAREDDIR_RECURSIVE, 1)));
    }
    p
}

/// The shared-file requests (`ProcessRequest2`'s cases for them); `None`
/// for any other opcode.
pub async fn answer(req: &Packet, control: &mpsc::UnboundedSender<Control>) -> Option<Packet> {
    let gone =
        || Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, "Already shutting down."));
    Some(match req.opcode {
        // amulegui's incremental updates come with the update protocol;
        // refused with aMule's reason (aMule-org #2773).
        EC_OP_GET_SHARED_FILES if detail(req) == EC_DETAIL_INC_UPDATE => Packet::new(EC_OP_FAILED)
            .with(Tag::string(
                EC_TAG_STRING,
                "Use GET_UPDATE for incremental detail.",
            )),
        EC_OP_GET_SHARED_FILES => match ask(control, SharedRequest::List).await {
            Some(files) => shared_files_reply(req, &files),
            None => gone(),
        },
        // One folder (`EC_TAG_SHAREDDIR`, aMule-org #2839), else all.
        EC_OP_SHAREDFILES_RELOAD => match req.tag(EC_TAG_SHAREDDIR) {
            Some(t) => {
                let path = std::path::PathBuf::from(t.as_str());
                match ask(control, |reply| SharedRequest::ReloadFolder { path, reply }).await {
                    Some(true) => Packet::new(EC_OP_NOOP),
                    Some(false) => Packet::new(EC_OP_FAILED)
                        .with(Tag::string(EC_TAG_STRING, "Folder is not shared.")),
                    None => gone(),
                }
            }
            None => {
                let _ = control.send(Control::Shared(SharedRequest::Reload));
                Packet::new(EC_OP_NOOP)
            }
        },
        EC_OP_SHARED_SET_PRIO => {
            // Each tag a hash, its first child the priority; anything else
            // is passed over.
            let files = req
                .tags
                .iter()
                .filter_map(|t| {
                    let hash = Md4Hash(t.as_hash()?);
                    Some((hash, t.children.first()?.as_int() as u8))
                })
                .collect();
            match ask(control, |reply| SharedRequest::SetPriority { files, reply }).await {
                Some(()) => Packet::new(EC_OP_NOOP),
                None => gone(),
            }
        }
        EC_OP_SET_SHARED_DIRS => {
            let dirs = req
                .tags_named(EC_TAG_SHAREDDIR)
                .map(|t| {
                    let recursive = t
                        .child(EC_TAG_SHAREDDIR_RECURSIVE)
                        .is_some_and(|r| r.as_int() != 0);
                    (t.as_str(), recursive)
                })
                .collect();
            match ask(control, |reply| SharedRequest::SetDirs { dirs, reply }).await {
                Some(refused) => {
                    let mut p = Packet::new(EC_OP_SET_SHARED_DIRS);
                    for (dir, reason) in refused {
                        p = p.with(
                            Tag::string(EC_TAG_SHAREDDIR_REJECTED, &dir)
                                .with(Tag::int(EC_TAG_SHAREDDIR_ERROR, reason.into())),
                        );
                    }
                    p
                }
                None => gone(),
            }
        }
        EC_OP_GET_SHARED_DIRS => match ask(control, SharedRequest::Dirs).await {
            Some(d) => shared_dirs_reply(&d),
            None => gone(),
        },
        EC_OP_SHARED_FILE_SET_COMMENT => {
            let hash = req
                .tag(EC_TAG_KNOWNFILE)
                .filter(|t| t.ty == EC_TAGTYPE_HASH16)
                .and_then(Tag::as_hash);
            // aMule reads both safely: missing, they are empty and 0.
            let comment = req
                .tag(EC_TAG_KNOWNFILE_COMMENT)
                .map(Tag::as_str)
                .unwrap_or_default();
            let rating = req.tag(EC_TAG_KNOWNFILE_RATING).map_or(0, Tag::as_int);
            if let Some(hash) = hash {
                let r = ask(control, |reply| SharedRequest::SetComment {
                    hash: Md4Hash(hash),
                    comment,
                    rating,
                    reply,
                })
                .await;
                match r {
                    None => return Some(gone()),
                    // 0 to 5 (aMule-org #2998): a known file keeps its
                    // comment and rating; an unknown one is no error.
                    Some(true) if rating > 5 => {
                        return Some(Packet::new(EC_OP_FAILED).with(Tag::string(
                            EC_TAG_STRING,
                            "Rating must be between 0 and 5.",
                        )))
                    }
                    Some(_) => {}
                }
            }
            Packet::new(EC_OP_NOOP)
        }
        EC_OP_RENAME_FILE => {
            let failed = |m: &str| Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, m));
            let Some(hash) = req
                .tag(EC_TAG_KNOWNFILE)
                .filter(|t| t.ty == EC_TAGTYPE_HASH16)
                .and_then(Tag::as_hash)
            else {
                return Some(failed("File not found."));
            };
            let name = req
                .tag(EC_TAG_PARTFILE_NAME)
                .map(Tag::as_str)
                .unwrap_or_default();
            let r = ask(control, |reply| SharedRequest::Rename {
                hash: Md4Hash(hash),
                name,
                reply,
            })
            .await;
            match r {
                Some(Ok(())) => Packet::new(EC_OP_NOOP),
                Some(Err(e)) => failed(&e),
                None => gone(),
            }
        }
        EC_OP_SHARED_FILE_SEARCH_KAD_NOTES => {
            // Answered at once; the notes come in with the download's
            // comments.
            if let Some(hash) = req
                .tag(EC_TAG_KNOWNFILE)
                .filter(|t| t.ty == EC_TAGTYPE_HASH16)
                .and_then(Tag::as_hash)
            {
                let _ = control.send(Control::KadNotes(Md4Hash(hash)));
            }
            Packet::new(EC_OP_NOOP)
        }
        EC_OP_VERIFY_LOCAL_DATA => {
            // Answered at once whatever it names, as aMule queues the task.
            if let Some(hash) = req
                .tag(EC_TAG_KNOWNFILE)
                .filter(|t| t.ty == EC_TAGTYPE_HASH16)
                .and_then(Tag::as_hash)
            {
                let _ = control.send(Control::Shared(SharedRequest::Verify(Md4Hash(hash))));
            }
            Packet::new(EC_OP_NOOP)
        }
        EC_OP_KNOWNFILE_DELETE => {
            let failed = |m: &str| Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, m));
            let hash = req
                .tag(EC_TAG_KNOWNFILE)
                .filter(|t| t.ty == EC_TAGTYPE_HASH16)
                .and_then(Tag::as_hash);
            let ecid = req
                .tag(EC_TAG_ECID)
                .filter(|t| t.is_int())
                .map(Tag::as_int)
                .filter(|&e| e != 0 && e <= u64::from(u32::MAX));
            let text = |name: u16| {
                req.tag(name)
                    .filter(|t| t.ty == EC_TAGTYPE_STRING)
                    .map(Tag::as_str)
            };
            let (Some(hash), Some(ecid), Some(dir), Some(name)) = (
                hash,
                ecid,
                text(EC_TAG_KNOWNFILE_PATH),
                text(EC_TAG_PARTFILE_NAME),
            ) else {
                return Some(failed("Invalid complete-file deletion target."));
            };
            let r = ask(control, |reply| SharedRequest::Delete {
                hash: Md4Hash(hash),
                ecid: ecid as u32,
                dir,
                name,
                reply,
            })
            .await;
            match r {
                Some(Ok(())) => Packet::new(EC_OP_NOOP),
                Some(Err(e)) => failed(&e),
                None => gone(),
            }
        }
        _ => return None,
    })
}

/// The client's side: the shared files, their ECIDs, a reload under way.
#[derive(Debug, Default)]
pub struct SharedState {
    /// Others' Kad notes of shared files (`m_kadNotes`), and the files
    /// whose notes search runs.
    kad_notes: HashMap<Md4Hash, Vec<ed2k_kad::search::NoteResult>>,
    notes_searching: std::collections::HashSet<Md4Hash>,
    /// `CommentFilter`, with `FilterComments` on.
    comment_filter: Option<String>,
    ids: HashMap<Md4Hash, u32>,
    reloading: Arc<AtomicBool>,
    /// A reload asked for while one runs: one more walk after it.
    again: Arc<AtomicBool>,
    /// The user's comments and ratings, by file (`amule.conf`'s groups
    /// named by hash).
    comments: HashMap<Md4Hash, (String, u8)>,
    /// Each file's upload activity, by ECID: on queue, uploading, speed,
    /// and its complete sources as its clients tell them.
    activity: HashMap<u32, Activity>,
    /// The parts lists of the clients asking for each file, by ECID.
    asking_parts: HashMap<u32, Vec<Vec<bool>>>,
    /// The downloads' ECIDs: a download listed with the shared files (one
    /// with parts to give) keeps its own, as aMule's part file is one
    /// object in both lists.
    download_ecids: HashMap<Md4Hash, u32>,
}

impl SharedState {
    /// The upload activity from the clients now: those with a slot
    /// (uploading) and those waiting, each counted for the file it is
    /// sent or waits for (`m_ClientUploadList`).
    pub fn set_activity(&mut self, uploads: &[crate::ec::Client], waiting: &[crate::ec::Client]) {
        self.activity.clear();
        self.asking_parts.clear();
        let mut told: HashMap<u32, Vec<(&[bool], u16)>> = HashMap::new();
        for c in uploads.iter().chain(waiting) {
            let a = self.activity.entry(c.file_ecid).or_default();
            a.0 += 1;
            if c.upload_state == crate::ec::us::UPLOADING {
                a.1 += 1;
                a.2 += c.speed;
            }
            let t = told.entry(c.file_ecid).or_default();
            if let Some(p) = &c.upload_parts {
                t.push((p, c.up_complete_sources));
                self.asking_parts
                    .entry(c.file_ecid)
                    .or_default()
                    .push(p.to_vec());
            }
        }
        for (ecid, clients) in told {
            if let Some(a) = self.activity.get_mut(&ecid) {
                a.3 = complete_sources(&clients);
            }
        }
    }

    /// A shared file's ECID, given on first use.
    pub fn ecid(&mut self, hash: &Md4Hash) -> u32 {
        *self.ids.entry(*hash).or_insert_with(next_ecid)
    }
}

/// Where a reload looks.
#[derive(Debug, Clone)]
pub struct ReloadDirs {
    pub dirs: Vec<PathBuf>,
    pub reserved: Vec<PathBuf>,
    /// The daemon's: the shared folders read again from its config
    /// directory at each reload (`FindSharedFiles` rereads the intent
    /// files), then this incoming folder. `None`: `dirs` as given.
    pub incoming: Option<(PathBuf, PathBuf)>,
    /// The download categories' folders (`GetCatPath` 1 and on), walked
    /// after the others.
    pub categories: Vec<PathBuf>,
    /// `ShareHiddenFiles`: files whose names start with a dot are shared.
    pub hidden: bool,
    /// `FollowSymlinksInShares`.
    pub follow_symlinks: bool,
    /// `ExcludeSharePatterns`: files, and folders below a recursive root,
    /// left out by name.
    pub exclude: remule_core::share_exclude::ShareExclude,
}

impl ReloadDirs {
    /// The folders a reload walks now.
    pub(crate) fn now(&self) -> ReloadDirs {
        let mut r = self.clone();
        if let Some((config, incoming)) = &self.incoming {
            r.dirs = crate::config::shared_dirs(config, self.follow_symlinks, &self.exclude);
            r.dirs.push(incoming.clone());
        }
        for c in &self.categories {
            if !r.dirs.contains(c) {
                r.dirs.push(c.clone());
            }
        }
        r
    }
}

impl SharedState {
    /// Answer `req` from `shares` (`None` when nothing is shared), with the
    /// configured folders read from `config`.
    pub fn handle(
        &mut self,
        req: SharedRequest,
        shares: Option<&Arc<Mutex<SharedFiles>>>,
        reload: &ReloadDirs,
        config: &Path,
    ) {
        match req {
            SharedRequest::List(reply) => {
                let files = match shares {
                    Some(s) => self.list(&s.lock().unwrap_or_else(|e| e.into_inner())),
                    None => Vec::new(),
                };
                let _ = reply.send(files);
            }
            SharedRequest::Reload => {
                if let Some(s) = shares {
                    self.reload(s.clone(), reload.clone());
                }
            }
            SharedRequest::ReloadFolder { path, reply } => {
                // Shared: the folder or a shared one below it, or a folder
                // inside a recursive root. remule's walk reads no file it
                // knows, so the whole share is looked at again; what the
                // folder holds is then up to date as aMule's rescan leaves
                // it.
                let now = reload.now();
                let recursive = crate::config::shared_dir_intents(config).recursive;
                let shared = now.dirs.iter().any(|d| d.starts_with(&path))
                    || recursive.iter().any(|r| path.starts_with(r));
                if shared {
                    if let Some(s) = shares {
                        self.reload(s.clone(), reload.clone());
                    }
                }
                let _ = reply.send(shared);
            }
            SharedRequest::SetDirs { dirs, reply } => {
                let refused = set_shared_dirs(config, &dirs);
                if let Some(s) = shares {
                    self.reload(s.clone(), reload.clone());
                }
                let _ = reply.send(refused);
            }
            SharedRequest::SetPriority { files, reply } => {
                if let Some(s) = shares {
                    let mut s = s.lock().unwrap_or_else(|e| e.into_inner());
                    for (hash, prio) in files {
                        if let Some(f) = s.get_mut(&hash) {
                            set_priority(f, prio);
                        }
                    }
                }
                let _ = reply.send(());
            }
            SharedRequest::Delete {
                hash,
                ecid,
                dir,
                name,
                reply,
            } => {
                let r = match shares {
                    Some(s) => self.delete(s, hash, ecid, &dir, &name),
                    None => Err(CHANGED.into()),
                };
                let _ = reply.send(r);
            }
            SharedRequest::SetComment {
                hash,
                comment,
                rating,
                reply,
            } => {
                let known = shares.is_some_and(|s| {
                    s.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&hash)
                        .is_some()
                });
                if known && rating <= 5 {
                    let rating = rating as u8;
                    // `SetLastPublishTimeKadNotes(0)`: published anew.
                    if self.set_comment(config, hash, comment.clone(), rating) {
                        if let Some(s) = shares {
                            let mut s = s.lock().unwrap_or_else(|e| e.into_inner());
                            s.set_comment(hash, comment, rating);
                            if let Some(f) = s.get_mut(&hash) {
                                f.kad_last_publish_notes = 0;
                            }
                        }
                    }
                }
                let _ = reply.send(known);
            }
            SharedRequest::Rename { hash, name, reply } => {
                let r = match shares {
                    Some(s) => rename(s, &hash, &name),
                    None => Err("File not found.".into()),
                };
                let _ = reply.send(r);
            }
            SharedRequest::Verify(hash) => {
                if let Some(s) = shares {
                    verify_local_data(s.clone(), hash);
                }
            }
            SharedRequest::Dirs(reply) => {
                let d = crate::config::shared_dir_intents(config);
                let _ = reply.send(SharedDirs {
                    explicit: d.explicit,
                    recursive: d.recursive,
                });
            }
        }
    }

    /// The comments and ratings `amule.conf` keeps (`CKnownFile::LoadComment`):
    /// a group per file, named by its hash, with `Comment` and `Rate`.
    pub fn load_comments(&mut self, config: &Path) {
        let Ok(bytes) = std::fs::read(config.join("amule.conf")) else {
            return;
        };
        let conf = ConfFile::from_bytes(&bytes);
        for (path, _) in conf.entries() {
            let Some(group) = path.strip_prefix('/').and_then(|p| p.split_once('/')) else {
                continue;
            };
            let Ok(hash) = group.0.parse::<Md4Hash>() else {
                continue;
            };
            if group.1 != "Comment" && group.1 != "Rate" {
                continue;
            }
            let get = |k: &str| conf.get(&format!("/{}/{k}", group.0));
            let comment = get("Comment").unwrap_or_default().to_owned();
            let rating = get("Rate")
                .and_then(ed2k_formats::amule_conf::parse_long)
                .map_or(0, |r| r.clamp(0, 5) as u8);
            self.comments.insert(hash, (comment, rating));
        }
    }

    /// `SetFileCommentRating`: kept, and written to `amule.conf`; neither
    /// a comment nor a rating removes the file's entries.
    /// Whether it changed.
    fn set_comment(&mut self, config: &Path, hash: Md4Hash, comment: String, rating: u8) -> bool {
        if self
            .comments
            .get(&hash)
            .map_or(("", 0), |(c, r)| (c.as_str(), *r))
            == (comment.as_str(), rating)
        {
            return false;
        }
        let group = format!("/{hash}/");
        let r = crate::config::update_conf(config, |conf| {
            if comment.is_empty() && rating == 0 {
                conf.remove(&format!("{group}Comment"));
                conf.remove(&format!("{group}Rate"));
            } else {
                conf.set(&format!("{group}Comment"), &comment);
                conf.set(&format!("{group}Rate"), &rating.to_string());
            }
        });
        if let Err(e) = r {
            warn!("{e}");
        }
        if comment.is_empty() && rating == 0 {
            self.comments.remove(&hash);
        } else {
            self.comments.insert(hash, (comment, rating));
        }
        true
    }

    /// `AddNote`: a Kad note of a shared file. Whether it was new.
    pub fn add_kad_note(&mut self, hash: Md4Hash, note: ed2k_kad::search::NoteResult) -> bool {
        remule_core::download_queue::add_note(self.kad_notes.entry(hash).or_default(), note)
    }

    /// `SetKadCommentSearchRunning`
    pub fn set_notes_searching(&mut self, hash: Md4Hash, on: bool) {
        if on {
            self.notes_searching.insert(hash);
        } else {
            self.notes_searching.remove(&hash);
        }
    }

    /// `CommentFilter` from now on (none: `FilterComments` off).
    pub fn set_comment_filter(&mut self, filter: Option<String>) {
        self.comment_filter = filter;
    }

    /// The comments and ratings read, given to the shared files for the
    /// peers that download them.
    pub fn push_comments(&self, shares: &mut SharedFiles) {
        for (hash, (comment, rating)) in &self.comments {
            shares.set_comment(*hash, comment.clone(), *rating);
        }
    }

    /// The user's comment and rating of a file, when there is either.
    pub fn comment(&self, hash: &Md4Hash) -> Option<(String, u8)> {
        self.comments.get(hash).cloned()
    }

    /// `DeleteFileFromDisk`: only the file the client saw (its hash, ECID,
    /// folder and name), and only once it is gone from the disk is it
    /// taken out of the list.
    fn delete(
        &mut self,
        shares: &Mutex<SharedFiles>,
        hash: Md4Hash,
        ecid: u32,
        dir: &str,
        name: &str,
    ) -> Result<(), String> {
        let mut s = shares.lock().unwrap_or_else(|e| e.into_inner());
        let path = match s.get(&hash) {
            Some((f, path))
                if self.ids.get(&hash) == Some(&ecid)
                    && f.name == name
                    && path.parent().map(|p| p.display().to_string()).as_deref() == Some(dir) =>
            {
                path.to_path_buf()
            }
            _ => {
                warn!("{CHANGED}");
                return Err(CHANGED.into());
            }
        };
        if let Err(e) = std::fs::remove_file(&path) {
            // A failed removal is no proof the file is still there.
            if path.exists() || e.kind() != std::io::ErrorKind::NotFound {
                let msg = format!("Could not delete '{}' from disk.", path.display());
                warn!("{msg}");
                return Err(msg);
            }
        }
        s.unshare(&hash);
        self.ids.remove(&hash);
        info!("Deleted '{}' from disk.", path.display());
        Ok(())
    }

    /// The downloads' ECIDs, for those listed with the shared files.
    pub fn set_download_ecids(&mut self, ids: HashMap<Md4Hash, u32>) {
        self.download_ecids = ids;
    }

    /// The shared files as EC tells them, each with its ECID (kept while
    /// it stays shared), then the downloads with parts to give, as aMule's
    /// shared list has its part files, each under its download's ECID.
    pub fn list(&mut self, s: &SharedFiles) -> Vec<SharedBase> {
        let partial: Vec<(KnownFile, std::path::PathBuf)> = s
            .partials()
            .filter(|p| s.get(&p.info.hash).is_none())
            .map(|p| {
                (
                    KnownFile {
                        hash: p.info.hash,
                        name: p.info.name.clone(),
                        size: p.info.size,
                        part_hashes: p.info.part_hashes.clone(),
                        up_priority: priority::HIGH,
                        auto_priority: true,
                        ..Default::default()
                    },
                    p.path.clone(),
                )
            })
            .collect();
        let mut files = s.files();
        files.extend(partial.iter().map(|(f, p)| (f, p.as_path())));
        let mut ids = HashMap::with_capacity(files.len());
        let out = files
            .iter()
            .map(|(f, path)| {
                let ecid = *ids.entry(f.hash).or_insert_with(|| {
                    self.download_ecids
                        .get(&f.hash)
                        .or_else(|| self.ids.get(&f.hash))
                        .copied()
                        .unwrap_or_else(next_ecid)
                });
                let mut b = shared_base(ecid, f, path);
                let st = s.session_stats(&f.hash);
                (b.requests, b.accepts, b.transferred) = (st.requests, st.accepts, st.transferred);
                if let Some(&(q, u, speed, complete)) = self.activity.get(&ecid) {
                    (b.on_queue, b.uploading, b.upload_speed) = (q, u, speed);
                    b.complete_sources = complete;
                }
                if let Some(asking) = self.asking_parts.get(&ecid) {
                    b.part_frequency =
                        part_frequency(asking.iter().map(Vec::as_slice), part_count(f.size));
                }
                if let Some((comment, rating)) = self.comments.get(&f.hash) {
                    b.comment = comment.clone();
                    b.rating = *rating;
                }
                if let Some(notes) = self.kad_notes.get(&f.hash) {
                    b.others = remule_core::download_queue::notes_comments(
                        notes,
                        self.comment_filter.as_deref(),
                    )
                    .collect();
                }
                b.kad_comment_searching = self.notes_searching.contains(&f.hash);
                b
            })
            .collect();
        self.ids = ids;
        out
    }

    /// `CSharedFileList::Reload`, off the client's loop: the folders
    /// listed again, then the new files hashed one by one without holding
    /// the list. One at a time; asked for again meanwhile, it walks again.
    fn reload(&self, shares: Arc<Mutex<SharedFiles>>, dirs: ReloadDirs) {
        if self.reloading.swap(true, Ordering::SeqCst) {
            self.again.store(true, Ordering::SeqCst);
            return;
        }
        let (reloading, again) = (self.reloading.clone(), self.again.clone());
        tokio::task::spawn_blocking(move || loop {
            again.store(false, Ordering::SeqCst);
            // The folders as they are now: a change made while the last
            // pass ran is walked by this one.
            reload_now(&shares, &dirs.now());
            if again.load(Ordering::SeqCst) {
                continue;
            }
            reloading.store(false, Ordering::SeqCst);
            // Asked again between the check and here: walk once more,
            // unless that request started a reload of its own.
            if !again.load(Ordering::SeqCst) || reloading.swap(true, Ordering::SeqCst) {
                break;
            }
        });
    }
}

/// `CSharedFileList::RenameFile` for a complete shared file: on disk,
/// then in `known.met`.
fn rename(shares: &Mutex<SharedFiles>, hash: &Md4Hash, name: &str) -> Result<(), String> {
    use remule_core::shared::RenameError;
    let mut s = shares.lock().unwrap_or_else(|e| e.into_inner());
    let old = match s.get(hash) {
        Some((f, _)) => f.name.clone(),
        None => return Err("File not found.".into()),
    };
    if name.is_empty() {
        return Err("Invalid file name.".into());
    }
    match s.rename(hash, name) {
        Ok(path) => {
            info!("Renamed '{old}' to '{}'.", path.display());
            if let Err(e) = s.save(crate::client::unix_now()) {
                warn!("known.met: {e}");
            }
            Ok(())
        }
        Err(RenameError::NotBare) => {
            warn!(
                "Refused to rename '{old}' to '{name}': the new name must be a plain file name, \
                 not a path."
            );
            Err("Unable to rename file.".into())
        }
        Err(RenameError::NotShared) => Err("File not found.".into()),
        Err(RenameError::Io(e)) => {
            warn!("Could not rename '{old}' to '{name}': {e}");
            Err("Unable to rename file.".into())
        }
    }
}

/// A file's upload activity: on queue, uploading, speed, complete sources.
type Activity = (u32, u32, u64, (u16, u16, u16));

/// Runs its closure when dropped.
struct Defer<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// `CKnownFile::VerifyLocalData` and `CVerifyLocalDataTask`: the check
/// runs off the client's loop, its outcome is logged as aMule logs it and
/// recorded in `known.met` if the file is still the one checked.
pub fn verify_local_data(shares: Arc<Mutex<SharedFiles>>, hash: Md4Hash) {
    verify_local_data_then(shares, hash, None);
}

/// [`verify_local_data`], clearing `running` when the check ends.
pub fn verify_local_data_then(
    shares: Arc<Mutex<SharedFiles>>,
    hash: Md4Hash,
    running: Option<Arc<std::sync::atomic::AtomicBool>>,
) {
    let clear = move || {
        if let Some(r) = &running {
            r.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    };
    let Some(target) = shares
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .verify_target(&hash)
    else {
        clear();
        return;
    };
    tokio::task::spawn_blocking(move || {
        let _done = Defer(Some(clear));
        let outcome = remule_core::verify::verify(&target);
        let (critical, line) = outcome.report(&target.path);
        if critical {
            warn!("{line}");
        } else {
            info!("{line}");
        }
        let Some(record) = outcome.record() else {
            return;
        };
        let mut s = shares.lock().unwrap_or_else(|e| e.into_inner());
        if s.record_verify(&hash, &target.path, target.size, unix_now(), record) {
            if let Err(e) = s.save(crate::client::unix_now()) {
                warn!("known.met: {e}");
            }
        }
    });
}

/// Why a folder was not shared (`EC_SHAREDDIR_ERR_*`).
pub mod shareddir_err {
    /// It does not exist, or is not a folder.
    pub const MISSING: u8 = 1;
    pub const UNREADABLE: u8 = 2;
    /// Outside the roots of `allowed-remote-dirs.dat`.
    pub const OUTSIDE_ROOTS: u8 = 3;
}

/// `Get_EC_Response_SetSharedDirs` and `SaveSharedFolders`: the new lists
/// written to `shareddir-explicit.dat` and `shareddir-recursive.dat`. Only a
/// change that widens what is shared is checked (a new folder, or one made
/// recursive): it must exist, be readable and lie inside the allowed roots.
/// A refused change to a folder already shared keeps it as it was. Returns
/// the refused folders, as sent, with their reasons.
pub fn set_shared_dirs(config: &Path, dirs: &[(String, bool)]) -> Vec<(String, u8)> {
    use ed2k_formats::shareddir_dat::{EXPLICIT_FILE_NAME, RECURSIVE_FILE_NAME};
    let stored = crate::config::shared_dir_intents(config);
    let roots = crate::prefs::allowed_remote_dirs(config);
    let mut explicit: Vec<String> = Vec::new();
    let mut recursive: Vec<String> = Vec::new();
    let mut refused = Vec::new();
    // Two entries naming one folder: the later wins.
    let mut place = |dir: String, rec: bool| {
        let same = |d: &String| same_dir(d, &dir);
        explicit.retain(|d| !same(d));
        recursive.retain(|d| !same(d));
        if rec {
            recursive.push(dir);
        } else {
            explicit.push(dir);
        }
    };
    for (raw, want_recursive) in dirs {
        let path = Path::new(raw);
        let canon = canonical(path);
        let found = stored
            .explicit
            .iter()
            .map(|d| (d, false))
            .chain(stored.recursive.iter().map(|d| (d, true)))
            .find(|(d, _)| same_dir(d, raw) || canonical(Path::new(d)) == canon);
        let widening = match found {
            None => true,
            Some((_, was_recursive)) => *want_recursive && !was_recursive,
        };
        if widening {
            let reason = if !path.is_dir() {
                shareddir_err::MISSING
            } else if std::fs::read_dir(path).is_err() {
                shareddir_err::UNREADABLE
            } else if !crate::prefs::canonical_for_containment(path)
                .is_some_and(|c| crate::prefs::within_roots(&c, &roots))
            {
                shareddir_err::OUTSIDE_ROOTS
            } else {
                0
            };
            if reason != 0 {
                refused.push((raw.clone(), reason));
                if let Some((d, was_recursive)) = found {
                    place(d.clone(), was_recursive);
                }
                continue;
            }
        }
        match (widening, found) {
            (false, Some((d, _))) => place(d.clone(), *want_recursive),
            _ => place(canon.display().to_string(), *want_recursive),
        }
    }
    for (name, list) in [
        (EXPLICIT_FILE_NAME, &explicit),
        (RECURSIVE_FILE_NAME, &recursive),
    ] {
        let text: String = list.iter().map(|d| format!("{d}\n")).collect();
        if let Err(e) = std::fs::write(config.join(name), text) {
            warn!("{name}: {e}");
        }
    }
    refused
}

use crate::prefs::{canonical, same_dir};

const CHANGED: &str = "The selected file has changed or is not a complete file.";

/// `SetAutoUpPriority` / `SetUpPriority`. Automatic starts as
/// `UpdateAutoUpPriority` puts a file nobody is queued for: high.
fn set_priority(f: &mut KnownFile, prio: u8) {
    if u32::from(prio) == priority::AUTO {
        f.auto_priority = true;
        f.up_priority = priority::HIGH;
    } else {
        f.auto_priority = false;
        f.up_priority = prio.into();
    }
}

fn unix_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

/// The "failsafe for crash on file hashing": known.met saved once 30 GiB
/// of new hashes would be lost to a crash, at most once in 5 minutes
/// (each save rewrites the whole file).
#[derive(Debug)]
pub struct HashFailsafe {
    bytes: u64,
    last_save: std::time::Instant,
}

impl HashFailsafe {
    pub const BYTES: u64 = 30 * 1024 * 1024 * 1024;
    pub const WINDOW: std::time::Duration = std::time::Duration::from_secs(5 * 60);

    pub fn new(now: std::time::Instant) -> HashFailsafe {
        HashFailsafe {
            bytes: 0,
            last_save: now,
        }
    }

    /// A file of `size` hashed: whether to save now. The bytes keep
    /// counting while the window holds a save back.
    pub fn hashed(&mut self, size: u64, now: std::time::Instant) -> bool {
        self.bytes += size;
        if self.bytes >= Self::BYTES && now.duration_since(self.last_save) >= Self::WINDOW {
            self.bytes = 0;
            self.last_save = now;
            return true;
        }
        false
    }
}

/// `CHashingTask`: each file hashed without holding the list, then
/// recorded and shared at once, known.met saved now and then
/// ([`HashFailsafe`]). How many were. Blocking.
pub fn hash_new(shares: &Mutex<SharedFiles>, to_hash: &[std::path::PathBuf]) -> usize {
    hash_new_until(shares, to_hash, &AtomicBool::new(false))
}

/// [`hash_new`], given up between two files once `stop` is set (the
/// daemon shutting down: what was hashed is saved with the rest).
pub fn hash_new_until(
    shares: &Mutex<SharedFiles>,
    to_hash: &[std::path::PathBuf],
    stop: &AtomicBool,
) -> usize {
    let mut new = 0usize;
    let mut failsafe = HashFailsafe::new(std::time::Instant::now());
    for p in to_hash {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(date) = std::fs::metadata(p).map(|m| mtime(&m)) else {
            continue;
        };
        match SharedFiles::hash(p) {
            Ok(h) => {
                let mut s = shares.lock().unwrap_or_else(|e| e.into_inner());
                // Changed meanwhile (aMule-org #3030): that hash is of no
                // file; it waits as a changed one.
                let after = std::fs::metadata(p).map(|m| (mtime(&m), m.len())).ok();
                if after != Some((date, h.size)) {
                    info!(
                        "{} changed while hashed: hashed again once it stops changing",
                        p.display()
                    );
                    s.changed_while_hashing(p, unix_now());
                    continue;
                }
                s.add_hashed(p, &h, date, unix_now());
                info!("hashed {}", p.display());
                new += 1;
                if failsafe.hashed(h.size, std::time::Instant::now()) {
                    tracing::debug!("Failsafe for crash on file hashing creation");
                    if let Err(e) = s.save(unix_now()) {
                        warn!("known.met: {e}");
                    }
                }
            }
            Err(e) => warn!("{}: {e}", p.display()),
        }
    }
    new
}

/// One walk: blocking.
pub fn reload_now(shares: &Mutex<SharedFiles>, dirs: &ReloadDirs) {
    info!("Reloading shared files...");
    let opts = ScanOptions {
        dirs: dirs.dirs.clone(),
        reserved: dirs.reserved.clone(),
        hidden: dirs.hidden,
        no_follow_symlinks: !dirs.follow_symlinks,
        exclude: dirs.exclude.clone(),
    };
    // The folders walked without the shared list (aMule-org #2731): peers
    // and clients keep being answered meanwhile; only the match against
    // known.met holds it.
    let listing = remule_core::shared::ScanListing::read(&opts);
    let (before, to_hash) = {
        let mut s = shares.lock().unwrap_or_else(|e| e.into_inner());
        let before = s.shared_count();
        let r = s.apply_listing(listing, unix_now());
        for (d, why) in &r.skipped {
            warn!("{}: not shared ({why})", d.display());
        }
        (before, r.to_hash)
    };
    let new = hash_new(shares, &to_hash);
    let mut s = shares.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.save(crate::client::unix_now()) {
        warn!("known.met: {e}");
    }
    if new > 0 {
        info!(
            "Discovered {new} new shared file{}",
            if new == 1 { "" } else { "s" }
        );
    }
    info!("sharing {} files (was {before})", s.shared_count());
}
