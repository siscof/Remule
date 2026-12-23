// SPDX-License-Identifier: GPL-2.0-or-later
//! Shared files over external connections: the shared-file tag, the
//! replies, the client's side (ECIDs, priorities, a reload), and an EC
//! client listing, prioritising and reloading a running daemon's shares.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed2k_formats::known_met::{priority, KnownFile, KnownMet};
use ed2k_types::Md4Hash;
use remule_core::shared::SharedFiles;
use remule_ec::codes::*;
use remule_ec::{Client, ConnectOptions, Packet, Tag};

use crate::config;
use crate::ec_shared::{
    self, next_ecid, ReloadDirs, SharedBase, SharedDirs, SharedRequest, SharedState,
};
use crate::test_ports::free_port;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("remuled-ecsh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SECRET: &str = "5ebe2294ecd0e0f08eab7690d2a6ee69"; // md5("secret")

fn base() -> SharedBase {
    SharedBase {
        ecid: 42,
        hash: Md4Hash([0x5A; 16]),
        name: "book.pdf".into(),
        size: 1234,
        file_name: "/srv/share".into(),
        dir: "/srv/share".into(),
        up_priority: 12,
        on_queue: 3,
        uploading: 1,
        upload_speed: 2_048,
        complete_sources: (4, 3, 6),
        requests: 2,
        accepts: 1,
        transferred: 5_000,
        requests_all: 7,
        accepts_all: 3,
        transferred_all: 99_999,
        aich: "AICHROOT".into(),
        last_upload: 1_700_000_000,
        shared_since: 1_600_000_000,
        verify: None,
        comment: "mine".into(),
        rating: 4,
        media: crate::ec_search::Media {
            length: 215,
            artist: "An Artist".into(),
            ..Default::default()
        },
        others: Vec::new(),
        kad_comment_searching: false,
        part_frequency: Vec::new(),
    }
}

fn names(t: &Tag) -> Vec<u16> {
    t.children.iter().map(|c| c.name).collect()
}

#[test]
fn shared_files_are_told_as_cec_shared_file_tag_tells_them() {
    let b = base();
    let t = ec_shared::shared_tag(EC_TAG_KNOWNFILE, &b, EC_DETAIL_FULL);
    assert_eq!((t.name, t.as_int()), (EC_TAG_KNOWNFILE, 42));
    // aMule's order, the hashing count for a known file only.
    assert_eq!(
        names(&t),
        [
            EC_TAG_KNOWNFILE_REQ_COUNT,
            EC_TAG_KNOWNFILE_REQ_COUNT_ALL,
            EC_TAG_KNOWNFILE_ACCEPT_COUNT,
            EC_TAG_KNOWNFILE_ACCEPT_COUNT_ALL,
            EC_TAG_KNOWNFILE_XFERRED,
            EC_TAG_KNOWNFILE_XFERRED_ALL,
            EC_TAG_KNOWNFILE_AICH_MASTERHASH,
            EC_TAG_KNOWNFILE_PRIO,
            EC_TAG_KNOWNFILE_COMPLETE_SOURCES_LOW,
            EC_TAG_KNOWNFILE_COMPLETE_SOURCES_HIGH,
            EC_TAG_KNOWNFILE_COMPLETE_SOURCES,
            EC_TAG_KNOWNFILE_HASHED_PART_COUNT,
            EC_TAG_KNOWNFILE_ON_QUEUE,
            EC_TAG_KNOWNFILE_UPLOAD_SPEED,
            EC_TAG_KNOWNFILE_UPLOADING_COUNT,
            EC_TAG_KNOWNFILE_LAST_UPLOAD,
            EC_TAG_PARTFILE_COMMENTS,
            EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING,
            EC_TAG_PARTFILE_NAME,
            EC_TAG_PARTFILE_HASH,
            EC_TAG_KNOWNFILE_FILENAME,
            EC_TAG_KNOWNFILE_PATH,
            EC_TAG_KNOWNFILE_SHARED_SINCE,
            EC_TAG_PARTFILE_SIZE_FULL,
            EC_TAG_PARTFILE_ED2K_LINK,
            EC_TAG_KNOWNFILE_COMMENT,
            EC_TAG_KNOWNFILE_RATING,
            EC_TAG_KNOWNFILE_MEDIA_LENGTH,
            EC_TAG_KNOWNFILE_MEDIA_ARTIST,
        ]
    );
    // What amulecmd's `show shared` prints: hash, folder and name,
    // priority, requests, accepts, bytes, ratio.
    assert_eq!(t.child_str(EC_TAG_KNOWNFILE_FILENAME), "/srv/share");
    assert_eq!(t.child_str(EC_TAG_PARTFILE_NAME), "book.pdf");
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_PRIO), 12);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_REQ_COUNT_ALL), 7);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_ACCEPT_COUNT_ALL), 3);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_XFERRED_ALL), 99_999);
    // Its media metadata, only what is known.
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_MEDIA_LENGTH), 215);
    assert_eq!(t.child_str(EC_TAG_KNOWNFILE_MEDIA_ARTIST), "An Artist");
    assert!(!t.has(EC_TAG_KNOWNFILE_MEDIA_CODEC));
    // This session's.
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_REQ_COUNT), 2);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_ACCEPT_COUNT), 1);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_XFERRED), 5_000);
    // Its complete sources and the guesses.
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES), 4);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES_LOW), 3);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES_HIGH), 6);
    // Its upload activity.
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_ON_QUEUE), 3);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_UPLOADING_COUNT), 1);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_UPLOAD_SPEED), 2_048);
    assert_eq!(t.child_int(EC_TAG_PARTFILE_SIZE_FULL), 1234);
    assert_eq!(t.child_str(EC_TAG_KNOWNFILE_AICH_MASTERHASH), "AICHROOT");
    assert_eq!(
        t.child_str(EC_TAG_PARTFILE_ED2K_LINK),
        format!("ed2k://|file|book.pdf|1234|{}|/", "5A".repeat(16))
    );
    // UPDATE: no names; a verified file says when and what.
    let upd = ec_shared::shared_tag(EC_TAG_KNOWNFILE, &b, EC_DETAIL_UPDATE);
    assert!(!upd.has(EC_TAG_PARTFILE_NAME) && !upd.has(EC_TAG_PARTFILE_HASH));
    assert!(!upd.has(EC_TAG_KNOWNFILE_VERIFY_DATE));
    let v = SharedBase {
        verify: Some((5, "1,2".into(), String::new())),
        ..b.clone()
    };
    let t = ec_shared::shared_tag(EC_TAG_KNOWNFILE, &v, EC_DETAIL_UPDATE);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_VERIFY_DATE), 5);
    assert_eq!(t.child_str(EC_TAG_KNOWNFILE_VERIFY_CORRUPT_MD4), "1,2");
    // A download's base: no hashing count.
    let p = ec_shared::shared_tag(EC_TAG_PARTFILE, &b, EC_DETAIL_FULL);
    assert!(!p.has(EC_TAG_KNOWNFILE_HASHED_PART_COUNT));

    // The reply: all, or those asked for by ECID.
    let files = vec![
        SharedBase { ecid: 1, ..base() },
        SharedBase { ecid: 2, ..base() },
    ];
    let all = ec_shared::shared_files_reply(&Packet::new(EC_OP_GET_SHARED_FILES), &files);
    assert_eq!((all.opcode, all.tags.len()), (EC_OP_SHARED_FILES, 2));
    let one = ec_shared::shared_files_reply(
        &Packet::new(EC_OP_GET_SHARED_FILES).with(Tag::int(EC_TAG_KNOWNFILE, 2)),
        &files,
    );
    assert_eq!(one.tags.len(), 1);
    assert_eq!(one.tags[0].as_int(), 2);

    // The folders: explicit ones plain, recursive roots marked.
    let d = ec_shared::shared_dirs_reply(&SharedDirs {
        explicit: vec!["/a".into()],
        recursive: vec!["/b".into()],
    });
    assert_eq!(d.opcode, EC_OP_GET_SHARED_DIRS);
    assert_eq!(d.tags[0].as_str(), "/a");
    assert!(d.tags[0].children.is_empty());
    assert_eq!(d.tags[1].as_str(), "/b");
    assert_eq!(d.tags[1].child_int(EC_TAG_SHAREDDIR_RECURSIVE), 1);
}

#[test]
fn ecids_are_one_counter_and_last_while_shared() {
    let (a, b) = (next_ecid(), next_ecid());
    assert!(a != 0 && b != 0 && a != b);

    let d = TempDir::new("ids");
    let share = d.0.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("a.bin"), b"aaaa").unwrap();
    std::fs::write(share.join("b.bin"), b"bbbbbb").unwrap();
    let shares = Mutex::new(SharedFiles::load(&d.0).unwrap());
    let dirs = ReloadDirs {
        dirs: vec![share.clone()],
        reserved: Vec::new(),
        incoming: None,
        categories: Vec::new(),
        hidden: false,
        follow_symlinks: true,
        exclude: Default::default(),
    };
    ec_shared::reload_now(&shares, &dirs);
    let mut st = SharedState::default();
    let first = st.list(&shares.lock().unwrap());
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].name, "a.bin");
    assert_eq!(first[0].dir, share.display().to_string());
    assert_eq!(
        first[0].file_name, first[0].dir,
        "a shared file's FILENAME is its folder"
    );
    // New files share at automatic priority.
    assert_eq!(first[0].up_priority, 11);
    let again = st.list(&shares.lock().unwrap());
    assert_eq!(
        first.iter().map(|f| f.ecid).collect::<Vec<_>>(),
        again.iter().map(|f| f.ecid).collect::<Vec<_>>()
    );
    // Gone and back: a new ID; the other keeps its own.
    std::fs::remove_file(share.join("a.bin")).unwrap();
    ec_shared::reload_now(&shares, &dirs);
    assert_eq!(st.list(&shares.lock().unwrap()).len(), 1);
    std::fs::write(share.join("a.bin"), b"aaaa").unwrap();
    ec_shared::reload_now(&shares, &dirs);
    let back = st.list(&shares.lock().unwrap());
    assert_ne!(back[0].ecid, first[0].ecid);
    assert_eq!(back[1].ecid, first[1].ecid);
}

/// Each file's upload activity, from the clients (`m_ClientUploadList`):
/// all of those it is the upload file of, those uploading and their
/// speed; its statistics this session; its last upload.
#[test]
fn a_file_tells_its_upload_activity() {
    use crate::ec::{us, Client};
    let d = TempDir::new("activity");
    let share = d.0.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("a.bin"), b"aaaa").unwrap();
    std::fs::write(share.join("b.bin"), b"bbbbbb").unwrap();
    let shares = Mutex::new(SharedFiles::load(&d.0).unwrap());
    let dirs = ReloadDirs {
        dirs: vec![share.clone()],
        reserved: Vec::new(),
        incoming: None,
        categories: Vec::new(),
        hidden: false,
        follow_symlinks: true,
        exclude: Default::default(),
    };
    ec_shared::reload_now(&shares, &dirs);
    let mut st = SharedState::default();
    let first = st.list(&shares.lock().unwrap());
    let (a, b) = (first[0].ecid, first[1].ecid);
    let client = |file_ecid, upload_state, speed| Client {
        file_ecid,
        upload_state,
        speed,
        ..Default::default()
    };
    st.set_activity(
        &[
            client(a, us::UPLOADING, 1000),
            client(a, us::UPLOADING, 500),
        ],
        &[
            client(a, us::ONUPLOADQUEUE, 0),
            client(b, us::ONUPLOADQUEUE, 0),
        ],
    );
    let hash_a = first[0].hash;
    {
        let mut s = shares.lock().unwrap();
        s.add_request(&hash_a);
        s.add_accepted(&hash_a);
        s.add_transferred(&hash_a, 4, 1_700_000_123);
    }
    let l = st.list(&shares.lock().unwrap());
    assert_eq!(
        (l[0].on_queue, l[0].uploading, l[0].upload_speed),
        (3, 2, 1500)
    );
    assert_eq!(
        (l[1].on_queue, l[1].uploading, l[1].upload_speed),
        (1, 0, 0)
    );
    assert_eq!((l[0].requests, l[0].accepts, l[0].transferred), (1, 1, 4));
    assert_eq!(l[0].last_upload, 1_700_000_123);
    assert_eq!((l[1].requests, l[1].last_upload), (0, 0));
    // Nobody now: nothing.
    st.set_activity(&[], &[]);
    let l = st.list(&shares.lock().unwrap());
    assert_eq!((l[0].on_queue, l[0].uploading), (0, 0));
}

#[tokio::test]
async fn priorities_are_set_as_amule_sets_them() {
    let d = TempDir::new("prio");
    let share = d.0.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("x.bin"), b"xyz").unwrap();
    let shares = Arc::new(Mutex::new(SharedFiles::load(&d.0).unwrap()));
    let dirs = ReloadDirs {
        dirs: vec![share.clone()],
        reserved: Vec::new(),
        incoming: None,
        categories: Vec::new(),
        hidden: false,
        follow_symlinks: true,
        exclude: Default::default(),
    };
    ec_shared::reload_now(&shares, &dirs);
    let hash = shares.lock().unwrap().files()[0].0.hash;
    let mut st = SharedState::default();
    let mut set = |prio: u8| {
        let (reply, _rx) = tokio::sync::oneshot::channel();
        st.handle(
            SharedRequest::SetPriority {
                // An unknown file is passed over.
                files: vec![(Md4Hash([1; 16]), 0), (hash, prio)],
                reply,
            },
            Some(&shares),
            &dirs,
            &d.0,
        );
        let s = shares.lock().unwrap();
        let f: KnownFile = s.get(&hash).unwrap().0.clone();
        (f.up_priority, f.auto_priority)
    };
    assert_eq!(set(priority::VERY_HIGH as u8), (priority::VERY_HIGH, false));
    assert_eq!(set(priority::LOW as u8), (priority::LOW, false));
    // Automatic: high, as for a file nobody is queued for.
    assert_eq!(set(priority::AUTO as u8), (priority::HIGH, true));
    // Kept in known.met.
    shares
        .lock()
        .unwrap()
        .save(crate::client::unix_now())
        .unwrap();
    let met = KnownMet::read(&std::fs::read(d.0.join("known.met")).unwrap()).unwrap();
    let f = KnownFile::from_record(&met.records[0]).unwrap();
    assert_eq!((f.up_priority, f.auto_priority), (priority::HIGH, true));
}

/// A daemon sharing a folder: an EC client lists the shared files, sets a
/// priority, reads the folders, adds a file and asks for a reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ec_client_lists_prioritises_and_reloads_shared_files() {
    let d = TempDir::new("drive");
    let amule = d.0.join("amule");
    let share = d.0.join("share");
    std::fs::create_dir_all(&amule).unwrap();
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("first.txt"), b"the first shared file").unwrap();
    std::fs::write(
        amule.join("shareddir.dat"),
        format!("{}\n", share.display()),
    )
    .unwrap();
    let (port, ec_port) = (free_port(), free_port());
    std::fs::write(
        amule.join("amule.conf"),
        format!(
            "[eMule]\nPort={port}\nConnectToKad=0\nConnectToED2K=0\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\n\
             ECPassword={SECRET}\n"
        ),
    )
    .unwrap();
    let loaded = config::load(&amule).unwrap();
    let daemon = tokio::spawn(crate::client::run(
        loaded.client,
        Vec::new(),
        Vec::new(),
        std::future::pending(),
    ));
    let mut tries = 0;
    while tokio::net::TcpStream::connect(("127.0.0.1", ec_port))
        .await
        .is_err()
    {
        tries += 1;
        assert!(tries < 100, "the daemon never listened for EC");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let share2 = share.clone();
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        // What `show shared` sends: no detail level, FULL.
        let list = |c: &mut Client| c.request(&Packet::new(EC_OP_GET_SHARED_FILES)).unwrap();
        let l = list(&mut c);
        assert_eq!(l.opcode, EC_OP_SHARED_FILES);
        // The incoming folder is shared too, and empty.
        assert_eq!(l.tags.len(), 1, "{l:?}");
        let f = &l.tags[0];
        assert_eq!(f.child_str(EC_TAG_PARTFILE_NAME), "first.txt");
        assert_eq!(f.child_int(EC_TAG_PARTFILE_SIZE_FULL), 21);
        assert_eq!(
            f.child_str(EC_TAG_KNOWNFILE_FILENAME),
            share2.display().to_string()
        );
        let hash = f.child(EC_TAG_PARTFILE_HASH).unwrap().as_hash().unwrap();
        let ecid = f.as_int();

        // Very high, by hash, as amulegui sends it.
        let r = c
            .request(
                &Packet::new(EC_OP_SHARED_SET_PRIO).with(
                    Tag::hash(EC_TAG_KNOWNFILE, hash).with(Tag::int(EC_TAG_KNOWNFILE_PRIO, 3)),
                ),
            )
            .unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        let l = list(&mut c);
        assert_eq!(l.tags[0].child_int(EC_TAG_KNOWNFILE_PRIO), 3);
        assert_eq!(l.tags[0].as_int(), ecid, "the same ECID");

        // The folders as configured.
        let dirs = c.request(&Packet::new(EC_OP_GET_SHARED_DIRS)).unwrap();
        assert_eq!(dirs.opcode, EC_OP_GET_SHARED_DIRS);
        assert_eq!(dirs.tags.len(), 1);
        assert_eq!(dirs.tags[0].as_str(), share2.display().to_string());

        // A folder not shared is refused by name (aMule-org #2839).
        let r = c
            .request(
                &Packet::new(EC_OP_SHAREDFILES_RELOAD)
                    .with(Tag::string(EC_TAG_SHAREDDIR, "/nowhere/shared")),
            )
            .unwrap();
        assert_eq!(r.opcode, EC_OP_FAILED);
        assert_eq!(r.message().as_deref(), Some("Folder is not shared."));
        // A new file, and a look again at its folder: answered at once,
        // the file there soon.
        std::fs::write(share2.join("second.txt"), b"another one").unwrap();
        let r = c
            .request(
                &Packet::new(EC_OP_SHAREDFILES_RELOAD)
                    .with(Tag::string(EC_TAG_SHAREDDIR, &share2.display().to_string())),
            )
            .unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        let mut got = 0;
        for _ in 0..50 {
            got = list(&mut c).tags.len();
            if got == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(got, 2, "the reload never found the new file");
        let l = list(&mut c);
        assert_eq!(l.tags[1].child_str(EC_TAG_PARTFILE_NAME), "second.txt");
        // The first kept its ECID and priority through the reload.
        assert_eq!(l.tags[0].as_int(), ecid);
        assert_eq!(l.tags[0].child_int(EC_TAG_KNOWNFILE_PRIO), 3);

        // Deleting a complete file, as amuleapi asks it: only the one the
        // client saw (hash, ECID, folder, name).
        let second = &l.tags[1];
        let h2 = second
            .child(EC_TAG_PARTFILE_HASH)
            .unwrap()
            .as_hash()
            .unwrap();
        let id2 = second.as_int();
        let del = |hash: [u8; 16], ecid: u64, dir: &str, name: &str| {
            Packet::new(EC_OP_KNOWNFILE_DELETE)
                .with(Tag::hash(EC_TAG_KNOWNFILE, hash))
                .with(Tag::int(EC_TAG_ECID, ecid))
                .with(Tag::string(EC_TAG_KNOWNFILE_PATH, dir))
                .with(Tag::string(EC_TAG_PARTFILE_NAME, name))
        };
        let dir = share2.display().to_string();
        let changed = "The selected file has changed or is not a complete file.";
        for stale in [
            del(h2, id2 + 1000, &dir, "second.txt"),
            del(h2, id2, &dir, "other.txt"),
            del(h2, id2, "/elsewhere", "second.txt"),
        ] {
            let r = c.request(&stale).unwrap();
            assert_eq!(r.message().unwrap(), changed);
        }
        let r = c
            .request(&Packet::new(EC_OP_KNOWNFILE_DELETE).with(Tag::int(EC_TAG_ECID, id2)))
            .unwrap();
        assert_eq!(
            r.message().unwrap(),
            "Invalid complete-file deletion target."
        );
        assert!(share2.join("second.txt").exists());
        let r = c.request(&del(h2, id2, &dir, "second.txt")).unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        assert!(!share2.join("second.txt").exists(), "off the disk");
        let l = list(&mut c);
        assert_eq!(l.tags.len(), 1, "out of the list");
        assert_eq!(l.tags[0].child_str(EC_TAG_PARTFILE_NAME), "first.txt");

        // The user's comment and rating.
        let r = c
            .request(
                &Packet::new(EC_OP_SHARED_FILE_SET_COMMENT)
                    .with(Tag::hash(EC_TAG_KNOWNFILE, hash))
                    .with(Tag::string(EC_TAG_KNOWNFILE_COMMENT, "nice file"))
                    .with(Tag::int(EC_TAG_KNOWNFILE_RATING, 4)),
            )
            .unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        let l = list(&mut c);
        assert_eq!(l.tags[0].child_str(EC_TAG_KNOWNFILE_COMMENT), "nice file");
        assert_eq!(l.tags[0].child_int(EC_TAG_KNOWNFILE_RATING), 4);
        // A rating past 5 refused, the saved one kept (aMule-org #2998); an
        // unknown file is no error.
        let rate = |h: [u8; 16], r: u64| {
            Packet::new(EC_OP_SHARED_FILE_SET_COMMENT)
                .with(Tag::hash(EC_TAG_KNOWNFILE, h))
                .with(Tag::string(EC_TAG_KNOWNFILE_COMMENT, "changed"))
                .with(Tag::int(EC_TAG_KNOWNFILE_RATING, r))
        };
        let r = c.request(&rate(hash, 6)).unwrap();
        assert_eq!(
            (r.opcode, r.message().unwrap().as_str()),
            (EC_OP_FAILED, "Rating must be between 0 and 5.")
        );
        let l = list(&mut c);
        assert_eq!(l.tags[0].child_str(EC_TAG_KNOWNFILE_COMMENT), "nice file");
        assert_eq!(l.tags[0].child_int(EC_TAG_KNOWNFILE_RATING), 4);
        assert_eq!(c.request(&rate([9; 16], 6)).unwrap().opcode, EC_OP_NOOP);

        // Renamed in its folder; never out of it.
        let rename = |hash: [u8; 16], name: &str| {
            Packet::new(EC_OP_RENAME_FILE)
                .with(Tag::hash(EC_TAG_KNOWNFILE, hash))
                .with(Tag::string(EC_TAG_PARTFILE_NAME, name))
        };
        for (h, name, why) in [
            (hash, "../out.txt", "Unable to rename file."),
            (hash, "", "Invalid file name."),
            ([9; 16], "x.txt", "File not found."),
        ] {
            let r = c.request(&rename(h, name)).unwrap();
            assert_eq!(
                (r.opcode, r.message().unwrap().as_str()),
                (EC_OP_FAILED, why)
            );
        }
        let r = c.request(&rename(hash, "renamed.txt")).unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        assert!(share2.join("renamed.txt").exists() && !share2.join("first.txt").exists());
        let l = list(&mut c);
        assert_eq!(l.tags[0].child_str(EC_TAG_PARTFILE_NAME), "renamed.txt");
        assert_eq!(l.tags[0].as_int(), ecid, "the same file");

        // Verified: answered at once, the outcome in the log.
        let r = c
            .request(&Packet::new(EC_OP_VERIFY_LOCAL_DATA).with(Tag::hash(EC_TAG_KNOWNFILE, hash)))
            .unwrap();
        assert_eq!(r.opcode, EC_OP_NOOP);
        // Recorded once done, as the file's verify tags.
        let mut verified = None;
        for _ in 0..50 {
            let l = list(&mut c);
            if let Some(t) = l.tags[0].child(EC_TAG_KNOWNFILE_VERIFY_DATE) {
                verified = Some((
                    t.as_int(),
                    l.tags[0].child_str(EC_TAG_KNOWNFILE_VERIFY_CORRUPT_MD4),
                ));
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let (date, md4) = verified.expect("the check was never recorded");
        assert!(date > 0);
        assert_eq!(md4, "", "nothing corrupt");

        assert_eq!(
            c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap().opcode,
            EC_OP_NOOP
        );
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    // The priority set over EC is in known.met after the shutdown.
    let met = KnownMet::read(&std::fs::read(amule.join("known.met")).unwrap()).unwrap();
    let first = met
        .records
        .iter()
        .filter_map(|r| KnownFile::from_record(r).ok())
        .find(|f| f.name == "renamed.txt")
        .unwrap();
    assert_eq!(
        (first.up_priority, first.auto_priority),
        (priority::VERY_HIGH, false)
    );
    // The check is recorded, clean.
    assert_ne!(first.verify_date, 0);
    assert_eq!(first.verify_corrupt_md4, "");
    // The comment is in amule.conf, under the file's hash, as aMule keeps it.
    let conf = ed2k_formats::amule_conf::ConfFile::from_bytes(
        &std::fs::read(amule.join("amule.conf")).unwrap(),
    );
    assert_eq!(
        conf.get(&format!("/{}/Comment", first.hash)),
        Some("nice file")
    );
    assert_eq!(conf.get(&format!("/{}/Rate", first.hash)), Some("4"));
}

#[test]
fn comments_are_read_from_amule_conf() {
    let d = TempDir::new("comments");
    let share = d.0.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("c.bin"), b"commented").unwrap();
    let shares = Mutex::new(SharedFiles::load(&d.0).unwrap());
    let dirs = ReloadDirs {
        dirs: vec![share.clone()],
        reserved: Vec::new(),
        incoming: None,
        categories: Vec::new(),
        hidden: false,
        follow_symlinks: true,
        exclude: Default::default(),
    };
    ec_shared::reload_now(&shares, &dirs);
    let hash = shares.lock().unwrap().files()[0].0.hash;
    std::fs::write(
        d.0.join("amule.conf"),
        format!("[eMule]\nNick=x\n[{hash}]\nComment=hello\nRate=9\n"),
    )
    .unwrap();
    let mut st = SharedState::default();
    st.load_comments(&d.0);
    let f = &st.list(&shares.lock().unwrap())[0];
    // A rating past 5 is read as 5.
    assert_eq!((f.comment.as_str(), f.rating), ("hello", 5));
}

/// `SetFileCommentRating`: a changed comment or rating has the file's
/// Kad notes published anew (`SetLastPublishTimeKadNotes(0)`); the same
/// one again does not.
#[test]
fn a_changed_comment_is_published_anew() {
    let d = TempDir::new("comment-republish");
    let share = d.0.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("n.bin"), b"noted").unwrap();
    let shares = std::sync::Arc::new(Mutex::new(SharedFiles::load(&d.0).unwrap()));
    let dirs = ReloadDirs {
        dirs: vec![share.clone()],
        reserved: Vec::new(),
        incoming: None,
        categories: Vec::new(),
        hidden: false,
        follow_symlinks: true,
        exclude: Default::default(),
    };
    ec_shared::reload_now(&shares, &dirs);
    let hash = shares.lock().unwrap().files()[0].0.hash;
    let notes_time = |t: Option<u32>| {
        let mut s = shares.lock().unwrap();
        let f = s.get_mut(&hash).unwrap();
        if let Some(t) = t {
            f.kad_last_publish_notes = t;
        }
        f.kad_last_publish_notes
    };
    let mut st = SharedState::default();
    let set = |st: &mut SharedState, comment: &str, rating: u64| {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        st.handle(
            ec_shared::SharedRequest::SetComment {
                hash,
                comment: comment.into(),
                rating,
                reply: tx,
            },
            Some(&shares),
            &dirs,
            &d.0,
        );
    };
    notes_time(Some(5_000));
    set(&mut st, "good", 3);
    assert_eq!(notes_time(None), 0, "due again");
    assert_eq!(st.comment(&hash), Some(("good".to_owned(), 3)));
    notes_time(Some(5_000));
    set(&mut st, "good", 3);
    assert_eq!(notes_time(None), 5_000, "unchanged: not due");
}

/// A shared file's Kad notes (`AddNote`) are its others' comments in the
/// list and its EC tag, filtered by `CommentFilter`; the search's running
/// flag goes with it.
#[test]
fn a_shared_files_kad_notes_are_listed() {
    use ed2k_kad::search::NoteResult;
    use remule_ec::codes::*;
    let d = TempDir::new("shared-notes");
    let share = d.0.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("s.bin"), b"shared").unwrap();
    let shares = Mutex::new(SharedFiles::load(&d.0).unwrap());
    let dirs = ReloadDirs {
        dirs: vec![share.clone()],
        reserved: Vec::new(),
        incoming: None,
        categories: Vec::new(),
        hidden: false,
        follow_symlinks: true,
        exclude: Default::default(),
    };
    ec_shared::reload_now(&shares, &dirs);
    let hash = shares.lock().unwrap().files()[0].0.hash;
    let mut st = SharedState::default();
    let note = |id: u128, comment: &str| NoteResult {
        source: ed2k_types::UInt128::new(id),
        ip: std::net::Ipv4Addr::new(10, 0, 0, id as u8),
        name: "their name.bin".into(),
        rating: 3,
        comment: comment.into(),
    };
    st.set_notes_searching(hash, true);
    assert!(st.add_kad_note(hash, note(1, "fine")));
    assert!(st.add_kad_note(hash, note(2, "spam spam")));
    assert!(
        !st.add_kad_note(hash, note(1, "again")),
        "one per publisher"
    );
    let f = st.list(&shares.lock().unwrap()).remove(0);
    assert_eq!(f.others.len(), 2);
    assert!(f.kad_comment_searching);
    let t = ec_shared::shared_tag(EC_TAG_KNOWNFILE, &f, EC_DETAIL_FULL);
    let c = t.child(EC_TAG_PARTFILE_COMMENTS).unwrap();
    let texts: Vec<String> = c.children.iter().map(|t| t.as_str().to_owned()).collect();
    assert_eq!(texts.len(), 8, "four children per comment");
    assert_eq!(
        (texts[0].as_str(), texts[1].as_str(), texts[3].as_str()),
        ("10.0.0.2", "their name.bin", "spam spam"),
        "newest first"
    );
    assert_eq!(c.children[2].as_int(), 3);
    assert_eq!(t.child_int(EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING), 1);
    st.set_comment_filter(Some("spam".into()));
    st.set_notes_searching(hash, false);
    let f = st.list(&shares.lock().unwrap()).remove(0);
    assert_eq!(f.others.len(), 1, "filtered");
    assert!(!f.kad_comment_searching);
}

/// A shared file's media metadata is what its `known.met` record keeps
/// (`FT_MEDIA_*`, among the tags remule does not otherwise read).
#[test]
fn a_shared_file_tells_the_media_known_met_keeps() {
    use ed2k_types::tags::FileTag;
    let f = ed2k_formats::known_met::KnownFile {
        other_tags: vec![
            ed2k_codec::Tag::int(u8::from(FileTag::MediaBitrate), 320),
            ed2k_codec::Tag::string(u8::from(FileTag::MediaTitle), "A Title".to_owned()),
        ],
        ..Default::default()
    };
    let b = ec_shared::shared_base(1, &f, std::path::Path::new("/srv/share/x.mp3"));
    assert_eq!((b.media.bitrate, b.media.title.as_str()), (320, "A Title"));
}

/// `UpdatePartsInfo`: the clients that have the rarest part, weighed
/// against the complete sources they say they know of: below 20 of them
/// the median, else the 3/4 and 7/8 ones.
#[test]
fn complete_sources_are_guessed_as_amule_guesses_them() {
    use crate::ec_shared::complete_sources;
    assert_eq!(complete_sources(&[]), (0, 0, 0));
    let full = [true, true, true];
    let half = [true, false, true];
    // Two have it all, one lacks a part: 2 seen; they say 0, 5, 9.
    let few = [(&full[..], 0), (&full[..], 5), (&half[..], 9)];
    // Sorted 0, 2, 5, 9: median 5, 3/4 the 9.
    assert_eq!(complete_sources(&few), (5, 5, 9));
    // Twenty-four all complete, each saying 1 to 24.
    let many: Vec<(&[bool], u16)> = (1..=24).map(|n| (&full[..], n)).collect();
    // Seen 24; sorted 1..=24 with 24 again: 3/4 is 19, 7/8 is 22.
    assert_eq!(complete_sources(&many), (24, 24, 24));
    let silent: Vec<(&[bool], u16)> = (0..24).map(|_| (&half[..], 30)).collect();
    // Nobody has part 1: 0 seen, they all say 30.
    assert_eq!(complete_sources(&silent), (30, 0, 30));
}

/// `FindSharedFiles`: a reload walks the download categories' folders
/// after the others, once each.
#[test]
fn a_reload_shares_the_category_folders() {
    let d = TempDir::new("cat-folders");
    let share = d.0.join("share");
    let films = d.0.join("films");
    for (dir, name) in [(&share, "a.bin"), (&films, "film.bin")] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(name), name.as_bytes()).unwrap();
    }
    let shares = Mutex::new(SharedFiles::load(&d.0).unwrap());
    let mut dirs = ReloadDirs {
        dirs: vec![share.clone()],
        reserved: Vec::new(),
        incoming: None,
        categories: Vec::new(),
        hidden: false,
        follow_symlinks: true,
        exclude: Default::default(),
    };
    ec_shared::reload_now(&shares, &dirs.now());
    let mut st = SharedState::default();
    assert_eq!(st.list(&shares.lock().unwrap()).len(), 1);
    // A category's folder, and one that is already shared.
    dirs.categories = vec![films.clone(), share.clone()];
    assert_eq!(dirs.now().dirs, [share.clone(), films.clone()]);
    ec_shared::reload_now(&shares, &dirs.now());
    let names: Vec<_> = st
        .list(&shares.lock().unwrap())
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(names, ["a.bin", "film.bin"]);
}

/// `ShareHiddenFiles`: a reload shares the files whose names start with a
/// dot only when it is on.
#[test]
fn hidden_files_are_shared_only_when_asked() {
    let d = TempDir::new("hidden");
    let share = d.0.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("seen.bin"), b"seen").unwrap();
    std::fs::write(share.join(".hidden.bin"), b"hidden").unwrap();
    let shares = Mutex::new(SharedFiles::load(&d.0).unwrap());
    let mut dirs = ReloadDirs {
        dirs: vec![share.clone()],
        reserved: Vec::new(),
        incoming: None,
        categories: Vec::new(),
        hidden: false,
        follow_symlinks: true,
        exclude: Default::default(),
    };
    let mut st = SharedState::default();
    let names = |st: &mut SharedState| -> Vec<String> {
        st.list(&shares.lock().unwrap())
            .into_iter()
            .map(|f| f.name)
            .collect()
    };
    ec_shared::reload_now(&shares, &dirs);
    assert_eq!(names(&mut st), ["seen.bin"]);
    dirs.hidden = true;
    ec_shared::reload_now(&shares, &dirs);
    assert_eq!(names(&mut st), [".hidden.bin", "seen.bin"]);
}

/// The hashing failsafe: known.met saved once 30 GiB were hashed, never
/// twice within 5 minutes; the bytes keep counting meanwhile.
#[test]
fn known_met_is_saved_now_and_then_while_hashing() {
    use crate::ec_shared::HashFailsafe;
    use std::time::{Duration, Instant};
    let t = Instant::now();
    let mut f = HashFailsafe::new(t);
    let gib = 1024 * 1024 * 1024;
    assert!(!f.hashed(29 * gib, t + Duration::from_secs(600)));
    assert!(f.hashed(gib, t + Duration::from_secs(601)), "30 GiB");
    assert!(
        !f.hashed(40 * gib, t + Duration::from_secs(700)),
        "within 5 minutes of the last save"
    );
    assert!(
        f.hashed(0, t + Duration::from_secs(901)),
        "held back, then saved"
    );
}

/// aMule's shared list has its part files: a download with parts to give
/// is listed after the shared files, under its download's ECID, from its
/// `.part`'s folder.
#[test]
fn downloads_with_parts_are_in_the_shared_list() {
    let d = std::env::temp_dir().join(format!("remuled-shared-partial-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let mut s = remule_core::shared::SharedFiles::load(&d).unwrap();
    let hash = Md4Hash([0x88; 16]);
    s.set_partial(vec![remule_core::shared::PartialShare {
        info: ed2k_peer::upload::SharedInfo {
            hash,
            name: "coming.iso".into(),
            size: 20_000_000,
            part_hashes: Vec::new(),
            parts: ed2k_peer::PartStatus::Parts(vec![true, false]),
            aich_root: None,
            comment: None,
        },
        path: d.join("Temp").join("003.part"),
        kad_next_source: 0,
    }]);
    let mut st = SharedState::default();
    st.set_download_ecids([(hash, 4242)].into_iter().collect());
    let list = st.list(&s);
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].ecid, list[0].name.as_str()), (4242, "coming.iso"));
    assert_eq!(list[0].dir, d.join("Temp").display().to_string());
    std::fs::remove_dir_all(&d).unwrap();
}
