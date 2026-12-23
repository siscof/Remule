// SPDX-License-Identifier: GPL-2.0-or-later
//! Shared files: scanning, hashing, known.met and known2_64.met.

use std::fs;
use std::time::{Duration, UNIX_EPOCH};

use ed2k_formats::known2_met::Known2Met;
use ed2k_formats::known_met::{KnownFile, KnownMet, VERSION};
use ed2k_types::ed2k::PARTSIZE;
use ed2k_types::Md4Hash;

use crate::shared::{mtime, ScanOptions, SharedFiles, KNOWN2_MET, KNOWN_MET};
use crate::tests_part_file::{data, hashes, TempDir};

const NOW: u32 = 1_800_000_000;

fn hash_all(s: &mut SharedFiles, to_hash: &[std::path::PathBuf]) {
    for p in to_hash {
        let h = SharedFiles::hash(p).unwrap();
        let date = mtime(&fs::metadata(p).unwrap());
        s.add_hashed(p, &h, date, NOW);
    }
}

fn opts(dir: &TempDir) -> ScanOptions {
    ScanOptions {
        dirs: vec![dir.incoming()],
        reserved: vec![dir.temp()],
        hidden: false,
        no_follow_symlinks: false,
        exclude: Default::default(),
    }
}

#[test]
fn new_files_are_hashed_recorded_and_known_next_time() {
    let dir = TempDir::new("shared-new");
    let inc = dir.incoming();
    let big = data(PARTSIZE + 1000, 1);
    fs::write(inc.join("big.bin"), &big).unwrap();
    fs::write(inc.join("small.txt"), b"hello").unwrap();
    fs::write(inc.join("empty"), b"").unwrap();
    fs::write(inc.join(".hidden"), b"x").unwrap();
    let cfg = dir.0.join("config");

    let mut s = SharedFiles::load(&cfg).unwrap();
    assert_eq!(s.known_count(), 0);
    let r = s.scan(&opts(&dir), NOW);
    assert_eq!(r.known, 0);
    assert_eq!(r.to_hash, [inc.join("big.bin"), inc.join("small.txt")]);
    hash_all(&mut s, &r.to_hash);
    assert_eq!(s.shared_count(), 2);
    let h = hashes(&big);
    let (f, path) = s.get(&h.ed2k).unwrap();
    assert_eq!(path, inc.join("big.bin"));
    assert_eq!(f.name, "big.bin");
    assert_eq!(f.size, PARTSIZE + 1000);
    assert_eq!(f.part_hashes, h.part_hashes);
    assert_eq!(f.aich_hash, h.aich_root.map(|r| r.to_string()));
    assert_eq!(s.aich_set(&h.ed2k).unwrap().block_hashes, h.aich_blocks);
    s.save(NOW).unwrap();

    // What aMule would read.
    let met = KnownMet::read(&fs::read(cfg.join(KNOWN_MET)).unwrap()).unwrap();
    assert_eq!(met.version, VERSION);
    assert_eq!(met.records.len(), 2);
    let back: Vec<KnownFile> = met
        .records
        .iter()
        .map(|r| KnownFile::from_record(r).unwrap())
        .collect();
    assert!(back.iter().any(|k| k.name == "small.txt" && k.size == 5));
    let k2 = Known2Met::read(&fs::read(cfg.join(KNOWN2_MET)).unwrap()).unwrap();
    assert_eq!(k2.sets.len(), 2);

    // Next start: nothing to hash.
    let mut s = SharedFiles::load(&cfg).unwrap();
    assert_eq!(s.known_count(), 2);
    let r = s.scan(&opts(&dir), NOW + 10);
    assert_eq!(r.known, 2);
    assert!(r.to_hash.is_empty());
    assert_eq!(s.files().len(), 2);
    assert_eq!(s.get(&h.ed2k).unwrap().0.last_seen, NOW + 10);
}

#[test]
fn a_changed_file_is_hashed_again() {
    let dir = TempDir::new("shared-changed");
    let inc = dir.incoming();
    let p = inc.join("doc.txt");
    fs::write(&p, b"first version").unwrap();
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    let r = s.scan(&opts(&dir), NOW);
    hash_all(&mut s, &r.to_hash);
    let old = SharedFiles::hash(&p).unwrap().ed2k;

    // Same size, another time: hashed again.
    fs::write(&p, b"first versioN").unwrap();
    let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .unwrap();
    drop(f);
    let r = s.scan(&opts(&dir), NOW);
    assert_eq!(r.to_hash, std::slice::from_ref(&p));
    hash_all(&mut s, &r.to_hash);
    let new = SharedFiles::hash(&p).unwrap().ed2k;
    assert_ne!(old, new);
    assert!(s.get(&new).is_some());
    assert!(s.get(&old).is_none());
    // The old record stays known.
    assert_eq!(s.known_count(), 2);
}

#[test]
fn a_renamed_file_keeps_its_statistics() {
    let dir = TempDir::new("shared-renamed");
    let inc = dir.incoming();
    fs::write(inc.join("a.txt"), b"same content").unwrap();
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    let r = s.scan(&opts(&dir), NOW);
    hash_all(&mut s, &r.to_hash);
    let h = SharedFiles::hash(&inc.join("a.txt")).unwrap().ed2k;
    s.get_mut(&h).unwrap().all_time_transferred = 1234;

    fs::rename(inc.join("a.txt"), inc.join("b.txt")).unwrap();
    let r = s.scan(&opts(&dir), NOW);
    assert_eq!(r.to_hash, [inc.join("b.txt")]);
    hash_all(&mut s, &r.to_hash);
    let (f, path) = s.get(&h).unwrap();
    assert_eq!(f.name, "b.txt");
    assert_eq!(path, inc.join("b.txt"));
    assert_eq!(f.all_time_transferred, 1234);
    assert_eq!(s.known_count(), 1);
}

#[test]
fn the_first_copy_of_duplicate_content_is_shared() {
    let dir = TempDir::new("shared-dup");
    let other = dir.0.join("other");
    fs::create_dir_all(&other).unwrap();
    fs::write(dir.incoming().join("x.bin"), b"twins").unwrap();
    fs::write(other.join("x.bin"), b"twins").unwrap();
    let mut o = opts(&dir);
    o.dirs.push(other.clone());
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    let r = s.scan(&o, NOW);
    hash_all(&mut s, &r.to_hash);
    assert_eq!(s.shared_count(), 1);
    let h = SharedFiles::hash(&other.join("x.bin")).unwrap().ed2k;
    // Directories are walked in sorted order: incoming before other.
    let first = if dir.incoming() < other {
        dir.incoming()
    } else {
        other
    };
    assert_eq!(s.get(&h).unwrap().1, first.join("x.bin"));
}

#[test]
fn reserved_and_missing_directories_are_not_shared() {
    let dir = TempDir::new("shared-reserved");
    fs::write(dir.temp().join("001.part"), b"partial").unwrap();
    let mut o = opts(&dir);
    o.dirs.push(dir.temp());
    o.dirs.push(dir.0.join("nowhere"));
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    let r = s.scan(&o, NOW);
    assert!(r.to_hash.is_empty());
    assert_eq!(r.skipped.len(), 2);
    assert!(r
        .skipped
        .iter()
        .any(|(d, why)| *d == dir.temp() && why == "reserved directory"));
    // Hidden files, when asked.
    fs::write(dir.incoming().join(".dot"), b"x").unwrap();
    o.hidden = true;
    let r = s.scan(&o, NOW);
    assert_eq!(r.to_hash, [dir.incoming().join(".dot")]);
}

#[test]
fn a_damaged_known_met_keeps_what_it_can() {
    let dir = TempDir::new("shared-damaged");
    let cfg = dir.0.join("config");
    fs::write(dir.incoming().join("a"), b"aaa").unwrap();
    fs::write(dir.incoming().join("b"), b"bbb").unwrap();
    let mut s = SharedFiles::load(&cfg).unwrap();
    let r = s.scan(&opts(&dir), NOW);
    hash_all(&mut s, &r.to_hash);
    s.save(NOW).unwrap();
    // Cut the second record short.
    let mut b = fs::read(cfg.join(KNOWN_MET)).unwrap();
    b.truncate(b.len() - 10);
    fs::write(cfg.join(KNOWN_MET), &b).unwrap();
    let s = SharedFiles::load(&cfg).unwrap();
    assert_eq!(s.known_count(), 1);
    assert!(s.is_dirty());
}

#[test]
fn a_shared_file_is_renamed_in_its_folder() {
    use crate::shared::{is_bare_file_name, RenameError};
    let dir = TempDir::new("shared-rename");
    let share = dir.incoming();
    fs::write(share.join("a.bin"), data(3000, 1)).unwrap();
    fs::write(share.join("taken.bin"), data(10, 2)).unwrap();
    let mut s = SharedFiles::load(&dir.0).unwrap();
    let r = s.scan(&opts(&dir), 1);
    for p in &r.to_hash {
        let h = SharedFiles::hash(p).unwrap();
        s.add_hashed(p, &h, mtime(&fs::metadata(p).unwrap()), 1);
    }
    let hash = s
        .files()
        .iter()
        .find(|(f, _)| f.name == "a.bin")
        .unwrap()
        .0
        .hash;
    for bad in ["../x.bin", "sub/x.bin", "x\\y", ".", "..", ""] {
        assert!(!is_bare_file_name(bad), "{bad}");
        assert!(matches!(s.rename(&hash, bad), Err(RenameError::NotBare)));
    }
    assert!(matches!(
        s.rename(&hash, "taken.bin"),
        Err(RenameError::Io(_))
    ));
    assert!(matches!(
        s.rename(&ed2k_types::Md4Hash([3; 16]), "z.bin"),
        Err(RenameError::NotShared)
    ));
    // On Windows a colon would be a drive or a stream.
    if cfg!(windows) {
        for bad in ["C:x.bin", "a.bin:stream", "C:"] {
            assert!(!is_bare_file_name(bad), "{bad}");
            assert!(matches!(s.rename(&hash, bad), Err(RenameError::NotBare)));
        }
    } else {
        assert!(is_bare_file_name("a:b.bin"));
    }
    // Only its case changed: allowed, even where case is ignored.
    let p = s.rename(&hash, "A.bin").unwrap();
    assert_eq!(p, share.join("A.bin"));
    let p = s.rename(&hash, "b.bin").unwrap();
    assert_eq!(p, share.join("b.bin"));
    assert!(p.exists() && !share.join("a.bin").exists());
    let (f, path) = s.get(&hash).unwrap();
    assert_eq!((f.name.as_str(), path), ("b.bin", p.as_path()));
    // known.met follows: the next scan finds it known, nothing to hash.
    s.save(NOW).unwrap();
    let mut again = SharedFiles::load(&dir.0).unwrap();
    assert!(again.scan(&opts(&dir), 2).to_hash.is_empty());
}

/// `UAPPref` (`GetNewAutoUp`): a file shared for the first time starts at
/// automatic upload priority when it is on, at normal when it is off; one
/// already known keeps its own.
#[test]
fn new_files_start_at_automatic_priority_only_when_asked() {
    let dir = TempDir::new("shared-uap");
    let inc = dir.incoming();
    fs::write(inc.join("auto.bin"), b"automatic").unwrap();
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    let r = s.scan(&opts(&dir), NOW);
    hash_all(&mut s, &r.to_hash);
    let auto = SharedFiles::hash(&inc.join("auto.bin")).unwrap().ed2k;
    assert!(s.get(&auto).unwrap().0.auto_priority);

    s.set_new_auto_up(false);
    fs::write(inc.join("normal.bin"), b"normal one").unwrap();
    let r = s.scan(&opts(&dir), NOW);
    hash_all(&mut s, &r.to_hash);
    let normal = SharedFiles::hash(&inc.join("normal.bin")).unwrap().ed2k;
    let (f, _) = s.get(&normal).unwrap();
    assert!(!f.auto_priority);
    assert_eq!(f.up_priority, ed2k_formats::known_met::priority::NORMAL);
    assert!(s.get(&auto).unwrap().0.auto_priority, "already known: kept");
}

/// `ExcludeSharePatterns`: a scan leaves out the files whose names match,
/// before hashing them (`AddPathToShares`).
#[test]
fn a_scan_leaves_out_the_files_the_patterns_name() {
    use crate::share_exclude::ShareExclude;
    let dir = TempDir::new("shared-exclude");
    let inc = dir.incoming();
    fs::write(inc.join("movie.avi"), b"movie").unwrap();
    fs::write(inc.join("letter.DOCX"), b"letter").unwrap();
    fs::write(inc.join("Thumbs.db"), b"thumbs").unwrap();
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();

    let mut o = opts(&dir);
    o.exclude = ShareExclude::amule_default();
    let r = s.scan(&o, NOW);
    assert_eq!(r.to_hash, [inc.join("movie.avi")]);

    // No patterns: everything.
    let r = s.scan(&opts(&dir), NOW);
    assert_eq!(r.to_hash.len(), 3);

    // One regex.
    o.exclude = ShareExclude::new(r"^movie\.", true);
    let r = s.scan(&o, NOW);
    assert_eq!(r.to_hash, [inc.join("Thumbs.db"), inc.join("letter.DOCX")]);
}

/// `SafeAddKFile`: a completed download whose name the patterns name is
/// known, not shared; a shared file renamed to such a name stops being
/// shared (`RenameFile`).
#[test]
fn completed_and_renamed_files_follow_the_patterns() {
    use crate::share_exclude::ShareExclude;
    let dir = TempDir::new("shared-exclude-completed");
    let inc = dir.incoming();
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    s.set_exclude(ShareExclude::new("*.csv", false));

    let done = inc.join("table.csv");
    fs::write(&done, b"a,b").unwrap();
    let h = SharedFiles::hash(&done).unwrap();
    let date = mtime(&fs::metadata(&done).unwrap());
    assert!(!s.share_completed(&done, &h, date, NOW));
    assert_eq!(s.known_count(), 1);
    assert_eq!(s.shared_count(), 0);

    let other = inc.join("song.mp3");
    fs::write(&other, b"la la").unwrap();
    let h = SharedFiles::hash(&other).unwrap();
    let date = mtime(&fs::metadata(&other).unwrap());
    assert!(s.share_completed(&other, &h, date, NOW));
    assert_eq!(s.shared_count(), 1);

    let to = s.rename(&h.ed2k, "song.CSV").unwrap();
    assert_eq!(to, inc.join("song.CSV"));
    assert!(to.exists());
    assert_eq!(s.shared_count(), 0);
    assert_eq!(s.known_count(), 2);
}

/// `WasKnown`: a file in known.met counts as had, shared now or not; one
/// only in knownhistory.met too; others not.
#[test]
fn files_had_once_are_known() {
    use ed2k_formats::canceled_met::{CanceledMet, HISTORY_FILE_NAME, VERSION};
    let dir = TempDir::new("was-known");
    let old = ed2k_types::Md4Hash([5; 16]);
    std::fs::create_dir_all(&dir.0).unwrap();
    std::fs::write(
        dir.0.join(HISTORY_FILE_NAME),
        CanceledMet {
            version: VERSION,
            hashes: vec![old],
            trailing: Vec::new(),
        }
        .write(),
    )
    .unwrap();
    let s = SharedFiles::load(&dir.0).unwrap();
    assert!(s.was_known(&old));
    assert!(!s.was_known(&ed2k_types::Md4Hash([6; 16])));
}

/// `PruneDuplicates`: after a scan, a file no scan has seen for 30 days
/// and not shared goes to `knownhistory.met`; a recent one, a shared one
/// and an older record a scan found stay. Nothing before a scan.
#[test]
fn known_met_forgets_files_unseen_for_thirty_days() {
    use crate::shared::{Pruned, KNOWN_TTL};
    let dir = TempDir::new("shared-prune");
    let inc = dir.incoming();
    let cfg = dir.0.join("config");
    fs::write(inc.join("kept.txt"), b"still here").unwrap();
    let mut s = SharedFiles::load(&cfg).unwrap();
    let r = s.scan(&opts(&dir), NOW);
    hash_all(&mut s, &r.to_hash);
    let kept = SharedFiles::hash(&inc.join("kept.txt")).unwrap().ed2k;
    // Two files had once, gone from disk: one seen long ago, one lately.
    let old = Md4Hash([1; 16]);
    let recent = Md4Hash([2; 16]);
    let rec = |hash, name: &str, seen| {
        KnownFile {
            hash,
            name: name.into(),
            size: 10,
            date: 1,
            last_seen: seen,
            ..Default::default()
        }
        .to_record()
    };
    let mut met = KnownMet::read(
        &fs::read({
            s.save(NOW).unwrap();
            cfg.join(KNOWN_MET)
        })
        .unwrap(),
    )
    .unwrap();
    met.records.push(rec(old, "old.bin", NOW - KNOWN_TTL - 1));
    met.records.push(rec(recent, "recent.bin", NOW - 60));
    // The shared file's older record, unseen too long.
    let mut stale = rec(kept, "kept-before.txt", NOW - KNOWN_TTL - 5);
    stale = {
        let mut k = KnownFile::from_record(&stale).unwrap();
        k.date = 2;
        k.to_record()
    };
    met.records.insert(0, stale);
    fs::write(cfg.join(KNOWN_MET), met.write()).unwrap();

    let mut s = SharedFiles::load(&cfg).unwrap();
    assert_eq!(s.prune(NOW), Pruned::default(), "not before a scan");
    s.scan(&opts(&dir), NOW);
    assert_eq!(
        s.prune(NOW),
        Pruned {
            live: 1,
            duplicates_ttl: 1,
            duplicates_cap: 0
        }
    );
    assert!(s.get(&kept).is_some());
    assert_eq!(s.known_count(), 2, "kept.txt and recent.bin");
    assert!(s.was_known(&old), "remembered in knownhistory.met");
    let h = ed2k_formats::canceled_met::CanceledMet::read(
        &fs::read(cfg.join(ed2k_formats::canceled_met::HISTORY_FILE_NAME)).unwrap(),
    )
    .unwrap();
    assert!(h.contains(&old) && !h.contains(&recent));
    assert_eq!(s.prune(NOW), Pruned::default(), "once");
}

/// `KNOWN_DUPLICATE_HASH_CAP`: at most 8 older records of a hash, the
/// newest file times kept.
#[test]
fn a_hash_keeps_eight_older_records() {
    use crate::shared::{DUPLICATE_CAP, KNOWN_TTL};
    let dir = TempDir::new("shared-cap");
    let inc = dir.incoming();
    let cfg = dir.0.join("config");
    fs::write(inc.join("f.txt"), b"touched often").unwrap();
    let mut s = SharedFiles::load(&cfg).unwrap();
    let r = s.scan(&opts(&dir), NOW);
    hash_all(&mut s, &r.to_hash);
    s.save(NOW).unwrap();
    let hash = SharedFiles::hash(&inc.join("f.txt")).unwrap().ed2k;
    let mut met = KnownMet::read(&fs::read(cfg.join(KNOWN_MET)).unwrap()).unwrap();
    // Twelve older records, all seen lately, before the answering one.
    let older: Vec<_> = (1..=12u32)
        .map(|d| {
            KnownFile {
                hash,
                name: "f.txt".into(),
                size: 13,
                date: d,
                last_seen: NOW - KNOWN_TTL / 2,
                ..Default::default()
            }
            .to_record()
        })
        .collect();
    met.records.splice(0..0, older);
    fs::write(cfg.join(KNOWN_MET), met.write()).unwrap();
    let mut s = SharedFiles::load(&cfg).unwrap();
    s.scan(&opts(&dir), NOW);
    assert_eq!(s.prune(NOW).duplicates_cap, 12 - DUPLICATE_CAP);
    s.save(NOW).unwrap();
    let met = KnownMet::read(&fs::read(cfg.join(KNOWN_MET)).unwrap()).unwrap();
    let mut dates: Vec<u32> = met
        .records
        .iter()
        .map(|r| KnownFile::from_record(r).unwrap())
        .filter(|k| k.date <= 12)
        .map(|k| k.date)
        .collect();
    dates.sort();
    assert_eq!(dates, (5..=12).collect::<Vec<_>>(), "the newest eight");
}

/// aMule-org #2731: the folders are read without the shared list, then
/// matched under it; the two steps give what one scan gives.
#[test]
fn a_walk_read_apart_gives_the_scans_result() {
    let dir = TempDir::new("scan-listing");
    std::fs::write(dir.incoming().join("one.txt"), b"one").unwrap();
    std::fs::write(dir.incoming().join("two.txt"), b"two two").unwrap();
    let mut a = SharedFiles::load(&dir.0.join("config")).unwrap();
    let mut b = SharedFiles::load(&dir.0.join("config")).unwrap();
    let listing = crate::shared::ScanListing::read(&opts(&dir));
    assert_eq!(listing.files.len(), 2);
    assert_eq!(b.apply_listing(listing, NOW), a.scan(&opts(&dir), NOW));
}

/// A file shared while the walk ran (a download completed into a shared
/// folder after the walk read it) stays shared when the walk is applied.
#[test]
fn a_file_shared_during_the_walk_stays_shared() {
    let dir = TempDir::new("scan-during");
    std::fs::write(dir.incoming().join("one.txt"), b"one").unwrap();
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    let r = s.scan(&opts(&dir), NOW);
    hash_all(&mut s, &r.to_hash);
    let listing = crate::shared::ScanListing::read(&opts(&dir));
    // Completed meanwhile.
    let late = dir.incoming().join("late.txt");
    std::fs::write(&late, b"late file").unwrap();
    let h = SharedFiles::hash(&late).unwrap();
    s.share_completed(
        &late,
        &h,
        crate::shared::mtime(&std::fs::metadata(&late).unwrap()),
        NOW,
    );
    assert_eq!(s.shared_count(), 2);
    s.apply_listing(listing, NOW);
    assert_eq!(s.shared_count(), 2, "the late file kept");
}

/// aMule-org #3030: in a scan the folder watcher starts, a new or changed
/// file is hashed only once its size and date have stayed the same for
/// 10 s, counted from the last change; 20 s after its next change, and so
/// on. A scan the user asks for hashes it at once.
#[test]
fn a_changed_file_is_hashed_once_it_stops_changing() {
    let dir = TempDir::new("scan-settle");
    std::fs::write(dir.incoming().join("old.txt"), b"old").unwrap();
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    let date = |p: &std::path::Path| crate::shared::mtime(&std::fs::metadata(p).unwrap());
    // The first scan hashes what is there.
    let r = s.scan(&opts(&dir), NOW);
    assert_eq!(r.to_hash.len(), 1);
    hash_all(&mut s, &r.to_hash);
    let new = dir.incoming().join("new.txt");
    std::fs::write(&new, b"being written").unwrap();
    let m = date(&new);
    s.settle_next_scan();
    let r = s.scan(&opts(&dir), m + 1);
    assert!(r.to_hash.is_empty());
    assert_eq!(r.settling, 1);
    assert!(!s.take_settle_due(m + 9));
    assert!(s.take_settle_due(m + 10), "time to look again");
    assert!(!s.take_settle_due(m + 11), "told once");
    s.settle_next_scan();
    let r = s.scan(&opts(&dir), m + 10);
    assert_eq!(r.to_hash, std::slice::from_ref(&new));
    hash_all(&mut s, &r.to_hash);
    // Changed again: twice as long.
    std::fs::write(&new, b"being written, and more").unwrap();
    let m = date(&new);
    s.settle_next_scan();
    assert_eq!(s.scan(&opts(&dir), m + 19).settling, 1);
    s.settle_next_scan();
    assert_eq!(
        s.scan(&opts(&dir), m + 20).to_hash,
        std::slice::from_ref(&new)
    );
    // A scan the user asks for: at once.
    std::fs::write(&new, b"x").unwrap();
    let m = date(&new);
    assert_eq!(s.scan(&opts(&dir), m).to_hash, [new]);
    assert_eq!(crate::shared::settle_wait(10), crate::shared::SETTLE_MAX);
}
