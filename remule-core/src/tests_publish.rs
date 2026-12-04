// SPDX-License-Identifier: GPL-2.0-or-later
//! What to offer to servers and publish on Kad, and when.

use std::fs;

use ed2k_hash::FileHashes;
use ed2k_types::ed2k::server_tcp::flags;
use ed2k_types::tags::FileType;
use ed2k_types::Md4Hash;

use crate::publish::{
    file_keywords, KadPublish, Publisher, SourceRoute, KEYWORD_REPUBLISH, NOTES_REPUBLISH,
    SOURCE_REPUBLISH,
};
use crate::shared::SharedFiles;
use crate::tests_part_file::TempDir;

#[test]
fn keywords_come_from_the_name_without_its_extension() {
    assert_eq!(
        file_keywords("My Great Movie (2009).avi"),
        ["great", "movie", "2009"]
    );
    assert_eq!(file_keywords("remule-0.1.tar.gz"), ["remule"]);
    assert_eq!(file_keywords("clip.mpeg"), ["clip"]);
    // Not an extension aMule knows the shape of: kept.
    assert_eq!(file_keywords("notes.markdown"), ["notes", "markdown"]);
    // Each word once, in the place of its last occurrence.
    assert_eq!(
        file_keywords("the end of the road.txt"),
        ["end", "the", "road"]
    );
}

/// Shared files with made-up hashes: what the publisher sees is the record.
fn shares(dir: &TempDir, files: &[(&str, u64)]) -> SharedFiles {
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    for (i, (name, size)) in files.iter().enumerate() {
        let p = dir.incoming().join(name);
        fs::write(&p, b"x").unwrap();
        let h = FileHashes {
            size: *size,
            ed2k: Md4Hash([i as u8 + 1; 16]),
            part_hashes: Vec::new(),
            aich_root: None,
            aich_blocks: Vec::new(),
        };
        s.add_hashed(&p, &h, 1, 1);
    }
    s
}

#[test]
fn server_offers_go_in_batches_within_the_limits() {
    let dir = TempDir::new("publish-server");
    let s = shares(
        &dir,
        &[("a.txt", 10), ("b.iso", 20), ("big.mkv", 5_000_000_000)],
    );
    let mut p = Publisher::new();
    // A server without large files, taking two at a time.
    let first = p.server_offer(&s, flags::COMPRESSION, 2, 0);
    assert_eq!(first.len(), 2);
    assert!(first.iter().all(|f| f.size < 5_000_000_000 && f.complete));
    assert_eq!(
        first.iter().find(|f| f.name == "b.iso").unwrap().file_type,
        Some(FileType::CdImage)
    );
    // Nothing left for it.
    assert!(p.server_offer(&s, flags::COMPRESSION, 2, 0).is_empty());
    // A server with large files gets the rest.
    let rest = p.server_offer(&s, flags::LARGEFILES, 2, 0);
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].name, "big.mkv");
    // A new connection: everything again.
    p.server_connected();
    assert_eq!(p.server_offer(&s, flags::LARGEFILES, 0, 0).len(), 3);
}

/// `WriteCompleteFilePartStatus` and `CreateSrcInfoPacket`'s markers: the
/// parts a check found corrupt are withheld from peers, and the file is
/// offered to servers as incomplete.
#[test]
fn corrupt_parts_are_withheld() {
    use ed2k_types::ed2k::PARTSIZE;
    let dir = TempDir::new("publish-corrupt");
    let size = 2 * PARTSIZE + 100;
    let mut s = shares(&dir, &[("a.bin", size)]);
    let hash = Md4Hash([1; 16]);
    let info = s.shared_info(&hash).unwrap();
    assert_eq!(info.parts, ed2k_peer::PartStatus::Complete);
    let path = s.get(&hash).unwrap().1.to_path_buf();
    assert!(s.record_verify(
        &hash,
        &path,
        size,
        1_700_000_000,
        ("1".into(), String::new())
    ));
    let info = s.shared_info(&hash).unwrap();
    assert_eq!(
        info.parts,
        ed2k_peer::PartStatus::Parts(vec![true, false, true])
    );
    assert!(info.has_range(&(0..PARTSIZE)));
    assert!(!info.has_range(&(PARTSIZE - 10..PARTSIZE + 10)));
    let offered = Publisher::new().server_offer(&s, flags::COMPRESSION, 0, 0);
    assert!(!offered[0].complete);
}

#[test]
fn kad_publishes_go_in_turn() {
    let dir = TempDir::new("publish-kad");
    let mut s = shares(&dir, &[("alpha beta.txt", 10), ("beta gamma.txt", 20)]);
    let mut p = Publisher::new();
    p.update_keywords(&s);
    assert_eq!(p.keyword_count(), 3);
    let t = 1_000_000;
    // Firewalled: nothing.
    assert!(p.kad_publish(&mut s, (0, 0), None, 4662, 1, t).is_empty());

    let first = p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t);
    assert_eq!(first.len(), 2, "{first:?}");
    let KadPublish::Keyword { word, files, .. } = &first[0] else {
        panic!("{first:?}")
    };
    assert_eq!(word, "alpha");
    assert_eq!(files.len(), 1);
    assert!(matches!(first[1], KadPublish::Source { size: 10, .. }));
    // Two seconds between starts.
    assert!(p
        .kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t + 1)
        .is_empty());
    let next = p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t + 2);
    let KadPublish::Keyword { word, files, .. } = &next[0] else {
        panic!("{next:?}")
    };
    assert_eq!((word.as_str(), files.len()), ("beta", 2));
    assert!(matches!(next[1], KadPublish::Source { size: 20, .. }));
    // Too many publishes running: none started.
    assert!(p
        .kad_publish(&mut s, (2, 3), Some(SourceRoute::Open), 4662, 1, t + 4)
        .is_empty());
    let third = p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t + 6);
    assert!(matches!(&third[0], KadPublish::Keyword { word, .. } if word == "gamma"));
    // Every file is a source for the next five hours, every keyword for a day.
    assert_eq!(third.len(), 1, "{third:?}");
    let mut later = Vec::new();
    for i in 0..10 {
        later.extend(p.kad_publish(
            &mut s,
            (0, 0),
            Some(SourceRoute::Open),
            4662,
            1,
            t + 8 + 2 * i,
        ));
    }
    assert!(later.is_empty(), "{later:?}");
    // The source time is kept in known.met.
    let (f, _) = s.get(&Md4Hash([1; 16])).unwrap();
    assert_eq!(u64::from(f.kad_last_publish_src), t + SOURCE_REPUBLISH);
    let again = p.kad_publish(
        &mut s,
        (0, 0),
        Some(SourceRoute::Open),
        4662,
        1,
        t + SOURCE_REPUBLISH + 10,
    );
    assert!(again.iter().any(|x| matches!(x, KadPublish::Source { .. })));
    let again = p.kad_publish(
        &mut s,
        (0, 0),
        Some(SourceRoute::Open),
        4662,
        1,
        t + KEYWORD_REPUBLISH + 10,
    );
    assert!(again
        .iter()
        .any(|x| matches!(x, KadPublish::Keyword { .. })));
}

/// Firewalled with a Kad buddy (`EKadSourcePublish::Buddy`): keywords as
/// usual, and ourselves as a source reached through the buddy (type 3,
/// its address, our buddy ID).
#[test]
fn a_firewalled_client_with_a_buddy_publishes_through_it() {
    use ed2k_types::tags::kad as t;
    use ed2k_types::UInt128;
    let dir = TempDir::new("publish-buddy");
    let mut s = shares(&dir, &[("alpha.txt", 10)]);
    let mut p = Publisher::new();
    p.update_keywords(&s);
    let buddy = std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 7), 4672);
    let id = UInt128::new(0xABCD);
    let out = p.kad_publish(
        &mut s,
        (0, 0),
        Some(SourceRoute::Buddy { at: buddy, id }),
        4662,
        3,
        1_000_000,
    );
    assert!(matches!(out[0], KadPublish::Keyword { .. }));
    let KadPublish::Source { tags, .. } = &out[1] else {
        panic!("{out:?}")
    };
    let get = |n: &[u8]| tags.iter().find(|x| x.name.is(n)).and_then(|x| x.as_int());
    assert_eq!(get(t::SOURCETYPE), Some(3));
    assert_eq!(get(t::SERVERPORT), Some(4672));
    assert_eq!(get(t::SOURCEPORT), Some(4662));
    assert!(tags.iter().any(|x| x.name.is(t::BUDDYHASH)));
}

/// TCP-firewalled with UDP open (`EKadSourcePublish::DirectCallback`):
/// ourselves as a source of type 6, with our UDP port and the direct
/// callback bit in the connect options.
#[test]
fn a_client_with_udp_open_publishes_for_direct_callbacks() {
    use ed2k_types::tags::kad as t;
    let dir = TempDir::new("publish-direct");
    let mut s = shares(&dir, &[("alpha.txt", 10)]);
    let mut p = Publisher::new();
    p.update_keywords(&s);
    let route = SourceRoute::DirectCallback {
        udp_port: Some(4672),
    };
    let out = p.kad_publish(&mut s, (0, 0), Some(route), 4662, 3, 1_000_000);
    let KadPublish::Source { tags, .. } = &out[1] else {
        panic!("{out:?}")
    };
    let get = |n: &[u8]| tags.iter().find(|x| x.name.is(n)).and_then(|x| x.as_int());
    assert_eq!(get(t::SOURCETYPE), Some(6));
    assert_eq!(get(t::SOURCEPORT), Some(4662));
    assert_eq!(get(t::SOURCEUPORT), Some(4672));
    assert_eq!(get(t::ENCRYPTION), Some(0x0B));
}

/// `PreparePacketForTags`: a file whose whole AICH hash set is known
/// publishes its root with its keywords; one without, none (ed2k-kad then
/// leaves it out for the nodes that do not store it).
#[test]
fn keyword_publishes_carry_a_files_aich_root() {
    let dir = TempDir::new("publish-aich");
    let mut s = SharedFiles::load(&dir.0.join("config")).unwrap();
    let p = dir.incoming().join("delta.txt");
    fs::write(&p, vec![5u8; 4000]).unwrap();
    let h = SharedFiles::hash(&p).unwrap();
    let root = h.aich_root.expect("an AICH root");
    s.add_hashed(&p, &h, 1, 1);
    let mut publisher = Publisher::new();
    publisher.update_keywords(&s);
    let out = publisher.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, 1_000_000);
    let KadPublish::Keyword { files, .. } = &out[0] else {
        panic!("{out:?}")
    };
    let aich: Vec<_> = files[0]
        .1
        .iter()
        .filter(|t| t.name.is(ed2k_types::tags::kad::KADAICHHASHPUB))
        .collect();
    assert_eq!(aich.len(), 1);
    assert_eq!(aich[0].value, ed2k_codec::TagValue::Bsob(root.0.to_vec()));

    // Without an AICH hash set: none.
    let dir = TempDir::new("publish-no-aich");
    let mut s = shares(&dir, &[("epsilon.txt", 10)]);
    let mut publisher = Publisher::new();
    publisher.update_keywords(&s);
    let out = publisher.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, 1_000_000);
    let KadPublish::Keyword { files, .. } = &out[0] else {
        panic!("{out:?}")
    };
    assert!(!files[0]
        .1
        .iter()
        .any(|t| t.name.is(ed2k_types::tags::kad::KADAICHHASHPUB)));
}

/// `PublishNotes`: only commented or rated files, one in turn every two
/// seconds, again after 24 hours; never with one still running.
#[test]
fn notes_are_published_for_commented_files() {
    use ed2k_codec::TagValue;
    let dir = TempDir::new("publish-notes");
    let mut s = shares(&dir, &[("a.txt", 10), ("b.txt", 20), ("c.txt", 30)]);
    let mut p = Publisher::new();
    let a = Md4Hash([1; 16]);
    let c = Md4Hash([3; 16]);
    let comment = |h: &Md4Hash| match h.0[0] {
        1 => Some(("nice".to_owned(), 0)),
        3 => Some((String::new(), 5)),
        _ => None,
    };
    let t = 1_000_000;
    let mut out = Vec::new();
    for i in 0..3 {
        out.extend(p.kad_publish_notes(&mut s, 0, comment, t + 2 * i));
    }
    let hashes: Vec<Md4Hash> = out
        .iter()
        .map(|n| match n {
            KadPublish::Notes { hash, .. } => *hash,
            other => panic!("{other:?}"),
        })
        .collect();
    let mut sorted = hashes.clone();
    sorted.sort_by_key(|h| h.0);
    assert_eq!(sorted, [a, c], "b has neither a comment nor a rating");
    let KadPublish::Notes { tags, size, .. } = out
        .iter()
        .find(|n| matches!(n, KadPublish::Notes { hash, .. } if *hash == a))
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(*size, 10);
    assert!(tags
        .iter()
        .any(|t| t.value == TagValue::String("nice".into())));
    assert_eq!(tags.len(), 2, "name and comment; no rating");
    // Not again before 24 hours, nor within two seconds, nor with one running.
    for i in 3..6 {
        assert!(p.kad_publish_notes(&mut s, 0, comment, t + 2 * i).is_none());
    }
    let late = t + NOTES_REPUBLISH + 10;
    assert!(p.kad_publish_notes(&mut s, 1, comment, late).is_none());
    let mut again = Vec::new();
    for i in 0..3 {
        again.extend(p.kad_publish_notes(&mut s, 0, comment, late + 2 * i));
    }
    assert_eq!(again.len(), 2);
}

/// The user's comment and rating go with a shared file to the peers that
/// download it (`SendCommentInfo`); neither, none.
#[test]
fn a_shared_files_comment_goes_to_its_downloaders() {
    let dir = TempDir::new("shared-comment");
    let mut s = shares(&dir, &[("a.bin", 10)]);
    let hash = Md4Hash([1; 16]);
    assert_eq!(s.shared_info(&hash).unwrap().comment, None);
    s.set_comment(hash, "good".into(), 5);
    assert_eq!(
        s.shared_info(&hash).unwrap().comment,
        Some(("good".to_owned(), 5))
    );
    s.set_comment(hash, String::new(), 0);
    assert_eq!(s.shared_info(&hash).unwrap().comment, None);
}
