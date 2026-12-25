// SPDX-License-Identifier: GPL-2.0-or-later
//! What to offer to servers and publish on Kad, and when.

use std::fs;

use ed2k_hash::FileHashes;
use ed2k_types::ed2k::server_tcp::flags;
use ed2k_types::tags::FileType;
use ed2k_types::Md4Hash;

use crate::publish::{
    file_keywords, KadPublish, OfferLimits, Publisher, SourceRoute, KEYWORD_REPUBLISH,
    NOTES_REPUBLISH, SOURCE_REPUBLISH,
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
    let first = p.server_offer(&s, flags::COMPRESSION, OfferLimits::legacy(2, 0), false);
    assert_eq!(first.len(), 2);
    assert!(first.iter().all(|f| f.size < 5_000_000_000 && f.complete));
    assert_eq!(
        first.iter().find(|f| f.name == "b.iso").unwrap().file_type,
        Some(FileType::CdImage)
    );
    // Nothing left for it.
    assert!(p
        .server_offer(&s, flags::COMPRESSION, OfferLimits::legacy(2, 0), false)
        .is_empty());
    // A server with large files gets the rest.
    let rest = p.server_offer(&s, flags::LARGEFILES, OfferLimits::legacy(2, 0), false);
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].name, "big.mkv");
    // aMule-org #2500: two lists, three files offered; none offered
    // without a server.
    let st = p.stats(true, None, 0);
    assert_eq!(
        (st.offer_lists, st.files_offered, st.offered_now),
        (2, 3, 3)
    );
    assert_eq!(p.stats(false, None, 0).offered_now, 0);
    // A new connection: everything again.
    p.server_connected();
    assert_eq!(p.stats(true, None, 0).offered_now, 0);
    assert_eq!(
        p.server_offer(&s, flags::LARGEFILES, OfferLimits::legacy(0, 0), false)
            .len(),
        3
    );
    p.kad_lookup_started();
    let st = p.stats(true, None, 0);
    assert_eq!(
        (
            st.offer_lists,
            st.files_offered,
            st.offered_now,
            st.kad_lookups
        ),
        (3, 6, 3, 1)
    );
}

/// With an advertisement: no more new files than its budget, the files
/// already offered on the connection besides; offered again on request.
#[test]
fn advertised_offers_keep_to_the_new_file_budget() {
    let dir = TempDir::new("publish-budget");
    let s = shares(&dir, &[("a.txt", 10), ("b.txt", 20), ("c.txt", 30)]);
    let mut p = Publisher::new();
    let budget = |new_files| OfferLimits {
        packet: 10,
        new_files: Some(new_files),
    };
    let first = p.server_offer(&s, flags::COMPRESSION, budget(2), true);
    assert_eq!(first.len(), 2);
    assert_eq!(p.publication().count(), 2);
    // An exhausted budget: nothing new.
    assert!(p
        .server_offer(&s, flags::COMPRESSION, budget(0), true)
        .is_empty());
    // Those offered go again, and do not count against the budget.
    p.republish_offered();
    let again = p.server_offer(&s, flags::COMPRESSION, budget(1), true);
    assert_eq!(again.len(), 3);
    assert_eq!(p.publication().count(), 3);
    // Without recording (not asked for), nothing is kept.
    let mut q = Publisher::new();
    q.server_offer(&s, flags::COMPRESSION, OfferLimits::legacy(0, 0), false);
    assert_eq!(q.publication().count(), 0);
    q.server_connected();
    assert_eq!(p.publication().count(), 3);
}

/// The packet and budget from an advertisement and the current limits.
#[test]
fn offer_limits_from_an_advertisement() {
    use ed2k_codec::{Tag, TagValue};
    use ed2k_server::offer_files::Advertisement;
    let mut a = Advertisement::default();
    for (n, v) in [
        ("offerfiles_v", 1),
        ("offerfiles_batch_max", 100),
        ("offerfiles_min_interval_ms", 1000),
    ] {
        a.add_tag(&Tag::new(n, TagValue::U32(v)));
    }
    a.add_tag(&Tag::new(0x88u8, TagValue::U32(250)));
    a.add_tag(&Tag::new(0x89u8, TagValue::U32(6000)));
    let l = OfferLimits::advertised(&a, 200, [(0, 0), (0, 0)]);
    assert_eq!((l.packet, l.new_files), (100, Some(50)));
    let l = OfferLimits::advertised(&a, 0, [(0, 0), (30, 41)]);
    assert_eq!((l.packet, l.new_files), (40, Some(30)));
    let l = OfferLimits::advertised(&a, 0, [(20, 0), (0, 0)]);
    assert_eq!(l.new_files, Some(20));
    assert_eq!(
        OfferLimits::legacy(0, 30),
        OfferLimits {
            packet: 29,
            new_files: None
        }
    );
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
    let offered =
        Publisher::new().server_offer(&s, flags::COMPRESSION, OfferLimits::legacy(0, 0), false);
    assert!(!offered[0].complete);
}

/// Firewalled on IPv4 with no callback route but an advertised IPv6: the
/// source goes out as type 7 with its `ip6` (aMule-org #1952, #2540).
#[test]
fn an_ipv6_only_source_is_published_as_type_7() {
    use ed2k_codec::{TagName, TagValue};
    let dir = TempDir::new("publish-type7");
    let mut s = shares(&dir, &[("alpha.txt", 10)]);
    let mut p = Publisher::new();
    p.set_ipv6(Some("2a00:1::5".parse().unwrap()), &mut s);
    p.update_keywords(&s);
    let out = p.kad_publish(
        &mut s,
        (0, 0),
        Some(SourceRoute::Ipv6Only),
        4662,
        1,
        1_000_000,
    );
    let tags = out
        .iter()
        .find_map(|x| match x {
            KadPublish::Source { tags, .. } => Some(tags.clone()),
            _ => None,
        })
        .expect("a source publish");
    let by = |n: &[u8]| {
        tags.iter()
            .find(|t| t.name == TagName::Str(n.to_vec()))
            .map(|t| t.value.clone())
    };
    use ed2k_types::tags::kad as k;
    assert_eq!(by(k::SOURCETYPE), Some(TagValue::U8(7)));
    assert!(by(k::IPV6).is_some(), "{tags:?}");
    assert!(by(k::BUDDYHASH).is_none());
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
    // The pointer would take the first source slot (see below).
    p.buddy_pointer = false;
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

    // Its media metadata follows, with one-byte names (`PreparePacketForTags`).
    let tags = &files[0].1;
    assert!(
        !tags.iter().any(|t| t.name.as_bytes() == [0xD3]),
        "none known"
    );
    let hash = files[0].0;
    let mut publisher = Publisher::new();
    s.get_mut(&ed2k_types::Md4Hash(hash.to_be_bytes()))
        .unwrap()
        .set_media(&ed2k_types::tags::Media {
            length: 300,
            codec: "flac".into(),
            ..Default::default()
        });
    publisher.update_keywords(&s);
    let out = publisher.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, 2_000_000);
    let KadPublish::Keyword { files, .. } = &out[0] else {
        panic!("{out:?}")
    };
    let named = |id: u8| {
        files[0]
            .1
            .iter()
            .find(|t| t.name.as_bytes() == [id])
            .cloned()
    };
    assert_eq!(named(0xD3).and_then(|t| t.as_int()), Some(300));
    assert_eq!(
        named(0xD5)
            .and_then(|t| t.as_str().map(str::to_owned))
            .as_deref(),
        Some("flac")
    );
    assert!(named(0xD4).is_none(), "an unknown bitrate is not sent");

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

/// aMule offers its part files too: a download with parts to give goes to
/// the server as incomplete, after the complete files of a higher
/// priority and never twice.
#[test]
fn downloads_with_parts_are_offered_as_incomplete() {
    let dir = TempDir::new("publish-partial");
    let mut s = shares(&dir, &[("done.txt", 10)]);
    s.set_partial(vec![crate::shared::PartialShare {
        info: ed2k_peer::upload::SharedInfo {
            hash: Md4Hash([0x55; 16]),
            name: "coming.mkv".into(),
            size: 30_000_000,
            part_hashes: Vec::new(),
            parts: ed2k_peer::PartStatus::Parts(vec![true, false, false, false]),
            aich_root: None,
            comment: None,
        },
        path: dir.temp().join("001.part"),
        kad_next_source: 0,
    }]);
    let mut p = Publisher::new();
    let offered = p.server_offer(&s, flags::COMPRESSION, OfferLimits::legacy(0, 0), false);
    assert_eq!(offered.len(), 2);
    let coming = offered
        .iter()
        .find(|o| o.hash == Md4Hash([0x55; 16]))
        .unwrap();
    assert!(!coming.complete, "offered as incomplete");
    assert_eq!(coming.file_type, Some(FileType::Video));
    assert!(offered.iter().any(|o| o.name == "done.txt" && o.complete));
    assert!(p
        .server_offer(&s, flags::COMPRESSION, OfferLimits::legacy(0, 0), false)
        .is_empty());
    // Completed and shared: offered again, as complete.
    let path = dir.incoming().join("coming.mkv");
    fs::write(&path, b"x").unwrap();
    s.add_hashed(
        &path,
        &FileHashes {
            size: 30_000_000,
            ed2k: Md4Hash([0x55; 16]),
            part_hashes: Vec::new(),
            aich_root: None,
            aich_blocks: Vec::new(),
        },
        1,
        1,
    );
    let again = p.server_offer(&s, flags::COMPRESSION, OfferLimits::legacy(0, 0), false);
    assert_eq!(again.len(), 1);
    assert!(again[0].complete && again[0].hash == Md4Hash([0x55; 16]));
}

/// aMule publishes its part files as Kad sources (`GetNextKadFile` walks
/// the shared list, part files in it), not as keywords: a download with
/// parts to give is published as a source once in five hours.
#[test]
fn downloads_with_parts_are_kad_sources_not_keywords() {
    let dir = TempDir::new("publish-kad-partial");
    let mut s = shares(&dir, &[]);
    s.set_partial(vec![crate::shared::PartialShare {
        info: ed2k_peer::upload::SharedInfo {
            hash: Md4Hash([0x66; 16]),
            name: "coming soon.mkv".into(),
            size: 30_000_000,
            part_hashes: Vec::new(),
            parts: ed2k_peer::PartStatus::Parts(vec![true, false, false, false]),
            aich_root: None,
            comment: None,
        },
        path: dir.temp().join("001.part"),
        kad_next_source: 0,
    }]);
    let mut p = Publisher::new();
    p.update_keywords(&s);
    assert_eq!(p.keyword_count(), 0, "no keywords for a download");
    let t = 1_000_000;
    let first = p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t);
    assert!(
        matches!(first[..], [KadPublish::Source { hash, size: 30_000_000, .. }] if hash == Md4Hash([0x66; 16])),
        "{first:?}"
    );
    assert!(p
        .kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t + 10)
        .is_empty());
    let again = p.kad_publish(
        &mut s,
        (0, 0),
        Some(SourceRoute::Open),
        4662,
        1,
        t + SOURCE_REPUBLISH + 2,
    );
    assert_eq!(again.len(), 1);
}

/// A download's Kad source time is its met's: one published in an earlier
/// run is not published again before then.
#[test]
fn a_downloads_met_says_when_it_is_published_again() {
    let dir = TempDir::new("publish-kad-met");
    let mut s = shares(&dir, &[]);
    let t = 1_000_000;
    s.set_partial(vec![crate::shared::PartialShare {
        info: ed2k_peer::upload::SharedInfo {
            hash: Md4Hash([0x67; 16]),
            name: "later.mkv".into(),
            size: 30_000_000,
            part_hashes: Vec::new(),
            parts: ed2k_peer::PartStatus::Parts(vec![true, false, false, false]),
            aich_root: None,
            comment: None,
        },
        path: dir.temp().join("002.part"),
        kad_next_source: (t + 100) as u32,
    }]);
    let mut p = Publisher::new();
    assert!(p
        .kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t)
        .is_empty());
    let later = p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t + 102);
    assert_eq!(later.len(), 1, "{later:?}");
}

/// `kadkeywords.dat` (aMule-org #2510): when each keyword is due again,
/// written as aMule writes it and read back after a restart, so that a
/// restart does not republish every keyword; a time already due is
/// dropped, one past a republish interval cut to it, and a damaged or
/// newer file refused.
#[test]
fn keyword_publish_times_outlive_a_restart() {
    let dir = TempDir::new("publish-keyword-times");
    let mut s = shares(&dir, &[("alpha beta.txt", 10)]);
    let mut p = Publisher::new();
    p.update_keywords(&s);
    let t = 1_000_000;
    let out = p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t);
    assert!(out.iter().any(|x| matches!(x, KadPublish::Keyword { .. })));
    let file = p.keyword_times_file(t);
    assert_eq!(file[0], 0x01);
    assert_eq!(
        u32::from_le_bytes(file[1..5].try_into().unwrap()),
        1,
        "one published"
    );

    // A restart: the keyword already published is not due again.
    let mut q = Publisher::new();
    assert!(q.load_keyword_times(&file, t + 10));
    q.update_keywords(&s);
    let again = q.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t + 10);
    let words: Vec<_> = again
        .iter()
        .filter_map(|x| match x {
            KadPublish::Keyword { word, .. } => Some(word.clone()),
            _ => None,
        })
        .collect();
    let first: Vec<_> = out
        .iter()
        .filter_map(|x| match x {
            KadPublish::Keyword { word, .. } => Some(word.clone()),
            _ => None,
        })
        .collect();
    assert!(words.iter().all(|w| !first.contains(w)), "{words:?} again");
    // Past due when read: dropped (nothing to write back).
    let mut r = Publisher::new();
    assert!(r.load_keyword_times(&file, t + 30 * 24 * 3600));
    assert_eq!(r.keyword_times_file(t + 30 * 24 * 3600), [1, 0, 0, 0, 0]);
    // Another version, or a cut file.
    let mut bad = file.clone();
    bad[0] = 2;
    assert!(!Publisher::new().load_keyword_times(&bad, t));
    assert!(!Publisher::new().load_keyword_times(&file[..file.len() - 1], t));
}

/// The publish slots follow the library (aMule-org #2650): a source slot
/// per 1500 files and a keyword slot per 4500 keywords, never under the
/// old 3 and 2, at most the cap; a tick starts one per 3 (sources) or 8
/// (keywords) slots, never more than are free.
#[test]
fn publish_slots_grow_with_the_library() {
    use crate::publish::{publish_slots, starts_now, KEYWORD_SLOTS, SOURCE_SLOTS};
    assert_eq!(publish_slots(10, 1500, SOURCE_SLOTS, 12), 3);
    assert_eq!(publish_slots(9000, 1500, SOURCE_SLOTS, 12), 6);
    assert_eq!(publish_slots(90_000, 1500, SOURCE_SLOTS, 12), 12, "capped");
    assert_eq!(
        publish_slots(90_000, 1500, SOURCE_SLOTS, 100),
        32,
        "the cap at most 32"
    );
    assert_eq!(publish_slots(10, 4500, KEYWORD_SLOTS, 8), 2);
    assert_eq!(starts_now(12, 0, 3), 4);
    assert_eq!(starts_now(12, 10, 3), 2);
    assert_eq!(starts_now(3, 3, 3), 0);
    assert_eq!(starts_now(2, 0, 8), 1);
}

/// A tick looks past files published lately for those due, up to 100,
/// instead of spending itself on the next file in turn (aMule-org #2499).
#[test]
fn a_tick_finds_the_due_files_past_those_published() {
    let dir = TempDir::new("publish-skip-not-due");
    let mut s = shares(
        &dir,
        &[("a.txt", 10), ("b.txt", 20), ("c.txt", 30), ("d.txt", 40)],
    );
    let mut p = Publisher::new();
    p.update_keywords(&s);
    let t = 1_000_000;
    // a, b and c were published lately; d is due.
    let hashes: Vec<_> = s
        .files()
        .iter()
        .map(|(f, _)| (f.name.clone(), f.hash))
        .collect();
    for (name, h) in &hashes {
        if name != "d.txt" {
            s.get_mut(h).unwrap().kad_last_publish_src = (t + 1000) as u32;
        }
    }
    let d = hashes.iter().find(|(n, _)| n == "d.txt").unwrap().1;
    let out = p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t);
    let published: Vec<_> = out
        .iter()
        .filter_map(|x| match x {
            KadPublish::Source { hash, .. } => Some(*hash),
            _ => None,
        })
        .collect();
    assert_eq!(published, [d], "found past the three published");
}

use std::collections::HashSet;

/// `CKadPublishCursor` (aMule-org #2499): a pass visits each file once,
/// neighbours in hash order far apart (about 0.38 N), so files whose
/// sources land on the same nodes are not published one after another.
#[test]
fn a_publish_pass_spaces_out_nearby_hashes() {
    use crate::publish::publish_order;
    let files: HashSet<Md4Hash> = (0..100u8).map(|i| Md4Hash([i; 16])).collect();
    let order = publish_order(&files);
    assert_eq!(order.len(), 100);
    let set: HashSet<_> = order.iter().copied().collect();
    assert_eq!(set, files, "each once");
    let at = |i: u8| order.iter().position(|h| *h == Md4Hash([i; 16])).unwrap() as i64;
    for i in 0..99u8 {
        let d = (at(i) - at(i + 1)).abs();
        let d = d.min(100 - d);
        assert!(d >= 37, "{i} and {} only {d} apart", i + 1);
    }
}

/// `NextKadSourcePublish` (aMule-org #2632): due republishes go most
/// overdue first, so files published early in a long pass do not wait for
/// its end; then the rest in turn.
#[test]
fn the_most_overdue_source_goes_first() {
    let dir = TempDir::new("publish-overdue");
    let names: Vec<(String, u64)> = (0..6).map(|i| (format!("f{i}.txt"), 10 + i)).collect();
    let refs: Vec<(&str, u64)> = names.iter().map(|(n, l)| (n.as_str(), *l)).collect();
    let mut s = shares(&dir, &refs);
    let t = 1_000_000u64;
    let set: HashSet<Md4Hash> = s.files().iter().map(|(f, _)| f.hash).collect();
    // The pass's order: the last in it is the most overdue, the one before
    // it a little overdue, so a walk in turn would take the lesser first.
    let order = crate::publish::publish_order(&set);
    let (most, less) = (order[5], order[4]);
    for h in &order {
        let due = if *h == most {
            t - 5000
        } else if *h == less {
            t - 10
        } else {
            t + 3600
        };
        s.get_mut(h).unwrap().kad_last_publish_src = due as u32;
    }
    let mut p = Publisher::new();
    p.update_keywords(&s);
    let src = |v: Vec<KadPublish>| -> Vec<Md4Hash> {
        v.into_iter()
            .filter_map(|x| match x {
                KadPublish::Source { hash, .. } => Some(hash),
                _ => None,
            })
            .collect()
    };
    let first = src(p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t));
    assert_eq!(first, [most]);
    let second = src(p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t + 2));
    assert_eq!(second, [less]);
    let none = src(p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, t + 4));
    assert!(none.is_empty(), "{none:?}");
}

/// `KadSourcePublishWaits` (aMule-org #2524): a due file whose last
/// storing nodes have no source store left this minute waits, at most five
/// minutes, while a file due after it goes first.
#[test]
fn a_source_whose_seeds_are_busy_waits() {
    let dir = TempDir::new("publish-seeds-busy");
    let names: Vec<(String, u64)> = (0..6).map(|i| (format!("f{i}.txt"), 10 + i)).collect();
    let refs: Vec<(&str, u64)> = names.iter().map(|(n, l)| (n.as_str(), *l)).collect();
    let mut s = shares(&dir, &refs);
    let t = 1_000_000u64;
    let set: HashSet<Md4Hash> = s.files().iter().map(|(f, _)| f.hash).collect();
    let order = crate::publish::publish_order(&set);
    let (most, less) = (order[5], order[4]);
    for h in &order {
        let due = if *h == most {
            t - 5000
        } else if *h == less {
            t - 10
        } else {
            t + 3600
        };
        s.get_mut(h).unwrap().kad_last_publish_src = due as u32;
    }
    let mut p = Publisher::new();
    p.update_keywords(&s);
    p.seeds_busy.insert(most);
    let mut src = |p: &mut Publisher, now: u64| -> Vec<Md4Hash> {
        p.kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 1, now)
            .into_iter()
            .filter_map(|x| match x {
                KadPublish::Source { hash, .. } => Some(hash),
                _ => None,
            })
            .collect()
    };
    assert_eq!(src(&mut p, t), [less], "the busy one waits");
    assert!(src(&mut p, t + 2).is_empty());
    let over = t + crate::publish::MAX_SOURCE_DEFERRAL;
    assert_eq!(src(&mut p, over), [most], "five minutes at most");
}

/// A source publish the nodes took counts as published for 5 hours, with
/// the buddy it named; the stores and acknowledgements are counted
/// (aMule-org #2500).
#[test]
fn acknowledged_source_publishes_count_as_published() {
    use crate::publish::SourceRoute;
    use std::net::{Ipv4Addr, SocketAddrV4};
    let dir = TempDir::new("publish-acks");
    let mut s = shares(&dir, &[("a.iso", 1000), ("b.iso", 2000)]);
    let hashes: Vec<_> = s.files().iter().map(|(f, _)| f.hash).collect();
    let mut p = Publisher::new();
    let t0 = 1_000_000u64;
    let buddy = |port| SourceRoute::Buddy {
        at: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), port),
        id: Default::default(),
    };
    p.set_route(Some(buddy(4672)));
    p.kad_store_started(1, hashes[0], false, t0);
    p.kad_store_started(2, hashes[1], false, t0);
    assert!(p.kad_store_done(1, 10, 6, &mut s));
    assert!(p.kad_store_done(2, 10, 0, &mut s));
    assert!(!p.kad_store_done(3, 1, 1, &mut s), "not a source publish");
    let st = p.stats(true, Some(&s), t0 + 60);
    assert_eq!((st.kad_stores_sent, st.kad_stores_acked), (20, 6));
    assert_eq!((st.kad_published_now, st.kad_published_well), (1, 1));
    // Another buddy: what nodes hold names the old one.
    p.set_route(Some(buddy(4673)));
    assert_eq!(p.stats(true, Some(&s), t0 + 60).kad_published_now, 0);
    p.set_route(Some(buddy(4672)));
    // Kept by nodes 5 hours.
    let late = t0 + crate::publish::SOURCE_REPUBLISH;
    assert_eq!(p.stats(true, Some(&s), late).kad_published_now, 0);
    // Not publishing at all: nothing.
    p.set_route(None);
    assert_eq!(p.stats(true, Some(&s), t0 + 60).kad_published_now, 0);
    // The time and node count are the file's, kept in known.met.
    let f = s.get(&hashes[0]).unwrap().0;
    assert_eq!((f.kad_src_ack_time, f.kad_src_ack_nodes), (t0 as u32, 6));
}

/// Through a buddy, our buddy pointer goes out first, in a source slot: a
/// type 3 record with the route, `bpv` and no size; again when the buddy
/// changes, every 5 hours, or 10 minutes after none took it. Our records
/// carry the marker (aMule-org #2565).
#[test]
fn the_buddy_pointer_goes_out_through_a_buddy() {
    use ed2k_types::tags::kad as t;
    use ed2k_types::UInt128;
    use std::net::{Ipv4Addr, SocketAddrV4};
    let dir = TempDir::new("publish-pointer");
    let mut s = shares(&dir, &[("alpha.txt", 10), ("beta.txt", 20)]);
    let mut p = Publisher::new();
    let route = |port| SourceRoute::Buddy {
        at: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), port),
        id: UInt128::new(5),
    };
    let pointers = |out: &[KadPublish]| -> Vec<Vec<ed2k_codec::Tag>> {
        out.iter()
            .filter_map(|x| match x {
                KadPublish::Pointer { tags } => Some(tags.clone()),
                _ => None,
            })
            .collect()
    };
    let t0 = 1_000_000;
    let out = p.kad_publish(&mut s, (0, 0), Some(route(4672)), 4662, 3, t0);
    let ptr = pointers(&out);
    assert_eq!(ptr.len(), 1, "{out:?}");
    let get = |n: &[u8]| {
        ptr[0]
            .iter()
            .find(|x| x.name.is(n))
            .and_then(|x| x.as_int())
    };
    assert_eq!(get(t::SOURCETYPE), Some(3));
    assert_eq!(get(t::BUDDYPOINTER), Some(1));
    assert_eq!(get(t::SERVERPORT), Some(4672));
    assert!(!ptr[0].iter().any(|x| x.name.is(t::FILESIZE)));
    p.kad_pointer_started(9);
    // Not again while it holds.
    let later = t0 + 60;
    let out = p.kad_publish(&mut s, (0, 0), Some(route(4672)), 4662, 3, later);
    assert!(pointers(&out).is_empty());
    assert!(out
        .iter()
        .all(|x| !matches!(x, KadPublish::Source { marked: false, .. })));
    // None took it: 10 minutes after it started.
    assert!(p.kad_store_done(9, 4, 0, &mut s));
    assert_eq!(
        p.pointer_state().next_due,
        t0 + crate::publish::POINTER_RETRY
    );
    let due = t0 + crate::publish::POINTER_RETRY;
    let out = p.kad_publish(&mut s, (0, 0), Some(route(4672)), 4662, 3, due + 2);
    assert_eq!(pointers(&out).len(), 1);
    // Another buddy: at once.
    let out = p.kad_publish(&mut s, (0, 0), Some(route(4673)), 4662, 3, due + 4);
    assert_eq!(pointers(&out).len(), 1);
    // Without a buddy, or turned off: none.
    let mut q = Publisher::new();
    q.buddy_pointer = false;
    let out = q.kad_publish(&mut s, (0, 0), Some(route(4672)), 4662, 3, t0);
    assert!(pointers(&out).is_empty());
    let out = Publisher::new().kad_publish(&mut s, (0, 0), Some(SourceRoute::Open), 4662, 3, t0);
    assert!(pointers(&out).is_empty());
}

/// A LowID with no buddy and no IPv6 publishes its sources as type 7 with
/// only the pointer route, marked, and no keywords (aMule-org #2582). A
/// file whose marked record a node took is not republished before it
/// expires; the other file goes.
#[test]
fn without_a_buddy_sources_go_out_with_the_pointer_route_alone() {
    use ed2k_types::tags::kad as t;
    let dir = TempDir::new("publish-pointer-only");
    let mut s = shares(&dir, &[("alpha.txt", 10), ("beta.txt", 20)]);
    let mut p = Publisher::new();
    p.update_keywords(&s);
    let t0 = 1_000_000;
    let route = Some(SourceRoute::PointerOnly);
    let out = p.kad_publish(&mut s, (0, 0), route, 4662, 3, t0);
    assert!(
        out.iter().all(|x| !matches!(x, KadPublish::Keyword { .. })),
        "{out:?}"
    );
    let sources: Vec<_> = out
        .iter()
        .filter_map(|x| match x {
            KadPublish::Source {
                hash, tags, marked, ..
            } => Some((*hash, tags.clone(), *marked)),
            _ => None,
        })
        .collect();
    assert_eq!(sources.len(), 1, "one start per tick: {out:?}");
    let (first, tags, marked) = &sources[0];
    assert!(marked);
    let get = |n: &[u8]| tags.iter().find(|x| x.name.is(n)).and_then(|x| x.as_int());
    assert_eq!(get(t::SOURCETYPE), Some(7));
    assert!(!tags
        .iter()
        .any(|x| x.name.is(t::IPV6) || x.name.is(t::BUDDYHASH)));
    p.kad_store_started(4, *first, true, t0);
    assert!(p.kad_store_done(4, 10, 6, &mut s));
    // The file it took waits for its record to expire.
    let expired = t0 + crate::publish::SOURCE_REPUBLISH;
    if let Some(f) = s.get_mut(first) {
        f.kad_last_publish_src = 0;
    }
    let mut again = Vec::new();
    for dt in (2..60).step_by(2) {
        for x in p.kad_publish(&mut s, (0, 0), route, 4662, 3, t0 + dt) {
            if let KadPublish::Source { hash, .. } = x {
                again.push(hash);
            }
        }
    }
    assert!(!again.contains(first), "{again:?}");
    assert_eq!(again.len(), 1, "the other file: {again:?}");
    assert!(s.get(first).unwrap().0.kad_last_publish_src as u64 >= expired);
    // Off: nothing goes this way.
    let mut q = Publisher::new();
    q.buddy_pointer = false;
    let out = q.kad_publish(&mut s, (0, 0), route, 4662, 3, t0);
    assert!(
        out.iter().all(|x| !matches!(x, KadPublish::Source { .. })),
        "{out:?}"
    );
}

/// The sources published in the ticks every 2 seconds from `from` for
/// `secs` seconds on `route`.
fn sources_over(
    p: &mut Publisher,
    s: &mut SharedFiles,
    route: SourceRoute,
    from: u64,
    secs: u64,
) -> Vec<Md4Hash> {
    let mut out = Vec::new();
    for dt in (0..secs).step_by(2) {
        for x in p.kad_publish(s, (0, 0), Some(route), 4662, 3, from + dt) {
            if let KadPublish::Source { hash, .. } = x {
                out.push(hash);
            }
        }
    }
    out
}

/// `CanPublishSource`: a file whose records name a buddy we no longer
/// have, or a route we no longer take, is published again at once, not
/// 5 hours later; on the same route it waits.
#[test]
fn a_changed_buddy_republishes_the_sources_at_once() {
    use ed2k_types::UInt128;
    use std::net::{Ipv4Addr, SocketAddrV4};
    let dir = TempDir::new("publish-route-change");
    let mut s = shares(&dir, &[("alpha.txt", 10), ("beta.txt", 20)]);
    let mut p = Publisher::new();
    p.buddy_pointer = false;
    let buddy = |port| SourceRoute::Buddy {
        at: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), port),
        id: UInt128::new(5),
    };
    let t0 = 1_000_000;
    let mut first = sources_over(&mut p, &mut s, buddy(4672), t0, 20);
    first.sort();
    assert_eq!(first.len(), 2, "{first:?}");
    assert!(sources_over(&mut p, &mut s, buddy(4672), t0 + 100, 20).is_empty());
    let mut again = sources_over(&mut p, &mut s, buddy(4673), t0 + 200, 20);
    again.sort();
    assert_eq!(again, first, "another buddy");
    let mut open = sources_over(&mut p, &mut s, SourceRoute::Open, t0 + 300, 20);
    open.sort();
    assert_eq!(open, first, "no buddy needed now");
    assert!(sources_over(&mut p, &mut s, SourceRoute::Open, t0 + 400, 20).is_empty());
}

/// Once a buddy is back and a storer took our pointer, the due files
/// whose records lead nowhere go first; those a record with `bpv` still
/// leads to us through the pointer wait until none is left, counted again
/// each minute (aMule-org #2582).
#[test]
fn with_the_pointer_back_the_files_that_lead_nowhere_go_first() {
    use ed2k_types::UInt128;
    use std::net::{Ipv4Addr, SocketAddrV4};
    let dir = TempDir::new("publish-pointer-order");
    let mut s = shares(
        &dir,
        &[("alpha.txt", 10), ("beta.txt", 20), ("gamma.txt", 30)],
    );
    let mut p = Publisher::new();
    let t0 = 1_000_000;
    // No buddy: all three go as type 7 with the pointer route; nodes take
    // two of them.
    let first = sources_over(&mut p, &mut s, SourceRoute::PointerOnly, t0, 20);
    assert_eq!(first.len(), 3, "{first:?}");
    for (i, h) in first.iter().enumerate() {
        p.kad_store_started(i as u32 + 1, *h, true, t0);
        let acked = if i < 2 { 4 } else { 0 };
        assert!(p.kad_store_done(i as u32 + 1, 8, acked, &mut s));
    }
    let lost = first[2];
    // A buddy: our pointer goes out first; a storer takes it.
    let buddy = SourceRoute::Buddy {
        at: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672),
        id: UInt128::new(5),
    };
    let t1 = t0 + 1000;
    let out = p.kad_publish(&mut s, (0, 0), Some(buddy), 4662, 3, t1);
    assert!(
        matches!(out.as_slice(), [KadPublish::Pointer { .. }]),
        "{out:?}"
    );
    p.kad_pointer_started(9);
    assert!(p.kad_store_done(9, 4, 2, &mut s));
    assert_eq!(p.pointer_state().acknowledged, t1);
    // From the next count on, the one no node took goes alone.
    let next = sources_over(&mut p, &mut s, buddy, t1 + 60, 50);
    assert_eq!(next, [lost]);
    // Then, counted again, the others.
    let mut rest = sources_over(&mut p, &mut s, buddy, t1 + 120, 20);
    rest.sort();
    let mut reached = first[..2].to_vec();
    reached.sort();
    assert_eq!(rest, reached);
}
