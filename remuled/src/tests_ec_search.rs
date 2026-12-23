// SPDX-License-Identifier: GPL-2.0-or-later
//! Searches over external connections: what may start and what it sends,
//! results merged as `CSearchList::AddToList` merges them, the progress
//! reported, and an EC client searching a scripted server through a
//! running daemon and downloading a result.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ed2k_formats::server_met::{ServerMet, ServerRecord};
use ed2k_kad::search::KeywordResult;
use ed2k_server::{SearchParams, SearchResult};
use ed2k_types::tags::FileType;
use ed2k_types::Md4Hash;
use remule_ec::codes::*;
use remule_ec::{Client, ConnectOptions, Packet, Tag};

use crate::config;
use crate::ec_search::{
    download_status, Kind, Lifecycle, Networks, SearchList, Searches, PAGE_INTERVAL,
    SERVER_ANSWER_TIMEOUT, SWEEP_EVERY,
};
use crate::test_ports::free_port;
use ed2k_formats::server_met::ServerInfo;
use ed2k_types::ed2k::server_udp::{flags, Opcode};

const ED2K: Networks = Networks {
    ed2k_connected: true,
    large_files: true,
    kad_running: false,
};
const KAD: Networks = Networks {
    ed2k_connected: false,
    large_files: false,
    kad_running: true,
};
const NONE: Networks = Networks {
    ed2k_connected: false,
    large_files: false,
    kad_running: false,
};

fn result(hash: u8, name: &str, size: u64, sources: u32, complete: u32) -> SearchResult {
    SearchResult {
        hash: Md4Hash([hash; 16]),
        client_id: u32::from_le_bytes([10, 0, 0, hash]),
        client_port: 4662,
        name: name.into(),
        size,
        sources,
        complete_sources: complete,
        file_type: None,
        rating: 0,
        tags: Vec::new(),
    }
}

fn keyword(hash: u8, name: &str, availability: u32) -> KeywordResult {
    KeywordResult {
        hash: Md4Hash([hash; 16]),
        name: name.into(),
        size: 1000,
        file_type: String::new(),
        format: String::new(),
        artist: String::new(),
        album: String::new(),
        title: String::new(),
        length: 0,
        bitrate: 0,
        codec: String::new(),
        availability,
        publish_info: 0,
        from: Ipv4Addr::LOCALHOST,
        aich: None,
    }
}

/// A local search started, as `serve` starts it.
fn local(list: &mut SearchList, now: Instant) {
    let plan = list
        .plan(Kind::Local, &SearchParams::new("ubuntu"), ED2K)
        .unwrap();
    list.begin(&plan, None, now);
}

#[test]
fn a_search_starts_only_where_it_can() {
    let list = SearchList::default();
    let p = SearchParams::new("ubuntu iso");
    let err = |k, n| list.plan(k, &p, n).unwrap_err();
    assert_eq!(
        err(Kind::Local, KAD),
        "eD2k search can't be done if eD2k is not connected"
    );
    assert_eq!(
        err(Kind::Global, NONE),
        "eD2k search can't be done if eD2k is not connected"
    );
    assert_eq!(
        err(Kind::Kad, ED2K),
        "Kad search can't be done if Kad is not running"
    );
    assert_eq!(
        err(Kind::All, NONE),
        "All search can't be done if neither eD2k nor Kad is available"
    );
    // Kad needs a word of three letters.
    let short = SearchParams::new("ab");
    assert_eq!(
        list.plan(Kind::Kad, &short, KAD).unwrap_err(),
        "No keyword for Kad search - aborting"
    );
    // ... which an all search can do without, with eD2k.
    let both = Networks {
        kad_running: true,
        ..ED2K
    };
    let plan = list.plan(Kind::All, &short, both).unwrap();
    assert!(plan.server.is_some() && plan.kad.is_none());
    // The query's syntax errors, one per line.
    let bad = SearchParams::new("ubuntu AND");
    assert!(list
        .plan(Kind::Local, &bad, ED2K)
        .unwrap_err()
        .ends_with('\n'));
    // What each kind sends.
    let plan = list.plan(Kind::Local, &p, ED2K).unwrap();
    assert!(plan.server.is_some() && plan.kad.is_none());
    let plan = list.plan(Kind::Kad, &p, KAD).unwrap();
    assert!(plan.server.is_none() && plan.kad == Some(p.clone()));
    let plan = list.plan(Kind::All, &p, KAD).unwrap();
    assert!(plan.server.is_none() && plan.kad.is_some());
}

#[test]
fn results_merge_as_add_to_list_merges_them() {
    let mut list = SearchList::default();
    local(&mut list, Instant::now());
    list.server_results(vec![
        result(1, "film.mkv", 1000, 3, 1),
        // The same file under the same name: one result, counts added.
        result(1, "film.mkv", 1000, 2, 1),
        // No size, or too large: dropped.
        result(2, "empty", 0, 9, 9),
        result(3, "huge", 0x40_0000_0001, 9, 9),
        result(4, "other.iso", 5000, 1, 0),
    ]);
    let r = list.results();
    assert_eq!(r.len(), 2);
    assert_eq!((r[0].sources.total(), r[0].complete.total()), (5, 2));
    assert!(r[0].children.is_empty());
    assert_eq!(
        r[0].clients,
        [SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4662)]
    );

    // Another name for it: a group, the first child being the first result;
    // the parent takes the name with the most sources.
    let mut list = SearchList::default();
    local(&mut list, Instant::now());
    list.server_results(vec![
        result(1, "a.mkv", 1000, 2, 0),
        result(1, "b.mkv", 1000, 7, 0),
        result(1, "a.mkv", 1000, 1, 0),
    ]);
    let p = &list.results()[0];
    let names: Vec<&str> = p.children.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["a.mkv", "b.mkv"]);
    assert_eq!(p.children[0].sources.total(), 3);
    assert_eq!((p.name.as_str(), p.sources.total()), ("b.mkv", 10));
    let mut ids: Vec<u32> = p.children.iter().map(|c| c.ecid).collect();
    ids.push(p.ecid);
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3, "every result its own ECID");
    assert!(p.children.iter().all(|c| c.parent == Some(p.ecid)));

    // Kad's counts: the largest seen, not a sum.
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Kad, &SearchParams::new("film"), KAD)
        .unwrap();
    list.begin(&plan, Some(7), Instant::now());
    list.kad_result(7, keyword(5, "film.avi", 4));
    list.kad_result(7, keyword(5, "film.avi", 9));
    list.kad_result(7, keyword(5, "film.avi", 2));
    // Another lookup's results are not this search's.
    list.kad_result(8, keyword(6, "x.avi", 1));
    assert_eq!(list.results().len(), 1);
    assert_eq!(list.results()[0].sources.kad, 9);
    // Each Kad hit's AICH candidate is a vote of the node's /20
    // (aMule-org #1713); one told by no known node is none.
    let mut with_aich = keyword(5, "film.avi", 1);
    with_aich.aich = Some([3; 20]);
    with_aich.from = Ipv4Addr::new(10, 1, 2, 3);
    list.kad_result(7, with_aich.clone());
    with_aich.aich = Some([4; 20]);
    with_aich.from = Ipv4Addr::new(20, 1, 2, 3);
    list.kad_result(7, with_aich);
    let mut other = keyword(5, "film.avi", 1);
    other.aich = Some([5; 20]);
    other.from = Ipv4Addr::UNSPECIFIED;
    list.kad_result(7, other);
    let votes = list.results()[0].aich.kad.votes();
    assert_eq!(votes.len(), 2);
    assert!(votes.contains(&(
        ed2k_hash::aich::signing_key_v4(Ipv4Addr::new(10, 1, 2, 3)),
        ed2k_types::AichHash([3; 20])
    )));
}

/// A server's `FT_AICH_HASH` is the result's reported root; a group's
/// evidence is every row's, and what a download takes (aMule-org #1738).
#[test]
fn a_group_holds_the_aich_evidence_of_every_row() {
    use crate::aich_evidence::Ed2kRoot;
    let root = ed2k_types::AichHash([9; 20]);
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Local, &SearchParams::new("film"), ED2K)
        .unwrap();
    list.begin(&plan, None, Instant::now());
    let mut a = result(1, "film.avi", 1000, 3, 0);
    a.tags.push(ed2k_codec::Tag::string(
        ed2k_types::tags::FileTag::AichHash as u8,
        root.to_string().as_str(),
    ));
    let b = result(1, "film other.avi", 1000, 1, 0);
    let server = Ipv4Addr::new(1, 2, 3, 4);
    list.server_page(server, vec![b, a], false, Instant::now());
    let p = &list.results()[0];
    assert_eq!(p.children.len(), 2);
    assert_eq!(p.aich.ed2k, Ed2kRoot::Set { root, from: server });
    // The row without the root, clicked: the group's is taken.
    let child = p.children[0].clone();
    let mut s = crate::ec_search::Searches::default();
    s.insert_by_id(1, list);
    assert_eq!(child.aich.ed2k, Ed2kRoot::None);
    assert_eq!(
        s.group_of(&child).aich.ed2k,
        Ed2kRoot::Set { root, from: server }
    );
}

#[test]
fn progress_is_told_as_get_search_progress_tells_it() {
    let t0 = Instant::now();
    let mut list = SearchList::default();
    assert_eq!(list.lifecycle(), Lifecycle::Idle);
    assert_eq!(list.progress(t0), 0);

    // Local: 0xffff until the server answers, then finished.
    local(&mut list, t0);
    assert_eq!(
        (list.lifecycle(), list.progress(t0), list.percent(t0)),
        (Lifecycle::Running, 0xffff, 0)
    );
    list.server_results(vec![result(1, "a", 10, 1, 0)]);
    assert_eq!(
        (list.lifecycle(), list.progress(t0), list.percent(t0)),
        (Lifecycle::Finished, 0, 100)
    );
    // A late answer adds nothing.
    list.server_results(vec![result(2, "b", 10, 1, 0)]);
    assert_eq!(list.results().len(), 1);

    // No answer within 12 s: over all the same.
    local(&mut list, t0);
    list.poll(t0 + Duration::from_secs(11));
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    list.poll(t0 + Duration::from_secs(12));
    assert_eq!(list.lifecycle(), Lifecycle::Finished);

    // Kad: 0 while it runs, a ramp over 45 s capped at 99, 0xfffe at its end.
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Kad, &SearchParams::new("film"), KAD)
        .unwrap();
    list.begin(&plan, Some(3), t0);
    assert_eq!(list.progress(t0), 0);
    assert_eq!(list.percent(t0 + Duration::from_secs(9)), 20);
    assert_eq!(list.percent(t0 + Duration::from_secs(90)), 99);
    list.kad_done(4);
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    list.kad_done(3);
    assert_eq!(
        (list.lifecycle(), list.progress(t0), list.percent(t0)),
        (Lifecycle::Finished, 0xfffe, 100)
    );

    // Stopped: idle, the results kept.
    let mut list = SearchList::default();
    local(&mut list, t0);
    list.server_results(vec![result(1, "a", 10, 1, 0)]);
    list.stop();
    assert_eq!(list.lifecycle(), Lifecycle::Idle);
    assert_eq!(list.results().len(), 1);
    let p = list.progress_reply(t0);
    assert_eq!(p.tag(EC_TAG_SEARCH_RESULT_COUNT).unwrap().as_int(), 0);
    assert_eq!(p.tag(EC_TAG_SEARCH_LIFECYCLE_STATE).unwrap().as_int(), 0);
    // A new search empties the bucket.
    list.remove_results();
    assert!(list.results().is_empty());

    // All: running while either part runs.
    let mut list = SearchList::default();
    let both = Networks {
        kad_running: true,
        ..ED2K
    };
    let plan = list
        .plan(Kind::All, &SearchParams::new("film"), both)
        .unwrap();
    list.begin(&plan, Some(9), t0);
    list.server_results(Vec::new());
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    list.kad_done(9);
    // Still sweeping the other servers (none but the connected one).
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    let here = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4242);
    let only = [server_info(here, 0)];
    assert!(list.sweep(t0, &only, Some(here)).is_none());
    assert!(list.sweep(t0 + SWEEP_EVERY, &only, Some(here)).is_none());
    assert_eq!(
        (list.lifecycle(), list.progress(t0)),
        (Lifecycle::Finished, 0xfffe)
    );
    let p = list.progress_reply(t0);
    assert_eq!(p.tag(EC_TAG_SEARCH_LIFECYCLE_KIND).unwrap().as_int(), 5);
}

fn server_info(a: SocketAddrV4, udp_flags: u32) -> ServerInfo {
    ServerInfo {
        ip: Some(*a.ip()),
        port: a.port(),
        udp_flags,
        ..Default::default()
    }
}

/// A global search, once the connected server has answered or not, asks
/// the other servers of the list over UDP one every 750 ms
/// (`OnGlobalSearchTimer`), each with the request it reads, and takes the
/// answers of those it asked; its progress is the share of the list done.
#[test]
fn a_global_search_sweeps_the_other_servers() {
    let t0 = Instant::now();
    let here = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4242);
    let a = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 4661);
    let b = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 3), 4661);
    let c = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 4), 4661);
    let servers = [
        server_info(a, 0),
        server_info(here, 0),
        server_info(b, flags::EXT_GETFILES | flags::LARGEFILES),
        server_info(c, flags::EXT_GETFILES),
    ];
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Global, &SearchParams::new("film"), ED2K)
        .unwrap();
    assert!(!plan.server_64bit);
    list.begin(&plan, None, t0);
    // Waiting for the connected server: no sweep yet, progress 0.
    assert!(list
        .sweep(t0 + Duration::from_secs(5), &servers, Some(here))
        .is_none());
    assert_eq!(list.progress(t0), 0);
    // It never answers: after 12 s the timer starts, and its first tick
    // asks the first server that is not the connected one.
    let t = t0 + Duration::from_secs(12);
    list.poll(t);
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    assert!(list.sweep(t, &servers, Some(here)).is_none());
    assert!(list
        .sweep(t + SWEEP_EVERY / 2, &servers, Some(here))
        .is_none());
    let t = t + SWEEP_EVERY;
    let ask = list.sweep(t, &servers, Some(here)).unwrap();
    assert_eq!(ask.server.ip, Some(*a.ip()));
    assert_eq!(ask.packet.opcode, u8::from(Opcode::GlobSearchReq));
    assert_eq!(list.progress(t), 25);
    // Its answer is taken; one from a server not asked is not.
    assert!(list.udp_results(*a.ip(), vec![result(1, "a.avi", 10, 3, 0)]));
    assert!(!list.udp_results(*b.ip(), vec![result(2, "b.avi", 10, 3, 0)]));
    assert_eq!(list.results().len(), 1);
    // The connected one is passed over; the next two get REQ3 and REQ2.
    assert!(list
        .sweep(t + SWEEP_EVERY / 2, &servers, Some(here))
        .is_none());
    let t = t + SWEEP_EVERY;
    let ask = list.sweep(t, &servers, Some(here)).unwrap();
    assert_eq!(ask.server.ip, Some(*b.ip()));
    assert_eq!(ask.packet.opcode, u8::from(Opcode::GlobSearchReq3));
    assert_eq!(&ask.packet.payload[..7], &[1, 0, 0, 0, 0x89, 0x0E, 0x01]);
    assert_eq!(list.progress(t), 75);
    let t = t + SWEEP_EVERY;
    let ask = list.sweep(t, &servers, Some(here)).unwrap();
    assert_eq!(ask.server.ip, Some(*c.ip()));
    assert_eq!(ask.packet.opcode, u8::from(Opcode::GlobSearchReq2));
    assert_eq!(list.progress(t), 100);
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    // None left: over at the next tick.
    let t = t + SWEEP_EVERY;
    assert!(list.sweep(t, &servers, Some(here)).is_none());
    assert_eq!(list.lifecycle(), Lifecycle::Finished);
    assert!(list.sweep(t + SWEEP_EVERY, &servers, Some(here)).is_none());
    // Late answers of servers asked still count, until it is stopped.
    assert!(list.udp_results(*b.ip(), vec![result(2, "b.avi", 10, 3, 0)]));
    assert_eq!(list.results().len(), 2);
    list.stop();
    assert!(!list.udp_results(*c.ip(), vec![result(3, "c.avi", 10, 3, 0)]));

    // The server answers: the sweep starts then. Disconnected meanwhile:
    // over at the first tick, nobody asked.
    let mut list = SearchList::default();
    list.begin(&plan, None, t0);
    list.server_results(vec![result(1, "a.avi", 10, 3, 0)]);
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    assert!(list.sweep(t0, &servers, None).is_none());
    assert!(list.sweep(t0 + SWEEP_EVERY, &servers, None).is_none());
    assert_eq!(list.lifecycle(), Lifecycle::Finished);
    assert!(!list.udp_results(*a.ip(), vec![result(2, "b.avi", 10, 3, 0)]));

    // A local search asks nobody else.
    let mut list = SearchList::default();
    local(&mut list, t0);
    list.server_results(Vec::new());
    assert_eq!(list.lifecycle(), Lifecycle::Finished);
    assert!(list.sweep(t0, &servers, Some(here)).is_none());
    assert!(list.sweep(t0 + SWEEP_EVERY, &servers, Some(here)).is_none());

    // A search with a 64-bit size passes over a server without large
    // files (one tick spent on it), as OnGlobalSearchTimer does.
    let mut list = SearchList::default();
    let mut big = SearchParams::new("film");
    big.min_size = 5_000_000_000;
    let plan = list.plan(Kind::Global, &big, ED2K).unwrap();
    assert!(plan.server_64bit);
    list.begin(&plan, None, t0);
    list.server_results(Vec::new());
    assert!(list.sweep(t0, &servers, Some(here)).is_none());
    let t = t0 + SWEEP_EVERY;
    assert!(
        list.sweep(t, &servers, Some(here)).is_none(),
        "a: no large files"
    );
    let ask = list.sweep(t + SWEEP_EVERY, &servers, Some(here)).unwrap();
    assert_eq!(ask.server.ip, Some(*b.ip()));
}

#[test]
fn results_are_told_as_cec_searchfile_tag_tells_them() {
    let mut list = SearchList::default();
    local(&mut list, Instant::now());
    list.server_results(vec![
        result(1, "a.mkv", 1000, 2, 1),
        result(1, "b.mkv", 1000, 7, 0),
        result(2, "c.iso", 5000, 1, 0),
    ]);
    let status = |h: &Md4Hash| {
        if h.0[0] == 2 {
            download_status::QUEUED
        } else {
            download_status::NEW
        }
    };
    // Parents only, unless the request asks for the groups.
    let full = Packet::new(EC_OP_SEARCH_RESULTS).with_detail(EC_DETAIL_FULL);
    let r = list.results_reply(&full, &status);
    assert_eq!((r.opcode, r.tags.len()), (EC_OP_SEARCH_RESULTS, 2));
    let t = &r.tags[0];
    assert_eq!(t.name, EC_TAG_SEARCHFILE);
    assert_eq!(t.child_str(EC_TAG_PARTFILE_NAME), "b.mkv");
    assert_eq!(t.child_int(EC_TAG_PARTFILE_SIZE_FULL), 1000);
    assert_eq!(
        t.child(EC_TAG_PARTFILE_HASH).unwrap().as_hash(),
        Some([1; 16])
    );
    assert_eq!(t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT), 9);
    assert_eq!(t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT_XFER), 1);
    assert_eq!(t.child_int(EC_TAG_SEARCHFILE_ED2K_SOURCES), 9);
    assert!(!t.has(EC_TAG_SEARCH_PARENT));
    assert_eq!(r.tags[1].child_int(EC_TAG_PARTFILE_STATUS), 2);
    let grouped = full.clone().with(Tag::empty(EC_TAG_SEARCH_PARENT));
    let r = list.results_reply(&grouped, &status);
    assert_eq!(r.tags.len(), 4);
    let parent = r.tags[0].as_int();
    assert_eq!(r.tags[1].child_int(EC_TAG_SEARCH_PARENT), parent);
    // Asked for by ECID; UPDATE without names.
    let one = Packet::new(EC_OP_SEARCH_RESULTS)
        .with_detail(EC_DETAIL_UPDATE)
        .with(Tag::int(EC_TAG_SEARCHFILE, list.results()[1].ecid.into()));
    let r = list.results_reply(&one, &status);
    assert_eq!(r.tags.len(), 1);
    assert!(!r.tags[0].has(EC_TAG_PARTFILE_NAME));
    assert!(r.tags[0].has(EC_TAG_PARTFILE_SOURCE_COUNT));

    // What a download finds: a parent by hash, any result by ECID.
    let child = list.results()[0].children[0].ecid;
    assert_eq!(
        list.find_for_download(Some(child), None).unwrap().name,
        "a.mkv"
    );
    assert_eq!(
        list.find_for_download(None, Some(Md4Hash([2; 16])))
            .unwrap()
            .name,
        "c.iso"
    );
    assert!(list
        .find_for_download(None, Some(Md4Hash([9; 16])))
        .is_none());
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("remuled-search-{name}-{}", std::process::id()));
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

/// One search result as a server sends it.
fn result_bytes(w: &mut ed2k_codec::Writer, hash: u8, name: &str, size: u32, sources: u32) {
    use ed2k_codec::{Tag, TagValue};
    use ed2k_types::tags::FileTag;
    w.hash(Md4Hash([hash; 16]))
        .u32(u32::from_le_bytes([10, 1, 2, hash]))
        .u16(4662);
    let tags = [
        Tag::string(FileTag::Filename as u8, name),
        Tag::new(FileTag::Filesize as u8, TagValue::U32(size)),
        Tag::new(FileTag::Sources as u8, TagValue::U32(sources)),
    ];
    w.u32(tags.len() as u32);
    for t in &tags {
        t.write_ed2k(w, ed2k_codec::io::StrEncoding::Utf8).unwrap();
    }
}

/// A scripted server: a HighID login, and each `OP_SEARCHREQUEST`
/// answered with three results, two of them one file under two names.
async fn searching_server(listener: tokio::net::TcpListener) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 5];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                let len = u32::from_le_bytes(head[1..5].try_into().unwrap()) as usize;
                let mut body = vec![0u8; len];
                if len == 0 || s.read_exact(&mut body).await.is_err() {
                    return;
                }
                let reply = match body[0] {
                    0x01 => {
                        let mut p = vec![0xE3, 5, 0, 0, 0, 0x40];
                        p.extend_from_slice(&[127, 0, 0, 1]);
                        p
                    }
                    // OP_SEARCHREQUEST
                    0x16 => {
                        let mut w = ed2k_codec::Writer::new();
                        w.u32(3);
                        result_bytes(&mut w, 1, "ubuntu-24.04.iso", 6_000_000, 120);
                        result_bytes(&mut w, 2, "Ubuntu Book.pdf", 77_000, 3);
                        result_bytes(&mut w, 2, "ubuntu-book.pdf", 77_000, 1);
                        let payload = w.into_bytes();
                        let mut p = vec![0xE3];
                        p.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
                        // OP_SEARCHRESULT
                        p.push(0x33);
                        p.extend_from_slice(&payload);
                        p
                    }
                    _ => continue,
                };
                if s.write_all(&reply).await.is_err() {
                    return;
                }
            }
        });
    }
}

const SECRET: &str = "5ebe2294ecd0e0f08eab7690d2a6ee69"; // md5("secret")

/// A daemon logged into a scripted server, with EC on (and `others` after
/// it in its server list): its config directory, EC port and task.
async fn searching_daemon(
    name: &str,
    others: Vec<ServerRecord>,
) -> (
    TempDir,
    u16,
    tokio::task::JoinHandle<Result<crate::client::Summary, String>>,
) {
    searching_daemon_in(TempDir::new(name), others).await
}

/// [`searching_daemon`] in a config directory made ready beforehand.
async fn searching_daemon_in(
    d: TempDir,
    others: Vec<ServerRecord>,
) -> (
    TempDir,
    u16,
    tokio::task::JoinHandle<Result<crate::client::Summary, String>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    tokio::spawn(searching_server(listener));
    let (port, ec_port) = (free_port(), free_port());
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={port}\nConnectToKad=0\nConnectToED2K=1\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\n\
             ECPassword={SECRET}\n"
        ),
    )
    .unwrap();
    let mut servers = vec![ServerRecord {
        ip: Ipv4Addr::LOCALHOST,
        port: server_port,
        tags: Vec::new(),
    }];
    servers.extend(others);
    let met = ServerMet {
        version: 0x0E,
        servers,
        legacy_counts: false,
    };
    std::fs::write(d.0.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&d.0).unwrap();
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

    (d, ec_port, daemon)
}

/// A server reached only over UDP: each `OP_GLOBSEARCHREQ` answered with
/// two results packed in one datagram, one of them a file the connected
/// server also has. The opcodes asked are told on `asked`.
async fn udp_only_server(sock: tokio::net::UdpSocket, asked: std::sync::mpsc::Sender<u8>) {
    let mut buf = vec![0u8; 2048];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            return;
        };
        if n < 2 || buf[0] != 0xE3 {
            continue;
        }
        let _ = asked.send(buf[1]);
        let mut out = Vec::new();
        for (hash, name, size, sources) in [
            (1, "ubuntu-24.04.iso", 6_000_000, 5),
            (3, "ubuntu-server.iso", 3_000_000, 9),
        ] {
            let mut w = ed2k_codec::Writer::new();
            result_bytes(&mut w, hash, name, size, sources);
            // OP_GLOBSEARCHRES
            out.extend_from_slice(&[0xE3, 0x99]);
            out.extend_from_slice(&w.into_bytes());
        }
        let _ = sock.send_to(&out, from).await;
    }
}

/// A global search over EC: the connected server answers over TCP, then
/// the other server of the list is asked over UDP and its results join
/// the same search; it is over once the list has been swept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_global_search_asks_the_other_servers_over_udp() {
    // The other server: its UDP port is its TCP port + 4.
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = sock.local_addr().unwrap().port();
    let (asked_tx, asked) = std::sync::mpsc::channel();
    tokio::spawn(udp_only_server(sock, asked_tx));
    let other = ServerRecord {
        ip: Ipv4Addr::LOCALHOST,
        port: udp_port - 4,
        tags: Vec::new(),
    };
    let (_d, ec_port, daemon) = searching_daemon("global", vec![other]).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let mut ask = |p: Packet| c.request(&p).unwrap();
        for _ in 0..100 {
            let r = ask(Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD));
            if r.tags[0].as_int() & 1 == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let r = ask(Packet::new(EC_OP_SEARCH_START).with(
            Tag::int(EC_TAG_SEARCH_TYPE, EC_SEARCH_GLOBAL.into())
                .with(Tag::string(EC_TAG_SEARCH_NAME, "ubuntu"))
                .with(Tag::string(EC_TAG_SEARCH_FILE_TYPE, "")),
        ));
        assert_eq!(r.opcode, EC_OP_STRINGS);
        let mut p = None;
        for _ in 0..100 {
            let r = ask(Packet::new(EC_OP_SEARCH_PROGRESS));
            if r.tag(EC_TAG_SEARCH_LIFECYCLE_STATE).map(Tag::as_int)
                == Some(Lifecycle::Finished as u64)
            {
                p = Some(r);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let p = p.expect("the global search never finished");
        // Asked once, with the plain request (no UDP flags known).
        assert_eq!(asked.try_recv(), Ok(0x98));
        assert!(asked.try_recv().is_err());
        // The connected server's two, and the UDP server's new one; the
        // file both have adds up its sources.
        assert_eq!(p.tag(EC_TAG_SEARCH_RESULT_COUNT).unwrap().as_int(), 3);
        let r = ask(Packet::new(EC_OP_SEARCH_RESULTS).with_detail(EC_DETAIL_FULL));
        let by = |h: u8| {
            r.tags
                .iter()
                .find(|t| t.child(EC_TAG_PARTFILE_HASH).unwrap().as_hash() == Some([h; 16]))
                .cloned()
                .unwrap()
        };
        assert_eq!(by(3).child_str(EC_TAG_PARTFILE_NAME), "ubuntu-server.iso");
        assert_eq!(by(1).child_int(EC_TAG_PARTFILE_SOURCE_COUNT), 125);
        assert_eq!(ask(Packet::new(EC_OP_SHUTDOWN)).opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// A daemon logged into a scripted server: an EC client searches it,
/// reads the results and the progress as `amulecmd` does, downloads one,
/// and finds it in the download queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ec_client_searches_and_downloads_a_result() {
    let d = TempDir::new("e2e");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    tokio::spawn(searching_server(listener));
    let (port, ec_port) = (free_port(), free_port());
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={port}\nConnectToKad=0\nConnectToED2K=1\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\n\
             ECPassword={SECRET}\n"
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![ServerRecord {
            ip: Ipv4Addr::LOCALHOST,
            port: server_port,
            tags: Vec::new(),
        }],
        legacy_counts: false,
    };
    std::fs::write(d.0.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&d.0).unwrap();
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

    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let mut ask = |p: Packet| c.request(&p).unwrap();
        let until =
            |ask: &mut dyn FnMut(Packet) -> Packet, p: Packet, ok: &dyn Fn(&Packet) -> bool| {
                for _ in 0..100 {
                    let r = ask(p.clone());
                    if ok(&r) {
                        return r;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                panic!("never got there: {:?}", ask(p.clone()));
            };
        let search = |ty: u8, words: &str| {
            Packet::new(EC_OP_SEARCH_START).with(
                Tag::int(EC_TAG_SEARCH_TYPE, ty.into())
                    .with(Tag::string(EC_TAG_SEARCH_NAME, words))
                    .with(Tag::string(EC_TAG_SEARCH_FILE_TYPE, "")),
            )
        };
        let hashed = |r: &Packet, h: u8| {
            r.tags
                .iter()
                .find(|t| t.child(EC_TAG_PARTFILE_HASH).unwrap().as_hash() == Some([h; 16]))
                .cloned()
                .unwrap()
        };
        // Logged in first.
        until(
            &mut ask,
            Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD),
            &|r| r.tags[0].as_int() & 1 == 1,
        );
        // Kad is off here.
        let r = ask(search(EC_SEARCH_KAD, "ubuntu"));
        assert_eq!(r.opcode, EC_OP_FAILED);
        assert_eq!(
            r.message().unwrap(),
            "Kad search can't be done if Kad is not running"
        );
        let r = ask(search(EC_SEARCH_WEB, "ubuntu"));
        assert_eq!(
            r.message().unwrap(),
            "WebSearch from remote interface makes no sense."
        );
        let r = ask(search(EC_SEARCH_LOCAL, "ubuntu"));
        assert_eq!(r.opcode, EC_OP_STRINGS);
        assert_eq!(
            r.message().unwrap(),
            "Search in progress. Refetch results in a moment!"
        );
        // `progress` until done, then `results`.
        let p = until(&mut ask, Packet::new(EC_OP_SEARCH_PROGRESS), &|r| {
            r.tag(EC_TAG_SEARCH_LIFECYCLE_STATE).map(Tag::as_int)
                == Some(Lifecycle::Finished as u64)
        });
        assert_eq!(p.tag(EC_TAG_SEARCH_RESULT_COUNT).unwrap().as_int(), 2);
        assert_eq!(
            p.tag(EC_TAG_SEARCH_LIFECYCLE_PERCENT).unwrap().as_int(),
            100
        );
        let r = ask(Packet::new(EC_OP_SEARCH_RESULTS).with_detail(EC_DETAIL_FULL));
        assert_eq!(r.tags.len(), 2);
        let book = hashed(&r, 2);
        assert_eq!(book.child_str(EC_TAG_PARTFILE_NAME), "Ubuntu Book.pdf");
        assert_eq!(book.child_int(EC_TAG_PARTFILE_SOURCE_COUNT), 4);
        assert_eq!(
            book.child_int(EC_TAG_PARTFILE_STATUS),
            u64::from(download_status::NEW)
        );

        // `download`: as amulecmd sends it, by hash with a category.
        let dl = Packet::new(EC_OP_DOWNLOAD_SEARCH_RESULT)
            .with(Tag::hash(EC_TAG_PARTFILE, [2; 16]).with(Tag::int(EC_TAG_PARTFILE_CAT, 0)));
        assert_eq!(ask(dl).opcode, EC_OP_STRINGS);
        let q = until(&mut ask, Packet::new(EC_OP_GET_DLOAD_QUEUE), &|q| {
            q.tags.len() == 1
        });
        assert_eq!(q.tags[0].child_str(EC_TAG_PARTFILE_NAME), "Ubuntu Book.pdf");
        assert_eq!(q.tags[0].child_int(EC_TAG_PARTFILE_SIZE_FULL), 77_000);
        let r = ask(Packet::new(EC_OP_SEARCH_RESULTS));
        assert_eq!(
            hashed(&r, 2).child_int(EC_TAG_PARTFILE_STATUS),
            u64::from(download_status::QUEUED)
        );
        // A result no search holds.
        let dl =
            Packet::new(EC_OP_DOWNLOAD_SEARCH_RESULT).with(Tag::hash(EC_TAG_PARTFILE, [9; 16]));
        let r = ask(dl);
        assert_eq!(r.message().unwrap(), "No open search holds this result.");

        // Stopped: idle, the results kept.
        assert_eq!(ask(Packet::new(EC_OP_SEARCH_STOP)).opcode, EC_OP_MISC_DATA);
        let p = ask(Packet::new(EC_OP_SEARCH_PROGRESS));
        assert_eq!(p.tag(EC_TAG_SEARCH_LIFECYCLE_STATE).unwrap().as_int(), 0);
        assert_eq!(ask(Packet::new(EC_OP_SEARCH_RESULTS)).tags.len(), 2);
        // A legacy client has no searches to list.
        let l = ask(Packet::new(EC_OP_SEARCH_LIST));
        assert_eq!((l.opcode, l.tags.len()), (EC_OP_SEARCH_LIST, 0));
        assert_eq!(ask(Packet::new(EC_OP_SHUTDOWN)).opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// What amuleapi does, speaking multi-search: two searches by ID, each
/// polled, listed, its results read and one downloaded; one stopped, one
/// closed, and an ID no search has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multi_search_client_runs_searches_by_id() {
    let (_d, ec_port, daemon) = searching_daemon("multi", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut opts = ConnectOptions::new("127.0.0.1", ec_port, SECRET);
        opts.capabilities = vec![EC_TAG_CAN_MULTI_SEARCH, EC_TAG_CAN_SEARCH_PROGRESS_UNION];
        let mut c = Client::connect(&opts).unwrap();
        let mut ask = |p: Packet| c.request(&p).unwrap();
        for _ in 0..100 {
            let r = ask(Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD));
            if r.tags[0].as_int() & 1 == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let search = |words: &str, r: u64| {
            Packet::new(EC_OP_SEARCH_START)
                .with(
                    Tag::int(EC_TAG_SEARCH_TYPE, EC_SEARCH_LOCAL.into())
                        .with(Tag::string(EC_TAG_SEARCH_NAME, words))
                        .with(Tag::string(EC_TAG_SEARCH_FILE_TYPE, "")),
                )
                .with(Tag::int(EC_TAG_SEARCH_REF, r))
        };
        // A refusal echoes the client's token.
        let r = ask(Packet::new(EC_OP_SEARCH_START)
            .with(
                Tag::int(EC_TAG_SEARCH_TYPE, EC_SEARCH_KAD.into())
                    .with(Tag::string(EC_TAG_SEARCH_NAME, "x")),
            )
            .with(Tag::int(EC_TAG_SEARCH_REF, 5)));
        assert_eq!(r.opcode, EC_OP_FAILED);
        assert_eq!(r.tag(EC_TAG_SEARCH_REF).unwrap().as_int(), 5);
        assert!(r.tag(EC_TAG_SEARCH_ID).is_none());

        let r = ask(search("ubuntu", 7));
        assert_eq!(r.opcode, EC_OP_STRINGS);
        let first = r.tag(EC_TAG_SEARCH_ID).unwrap().as_int();
        assert_eq!(r.tag(EC_TAG_SEARCH_REF).unwrap().as_int(), 7);
        assert_eq!(r.tag(EC_TAG_SEARCH_ED2K_ACTIVE).unwrap().as_int(), 1);
        assert_eq!(r.tag(EC_TAG_SEARCH_KAD_ACTIVE).unwrap().as_int(), 0);
        // Its progress, by ID, until done.
        // With the union form, naming an ID narrows the union: its entry.
        let progress = |ask: &mut dyn FnMut(Packet) -> Packet, id: u64| {
            let u = ask(Packet::new(EC_OP_SEARCH_PROGRESS).with(Tag::int(EC_TAG_SEARCH_ID, id)));
            let mut p = Packet::new(EC_OP_SEARCH_PROGRESS);
            if let Some(e) = u.tags.iter().find(|t| t.as_int() == id) {
                p.tags = e.children.clone();
            }
            p
        };
        let mut done = None;
        for _ in 0..100 {
            let p = progress(&mut ask, first);
            if p.tag(EC_TAG_SEARCH_LIFECYCLE_STATE).unwrap().as_int() == Lifecycle::Finished as u64
            {
                done = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let p = done.expect("the search never finished");
        assert_eq!(p.tag(EC_TAG_SEARCH_ID).unwrap().as_int(), first);
        assert_eq!(p.tag(EC_TAG_SEARCH_NAME).unwrap().as_str(), "ubuntu");
        assert_eq!(p.tag(EC_TAG_SEARCH_RESULT_COUNT).unwrap().as_int(), 2);
        assert_eq!(p.tag(EC_TAG_SEARCH_STATUS).unwrap().as_int(), 0xffff);

        // A second one: its own ID and results.
        let r = ask(search("linux", 8));
        let second = r.tag(EC_TAG_SEARCH_ID).unwrap().as_int();
        assert_ne!(first, second);
        let results = |ask: &mut dyn FnMut(Packet) -> Packet, id: u64| {
            ask(Packet::new(EC_OP_SEARCH_RESULTS)
                .with_detail(EC_DETAIL_FULL)
                .with(Tag::int(EC_TAG_SEARCH_ID, id)))
        };
        assert_eq!(results(&mut ask, first).tags.len(), 2);
        // Listed in ID order, each with its query.
        let l = ask(Packet::new(EC_OP_SEARCH_LIST));
        let ids: Vec<u64> = l.tags.iter().map(Tag::as_int).collect();
        assert_eq!(ids, [first, second]);
        assert_eq!(l.tags[0].child_str(EC_TAG_SEARCH_NAME), "ubuntu");
        assert_eq!(l.tags[0].child_int(EC_TAG_SEARCH_RESULT_COUNT), 2);
        // The union form: every search, one child each.
        let u = ask(Packet::new(EC_OP_SEARCH_PROGRESS));
        assert_eq!(u.tags.len(), 2);
        assert!(u.tags.iter().all(
            |t| t.name == EC_TAG_SEARCH_ID && t.child(EC_TAG_SEARCH_LIFECYCLE_STATE).is_some()
        ));

        // A result downloaded by its ECID.
        let r = results(&mut ask, first);
        let ecid = r.tags[0].as_int();
        let dl = Packet::new(EC_OP_DOWNLOAD_SEARCH_RESULT).with(
            Tag::hash(EC_TAG_PARTFILE, [0; 16])
                .with(Tag::int(EC_TAG_PARTFILE_CAT, 0))
                .with(Tag::int(EC_TAG_SEARCHFILE, ecid)),
        );
        assert_eq!(ask(dl).opcode, EC_OP_STRINGS);

        // Stopped: results kept. Closed: gone, and an ID no search has
        // is expired.
        let stop = |id: u64, close: bool| {
            let mut p = Packet::new(EC_OP_SEARCH_STOP).with(Tag::int(EC_TAG_SEARCH_ID, id));
            if close {
                p = p.with(Tag::empty(EC_TAG_SEARCH_CLOSE));
            }
            p
        };
        assert_eq!(ask(stop(second, false)).opcode, EC_OP_MISC_DATA);
        assert_eq!(ask(stop(first, true)).opcode, EC_OP_MISC_DATA);
        let r = results(&mut ask, first);
        assert!(r.tag(EC_TAG_SEARCH_EXPIRED).is_some());
        // Left out of the union: how a union client learns it expired.
        let u = ask(Packet::new(EC_OP_SEARCH_PROGRESS).with(Tag::int(EC_TAG_SEARCH_ID, first)));
        assert!(u.tags.is_empty());
        assert_eq!(ask(Packet::new(EC_OP_SEARCH_LIST)).tags.len(), 1);
        // Re-asking Kad is not done: nothing to widen, the ID echoed.
        let m =
            ask(Packet::new(EC_OP_SEARCH_REQUEST_MORE).with(Tag::int(EC_TAG_SEARCH_ID, second)));
        assert_eq!(m.tag(EC_TAG_SEARCH_MORE_REASKABLE).unwrap().as_int(), 0);
        assert_eq!(m.tag(EC_TAG_SEARCH_ID).unwrap().as_int(), second);
        assert_eq!(ask(Packet::new(EC_OP_SHUTDOWN)).opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

#[test]
fn only_one_search_waits_for_the_server() {
    use crate::ec_search::Searches;
    let mut s = Searches::default();
    let now = Instant::now();
    local(&mut s.legacy, now);
    assert!(s.legacy.ed2k_running());
    s.server_results(vec![result(1, "a.iso", 1000, 1, 0)]);
    assert_eq!(s.legacy.results().len(), 1);
    assert!(!s.legacy.ed2k_running(), "the answer ends it");
    // An answer nobody waits for goes nowhere.
    s.server_results(vec![result(2, "b.iso", 1000, 1, 0)]);
    assert_eq!(s.legacy.results().len(), 1);
}

/// A legacy search that is refused takes the server from no search by ID
/// (aMule stops them only once a new search really starts).
#[tokio::test]
async fn a_refused_legacy_search_leaves_the_others_running() {
    use crate::ec_search::{serve, Ctx, Net, Searches};
    let mut s = Searches::default();
    let mut running = SearchList::default();
    local(&mut running, Instant::now());
    s.insert_by_id(9, running);
    assert!(s.by_id_ed2k_running(9));
    // A local search with no server: refused.
    let req = Packet::new(EC_OP_SEARCH_START).with(
        Tag::int(EC_TAG_SEARCH_TYPE, EC_SEARCH_LOCAL.into())
            .with(Tag::string(EC_TAG_SEARCH_NAME, "ubuntu")),
    );
    let net = Net {
        server: None,
        kad: None,
    };
    let (p, ..) = serve(&req, &mut s, Ctx::default(), net, &|_| 0).await;
    assert_eq!(p.opcode, EC_OP_FAILED);
    assert!(s.by_id_ed2k_running(9), "still waiting for the server");
}

/// MIGRATION_PLAN.md 13.M: what remule-gui's EC worker asks of a daemon,
/// through the same `remule_ec::model` calls, against a running remuled
/// logged into a scripted server: the stats and connection state, the
/// servers, a search and its result downloaded, a link added, paused,
/// resumed and cancelled, the shared files and the log. Each reply is read
/// as the GUI reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_requests_against_a_running_daemon() {
    use remule_ec::model::{PartFileCmd, SearchKind, SearchParams};
    let (d, ec_port, daemon) = searching_daemon("gui", Vec::new()).await;
    let incoming = d.0.join("Incoming");
    tokio::task::spawn_blocking(move || {
        // As the GUI connects: its own name, nothing more advertised.
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        assert!(c.info().version.starts_with("remuled"));
        let until = |c: &mut Client, what: &str, ok: &dyn Fn(&mut Client) -> bool| {
            for _ in 0..100 {
                if ok(c) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            panic!("never: {what}");
        };

        // The status bar: connected to the server with a HighID.
        until(&mut c, "connected", &|c| {
            c.stats().unwrap().conn.ed2k_connected()
        });
        let s = c.stats().unwrap();
        assert!(!s.conn.low_id());
        assert_eq!(s.conn.server.as_ref().unwrap().ip, [127, 0, 0, 1]);
        // The disk space the Downloads and Shared panels show.
        assert!(s.temp_free.is_some() && s.incoming_free.is_some());
        // Networks: the server list.
        let servers = c.servers().unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].ip, [127, 0, 0, 1]);

        // Searches: a local search, its progress until done, its results.
        let note = c
            .search_start(
                SearchKind::Local,
                &SearchParams {
                    text: "ubuntu".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(note, "Search in progress. Refetch results in a moment!");
        until(&mut c, "the search finished", &|c| {
            c.search_progress().unwrap().finished
        });
        let p = c.search_progress().unwrap();
        assert_eq!((p.percent, p.result_count), (Some(100), 2));
        // The rows, and their other names under them (asked for with the
        // empty EC_TAG_SEARCH_PARENT), each naming a listed parent.
        let results = c.search_results().unwrap();
        let rows: Vec<_> = results.iter().filter(|r| r.parent.is_none()).collect();
        assert_eq!(rows.len(), 2);
        assert!(results
            .iter()
            .filter_map(|r| r.parent)
            .all(|p| rows.iter().any(|r| r.ecid == p)));
        let book = results
            .iter()
            .find(|r| r.name == "Ubuntu Book.pdf")
            .unwrap();
        assert_eq!((book.size, book.sources), (77_000, 4));
        // Nothing shown for a file not had yet, as in aMule's list.
        assert_eq!(book.status_text(), "");
        // Downloaded: in the transfers list, and the result says so.
        // Into a category, as the search page's choice sends it.
        c.create_category(&remule_ec::model::Category {
            title: "Books".into(),
            ..Default::default()
        })
        .unwrap();
        let books = c
            .categories()
            .unwrap()
            .into_iter()
            .find(|x| x.title == "Books")
            .unwrap()
            .index;
        c.download_search_results(&[book.hash], books).unwrap();
        until(&mut c, "the result in the queue", &|c| {
            c.download_queue()
                .unwrap()
                .iter()
                .any(|f| f.name == "Ubuntu Book.pdf")
        });
        let queued = c
            .download_queue()
            .unwrap()
            .into_iter()
            .find(|f| f.name == "Ubuntu Book.pdf")
            .unwrap();
        assert_eq!(queued.category, u64::from(books), "in Books");
        let r = c.search_results().unwrap();
        assert_eq!(
            r.iter()
                .find(|r| r.hash == book.hash)
                .unwrap()
                .status_text(),
            "Downloading"
        );

        // Transfers: a link added, paused, resumed and cancelled.
        let link = format!("ed2k://|file|GUI%20Test.iso|5000000|{}|/", "AB".repeat(16));
        c.add_links(&[link]).unwrap();
        let file = |c: &mut Client| {
            c.download_queue()
                .unwrap()
                .into_iter()
                .find(|f| f.name == "GUI Test.iso")
        };
        let f = file(&mut c).expect("the link is in the queue at once");
        assert_eq!(f.size, 5_000_000);
        assert!(f.ed2k_link.contains("GUI%20Test.iso"), "{}", f.ed2k_link);
        c.partfile_cmd(PartFileCmd::Pause, &[(f.hash, f.ecid)])
            .unwrap();
        assert_eq!(file(&mut c).unwrap().status_text(), "Paused");
        c.partfile_cmd(PartFileCmd::Resume, &[(f.hash, f.ecid)])
            .unwrap();
        assert_ne!(file(&mut c).unwrap().status_text(), "Paused");
        c.set_download_priority(&[(f.hash, f.ecid)], 2).unwrap();
        assert_eq!(
            remule_ec::model::priority_text(file(&mut c).unwrap().priority),
            "High"
        );
        c.partfile_cmd(PartFileCmd::Cancel, &[(f.hash, f.ecid)])
            .unwrap();
        assert!(file(&mut c).is_none(), "cancelled");

        // Shared files: a file in the incoming folder, after a reload.
        std::fs::write(incoming.join("gui shared.bin"), vec![7u8; 4096]).unwrap();
        c.shared_reload().unwrap();
        until(&mut c, "the shared file", &|c| {
            c.shared_files()
                .unwrap()
                .iter()
                .any(|f| f.name == "gui shared.bin")
        });
        let sf = c
            .shared_files()
            .unwrap()
            .into_iter()
            .find(|f| f.name == "gui shared.bin")
            .unwrap();
        assert_eq!(sf.size, 4096);
        c.set_shared_priority(&[sf.hash], 3).unwrap();
        let sf = c
            .shared_files()
            .unwrap()
            .into_iter()
            .find(|f| f.name == "gui shared.bin")
            .unwrap();
        assert_eq!(sf.priority, 3);

        // The log, as the Networks page asks for it (no log is kept in a
        // unit test: nothing installs the tracing subscriber).
        c.log().unwrap();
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
}

/// remule-gui's Friends page against a running remuled: a friend added by
/// address appears in the incremental update, takes the friend slot, is
/// asked to be browsed, and is removed; each
/// update read whole with what the earlier ones told (`Updates`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_friends_against_a_running_daemon() {
    use remule_ec::updates::Updates;
    let (_d, ec_port, daemon) = searching_daemon("gui-friends", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let mut u = Updates::default();
        assert!(c.update(&mut u).unwrap().friends.is_empty());
        c.friend_add([203, 0, 113, 42], 4662, "alice").unwrap();
        let v = c.update(&mut u).unwrap();
        assert_eq!(v.friends.len(), 1);
        let f = v.friends[0].clone();
        assert_eq!(
            (f.name.as_str(), f.address().as_str(), f.hash, f.friend_slot),
            ("alice", "203.0.113.42:4662", None, false)
        );
        // The slot: only it changes, the rest still known.
        c.friend_slot(f.ecid, true).unwrap();
        let v = c.update(&mut u).unwrap();
        assert!(v.friends[0].friend_slot);
        assert_eq!(v.friends[0].name, "alice");
        // Browsed: a browse search's ID comes back (a multi-search client
        // gets it; this one is told 0 when the daemon does not say).
        let _ = c.friend_browse(f.ecid).unwrap();
        // Removing one not there: quietly fine, as aMule answers it.
        let e = c.friend_remove(999_999).err();
        assert!(e.is_none(), "removing a friend not there is quietly fine");
        c.friend_remove(f.ecid).unwrap();
        assert!(c.update(&mut u).unwrap().friends.is_empty());
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// remule-gui's search tabs against a running remuled, as a multi-search
/// client: a search started as before is listed with its ID, its results
/// read by ID and as the current one; a friend's browse is listed as a
/// browse tab; a tab closed is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_search_tabs_against_a_running_daemon() {
    use remule_ec::model::{SearchKind, SearchParams};
    let (_d, ec_port, daemon) = searching_daemon("gui-tabs", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut o = ConnectOptions::new("127.0.0.1", ec_port, SECRET);
        o.capabilities.push(EC_TAG_CAN_MULTI_SEARCH);
        let mut c = Client::connect(&o).unwrap();
        for _ in 0..100 {
            if c.stats().unwrap().conn.ed2k_connected() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        c.search_start(
            SearchKind::Local,
            &SearchParams {
                text: "ubuntu".into(),
                ..Default::default()
            },
        )
        .unwrap();
        for _ in 0..100 {
            if c.search_progress().unwrap().finished {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let tabs = c.search_list().unwrap();
        let tab = tabs
            .iter()
            .find(|t| t.name == "ubuntu")
            .expect("listed")
            .clone();
        assert!(!tab.is_browse());
        assert_eq!(tab.result_count, 2);
        let rows = |v: Vec<remule_ec::model::SearchResult>| {
            v.iter().filter(|r| r.parent.is_none()).count()
        };
        assert_eq!(rows(c.search_results_of(Some(tab.id)).unwrap()), 2);
        assert_eq!(rows(c.search_results().unwrap()), 2, "the current one");
        assert!(c.search_progress_of(Some(tab.id)).unwrap().finished);
        // Neither of its parts runs any more, in the list and in its
        // progress.
        assert_eq!(
            (tab.ed2k_active, tab.kad_active),
            (Some(false), Some(false))
        );
        let p = c.search_progress_of(Some(tab.id)).unwrap();
        assert_eq!(
            (p.id, p.ed2k_active, p.kad_active),
            (Some(tab.id), Some(false), Some(false))
        );

        c.friend_add([203, 0, 113, 9], 4662, "far").unwrap();
        let mut u = remule_ec::updates::Updates::default();
        let f = c.update(&mut u).unwrap().friends[0].ecid;
        let browse_id = c.friend_browse(f).unwrap();
        assert_ne!(
            browse_id, 0,
            "a multi-search client is told the browse's ID"
        );
        let b = c
            .search_list()
            .unwrap()
            .into_iter()
            .find(|t| t.id == browse_id)
            .expect("the browse is a tab");
        assert!(b.is_browse());
        assert_eq!(b.name, "far");
        assert_eq!(b.browse_peer, f);
        // A browse's progress tells its state.
        let p = c.search_progress_of(Some(browse_id)).unwrap();
        assert!(p
            .browse
            .is_some_and(|b| b != remule_ec::model::BrowseStatus::None));

        c.search_close(tab.id).unwrap();
        assert!(c.search_list().unwrap().iter().all(|t| t.id != tab.id));
        // Closed: its progress says it expired, naming it.
        let p = c.search_progress_of(Some(tab.id)).unwrap();
        assert!(p.expired && p.finished);
        assert_eq!(p.id, Some(tab.id));
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// remule-gui's comment dialog against a running remuled: a shared file
/// commented and rated, read back with the shared list; cleared again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_shared_comments_against_a_running_daemon() {
    let (d, ec_port, daemon) = searching_daemon("gui-comment", Vec::new()).await;
    std::fs::write(d.0.join("Incoming").join("shared note.txt"), b"commented").unwrap();
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        c.shared_reload().unwrap();
        let mut file = None;
        for _ in 0..100 {
            file = c
                .shared_files()
                .unwrap()
                .into_iter()
                .find(|f| f.name == "shared note.txt");
            if file.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let f = file.expect("the file is shared");
        assert_eq!((f.comment.as_str(), f.rating), ("", 0));
        c.set_shared_comment(f.hash, "very good", 4).unwrap();
        let g = c
            .shared_files()
            .unwrap()
            .into_iter()
            .find(|x| x.hash == f.hash)
            .unwrap();
        assert_eq!((g.comment.as_str(), g.rating), ("very good", 4));
        assert!(g.others.is_empty());
        c.set_shared_comment(f.hash, "", 0).unwrap();
        let h = c
            .shared_files()
            .unwrap()
            .into_iter()
            .find(|x| x.hash == f.hash)
            .unwrap();
        assert_eq!((h.comment.as_str(), h.rating), ("", 0));
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// remule-gui's preferences dialog against a running remuled: the
/// general and connection settings read, changed (the nick, the limits,
/// the sources per file, Kad off) and read back as set; the ports left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_preferences_against_a_running_daemon() {
    let (d, ec_port, daemon) = searching_daemon("gui-prefs", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let before = c.core_prefs().unwrap();
        assert_ne!(before.tcp_port, 0);
        assert!(before.ed2k);
        let mut p = before.clone();
        assert!(before.user_hash.is_some(), "our user hash told");
        assert!(before.version_check_available && before.check_new_version);
        p.nick = "gui nick".into();
        p.hostname = "me.example".into();
        p.check_new_version = false;
        p.max_upload = 50;
        p.max_download = 200;
        p.max_sources_per_file = 123;
        p.kad = false;
        assert!(!before.extra_upload_slots, "off by default");
        p.extra_upload_slots = true;
        c.set_core_prefs(&p).unwrap();
        let after = c.core_prefs().unwrap();
        assert_eq!(after, p, "read back as set");
        assert_eq!(after.tcp_port, before.tcp_port);
        // The Files and Server list pages: as aMule's defaults, then
        // changed and read back.
        let (f, sv) = c.file_and_server_prefs().unwrap();
        assert!(f.ich && f.endgame && !f.new_paused);
        assert!(sv.remove_dead && sv.score_system);
        let mut f2 = f.clone();
        f2.new_paused = true;
        f2.endgame = false;
        f2.min_free_space = 1234;
        f2.reverify_days = 7;
        let mut s2 = sv.clone();
        s2.add_from_client = !sv.add_from_client;
        s2.dead_retries = 5;
        s2.safe_connect = true;
        c.set_file_and_server_prefs(&f2, &s2).unwrap();
        let (f3, s3) = c.file_and_server_prefs().unwrap();
        assert_eq!(f3, f2);
        assert_eq!(s3, s2);
        // The server list's sources: kept once each, in order, and saved
        // to addresses.dat; one not valid fails the request, nothing
        // applied.
        assert!(s3.urls.is_empty());
        let mut s4 = s3.clone();
        s4.urls = vec![
            "http://127.0.0.1:1/a.met".into(),
            "https://127.0.0.1:1/b.met".into(),
            "http://127.0.0.1:1/a.met".into(),
        ];
        c.set_file_and_server_prefs(&f3, &s4).unwrap();
        let (_, s5) = c.file_and_server_prefs().unwrap();
        assert_eq!(s5.urls, s4.urls[..2]);
        let mut s6 = s5.clone();
        s6.urls.push("ftp://127.0.0.1/c.met".into());
        s6.safe_connect = !s5.safe_connect;
        let e = c
            .set_file_and_server_prefs(&f3, &s6)
            .unwrap_err()
            .to_string();
        assert!(e.contains("Could not save server list sources"), "{e}");
        let (_, s7) = c.file_and_server_prefs().unwrap();
        assert_eq!(s7, s5, "nothing applied");
        // The Security page: aMule's defaults, then changed and read back.
        let sec = c.security_prefs().unwrap();
        assert_eq!(sec.can_see_shares, 2, "nobody");
        assert!(sec.filter_clients && sec.filter_servers && sec.filter_lan);
        assert_eq!(sec.filter_level, 127);
        assert!(sec.obfuscation_supported && sec.obfuscation_requested);
        assert!(!sec.obfuscation_required);
        assert!(!sec.filter_url.is_empty());
        let mut sec2 = sec.clone();
        sec2.can_see_shares = 1;
        sec2.filter_level = 100;
        sec2.filter_servers = false;
        sec2.filter_url = "http://example.invalid/ipfilter.dat".into();
        sec2.obfuscation_required = true;
        sec2.paranoid = !sec.paranoid;
        c.set_security_prefs(&sec2).unwrap();
        assert_eq!(c.security_prefs().unwrap(), sec2);
        // The Messages page: aMule's defaults (remuled has the advanced
        // filter and captchas), then changed and read back.
        let m = c.message_prefs().unwrap();
        assert!(m.filter && m.secure_only && m.show_in_log && !m.filter_all);
        assert_eq!((m.advanced_spam, m.captcha), (Some(true), Some(true)));
        let mut m2 = m.clone();
        m2.friends_only = true;
        m2.by_keyword = true;
        m2.keywords = "spam|ads".into();
        m2.filter_comments = true;
        m2.comment_keywords = "fake".into();
        m2.captcha = Some(false);
        c.set_message_prefs(&m2).unwrap();
        assert_eq!(c.message_prefs().unwrap(), m2);
        // The Core tweaks page: aMule's defaults in the wire's units, then
        // changed and read back; one out of bounds is brought within them.
        let t = c.tweak_prefs().unwrap();
        assert_eq!(t.max_conn_per_five, 50);
        assert_eq!(t.file_buffer, 16 * 15000);
        assert_eq!(t.upload_queue, 50 * 100);
        assert_eq!(t.source_reask_ms, 15 * 60000);
        assert_eq!(t.kad_reask_ms, 30 * 60000);
        assert_eq!(t.write_buffer_limit_mib, Some(128));
        assert_eq!(t.log_level, Some(1), "INFO");
        let mut t2 = t.clone();
        t2.log_level = Some(2);
        t2.max_conn_per_five = 20;
        t2.upload_queue = 80 * 100;
        t2.source_reask_ms = 20 * 60000;
        t2.write_buffer_limit_mib = Some(64);
        c.set_tweak_prefs(&t2).unwrap();
        assert_eq!(c.tweak_prefs().unwrap(), t2);
        // The debug categories are told (changing them is checked by
        // gui_check, in a daemon of its own: here they are the test
        // process's, shared by every daemon in it).
        assert!(!t.debug_categories.is_empty(), "remuled tells them");
        let mut t3 = t2.clone();
        t3.source_reask_ms = 60000;
        c.set_tweak_prefs(&t3).unwrap();
        assert_eq!(c.tweak_prefs().unwrap().source_reask_ms, 15 * 60000);
        // The Kad and GeoIP pages: remuled's defaults, then changed and
        // read back (the state is the daemon's, left as it is).
        let k = c.kad_geo_prefs().unwrap();
        assert!(k.kad_nodes_url.ends_with("nodes.dat"));
        assert!(k.kad_protocol10 && !k.kad_strict_aich);
        assert!(k.geoip_supported && k.geoip_enabled && k.geoip_auto_update);
        assert_eq!(k.geoip_source, 0, "DB-IP");
        let mut k2 = k.clone();
        k2.kad_nodes_url = "http://example.invalid/nodes.dat".into();
        k2.kad_strict_aich = true;
        k2.geoip_source = 2;
        k2.geoip_custom_url = "http://example.invalid/geo.mmdb".into();
        k2.geoip_auto_update = false;
        c.set_kad_geo_prefs(&k2).unwrap();
        let k3 = c.kad_geo_prefs().unwrap();
        assert_eq!(
            (
                &k3.kad_nodes_url,
                k3.kad_strict_aich,
                k3.geoip_source,
                &k3.geoip_custom_url,
                k3.geoip_auto_update
            ),
            (&k2.kad_nodes_url, true, 2, &k2.geoip_custom_url, false)
        );
        // "Update now" accepted (no download is made under test).
        c.geoip_update_now().unwrap();
        // The Remote controls and Online signature pages: the defaults and
        // this EC listener as it is, then changed and read back; a template
        // given as a path is refused, the rest applied.
        let r = c.remote_prefs().unwrap();
        assert_eq!((r.web_port, r.api_port), (4711, 4713));
        assert!(!r.web_enabled && r.web_gzip && !r.osig_enabled);
        assert!(r.ec_enabled && r.ec_password_set);
        assert_eq!(r.ec_port, ec_port);
        let mut r2 = r.clone();
        r2.web_port = 4800;
        r2.web_refresh = 60;
        r2.web_template = "dark".into();
        r2.api_enabled = true;
        r2.api_port = 4801;
        r2.osig_enabled = true;
        r2.osig_update = 30;
        c.set_remote_prefs(&r2).unwrap();
        assert_eq!(c.remote_prefs().unwrap(), r2);
        let mut r3 = r2.clone();
        r3.web_template = "../etc".into();
        r3.web_refresh = 90;
        let _ = c.set_remote_prefs(&r3);
        let r4 = c.remote_prefs().unwrap();
        assert_eq!((r4.web_template.as_str(), r4.web_refresh), ("dark", 90));
        // The network settings: no binding, no proxy, at first; the proxy
        // set (its password sent, never read back) and UPnP's port.
        let net = c.network_prefs().unwrap();
        assert!(net.bind_address.is_empty() && !net.proxy);
        assert_eq!((net.proxy_port, net.upnp_tcp_port), (1080, 50000));
        assert!(net.upnp_available && net.pcp_available);
        let mut net2 = net.clone();
        net2.proxy = true;
        net2.proxy_type = 2;
        net2.proxy_host = "proxy.example".into();
        net2.proxy_port = 3128;
        net2.proxy_auth = true;
        net2.proxy_user = "me".into();
        net2.proxy_password = Some("secret".into());
        net2.upnp_tcp_port = 50001;
        c.set_network_prefs(&net2).unwrap();
        net2.proxy_password = None;
        assert_eq!(c.network_prefs().unwrap(), net2);
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
    // The password reached the config, though never read back.
    let conf = std::fs::read_to_string(d.0.join("amule.conf")).unwrap();
    assert!(conf.contains("ProxyPassword=secret"), "{conf}");
    let sources = std::fs::read_to_string(d.0.join("addresses.dat")).unwrap();
    assert_eq!(
        sources,
        "http://127.0.0.1:1/a.met\nhttps://127.0.0.1:1/b.met\n"
    );
}

/// remule-gui's Folders page against a running remuled: the folders and
/// sharing rules read, the shared folders replaced (one missing, refused
/// as such), the incoming folder moved within the allowed roots, and one
/// outside them refused while the rest is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_folders_against_a_running_daemon() {
    use remule_ec::model::SharedDir;
    let d = TempDir::new("gui-dirs");
    let root = d.0.join("root");
    let (a, b, incoming) = (root.join("a"), root.join("b"), root.join("in"));
    for p in [&a, &b, &incoming] {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(
        d.0.join("allowed-remote-dirs.dat"),
        format!("{}\n", root.display()),
    )
    .unwrap();
    let (_d, ec_port, daemon) = searching_daemon_in(d, Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let s = |p: &std::path::Path| p.display().to_string();
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let dirs = c.dir_prefs().unwrap();
        assert!(!dirs.incoming.is_empty() && !dirs.temp.is_empty());
        assert!(dirs.auto_rescan && dirs.follow_symlinks && !dirs.share_hidden);
        assert!(
            !dirs.exclude_patterns.is_empty(),
            "aMule's default patterns"
        );
        assert!(c.shared_dirs().unwrap().is_empty());

        let mut sent = vec![
            SharedDir {
                path: s(&a),
                recursive: false,
            },
            SharedDir {
                path: s(&b),
                recursive: true,
            },
        ];
        sent.push(SharedDir {
            path: s(&root.join("missing")),
            recursive: false,
        });
        let refused = c.set_shared_dirs(&sent).unwrap();
        assert_eq!(refused, [(s(&root.join("missing")), 1)]);
        assert_eq!(
            remule_ec::model::shared_dir_refusal(refused[0].1),
            "not found"
        );
        // Kept as the daemon spells them (canonical: on Windows the temp
        // folder's short name is expanded).
        let got = c.shared_dirs().unwrap();
        let names: Vec<_> = got
            .iter()
            .map(|d| {
                let p = std::path::Path::new(&d.path);
                (p.file_name().unwrap().to_owned(), d.recursive)
            })
            .collect();
        assert_eq!(names, [("a".into(), false), ("b".into(), true)]);

        let mut d2 = dirs.clone();
        d2.incoming = s(&incoming);
        d2.share_hidden = true;
        d2.exclude_patterns = "*.tmp".into();
        c.set_dir_prefs(&d2).unwrap();
        let read = c.dir_prefs().unwrap();
        assert!(read.incoming.ends_with("in"), "{}", read.incoming);
        d2.incoming = read.incoming.clone();
        assert_eq!(read, d2);
        // Outside the roots: refused, the rest applied.
        let mut d3 = d2.clone();
        d3.temp = "/".into();
        d3.share_hidden = false;
        let e = c.set_dir_prefs(&d3).unwrap_err().to_string();
        assert!(e.contains("outside the allowed remote directories"), "{e}");
        assert!(
            e.contains("allowed-remote-dirs.dat"),
            "names the file to edit: {e}"
        );
        let after = c.dir_prefs().unwrap();
        assert_eq!(after.temp, d2.temp, "kept");
        assert!(!after.share_hidden, "applied");
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// remule-gui's Networks page actions against a running remuled: a
/// server list URL checked, Kad's start refused while Kad is off, a
/// nodes.dat URL remembered, the IP filter reloaded and its URL
/// remembered, the log emptied; a server made static and given a
/// priority, by the ECID the update tells; the servers' messages read
/// and cleared. Nothing is fetched from outside: the URLs
/// given point at a closed local port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_network_actions_against_a_running_daemon() {
    let (_d, ec_port, daemon) = searching_daemon("gui-netacts", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let mut u = remule_ec::updates::Updates::default();
        let ids = c.update(&mut u).unwrap().servers;
        let srv = c.servers().unwrap().remove(0);
        let id = ids
            .iter()
            .find(|i| i.ip == srv.ip && i.port == srv.port)
            .expect("the server by its address");
        assert!(!srv.is_static);
        c.server_set_static(id.ecid, true).unwrap();
        c.server_set_priority(id.ecid, 1).unwrap();
        let after = c.servers().unwrap().remove(0);
        assert!(after.is_static, "static");
        assert_eq!(after.priority, 1, "high");

        let e = c.server_list_update("not a url").unwrap_err().to_string();
        assert!(e.contains("Invalid URL"), "{e}");
        let e = c.server_list_update("").unwrap_err().to_string();
        assert!(e.contains("No server list sources"), "{e}");

        // Read by remule itself without aMule's helper: always available,
        // nothing to re-read in an empty share.
        assert_eq!(c.refresh_media_metadata(&[]).unwrap(), 0);

        let e = c.kad_bootstrap([127, 0, 0, 1], 1).unwrap_err().to_string();
        assert!(e.contains("Kad is disabled"), "{e}");
        let nodes = "http://127.0.0.1:1/nodes.dat";
        c.kad_nodes_update(nodes).unwrap();
        assert_eq!(c.kad_geo_prefs().unwrap().kad_nodes_url, nodes);

        c.ipfilter_reload().unwrap();
        let filter = "http://127.0.0.1:1/ipfilter.dat";
        c.ipfilter_update(filter).unwrap();
        assert_eq!(c.security_prefs().unwrap().filter_url, filter);

        let said = "gui-netacts: a server said this";
        crate::applog::global().server_message(said);
        assert!(c.server_info().unwrap().contains(said));
        c.clear_server_info().unwrap();
        assert!(!c.server_info().unwrap().contains(said));

        let marker = "gui-netacts: a line to clear";
        crate::applog::global().push(tracing::Level::INFO, marker);
        assert!(c.log().unwrap().contains(marker));
        c.reset_log().unwrap();
        assert!(!c.log().unwrap().contains(marker));
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// remule-gui's file and server actions against a running remuled: a
/// download renamed (a path refused); a shared file renamed on disk and
/// verified; another deleted from disk (a stale request refused first);
/// a download's A4AF sources swapped, and its auto swap flipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_file_actions_against_a_running_daemon() {
    let (d, ec_port, daemon) = searching_daemon("gui-fileacts", Vec::new()).await;
    let incoming = d.0.join("Incoming");
    std::fs::write(incoming.join("share me.txt"), b"some shared bytes").unwrap();
    std::fs::write(incoming.join("delete me.txt"), b"bytes to delete").unwrap();
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let link = format!("ed2k://|file|Old%20Name.iso|5000000|{}|/", "AB".repeat(16));
        c.add_links(&[link]).unwrap();
        let find = |c: &mut Client, name: &str| {
            c.download_queue()
                .unwrap()
                .into_iter()
                .find(|f| f.name == name)
        };
        let f = find(&mut c, "Old Name.iso").expect("added");
        c.rename_file(f.hash, "New Name.iso").unwrap();
        assert!(find(&mut c, "New Name.iso").is_some(), "renamed");
        assert!(c.rename_file(f.hash, "../escape.iso").is_err(), "a path");
        assert!(find(&mut c, "New Name.iso").is_some(), "kept");

        use remule_ec::model::PartFileCmd;
        let target = [(f.hash, f.ecid)];
        assert!(!f.a4af_auto);
        c.partfile_cmd(PartFileCmd::SwapA4afAuto, &target).unwrap();
        assert!(
            find(&mut c, "New Name.iso").unwrap().a4af_auto,
            "flipped on"
        );
        c.partfile_cmd(PartFileCmd::SwapA4afAuto, &target).unwrap();
        assert!(!find(&mut c, "New Name.iso").unwrap().a4af_auto, "and off");
        c.partfile_cmd(PartFileCmd::SwapA4afHere, &target).unwrap();
        c.partfile_cmd(PartFileCmd::SwapA4afOthers, &target)
            .unwrap();

        c.shared_reload().unwrap();
        let shared = |c: &mut Client, name: &str| {
            for _ in 0..100 {
                if let Some(f) = c
                    .shared_files()
                    .unwrap()
                    .into_iter()
                    .find(|f| f.name == name)
                {
                    return Some(f);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            None
        };
        let f = shared(&mut c, "share me.txt").expect("the file is shared");
        c.verify_local_data(f.hash).unwrap();
        c.rename_file(f.hash, "renamed.txt").unwrap();
        assert!(
            shared(&mut c, "renamed.txt").is_some(),
            "renamed in the list"
        );
        assert!(incoming.join("renamed.txt").exists(), "renamed on disk");
        assert!(!incoming.join("share me.txt").exists());

        assert!(c
            .info()
            .echoed(remule_ec::codes::EC_TAG_CAN_DELETE_COMPLETE));
        let g = shared(&mut c, "delete me.txt").expect("shared");
        let mut stale = g.clone();
        stale.name = "another name.txt".into();
        assert!(c.delete_from_disk(&stale).is_err(), "not what was told");
        assert!(incoming.join("delete me.txt").exists(), "kept");
        c.delete_from_disk(&g).unwrap();
        assert!(!incoming.join("delete me.txt").exists(), "deleted");
        assert!(!c.shared_files().unwrap().iter().any(|f| f.hash == g.hash));
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// remule-gui's categories against a running remuled: the default one
/// alone at first; one created (its folder the incoming one), a download
/// put in it, renamed, then deleted and the download back in the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_categories_against_a_running_daemon() {
    use remule_ec::model::Category;
    let (_d, ec_port, daemon) = searching_daemon("gui-cats", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let cats = c.categories().unwrap();
        assert_eq!(cats.len(), 1, "the default one");
        // No folder given (and none may be given remotely without allowed
        // roots): created, its folder the incoming one, so told.
        let incoming = c.incoming_dir().unwrap();
        assert!(!incoming.is_empty());
        let kept = c
            .create_category(&Category {
                title: "Films".into(),
                comment: "big ones".into(),
                color: 0x3366cc,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(kept.as_deref(), Some(incoming.as_str()));
        let cats = c.categories().unwrap();
        assert_eq!(cats.len(), 2);
        let films = cats.iter().find(|x| x.title == "Films").unwrap().clone();
        assert_eq!(
            (films.comment.as_str(), films.color),
            ("big ones", 0x3366cc)
        );
        assert_eq!(films.path, incoming, "the incoming folder");

        let link = format!("ed2k://|file|Cat%20Test.iso|5000000|{}|/", "EF".repeat(16));
        c.add_links(&[link]).unwrap();
        let file = |c: &mut Client| {
            c.download_queue()
                .unwrap()
                .into_iter()
                .find(|f| f.name == "Cat Test.iso")
                .unwrap()
        };
        let f = file(&mut c);
        assert_eq!(f.category, 0);
        // A link added with a category (`AddLink(link, category)`) lands in
        // it.
        let link2 = format!("ed2k://|file|Cat%20Two.iso|6000000|{}|/", "EE".repeat(16));
        c.request(
            &Packet::new(EC_OP_ADD_LINK).with(
                Tag::string(EC_TAG_STRING, &link2)
                    .with(Tag::int(EC_TAG_PARTFILE_CAT, films.index.into())),
            ),
        )
        .unwrap();
        let two = c
            .download_queue()
            .unwrap()
            .into_iter()
            .find(|f| f.name == "Cat Two.iso")
            .unwrap();
        assert_eq!(two.category, u64::from(films.index), "added into Films");
        c.set_download_category(&[(f.hash, f.ecid)], films.index)
            .unwrap();
        assert_eq!(file(&mut c).category, u64::from(films.index));

        c.update_category(&Category {
            title: "Movies".into(),
            ..films.clone()
        })
        .unwrap();
        assert!(c.categories().unwrap().iter().any(|x| x.title == "Movies"));
        // Edited as its dialog sends it: colour, comment, priority.
        c.update_category(&Category {
            title: "Movies".into(),
            comment: "edited".into(),
            color: 0xcc3300,
            prio: 3,
            ..films.clone()
        })
        .unwrap();
        let m = c
            .categories()
            .unwrap()
            .into_iter()
            .find(|x| x.index == films.index)
            .unwrap();
        assert_eq!(
            (m.comment.as_str(), m.color, m.prio),
            ("edited", 0xcc3300, 3)
        );

        // The default one cannot go; this one can, its download back in 0.
        assert!(c.delete_category(0).is_err());
        c.delete_category(films.index).unwrap();
        assert_eq!(c.categories().unwrap().len(), 1);
        assert_eq!(file(&mut c).category, 0);
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// remule-gui's statistics tree against a running remuled: the whole tree,
/// every label filled in (no `%` placeholder left), with the transfer
/// branch among the top ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_statistics_tree_against_a_running_daemon() {
    let (_d, ec_port, daemon) = searching_daemon("gui-tree", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let tree = c.stats_tree().unwrap();
        assert!(!tree.children.is_empty());
        // Capped, as the GUI's "Client versions shown" asks: answered.
        assert!(!c.stats_tree_capped(1).unwrap().children.is_empty());
        assert!(
            tree.children
                .iter()
                .any(|n| n.label.starts_with("Transfer")),
            "{:?}",
            tree.children.iter().map(|n| &n.label).collect::<Vec<_>>()
        );
        fn walk(n: &remule_ec::stattree::StatNode, f: &mut dyn FnMut(&str)) {
            f(&n.label);
            for c in &n.children {
                walk(c, f);
            }
        }
        let mut count = 0;
        walk(&tree, &mut |l| {
            count += 1;
            assert!(!l.contains("%s") && !l.contains("%llu"), "unfilled: {l}");
        });
        assert!(count > 20, "{count} nodes");
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// remule-gui's client lists against a running remuled: a link with a
/// source (in TEST-NET-3: never reached, never filtered as LAN) gives a
/// download source, which the incremental update lists as a client, whole,
/// with its address and no upload state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remule_gui_s_clients_against_a_running_daemon() {
    use remule_ec::updates::{upload_state, Updates};
    let (_d, ec_port, daemon) = searching_daemon("gui-clients", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let link = format!(
            "ed2k://|file|With%20Source.iso|5000000|{}|/|sources,203.0.113.5:4662|/",
            "CD".repeat(16)
        );
        c.add_links(&[link]).unwrap();
        let mut u = Updates::default();
        let mut clients = Vec::new();
        for _ in 0..100 {
            clients = c.update(&mut u).unwrap().clients;
            if !clients.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!clients.is_empty(), "the source is listed as a client");
        let p = &clients[0];
        assert_eq!(p.address(), "203.0.113.5:4662");
        assert_ne!(p.upload_state, upload_state::UPLOADING);
        // Read again: still whole, though nothing may have changed.
        let again = c.update(&mut u).unwrap().clients;
        let same = again
            .iter()
            .find(|x| x.ecid == p.ecid)
            .expect("still listed");
        assert_eq!(same.address(), p.address());
        // A source of the download: its request file is the download's
        // ECID (the Sources tab), its state told (not downloading).
        let f = c
            .download_queue()
            .unwrap()
            .into_iter()
            .find(|f| f.name == "With Source.iso")
            .unwrap();
        assert_eq!(p.request_file, f.ecid);
        assert_ne!(p.download_state_text(), "Downloading");
        // Its comments (none yet), and a Kad notes search asked for.
        assert!(f.comments.is_empty());
        c.search_kad_notes(f.hash).unwrap();
        let _ = c.request(&Packet::new(EC_OP_SHUTDOWN));
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// A server reached only over UDP that answers source requests: each file
/// asked about gets two sources, the answers packed in one datagram. The
/// requests (opcode, then payload) are told on `asked`.
async fn udp_source_server(
    sock: tokio::net::UdpSocket,
    asked: std::sync::mpsc::Sender<(u8, Vec<u8>)>,
) {
    let mut buf = vec![0u8; 2048];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            return;
        };
        if n < 2 || buf[0] != 0xE3 || !matches!(buf[1], 0x9A | 0x94) {
            continue;
        }
        let _ = asked.send((buf[1], buf[2..n].to_vec()));
        let step = if buf[1] == 0x94 { 20 } else { 16 };
        let mut out = Vec::new();
        for hash in buf[2..n].chunks(step) {
            out.extend_from_slice(&[0xE3, 0x9B]);
            out.extend_from_slice(&hash[..16]);
            out.push(2);
            for last in [7u8, 8] {
                out.extend_from_slice(&[198, 51, 100, last]);
                out.extend_from_slice(&4662u16.to_le_bytes());
            }
        }
        let _ = sock.send_to(&out, from).await;
    }
}

/// A download added over EC is asked about over UDP of the other server
/// of the list (`OP_GLOBGETSOURCES`, not of the one we are logged into),
/// and the sources it answers with join the download.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_servers_are_asked_for_sources_over_udp() {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = sock.local_addr().unwrap().port();
    let (asked_tx, asked) = std::sync::mpsc::channel();
    tokio::spawn(udp_source_server(sock, asked_tx));
    // Pinged a minute ago by an earlier run (its next ping hours off): a
    // server never heard from this run is asked only then, or once it has
    // answered a status ping (`AwaitsFirstServerStatus`).
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let other = ServerInfo {
        ip: Some(Ipv4Addr::LOCALHOST),
        port: udp_port - 4,
        last_ping: unix - 60,
        ..Default::default()
    }
    .to_record();
    let (_d, ec_port, daemon) = searching_daemon("globsrc", vec![other]).await;
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let mut ask = |p: Packet| c.request(&p).unwrap();
        for _ in 0..100 {
            let r = ask(Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD));
            if r.tags[0].as_int() & 1 == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let link = format!("ed2k://|file|udp-sources.bin|77000|{}|/", "42".repeat(16));
        let r = ask(Packet::new(EC_OP_ADD_LINK).with(Tag::string(EC_TAG_STRING, &link)));
        assert_eq!(r.opcode, EC_OP_NOOP, "{r:?}");
        let mut sources = 0;
        for _ in 0..100 {
            let q = ask(Packet::new(EC_OP_GET_DLOAD_QUEUE));
            sources = q
                .tags
                .first()
                .map_or(0, |t| t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT));
            if sources >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Asked once, with the hash (no UDP flags known: OP_GLOBGETSOURCES).
        assert_eq!(asked.try_recv(), Ok((0x9A, vec![0x42; 16])));
        assert!(asked.try_recv().is_err());
        assert_eq!(sources, 2, "the UDP server's sources joined the download");
        assert_eq!(ask(Packet::new(EC_OP_SHUTDOWN)).opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `AddToList`'s type filter: a search for one type keeps only results of
/// that type by their name's extension, from the server or Kad; programs,
/// "Any" or no type keep everything.
#[test]
fn results_not_of_the_type_asked_for_are_dropped() {
    let mut list = SearchList::default();
    let mut params = SearchParams::new("film");
    params.file_type = Some(FileType::Video);
    let plan = list.plan(Kind::Local, &params, ED2K).unwrap();
    assert_eq!(plan.result_type, Some(FileType::Video));
    list.begin(&plan, None, Instant::now());
    list.server_results(vec![
        result(1, "film.avi", 1000, 1, 0),
        result(2, "film.mp3", 1000, 1, 0),
        result(3, "film", 1000, 1, 0),
    ]);
    let names: Vec<_> = list.results().iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["film.avi"]);
    // Kad too.
    let mut list = SearchList::default();
    let plan = list.plan(Kind::Kad, &params, KAD).unwrap();
    list.begin(&plan, Some(4), Instant::now());
    list.kad_result(4, keyword(5, "film.mkv", 1));
    list.kad_result(4, keyword(6, "film.iso", 1));
    let names: Vec<_> = list.results().iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["film.mkv"]);
    // Programs: their search takes archives and disc images too.
    params.file_type = Some(FileType::Program);
    let mut list = SearchList::default();
    let plan = list.plan(Kind::Local, &params, ED2K).unwrap();
    assert_eq!(plan.result_type, None);
    list.begin(&plan, None, Instant::now());
    list.server_results(vec![
        result(1, "setup.exe", 1000, 1, 0),
        result(2, "disc.iso", 1000, 1, 0),
    ]);
    assert_eq!(list.results().len(), 2);
}

/// `AddMediaTagsPresent`: a hit's media metadata, as a server's
/// `FT_MEDIA_*` tags or Kad's keyword result tell it; only what was told.
#[test]
fn results_tell_their_media() {
    use ed2k_types::tags::FileTag;
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Local, &SearchParams::new("song"), ED2K)
        .unwrap();
    list.begin(&plan, None, Instant::now());
    let mut r = result(1, "song.mp3", 4_000_000, 3, 1);
    r.tags = vec![
        ed2k_codec::Tag::int(u8::from(FileTag::MediaLength), 215),
        ed2k_codec::Tag::int(u8::from(FileTag::MediaBitrate), 192),
        ed2k_codec::Tag::string(u8::from(FileTag::MediaArtist), "An Artist".to_owned()),
    ];
    list.server_results(vec![r]);
    let t = list.results()[0].tag(EC_DETAIL_FULL, 0);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_MEDIA_LENGTH), 215);
    assert_eq!(t.child_int(EC_TAG_KNOWNFILE_MEDIA_BITRATE), 192);
    assert_eq!(t.child_str(EC_TAG_KNOWNFILE_MEDIA_ARTIST), "An Artist");
    assert!(!t.has(EC_TAG_KNOWNFILE_MEDIA_CODEC), "not told: not sent");
    // Kad's.
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Kad, &SearchParams::new("song"), KAD)
        .unwrap();
    list.begin(&plan, Some(3), Instant::now());
    let mut k = keyword(2, "song.ogg", 5);
    k.codec = "vorbis".into();
    k.title = "A Song".into();
    list.kad_result(3, k);
    let t = list.results()[0].tag(EC_DETAIL_FULL, 0);
    assert_eq!(t.child_str(EC_TAG_KNOWNFILE_MEDIA_CODEC), "vorbis");
    assert_eq!(t.child_str(EC_TAG_KNOWNFILE_MEDIA_TITLE), "A Song");
    assert!(!t.has(EC_TAG_KNOWNFILE_MEDIA_LENGTH));
    // Not at UPDATE.
    assert!(!list.results()[0]
        .tag(EC_DETAIL_UPDATE, 0)
        .has(EC_TAG_KNOWNFILE_MEDIA_CODEC));
}

/// `StopSearch`: a stopped search gives up the Kad lookup that fed it,
/// for Kad to stop; an eD2k-only one has none.
#[test]
fn a_stopped_search_gives_up_its_kad_lookup() {
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Kad, &SearchParams::new("film"), KAD)
        .unwrap();
    list.begin(&plan, Some(7), Instant::now());
    assert_eq!(list.stop(), Some(7));
    assert_eq!(list.stop(), None, "once");
    // Its results no longer count.
    list.kad_result(7, keyword(5, "film.avi", 4));
    assert!(list.results().is_empty());
    let mut list = SearchList::default();
    local(&mut list, Instant::now());
    assert_eq!(list.stop(), None);
}

/// Kad notes of a search result (`GetAllSearchFilesByID`, `AddNote`,
/// `CEC_SearchFile_Tag`): every result with the hash, children too, takes
/// them; the comments container is sent only with notes, the running flag
/// always; `CommentFilter` applies.
#[test]
fn search_results_take_their_kad_notes() {
    use crate::ec_search::Searches;
    use ed2k_kad::search::NoteResult;
    let mut s = Searches::default();
    local(&mut s.legacy, Instant::now());
    s.server_results(vec![
        result(1, "film.mkv", 1000, 3, 1),
        result(1, "film other name.mkv", 1000, 1, 0),
        result(2, "else.iso", 50, 1, 0),
    ]);
    let h = Md4Hash([1; 16]);
    assert_eq!(s.size_of(&h), Some(1000));
    assert_eq!(s.size_of(&Md4Hash([9; 16])), None);
    let tag_of = |s: &Searches, i: usize| s.legacy.results()[i].tag(EC_DETAIL_UPDATE, 0);
    assert_eq!(
        tag_of(&s, 0).child_int(EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING),
        0
    );
    assert!(tag_of(&s, 0).child(EC_TAG_PARTFILE_COMMENTS).is_none());

    s.set_notes_searching(&h, true);
    let note = |id: u128, comment: &str| NoteResult {
        source: ed2k_types::UInt128::new(id),
        ip: Ipv4Addr::new(10, 0, 0, id as u8),
        name: "film.mkv".into(),
        rating: 4,
        comment: comment.into(),
    };
    assert!(s.add_kad_note(&h, note(1, "sharp picture")));
    assert!(s.add_kad_note(&h, note(2, "spam link")));
    assert!(!s.add_kad_note(&h, note(1, "twice")));
    assert!(!s.add_kad_note(&Md4Hash([9; 16]), note(3, "nobody")));
    let parent = s.legacy.results().iter().position(|r| r.hash == h).unwrap();
    let t = tag_of(&s, parent);
    assert_eq!(t.child_int(EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING), 1);
    assert_eq!(t.child(EC_TAG_PARTFILE_COMMENTS).unwrap().children.len(), 8);
    let r = &s.legacy.results()[parent];
    assert!(
        r.children
            .iter()
            .all(|c| c.kad_notes.len() == 2 && c.kad_comment_searching),
        "children too"
    );
    let other = s.legacy.results().iter().position(|r| r.hash != h).unwrap();
    assert!(tag_of(&s, other).child(EC_TAG_PARTFILE_COMMENTS).is_none());

    s.set_comment_filter(Some("spam".into()));
    s.set_notes_searching(&h, false);
    let t = tag_of(&s, parent);
    assert_eq!(t.child(EC_TAG_PARTFILE_COMMENTS).unwrap().children.len(), 4);
    assert_eq!(t.child_int(EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING), 0);
}

/// `StoreSearches`: the searches by ID (not browses) with their results,
/// saved when they changed, written whole and read back.
#[test]
fn searches_are_stored_as_amule_stores_them() {
    use crate::ec_search::Searches;
    let mut s = Searches::default();
    let mut l = SearchList::default();
    local(&mut l, Instant::now());
    s.insert_by_id(9, l);
    s.server_results(vec![result(1, "a.avi", 1000, 3, 1)]);
    assert!(s.take_dirty(), "results came");
    assert!(!s.take_dirty());
    s.start_browse("a friend", 1, "10.0.0.1:4662".parse().unwrap());
    let stored = s.stored();
    assert_eq!(stored.len(), 1, "the browse is not kept");
    let st = &stored[0];
    assert_eq!((st.id, st.kind), (9, Kind::Local as u8));
    let r = &st.results[0];
    assert_eq!(
        (r.name.as_str(), r.size, r.sources, r.complete_sources),
        ("a.avi", 1000, 3, 1)
    );
    let dir = std::env::temp_dir().join(format!("remuled-stored-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    crate::client::store_searches(&dir, &stored).unwrap();
    let back = std::fs::read(dir.join(crate::client::STORED_SEARCHES)).unwrap();
    assert_eq!(
        ed2k_formats::stored_searches::read(&back).unwrap().searches,
        stored
    );
    assert!(!dir.join("StoredSearches.met.new").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `LoadSearches`: what was stored comes back as it was, the search over,
/// and a new search takes an ID after it.
#[test]
fn stored_searches_come_back() {
    use crate::ec_search::{Lifecycle, Searches};
    let mut s = Searches::default();
    let mut l = SearchList::default();
    local(&mut l, Instant::now());
    s.insert_by_id(41, l);
    s.server_results(vec![
        result(1, "a.avi", 1000, 3, 1),
        result(2, "b.avi", 2000, 5, 0),
    ]);
    let stored = s.stored();
    let mut back = Searches::default();
    back.restore(stored.clone());
    assert_eq!(back.stored(), stored);
    assert_eq!(back.restored_lifecycle(41), Some(Lifecycle::Finished));
    assert!(back.next_search_id() > 41);
}

/// `EC_TAG_CAN_PARTIAL_SEARCH`: echoed to a client that asks for it, not
/// to one that does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_search_is_echoed_when_asked() {
    let (_d, ec_port, daemon) = searching_daemon("partial-echo", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut opts = ConnectOptions::new("127.0.0.1", ec_port, SECRET);
        opts.capabilities = vec![EC_TAG_CAN_MULTI_SEARCH, EC_TAG_CAN_PARTIAL_SEARCH];
        let c = Client::connect(&opts).unwrap();
        assert!(c.info().echoed(EC_TAG_CAN_PARTIAL_SEARCH));
        let plain = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        assert!(!plain.info().echoed(EC_TAG_CAN_PARTIAL_SEARCH));
        let mut c = c;
        c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap();
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// amulegui's union poll through remule-ec's mirror: with partial search,
/// a poll with nothing new sends nothing and the results stay; a closed
/// search's results are named removed and go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_union_mirror_follows_a_partial_search_daemon() {
    let (_d, ec_port, daemon) = searching_daemon("union-mirror", Vec::new()).await;
    tokio::task::spawn_blocking(move || {
        let mut opts = ConnectOptions::new("127.0.0.1", ec_port, SECRET);
        opts.capabilities = vec![EC_TAG_CAN_MULTI_SEARCH, EC_TAG_CAN_PARTIAL_SEARCH];
        let mut c = Client::connect(&opts).unwrap();
        for _ in 0..100 {
            let r = c
                .request(&Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD))
                .unwrap();
            if r.tags[0].as_int() & 1 == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let r = c
            .request(
                &Packet::new(EC_OP_SEARCH_START).with(
                    Tag::int(EC_TAG_SEARCH_TYPE, EC_SEARCH_LOCAL.into())
                        .with(Tag::string(EC_TAG_SEARCH_NAME, "ubuntu")),
                ),
            )
            .unwrap();
        let id = r.tag(EC_TAG_SEARCH_ID).unwrap().as_int() as u32;
        let mut union = remule_ec::model::SearchUnion::default();
        // Each result with its other names (children) in the union.
        let parents = |u: &remule_ec::model::SearchUnion| {
            u.results(id).iter().filter(|r| r.parent.is_none()).count()
        };
        for _ in 0..100 {
            c.poll_search_union(&mut union).unwrap();
            if parents(&union) == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(parents(&union), 2);
        let held = union.len();
        // Nothing new: an empty answer, the results kept.
        let idle = c
            .request(&Packet::new(EC_OP_SEARCH_RESULTS).with_detail(EC_DETAIL_INC_UPDATE))
            .unwrap();
        assert!(idle.tags.is_empty(), "{idle:?}");
        c.poll_search_union(&mut union).unwrap();
        assert_eq!(union.len(), held);
        // Closed: named removed, gone from the mirror.
        c.request(
            &Packet::new(EC_OP_SEARCH_STOP)
                .with(Tag::int(EC_TAG_SEARCH_ID, id.into()))
                .with(Tag::empty(EC_TAG_SEARCH_CLOSE)),
        )
        .unwrap();
        c.poll_search_union(&mut union).unwrap();
        assert!(union.is_empty());
        c.request(&Packet::new(EC_OP_SHUTDOWN)).unwrap();
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}

/// `RepairSearchResultFilename`: a name whose UTF-8 was encoded again
/// arrives repaired, from a server and from Kad alike.
#[test]
fn double_encoded_names_are_repaired() {
    let now = Instant::now();
    let mut list = SearchList::default();
    local(&mut list, now);
    list.server_results(vec![result(1, "Ã©tÃ©.mp3", 100, 1, 0)]);
    assert_eq!(list.results()[0].name, "été.mp3");
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Kad, &SearchParams::new("film"), KAD)
        .unwrap();
    list.begin(&plan, Some(7), now);
    list.kad_result(7, keyword(5, "cafÃ©.avi", 4));
    assert_eq!(list.results()[0].name, "café.avi");
}

/// A search result downloaded into a category past 255 keeps it: the index
/// is 32 bits, as part.met and the EC wire carry it (aMule-org #3034).
#[test]
fn a_search_result_keeps_a_category_past_255() {
    use crate::ec_search::Searches;
    let mut s = Searches::default();
    let mut l = SearchList::default();
    local(&mut l, Instant::now());
    s.insert_by_id(9, l);
    s.server_results(vec![result(1, "a.avi", 1000, 3, 1)]);
    let dl = Packet::new(EC_OP_DOWNLOAD_SEARCH_RESULT)
        .with(Tag::hash(EC_TAG_PARTFILE, [1; 16]).with(Tag::int(EC_TAG_PARTFILE_CAT, 257)));
    let (p, todo) = crate::ec_search::downloads(&dl, &s);
    assert_eq!(p.opcode, EC_OP_STRINGS);
    assert_eq!(todo.len(), 1);
    assert_eq!(todo[0].category, 257);
}

/// A search by ID that was started and stopped is finished, not idle,
/// even with no results kept (aMule-org #1112); one never started is
/// idle; the ID-less, legacy reply keeps the scalar state.
#[test]
fn a_stopped_search_by_id_is_finished_whatever_it_kept() {
    let t0 = Instant::now();
    let fresh = SearchList::default();
    assert_eq!(fresh.lifecycle_by_id(), Lifecycle::Idle);
    assert_eq!(fresh.percent_by_id(t0), 0);
    let mut list = SearchList::default();
    local(&mut list, t0);
    list.stop();
    assert!(list.results().is_empty());
    assert_eq!(list.lifecycle(), Lifecycle::Idle);
    assert_eq!(list.lifecycle_by_id(), Lifecycle::Finished);
    assert_eq!(list.percent_by_id(t0), 100);
    assert_eq!(list.bar_status_by_id(t0), 0xffff);
    let mut kad = SearchList::default();
    let plan = kad
        .plan(Kind::Kad, &SearchParams::new("film"), KAD)
        .unwrap();
    kad.begin(&plan, Some(3), t0);
    kad.stop();
    assert_eq!(kad.lifecycle_by_id(), Lifecycle::Finished);
    assert_eq!(kad.bar_status_by_id(t0), 0xfffe);
}

/// A server's results come in pages, the last byte of each saying whether
/// it has more (aMule-org #3060): the next is asked for 2 s after each
/// answer, up to two after the first. A local search runs until its last
/// page; one asked for and not answered ends it 12 s later, and so does
/// the connection being gone when one is due.
#[test]
fn a_local_search_asks_for_two_more_pages() {
    let t0 = Instant::now();
    let any = Ipv4Addr::new(10, 0, 0, 1);
    let mut list = SearchList::default();
    local(&mut list, t0);
    list.server_page(any, vec![result(1, "a.iso", 10, 1, 0)], true, t0);
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    assert!(!list.page_due(t0 + PAGE_INTERVAL / 2, true));
    let t1 = t0 + PAGE_INTERVAL;
    assert!(list.page_due(t1, true));
    assert!(!list.page_due(t1, true), "one request at a time");
    list.server_page(any, vec![result(2, "b.iso", 10, 1, 0)], true, t1);
    let t2 = t1 + PAGE_INTERVAL;
    assert!(list.page_due(t2, true));
    // The second page asked for says there are more: no third.
    list.server_page(any, vec![result(3, "c.iso", 10, 1, 0)], true, t2);
    assert_eq!(list.lifecycle(), Lifecycle::Finished);
    assert!(!list.page_due(t2 + PAGE_INTERVAL, true));
    assert_eq!(list.results().len(), 3);

    // No more: over at once, as before.
    let mut list = SearchList::default();
    local(&mut list, t0);
    list.server_page(any, Vec::new(), false, t0);
    assert_eq!(list.lifecycle(), Lifecycle::Finished);

    // A page asked for and never answered.
    let mut list = SearchList::default();
    local(&mut list, t0);
    list.server_page(any, Vec::new(), true, t0);
    assert!(list.page_due(t1, true));
    assert!(!list.page_due(t1 + SERVER_ANSWER_TIMEOUT / 2, true));
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    assert!(!list.page_due(t1 + SERVER_ANSWER_TIMEOUT, true));
    assert_eq!(list.lifecycle(), Lifecycle::Finished);

    // Disconnected when the request is due.
    let mut list = SearchList::default();
    local(&mut list, t0);
    list.server_page(any, Vec::new(), true, t0);
    assert!(!list.page_due(t1, false));
    assert_eq!(list.lifecycle(), Lifecycle::Finished);

    // Stopped: no request.
    let mut list = SearchList::default();
    local(&mut list, t0);
    list.server_page(any, Vec::new(), true, t0);
    list.stop();
    assert!(!list.page_due(t1, true));
}

/// A global search asks the other servers right after the first page; it
/// ends with its sweep, which waits for the connected server's pages.
#[test]
fn a_global_search_s_sweep_waits_for_the_pages() {
    let t0 = Instant::now();
    let here = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4242);
    let a = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 4661);
    let servers = [server_info(here, 0), server_info(a, 0)];
    let mut list = SearchList::default();
    let plan = list
        .plan(Kind::Global, &SearchParams::new("film"), ED2K)
        .unwrap();
    list.begin(&plan, None, t0);
    list.server_page(*here.ip(), Vec::new(), true, t0);
    assert!(list.sweep(t0, &servers, Some(here)).is_none());
    let t = t0 + SWEEP_EVERY;
    let ask = list.sweep(t, &servers, Some(here)).unwrap();
    assert_eq!(ask.server.ip, Some(*a.ip()));
    // No server left, but a page is due: it goes on.
    let t = t + SWEEP_EVERY;
    assert!(list.sweep(t, &servers, Some(here)).is_none());
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    assert!(list.page_due(t0 + PAGE_INTERVAL, true));
    list.server_page(*here.ip(), Vec::new(), false, t0 + PAGE_INTERVAL);
    assert_eq!(list.lifecycle(), Lifecycle::Running);
    assert!(list
        .sweep(t0 + PAGE_INTERVAL + SWEEP_EVERY, &servers, Some(here))
        .is_none());
    assert_eq!(list.lifecycle(), Lifecycle::Finished);
}

/// The server answers in order: a page asked for by a search that has
/// since stopped comes before the next search's first answer, and is
/// dropped. A new login forgets the request.
#[test]
fn a_page_of_an_earlier_search_is_dropped() {
    let t0 = Instant::now();
    let any = Ipv4Addr::new(10, 0, 0, 1);
    let mut s = Searches::default();
    local(&mut s.legacy, t0);
    s.server_page(any, vec![result(1, "old.iso", 10, 1, 0)], Some(true), t0);
    let t1 = t0 + PAGE_INTERVAL;
    assert!(s.page_request(t1, true));
    s.legacy.stop();
    s.legacy.remove_results();
    // A new search, its request sent while the page is on its way.
    local(&mut s.legacy, t1);
    s.search_request_sent(t1);
    s.server_page(any, vec![result(2, "old2.iso", 10, 1, 0)], Some(false), t1);
    assert!(s.legacy.results().is_empty());
    assert_eq!(s.legacy.lifecycle(), Lifecycle::Running);
    s.server_page(any, vec![result(3, "new.iso", 10, 1, 0)], Some(false), t1);
    assert_eq!(s.legacy.results().len(), 1);
    assert_eq!(s.legacy.lifecycle(), Lifecycle::Finished);

    // Logged in again since the request: nothing is dropped.
    let mut s = Searches::default();
    local(&mut s.legacy, t0);
    s.server_page(any, Vec::new(), Some(true), t0);
    assert!(s.page_request(t1, true));
    s.server_connected();
    local(&mut s.legacy, t1);
    s.search_request_sent(t1);
    s.server_page(any, vec![result(3, "new.iso", 10, 1, 0)], Some(false), t1);
    assert_eq!(s.legacy.results().len(), 1);
}

/// A scripted server with more results than it sends at once: each answer
/// is one result and says there are more. The `OP_QUERY_MORE_RESULT`s it
/// gets are told on `asked`.
async fn paging_server(listener: tokio::net::TcpListener, asked: std::sync::mpsc::Sender<Instant>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok((mut s, _)) = listener.accept().await else {
        return;
    };
    let mut page = 0u8;
    loop {
        let mut head = [0u8; 5];
        if s.read_exact(&mut head).await.is_err() {
            return;
        }
        let len = u32::from_le_bytes(head[1..5].try_into().unwrap()) as usize;
        let mut body = vec![0u8; len];
        if len == 0 || s.read_exact(&mut body).await.is_err() {
            return;
        }
        let reply = match body[0] {
            0x01 => {
                let mut p = vec![0xE3, 5, 0, 0, 0, 0x40];
                p.extend_from_slice(&[127, 0, 0, 1]);
                p
            }
            // OP_SEARCHREQUEST, OP_QUERY_MORE_RESULT
            0x16 | 0x21 => {
                if body[0] == 0x21 {
                    let _ = asked.send(Instant::now());
                }
                page += 1;
                let mut w = ed2k_codec::Writer::new();
                w.u32(1);
                result_bytes(&mut w, page, &format!("ubuntu-{page}.iso"), 6_000_000, 10);
                // More to come.
                w.u8(1);
                let payload = w.into_bytes();
                let mut p = vec![0xE3];
                p.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
                p.push(0x33);
                p.extend_from_slice(&payload);
                p
            }
            _ => continue,
        };
        if s.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// A daemon asks a server with more pages for two more, 2 s apart, and
/// its local search ends with the three pages' results.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_fetches_two_more_pages_of_results() {
    let d = TempDir::new("pages");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    let (tx, asked) = std::sync::mpsc::channel();
    tokio::spawn(paging_server(listener, tx));
    let (port, ec_port) = (free_port(), free_port());
    std::fs::write(
        d.0.join("amule.conf"),
        format!(
            "[eMule]\nPort={port}\nConnectToKad=0\nConnectToED2K=1\n\
             [ExternalConnect]\nAcceptExternalConnections=1\nECPort={ec_port}\n\
             ECPassword={SECRET}\n"
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![ServerRecord {
            ip: Ipv4Addr::LOCALHOST,
            port: server_port,
            tags: Vec::new(),
        }],
        legacy_counts: false,
    };
    std::fs::write(d.0.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&d.0).unwrap();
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
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&ConnectOptions::new("127.0.0.1", ec_port, SECRET)).unwrap();
        let mut ask = |p: Packet| c.request(&p).unwrap();
        for _ in 0..100 {
            let r = ask(Packet::new(EC_OP_GET_CONNSTATE).with_detail(EC_DETAIL_CMD));
            if r.tags[0].as_int() & 1 == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let started = Instant::now();
        let r = ask(Packet::new(EC_OP_SEARCH_START).with(
            Tag::int(EC_TAG_SEARCH_TYPE, EC_SEARCH_LOCAL.into())
                .with(Tag::string(EC_TAG_SEARCH_NAME, "ubuntu"))
                .with(Tag::string(EC_TAG_SEARCH_FILE_TYPE, "")),
        ));
        assert_eq!(r.opcode, EC_OP_STRINGS);
        let mut done = None;
        for _ in 0..150 {
            let p = ask(Packet::new(EC_OP_SEARCH_PROGRESS));
            if p.tag(EC_TAG_SEARCH_LIFECYCLE_STATE).map(Tag::as_int)
                == Some(Lifecycle::Finished as u64)
            {
                done = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let p = done.expect("the search never ended");
        assert_eq!(p.tag(EC_TAG_SEARCH_RESULT_COUNT).unwrap().as_int(), 3);
        let at: Vec<Instant> = asked.try_iter().collect();
        assert_eq!(at.len(), 2, "two more pages");
        assert!(at[0] - started >= PAGE_INTERVAL, "{:?}", at[0] - started);
        assert!(at[1] - at[0] >= PAGE_INTERVAL, "{:?}", at[1] - at[0]);
        assert_eq!(ask(Packet::new(EC_OP_SHUTDOWN)).opcode, EC_OP_NOOP);
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), daemon)
        .await
        .expect("the daemon did not stop")
        .unwrap()
        .unwrap();
}
