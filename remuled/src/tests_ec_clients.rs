// SPDX-License-Identifier: GPL-2.0-or-later
//! The client list's ECIDs and views ([`crate::ec_clients`]).

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Instant;

use ed2k_crypto::credits::IdentState;
use ed2k_peer::download::State;
use ed2k_peer::Hello;
use ed2k_types::Md4Hash;
use remule_core::download_queue::{Origin, SourcePeer, SourceState};
use remule_core::upload_queue::SlotView;
use remule_core::uploader::UploadView;

use crate::ec::{ds, sf, us};
use crate::ec_clients::{ClientIds, ClientsView, Files};

const FILE_A: Md4Hash = Md4Hash([0xA0; 16]);
const FILE_B: Md4Hash = Md4Hash([0xB0; 16]);

fn slot(last: u8, sent: u64) -> UploadView {
    let hash = Md4Hash([last; 16]);
    UploadView {
        slot: SlotView {
            user_hash: hash,
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)),
            file: FILE_A,
            started: Instant::now(),
            sent,
        },
        conn: None,
        wire_sent: None,
        hello: Some(Hello::amule(hash, 0x0A00_0001, 4662, "uploader")),
        connected: true,
        ident: IdentState::NotAvailable,
        uploaded_total: 0,
        downloaded_total: 0,
    }
}

fn peer(last: u8, hash: Option<Md4Hash>) -> SourcePeer {
    SourcePeer {
        addr: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, last), 4662),
        user_hash: hash,
        hello: hash.map(|h| Hello::amule(h, 0x0A00_0001, 4662, "source")),
        origin: Origin::Kad,
        file: FILE_A,
        a4af: vec![FILE_B],
        state: SourceState::OnQueue,
        session: None,
        remote_rank: Some(12),
        remote_queue_full: false,
        parts: Some(vec![true, false, true]),
        file_name: Some("film.mkv".into()),
    }
}

fn view(ids: &mut ClientIds, slots: Vec<UploadView>, peers: Vec<SourcePeer>) -> ClientsView {
    ids.view(
        slots,
        peers,
        Files {
            upload: &mut |_| (7, "film.mkv".into()),
            download: &|h| if *h == FILE_A { 5 } else { 6 },
        },
    )
}

/// A source's peer is told with its download side; one with an upload
/// slot too is one client, with both sides; each download lists its A4AF
/// clients' ECIDs.
#[test]
fn sources_and_upload_slots_are_one_client_per_peer() {
    let mut ids = ClientIds::default();
    let v = view(
        &mut ids,
        vec![slot(1, 1000)],
        vec![peer(1, Some(Md4Hash([1; 16]))), peer(2, None)],
    );
    assert_eq!((v.uploads.len(), v.sources.len()), (1, 1));
    let both = &v.uploads[0];
    assert_eq!(both.upload_state, us::UPLOADING);
    assert_eq!((both.file_ecid, both.name.as_str()), (7, "uploader"));
    let s = both.source.as_ref().unwrap();
    assert_eq!(
        (s.state, s.from, s.request_file),
        (ds::ONQUEUE, sf::KADEMLIA, 5)
    );
    assert_eq!(
        (s.remote_rank, s.remote_filename.as_str()),
        (12, "film.mkv")
    );
    let only = &v.sources[0];
    assert_eq!(only.upload_state, us::NONE);
    assert_eq!((only.ip, only.port), ([10, 0, 0, 2], 4662));
    assert_ne!(only.ecid, both.ecid);
    let mut a4af = v.a4af[&FILE_B].clone();
    a4af.sort();
    let mut want = vec![both.ecid, only.ecid];
    want.sort();
    assert_eq!(a4af, want);
    assert!(!v.a4af.contains_key(&FILE_A));
}

/// A client keeps its ECID while it is listed, also when its hash becomes
/// known; one gone and back gets a new one. A full remote queue is rank
/// 0xffff; a downloading source is `DS_DOWNLOADING`.
#[test]
fn clients_keep_their_ecid_while_listed() {
    let mut ids = ClientIds::default();
    let first = view(&mut ids, vec![slot(1, 0)], vec![peer(2, None)]);
    let (up, src) = (first.uploads[0].ecid, first.sources[0].ecid);
    let mut p = peer(2, Some(Md4Hash([2; 16])));
    p.session = Some(State::Downloading);
    p.remote_queue_full = true;
    let again = view(&mut ids, vec![slot(1, 3000)], vec![p]);
    assert_eq!(again.uploads[0].ecid, up);
    assert_eq!(again.uploads[0].speed, 3000);
    assert_eq!(again.sources[0].ecid, src, "the hash came: same client");
    let side = again.sources[0].source.as_ref().unwrap();
    assert_eq!((side.state, side.remote_rank), (ds::DOWNLOADING, 0xffff));
    // Gone, then back: a new client.
    view(&mut ids, Vec::new(), Vec::new());
    let back = view(&mut ids, vec![slot(1, 0)], Vec::new());
    assert_ne!(back.uploads[0].ecid, up);
}

/// A peer not heard from yet is of unknown software (`SO_UNKNOWN`).
#[test]
fn a_peer_without_a_hello_is_of_unknown_software() {
    let mut ids = ClientIds::default();
    let v = view(&mut ids, Vec::new(), vec![peer(3, None)]);
    assert_eq!(v.sources[0].soft, ed2k_peer::software::so::UNKNOWN);
}
