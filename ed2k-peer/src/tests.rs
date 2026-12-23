// SPDX-License-Identifier: GPL-2.0-or-later
//! Vectors from aMule's `PartStatusWriterTest.cpp`, and frames built the way
//! aMule's Python integration peers build them (`DownloadDisplayRatesIntegrationTest.py`
//! `hello`, `ShortBlockPacketIntegrationTest.py`), which are independent of
//! the C++ writers.

use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};

use ed2k_codec::{Packet, Reader, Writer};
use ed2k_types::ed2k::client_tcp::{Extended, Standard};
use ed2k_types::{AichHash, Md4Hash, Protocol};

use crate::hello::{
    CryptSettings, EmuleInfo, HelloTrailer, MiscOptions1, MiscOptions2, OS_INFO_PROTOCOL,
};
use crate::packets::*;
use crate::part_status::{ed2k_part_count, part_count};
use crate::{Hello, MuleInfo, PartStatus};

const HASH: Md4Hash = Md4Hash([0xAB; 16]);

fn ctx(unicode: bool, ext: u8) -> ParseContext {
    ParseContext {
        unicode,
        extended_requests_version: ext,
    }
}

fn parse(p: Packet) -> PeerPacket {
    PeerPacket::parse(p, ctx(true, 2)).unwrap()
}

fn edonkey(op: Standard, payload: Vec<u8>) -> Packet {
    Packet::new(Protocol::Edonkey, op, payload)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

// ---------------------------------------------------------------- hello ---

/// `hello(name, address, port, version=..., mod=...)` from the Python test.
fn python_hello(name: &[u8], ip: [u8; 4], port: u16, version: u32, m: &[u8]) -> Vec<u8> {
    let tags = [
        cat(&[
            b"\x02\x01\x00\x01",
            &(name.len() as u16).to_le_bytes(),
            name,
        ]),
        cat(&[b"\x03\x01\x00\xfb", &version.to_le_bytes()]),
        cat(&[b"\x02\x01\x00\x55", &(m.len() as u16).to_le_bytes(), m]),
    ];
    cat(&[
        b"\x10",
        &HASH.0,
        &ip,
        &port.to_le_bytes(),
        &(tags.len() as u32).to_le_bytes(),
        &tags.concat(),
        &[0; 6],
    ])
}

#[test]
fn hello_from_the_python_peer() {
    let version = (3 << 24) | crate::hello::ed2k_version(2, 3, 1);
    let bytes = python_hello(b"peer", [10, 0, 0, 5], 4662, version, b"MyMod 1.0");
    let PeerPacket::Hello(h) = parse(edonkey(Standard::Hello, bytes)) else {
        panic!("not a hello");
    };
    assert_eq!(h.user_hash, HASH);
    assert_eq!(h.high_id_ip(), Some(Ipv4Addr::new(10, 0, 0, 5)));
    assert_eq!(h.port, 4662);
    assert_eq!(h.name.as_deref(), Some("peer"));
    assert!(h.is_emule());
    assert_eq!(h.compatible_client(), Some(3));
    assert_eq!(h.emule_version, Some(version));
    assert_eq!(h.mod_version.as_deref(), Some("MyMod 1.0"));
    assert_eq!(h.server, None);
    assert_eq!(h.trailer, HelloTrailer::None);
    assert!(h.other_tags.is_empty());
}

fn our_hello() -> Hello {
    let mut h = Hello::amule(HASH, 0x0500_000A, 4662, "remule ünicode");
    h.udp_port = 4672;
    h.kad_port = 4665;
    h.buddy = Some((0x0102_0304, 4665));
    h.misc2 = Some(MiscOptions2::amule(
        9,
        CryptSettings {
            supported: true,
            requested: true,
            required: false,
        },
    ));
    h.mod_misc_options = Some(0x05);
    h.mod_version = Some("remule".into());
    h.server = Some(SocketAddrV4::new(Ipv4Addr::new(176, 123, 5, 89), 4725));
    h
}

#[test]
fn hello_and_answer_round_trip() {
    let h = our_hello();
    let hello = h.to_hello().unwrap();
    assert_eq!((hello.protocol, hello.opcode), (0xE3, 0x01));
    assert_eq!(hello.payload[0], 16);
    assert_eq!(parse(hello.clone()), PeerPacket::Hello(h.clone()));

    let answer = h.to_hello_answer().unwrap();
    assert_eq!(answer.opcode, 0x4C);
    assert_eq!(answer.payload, hello.payload[1..]);
    assert_eq!(parse(answer), PeerPacket::HelloAnswer(h));
}

#[test]
fn hello_layout() {
    let h = Hello {
        user_hash: HASH,
        id: 7,
        port: 0x1234,
        name: Some("ab".into()),
        udp_port: 0x0102,
        kad_port: 0x0304,
        ..Default::default()
    };
    let p = h.to_hello_answer().unwrap().payload;
    let expected = cat(&[
        &HASH.0,
        &7u32.to_le_bytes(),
        &[0x34, 0x12],
        &2u32.to_le_bytes(),
        // CT_NAME: string, name length 1, id 1, "ab"
        b"\x02\x01\x00\x01\x02\x00ab",
        // CT_EMULE_UDPPORTS: uint32, Kad port high, UDP port low
        b"\x03\x01\x00\xf9\x02\x01\x04\x03",
        &[0; 6],
    ]);
    assert_eq!(p, expected);
}

#[test]
fn hello_quirks() {
    // CT_PORT overrides the port field; an integer mod version is "ModID=n".
    let mut w = Writer::new();
    w.hash(HASH).u32(0).u16(1).u32(2);
    w.bytes(b"\x03\x01\x00\x0f").u32(4711);
    w.bytes(b"\x03\x01\x00\x55").u32(42);
    w.u32(0).u16(0).u32(0x4b44_4c4d);
    let h = Hello::parse_hello_answer(w.as_bytes()).unwrap();
    assert_eq!(h.port, 4711);
    assert_eq!(h.mod_version.as_deref(), Some("ModID=42"));
    assert_eq!(h.trailer, HelloTrailer::MlDonkey);
    assert!(!h.is_emule());

    // Any other four bytes make a Hybrid; other lengths are ignored.
    let mut w = Writer::new();
    w.hash(HASH).u32(0).u16(1).u32(0).u32(0).u16(0).u32(9);
    let h = Hello::parse_hello_answer(w.as_bytes()).unwrap();
    assert_eq!(h.trailer, HelloTrailer::Hybrid(9));
    let mut w = Writer::new();
    w.hash(HASH).u32(0).u16(1).u32(0).u32(0).u16(0).u8(1).u8(2);
    let h = Hello::parse_hello_answer(w.as_bytes()).unwrap();
    assert_eq!(h.trailer, HelloTrailer::None);
}

#[test]
fn bad_hellos() {
    let good = our_hello().to_hello().unwrap().payload;
    let mut wrong_size = good.clone();
    wrong_size[0] = 15;
    assert!(Hello::parse_hello(&wrong_size).is_err());
    // Without the server address.
    assert!(Hello::parse_hello(&good[..good.len() - 6]).is_err());
    for n in 0..good.len() - 6 {
        assert!(Hello::parse_hello(&good[..n]).is_err(), "{n} bytes");
    }
}

#[test]
fn misc_options() {
    let m1 = MiscOptions1::amule();
    assert_eq!(m1.to_bits(), 0x3413_3212);
    assert_eq!(MiscOptions1::from_bits(0x3413_3212), m1);
    assert_eq!(MiscOptions1::from_bits(u32::MAX).to_bits(), 0xFFFF_FFFF);

    let crypt = CryptSettings {
        supported: true,
        requested: true,
        required: false,
    };
    let m2 = MiscOptions2::amule(9, crypt);
    assert_eq!(m2.to_bits(), 0xDB9);
    assert_eq!(MiscOptions2::from_bits(0xDB9), m2);
    // "Requires" without "requests", "requests" without "supports": ignored.
    let m = MiscOptions2::from_bits(1 << 9 | 1 << 8);
    assert!(!m.requires_crypt && !m.requests_crypt && !m.supports_crypt);
    let m = MiscOptions2::from_bits(1 << 9 | 1 << 7);
    assert!(!m.requires_crypt && m.supports_crypt);
}

#[test]
fn emule_info_round_trip() {
    let info = MuleInfo::Info(EmuleInfo::amule(4672, 3, Some("remule".into())));
    for answer in [false, true] {
        let p = info.to_packet(answer).unwrap();
        assert_eq!(p.protocol, 0xC5);
        assert_eq!(p.opcode, if answer { 0x02 } else { 0x01 });
        assert_eq!(&p.payload[..6], &[0x47, 0x01, 9, 0, 0, 0]);
        assert_eq!(
            parse(p),
            PeerPacket::MuleInfo {
                info: info.clone(),
                answer
            }
        );
    }
    let os = MuleInfo::OsInfo {
        version: 0x47,
        os: Some("Windows".into()),
    };
    let p = os.to_packet(false).unwrap();
    assert_eq!(p.payload[1], OS_INFO_PROTOCOL);
    assert_eq!(MuleInfo::parse(&p.payload).unwrap(), os);
}

#[test]
fn emule_info_from_old_emule() {
    // Version 0x2B reads as 0x22; protocol other than 1 or 0xFF is refused.
    let mut w = Writer::new();
    w.u8(0x2B).u8(1).u32(2);
    w.bytes(b"\x03\x01\x00\x20").u32(1);
    w.bytes(b"\x08\x01\x00\x21").u16(4672); // a uint16 tag
    let MuleInfo::Info(i) = MuleInfo::parse(w.as_bytes()).unwrap() else {
        panic!()
    };
    assert_eq!((i.version, i.compression, i.udp_port), (0x22, 1, 4672));
    assert!(MuleInfo::parse(&[0x30, 2, 0, 0, 0, 0]).is_err());
}

// ---------------------------------------------------------- part status ---

fn bitmap(bits: &[usize], count: usize) -> PartStatus {
    PartStatus::Parts((0..count).map(|i| bits.contains(&i)).collect())
}

fn write(s: &PartStatus) -> Vec<u8> {
    let mut w = Writer::new();
    s.write(&mut w);
    w.into_bytes()
}

#[test]
fn part_status_vectors() {
    // PartStatusWriterTest.cpp
    let cases = [
        (bitmap(&[0, 2, 9], 10), vec![10, 0, 0x05, 0x02]),
        (
            bitmap(&[0, 1, 2, 3, 4, 5, 6, 7, 8], 9),
            vec![9, 0, 0xFF, 0x01],
        ),
        (bitmap(&[0, 1, 2, 3, 4, 5, 6, 7], 8), vec![8, 0, 0xFF]),
        (PartStatus::Complete, vec![0, 0]),
        (bitmap(&[0, 2], 4), vec![4, 0, 0x05]),
        (bitmap(&[0, 2], 3), vec![3, 0, 0x05]),
    ];
    for (status, bytes) in cases {
        assert_eq!(write(&status), bytes);
        let mut r = Reader::new(&bytes);
        assert_eq!(PartStatus::read(&mut r).unwrap(), status);
        assert!(r.is_eof());
    }
    assert!(PartStatus::read(&mut Reader::new(&[9, 0, 0xFF])).is_err());
    let s = bitmap(&[1], 3);
    assert!(s.has(1) && !s.has(0) && !s.has(7));
    assert!(PartStatus::Complete.has(1000));
}

#[test]
fn part_counts() {
    use ed2k_types::ed2k::PARTSIZE;
    assert_eq!((part_count(0), ed2k_part_count(0)), (0, 1));
    assert_eq!((part_count(1), ed2k_part_count(1)), (1, 1));
    assert_eq!((part_count(PARTSIZE), ed2k_part_count(PARTSIZE)), (1, 2));
    assert_eq!(
        (part_count(PARTSIZE + 1), ed2k_part_count(PARTSIZE + 1)),
        (2, 2)
    );
}

// -------------------------------------------------------- file requests ---

#[test]
fn file_requests_as_the_python_source_answers_them() {
    let name = b"file.bin";
    let p = edonkey(
        Standard::ReqFilenameAnswer,
        cat(&[&HASH.0, &(name.len() as u16).to_le_bytes(), name]),
    );
    assert_eq!(
        parse(p.clone()),
        PeerPacket::FileName {
            hash: HASH,
            name: "file.bin".into()
        }
    );
    assert_eq!(file_name(HASH, "file.bin", true), p);

    let p = edonkey(Standard::FileStatus, cat(&[&HASH.0, &[0, 0]]));
    assert_eq!(
        parse(p.clone()),
        PeerPacket::FileStatus {
            hash: HASH,
            parts: PartStatus::Complete
        }
    );
    assert_eq!(file_status(HASH, &PartStatus::Complete), p);
    assert_eq!(
        parse(edonkey(Standard::AcceptUploadReq, vec![])),
        PeerPacket::AcceptUploadReq
    );
    assert_eq!(
        accept_upload_req(),
        edonkey(Standard::AcceptUploadReq, vec![])
    );
}

#[test]
fn file_name_encodings() {
    let latin1 = file_name(HASH, "café", false);
    assert_eq!(&latin1.payload[16..], b"\x04\x00caf\xe9");
    let utf8 = file_name(HASH, "café", true);
    assert_eq!(&utf8.payload[16..], b"\x05\x00caf\xc3\xa9");
    for p in [latin1, utf8] {
        let PeerPacket::FileName { name, .. } = parse(p) else {
            panic!()
        };
        assert_eq!(name, "café");
    }
}

#[test]
fn file_name_request_and_extended_info() {
    let ext = FileRequestExt {
        parts: bitmap(&[1], 3),
        complete_sources: Some(7),
    };
    let p = request_file_name(HASH, Some(&ext));
    assert_eq!(p.payload, cat(&[&HASH.0, &[3, 0, 0x02, 7, 0]]));
    assert_eq!(
        PeerPacket::parse(p.clone(), ctx(true, 2)).unwrap(),
        PeerPacket::RequestFileName {
            hash: HASH,
            ext: Some(ext.clone())
        }
    );
    // Version 1: no source count; version 0: nothing read.
    let PeerPacket::RequestFileName { ext: e1, .. } =
        PeerPacket::parse(p.clone(), ctx(true, 1)).unwrap()
    else {
        panic!()
    };
    assert_eq!(e1.unwrap().complete_sources, None);
    let PeerPacket::RequestFileName { ext: e0, .. } = PeerPacket::parse(p, ctx(true, 0)).unwrap()
    else {
        panic!()
    };
    assert_eq!(e0, None);
    // Advertised but missing: aMule drops the client.
    assert!(PeerPacket::parse(request_file_name(HASH, None), ctx(true, 1)).is_err());
    // Count 0, then the source count, as eMule sends it (aMule-org #3019).
    let p = edonkey(Standard::RequestFilename, cat(&[&HASH.0, &[0, 0], &[4, 0]]));
    let PeerPacket::RequestFileName { ext, .. } = PeerPacket::parse(p, ctx(true, 2)).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        ext,
        Some(FileRequestExt {
            parts: PartStatus::Complete,
            complete_sources: Some(4)
        })
    );
    // Count 0 and nothing after it: still taken.
    let p = edonkey(Standard::RequestFilename, cat(&[&HASH.0, &[0, 0]]));
    let PeerPacket::RequestFileName { ext, .. } = PeerPacket::parse(p, ctx(true, 2)).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        ext,
        Some(FileRequestExt {
            parts: PartStatus::Complete,
            complete_sources: None
        })
    );
}

#[test]
fn hash_only_packets() {
    let cases: [(Packet, PeerPacket); 6] = [
        (set_req_file_id(HASH), PeerPacket::SetReqFileId(HASH)),
        (no_such_file(HASH), PeerPacket::NoSuchFile(HASH)),
        (hash_set_request(HASH), PeerPacket::HashSetRequest(HASH)),
        (start_upload_req(HASH), PeerPacket::StartUploadReq(HASH)),
        (end_of_download(HASH), PeerPacket::EndOfDownload(HASH)),
        (aich_file_hash_req(HASH), PeerPacket::AichFileHashReq(HASH)),
    ];
    for (p, want) in cases {
        assert_eq!(p.payload, HASH.0);
        assert_eq!(parse(p.clone()), want);
        let mut short = p.clone();
        short.payload.pop();
        let got = PeerPacket::parse(short, ctx(true, 2));
        // aMule ignores a short upload request or end of download.
        assert!(matches!(got, Err(_) | Ok(PeerPacket::Other(_))), "{got:?}");
    }
    assert!(PeerPacket::parse(
        edonkey(Standard::SetReqFileId, [0; 17].to_vec()),
        ctx(true, 2)
    )
    .is_err());
}

#[test]
fn hash_sets() {
    let parts = [Md4Hash([1; 16]), Md4Hash([2; 16]), Md4Hash([3; 16])];
    let p = hash_set_answer(HASH, &parts);
    assert_eq!(p.payload.len(), 16 + 2 + 48);
    assert_eq!(&p.payload[16..18], &[3, 0]);
    assert_eq!(
        parse(p.clone()),
        PeerPacket::HashSetAnswer {
            hash: HASH,
            parts: parts.to_vec()
        }
    );
    let mut short = p;
    short.payload.pop();
    assert!(PeerPacket::parse(short, ctx(true, 2)).is_err());
}

#[test]
fn queue_ranks() {
    assert_eq!(parse(queue_rank(1234)), PeerPacket::QueueRank(1234));
    let p = queue_ranking(77);
    assert_eq!(p.payload, [77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(parse(p), PeerPacket::QueueRanking(77));
    let short = Packet::new(Protocol::Emule, Extended::QueueRanking, vec![1, 0]);
    assert!(PeerPacket::parse(short, ctx(true, 2)).is_err());
}

#[test]
fn aich_file_hash() {
    let aich = AichHash([9; 20]);
    let p = aich_file_hash_ans(HASH, aich);
    assert_eq!(p.payload.len(), 36);
    assert_eq!(parse(p), PeerPacket::AichFileHashAns { hash: HASH, aich });
}

// ------------------------------------------------------------- transfers ---

#[test]
fn part_requests() {
    // As the Python source reads them: '<6I' after the hash, empty slots zero.
    let p = request_parts(HASH, &[0..184_320, 184_320..368_640]);
    assert_eq!(p.protocol, 0xE3);
    assert_eq!(p.opcode, 0x47);
    let mut r = Reader::new(&p.payload[16..]);
    let v: Vec<u32> = (0..6).map(|_| r.u32().unwrap()).collect();
    assert_eq!(v, [0, 184_320, 0, 184_320, 368_640, 0]);
    assert_eq!(
        parse(p),
        PeerPacket::RequestParts {
            hash: HASH,
            ranges: vec![0..184_320, 184_320..368_640]
        }
    );

    // Past 4 GiB: the eMule I64 form.
    let big = (1u64 << 32) - 10..(1u64 << 32) + 10;
    let p = request_parts(HASH, std::slice::from_ref(&big));
    assert_eq!((p.protocol, p.opcode), (0xC5, 0xA3));
    assert_eq!(p.payload.len(), 16 + 48);
    assert_eq!(
        parse(p),
        PeerPacket::RequestParts {
            hash: HASH,
            ranges: vec![big]
        }
    );
    // A block ending exactly at 4 GiB needs the I64 form too.
    let at_4gib = (1u64 << 32) - 10..1u64 << 32;
    let p = request_parts(HASH, std::slice::from_ref(&at_4gib));
    assert_eq!(p.opcode, 0xA3);

    // Ranges that do not end after they start are dropped, as aMule does.
    let mut w = Writer::new();
    w.hash(HASH).u32(10).u32(50).u32(0).u32(5).u32(40).u32(0);
    let p = edonkey(Standard::RequestParts, w.into_bytes());
    assert_eq!(
        parse(p),
        PeerPacket::RequestParts {
            hash: HASH,
            ranges: vec![]
        }
    );
}

/// `block(file_hash, first, packed, large)` from the Python test.
fn python_block(first: u64, packed: bool, large: bool) -> (Vec<u8>, Vec<u8>) {
    let content = vec![b'x'; 1024];
    let data = if packed {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&content).unwrap();
        z.finish().unwrap()
    } else {
        content
    };
    let offset = |v: u64| {
        if large {
            v.to_le_bytes().to_vec()
        } else {
            (v as u32).to_le_bytes().to_vec()
        }
    };
    let mut header = cat(&[&HASH.0, &offset(first)]);
    if packed {
        header.extend((data.len() as u32).to_le_bytes());
    } else {
        header.extend(offset(first + data.len() as u64));
    }
    (header, data)
}

#[test]
fn data_blocks_from_the_python_source() {
    for large in [false, true] {
        let first = if large { 5 << 30 } else { 368_640 };
        let (header, data) = python_block(first, false, large);
        let ours = sending_part(HASH, first, &data);
        assert_eq!(ours.payload, cat(&[&header, &data]));
        assert_eq!(
            (ours.protocol, ours.opcode),
            if large { (0xC5, 0xA2) } else { (0xE3, 0x46) }
        );
        let PeerPacket::SendingPart(b) = parse(ours) else {
            panic!()
        };
        assert_eq!((b.start, b.data.as_slice()), (first, data.as_slice()));
        assert_eq!(b.range(), first..first + 1024);

        let (header, packed) = python_block(first, true, large);
        let ours = compressed_part(HASH, first..first + 1024, packed.len() as u32, &packed);
        assert_eq!(ours.payload, cat(&[&header, &packed]));
        assert_eq!(ours.opcode, if large { 0xA1 } else { 0x40 });
        assert_eq!(
            parse(ours),
            PeerPacket::CompressedPart(CompressedBlock {
                hash: HASH,
                start: first,
                packed_size: packed.len() as u32,
                data: packed
            })
        );
    }
}

#[test]
fn bad_data_blocks() {
    // The Python test's wrong_length case: one byte more than the range.
    let (header, mut data) = python_block(0, false, false);
    data.push(b'x');
    let p = edonkey(Standard::SendingPart, cat(&[&header, &data]));
    assert!(PeerPacket::parse(p, ctx(true, 2)).is_err());
    // An empty range, a truncated header, a compressed piece with no data.
    let mut w = Writer::new();
    w.hash(HASH).u32(5).u32(5);
    assert!(
        PeerPacket::parse(edonkey(Standard::SendingPart, w.into_bytes()), ctx(true, 2)).is_err()
    );
    assert!(PeerPacket::parse(
        edonkey(Standard::SendingPart, HASH.0.to_vec()),
        ctx(true, 2)
    )
    .is_err());
    let p = compressed_part(HASH, 0..10, 10, &[]);
    assert!(PeerPacket::parse(p, ctx(true, 2)).is_err());
}

#[test]
fn session_control() {
    assert_eq!(parse(cancel_transfer()), PeerPacket::CancelTransfer);
    assert_eq!(parse(out_of_part_reqs()), PeerPacket::OutOfPartReqs);
    // An unknown opcode is passed on.
    let p = edonkey(Standard::Message, b"\x02\x00hi".to_vec());
    assert_eq!(parse(p.clone()), PeerPacket::Other(p));
}

// ---------------------------------------------------------- multipacket ---

#[test]
fn multipacket_as_amule_sends_it() {
    // SendFileRequest to an eMule with ext multipacket, ext requests 2,
    // source exchange 2 and AICH.
    let ext = FileRequestExt {
        parts: bitmap(&[0], 2),
        complete_sources: Some(3),
    };
    let requests = vec![
        MultiRequest::FileName(Some(ext)),
        MultiRequest::FileStatus,
        MultiRequest::Sources2 {
            version: 4,
            options: 0,
        },
        MultiRequest::AichFileHash,
    ];
    let p = multi_packet(HASH, Some(20_000_000), &requests);
    assert_eq!((p.protocol, p.opcode), (0xC5, 0xA4));
    let expected = cat(&[
        &HASH.0,
        &20_000_000u64.to_le_bytes(),
        &[0x58, 2, 0, 0x01, 3, 0],
        &[0x4F],
        &[0x83, 4, 0, 0],
        &[0x9E],
    ]);
    assert_eq!(p.payload, expected);
    assert_eq!(
        parse(p),
        PeerPacket::MultiPacket {
            hash: HASH,
            size: Some(20_000_000),
            requests
        }
    );

    let plain = multi_packet(
        HASH,
        None,
        &[MultiRequest::FileName(None), MultiRequest::Sources],
    );
    assert_eq!(plain.opcode, 0x92);
    assert_eq!(
        PeerPacket::parse(plain, ctx(true, 0)).unwrap(),
        PeerPacket::MultiPacket {
            hash: HASH,
            size: None,
            requests: vec![MultiRequest::FileName(None), MultiRequest::Sources]
        }
    );
    // aMule-org #3019: a request asked twice in one packet ends it.
    let twice = multi_packet(
        HASH,
        None,
        &[
            MultiRequest::FileStatus,
            MultiRequest::Sources,
            MultiRequest::FileStatus,
        ],
    );
    assert!(PeerPacket::parse(twice, ctx(true, 0)).is_err());
}

#[test]
fn multipacket_answer() {
    let answers = vec![
        MultiAnswer::FileName("ünï.iso".into()),
        MultiAnswer::FileStatus(bitmap(&[0, 2], 3)),
        MultiAnswer::AichFileHash(AichHash([7; 20])),
    ];
    let p = multi_packet_answer(HASH, &answers, true);
    assert_eq!(p.opcode, 0x93);
    assert_eq!(
        parse(p.clone()),
        PeerPacket::MultiPacketAnswer {
            hash: HASH,
            answers: answers.clone()
        }
    );
    // Packed, as any eMule packet may be.
    let mut packed = p;
    packed.payload.extend([0u8; 200].iter().map(|_| 0x93));
    let unpacked = packed.clone();
    assert!(packed.pack());
    assert_eq!(packed.protocol, 0xD4);
    let PeerPacket::MultiPacketAnswer { answers: got, .. } = parse(packed) else {
        panic!()
    };
    assert_eq!(got[..3], answers[..]);
    assert_eq!(got.len(), 3 + 200, "{unpacked:?}");
    assert!(got[3..].iter().all(|a| *a == MultiAnswer::Unknown(0x93)));
}

#[test]
fn truncated_multipackets() {
    let p = multi_packet(
        HASH,
        Some(1),
        &[MultiRequest::Sources2 {
            version: 4,
            options: 0,
        }],
    );
    for n in 0..p.payload.len() {
        if n == 24 {
            continue; // hash and size, no requests: valid
        }
        let mut q = p.clone();
        q.payload.truncate(n);
        assert!(PeerPacket::parse(q, ctx(true, 2)).is_err(), "{n} bytes");
    }
}

/// The buddy packets (`OP_BUDDYPING`, `OP_BUDDYPONG`, `OP_CALLBACK`): the
/// callback's IP as Kad writes it, a number with the first octet highest.
#[test]
fn buddy_packets() {
    use crate::packets::{buddy_ping, buddy_pong, callback};
    use crate::BuddyCallback;
    let ctx = ParseContext::default();
    let round =
        |p: Packet| PeerPacket::parse(Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap(), ctx);
    assert_eq!(round(buddy_ping()).unwrap(), PeerPacket::BuddyPing);
    assert_eq!(round(buddy_pong()).unwrap(), PeerPacket::BuddyPong);
    let c = BuddyCallback {
        buddy_id: ed2k_types::UInt128::new(0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10),
        file: Md4Hash([7; 16]),
        ip: std::net::Ipv4Addr::new(203, 0, 113, 9),
        tcp_port: 4711,
        requester: None,
        tail: Vec::new(),
    };
    let p = callback(&c);
    assert_eq!(p.opcode, 0x99);
    // WriteUInt128: four 32-bit words, most significant first, each little-endian.
    assert_eq!(&p.payload[..4], &[4, 3, 2, 1]);
    assert_eq!(&p.payload[32..38], &[9, 113, 0, 203, 0x67, 0x12]);
    assert_eq!(round(p).unwrap(), PeerPacket::Callback(c.clone()));
    let mut short = callback(&c);
    short.payload.truncate(37);
    assert!(PeerPacket::parse(short, ctx).is_err());
    // With the requester's fields and a tail (aMule-org #2952): 55 bytes
    // and the tail; a longer tail is dropped, the fields kept; a part of
    // the fields, or an all-zero hash, is a legacy callback.
    let r = ed2k_types::kad::CallbackRequester::new(0x03, Md4Hash([0x5A; 16])).unwrap();
    let mut x = c.clone();
    x.requester = Some(r);
    x.tail = vec![1, 2, 0xAA, 0xBB];
    let p = callback(&x);
    assert_eq!(p.payload.len(), 55 + 4);
    assert_eq!(p.payload[38], 0x03);
    assert_eq!(&p.payload[39..55], &[0x5A; 16]);
    assert_eq!(round(p.clone()).unwrap(), PeerPacket::Callback(x.clone()));
    let mut long = p.clone();
    long.payload.truncate(55);
    long.payload.extend_from_slice(&[0; 257]);
    let PeerPacket::Callback(got) = round(long).unwrap() else {
        panic!()
    };
    assert_eq!((got.requester, got.tail.len()), (Some(r), 0));
    let mut part = p.clone();
    part.payload.truncate(50);
    let PeerPacket::Callback(got) = round(part).unwrap() else {
        panic!()
    };
    assert_eq!(got.requester, None);
    let mut zero = p;
    zero.payload[39..55].fill(0);
    let PeerPacket::Callback(got) = round(zero).unwrap() else {
        panic!()
    };
    assert_eq!(got.requester, None);
}

/// `OP_REASKCALLBACKUDP` (to the buddy) and `OP_REASKCALLBACKTCP` (from
/// it): the asker's IP in network order; an IPv6 asker is refused.
#[test]
fn reask_relay_packets() {
    use crate::packets::reask_callback_tcp;
    use crate::udp::UdpPacket;
    let ping = [[9u8; 16].as_slice(), &[0, 0, 1, 0]].concat();
    let u = UdpPacket::ReaskCallbackUdp {
        buddy_id: [7; 16],
        ping: ping.clone(),
    };
    let d = u.to_datagram(4);
    assert_eq!(&d[..2], &[0xC5, 0x94]);
    assert_eq!(UdpPacket::parse(&d, None).unwrap(), u);
    assert!(UdpPacket::parse(&d[..20], None).is_err());

    let from = std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(203, 0, 113, 9), 4672);
    let p = reask_callback_tcp(from, &ping);
    assert_eq!(&p.payload[..6], &[203, 0, 113, 9, 0x40, 0x12]);
    let ctx = ParseContext::default();
    let parsed = PeerPacket::parse(Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap(), ctx);
    assert_eq!(
        parsed.unwrap(),
        PeerPacket::ReaskCallbackTcp {
            from,
            ping: ping.clone()
        }
    );
    let mut v6 = p.clone();
    v6.payload[..4].copy_from_slice(&[0xFF; 4]);
    assert!(PeerPacket::parse(v6, ctx).is_err());
}

/// `OP_FWCHECKUDPREQ`: internal port, external port, verify key.
#[test]
fn fw_check_udp_request() {
    use crate::packets::{fw_check_udp_req, parse_fw_check_udp_req};
    let p = fw_check_udp_req(4672, 4673, 0x0102_0304);
    assert_eq!((p.protocol, p.opcode), (0xC5, 0xA7));
    assert_eq!(p.payload, vec![0x40, 0x12, 0x41, 0x12, 4, 3, 2, 1]);
    let p = Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap();
    assert_eq!(parse_fw_check_udp_req(&p), Some((4672, 4673, 0x0102_0304)));
    assert_eq!(parse_fw_check_udp_req(&crate::packets::buddy_ping()), None);
}

/// Browsing by folder: the folder list and a folder's files read back as
/// our answers write them, in UTF-8 and Latin-1.
#[test]
fn shared_folders_and_their_files_read_back() {
    use crate::packets::{
        ask_shared_dirs_answer, ask_shared_files_dir, ask_shared_files_dir_answer,
        parse_ask_shared_dirs_answer, parse_ask_shared_files_dir,
        parse_ask_shared_files_dir_answer, BrowsedFile, INCOMPLETE_SHARED_FILES,
    };
    for unicode in [true, false] {
        let dirs = ["Films".to_owned(), "Música".to_owned()];
        let p = ask_shared_dirs_answer(&dirs, unicode);
        let back = parse_ask_shared_dirs_answer(&p.payload, unicode).unwrap();
        assert_eq!(back, ["Films", "Música", INCOMPLETE_SHARED_FILES]);
        let ask = ask_shared_files_dir("Música", unicode);
        assert_eq!(
            parse_ask_shared_files_dir(&ask.payload, unicode).as_deref(),
            Some("Música")
        );
        let files = [BrowsedFile {
            hash: Md4Hash([3; 16]),
            name: "song.mp3".into(),
            size: 4321,
            file_type: None,
            media: Default::default(),
        }];
        let a = ask_shared_files_dir_answer("Música", &files, None, true, unicode, true);
        let (dir, at) = parse_ask_shared_files_dir_answer(&a.payload, unicode).unwrap();
        assert_eq!(dir, "Música");
        // The list follows: its count, then the file (its hash first).
        assert_eq!(&a.payload[at..at + 4], &1u32.to_le_bytes());
        assert_eq!(&a.payload[at + 4..at + 20], &[3; 16]);
    }
    // aMule-org #3020: a list too long for one packet ends before the
    // limit, its count what it holds.
    let many: Vec<BrowsedFile> = (0..40_000u32)
        .map(|i| BrowsedFile {
            hash: Md4Hash([(i % 251) as u8; 16]),
            name: format!("{i:0>60}.bin"),
            size: 1000,
            file_type: None,
            media: Default::default(),
        })
        .collect();
    let a = ask_shared_files_dir_answer("Films", &many, None, true, true, true);
    assert!(a.payload.len() <= crate::packets::MAX_PACKET_SIZE);
    let (_, at) = parse_ask_shared_files_dir_answer(&a.payload, true).unwrap();
    let n = u32::from_le_bytes(a.payload[at..at + 4].try_into().unwrap());
    assert!(n > 10_000 && n < 40_000, "{n}");
    let all = crate::packets::ask_shared_files_answer(&many[..100], None, true, true, true);
    assert_eq!(&all.payload[..4], &100u32.to_le_bytes());
}

/// `CT_MOD_IP_V6` (0xAE): the peer's IPv6 as a 16-byte hash, written and
/// read back; one of another type is no address.
#[test]
fn a_hellos_ipv6_address_round_trips() {
    let mut h = our_hello();
    h.ipv6 = Some("2001:db8:1::5".parse().unwrap());
    let PeerPacket::Hello(back) = parse(Hello::to_hello(&h).unwrap()) else {
        panic!("not a hello")
    };
    assert_eq!(back.ipv6, h.ipv6);
    let mut none = our_hello();
    none.ipv6 = None;
    let PeerPacket::Hello(back) = parse(Hello::to_hello(&none).unwrap()) else {
        panic!("not a hello")
    };
    assert_eq!(back.ipv6, None);
}

/// `CT_MOD_YOUR_IP` (0xAD): the hash form is how the peer sees our IPv6;
/// the integer form is kept as an unknown tag, never taken as our address.
#[test]
fn a_hellos_view_of_our_ipv6_is_read_in_its_hash_form_only() {
    let mut h = our_hello();
    h.your_ip = Some("2a00:1::5".parse().unwrap());
    let PeerPacket::Hello(back) = parse(Hello::to_hello(&h).unwrap()) else {
        panic!("not a hello")
    };
    assert_eq!(back.your_ip, h.your_ip);
    let mut int = our_hello();
    int.other_tags.push(ed2k_codec::Tag::new(
        ed2k_codec::TagName::Id(ed2k_types::tags::ClientTag::ModYourIp as u8),
        ed2k_codec::TagValue::U32(0x0403_0201),
    ));
    let PeerPacket::Hello(back) = parse(Hello::to_hello(&int).unwrap()) else {
        panic!("not a hello")
    };
    assert_eq!(back.your_ip, None);
    assert_eq!(back.other_tags.len(), 1);
}

/// `OP_PUBLICIP_REQ` and `OP_PUBLICIP_ANSWER` (the IP's octets in order);
/// an answer not four bytes long gives no IP.
#[test]
fn public_ip_request_and_answer() {
    use crate::packets::{public_ip_answer, public_ip_req};
    let round = |p: Packet| {
        PeerPacket::parse(
            Packet::parse_tcp(&p.to_tcp_bytes().unwrap()).unwrap(),
            ParseContext::default(),
        )
    };
    assert_eq!(round(public_ip_req()).unwrap(), PeerPacket::PublicIpReq);
    let a = public_ip_answer(std::net::Ipv4Addr::new(203, 0, 113, 9));
    assert_eq!(a.payload, [203, 0, 113, 9]);
    assert_eq!(
        round(a.clone()).unwrap(),
        PeerPacket::PublicIpAnswer(Some(std::net::Ipv4Addr::new(203, 0, 113, 9)))
    );
    let mut short = a;
    short.payload.pop();
    assert_eq!(round(short).unwrap(), PeerPacket::PublicIpAnswer(None));
}
