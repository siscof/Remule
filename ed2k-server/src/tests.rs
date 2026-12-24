// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests: the query grammar against Parser.y's rules, request bytes worked
//! out from `WriteSearchPacket`, packet parsing, the session, and a fake
//! server for the async client.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use ed2k_codec::{Packet, Tag, TagValue, Writer};
use ed2k_types::ed2k::server_tcp::Opcode;
use ed2k_types::tags::{FileTag, FileType, ServerTag};
use ed2k_types::{Md4Hash, Protocol};

use crate::packets::{self, IdChange, LoginInfo, NatCallbackForward, ServerPacket};
use crate::search::{encode_search, parse_query, QueryError, SearchParams, Term};
use crate::session::{CloseReason, Event, Session, SessionOptions, State};
use crate::udp;

fn w(s: &str) -> Term {
    Term::Word(s.into())
}

// ---------------------------------------------------------------- grammar

#[test]
fn words_side_by_side_become_one_string() {
    assert_eq!(parse_query("ubuntu").unwrap(), [w("ubuntu")]);
    assert_eq!(parse_query("  ubuntu   iso ").unwrap(), [w("ubuntu iso")]);
    assert_eq!(parse_query("a AND b c").unwrap(), [w("a b c")]);
    // Lower-case operators are words.
    assert_eq!(parse_query("this or that").unwrap(), [w("this or that")]);
    // A quoted word keeps its spaces and escapes.
    assert_eq!(
        parse_query(r#""a b" "c\"d\tq\x41""#).unwrap(),
        [w("a b c\"d\tqA")]
    );
}

#[test]
fn operators_bind_not_and_or() {
    use Term::{And, Not, Or};
    assert_eq!(parse_query("a OR b").unwrap(), [Or, w("a"), w("b")]);
    // NOT binds tighter than OR, AND tighter than OR.
    assert_eq!(
        parse_query("a OR b NOT c").unwrap(),
        [Or, w("a"), Not, w("b"), w("c")]
    );
    assert_eq!(
        parse_query("a b OR c").unwrap(),
        [Or, And, w("a"), w("b"), w("c")]
    );
    assert_eq!(
        parse_query("a AND b OR c AND d").unwrap(),
        [Or, And, w("a"), w("b"), And, w("c"), w("d")]
    );
    // Left-associative.
    assert_eq!(
        parse_query("a OR b OR c").unwrap(),
        [Or, Or, w("a"), w("b"), w("c")]
    );
    assert_eq!(
        parse_query("(a OR b) NOT c").unwrap(),
        [Not, Or, w("a"), w("b"), w("c")]
    );
    assert_eq!(
        parse_query("a NOT (b OR c)").unwrap(),
        [Not, w("a"), Or, w("b"), w("c")]
    );
}

#[test]
fn bad_queries() {
    assert_eq!(parse_query(""), Err(QueryError::Empty));
    assert_eq!(parse_query("   "), Err(QueryError::Empty));
    assert_eq!(
        parse_query("OR a"),
        Err(QueryError::MissingLeftOperand("OR"))
    );
    assert_eq!(
        parse_query("a OR"),
        Err(QueryError::MissingRightOperand("OR"))
    );
    assert_eq!(
        parse_query("a NOT"),
        Err(QueryError::MissingRightOperand("NOT"))
    );
    assert_eq!(
        parse_query("(a OR b"),
        Err(QueryError::MissingClosingParenthesis)
    );
    assert_eq!(parse_query("\"open"), Err(QueryError::UnterminatedString));
    // Parser.y has no rule for a word after a group, or a group after words.
    assert!(matches!(
        parse_query("(a) b"),
        Err(QueryError::Unexpected(_))
    ));
    assert!(matches!(
        parse_query("a (b)"),
        Err(QueryError::Unexpected(_))
    ));
    assert!(matches!(parse_query("a)"), Err(QueryError::Unexpected(_))));
    // Eleven operators is too many; ten is fine.
    let ten = (0..11)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" OR ");
    assert!(parse_query(&ten).is_ok());
    let eleven = format!("{ten} OR w11");
    assert_eq!(parse_query(&eleven), Err(QueryError::TooComplex));
}

#[test]
fn ed2k_hash_searches() {
    let h = "ed2k::0123456789abcdef0123456789ABCDEF";
    assert_eq!(parse_query(h).unwrap(), [w(h)]);
    // Only alone; one digit more and it is a word.
    assert_eq!(
        parse_query(&format!("{h}0")).unwrap(),
        [w(&format!("{h}0"))]
    );
    assert!(parse_query(&format!("{h} x")).is_err());
}

// ---------------------------------------------------------------- requests

/// `<1><len 2><utf-8>`
fn word(s: &str) -> Vec<u8> {
    let mut v = vec![1];
    v.extend((s.len() as u16).to_le_bytes());
    v.extend(s.as_bytes());
    v
}

const AND: [u8; 2] = [0, 0];

#[test]
fn simple_search_bytes() {
    let (b, large) = encode_search(&SearchParams::new("ubuntu iso"), true).unwrap();
    assert_eq!(b, word("ubuntu iso"));
    assert!(!large);
    let (b, _) = encode_search(&SearchParams::new("a OR b"), true).unwrap();
    let mut want = vec![0, 1];
    want.extend(word("a"));
    want.extend(word("b"));
    assert_eq!(b, want);
}

#[test]
fn filters_are_anded_as_wire_search_packet_does() {
    let mut p = SearchParams::new("linux");
    p.file_type = Some(FileType::Archive); // sent as "Pro" for a simple search
    p.min_size = 1000;
    p.max_size = 5_000_000_000; // over 32 bits
    p.extension = "iso".into();
    let (b, large) = encode_search(&p, true).unwrap();
    assert!(large);
    // Simple search: AND word AND type AND min AND max ext.
    let mut want = AND.to_vec();
    want.extend(word("linux"));
    want.extend(AND);
    want.extend([2, 3, 0, b'P', b'r', b'o', 1, 0, FileTag::Filetype.into()]);
    want.extend(AND);
    want.extend([3]);
    want.extend(1000u32.to_le_bytes());
    want.extend([1, 1, 0, FileTag::Filesize.into()]);
    want.extend(AND);
    want.extend([8]);
    want.extend(5_000_000_000u64.to_le_bytes());
    want.extend([2, 1, 0, FileTag::Filesize.into()]);
    want.extend([2, 3, 0, b'i', b's', b'o', 1, 0, FileTag::Fileformat.into()]);
    assert_eq!(b, want);

    // Without large-file support the size is cut to 32 bits.
    let (b, large) = encode_search(&p, false).unwrap();
    assert!(!large);
    assert!(b.windows(5).any(|x| x == [3, 0xFF, 0xFF, 0xFF, 0xFF]));

    // A boolean expression: all the ANDs first, then the terms.
    let mut p = SearchParams::new("a OR b");
    p.file_type = Some(FileType::Archive); // kept as "Arc" here
    p.availability = 5;
    let (b, _) = encode_search(&p, true).unwrap();
    let mut want = [AND, AND].concat();
    want.extend([0, 1]);
    want.extend(word("a"));
    want.extend(word("b"));
    want.extend([2, 3, 0, b'A', b'r', b'c', 1, 0, FileTag::Filetype.into()]);
    want.extend([3]);
    want.extend(5u32.to_le_bytes());
    want.extend([1, 1, 0, FileTag::Sources.into()]);
    assert_eq!(b, want);
}

// ---------------------------------------------------------------- packets

#[test]
fn login_packet() {
    let mut info = LoginInfo::new(Md4Hash([7; 16]), 4662, "remule");
    info.crypt_requested = true;
    let p = packets::login(&info).unwrap();
    assert_eq!((p.protocol, p.opcode), (0xE3, 0x01));
    let mut want = Writer::new();
    want.hash(Md4Hash([7; 16])).u32(0).u16(4662).u32(4);
    // <type><1 u16><id><value>
    want.bytes(&[2, 1, 0, 0x01]).u16(6).bytes(b"remule");
    want.bytes(&[3, 1, 0, 0x11]).u32(0x3C);
    want.bytes(&[3, 1, 0, 0x20])
        .u32(0x0001 | 0x0004 | 0x0008 | 0x0010 | 0x0100 | 0x0200 | 0x0400);
    want.bytes(&[3, 1, 0, 0xFB])
        .u32((3 << 24) | (3 << 17) | (2 << 10));
    assert_eq!(p.payload, want.into_bytes());
    assert_eq!(packets::ed2k_version(3, 2, 0), 0x6_0800);
}

/// `ED2KAcceleratedPublication`: a fifth tag, named by string, last.
#[test]
fn login_asks_for_the_offer_files_advertisement() {
    let mut info = LoginInfo::new(Md4Hash([7; 16]), 4662, "remule");
    let plain = packets::login(&info).unwrap().payload;
    info.offer_files_v1 = true;
    let p = packets::login(&info).unwrap().payload;
    assert_eq!(p[22..26], 5u32.to_le_bytes());
    assert_eq!(p[..22], plain[..22]);
    assert_eq!(p[26..plain.len()], plain[26..]);
    let mut tail = Writer::new();
    tail.u8(3).u16(12).bytes(b"offerfiles_v").u32(1);
    assert_eq!(p[plain.len()..], tail.into_bytes());
}

#[test]
fn user_hash_markers() {
    let h = packets::new_user_hash(&mut rand::thread_rng());
    assert_eq!((h.0[5], h.0[14]), (14, 111));
}

#[test]
fn source_requests() {
    let h = Md4Hash([1; 16]);
    let p = packets::get_sources(h, 1234, false);
    assert_eq!(p.opcode, 0x19);
    assert_eq!(p.payload[16..], 1234u32.to_le_bytes());
    let p = packets::get_sources(h, 5_000_000_000, true);
    assert_eq!(p.opcode, 0x23);
    assert_eq!(p.payload[16..20], [0; 4]);
    assert_eq!(p.payload[20..], 5_000_000_000u64.to_le_bytes());
}

fn server(op: Opcode, payload: Vec<u8>) -> Packet {
    Packet::new(Protocol::Edonkey, op, payload)
}

fn result_bytes(w: &mut Writer, hash: u8, name: &str, size: u64, sources: u32) {
    w.hash(Md4Hash([hash; 16])).u32(0x0A0B0C0D).u16(4662);
    let mut tags = vec![
        Tag::string(FileTag::Filename as u8, name),
        Tag::new(FileTag::Filesize as u8, TagValue::U32(size as u32)),
        Tag::new(FileTag::Sources as u8, TagValue::U32(sources)),
        Tag::new(FileTag::FileRating as u8, TagValue::U32(4 * 51)),
    ];
    if size > u32::MAX as u64 {
        tags.push(Tag::new(
            FileTag::FilesizeHi as u8,
            TagValue::U32((size >> 32) as u32),
        ));
    }
    w.u32(tags.len() as u32);
    for t in &tags {
        t.write_ed2k(w, ed2k_codec::io::StrEncoding::Utf8).unwrap();
    }
}

#[test]
fn search_answers() {
    let mut wr = Writer::new();
    wr.u32(2);
    result_bytes(&mut wr, 1, "ubuntu-24.04.iso", 6_000_000_000, 120);
    result_bytes(&mut wr, 2, "ümlaut ☃.txt", 77, 1);
    wr.u8(1);
    let p = packets::parse(server(Opcode::SearchResult, wr.into_bytes())).unwrap();
    let ServerPacket::SearchResults { results, more } = p else {
        panic!("{p:?}")
    };
    assert_eq!(more, Some(true));
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].name, "ubuntu-24.04.iso");
    assert_eq!(results[0].size, 6_000_000_000);
    assert_eq!(results[0].sources, 120);
    assert_eq!(results[0].rating, 4);
    assert_eq!(results[1].name, "ümlaut ☃.txt");
    assert_eq!(results[1].client_id, 0x0A0B0C0D);

    // A count far beyond the data is an error, not an allocation.
    let mut wr = Writer::new();
    wr.u32(u32::MAX);
    result_bytes(&mut wr, 1, "x", 1, 1);
    assert!(packets::parse(server(Opcode::SearchResult, wr.into_bytes())).is_err());
}

#[test]
fn packed_packets_are_unpacked() {
    // Enough alike results for zlib to shrink them (pack() declines otherwise).
    let mut wr = Writer::new();
    wr.u32(20);
    for _ in 0..20 {
        result_bytes(&mut wr, 3, "packed.bin", 10, 2);
    }
    let mut p = server(Opcode::SearchResult, wr.into_bytes());
    assert!(p.pack());
    assert_eq!(p.protocol, 0xD4);
    let ServerPacket::SearchResults { results, more } = packets::parse(p).unwrap() else {
        panic!()
    };
    assert_eq!(results.len(), 20);
    assert_eq!((results[0].name.as_str(), more), ("packed.bin", None));
}

#[test]
fn other_server_packets() {
    let id = |payload: Vec<u8>| packets::parse(server(Opcode::IdChange, payload)).unwrap();
    assert_eq!(
        id(5u32.to_le_bytes().to_vec()),
        ServerPacket::IdChange(IdChange {
            id: 5,
            ..Default::default()
        })
    );
    let mut full = Writer::new();
    full.u32(7).u32(0x0501).u32(4661).u32(0x0403_0201).u32(4665);
    assert_eq!(
        id(full.into_bytes()),
        ServerPacket::IdChange(IdChange {
            id: 7,
            tcp_flags: 0x0501,
            aux_port: Some(4661),
            reported_ip: Some(0x0403_0201),
            obfuscation_port: Some(4665),
            your_port: None,
        })
    );
    // 16 bytes, as Lugdunum servers and eNode-go send: our IP without an
    // obfuscation port (aMule-org #2573).
    let mut sixteen = Writer::new();
    sixteen.u32(7).u32(0x0501).u32(4661).u32(0x0403_0201);
    assert_eq!(
        id(sixteen.into_bytes()),
        ServerPacket::IdChange(IdChange {
            id: 7,
            tcp_flags: 0x0501,
            aux_port: Some(4661),
            reported_ip: Some(0x0403_0201),
            obfuscation_port: None,
            your_port: None,
        })
    );
    // An address ending in .0 (10.0.132.0) reads as a LowID but is ours.
    let mut dot_zero = Writer::new();
    dot_zero
        .u32(7)
        .u32(0x0501)
        .u32(4661)
        .u32(0x0084_000A)
        .u32(4665);
    let ServerPacket::IdChange(c) = id(dot_zero.into_bytes()) else {
        panic!()
    };
    assert_eq!(c.reported_ip, Some(0x0084_000A));
    assert!(packets::parse(server(Opcode::IdChange, vec![1, 2])).is_err());

    let mut m = vec![0, 0];
    m.extend(b"server version 17.15\r\nWARNING : low id\nhello\0junk");
    assert_eq!(
        packets::parse(server(Opcode::ServerMessage, m)).unwrap(),
        ServerPacket::Message(vec![
            "server version 17.15".into(),
            "WARNING : low id".into(),
            "hello".into()
        ])
    );
    // An empty message (a zero length and no text) is no line, not a bad
    // packet; shorter than the length field is.
    assert_eq!(
        packets::parse(server(Opcode::ServerMessage, vec![0, 0])).unwrap(),
        ServerPacket::Message(Vec::new())
    );
    assert!(packets::parse(server(Opcode::ServerMessage, vec![0])).is_err());

    let mut s = Writer::new();
    s.hash(Md4Hash([9; 16])).u8(2);
    s.u32(0x0100_007F).u16(4662).u8(0x81).hash(Md4Hash([3; 16]));
    s.u32(1234).u16(4663).u8(0x01);
    let ServerPacket::FoundSources { hash, sources } =
        packets::parse(server(Opcode::FoundSourcesObfu, s.into_bytes())).unwrap()
    else {
        panic!()
    };
    assert_eq!(hash, Md4Hash([9; 16]));
    assert_eq!(sources[0].user_hash, Some(Md4Hash([3; 16])));
    assert_eq!(
        packets::id_to_ip(sources[0].id),
        Ipv4Addr::new(127, 0, 0, 1)
    );
    assert!(packets::is_low_id(sources[1].id));
    assert_eq!(sources[1].crypt_options, Some(1));

    let mut l = Writer::new();
    l.u8(2)
        .bytes(&[1, 2, 3, 4])
        .u16(4661)
        .bytes(&[5, 6, 7, 8])
        .u16(4242);
    assert_eq!(
        packets::parse(server(Opcode::ServerList, l.into_bytes())).unwrap(),
        ServerPacket::ServerList(vec![
            "1.2.3.4:4661".parse().unwrap(),
            "5.6.7.8:4242".parse().unwrap()
        ])
    );
    // A count the data cannot hold reads as none (as aMule).
    assert_eq!(
        packets::parse(server(Opcode::ServerList, vec![9, 1, 2])).unwrap(),
        ServerPacket::ServerList(vec![])
    );
}

// ---------------------------------------------------------------- session

fn session() -> Session {
    Session::new(
        LoginInfo::new(Md4Hash([1; 16]), 4662, "t"),
        SessionOptions::default(),
    )
}

#[test]
fn session_login_and_refusal() {
    let mut s = session();
    assert_eq!(*s.state(), State::Connecting);
    s.start().unwrap();
    assert_eq!(*s.state(), State::WaitingForLogin);
    let out = s.handle(ServerPacket::Message(vec![
        "server version 17.15 (lugdunum)".into(),
        "ERROR : bad nick".into(),
        "[emDynIP: srv.example.org]".into(),
    ]));
    assert_eq!(s.info().version.as_deref(), Some("17.15 (lugdunum)"));
    assert_eq!(s.info().dyn_ip.as_deref(), Some("srv.example.org"));
    assert_eq!(out.events[1], Event::Error("bad nick".into()));
    let out = s.handle(ServerPacket::IdChange(IdChange::default()));
    assert_eq!(out.events, [Event::Closed(CloseReason::Refused)]);
    assert_eq!(*s.state(), State::Closed(CloseReason::Refused));

    let mut s = session();
    s.start().unwrap();
    let out = s.handle(ServerPacket::IdChange(IdChange {
        id: 1234,
        tcp_flags: 0x0100,
        reported_ip: Some(0x0403_0201),
        ..Default::default()
    }));
    assert_eq!(
        out.events,
        [Event::LoggedIn {
            id: 1234,
            low_id: true,
            public_ip: Some(Ipv4Addr::new(1, 2, 3, 4))
        }]
    );
    // Once logged in, ask for servers.
    assert_eq!(out.send, [packets::get_server_list()]);
    // A LowID told an address ending in .0 takes it; one told its own ID
    // back takes none (the server echoed the ID, not the address).
    for (reported, public) in [
        (0x0084_000A, Some(Ipv4Addr::new(10, 0, 132, 0))),
        (1234, None),
    ] {
        let mut s = session();
        s.start().unwrap();
        let out = s.handle(ServerPacket::IdChange(IdChange {
            id: 1234,
            reported_ip: Some(reported),
            ..Default::default()
        }));
        assert_eq!(
            out.events[0],
            Event::LoggedIn {
                id: 1234,
                low_id: true,
                public_ip: public
            }
        );
    }
    assert!(s.supports_large_files());
    let out = s.handle(ServerPacket::IdChange(IdChange {
        id: 0x0403_0201,
        ..Default::default()
    }));
    assert_eq!(out.events, [Event::IdChanged { id: 0x0403_0201 }]);
    assert_eq!(s.id(), Some(0x0403_0201));
}

/// An `OP_SERVERIDENT` with these tags, `extra` bytes after them.
fn ident(tags: &[Tag], extra: &[u8]) -> Packet {
    let mut w = Writer::new();
    w.hash(Md4Hash([4; 16])).u32(0x0100_007F).u16(4661);
    w.u32(tags.len() as u32);
    for t in tags {
        t.write_kad(&mut w).unwrap();
    }
    w.bytes(extra);
    server(Opcode::ServerIdent, w.into_bytes())
}

fn advertised(batch: u32) -> Vec<Tag> {
    vec![
        Tag::string(ServerTag::ServerName as u8, "srv"),
        Tag::new("offerfiles_v", TagValue::U32(1)),
        Tag::new("offerfiles_batch_max", TagValue::U32(batch)),
        Tag::new("offerfiles_min_interval_ms", TagValue::U32(1000)),
        Tag::new(ServerTag::SoftFiles as u8, TagValue::U32(5000)),
        Tag::new(ServerTag::HardFiles as u8, TagValue::U32(6000)),
    ]
}

fn asking_session() -> Session {
    let mut info = LoginInfo::new(Md4Hash([1; 16]), 4662, "t");
    info.offer_files_v1 = true;
    let mut s = Session::new(info, SessionOptions::default());
    s.start().unwrap();
    s
}

/// `OP_SERVERIDENT` after asking: the first one read whole is the
/// advertisement; later ones are not.
#[test]
fn the_first_ident_is_the_offer_files_advertisement() {
    let mut s = asking_session();
    assert!(s.offer_policy().awaiting_advertisement());
    let out = s.handle(packets::parse(ident(&advertised(100), &[])).unwrap());
    let Event::OfferFiles(Some(a)) = &out.events[0] else {
        panic!("{:?}", out.events)
    };
    assert_eq!(a.advertised_batch_limit(), 100);
    assert_eq!(out.events[1], Event::Ident);
    assert_eq!((s.info().soft_files, s.info().hard_files), (5000, 6000));
    assert_eq!(s.info().name.as_deref(), Some("srv"));
    assert!(s.offer_policy().can_publish(0));
    let out = s.handle(packets::parse(ident(&advertised(7), &[])).unwrap());
    assert_eq!(out.events, [Event::Ident]);
    assert_eq!(
        s.offer_policy().get().unwrap().advertised_batch_limit(),
        100
    );
    // A new connection asks again.
    s.closed();
    assert!(s.offer_policy().get().is_none() && !s.offer_policy().requested());
}

#[test]
fn a_void_or_unread_advertisement_means_legacy_pacing() {
    // Bytes after the tags: not read whole, so no advertisement.
    let mut s = asking_session();
    let out = s.handle(packets::parse(ident(&advertised(100), &[0])).unwrap());
    assert_eq!(out.events, [Event::OfferFiles(None), Event::Ident]);
    assert!(s.offer_policy().can_publish(0));
    assert_eq!(s.info().soft_files, 0);
    // A server that tells only part of it.
    let mut s = asking_session();
    let out = s.handle(packets::parse(ident(&advertised(100)[..2], &[])).unwrap());
    assert_eq!(out.events, [Event::OfferFiles(None), Event::Ident]);
    // An ident too short to read: rejected, publishing goes on.
    let mut s = asking_session();
    let short = server(Opcode::ServerIdent, vec![0; 30]);
    assert!(packets::parse(short).is_err());
    s.ident_failed();
    assert!(s.offer_policy().can_publish(0) && s.offer_policy().get().is_none());
    // Not asked for: an ident is only an ident.
    let mut s = session();
    s.start().unwrap();
    let out = s.handle(packets::parse(ident(&advertised(100), &[])).unwrap());
    assert_eq!(out.events, [Event::Ident]);
    assert!(s.offer_policy().get().is_none() && s.offer_policy().can_publish(0));
}

#[test]
fn without_an_advertisement_publishing_waits_for_the_id() {
    let mut s = asking_session();
    let now = s.now_ms();
    assert!(!s.offer_policy().can_publish(now + 60_000), "no ID yet");
    s.handle(ServerPacket::IdChange(IdChange {
        id: 0x0403_0201,
        ..Default::default()
    }));
    let now = s.now_ms();
    assert!(!s.offer_policy().can_publish(now));
    assert!(s.offer_policy().can_publish(now + 5000));
}

// ---------------------------------------------------------------- UDP

#[test]
fn udp_ping() {
    let c = udp::ping_challenge(&mut rand::thread_rng());
    assert_eq!(c >> 16, 0x55AA);
    let p = udp::ping(c);
    assert_eq!(p.to_udp_bytes()[..2], [0xE3, 0x96]);
    let mut a = Writer::new();
    a.bytes(&[0xE3, 0x97]).u32(c).u32(100).u32(200).u32(300);
    let s = udp::parse_ping_answer(a.as_bytes()).unwrap();
    assert_eq!(
        (s.challenge, s.users, s.files, s.max_users),
        (c, 100, 200, 300)
    );
    a.u32(1)
        .u32(2)
        .u32(0x0200)
        .u32(9)
        .u16(4665)
        .u16(4666)
        .u32(0xDEAD);
    let s = udp::parse_ping_answer(a.as_bytes()).unwrap();
    assert_eq!(
        (
            s.udp_flags,
            s.low_id_users,
            s.udp_obfuscation_port,
            s.tcp_obfuscation_port,
            s.udp_key
        ),
        (0x0200, 9, 4665, 4666, 0xDEAD)
    );
    assert!(udp::parse_ping_answer(&[0xE3, 0x97, 1, 2]).is_none());
}

// ---------------------------------------------------------------- client

/// A fake server: answers the login and one search.
async fn fake_server(listener: tokio::net::TcpListener, id: u32) {
    use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
    let (stream, _) = listener.accept().await.unwrap();
    let hs = Handshake::Plain;
    let (mut r, mut w) = establish(
        stream,
        hs,
        ConnConfig::new(std::sync::Arc::new(Bandwidth::unlimited())),
    )
    .await
    .unwrap();
    let login = r.recv().await.unwrap().unwrap();
    assert_eq!(login.opcode, 0x01);
    let mut m = vec![0, 0];
    m.extend(b"server version 17.15\r\nWelcome to the fake server");
    w.send(&server(Opcode::ServerMessage, m), Priority::Control)
        .await
        .unwrap();
    if id == 0 {
        let mut m = vec![0, 0];
        m.extend(b"ERROR : you are banned");
        w.send(&server(Opcode::ServerMessage, m), Priority::Control)
            .await
            .unwrap();
    }
    let mut c = Writer::new();
    c.u32(id).u32(0x0100);
    w.send(&server(Opcode::IdChange, c.into_bytes()), Priority::Control)
        .await
        .unwrap();
    if id == 0 {
        return;
    }
    // OP_GETSERVERLIST, then the search.
    assert_eq!(r.recv().await.unwrap().unwrap().opcode, 0x14);
    let search = r.recv().await.unwrap().unwrap();
    assert_eq!(search.opcode, 0x16);
    assert_eq!(search.payload, word("fake query"));
    let mut wr = Writer::new();
    wr.u32(1);
    result_bytes(&mut wr, 4, "fake result.avi", 700_000_000, 42);
    w.send(
        &server(Opcode::SearchResult, wr.into_bytes()),
        Priority::Control,
    )
    .await
    .unwrap();
    // Hold the connection until the client goes.
    let _ = r.recv().await;
}

async fn listen() -> (tokio::net::TcpListener, SocketAddr) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    (l, a)
}

#[tokio::test]
async fn client_logs_in_and_searches() {
    let (l, addr) = listen().await;
    let srv = tokio::spawn(fake_server(l, 1234));
    let opts = crate::ConnectOptions::new(LoginInfo::new(Md4Hash([2; 16]), 4662, "remule"));
    let (mut c, login) = crate::ServerClient::connect(addr, opts).await.unwrap();
    assert_eq!((login.id, login.low_id), (1234, true));
    assert_eq!(c.info().version.as_deref(), Some("17.15"));
    let res = c
        .search(&SearchParams::new("fake query"), Duration::from_secs(5), 1)
        .await
        .unwrap();
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].name, "fake result.avi");
    let early = c.drain_events();
    assert!(early.contains(&Event::Message("Welcome to the fake server".into())));
    drop(c);
    srv.await.unwrap();
}

#[tokio::test]
async fn refused_login_reports_the_reason() {
    let (l, addr) = listen().await;
    let srv = tokio::spawn(fake_server(l, 0));
    let opts = crate::ConnectOptions::new(LoginInfo::new(Md4Hash([2; 16]), 4662, "remule"));
    let err = crate::ServerClient::connect(addr, opts).await.unwrap_err();
    assert!(
        matches!(&err, crate::ClientError::Refused(r) if r == &["you are banned"]),
        "{err}"
    );
    srv.await.unwrap();
}

/// `KeepConnectionAlive`: the time since the client last sent anything,
/// and the ping, an `OP_OFFERFILES` with no files, which resets it.
#[tokio::test]
async fn keep_alive_offers_no_files() {
    use remule_net::{establish, Bandwidth, ConnConfig, Handshake, Priority};
    let (l, addr) = listen().await;
    let srv = tokio::spawn(async move {
        let (stream, _) = l.accept().await.unwrap();
        let (mut r, mut w) = establish(
            stream,
            Handshake::Plain,
            ConnConfig::new(std::sync::Arc::new(Bandwidth::unlimited())),
        )
        .await
        .unwrap();
        assert_eq!(r.recv().await.unwrap().unwrap().opcode, 0x01);
        let mut c = Writer::new();
        c.u32(0x0A00_0001).u32(0);
        w.send(&server(Opcode::IdChange, c.into_bytes()), Priority::Control)
            .await
            .unwrap();
        // Whatever comes first after the login, then the ping.
        loop {
            let p = r.recv().await.unwrap().unwrap();
            if p.opcode == 0x15 {
                return p.payload;
            }
        }
    });
    let opts = crate::ConnectOptions::new(LoginInfo::new(Md4Hash([2; 16]), 4662, "remule"));
    let (c, _) = crate::ServerClient::connect(addr, opts).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(c.idle_for() >= Duration::from_millis(250));
    c.keep_alive().await.unwrap();
    let payload = tokio::time::timeout(Duration::from_secs(5), srv)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, [0, 0, 0, 0]);
    assert!(c.idle_for() < Duration::from_millis(250));
}

// ---------------------------------------------------------------- Kad keywords

#[test]
fn kad_words_and_keywords() {
    use crate::search::{encode_kad_search, kad_words};
    assert_eq!(kad_words("Ubuntu iso, a/b-cd ÄÖ"), ["ubuntu", "iso", "äö"]);
    let kad = |q: &str| encode_kad_search(&SearchParams::new(q));
    // The keyword alone: nothing more to send.
    assert_eq!(kad("ubuntu").unwrap(), ("ubuntu".into(), vec![]));
    // The keyword leaves the ANDed words.
    assert_eq!(kad("ubuntu iso").unwrap(), ("ubuntu".into(), word("iso")));
    // A longer word takes over as the keyword.
    assert_eq!(kad("iso ubuntu").unwrap(), ("ubuntu".into(), word("iso")));
    // The keyword is lower-cased, the terms are not: "Ubuntu" stays a term (as aMule).
    assert_eq!(kad("Ubuntu").unwrap(), ("ubuntu".into(), word("Ubuntu")));
    // With OR or NOT the whole expression goes along.
    let (k, d) = kad("abc OR ubuntu").unwrap();
    assert_eq!(k, "abc");
    let mut want = vec![0, 1];
    want.extend(word("abc"));
    want.extend(word("ubuntu"));
    assert_eq!(d, want);
    assert_eq!(kad("ab cd"), Err(QueryError::NoKeyword));
    // Filters alone still go out.
    let mut p = SearchParams::new("ubuntu");
    p.min_size = 10;
    let (_, d) = encode_kad_search(&p).unwrap();
    let mut want = vec![3];
    want.extend(10u32.to_le_bytes());
    want.extend([1, 1, 0, FileTag::Filesize.into()]);
    assert_eq!(d, want);
}

// ---- OP_OFFERFILES ----

/// Read an offer back: (hash, id, port, tags) per file.
fn read_offer(p: &Packet) -> Vec<(Md4Hash, u32, u16, Vec<Tag>)> {
    let mut p = p.clone();
    if p.protocol == u8::from(Protocol::Packed) {
        p.unpack(1 << 20).unwrap();
    }
    assert_eq!(p.opcode, u8::from(Opcode::OfferFiles));
    let mut r = ed2k_codec::Reader::new(&p.payload);
    let n = r.u32().unwrap();
    (0..n)
        .map(|_| {
            let h = r.hash().unwrap();
            let id = r.u32().unwrap();
            let port = r.u16().unwrap();
            let tc = r.u32().unwrap();
            let tags = (0..tc)
                .map(|_| Tag::read_ed2k(&mut r, true, true).unwrap())
                .collect();
            (h, id, port, tags)
        })
        .collect()
}

fn offered(n: u8, name: &str, size: u64, complete: bool) -> packets::OfferedFile {
    packets::OfferedFile {
        hash: Md4Hash([n; 16]),
        name: name.into(),
        size,
        complete,
        file_type: FileType::of_name(name),
        media: Default::default(),
    }
}

/// A file's media metadata goes with its offer, as aMule's
/// `CreateOfferedFilePacket` sends it: length and bitrate as numbers, then
/// the codec, artist, album and title; nothing unknown.
#[test]
fn offers_carry_the_media_metadata() {
    let mut f = offered(1, "song.mp3", 4_000_000, true);
    f.media = ed2k_types::tags::Media {
        length: 241,
        bitrate: 128,
        codec: "mp3".into(),
        artist: "Somebody".into(),
        ..Default::default()
    };
    let back = read_offer(&packets::offer_files(&[f], 0, 0x0A00_0001, 4662));
    let media: Vec<(u8, String)> = back[0]
        .3
        .iter()
        .filter_map(|t| match t.name {
            ed2k_codec::TagName::Id(id) if id >= 0xD0 => Some((
                id,
                t.as_str()
                    .map(str::to_owned)
                    .or_else(|| t.as_int().map(|n| n.to_string()))
                    .unwrap_or_default(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        media,
        [
            (0xD3, "241".into()),
            (0xD4, "128".into()),
            (0xD5, "mp3".into()),
            (0xD0, "Somebody".into()),
        ]
    );
}

#[test]
fn offers_follow_the_server_dialect() {
    use ed2k_types::ed2k::server_tcp::flags;
    let files = [
        offered(1, "a book.epub", 1000, true),
        offered(2, "disc.iso", 5_000_000_000, false),
    ];
    // A modern server: markers, new tags, integer types, large files, packed.
    let modern = flags::COMPRESSION
        | flags::NEWTAGS
        | flags::UNICODE
        | flags::TYPETAGINTEGER
        | flags::LARGEFILES;
    let back = read_offer(&packets::offer_files(&files, modern, 0x0A00_0001, 4662));
    assert_eq!(back.len(), 2);
    assert_eq!((back[0].1, back[0].2), (0xFBFB_FBFB, 0xFBFB));
    assert_eq!((back[1].1, back[1].2), (0xFCFC_FCFC, 0xFCFC));
    let tag = |tags: &[Tag], t: FileTag| {
        tags.iter()
            .find(|x| x.name == ed2k_codec::TagName::Id(t.value()))
            .cloned()
    };
    assert_eq!(
        tag(&back[0].3, FileTag::Filename).unwrap().as_str(),
        Some("a book.epub")
    );
    assert_eq!(
        tag(&back[0].3, FileTag::Filesize).unwrap().as_int(),
        Some(1000)
    );
    assert_eq!(
        tag(&back[0].3, FileTag::Filetype).unwrap().as_int(),
        Some(5)
    );
    // Over 4 GB: the low and high halves; a disc image goes as a program.
    assert_eq!(
        tag(&back[1].3, FileTag::Filesize).unwrap().as_int(),
        Some(5_000_000_000 & 0xFFFF_FFFF)
    );
    assert_eq!(
        tag(&back[1].3, FileTag::FilesizeHi).unwrap().as_int(),
        Some(1)
    );
    assert_eq!(
        tag(&back[1].3, FileTag::Filetype).unwrap().as_int(),
        Some(4)
    );

    // An old server: our address (or zero for a LowID), string types, no large files.
    let back = read_offer(&packets::offer_files(&files, 0, 0x0A00_0001, 4662));
    assert_eq!(back.len(), 1);
    assert_eq!((back[0].1, back[0].2), (0x0A00_0001, 4662));
    assert_eq!(
        tag(&back[0].3, FileTag::Filetype).unwrap().as_str(),
        Some("Doc")
    );
    let back = read_offer(&packets::offer_files(&files, 0, 1234, 4662));
    assert_eq!((back[0].1, back[0].2), (0, 0));

    assert_eq!(packets::offer_limit(0, 0), 200);
    assert_eq!(packets::offer_limit(1000, 0), 200);
    assert_eq!(packets::offer_limit(100, 0), 100);
    assert_eq!(packets::offer_limit(100, 50), 49);
}

/// The global search request for a server, by its UDP flags
/// (`OnGlobalSearchTimer`).
#[test]
fn global_search_requests() {
    use ed2k_types::ed2k::server_udp::flags;
    let q = [1u8, 2, 3];
    let op = |p: Option<Packet>| p.map(|p| p.opcode);
    assert_eq!(op(udp::global_search(&q, false, 0)), Some(0x98));
    assert_eq!(
        op(udp::global_search(&q, false, flags::EXT_GETFILES)),
        Some(0x92)
    );
    let p = udp::global_search(&q, true, flags::EXT_GETFILES | flags::LARGEFILES).unwrap();
    assert_eq!(p.opcode, 0x90);
    assert_eq!(p.payload, vec![1, 0, 0, 0, 0x89, 0x0E, 0x01, 1, 2, 3]);
    // A 64-bit search: not to a server without large files.
    assert_eq!(op(udp::global_search(&q, true, flags::EXT_GETFILES)), None);
    assert_eq!(
        op(udp::global_search(&q, true, flags::LARGEFILES)),
        Some(0x98)
    );
}

/// `OP_GLOBSEARCHRES`, two answers packed in one datagram.
#[test]
fn global_search_results() {
    let mut w = Writer::new();
    w.u8(0xE3).u8(0x99);
    result_bytes(&mut w, 1, "a.iso", 1000, 3);
    w.u8(0xE3).u8(0x99);
    result_bytes(&mut w, 2, "b.iso", 2000, 4);
    let r = udp::parse_global_search_results(&w.into_bytes()).unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!((r[0].hash, r[1].hash), (Md4Hash([1; 16]), Md4Hash([2; 16])));
    assert!(udp::parse_global_search_results(&[0xE3, 0x97, 0]).is_none());
}

/// The obfuscated ping: a raw challenge with padding; the answer, as a
/// server obfuscates it with the challenge, read back.
#[test]
fn crypt_ping() {
    let mut rng = rand::thread_rng();
    let c = 0x1234_5678;
    let p = udp::crypt_ping(c, &mut rng);
    assert!((4..20).contains(&p.len()));
    assert_eq!(p[..4], c.to_le_bytes());
    let mut answer = vec![0xE3, 0x97];
    answer.extend_from_slice(&c.to_le_bytes());
    answer.extend_from_slice(&500u32.to_le_bytes()); // users
    answer.extend_from_slice(&9000u32.to_le_bytes()); // files
    let wire = ed2k_crypto::udp::encrypt_from_server(&answer, c, 0x5A, 0x0102);
    let s = udp::parse_crypt_ping_answer(&wire, c).unwrap();
    assert_eq!((s.users, s.files), (500, 9000));
    assert!(udp::parse_crypt_ping_answer(&wire, c + 1).is_none());
    // The plain ping's datagrams are left as they are.
    assert_eq!(udp::deobfuscate(&answer, 0), answer);
}

/// `OP_SERVER_DESC_RES`, old and new.
#[test]
fn server_descriptions() {
    use ed2k_types::tags::ServerTag;
    let c = udp::desc_challenge(&mut rand::thread_rng());
    assert_eq!(c & 0xFFFF, 0xF0FF);
    assert_eq!(udp::desc_request(c).payload, c.to_le_bytes());
    // New: <challenge><tag count><tags>.
    let mut w = Writer::new();
    w.u8(0xE3).u8(0xA3).u32(c).u32(2);
    Tag::string(ServerTag::ServerName as u8, "eMule Sunrise")
        .write_ed2k(&mut w, ed2k_codec::io::StrEncoding::Utf8)
        .unwrap();
    Tag::string(ServerTag::Description as u8, "a server")
        .write_ed2k(&mut w, ed2k_codec::io::StrEncoding::Utf8)
        .unwrap();
    let d = udp::parse_desc_answer(&w.into_bytes(), c).unwrap();
    assert_eq!(
        (d.name.as_deref(), d.description.as_deref()),
        (Some("eMule Sunrise"), Some("a server"))
    );
    assert_eq!((d.ipv6, d.natt_ipv6), (None, 0));
    // Its IPv6 and `ST_NATT_IPV6` (aMule-org #3049); a non-global one is
    // not taken.
    let v6 = |ip: &str| {
        let mut w = Writer::new();
        w.u8(0xE3).u8(0xA3).u32(c).u32(2);
        let a: std::net::Ipv6Addr = ip.parse().unwrap();
        Tag::new(
            ServerTag::Ipv6 as u8,
            ed2k_codec::TagValue::Hash(ed2k_types::Md4Hash(a.octets())),
        )
        .write_ed2k(&mut w, ed2k_codec::io::StrEncoding::Utf8)
        .unwrap();
        Tag::int(ServerTag::NattIpv6 as u8, 0x06)
            .write_ed2k(&mut w, ed2k_codec::io::StrEncoding::Utf8)
            .unwrap();
        udp::parse_desc_answer(&w.into_bytes(), c).unwrap()
    };
    let d = v6("2001:db8::7");
    assert_eq!(
        (d.ipv6, d.natt_ipv6),
        (Some("2001:db8::7".parse().unwrap()), 0x06)
    );
    assert_eq!(v6("fe80::7").ipv6, None);
    // Old: two strings, the description first (SetDescription, then
    // SetListName).
    let mut w = Writer::new();
    w.u8(0xE3)
        .u8(0xA3)
        .u16(4)
        .bytes(b"desc")
        .u16(3)
        .bytes(b"old");
    let d = udp::parse_desc_answer(&w.into_bytes(), c).unwrap();
    assert_eq!(
        (d.name.as_deref(), d.description.as_deref()),
        (Some("old"), Some("desc"))
    );
}

/// `OP_GLOBGETSOURCES2` carries each size (a large one as 0 then 64 bits),
/// `OP_GLOBGETSOURCES` the hashes only; packed `OP_GLOBFOUNDSOURCES`
/// answers are all read.
#[test]
fn global_source_requests_and_answers() {
    use ed2k_types::ed2k::server_udp::flags;
    let files = [
        (Md4Hash([1; 16]), 1000u64),
        (Md4Hash([2; 16]), 5_000_000_000),
    ];
    let p = udp::global_get_sources(&files, flags::EXT_GETSOURCES | flags::EXT_GETSOURCES2);
    assert_eq!(p.opcode, 0x94);
    let mut want = vec![1u8; 16];
    want.extend_from_slice(&1000u32.to_le_bytes());
    want.extend_from_slice(&[2; 16]);
    want.extend_from_slice(&0u32.to_le_bytes());
    want.extend_from_slice(&5_000_000_000u64.to_le_bytes());
    assert_eq!(p.payload, want);
    let p = udp::global_get_sources(&files[..1], 0);
    assert_eq!((p.opcode, p.payload.clone()), (0x9A, vec![1u8; 16]));

    let mut w = Writer::new();
    w.u8(0xE3).u8(0x9B).hash(Md4Hash([1; 16])).u8(2);
    w.u32(0x0400_0A0A).u16(4662).u32(77).u16(4662);
    w.u8(0xE3).u8(0x9B).hash(Md4Hash([2; 16])).u8(1);
    w.u32(0x0500_0A0A).u16(4663);
    let found = udp::parse_global_found_sources(&w.into_bytes()).unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].0, Md4Hash([1; 16]));
    assert_eq!(found[0].1.len(), 2);
    assert_eq!((found[0].1[1].id, found[0].1[1].port), (77, 4662));
    assert_eq!((found[1].0, found[1].1[0].port), (Md4Hash([2; 16]), 4663));
    assert!(udp::parse_global_found_sources(&[0xE3, 0x99]).is_none());
}

/// IPv6_Server_Sources.md: a sentinel record (id 0xFFFFFFFF) carries an
/// IPv6 address last, after any obfuscation fields, only once this
/// session advertised one; before, 0xFFFFFFFF is an ordinary id.
#[test]
fn ipv6_sentinel_source_records() {
    use std::net::Ipv6Addr;
    let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let mut w = Writer::new();
    w.hash(Md4Hash([1; 16])).u8(2);
    w.u32(0x0403_0201).u16(4662);
    w.u32(0xFFFF_FFFF).u16(4663).bytes(&v6.octets());
    let plain = w.into_bytes();
    let ServerPacket::FoundSources { sources, .. } =
        packets::parse_with(server(Opcode::FoundSources, plain.clone()), true).unwrap()
    else {
        panic!()
    };
    assert_eq!(sources[0].ipv6, None);
    assert_eq!((sources[1].ipv6, sources[1].port), (Some(v6), 4663));
    // Off: the address is not read (left over at the end).
    let ServerPacket::FoundSources { sources, .. } =
        packets::parse_with(server(Opcode::FoundSources, plain), false).unwrap()
    else {
        panic!()
    };
    assert!(sources.iter().all(|s| s.ipv6.is_none()));
    // _OBFU: after the crypt options and the user hash.
    let mut w = Writer::new();
    w.hash(Md4Hash([1; 16])).u8(1);
    w.u32(0xFFFF_FFFF)
        .u16(4662)
        .u8(0x83)
        .hash(Md4Hash([9; 16]))
        .bytes(&v6.octets());
    let ServerPacket::FoundSources { sources, .. } =
        packets::parse_with(server(Opcode::FoundSourcesObfu, w.into_bytes()), true).unwrap()
    else {
        panic!()
    };
    assert_eq!(sources[0].user_hash, Some(Md4Hash([9; 16])));
    assert_eq!(sources[0].ipv6, Some(v6));
    // Cut short: a bad packet.
    let mut w = Writer::new();
    w.hash(Md4Hash([1; 16]))
        .u8(1)
        .u32(0xFFFF_FFFF)
        .u16(1)
        .bytes(&[0; 8]);
    assert!(packets::parse_with(server(Opcode::FoundSources, w.into_bytes()), true).is_err());
}

/// The IPv6 extension's other packets: the update (zeros withdraw), the
/// callback request and opt-in, the callback to dial, and a named refusal.
#[test]
fn ipv6_update_and_callback_packets() {
    use std::net::Ipv6Addr;
    let v6: Ipv6Addr = "2001:db8::9".parse().unwrap();
    let p = packets::ipv6_update(Some(v6));
    assert_eq!((p.opcode, p.payload.clone()), (0x63, v6.octets().to_vec()));
    assert_eq!(packets::ipv6_update(None).payload, vec![0; 16]);
    let p = packets::ipv6_callback_request(0x0012_3456);
    assert_eq!(
        (p.opcode, p.payload.clone()),
        (0x64, vec![0x56, 0x34, 0x12, 0])
    );
    assert_eq!(packets::ipv6_callback_optin().opcode, 0x65);
    let mut b = v6.octets().to_vec();
    b.extend(4662u16.to_le_bytes());
    let short = server(Opcode::Ipv6CallbackRequested, b.clone());
    assert_eq!(
        packets::parse(short).unwrap(),
        ServerPacket::Ipv6CallbackRequested {
            ip: v6,
            port: 4662,
            crypt_options: None,
            user_hash: None
        }
    );
    b.push(3);
    b.extend([7u8; 16]);
    let ServerPacket::Ipv6CallbackRequested { user_hash, .. } =
        packets::parse(server(Opcode::Ipv6CallbackRequested, b)).unwrap()
    else {
        panic!()
    };
    assert_eq!(user_hash, Some(Md4Hash([7; 16])));
    assert_eq!(
        packets::parse(server(Opcode::CallbackFail, vec![])).unwrap(),
        ServerPacket::CallbackFail(None)
    );
    assert_eq!(
        packets::parse(server(Opcode::CallbackFail, vec![1, 0, 0, 0, 6])).unwrap(),
        ServerPacket::CallbackFail(Some((1, 6)))
    );
}

/// What an ident tells of IPv6: the verdict, the server's own (global)
/// address, the callback offer.
#[test]
fn an_idents_ipv6_fields() {
    use ed2k_codec::{Tag, TagName, TagValue};
    use std::net::Ipv6Addr;
    let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let tags = vec![
        Tag::new(TagName::Id(0xAB), TagValue::U8(0x07)),
        Tag::new(TagName::Id(0xAA), TagValue::U32(1)),
        Tag::new(TagName::Id(0xAE), TagValue::Hash(Md4Hash(v6.octets()))),
    ];
    let i = packets::ident_ipv6(&tags);
    assert_eq!(
        (i.status, i.server_ipv6, i.callback),
        (Some(7), Some(v6), true)
    );
    let local: Ipv6Addr = "fe80::1".parse().unwrap();
    let i = packets::ident_ipv6(&[Tag::new(
        TagName::Id(0xAE),
        TagValue::Hash(Md4Hash(local.octets())),
    )]);
    assert_eq!(
        i.server_ipv6, None,
        "a link-local one is no address to note"
    );
    assert_eq!(
        packets::login_ipv6_tag(v6).value,
        TagValue::Hash(Md4Hash(v6.octets()))
    );
}

/// IPv6_Server_Sources.md: the login carries the address we advertise;
/// the sentinel is read from then on; a server with 0x4000 and 0x8000 is
/// kept current with OP_IPV6_UPDATE (0x8000 alone is not trusted); the
/// verdict is the last ident's ST_IPV6_STATUS about the address sent; the
/// callback opt-in goes once per address while the server offers it.
#[test]
fn the_session_keeps_the_server_at_our_ipv6() {
    use crate::session::Ipv6Verdict;
    use ed2k_types::ed2k::server_tcp::flags;
    let a: std::net::Ipv6Addr = "2a00:1::5".parse().unwrap();
    let b: std::net::Ipv6Addr = "2a00:1::6".parse().unwrap();

    // The login: the tag, and the sentinel on.
    let mut info = LoginInfo::new(Md4Hash([1; 16]), 4662, "t");
    info.ipv6 = Some(a);
    let login = packets::login(&info).unwrap();
    assert!(login
        .payload
        .windows(20)
        .any(|w| w[..4] == [0x01, 0x01, 0x00, 0xAE] && w[4..] == a.octets()));
    let mut s = Session::new(info, SessionOptions::default());
    assert!(s.ipv6_sentinel());
    s.start().unwrap();
    // 0x8000 without 0x4000: no update.
    let out = s.handle(ServerPacket::IdChange(IdChange {
        id: 0x0100_0000 | 7,
        tcp_flags: flags::IPV6_UPDATE,
        ..Default::default()
    }));
    assert_eq!(out.send, [packets::get_server_list()]);
    assert!(s.set_ipv6(Some(b), true).is_empty());

    // Without the login's address, a server with both bits and the probe
    // gets the address after OP_IDCHANGE.
    let mut s = session();
    assert!(!s.ipv6_sentinel());
    s.start().unwrap();
    assert!(s.set_ipv6(Some(a), true).is_empty(), "not before the ID");
    let out = s.handle(ServerPacket::IdChange(IdChange {
        id: 5,
        tcp_flags: flags::IPV6 | flags::IPV6_UPDATE | flags::IPV6_PROBE,
        ..Default::default()
    }));
    assert!(s.ipv6_probes());
    assert_eq!(
        out.send,
        [packets::get_server_list(), packets::ipv6_update(Some(a))]
    );
    assert!(s.ipv6_sentinel());
    assert_eq!(s.ipv6_sent(), Some(a));
    assert!(s.set_ipv6(Some(a), true).is_empty(), "once per change");
    // The verdict, and the offer: the opt-in once.
    let status = |v: u32, offer: bool| {
        let mut t = vec![Tag::new(ServerTag::Ipv6Status as u8, TagValue::U32(v))];
        if offer {
            t.push(Tag::new(ServerTag::Ipv6Callback as u8, TagValue::U32(1)));
        }
        packets::parse(ident(&t, &[])).unwrap()
    };
    let out = s.handle(status(0x01, true));
    assert_eq!(out.send, [packets::ipv6_callback_optin()]);
    assert_eq!(s.ipv6_verdict(), Some((a, Ipv6Verdict::Probing)));
    let out = s.handle(status(0x07, true));
    assert!(out.send.is_empty());
    assert_eq!(s.ipv6_verdict(), Some((a, Ipv6Verdict::Verified)));
    // Withdrawn: zeros, the sentinel stays, no verdict; a new address is
    // opted in again.
    assert_eq!(s.set_ipv6(None, true), [packets::ipv6_update(None)]);
    assert!(s.ipv6_sentinel());
    assert_eq!(s.ipv6_verdict(), None);
    // The offer still stands: the new address is opted in at once.
    assert_eq!(
        s.set_ipv6(Some(b), true),
        [
            packets::ipv6_update(Some(b)),
            packets::ipv6_callback_optin()
        ]
    );
    let out = s.handle(status(0x05, true));
    assert!(out.send.is_empty());
    assert_eq!(s.ipv6_verdict(), Some((b, Ipv6Verdict::Failed)));
    // aMule-org #2559: a pinhole opened since, the same address once more;
    // #2722: one lost, withdrawn and sent again, opted in anew.
    assert_eq!(s.reprobe_ipv6(false), [packets::ipv6_update(Some(b))]);
    assert_eq!(s.ipv6_verdict(), None);
    assert_eq!(
        s.reprobe_ipv6(true),
        [
            packets::ipv6_update(None),
            packets::ipv6_update(Some(b)),
            packets::ipv6_callback_optin()
        ]
    );
    // The offer gone: nothing; one that cannot dial IPv6 does not opt in.
    let mut s2 = session();
    s2.start().unwrap();
    s2.handle(ServerPacket::IdChange(IdChange {
        id: 5,
        tcp_flags: flags::IPV6 | flags::IPV6_UPDATE,
        ..Default::default()
    }));
    assert_eq!(s2.set_ipv6(Some(a), false), [packets::ipv6_update(Some(a))]);
    assert!(s2.handle(status(0x07, true)).send.is_empty());

    // The callback for a source.
    let out = s.handle(ServerPacket::Ipv6CallbackRequested {
        ip: b,
        port: 4662,
        crypt_options: None,
        user_hash: None,
    });
    assert!(matches!(
        out.events[..],
        [Event::Ipv6CallbackRequested { port: 4662, .. }]
    ));
}

/// NAT_T_Protocol.md, ed2k-server LowID hole punch: `0x61` in each of its
/// lengths, `0x62`, our `0x60`, the `0xF9` login tag and the `0x9F`
/// keepalive and its proof (a mac checked against Python's hmac).
#[test]
fn the_lowid_hole_punch_packets() {
    use crate::packets::{lowid_holepunch_request, natt_keepalive, HolePunchInfo};
    let mut info = vec![192, 0, 2, 7, 0x36, 0x12, 0x40, 0x12];
    info.extend_from_slice(&[0x5A; 16]);
    info.push(1);
    let i = HolePunchInfo::parse(&info).unwrap();
    assert_eq!(i.peer_udp(), Some("192.0.2.7:4672".parse().unwrap()));
    assert_eq!(
        (i.tcp_port, i.user_hash, i.role),
        (4662, Md4Hash([0x5A; 16]), 1)
    );
    assert_eq!((i.peer_id, i.peer_crypt, i.own_udp), (None, None, None));
    assert!(HolePunchInfo::parse(&info[..24]).is_none());
    info.extend_from_slice(&1234u32.to_le_bytes());
    assert_eq!(HolePunchInfo::parse(&info).unwrap().peer_id, Some(1234));
    info.push(0x03);
    assert_eq!(HolePunchInfo::parse(&info).unwrap().peer_crypt, Some(3));
    info.extend_from_slice(&[198, 51, 100, 9, 0x41, 0x12]);
    assert_eq!(
        HolePunchInfo::parse(&info).unwrap().own_udp,
        Some("198.51.100.9:4673".parse().unwrap())
    );
    let mut v6 = info.clone();
    v6.extend_from_slice(&"2a00:1::5".parse::<std::net::Ipv6Addr>().unwrap().octets());
    v6.extend_from_slice(&4672u16.to_le_bytes());
    assert_eq!(
        HolePunchInfo::parse(&v6).unwrap().peer_udp6,
        Some("[2a00:1::5]:4672".parse().unwrap())
    );
    // Through the packet parser, and the failure.
    let ServerPacket::HolePunchInfo(p) =
        packets::parse(server(Opcode::LowIdHolePunchInfo, info.clone())).unwrap()
    else {
        panic!()
    };
    assert_eq!(p.peer_id, Some(1234));
    assert_eq!(
        packets::parse(server(Opcode::LowIdHolePunchFail, vec![5, 0, 0, 0, 2])).unwrap(),
        ServerPacket::HolePunchFail {
            target: 5,
            reason: 2
        }
    );
    assert_eq!(
        lowid_holepunch_request(5, 4672).payload,
        [5, 0, 0, 0, 0x40, 0x12]
    );
    // The login names our UDP port, both halves.
    let mut login = LoginInfo::new(Md4Hash([1; 16]), 4662, "t");
    login.udp_port = Some(4672);
    let l = packets::login(&login).unwrap();
    let want = ((4672u32 << 16) | 4672).to_le_bytes();
    assert!(l
        .payload
        .windows(8)
        .any(|w| w[..4] == [0x03, 0x01, 0x00, 0xF9] && w[4..] == want));
    // The keepalive, plain and with its proof.
    assert_eq!(natt_keepalive(Md4Hash([0x11; 16]), None)[..2], [0xE3, 0x9F]);
    assert_eq!(natt_keepalive(Md4Hash([0x11; 16]), None).len(), 18);
    let token: [u8; 16] = std::array::from_fn(|i| i as u8);
    let k = natt_keepalive(Md4Hash([0x11; 16]), Some((&token, 7)));
    assert_eq!(k.len(), 2 + packets::KEEPALIVE_PROOF_SIZE);
    assert_eq!(&k[18..22], &7u32.to_le_bytes());
    let mac: Vec<u8> = (0..16)
        .map(|i| {
            u8::from_str_radix(&"b364f9abce19d6310963a284c86e4566"[i * 2..i * 2 + 2], 16).unwrap()
        })
        .collect();
    assert_eq!(&k[22..], &mac[..]);
}

/// The session: the token and proof from the ident; a `0x61` passed on only
/// from a server that runs the hole punch (`0x20000`).
#[test]
fn the_session_reads_the_hole_punch_state() {
    use ed2k_types::ed2k::server_tcp::flags;
    let mut s = session();
    s.start().unwrap();
    s.handle(ServerPacket::IdChange(IdChange {
        id: 5,
        tcp_flags: 0,
        ..Default::default()
    }));
    let mut info = vec![192, 0, 2, 7, 0x36, 0x12, 0x40, 0x12];
    info.extend_from_slice(&[0x5A; 16]);
    info.push(0);
    let p = || packets::parse(server(Opcode::LowIdHolePunchInfo, info.clone())).unwrap();
    assert!(s.handle(p()).events.is_empty());
    s.handle(ServerPacket::IdChange(IdChange {
        id: 5,
        tcp_flags: flags::LOWID_HOLEPUNCH,
        ..Default::default()
    }));
    assert!(s.supports_lowid_holepunch());
    assert!(matches!(
        s.handle(p()).events[..],
        [Event::HolePunchInfo(_)]
    ));
    let tags = [
        Tag::new(ServerTag::NattToken as u8, TagValue::Hash(Md4Hash([9; 16]))),
        Tag::new(ServerTag::NattProof as u8, TagValue::U32(1)),
        Tag::new(ServerTag::NattIpv6 as u8, TagValue::U8(1)),
    ];
    s.handle(packets::parse(ident(&tags, &[])).unwrap());
    assert_eq!(
        (s.info().natt_token, s.info().natt_proof, s.info().natt_ipv6),
        (Some([9; 16]), true, 1)
    );
    // An ident without it withdraws it.
    let without = [
        Tag::string(ServerTag::ServerName as u8, "srv"),
        Tag::new(ServerTag::NattProof as u8, TagValue::U32(1)),
    ];
    s.handle(packets::parse(ident(&without, &[])).unwrap());
    assert_eq!(s.info().natt_ipv6, 0);
}

/// Lugdunum's NAT callback: the opt-in flag in the login; the 24-byte
/// `OP_IDCHANGE` and its "your port"; the callback active only when we
/// opted in and one `OP_IDCHANGE` is both 24 bytes and flagged; a TCP
/// forward passed on only after the opt-in; the forward's two lengths;
/// the request's bytes.
#[test]
fn the_nat_callback_packets_and_state() {
    use ed2k_types::ed2k::server_tcp::flags;
    let mut login = LoginInfo::new(Md4Hash([1; 16]), 4662, "n");
    assert_eq!(login.server_flags() & 0x1000, 0);
    login.nat_callback = true;
    assert_eq!(login.server_flags() & 0x10_1000, 0x10_1000);
    let mut id24 = Vec::new();
    for v in [7u32, flags::NATTRAVERSAL, 4661, 0, 4665, 40000] {
        id24.extend_from_slice(&v.to_le_bytes());
    }
    let ServerPacket::IdChange(c) = packets::parse(server(Opcode::IdChange, id24.clone())).unwrap()
    else {
        panic!()
    };
    assert_eq!((c.id, c.your_port), (7, Some(40000)));
    let ServerPacket::IdChange(c20) =
        packets::parse(server(Opcode::IdChange, id24[..20].to_vec())).unwrap()
    else {
        panic!()
    };
    assert_eq!(c20.your_port, None);

    let mut fwd = vec![192, 0, 2, 9, 0x40, 0x12, 41, 0, 0, 0];
    let short = NatCallbackForward::parse(&fwd).unwrap();
    assert_eq!(
        (
            short.endpoint(),
            short.requester_id,
            short.crypt,
            short.user_hash
        ),
        (Some("192.0.2.9:4672".parse().unwrap()), 41, None, None)
    );
    fwd.push(0x03);
    fwd.extend_from_slice(&[0x33; 16]);
    let full = NatCallbackForward::parse(&fwd).unwrap();
    assert_eq!(
        (full.crypt, full.user_hash),
        (Some(0x03), Some(Md4Hash([0x33; 16])))
    );
    assert!(NatCallbackForward::parse(&fwd[..9]).is_none());
    assert_eq!(
        packets::nat_callback_request(0x0102_0304, 7),
        [0xE3, 0xA6, 4, 3, 2, 1, 7, 0, 0, 0]
    );

    // Opted in: active only with both the flag and the long form.
    let fwd_packet = || packets::parse(server(Opcode::NatCallbackRequested, fwd.clone())).unwrap();
    let mut s = Session::new(login.clone(), SessionOptions::default());
    s.start().unwrap();
    s.handle(ServerPacket::IdChange(c20));
    assert!(!s.info().nat_callback_active, "flag without the long form");
    s.handle(ServerPacket::IdChange(IdChange { tcp_flags: 0, ..c }));
    assert!(!s.info().nat_callback_active, "long form without the flag");
    assert!(
        matches!(s.handle(fwd_packet()).events[..], [Event::NatCallbackRequested(f)] if f == full)
    );
    s.handle(ServerPacket::IdChange(c));
    assert!(s.info().nat_callback_active);
    // Not opted in: neither.
    let mut s = Session::new(
        LoginInfo::new(Md4Hash([1; 16]), 4662, "n"),
        SessionOptions::default(),
    );
    s.start().unwrap();
    s.handle(ServerPacket::IdChange(c));
    assert!(!s.info().nat_callback_active);
    assert!(s.handle(fwd_packet()).events.is_empty());
}
