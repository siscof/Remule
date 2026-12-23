// SPDX-License-Identifier: GPL-2.0-or-later
//! Client-to-server TCP packets (`CServerConnect`, `CServerSocket::ProcessPacket`).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

use ed2k_codec::packet::SERVER_UNPACK_LIMIT;
use ed2k_codec::{Packet, Reader, Tag, TagValue, Writer};
use ed2k_types::ed2k::server_tcp::Opcode;
use ed2k_types::tags::{server_caps, ClientTag, ServerTag};
use ed2k_types::{Md4Hash, Protocol};

use crate::search::{parse_search_answer, SearchResult};

/// `EDONKEYVERSION`: sent at login, meaningless today.
pub const EDONKEY_VERSION: u32 = 0x3C;
/// `SO_AMULE`
pub const SO_AMULE: u32 = 3;

/// `make_full_ed2k_version`
pub const fn ed2k_version(major: u32, minor: u32, update: u32) -> u32 {
    (major << 17) | (minor << 10) | (update << 7)
}

/// Whether an ID is a LowID (`IsLowID`): below 16,777,216.
pub const fn is_low_id(id: u32) -> bool {
    id < 0x0100_0000
}

/// A HighID is the client's IPv4 address, first octet in the low byte.
pub fn id_to_ip(id: u32) -> Ipv4Addr {
    Ipv4Addr::from(id.to_le_bytes())
}

/// `thePrefs::CreateUserHash`: random, with eMule's two marker bytes.
pub fn new_user_hash<R: rand::RngCore + ?Sized>(rng: &mut R) -> Md4Hash {
    let mut h = [0u8; 16];
    rng.fill_bytes(&mut h);
    h[5] = 14;
    h[14] = 111;
    Md4Hash(h)
}

/// What we say about ourselves at login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginInfo {
    pub user_hash: Md4Hash,
    /// Our TCP port, which the server will test.
    pub port: u16,
    pub nick: String,
    /// Obfuscation: supported, requested, required (`SRVCAP_*CRYPT`).
    pub crypt_supported: bool,
    pub crypt_requested: bool,
    pub crypt_required: bool,
    /// Our version, as `CT_EMULE_VERSION` (`ed2k_version`).
    pub version: u32,
    /// `ED2KAcceleratedPublication`: ask the server how fast it takes our
    /// files (`offerfiles_v` = 1; [`crate::offer_files`]).
    pub offer_files_v1: bool,
    /// `CT_EMULE_UDPPORTS`: our client UDP port (Kad shares it), what lets
    /// another LowID's `OP_LOWID_HOLEPUNCH_REQUEST` name us (ed2k-server
    /// refuses a target with none). None without UDP.
    pub udp_port: Option<u16>,
    /// The IPv6 we advertise to peers, told the server as `CT_MOD_IP_V6`
    /// (`DecideServerLoginIPv6`): it then sends us IPv6 sources.
    pub ipv6: Option<Ipv6Addr>,
    /// `SRVCAP_NATTRAVERSAL`: opt in to Lugdunum's NAT callback (an odd
    /// LowID, forwarded callbacks), with NAT traversal and UDP on.
    pub nat_callback: bool,
}

impl LoginInfo {
    pub fn new(user_hash: Md4Hash, port: u16, nick: impl Into<String>) -> Self {
        LoginInfo {
            user_hash,
            port,
            nick: nick.into(),
            crypt_supported: true,
            crypt_requested: false,
            crypt_required: false,
            version: ed2k_version(3, 2, 0),
            offer_files_v1: false,
            udp_port: None,
            ipv6: None,
            nat_callback: false,
        }
    }

    /// The flags of `CT_SERVER_FLAGS`.
    pub fn server_flags(&self) -> u32 {
        let mut f = server_caps::ZLIB
            | server_caps::AUXPORT
            | server_caps::NEWTAGS
            | server_caps::UNICODE
            | server_caps::LARGEFILES;
        if self.crypt_supported {
            f |= server_caps::SUPPORTCRYPT;
        }
        if self.crypt_requested {
            f |= server_caps::REQUESTCRYPT;
        }
        if self.crypt_required {
            f |= server_caps::REQUIRECRYPT;
        }
        // `SRVCAP_HOLEPUNCH_EXTENSION` (the wake keepalive) always with it.
        if self.nat_callback {
            f |= server_caps::NATTRAVERSAL | server_caps::HOLEPUNCH_EXTENSION;
        }
        f
    }
}

fn edonkey(op: Opcode, payload: Vec<u8>) -> Packet {
    Packet::new(Protocol::Edonkey, op, payload)
}

/// `OP_LOGINREQUEST`: `<hash 16><ID 4 (0)><port 2><tag count 4>` and the
/// name, version, flags and eMule-version tags, then `offerfiles_v` when
/// asking for the server's advertisement.
pub fn login(info: &LoginInfo) -> Result<Packet, ed2k_codec::TagError> {
    let int = |id: ClientTag, v: u32| Tag::new(id as u8, TagValue::U32(v));
    let mut tags = vec![
        Tag::string(ClientTag::Name as u8, info.nick.clone()),
        int(ClientTag::Version, EDONKEY_VERSION),
        int(ClientTag::ServerFlags, info.server_flags()),
        int(ClientTag::EmuleVersion, (SO_AMULE << 24) | info.version),
    ];
    if info.offer_files_v1 {
        // `CTagInt32("offerfiles_v", 1)`: named by string.
        tags.push(Tag::new("offerfiles_v", TagValue::U32(1)));
    }
    if let Some(p) = info.udp_port.filter(|p| *p != 0) {
        // `(kadUDPPort << 16) | clientUDPPort`: one socket for both.
        tags.push(int(
            ClientTag::EmuleUdpPorts,
            (u32::from(p) << 16) | u32::from(p),
        ));
    }
    if let Some(a) = info.ipv6 {
        tags.push(login_ipv6_tag(a));
    }
    let mut w = Writer::new();
    w.hash(info.user_hash)
        .u32(0)
        .u16(info.port)
        .u32(tags.len() as u32);
    for t in &tags {
        // WriteTagToFile: CTagInt32 stays 32 bits, the name is <1 u16><id>.
        t.write_kad(&mut w)?;
    }
    Ok(edonkey(Opcode::LoginRequest, w.into_bytes()))
}

/// `OP_GETSERVERLIST`
pub fn get_server_list() -> Packet {
    edonkey(Opcode::GetServerList, Vec::new())
}

/// `OP_SEARCHREQUEST` with a payload from [`crate::search::encode_search`].
pub fn search_request(payload: Vec<u8>) -> Packet {
    edonkey(Opcode::SearchRequest, payload)
}

/// `OP_QUERY_MORE_RESULT`
pub fn query_more_results() -> Packet {
    edonkey(Opcode::QueryMoreResult, Vec::new())
}

/// `OP_GETSOURCES` / `OP_GETSOURCES_OBFU`: `<hash 16><size 4>`, or for a
/// file over 4 GiB `<hash 16><0 4><size 8>`.
pub fn get_sources(hash: Md4Hash, size: u64, obfuscated: bool) -> Packet {
    let mut w = Writer::new();
    w.hash(hash);
    if size > u32::MAX as u64 {
        w.u32(0).u64(size);
    } else {
        w.u32(size as u32);
    }
    let op = if obfuscated {
        Opcode::GetSourcesObfu
    } else {
        Opcode::GetSources
    };
    edonkey(op, w.into_bytes())
}

/// `OP_CALLBACKREQUEST`: ask a LowID client (by its ID) to connect to us.
pub fn callback_request(id: u32) -> Packet {
    edonkey(Opcode::CallbackRequest, id.to_le_bytes().to_vec())
}

/// A file to offer to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedFile {
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    /// Complete here, or a download we share parts of.
    pub complete: bool,
    /// By extension (`GetED2KFileTypeID`); archives and disc images are
    /// offered as programs.
    pub file_type: Option<ed2k_types::tags::FileType>,
    /// Its media metadata (`FT_MEDIA_*`), offered where known.
    pub media: ed2k_types::tags::Media,
}

/// `FILE_COMPLETE_ID` / `_PORT`, `FILE_INCOMPLETE_ID` / `_PORT`: what a
/// server that compresses takes instead of our address.
const COMPLETE: (u32, u16) = (0xFBFB_FBFB, 0xFBFB);
const INCOMPLETE: (u32, u16) = (0xFCFC_FCFC, 0xFCFC);

/// `LegacyPacketLimit`: files per `OP_OFFERFILES`, at most 200, under the
/// server's soft limit and below its hard one (0: not known).
pub fn offer_limit(soft: u32, hard: u32) -> u32 {
    let limit = if soft != 0 { soft.min(200) } else { 200 };
    if hard != 0 {
        limit.min(hard - 1)
    } else {
        limit
    }
}

/// `OP_OFFERFILES` (`SendListToServer`, `CreateOfferedFilePacket`): the
/// files, in the server's dialect (`tcp_flags`). A server that compresses
/// gets the complete / incomplete markers, others our ID and port, or zero
/// for a LowID. A file over 4 GB is left out for a server without
/// large-file support. Packed when the server compresses and it helps.
pub fn offer_files(files: &[OfferedFile], tcp_flags: u32, our_id: u32, our_port: u16) -> Packet {
    use ed2k_types::ed2k::server_tcp::flags;
    use ed2k_types::tags::FileTag;
    let compression = tcp_flags & flags::COMPRESSION != 0;
    let large_ok = tcp_flags & flags::LARGEFILES != 0;
    let new_tags = tcp_flags & flags::NEWTAGS != 0;
    let unicode = tcp_flags & flags::UNICODE != 0;
    let int_type = tcp_flags & flags::TYPETAGINTEGER != 0;
    let enc = if unicode {
        ed2k_codec::StrEncoding::Utf8
    } else {
        ed2k_codec::StrEncoding::Latin1
    };
    let id = |t: FileTag| ed2k_codec::TagName::Id(t.value());
    let mut w = Writer::new();
    w.u32(0);
    let mut count = 0u32;
    for f in files {
        let large = f.size > u32::MAX as u64;
        if large && !large_ok {
            continue;
        }
        let (cid, cport) = if compression {
            if f.complete {
                COMPLETE
            } else {
                INCOMPLETE
            }
        } else if our_id >= 0x0100_0000 {
            (our_id, our_port)
        } else {
            (0, 0)
        };
        w.hash(f.hash).u32(cid).u16(cport);
        let mut tags = vec![Tag::new(
            id(FileTag::Filename),
            TagValue::String(f.name.clone()),
        )];
        tags.push(Tag::new(
            id(FileTag::Filesize),
            TagValue::U32(f.size as u32),
        ));
        if large {
            tags.push(Tag::new(
                id(FileTag::FilesizeHi),
                TagValue::U32((f.size >> 32) as u32),
            ));
        }
        if let Some(t) = f.file_type.map(|t| t.published()) {
            tags.push(if int_type {
                Tag::new(id(FileTag::Filetype), TagValue::U32(t.id()))
            } else {
                Tag::new(id(FileTag::Filetype), TagValue::String(t.as_str().into()))
            });
        }
        tags.extend(ed2k_codec::tag::media_ed2k_tags(&f.media));
        w.u32(tags.len() as u32);
        for t in &tags {
            let ok = if new_tags {
                t.write_ed2k(&mut w, enc)
            } else {
                t.write_kad(&mut w)
            };
            ok.expect("offer tags are writable");
        }
        count += 1;
    }
    let mut bytes = w.into_bytes();
    bytes[..4].copy_from_slice(&count.to_le_bytes());
    let mut p = edonkey(Opcode::OfferFiles, bytes);
    if compression {
        p.pack();
    }
    p
}

/// `OP_OFFERFILES` with no files.
pub fn offer_no_files() -> Packet {
    edonkey(Opcode::OfferFiles, 0u32.to_le_bytes().to_vec())
}

/// A source from `OP_FOUNDSOURCES(_OBFU)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    /// The client's ID: a HighID is its IP ([`id_to_ip`]).
    pub id: u32,
    pub port: u16,
    /// `_OBFU` only: bit 0 supported, 1 requested, 2 required, 7 a user hash follows.
    pub crypt_options: Option<u8>,
    pub user_hash: Option<Md4Hash>,
    /// A sentinel record's (`id` 0xFFFFFFFF) IPv6 address, last in it.
    pub ipv6: Option<Ipv6Addr>,
}

/// `id` of a source record that carries an IPv6 address instead
/// (`IPv6_Server_Sources.md`).
pub const IPV6_SENTINEL: u32 = 0xFFFF_FFFF;

/// `OP_IDCHANGE`, whichever fields the server sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdChange {
    pub id: u32,
    /// `SRV_TCPFLG_*`
    pub tcp_flags: u32,
    pub aux_port: Option<u32>,
    /// Our IP as the server sees it (ignored when LowID-shaped).
    pub reported_ip: Option<u32>,
    pub obfuscation_port: Option<u32>,
    /// 24 bytes: Lugdunum's answer to the NAT callback opt-in, our TCP port
    /// as the server sees it.
    pub your_port: Option<u32>,
}

/// Everything a server can send, parsed.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerPacket {
    /// `OP_SERVERMESSAGE`, split into lines.
    Message(Vec<String>),
    IdChange(IdChange),
    SearchResults {
        results: Vec<SearchResult>,
        more: Option<bool>,
    },
    FoundSources {
        hash: Md4Hash,
        sources: Vec<Source>,
    },
    Status {
        users: u32,
        files: u32,
    },
    Ident {
        hash: Md4Hash,
        ip: u32,
        port: u16,
        name: Option<String>,
        description: Option<String>,
        tags: Vec<Tag>,
        /// Read to its last byte (else no advertisement is taken from it).
        whole: bool,
    },
    ServerList(Vec<SocketAddrV4>),
    /// `OP_CALLBACKREQUESTED`: a LowID wants us to connect to it.
    CallbackRequested {
        ip: Ipv4Addr,
        port: u16,
        crypt_options: Option<u8>,
        user_hash: Option<Md4Hash>,
    },
    /// `OP_CALLBACK_FAIL`: empty, or naming the LowID it refuses and why.
    CallbackFail(Option<(u32, u8)>),
    /// `OP_LOWID_HOLEPUNCH_INFO`: the endpoint of a LowID to punch.
    HolePunchInfo(HolePunchInfo),
    /// `OP_NAT_CALLBACKREQUESTED`: a LowID of our server asked the NAT
    /// callback; its endpoint to punch and dial.
    NatCallbackRequested(NatCallbackForward),
    /// `OP_LOWID_HOLEPUNCH_FAIL`: the punch to this LowID will not happen.
    HolePunchFail {
        target: u32,
        reason: u8,
    },
    /// `OP_IPV6_CALLBACKREQUESTED`: dial this IPv6 peer.
    Ipv6CallbackRequested {
        ip: Ipv6Addr,
        port: u16,
        crypt_options: Option<u8>,
        user_hash: Option<Md4Hash>,
    },
    Reject,
    /// Anything else (logged and ignored by aMule).
    Other(Packet),
}

/// A packet the server sent that is malformed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("bad {what} from server: {why}")]
pub struct BadPacket {
    pub what: &'static str,
    pub why: String,
}

fn bad(what: &'static str) -> impl Fn(ed2k_codec::Error) -> BadPacket {
    move |e| BadPacket {
        what,
        why: e.to_string(),
    }
}

/// Parse a packet from a server, unpacking it first if it is packed.
/// `OP_IPV6_UPDATE`: our IPv6 address for the server, `None` (all zeros)
/// to withdraw it.
pub fn ipv6_update(addr: Option<Ipv6Addr>) -> Packet {
    edonkey(
        Opcode::Ipv6Update,
        addr.unwrap_or(Ipv6Addr::UNSPECIFIED).octets().to_vec(),
    )
}

/// `OP_IPV6_CALLBACK_REQUEST`: have the LowID `target` dial our IPv6.
pub fn ipv6_callback_request(target: u32) -> Packet {
    edonkey(Opcode::Ipv6CallbackRequest, target.to_le_bytes().to_vec())
}

/// `OP_IPV6_CALLBACK_OPTIN`: we take IPv6 callbacks this session.
pub fn ipv6_callback_optin() -> Packet {
    edonkey(Opcode::Ipv6CallbackOptin, Vec::new())
}

/// What an `OP_SERVERIDENT` tells of IPv6: `ST_IPV6_STATUS` (the probe's
/// verdict), `ST_IPV6` (the server's own address, a global unicast one
/// only), `ST_IPV6_CALLBACK` bit 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdentIpv6 {
    pub status: Option<u8>,
    pub server_ipv6: Option<Ipv6Addr>,
    pub callback: bool,
}

/// [`IdentIpv6`] from an ident's tags.
pub fn ident_ipv6(tags: &[Tag]) -> IdentIpv6 {
    use ed2k_types::tags::ServerTag;
    let mut out = IdentIpv6::default();
    for t in tags {
        if t.name.is_id(ServerTag::Ipv6Status as u8) {
            out.status = t.as_int().map(|v| v as u8);
        } else if t.name.is_id(ServerTag::Ipv6Callback as u8) {
            out.callback = t.as_int().is_some_and(|v| v & 1 != 0);
        } else if t.name.is_id(ServerTag::Ipv6 as u8) {
            if let TagValue::Hash(h) = &t.value {
                let a = Ipv6Addr::from(h.0);
                // A global unicast address only (2000::/3).
                if a.segments()[0] & 0xE000 == 0x2000 {
                    out.server_ipv6 = Some(a);
                }
            }
        }
    }
    out
}

/// `OP_LOWID_HOLEPUNCH_INFO` (`NatServerHolePunch::Info`): the peer's
/// endpoint, from 25 bytes; later fields when the frame is long enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HolePunchInfo {
    pub peer_ip: Ipv4Addr,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub user_hash: Md4Hash,
    /// Opaque: decoding it authorises nothing.
    pub role: u8,
    /// 29 bytes on (0.9.84+): the server ID of the peer described; one of
    /// our own requests' targets makes us the requester.
    pub peer_id: Option<u32>,
    /// 30 bytes on: the peer's crypt options, `(CT_SERVER_FLAGS >> 9) & 7`.
    pub peer_crypt: Option<u8>,
    /// 36 bytes on (0.9.88+): our own UDP endpoint as the server saw it.
    pub own_udp: Option<SocketAddrV4>,
    /// 54 bytes: the peer's IPv6 UDP endpoint (a global unicast address
    /// and a nonzero port).
    pub peer_udp6: Option<std::net::SocketAddrV6>,
}

impl HolePunchInfo {
    /// `ParseInfo`: `None` under 25 bytes.
    pub fn parse(d: &[u8]) -> Option<HolePunchInfo> {
        if d.len() < 25 {
            return None;
        }
        let le16 = |i: usize| u16::from_le_bytes([d[i], d[i + 1]]);
        let le32 = |i: usize| u32::from_le_bytes(d[i..i + 4].try_into().unwrap());
        let ip4 = |i: usize| Ipv4Addr::new(d[i], d[i + 1], d[i + 2], d[i + 3]);
        let peer_udp6 = (d.len() >= 54)
            .then(|| {
                let a = Ipv6Addr::from(<[u8; 16]>::try_from(&d[36..52]).unwrap());
                let port = le16(52);
                (a.segments()[0] & 0xE000 == 0x2000 && port != 0)
                    .then(|| std::net::SocketAddrV6::new(a, port, 0, 0))
            })
            .flatten();
        Some(HolePunchInfo {
            peer_ip: ip4(0),
            tcp_port: le16(4),
            udp_port: le16(6),
            user_hash: Md4Hash(d[8..24].try_into().unwrap()),
            role: d[24],
            peer_id: (d.len() >= 29).then(|| le32(25)),
            peer_crypt: (d.len() >= 30).then(|| d[29]),
            own_udp: (d.len() >= 36).then(|| SocketAddrV4::new(ip4(30), le16(34))),
            peer_udp6,
        })
    }

    /// The peer's IPv4 UDP endpoint, when there is one.
    pub fn peer_udp(&self) -> Option<SocketAddrV4> {
        (!self.peer_ip.is_unspecified() && self.udp_port != 0)
            .then(|| SocketAddrV4::new(self.peer_ip, self.udp_port))
    }
}

/// A forwarded NAT callback (`OP_NAT_CALLBACKREQUESTED` over TCP,
/// `OP_NAT_CALLBACKREQUESTED_UDP` over UDP): `<IP 4><UDP port 2><requester
/// ID 4>[<crypt 1><user hash 16>]`, the endpoint the server saw the
/// requester's request come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatCallbackForward {
    pub ip: Ipv4Addr,
    pub udp_port: u16,
    /// A routing hint: 0 forbids a reverse callback.
    pub requester_id: u32,
    /// The requester's crypt options, `(CT_SERVER_FLAGS >> 9) & 7`.
    pub crypt: Option<u8>,
    /// The identity the requester claimed; its hello decides.
    pub user_hash: Option<Md4Hash>,
}

impl NatCallbackForward {
    /// `None` under 10 bytes.
    pub fn parse(d: &[u8]) -> Option<NatCallbackForward> {
        if d.len() < 10 {
            return None;
        }
        let full = d.len() >= 27;
        Some(NatCallbackForward {
            ip: Ipv4Addr::new(d[0], d[1], d[2], d[3]),
            udp_port: u16::from_le_bytes([d[4], d[5]]),
            requester_id: u32::from_le_bytes(d[6..10].try_into().unwrap()),
            crypt: full.then(|| d[10]),
            user_hash: full
                .then(|| Md4Hash(d[11..27].try_into().unwrap()))
                .filter(|h| h.0 != [0; 16]),
        })
    }

    /// The endpoint to punch and dial, when usable.
    pub fn endpoint(&self) -> Option<SocketAddrV4> {
        (!self.ip.is_unspecified() && self.udp_port != 0)
            .then(|| SocketAddrV4::new(self.ip, self.udp_port))
    }
}

/// `OP_NAT_CALLBACKREQUEST` for the server's UDP port: `<target ID 4>
/// <requester ID 4>`, ours as the requester (or the requester's, for a
/// reverse callback).
pub fn nat_callback_request(target: u32, requester: u32) -> Vec<u8> {
    let mut d = vec![
        Protocol::Edonkey as u8,
        ed2k_types::ed2k::server_udp::Opcode::NatCallbackRequest as u8,
    ];
    d.extend_from_slice(&target.to_le_bytes());
    d.extend_from_slice(&requester.to_le_bytes());
    d
}

/// `OP_LOWID_HOLEPUNCH_REQUEST`: ask for a punch to the LowID `target`,
/// naming our UDP port.
pub fn lowid_holepunch_request(target: u32, our_udp_port: u16) -> Packet {
    let mut p = target.to_le_bytes().to_vec();
    p.extend_from_slice(&our_udp_port.to_le_bytes());
    edonkey(Opcode::LowIdHolePunchRequest, p)
}

/// `kKeepaliveProofSize`: hash, counter, mac.
pub const KEEPALIVE_PROOF_SIZE: usize = 36;

/// `OP_NATT_KEEPALIVE`, a server UDP datagram from the client UDP socket:
/// our user hash alone (the server takes it only from the session's
/// address), or with the session's `ST_NATT_TOKEN` and `ST_NATT_PROOF`
/// the proof `<user hash 16><counter u32 LE><mac 16>`, the mac the first 16
/// bytes of HMAC-SHA256 keyed with the token over the hash and counter
/// (`BuildKeepaliveProof`). The token never goes on UDP.
pub fn natt_keepalive(user_hash: Md4Hash, proof: Option<(&[u8; 16], u32)>) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut d = vec![
        Protocol::Edonkey as u8,
        ed2k_types::ed2k::server_udp::Opcode::NattKeepalive as u8,
    ];
    d.extend_from_slice(&user_hash.0);
    if let Some((token, counter)) = proof {
        d.extend_from_slice(&counter.to_le_bytes());
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(token).expect("any key length");
        mac.update(&d[2..]);
        d.extend_from_slice(&mac.finalize().into_bytes()[..16]);
    }
    d
}

/// `CT_MOD_IP_V6` for `OP_LOGINREQUEST`: the address we advertise, as the
/// hello carries it.
pub fn login_ipv6_tag(addr: Ipv6Addr) -> Tag {
    Tag::new(
        ed2k_codec::TagName::Id(ed2k_types::tags::ClientTag::ModIpV6 as u8),
        TagValue::Hash(Md4Hash(addr.octets())),
    )
}

pub fn parse(packet: Packet) -> Result<ServerPacket, BadPacket> {
    parse_with(packet, false)
}

/// [`parse`], with `ipv6_sentinel` on once this session advertised an
/// IPv6 address (`IsIPv6SentinelParsingOn`): a source record with id
/// 0xFFFFFFFF then carries an IPv6 address after its other fields.
pub fn parse_with(mut packet: Packet, ipv6_sentinel: bool) -> Result<ServerPacket, BadPacket> {
    // Unpacking makes it an eMule packet, but CServerSocket handles it as
    // a server packet all the same.
    let packed = packet.protocol == Protocol::Packed as u8;
    if packed {
        packet.unpack(SERVER_UNPACK_LIMIT).map_err(|e| BadPacket {
            what: "packed packet",
            why: e.to_string(),
        })?;
    }
    if !packed && packet.protocol != Protocol::Edonkey as u8 {
        return Ok(ServerPacket::Other(packet));
    }
    let Ok(op) = Opcode::try_from(packet.opcode) else {
        return Ok(ServerPacket::Other(packet));
    };
    let p = &packet.payload;
    let mut r = Reader::new(p);
    Ok(match op {
        Opcode::ServerMessage => {
            // Two bytes are an empty message (a zero length, no text),
            // as ed2k-server sends for each empty welcome line: only one
            // shorter than its length field is bad (aMule-org #2909).
            if p.len() < 2 {
                return Err(BadPacket {
                    what: "server message",
                    why: "too short".into(),
                });
            }
            // aMule ignores the length field and takes the rest, up to a NUL.
            let text = &p[2..];
            let text = text.split(|&b| b == 0).next().unwrap_or_default();
            let lines = String::from_utf8_lossy(text)
                .split(['\r', '\n'])
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect();
            ServerPacket::Message(lines)
        }
        Opcode::IdChange => {
            let e = bad("ID change");
            let mut c = IdChange {
                id: r.u32().map_err(&e)?,
                ..Default::default()
            };
            if p.len() >= 8 {
                c.tcp_flags = r.u32().map_err(&e)?;
            }
            if p.len() >= 12 {
                c.aux_port = Some(r.u32().map_err(&e)?);
            }
            // Our IP from 16 bytes on, as eMule reads it: Lugdunum servers
            // and eNode-go send no obfuscation port (aMule-org #2573).
            if p.len() >= 16 {
                let ip = r.u32().map_err(&e)?;
                // An address, not an ID: one ending in .0 reads as a
                // LowID but is ours (aMule-org #2870); 0 is none.
                c.reported_ip = (ip != 0).then_some(ip);
            }
            if p.len() >= 20 {
                c.obfuscation_port = Some(r.u32().map_err(&e)?);
            }
            if p.len() >= 24 {
                c.your_port = Some(r.u32().map_err(&e)?);
            }
            ServerPacket::IdChange(c)
        }
        Opcode::SearchResult => {
            let (results, more) = parse_search_answer(p).map_err(|e| BadPacket {
                what: "search result",
                why: e.to_string(),
            })?;
            ServerPacket::SearchResults { results, more }
        }
        Opcode::FoundSources | Opcode::FoundSourcesObfu => {
            let e = bad("found sources");
            let obfu = op == Opcode::FoundSourcesObfu;
            let hash = r.hash().map_err(&e)?;
            let count = r.u8().map_err(&e)?;
            let mut sources = Vec::with_capacity(count.into());
            for _ in 0..count {
                let id = r.u32().map_err(&e)?;
                let port = r.u16().map_err(&e)?;
                let (mut crypt_options, mut user_hash) = (None, None);
                if obfu {
                    let c = r.u8().map_err(&e)?;
                    crypt_options = Some(c);
                    if c & 0x80 != 0 {
                        user_hash = Some(r.hash().map_err(&e)?);
                    }
                }
                let ipv6 = (ipv6_sentinel && id == IPV6_SENTINEL)
                    .then(|| r.array::<16>().map(Ipv6Addr::from))
                    .transpose()
                    .map_err(&e)?;
                sources.push(Source {
                    id,
                    port,
                    crypt_options,
                    user_hash,
                    ipv6,
                });
            }
            ServerPacket::FoundSources { hash, sources }
        }
        Opcode::ServerStatus => {
            let e = bad("server status");
            ServerPacket::Status {
                users: r.u32().map_err(&e)?,
                files: r.u32().map_err(&e)?,
            }
        }
        Opcode::ServerIdent => {
            let e = bad("server ident");
            // "Unknown server info received! - too short"
            if p.len() < 38 {
                return Err(BadPacket {
                    what: "server ident",
                    why: "too short".into(),
                });
            }
            let hash = r.hash().map_err(&e)?;
            let ip = r.u32().map_err(&e)?;
            let port = r.u16().map_err(&e)?;
            let count = r.u32().map_err(&e)?;
            let (mut name, mut description, mut tags) = (None, None, Vec::new());
            for _ in 0..count {
                let t = Tag::read_ed2k(&mut r, true, false).map_err(|x| BadPacket {
                    what: "server ident",
                    why: x.to_string(),
                })?;
                if t.name.is_id(ServerTag::ServerName as u8) {
                    name = t.as_str().map(str::to_owned);
                } else if t.name.is_id(ServerTag::Description as u8) {
                    description = t.as_str().map(str::to_owned);
                }
                tags.push(t);
            }
            ServerPacket::Ident {
                hash,
                ip,
                port,
                name,
                description,
                tags,
                whole: r.is_eof(),
            }
        }
        Opcode::ServerList => {
            let e = bad("server list");
            let mut count = r.u8().map_err(&e)? as usize;
            if count * 6 + 1 > p.len() {
                count = 0;
            }
            let mut list = Vec::with_capacity(count);
            for _ in 0..count {
                let ip = r.array::<4>().map_err(&e)?;
                let port = r.u16().map_err(&e)?;
                list.push(SocketAddrV4::new(Ipv4Addr::from(ip), port));
            }
            ServerPacket::ServerList(list)
        }
        Opcode::CallbackRequested => {
            let e = bad("callback request");
            let ip = Ipv4Addr::from(r.array::<4>().map_err(&e)?);
            let port = r.u16().map_err(&e)?;
            let (mut crypt_options, mut user_hash) = (None, None);
            if r.remaining() >= 1 {
                let c = r.u8().map_err(&e)?;
                crypt_options = Some(c);
                if r.remaining() >= 16 {
                    user_hash = Some(r.hash().map_err(&e)?);
                }
            }
            ServerPacket::CallbackRequested {
                ip,
                port,
                crypt_options,
                user_hash,
            }
        }
        Opcode::LowIdHolePunchInfo => {
            ServerPacket::HolePunchInfo(HolePunchInfo::parse(p).ok_or_else(|| BadPacket {
                what: "hole punch info",
                why: format!("{} bytes", p.len()),
            })?)
        }
        Opcode::NatCallbackRequested => {
            ServerPacket::NatCallbackRequested(NatCallbackForward::parse(p).ok_or_else(|| {
                BadPacket {
                    what: "NAT callback",
                    why: format!("{} bytes", p.len()),
                }
            })?)
        }
        Opcode::LowIdHolePunchFail if p.len() >= 5 => ServerPacket::HolePunchFail {
            target: u32::from_le_bytes(p[0..4].try_into().unwrap()),
            reason: p[4],
        },
        Opcode::CallbackFail => ServerPacket::CallbackFail(
            (p.len() >= 5).then(|| (u32::from_le_bytes(p[0..4].try_into().unwrap()), p[4])),
        ),
        Opcode::Ipv6CallbackRequested => {
            let e = bad("IPv6 callback request");
            let ip = Ipv6Addr::from(r.array::<16>().map_err(&e)?);
            let port = r.u16().map_err(&e)?;
            let (mut crypt_options, mut user_hash) = (None, None);
            if r.remaining() >= 17 {
                crypt_options = Some(r.u8().map_err(&e)?);
                user_hash = Some(r.hash().map_err(&e)?);
            }
            ServerPacket::Ipv6CallbackRequested {
                ip,
                port,
                crypt_options,
                user_hash,
            }
        }
        Opcode::Reject => ServerPacket::Reject,
        _ => ServerPacket::Other(packet),
    })
}
