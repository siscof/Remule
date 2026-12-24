// SPDX-License-Identifier: GPL-2.0-or-later
//! Client-to-client TCP packets (`CClientTCPSocket::ProcessPacket`,
//! `ProcessExtPacket`; the senders in `DownloadClient.cpp`,
//! `UploadClient.cpp` and `UploadPacketBuilder.cpp`).
//!
//! A download goes: hello, file request (`OP_REQUESTFILENAME` and
//! `OP_SETREQFILEID`, or both inside one `OP_MULTIPACKET`), the hash set if
//! the file has several parts, `OP_STARTUPLOADREQ`, then queue ranks until
//! `OP_ACCEPTUPLOADREQ`, then `OP_REQUESTPARTS` and the data blocks.
//!
//! Byte ranges are half-open (`start..end`) everywhere, as on the wire.
//! aMule keeps inclusive ends internally.

use std::ops::Range;

use ed2k_codec::packet::CLIENT_UNPACK_LIMIT;
use ed2k_codec::{LenField, Packet, Reader, StrEncoding, Writer};
use ed2k_types::ed2k::client_tcp::{Extended, Standard};
use ed2k_types::ed2k::SOURCEEXCHANGE2_VERSION;
use ed2k_types::{AichHash, Md4Hash, Protocol};

use crate::hello::{Hello, MuleInfo};
use crate::part_status::PartStatus;
use crate::secident::Need;

/// A malformed packet from a peer. aMule drops the connection for these.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("bad {what} from peer: {why}")]
pub struct BadPacket {
    pub what: &'static str,
    pub why: String,
}

impl BadPacket {
    pub fn new(what: &'static str, why: impl Into<String>) -> Self {
        BadPacket {
            what,
            why: why.into(),
        }
    }

    pub(crate) fn io(what: &'static str) -> impl Fn(ed2k_codec::Error) -> BadPacket {
        move |e| BadPacket::new(what, e.to_string())
    }

    pub(crate) fn tag(what: &'static str) -> impl Fn(ed2k_codec::TagError) -> BadPacket {
        move |e| BadPacket::new(what, e.to_string())
    }
}

/// What the parser needs to know about the peer, from its hello.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParseContext {
    /// Strings are UTF-8 (`GetUnicodeSupport`); otherwise Latin-1.
    pub unicode: bool,
    /// `m_byExtendedRequestsVer`: whether file requests carry the
    /// requester's part status (1) and complete-source count (2).
    pub extended_requests_version: u8,
}

/// The extended part of a file request (`ProcessExtendedInfo`): what the
/// requester has of the file.
///
/// A requester downloading the file sends its bitmap. A wire count of 0,
/// read as [`PartStatus::Complete`], is taken by aMule as "no parts" here,
/// and is then not followed by the complete-source count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRequestExt {
    pub parts: PartStatus,
    /// Extended requests version 2: how many complete sources the
    /// requester knows.
    pub complete_sources: Option<u16>,
}

impl FileRequestExt {
    fn write(&self, w: &mut Writer) {
        self.parts.write(w);
        if let Some(n) = self.complete_sources {
            w.u16(n);
        }
    }

    fn read(r: &mut Reader<'_>, version: u8) -> Result<Option<Self>, ed2k_codec::Error> {
        if version == 0 {
            return Ok(None);
        }
        let parts = PartStatus::read(r)?;
        // Version 2: the complete sources follow the parts, also after a
        // count of 0, as eMule reads them (aMule-org #3019: they were
        // taken for what follows); a packet that ends after the 0 is let
        // be, as before.
        let complete_sources = if version > 1 && (parts != PartStatus::Complete || !r.is_eof()) {
            Some(r.u16()?)
        } else {
            None
        };
        Ok(Some(FileRequestExt {
            parts,
            complete_sources,
        }))
    }
}

/// `OP_SENDINGPART(_I64)`: plain file data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub hash: Md4Hash,
    /// Where `data` goes in the file.
    pub start: u64,
    pub data: Vec<u8>,
}

impl Block {
    pub fn range(&self) -> Range<u64> {
        self.start..self.start + self.data.len() as u64
    }
}

/// `OP_COMPRESSEDPART(_I64)`: a piece of one zlib stream that inflates to
/// a requested block. Every piece of the stream repeats the block's start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedBlock {
    pub hash: Md4Hash,
    /// The start of the block the stream inflates to.
    pub start: u64,
    /// The size of the whole compressed stream.
    pub packed_size: u32,
    /// This piece of it.
    pub data: Vec<u8>,
}

/// A request inside `OP_MULTIPACKET(_EXT)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultiRequest {
    /// `OP_REQUESTFILENAME`
    FileName(Option<FileRequestExt>),
    /// `OP_SETREQFILEID`: asks for the file status.
    FileStatus,
    /// `OP_REQUESTSOURCES`
    Sources,
    /// `OP_REQUESTSOURCES2`
    Sources2 { version: u8, options: u16 },
    /// `OP_AICHFILEHASHREQ`
    AichFileHash,
    /// An opcode aMule does not know. aMule skips the byte and reads on, so
    /// what follows is guesswork.
    Unknown(u8),
}

/// An answer inside `OP_MULTIPACKETANSWER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultiAnswer {
    /// `OP_REQFILENAMEANSWER`
    FileName(String),
    /// `OP_FILESTATUS`
    FileStatus(PartStatus),
    /// `OP_AICHFILEHASHANS`
    AichFileHash(AichHash),
    /// As for [`MultiRequest::Unknown`].
    Unknown(u8),
}

/// Everything a peer can send that this crate understands, parsed.
#[derive(Debug, Clone, PartialEq)]
pub enum PeerPacket {
    Hello(Hello),
    HelloAnswer(Hello),
    MuleInfo {
        info: MuleInfo,
        answer: bool,
    },
    /// `OP_REQUESTFILENAME`
    RequestFileName {
        hash: Md4Hash,
        ext: Option<FileRequestExt>,
    },
    /// `OP_REQFILENAMEANSWER`: the peer has the file, under this name.
    FileName {
        hash: Md4Hash,
        name: String,
    },
    /// `OP_SETREQFILEID`: asks for the file status.
    SetReqFileId(Md4Hash),
    /// `OP_FILESTATUS`
    FileStatus {
        hash: Md4Hash,
        parts: PartStatus,
    },
    /// `OP_FILEREQANSNOFIL`: the peer does not have the file.
    NoSuchFile(Md4Hash),
    /// `OP_HASHSETREQUEST`
    HashSetRequest(Md4Hash),
    /// `OP_HASHSETANSWER`: the part hashes.
    HashSetAnswer {
        hash: Md4Hash,
        parts: Vec<Md4Hash>,
    },
    /// `OP_STARTUPLOADREQ`: put me in your upload queue for this file.
    StartUploadReq(Md4Hash),
    /// `OP_ACCEPTUPLOADREQ`: you have an upload slot.
    AcceptUploadReq,
    /// `OP_QUEUERANK` (eDonkey)
    QueueRank(u32),
    /// `OP_QUEUERANKING` (eMule)
    QueueRanking(u16),
    /// `OP_REQUESTPARTS(_I64)`: up to three ranges; empty slots dropped.
    RequestParts {
        hash: Md4Hash,
        ranges: Vec<Range<u64>>,
    },
    SendingPart(Block),
    CompressedPart(CompressedBlock),
    /// `OP_CANCELTRANSFER`: the downloader gives up its slot.
    CancelTransfer,
    /// `OP_OUTOFPARTREQS`: the uploader ends the session.
    OutOfPartReqs,
    /// `OP_END_OF_DOWNLOAD`
    EndOfDownload(Md4Hash),
    /// `OP_MULTIPACKET` (`size: None`) or `OP_MULTIPACKET_EXT`.
    MultiPacket {
        hash: Md4Hash,
        size: Option<u64>,
        requests: Vec<MultiRequest>,
    },
    MultiPacketAnswer {
        hash: Md4Hash,
        answers: Vec<MultiAnswer>,
    },
    /// `OP_AICHFILEHASHREQ`
    AichFileHashReq(Md4Hash),
    /// `OP_AICHFILEHASHANS`
    AichFileHashAns {
        hash: Md4Hash,
        aich: AichHash,
    },
    /// `OP_REQUESTSOURCES`: send me other sources of this file (SX1).
    RequestSources(Md4Hash),
    /// `OP_REQUESTSOURCES2`
    RequestSources2 {
        version: u8,
        options: u16,
        hash: Md4Hash,
    },
    /// `OP_ANSWERSOURCES`: the body is read with
    /// [`sources::parse_answer`](crate::sources::parse_answer), which
    /// needs the peer's SX1 version.
    AnswerSources {
        hash: Md4Hash,
        body: Vec<u8>,
    },
    /// `OP_ANSWERSOURCES2`
    AnswerSources2 {
        version: u8,
        hash: Md4Hash,
        body: Vec<u8>,
    },
    /// `OP_SECIDENTSTATE`
    SecIdentState {
        need: Need,
        challenge: u32,
    },
    /// `OP_PUBLICKEY`
    PublicKey(Vec<u8>),
    /// `OP_SIGNATURE`; `ip_kind` follows the signature in v2.
    Signature {
        signature: Vec<u8>,
        ip_kind: Option<u8>,
    },
    /// `OP_AICHREQUEST`: recovery data for a part, under this root.
    AichRequest {
        hash: Md4Hash,
        part: u16,
        root: AichHash,
    },
    /// `OP_AICHANSWER`; `None` when the peer could not answer (a packet of
    /// at most 16 bytes).
    AichAnswer(Option<AichRecovery>),
    /// `OP_BUDDYPING`: a firewalled client keeps its Kad buddy link alive.
    BuddyPing,
    /// `OP_BUDDYPONG`
    BuddyPong,
    /// `OP_CALLBACK`, from our buddy: someone wants us to connect to it.
    Callback(BuddyCallback),
    /// `OP_REASKCALLBACKTCP`, from our buddy: a UDP reask for us that it
    /// passes on, with the asker's address (to answer over UDP).
    /// `<IP 4 (network order)><UDP port 2>` then the `OP_REASKFILEPING`
    /// payload.
    ReaskCallbackTcp {
        from: std::net::SocketAddrV4,
        ping: Vec<u8>,
    },
    /// `OP_PUBLICIP_REQ`: the peer asks which IP it connects from.
    PublicIpReq,
    /// `OP_PUBLICIP_ANSWER`: the IP the peer sees us at; `None` when the
    /// answer is not four bytes (`ProcessPublicIPAnswer` takes nothing).
    PublicIpAnswer(Option<std::net::Ipv4Addr>),
    /// `OP_CHANGE_CLIENT_IP` (eMuleAI): the peer's new public IPv6, in
    /// network order; `None` when the payload is not 16 bytes.
    ChangeClientIp(Option<std::net::Ipv6Addr>),
    /// Anything else, for the caller to handle or ignore.
    Other(Packet),
}

/// What an `OP_CALLBACK` carries (`BuildBuddyCallback`):
/// `<buddy ID 16><file hash 16><IP 4><TCP port 2>`, the ID and the hash
/// written as Kad writes a 128-bit number (`WriteUInt128`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuddyCallback {
    /// The buddy ID (in aMule's byte order or eMule's: compare both).
    pub buddy_id: ed2k_types::UInt128,
    /// The file (`ToByteArray` of the number).
    pub file: Md4Hash,
    /// The requester, to connect to.
    pub ip: std::net::Ipv4Addr,
    pub tcp_port: u16,
    /// Its connect options and user hash, from a buddy that relays them
    /// (aMule-org #2952): 17 bytes after the 38.
    pub requester: Option<ed2k_types::kad::CallbackRequester>,
    /// `<type 1><length 1><value>` elements after them, at most
    /// [`CALLBACK_TAIL_MAX`] bytes, copied unread.
    pub tail: Vec<u8>,
}

/// The most an `OP_CALLBACK`'s tail holds; a longer one is dropped and the
/// fields still relayed (aMule-org #2952).
pub const CALLBACK_TAIL_MAX: usize = 256;

/// The recovery data in an `OP_AICHANSWER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AichRecovery {
    pub hash: Md4Hash,
    pub part: u16,
    pub root: AichHash,
    /// Read with `AichTree::read_recovery_data` (ed2k-hash).
    pub data: Vec<u8>,
}

fn edonkey(op: Standard, payload: Vec<u8>) -> Packet {
    Packet::new(Protocol::Edonkey, op, payload)
}

fn emule(op: Extended, payload: Vec<u8>) -> Packet {
    Packet::new(Protocol::Emule, op, payload)
}

/// `OP_CHANGE_CLIENT_IP`: our new public IPv6, to a peer that said hello
/// with one (eMuleAI, aMule-org #1901).
pub fn change_client_ip(ip: std::net::Ipv6Addr) -> Packet {
    edonkey(Standard::ChangeClientIp, ip.octets().to_vec())
}

/// `OP_REASKCALLBACKTCP` (the buddy passing on a reask it got over UDP).
pub fn reask_callback_tcp(from: std::net::SocketAddrV4, ping: &[u8]) -> Packet {
    let mut p = Vec::with_capacity(6 + ping.len());
    p.extend_from_slice(&from.ip().octets());
    p.extend_from_slice(&from.port().to_le_bytes());
    p.extend_from_slice(ping);
    emule(Extended::ReaskCallbackTcp, p)
}

/// `OP_FWCHECKUDPREQ` (Kad version 6 and up): test our UDP ports, send
/// `KADEMLIA2_FIREWALLUDP` to them. `<internal Kad port 2><external Kad
/// port 2><our verify key for you 4>`
pub fn fw_check_udp_req(internal: u16, external: u16, key: u32) -> Packet {
    let mut p = Vec::with_capacity(8);
    p.extend_from_slice(&internal.to_le_bytes());
    p.extend_from_slice(&external.to_le_bytes());
    p.extend_from_slice(&key.to_le_bytes());
    emule(Extended::FwCheckUdpReq, p)
}

/// The ports and key of an `OP_FWCHECKUDPREQ`, if `p` is one.
pub fn parse_fw_check_udp_req(p: &Packet) -> Option<(u16, u16, u32)> {
    if p.protocol != Protocol::Emule as u8 || p.opcode != u8::from(Extended::FwCheckUdpReq) {
        return None;
    }
    let b = p.payload.get(..8)?;
    Some((
        u16::from_le_bytes([b[0], b[1]]),
        u16::from_le_bytes([b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
    ))
}

/// `OP_BUDDYPING`
pub fn buddy_ping() -> Packet {
    emule(Extended::BuddyPing, Vec::new())
}

/// `OP_PUBLICIP_REQ`
pub fn public_ip_req() -> Packet {
    emule(Extended::PublicIpReq, Vec::new())
}

/// `OP_PUBLICIP_ANSWER`: the IP we see the peer at, its octets in order.
pub fn public_ip_answer(ip: std::net::Ipv4Addr) -> Packet {
    emule(Extended::PublicIpAnswer, ip.octets().to_vec())
}

/// `OP_BUDDYPONG`
pub fn buddy_pong() -> Packet {
    emule(Extended::BuddyPong, Vec::new())
}

/// `OP_CALLBACK`. The IP is written as Kad writes it (`WriteUInt32` of the
/// IP as a number, first octet highest).
pub fn callback(c: &BuddyCallback) -> Packet {
    let mut p = Vec::with_capacity(38);
    p.extend_from_slice(&c.buddy_id.to_wire_bytes());
    p.extend_from_slice(&ed2k_types::UInt128::from_be_bytes(c.file.0).to_wire_bytes());
    p.extend_from_slice(&u32::from(c.ip).to_le_bytes());
    p.extend_from_slice(&c.tcp_port.to_le_bytes());
    if let Some(r) = c.requester {
        p.push(r.connect_options);
        p.extend_from_slice(&r.user_hash.0);
        if c.tail.len() <= CALLBACK_TAIL_MAX {
            p.extend_from_slice(&c.tail);
        }
    }
    emule(Extended::Callback, p)
}

fn hash_only(op: Standard, hash: Md4Hash) -> Packet {
    edonkey(op, hash.0.to_vec())
}

fn encoding(unicode: bool) -> StrEncoding {
    if unicode {
        StrEncoding::Utf8
    } else {
        StrEncoding::Latin1
    }
}

fn read_aich(r: &mut Reader<'_>) -> Result<AichHash, ed2k_codec::Error> {
    Ok(AichHash(r.array()?))
}

const U32_MAX: u64 = u32::MAX as u64;

// ------------------------------------------------------------- builders ---

/// `OP_REQUESTFILENAME`, with the extended part when the peer's extended
/// requests version is above 0.
pub fn request_file_name(hash: Md4Hash, ext: Option<&FileRequestExt>) -> Packet {
    let mut w = Writer::new();
    w.hash(hash);
    if let Some(e) = ext {
        e.write(&mut w);
    }
    edonkey(Standard::RequestFilename, w.into_bytes())
}

/// `OP_REQFILENAMEANSWER`, the name in UTF-8 for a Unicode peer.
pub fn file_name(hash: Md4Hash, name: &str, unicode: bool) -> Packet {
    let mut w = Writer::new();
    w.hash(hash).string(name, encoding(unicode), LenField::U16);
    edonkey(Standard::ReqFilenameAnswer, w.into_bytes())
}

/// `OP_FILEDESC` (`SendCommentInfo`): a rating and a comment, cut to
/// `MAXFILECOMMENTLEN` (50) characters, with a 32-bit length.
pub fn file_desc(rating: u8, comment: &str, unicode: bool) -> Packet {
    let comment: String = comment.chars().take(50).collect();
    let mut w = Writer::new();
    w.u8(rating)
        .string(&comment, encoding(unicode), LenField::U32);
    emule(Extended::FileDesc, w.into_bytes())
}

/// `OP_SETREQFILEID`
pub fn set_req_file_id(hash: Md4Hash) -> Packet {
    hash_only(Standard::SetReqFileId, hash)
}

/// `OP_FILESTATUS`
pub fn file_status(hash: Md4Hash, parts: &PartStatus) -> Packet {
    let mut w = Writer::new();
    w.hash(hash);
    parts.write(&mut w);
    edonkey(Standard::FileStatus, w.into_bytes())
}

/// `OP_FILEREQANSNOFIL`
pub fn no_such_file(hash: Md4Hash) -> Packet {
    hash_only(Standard::FileReqAnsNoFil, hash)
}

/// `OP_HASHSETREQUEST`
pub fn hash_set_request(hash: Md4Hash) -> Packet {
    hash_only(Standard::HashsetRequest, hash)
}

/// `OP_HASHSETANSWER`. Panics past 65,535 part hashes.
pub fn hash_set_answer(hash: Md4Hash, parts: &[Md4Hash]) -> Packet {
    let mut w = Writer::with_capacity(18 + 16 * parts.len());
    let count = u16::try_from(parts.len()).expect("over 65,535 part hashes");
    w.hash(hash).u16(count);
    for p in parts {
        w.hash(*p);
    }
    edonkey(Standard::HashsetAnswer, w.into_bytes())
}

/// `OP_STARTUPLOADREQ`
pub fn start_upload_req(hash: Md4Hash) -> Packet {
    hash_only(Standard::StartUploadReq, hash)
}

/// `OP_ACCEPTUPLOADREQ`
pub fn accept_upload_req() -> Packet {
    edonkey(Standard::AcceptUploadReq, Vec::new())
}

/// `OP_QUEUERANK`
pub fn queue_rank(rank: u32) -> Packet {
    edonkey(Standard::QueueRank, rank.to_le_bytes().to_vec())
}

/// `OP_QUEUERANKING` (`SendRankingInfo`): the rank and ten zero bytes.
pub fn queue_ranking(rank: u16) -> Packet {
    let mut p = vec![0u8; 12];
    p[..2].copy_from_slice(&rank.to_le_bytes());
    emule(Extended::QueueRanking, p)
}

/// `OP_REQUESTPARTS`, or `OP_REQUESTPARTS_I64` when any offset needs 64
/// bits: three starts, then three ends, unused slots zero.
///
/// aMule picks the 64-bit form from its inclusive ends, so for a block
/// ending exactly at 4 GiB it writes an end of 0; this decides on the
/// half-open end and does not.
///
/// Panics with more than three ranges.
pub fn request_parts(hash: Md4Hash, ranges: &[Range<u64>]) -> Packet {
    assert!(ranges.len() <= 3, "at most 3 ranges per OP_REQUESTPARTS");
    let large = ranges.iter().any(|r| r.start > U32_MAX || r.end > U32_MAX);
    let slot = |i: usize| ranges.get(i).cloned().unwrap_or(0..0);
    let mut w = Writer::with_capacity(16 + 48);
    w.hash(hash);
    let mut put = |v: u64| {
        if large {
            w.u64(v);
        } else {
            w.u32(v as u32);
        }
    };
    (0..3).for_each(|i| put(slot(i).start));
    (0..3).for_each(|i| put(slot(i).end));
    if large {
        emule(Extended::RequestPartsI64, w.into_bytes())
    } else {
        edonkey(Standard::RequestParts, w.into_bytes())
    }
}

/// `OP_SENDINGPART`, or `OP_SENDINGPART_I64` past 4 GiB.
pub fn sending_part(hash: Md4Hash, start: u64, data: &[u8]) -> Packet {
    let end = start + data.len() as u64;
    let large = start > U32_MAX || end > U32_MAX;
    let mut w = Writer::with_capacity(32 + data.len());
    w.hash(hash);
    if large {
        w.u64(start).u64(end);
    } else {
        w.u32(start as u32).u32(end as u32);
    }
    w.bytes(data);
    if large {
        emule(Extended::SendingPartI64, w.into_bytes())
    } else {
        edonkey(Standard::SendingPart, w.into_bytes())
    }
}

/// `OP_COMPRESSEDPART(_I64)`: one piece of the compressed stream of the
/// block `block`, which is `packed_size` bytes long in all. The 64-bit form
/// is used when the block reaches past 4 GiB.
pub fn compressed_part(hash: Md4Hash, block: Range<u64>, packed_size: u32, piece: &[u8]) -> Packet {
    let large = block.start > U32_MAX || block.end > U32_MAX;
    let mut w = Writer::with_capacity(28 + piece.len());
    w.hash(hash);
    if large {
        w.u64(block.start);
    } else {
        w.u32(block.start as u32);
    }
    w.u32(packed_size).bytes(piece);
    let op = if large {
        Extended::CompressedPartI64
    } else {
        Extended::CompressedPart
    };
    emule(op, w.into_bytes())
}

/// `OP_CANCELTRANSFER`
pub fn cancel_transfer() -> Packet {
    edonkey(Standard::CancelTransfer, Vec::new())
}

/// `OP_OUTOFPARTREQS`
pub fn out_of_part_reqs() -> Packet {
    edonkey(Standard::OutOfPartReqs, Vec::new())
}

/// `OP_END_OF_DOWNLOAD`
pub fn end_of_download(hash: Md4Hash) -> Packet {
    hash_only(Standard::EndOfDownload, hash)
}

/// `OP_MULTIPACKET`, or `OP_MULTIPACKET_EXT` with the file size for a peer
/// that supports it (`SendFileRequest`).
pub fn multi_packet(hash: Md4Hash, size: Option<u64>, requests: &[MultiRequest]) -> Packet {
    let mut w = Writer::new();
    w.hash(hash);
    if let Some(s) = size {
        w.u64(s);
    }
    for r in requests {
        match r {
            MultiRequest::FileName(ext) => {
                w.u8(Standard::RequestFilename.into());
                if let Some(e) = ext {
                    e.write(&mut w);
                }
            }
            MultiRequest::FileStatus => {
                w.u8(Standard::SetReqFileId.into());
            }
            MultiRequest::Sources => {
                w.u8(Extended::RequestSources.into());
            }
            MultiRequest::Sources2 { version, options } => {
                w.u8(Extended::RequestSources2.into())
                    .u8(*version)
                    .u16(*options);
            }
            MultiRequest::AichFileHash => {
                w.u8(Extended::AichFileHashReq.into());
            }
            MultiRequest::Unknown(op) => {
                w.u8(*op);
            }
        }
    }
    let op = if size.is_some() {
        Extended::MultiPacketExt
    } else {
        Extended::MultiPacket
    };
    emule(op, w.into_bytes())
}

/// `OP_MULTIPACKETANSWER`
pub fn multi_packet_answer(hash: Md4Hash, answers: &[MultiAnswer], unicode: bool) -> Packet {
    let mut w = Writer::new();
    w.hash(hash);
    for a in answers {
        match a {
            MultiAnswer::FileName(name) => {
                w.u8(Standard::ReqFilenameAnswer.into()).string(
                    name,
                    encoding(unicode),
                    LenField::U16,
                );
            }
            MultiAnswer::FileStatus(parts) => {
                w.u8(Standard::FileStatus.into());
                parts.write(&mut w);
            }
            MultiAnswer::AichFileHash(aich) => {
                w.u8(Extended::AichFileHashAns.into()).bytes(&aich.0);
            }
            MultiAnswer::Unknown(op) => {
                w.u8(*op);
            }
        }
    }
    emule(Extended::MultiPacketAnswer, w.into_bytes())
}

/// `OP_REQUESTSOURCES`
pub fn request_sources(hash: Md4Hash) -> Packet {
    emule(Extended::RequestSources, hash.0.to_vec())
}

/// `OP_REQUESTSOURCES2` at our version, without options.
pub fn request_sources2(hash: Md4Hash) -> Packet {
    request_sources2_at(hash, SOURCEEXCHANGE2_VERSION)
}

/// `OP_REQUESTSOURCES2` at `version`, without options:
/// [`ext_sx::VERSION`](crate::ext_sx::VERSION) asks for Extended Source
/// Exchange.
pub fn request_sources2_at(hash: Md4Hash, version: u8) -> Packet {
    let mut w = Writer::new();
    w.u8(version).u16(0).hash(hash);
    emule(Extended::RequestSources2, w.into_bytes())
}

/// `OP_AICHREQUEST`
pub fn aich_request(hash: Md4Hash, part: u16, root: AichHash) -> Packet {
    let mut w = Writer::new();
    w.hash(hash).u16(part).bytes(&root.0);
    emule(Extended::AichRequest, w.into_bytes())
}

/// `OP_AICHANSWER` with recovery data.
pub fn aich_answer(r: &AichRecovery) -> Packet {
    let mut w = Writer::new();
    w.hash(r.hash).u16(r.part).bytes(&r.root.0).bytes(&r.data);
    emule(Extended::AichAnswer, w.into_bytes())
}

/// `OP_AICHANSWER` saying no: just the file hash.
pub fn aich_answer_failed(hash: Md4Hash) -> Packet {
    emule(Extended::AichAnswer, hash.0.to_vec())
}

/// A file of ours, as a peer browsing our shares sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowsedFile {
    pub hash: Md4Hash,
    pub name: String,
    pub size: u64,
    /// By extension (`GetED2KFileTypeID`).
    pub file_type: Option<ed2k_types::tags::FileType>,
    /// Its media metadata (`FT_MEDIA_*`), told where known.
    pub media: ed2k_types::tags::Media,
}

/// `OP_ASKSHAREDFILES` (`RequestSharedFileList`): the peer's shared files,
/// please.
pub fn ask_shared_files() -> Packet {
    edonkey(Standard::AskSharedFiles, Vec::new())
}

/// `OP_ASKSHAREDDIRS`: the peer's shared folders, please (one that tells
/// an eMule version takes it, `m_fSharedDirectories`).
pub fn ask_shared_dirs() -> Packet {
    edonkey(Standard::AskSharedDirs, Vec::new())
}

/// `OP_ASKSHAREDFILESDIR`: the files of one of the peer's folders.
pub fn ask_shared_files_dir(dir: &str, unicode: bool) -> Packet {
    let mut w = Writer::new();
    w.string(dir, str_enc(unicode), LenField::U16);
    edonkey(Standard::AskSharedFilesDir, w.into_bytes())
}

/// `OP_ASKSHAREDDIRSANS`: the folder names (bytes after them, as eMule
/// mods append, ignored).
pub fn parse_ask_shared_dirs_answer(payload: &[u8], unicode: bool) -> Option<Vec<String>> {
    let mut r = Reader::new(payload);
    let n = r.u32().ok()?;
    let mut dirs = Vec::new();
    for _ in 0..n {
        dirs.push(r.string(unicode, LenField::U16, false).ok()?);
    }
    Some(dirs)
}

/// `OP_ASKSHAREDFILESDIRANS`: the folder, and where its file list starts
/// in `payload` (as an `OP_ASKSHAREDFILESANSWER` gives it).
pub fn parse_ask_shared_files_dir_answer(payload: &[u8], unicode: bool) -> Option<(String, usize)> {
    let mut r = Reader::new(payload);
    let dir = r.string(unicode, LenField::U16, false).ok()?;
    let rest = r.rest().len();
    Some((dir, payload.len() - rest))
}

/// `OP_ASKSHAREDDENIEDANS`: our shares are not to be seen.
pub fn ask_shared_denied() -> Packet {
    edonkey(Standard::AskSharedDeniedAns, Vec::new())
}

/// `OP_ASKSHAREDFILESANSWER` (`CreateOfferedFilePacket` for a client):
/// each file with our ID and port when others can reach us (`ours`), its
/// name, size (a 64-bit one for a file over 4 GB, left out for a peer
/// without large files) and file type. `new_tags`: the peer takes the
/// compact tag form (`new_ed2k`); `unicode`: its strings in UTF-8.
pub fn ask_shared_files_answer(
    files: &[BrowsedFile],
    ours: Option<(u32, u16)>,
    large_files: bool,
    unicode: bool,
    new_tags: bool,
) -> Packet {
    let mut w = Writer::new();
    offered_files(&mut w, files, ours, large_files, unicode, new_tags);
    edonkey(Standard::AskSharedFilesAnswer, w.into_bytes())
}

/// The folder name standing for the files being downloaded
/// (`OP_INCOMPLETE_SHARED_FILES`, from the eDonkey hybrids).
pub const INCOMPLETE_SHARED_FILES: &str = "!Incomplete Files";

fn str_enc(unicode: bool) -> StrEncoding {
    if unicode {
        StrEncoding::Utf8
    } else {
        StrEncoding::Latin1
    }
}

/// `OP_ASKSHAREDDIRSANS` (`SendSharedDirectories`): the shared folders by
/// their public names, then [`INCOMPLETE_SHARED_FILES`].
pub fn ask_shared_dirs_answer(names: &[String], unicode: bool) -> Packet {
    let mut w = Writer::new();
    w.u32(names.len() as u32 + 1);
    for n in names
        .iter()
        .map(String::as_str)
        .chain([INCOMPLETE_SHARED_FILES])
    {
        w.string(n, str_enc(unicode), LenField::U16);
    }
    edonkey(Standard::AskSharedDirsAns, w.into_bytes())
}

/// The folder an `OP_ASKSHAREDFILESDIR` asks for: its public name, in
/// UTF-8 from a peer that speaks it. Bytes after it are ignored, as eMule
/// mods append tags.
pub fn parse_ask_shared_files_dir(payload: &[u8], unicode: bool) -> Option<String> {
    Reader::new(payload)
        .string(unicode, LenField::U16, false)
        .ok()
}

/// `OP_ASKSHAREDFILESDIRANS` (`SendSharedFilesOfDirectory`): the folder
/// asked for, then its files as [`ask_shared_files_answer`] gives them.
pub fn ask_shared_files_dir_answer(
    dir: &str,
    files: &[BrowsedFile],
    ours: Option<(u32, u16)>,
    large_files: bool,
    unicode: bool,
    new_tags: bool,
) -> Packet {
    let mut w = Writer::new();
    w.string(dir, str_enc(unicode), LenField::U16);
    offered_files(&mut w, files, ours, large_files, unicode, new_tags);
    edonkey(Standard::AskSharedFilesDirAns, w.into_bytes())
}

/// The largest packet aMule and eMule take (`MAX_PACKET_SIZE`): a file
/// list ends before it, or the peer closes the connection and shows
/// nothing (aMule-org #3020).
pub const MAX_PACKET_SIZE: usize = 2_000_000;

/// A count, then each file as `CreateOfferedFilePacket` writes it for a
/// client. A file over 4 GB is left out for a peer without large files
/// (and not counted, where aMule's folder answer counts it). The list ends
/// where one more file would make the packet larger than
/// [`MAX_PACKET_SIZE`], counting the `start` bytes before it.
fn offered_files(
    out: &mut Writer,
    files: &[BrowsedFile],
    ours: Option<(u32, u16)>,
    large_files: bool,
    unicode: bool,
    new_tags: bool,
) {
    use ed2k_codec::{Tag, TagName, TagValue};
    use ed2k_types::tags::FileTag;
    let id = |t: FileTag| TagName::Id(t.value());
    let enc = str_enc(unicode);
    let (our_id, our_port) = ours.unwrap_or((0, 0));
    // What goes before the list: the folder's name in a folder's answer.
    let start = out.len();
    let sent = files
        .iter()
        .filter(|f| large_files || f.size <= u64::from(u32::MAX));
    let mut list = Writer::new();
    let mut count = 0u32;
    for f in sent {
        let mut w = Writer::new();
        let large = f.size > u64::from(u32::MAX);
        w.hash(f.hash).u32(our_id).u16(our_port);
        let mut tags = vec![Tag::new(
            id(FileTag::Filename),
            TagValue::String(f.name.clone()),
        )];
        tags.push(Tag::new(
            id(FileTag::Filesize),
            if large {
                TagValue::U64(f.size)
            } else {
                TagValue::U32(f.size as u32)
            },
        ));
        if let Some(t) = f.file_type.map(|t| t.published()) {
            tags.push(Tag::new(
                id(FileTag::Filetype),
                TagValue::String(t.as_str().into()),
            ));
        }
        tags.extend(ed2k_codec::tag::media_ed2k_tags(&f.media));
        w.u32(tags.len() as u32);
        for t in &tags {
            let ok = if new_tags {
                t.write_ed2k(&mut w, enc)
            } else {
                t.write_kad(&mut w)
            };
            ok.expect("shared file tags are writable");
        }
        let entry = w.into_bytes();
        if start + 4 + list.len() + entry.len() > MAX_PACKET_SIZE {
            break;
        }
        list.bytes(&entry);
        count += 1;
    }
    out.u32(count);
    out.bytes(&list.into_bytes());
}
/// `OP_AICHFILEHASHREQ`
pub fn aich_file_hash_req(hash: Md4Hash) -> Packet {
    emule(Extended::AichFileHashReq, hash.0.to_vec())
}

/// `OP_AICHFILEHASHANS`
pub fn aich_file_hash_ans(hash: Md4Hash, aich: AichHash) -> Packet {
    let mut w = Writer::with_capacity(36);
    w.hash(hash).bytes(&aich.0);
    emule(Extended::AichFileHashAns, w.into_bytes())
}

// --------------------------------------------------------------- parser ---

fn exactly_hash(what: &'static str, p: &[u8]) -> Result<Md4Hash, BadPacket> {
    let h: [u8; 16] = p
        .try_into()
        .map_err(|_| BadPacket::new(what, format!("{} bytes, not 16", p.len())))?;
    Ok(Md4Hash(h))
}

fn read_offset(r: &mut Reader<'_>, large: bool) -> Result<u64, ed2k_codec::Error> {
    if large {
        r.u64()
    } else {
        r.u32().map(u64::from)
    }
}

/// A data block's header: hash, start, then the end (plain) or the packed
/// size, each offset 4 or 8 bytes (`ProcessBlockPacket`).
fn parse_block(p: &[u8], packed: bool, large: bool) -> Result<PeerPacket, BadPacket> {
    let what = if packed {
        "compressed block"
    } else {
        "data block"
    };
    let io = BadPacket::io(what);
    let mut r = Reader::new(p);
    let hash = r.hash().map_err(&io)?;
    let start = read_offset(&mut r, large).map_err(&io)?;
    if packed {
        let packed_size = r.u32().map_err(&io)?;
        if r.is_eof() {
            return Err(BadPacket::new(what, "no data"));
        }
        return Ok(PeerPacket::CompressedPart(CompressedBlock {
            hash,
            start,
            packed_size,
            data: r.rest().to_vec(),
        }));
    }
    let end = read_offset(&mut r, large).map_err(&io)?;
    let data = r.rest();
    if end <= start || end - start != data.len() as u64 {
        return Err(BadPacket::new(
            what,
            format!("range {start}..{end} with {} bytes", data.len()),
        ));
    }
    Ok(PeerPacket::SendingPart(Block {
        hash,
        start,
        data: data.to_vec(),
    }))
}

fn parse_request_parts(p: &[u8], large: bool) -> Result<PeerPacket, BadPacket> {
    let io = BadPacket::io("part request");
    let mut r = Reader::new(p);
    let hash = r.hash().map_err(&io)?;
    let mut v = [0u64; 6];
    for x in &mut v {
        *x = read_offset(&mut r, large).map_err(&io)?;
    }
    // aMule skips a range that does not end after it starts; zeros are the
    // padding of fewer than three requests.
    let ranges = (0..3)
        .map(|i| v[i]..v[i + 3])
        .filter(|r| r.end > r.start)
        .collect();
    Ok(PeerPacket::RequestParts { hash, ranges })
}

fn parse_multi_packet(p: &[u8], ext: bool, ctx: ParseContext) -> Result<PeerPacket, BadPacket> {
    let io = BadPacket::io("multipacket");
    let mut r = Reader::new(p);
    let hash = r.hash().map_err(&io)?;
    let size = if ext {
        Some(r.u64().map_err(&io)?)
    } else {
        None
    };
    let mut requests = Vec::new();
    let mut seen = Vec::new();
    while !r.is_eof() {
        let op = r.u8().map_err(&io)?;
        // Each request answered once: a repeat ends the connection
        // (aMule-org #3019), or one packet would ask for many answers.
        if seen.contains(&op) {
            return Err(BadPacket::new(
                "multipacket",
                format!("request {op:#04x} repeated"),
            ));
        }
        seen.push(op);
        let req = if op == u8::from(Standard::RequestFilename) {
            MultiRequest::FileName(
                FileRequestExt::read(&mut r, ctx.extended_requests_version).map_err(&io)?,
            )
        } else if op == u8::from(Standard::SetReqFileId) {
            MultiRequest::FileStatus
        } else if op == u8::from(Extended::RequestSources) {
            MultiRequest::Sources
        } else if op == u8::from(Extended::RequestSources2) {
            MultiRequest::Sources2 {
                version: r.u8().map_err(&io)?,
                options: r.u16().map_err(&io)?,
            }
        } else if op == u8::from(Extended::AichFileHashReq) {
            MultiRequest::AichFileHash
        } else {
            MultiRequest::Unknown(op)
        };
        requests.push(req);
    }
    Ok(PeerPacket::MultiPacket {
        hash,
        size,
        requests,
    })
}

fn parse_multi_answer(p: &[u8], ctx: ParseContext) -> Result<PeerPacket, BadPacket> {
    let io = BadPacket::io("multipacket answer");
    let mut r = Reader::new(p);
    let hash = r.hash().map_err(&io)?;
    let mut answers = Vec::new();
    while !r.is_eof() {
        let op = r.u8().map_err(&io)?;
        let a = if op == u8::from(Standard::ReqFilenameAnswer) {
            MultiAnswer::FileName(r.string(ctx.unicode, LenField::U16, false).map_err(&io)?)
        } else if op == u8::from(Standard::FileStatus) {
            MultiAnswer::FileStatus(PartStatus::read(&mut r).map_err(&io)?)
        } else if op == u8::from(Extended::AichFileHashAns) {
            MultiAnswer::AichFileHash(read_aich(&mut r).map_err(&io)?)
        } else {
            MultiAnswer::Unknown(op)
        };
        answers.push(a);
    }
    Ok(PeerPacket::MultiPacketAnswer { hash, answers })
}

impl PeerPacket {
    /// Parse a packet from a peer, inflating it first if it is packed
    /// (which makes it an eMule packet, as in aMule).
    pub fn parse(mut packet: Packet, ctx: ParseContext) -> Result<PeerPacket, BadPacket> {
        if packet.protocol == u8::from(Protocol::Packed) {
            packet
                .unpack(CLIENT_UNPACK_LIMIT)
                .map_err(|e| BadPacket::new("packed packet", e.to_string()))?;
        }
        match Protocol::try_from(packet.protocol) {
            Ok(Protocol::Edonkey) => match Standard::try_from(packet.opcode) {
                Ok(op) => Self::parse_standard(op, packet, ctx),
                Err(_) => Ok(PeerPacket::Other(packet)),
            },
            Ok(Protocol::Emule) => match Extended::try_from(packet.opcode) {
                Ok(op) => Self::parse_extended(op, packet, ctx),
                Err(_) => Ok(PeerPacket::Other(packet)),
            },
            _ => Ok(PeerPacket::Other(packet)),
        }
    }

    fn parse_standard(op: Standard, packet: Packet, ctx: ParseContext) -> Result<Self, BadPacket> {
        let p = packet.payload.as_slice();
        let mut r = Reader::new(p);
        Ok(match op {
            Standard::Hello => PeerPacket::Hello(Hello::parse_hello(p)?),
            Standard::HelloAnswer => PeerPacket::HelloAnswer(Hello::parse_hello_answer(p)?),
            Standard::ChangeClientIp => PeerPacket::ChangeClientIp(
                <[u8; 16]>::try_from(p).ok().map(std::net::Ipv6Addr::from),
            ),
            Standard::RequestFilename => {
                let io = BadPacket::io("file name request");
                let hash = r.hash().map_err(&io)?;
                // A peer that advertises extended requests must send them.
                if ctx.extended_requests_version > 0 && r.is_eof() {
                    return Err(BadPacket::new(
                        "file name request",
                        "extended requests advertised but not sent",
                    ));
                }
                let ext =
                    FileRequestExt::read(&mut r, ctx.extended_requests_version).map_err(&io)?;
                PeerPacket::RequestFileName { hash, ext }
            }
            Standard::ReqFilenameAnswer => {
                let io = BadPacket::io("file name");
                PeerPacket::FileName {
                    hash: r.hash().map_err(&io)?,
                    name: r.string(ctx.unicode, LenField::U16, false).map_err(&io)?,
                }
            }
            Standard::SetReqFileId => {
                PeerPacket::SetReqFileId(exactly_hash("file status request", p)?)
            }
            Standard::FileStatus => {
                let io = BadPacket::io("file status");
                PeerPacket::FileStatus {
                    hash: r.hash().map_err(&io)?,
                    parts: PartStatus::read(&mut r).map_err(&io)?,
                }
            }
            Standard::FileReqAnsNoFil => PeerPacket::NoSuchFile(exactly_hash("no such file", p)?),
            Standard::HashsetRequest => {
                PeerPacket::HashSetRequest(exactly_hash("hash set request", p)?)
            }
            Standard::HashsetAnswer => {
                let io = BadPacket::io("hash set");
                let hash = r.hash().map_err(&io)?;
                let count = r.u16().map_err(&io)?;
                let parts = (0..count)
                    .map(|_| r.hash())
                    .collect::<Result<_, _>>()
                    .map_err(&io)?;
                PeerPacket::HashSetAnswer { hash, parts }
            }
            // aMule ignores an upload request of the wrong size.
            Standard::StartUploadReq => match exactly_hash("upload request", p) {
                Ok(h) => PeerPacket::StartUploadReq(h),
                Err(_) => PeerPacket::Other(packet),
            },
            Standard::AcceptUploadReq => PeerPacket::AcceptUploadReq,
            Standard::QueueRank => {
                PeerPacket::QueueRank(r.u32().map_err(BadPacket::io("queue rank"))?)
            }
            Standard::RequestParts => parse_request_parts(p, false)?,
            Standard::SendingPart => parse_block(p, false, false)?,
            Standard::CancelTransfer => PeerPacket::CancelTransfer,
            Standard::OutOfPartReqs => PeerPacket::OutOfPartReqs,
            // aMule reads the first 16 bytes and ignores a shorter packet.
            Standard::EndOfDownload => match p.get(..16) {
                Some(h) => PeerPacket::EndOfDownload(exactly_hash("end of download", h)?),
                None => PeerPacket::Other(packet),
            },
            _ => PeerPacket::Other(packet),
        })
    }

    fn parse_extended(op: Extended, packet: Packet, ctx: ParseContext) -> Result<Self, BadPacket> {
        let p = packet.payload.as_slice();
        Ok(match op {
            Extended::EmuleInfo | Extended::EmuleInfoAnswer => PeerPacket::MuleInfo {
                info: MuleInfo::parse(p)?,
                answer: op == Extended::EmuleInfoAnswer,
            },
            Extended::QueueRanking => {
                if p.len() != 12 {
                    return Err(BadPacket::new(
                        "queue ranking",
                        format!("{} bytes, not 12", p.len()),
                    ));
                }
                PeerPacket::QueueRanking(u16::from_le_bytes([p[0], p[1]]))
            }
            Extended::ReaskCallbackTcp => {
                // An IPv6 asker (0xFFFFFFFF, from eMuleAI and eMule-Qt) has
                // nothing to answer on here.
                if p.len() < 6 + 16 || p[..4] == [0xFF; 4] {
                    return Err(BadPacket::new(
                        "callback reask",
                        format!("{} bytes, or an IPv6 asker", p.len()),
                    ));
                }
                PeerPacket::ReaskCallbackTcp {
                    from: std::net::SocketAddrV4::new(
                        std::net::Ipv4Addr::new(p[0], p[1], p[2], p[3]),
                        u16::from_le_bytes([p[4], p[5]]),
                    ),
                    ping: p[6..].to_vec(),
                }
            }
            Extended::BuddyPing => PeerPacket::BuddyPing,
            Extended::PublicIpReq => PeerPacket::PublicIpReq,
            Extended::PublicIpAnswer => PeerPacket::PublicIpAnswer(
                <[u8; 4]>::try_from(p).ok().map(std::net::Ipv4Addr::from),
            ),
            Extended::BuddyPong => PeerPacket::BuddyPong,
            Extended::Callback => {
                if p.len() < 38 {
                    return Err(BadPacket::new(
                        "callback",
                        format!("{} bytes, not 38", p.len()),
                    ));
                }
                let mut buddy_id = [0u8; 16];
                buddy_id.copy_from_slice(&p[..16]);
                let mut file = [0u8; 16];
                file.copy_from_slice(&p[16..32]);
                PeerPacket::Callback(BuddyCallback {
                    buddy_id: ed2k_types::UInt128::from_wire_bytes(buddy_id),
                    file: Md4Hash(ed2k_types::UInt128::from_wire_bytes(file).to_be_bytes()),
                    ip: std::net::Ipv4Addr::from(u32::from_le_bytes([p[32], p[33], p[34], p[35]])),
                    tcp_port: u16::from_le_bytes([p[36], p[37]]),
                    // The fields whole, else a legacy callback.
                    requester: p.get(38..55).and_then(|f| {
                        ed2k_types::kad::CallbackRequester::new(
                            f[0],
                            Md4Hash(f[1..].try_into().unwrap()),
                        )
                    }),
                    tail: p
                        .get(55..)
                        .filter(|t| t.len() <= CALLBACK_TAIL_MAX)
                        .unwrap_or_default()
                        .to_vec(),
                })
            }
            Extended::RequestPartsI64 => parse_request_parts(p, true)?,
            Extended::SendingPartI64 => parse_block(p, false, true)?,
            Extended::CompressedPart => parse_block(p, true, false)?,
            Extended::CompressedPartI64 => parse_block(p, true, true)?,
            Extended::MultiPacket => parse_multi_packet(p, false, ctx)?,
            Extended::MultiPacketExt => parse_multi_packet(p, true, ctx)?,
            Extended::MultiPacketAnswer => parse_multi_answer(p, ctx)?,
            // aMule reads the hash and ignores anything after it.
            Extended::AichFileHashReq => PeerPacket::AichFileHashReq(
                Reader::new(p)
                    .hash()
                    .map_err(BadPacket::io("AICH file hash request"))?,
            ),
            Extended::AichFileHashAns => {
                let io = BadPacket::io("AICH file hash");
                let mut r = Reader::new(p);
                PeerPacket::AichFileHashAns {
                    hash: r.hash().map_err(&io)?,
                    aich: read_aich(&mut r).map_err(&io)?,
                }
            }
            Extended::RequestSources => {
                if p.len() != 16 {
                    return Err(BadPacket::new("source request", "invalid size"));
                }
                PeerPacket::RequestSources(exactly_hash("source request", p)?)
            }
            Extended::RequestSources2 => {
                if p.len() != 19 {
                    return Err(BadPacket::new("source request", "invalid size"));
                }
                let mut r = Reader::new(p);
                let io = BadPacket::io("source request");
                PeerPacket::RequestSources2 {
                    version: r.u8().map_err(&io)?,
                    options: r.u16().map_err(&io)?,
                    hash: r.hash().map_err(&io)?,
                }
            }
            Extended::AnswerSources => {
                let hash = Reader::new(p)
                    .hash()
                    .map_err(BadPacket::io("source answer"))?;
                PeerPacket::AnswerSources {
                    hash,
                    body: p[16..].to_vec(),
                }
            }
            Extended::AnswerSources2 => {
                let mut r = Reader::new(p);
                let io = BadPacket::io("source answer");
                let version = r.u8().map_err(&io)?;
                let hash = r.hash().map_err(&io)?;
                PeerPacket::AnswerSources2 {
                    version,
                    hash,
                    body: p[17..].to_vec(),
                }
            }
            // aMule ignores a malformed state, key or signature.
            Extended::SecIdentState => {
                match (p.len(), p.first().and_then(|&v| Need::from_value(v))) {
                    (5, Some(need)) => PeerPacket::SecIdentState {
                        need,
                        challenge: u32::from_le_bytes([p[1], p[2], p[3], p[4]]),
                    },
                    _ => PeerPacket::Other(packet),
                }
            }
            Extended::PublicKey => match p.split_first() {
                Some((&n, key)) if usize::from(n) == key.len() && p.len() <= 250 => {
                    PeerPacket::PublicKey(key.to_vec())
                }
                _ => PeerPacket::Other(packet),
            },
            Extended::Signature => match p.split_first() {
                Some((&n, rest)) if p.len() <= 250 && usize::from(n) == rest.len() => {
                    PeerPacket::Signature {
                        signature: rest.to_vec(),
                        ip_kind: None,
                    }
                }
                Some((&n, rest)) if p.len() <= 250 && usize::from(n) + 1 == rest.len() => {
                    PeerPacket::Signature {
                        signature: rest[..rest.len() - 1].to_vec(),
                        ip_kind: rest.last().copied(),
                    }
                }
                _ => PeerPacket::Other(packet),
            },
            Extended::AichRequest => {
                if p.len() != 16 + 2 + 20 {
                    return Err(BadPacket::new("AICH request", "wrong size"));
                }
                let mut r = Reader::new(p);
                let io = BadPacket::io("AICH request");
                PeerPacket::AichRequest {
                    hash: r.hash().map_err(&io)?,
                    part: r.u16().map_err(&io)?,
                    root: read_aich(&mut r).map_err(&io)?,
                }
            }
            Extended::AichAnswer => {
                // Too short for recovery data: a failed answer, so another
                // source is asked (aMule-org #3019).
                if p.len() < 38 {
                    PeerPacket::AichAnswer(None)
                } else {
                    let mut r = Reader::new(p);
                    let io = BadPacket::io("AICH answer");
                    let hash = r.hash().map_err(&io)?;
                    let part = r.u16().map_err(&io)?;
                    let root = read_aich(&mut r).map_err(&io)?;
                    PeerPacket::AichAnswer(Some(AichRecovery {
                        hash,
                        part,
                        root,
                        data: p[38..].to_vec(),
                    }))
                }
            }
            _ => PeerPacket::Other(packet),
        })
    }
}
