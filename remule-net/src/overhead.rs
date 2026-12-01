// SPDX-License-Identifier: GPL-2.0-or-later
//! What the protocols cost besides file data: aMule's overhead counters
//! (`CStatistics::AddUpOverhead*`, `AddDownOverhead*`), each a byte and a
//! packet count per kind and direction, and the bytes UDP obfuscation adds
//! (`AddUpOverheadCrypt`, `AddDownOverheadCrypt`).
//!
//! aMule counts at each of its ~180 send and receive sites; here the same
//! choices are made in one place per link, by opcode ([`server_tcp()`],
//! [`peer_tcp`], [`server_udp`], [`peer_udp`]), and the links count what
//! they send and receive. A size is what aMule counts: the payload
//! (`GetPacketSize`), a file block's header only (`UploadPacketBuilder`),
//! a received packed packet by its packed size.
//!
//! Kad keeps its own counts (`ed2k_kad`'s node sees the decrypted
//! sizes); the application adds them in.

use std::sync::atomic::{AtomicU64, Ordering};

use ed2k_types::ed2k::client_tcp::{Extended, Standard};
use ed2k_types::ed2k::client_udp;
use ed2k_types::ed2k::server_tcp;
use ed2k_types::Protocol;

/// The kinds aMule keeps apart; `Other` is what the total counts itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    FileRequest = 0,
    SourceExchange = 1,
    Server = 2,
    Kad = 3,
    Other = 4,
}

impl Kind {
    pub const COUNT: usize = 5;
}

/// A direction's counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Bytes and packets, by [`Kind`].
    pub bytes: [u64; Kind::COUNT],
    pub packets: [u64; Kind::COUNT],
    /// What UDP obfuscation added (no packets).
    pub crypt: u64,
}

impl Counts {
    /// `CStatTreeItemPacketTotals`: every kind's bytes and packets.
    pub fn total(&self) -> (u64, u64) {
        (self.bytes.iter().sum(), self.packets.iter().sum())
    }

    /// One packet of `kind`.
    pub fn add(&mut self, kind: Kind, bytes: u64) {
        self.bytes[kind as usize] += bytes;
        self.packets[kind as usize] += 1;
    }

    /// These and `other`'s.
    pub fn plus(mut self, other: &Counts) -> Counts {
        for k in 0..Kind::COUNT {
            self.bytes[k] += other.bytes[k];
            self.packets[k] += other.packets[k];
        }
        self.crypt += other.crypt;
        self
    }
}

/// Both directions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub up: Counts,
    pub down: Counts,
}

impl Totals {
    pub fn plus(self, other: &Totals) -> Totals {
        Totals {
            up: self.up.plus(&other.up),
            down: self.down.plus(&other.down),
        }
    }
}

#[derive(Debug, Default)]
struct Side {
    bytes: [AtomicU64; Kind::COUNT],
    packets: [AtomicU64; Kind::COUNT],
    crypt: AtomicU64,
}

impl Side {
    fn add(&self, kind: Kind, bytes: u64) {
        self.bytes[kind as usize].fetch_add(bytes, Ordering::Relaxed);
        self.packets[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn get(&self) -> Counts {
        let mut c = Counts {
            crypt: self.crypt.load(Ordering::Relaxed),
            ..Default::default()
        };
        for k in 0..Kind::COUNT {
            c.bytes[k] = self.bytes[k].load(Ordering::Relaxed);
            c.packets[k] = self.packets[k].load(Ordering::Relaxed);
        }
        c
    }
}

/// The counters, shared by every link.
#[derive(Debug, Default)]
pub struct Overhead {
    up: Side,
    down: Side,
}

impl Overhead {
    /// A packet sent.
    pub fn up(&self, kind: Kind, bytes: u64) {
        self.up.add(kind, bytes);
    }

    /// A packet received.
    pub fn down(&self, kind: Kind, bytes: u64) {
        self.down.add(kind, bytes);
    }

    /// What obfuscating a datagram added.
    pub fn up_crypt(&self, bytes: u64) {
        self.up.crypt.fetch_add(bytes, Ordering::Relaxed);
    }

    /// What a received datagram's obfuscation took.
    pub fn down_crypt(&self, bytes: u64) {
        self.down.crypt.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn totals(&self) -> Totals {
        Totals {
            up: self.up.get(),
            down: self.down.get(),
        }
    }
}

/// Which way a packet went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Up,
    Down,
}

/// A TCP connection's other end, as the counting tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Server,
    Peer,
}

/// A server TCP packet: everything sent (`CServerConnect`, `CSearchList`,
/// `CDownloadQueue`, `CSharedFileList`), and of what comes the packets
/// `CServerSocket::ProcessPacket` counts (not the server list, status,
/// callback failure or rejection), and those of another protocol.
pub fn server_tcp(dir: Dir, protocol: u8, opcode: u8) -> Option<Kind> {
    use server_tcp::Opcode as O;
    if dir == Dir::Up || protocol != u8::from(Protocol::Edonkey) {
        return Some(Kind::Server);
    }
    match O::try_from(opcode) {
        Ok(O::ServerList | O::ServerStatus | O::CallbackFail | O::Reject) => None,
        _ => Some(Kind::Server),
    }
}

/// A peer TCP packet (`CClientTCPSocket::ProcessPacket`,
/// `ProcessExtPacket` and where each is sent). File blocks are data, but
/// their headers count when sent ([`block_header`]); the secure ident
/// packets, previews and the Kad TCP check ack count only when sent.
pub fn peer_tcp(dir: Dir, protocol: u8, opcode: u8) -> Option<Kind> {
    use Kind::*;
    if protocol == u8::from(Protocol::Edonkey) {
        use Standard as S;
        return Some(match S::try_from(opcode) {
            Ok(
                S::RequestFilename
                | S::SetReqFileId
                | S::FileReqAnsNoFil
                | S::ReqFilenameAnswer
                | S::FileStatus
                | S::StartUploadReq
                | S::QueueRank
                | S::AcceptUploadReq
                | S::RequestParts
                | S::CancelTransfer
                | S::EndOfDownload
                | S::HashsetRequest
                | S::HashsetAnswer
                | S::OutOfPartReqs,
            ) => FileRequest,
            Ok(S::SendingPart) => return (dir == Dir::Up).then_some(FileRequest),
            _ => Other,
        });
    }
    if protocol != u8::from(Protocol::Emule) && protocol != u8::from(Protocol::Packed) {
        return Some(Other);
    }
    use Extended as E;
    Some(match E::try_from(opcode) {
        Ok(
            E::MultiPacket
            | E::MultiPacketExt
            | E::MultiPacketAnswer
            | E::RequestPartsI64
            | E::Callback
            | E::ReaskCallbackTcp,
        ) => FileRequest,
        // Sent as Other (`SendCommentInfo`), counted as a request coming in.
        Ok(E::FileDesc) => match dir {
            Dir::Up => Other,
            Dir::Down => FileRequest,
        },
        Ok(E::RequestSources | E::RequestSources2 | E::AnswerSources | E::AnswerSources2) => {
            SourceExchange
        }
        Ok(E::BuddyPing | E::BuddyPong | E::FwCheckUdpReq) => Kad,
        Ok(E::CompressedPart | E::CompressedPartI64 | E::SendingPartI64) => {
            return (dir == Dir::Up).then_some(FileRequest)
        }
        Ok(
            E::SecIdentState
            | E::PublicKey
            | E::Signature
            | E::RequestPreview
            | E::PreviewAnswer
            | E::KadFwTcpCheckAck,
        ) => return (dir == Dir::Up).then_some(Other),
        _ => Other,
    })
}

/// The bytes a sent packet counts for: its payload, or a file block's
/// header (hash and range: `UploadPacketBuilder`, 24 for a packed one).
pub fn counted_size(protocol: u8, opcode: u8, payload_len: usize) -> u64 {
    block_header(protocol, opcode).map_or(payload_len as u64, u64::from)
}

/// A file block's header size, when the packet is one.
pub fn block_header(protocol: u8, opcode: u8) -> Option<u32> {
    if protocol == u8::from(Protocol::Edonkey) {
        return (opcode == u8::from(Standard::SendingPart)).then_some(24);
    }
    match Extended::try_from(opcode) {
        Ok(Extended::SendingPartI64) => Some(32),
        Ok(Extended::CompressedPart | Extended::CompressedPartI64) => Some(24),
        _ => None,
    }
}

/// A server UDP packet: sent as Server, received as Other
/// (`CServerUDPSocket::OnPacketReceived`).
pub fn server_udp(dir: Dir) -> Kind {
    match dir {
        Dir::Up => Kind::Server,
        Dir::Down => Kind::Other,
    }
}

/// An eD2k client UDP packet (`CClientUDPSocket::ProcessPacket` and where
/// each is sent): the reasks and their answers are file requests, except
/// the queue-full and callback reasks coming in; the rest is Other.
pub fn peer_udp(dir: Dir, opcode: u8) -> Kind {
    use client_udp::Opcode as O;
    match (dir, O::try_from(opcode)) {
        (_, Ok(O::ReaskFilePing | O::ReaskAck | O::FileNotFound)) => Kind::FileRequest,
        (Dir::Up, Ok(O::QueueFull | O::ReaskCallbackUdp)) => Kind::FileRequest,
        _ => Kind::Other,
    }
}

impl Overhead {
    /// A TCP packet over `link`.
    pub fn tcp(&self, link: Link, dir: Dir, protocol: u8, opcode: u8, payload_len: usize) {
        let kind = match link {
            Link::Server => server_tcp(dir, protocol, opcode),
            Link::Peer => peer_tcp(dir, protocol, opcode),
        };
        let Some(kind) = kind else { return };
        let bytes = match dir {
            Dir::Up => counted_size(protocol, opcode, payload_len),
            Dir::Down => payload_len as u64,
        };
        match dir {
            Dir::Up => self.up(kind, bytes),
            Dir::Down => self.down(kind, bytes),
        }
    }
}
