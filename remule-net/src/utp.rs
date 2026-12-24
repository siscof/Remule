// SPDX-License-Identifier: GPL-2.0-or-later
//! uTP (BEP 29, libutp's wire format) streams over a datagram carrier
//! (aMule-org's `UtpLibraryAdapter`, `UtpSocketTransport`, `UtpStream`).
//!
//! aMule uses uTP only for NAT traversal: its datagrams travel inside the
//! NAT-T frames of the client UDP socket (`OP_NATT_FRAME_UTP`), so the
//! carrier here is not a socket of its own. What the uTP layer sends goes
//! to the [`Outgoing`] receiver [`UtpCarrier::new`] returns, to frame and send;
//! what arrives is handed to [`UtpCarrier::deliver`].
//!
//! The streams are librqbit-utp's ([`UtpStream`]), which read and write as
//! any stream does, so the ed2k peer protocol and its obfuscation run over
//! them as over TCP ([`crate::establish`]).
//!
//! "Who may open a uTP or QUIC stream" (NAT_T_Protocol.md): a SYN is taken
//! only from an address the caller expects ([`UtpCarrier::expect`]); any
//! other is dropped without an answer (no reset, which eMuleAI would take
//! as a refusal), as are its other datagrams until it is expected.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use ed2k_types::Md4Hash;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use librqbit_utp::{SocketOpts, Transport, UtpSocket, UtpSocketUdp};
use tokio::sync::mpsc;

pub use librqbit_utp::UtpStream;

/// `UTP_SYN_TIMEOUT`-like: how long a dial waits for the SYN-ACK (libutp
/// gives up after about 21 s: resends at 3, 6 and 12 s).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(21);

/// A connected stream that hears nothing from its peer this long ends as
/// a timeout (aMule-org #2942); libutp's 29 s keep-alive keeps a live peer
/// under it. librqbit-utp's own default, 10 s, ended a quiet download
/// stream between keep-alives.
pub const SILENCE_TIMEOUT: Duration = Duration::from_secs(75);

/// How many datagrams wait for the uTP layer before more are dropped (as
/// a full socket buffer drops them).
const INBOUND_QUEUE: usize = 1024;

/// `ST_SYN`: the type in the high nibble of a uTP header's first byte,
/// version 1 in the low.
fn is_syn(datagram: &[u8]) -> bool {
    datagram.len() >= 20 && datagram[0] == 0x41
}

/// The default environment of librqbit-utp's sockets, which it does not
/// name publicly: taken from its UDP socket's type.
trait EnvOf {
    type Env;
}

impl<T, E> EnvOf for UtpSocket<T, E> {
    type Env = E;
}

type Env = <UtpSocketUdp as EnvOf>::Env;

/// The transport librqbit-utp drives: datagrams out to a channel, in from
/// one.
struct ChannelTransport {
    local: SocketAddr,
    inbound: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    outbound: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
}

impl ChannelTransport {
    fn send(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.outbound
            .send((buf.to_vec(), to))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "carrier closed"))?;
        Ok(buf.len())
    }
}

impl Transport for ChannelTransport {
    async fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let next = std::future::poll_fn(|cx| {
            self.inbound
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .poll_recv(cx)
        })
        .await;
        let Some((data, from)) = next else {
            // The carrier is gone: wait for the socket to be dropped.
            return std::future::pending().await;
        };
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, from))
    }

    async fn send_to<'a>(&'a self, buf: &'a [u8], target: SocketAddr) -> std::io::Result<usize> {
        self.send(buf, target)
    }

    fn poll_send_to(
        &self,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(self.send(buf, target))
    }

    fn bind_addr(&self) -> SocketAddr {
        self.local
    }
}

impl librqbit_dualstack_sockets::PollSendToVectored for ChannelTransport {
    fn poll_send_to_vectored(
        &self,
        _cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
        target: SocketAddr,
    ) -> Poll<std::io::Result<usize>> {
        let mut buf = Vec::new();
        bufs.iter().for_each(|b| buf.extend_from_slice(b));
        Poll::Ready(self.send(&buf, target))
    }
}

/// "Who may open a uTP or QUIC stream": the IPs a rendezvous named, until
/// when (any port: the peer's NAT may give it another toward us).
#[derive(Debug, Default)]
struct Gate {
    expected: HashMap<IpAddr, Instant>,
    /// Anyone may open a stream until then (a NAT callback request we sent,
    /// a type 6 record of ours that invites a direct dial).
    open_until: Option<Instant>,
}

impl Gate {
    fn allows(&mut self, from: IpAddr, now: Instant) -> bool {
        self.expected.retain(|_, until| *until > now);
        self.open_until.is_some_and(|t| t > now) || self.expected.contains_key(&from)
    }
}

/// What the carrier keeps per peer endpoint.
#[derive(Debug, Default)]
struct Peers {
    /// Endpoints with a stream (dialled or accepted): their datagrams pass
    /// the gate whatever it says.
    known: HashMap<SocketAddr, Instant>,
    /// Whether the SYN of a stream from this endpoint came obfuscated.
    syn_obfuscated: HashMap<SocketAddr, bool>,
    /// Streams taken that have sent no data yet, since when.
    pending: HashMap<SocketAddr, Instant>,
    /// The user hash to obfuscate our frames to this endpoint with.
    keys: HashMap<SocketAddr, (Md4Hash, Instant)>,
    /// When each endpoint's last SYN came.
    syns: HashMap<SocketAddr, Instant>,
}

type Socket = Arc<UtpSocket<ChannelTransport, Env>>;

/// uTP over a datagram carrier: dial, accept from expected peers, over
/// IPv4 and over IPv6 (aMule-org #2959, #2963), one librqbit-utp socket
/// for each family, sharing the gate, the keys and the streams taken.
pub struct UtpCarrier {
    socket: Socket,
    socket6: Socket,
    /// The streams taken, from a task that alone awaits librqbit-utp's
    /// accept: that future is not cancellation-safe (dropped after the
    /// dispatcher handed it a SYN, the stream is lost and the peer never
    /// gets its SYN-ACK), while a channel's receive is.
    accepted: tokio::sync::Mutex<mpsc::Receiver<UtpStream>>,
    accepter: tokio::task::JoinHandle<()>,
    accepter6: tokio::task::JoinHandle<()>,
    inbound: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    inbound6: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    gate: Mutex<Gate>,
    peers: Mutex<Peers>,
}

impl Drop for UtpCarrier {
    fn drop(&mut self) {
        self.accepter.abort();
        self.accepter6.abort();
    }
}

impl std::fmt::Debug for UtpCarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UtpCarrier")
            .field("local", &self.socket.bind_addr())
            .finish()
    }
}

/// What the uTP layer sends: (datagram, destination), for the caller to
/// frame and send.
pub type Outgoing = mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>;

/// How long a peer we dialled or took a stream from stays known.
const KNOWN_FOR: Duration = Duration::from_secs(30 * 60);
/// "At most 8 uTP streams that have not sent data yet (a SYN proves no
/// address)".
pub const MAX_PENDING: usize = 8;
/// How long a stream that sent nothing counts as pending: an honest dialer
/// sends its hello one round trip after our SYN-ACK, so a half-open stream
/// older than this holds no slot of [`MAX_PENDING`] (aMule-org #2434 ends
/// it at 5 s).
pub const PENDING_FOR: Duration = Duration::from_secs(5);
/// A frame key without use lasts this long (a learned hash, 120 s).
const KEY_FOR: Duration = Duration::from_secs(120);
/// The largest uTP datagram, so that with the NAT-T envelope (2 bytes)
/// and the obfuscation header (8) it fits the IPv6 minimum link, 1232.
pub const MAX_DATAGRAM: usize = 1222;

/// `ST_DATA`: a datagram with payload, version 1.
fn is_data(datagram: &[u8]) -> bool {
    datagram.len() > 20 && datagram[0] == 0x01
}

impl UtpCarrier {
    /// A carrier for the client UDP socket on `port`: what to send comes
    /// out of the returned receiver, as (datagram, destination). Needs a
    /// tokio runtime.
    pub fn new(port: u16) -> std::io::Result<(UtpCarrier, Outgoing)> {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (acc_tx, acc_rx) = mpsc::channel(MAX_PENDING);
        // Each family by its sizes: the IP and UDP headers (28 for IPv4,
        // 48 for IPv6) on top of the largest datagram.
        let (socket, inbound, accepter) = Self::socket(
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)),
            28,
            out_tx.clone(),
            acc_tx.clone(),
        )?;
        let (socket6, inbound6, accepter6) = Self::socket(
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
            48,
            out_tx,
            acc_tx,
        )?;
        Ok((
            UtpCarrier {
                socket,
                socket6,
                accepted: tokio::sync::Mutex::new(acc_rx),
                accepter,
                accepter6,
                inbound,
                inbound6,
                gate: Mutex::default(),
                peers: Mutex::default(),
            },
            out_rx,
        ))
    }

    /// One family's socket, what feeds it, and the task that hands its
    /// streams to `accepted`.
    #[allow(clippy::type_complexity)]
    fn socket(
        local: SocketAddr,
        headers: usize,
        outbound: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
        accepted: mpsc::Sender<UtpStream>,
    ) -> std::io::Result<(
        Socket,
        mpsc::Sender<(Vec<u8>, SocketAddr)>,
        tokio::task::JoinHandle<()>,
    )> {
        let (in_tx, in_rx) = mpsc::channel(INBOUND_QUEUE);
        let transport = ChannelTransport {
            local,
            inbound: Mutex::new(in_rx),
            outbound,
        };
        let opts = SocketOpts {
            link_mtu: std::num::NonZeroUsize::new(MAX_DATAGRAM + headers),
            remote_inactivity_timeout: Some(SILENCE_TIMEOUT),
            ..Default::default()
        };
        let socket = UtpSocket::new_with_opts(transport, Env::default(), opts)
            .map_err(std::io::Error::other)?;
        let accepter = tokio::spawn({
            let socket = socket.clone();
            async move {
                while let Ok(s) = socket.accept().await {
                    if accepted.send(s).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok((socket, in_tx, accepter))
    }

    /// The socket of `peer`'s family.
    fn socket_for(&self, peer: SocketAddr) -> &Socket {
        if peer.is_ipv6() {
            &self.socket6
        } else {
            &self.socket
        }
    }

    fn peers(&self) -> std::sync::MutexGuard<'_, Peers> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `ExpectNatTPeer`: take a SYN from any port of `ip` until `for_` has
    /// passed (3 minutes after a rendezvous).
    pub fn expect(&self, ip: IpAddr, for_: Duration) {
        let until = Instant::now() + for_;
        let mut g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.expected.entry(ip).or_insert(until);
        *e = (*e).max(until);
    }

    /// Take a SYN from anyone until `for_` has passed.
    pub fn open_for(&self, for_: Duration) {
        let until = Instant::now() + for_;
        let mut g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        g.open_until = Some(g.open_until.map_or(until, |t| t.max(until)));
    }

    /// Obfuscate our frames to `peer` with its user hash (the identity we
    /// dial, or the hash a rendezvous vouched for).
    pub fn key(&self, peer: SocketAddr, hash: Md4Hash) {
        self.peers()
            .keys
            .insert(peer, (hash, Instant::now() + KEY_FOR));
    }

    /// The user hash to obfuscate a frame to `peer` with, refreshed by the
    /// use.
    pub fn key_of(&self, peer: SocketAddr) -> Option<Md4Hash> {
        let now = Instant::now();
        let mut p = self.peers();
        p.keys.retain(|_, (_, until)| *until > now);
        let k = p.keys.get_mut(&peer)?;
        k.1 = now + KEY_FOR;
        Some(k.0)
    }

    /// A key frame from `from` (`OP_NATT_FRAME_KEY`, NatKeyFrame.h): the
    /// hash to obfuscate our frames to it with. Taken only from an address
    /// a rendezvous announced (the gate expects it), and only while no
    /// hash keys that endpoint: a server-vouched one, or the identity we
    /// dialled, outranks it; nothing authenticates the frame. It never
    /// makes a stream count as obfuscated. `true` when taken.
    pub fn key_frame(&self, from: SocketAddr, hash: Md4Hash) -> bool {
        let now = Instant::now();
        if !self
            .gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allows(from.ip(), now)
        {
            return false;
        }
        let mut p = self.peers();
        p.keys.retain(|_, (_, until)| *until > now);
        if p.keys.contains_key(&from) {
            return false;
        }
        p.keys.insert(from, (hash, now + KEY_FOR));
        true
    }

    /// Whether a stream from `peer` is still in its handshake and its SYN
    /// came plain: our key frame goes ahead of our answer, so a dialler
    /// that did not know our hash can switch.
    pub fn answering_plain_syn(&self, peer: SocketAddr) -> bool {
        let p = self.peers();
        p.syn_obfuscated.get(&peer) == Some(&false) && p.pending.contains_key(&peer)
    }

    fn know(&self, peer: SocketAddr) {
        self.peers().known.insert(peer, Instant::now() + KNOWN_FOR);
    }

    /// A uTP datagram from `from`, its NAT-T frame taken off, `obfuscated`
    /// when it came so. `false` when it was dropped: a SYN from a peer not
    /// expected, or past [`MAX_PENDING`] streams that sent nothing yet, a
    /// datagram from a peer neither expected nor known, or a full queue.
    pub fn deliver(&self, from: SocketAddr, datagram: &[u8], obfuscated: bool) -> bool {
        let now = Instant::now();
        let expected = self
            .gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allows(from.ip(), now);
        {
            let mut p = self.peers();
            p.known.retain(|_, until| *until > now);
            p.pending
                .retain(|_, since| now.duration_since(*since) < PENDING_FOR);
            let known = p.known.contains_key(&from);
            if is_syn(datagram) {
                let new = !p.pending.contains_key(&from) && !known;
                if !expected || (new && p.pending.len() >= MAX_PENDING) {
                    return false;
                }
                p.known.insert(from, now + KNOWN_FOR);
                p.syns.retain(|_, t| now.duration_since(*t) < KNOWN_FOR);
                p.syns.insert(from, now);
                p.pending.entry(from).or_insert(now);
                p.syn_obfuscated.insert(from, obfuscated);
            } else if !known && !expected {
                return false;
            } else if is_data(datagram) {
                p.pending.remove(&from);
            }
        }
        let inbound = if from.is_ipv6() {
            &self.inbound6
        } else {
            &self.inbound
        };
        inbound.try_send((datagram.to_vec(), from)).is_ok()
    }

    /// Whether a SYN came from any port of `ip` in the last `within` (the
    /// peer dialled us: no dial-back owed).
    pub fn syn_from(&self, ip: IpAddr, within: Duration) -> bool {
        let now = Instant::now();
        self.peers()
            .syns
            .iter()
            .any(|(a, t)| a.ip() == ip && now.duration_since(*t) < within)
    }

    /// A stream to `peer`, within [`DIAL_TIMEOUT`].
    pub async fn dial(&self, peer: SocketAddr) -> std::io::Result<UtpStream> {
        self.know(peer);
        match tokio::time::timeout(DIAL_TIMEOUT, self.socket_for(peer).connect(peer)).await {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                e.to_string(),
            )),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "no uTP answer",
            )),
        }
    }

    /// The next stream an expected peer opened, and whether its SYN came
    /// obfuscated (what decides it under "require obfuscation": the stream
    /// itself runs no obfuscation handshake on uTP).
    /// Cancellation-safe: a stream taken is never lost.
    pub async fn accept(&self) -> std::io::Result<(UtpStream, bool)> {
        let s = self.accepted.lock().await.recv().await.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the uTP socket is gone")
        })?;
        let obfuscated = self
            .peers()
            .syn_obfuscated
            .remove(&s.remote_addr())
            .unwrap_or(false);
        Ok((s, obfuscated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Two carriers joined in memory, one datagram in `lose_every` lost on
    /// the way from `a` (0: none); every datagram checked for its size.
    fn pair(a: SocketAddr, b: SocketAddr, lose_every: usize) -> (Arc<UtpCarrier>, Arc<UtpCarrier>) {
        let (ca, mut out_a) = UtpCarrier::new(a.port()).unwrap();
        let (cb, mut out_b) = UtpCarrier::new(b.port()).unwrap();
        let (ca, cb) = (Arc::new(ca), Arc::new(cb));
        let (ta, tb) = (cb.clone(), ca.clone());
        tokio::spawn(async move {
            let mut n = 0;
            while let Some((d, to)) = out_a.recv().await {
                assert!(d.len() <= MAX_DATAGRAM, "{} bytes", d.len());
                n += 1;
                if to == b && (lose_every == 0 || n % lose_every != 0) {
                    ta.deliver(a, &d, false);
                }
            }
        });
        tokio::spawn(async move {
            while let Some((d, to)) = out_b.recv().await {
                assert!(d.len() <= MAX_DATAGRAM, "{} bytes", d.len());
                if to == a {
                    tb.deliver(b, &d, false);
                }
            }
        });
        (ca, cb)
    }

    fn addrs() -> (SocketAddr, SocketAddr) {
        (
            "198.51.100.1:4672".parse().unwrap(),
            "203.0.113.2:4672".parse().unwrap(),
        )
    }

    /// uTP over IPv6 as over IPv4 (aMule-org #2959, #2963): a stream to
    /// an expected IPv6 peer carries data both ways, its datagrams no
    /// larger than [`MAX_DATAGRAM`], the IPv6 minimum link with the NAT-T
    /// envelope and obfuscation.
    #[tokio::test]
    async fn a_stream_runs_over_ipv6() {
        let a: SocketAddr = "[2001:db8::1]:4672".parse().unwrap();
        let b: SocketAddr = "[2001:db8::2]:4672".parse().unwrap();
        let (ca, cb) = pair(a, b, 0);
        cb.expect(a.ip(), Duration::from_secs(60));
        let accept = tokio::spawn({
            let cb = cb.clone();
            async move { cb.accept().await.unwrap() }
        });
        let mut s = ca.dial(b).await.unwrap();
        let (mut r, _) = accept.await.unwrap();
        assert_eq!(r.remote_addr(), a);
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 13) as u8).collect();
        let sent = data.clone();
        let w = tokio::spawn(async move {
            s.write_all(&sent).await.unwrap();
            s.flush().await.unwrap();
            let mut back = [0u8; 2];
            s.read_exact(&mut back).await.unwrap();
            back
        });
        let mut got = vec![0u8; data.len()];
        tokio::time::timeout(Duration::from_secs(60), r.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert!(got == data);
        r.write_all(b"ok").await.unwrap();
        assert_eq!(&w.await.unwrap(), b"ok");
    }

    /// A stream opened by an expected peer carries data both ways, a
    /// megabyte through a link that loses one datagram in ten, in
    /// datagrams no larger than [`MAX_DATAGRAM`].
    #[tokio::test]
    async fn a_stream_carries_data_both_ways_through_loss() {
        let (a, b) = addrs();
        let (ca, cb) = pair(a, b, 10);
        cb.expect(a.ip(), Duration::from_secs(60));
        let accept = tokio::spawn({
            let cb = cb.clone();
            async move { cb.accept().await.unwrap() }
        });
        let mut s = ca.dial(b).await.unwrap();
        let (mut r, syn_obfuscated) = accept.await.unwrap();
        assert_eq!(r.remote_addr(), a);
        assert!(!syn_obfuscated);
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i * 7) as u8).collect();
        let sent = data.clone();
        let w = tokio::spawn(async move {
            s.write_all(&sent).await.unwrap();
            s.flush().await.unwrap();
            let mut back = [0u8; 2];
            s.read_exact(&mut back).await.unwrap();
            back
        });
        let mut got = vec![0u8; data.len()];
        tokio::time::timeout(Duration::from_secs(60), r.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert!(got == data);
        r.write_all(b"ok").await.unwrap();
        assert_eq!(&w.await.unwrap(), b"ok");
    }

    /// A SYN from a peer not expected is dropped without an answer, and
    /// the dial times out (paused clock).
    #[tokio::test(start_paused = true)]
    async fn a_peer_not_expected_cannot_open_a_stream() {
        let (a, b) = addrs();
        let (ca, _cb) = pair(a, b, 0);
        let Err(e) = ca.dial(b).await else {
            panic!("a stream to a peer that did not expect us")
        };
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    }

    fn syn() -> [u8; 20] {
        let mut d = [0u8; 20];
        d[0] = 0x41;
        d
    }

    /// The gate: SYNs from any port of an expected IP, or from anyone while
    /// open; other datagrams from those and from known endpoints; at most
    /// [`MAX_PENDING`] streams that sent no data; the SYN's obfuscation
    /// remembered.
    #[tokio::test]
    async fn the_gate_takes_only_expected_peers() {
        let (c, _out) = UtpCarrier::new(4672).unwrap();
        let b: SocketAddr = "203.0.113.2:4672".parse().unwrap();
        let moved: SocketAddr = "203.0.113.2:5000".parse().unwrap();
        let mut data = [0u8; 24];
        data[0] = 0x01;
        assert!(!c.deliver(b, &syn(), false));
        assert!(!c.deliver(b, &data, false));
        c.expect(b.ip(), Duration::from_secs(180));
        assert!(c.deliver(moved, &syn(), true), "any port of the IP");
        assert_eq!(c.peers().syn_obfuscated.get(&moved), Some(&true));
        // Eight streams that sent nothing; a ninth new one is refused
        // until one sends data.
        for p in 1..8u16 {
            assert!(c.deliver(SocketAddr::new(b.ip(), 6000 + p), &syn(), false));
        }
        assert!(!c.deliver(SocketAddr::new(b.ip(), 7000), &syn(), false));
        assert!(c.deliver(moved, &data, false));
        assert!(c.deliver(SocketAddr::new(b.ip(), 7000), &syn(), false));
        // A half-open stream holds its slot for 5 s only (aMule-org #2434).
        assert!(!c.deliver(SocketAddr::new(b.ip(), 7001), &syn(), false));
        let aged = Instant::now() - PENDING_FOR;
        if let Some(since) = c.peers().pending.get_mut(&SocketAddr::new(b.ip(), 6001)) {
            *since = aged;
        }
        assert!(c.deliver(SocketAddr::new(b.ip(), 7001), &syn(), false));
        // Open to anyone.
        let other: SocketAddr = "192.0.2.9:4672".parse().unwrap();
        assert!(!c.deliver(other, &syn(), false));
        c.open_for(Duration::from_secs(30));
        assert!(c.peers().pending.len() >= MAX_PENDING);
        c.peers().pending.clear();
        assert!(c.deliver(other, &syn(), false));
    }

    /// The frame key: set, read back, gone after its time unused.
    #[tokio::test(start_paused = true)]
    async fn frame_keys_last_while_used() {
        let (c, _out) = UtpCarrier::new(4672).unwrap();
        let b: SocketAddr = "203.0.113.2:4672".parse().unwrap();
        c.key(b, Md4Hash([7; 16]));
        assert_eq!(c.key_of(b), Some(Md4Hash([7; 16])));
        assert_eq!(c.key_of("203.0.113.2:4673".parse().unwrap()), None);
    }

    /// The ed2k peer protocol over a uTP stream runs no obfuscation
    /// handshake (aMule-org's `SetConnectionEncryption` on a uTP transport):
    /// plain both ways, the datagrams carrying the obfuscation.
    #[tokio::test]
    async fn the_ed2k_session_runs_plain_over_utp() {
        use crate::{establish, Bandwidth, ConnConfig, Handshake, Priority};
        use ed2k_codec::Packet;
        use ed2k_types::Protocol;
        let (a, b) = addrs();
        let (ca, cb) = pair(a, b, 0);
        cb.expect(a.ip(), Duration::from_secs(60));
        let cfg = || ConnConfig::new(Arc::new(Bandwidth::unlimited()));
        let server = tokio::spawn({
            let cb = cb.clone();
            async move {
                let (s, _) = cb.accept().await.unwrap();
                let hs = Handshake::Incoming {
                    own_hash: Md4Hash([0x42; 16]),
                    max_padding: 16,
                    require: false,
                };
                let (mut r, mut w) = establish(s, hs, cfg()).await.unwrap();
                let p = r.recv().await.unwrap().unwrap();
                w.send(&p, Priority::Standard).await.unwrap();
                w.is_obfuscated()
            }
        });
        let s = ca.dial(b).await.unwrap();
        let (mut r, mut w) = establish(s, Handshake::Plain, cfg()).await.unwrap();
        let p = Packet::new(Protocol::Emule, 0x60u8, b"over utp".to_vec());
        w.send(&p, Priority::Standard).await.unwrap();
        assert_eq!(r.recv().await.unwrap().unwrap(), p);
        assert!(!w.is_obfuscated() && !server.await.unwrap());
    }

    /// A key frame keys an endpoint a rendezvous announced that no hash
    /// keys yet; never one already keyed, nor one from an address nobody
    /// announced.
    #[tokio::test]
    async fn key_frames_key_only_announced_unkeyed_endpoints() {
        let (c, _out) = UtpCarrier::new(0).unwrap();
        let a: SocketAddr = "192.0.2.1:4672".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:4672".parse().unwrap();
        assert!(!c.key_frame(a, Md4Hash([1; 16])), "not announced");
        c.expect(a.ip(), Duration::from_secs(30));
        c.expect(b.ip(), Duration::from_secs(30));
        assert!(c.key_frame(a, Md4Hash([1; 16])));
        assert_eq!(c.key_of(a), Some(Md4Hash([1; 16])));
        c.key(b, Md4Hash([2; 16]));
        assert!(
            !c.key_frame(b, Md4Hash([3; 16])),
            "a vouched hash outranks it"
        );
        assert_eq!(c.key_of(b), Some(Md4Hash([2; 16])));
    }
}
