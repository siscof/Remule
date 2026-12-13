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
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use librqbit_utp::{SocketOpts, Transport, UtpSocket, UtpSocketUdp};
use tokio::sync::mpsc;

pub use librqbit_utp::UtpStream;

/// `UTP_SYN_TIMEOUT`-like: how long a dial waits for the SYN-ACK (libutp
/// gives up after about 21 s: resends at 3, 6 and 12 s).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(21);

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

/// The peers a SYN is taken from, until when.
#[derive(Debug, Default)]
struct Gate {
    expected: HashMap<SocketAddr, Instant>,
}

impl Gate {
    fn allows(&mut self, from: SocketAddr, now: Instant) -> bool {
        self.expected.retain(|_, until| *until > now);
        self.expected.contains_key(&from)
    }
}

/// uTP over a datagram carrier: dial, accept from expected peers.
pub struct UtpCarrier {
    socket: Arc<UtpSocket<ChannelTransport, Env>>,
    inbound: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    gate: Mutex<Gate>,
    /// Peers with a stream (dialled or accepted): their datagrams pass the
    /// gate whatever it says.
    known: Mutex<HashMap<SocketAddr, Instant>>,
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

impl UtpCarrier {
    /// A carrier for the socket at `local` (for the uTP layer's logs):
    /// what to send comes out of the returned receiver, as (datagram,
    /// destination). Needs a tokio runtime.
    pub fn new(local: SocketAddr) -> std::io::Result<(UtpCarrier, Outgoing)> {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::channel(INBOUND_QUEUE);
        let transport = ChannelTransport {
            local,
            inbound: Mutex::new(in_rx),
            outbound: out_tx,
        };
        let opts = SocketOpts {
            // A NAT-T frame takes two bytes of the datagram (`0xB2 0x00`).
            link_mtu: std::num::NonZeroUsize::new(1400),
            ..Default::default()
        };
        let socket = UtpSocket::new_with_opts(transport, Env::default(), opts)
            .map_err(std::io::Error::other)?;
        Ok((
            UtpCarrier {
                socket,
                inbound: in_tx,
                gate: Mutex::default(),
                known: Mutex::default(),
            },
            out_rx,
        ))
    }

    /// `ExpectNatTPeer`: take a SYN from `peer` until `for_` has passed.
    pub fn expect(&self, peer: SocketAddr, for_: Duration) {
        self.gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .expected
            .insert(peer, Instant::now() + for_);
    }

    fn know(&self, peer: SocketAddr) {
        self.known
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer, Instant::now() + KNOWN_FOR);
    }

    /// A uTP datagram from `from` (its NAT-T frame taken off). `false` when
    /// it was dropped: a SYN from a peer not expected, a datagram from one
    /// neither expected nor known, or a full queue.
    pub fn deliver(&self, from: SocketAddr, datagram: &[u8]) -> bool {
        let now = Instant::now();
        let expected = self
            .gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allows(from, now);
        let known = {
            let mut k = self.known.lock().unwrap_or_else(|e| e.into_inner());
            k.retain(|_, until| *until > now);
            k.contains_key(&from)
        };
        if !(expected || (known && !is_syn(datagram))) {
            return false;
        }
        if expected && is_syn(datagram) {
            self.know(from);
        }
        self.inbound.try_send((datagram.to_vec(), from)).is_ok()
    }

    /// A stream to `peer`, within [`DIAL_TIMEOUT`].
    pub async fn dial(&self, peer: SocketAddr) -> std::io::Result<UtpStream> {
        self.know(peer);
        match tokio::time::timeout(DIAL_TIMEOUT, self.socket.connect(peer)).await {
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

    /// The next stream an expected peer opened.
    pub async fn accept(&self) -> std::io::Result<UtpStream> {
        self.socket.accept().await.map_err(std::io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Two carriers joined in memory, `loss` in every `n` datagrams lost
    /// each way (0: none).
    fn pair(a: SocketAddr, b: SocketAddr, lose_every: usize) -> (Arc<UtpCarrier>, Arc<UtpCarrier>) {
        let (ca, mut out_a) = UtpCarrier::new(a).unwrap();
        let (cb, mut out_b) = UtpCarrier::new(b).unwrap();
        let (ca, cb) = (Arc::new(ca), Arc::new(cb));
        let (ta, tb) = (cb.clone(), ca.clone());
        tokio::spawn(async move {
            let mut n = 0;
            while let Some((d, to)) = out_a.recv().await {
                n += 1;
                if to == b && (lose_every == 0 || n % lose_every != 0) {
                    ta.deliver(a, &d);
                }
            }
        });
        tokio::spawn(async move {
            let mut n = 0;
            while let Some((d, to)) = out_b.recv().await {
                n += 1;
                if to == a && (lose_every == 0 || n % lose_every != 0) {
                    tb.deliver(b, &d);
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

    /// A stream opened by an expected peer carries data both ways, a
    /// megabyte through a link that loses one datagram in ten.
    #[tokio::test]
    async fn a_stream_carries_data_both_ways_through_loss() {
        let (a, b) = addrs();
        let (ca, cb) = pair(a, b, 10);
        cb.expect(a, Duration::from_secs(60));
        let accept = tokio::spawn({
            let cb = cb.clone();
            async move { cb.accept().await.unwrap() }
        });
        let mut s = ca.dial(b).await.unwrap();
        let mut r = accept.await.unwrap();
        assert_eq!(r.remote_addr(), a);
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
        let (ca, cb) = pair(a, b, 0);
        let _ = cb;
        let Err(e) = ca.dial(b).await else {
            panic!("a stream to a peer that did not expect us")
        };
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    }

    /// The SYN gate: SYNs only from expected peers; other datagrams from
    /// those and from peers we dialled.
    #[tokio::test]
    async fn the_gate_takes_only_expected_peers() {
        let (a, b) = addrs();
        let (c, _out) = UtpCarrier::new(a).unwrap();
        let mut syn = [0u8; 20];
        syn[0] = 0x41;
        let mut data = [0u8; 20];
        data[0] = 0x01;
        assert!(!c.deliver(b, &syn));
        assert!(!c.deliver(b, &data));
        c.expect(b, Duration::from_secs(60));
        assert!(c.deliver(b, &syn));
        let other: SocketAddr = "192.0.2.9:4672".parse().unwrap();
        c.know(other);
        assert!(c.deliver(other, &data));
        assert!(!c.deliver(other, &syn), "known is not expected");
    }

    /// The ed2k peer protocol, obfuscated, over a uTP stream.
    #[tokio::test]
    async fn an_obfuscated_ed2k_session_runs_over_utp() {
        use crate::{establish, Bandwidth, ConnConfig, Handshake, Priority};
        use ed2k_codec::Packet;
        use ed2k_types::{Md4Hash, Protocol};
        let (a, b) = addrs();
        let (ca, cb) = pair(a, b, 0);
        cb.expect(a, Duration::from_secs(60));
        let hash = Md4Hash([0x42; 16]);
        let cfg = || ConnConfig::new(Arc::new(Bandwidth::unlimited()));
        let server = tokio::spawn({
            let cb = cb.clone();
            async move {
                let s = cb.accept().await.unwrap();
                let hs = Handshake::Incoming {
                    own_hash: hash,
                    max_padding: 16,
                    require: true,
                };
                let (mut r, mut w) = establish(s, hs, cfg()).await.unwrap();
                let p = r.recv().await.unwrap().unwrap();
                w.send(&p, Priority::Standard).await.unwrap();
                w.is_obfuscated()
            }
        });
        let s = ca.dial(b).await.unwrap();
        let hs = Handshake::Client {
            target: hash,
            max_padding: 16,
        };
        let (mut r, mut w) = establish(s, hs, cfg()).await.unwrap();
        let p = Packet::new(Protocol::Emule, 0x60u8, b"over utp".to_vec());
        w.send(&p, Priority::Standard).await.unwrap();
        assert_eq!(r.recv().await.unwrap().unwrap(), p);
        assert!(w.is_obfuscated() && server.await.unwrap());
    }
}
