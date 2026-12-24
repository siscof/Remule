// SPDX-License-Identifier: GPL-2.0-or-later
//! QUIC streams over a datagram carrier, for NAT traversal (aMule-org's
//! NAT_T_Protocol.md: Sender behavior, Who may open a uTP or QUIC stream,
//! Inbound QUIC admission).
//!
//! aMule carries QUIC only in the client UDP socket's NAT-T frames
//! (`0xB2 0x01`). [`QuicCarrier`] runs a quinn endpoint over such a
//! carrier, as [`crate::utp::UtpCarrier`] runs uTP: what it sends comes out
//! of a channel for the caller to frame, obfuscate and send; what arrives
//! is handed in with [`QuicCarrier::deliver`], which drops before quinn
//! sees it an Initial from an address no rendezvous announced, and
//! anything from an address that has neither a connection nor an
//! announcement (no Retry, no stateless reset: nothing is sent back). A
//! connection so never follows its peer to another IP, only to another
//! port.
//!
//! The connection is as eMuleAI's and eMuleQt's: TLS 1.3 with the ALPN
//! `ed2k-ai-natt-quic-v1`, an ephemeral self-signed ECDSA P-256
//! certificate that nobody checks (the peer is who its EAQN1 proof and
//! then its hello say), BBR, datagrams of at most 1222 bytes without path
//! MTU discovery, 60 s idle timeout, a PING after 15 s quiet. Each side
//! opens one bidirectional stream, writes its EAQN1 proof first, then its
//! eD2k data, and reads the first stream the peer sends on: the peer's own,
//! or ours when the peer answers there (aMule 3.2.0). Inbound, every
//! address is proved with a Retry first (its token good for 10 s), then at
//! most 256 connections, 16 per address scope and one new one per scope a
//! second; the handshake must end within 10 s, and the proof within 20 s
//! of the first datagram. A dial sends its last handshake datagram again
//! every 250 ms, twelve times, until a datagram from the peer comes, as
//! eMuleAI and eMuleQt do (aMule-org #2796).

use std::collections::HashMap;
use std::io::IoSliceMut;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ed2k_types::Md4Hash;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// What the carrier sends: (datagram, destination), for the caller to
/// frame as `0xB2 0x01`.
pub type Outgoing = mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>;

/// The largest QUIC datagram: with the NAT-T envelope and the obfuscation
/// header it fits the IPv6 minimum link.
pub const MAX_DATAGRAM: u16 = 1222;
/// The handshake gives up after this.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection with no valid proof this long after it began is closed.
pub const PROOF_TIMEOUT: Duration = Duration::from_secs(20);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// A Retry token is good this long.
pub const RETRY_TOKEN_FOR: Duration = Duration::from_secs(10);
pub const MAX_CONNECTIONS: usize = 256;
pub const MAX_PER_SCOPE: usize = 16;
/// A rendezvous's peer may open a stream this long ("3 minutes").
const KNOWN_FOR: Duration = Duration::from_secs(30 * 60);
const INBOUND_QUEUE: usize = 1024;

/// `RateLimitScope`: one IPv4 address, or one IPv6 /64.
fn scope(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

/// quinn runs on a `[::]` local address, so it names an IPv4 peer by its
/// `::ffff:` mapped form; the carrier's callers name it plainly.
fn to_quinn(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V4(v4) => SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port())),
        v6 => v6,
    }
}

fn from_quinn(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::from((v4, v6.port())),
            None => a,
        },
        v4 => v4,
    }
}

/// A long-header Initial (RFC 9000 17.2.2; version 1's type bits 00).
fn is_initial(d: &[u8]) -> bool {
    d.first()
        .is_some_and(|b| b & 0xC0 == 0xC0 && (b >> 4) & 0x03 == 0)
}

#[derive(Debug, Default)]
struct Gate {
    expected: HashMap<IpAddr, Instant>,
    open_until: Option<Instant>,
    /// Addresses with a connection, dialled or taken.
    known: HashMap<IpAddr, Instant>,
    /// When each address's last admitted Initial came.
    initials: HashMap<IpAddr, Instant>,
}

impl Gate {
    fn expects(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.expected.retain(|_, t| *t > now);
        self.open_until.is_some_and(|t| t > now) || self.expected.contains_key(&ip)
    }

    fn knows(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.known.retain(|_, t| *t > now);
        self.known.contains_key(&ip)
    }
}

/// `kQuicDialResendMs`, `kQuicDialResendCount` (aMule-org #2796): a dial's
/// last handshake datagram goes again this often, this many times.
pub const DIAL_RESEND_EVERY: Duration = Duration::from_millis(250);
pub const DIAL_RESENDS: u8 = 12;

/// The dials no datagram from the peer has answered yet, each with the run
/// of resends of its last long-header datagram (aMule-org #2796): its first
/// Initial can reach the peer's NAT before the peer's punch opens it, and
/// quinn's own probe timer waits too long for a NAT's mapping.
#[derive(Debug, Default)]
struct Resends(HashMap<SocketAddr, Option<Run>>);

#[derive(Debug)]
struct Run {
    datagram: Vec<u8>,
    left: u8,
    next: Instant,
}

impl Resends {
    /// What is due at `now`, each counted.
    fn due(&mut self, now: Instant) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut out = Vec::new();
        for (to, run) in self.0.iter_mut() {
            if let Some(r) = run.as_mut().filter(|r| r.next <= now) {
                out.push((r.datagram.clone(), *to));
                r.left -= 1;
                r.next = now + DIAL_RESEND_EVERY;
                if r.left == 0 {
                    *run = None;
                }
            }
        }
        out
    }
}

/// The datagram socket quinn runs on: datagrams in from a channel, out to
/// one, one datagram per transmit.
#[derive(Debug)]
struct FrameSocket {
    local: SocketAddr,
    inbound: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    outbound: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    resends: Arc<Mutex<Resends>>,
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for FrameSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, t: &Transmit) -> std::io::Result<()> {
        // One datagram per transmit (max_transmit_segments is 1).
        let to = from_quinn(t.destination);
        // A dial's long-header datagram starts a new run of resends.
        if t.contents.first().is_some_and(|b| b & 0x80 != 0) {
            let mut r = self.resends.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(run) = r.0.get_mut(&to) {
                *run = Some(Run {
                    datagram: t.contents.to_vec(),
                    left: DIAL_RESENDS,
                    next: Instant::now() + DIAL_RESEND_EVERY,
                });
            }
        }
        let _ = self.outbound.send((t.contents.to_vec(), to));
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let mut rx = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
        match rx.poll_recv(cx) {
            Poll::Ready(Some((d, from))) => {
                let n = d.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&d[..n]);
                meta[0] = RecvMeta {
                    addr: to_quinn(from),
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Skips the certificate chain, which nobody checks, and still verifies
/// the TLS 1.3 handshake signature.
#[derive(Debug)]
struct NoChain(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoChain {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The stream and connection flow-control windows, and the data sent
/// unacknowledged: aMule-org #2606 lets ngtcp2 grow them to 8 MiB, so one
/// stream is not held to 256 KiB a round trip.
pub const FLOW_WINDOW: u32 = 8 * 1024 * 1024;

fn transport() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.stream_receive_window(FLOW_WINDOW.into())
        .receive_window(FLOW_WINDOW.into())
        .send_window(u64::from(FLOW_WINDOW))
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("small")))
        .keep_alive_interval(Some(KEEP_ALIVE))
        .initial_mtu(MAX_DATAGRAM)
        .min_mtu(MAX_DATAGRAM)
        .mtu_discovery_config(None)
        .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    t
}

fn configs() -> std::io::Result<(quinn::ServerConfig, quinn::ClientConfig)> {
    let err = |e: &dyn std::fmt::Display| std::io::Error::other(e.to_string());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ck = rcgen::generate_simple_self_signed(vec!["amule".to_owned()]).map_err(|e| err(&e))?;
    let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| err(&e))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| err(&e))?;
    server.alpn_protocols = vec![ed2k_alpn()];
    let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| err(&e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoChain(provider)))
        .with_no_client_auth();
    client.alpn_protocols = vec![ed2k_alpn()];
    let transport = Arc::new(transport());
    let mut s = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server).map_err(|e| err(&e))?,
    ));
    s.transport_config(transport.clone())
        .retry_token_lifetime(RETRY_TOKEN_FOR)
        .migration(true);
    let mut c = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client).map_err(|e| err(&e))?,
    ));
    c.transport_config(transport);
    Ok((s, c))
}

fn ed2k_alpn() -> Vec<u8> {
    b"ed2k-ai-natt-quic-v1".to_vec()
}

/// How long a stream dropped waits for the peer to acknowledge what it
/// sent before the connection closes (eMuleAI never answers our FIN).
pub const CLOSE_WITHIN: Duration = Duration::from_secs(10);

/// A QUIC stream: what we write on the stream we opened, what the peer
/// writes on the first stream it sent on; the other halves kept (dropping
/// a receive half would stop the peer's sending). Dropped, it sends its
/// FIN and closes the connection once the peer acknowledged all it sent,
/// at most [`CLOSE_WITHIN`] later, at once when the peer's FIN came.
pub struct QuicStream {
    conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _spare: (Option<quinn::SendStream>, Option<quinn::RecvStream>),
    peer_hash: Md4Hash,
    /// The peer's FIN was read.
    peer_done: bool,
    /// An inbound connection's admission slot, given back with the stream.
    slot: Option<Slot>,
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        let _ = self.send.finish();
        let conn = self.conn.clone();
        if self.peer_done {
            conn.close(0u32.into(), b"");
            return;
        }
        let acked = self.send.stopped();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = tokio::time::timeout(CLOSE_WITHIN, acked).await;
                conn.close(0u32.into(), b"");
            });
        } else {
            conn.close(0u32.into(), b"");
        }
    }
}

/// An inbound connection's place in the per-scope limit.
struct Slot {
    admission: Arc<Mutex<Admission>>,
    scope: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut a = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = a.per_scope.get_mut(&self.scope) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                a.per_scope.remove(&self.scope);
            }
        }
    }
}

impl QuicStream {
    pub fn remote_addr(&self) -> SocketAddr {
        from_quinn(self.conn.remote_address())
    }

    /// The user hash the peer's EAQN1 proof named.
    pub fn peer_hash(&self) -> Md4Hash {
        self.peer_hash
    }
}

impl std::fmt::Debug for QuicStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicStream")
            .field("peer", &self.conn.remote_address())
            .finish_non_exhaustive()
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.recv).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() == before && buf.remaining() > 0 {
            self.peer_done = true;
        }
        r
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf).map_err(std::io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// Open our stream with our proof, and take the peer's: on its own stream
/// or on ours, whichever comes first, from `expected` when we know whom we
/// meet.
async fn streams(
    conn: quinn::Connection,
    ours: Md4Hash,
    expected: Option<Md4Hash>,
) -> std::io::Result<QuicStream> {
    let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned());
    let (mut send, mut own_recv) = conn.open_bi().await.map_err(std::io::Error::other)?;
    send.write_all(&ed2k_peer_proof(ours, expected))
        .await
        .map_err(std::io::Error::other)?;
    let mut proof = [0u8; 37];
    let (recv, spare) = tokio::select! {
        r = own_recv.read_exact(&mut proof) => {
            r.map_err(std::io::Error::other)?;
            (own_recv, (None, None))
        }
        r = conn.accept_bi() => {
            let (s2, mut r2) = r.map_err(std::io::Error::other)?;
            r2.read_exact(&mut proof).await.map_err(std::io::Error::other)?;
            (r2, (Some(s2), Some(own_recv)))
        }
    };
    let peer_hash = check_proof(&proof, ours, expected).ok_or_else(|| bad("bad EAQN1 proof"))?;
    Ok(QuicStream {
        conn,
        send,
        recv,
        _spare: spare,
        peer_hash,
        peer_done: false,
        slot: None,
    })
}

/// The EAQN1 proof (see `ed2k_peer::natt::proof`; here to keep this crate
/// free of the peer protocol).
fn ed2k_peer_proof(ours: Md4Hash, peer: Option<Md4Hash>) -> [u8; 37] {
    let mut p = [0u8; 37];
    p[..5].copy_from_slice(b"EAQN1");
    p[5..21].copy_from_slice(&ours.0);
    if let Some(h) = peer {
        p[21..37].copy_from_slice(&h.0);
    }
    p
}

fn check_proof(p: &[u8; 37], ours: Md4Hash, expected: Option<Md4Hash>) -> Option<Md4Hash> {
    if &p[..5] != b"EAQN1" {
        return None;
    }
    let target = &p[21..37];
    if target != [0; 16] && target != ours.0 {
        return None;
    }
    let sender = Md4Hash(p[5..21].try_into().unwrap());
    expected.is_none_or(|e| e == sender).then_some(sender)
}

/// The inbound limits.
#[derive(Debug, Default)]
struct Admission {
    per_scope: HashMap<IpAddr, usize>,
    last_new: HashMap<IpAddr, Instant>,
}

/// What rendezvous vouched for an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Voucher {
    /// No hash: any sender's proof is taken.
    Any,
    /// The accepted connection's proof must name this one.
    Peer(Md4Hash),
    /// Two rendezvous vouched different peers: refused.
    Conflict,
}

impl Voucher {
    /// Another rendezvous's word for the same endpoint: a hash replaces
    /// none, none keeps a hash, two different hashes conflict.
    fn merge(self, hash: Option<Md4Hash>) -> Voucher {
        match (self, hash) {
            (v, None) => v,
            (Voucher::Any, Some(h)) => Voucher::Peer(h),
            (Voucher::Peer(p), Some(h)) if p == h => self,
            (_, Some(_)) => Voucher::Conflict,
        }
    }
}

#[derive(Debug, Default)]
struct Vouched(HashMap<SocketAddr, (Voucher, Instant)>);

/// QUIC over a datagram carrier: dial, and take connections from expected
/// peers.
pub struct QuicCarrier {
    endpoint: quinn::Endpoint,
    client: quinn::ClientConfig,
    inbound: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    gate: Arc<Mutex<Gate>>,
    vouched: Arc<Mutex<Vouched>>,
    ours: Md4Hash,
    accepted: tokio::sync::Mutex<mpsc::Receiver<QuicStream>>,
    accepter: tokio::task::JoinHandle<()>,
    resends: Arc<Mutex<Resends>>,
    resender: tokio::task::JoinHandle<()>,
}

impl Drop for QuicCarrier {
    fn drop(&mut self) {
        self.accepter.abort();
        self.resender.abort();
        self.endpoint.close(0u32.into(), b"");
    }
}

impl std::fmt::Debug for QuicCarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicCarrier").finish_non_exhaustive()
    }
}

impl QuicCarrier {
    /// A carrier for the client UDP socket on `port`, as user `ours`: what
    /// to send comes out of the returned receiver. Needs a tokio runtime.
    pub fn new(port: u16, ours: Md4Hash) -> std::io::Result<(QuicCarrier, Outgoing)> {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::channel(INBOUND_QUEUE);
        let resends: Arc<Mutex<Resends>> = Arc::default();
        let resender = {
            let (resends, out) = (resends.clone(), out_tx.clone());
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(25));
                loop {
                    tick.tick().await;
                    let due = resends
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .due(Instant::now());
                    for d in due {
                        if out.send(d).is_err() {
                            return;
                        }
                    }
                }
            })
        };
        let socket = Arc::new(FrameSocket {
            local: SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
            inbound: Mutex::new(in_rx),
            outbound: out_tx,
            resends: resends.clone(),
        });
        let (server, client) = configs()?;
        let mut ec = quinn::EndpointConfig::default();
        ec.max_udp_payload_size(MAX_DATAGRAM)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            ec,
            Some(server),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        let gate: Arc<Mutex<Gate>> = Arc::default();
        let vouched: Arc<Mutex<Vouched>> = Arc::default();
        let (acc_tx, acc_rx) = mpsc::channel(16);
        let accepter = tokio::spawn(accept_loop(
            endpoint.clone(),
            ours,
            gate.clone(),
            vouched.clone(),
            acc_tx,
        ));
        Ok((
            QuicCarrier {
                endpoint,
                client,
                inbound: in_tx,
                gate,
                vouched,
                ours,
                accepted: tokio::sync::Mutex::new(acc_rx),
                accepter,
                resends,
                resender,
            },
            out_rx,
        ))
    }

    /// `ExpectNatTPeer`: take an Initial from any port of `ip` for `for_`;
    /// `hash`, when the rendezvous gave one for `at`, is what that
    /// endpoint's proof must name.
    pub fn expect(&self, at: SocketAddr, hash: Option<Md4Hash>, for_: Duration) {
        let now = Instant::now();
        let until = now + for_;
        let mut g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.expected.entry(at.ip()).or_insert(until);
        *e = (*e).max(until);
        let mut v = self.vouched.lock().unwrap_or_else(|e| e.into_inner());
        v.0.retain(|_, (_, t)| now.saturating_duration_since(*t) < Duration::from_secs(30));
        let was = v.0.get(&at).map_or(Voucher::Any, |(w, _)| *w);
        v.0.insert(at, (was.merge(hash), now));
    }

    /// Take an Initial from anyone for `for_`.
    pub fn open_for(&self, for_: Duration) {
        let until = Instant::now() + for_;
        let mut g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        g.open_until = Some(g.open_until.map_or(until, |t| t.max(until)));
    }

    /// A QUIC datagram from `from`, its frame taken off. `false` when it was
    /// dropped: an Initial no announcement admits, or anything from an
    /// address with neither a connection nor an announcement.
    pub fn deliver(&self, from: SocketAddr, datagram: &[u8]) -> bool {
        let now = Instant::now();
        {
            let mut g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
            // Only an Initial may come on an announcement; anything else
            // needs a connection with that IP.
            let initial = is_initial(datagram);
            let ok = g.knows(from.ip(), now) || (initial && g.expects(from.ip(), now));
            if !ok {
                return false;
            }
            if initial {
                g.initials
                    .retain(|_, t| now.saturating_duration_since(*t) < KNOWN_FOR);
                g.initials.insert(from.ip(), now);
            }
        }
        // The peer's first datagram ends our dial's resends.
        self.resends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .remove(&from);
        self.inbound.try_send((datagram.to_vec(), from)).is_ok()
    }

    /// Whether an admitted Initial came from `ip` in the last `within` (the
    /// peer dialled us over QUIC: no dial-back owed).
    pub fn initial_from(&self, ip: IpAddr, within: Duration) -> bool {
        let g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        g.initials.get(&ip).is_some_and(|t| t.elapsed() < within)
    }

    fn know(&self, ip: IpAddr) {
        self.gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .known
            .insert(ip, Instant::now() + KNOWN_FOR);
    }

    /// A stream to the peer `peer` at `at`: the handshake within 10 s, then
    /// its proof, which must name `peer`.
    pub async fn dial(&self, at: SocketAddr, peer: Md4Hash) -> std::io::Result<QuicStream> {
        // A full table refuses the dial before it takes a slot, which an
        // accept would need (aMule-org #2204).
        if self.endpoint.open_connections() >= MAX_CONNECTIONS {
            return Err(std::io::Error::other("the QUIC connection table is full"));
        }
        self.know(at.ip());
        // Resent while unanswered, the resends ended however the
        // handshake does, a dropped dial included.
        struct Dialling<'a>(&'a Mutex<Resends>, SocketAddr);
        impl Drop for Dialling<'_> {
            fn drop(&mut self) {
                self.0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .0
                    .remove(&self.1);
            }
        }
        self.resends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .insert(at, None);
        let dialling = Dialling(&self.resends, at);
        let connecting = self
            .endpoint
            .connect_with(self.client.clone(), to_quinn(at), "amule")
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no QUIC answer"))?
            .map_err(std::io::Error::other)?;
        drop(dialling);
        tokio::time::timeout(PROOF_TIMEOUT, streams(conn, self.ours, Some(peer)))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no EAQN1 proof"))?
    }

    /// The next stream an expected peer opened. Cancellation-safe.
    pub async fn accept(&self) -> std::io::Result<QuicStream> {
        self.accepted.lock().await.recv().await.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the QUIC endpoint is gone")
        })
    }
}

/// One task alone awaits quinn's accept (as the uTP carrier's): proves the
/// address with a Retry, applies the limits, and hands over the streams.
async fn accept_loop(
    endpoint: quinn::Endpoint,
    ours: Md4Hash,
    gate: Arc<Mutex<Gate>>,
    vouched: Arc<Mutex<Vouched>>,
    out: mpsc::Sender<QuicStream>,
) {
    let admission: Arc<Mutex<Admission>> = Arc::default();
    while let Some(incoming) = endpoint.accept().await {
        if !incoming.remote_address_validated() {
            if incoming.may_retry() {
                let _ = incoming.retry();
            } else {
                incoming.ignore();
            }
            continue;
        }
        let from = from_quinn(incoming.remote_address());
        let s = scope(from.ip());
        let now = Instant::now();
        {
            let mut a = admission.lock().unwrap_or_else(|e| e.into_inner());
            let n = a.per_scope.get(&s).copied().unwrap_or(0);
            let recent = a
                .last_new
                .get(&s)
                .is_some_and(|t| now.saturating_duration_since(*t) < Duration::from_secs(1));
            if endpoint.open_connections() >= MAX_CONNECTIONS || n >= MAX_PER_SCOPE || recent {
                incoming.ignore();
                continue;
            }
            a.last_new
                .retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(1));
            a.last_new.insert(s, now);
            *a.per_scope.entry(s).or_default() += 1;
        }
        let voucher = {
            let v = vouched.lock().unwrap_or_else(|e| e.into_inner());
            v.0.get(&from)
                .filter(|(_, t)| now.saturating_duration_since(*t) < Duration::from_secs(30))
                .map_or(Voucher::Any, |(w, _)| *w)
        };
        let expected = match voucher {
            Voucher::Any => None,
            Voucher::Peer(h) => Some(h),
            Voucher::Conflict => {
                incoming.ignore();
                continue;
            }
        };
        gate.lock()
            .unwrap_or_else(|e| e.into_inner())
            .known
            .insert(from.ip(), now + KNOWN_FOR);
        let slot = Slot {
            admission: admission.clone(),
            scope: s,
        };
        let out = out.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let r = async {
                let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming)
                    .await
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
                    .map_err(std::io::Error::other)?;
                let left = PROOF_TIMEOUT.saturating_sub(started.elapsed());
                tokio::time::timeout(left, streams(conn, ours, expected))
                    .await
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
            }
            .await;
            // The stream holds the slot from now on; a failed one gives it
            // back here.
            if let Ok(mut stream) = r {
                stream.slot = Some(slot);
                let _ = out.send(stream).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Two carriers joined in memory, one datagram in `lose_every` lost on
    /// the way from `a` (0: none); every datagram checked for its size.
    fn pair(
        a: SocketAddr,
        b: SocketAddr,
        lose_every: usize,
    ) -> (Arc<QuicCarrier>, Arc<QuicCarrier>, Arc<Mutex<usize>>) {
        let (ca, mut out_a) = QuicCarrier::new(a.port(), Md4Hash([0xA1; 16])).unwrap();
        let (cb, mut out_b) = QuicCarrier::new(b.port(), Md4Hash([0xB2; 16])).unwrap();
        let (ca, cb) = (Arc::new(ca), Arc::new(cb));
        let sent_by_b: Arc<Mutex<usize>> = Arc::default();
        {
            let to_b = cb.clone();
            tokio::spawn(async move {
                let mut n = 0;
                while let Some((d, _)) = out_a.recv().await {
                    assert!(d.len() <= MAX_DATAGRAM as usize, "{} bytes", d.len());
                    n += 1;
                    if lose_every != 0 && n % lose_every == 0 {
                        continue;
                    }
                    to_b.deliver(a, &d);
                }
            });
            let (to_a, sent) = (ca.clone(), sent_by_b.clone());
            tokio::spawn(async move {
                while let Some((d, _)) = out_b.recv().await {
                    assert!(d.len() <= MAX_DATAGRAM as usize);
                    *sent.lock().unwrap() += 1;
                    to_a.deliver(b, &d);
                }
            });
        }
        (ca, cb, sent_by_b)
    }

    const A: &str = "198.51.100.1:4672";
    const B: &str = "203.0.113.2:4672";

    /// A megabyte each way through a link losing one datagram in ten, the
    /// dialled side expecting the dialler (Retry and all), the proofs
    /// naming each other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_megabyte_each_way_over_a_lossy_link() {
        let (a, b): (SocketAddr, SocketAddr) = (A.parse().unwrap(), B.parse().unwrap());
        let (ca, cb, _) = pair(a, b, 10);
        cb.expect(a, Some(Md4Hash([0xA1; 16])), Duration::from_secs(180));
        let accept = tokio::spawn({
            let cb = cb.clone();
            async move { cb.accept().await.unwrap() }
        });
        let mut s = ca.dial(b, Md4Hash([0xB2; 16])).await.unwrap();
        let mut r = accept.await.unwrap();
        assert_eq!(s.peer_hash(), Md4Hash([0xB2; 16]));
        assert_eq!(r.peer_hash(), Md4Hash([0xA1; 16]));
        let data: Vec<u8> = (0..1 << 20).map(|i| (i * 7 % 251) as u8).collect();
        let (d1, d2) = (data.clone(), data.clone());
        let w1 = tokio::spawn(async move {
            s.write_all(&d1).await.unwrap();
            let mut got = vec![0u8; 1 << 20];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, d1);
            s
        });
        r.write_all(&d2).await.unwrap();
        let mut got = vec![0u8; 1 << 20];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, data);
        let _s = tokio::time::timeout(Duration::from_secs(60), w1)
            .await
            .unwrap()
            .unwrap();
    }

    /// An Initial from an address no rendezvous announced is dropped, and
    /// nothing goes back; a proof naming another peer fails the dial.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unexpected_peers_and_wrong_proofs() {
        let (a, b): (SocketAddr, SocketAddr) = (A.parse().unwrap(), B.parse().unwrap());
        let (ca, cb, sent_by_b) = pair(a, b, 0);
        let r = tokio::time::timeout(Duration::from_secs(3), ca.dial(b, Md4Hash([0xB2; 16]))).await;
        assert!(r.is_err() || r.unwrap().is_err());
        assert_eq!(
            *sent_by_b.lock().unwrap(),
            0,
            "no Retry, no reset: nothing sent back"
        );
        cb.expect(a, None, Duration::from_secs(180));
        let e = ca.dial(b, Md4Hash([0x99; 16])).await;
        assert!(e.is_err(), "its proof names another peer");
    }

    /// Anything from an address with neither a connection nor an
    /// announcement is dropped before quinn sees it.
    #[tokio::test]
    async fn the_gate() {
        let (c, _out) = QuicCarrier::new(4672, Md4Hash([1; 16])).unwrap();
        let x: SocketAddr = "192.0.2.9:4672".parse().unwrap();
        let initial = [0xC3u8, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let short = [0x43u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert!(!c.deliver(x, &initial));
        assert!(!c.deliver(x, &short));
        assert!(!c.initial_from(x.ip(), Duration::from_secs(5)));
        c.expect(x, None, Duration::from_secs(1));
        assert!(c.deliver(x, &initial));
        assert!(
            c.initial_from(x.ip(), Duration::from_secs(5)),
            "its Initial came"
        );
        assert!(!c.deliver(x, &short), "no connection yet");
        assert!(
            !c.deliver("192.0.2.10:4672".parse().unwrap(), &short),
            "another IP"
        );
        c.open_for(Duration::from_secs(1));
        assert!(c.deliver("192.0.2.11:1".parse().unwrap(), &initial));
    }

    /// aMule-org #2796: a dial nobody answers sends its Initial again every
    /// 250 ms, twelve times at most; the peer's first datagram ends it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dial_resends_its_handshake_until_the_peer_answers() {
        let b: SocketAddr = B.parse().unwrap();
        let (ca, mut out) = QuicCarrier::new(4672, Md4Hash([0xA1; 16])).unwrap();
        let ca = Arc::new(ca);
        let dial = {
            let ca = ca.clone();
            tokio::spawn(async move { ca.dial(b, Md4Hash([0xB2; 16])).await })
        };
        let (first, to) = out.recv().await.unwrap();
        assert_eq!(to, b);
        assert!(first[0] & 0x80 != 0, "a long header");
        let t0 = Instant::now();
        let mut copies = 0;
        while t0.elapsed() < Duration::from_millis(900) {
            if let Ok(Some((d, _))) =
                tokio::time::timeout(Duration::from_millis(50), out.recv()).await
            {
                copies += usize::from(d == first);
            }
        }
        assert!((2..=4).contains(&copies), "{copies} copies in 900 ms");
        // An answer (any datagram the gate lets through) ends the run.
        ca.deliver(b, &[0x40, 1, 2, 3]);
        assert!(!ca.resends.lock().unwrap().0.contains_key(&b));
        while tokio::time::timeout(Duration::from_millis(10), out.recv())
            .await
            .is_ok()
        {}
        let mut after = 0;
        let t1 = Instant::now();
        while t1.elapsed() < Duration::from_millis(600) {
            if let Ok(Some((d, _))) =
                tokio::time::timeout(Duration::from_millis(50), out.recv()).await
            {
                after += usize::from(d == first);
            }
        }
        assert_eq!(after, 0);
        dial.abort();
    }

    /// A peer that opens no stream of its own and answers on ours (aMule
    /// 3.2.0): its proof and data are read there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_answering_on_our_stream() {
        let (a, b): (SocketAddr, SocketAddr) = (A.parse().unwrap(), B.parse().unwrap());
        let (ca, mut out_a) = QuicCarrier::new(a.port(), Md4Hash([0xA1; 16])).unwrap();
        let ca = Arc::new(ca);
        // The legacy peer: a bare quinn endpoint on the same kind of socket.
        let (out_tx, mut out_b) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::channel(64);
        let socket = Arc::new(FrameSocket {
            local: b,
            inbound: Mutex::new(in_rx),
            outbound: out_tx,
            resends: Arc::default(),
        });
        let (server, _) = configs().unwrap();
        let mut ec = quinn::EndpointConfig::default();
        ec.max_udp_payload_size(MAX_DATAGRAM).unwrap();
        let legacy = quinn::Endpoint::new_with_abstract_socket(
            ec,
            Some(server),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        tokio::spawn(async move {
            while let Some((d, _)) = out_a.recv().await {
                let _ = in_tx.send((d, a)).await;
            }
        });
        {
            let to_a = ca.clone();
            tokio::spawn(async move {
                while let Some((d, _)) = out_b.recv().await {
                    to_a.deliver(b, &d);
                }
            });
        }
        tokio::spawn(async move {
            let conn = legacy.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut proof = [0u8; 37];
            recv.read_exact(&mut proof).await.unwrap();
            send.write_all(&ed2k_peer_proof(
                Md4Hash([0xB2; 16]),
                Some(Md4Hash([0xA1; 16])),
            ))
            .await
            .unwrap();
            send.write_all(b"legacy").await.unwrap();
            let mut got = [0u8; 2];
            recv.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ok");
            send.finish().unwrap();
            conn.closed().await;
        });
        let mut s = ca.dial(b, Md4Hash([0xB2; 16])).await.unwrap();
        let mut got = [0u8; 6];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"legacy");
        s.write_all(b"ok").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    #[test]
    fn vouchers_merge() {
        let (a, b) = (Md4Hash([1; 16]), Md4Hash([2; 16]));
        assert_eq!(Voucher::Any.merge(None), Voucher::Any);
        assert_eq!(Voucher::Any.merge(Some(a)), Voucher::Peer(a));
        assert_eq!(
            Voucher::Peer(a).merge(None),
            Voucher::Peer(a),
            "none keeps a hash"
        );
        assert_eq!(Voucher::Peer(a).merge(Some(a)), Voucher::Peer(a));
        assert_eq!(Voucher::Peer(a).merge(Some(b)), Voucher::Conflict);
        assert_eq!(Voucher::Conflict.merge(None), Voucher::Conflict);
        assert_eq!(Voucher::Conflict.merge(Some(a)), Voucher::Conflict);
    }

    /// The accepting side writes 256 KB and drops its stream: the dialler
    /// reads every byte, then the end; and the slot comes back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_stream_delivers_all_then_ends() {
        let (a, b): (SocketAddr, SocketAddr) = (A.parse().unwrap(), B.parse().unwrap());
        let (ca, cb, _) = pair(a, b, 0);
        cb.expect(a, None, Duration::from_secs(180));
        let accept = tokio::spawn({
            let cb = cb.clone();
            async move {
                let mut r = cb.accept().await.unwrap();
                let data = vec![7u8; 256 * 1024];
                r.write_all(&data).await.unwrap();
                drop(r);
            }
        });
        let mut s = ca.dial(b, Md4Hash([0xB2; 16])).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.len(), 256 * 1024);
        accept.await.unwrap();
        drop(s);
        // Both connections close; the dialled side's scope admits again.
        let until = Instant::now() + Duration::from_secs(5);
        while cb.endpoint.open_connections() + ca.endpoint.open_connections() > 0
            && Instant::now() < until
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            (
                ca.endpoint.open_connections(),
                cb.endpoint.open_connections()
            ),
            (0, 0)
        );
    }

    /// A peer that never closes (eMuleAI answers no FIN): dropping our
    /// stream still closes the connection within the bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_peer_is_closed_after_our_fin() {
        let (a, b): (SocketAddr, SocketAddr) = (A.parse().unwrap(), B.parse().unwrap());
        let (ca, cb, _) = pair(a, b, 0);
        cb.expect(a, None, Duration::from_secs(180));
        let held = tokio::spawn({
            let cb = cb.clone();
            async move {
                // Taken and held, never dropped while the test looks.
                let r = cb.accept().await.unwrap();
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(r);
            }
        });
        let mut s = ca.dial(b, Md4Hash([0xB2; 16])).await.unwrap();
        s.write_all(b"bye").await.unwrap();
        drop(s);
        let until = Instant::now() + CLOSE_WITHIN + Duration::from_secs(3);
        while ca.endpoint.open_connections() > 0 && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(ca.endpoint.open_connections(), 0);
        held.abort();
    }

    /// One carrier serves both families: a stream between two IPv6
    /// endpoints, the peer named plainly (IPv4 peers keep their plain form
    /// too, as the other tests show).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stream_over_ipv6() {
        let (a, b): (SocketAddr, SocketAddr) = (
            "[2001:db8::1]:4672".parse().unwrap(),
            "[2001:db8::2]:4672".parse().unwrap(),
        );
        let (ca, cb, _) = pair(a, b, 0);
        cb.expect(a, Some(Md4Hash([0xA1; 16])), Duration::from_secs(60));
        let acc = tokio::spawn({
            let cb = cb.clone();
            async move { cb.accept().await.unwrap() }
        });
        let mut s = ca.dial(b, Md4Hash([0xB2; 16])).await.unwrap();
        let mut r = acc.await.unwrap();
        assert_eq!((s.remote_addr(), r.remote_addr()), (b, a));
        s.write_all(b"v6").await.unwrap();
        let mut g = [0u8; 2];
        r.read_exact(&mut g).await.unwrap();
        assert_eq!(&g, b"v6");
    }
}
