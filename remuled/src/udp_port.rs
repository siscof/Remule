// SPDX-License-Identifier: GPL-2.0-or-later
//! The client UDP port (`CClientUDPSocket`, `CMuleUDPSocket`): one socket
//! for Kad and for eD2k client packets, as in aMule.
//!
//! Each datagram that comes in goes one way: an eMule protocol packet,
//! plain or obfuscated with the key made from our user hash
//! (`DecryptReceivedClient`), to the client; anything else to Kad, which
//! tries its own keys. What either sends goes out of the same socket;
//! eD2k packets obfuscated for the receiver's user hash when it wants that
//! and our public IP (part of the key) is known.
//!
//! With `REMULE_TRACE` set, every eD2k datagram each way is printed to
//! stderr with its opcode and whether it was obfuscated.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use ed2k_crypto::udp::{self, ClientKey, OwnKeys, SendForm, VerifyKeys};
use ed2k_kad::node::Datagram;
use ed2k_peer::natt;
use ed2k_types::ed2k::client_udp::Opcode;
use ed2k_types::{Md4Hash, Protocol};
use remule_core::bans::BanList;
use remule_core::download_queue::UdpOut;
use remule_net::overhead::{self, Dir, Overhead};
use remule_net::socks_udp::Route;
use remule_net::utp::UtpCarrier;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// An eD2k client datagram that came in, decrypted.
#[derive(Debug, Clone)]
pub struct Ed2kDatagram {
    pub from: SocketAddrV4,
    /// Protocol byte first; empty for [`Ed2kDatagram::undecoded`].
    pub payload: Vec<u8>,
    pub obfuscated: bool,
}

impl Ed2kDatagram {
    /// A notice, not a packet: a datagram from a watched address (a peer
    /// punched lately) that no key opened, for the source echo.
    pub fn undecoded(from: SocketAddrV4) -> Self {
        Ed2kDatagram {
            from,
            payload: Vec::new(),
            obfuscated: false,
        }
    }

    pub fn is_undecoded(&self) -> bool {
        self.payload.is_empty()
    }
}

/// The QUIC carrier the port hands QUIC frames to, when one runs.
pub type QuicIn = Arc<Mutex<Option<Arc<remule_net::quic::QuicCarrier>>>>;

/// The addresses whose undecodable datagrams are told
/// ([`Ed2kDatagram::undecoded`]).
pub type Watched = Arc<Mutex<std::collections::HashSet<Ipv4Addr>>>;

/// `NatSourceEcho::CSenderKeyIps` (aMule-org #2752): the IPv4 a requester
/// named for itself in the `0xA0` our buddy forwarded, where it differs
/// from the address the buddy saw it at. A datagram from that address that
/// no key opens is tried once more with the ed2k key of the named IPv4
/// (eMuleAI keys with an old public IPv4 until Kad learns its new one). It
/// is only a key: we still punch and dial the address the buddy saw.
#[derive(Debug, Default)]
pub struct SenderKeyIps {
    /// The named IPv4 by the address seen, and when it last decoded one
    /// (or was named).
    ips: std::collections::HashMap<Ipv4Addr, (Ipv4Addr, std::time::Instant)>,
}

/// An entry ends after this without a datagram it decoded.
pub const SENDER_KEY_IP_FOR: std::time::Duration = std::time::Duration::from_secs(3600);
/// At most this many entries; the oldest goes when full.
pub const MAX_SENDER_KEY_IPS: usize = 256;

impl SenderKeyIps {
    /// A forwarded rendezvous from `seen` naming `named` (its tail's IPv4,
    /// none when it names none or an address that is not IPv4): kept when
    /// it differs from `seen`, else what was kept goes.
    pub fn named(&mut self, seen: Ipv4Addr, named: Option<Ipv4Addr>, now: std::time::Instant) {
        match named.filter(|ip| *ip != seen && !ip.is_unspecified()) {
            Some(ip) => {
                self.ips
                    .retain(|_, (_, at)| now.saturating_duration_since(*at) < SENDER_KEY_IP_FOR);
                if !self.ips.contains_key(&seen) && self.ips.len() >= MAX_SENDER_KEY_IPS {
                    let oldest = self
                        .ips
                        .iter()
                        .min_by_key(|(_, (_, at))| *at)
                        .map(|(k, _)| *k);
                    if let Some(k) = oldest {
                        self.ips.remove(&k);
                    }
                }
                self.ips.insert(seen, (ip, now));
            }
            None => {
                self.ips.remove(&seen);
            }
        }
    }

    /// The IPv4 to try a datagram from `seen` with, while it lasts.
    pub fn for_sender(&self, seen: Ipv4Addr, now: std::time::Instant) -> Option<Ipv4Addr> {
        self.ips
            .get(&seen)
            .filter(|(_, at)| now.saturating_duration_since(*at) < SENDER_KEY_IP_FOR)
            .map(|(ip, _)| *ip)
    }

    /// A datagram from `seen` was decoded with its named IPv4.
    fn used(&mut self, seen: Ipv4Addr, now: std::time::Instant) {
        if let Some((_, at)) = self.ips.get_mut(&seen) {
            *at = now;
        }
    }
}

/// The shared [`SenderKeyIps`].
pub type SenderKeys = Arc<Mutex<SenderKeyIps>>;

/// What the receive task shares with the port.
type ReceiveShared = (
    Arc<BanList>,
    Option<Arc<UtpCarrier>>,
    ServerKey,
    (Watched, SenderKeys),
    QuicIn,
    (V6In, V6CryptPing),
);

type KadIn = Arc<Mutex<Option<mpsc::Sender<(SocketAddrV4, Vec<u8>)>>>>;

/// The servers whose obfuscated datagrams the client socket takes (each
/// IP and its UDP key): our server's `OP_NAT_CALLBACKREQUESTED_UDP`, and a
/// foreign server's answer to our cross-server request, come there.
pub type ServerKey = Arc<Mutex<Vec<(Ipv4Addr, u32)>>>;

/// A server-way datagram from one of the servers of `keys`, opened with
/// that server's own key, to `OP_NAT_CALLBACKREQUESTED_UDP`
/// (`ServerUdpReceiveKeys`): only then is it that server's and not a
/// peer's. The sender's IP tells which server it is.
pub fn server_forward(
    datagram: &[u8],
    from: SocketAddrV4,
    keys: &[(Ipv4Addr, u32)],
) -> Option<Vec<u8>> {
    let (_, key) = keys.iter().find(|(ip, _)| ip == from.ip())?;
    let p = udp::decrypt_server(datagram, *key)?;
    let op = ed2k_types::ed2k::server_udp::Opcode::NatCallbackRequestedUdp as u8;
    (p.len() >= 2 && p[0] == Protocol::Edonkey as u8 && p[1] == op).then_some(p)
}

/// The bound port.
pub struct UdpPort {
    socket: Arc<UdpSocket>,
    /// The socket is dual-stack (`AddressFamilies` 1): IPv4 destinations
    /// go as mapped addresses.
    pub ipv6: bool,
    /// Straight, or through the SOCKS5 proxy's relay.
    route: Route,
    kad_in: KadIn,
    trace: bool,
    task: JoinHandle<()>,
    /// The Kad node's sender: it holds the socket too, so it goes with
    /// the port (else a port given up stayed bound while Kad's driver
    /// lingered).
    kad_out: Mutex<Option<JoinHandle<()>>>,
    overhead: Arc<Overhead>,
    server_key: ServerKey,
    watched: Watched,
    sender_keys: SenderKeys,
    quic: QuicIn,
    /// Our IPv6 to send IPv6 NAT-T datagrams from, and how.
    egress: remule_net::Egress,
    pin: Option<remule_net::udp6::PinnedSend>,
    v6_in: V6In,
    v6_crypt: V6CryptPing,
    pub port: u16,
}

/// Where the NAT-T datagrams that come from IPv6 peers (a punch, CAPS, a
/// failure frame), opened, go: (sender, the datagram, whether obfuscated).
pub type V6In = Arc<Mutex<Option<mpsc::UnboundedSender<(std::net::SocketAddrV6, Vec<u8>, bool)>>>>;

/// The crypt ping in flight to our server's IPv6 (aMule-org #2903): where
/// it went and its challenge, which keys the answer.
type V6CryptPing = Arc<Mutex<V6Server>>;

/// What opens a server's datagram from its IPv6: the crypt ping to our
/// server's IPv6, the key pings to other servers' IPv6 and the keys their
/// cross-server callback answers come with (aMule-org #3049).
#[derive(Debug, Default)]
struct V6Server {
    ping: Option<(std::net::SocketAddrV6, u32)>,
    key_pings: Vec<(std::net::SocketAddrV6, u32)>,
    keys: Vec<(std::net::Ipv6Addr, u32)>,
}

impl Drop for UdpPort {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(t) = self
            .kad_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            t.abort();
        }
    }
}

fn opcode_name(op: u8) -> String {
    Opcode::try_from(op)
        .map(|o| format!("{o:?}"))
        .unwrap_or_else(|_| format!("{op:#04x}"))
}

/// One datagram sorted.
#[derive(Debug)]
pub enum Sorted {
    /// An eD2k client packet, decrypted.
    Ed2k(Ed2kDatagram),
    /// A NAT-T frame (`0xB2`, then its type), decrypted, and whether it
    /// came obfuscated.
    Natt(Vec<u8>, bool),
    /// Anything else, for Kad: a Kad packet by its protocol byte.
    Other,
    /// No protocol byte and our key does not open it: for Kad, which tries
    /// its own keys.
    Opaque,
}

/// Sort one datagram: plain eD2k, Kad or NAT-T by its first byte, else
/// what our key opens.
pub fn sort(datagram: &[u8], from: SocketAddrV4, user_hash: Md4Hash) -> Sorted {
    sort_keyed(datagram, from, *from.ip(), user_hash)
}

/// [`sort`], the ed2k key built with `sender_ip` as the sender's IPv4.
fn sort_keyed(
    datagram: &[u8],
    from: SocketAddrV4,
    sender_ip: Ipv4Addr,
    user_hash: Md4Hash,
) -> Sorted {
    match datagram.first() {
        Some(&b) if b == Protocol::Emule as u8 => {
            return Sorted::Ed2k(Ed2kDatagram {
                from,
                payload: datagram.to_vec(),
                obfuscated: false,
            })
        }
        Some(&b) if b == Protocol::Kademlia as u8 || b == Protocol::KademliaPacked as u8 => {
            return Sorted::Other
        }
        Some(&natt::PROTOCOL) => return Sorted::Natt(datagram.to_vec(), false),
        _ => {}
    }
    let own = OwnKeys {
        user_hash,
        sender_ip: sender_ip.into(),
        kad_id: None,
        verify_key: None,
    };
    match udp::decrypt_client(datagram, &own) {
        Some(d) if !d.kad && d.payload.first() == Some(&(Protocol::Emule as u8)) => {
            Sorted::Ed2k(Ed2kDatagram {
                from,
                payload: d.payload,
                obfuscated: true,
            })
        }
        Some(d) if !d.kad && d.payload.first() == Some(&natt::PROTOCOL) => {
            Sorted::Natt(d.payload, true)
        }
        Some(_) => Sorted::Other,
        None => Sorted::Opaque,
    }
}

/// Sort one datagram: an eD2k client packet (decrypted) or not.
pub fn classify(datagram: &[u8], from: SocketAddrV4, user_hash: Md4Hash) -> Option<Ed2kDatagram> {
    match sort(datagram, from, user_hash) {
        Sorted::Ed2k(d) => Some(d),
        _ => None,
    }
}

/// A uTP datagram for `to` as a NAT-T frame: obfuscated with `key`, the
/// peer's user hash, when it is known and our public IP (the sender's part
/// of the key) is. `None` when it may not go: plain under "require
/// obfuscation", or too large.
pub fn utp_frame(
    datagram: &[u8],
    key: Option<Md4Hash>,
    public_ip: Option<Ipv4Addr>,
    require: bool,
) -> Option<Vec<u8>> {
    natt_frame(natt::frame::UTP, datagram, key, public_ip, require)
}

/// [`utp_frame`] for a frame of type `ty` (a QUIC datagram's too).
pub fn natt_frame(
    ty: u8,
    datagram: &[u8],
    key: Option<Md4Hash>,
    public_ip: Option<Ipv4Addr>,
    require: bool,
) -> Option<Vec<u8>> {
    if datagram.len() > natt::MAX_PAYLOAD {
        return None;
    }
    let f = natt::frame(ty, datagram);
    match (key, public_ip) {
        (Some(receiver), Some(ip)) => Some(udp::encrypt_client(
            &f,
            &ClientKey::Ed2k {
                receiver,
                sender_ip: ip.into(),
            },
            VerifyKeys::default(),
            &mut rand::thread_rng(),
        )),
        _ if require => None,
        _ => Some(f),
    }
}

/// Our key frame for `to` (`OP_NATT_FRAME_KEY`: our user hash), obfuscated
/// with its hash `key` and our IP; never plain, so none without both.
pub fn key_frame(ours: Md4Hash, key: Md4Hash, public_ip: impl Into<std::net::IpAddr>) -> Vec<u8> {
    let f = natt::frame(natt::frame::KEY, &ours.0);
    udp::encrypt_client(
        &f,
        &ClientKey::Ed2k {
            receiver: key,
            sender_ip: public_ip.into(),
        },
        VerifyKeys::default(),
        &mut rand::thread_rng(),
    )
}

/// The datagram to send for `d`: obfuscated for its user hash when asked
/// and our public IP is known (`EncryptSendClient` keys with it), plain
/// otherwise. `true` when obfuscated.
pub fn encode(d: &UdpOut, public_ip: Option<Ipv4Addr>) -> (Vec<u8>, bool) {
    let ip = public_ip.map_or(0, u32::from);
    match (
        d.obfuscate_for,
        udp::send_form(d.obfuscate_for.is_some(), false, false, ip),
    ) {
        (Some(receiver), SendForm::Obfuscated) => {
            let key = ClientKey::Ed2k {
                receiver,
                sender_ip: public_ip.unwrap_or(Ipv4Addr::UNSPECIFIED).into(),
            };
            let bytes = udp::encrypt_client(
                &d.payload,
                &key,
                VerifyKeys::default(),
                &mut rand::thread_rng(),
            );
            (bytes, true)
        }
        _ => (d.payload.clone(), false),
    }
}

impl UdpPort {
    /// Bind `port` on every address; eD2k datagrams go to `ed2k`.
    pub async fn bind(
        egress: &remule_net::Egress,
        port: u16,
        user_hash: Md4Hash,
        ed2k: mpsc::UnboundedSender<Ed2kDatagram>,
        overhead: Arc<Overhead>,
        bans: Arc<BanList>,
        utp: Option<Arc<UtpCarrier>>,
    ) -> std::io::Result<UdpPort> {
        let (socket, ipv6) = egress.udp_p2p(port).await?;
        let socket = Arc::new(socket);
        let port = socket.local_addr()?.port();
        let route = Route::for_socket(egress, SocketAddrV4::new(egress.listen_ip(), port));
        let kad_in: KadIn = Arc::default();
        let server_key: ServerKey = Arc::default();
        let watched: Watched = Arc::default();
        let sender_keys: SenderKeys = Arc::default();
        let quic: QuicIn = Arc::default();
        let v6_in: V6In = Arc::default();
        let v6_crypt: V6CryptPing = Arc::default();
        // Pinning the source needs the dual-stack socket.
        let pin = if ipv6 {
            remule_net::udp6::PinnedSend::new(&socket).ok()
        } else {
            None
        };
        let trace = crate::kad::trace_from_env();
        let task = tokio::spawn(receive(
            (socket.clone(), route.clone()),
            user_hash,
            ed2k,
            kad_in.clone(),
            trace,
            overhead.clone(),
            (
                bans,
                utp,
                server_key.clone(),
                (watched.clone(), sender_keys.clone()),
                quic.clone(),
                (v6_in.clone(), v6_crypt.clone()),
            ),
        ));
        Ok(UdpPort {
            socket,
            ipv6,
            route,
            kad_in,
            trace,
            task,
            kad_out: Mutex::new(None),
            overhead,
            server_key,
            watched,
            sender_keys,
            quic,
            egress: egress.clone(),
            pin,
            v6_in,
            v6_crypt,
            port,
        })
    }

    /// Where IPv6 peers' NAT-T control datagrams go.
    pub fn set_v6_in(
        &self,
        tx: Option<mpsc::UnboundedSender<(std::net::SocketAddrV6, Vec<u8>, bool)>>,
    ) {
        *self.v6_in.lock().unwrap_or_else(|e| e.into_inner()) = tx;
    }

    /// The crypt ping to our server's IPv6 that went to `to` with
    /// `challenge` (aMule-org #2903): its answer, from there and keyed with
    /// the challenge, is opened and told as an obfuscated `0x97`. `None`
    /// once it is answered, or none is in flight.
    pub fn expect_v6_crypt_answer(&self, ping: Option<(std::net::SocketAddrV6, u32)>) {
        self.v6_crypt.lock().unwrap_or_else(|e| e.into_inner()).ping = ping;
    }

    /// The key pings to other servers' IPv6 waiting for their answer, each
    /// opened as the crypt ping's (aMule-org #3049).
    pub fn expect_v6_key_pings(&self, pings: Vec<(std::net::SocketAddrV6, u32)>) {
        self.v6_crypt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .key_pings = pings;
    }

    /// The servers whose cross-server callback answers over IPv6 to take,
    /// by IPv6 and the key for our /64 (aMule-org #3049).
    pub fn set_server_keys_v6(&self, keys: Vec<(std::net::Ipv6Addr, u32)>) {
        self.v6_crypt.lock().unwrap_or_else(|e| e.into_inner()).keys = keys;
    }

    /// `NatTSourceIPv6`: the IPv6 our NAT-T datagrams leave from and are
    /// keyed with, the advertised one, else the stable local one chosen;
    /// none without the dual-stack socket, without a way to pin it, or
    /// through a proxy (whose relay carries IPv4 only).
    pub fn natt_source_v6(&self) -> Option<std::net::Ipv6Addr> {
        if self.pin.is_none() || self.egress.proxy.get().is_some() {
            return None;
        }
        self.egress
            .ipv6_advertised
            .get()
            .or_else(|| self.egress.ipv6_source.get())
    }

    /// A NAT-T datagram (`0xB2` frame, or a client packet such as a punch)
    /// to an IPv6 peer: obfuscated with `key` and our IPv6 source, plain
    /// without a key but never under "require obfuscation", always from
    /// [`UdpPort::natt_source_v6`]; nothing without it.
    pub async fn send_v6(
        &self,
        plain: &[u8],
        to: std::net::SocketAddrV6,
        key: Option<Md4Hash>,
        require: bool,
    ) -> bool {
        let (Some(src), Some(pin)) = (self.natt_source_v6(), &self.pin) else {
            return false;
        };
        let bytes = match key {
            Some(receiver) => udp::encrypt_client(
                plain,
                &ClientKey::Ed2k {
                    receiver,
                    sender_ip: src.into(),
                },
                VerifyKeys::default(),
                &mut rand::thread_rng(),
            ),
            None if require => return false,
            None => plain.to_vec(),
        };
        pin.send(&self.socket, &bytes, to, src).await.is_ok()
    }

    /// The QUIC carrier to hand QUIC frames to.
    pub fn set_quic(&self, q: Option<Arc<remule_net::quic::QuicCarrier>>) {
        *self.quic.lock().unwrap_or_else(|e| e.into_inner()) = q;
    }

    /// Send a QUIC datagram of the NAT-T carrier, as [`UdpPort::send_utp`].
    pub async fn send_quic(
        &self,
        datagram: &[u8],
        to: SocketAddr,
        key: Option<Md4Hash>,
        public_ip: Option<Ipv4Addr>,
        require: bool,
    ) {
        let to = match remule_net::unmap(to) {
            SocketAddr::V4(to) => to,
            SocketAddr::V6(to6) => {
                if datagram.len() <= natt::MAX_PAYLOAD {
                    let f = natt::frame(natt::frame::QUIC, datagram);
                    self.send_v6(&f, to6, key, require).await;
                }
                return;
            }
        };
        if let Some(bytes) = natt_frame(natt::frame::QUIC, datagram, key, public_ip, require) {
            send_to((&self.socket, self.ipv6), &self.route, &bytes, to).await;
        }
    }

    /// The addresses whose undecodable datagrams to tell (peers punched in
    /// the last 30 s).
    /// A forwarded rendezvous from `seen` named `named` as the requester's
    /// IPv4 ([`SenderKeyIps::named`]).
    pub fn note_sender_key_ip(&self, seen: Ipv4Addr, named: Option<Ipv4Addr>) {
        self.sender_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .named(seen, named, std::time::Instant::now());
    }

    pub fn set_watched(&self, ips: std::collections::HashSet<Ipv4Addr>) {
        *self.watched.lock().unwrap_or_else(|e| e.into_inner()) = ips;
    }

    /// The servers whose NAT callback datagrams to take (each IP and UDP
    /// key): ours while its callback is active, and those a cross-server
    /// request of ours waits on.
    pub fn set_server_keys(&self, keys: Vec<(Ipv4Addr, u32)>) {
        *self.server_key.lock().unwrap_or_else(|e| e.into_inner()) = keys;
    }

    /// Take one more server's datagrams from now on (a cross-server
    /// request just sent: its answer may come before the next update).
    pub fn add_server_key(&self, ip: Ipv4Addr, key: u32) {
        let mut k = self.server_key.lock().unwrap_or_else(|e| e.into_inner());
        if !k.contains(&(ip, key)) {
            k.push((ip, key));
        }
    }

    /// Send bytes as they are (a server-way datagram, already obfuscated).
    pub async fn send_raw(&self, bytes: &[u8], to: SocketAddrV4) {
        send_to((&self.socket, self.ipv6), &self.route, bytes, to).await;
    }

    /// The channels a Kad node runs on ([`ed2k_kad::driver::spawn_on`]):
    /// from now on, what is not eD2k goes to it. A new call replaces the
    /// node before.
    pub fn kad_transport(
        &self,
    ) -> (
        mpsc::Receiver<(SocketAddrV4, Vec<u8>)>,
        mpsc::UnboundedSender<Datagram>,
    ) {
        let (in_tx, in_rx) = mpsc::channel(1024);
        *self.kad_in.lock().unwrap_or_else(|e| e.into_inner()) = Some(in_tx);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Datagram>();
        let (socket, route, v6) = (self.socket.clone(), self.route.clone(), self.ipv6);
        let sender = tokio::spawn(async move {
            while let Some(d) = out_rx.recv().await {
                // A failed send to one peer is not fatal.
                send_to((&socket, v6), &route, &d.bytes, d.to).await;
            }
        });
        let old = self
            .kad_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(sender);
        if let Some(t) = old {
            t.abort();
        }
        (in_rx, out_tx)
    }

    /// Send a uTP datagram of the NAT-T carrier ([`utp_frame`]); IPv4
    /// only, as aMule's uTP is.
    pub async fn send_utp(
        &self,
        datagram: &[u8],
        to: SocketAddr,
        key: Option<Md4Hash>,
        public_ip: Option<Ipv4Addr>,
        require: bool,
    ) {
        let to = match remule_net::unmap(to) {
            SocketAddr::V4(to) => to,
            // From our pinned IPv6 source, keyed with it (aMule-org #2963,
            // #2978): no advertised address needed.
            SocketAddr::V6(to6) => {
                if datagram.len() <= natt::MAX_PAYLOAD {
                    let f = natt::frame(natt::frame::UTP, datagram);
                    self.send_v6(&f, to6, key, require).await;
                }
                return;
            }
        };
        if let Some(bytes) = utp_frame(datagram, key, public_ip, require) {
            send_to((&self.socket, self.ipv6), &self.route, &bytes, to).await;
        }
    }

    /// Send our key frame ([`key_frame`]) to `to`.
    pub async fn send_key_frame(
        &self,
        to: SocketAddr,
        ours: Md4Hash,
        key: Md4Hash,
        public_ip: Ipv4Addr,
    ) {
        let to = match remule_net::unmap(to) {
            SocketAddr::V4(to) => to,
            SocketAddr::V6(to6) => {
                self.send_v6(
                    &natt::frame(natt::frame::KEY, &ours.0),
                    to6,
                    Some(key),
                    true,
                )
                .await;
                return;
            }
        };
        send_to(
            (&self.socket, self.ipv6),
            &self.route,
            &key_frame(ours, key, public_ip),
            to,
        )
        .await;
    }

    /// Send an eD2k client datagram.
    pub async fn send_ed2k(&self, d: &UdpOut, public_ip: Option<Ipv4Addr>) {
        let (bytes, obfuscated) = encode(d, public_ip);
        count(&self.overhead, Dir::Up, &d.payload, bytes.len());
        if self.trace {
            eprintln!(
                "udp -> {} {} {}",
                d.to,
                opcode_name(d.payload.get(1).copied().unwrap_or(0)),
                if obfuscated { "obfuscated" } else { "plain" }
            );
        }
        send_to((&self.socket, self.ipv6), &self.route, &bytes, d.to).await;
    }
}

/// `CDatagramSocketProxy::SendTo`: straight, or wrapped for the relay;
/// dropped while it may not go.
/// `(socket, v6)`: the socket, dual-stack or not.
async fn send_to((socket, v6): (&UdpSocket, bool), route: &Route, bytes: &[u8], to: SocketAddrV4) {
    if let Some((bytes, at)) = route.outgoing(to, bytes) {
        let _ = socket
            .send_to(&bytes, remule_net::send_addr(v6, at.into()))
            .await;
    }
}

/// `(socket, route)`: the socket and how its datagrams go.
async fn receive(
    (socket, route): (Arc<UdpSocket>, Route),
    user_hash: Md4Hash,
    ed2k: mpsc::UnboundedSender<Ed2kDatagram>,
    kad_in: KadIn,
    trace: bool,
    overhead: Arc<Overhead>,
    (bans, utp, server_key, (watched, sender_keys), quic, (v6_in, v6_crypt)): ReceiveShared,
) {
    let mut buf = vec![0u8; 16384];
    loop {
        let (n, source) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            // Windows reports ICMP port-unreachable as a recv error: ignore.
            Err(_) => continue,
        };
        // `CDatagramSocketProxy::RecvFrom`: through the relay, its header
        // says who sent it.
        // An IPv4 peer reaching the dual-stack socket is told as IPv4.
        let source = remule_net::unmap(source);
        let Some((from, datagram)) = route.incoming(source, &buf[..n]) else {
            continue;
        };
        let from = match from {
            SocketAddr::V4(from) => from,
            // IPv6: only NAT-T (QUIC and uTP to their carriers, a key frame
            // to uTP's; a punch, CAPS and the like to the client), opened
            // with the 35-byte IPv6 key.
            SocketAddr::V6(from6) => {
                if bans.is_banned(std::net::IpAddr::V6(*from6.ip()), std::time::Instant::now()) {
                    continue;
                }
                // `AcceptsObfuscatedStatusSourceOverIPv6` (aMule-org #2903):
                // our server's answer to the crypt ping, from where it went,
                // keyed with its challenge.
                let status_res = [
                    Protocol::Edonkey as u8,
                    u8::from(ed2k_types::ed2k::server_udp::Opcode::GlobServStatRes),
                ];
                // Another server's answer to our key ping or to our
                // cross-server callback request over IPv6 (aMule-org #3049).
                let callback_res = [
                    Protocol::Edonkey as u8,
                    u8::from(ed2k_types::ed2k::server_udp::Opcode::NatCallbackRequestedUdp),
                ];
                let server_answer = {
                    let v = v6_crypt.lock().unwrap_or_else(|e| e.into_inner());
                    v.ping
                        .iter()
                        .chain(&v.key_pings)
                        .filter(|(to, _)| *to == from6)
                        .find_map(|&(_, c)| {
                            udp::decrypt_server(datagram, c)
                                .filter(|p| p.get(..2) == Some(&status_res[..]))
                        })
                        .or_else(|| {
                            v.keys
                                .iter()
                                .filter(|(ip, _)| ip == from6.ip())
                                .find_map(|&(_, k)| {
                                    udp::decrypt_server(datagram, k)
                                        .filter(|p| p.get(..2) == Some(&callback_res[..]))
                                })
                        })
                };
                let (plain, obfuscated) = match datagram.first() {
                    _ if server_answer.is_some() => (server_answer.unwrap_or_default(), true),
                    Some(&b) if b == natt::PROTOCOL || b == Protocol::Emule as u8 => {
                        (datagram.to_vec(), false)
                    }
                    // The connected server's plain status answer to our
                    // request over IPv6 (aMule-org #2873).
                    Some(&b)
                        if b == Protocol::Edonkey as u8
                            && datagram.get(1)
                                == Some(&u8::from(
                                    ed2k_types::ed2k::server_udp::Opcode::GlobServStatRes,
                                )) =>
                    {
                        (datagram.to_vec(), false)
                    }
                    _ => {
                        let own = OwnKeys {
                            user_hash,
                            sender_ip: std::net::IpAddr::V6(*from6.ip()),
                            kad_id: None,
                            verify_key: None,
                        };
                        match udp::decrypt_client(datagram, &own) {
                            Some(d) if !d.kad => (d.payload, true),
                            _ => continue,
                        }
                    }
                };
                match natt::split(&plain) {
                    Some((natt::frame::QUIC, dg)) => {
                        let q = quic.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        if let Some(q) = q {
                            q.deliver(SocketAddr::V6(from6), dg);
                        }
                    }
                    // uTP over IPv6 as over IPv4 (aMule-org #2959).
                    Some((natt::frame::UTP, dg)) => {
                        if let Some(c) = &utp {
                            c.deliver(SocketAddr::V6(from6), dg, obfuscated);
                        }
                    }
                    Some((natt::frame::KEY, payload)) => {
                        if let (Some(c), Some(h)) = (&utp, natt::key_frame_hash(payload)) {
                            c.key_frame(SocketAddr::V6(from6), h);
                        }
                    }
                    _ if plain.first() == Some(&natt::PROTOCOL)
                        || plain.first() == Some(&(Protocol::Emule as u8))
                        || plain.first() == Some(&(Protocol::Edonkey as u8)) =>
                    {
                        let tx = v6_in.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        if let Some(tx) = tx {
                            let _ = tx.send((from6, plain, obfuscated));
                        }
                    }
                    _ => {}
                }
                continue;
            }
        };
        let n = datagram.len();
        // `CMuleUDPSocket::OnReceive`: nothing from a banned address, eD2k
        // or Kad.
        if bans.is_banned(*from.ip(), std::time::Instant::now()) {
            continue;
        }
        let keys = server_key.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(payload) = server_forward(datagram, from, &keys) {
            let _ = ed2k.send(Ed2kDatagram {
                from,
                payload,
                obfuscated: true,
            });
            continue;
        }
        let mut sorted = sort(datagram, from, user_hash);
        // No key opened it: once more with the IPv4 its rendezvous named
        // (aMule-org #2752); a failed try leaves it as it was.
        if matches!(sorted, Sorted::Opaque) {
            let now = std::time::Instant::now();
            let mut keys = sender_keys.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(named) = keys.for_sender(*from.ip(), now) {
                let again = sort_keyed(datagram, from, named, user_hash);
                if matches!(again, Sorted::Ed2k(_) | Sorted::Natt(..)) {
                    keys.used(*from.ip(), now);
                    tracing::debug!(
                        "Decoded a datagram from {from} with the IPv4 {named} its rendezvous named"
                    );
                    sorted = again;
                }
            }
        }
        match sorted {
            // NAT-T: uTP to its carrier; the frames not served are
            // dropped.
            Sorted::Natt(frame, obfuscated) => match (natt::split(&frame), &utp) {
                (Some((natt::frame::UTP, dg)), Some(c)) => {
                    c.deliver(SocketAddr::V4(from), dg, obfuscated);
                }
                // QUIC to its carrier.
                (Some((natt::frame::QUIC, dg)), _) => {
                    let q = quic.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if let Some(q) = q {
                        q.deliver(SocketAddr::V4(from), dg);
                    }
                }
                // A failure frame, CAPS and CAPS_ACK: for the client.
                (Some((natt::frame::FAILED | natt::frame::CAPS | natt::frame::CAPS_ACK, _)), _) => {
                    let _ = ed2k.send(Ed2kDatagram {
                        from,
                        payload: frame,
                        obfuscated,
                    });
                }
                // A key frame, plain (eMuleAI without a key) or not.
                (Some((natt::frame::KEY, payload)), Some(c)) => {
                    if let Some(h) = natt::key_frame_hash(payload) {
                        let taken = c.key_frame(SocketAddr::V4(from), h);
                        if trace {
                            eprintln!(
                                "udp <- {from} key frame {}",
                                if taken { "taken" } else { "ignored" }
                            );
                        }
                    }
                }
                _ if trace => {
                    eprintln!("udp <- {from} NAT-T frame {:?} dropped", frame.get(1));
                }
                _ => {}
            },
            Sorted::Ed2k(d) => {
                count(&overhead, Dir::Down, &d.payload, n);
                if trace {
                    eprintln!(
                        "udp <- {} {} {}",
                        d.from,
                        opcode_name(d.payload.get(1).copied().unwrap_or(0)),
                        if d.obfuscated { "obfuscated" } else { "plain" }
                    );
                }
                let _ = ed2k.send(d);
            }
            sorted @ (Sorted::Other | Sorted::Opaque) => {
                // A punched peer's that no key opened: maybe keyed with an
                // address of ours it does not see (the source echo).
                if matches!(sorted, Sorted::Opaque)
                    && watched
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains(from.ip())
                {
                    let _ = ed2k.send(Ed2kDatagram::undecoded(from));
                }
                let kad = kad_in.lock().unwrap_or_else(|e| e.into_inner()).clone();
                if let Some(tx) = kad {
                    let _ = tx.try_send((from, datagram.to_vec()));
                }
            }
        }
    }
}

/// An eD2k datagram's overhead (`CClientUDPSocket`): its payload by
/// opcode, and what obfuscation added to the `wire` bytes.
fn count(o: &Overhead, dir: Dir, payload: &[u8], wire: usize) {
    let kind = overhead::peer_udp(dir, payload.get(1).copied().unwrap_or(0));
    let bytes = payload.len().saturating_sub(2) as u64;
    let crypt = wire.saturating_sub(payload.len()) as u64;
    match dir {
        Dir::Up => {
            o.up(kind, bytes);
            o.up_crypt(crypt);
        }
        Dir::Down => {
            o.down(kind, bytes);
            o.down_crypt(crypt);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// aMule-org #2752: a datagram keyed with the IPv4 a requester named,
    /// not the one it comes from, opens only with that named IPv4; the
    /// table keeps a named IPv4 that differs, drops it when the address
    /// names itself or none, ages it out after an hour and holds 256.
    #[test]
    fn a_named_ipv4_keys_the_requesters_datagrams() {
        let ours = Md4Hash([0x11; 16]);
        let seen = Ipv4Addr::new(198, 51, 100, 9);
        let old = Ipv4Addr::new(203, 0, 113, 77);
        let from = SocketAddrV4::new(seen, 4672);
        let plain = [0xC5, 0xA1];
        let wire = udp::encrypt_client(
            &plain,
            &ClientKey::Ed2k {
                receiver: ours,
                sender_ip: old.into(),
            },
            VerifyKeys::default(),
            &mut rand::thread_rng(),
        );
        assert!(matches!(sort(&wire, from, ours), Sorted::Opaque));
        assert!(matches!(
            sort_keyed(&wire, from, old, ours),
            Sorted::Ed2k(d) if d.payload == plain && d.obfuscated
        ));

        let t0 = std::time::Instant::now();
        let mut k = SenderKeyIps::default();
        k.named(seen, Some(old), t0);
        assert_eq!(k.for_sender(seen, t0), Some(old));
        k.named(seen, Some(seen), t0);
        assert_eq!(k.for_sender(seen, t0), None, "names itself");
        k.named(seen, Some(old), t0);
        k.named(seen, None, t0);
        assert_eq!(k.for_sender(seen, t0), None, "names none");
        k.named(seen, Some(old), t0);
        let late = t0 + SENDER_KEY_IP_FOR;
        assert_eq!(k.for_sender(seen, late), None, "an hour unused");
        k.used(seen, t0 + std::time::Duration::from_secs(60));
        assert_eq!(k.for_sender(seen, late), Some(old), "used since");
        let mut k = SenderKeyIps::default();
        for i in 0..=MAX_SENDER_KEY_IPS as u32 {
            let at = t0 + std::time::Duration::from_millis(u64::from(i));
            k.named(Ipv4Addr::from(0x0A00_0000 + i), Some(old), at);
        }
        assert_eq!(k.ips.len(), MAX_SENDER_KEY_IPS);
        assert_eq!(
            k.for_sender(Ipv4Addr::from(0x0A00_0000), t0),
            None,
            "the oldest went"
        );
    }

    /// With several servers' keys, each server's datagram opens only with
    /// its own key, and only from its own IP.
    #[test]
    fn several_servers_each_by_its_own_key() {
        let (a, b) = (
            Ipv4Addr::new(198, 51, 100, 50),
            Ipv4Addr::new(198, 51, 100, 51),
        );
        let keys = [(a, 0x1111), (b, 0x2222)];
        let fwd = [0xE3, 0xA7, 192, 0, 2, 9, 0x40, 0x12, 5, 0, 0, 0];
        let from_b = udp::encrypt_from_server(&fwd, 0x2222, 0x5A, 0x0102);
        assert_eq!(
            server_forward(&from_b, SocketAddrV4::new(b, 4665), &keys).as_deref(),
            Some(&fwd[..])
        );
        assert_eq!(
            server_forward(&from_b, SocketAddrV4::new(a, 4665), &keys),
            None,
            "a's key does not open b's"
        );
        let from_a = udp::encrypt_from_server(&fwd, 0x1111, 0x5A, 0x0102);
        assert_eq!(
            server_forward(&from_a, SocketAddrV4::new(a, 4665), &keys).as_deref(),
            Some(&fwd[..])
        );
    }

    /// Our key frame reads, with the receiver's hash and our IP, as an
    /// obfuscated NAT-T key frame naming our hash.
    #[test]
    fn our_key_frame_reads_as_one() {
        let (ours, theirs) = (Md4Hash([0x11; 16]), Md4Hash([0x22; 16]));
        let ip = Ipv4Addr::new(203, 0, 113, 9);
        let bytes = key_frame(ours, theirs, ip);
        let Sorted::Natt(f, true) = sort(&bytes, SocketAddrV4::new(ip, 4672), theirs) else {
            panic!()
        };
        let (ty, payload) = natt::split(&f).unwrap();
        assert_eq!(ty, natt::frame::KEY);
        assert_eq!(natt::key_frame_hash(payload), Some(ours));
    }

    /// Lugdunum's UDP forward is taken only from our server's IP, opened
    /// with its key, and only as `OP_NAT_CALLBACKREQUESTED_UDP`.
    #[test]
    fn the_servers_forward_is_taken_from_it_alone() {
        let srv = Ipv4Addr::new(198, 51, 100, 50);
        let from = SocketAddrV4::new(srv, 4665);
        let fwd = [0xE3, 0xA7, 192, 0, 2, 9, 0x40, 0x12, 41, 0, 0, 0];
        let wire = udp::encrypt_from_server(&fwd, 0xABCD, 0x5A, 0x0102);
        assert_eq!(
            server_forward(&wire, from, &[(srv, 0xABCD)]).as_deref(),
            Some(&fwd[..])
        );
        assert_eq!(server_forward(&wire, from, &[]), None);
        assert_eq!(
            server_forward(&wire, from, &[(srv, 0x1234)]),
            None,
            "another key"
        );
        let other = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 51), 4665);
        assert_eq!(
            server_forward(&wire, other, &[(srv, 0xABCD)]),
            None,
            "another IP"
        );
        let ping = udp::encrypt_from_server(&[0xE3, 0x97, 1, 2, 3, 4], 0xABCD, 0x5A, 0x0102);
        assert_eq!(
            server_forward(&ping, from, &[(srv, 0xABCD)]),
            None,
            "another opcode"
        );
    }

    /// What one client obfuscates for another's user hash, keyed with its
    /// public IP, the other reads as the same packet from that IP; Kad
    /// packets and other keys are not taken for eD2k.
    #[test]
    fn obfuscated_both_ways() {
        let theirs = Md4Hash([0x42; 16]);
        let ours_ip = Ipv4Addr::new(203, 0, 113, 9);
        let ping = vec![
            0xC5, 0x90, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        ];
        let out = UdpOut {
            to: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4672),
            payload: ping.clone(),
            obfuscate_for: Some(theirs),
        };
        let (bytes, obfuscated) = encode(&out, Some(ours_ip));
        assert!(obfuscated);
        assert_ne!(bytes[0], 0xC5);
        let from = SocketAddrV4::new(ours_ip, 4672);
        let d = classify(&bytes, from, theirs).expect("eD2k");
        assert!(d.obfuscated);
        assert_eq!(d.payload, ping);
        // The wrong receiver, or the wrong sender IP: not ours.
        assert!(classify(&bytes, from, Md4Hash([1; 16])).is_none());
        assert!(classify(
            &bytes,
            SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 1),
            theirs
        )
        .is_none());
        // Without our public IP, plain.
        let (bytes, obfuscated) = encode(&out, None);
        assert!(!obfuscated);
        assert_eq!(bytes, ping);
        let d = classify(&bytes, from, theirs).unwrap();
        assert!(!d.obfuscated);
        // Kad, plain: not eD2k.
        assert!(classify(&[0xE4, 0x01], from, theirs).is_none());
    }

    /// Nothing from a banned address gets through, eD2k or Kad.
    #[tokio::test]
    async fn banned_addresses_are_dropped() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let bans = Arc::new(BanList::default());
        let port = UdpPort::bind(
            &Default::default(),
            0,
            Md4Hash([0x42; 16]),
            tx,
            Arc::default(),
            bans.clone(),
            None,
        )
        .await
        .unwrap();
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.port);
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ping = [0xC5, 0x90, 1, 2, 3];
        bans.ban(Ipv4Addr::LOCALHOST, std::time::Instant::now());
        sender.send_to(&ping, to).await.unwrap();
        let wait = std::time::Duration::from_millis(300);
        assert!(tokio::time::timeout(wait, rx.recv()).await.is_err());
        bans.unban(Ipv4Addr::LOCALHOST);
        sender.send_to(&ping, to).await.unwrap();
        let d = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.payload, ping);
    }

    /// aMule-org docs/IPv6.md: a dual-stack client UDP port still serves
    /// IPv4 peers, told as IPv4 (bans and replies by that address).
    #[tokio::test]
    async fn a_dual_stack_port_serves_ipv4_peers() {
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            return;
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let egress = remule_net::Egress {
            dual_stack: true,
            ..Default::default()
        };
        let port = UdpPort::bind(
            &egress,
            0,
            Md4Hash([0x42; 16]),
            tx,
            Arc::default(),
            Arc::default(),
            None,
        )
        .await
        .unwrap();
        assert!(port.ipv6);
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ping = [0xC5, 0x90, 1, 2, 3];
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.port);
        sender.send_to(&ping, to).await.unwrap();
        let wait = std::time::Duration::from_secs(5);
        let d = tokio::time::timeout(wait, rx.recv())
            .await
            .unwrap()
            .unwrap();
        let SocketAddr::V4(back) = sender.local_addr().unwrap() else {
            unreachable!()
        };
        assert_eq!(d.from, back);
        let answer = vec![0xC5, 0x92];
        port.send_ed2k(
            &UdpOut {
                to: d.from,
                payload: answer.clone(),
                obfuscate_for: None,
            },
            None,
        )
        .await;
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(wait, sender.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf[..n], answer[..]);
    }

    /// A reask ping is a file request each way, by its payload; what
    /// obfuscation added is crypt overhead.
    #[test]
    fn datagrams_count_their_overhead() {
        use remule_net::overhead::Kind;
        let ping = vec![
            0xC5, 0x90, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        ];
        let out = UdpOut {
            to: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4672),
            payload: ping.clone(),
            obfuscate_for: Some(Md4Hash([0x42; 16])),
        };
        let (bytes, _) = encode(&out, Some(Ipv4Addr::new(203, 0, 113, 9)));
        let o = Overhead::default();
        count(&o, Dir::Up, &ping, bytes.len());
        count(&o, Dir::Down, &ping, ping.len());
        let t = o.totals();
        let f = Kind::FileRequest as usize;
        assert_eq!((t.up.bytes[f], t.up.packets[f]), (16, 1));
        assert_eq!(t.up.crypt, (bytes.len() - ping.len()) as u64);
        assert_eq!((t.down.bytes[f], t.down.crypt), (16, 0));
        // A direct callback request is Other.
        count(&o, Dir::Down, &[0xC5, 0x95, 0, 0], 4);
        assert_eq!(o.totals().down.bytes[Kind::Other as usize], 2);
    }

    /// Through a SOCKS5 proxy (`CDatagramSocketProxy`): datagrams go to its
    /// relay behind a header naming the peer, and those from the relay are
    /// taken as from the peer its header names; others are dropped.
    #[tokio::test]
    async fn datagrams_go_through_a_socks5_relay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_at = relay.local_addr().unwrap();
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut c, _) = proxy.accept().await.unwrap();
            let mut b = [0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(&[5, 0]).await.unwrap();
            let mut r = [0u8; 10];
            c.read_exact(&mut r).await.unwrap();
            let mut answer = vec![5, 0, 0, 1, 127, 0, 0, 1];
            answer.extend_from_slice(&relay_at.port().to_be_bytes());
            c.write_all(&answer).await.unwrap();
            let mut rest = [0u8; 1];
            let _ = c.read(&mut rest).await;
        });
        let egress = remule_net::Egress::default().with_proxy(Some(remule_net::proxy::Proxy {
            kind: remule_net::proxy::ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: proxy_port,
            auth: None,
        }));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let port = UdpPort::bind(
            &egress,
            0,
            Md4Hash([0x42; 16]),
            tx,
            Arc::default(),
            Arc::new(BanList::default()),
            None,
        )
        .await
        .unwrap();
        let peer = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4672);
        let ping = vec![0xC5, 0x90, 1, 2, 3];
        let out = UdpOut {
            to: peer,
            payload: ping.clone(),
            obfuscate_for: None,
        };
        // Sent once the association is made: to the relay, for the peer.
        let mut b = [0u8; 256];
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                port.send_ed2k(&out, None).await;
                if let Ok(Ok((n, from))) = tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    relay.recv_from(&mut b),
                )
                .await
                {
                    return (b[..n].to_vec(), from);
                }
            }
        })
        .await
        .expect("relayed");
        assert_eq!(got.0, remule_net::socks_udp::wrap(peer, &ping));
        let ours = got.1;
        // The peer's answer, relayed back.
        let answer = vec![0xC5, 0x91, 9];
        relay
            .send_to(&remule_net::socks_udp::wrap(peer, &answer), ours)
            .await
            .unwrap();
        let d = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((d.from, d.payload), (peer, answer.clone()));
        // The same, sent by anyone but the relay: dropped.
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        other
            .send_to(&remule_net::socks_udp::wrap(peer, &answer), ours)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv())
                .await
                .is_err()
        );
    }

    /// NAT-T frames on two real client UDP ports: a uTP stream between them
    /// through `0xB2 0x00` frames, obfuscated with each side's hash, the
    /// SYN seen as obfuscated; plain frames refused under "require
    /// obfuscation"; other frame types dropped.
    #[tokio::test]
    async fn utp_runs_in_nat_t_frames_between_two_ports() {
        use remule_net::utp::UtpCarrier;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let lo = Ipv4Addr::LOCALHOST;
        let (ha, hb) = (Md4Hash([0xA1; 16]), Md4Hash([0xB2; 16]));
        let mut ends = Vec::new();
        for hash in [ha, hb] {
            let (u, out) = UtpCarrier::new(0).unwrap();
            let u = Arc::new(u);
            let (tx, _rx) = mpsc::unbounded_channel();
            let port = UdpPort::bind(
                &Default::default(),
                0,
                hash,
                tx,
                Arc::default(),
                Arc::default(),
                Some(u.clone()),
            )
            .await
            .unwrap();
            ends.push((Arc::new(port), u, out));
        }
        let addr = |p: &UdpPort| SocketAddr::from((lo, p.port));
        let (a, b) = (addr(&ends[0].0), addr(&ends[1].0));
        for (port, u, mut out) in std::mem::take(&mut ends)
            .into_iter()
            .map(|(p, u, o)| (p.clone(), u.clone(), o))
        {
            let (p2, u2) = (port.clone(), u.clone());
            tokio::spawn(async move {
                while let Some((dg, to)) = out.recv().await {
                    p2.send_utp(&dg, to, u2.key_of(to), Some(lo), false).await;
                }
            });
            ends.push((port, u, mpsc::unbounded_channel().1));
        }
        let (ua, ub) = (ends[0].1.clone(), ends[1].1.clone());
        // Each keys its frames to the other with the other's hash.
        ua.key(b, hb);
        ub.key(a, ha);
        ub.expect(lo.into(), std::time::Duration::from_secs(180));
        let accept = tokio::spawn({
            let ub = ub.clone();
            async move { ub.accept().await.unwrap() }
        });
        let mut s = ua.dial(b).await.unwrap();
        let (mut r, syn_obfuscated) = accept.await.unwrap();
        assert!(syn_obfuscated);
        s.write_all(b"through nat-t frames").await.unwrap();
        let mut got = [0u8; 20];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"through nat-t frames");

        // The frame: plain without a key, obfuscated with one, none when
        // it must be obfuscated and cannot.
        let dg = [0x41u8; 20];
        let plain = utp_frame(&dg, None, Some(lo), false).unwrap();
        assert_eq!(&plain[..2], &[0xB2, 0x00]);
        let obf = utp_frame(&dg, Some(hb), Some(lo), false).unwrap();
        assert_ne!(obf[0], 0xB2);
        let from = SocketAddrV4::new(lo, 4672);
        match sort(&obf, from, hb) {
            Sorted::Natt(f, true) => assert_eq!(f, plain),
            other => panic!("{other:?}"),
        }
        assert!(utp_frame(&dg, None, Some(lo), true).is_none());
        assert!(utp_frame(&dg, Some(hb), None, true).is_none());
        assert!(utp_frame(&[0u8; 1223], None, None, false).is_none());
    }
}
