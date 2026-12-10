// SPDX-License-Identifier: GPL-2.0-or-later
//! The server UDP port (`CServerUDPSocket`): bound on the TCP port + 3, as
//! aMule binds it. Global search requests go out of it to the servers of
//! the list, plain to their TCP port + 4, or obfuscated to their UDP
//! obfuscation port when they support that and their key was given for our
//! public IP (`SendPacket`); their answers come back to it, decrypted with
//! that key (`OnPacketReceived`).
//!
//! With `REMULE_TRACE` set, every datagram each way is printed to stderr.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use ed2k_codec::Packet;
use ed2k_formats::server_met::ServerInfo;
use ed2k_server::udp;
use ed2k_types::ed2k::server_udp::flags;
use remule_net::overhead::{self, Dir, Overhead};
use remule_net::socks_udp::Route;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::warn;

/// The bound port.
pub struct ServerUdp {
    socket: Arc<UdpSocket>,
    /// Straight, or through the SOCKS5 proxy's relay (`CServerUDPSocket`
    /// over `CDatagramSocketProxy`).
    route: Route,
    trace: bool,
    overhead: Arc<Overhead>,
    task: JoinHandle<()>,
    pub port: u16,
}

impl Drop for ServerUdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `GetServerKeyUDP`, and whether it may be used (`SupportsObfuscationUDP`):
/// the server's key when it was given for our public IP, else 0.
pub fn key_for(server: &ServerInfo, public_ip: Option<Ipv4Addr>) -> u32 {
    let ours = public_ip.map_or(0, |ip| u32::from_le_bytes(ip.octets()));
    let usable = server.udp_key != 0
        && ours != 0
        && server.udp_key_ip == ours
        && server.udp_flags & flags::UDPOBFUSCATION != 0
        && server.obfuscation_port_udp != 0;
    if usable {
        server.udp_key
    } else {
        0
    }
}

/// Where a packet for `server` goes and what is sent: obfuscated to its UDP
/// obfuscation port when [`key_for`] gives a key, else plain to its TCP
/// port + 4. `true` when obfuscated.
pub fn encode(
    packet: &Packet,
    server: &ServerInfo,
    public_ip: Option<Ipv4Addr>,
) -> Option<(SocketAddrV4, Vec<u8>, bool)> {
    let ip = server.ip?;
    let bytes = packet.to_udp_bytes();
    match key_for(server, public_ip) {
        0 => Some((
            SocketAddrV4::new(ip, server.port.wrapping_add(udp::UDP_PORT_OFFSET)),
            bytes,
            false,
        )),
        key => Some((
            SocketAddrV4::new(ip, server.obfuscation_port_udp),
            udp::obfuscate(&bytes, key, &mut rand::thread_rng()),
            true,
        )),
    }
}

/// `GetServerByIPUDP(ip, port, true)`: the server a datagram came from, by
/// its TCP port + 4, its UDP obfuscation port or its TCP port + 12.
pub fn sender(servers: &[ServerInfo], from: SocketAddrV4) -> Option<&ServerInfo> {
    let p = from.port();
    servers.iter().find(|s| {
        s.ip == Some(*from.ip())
            && (s.port.wrapping_add(udp::UDP_PORT_OFFSET) == p
                || (s.obfuscation_port_udp != 0 && s.obfuscation_port_udp == p)
                || s.port.wrapping_add(udp::CRYPT_PING_PORT_OFFSET) == p)
    })
}

/// A datagram from `from` as plain bytes: decrypted with its server's key
/// when it has one (an unencrypted one is taken as it is).
pub fn decode(
    datagram: &[u8],
    from: SocketAddrV4,
    servers: &[ServerInfo],
    public_ip: Option<Ipv4Addr>,
) -> Vec<u8> {
    let key = sender(servers, from).map_or(0, |s| key_for(s, public_ip));
    udp::deobfuscate(datagram, key)
}

impl ServerUdp {
    /// Bind `port` (the TCP port + 3); when it is taken, any port, so
    /// answers still come back.
    pub async fn bind(
        egress: &remule_net::Egress,
        port: u16,
        incoming: mpsc::UnboundedSender<(SocketAddrV4, Vec<u8>)>,
        overhead: Arc<Overhead>,
    ) -> std::io::Result<ServerUdp> {
        let socket = match egress.udp(port).await {
            Ok(s) => s,
            Err(e) => {
                warn!("Server UDP port {port}: {e}; using another");
                egress.udp(0).await?
            }
        };
        let socket = Arc::new(socket);
        let port = socket.local_addr()?.port();
        let trace = crate::kad::trace_from_env();
        let route = Route::for_socket(egress, SocketAddrV4::new(egress.listen_ip(), port));
        let task = tokio::spawn(receive(socket.clone(), route.clone(), incoming));
        Ok(ServerUdp {
            socket,
            route,
            trace,
            overhead,
            task,
            port,
        })
    }

    /// Send `packet` to `server`.
    pub async fn send(&self, packet: &Packet, server: &ServerInfo, public_ip: Option<Ipv4Addr>) {
        let Some((to, bytes, obfuscated)) = encode(packet, server, public_ip) else {
            return;
        };
        // `AddUpOverheadServer(GetPacketSize())`, and the crypt bytes.
        self.overhead
            .up(overhead::server_udp(Dir::Up), packet.payload.len() as u64);
        let plain = packet.payload.len() + 2;
        self.overhead
            .up_crypt(bytes.len().saturating_sub(plain) as u64);
        if self.trace {
            eprintln!(
                "server udp -> {to} {:#04x} {}",
                packet.opcode,
                if obfuscated { "obfuscated" } else { "plain" }
            );
        }
        self.send_to(&bytes, to).await;
    }

    /// Straight, or wrapped for the relay; dropped while none may go.
    async fn send_to(&self, bytes: &[u8], to: SocketAddrV4) {
        if let Some((bytes, at)) = self.route.outgoing(to, bytes) {
            let _ = self.socket.send_to(&bytes, at).await;
        }
    }

    /// Send a raw datagram (the obfuscated ping).
    pub async fn send_raw(&self, to: SocketAddrV4, bytes: &[u8]) {
        self.overhead
            .up(overhead::server_udp(Dir::Up), bytes.len() as u64);
        if self.trace {
            eprintln!("server udp -> {to} crypt ping");
        }
        self.send_to(bytes, to).await;
    }

    pub fn trace(&self) -> bool {
        self.trace
    }

    /// A datagram that came in, and `plain`, what [`decode`] made of it
    /// (`CServerUDPSocket::OnPacketReceived`): its payload as Other, or
    /// all of it when it is too short or not eDonkey; the crypt bytes.
    pub fn count_received(&self, datagram: &[u8], plain: &[u8]) {
        let ed2k = plain.len() >= 2 && plain[0] == u8::from(ed2k_types::Protocol::Edonkey);
        let bytes = if ed2k {
            plain.len() - 2
        } else {
            datagram.len()
        };
        self.overhead
            .down(overhead::server_udp(Dir::Down), bytes as u64);
        self.overhead
            .down_crypt(datagram.len().saturating_sub(plain.len()) as u64);
    }
}

async fn receive(
    socket: Arc<UdpSocket>,
    route: Route,
    incoming: mpsc::UnboundedSender<(SocketAddrV4, Vec<u8>)>,
) {
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, source) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            // Windows reports ICMP port-unreachable as a recv error: ignore.
            Err(_) => continue,
        };
        let Some((from, datagram)) = route.incoming(source, &buf[..n]) else {
            continue;
        };
        let SocketAddr::V4(from) = from else { continue };
        if incoming.send((from, datagram.to_vec())).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed2k_types::ed2k::server_udp::Opcode;
    use ed2k_types::Protocol;

    fn server(key: u32, key_ip: Ipv4Addr) -> ServerInfo {
        ServerInfo {
            ip: Some(Ipv4Addr::new(198, 51, 100, 4)),
            port: 4242,
            udp_flags: flags::UDPOBFUSCATION | flags::EXT_GETFILES,
            udp_key: key,
            udp_key_ip: u32::from_le_bytes(key_ip.octets()),
            obfuscation_port_udp: 5555,
            ..Default::default()
        }
    }

    /// A server whose key was given for our IP gets the request obfuscated
    /// on its obfuscation port, and what it sends back from there is read
    /// with that key; with no key (or one for another IP), plain to port + 4.
    #[test]
    fn obfuscated_when_the_key_is_for_our_ip() {
        let ours = Ipv4Addr::new(203, 0, 113, 9);
        let s = server(0x1234_5678, ours);
        let p = Packet::new(Protocol::Edonkey, Opcode::GlobSearchReq2, vec![1, 2, 3]);
        let (to, bytes, obf) = encode(&p, &s, Some(ours)).unwrap();
        assert!(obf);
        assert_eq!(to.port(), 5555);
        assert_ne!(bytes, p.to_udp_bytes());

        let answer = [0xE3, 0x99, 7, 7];
        let wire = ed2k_crypto::udp::encrypt_from_server(&answer, s.udp_key, 0x5A, 0x0102);
        let servers = [s.clone()];
        assert_eq!(decode(&wire, to, &servers, Some(ours)), answer);
        // Plain from port + 4 stays plain.
        let from4 = SocketAddrV4::new(s.ip.unwrap(), 4246);
        assert_eq!(decode(&answer, from4, &servers, Some(ours)), answer);

        for (srv, ip) in [
            (server(0x1234_5678, Ipv4Addr::new(1, 2, 3, 4)), Some(ours)),
            (server(0, ours), Some(ours)),
            (s.clone(), None),
        ] {
            let (to, bytes, obf) = encode(&p, &srv, ip).unwrap();
            assert!(!obf);
            assert_eq!(to, SocketAddrV4::new(srv.ip.unwrap(), 4246));
            assert_eq!(bytes, p.to_udp_bytes());
        }
    }

    /// Through a SOCKS5 proxy: global search requests go to its relay for
    /// the server, and the answers come back from it as from the server.
    #[tokio::test]
    async fn server_datagrams_go_through_a_socks5_relay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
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
            // Relayed at the proxy's own address (0.0.0.0 in the answer).
            let mut answer = vec![5, 0, 0, 1, 0, 0, 0, 0];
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
        let u = ServerUdp::bind(&egress, 0, tx, Arc::default())
            .await
            .unwrap();
        let srv = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 4), 4246);
        let mut b = [0u8; 256];
        let (got, ours) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                u.send_raw(srv, b"ask").await;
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
        assert_eq!(got, remule_net::socks_udp::wrap(srv, b"ask"));
        relay
            .send_to(&remule_net::socks_udp::wrap(srv, b"answer"), ours)
            .await
            .unwrap();
        let (from, d) = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((from, d), (srv, b"answer".to_vec()));
    }
}
