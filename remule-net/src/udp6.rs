// SPDX-License-Identifier: GPL-2.0-or-later
//! IPv6 datagrams from one chosen source address (aMule-org's
//! NAT_T_Protocol.md, Split TCP and UDP exit: "an IPv6 datagram is keyed on
//! one IPv6 of ours and leaves from that address").
//!
//! The client UDP socket is bound to `[::]`, and the kernel would pick a
//! source per datagram, often a temporary privacy address. A NAT-T peer
//! must see one address throughout: the one its key (eMuleQt's 35-byte
//! layout) is made with, its firewall opened to, and its server recorded.
//! [`PinnedSend`] sends with that source named (`IPV6_PKTINFO`, through
//! quinn-udp), on Linux and Windows alike.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};

use quinn::udp::{Transmit, UdpSockRef, UdpSocketState};
use tokio::net::UdpSocket;

/// Sends on a socket with the source address named.
#[derive(Debug)]
pub struct PinnedSend(UdpSocketState);

impl PinnedSend {
    /// For `socket`, which keeps receiving as before: quinn-udp's state
    /// turns on receive coalescing on Linux (GRO), which a plain receive
    /// would read as one glued datagram, so it is turned off again.
    pub fn new(socket: &UdpSocket) -> io::Result<PinnedSend> {
        let state = UdpSocketState::new(UdpSockRef::from(socket))?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            const UDP_GRO: libc::c_int = 104;
            let off: libc::c_int = 0;
            // SAFETY: a valid fd and a c_int option of the right size.
            unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_GRO,
                    &off as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        Ok(PinnedSend(state))
    }

    /// Send `bytes` to `to` from `source`.
    pub async fn send(
        &self,
        socket: &UdpSocket,
        bytes: &[u8],
        to: SocketAddrV6,
        source: Ipv6Addr,
    ) -> io::Result<()> {
        let t = Transmit {
            destination: SocketAddr::V6(to),
            ecn: None,
            contents: bytes,
            segment_size: None,
            src_ip: Some(IpAddr::V6(source)),
        };
        socket
            .async_io(tokio::io::Interest::WRITABLE, || {
                self.0.try_send(UdpSockRef::from(socket), &t)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A datagram sent from `::1` by name arrives from `::1`, and a plain
    /// receive still reads datagrams one by one.
    #[tokio::test]
    async fn sent_from_the_named_source() {
        let Ok(a) = UdpSocket::bind("[::]:0").await else {
            return;
        };
        let Ok(b) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let to = match b.local_addr().unwrap() {
            SocketAddr::V6(v6) => v6,
            _ => unreachable!(),
        };
        let p = PinnedSend::new(&a).unwrap();
        p.send(&a, b"one", to, Ipv6Addr::LOCALHOST).await.unwrap();
        p.send(&a, b"two", to, Ipv6Addr::LOCALHOST).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!(
            (&buf[..n], from.ip()),
            (&b"one"[..], IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        let (n, _) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"two");
    }
}
