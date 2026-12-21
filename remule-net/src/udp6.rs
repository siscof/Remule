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
        // quinn-udp also sets "don't fragment" (path MTU probing) for both
        // families, which the socket's other traffic (Kad, reasks, uTP)
        // must not get: aMule's UDP socket sets none. What was there is put
        // back.
        let saved = df::save(socket);
        let state = UdpSocketState::new(UdpSockRef::from(socket))?;
        df::restore(socket, &saved);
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

/// The fragmentation options of a socket: read, and written back.
mod df {
    use tokio::net::UdpSocket;

    #[cfg(unix)]
    const OPTS: &[(libc::c_int, libc::c_int)] = &[
        #[cfg(target_os = "linux")]
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
        #[cfg(target_os = "linux")]
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
    ];

    #[cfg(unix)]
    pub fn save(s: &UdpSocket) -> Vec<Option<libc::c_int>> {
        use std::os::fd::AsRawFd;
        OPTS.iter()
            .map(|(level, name)| {
                let mut v: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: a valid fd and a c_int-sized buffer.
                let r = unsafe {
                    libc::getsockopt(
                        s.as_raw_fd(),
                        *level,
                        *name,
                        &mut v as *mut _ as *mut libc::c_void,
                        &mut len,
                    )
                };
                (r == 0).then_some(v)
            })
            .collect()
    }

    #[cfg(unix)]
    pub fn restore(s: &UdpSocket, saved: &[Option<libc::c_int>]) {
        use std::os::fd::AsRawFd;
        for ((level, name), v) in OPTS.iter().zip(saved) {
            if let Some(v) = v {
                // SAFETY: as above.
                unsafe {
                    libc::setsockopt(
                        s.as_raw_fd(),
                        *level,
                        *name,
                        v as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
        }
    }

    #[cfg(windows)]
    const OPTS: &[(i32, i32)] = &[
        (
            windows_sys::Win32::Networking::WinSock::IPPROTO_IP,
            windows_sys::Win32::Networking::WinSock::IP_DONTFRAGMENT,
        ),
        (
            windows_sys::Win32::Networking::WinSock::IPPROTO_IPV6,
            windows_sys::Win32::Networking::WinSock::IPV6_DONTFRAG,
        ),
    ];

    #[cfg(windows)]
    pub fn save(s: &UdpSocket) -> Vec<Option<u32>> {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::getsockopt;
        OPTS.iter()
            .map(|(level, name)| {
                let mut v: u32 = 0;
                let mut len = std::mem::size_of::<u32>() as i32;
                // SAFETY: a valid socket and a u32-sized buffer.
                let r = unsafe {
                    getsockopt(
                        s.as_raw_socket() as usize,
                        *level,
                        *name,
                        &mut v as *mut _ as *mut u8,
                        &mut len,
                    )
                };
                (r == 0).then_some(v)
            })
            .collect()
    }

    #[cfg(windows)]
    pub fn restore(s: &UdpSocket, saved: &[Option<u32>]) {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::setsockopt;
        for ((level, name), v) in OPTS.iter().zip(saved) {
            if let Some(v) = v {
                // SAFETY: as above.
                unsafe {
                    setsockopt(
                        s.as_raw_socket() as usize,
                        *level,
                        *name,
                        v as *const _ as *const u8,
                        std::mem::size_of::<u32>() as i32,
                    );
                }
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub fn save(_: &UdpSocket) -> Vec<Option<i32>> {
        Vec::new()
    }

    #[cfg(not(any(unix, windows)))]
    pub fn restore(_: &UdpSocket, _: &[Option<i32>]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinning leaves the socket's fragmentation options as they were.
    #[tokio::test]
    async fn the_fragmentation_options_are_kept() {
        let Ok(a) = UdpSocket::bind("[::]:0").await else {
            return;
        };
        let before = df::save(&a);
        let _p = PinnedSend::new(&a).unwrap();
        assert_eq!(df::save(&a), before);
    }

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
