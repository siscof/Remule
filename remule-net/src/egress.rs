// SPDX-License-Identifier: GPL-2.0-or-later
//! Where our peer-to-peer sockets live (`/eMule/Address`): the listeners
//! and UDP ports bound to that address rather than every one, and the
//! connections we open leaving from it (`CEMSocket`'s `SetLocal`). An
//! address that is not one of ours fails to bind, as in aMule, which then
//! falls back to every address with a warning.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

/// How our sockets are placed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Egress {
    /// `/eMule/Address`: none for every address.
    pub address: Option<Ipv4Addr>,
}

impl Egress {
    /// `/eMule/Address` as `amule.conf` has it: empty for every address;
    /// one that is not an IPv4 address is taken as none, with the warning
    /// aMule gives (`Could not bind ports to the specified address`).
    pub fn from_conf(address: &str) -> (Egress, Option<String>) {
        let a = address.trim();
        if a.is_empty() {
            return (Egress::default(), None);
        }
        match a.parse::<Ipv4Addr>() {
            Ok(ip) if !ip.is_unspecified() => (Egress { address: Some(ip) }, None),
            _ => (
                Egress::default(),
                Some(format!(
                    "Could not bind ports to the specified address: {a}"
                )),
            ),
        }
    }

    /// The address listeners and UDP ports bind to.
    pub fn listen_ip(&self) -> Ipv4Addr {
        self.address.unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    /// A TCP connection to `to`, leaving from our address.
    pub async fn connect(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let s = match to {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => return TcpStream::connect(to).await,
        };
        if let Some(ip) = self.address {
            s.bind(SocketAddr::V4(SocketAddrV4::new(ip, 0)))?;
        }
        s.connect(to).await
    }

    /// A TCP listener on `port` of our address.
    pub async fn listen(&self, port: u16) -> io::Result<TcpListener> {
        let s = TcpSocket::new_v4()?;
        // As `TcpListener::bind` does.
        #[cfg(unix)]
        s.set_reuseaddr(true)?;
        s.bind(SocketAddr::V4(SocketAddrV4::new(self.listen_ip(), port)))?;
        s.listen(1024)
    }

    /// A UDP socket on `port` of our address.
    pub async fn udp(&self, port: u16) -> io::Result<UdpSocket> {
        UdpSocket::bind((self.listen_ip(), port)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_is_read_as_amule_reads_it() {
        assert_eq!(Egress::from_conf(""), (Egress::default(), None));
        assert_eq!(Egress::from_conf("  "), (Egress::default(), None));
        let (e, warn) = Egress::from_conf("127.0.0.1");
        assert_eq!(e.address, Some(Ipv4Addr::LOCALHOST));
        assert!(warn.is_none());
        let (e, warn) = Egress::from_conf("not an address");
        assert_eq!(e, Egress::default());
        assert!(warn.unwrap().contains("not an address"));
    }

    #[tokio::test]
    async fn sockets_bind_to_the_address_and_connections_leave_from_it() {
        let e = Egress {
            address: Some(Ipv4Addr::LOCALHOST),
        };
        let l = e.listen(0).await.unwrap();
        let at = l.local_addr().unwrap();
        assert_eq!(at.ip(), Ipv4Addr::LOCALHOST);
        let c = e.connect(at).await.unwrap();
        assert_eq!(c.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
        let (_, from) = l.accept().await.unwrap();
        assert_eq!(from, c.local_addr().unwrap());
        let u = e.udp(0).await.unwrap();
        assert_eq!(u.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
        // Every address by default.
        let any = Egress::default().udp(0).await.unwrap();
        assert!(any.local_addr().unwrap().ip().is_unspecified());
    }
}
