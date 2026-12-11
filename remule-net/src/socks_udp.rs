// SPDX-License-Identifier: GPL-2.0-or-later
//! UDP through a SOCKS5 proxy (RFC 1928, `CDatagramSocketProxy`): each
//! datagram goes to the proxy's relay behind a header naming where it is
//! for, and comes back from it behind one naming where it came from.
//!
//! The header: `RSV RSV FRAG ATYP DST.ADDR DST.PORT`, ten bytes for an IPv4
//! address, twenty-two for an IPv6 one. Fragments are not reassembled, as in
//! aMule: a fragmented datagram is dropped.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::task::JoinHandle;

use crate::Egress;

/// `PROXY_UDP_OVERHEAD_IPV4`
pub const OVERHEAD_IPV4: usize = 10;
/// `PROXY_UDP_OVERHEAD_IPV6`
pub const OVERHEAD_IPV6: usize = 22;

const ATYP_IPV4: u8 = 1;
const ATYP_IPV6: u8 = 4;

/// `CDatagramSocketProxy::SendTo`: `payload` for `to`, behind its header.
pub fn wrap(to: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(OVERHEAD_IPV4 + payload.len());
    d.extend_from_slice(&[0, 0, 0, ATYP_IPV4]);
    d.extend_from_slice(&to.ip().octets());
    d.extend_from_slice(&to.port().to_be_bytes());
    d.extend_from_slice(payload);
    d
}

/// `ParseSocks5UDPDatagram`: where a relayed datagram came from and its
/// payload; `None` for one that is fragmented, too short or of another
/// address type. An IPv4-mapped IPv6 address reads as IPv4.
pub fn unwrap(datagram: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if datagram.len() < 4 || datagram[..3] != [0, 0, 0] {
        return None;
    }
    let (ip, offset) = match datagram[3] {
        ATYP_IPV4 if datagram.len() >= OVERHEAD_IPV4 => {
            let b: [u8; 4] = datagram[4..8].try_into().ok()?;
            (std::net::IpAddr::V4(Ipv4Addr::from(b)), OVERHEAD_IPV4)
        }
        ATYP_IPV6 if datagram.len() >= OVERHEAD_IPV6 => {
            let b: [u8; 16] = datagram[4..20].try_into().ok()?;
            let v6 = Ipv6Addr::from(b);
            let ip = match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => std::net::IpAddr::V6(v6),
            };
            (ip, OVERHEAD_IPV6)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([datagram[offset - 2], datagram[offset - 1]]);
    Some((SocketAddr::new(ip, port), &datagram[offset..]))
}

/// `Socks5ExpectedRelay`: where relayed datagrams come from, the address
/// the UDP ASSOCIATE answer names, or the proxy's own when it named none
/// (0.0.0.0: "the address you reached the proxy at").
pub fn expected_relay(bound: SocketAddrV4, proxy: Ipv4Addr) -> SocketAddrV4 {
    if bound.ip().is_unspecified() {
        SocketAddrV4::new(proxy, bound.port())
    } else {
        bound
    }
}

/// `IsFromSocks5Relay`: whether a datagram came from the relay; anything
/// else reaching our port could forge the header and its source.
pub fn from_relay(source: SocketAddr, relay: SocketAddrV4) -> bool {
    let ip = match source {
        SocketAddr::V4(a) => *a.ip(),
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };
    source.port() == relay.port() && (relay.ip().is_unspecified() || ip == *relay.ip())
}

/// A UDP association held open (`CDatagramSocketProxy`'s
/// `m_proxyTCPSocket`): it lasts while its TCP connection to the proxy
/// does, and ends when this is dropped.
#[derive(Debug)]
pub struct Association {
    relay: SocketAddrV4,
    alive: Arc<AtomicBool>,
    /// Told when the proxy ends it.
    ended: Arc<tokio::sync::Notify>,
    task: JoinHandle<()>,
}

impl Association {
    /// Where datagrams go, and come from.
    pub fn relay(&self) -> SocketAddrV4 {
        self.relay
    }

    /// The proxy has not closed the association.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    /// Something to wait on for the proxy ending it.
    pub fn ended(&self) -> Arc<tokio::sync::Notify> {
        self.ended.clone()
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        // "A UDP association terminates when the TCP connection that the
        // UDP ASSOCIATE request arrived terminates."
        self.task.abort();
    }
}

impl Egress {
    /// A UDP association for our socket at `local`, when the proxy set is
    /// a SOCKS5 one (none without a proxy, or with one that cannot relay
    /// UDP).
    pub async fn udp_associate(&self, local: SocketAddrV4) -> io::Result<Option<Association>> {
        let Some(proxy) = self.proxy.get().filter(|p| p.relays_udp()) else {
            return Ok(None);
        };
        let at = tokio::net::lookup_host((proxy.host.as_str(), proxy.port))
            .await?
            .find_map(|a| match a {
                SocketAddr::V4(a) => Some(a),
                SocketAddr::V6(_) => None,
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("proxy {} not found", proxy.host),
                )
            })?;
        let mut s = self.connect_to_proxy(SocketAddr::V4(at)).await?;
        let bound = proxy.udp_associate(&mut s, local).await?;
        let relay = expected_relay(bound, *at.ip());
        let alive = Arc::new(AtomicBool::new(true));
        let ended = Arc::new(tokio::sync::Notify::new());
        let (flag, tell) = (alive.clone(), ended.clone());
        let task = tokio::spawn(async move {
            // Nothing more comes on it; it closes when the proxy ends it.
            let mut b = [0u8; 64];
            while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
            flag.store(false, Ordering::Relaxed);
            tracing::warn!("the SOCKS5 proxy ended the UDP association");
            tell.notify_one();
        });
        Ok(Some(Association {
            relay,
            alive,
            ended,
            task,
        }))
    }
}

/// How long after an association ended, or could not be made, it is asked
/// for again.
pub const REASSOCIATE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// How a UDP socket's datagrams go (`CDatagramSocketProxy`): straight,
/// or through a SOCKS5 relay; while the association is being made, or when
/// it could not be (`m_udpSocketOk` false), none go or come.
#[derive(Debug, Clone)]
pub struct Route(Arc<std::sync::Mutex<RouteState>>);

#[derive(Debug)]
enum RouteState {
    Direct,
    Waiting,
    /// The association is held for as long as the route is.
    Relay(SocketAddrV4, #[allow(dead_code)] Association),
}

impl Route {
    /// Straight, no proxy in the way.
    pub fn direct() -> Route {
        Route(Arc::new(std::sync::Mutex::new(RouteState::Direct)))
    }

    /// For a socket at `local`: through the relay of the SOCKS5 proxy
    /// `egress` has, asked for in the background, or straight without one.
    /// An association that cannot be made, or that the proxy ends, is asked
    /// for again every [`REASSOCIATE_EVERY`]; meanwhile no datagram goes.
    pub fn for_socket(egress: &Egress, local: SocketAddrV4) -> Route {
        Route::for_socket_retrying(egress, local, REASSOCIATE_EVERY)
    }

    fn for_socket_retrying(
        egress: &Egress,
        local: SocketAddrV4,
        retry: std::time::Duration,
    ) -> Route {
        if !egress.proxy.get().is_some_and(|p| p.relays_udp()) {
            return Route::direct();
        }
        let route = Route(Arc::new(std::sync::Mutex::new(RouteState::Waiting)));
        let (egress, weak) = (egress.clone(), Arc::downgrade(&route.0));
        tokio::spawn(async move {
            loop {
                match egress.udp_associate(local).await {
                    Ok(Some(a)) => {
                        tracing::info!(
                            "UDP port {} relayed by the SOCKS5 proxy at {}",
                            local.port(),
                            a.relay()
                        );
                        let ended = a.ended();
                        match weak.upgrade() {
                            Some(state) => {
                                *state.lock().unwrap_or_else(|e| e.into_inner()) =
                                    RouteState::Relay(a.relay(), a)
                            }
                            None => return,
                        }
                        ended.notified().await;
                        match weak.upgrade() {
                            Some(state) => {
                                *state.lock().unwrap_or_else(|e| e.into_inner()) =
                                    RouteState::Waiting
                            }
                            None => return,
                        }
                    }
                    Ok(None) => return,
                    Err(e) => tracing::warn!(
                        "UDP port {}: no SOCKS5 UDP association ({e}): its datagrams are dropped",
                        local.port()
                    ),
                }
                if weak.strong_count() == 0 {
                    return;
                }
                tokio::time::sleep(retry).await;
            }
        });
        route
    }

    /// What to send, and where, for `payload` to `to`; `None` while no
    /// datagram may go.
    pub fn outgoing(&self, to: SocketAddrV4, payload: &[u8]) -> Option<(Vec<u8>, SocketAddrV4)> {
        match &*self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            RouteState::Direct => Some((payload.to_vec(), to)),
            RouteState::Waiting => None,
            RouteState::Relay(relay, _) => Some((wrap(to, payload), *relay)),
        }
    }

    /// Where a datagram that reached us from `source` came from, and its
    /// payload; `None` for one to drop (not from the relay, or none may
    /// come yet).
    pub fn incoming<'a>(
        &self,
        source: SocketAddr,
        datagram: &'a [u8],
    ) -> Option<(SocketAddr, &'a [u8])> {
        match &*self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            RouteState::Direct => Some((source, datagram)),
            RouteState::Waiting => None,
            RouteState::Relay(relay, _) => {
                if from_relay(source, *relay) {
                    unwrap(datagram)
                } else {
                    tracing::debug!(
                        "Dropped a datagram from {source}; the SOCKS5 relay is {relay}"
                    );
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_goes_behind_its_header() {
        let to: SocketAddrV4 = "1.2.3.4:4672".parse().unwrap();
        let d = wrap(to, b"hello");
        assert_eq!(d[..10], [0, 0, 0, 1, 1, 2, 3, 4, 0x12, 0x40]);
        assert_eq!(&d[10..], b"hello");
        let (from, payload) = unwrap(&d).unwrap();
        assert_eq!(from, SocketAddr::V4(to));
        assert_eq!(payload, b"hello");
    }

    #[test]
    fn ipv6_and_mapped_sources_are_read() {
        let mut d = vec![0, 0, 0, 4];
        d.extend_from_slice(&"::ffff:5.6.7.8".parse::<Ipv6Addr>().unwrap().octets());
        d.extend_from_slice(&4662u16.to_be_bytes());
        d.extend_from_slice(b"x");
        assert_eq!(
            unwrap(&d).unwrap(),
            ("5.6.7.8:4662".parse().unwrap(), &b"x"[..])
        );
        let mut d = vec![0, 0, 0, 4];
        d.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        d.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            unwrap(&d).unwrap().0,
            "[2001:db8::1]:1".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn fragments_short_and_unknown_datagrams_are_dropped() {
        let ok = wrap("1.2.3.4:1".parse().unwrap(), b"p");
        let mut frag = ok.clone();
        frag[2] = 1;
        assert!(unwrap(&frag).is_none(), "a fragment");
        assert!(unwrap(&ok[..9]).is_none(), "too short");
        let mut name = ok.clone();
        name[3] = 3;
        assert!(unwrap(&name).is_none(), "a domain name");
        let mut rsv = ok;
        rsv[0] = 1;
        assert!(unwrap(&rsv).is_none(), "reserved bytes set");
        // A header and no payload is a datagram with none.
        let empty = wrap("1.2.3.4:1".parse().unwrap(), b"");
        assert_eq!(unwrap(&empty).unwrap().1, b"");
    }

    #[test]
    fn only_the_relay_is_listened_to() {
        let relay: SocketAddrV4 = "10.0.0.1:1080".parse().unwrap();
        assert!(from_relay("10.0.0.1:1080".parse().unwrap(), relay));
        assert!(from_relay("[::ffff:10.0.0.1]:1080".parse().unwrap(), relay));
        assert!(!from_relay("10.0.0.2:1080".parse().unwrap(), relay));
        assert!(!from_relay("10.0.0.1:1081".parse().unwrap(), relay));
        // An unspecified relay pins the port only.
        let any: SocketAddrV4 = "0.0.0.0:1080".parse().unwrap();
        assert!(from_relay("9.9.9.9:1080".parse().unwrap(), any));
        assert_eq!(
            expected_relay(any, Ipv4Addr::new(10, 0, 0, 5)),
            "10.0.0.5:1080".parse().unwrap()
        );
        assert_eq!(expected_relay(relay, Ipv4Addr::new(10, 0, 0, 5)), relay);
    }

    /// Through a SOCKS5 proxy on localhost: associated, the relay its own
    /// address when it answers 0.0.0.0; ended when the proxy hangs up.
    #[tokio::test]
    async fn an_association_lasts_while_its_connection_does() {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (hang_up, hung) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(&[5, 0]).await.unwrap();
            let mut r = [0u8; 10];
            c.read_exact(&mut r).await.unwrap();
            assert_eq!(r[1], 3, "UDP ASSOCIATE");
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0x30, 0x39])
                .await
                .unwrap();
            let _ = hung.await;
        });
        let egress = Egress::default().with_proxy(Some(crate::proxy::Proxy {
            kind: crate::proxy::ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port,
            auth: None,
        }));
        let a = egress
            .udp_associate("0.0.0.0:4672".parse().unwrap())
            .await
            .unwrap()
            .expect("associated");
        assert_eq!(a.relay(), "127.0.0.1:12345".parse().unwrap());
        assert!(a.is_alive());
        hang_up.send(()).unwrap();
        for _ in 0..50 {
            if !a.is_alive() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(!a.is_alive());
        // No proxy, or one that cannot relay UDP: no association.
        assert!(Egress::default()
            .udp_associate("0.0.0.0:1".parse().unwrap())
            .await
            .unwrap()
            .is_none());
    }

    /// An association the proxy ends is asked for again: datagrams wait
    /// meanwhile, then go by the new relay.
    #[tokio::test]
    async fn an_ended_association_is_made_again() {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (hang_up, hung) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut hung = Some(hung);
            for relay_port in [0x3039u16, 0x303A] {
                let (mut c, _) = l.accept().await.unwrap();
                let mut b = [0u8; 3];
                c.read_exact(&mut b).await.unwrap();
                c.write_all(&[5, 0]).await.unwrap();
                let mut r = [0u8; 10];
                c.read_exact(&mut r).await.unwrap();
                let mut answer = vec![5, 0, 0, 1, 127, 0, 0, 1];
                answer.extend_from_slice(&relay_port.to_be_bytes());
                c.write_all(&answer).await.unwrap();
                match hung.take() {
                    // The first: ended when told.
                    Some(h) => {
                        let _ = h.await;
                    }
                    // The second: kept.
                    None => {
                        let mut rest = [0u8; 1];
                        let _ = c.read(&mut rest).await;
                    }
                }
            }
        });
        let egress = Egress::default().with_proxy(Some(crate::proxy::Proxy {
            kind: crate::proxy::ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port,
            auth: None,
        }));
        let route = Route::for_socket_retrying(
            &egress,
            "0.0.0.0:4672".parse().unwrap(),
            std::time::Duration::from_millis(50),
        );
        let to: SocketAddrV4 = "1.2.3.4:1".parse().unwrap();
        let relay_now = |r: &Route| r.outgoing(to, b"x").map(|(_, at)| at.port());
        for _ in 0..100 {
            if relay_now(&route).is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(relay_now(&route), Some(0x3039));
        hang_up.send(()).unwrap();
        let mut last = None;
        for _ in 0..200 {
            last = relay_now(&route);
            if last == Some(0x303A) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(last, Some(0x303A));
    }
}
