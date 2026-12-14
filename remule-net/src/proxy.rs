// SPDX-License-Identifier: GPL-2.0-or-later
//! Outgoing TCP through a proxy (`CProxySocket`, `CSocks5StateMachine`,
//! `CSocks4StateMachine`, `CHttpStateMachine`): once connected to the proxy,
//! the handshake that has it connect us on to where we want to go.
//!
//! SOCKS5 (with no authentication, or a user name and password when one is
//! set), SOCKS4 (the user name as its user ID), SOCKS4a (the address given
//! as text) and HTTP `CONNECT` (Basic authentication when set), as
//! `/Proxy/ProxyType` numbers them: 0, 1, 2 and 3.

use std::io;
use std::net::SocketAddrV4;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// `CProxyType`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    Socks5,
    Socks4,
    Http,
    Socks4a,
}

impl ProxyKind {
    /// As `amule.conf` numbers them; none for one it does not know.
    pub fn from_code(n: i64) -> Option<ProxyKind> {
        match n {
            0 => Some(ProxyKind::Socks5),
            1 => Some(ProxyKind::Socks4),
            2 => Some(ProxyKind::Http),
            3 => Some(ProxyKind::Socks4a),
            _ => None,
        }
    }
}

impl std::str::FromStr for Proxy {
    type Err = String;

    /// `socks5://`, `socks4://`, `socks4a://` or `http://`, then
    /// `[user:password@]host:port`.
    fn from_str(url: &str) -> Result<Proxy, String> {
        let bad = || {
            format!(
                "{url}: not a proxy (socks5://[user:password@]host:port, or socks4, socks4a, http)"
            )
        };
        let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "socks5" => ProxyKind::Socks5,
            "socks4" => ProxyKind::Socks4,
            "socks4a" => ProxyKind::Socks4a,
            "http" => ProxyKind::Http,
            _ => return Err(bad()),
        };
        let rest = rest.trim_end_matches('/');
        let (auth, at) = match rest.rsplit_once('@') {
            Some((cred, at)) => {
                let (user, pass) = cred.split_once(':').unwrap_or((cred, ""));
                (Some((user.to_owned(), pass.to_owned())), at)
            }
            None => (None, rest),
        };
        let (host, port) = at.rsplit_once(':').ok_or_else(bad)?;
        let port = port.parse().map_err(|_| bad())?;
        if host.is_empty() {
            return Err(bad());
        }
        Ok(Proxy {
            kind,
            host: host.to_owned(),
            port,
            auth,
        })
    }
}

/// `CProxyData`: where the proxy is and how to talk to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    /// The user name and password, when `ProxyEnablePassword` is on.
    pub auth: Option<(String, String)>,
}

fn refused(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionRefused, why.into())
}

impl Proxy {
    /// Ask the proxy `s` is connected to for a connection to `to`; `s` is
    /// then that connection.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &mut S,
        to: SocketAddrV4,
    ) -> io::Result<()> {
        match self.kind {
            ProxyKind::Socks5 => self.socks5(s, to).await,
            ProxyKind::Socks4 | ProxyKind::Socks4a => self.socks4(s, to).await,
            ProxyKind::Http => self.http(s, to).await,
        }
    }

    /// `ProxyIsCapableOf(PROXY_CMD_UDP_ASSOCIATE)`: SOCKS5 only.
    pub fn relays_udp(&self) -> bool {
        self.kind == ProxyKind::Socks5
    }

    /// `PROXY_CMD_UDP_ASSOCIATE` over `s`, a connection to the proxy, for
    /// datagrams from `local` (our UDP socket's address): the relay's
    /// address as the proxy answers it (`BND.ADDR`, 0.0.0.0 allowed). The
    /// association lasts as long as `s` stays open. A relay named by a
    /// domain or an IPv6 address is refused, as aMule refuses it.
    pub async fn udp_associate<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &mut S,
        local: SocketAddrV4,
    ) -> io::Result<SocketAddrV4> {
        if !self.relays_udp() {
            return Err(refused("only a SOCKS5 proxy relays UDP"));
        }
        self.socks5_greet(s).await?;
        let mut req = vec![5, 3, 0, 1];
        req.extend_from_slice(&local.ip().octets());
        req.extend_from_slice(&local.port().to_be_bytes());
        s.write_all(&req).await?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await?;
        if head[0] != 5 || head[1] != 0 {
            return Err(refused(format!(
                "the SOCKS5 proxy answered {:#04x}",
                head[1]
            )));
        }
        if head[3] != 1 {
            return Err(refused(
                "the SOCKS5 proxy named its UDP relay other than by an IPv4 address",
            ));
        }
        let mut a = [0u8; 6];
        s.read_exact(&mut a).await?;
        Ok(SocketAddrV4::new(
            std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]),
            u16::from_be_bytes([a[4], a[5]]),
        ))
    }

    /// The SOCKS5 greeting and, when asked for, the user name and password.
    async fn socks5_greet<S: AsyncRead + AsyncWrite + Unpin>(&self, s: &mut S) -> io::Result<()> {
        // The methods we offer: none, and user/password when we have one.
        let methods: &[u8] = if self.auth.is_some() {
            &[0x00, 0x02]
        } else {
            &[0x00]
        };
        let mut hello = vec![5, methods.len() as u8];
        hello.extend_from_slice(methods);
        s.write_all(&hello).await?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await?;
        if r[0] != 5 {
            return Err(refused("not a SOCKS5 proxy"));
        }
        match (r[1], &self.auth) {
            (0x00, _) => {}
            (0x02, Some((user, pass))) => {
                // RFC 1929.
                let mut a = vec![1, user.len().min(255) as u8];
                a.extend_from_slice(&user.as_bytes()[..user.len().min(255)]);
                a.push(pass.len().min(255) as u8);
                a.extend_from_slice(&pass.as_bytes()[..pass.len().min(255)]);
                s.write_all(&a).await?;
                let mut r = [0u8; 2];
                s.read_exact(&mut r).await?;
                if r[1] != 0 {
                    return Err(refused(
                        "the SOCKS5 proxy refused the user name and password",
                    ));
                }
            }
            _ => return Err(refused("no SOCKS5 authentication method acceptable")),
        }
        Ok(())
    }

    async fn socks5<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &mut S,
        to: SocketAddrV4,
    ) -> io::Result<()> {
        self.socks5_greet(s).await?;
        let mut req = vec![5, 1, 0, 1];
        req.extend_from_slice(&to.ip().octets());
        req.extend_from_slice(&to.port().to_be_bytes());
        s.write_all(&req).await?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await?;
        if head[1] != 0 {
            return Err(refused(format!(
                "the SOCKS5 proxy answered {:#04x}",
                head[1]
            )));
        }
        // The address it bound, which we do not need.
        let rest = match head[3] {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => {
                let mut n = [0u8; 1];
                s.read_exact(&mut n).await?;
                usize::from(n[0]) + 2
            }
            _ => return Err(refused("the SOCKS5 proxy answered an unknown address type")),
        };
        let mut skip = vec![0u8; rest];
        s.read_exact(&mut skip).await?;
        Ok(())
    }

    async fn socks4<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &mut S,
        to: SocketAddrV4,
    ) -> io::Result<()> {
        let mut req = vec![4, 1];
        req.extend_from_slice(&to.port().to_be_bytes());
        // SOCKS4a: 0.0.0.1, the address following as text.
        let socks4a = self.kind == ProxyKind::Socks4a;
        if socks4a {
            req.extend_from_slice(&[0, 0, 0, 1]);
        } else {
            req.extend_from_slice(&to.ip().octets());
        }
        if let Some((user, _)) = &self.auth {
            req.extend_from_slice(user.as_bytes());
        }
        req.push(0);
        if socks4a {
            req.extend_from_slice(to.ip().to_string().as_bytes());
            req.push(0);
        }
        s.write_all(&req).await?;
        let mut r = [0u8; 8];
        s.read_exact(&mut r).await?;
        if r[1] != 0x5A {
            return Err(refused(format!("the SOCKS4 proxy answered {:#04x}", r[1])));
        }
        Ok(())
    }

    async fn http<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &mut S,
        to: SocketAddrV4,
    ) -> io::Result<()> {
        let mut msg = format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n");
        if let Some((user, pass)) = &self.auth {
            msg.push_str(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64(format!("{user}:{pass}").as_bytes())
            ));
        }
        msg.push_str("\r\n");
        s.write_all(msg.as_bytes()).await?;
        // The answer's head, a byte at a time so nothing after it is taken.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > 8192 {
                return Err(refused("the HTTP proxy's answer is too long"));
            }
            let mut b = [0u8; 1];
            s.read_exact(&mut b).await?;
            head.push(b[0]);
        }
        // "HTTP/1.1 200 Connection established": the code is what counts.
        let line = String::from_utf8_lossy(&head);
        let code = line.split_whitespace().nth(1).unwrap_or("");
        if !line.starts_with("HTTP/") || code != "200" {
            let first = line.lines().next().unwrap_or("").to_owned();
            return Err(refused(format!("the HTTP proxy answered: {first}")));
        }
        Ok(())
    }
}

/// `EncodeBase64`
fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::duplex;

    fn proxy(kind: ProxyKind, auth: bool) -> Proxy {
        Proxy {
            kind,
            host: "proxy".into(),
            port: 1080,
            auth: auth.then(|| ("bob".to_owned(), "secret".to_owned())),
        }
    }

    const TO: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 4662);

    #[test]
    fn proxies_are_read_from_urls() {
        let p: Proxy = "socks5://bob:secret@127.0.0.1:1080".parse().unwrap();
        assert_eq!(p, proxy(ProxyKind::Socks5, true).with_host("127.0.0.1"));
        let p: Proxy = "http://proxy:3128/".parse().unwrap();
        assert_eq!(
            (p.kind, p.host.as_str(), p.port, p.auth),
            (ProxyKind::Http, "proxy", 3128, None)
        );
        assert_eq!(
            "SOCKS4a://h:1".parse::<Proxy>().unwrap().kind,
            ProxyKind::Socks4a
        );
        for bad in [
            "ftp://h:1",
            "socks5://h",
            "socks5://:1",
            "h:1",
            "socks5://h:99999",
        ] {
            assert!(bad.parse::<Proxy>().is_err(), "{bad}");
        }
    }

    impl Proxy {
        fn with_host(mut self, host: &str) -> Proxy {
            self.host = host.into();
            self
        }
    }

    #[test]
    fn base64_is_rfc4648() {
        assert_eq!(base64(b"bob:secret"), "Ym9iOnNlY3JldA==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"abc"), "YWJj");
    }

    #[tokio::test]
    async fn socks5_with_a_user_name() {
        let (mut us, mut them) = duplex(1024);
        let side = tokio::spawn(async move {
            let mut b = [0u8; 4];
            them.read_exact(&mut b).await.unwrap();
            assert_eq!(b, [5, 2, 0, 2], "none, or user/password");
            them.write_all(&[5, 2]).await.unwrap();
            let mut a = [0u8; 1 + 1 + 3 + 1 + 6];
            them.read_exact(&mut a).await.unwrap();
            assert_eq!(&a, b"\x01\x03bob\x06secret");
            them.write_all(&[1, 0]).await.unwrap();
            let mut c = [0u8; 10];
            them.read_exact(&mut c).await.unwrap();
            assert_eq!(c, [5, 1, 0, 1, 10, 1, 2, 3, 0x12, 0x36]);
            // Bound to a domain name, which is skipped.
            them.write_all(&[5, 0, 0, 3, 2, b'h', b'i', 0, 1])
                .await
                .unwrap();
            them.write_all(b"data").await.unwrap();
            them
        });
        proxy(ProxyKind::Socks5, true)
            .connect(&mut us, TO)
            .await
            .unwrap();
        let mut d = [0u8; 4];
        us.read_exact(&mut d).await.unwrap();
        assert_eq!(&d, b"data", "the tunnel, untouched");
        side.await.unwrap();
    }

    /// `UDP ASSOCIATE` for our socket's address: the relay as answered.
    #[tokio::test]
    async fn socks5_associates_udp() {
        let (mut us, mut them) = duplex(1024);
        let side = tokio::spawn(async move {
            let mut b = [0u8; 3];
            them.read_exact(&mut b).await.unwrap();
            them.write_all(&[5, 0]).await.unwrap();
            let mut c = [0u8; 10];
            them.read_exact(&mut c).await.unwrap();
            assert_eq!(c, [5, 3, 0, 1, 0, 0, 0, 0, 0x12, 0x40]);
            them.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0x04, 0x38])
                .await
                .unwrap();
            them
        });
        let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 4672);
        let relay = proxy(ProxyKind::Socks5, false)
            .udp_associate(&mut us, local)
            .await
            .unwrap();
        assert_eq!(relay, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1080));
        let _them = side.await.unwrap();

        // A relay named by a domain: refused.
        let (mut us, mut them) = duplex(1024);
        tokio::spawn(async move {
            let mut b = [0u8; 3];
            them.read_exact(&mut b).await.unwrap();
            them.write_all(&[5, 0]).await.unwrap();
            let mut c = [0u8; 10];
            them.read_exact(&mut c).await.unwrap();
            them.write_all(&[5, 0, 0, 3, 1, b'r', 0, 1]).await.unwrap();
            them
        });
        let e = proxy(ProxyKind::Socks5, false)
            .udp_associate(&mut us, local)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        // Not SOCKS5: nothing asked.
        let (mut us, _them) = duplex(16);
        assert!(proxy(ProxyKind::Http, false)
            .udp_associate(&mut us, local)
            .await
            .is_err());
        assert!(!proxy(ProxyKind::Socks4, false).relays_udp());
    }

    #[tokio::test]
    async fn socks5_refusals_are_errors() {
        let (mut us, mut them) = duplex(1024);
        tokio::spawn(async move {
            let mut b = [0u8; 3];
            them.read_exact(&mut b).await.unwrap();
            them.write_all(&[5, 0]).await.unwrap();
            let mut c = [0u8; 10];
            them.read_exact(&mut c).await.unwrap();
            them.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            them
        });
        let e = proxy(ProxyKind::Socks5, false)
            .connect(&mut us, TO)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn socks4_and_socks4a() {
        for kind in [ProxyKind::Socks4, ProxyKind::Socks4a] {
            let (mut us, mut them) = duplex(1024);
            let side = tokio::spawn(async move {
                let mut b = vec![0u8; 64];
                let n = them.read(&mut b).await.unwrap();
                them.write_all(&[0, 0x5A, 0, 0, 0, 0, 0, 0]).await.unwrap();
                b.truncate(n);
                b
            });
            proxy(kind, true).connect(&mut us, TO).await.unwrap();
            let sent = side.await.unwrap();
            let mut want = vec![4, 1, 0x12, 0x36];
            if kind == ProxyKind::Socks4a {
                want.extend_from_slice(&[0, 0, 0, 1]);
                want.extend_from_slice(b"bob\0");
                want.extend_from_slice(b"10.1.2.3\0");
            } else {
                want.extend_from_slice(&[10, 1, 2, 3]);
                want.extend_from_slice(b"bob\0");
            }
            assert_eq!(sent, want, "{kind:?}");
        }
    }

    #[tokio::test]
    async fn http_connect_with_basic_authentication() {
        let (mut us, mut them) = duplex(4096);
        let side = tokio::spawn(async move {
            let mut b = vec![0u8; 1024];
            let n = them.read(&mut b).await.unwrap();
            them.write_all(b"HTTP/1.0 200 Connection established\r\nVia: x\r\n\r\nafter")
                .await
                .unwrap();
            String::from_utf8(b[..n].to_vec()).unwrap()
        });
        proxy(ProxyKind::Http, true)
            .connect(&mut us, TO)
            .await
            .unwrap();
        let mut d = [0u8; 5];
        us.read_exact(&mut d).await.unwrap();
        assert_eq!(&d, b"after");
        assert_eq!(
            side.await.unwrap(),
            "CONNECT 10.1.2.3:4662 HTTP/1.1\r\nHost: 10.1.2.3:4662\r\n\
             Proxy-Authorization: Basic Ym9iOnNlY3JldA==\r\n\r\n"
        );

        let (mut us, mut them) = duplex(4096);
        tokio::spawn(async move {
            let mut b = vec![0u8; 1024];
            let _ = them.read(&mut b).await;
            them.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
            them
        });
        let e = proxy(ProxyKind::Http, false)
            .connect(&mut us, TO)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("407"), "{e}");
    }
}
