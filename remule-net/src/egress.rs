// SPDX-License-Identifier: GPL-2.0-or-later
//! Where our peer-to-peer sockets live (`/eMule/Address`): the listeners
//! and UDP ports bound to that address rather than every one, and the
//! connections we open leaving from it (`CEMSocket`'s `SetLocal`). An
//! address that is not one of ours fails to bind, as in aMule, which then
//! falls back to every address with a warning.
//!
//! `/eMule/NetworkInterface` (`SetSocketBindInterface`, VPN-leak
//! prevention): every socket is also bound to that interface, on Linux
//! with `SO_BINDTODEVICE`, on macOS with `IP_BOUND_IF` and on Windows with
//! `IP_UNICAST_IF`, an interface given by name (on Windows, the adapter's
//! friendly name, such as "Ethernet") or by index
//! (`ResolveBindInterfaceIndex`). A socket that cannot be bound is used
//! anyway, with a warning the first time (`SetBoundInterface`); elsewhere
//! it is not supported.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

/// How our sockets are placed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Egress {
    /// `/eMule/Address`: none for every address.
    pub address: Option<Ipv4Addr>,
    /// `/eMule/NetworkInterface`: none for the system's choice.
    pub interface: Option<String>,
    /// `/Proxy/ProxyEnableProxy` and the rest: outgoing TCP connections
    /// go through this proxy ([`crate::proxy`]). Shared by every copy of
    /// this egress, so a change takes effect for the next connection
    /// everywhere.
    pub proxy: ProxySetting,
}

/// The proxy in use, shared by every copy of an [`Egress`].
#[derive(Debug, Clone, Default)]
pub struct ProxySetting(std::sync::Arc<std::sync::RwLock<Option<crate::proxy::Proxy>>>);

impl ProxySetting {
    pub fn new(proxy: Option<crate::proxy::Proxy>) -> Self {
        ProxySetting(std::sync::Arc::new(std::sync::RwLock::new(proxy)))
    }

    /// The proxy now.
    pub fn get(&self) -> Option<crate::proxy::Proxy> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The proxy from now on, for every copy.
    pub fn set(&self, proxy: Option<crate::proxy::Proxy>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = proxy;
    }
}

impl PartialEq for ProxySetting {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl Eq for ProxySetting {}

/// A bind to the interface failed since the last that worked: warn once.
static BIND_FAILING: AtomicBool = AtomicBool::new(false);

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
            Ok(ip) if !ip.is_unspecified() => (
                Egress {
                    address: Some(ip),
                    interface: None,
                    proxy: ProxySetting::default(),
                },
                None,
            ),
            _ => (
                Egress::default(),
                Some(format!(
                    "Could not bind ports to the specified address: {a}"
                )),
            ),
        }
    }

    /// `/eMule/NetworkInterface` as `amule.conf` has it: empty for none.
    pub fn with_interface(mut self, interface: &str) -> Egress {
        let i = interface.trim();
        self.interface = (!i.is_empty()).then(|| i.to_owned());
        self
    }

    /// `TestSocketBindInterface`: whether the interface can be bound to,
    /// tried on a throwaway socket, for the startup log. `Ok` when none is
    /// set.
    pub fn check_interface(&self) -> io::Result<()> {
        let Some(name) = &self.interface else {
            return Ok(());
        };
        let s = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let r = bind_to_interface(&s, name);
        BIND_FAILING.store(r.is_err(), Ordering::Relaxed);
        r
    }

    /// `SetBoundInterface`: bind `socket` to the interface, if one is set;
    /// on failure the socket is used anyway, the first failure warned of.
    fn bind_device<S: AsSocket>(&self, socket: &S) {
        let Some(name) = &self.interface else {
            return;
        };
        match bind_to_interface(socket, name) {
            Ok(()) => BIND_FAILING.store(false, Ordering::Relaxed),
            Err(e) => {
                if !BIND_FAILING.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "WARNING: could not bind to network interface '{name}' ({e}) - \
                         traffic may leave via the default route."
                    );
                }
            }
        }
    }

    /// The address listeners and UDP ports bind to.
    pub fn listen_ip(&self) -> Ipv4Addr {
        self.address.unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    /// Outgoing TCP through `proxy` from now on (`CProxySocket`).
    pub fn with_proxy(mut self, proxy: Option<crate::proxy::Proxy>) -> Egress {
        self.proxy = ProxySetting::new(proxy);
        self
    }

    /// A TCP connection to `to`, leaving from our address, through the
    /// proxy when there is one.
    pub async fn connect(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let SocketAddr::V4(to4) = to else {
            return TcpStream::connect(to).await;
        };
        let Some(proxy) = self.proxy.get() else {
            return self.connect_direct(to).await;
        };
        let at = tokio::net::lookup_host((proxy.host.as_str(), proxy.port))
            .await?
            .find(SocketAddr::is_ipv4)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("proxy {} not found", proxy.host),
                )
            })?;
        let mut s = self.connect_direct(at).await?;
        proxy.connect(&mut s, to4).await?;
        Ok(s)
    }

    /// A direct TCP connection to the proxy, from our address.
    pub(crate) async fn connect_to_proxy(&self, to: SocketAddr) -> io::Result<TcpStream> {
        self.connect_direct(to).await
    }

    async fn connect_direct(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let s = TcpSocket::new_v4()?;
        self.bind_device(&s);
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
        self.bind_device(&s);
        s.bind(SocketAddr::V4(SocketAddrV4::new(self.listen_ip(), port)))?;
        s.listen(1024)
    }

    /// A UDP socket on `port` of our address.
    pub async fn udp(&self, port: u16) -> io::Result<UdpSocket> {
        let s = UdpSocket::bind((self.listen_ip(), port)).await?;
        self.bind_device(&s);
        Ok(s)
    }
}

/// A socket whose descriptor can be bound to an interface.
#[cfg(unix)]
pub trait AsSocket: std::os::unix::io::AsRawFd {}
#[cfg(unix)]
impl<T: std::os::unix::io::AsRawFd> AsSocket for T {}
#[cfg(windows)]
pub trait AsSocket: std::os::windows::io::AsRawSocket {}
#[cfg(windows)]
impl<T: std::os::windows::io::AsRawSocket> AsSocket for T {}
#[cfg(not(any(unix, windows)))]
pub trait AsSocket {}
#[cfg(not(any(unix, windows)))]
impl<T> AsSocket for T {}

/// `ResolveBindInterfaceIndex`: an interface by name, or by its index.
#[cfg(unix)]
fn interface_index(name: &str) -> io::Result<u32> {
    let not_found = || io::Error::new(io::ErrorKind::NotFound, "no such interface");
    let c = std::ffi::CString::new(name).map_err(|_| not_found())?;
    // SAFETY: a NUL-terminated name.
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx != 0 {
        return Ok(idx);
    }
    let idx: u32 = name.parse().map_err(|_| not_found())?;
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` holds IF_NAMESIZE bytes, as if_indextoname wants.
    if idx == 0 || unsafe { libc::if_indextoname(idx, buf.as_mut_ptr()) }.is_null() {
        return Err(not_found());
    }
    Ok(idx)
}

/// `ApplyBindToInterface` on Linux: `SO_BINDTODEVICE`, by the canonical
/// name of the interface.
#[cfg(target_os = "linux")]
fn bind_to_interface<S: AsSocket>(socket: &S, name: &str) -> io::Result<()> {
    let idx = interface_index(name)?;
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` holds IF_NAMESIZE bytes.
    if unsafe { libc::if_indextoname(idx, buf.as_mut_ptr()) }.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no such interface"));
    }
    // SAFETY: if_indextoname NUL-terminated it.
    let dev = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    // SAFETY: a valid descriptor; the option value is the name's bytes.
    let r = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            dev.as_ptr().cast(),
            dev.to_bytes().len() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `ApplyBindToInterface` on macOS: `IP_BOUND_IF`, by index.
#[cfg(target_os = "macos")]
fn bind_to_interface<S: AsSocket>(socket: &S, name: &str) -> io::Result<()> {
    let idx = interface_index(name)? as libc::c_int;
    // SAFETY: a valid descriptor; the option value is an int.
    let r = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&idx as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `ResolveWindowsInterfaceIndex`: an adapter by its friendly name (its
/// alias), else by its index.
#[cfg(windows)]
fn interface_index(name: &str) -> io::Result<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToIndex,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    let not_found = || io::Error::new(io::ErrorKind::NotFound, "no such interface");
    let alias: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = NET_LUID_LH { Value: 0 };
    let mut idx = 0u32;
    // SAFETY: a NUL-terminated wide string and out-pointers to locals.
    let by_alias = unsafe {
        ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) == 0
            && ConvertInterfaceLuidToIndex(&luid, &mut idx) == 0
    };
    if by_alias && idx != 0 {
        return Ok(idx);
    }
    let idx: u32 = name.parse().map_err(|_| not_found())?;
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: an out-pointer to a local.
    if idx == 0 || unsafe { ConvertInterfaceIndexToLuid(idx, &mut luid) } != 0 {
        return Err(not_found());
    }
    Ok(idx)
}

/// `ApplyBindToInterface` on Windows: `IP_UNICAST_IF`, the index in
/// network byte order as IPv4 wants it.
#[cfg(windows)]
fn bind_to_interface<S: AsSocket>(socket: &S, name: &str) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF, SOCKET};
    let idx = interface_index(name)?.to_be();
    // SAFETY: a valid socket; the option value is a 4-byte integer.
    let r = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&idx as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn bind_to_interface<S: AsSocket>(_: &S, _: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "binding to a network interface is not supported here",
    ))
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

    /// On Linux every socket goes through the loopback interface, by name
    /// or by index; one that does not exist is reported.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sockets_bind_to_the_interface() {
        let lo = Egress::default().with_interface(" lo ");
        assert_eq!(lo.interface.as_deref(), Some("lo"));
        lo.check_interface().unwrap();
        let l = lo.listen(0).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let c = lo
            .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .await
            .unwrap();
        assert!(c.local_addr().unwrap().ip().is_loopback());
        lo.udp(0).await.unwrap();
        let index = super::interface_index("lo").unwrap();
        Egress::default()
            .with_interface(&index.to_string())
            .check_interface()
            .unwrap();
        let none = Egress::default().with_interface("remule-no-if0");
        let e = none.check_interface().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert_eq!(Egress::default().with_interface("").interface, None);
    }

    /// On Windows every socket can be bound to the loopback adapter, by
    /// its index; one that does not exist is reported.
    #[cfg(windows)]
    #[tokio::test]
    async fn sockets_bind_to_the_interface_on_windows() {
        let lo = Egress::default().with_interface("1");
        lo.check_interface().unwrap();
        let l = lo.listen(0).await.unwrap();
        let port = l.local_addr().unwrap().port();
        lo.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .await
            .unwrap();
        lo.udp(0).await.unwrap();
        let none = Egress::default().with_interface("remule-no-if0");
        let e = none.check_interface().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    /// Every copy of an egress takes a changed proxy.
    #[test]
    fn copies_share_the_proxy() {
        let e = Egress::default();
        let copy = e.clone();
        assert_eq!(copy.proxy.get(), None);
        let p = crate::proxy::Proxy {
            kind: crate::proxy::ProxyKind::Socks4,
            host: "p".into(),
            port: 1,
            auth: None,
        };
        e.proxy.set(Some(p.clone()));
        assert_eq!(copy.proxy.get(), Some(p));
        e.proxy.set(None);
        assert_eq!(copy.proxy.get(), None);
    }

    /// Through a SOCKS5 proxy: the connection reaches the target by way of
    /// the proxy, which is asked for exactly that address.
    #[tokio::test]
    async fn connections_go_through_the_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let to = target.local_addr().unwrap();
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut c, _) = proxy.accept().await.unwrap();
            let mut b = [0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            c.read_exact(&mut req).await.unwrap();
            let port = u16::from_be_bytes([req[8], req[9]]);
            let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
            let mut up = TcpStream::connect((ip, port)).await.unwrap();
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
        });
        let e = Egress::default().with_proxy(Some(crate::proxy::Proxy {
            kind: crate::proxy::ProxyKind::Socks5,
            host: "localhost".into(),
            port: proxy_port,
            auth: None,
        }));
        let mut c = e.connect(to).await.unwrap();
        let (mut t, _) = target.accept().await.unwrap();
        c.write_all(b"hello").await.unwrap();
        let mut b = [0u8; 5];
        t.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
    }

    #[tokio::test]
    async fn sockets_bind_to_the_address_and_connections_leave_from_it() {
        let e = Egress {
            address: Some(Ipv4Addr::LOCALHOST),
            interface: None,
            proxy: ProxySetting::default(),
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
