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
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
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
    /// `/eMule/AddressFamilies` 1: the ed2k listener and the client UDP
    /// socket take IPv6 too ([`Egress::listen_p2p`], [`Egress::udp_p2p`]).
    /// Not while an address is set.
    pub dual_stack: bool,
    /// `SetSocketLocalIPv6`: the IPv6 outgoing IPv6 connections leave
    /// from (the one we advertise or would), shared by every copy.
    pub ipv6_source: Ipv6Source,
    /// The IPv6 we advertise to peers now, which a server login carries.
    pub ipv6_advertised: Ipv6Source,
}

/// The local IPv6 outgoing IPv6 connections leave from, shared by every
/// copy of an [`Egress`].
#[derive(Debug, Clone, Default)]
pub struct Ipv6Source(std::sync::Arc<std::sync::RwLock<Option<Ipv6Addr>>>);

impl Ipv6Source {
    pub fn get(&self) -> Option<Ipv6Addr> {
        *self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set(&self, a: Option<Ipv6Addr>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = a;
    }
}

impl PartialEq for Ipv6Source {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl Eq for Ipv6Source {}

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

/// `IsIPv6BindAddress` (aMule-org #2776): whether a "Bind local address to
/// IP" value is an IPv6 address, which the setting cannot hold. Every IPv6
/// address has a colon, and no IPv4 address or host name does.
pub fn is_ipv6_bind_address(text: &str) -> bool {
    text.contains(':')
}

/// A bind to the interface failed since the last that worked: warn once.
static BIND_FAILING: AtomicBool = AtomicBool::new(false);

impl Egress {
    /// `/eMule/Address` as `amule.conf` has it: empty for every address;
    /// one that is not an IPv4 address is taken as none, with the warning
    /// aMule gives (`Could not bind ports to the specified address`), or for
    /// an IPv6 address ([`is_ipv6_bind_address`]) that the setting takes
    /// IPv4 only (aMule-org #2776). Either keeps IPv6 off (`P2PBindAddress`).
    pub fn from_conf(address: &str) -> (Egress, Option<String>) {
        let a = address.trim();
        if a.is_empty() {
            return (Egress::default(), None);
        }
        match a.parse::<Ipv4Addr>() {
            Ok(ip) if !ip.is_unspecified() => (
                Egress {
                    address: Some(ip),
                    ..Egress::default()
                },
                None,
            ),
            _ if is_ipv6_bind_address(a) => (
                Egress::default(),
                Some(format!(
                    "Could not bind ports to {a}: \"Bind local address to IP\" takes an IPv4 \
                     address only. Listening on all IPv4 addresses, without IPv6."
                )),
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
            // aMule-org docs/IPv6.md: the proxy carries IPv4 only, so no
            // IPv6 peer is dialled through it, nor around it.
            if self.proxy.get().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the proxy carries IPv4 only",
                ));
            }
            return self.connect_direct(to).await;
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
        if to.is_ipv6() {
            let s = TcpSocket::new_v6()?;
            if let Some(name) = &self.interface {
                // Warned of as for the listener; the connection goes anyway.
                let _ = bind_to_interface_v6(&s, name);
            }
            // From the chosen address, so a peer sees the one we advertise;
            // one no longer held leaves it to the system.
            if let Some(src) = self.ipv6_source.get() {
                let _ = s.bind(SocketAddr::from((src, 0)));
            }
            return s.connect(to).await;
        }
        let s = TcpSocket::new_v4()?;
        self.bind_device(&s);
        if let Some(ip) = self.address {
            s.bind(SocketAddr::V4(SocketAddrV4::new(ip, 0)))?;
        }
        s.connect(to).await
    }

    /// A TCP listener on `port` of our address.
    pub async fn listen(&self, port: u16) -> io::Result<TcpListener> {
        let at = SocketAddr::V4(SocketAddrV4::new(self.listen_ip(), port));
        let s = bind_waiting(|| {
            let s = TcpSocket::new_v4()?;
            // As `TcpListener::bind` does, for TIME_WAIT.
            #[cfg(unix)]
            s.set_reuseaddr(true)?;
            exclusive_address_use(&s)?;
            self.bind_device(&s);
            s.bind(at)?;
            Ok(s)
        })
        .await?;
        s.listen(1024)
    }

    /// A UDP socket on `port` of our address.
    pub async fn udp(&self, port: u16) -> io::Result<UdpSocket> {
        let at = SocketAddr::V4(SocketAddrV4::new(self.listen_ip(), port));
        let s = bind_waiting(|| {
            let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
            exclusive_address_use(&s)?;
            grow_receive_buffer(&s);
            s.set_nonblocking(true)?;
            s.bind(&at.into())?;
            Ok(s)
        })
        .await?;
        let s = UdpSocket::from_std(s.into())?;
        self.bind_device(&s);
        Ok(s)
    }

    /// Whether the peer-to-peer sockets try IPv6: dual-stack wanted and
    /// no IPv4 address set (aMule-org docs/IPv6.md: one set keeps aMule
    /// on IPv4).
    pub fn wants_ipv6(&self) -> bool {
        self.dual_stack && self.address.is_none()
    }

    /// The ed2k TCP listener on `port`: dual-stack when
    /// [`Egress::wants_ipv6`] and the host can open an IPv6 socket, else
    /// IPv4 as [`Egress::listen`]. `true` when it takes IPv6. Peers that
    /// reach it over IPv4 are told by [`peer_of`] as IPv4.
    pub async fn listen_p2p(&self, port: u16) -> io::Result<(TcpListener, bool)> {
        if self.wants_ipv6() {
            match self.dual_socket(socket2::Type::STREAM, port).and_then(|s| {
                s.listen(1024)?;
                TcpListener::from_std(s.into())
            }) {
                Ok(l) => return Ok((l, true)),
                Err(e) => tracing::warn!(
                    "Could not open an IPv6 listener on TCP port {port} ({e}): IPv4 only."
                ),
            }
        }
        Ok((self.listen(port).await?, false))
    }

    /// The client UDP socket on `port`, dual-stack as
    /// [`Egress::listen_p2p`]. `true` when it takes IPv6: send from it
    /// through [`send_addr`], and read where datagrams came from through
    /// [`unmap`].
    pub async fn udp_p2p(&self, port: u16) -> io::Result<(UdpSocket, bool)> {
        if self.wants_ipv6() {
            match self
                .dual_socket(socket2::Type::DGRAM, port)
                .and_then(|s| UdpSocket::from_std(s.into()))
            {
                Ok(u) => return Ok((u, true)),
                Err(e) => tracing::warn!(
                    "Could not open an IPv6 socket on UDP port {port} ({e}): IPv4 only."
                ),
            }
        }
        Ok((self.udp(port).await?, false))
    }

    /// An IPv6 socket that takes IPv4 too, bound to `port` of every
    /// address, non-blocking, on our interface.
    fn dual_socket(&self, ty: socket2::Type, port: u16) -> io::Result<socket2::Socket> {
        let s = socket2::Socket::new(socket2::Domain::IPV6, ty, None)?;
        s.set_only_v6(false)?;
        // As `TcpListener::bind` does.
        #[cfg(unix)]
        if ty == socket2::Type::STREAM {
            s.set_reuse_address(true)?;
        }
        exclusive_address_use(&s)?;
        if ty == socket2::Type::DGRAM {
            grow_receive_buffer(&s);
        }
        s.set_nonblocking(true)?;
        if let Some(name) = &self.interface {
            if let Err(e) = bind_to_interface_v6(&s, name) {
                if !BIND_FAILING.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "WARNING: could not bind to network interface '{name}' ({e}) - \
                         traffic may leave via the default route."
                    );
                }
            }
        }
        let at = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into();
        // A socket on the port that is closing: wait it out a moment.
        let deadline = std::time::Instant::now() + BIND_WAIT;
        loop {
            match s.bind(&at) {
                Err(e)
                    if e.kind() == io::ErrorKind::AddrInUse
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                r => return r.map(|()| s),
            }
        }
    }
}

/// The receive buffer a UDP socket asks for (aMule-org #2597): a limit,
/// not an allocation. The system's own (64 KB on Windows, 208 KB on
/// Linux) drops a burst that comes while the reader is busy, and uTP
/// halves its window for each loss.
pub const UDP_RECEIVE_BUFFER: usize = 4 * 1024 * 1024;

static SMALL_BUFFER_TOLD: AtomicBool = AtomicBool::new(false);

/// Ask for [`UDP_RECEIVE_BUFFER`], and say once when less was granted.
fn grow_receive_buffer(s: &socket2::Socket) {
    if let Err(e) = s.set_recv_buffer_size(UDP_RECEIVE_BUFFER) {
        tracing::debug!("Could not grow the UDP receive buffer: {e}");
        return;
    }
    let got = s.recv_buffer_size().unwrap_or(0);
    // Linux reports twice what it keeps for data, and grants at most
    // twice net.core.rmem_max.
    let kept = if cfg!(target_os = "linux") {
        got / 2
    } else {
        got
    };
    if kept < UDP_RECEIVE_BUFFER && !SMALL_BUFFER_TOLD.swap(true, Ordering::Relaxed) {
        let more = if cfg!(target_os = "linux") {
            " (net.core.rmem_max gives more)"
        } else {
            ""
        };
        tracing::info!(
            "UDP receive buffer: {} KiB of the {} KiB asked{more}.",
            kept / 1024,
            UDP_RECEIVE_BUFFER / 1024
        );
    }
}

/// How long a bind waits for a socket on its port that is closing
/// (aMule-org #2799: a socket recreated on its own port, a listener put back
/// after a failed port change).
const BIND_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// `make` (a fresh socket, bound) again while the port is in use, for up
/// to [`BIND_WAIT`].
async fn bind_waiting<S>(mut make: impl FnMut() -> io::Result<S>) -> io::Result<S> {
    let deadline = tokio::time::Instant::now() + BIND_WAIT;
    loop {
        match make() {
            Err(e)
                if e.kind() == io::ErrorKind::AddrInUse
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            r => return r,
        }
    }
}

/// `SO_EXCLUSIVEADDRUSE` on Windows (aMule-org #2799): Winsock lets a later
/// socket with `SO_REUSEADDR`, of any program, bind a port we hold and take
/// its traffic. Elsewhere nothing to do: no `SO_REUSEADDR` on UDP, and a TCP
/// listener's is for TIME_WAIT only.
#[cfg(windows)]
pub fn exclusive_address_use<S: AsSocket>(socket: &S) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
    };
    let on: i32 = 1;
    // SAFETY: a valid socket; the option value is a 4-byte integer.
    let r = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&on as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn exclusive_address_use<S: AsSocket>(_socket: &S) -> io::Result<()> {
    Ok(())
}

/// An address a dual-stack socket gave, IPv4 for an IPv4-mapped one
/// (`::ffff:a.b.c.d`).
pub fn unmap(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => a,
        },
        a => a,
    }
}

/// Where to send to `to` from a socket that is IPv6 (`v6`): an IPv4
/// destination as its mapped form.
pub fn send_addr(v6: bool, to: SocketAddr) -> SocketAddr {
    match to {
        SocketAddr::V4(a) if v6 => {
            SocketAddr::V6(SocketAddrV6::new(a.ip().to_ipv6_mapped(), a.port(), 0, 0))
        }
        to => to,
    }
}

/// The peer of an accepted connection, IPv4 for one that came over IPv4
/// to a dual-stack listener.
pub fn peer_of(s: &TcpStream) -> Option<SocketAddr> {
    s.peer_addr().ok().map(unmap)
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

/// [`bind_to_interface`] for an IPv6 socket: on Linux the same
/// `SO_BINDTODEVICE`.
#[cfg(target_os = "linux")]
fn bind_to_interface_v6<S: AsSocket>(socket: &S, name: &str) -> io::Result<()> {
    bind_to_interface(socket, name)
}

/// [`bind_to_interface`] for an IPv6 socket on macOS: `IPV6_BOUND_IF`.
#[cfg(target_os = "macos")]
fn bind_to_interface_v6<S: AsSocket>(socket: &S, name: &str) -> io::Result<()> {
    let idx = interface_index(name)? as libc::c_int;
    // SAFETY: a valid descriptor; the option value is an int.
    let r = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_BOUND_IF,
            (&idx as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// [`bind_to_interface`] for a dual-stack socket on Windows:
/// `IPV6_UNICAST_IF` (the index in host order), and `IP_UNICAST_IF` for
/// its IPv4 traffic.
#[cfg(windows)]
fn bind_to_interface_v6<S: AsSocket>(socket: &S, name: &str) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET,
    };
    let idx = interface_index(name)?;
    // SAFETY: a valid socket; the option value is a 4-byte integer.
    let r = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            (&idx as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    bind_to_interface(socket, name)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn bind_to_interface_v6<S: AsSocket>(s: &S, name: &str) -> io::Result<()> {
    bind_to_interface(s, name)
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

    /// Our ports are ours (aMule-org #2799): on Windows another socket
    /// with `SO_REUSEADDR` cannot bind them; a port whose socket closes
    /// while we wait is taken.
    #[tokio::test]
    async fn our_ports_are_kept_and_a_closing_one_waited_for() {
        let e = Egress::default();
        let u = e.udp(0).await.unwrap();
        let port = u.local_addr().unwrap().port();
        let l = e.listen(0).await.unwrap();
        let tport = l.local_addr().unwrap().port();
        if cfg!(windows) {
            for (ty, p) in [(socket2::Type::DGRAM, port), (socket2::Type::STREAM, tport)] {
                let other = socket2::Socket::new(socket2::Domain::IPV4, ty, None).unwrap();
                other.set_reuse_address(true).unwrap();
                let at: SocketAddr = (Ipv4Addr::UNSPECIFIED, p).into();
                assert!(other.bind(&at.into()).is_err(), "{ty:?} taken over");
            }
        }
        // Freed 50 ms into the wait: bound.
        let freeing = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(u);
        });
        let again = e.udp(port).await;
        freeing.await.unwrap();
        assert!(again.is_ok(), "{again:?}");
    }

    /// aMule-org #2597: a UDP socket asks for a 4 MiB receive buffer, and
    /// gets more than the system's own (Linux grants twice
    /// net.core.rmem_max, 208 KB by default).
    #[tokio::test]
    async fn a_udp_socket_has_a_large_receive_buffer() {
        let small = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let small = socket2::SockRef::from(&small).recv_buffer_size().unwrap();
        let u = Egress::default().udp(0).await.unwrap();
        let got = socket2::SockRef::from(&u).recv_buffer_size().unwrap();
        assert!(got > small, "{got} not above the default {small}");
    }

    #[test]
    fn the_address_is_read_as_amule_reads_it() {
        // aMule-org #2776: an IPv6 address is named as one.
        let (e, warn) = Egress::from_conf("2001:db8::10");
        assert_eq!(e, Egress::default());
        assert!(warn.unwrap().contains("takes an IPv4 address only"));
        assert!(is_ipv6_bind_address("[::1]") && !is_ipv6_bind_address("host.example"));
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
            ..Egress::default()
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

    /// aMule-org docs/IPv6.md: with dual-stack on, the ed2k listener and
    /// the client UDP socket take IPv6 and IPv4 both (an IPv4 peer told as
    /// IPv4); off, or with an IPv4 address set, IPv4 only. Skipped on a
    /// host without IPv6 loopback.
    #[tokio::test]
    async fn the_p2p_sockets_take_both_families() {
        if std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
            return;
        }
        let e = Egress {
            dual_stack: true,
            ..Egress::default()
        };
        let (l, v6) = e.listen_p2p(0).await.unwrap();
        assert!(v6);
        let port = l.local_addr().unwrap().port();
        let c6 = TcpStream::connect((Ipv6Addr::LOCALHOST, port))
            .await
            .unwrap();
        let (s6, _) = l.accept().await.unwrap();
        assert_eq!(peer_of(&s6), Some(c6.local_addr().unwrap()));
        let c4 = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let (s4, _) = l.accept().await.unwrap();
        assert_eq!(peer_of(&s4), Some(c4.local_addr().unwrap()));
        assert!(peer_of(&s4).unwrap().is_ipv4());

        let (u, v6) = e.udp_p2p(0).await.unwrap();
        assert!(v6);
        let at = u.local_addr().unwrap().port();
        for lo in [
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            std::net::IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let peer = std::net::UdpSocket::bind((lo, 0)).unwrap();
            peer.send_to(b"hi", (lo, at)).unwrap();
            let mut buf = [0u8; 8];
            let (_, from) = u.recv_from(&mut buf).await.unwrap();
            assert_eq!(unmap(from), peer.local_addr().unwrap());
            u.send_to(b"yo", send_addr(true, unmap(from)))
                .await
                .unwrap();
            peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let (n, _) = peer.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"yo");
        }

        let off = Egress::default();
        assert!(!off.listen_p2p(0).await.unwrap().1);
        assert!(!off.udp_p2p(0).await.unwrap().1);
        let pinned = Egress {
            address: Some(Ipv4Addr::LOCALHOST),
            dual_stack: true,
            ..Egress::default()
        };
        let (l, v6) = pinned.listen_p2p(0).await.unwrap();
        assert!(!v6);
        assert_eq!(l.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn mapped_addresses_are_told_as_ipv4() {
        let m: SocketAddr = "[::ffff:10.0.0.1]:4662".parse().unwrap();
        assert_eq!(unmap(m), "10.0.0.1:4662".parse::<SocketAddr>().unwrap());
        let v6: SocketAddr = "[2001:db8::1]:4662".parse().unwrap();
        assert_eq!(unmap(v6), v6);
        assert_eq!(send_addr(true, unmap(m)), m);
        assert_eq!(send_addr(false, unmap(m)), unmap(m));
    }

    /// An IPv6 peer is dialled directly, never through a proxy (it
    /// carries IPv4 only).
    #[tokio::test]
    async fn ipv6_peers_are_dialled_without_a_proxy() {
        let Ok(l) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await else {
            return;
        };
        let at = l.local_addr().unwrap();
        let c = Egress::default().connect(at).await.unwrap();
        assert!(c.local_addr().unwrap().is_ipv6());
        let proxied = Egress::default().with_proxy(Some(crate::proxy::Proxy {
            kind: crate::proxy::ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1,
            auth: None,
        }));
        let e = proxied.connect(at).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }
}
