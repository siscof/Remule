// SPDX-License-Identifier: GPL-2.0-or-later
//! UPnP port mapping (`CUPnPControlPoint`, `CamuleApp::StartUPnP`): with
//! `UPnPEnabled` on, the Internet gateway on the LAN is found (SSDP), its
//! WAN connection service read from its description, and asked to forward
//! our ports to us (`AddPortMapping`): the TCP listen port, the client UDP
//! port, the server UDP socket at TCP + 3, and with `UPnPECEnabled` the EC
//! port; at shutdown they are removed (`DeletePortMapping`).
//!
//! aMule's control point also listens for the gateway's events on
//! `UPnPTCPPort`; this client asks and does not listen, so that port is
//! unused.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;

/// Where SSDP is asked.
pub const SSDP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);

/// The WAN connection services a mapping can be asked of.
const WAN_SERVICES: [&str; 2] = [
    "urn:schemas-upnp-org:service:WANIPConnection:",
    "urn:schemas-upnp-org:service:WANPPPConnection:",
];

/// `CUPnPPortMapping`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub port: u16,
    pub protocol: &'static str,
    pub description: &'static str,
}

/// `StartUPnP`'s mappings for these ports: the EC one only with
/// `UPnPECEnabled`.
pub fn mappings(tcp: u16, udp: u16, ec: Option<u16>) -> Vec<Mapping> {
    let mut v = Vec::new();
    if let Some(ec) = ec {
        v.push(Mapping {
            port: ec,
            protocol: "TCP",
            description: "aMule TCP External Connections Socket",
        });
    }
    v.push(Mapping {
        port: tcp.wrapping_add(3),
        protocol: "UDP",
        description: "aMule UDP socket (TCP+3)",
    });
    v.push(Mapping {
        port: tcp,
        protocol: "TCP",
        description: "aMule TCP Listen Socket",
    });
    if udp != 0 {
        v.push(Mapping {
            port: udp,
            protocol: "UDP",
            description: "aMule UDP Extended eMule Socket",
        });
    }
    v
}

/// A gateway's WAN connection service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gateway {
    /// Where its control requests go.
    pub control_url: String,
    pub service_type: String,
    /// Our address on the LAN, as the gateway sees us
    /// (`UpnpGetServerIpAddress`).
    pub local_ip: Ipv4Addr,
    /// Its IGD2 firewall service (`WANIPv6FirewallControl`), for IPv6
    /// pinholes (aMule-org #2466): from its IPv4 description, and from an
    /// IPv6 one when the gateway answers SSDP over IPv6 too.
    pub firewall: Option<crate::pinhole::Firewall>,
}

/// The first `LOCATION:` an SSDP answer gives, from whom it came.
pub async fn discover(at: SocketAddr, wait: Duration) -> Option<(String, SocketAddr)> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    let search = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n\
         ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    );
    sock.send_to(search.as_bytes(), at).await.ok()?;
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let (n, from) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        if let Some(loc) = header(&text, "location") {
            return Some((loc, from));
        }
    }
}

fn header(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

/// The text between the first `<tag>` and `</tag>` in `s`.
fn element<'a>(s: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = s.find(&open)? + open.len();
    let end = s[start..].find(&close)? + start;
    Some(s[start..end].trim())
}

/// The WAN connection service of a device description, and its control
/// URL made absolute against `location` (or the description's `URLBase`).
pub fn wan_service(description: &str, location: &str) -> Option<(String, String)> {
    service(description, location, &WAN_SERVICES)
}

/// The first service of `types` in a device description, and its control
/// URL made absolute.
pub fn service(description: &str, location: &str, types: &[&str]) -> Option<(String, String)> {
    let mut rest = description;
    while let Some(i) = rest.find("<service>") {
        let block_end = rest[i..].find("</service>").map_or(rest.len(), |j| i + j);
        let block = &rest[i..block_end];
        rest = &rest[block_end..];
        let Some(ty) = element(block, "serviceType") else {
            continue;
        };
        if !types.iter().any(|w| ty.starts_with(w)) {
            continue;
        }
        let control = element(block, "controlURL")?;
        let base = element(description, "URLBase").unwrap_or(location);
        return Some((ty.to_owned(), absolute(base, control)));
    }
    None
}

/// `rel` made absolute against `base` (scheme, host and port of it).
fn absolute(base: &str, rel: &str) -> String {
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return rel.to_owned();
    }
    let after_scheme = base.find("://").map_or(0, |i| i + 3);
    let host_end = base[after_scheme..]
        .find('/')
        .map_or(base.len(), |i| after_scheme + i);
    let root = &base[..host_end];
    if rel.starts_with('/') {
        format!("{root}{rel}")
    } else {
        format!("{root}/{rel}")
    }
}

fn client() -> Option<reqwest::Client> {
    client_from(None)
}

/// An HTTP client for the gateway, its requests leaving from `local` when
/// given.
fn client_from(local: Option<std::net::IpAddr>) -> Option<reqwest::Client> {
    // The gateway is on the LAN: never through a proxy.
    reqwest::Client::builder()
        .no_proxy()
        .local_address(local)
        .timeout(Duration::from_secs(10))
        .build()
        .ok()
}

/// A device description at `location`.
pub(crate) async fn description(location: &str) -> Result<String, String> {
    client()
        .ok_or("UPnP: no HTTP client")?
        .get(location)
        .send()
        .await
        .map_err(|e| format!("UPnP: {location}: {e}"))?
        .text()
        .await
        .map_err(|e| format!("UPnP: {location}: {e}"))
}

/// A SOAP action at `url`, from `local` when given: the answer's body, or
/// why it failed (an HTTP error is a refusal, as a SOAP fault is).
pub async fn soap(
    url: &str,
    service_type: &str,
    action: &str,
    args: &[(&str, String)],
    local: Option<std::net::IpAddr>,
) -> Result<String, String> {
    let body = soap_body(service_type, action, args);
    let r = client_from(local)
        .ok_or("no HTTP client")?
        .post(url)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header("SOAPAction", format!("\"{service_type}#{action}\""))
        .body(body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    if status.is_success() {
        Ok(text)
    } else {
        Err(format!("HTTP {status}"))
    }
}

/// Find the gateway: SSDP at `at`, then its description.
pub async fn find_gateway(at: SocketAddr) -> Result<Gateway, String> {
    let (location, from) = discover(at, Duration::from_secs(3))
        .await
        .ok_or("UPnP: no Internet gateway answered")?;
    let description = description(&location).await?;
    let (service_type, control_url) = wan_service(&description, &location)
        .ok_or("UPnP: the gateway has no WAN connection service")?;
    let firewall = crate::pinhole::Firewall::find(&description, &location).await;
    // Our address towards the gateway.
    let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|e| e.to_string())?;
    probe.connect(from).map_err(|e| e.to_string())?;
    let local_ip = match probe.local_addr().map_err(|e| e.to_string())? {
        SocketAddr::V4(a) => *a.ip(),
        SocketAddr::V6(_) => return Err("UPnP: no IPv4 address towards the gateway".into()),
    };
    Ok(Gateway {
        control_url,
        service_type,
        local_ip,
        firewall,
    })
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A SOAP action's envelope.
pub fn soap_body(service_type: &str, action: &str, args: &[(&str, String)]) -> String {
    let mut a = String::new();
    for (k, v) in args {
        a.push_str(&format!("<{k}>{}</{k}>", xml_escape(v)));
    }
    format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service_type}\">{a}</u:{action}></s:Body></s:Envelope>"
    )
}

impl Gateway {
    async fn call(&self, action: &str, args: &[(&str, String)]) -> Result<(), String> {
        soap(&self.control_url, &self.service_type, action, args, None)
            .await
            .map(|_| ())
    }

    /// `AddPortMapping`: forever (lease 0), to us on the same port.
    pub async fn add(&self, m: &Mapping) -> Result<(), String> {
        self.call(
            "AddPortMapping",
            &[
                ("NewRemoteHost", String::new()),
                ("NewExternalPort", m.port.to_string()),
                ("NewProtocol", m.protocol.to_owned()),
                ("NewInternalPort", m.port.to_string()),
                ("NewInternalClient", self.local_ip.to_string()),
                ("NewEnabled", "1".to_owned()),
                ("NewPortMappingDescription", m.description.to_owned()),
                ("NewLeaseDuration", "0".to_owned()),
            ],
        )
        .await
    }

    /// `DeletePortMapping`
    pub async fn delete(&self, m: &Mapping) -> Result<(), String> {
        self.call(
            "DeletePortMapping",
            &[
                ("NewRemoteHost", String::new()),
                ("NewExternalPort", m.port.to_string()),
                ("NewProtocol", m.protocol.to_owned()),
            ],
        )
        .await
    }
}

/// `StartUPnP`: find the gateway at `at` and map each port, logging how
/// it went; the gateway, for the removal at shutdown.
pub async fn start(at: SocketAddr, maps: &[Mapping]) -> Option<Gateway> {
    let gw = match find_gateway(at).await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!("{e}");
            return None;
        }
    };
    for m in maps {
        match gw.add(m).await {
            Ok(()) => tracing::info!(
                "UPnP: port {} {} forwarded to {} ({})",
                m.protocol,
                m.port,
                gw.local_ip,
                m.description
            ),
            Err(e) => tracing::warn!(
                "UPnP: could not forward port {} {}: {e}",
                m.protocol,
                m.port
            ),
        }
    }
    Some(gw)
}

/// Looking for a gateway again, while none answered (a router that comes up
/// after us: `CUPnPControlPoint` maps as soon as one registers).
pub const RETRY: Duration = Duration::from_secs(5 * 60);
/// Asking again for the forwards, once mapped (`RefreshPortMappings`: a
/// router that restarted forgets them).
pub const REFRESH: Duration = Duration::from_secs(30 * 60);

/// The gateway our ports are forwarded at, once one is found.
pub type Current = std::sync::Arc<std::sync::Mutex<Option<Gateway>>>;

/// `StartUPnP` kept up: find the gateway at `at` and map the ports, trying
/// again every `retry` while none answers; once mapped, ask again every
/// `refresh`, and should no forward be taken any more, look for the
/// gateway anew. `current` holds the gateway for the removal at shutdown.
/// Runs until aborted.
pub async fn keep(
    at: SocketAddr,
    maps: Vec<Mapping>,
    current: Current,
    retry: Duration,
    refresh: Duration,
) {
    loop {
        let found = current.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match found {
            None => {
                let gw = start(at, &maps).await;
                let mapped = gw.is_some();
                *current.lock().unwrap_or_else(|e| e.into_inner()) = gw;
                if !mapped {
                    tracing::info!(
                        "UPnP: looking for an Internet gateway again in {} s",
                        retry.as_secs()
                    );
                }
                tokio::time::sleep(if mapped { refresh } else { retry }).await;
            }
            Some(gw) => {
                let mut taken = 0;
                for m in &maps {
                    match gw.add(m).await {
                        Ok(()) => taken += 1,
                        Err(e) => {
                            tracing::debug!("UPnP: renewing port {} {}: {e}", m.protocol, m.port)
                        }
                    }
                }
                if taken == 0 && !maps.is_empty() {
                    tracing::warn!(
                        "UPnP: the gateway took none of our forwards: looking for it anew"
                    );
                    *current.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    continue;
                }
                tokio::time::sleep(refresh).await;
            }
        }
    }
}

/// UPnP running: our ports kept forwarded ([`keep`]) until [`Upnp::stop`].
#[derive(Debug)]
pub struct Upnp {
    task: tokio::task::JoinHandle<()>,
    maps: Vec<Mapping>,
    current: Current,
    /// Where SSDP is asked.
    at: SocketAddr,
    /// Our IPv6 pinholes at the gateway's firewall service, and their
    /// pass ([`crate::pinhole::keep`]).
    holes: crate::pinhole::Shared,
    holes_task: tokio::task::JoinHandle<()>,
    /// The same pinholes through PCP, TCP then UDP (aMule-org #2556), and
    /// what was last seen of their leases.
    pcp: [crate::pcp::Pcp; 2],
    pcp_seen: std::sync::Mutex<[bool; 2]>,
    /// TCP leases granted: the server's dial-back tests that port only.
    pcp_grants: std::sync::atomic::AtomicU64,
}

impl Upnp {
    /// `StartUPnP`: these mappings, at the gateway SSDP finds at `at`.
    pub fn start(at: SocketAddr, maps: Vec<Mapping>) -> Upnp {
        let current = Current::default();
        let task = tokio::spawn(keep(at, maps.clone(), current.clone(), RETRY, REFRESH));
        let holes = crate::pinhole::Shared::default();
        let holes_task = tokio::spawn(crate::pinhole::keep(current.clone(), holes.clone()));
        Upnp {
            task,
            maps,
            current,
            at,
            holes,
            holes_task,
            pcp: [
                crate::pcp::Pcp::start(crate::pinhole::Proto::Tcp),
                crate::pcp::Pcp::start(crate::pinhole::Proto::Udp),
            ],
            pcp_seen: Default::default(),
            pcp_grants: Default::default(),
        }
    }

    /// The IPv6 pinholes wanted: our TCP listen and client UDP ports
    /// (`udp` 0: none) to `ip`, the address we advertise; none without it.
    ///
    /// Each goes to PCP or IGD2 as [`crate::pcp::route`] decides: PCP
    /// first, IGD2 once PCP failed, and the one holding it keeps it.
    pub fn set_pinholes(&self, ip: Option<std::net::Ipv6Addr>, tcp: u16, udp: u16) {
        use crate::pcp::{Route, Want};
        use crate::pinhole::Proto;
        let mut holes = self.holes.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen = self.pcp_seen.lock().unwrap_or_else(|e| e.into_inner());
        let mut ports = Vec::new();
        for (i, (proto, port)) in [(Proto::Tcp, tcp), (Proto::Udp, udp)]
            .into_iter()
            .enumerate()
        {
            let target = ip.filter(|a| port != 0 && !a.is_unspecified() && !a.is_multicast());
            let lease = self.pcp[i].snapshot();
            if lease.active && !seen[i] && proto == Proto::Tcp {
                self.pcp_grants
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            seen[i] = lease.active;
            let route = crate::pcp::route(target.is_some(), lease, true, holes.holds(proto));
            self.pcp[i].set(match (route, target) {
                (Route::Igd2, _) => Want::StandBy,
                (Route::Pcp | Route::Igd2Fallback, Some(a)) => Want::Target(a, port),
                _ => Want::Close,
            });
            match route {
                Route::Pcp => holes.release(proto),
                Route::Igd2 | Route::Igd2Fallback => ports.push((proto, port)),
                Route::Close => {}
            }
        }
        holes.set_target(ip, &ports, std::time::Instant::now());
    }

    /// Every pinhole renewed at the next pass (a server login: aMule-org
    /// #2722).
    pub fn renew_pinholes(&self) {
        self.holes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .renew_now(std::time::Instant::now());
    }

    /// Pinholes granted and lost so far.
    pub fn pinhole_counts(&self) -> (u64, u64) {
        let h = self.holes.lock().unwrap_or_else(|e| e.into_inner());
        let pcp = self.pcp_grants.load(std::sync::atomic::Ordering::Relaxed);
        (h.grants + pcp, h.losses)
    }

    /// `RebindP2PSockets`' UPnP part: the gateway found is kept (no
    /// discovery again); the forwards of the ports that moved are removed
    /// there and the new ones added.
    pub fn remap(self, maps: Vec<Mapping>) -> Upnp {
        self.task.abort();
        let gone: Vec<Mapping> = self
            .maps
            .iter()
            .filter(|m| !maps.contains(m))
            .cloned()
            .collect();
        let gw = self
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(gw) = gw {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(10), stop(&gw, &gone)).await;
            });
        }
        let task = tokio::spawn(keep(
            self.at,
            maps.clone(),
            self.current.clone(),
            RETRY,
            REFRESH,
        ));
        Upnp {
            task,
            maps,
            current: self.current,
            at: self.at,
            holes: self.holes,
            holes_task: self.holes_task,
            pcp: self.pcp,
            pcp_seen: self.pcp_seen,
            pcp_grants: self.pcp_grants,
        }
    }

    /// `StopUPnP`: no more renewing, and the forwards removed at the
    /// gateway in use (within 10 s).
    pub async fn stop(self) {
        self.task.abort();
        self.holes_task.abort();
        self.holes.lock().unwrap_or_else(|e| e.into_inner()).stop();
        let [tcp, udp] = self.pcp;
        tokio::join!(tcp.stop(), udp.stop());
        let gw = self
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(gw) = gw {
            let holes = self.holes.clone();
            let _ = tokio::time::timeout(Duration::from_secs(10), async {
                if let Some(fw) = &gw.firewall {
                    crate::pinhole::pass(fw, &holes).await;
                }
                stop(&gw, &self.maps).await;
            })
            .await;
        }
    }
}

/// At shutdown: the mappings removed.
pub async fn stop(gw: &Gateway, maps: &[Mapping]) {
    for m in maps {
        if let Err(e) = gw.delete(m).await {
            tracing::debug!("UPnP: removing {} {}: {e}", m.protocol, m.port);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mappings_are_amules() {
        let m = mappings(4662, 4672, Some(4712));
        let ports: Vec<_> = m.iter().map(|m| (m.port, m.protocol)).collect();
        assert_eq!(
            ports,
            [(4712, "TCP"), (4665, "UDP"), (4662, "TCP"), (4672, "UDP")]
        );
        assert_eq!(mappings(4662, 0, None).len(), 2, "no EC, no UDP port");
    }

    #[test]
    fn the_wan_service_and_its_control_url_are_found() {
        let d = "<root><device><serviceList>\
            <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>\
            <controlURL>/l3f</controlURL></service>\
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
            <controlURL>/ctl/IPConn</controlURL></service>\
            </serviceList></device></root>";
        assert_eq!(
            wan_service(d, "http://192.168.1.1:5000/rootDesc.xml"),
            Some((
                "urn:schemas-upnp-org:service:WANIPConnection:1".to_owned(),
                "http://192.168.1.1:5000/ctl/IPConn".to_owned()
            ))
        );
        let ppp = "<root><URLBase>http://10.0.0.1:80</URLBase><service>\
            <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>\
            <controlURL>ppp</controlURL></service></root>";
        assert_eq!(
            wan_service(ppp, "http://x/desc").unwrap().1,
            "http://10.0.0.1:80/ppp"
        );
        assert_eq!(wan_service("<root></root>", "http://x/"), None);
    }

    type Calls = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

    /// A gateway on localhost: SSDP answered (all but the first `silent`
    /// searches), the description served and every SOAP call recorded.
    async fn fake_gateway(silent: usize) -> (SocketAddr, u16, Calls) {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http.local_addr().unwrap().port();
        let calls = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let c2 = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = http.accept().await else {
                    return;
                };
                let mut req = Vec::new();
                let mut b = [0u8; 4096];
                // Head, then the body its length gives.
                loop {
                    let n = c.read(&mut b).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&b[..n]);
                    let t = String::from_utf8_lossy(&req).into_owned();
                    if let Some(h) = t.find("\r\n\r\n") {
                        let len = header(&t[..h], "content-length")
                            .and_then(|l| l.parse::<usize>().ok())
                            .unwrap_or(0);
                        if req.len() >= h + 4 + len {
                            break;
                        }
                    }
                }
                let t = String::from_utf8_lossy(&req).into_owned();
                let body = if t.starts_with("GET /desc.xml") {
                    "<root><device><serviceList><service>\
                     <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
                     <controlURL>/ctl</controlURL></service></serviceList></device></root>"
                        .to_owned()
                } else {
                    let action = header(&t, "soapaction").unwrap_or_default();
                    let at = t.find("\r\n\r\n").unwrap();
                    c2.lock().unwrap().push((action, t[at + 4..].to_owned()));
                    String::new()
                };
                let _ = c
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ssdp_at = ssdp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 1024];
            let mut searches = 0;
            loop {
                let (n, from) = ssdp.recv_from(&mut b).await.unwrap();
                assert!(String::from_utf8_lossy(&b[..n]).starts_with("M-SEARCH * HTTP/1.1"));
                searches += 1;
                if searches <= silent {
                    continue;
                }
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                     Location: http://127.0.0.1:{http_port}/desc.xml\r\n\r\n"
                );
                ssdp.send_to(answer.as_bytes(), from).await.unwrap();
            }
        });
        (ssdp_at, http_port, calls)
    }

    /// A gateway on localhost: SSDP answered, the description served and
    /// every SOAP call recorded.
    #[tokio::test]
    async fn ports_are_mapped_and_removed_at_a_fake_gateway() {
        let (ssdp_at, http_port, calls) = fake_gateway(0).await;
        let maps = mappings(4662, 4672, None);
        let gw = start(ssdp_at, &maps).await.expect("the gateway is found");
        assert_eq!(gw.control_url, format!("http://127.0.0.1:{http_port}/ctl"));
        assert_eq!(gw.local_ip, Ipv4Addr::LOCALHOST);
        stop(&gw, &maps).await;
        let calls = calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 6, "three added, three removed");
        let svc = "urn:schemas-upnp-org:service:WANIPConnection:1";
        assert_eq!(calls[0].0, format!("\"{svc}#AddPortMapping\""));
        assert!(calls[0]
            .1
            .contains("<NewExternalPort>4665</NewExternalPort><NewProtocol>UDP</NewProtocol>"));
        assert!(calls[1]
            .1
            .contains("<NewInternalClient>127.0.0.1</NewInternalClient>"));
        assert!(calls[1].1.contains(
            "<NewPortMappingDescription>aMule TCP Listen Socket</NewPortMappingDescription>"
        ));
        assert_eq!(calls[5].0, format!("\"{svc}#DeletePortMapping\""));
        assert!(calls[5]
            .1
            .contains("<NewExternalPort>4672</NewExternalPort>"));
    }

    /// Kept up: a gateway that does not answer the first search is found
    /// on a later one and mapped; the forwards are then asked for again.
    #[tokio::test]
    async fn a_late_gateway_is_found_and_the_forwards_renewed() {
        let (ssdp_at, _, calls) = fake_gateway(1).await;
        let maps = mappings(4662, 0, None);
        let current = Current::default();
        let task = tokio::spawn(keep(
            ssdp_at,
            maps.clone(),
            current.clone(),
            Duration::from_millis(100),
            Duration::from_millis(300),
        ));
        let adds = || {
            calls
                .lock()
                .unwrap()
                .iter()
                .filter(|(a, _)| a.contains("AddPortMapping"))
                .count()
        };
        // The first search waits out its 3 s; the retry finds it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while adds() < 2 * maps.len() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        task.abort();
        assert!(current.lock().unwrap().is_some(), "found");
        assert!(adds() >= 2 * maps.len(), "mapped, then renewed: {}", adds());
    }

    /// Started, then stopped (`UPnPEnabled` turned off): mapped, then the
    /// forwards removed at the gateway.
    #[tokio::test]
    async fn stopping_removes_the_forwards() {
        let (ssdp_at, _, calls) = fake_gateway(0).await;
        let maps = mappings(4662, 0, None);
        let u = Upnp::start(ssdp_at, maps.clone());
        let count = |what: &str| {
            calls
                .lock()
                .unwrap()
                .iter()
                .filter(|(a, _)| a.contains(what))
                .count()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while count("AddPortMapping") < maps.len() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        u.stop().await;
        assert_eq!(count("DeletePortMapping"), maps.len());
    }

    /// The ports moved: the forwards that changed removed at the gateway
    /// already found, the new ones added there.
    #[tokio::test]
    async fn moved_ports_are_forwarded_anew() {
        let (ssdp_at, _, calls) = fake_gateway(0).await;
        let u = Upnp::start(ssdp_at, mappings(4662, 4672, None));
        let has = |what: &str, port: u16| {
            calls.lock().unwrap().iter().any(|(a, b)| {
                a.contains(what)
                    && b.contains(&format!("<NewExternalPort>{port}</NewExternalPort>"))
            })
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !has("AddPortMapping", 4672) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let u = u.remap(mappings(4700, 4672, None));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !(has("AddPortMapping", 4700) && has("DeletePortMapping", 4662))
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(has("AddPortMapping", 4703) && has("AddPortMapping", 4700));
        assert!(has("DeletePortMapping", 4665) && has("DeletePortMapping", 4662));
        assert!(!has("DeletePortMapping", 4672), "the UDP port stayed");
        u.task.abort();
    }

    #[test]
    fn no_gateway_answers_in_time() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // A socket that never answers.
            let quiet = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let at = quiet.local_addr().unwrap();
            assert!(discover(at, Duration::from_millis(200)).await.is_none());
        });
    }

    #[test]
    fn soap_bodies_carry_the_arguments() {
        let b = soap_body(
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            "DeletePortMapping",
            &[
                ("NewExternalPort", "4662".into()),
                ("NewProtocol", "TCP".into()),
            ],
        );
        assert!(b.contains(
            "<u:DeletePortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
             <NewExternalPort>4662</NewExternalPort><NewProtocol>TCP</NewProtocol>\
             </u:DeletePortMapping>"
        ));
    }
}
