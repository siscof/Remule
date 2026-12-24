// SPDX-License-Identifier: GPL-2.0-or-later
//! IPv6 pinholes through UPnP IGD2 (aMule-org #2466, #2829, #2722): a
//! node that advertises an IPv6 asks the gateway's firewall service
//! (`WANIPv6FirewallControl`) for inbound pinholes to that address, its TCP
//! listen port and its client UDP port, and keeps them open while it runs.
//!
//! Each action goes over IPv6 from the address the pinhole names when the
//! gateway answered SSDP over IPv6 too, then over IPv4 when that fails:
//! miniupnpd takes pinhole actions only over IPv6 from that address, and a
//! FRITZ!Box deletes them only over IPv4.
//!
//! [`Pinholes`] decides what is owed, a pass every 30 s carries it out: a
//! pinhole is added, renewed at half its lease, and moved or dropped when
//! the address or a port changes. A refused add is tried again after a
//! minute, doubling up to ten. A pinhole the gateway no longer renews is
//! lost, and added again at once. Grants and losses are counted for the
//! server's re-probe (aMule-org #2559, #2722).

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::upnp::{self, soap};

/// The IGD2 firewall service.
pub const FIREWALL_SERVICE: &str = "urn:schemas-upnp-org:service:WANIPv6FirewallControl:";
/// What a pinhole is asked for, and renewed at half of.
pub const LEASE: Duration = Duration::from_secs(3600);
/// How often what is owed is looked at.
pub const PASS: Duration = Duration::from_secs(30);
/// A refused pinhole is asked again after this, doubling up to
/// [`RETRY_MAX`].
pub const RETRY_FIRST: Duration = Duration::from_secs(60);
pub const RETRY_MAX: Duration = Duration::from_secs(600);
/// Where SSDP is asked over IPv6 (link-local scope).
pub const SSDP_V6: SocketAddrV6 =
    SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xc), 1900, 0, 0);

/// A pinhole's protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    /// The IANA number the firewall service takes.
    pub fn number(self) -> u8 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
        }
    }
}

/// A gateway's firewall service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firewall {
    pub service_type: String,
    /// Its control URL from the IPv4 description.
    pub control_v4: String,
    /// Its control URL from an IPv6 description, when the gateway answered
    /// SSDP over IPv6 with an address we can name in a URL.
    pub control_v6: Option<String>,
}

/// The text of the first `<tag>` in `s`.
fn element<'a>(s: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = s.find(&open)? + open.len();
    let end = s[start..].find(&close)? + start;
    Some(s[start..end].trim())
}

/// A `LOCATION` we can fetch over IPv6: not link-local (a URL cannot name
/// its zone).
pub fn usable_v6_location(location: &str) -> bool {
    let lower = location.to_ascii_lowercase();
    lower.contains("://[")
        && !lower.contains("://[fe8")
        && !lower.contains("://[fe9")
        && !lower.contains("://[fea")
        && !lower.contains("://[feb")
}

/// The first `LOCATION:` an SSDP answer over IPv6 gives that
/// [`usable_v6_location`] takes.
async fn discover_v6(wait: Duration) -> Option<String> {
    let sock = tokio::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .await
        .ok()?;
    let search =
        "M-SEARCH * HTTP/1.1\r\nHOST: [FF02::C]:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n\
         ST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\r\n";
    sock.send_to(search.as_bytes(), SocketAddr::V6(SSDP_V6))
        .await
        .ok()?;
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let (n, _) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        let loc = text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("location")
                .then(|| v.trim().to_owned())
        });
        if let Some(loc) = loc.filter(|l| usable_v6_location(l)) {
            return Some(loc);
        }
    }
}

impl Firewall {
    /// The firewall service of the description at `location`, and the same
    /// service's control URL from the gateway's IPv6 description.
    pub async fn find(description: &str, location: &str) -> Option<Firewall> {
        let (service_type, control_v4) = upnp::service(description, location, &[FIREWALL_SERVICE])?;
        let mut control_v6 = None;
        if let Some(loc6) = discover_v6(Duration::from_secs(1)).await {
            if let Ok(d6) = upnp::description(&loc6).await {
                control_v6 = upnp::service(&d6, &loc6, &[FIREWALL_SERVICE]).map(|(_, u)| u);
            }
        }
        Some(Firewall {
            service_type,
            control_v4,
            control_v6,
        })
    }

    /// One action: over IPv6 from `from` first, then over IPv4.
    async fn action(
        &self,
        action: &str,
        args: &[(&str, String)],
        from: Ipv6Addr,
    ) -> Result<String, String> {
        if let Some(u) = &self.control_v6 {
            match soap(u, &self.service_type, action, args, Some(IpAddr::V6(from))).await {
                Ok(t) => return Ok(t),
                Err(e) => tracing::debug!("UPnP: {action} over IPv6: {e}, over IPv4 then"),
            }
        }
        soap(&self.control_v4, &self.service_type, action, args, None).await
    }

    /// `AddPinhole`: from anyone, to `ip` at `port`; its unique ID.
    pub async fn add(&self, ip: Ipv6Addr, port: u16, proto: Proto) -> Result<u16, String> {
        let args = [
            ("RemoteHost", String::new()),
            ("RemotePort", "0".to_owned()),
            ("InternalClient", ip.to_string()),
            ("InternalPort", port.to_string()),
            ("Protocol", proto.number().to_string()),
            ("LeaseTime", LEASE.as_secs().to_string()),
        ];
        let answer = self.action("AddPinhole", &args, ip).await?;
        element(&answer, "UniqueID")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| "no UniqueID in the answer".to_owned())
    }

    /// `UpdatePinhole`: the lease renewed.
    pub async fn update(&self, ip: Ipv6Addr, id: u16) -> Result<(), String> {
        let args = [
            ("UniqueID", id.to_string()),
            ("NewLeaseTime", LEASE.as_secs().to_string()),
        ];
        self.action("UpdatePinhole", &args, ip).await.map(|_| ())
    }

    /// `DeletePinhole`
    pub async fn delete(&self, ip: Ipv6Addr, id: u16) -> Result<(), String> {
        let args = [("UniqueID", id.to_string())];
        self.action("DeletePinhole", &args, ip).await.map(|_| ())
    }
}

/// One pinhole we want.
#[derive(Debug, Clone)]
struct Hole {
    proto: Proto,
    port: u16,
    /// Granted, with its ID.
    id: Option<u16>,
    /// When the granted lease is renewed.
    renew_at: Instant,
    /// When an add is tried (again).
    retry_at: Instant,
    backoff: Duration,
}

/// Something to ask the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add {
        proto: Proto,
        port: u16,
        ip: Ipv6Addr,
    },
    Update {
        proto: Proto,
        id: u16,
        ip: Ipv6Addr,
    },
    Delete {
        id: u16,
        ip: Ipv6Addr,
    },
}

/// The pinholes we want and hold.
#[derive(Debug, Default)]
pub struct Pinholes {
    ip: Option<Ipv6Addr>,
    holes: Vec<Hole>,
    /// Held ones to delete: the address or the port moved, or we stop.
    deletes: Vec<(u16, Ipv6Addr)>,
    /// Pinholes granted so far (`AddPinhole` answered with an ID), a re-add
    /// after a loss included.
    pub grants: u64,
    /// Pinholes we held that the gateway no longer renewed.
    pub losses: u64,
}

impl Pinholes {
    /// The pinholes wanted: `ports` to `ip`, none without one. What no
    /// longer matches is deleted; what is new is asked for at once.
    pub fn set_target(&mut self, ip: Option<Ipv6Addr>, ports: &[(Proto, u16)], now: Instant) {
        let ports: &[(Proto, u16)] = if ip.is_some() { ports } else { &[] };
        if ip != self.ip {
            if let Some(old) = self.ip {
                self.deletes
                    .extend(self.holes.iter().filter_map(|h| h.id.map(|id| (id, old))));
            }
            self.holes.clear();
            self.ip = ip;
        }
        let old_ip = self.ip;
        let mut kept = Vec::new();
        for h in self.holes.drain(..) {
            if ports.contains(&(h.proto, h.port)) {
                kept.push(h);
            } else if let (Some(id), Some(ip)) = (h.id, old_ip) {
                self.deletes.push((id, ip));
            }
        }
        for &(proto, port) in ports {
            if !kept.iter().any(|h| h.proto == proto && h.port == port) {
                kept.push(Hole {
                    proto,
                    port,
                    id: None,
                    renew_at: now,
                    retry_at: now,
                    backoff: RETRY_FIRST,
                });
            }
        }
        self.holes = kept;
    }

    /// Everything renewed or tried again at the next pass (a server login,
    /// a new address: aMule-org #2722).
    pub fn renew_now(&mut self, now: Instant) {
        for h in &mut self.holes {
            h.renew_at = now;
            h.retry_at = now;
        }
    }

    /// Whether a pinhole of `proto` is granted.
    pub fn holds(&self, proto: Proto) -> bool {
        self.holes
            .iter()
            .any(|h| h.proto == proto && h.id.is_some())
    }

    /// `proto`'s pinhole handed to PCP: forgotten without a delete, as
    /// miniupnpd keeps one entry for both and a delete would end PCP's too
    /// (aMule-org #2556).
    pub fn release(&mut self, proto: Proto) {
        let before = self.holes.len();
        self.holes.retain(|h| h.proto != proto);
        if self.holes.len() != before {
            tracing::debug!(
                "UPnP: IPv6 pinhole {proto:?} handed over to PCP without DeletePinhole"
            );
        }
    }

    /// All held ones to delete (we stop).
    pub fn stop(&mut self) {
        let now = Instant::now();
        self.set_target(None, &[], now);
    }

    /// What to ask now.
    pub fn due(&mut self, now: Instant) -> Vec<Op> {
        let mut out: Vec<Op> = self
            .deletes
            .drain(..)
            .map(|(id, ip)| Op::Delete { id, ip })
            .collect();
        let Some(ip) = self.ip else { return out };
        for h in &self.holes {
            match h.id {
                None if now >= h.retry_at => out.push(Op::Add {
                    proto: h.proto,
                    port: h.port,
                    ip,
                }),
                Some(id) if now >= h.renew_at => out.push(Op::Update {
                    proto: h.proto,
                    id,
                    ip,
                }),
                _ => {}
            }
        }
        out
    }

    fn hole(&mut self, proto: Proto, port: Option<u16>, ip: Ipv6Addr) -> Option<&mut Hole> {
        if self.ip != Some(ip) {
            return None;
        }
        self.holes
            .iter_mut()
            .find(|h| h.proto == proto && port.is_none_or(|p| p == h.port))
    }

    /// The answer to an [`Op::Add`].
    pub fn added(
        &mut self,
        proto: Proto,
        port: u16,
        ip: Ipv6Addr,
        r: Result<u16, String>,
        now: Instant,
    ) {
        let Some(h) = self.hole(proto, Some(port), ip) else {
            // No longer wanted: what was granted goes.
            if let Ok(id) = r {
                self.deletes.push((id, ip));
            }
            return;
        };
        match r {
            Ok(id) => {
                h.id = Some(id);
                h.renew_at = now + LEASE / 2;
                h.backoff = RETRY_FIRST;
                self.grants += 1;
                tracing::info!("UPnP: IPv6 pinhole {proto:?} [{ip}]:{port} opened");
            }
            Err(e) => {
                h.retry_at = now + h.backoff;
                tracing::info!(
                    "UPnP: IPv6 pinhole {proto:?} [{ip}]:{port} refused ({e}), again in {} s",
                    h.backoff.as_secs()
                );
                h.backoff = (h.backoff * 2).min(RETRY_MAX);
            }
        }
    }

    /// The answer to an [`Op::Update`]: refused, the pinhole is lost, and
    /// asked for again at once.
    pub fn updated(
        &mut self,
        proto: Proto,
        id: u16,
        ip: Ipv6Addr,
        r: Result<(), String>,
        now: Instant,
    ) {
        let Some(h) = self.hole(proto, None, ip).filter(|h| h.id == Some(id)) else {
            return;
        };
        match r {
            Ok(()) => h.renew_at = now + LEASE / 2,
            Err(e) => {
                tracing::info!("UPnP: IPv6 pinhole {proto:?} lost ({e})");
                h.id = None;
                h.retry_at = now;
                h.backoff = RETRY_FIRST;
                self.losses += 1;
            }
        }
    }
}

/// The pinholes, shared between the daemon and the pass.
pub type Shared = Arc<Mutex<Pinholes>>;

/// One pass: what [`Pinholes::due`] owes, asked of `fw`.
pub async fn pass(fw: &Firewall, holes: &Shared) {
    let ops = holes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .due(Instant::now());
    for op in ops {
        match op {
            Op::Add { proto, port, ip } => {
                let r = fw.add(ip, port, proto).await;
                holes.lock().unwrap_or_else(|e| e.into_inner()).added(
                    proto,
                    port,
                    ip,
                    r,
                    Instant::now(),
                );
            }
            Op::Update { proto, id, ip } => {
                let r = fw.update(ip, id).await;
                holes.lock().unwrap_or_else(|e| e.into_inner()).updated(
                    proto,
                    id,
                    ip,
                    r,
                    Instant::now(),
                );
            }
            Op::Delete { id, ip } => {
                if let Err(e) = fw.delete(ip, id).await {
                    tracing::debug!("UPnP: deleting IPv6 pinhole {id}: {e}");
                }
            }
        }
    }
}

/// The pass every [`PASS`], at the gateway `current` holds, until aborted.
pub async fn keep(current: upnp::Current, holes: Shared) {
    loop {
        let fw = current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|g| g.firewall.clone());
        if let Some(fw) = fw {
            pass(&fw, &holes).await;
        }
        tokio::time::sleep(PASS).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv6Addr = Ipv6Addr::new(0x2a01, 0x4f8, 0, 0, 0, 0, 0, 7);
    const PORTS: [(Proto, u16); 2] = [(Proto::Tcp, 4662), (Proto::Udp, 4672)];

    /// Wanted, both are asked for at once; granted, renewed at half the
    /// lease; a refused one again after a minute, doubling up to ten.
    #[test]
    fn pinholes_are_added_renewed_and_tried_again() {
        let t = Instant::now();
        let mut p = Pinholes::default();
        assert!(p.due(t).is_empty(), "no address, nothing");
        p.set_target(Some(IP), &PORTS, t);
        assert_eq!(
            p.due(t),
            [
                Op::Add {
                    proto: Proto::Tcp,
                    port: 4662,
                    ip: IP
                },
                Op::Add {
                    proto: Proto::Udp,
                    port: 4672,
                    ip: IP
                }
            ]
        );
        p.added(Proto::Tcp, 4662, IP, Ok(11), t);
        p.added(Proto::Udp, 4672, IP, Err("HTTP 500".into()), t);
        assert_eq!(p.grants, 1);
        assert!(p.due(t + Duration::from_secs(59)).is_empty());
        let t1 = t + RETRY_FIRST;
        assert_eq!(
            p.due(t1),
            [Op::Add {
                proto: Proto::Udp,
                port: 4672,
                ip: IP
            }]
        );
        p.added(Proto::Udp, 4672, IP, Err("no".into()), t1);
        assert!(
            p.due(t1 + Duration::from_secs(119)).is_empty(),
            "two minutes"
        );
        let mut at = t1;
        for _ in 0..6 {
            at += RETRY_MAX;
            p.added(Proto::Udp, 4672, IP, Err("no".into()), at);
        }
        assert!(!p.due(at + RETRY_MAX).is_empty(), "never past ten minutes");
        let half = t + LEASE / 2;
        assert!(p.due(half).contains(&Op::Update {
            proto: Proto::Tcp,
            id: 11,
            ip: IP
        }));
        p.updated(Proto::Tcp, 11, IP, Ok(()), half);
        assert!(!p.due(half).iter().any(|o| matches!(o, Op::Update { .. })));
    }

    /// A renewal refused loses the pinhole: counted, and added again at
    /// once; a server login or a new address renews everything now.
    #[test]
    fn a_pinhole_the_gateway_no_longer_renews_is_lost() {
        let t = Instant::now();
        let mut p = Pinholes::default();
        p.set_target(Some(IP), &PORTS[..1], t);
        p.added(Proto::Tcp, 4662, IP, Ok(3), t);
        let half = t + LEASE / 2;
        p.updated(Proto::Tcp, 3, IP, Err("HTTP 500".into()), half);
        assert_eq!(p.losses, 1);
        assert_eq!(
            p.due(half),
            [Op::Add {
                proto: Proto::Tcp,
                port: 4662,
                ip: IP
            }]
        );
        p.added(Proto::Tcp, 4662, IP, Ok(4), half);
        assert_eq!(p.grants, 2, "the re-add counts");
        assert!(p.due(half).is_empty());
        p.renew_now(half);
        assert_eq!(
            p.due(half),
            [Op::Update {
                proto: Proto::Tcp,
                id: 4,
                ip: IP
            }]
        );
    }

    /// A moved address or port deletes what was held there; stopping
    /// deletes everything held; a grant for what is no longer wanted is
    /// deleted.
    #[test]
    fn a_change_deletes_what_was_held() {
        let t = Instant::now();
        let mut p = Pinholes::default();
        p.set_target(Some(IP), &PORTS, t);
        p.added(Proto::Tcp, 4662, IP, Ok(1), t);
        p.added(Proto::Udp, 4672, IP, Ok(2), t);
        p.set_target(Some(IP), &[(Proto::Tcp, 4662), (Proto::Udp, 4673)], t);
        assert_eq!(
            p.due(t),
            [
                Op::Delete { id: 2, ip: IP },
                Op::Add {
                    proto: Proto::Udp,
                    port: 4673,
                    ip: IP
                }
            ]
        );
        let other: Ipv6Addr = "2a01:4f8::8".parse().unwrap();
        p.set_target(Some(other), &PORTS, t);
        let ops = p.due(t);
        assert_eq!(ops[0], Op::Delete { id: 1, ip: IP });
        assert!(ops.contains(&Op::Add {
            proto: Proto::Tcp,
            port: 4662,
            ip: other
        }));
        p.added(Proto::Tcp, 4662, IP, Ok(9), t);
        assert_eq!(p.due(t)[0], Op::Delete { id: 9, ip: IP }, "stale grant");
        p.added(Proto::Tcp, 4662, other, Ok(5), t);
        p.stop();
        assert_eq!(p.due(t), [Op::Delete { id: 5, ip: other }]);
    }

    /// A pass against a firewall service on localhost: the adds go out
    /// with our address, port and protocol, their IDs are kept, and
    /// stopping deletes them.
    #[tokio::test]
    async fn a_pass_asks_the_gateway() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = http.local_addr().unwrap().port();
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let c2 = calls.clone();
        tokio::spawn(async move {
            let mut next_id = 20u16;
            loop {
                let Ok((mut c, _)) = http.accept().await else {
                    return;
                };
                let mut req = Vec::new();
                let mut b = [0u8; 4096];
                loop {
                    let n = c.read(&mut b).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&b[..n]);
                    let t = String::from_utf8_lossy(&req).into_owned();
                    if let Some(h) = t.find("\r\n\r\n") {
                        let len = t[..h]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().to_owned())
                            })
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        if req.len() >= h + 4 + len {
                            break;
                        }
                    }
                }
                let t = String::from_utf8_lossy(&req).into_owned();
                c2.lock().unwrap().push(t.clone());
                next_id += 1;
                let body = format!(
                    "<s:Envelope><s:Body><u:AddPinholeResponse><UniqueID>{next_id}</UniqueID>\
                     </u:AddPinholeResponse></s:Body></s:Envelope>"
                );
                let _ = c
                    .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
                    .await;
            }
        });
        let fw = Firewall {
            service_type: "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1".into(),
            control_v4: format!("http://127.0.0.1:{port}/ctl/IP6FCtl"),
            control_v6: None,
        };
        let holes = Shared::default();
        holes
            .lock()
            .unwrap()
            .set_target(Some(IP), &PORTS, Instant::now());
        pass(&fw, &holes).await;
        {
            let c = calls.lock().unwrap();
            assert_eq!(c.len(), 2);
            assert!(c[0].contains("WANIPv6FirewallControl:1#AddPinhole"));
            assert!(c[0].contains("<InternalClient>2a01:4f8::7</InternalClient>"));
            assert!(c[0].contains("<InternalPort>4662</InternalPort><Protocol>6</Protocol>"));
            assert!(c[1].contains("<InternalPort>4672</InternalPort><Protocol>17</Protocol>"));
            assert!(c[1].contains("<LeaseTime>3600</LeaseTime>"));
        }
        assert_eq!(holes.lock().unwrap().grants, 2);
        holes.lock().unwrap().stop();
        pass(&fw, &holes).await;
        let c = calls.lock().unwrap();
        assert!(c[2].contains("#DeletePinhole") && c[2].contains("<UniqueID>21</UniqueID>"));
        assert!(c[3].contains("<UniqueID>22</UniqueID>"));
    }

    #[test]
    fn only_a_routable_ipv6_location_is_fetched() {
        assert!(usable_v6_location("http://[2001:db8::1]:5000/rootDesc.xml"));
        assert!(!usable_v6_location("http://[fe80::1]:5000/rootDesc.xml"));
        assert!(!usable_v6_location("http://192.168.1.1:5000/rootDesc.xml"));
    }

    /// The firewall service is found in a description, and its
    /// `AddPinhole` answer read for the ID.
    #[test]
    fn the_firewall_service_and_a_unique_id_are_read() {
        let d = "<root><device><serviceList>\
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>\
            <controlURL>/ctl/IPConn</controlURL></service>\
            <service><serviceType>urn:schemas-upnp-org:service:WANIPv6FirewallControl:1</serviceType>\
            <controlURL>/ctl/IP6FCtl</controlURL></service>\
            </serviceList></device></root>";
        assert_eq!(
            upnp::service(
                d,
                "http://192.168.1.1:5000/rootDesc.xml",
                &[FIREWALL_SERVICE]
            ),
            Some((
                "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1".to_owned(),
                "http://192.168.1.1:5000/ctl/IP6FCtl".to_owned()
            ))
        );
        let answer = "<s:Envelope><s:Body><u:AddPinholeResponse><UniqueID>42</UniqueID>\
            </u:AddPinholeResponse></s:Body></s:Envelope>";
        assert_eq!(element(answer, "UniqueID"), Some("42"));
    }
}
