// SPDX-License-Identifier: GPL-2.0-or-later
//! IPv6 pinholes through PCP (RFC 6887 MAP, aMule-org #2556): a node that
//! advertises an IPv6 asks its default IPv6 router for inbound pinholes to
//! that address, its TCP listen port and its client UDP port, and keeps
//! them open while it runs.
//!
//! Each protocol has a [`Manager`]: it follows the wanted target, finds the
//! router of the target's interface ([`remule_net::routes`]) every 30 s and
//! keeps a [`Lease`] there. A lease asks for an hour, renews at 50 to 62.5%
//! of what was granted, waits out the lifetime of a refusal and resends an
//! unanswered request after 3 s, doubling up to 1024. A grant for another
//! address or port is deleted and asked again.
//!
//! One owner per pinhole ([`route`]): a PCP lease owns it and IGD2 forgets
//! its own without deleting; else an IGD2 pinhole owns it and PCP stands by
//! without deleting; else PCP asks first and IGD2 gets the target only once
//! PCP failed. miniupnpd keeps one entry for both protocols and refuses the
//! one that did not create it, so a handover never deletes.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::Rng;

use crate::pinhole::Proto;

/// What a mapping is asked for.
pub const LIFETIME: u32 = 3600;
/// How often the router is looked for again.
pub const PASS: Duration = Duration::from_secs(30);
const HEADER: usize = 24;
const MAP: usize = 36;
const PREFER_FAILURE: u8 = 2;

/// A MAP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub nonce: [u8; 12],
    pub client: Ipv6Addr,
    pub suggested: Ipv6Addr,
    pub port: u16,
    pub suggested_port: u16,
    pub lifetime: u32,
    pub prefer_failure: bool,
    pub proto: Proto,
}

/// A granted mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    pub lifetime: u32,
    pub external_port: u16,
    pub external: Ipv6Addr,
}

/// A MAP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response {
    pub result: u8,
    pub lifetime: u32,
    pub epoch: u32,
    pub mapping: Option<Mapping>,
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn v4_mapped(a: Ipv6Addr) -> bool {
    a.to_ipv4_mapped().is_some()
}

/// `EncodeMapRequest`: none without a port, for an IPv4-mapped client, or
/// asking to prefer failure with no port suggested.
pub fn encode_map_request(r: &Request) -> Option<Vec<u8>> {
    if r.port == 0 || (r.prefer_failure && r.suggested_port == 0) || v4_mapped(r.client) {
        return None;
    }
    let mut p = Vec::with_capacity(HEADER + MAP + 4);
    p.extend_from_slice(&[2, 1, 0, 0]);
    p.extend_from_slice(&r.lifetime.to_be_bytes());
    p.extend_from_slice(&r.client.octets());
    p.extend_from_slice(&r.nonce);
    p.extend_from_slice(&[r.proto.number(), 0, 0, 0]);
    p.extend_from_slice(&r.port.to_be_bytes());
    p.extend_from_slice(&r.suggested_port.to_be_bytes());
    p.extend_from_slice(&r.suggested.octets());
    if r.prefer_failure {
        p.extend_from_slice(&[PREFER_FAILURE, 0, 0, 0]);
    }
    Some(p)
}

/// The options after the MAP opcode: each padded to 4 bytes; only a
/// PREFER_FAILURE we asked for, once and empty, or optional ones.
fn valid_options(p: &[u8], mut at: usize, r: &Request) -> bool {
    let mut seen = false;
    while at < p.len() {
        if p.len() - at < 4 {
            return false;
        }
        let code = p[at];
        let len = be16(p, at + 2) as usize;
        let padded = (len + 3) & !3;
        if padded > p.len() - at - 4 {
            return false;
        }
        if code == PREFER_FAILURE {
            if len != 0 || seen || !r.prefer_failure {
                return false;
            }
            seen = true;
        } else if code & 0x80 == 0 {
            return false;
        }
        at += 4 + padded;
    }
    true
}

/// `DecodeMapResponse`: the answer to `r` (its nonce, protocol and port),
/// none for anything else.
pub fn decode_map_response(p: &[u8], r: &Request) -> Option<Response> {
    if p.len() < HEADER + MAP
        || p[0] != 2
        || p[1] != 0x81
        || p[HEADER..HEADER + 12] != r.nonce
        || p[HEADER + 12] != r.proto.number()
        || be16(p, HEADER + 16) != r.port
        || !valid_options(p, HEADER + MAP, r)
    {
        return None;
    }
    let mut resp = Response {
        result: p[3],
        lifetime: be32(p, 4),
        epoch: be32(p, 8),
        mapping: None,
    };
    if resp.result == 0 {
        let mut a = [0u8; 16];
        a.copy_from_slice(&p[HEADER + 20..HEADER + 36]);
        let m = Mapping {
            lifetime: be32(p, 4),
            external_port: be16(p, HEADER + 18),
            external: Ipv6Addr::from(a),
        };
        if r.prefer_failure && (m.external_port != r.suggested_port || m.external != r.suggested) {
            return None;
        }
        resp.mapping = Some(m);
    }
    Some(resp)
}

/// What a lease shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Granted and not expired.
    pub active: bool,
    /// Not granted: refused, twice unanswered, no router or no socket.
    pub failed: bool,
}

/// `pcp::Client`: one mapping at one router.
#[derive(Debug)]
pub struct Lease {
    local: Ipv6Addr,
    proto: Proto,
    /// The socket to the router opened.
    pub ready: bool,
    request: Option<Request>,
    retry_exp: u32,
    unanswered: u32,
    refused: bool,
    /// Granted until.
    expires: Option<Instant>,
    timer: Option<Instant>,
}

impl Lease {
    pub fn new(local: Ipv6Addr, proto: Proto) -> Lease {
        Lease {
            local,
            proto,
            ready: true,
            request: None,
            retry_exp: 0,
            unanswered: 0,
            refused: false,
            expires: None,
            timer: None,
        }
    }

    pub fn next(&self) -> Option<Instant> {
        self.timer
    }

    pub fn snapshot(&self, now: Instant) -> Snapshot {
        let active = self.expires.is_some_and(|e| now < e);
        Snapshot {
            active,
            failed: !active && (!self.ready || self.refused || self.unanswered >= 2),
        }
    }

    fn send(&mut self, now: Instant, rng: &mut impl Rng, out: &mut Vec<Vec<u8>>) {
        let Some(bytes) = self
            .request
            .as_ref()
            .filter(|_| self.ready)
            .and_then(encode_map_request)
        else {
            return;
        };
        self.unanswered += 1;
        out.push(bytes);
        self.schedule_retry(now, rng);
    }

    fn schedule_retry(&mut self, now: Instant, rng: &mut impl Rng) {
        let secs = (3u64 << self.retry_exp.min(10)).min(1024);
        self.retry_exp = (self.retry_exp + 1).min(10);
        let ms = (secs * rng.gen_range(900..=1100)).max(4000);
        self.timer = Some(now + Duration::from_millis(ms));
    }

    fn delete(&self, out: &mut Vec<Vec<u8>>) {
        let Some(r) = self.request.as_ref().filter(|_| self.ready) else {
            return;
        };
        let mut d = r.clone();
        d.lifetime = 0;
        if let Some(b) = encode_map_request(&d) {
            tracing::debug!(
                "IPv6 PCP: deleting mapping for {:?} port {}",
                self.proto,
                r.port
            );
            out.push(b);
        }
    }

    /// `Drop`: the mapping given up, deleted at the router when `delete`.
    pub fn stop(&mut self, delete: bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if delete {
            self.delete(&mut out);
        }
        self.timer = None;
        self.request = None;
        self.unanswered = 0;
        self.refused = false;
        self.retry_exp = 0;
        self.expires = None;
        out
    }

    /// `Apply`: `port` mapped to our own address at the same port; port 0
    /// or another address gives it up.
    pub fn apply(
        &mut self,
        port: u16,
        external: Ipv6Addr,
        now: Instant,
        rng: &mut impl Rng,
    ) -> Vec<Vec<u8>> {
        if !self.ready {
            return Vec::new();
        }
        if self
            .request
            .as_ref()
            .is_some_and(|r| r.port == port && r.suggested_port == port && r.suggested == external)
        {
            return Vec::new();
        }
        let mut out = self.stop(true);
        if port == 0 || external != self.local {
            return out;
        }
        let mut nonce = [0u8; 12];
        rng.fill(&mut nonce);
        self.request = Some(Request {
            nonce,
            client: self.local,
            suggested: external,
            port,
            suggested_port: port,
            lifetime: LIFETIME,
            prefer_failure: false,
            proto: self.proto,
        });
        self.send(now, rng, &mut out);
        out
    }

    /// The timer, when due: the request (again).
    pub fn tick(&mut self, now: Instant, rng: &mut impl Rng) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.timer.is_some_and(|t| now >= t) {
            self.timer = None;
            self.send(now, rng, &mut out);
        }
        out
    }

    /// `Accept`: a datagram from the router.
    pub fn datagram(&mut self, p: &[u8], now: Instant, rng: &mut impl Rng) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let Some(resp) = self
            .request
            .as_ref()
            .and_then(|r| decode_map_response(p, r))
        else {
            return out;
        };
        if resp.result == 0 && resp.mapping.is_none_or(|m| m.lifetime == 0) {
            return out;
        }
        self.unanswered = 0;
        let Some(m) = resp.mapping.filter(|_| resp.result == 0) else {
            self.refused = true;
            let wait = if resp.lifetime == 0 {
                30
            } else {
                resp.lifetime
            };
            tracing::debug!(
                "IPv6 PCP: gateway refused the {:?} mapping with result code {}, retrying in {wait} s",
                self.proto,
                resp.result
            );
            self.timer = Some(now + Duration::from_secs(wait.into()));
            return out;
        };
        let r = self.request.clone().expect("decoded against it");
        if m.external_port != r.suggested_port || m.external != r.suggested {
            self.delete(&mut out);
            self.refused = true;
            self.expires = None;
            self.schedule_retry(now, rng);
            return out;
        }
        let first = self.expires.is_none();
        self.refused = false;
        self.expires = Some(now + Duration::from_secs(m.lifetime.into()));
        self.retry_exp = 0;
        if first {
            tracing::info!(
                "IPv6 PCP: mapping for {:?} [{}]:{} granted, lifetime {} s",
                self.proto,
                r.suggested,
                r.port,
                m.lifetime
            );
        } else {
            tracing::debug!(
                "IPv6 PCP: mapping for {:?} port {} renewed, lifetime {} s",
                self.proto,
                r.port,
                m.lifetime
            );
        }
        let ms = u64::from(m.lifetime) * rng.gen_range(500..=625);
        self.timer = Some(now + Duration::from_millis(ms));
        out
    }
}

/// What the wanted pinhole is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// None: what is held is deleted.
    Close,
    /// IGD2 holds it: what is held is given up without deleting.
    StandBy,
    /// This address and port.
    Target(Ipv6Addr, u16),
}

/// Something for the driver to do, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// A socket from `local` to the router.
    Open(Ipv6Addr, SocketAddrV6),
    /// A datagram on it.
    Send(Vec<u8>),
    /// The socket closed.
    Close,
}

/// `PCPManager`: the lease for one protocol, at the router of the target.
#[derive(Debug)]
pub struct Manager {
    proto: Proto,
    target: Option<(Ipv6Addr, u16)>,
    release: bool,
    dirty: bool,
    no_gateway: bool,
    current: Option<(Ipv6Addr, u16)>,
    gateway: Option<SocketAddrV6>,
    lease: Option<Lease>,
    pass_at: Option<Instant>,
}

impl Manager {
    pub fn new(proto: Proto) -> Manager {
        Manager {
            proto,
            target: None,
            release: false,
            dirty: false,
            no_gateway: false,
            current: None,
            gateway: None,
            lease: None,
            pass_at: None,
        }
    }

    /// `SetTarget`, `ClearTarget`, `StandBy`.
    pub fn set(&mut self, want: Want) {
        let (next, release) = match want {
            Want::Close => (None, false),
            Want::StandBy => (None, true),
            Want::Target(a, p) => (
                (p != 0 && !a.is_unspecified() && !a.is_multicast() && !v4_mapped(a))
                    .then_some((a, p)),
                false,
            ),
        };
        self.release = release;
        if self.target != next {
            self.target = next;
            self.no_gateway = false;
            self.dirty = true;
        }
    }

    /// `LeaseState`.
    pub fn snapshot(&self, now: Instant) -> Snapshot {
        match &self.lease {
            Some(l) => l.snapshot(now),
            None => Snapshot {
                active: false,
                failed: self.target.is_some() && self.no_gateway,
            },
        }
    }

    /// The socket could not be opened.
    pub fn dead(&mut self) {
        if let Some(l) = &mut self.lease {
            l.ready = false;
        }
    }

    pub fn next(&self) -> Option<Instant> {
        let lease = self.lease.as_ref().and_then(Lease::next);
        match (self.pass_at, lease) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn detach(&mut self, delete: bool, out: &mut Vec<Act>) {
        if let Some(mut l) = self.lease.take() {
            out.extend(l.stop(delete).into_iter().map(Act::Send));
            out.push(Act::Close);
        }
        self.current = None;
        self.gateway = None;
    }

    /// `Reconcile`: what the target, the pass and the lease's timer owe.
    /// `discover` finds the router of an address of ours.
    pub fn step(
        &mut self,
        now: Instant,
        discover: impl Fn(Ipv6Addr) -> Option<SocketAddrV6>,
        rng: &mut impl Rng,
    ) -> Vec<Act> {
        let mut out = Vec::new();
        let due = self.pass_at.is_some_and(|t| now >= t);
        if self.current.is_some() && self.current != self.target {
            let handover = self.target.is_none() && self.release;
            self.detach(!handover, &mut out);
        }
        match self.target {
            None => self.pass_at = None,
            Some((addr, port)) if due || self.current.is_none() || self.dirty => {
                self.dirty = false;
                let gw = discover(addr);
                self.no_gateway = gw.is_none();
                let dead = self.lease.as_ref().is_some_and(|l| !l.ready);
                if self.current.is_some() && (gw != self.gateway || dead) {
                    self.detach(true, &mut out);
                }
                if let (Some(gw), None) = (gw, self.current) {
                    tracing::debug!(
                        "IPv6 PCP: default router {gw} selected for local address {addr} ({:?})",
                        self.proto
                    );
                    out.push(Act::Open(addr, gw));
                    let mut l = Lease::new(addr, self.proto);
                    out.extend(l.apply(port, addr, now, rng).into_iter().map(Act::Send));
                    self.lease = Some(l);
                    self.current = self.target;
                    self.gateway = Some(gw);
                }
                self.pass_at = Some(now + PASS);
            }
            Some(_) => {}
        }
        if let Some(l) = &mut self.lease {
            out.extend(l.tick(now, rng).into_iter().map(Act::Send));
        }
        out
    }

    /// A datagram from the router.
    pub fn datagram(&mut self, p: &[u8], now: Instant, rng: &mut impl Rng) -> Vec<Act> {
        self.lease
            .as_mut()
            .map(|l| l.datagram(p, now, rng).into_iter().map(Act::Send).collect())
            .unwrap_or_default()
    }

    /// `Stop`: what is held deleted.
    pub fn stop(&mut self) -> Vec<Act> {
        let mut out = Vec::new();
        self.target = None;
        self.detach(true, &mut out);
        out
    }
}

/// One owner per pinhole (`PinholeRoute`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// None wanted: both delete what they hold.
    Close,
    /// PCP asks or holds; IGD2 forgets its own without deleting.
    Pcp,
    /// IGD2 holds; PCP stands by.
    Igd2,
    /// PCP failed: IGD2 gets the target while PCP keeps asking.
    Igd2Fallback,
}

/// `DecidePinholeRoute`.
pub fn route(wanted: bool, pcp: Snapshot, igd2_available: bool, igd2_holds: bool) -> Route {
    if !wanted {
        Route::Close
    } else if pcp.active {
        Route::Pcp
    } else if igd2_available && igd2_holds {
        Route::Igd2
    } else if igd2_available && pcp.failed {
        Route::Igd2Fallback
    } else {
        Route::Pcp
    }
}

/// A [`Manager`] run on its own task, its socket with it.
#[derive(Debug)]
pub struct Pcp {
    want: tokio::sync::watch::Sender<Option<Want>>,
    snap: Arc<Mutex<Snapshot>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Pcp {
    pub fn start(proto: Proto) -> Pcp {
        Pcp::start_with(proto, remule_net::routes::default_router)
    }

    /// With `discover` finding the router.
    pub fn start_with(proto: Proto, discover: Discover) -> Pcp {
        let (want, rx) = tokio::sync::watch::channel(Some(Want::Close));
        let snap = Arc::new(Mutex::new(Snapshot::default()));
        let task = tokio::spawn(run(proto, discover, rx, snap.clone()));
        Pcp {
            want,
            snap,
            task: Some(task),
        }
    }

    pub fn set(&self, want: Want) {
        self.want.send_if_modified(|w| {
            let changed = *w != Some(want);
            *w = Some(want);
            changed
        });
    }

    pub fn snapshot(&self) -> Snapshot {
        *self.snap.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What is held deleted, within a second.
    pub async fn stop(mut self) {
        let _ = self.want.send(None);
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
        }
    }
}

impl Drop for Pcp {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
    }
}

async fn recv(sock: &Option<tokio::net::UdpSocket>, buf: &mut [u8]) -> std::io::Result<usize> {
    match sock {
        Some(s) => s.recv(buf).await,
        None => std::future::pending().await,
    }
}

/// How the router of an address of ours is found.
pub type Discover = fn(Ipv6Addr) -> Option<SocketAddrV6>;

async fn run(
    proto: Proto,
    discover: Discover,
    mut rx: tokio::sync::watch::Receiver<Option<Want>>,
    snap: Arc<Mutex<Snapshot>>,
) {
    let mut m = Manager::new(proto);
    let mut sock: Option<tokio::net::UdpSocket> = None;
    let mut buf = vec![0u8; 1100];
    let mut acts = Vec::new();
    loop {
        for a in acts.drain(..) {
            match a {
                Act::Open(local, gw) => {
                    let s = async {
                        let s = tokio::net::UdpSocket::bind(SocketAddr::V6(SocketAddrV6::new(
                            local, 0, 0, 0,
                        )))
                        .await?;
                        s.connect(SocketAddr::V6(gw)).await?;
                        std::io::Result::Ok(s)
                    }
                    .await;
                    match s {
                        Ok(s) => sock = Some(s),
                        Err(e) => {
                            tracing::debug!("IPv6 PCP: no socket from {local} to {gw}: {e}");
                            m.dead();
                        }
                    }
                }
                Act::Send(b) => {
                    if let Some(s) = &sock {
                        let _ = s.send(&b).await;
                    }
                }
                Act::Close => sock = None,
            }
        }
        let now = Instant::now();
        *snap.lock().unwrap_or_else(|e| e.into_inner()) = m.snapshot(now);
        let next = m.next().unwrap_or(now + PASS);
        tokio::select! {
            r = rx.changed() => {
                let want = if r.is_ok() { *rx.borrow_and_update() } else { None };
                match want {
                    Some(w) => {
                        m.set(w);
                        acts = m.step(Instant::now(), discover, &mut rand::thread_rng());
                    }
                    None => {
                        for a in m.stop() {
                            if let (Act::Send(b), Some(s)) = (a, &sock) {
                                let _ = s.send(&b).await;
                            }
                        }
                        *snap.lock().unwrap_or_else(|e| e.into_inner()) = Snapshot::default();
                        return;
                    }
                }
            }
            r = recv(&sock, &mut buf) => {
                if let Ok(n) = r {
                    acts = m.datagram(&buf[..n], Instant::now(), &mut rand::thread_rng());
                }
            }
            _ = tokio::time::sleep_until(next.into()) => {
                acts = m.step(Instant::now(), discover, &mut rand::thread_rng());
            }
        }
    }
}

#[cfg(test)]
mod tests;
