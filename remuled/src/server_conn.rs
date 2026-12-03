// SPDX-License-Identifier: GPL-2.0-or-later
//! Which eD2k server to log into next, and when (`CServerConnect`), without
//! IO: the client loop makes the attempts and reports how they went.
//!
//! The servers in list order (high priority first), two attempts at a
//! time as aMule makes them (`max_simcons`), or one with `SafeServerConnect`:
//! a sweep starts one, and [`Connector::more`], asked once a second as
//! aMule's core timer asks `TryAnotherConnectionrequest`, the next while
//! there is room. The first to log in wins; the others are dropped.
//!
//! When obfuscation is asked for (`IsServerCryptLayerTCPRequested`), a
//! pass over the servers known to support it (`GetNextServer(true)`),
//! then one over every server in plain (aMule's "Making another pass
//! without obfuscation"), once every attempt of the first has ended; when
//! it is required, no plain pass. Each attempt gets
//! [`ATTEMPT_TIMEOUT`]. When every server has failed, a new sweep
//! [`RETRY_AFTER`] later. A connection
//! that was up and is lost starts a new sweep at once. With `Reconnect` off,
//! neither happens.
//!
//! A connection to one server the user picked (`ConnectToServer`) is tried
//! obfuscated, then plain, and nothing else when it fails. The user can
//! disconnect, and add or remove servers while it runs.
//!
//! With `AutoConnectStaticOnly`, a sweep tries the static servers only,
//! and none starts when there are none.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// `CONSERVTIMEOUT`: how long one attempt (connect and login) may take.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(25_000);
/// `CS_RETRYCONNECTTIME`: the wait after every server has failed.
pub const RETRY_AFTER: Duration = Duration::from_secs(30);

/// One connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub addr: SocketAddr,
    pub obfuscated: bool,
}

/// What the client should do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Try this server.
    Connect(Attempt),
    /// Every server failed: [`Connector::poll`] starts again at this time.
    RetryAt(Instant),
    /// Nothing more (no servers, or `Reconnect` off).
    Idle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Idle,
    /// The attempts in progress, oldest first; never empty.
    Connecting(Vec<Attempt>),
    Connected(Attempt),
    Waiting(Instant),
}

/// The server connection's state (`CServerConnect`).
#[derive(Debug)]
pub struct Connector {
    servers: Vec<SocketAddr>,
    obfuscate: bool,
    reconnect: bool,
    /// The next server of the sweep.
    pos: usize,
    /// Whether this pass is the obfuscated one.
    obfuscated_pass: bool,
    state: State,
    /// `singleconnecting`: one server picked, no sweep.
    single: bool,
    /// The static servers, and whether only they are tried.
    statics: std::collections::HashSet<SocketAddr>,
    static_only: bool,
    /// `max_simcons`: attempts at once in a sweep (1 with
    /// `SafeServerConnect`, else 2).
    at_once: usize,
    /// `IsClientCryptLayerRequired`: no plain pass after the obfuscated one.
    required: bool,
    /// The servers known to support obfuscation, TCP or UDP
    /// (`SupportsObfuscationTCP() || SupportsObfuscationUDP()`).
    crypt_capable: std::collections::HashSet<SocketAddr>,
}

impl Connector {
    /// `servers` in the order to try them; `obfuscate` asks for the
    /// obfuscated pass first; `reconnect` is aMule's `Reconnect`.
    pub fn new(servers: Vec<SocketAddr>, obfuscate: bool, reconnect: bool) -> Self {
        Connector {
            servers,
            obfuscate,
            reconnect,
            pos: 0,
            obfuscated_pass: obfuscate,
            state: State::Idle,
            single: false,
            statics: Default::default(),
            static_only: false,
            at_once: 1,
            required: false,
            crypt_capable: Default::default(),
        }
    }

    /// `IsServerCryptLayerTCPRequested` and `...Required`: the obfuscated
    /// pass first, and whether a plain one may follow; from the next sweep.
    pub fn set_obfuscation(&mut self, requested: bool, required: bool) {
        self.obfuscate = requested;
        self.required = requested && required;
    }

    /// The servers known to support obfuscation, as the list says now.
    pub fn set_crypt_capable(&mut self, servers: impl IntoIterator<Item = SocketAddr>) {
        self.crypt_capable = servers.into_iter().collect();
    }

    /// Whether this server is known to support obfuscation.
    pub fn crypt_capable(&self, addr: &SocketAddr) -> bool {
        self.crypt_capable.contains(addr)
    }

    /// `SafeServerConnect`: one attempt at a time when on, two when off.
    pub fn set_safe_connect(&mut self, on: bool) {
        self.at_once = if on { 1 } else { 2 };
    }

    /// `Reconnect`: whether a lost connection is followed by another
    /// attempt.
    pub fn set_reconnect(&mut self, on: bool) {
        self.reconnect = on;
    }

    /// `AutoConnectStaticOnly`.
    pub fn set_static_only(&mut self, on: bool) {
        self.static_only = on;
    }

    /// A server marked static or not (`IsStaticMember`).
    pub fn set_static(&mut self, addr: SocketAddr, on: bool) {
        if on {
            self.statics.insert(addr);
        } else {
            self.statics.remove(&addr);
        }
    }

    /// Whether a sweep may try this server.
    fn may_try(&self, addr: &SocketAddr) -> bool {
        !self.static_only || self.statics.contains(addr)
    }

    /// The servers, in the order they are tried.
    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    /// `CServerList::Sort`: the servers reordered by `rank`, lowest first
    /// (equals keeping their order), the sweep starting over from the
    /// first (`ResetServerPos`).
    pub fn sort_by_rank(&mut self, rank: impl Fn(&SocketAddr) -> u8) {
        self.servers.sort_by_key(|a| rank(a));
        self.pos = 0;
    }

    /// A server added at the end of the list (`CServerList::AddServer`).
    pub fn add(&mut self, addr: SocketAddr) {
        if !self.servers.contains(&addr) {
            self.servers.push(addr);
        }
    }

    /// A dynamic-IP server's new address, in the old one's place.
    pub fn replace(&mut self, old: SocketAddr, new: SocketAddr) {
        match self.servers.iter().position(|a| *a == old) {
            Some(i) => self.servers[i] = new,
            None => self.add(new),
        }
        if self.statics.remove(&old) {
            self.statics.insert(new);
        }
    }

    /// A server taken out of the list; a sweep under way goes on with the
    /// one after it (`RemoveServer` moving `m_serverpos` on).
    pub fn remove(&mut self, addr: SocketAddr) {
        if let Some(i) = self.servers.iter().position(|a| *a == addr) {
            self.servers.remove(i);
            if i < self.pos {
                self.pos -= 1;
            }
        }
    }

    /// `ConnectToAnyServer`: a sweep from the top of the list.
    pub fn start(&mut self, now: Instant) -> Next {
        self.single = false;
        self.pos = 0;
        self.obfuscated_pass = self.obfuscate;
        // `StopConnectionTry`: what an earlier sweep left under way is over.
        self.state = State::Idle;
        // "No valid servers to which to connect found in server list"
        if !self.servers.iter().any(|a| self.may_try(a)) {
            self.state = State::Idle;
            return Next::Idle;
        }
        self.try_next(now)
    }

    /// The next server of this pass, if any, moving on past it.
    fn take_next(&mut self) -> Option<Attempt> {
        // `GetNextServer(m_bTryObfuscated)`: the obfuscated pass skips the
        // servers not known to support it.
        while self.servers.get(self.pos).is_some_and(|a| {
            !self.may_try(a) || (self.obfuscated_pass && !self.crypt_capable.contains(a))
        }) {
            self.pos += 1;
        }
        let addr = *self.servers.get(self.pos)?;
        self.pos += 1;
        Some(Attempt {
            addr,
            obfuscated: self.obfuscated_pass,
        })
    }

    fn push_attempt(&mut self, a: Attempt) {
        match &mut self.state {
            State::Connecting(list) => list.push(a),
            _ => self.state = State::Connecting(vec![a]),
        }
    }

    /// `TryAnotherConnectionrequest` while attempts are under way: another
    /// server of this pass when there is room for one. The next pass, or
    /// the wait, comes only once every attempt has ended.
    pub fn more(&mut self) -> Option<Attempt> {
        match &self.state {
            State::Connecting(list) if !self.single && list.len() < self.at_once => {}
            _ => return None,
        }
        let a = self.take_next()?;
        self.push_attempt(a);
        Some(a)
    }

    /// `TryAnotherConnectionrequest` with no attempt under way.
    fn try_next(&mut self, now: Instant) -> Next {
        if let Some(a) = self.take_next() {
            self.push_attempt(a);
            return Next::Connect(a);
        }
        if self.obfuscated_pass && !self.required {
            // "Failed to connect to all obfuscated servers listed. Making
            // another pass without obfuscation."
            self.obfuscated_pass = false;
            self.pos = 0;
            return self.try_next(now);
        }
        // "Failed to connect to all servers listed."
        if self.reconnect {
            let at = now + RETRY_AFTER;
            self.state = State::Waiting(at);
            Next::RetryAt(at)
        } else {
            self.state = State::Idle;
            Next::Idle
        }
    }

    /// The oldest attempt in progress failed: see [`Connector::failed_one`].
    pub fn failed(&mut self, now: Instant) -> Next {
        match self.connecting() {
            Some(a) => self.failed_one(a, now),
            None => Next::Idle,
        }
    }

    /// This attempt failed or took longer than [`ATTEMPT_TIMEOUT`]: the
    /// next server, or [`Next::Idle`] to wait for the others under way.
    pub fn failed_one(&mut self, a: Attempt, now: Instant) -> Next {
        let State::Connecting(list) = &mut self.state else {
            return Next::Idle;
        };
        let Some(i) = list.iter().position(|x| *x == a) else {
            return Next::Idle;
        };
        list.remove(i);
        let others = !list.is_empty();
        if self.single {
            // One server picked: plain after obfuscated (unless obfuscation
            // is required), then nothing.
            if a.obfuscated && !self.required {
                let a = Attempt {
                    obfuscated: false,
                    ..a
                };
                self.state = State::Connecting(vec![a]);
                return Next::Connect(a);
            }
            self.stop();
            return Next::Idle;
        }
        if others {
            return self.more().map_or(Next::Idle, Next::Connect);
        }
        self.state = State::Idle;
        self.try_next(now)
    }

    /// `ConnectToServer`: this server alone, obfuscated first when asked
    /// and it is known to support it.
    pub fn connect_to(&mut self, addr: SocketAddr) -> Next {
        self.single = true;
        let a = Attempt {
            addr,
            obfuscated: self.obfuscate && self.crypt_capable.contains(&addr),
        };
        self.state = State::Connecting(vec![a]);
        Next::Connect(a)
    }

    /// `StopConnectionTry`: no attempt, no sweep waiting; a connection
    /// that is up stays up.
    pub fn stop(&mut self) {
        self.single = false;
        if !matches!(self.state, State::Connected(_)) {
            self.state = State::Idle;
        }
    }

    /// `Disconnect`: the user hung up. True if a connection was up; nothing
    /// follows it, unlike a lost one.
    pub fn disconnect(&mut self) -> bool {
        if matches!(self.state, State::Connected(_)) {
            self.state = State::Idle;
            true
        } else {
            false
        }
    }

    /// The oldest attempt in progress logged in.
    pub fn logged_in(&mut self) {
        if let Some(a) = self.connecting() {
            self.logged_in_as(a);
        }
    }

    /// This attempt logged in (`ConnectionEstablished`); the others are
    /// over (`StopConnectionTry`).
    pub fn logged_in_as(&mut self, a: Attempt) {
        if matches!(&self.state, State::Connecting(list) if list.contains(&a)) {
            self.state = State::Connected(a);
            self.single = false;
        }
    }

    /// The server we were logged into closed the connection: a new sweep
    /// at once when reconnecting.
    pub fn lost(&mut self, now: Instant) -> Next {
        if !matches!(self.state, State::Connected(_)) {
            return Next::Idle;
        }
        if self.reconnect {
            self.start(now)
        } else {
            self.state = State::Idle;
            Next::Idle
        }
    }

    /// The new sweep, once a wait after every server failing is over.
    pub fn poll(&mut self, now: Instant) -> Option<Next> {
        match self.state {
            State::Waiting(at) if now >= at => Some(self.start(now)),
            _ => None,
        }
    }

    /// The server we are logged into.
    pub fn connected(&self) -> Option<Attempt> {
        match self.state {
            State::Connected(a) => Some(a),
            _ => None,
        }
    }

    /// The oldest attempt in progress.
    pub fn connecting(&self) -> Option<Attempt> {
        self.attempts().first().copied()
    }

    /// Every attempt in progress, oldest first.
    pub fn attempts(&self) -> &[Attempt] {
        match &self.state {
            State::Connecting(list) => list,
            _ => &[],
        }
    }
}

/// `SmartIdCheck`: once a server gave us a HighID, a LowID from the next
/// is taken for a fluke and refused, up to three logins in a row, so that
/// another server is tried (`CServerSocket::ProcessPacket`,
/// `OP_IDCHANGE`). The count is `SmartIdState`, kept in `amule.conf`
/// across restarts: 0 is "take a LowID", 1 "we had a HighID", 2 and 3 the
/// LowIDs refused since.
///
/// aMule ignores the refused login and lets the attempt time out
/// ([`ATTEMPT_TIMEOUT`]); remuled hangs up and tries the next server at
/// once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SmartId {
    /// `SmartIdCheck`.
    pub on: bool,
    /// `SmartIdState`.
    pub state: u8,
}

impl SmartId {
    /// A login with this ID: whether it is taken. `state` follows.
    pub fn login(&mut self, low_id: bool) -> bool {
        if !self.on {
            return true;
        }
        if !low_id {
            self.state = 1;
            return true;
        }
        if self.state == 0 {
            return true;
        }
        self.bump();
        false
    }

    /// The server gave no ID at all (`new_id == 0`): counted as a refused
    /// LowID, whether the check is on or not, as aMule counts it.
    pub fn no_id(&mut self) {
        if self.state > 0 {
            self.bump();
        }
    }

    fn bump(&mut self) {
        self.state += 1;
        if self.state > 3 {
            self.state = 0;
        }
    }
}
