// SPDX-License-Identifier: GPL-2.0-or-later
//! The server connection as a state machine, without IO
//! (`CServerSocket` connection states and `ProcessPacket`).
//!
//! ```text
//! Connecting --start()--> WaitingForLogin --OP_IDCHANGE(id != 0)--> Connected { id }
//!                                \--OP_IDCHANGE(0)--> Closed(Refused)
//! ```
//!
//! A server says why it refuses a login in `OP_SERVERMESSAGE` lines
//! starting with `ERROR` or `WARNING`, before it sends an ID of 0 or hangs up.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use ed2k_codec::Packet;
use ed2k_types::Md4Hash;

use crate::offer_files::{Advertisement, ConnectionPolicy};
use crate::packets::{self, is_low_id, IdChange, LoginInfo, ServerPacket, Source};
use crate::search::SearchResult;

/// `CONSERVTIMEOUT`: how long a login may take.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(25);

/// Why a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The server gave ID 0: it will not have us.
    Refused,
    /// The connection went away.
    Closed,
}

/// `CS_*`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Connecting,
    WaitingForLogin,
    Connected { id: u32 },
    Closed(CloseReason),
}

/// What we learned about the server (`CServer`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerInfo {
    pub name: Option<String>,
    pub description: Option<String>,
    /// From the "server version" message.
    pub version: Option<String>,
    pub tcp_flags: u32,
    pub aux_port: Option<u32>,
    pub obfuscation_port: Option<u32>,
    pub users: u32,
    pub files: u32,
    /// From an `[emDynIP: ...]` message.
    pub dyn_ip: Option<String>,
    /// From the offer-files advertisement (0: not told).
    pub soft_files: u32,
    pub hard_files: u32,
    /// `ST_IPV6_STATUS` from the last ident: bits 0x01 address held, 0x02
    /// reachable, 0x04 probed.
    pub ipv6_status: Option<u8>,
    /// `ST_IPV6_CALLBACK` bit 0 in the last ident: the server takes
    /// `OP_IPV6_CALLBACK_REQUEST`.
    pub ipv6_callback_offered: bool,
    /// `ST_IPV6`: the server's own address.
    pub server_ipv6: Option<Ipv6Addr>,
    /// `ST_NATT_TOKEN`: the session's keepalive token, new at every login.
    pub natt_token: Option<[u8; 16]>,
    /// `ST_NATT_PROOF` = 1: the keepalive is to carry the proof.
    pub natt_proof: bool,
    /// `ST_NATT_IPV6` of the last ident (0 when absent): `0x01` the proof
    /// `0x9F` is taken over IPv6 too.
    pub natt_ipv6: u8,
    /// `IsNatCallbackActive`: we opted in and one `OP_IDCHANGE` came in the
    /// 24-byte form with `SRV_TCPFLG_NATTRAVERSAL` (the flag alone proves
    /// nothing: another server family uses it).
    pub nat_callback_active: bool,
}

/// The server's verdict on the IPv6 it was given (`ST_IPV6_STATUS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Verdict {
    /// 0x07: its dial-back reached us.
    Verified,
    /// 0x05: it probed and could not.
    Failed,
    /// 0x01: the probe is running.
    Probing,
    /// 0x03: published on trust, which proves nothing.
    Unprobed,
}

/// Something for the application.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    LoggedIn {
        id: u32,
        low_id: bool,
        /// Our IP as the server saw it (sent to LowIDs by newer servers).
        public_ip: Option<Ipv4Addr>,
    },
    /// Another `OP_IDCHANGE` after login.
    IdChanged {
        id: u32,
    },
    Message(String),
    /// A message starting with `ERROR`, the prefix stripped.
    Error(String),
    /// A message starting with `WARNING`.
    Warning(String),
    Status {
        users: u32,
        files: u32,
    },
    Ident,
    /// The first ident after asking for the offer-files advertisement:
    /// what it said, or `None` when it said nothing valid (the legacy
    /// pacing then applies).
    OfferFiles(Option<Advertisement>),
    SearchResults {
        results: Vec<SearchResult>,
        more: Option<bool>,
    },
    FoundSources {
        hash: Md4Hash,
        sources: Vec<Source>,
    },
    ServerList(Vec<SocketAddrV4>),
    CallbackRequested {
        ip: Ipv4Addr,
        port: u16,
        crypt_options: Option<u8>,
        user_hash: Option<Md4Hash>,
    },
    /// `OP_CALLBACK_FAIL`: the LowID refused and why, when named.
    CallbackFail(Option<(u32, u8)>),
    /// `OP_LOWID_HOLEPUNCH_INFO`, from a server that runs the hole punch.
    HolePunchInfo(packets::HolePunchInfo),
    /// `OP_NAT_CALLBACKREQUESTED`, after our opt-in.
    NatCallbackRequested(packets::NatCallbackForward),
    /// `OP_LOWID_HOLEPUNCH_FAIL`.
    HolePunchFail {
        target: u32,
        reason: u8,
    },
    /// `OP_IPV6_CALLBACKREQUESTED`: a LowID requester's IPv6 to dial.
    Ipv6CallbackRequested {
        ip: Ipv6Addr,
        port: u16,
        crypt_options: Option<u8>,
        user_hash: Option<Md4Hash>,
    },
    /// `OP_REJECT`: "Server rejected last command".
    Rejected,
    Closed(CloseReason),
    /// A packet this does not handle.
    Unhandled(Packet),
}

/// Options for what is sent on our behalf.
#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// `AddServersFromServer`: ask for the server list once logged in.
    pub ask_server_list: bool,
}

impl Default for SessionOptions {
    fn default() -> Self {
        SessionOptions {
            ask_server_list: true,
        }
    }
}

/// One server connection.
#[derive(Debug)]
pub struct Session {
    state: State,
    login: LoginInfo,
    options: SessionOptions,
    info: ServerInfo,
    /// Whether the server's offer-files advertisement was asked for, and
    /// what it said.
    offer_policy: ConnectionPolicy,
    /// What [`Session::now_ms`] counts from.
    epoch: Instant,
    /// `IsIPv6SentinelParsingOn`: once any IPv6 was advertised on this
    /// session, by the login or an update, for the rest of it.
    ipv6_sentinel: bool,
    /// `GetLoginIPv6`: the IPv6 the server last had from us, our own
    /// record's address.
    ipv6_sent: Option<Ipv6Addr>,
    /// The address to keep the server at ([`Session::set_ipv6`]).
    ipv6_wanted: Option<Ipv6Addr>,
    /// `OP_IPV6_CALLBACK_OPTIN` sent for the address now sent.
    ipv6_opted_in: bool,
    /// We can dial IPv6 (the opt-in's condition).
    ipv6_can_dial: bool,
}

/// What handling a packet produced.
#[derive(Debug, Default)]
pub struct Output {
    pub events: Vec<Event>,
    pub send: Vec<Packet>,
}

impl Session {
    pub fn new(login: LoginInfo, options: SessionOptions) -> Self {
        Session {
            state: State::Connecting,
            options,
            info: ServerInfo::default(),
            offer_policy: ConnectionPolicy::default(),
            epoch: Instant::now(),
            ipv6_sentinel: login.ipv6.is_some(),
            ipv6_sent: login.ipv6,
            ipv6_wanted: login.ipv6,
            ipv6_opted_in: false,
            ipv6_can_dial: false,
            login,
        }
    }

    /// Whether `OP_FOUNDSOURCES` records are read for the IPv6 sentinel
    /// ([`packets::parse_with`]): sticky once on.
    pub fn ipv6_sentinel(&self) -> bool {
        self.ipv6_sentinel
    }

    /// The IPv6 the server last had from us (none: none, or withdrawn).
    pub fn ipv6_sent(&self) -> Option<Ipv6Addr> {
        self.ipv6_sent
    }

    /// `SupportsLowIdHolePunch`: `SRV_TCPFLG_LOWID_HOLEPUNCH` in the
    /// server's `OP_IDCHANGE`.
    pub fn supports_lowid_holepunch(&self) -> bool {
        self.info.tcp_flags & ed2k_types::ed2k::server_tcp::flags::LOWID_HOLEPUNCH != 0
    }

    /// `SRV_TCPFLG_IPV6_PROBE`: the server dials an address back before
    /// publishing it.
    pub fn ipv6_probes(&self) -> bool {
        self.info.tcp_flags & ed2k_types::ed2k::server_tcp::flags::IPV6_PROBE != 0
    }

    /// `ServerAcceptsIPv6Updates`: 0x8000 is trusted only with 0x4000.
    pub fn accepts_ipv6_updates(&self) -> bool {
        use ed2k_types::ed2k::server_tcp::flags::{IPV6, IPV6_UPDATE};
        self.info.tcp_flags & (IPV6 | IPV6_UPDATE) == IPV6 | IPV6_UPDATE
    }

    /// The server's verdict on the address it has from us, by
    /// `ST_IPV6_STATUS`; none while it has none or said nothing.
    pub fn ipv6_verdict(&self) -> Option<(Ipv6Addr, Ipv6Verdict)> {
        let a = self.ipv6_sent?;
        let v = match self.info.ipv6_status? & 0x07 {
            0x07 => Ipv6Verdict::Verified,
            0x05 => Ipv6Verdict::Failed,
            0x01 => Ipv6Verdict::Probing,
            0x03 => Ipv6Verdict::Unprobed,
            _ => return None,
        };
        Some((a, v))
    }

    /// `UpdateAdvertisedIPv6`: keep the server at `addr`
    /// (`ServerAddressToSend`) and say whether we can dial IPv6. What to
    /// send: `OP_IPV6_UPDATE` when the server takes it and the address
    /// changed, and `OP_IPV6_CALLBACK_OPTIN` once per address while the
    /// server offers the callback.
    pub fn set_ipv6(&mut self, addr: Option<Ipv6Addr>, can_dial: bool) -> Vec<Packet> {
        self.ipv6_wanted = addr;
        self.ipv6_can_dial = can_dial;
        let mut out = Vec::new();
        self.ipv6_follow(&mut out);
        out
    }

    /// The server tests our address anew (aMule-org #2559, #2722): with
    /// `withdraw`, it is withdrawn (`OP_IPV6_UPDATE` of zeros) and sent
    /// again, as after a pinhole we lost while the server held it
    /// verified; else the same address goes once more, which ed2k-server
    /// takes as a request to dial again after a failed dial-back. Nothing
    /// unless connected, the server takes updates and has an address from
    /// us.
    pub fn reprobe_ipv6(&mut self, withdraw: bool) -> Vec<Packet> {
        let mut out = Vec::new();
        if !matches!(self.state, State::Connected { .. }) || !self.accepts_ipv6_updates() {
            return out;
        }
        let Some(a) = self.ipv6_sent else {
            return out;
        };
        if withdraw {
            out.push(packets::ipv6_update(None));
        }
        out.push(packets::ipv6_update(Some(a)));
        self.info.ipv6_status = None;
        if withdraw {
            self.ipv6_opted_in = false;
            self.ipv6_follow(&mut out);
        }
        out
    }

    fn ipv6_follow(&mut self, out: &mut Vec<Packet>) {
        if !matches!(self.state, State::Connected { .. }) {
            return;
        }
        if self.accepts_ipv6_updates() && self.ipv6_wanted != self.ipv6_sent {
            out.push(packets::ipv6_update(self.ipv6_wanted));
            self.ipv6_sent = self.ipv6_wanted;
            // A new address has its own verdict and opt-in.
            self.info.ipv6_status = None;
            self.ipv6_opted_in = false;
            if self.ipv6_sent.is_some() {
                self.ipv6_sentinel = true;
            }
        }
        if self.info.ipv6_callback_offered
            && self.ipv6_sent.is_some()
            && self.ipv6_can_dial
            && !self.ipv6_opted_in
        {
            out.push(packets::ipv6_callback_optin());
            self.ipv6_opted_in = true;
        }
    }

    /// Milliseconds since the session began, the clock of
    /// [`Session::offer_policy`] (`GetTickCount64`).
    pub fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// The offer-files advertisement: asked for, come, what it said.
    pub fn offer_policy(&self) -> &ConnectionPolicy {
        &self.offer_policy
    }

    /// An ident that could not be read: no advertisement from it.
    pub fn ident_failed(&mut self) {
        if matches!(self.state, State::WaitingForLogin | State::Connected { .. }) {
            self.offer_policy.reject_advertisement();
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// What we logged in with.
    pub fn login(&self) -> &LoginInfo {
        &self.login
    }

    pub fn info(&self) -> &ServerInfo {
        &self.info
    }

    /// Our ID, once logged in.
    pub fn id(&self) -> Option<u32> {
        match self.state {
            State::Connected { id } => Some(id),
            _ => None,
        }
    }

    /// Whether the server takes 64-bit sizes (`SRV_TCPFLG_LARGEFILES`).
    pub fn supports_large_files(&self) -> bool {
        self.info.tcp_flags & ed2k_types::ed2k::server_tcp::flags::LARGEFILES != 0
    }

    /// The TCP connection is up: the login to send.
    pub fn start(&mut self) -> Result<Packet, ed2k_codec::TagError> {
        let p = packets::login(&self.login)?;
        self.state = State::WaitingForLogin;
        self.offer_policy.begin_login(self.login.offer_files_v1);
        Ok(p)
    }

    /// The connection went away.
    pub fn closed(&mut self) -> Event {
        if !matches!(self.state, State::Closed(_)) {
            self.state = State::Closed(CloseReason::Closed);
        }
        self.offer_policy.reset();
        Event::Closed(CloseReason::Closed)
    }

    /// Handle a packet from the server.
    pub fn handle(&mut self, packet: ServerPacket) -> Output {
        let mut out = Output::default();
        match packet {
            ServerPacket::Message(lines) => {
                for line in lines {
                    self.message(line, &mut out.events);
                }
            }
            ServerPacket::IdChange(c) => self.id_change(c, &mut out),
            ServerPacket::SearchResults { results, more } => {
                out.events.push(Event::SearchResults { results, more })
            }
            ServerPacket::FoundSources { hash, sources } => {
                out.events.push(Event::FoundSources { hash, sources })
            }
            ServerPacket::Status { users, files } => {
                self.info.users = users;
                self.info.files = files;
                out.events.push(Event::Status { users, files });
            }
            ServerPacket::Ident {
                name,
                description,
                tags,
                whole,
                ..
            } => {
                let first = matches!(self.state, State::WaitingForLogin | State::Connected { .. })
                    && self.offer_policy.begin_advertisement();
                if name.is_some() {
                    self.info.name = name;
                }
                // Read from every ident: a later one carries the verdict,
                // and the offer's absence withdraws it.
                self.info.natt_ipv6 = 0;
                for t in &tags {
                    use ed2k_types::tags::ServerTag;
                    if t.name.is_id(ServerTag::NattIpv6 as u8) {
                        self.info.natt_ipv6 = t.as_int().unwrap_or(0) as u8;
                    } else if t.name.is_id(ServerTag::NattToken as u8) {
                        self.info.natt_token = match &t.value {
                            ed2k_codec::TagValue::Hash(h) => Some(h.0),
                            _ => None,
                        };
                    } else if t.name.is_id(ServerTag::NattProof as u8) {
                        self.info.natt_proof = t.as_int() == Some(1);
                    }
                }
                let v6 = packets::ident_ipv6(&tags);
                self.info.ipv6_status = v6.status;
                self.info.ipv6_callback_offered = v6.callback;
                if v6.server_ipv6.is_some() {
                    self.info.server_ipv6 = v6.server_ipv6;
                }
                self.ipv6_follow(&mut out.send);
                if description.is_some() {
                    self.info.description = description;
                }
                if first {
                    // Taken only from an ident read to its end.
                    let mut a = Advertisement::default();
                    if whole {
                        tags.iter().for_each(|t| a.add_tag(t));
                    }
                    self.offer_policy.commit(&a);
                    let got = self.offer_policy.get().cloned();
                    if let Some(a) = &got {
                        self.info.soft_files = a.soft_limit();
                        self.info.hard_files = a.hard_limit();
                    }
                    out.events.push(Event::OfferFiles(got));
                }
                out.events.push(Event::Ident);
            }
            ServerPacket::ServerList(list) => out.events.push(Event::ServerList(list)),
            ServerPacket::CallbackRequested {
                ip,
                port,
                crypt_options,
                user_hash,
            } => out.events.push(Event::CallbackRequested {
                ip,
                port,
                crypt_options,
                user_hash,
            }),
            ServerPacket::CallbackFail(named) => out.events.push(Event::CallbackFail(named)),
            ServerPacket::Ipv6CallbackRequested {
                ip,
                port,
                crypt_options,
                user_hash,
            } => out.events.push(Event::Ipv6CallbackRequested {
                ip,
                port,
                crypt_options,
                user_hash,
            }),
            ServerPacket::HolePunchInfo(i) => {
                if self.supports_lowid_holepunch() {
                    out.events.push(Event::HolePunchInfo(i));
                }
            }
            ServerPacket::NatCallbackRequested(f) => {
                if self.login.nat_callback {
                    out.events.push(Event::NatCallbackRequested(f));
                }
            }
            ServerPacket::HolePunchFail { target, reason } => {
                out.events.push(Event::HolePunchFail { target, reason })
            }
            ServerPacket::Reject => out.events.push(Event::Rejected),
            ServerPacket::Other(p) => out.events.push(Event::Unhandled(p)),
        }
        out
    }

    fn message(&mut self, line: String, events: &mut Vec<Event>) {
        if let Some(v) = line.strip_prefix("server version") {
            // Mid(15, 64): skip the separator, at most 64 characters.
            let v: String = v.chars().skip(1).take(64).collect();
            self.info.version = Some(v.trim().to_owned());
        }
        if let (Some(a), Some(b)) = (line.find("[emDynIP: "), line.find(']')) {
            if a < b {
                let ip = line[a + 10..b].trim_matches(' ');
                if !ip.is_empty() && ip.len() < 51 {
                    self.info.dyn_ip = Some(ip.to_owned());
                }
            }
        }
        let strip = |s: &str| s.get(5..).unwrap_or("").trim_matches([' ', ':']).to_owned();
        events.push(if line.starts_with("ERROR") {
            Event::Error(strip(&line))
        } else if line.starts_with("WARNING") {
            // aMule cuts five characters here as for ERROR, which leaves
            // "NG: ..." in its log; this cuts the whole word.
            Event::Warning(
                line.get(7..)
                    .unwrap_or("")
                    .trim_matches([' ', ':'])
                    .to_owned(),
            )
        } else {
            Event::Message(line)
        });
    }

    fn id_change(&mut self, c: IdChange, out: &mut Output) {
        self.info.tcp_flags = c.tcp_flags;
        if self.login.nat_callback
            && c.your_port.is_some()
            && c.tcp_flags & ed2k_types::ed2k::server_tcp::flags::NATTRAVERSAL != 0
        {
            self.info.nat_callback_active = true;
        }
        if c.aux_port.is_some() {
            self.info.aux_port = c.aux_port;
        }
        if let Some(p) = c.obfuscation_port.filter(|&p| p != 0) {
            self.info.obfuscation_port = Some(p);
        }
        if c.id == 0 {
            self.offer_policy.reset();
            self.state = State::Closed(CloseReason::Refused);
            out.events.push(Event::Closed(CloseReason::Refused));
            return;
        }
        let first = !matches!(self.state, State::Connected { .. });
        self.state = State::Connected { id: c.id };
        self.offer_policy.id_assigned(self.now_ms());
        if first {
            let public_ip = c
                .reported_ip
                // Equal to our LowID, the server echoed the ID, not our IP.
                .filter(|&ip| is_low_id(c.id) && ip != c.id)
                .map(packets::id_to_ip);
            out.events.push(Event::LoggedIn {
                id: c.id,
                low_id: is_low_id(c.id),
                public_ip,
            });
            if self.options.ask_server_list {
                out.send.push(packets::get_server_list());
            }
            // Right after an `OP_IDCHANGE` with both bits: the address to
            // keep the server at (a probing one gets the one to test).
            self.ipv6_follow(&mut out.send);
        } else {
            out.events.push(Event::IdChanged { id: c.id });
        }
    }
}
