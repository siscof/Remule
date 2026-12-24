// SPDX-License-Identifier: GPL-2.0-or-later
//! The servers' UDP status pings (`CServerList::ServerStats` and the
//! answers `CServerUDPSocket::ProcessPacket` takes), without IO.
//!
//! While logged into a server, every 5 s the next server of the list whose
//! last ping is 4.5 hours old (`UDPSERVSTATREASKTIME`; the time is kept in
//! `server.met`) is pinged: obfuscated first when our public IP is known (a
//! raw challenge to its TCP port + 12, the answer keyed with it), and when
//! that has not been answered within 20 s, plainly (`OP_GLOBSERVSTATREQ`,
//! obfuscated with the server's key where it has one for our IP). A plain
//! ping counts as a failure until something comes back from the server;
//! with `RemoveDeadServer` on, a server that has failed `DeadServerRetry`
//! times is dropped when its turn comes.
//!
//! The answer (`OP_GLOBSERVSTATRES`, its challenge ours) tells the server's
//! users and files, its limits, UDP flags, obfuscation ports and UDP key
//! (for our IP); the ping time is measured. Every other answer is followed
//! by a description request (`OP_SERVER_DESC_REQ` with a challenge), whose
//! answer names and describes the server.
//!
//! A server's UDP key is given for our public IP. When that changes
//! (`SetPublicIP`, `CheckForExpiredUDPKeys`), the servers holding a key
//! for another IP are pinged again as soon as they may be: at once, or 20
//! minutes after their last ping (`UDPSERVSTATMINREASKTIME`).

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};

use ed2k_codec::Packet;
use ed2k_formats::server_met::ServerInfo;
use ed2k_server::udp;
use ed2k_server::SearchResult;
use ed2k_types::ed2k::server_udp::{flags, Opcode};
use ed2k_types::Protocol;
use rand::Rng;
use tracing::debug;

use crate::ec_servers::ServerList;
use crate::server_udp::{key_for, sender};

/// `UDPSERVERSTATTIME`: one server pinged this often.
pub const STAT_EVERY: Duration = Duration::from_secs(5);
/// `UDPSERVSTATREASKTIME`: a server is pinged again after 4.5 hours.
pub const REASK_SECS: u64 = 16_200;
/// How long the obfuscated ping waits for its answer.
pub const CRYPT_ANSWER_SECS: u64 = 20;
/// `UDPSERVSTATMINREASKTIME`: no server is pinged twice within 20 minutes
/// to recover its key.
pub const MIN_REASK_SECS: u64 = 1200;

/// What is kept of a server while running, not in `server.met`.
#[derive(Debug, Default, Clone)]
struct Pinging {
    /// The challenge of the ping in flight, 0 for none.
    challenge: u32,
    /// The obfuscated ping went out and was not answered yet.
    crypt_pending: bool,
    /// When the last ping went out (`GetLastPinged`), for the ping time.
    sent: Option<Instant>,
    desc_challenge: u32,
    /// Status answers since the last description request (`lastdescpingedcout`).
    desc_count: u8,
    /// When it was last pinged, in seconds since the epoch
    /// (`GetRealLastPingedTime`; `ST_LASTPING` is moved about).
    real_pinged: u64,
    /// A status answer came this run (`IsUDPStatusKnown`).
    status_known: bool,
    /// The round under way was brought forward to recover the key
    /// (`IsKeyRecoveryPing`): its unanswered plain ping is no failure.
    recovery: bool,
}

/// `kFirstServerStatusWaitS`: how long after a ping a server that never
/// answered one waits for its answer before it is asked for sources.
pub const FIRST_STATUS_WAIT_SECS: u64 = 30;

/// Something to do for the pings.
#[derive(Debug, Clone)]
pub enum Out {
    /// A raw datagram (the obfuscated ping).
    Raw { to: SocketAddrV4, bytes: Vec<u8> },
    /// A packet for the server, obfuscated where its key allows
    /// ([`crate::server_udp::ServerUdp::send`]).
    Packet { server: ServerInfo, packet: Packet },
    /// A dead server, to be dropped from the list and the connector.
    Remove(SocketAddrV4),
}

/// A server datagram, taken.
#[derive(Debug, Default)]
pub struct Incoming {
    /// A global search answer, for the searches to take.
    pub results: Option<Vec<SearchResult>>,
    /// Sources a server we asked over UDP found, by file.
    pub sources: Option<Vec<(ed2k_types::Md4Hash, Vec<ed2k_server::packets::Source>)>>,
    pub out: Vec<Out>,
}

/// The pings.
#[derive(Debug, Default)]
pub struct ServerStats {
    /// `m_statserverpos`.
    pos: usize,
    state: HashMap<SocketAddrV4, Pinging>,
    next: Option<Instant>,
    /// `IsServerCryptLayerUDPEnabled` off (obfuscation not supported): no
    /// obfuscated pings, and nothing from a server decrypted.
    no_crypt: bool,
    /// The round [`ServerStats::tick`] last ran, for
    /// [`ServerStats::ipv6_request`].
    round: Option<Round>,
    /// The status requests in flight to the connected server's IPv6
    /// (`StatusChallenges`, aMule-org #2873, #2903).
    v6: Option<V6Ask>,
    /// The /64 key of the connected server's IPv6 status answer
    /// (`SetServerKeyUDP64`, aMule-org #2898).
    key64: Option<Key64>,
    /// When the IPv6 status was last asked for the /64 key, and of which
    /// server (`m_lastIPv6StatusReaskMs`).
    v6_reasked: Option<(SocketAddrV4, Instant)>,
    /// What each server's last description offered for a cross-server NAT
    /// callback over IPv6 (aMule-org #3049): its `ST_IPV6` and
    /// `ST_NATT_IPV6`, kept until the next description, never written to
    /// `server.met`.
    v6_offers: HashMap<SocketAddrV4, (std::net::Ipv6Addr, u8)>,
    /// When a description was last asked of a server for that
    /// (`ServerUDPIPv6::NextDescriptionStep`).
    desc_asked: HashMap<SocketAddrV4, Instant>,
}

/// A server is asked for its description for an IPv6 offer at most this
/// often.
pub const DESC_ASK_EVERY: Duration = Duration::from_secs(10 * 60);

/// `kIPv6ObfuscatedRoundWindowMs`: the crypt ping over IPv6 gets the IPv4
/// one's 20 s before the plain request follows.
pub const V6_CRYPT_WINDOW: Duration = Duration::from_secs(20);

/// Which status round went out, and to whom.
#[derive(Debug, Clone, Copy)]
enum Round {
    /// The obfuscated ping.
    Crypt(SocketAddrV4),
    /// The plain ping, with its challenge; `after_crypt` when the
    /// obfuscated one of this round went unanswered.
    Plain {
        server: SocketAddrV4,
        challenge: u32,
        after_crypt: bool,
    },
}

/// The status requests sent to the connected server's IPv6: the plain
/// `0x96` to its TCP port + 4 and the crypt ping to its TCP port + 12,
/// a challenge slot each, so neither invalidates the other.
#[derive(Debug, Clone, Copy)]
struct V6Ask {
    /// The server's entry, by its IPv4 address.
    server: SocketAddrV4,
    plain: Option<V6Slot>,
    crypt: Option<V6Slot>,
}

/// One request in flight.
#[derive(Debug, Clone, Copy)]
struct V6Slot {
    /// Where it went: the only source its answer is taken from.
    to: SocketAddrV6,
    challenge: u32,
    sent: Instant,
}

/// A server key for our /64 (aMule-org #2898): the key and UDP obfuscation
/// port an IPv6 status answer gave, stamped with the /64 of the source it
/// was asked from. Never written to `server.met`, never expiring on its
/// own; it holds while that /64 is ours.
#[derive(Debug, Clone, Copy)]
struct Key64 {
    server: SocketAddrV4,
    key: u32,
    port: u16,
    prefix: u64,
}

/// The /64 of an IPv6 address.
fn prefix64(ip: std::net::Ipv6Addr) -> u64 {
    (u128::from(ip) >> 64) as u64
}

/// Where the crypt ping over IPv6 goes, from the plain request's TCP + 4.
fn crypt_port(to: SocketAddrV6) -> SocketAddrV6 {
    SocketAddrV6::new(*to.ip(), to.port().wrapping_add(8), 0, 0)
}

/// A request to the connected server's IPv6: where, and the bytes (the
/// plain `0x96`, or the raw crypt ping).
pub type V6Request = (SocketAddrV6, Vec<u8>);

fn addr_of(s: &ServerInfo) -> Option<SocketAddrV4> {
    s.ip.map(|ip| SocketAddrV4::new(ip, s.port))
}

/// aMule's in-memory order of an address, as `ST_UDPKEYIP` keeps it.
fn amule_ip(ip: Option<Ipv4Addr>) -> u32 {
    ip.map_or(0, |ip| u32::from_le_bytes(ip.octets()))
}

impl ServerStats {
    /// `IsServerCryptLayerUDPEnabled`: `IsClientCryptLayerSupported`.
    pub fn set_udp_crypt(&mut self, on: bool) {
        self.no_crypt = !on;
    }

    /// `GetNextStatServer`.
    fn next_index(&mut self, n: usize) -> usize {
        if self.pos >= n {
            self.pos = 0;
        }
        let i = self.pos;
        self.pos += 1;
        i
    }

    /// `ServerStats`, called while logged into a server: at most one ping
    /// (or one removal) every [`STAT_EVERY`]. `unix` is the time in seconds
    /// since the epoch; `dead_retries` is `DeadServerRetry` when
    /// `RemoveDeadServer` is on.
    pub fn tick<R: Rng + ?Sized>(
        &mut self,
        now: Instant,
        unix: u64,
        list: &mut ServerList,
        public_ip: Option<Ipv4Addr>,
        dead_retries: Option<u32>,
        rng: &mut R,
    ) -> Option<Out> {
        if self.next.is_some_and(|t| now < t) {
            return None;
        }
        self.next = Some(now + STAT_EVERY);
        let n = list.entries().len();
        if n == 0 {
            return None;
        }
        let mut i = self.next_index(n);
        let first = i;
        loop {
            let last = list.entries()[i].last_ping;
            if last == 0 || unix >= last + REASK_SECS {
                break;
            }
            i = self.next_index(n);
            if i == first {
                return None;
            }
        }
        let e = &list.entries()[i];
        let addr = addr_of(e)?;
        // IsPastDeadThreshold: a static server is never dropped.
        let is_static = list.is_static(addr);
        let e = &mut list.entries_mut()[i];
        if let Some(retries) = dead_retries.filter(|_| !is_static) {
            if e.failed >= retries.max(1) {
                debug!("Removing dead server {addr} ({} failures)", e.failed);
                self.state.remove(&addr);
                return Some(Out::Remove(addr));
            }
        }
        let st = self.state.entry(addr).or_default();
        st.sent = Some(now);
        st.real_pinged = unix;
        if !st.crypt_pending && public_ip.is_some() && !self.no_crypt {
            // Obfuscated first; no answer within 20 s is no failure, the
            // plain ping follows.
            st.crypt_pending = true;
            let c = rng.gen::<u32>().max(1);
            st.challenge = c;
            e.last_ping = (unix + CRYPT_ANSWER_SECS).saturating_sub(REASK_SECS);
            debug!("Sending the obfuscated status ping to server {addr}");
            let to = SocketAddrV4::new(
                *addr.ip(),
                addr.port().wrapping_add(udp::CRYPT_PING_PORT_OFFSET),
            );
            list.mark_changed();
            self.round = Some(Round::Crypt(addr));
            return Some(Out::Raw {
                to,
                bytes: udp::crypt_ping(c, rng),
            });
        }
        if st.crypt_pending {
            debug!("CryptPing failed for server {addr}");
        }
        let after_crypt = std::mem::take(&mut st.crypt_pending);
        let c = udp::ping_challenge(rng);
        st.challenge = c;
        self.round = Some(Round::Plain {
            server: addr,
            challenge: c,
            after_crypt,
        });
        e.last_ping = unix.saturating_sub(rng.gen_range(0..3600));
        // Only the regular rounds count towards dropping a server.
        if !std::mem::take(&mut st.recovery) {
            e.failed += 1;
        }
        let server = e.clone();
        list.mark_changed();
        Some(Out::Packet {
            server,
            packet: udp::ping(c),
        })
    }

    /// `AwaitsFirstServerStatus` (aMule-org #2637): a server never heard
    /// from (no status answer this run, no UDP flags from `server.met`) is
    /// not asked for sources while its status ping is due, nor for 30 s
    /// after each one: its answer brings the UDP flags and key a source
    /// request needs. A server whose next ping is hours off is asked, or
    /// it would wait up to 4.5 h after a restart.
    pub fn awaits_first_status(&self, e: &ServerInfo, unix: u64) -> bool {
        let st = addr_of(e).and_then(|a| self.state.get(&a));
        let known = e.udp_flags != 0 || st.is_some_and(|s| s.status_known);
        let ping_due = e.last_ping == 0 || unix >= e.last_ping + REASK_SECS;
        let real = st.map_or(0, |s| s.real_pinged);
        !known && (ping_due || unix < real + FIRST_STATUS_WAIT_SECS)
    }

    /// `PingServerOverIPv6` (aMule-org #2873): after a status round that
    /// [`ServerStats::tick`] just ran, the one request for the connected
    /// server's IPv6, `to` (its `ST_IPV6` at its TCP port + 4, when it
    /// announced a global one the server IP filter lets through and we have
    /// an IPv6 source; `None` otherwise). With `crypt` (the server's
    /// `ST_NATT_IPV6` bit 0x02, aMule-org #2903) and our server UDP crypt
    /// layer on, it is the raw crypt ping to its TCP port + 12, with a
    /// challenge of its own, unless the last one went unanswered past its
    /// 20 s ([`ServerStats::ipv6_fallback`]); otherwise the plain `0x96`:
    /// the obfuscated round asks with a challenge of its own, the plain
    /// round with its IPv4 challenge, unless the obfuscated round before it
    /// already asked. A round to another server, or no `to`, leaves no
    /// challenge armed.
    pub fn ipv6_request<R: Rng + ?Sized>(
        &mut self,
        connected: Option<SocketAddrV4>,
        to: Option<SocketAddrV6>,
        crypt: bool,
        now: Instant,
        rng: &mut R,
    ) -> Option<V6Request> {
        let round = self.round.take()?;
        let (server, challenge) = match round {
            Round::Crypt(server) => (server, udp::ping_challenge(rng)),
            Round::Plain {
                server,
                after_crypt: true,
                ..
            } if connected == Some(server) && to.is_some() => {
                // `ShouldPingIPv6InFallback`: the obfuscated round asked
                // already; a second request would replace its challenge.
                return None;
            }
            Round::Plain {
                server, challenge, ..
            } => (server, challenge),
        };
        let Some(to) = to.filter(|_| connected == Some(server)) else {
            self.v6 = None;
            return None;
        };
        Some(self.ipv6_ask(server, to, crypt, Some(challenge), now, rng))
    }

    /// Arm a request to `server`'s IPv6: the crypt ping when `crypt` and the
    /// crypt layer is on and no crypt ping is past its window unanswered
    /// (`ChooseStatusRoute`), the plain `0x96` with `challenge` (a new one
    /// when `None`) otherwise.
    fn ipv6_ask<R: Rng + ?Sized>(
        &mut self,
        server: SocketAddrV4,
        to: SocketAddrV6,
        crypt: bool,
        challenge: Option<u32>,
        now: Instant,
        rng: &mut R,
    ) -> V6Request {
        let ask = match self.v6 {
            Some(a) if a.server == server => self.v6.as_mut().expect("just matched"),
            _ => self.v6.insert(V6Ask {
                server,
                plain: None,
                crypt: None,
            }),
        };
        let timed_out = ask
            .crypt
            .is_some_and(|c| now.saturating_duration_since(c.sent) >= V6_CRYPT_WINDOW);
        if crypt && !self.no_crypt && !timed_out {
            let c = rng.gen::<u32>().max(1);
            let to = crypt_port(to);
            debug!("Sending the obfuscated status ping over IPv6 to {to}");
            ask.crypt = Some(V6Slot {
                to,
                challenge: c,
                sent: now,
            });
            return (to, udp::crypt_ping(c, rng));
        }
        let c = challenge.unwrap_or_else(|| udp::ping_challenge(rng));
        debug!("Sending OP_GLOBSERVSTATREQ over IPv6 to {to}");
        ask.plain = Some(V6Slot {
            to,
            challenge: c,
            sent: now,
        });
        (to, udp::ping(c).to_udp_bytes())
    }

    /// `ShouldSendIPv6PlainFallback` (aMule-org #2903), each 5 s tick: the
    /// connected server's crypt ping over IPv6 is past its 20 s unanswered
    /// and no plain request is in flight, so one plain `0x96` goes to `to`,
    /// its TCP port + 4. Requests stay plain until a plain answer.
    pub fn ipv6_fallback<R: Rng + ?Sized>(
        &mut self,
        connected: Option<SocketAddrV4>,
        to: Option<SocketAddrV6>,
        now: Instant,
        rng: &mut R,
    ) -> Option<V6Request> {
        let a = self.v6.filter(|a| Some(a.server) == connected)?;
        let to = to?;
        let due = a.plain.is_none()
            && a.crypt
                .is_some_and(|c| now.saturating_duration_since(c.sent) >= V6_CRYPT_WINDOW);
        due.then(|| self.ipv6_ask(a.server, to, false, None, now, rng))
    }

    /// `ShouldReaskIPv6ServerStatus` (aMule-org #2898): the obfuscated IPv6
    /// `0x9F` is due but for the /64 key or its port, so the connected
    /// server's IPv6 is asked at once after a login, then at most once in
    /// 20 minutes (`UDPSERVSTATMINREASKTIME`), over the route
    /// [`ServerStats::ipv6_request`] would take.
    pub fn ipv6_reask<R: Rng + ?Sized>(
        &mut self,
        connected: SocketAddrV4,
        to: SocketAddrV6,
        crypt: bool,
        now: Instant,
        rng: &mut R,
    ) -> Option<V6Request> {
        let paced = self.v6_reasked.is_some_and(|(s, t)| {
            s == connected && now.saturating_duration_since(t) < Duration::from_secs(MIN_REASK_SECS)
        });
        if paced {
            return None;
        }
        self.v6_reasked = Some((connected, now));
        Some(self.ipv6_ask(connected, to, crypt, None, now, rng))
    }

    /// The crypt ping in flight to our server's IPv6, where it went and its
    /// challenge, which keys its answer.
    pub fn v6_crypt_in_flight(&self) -> Option<(SocketAddrV6, u32)> {
        self.v6.and_then(|a| a.crypt).map(|c| (c.to, c.challenge))
    }

    /// A login (`ClearStatusChallengeIPv6`): no request in flight, and the
    /// key may be asked for at once.
    pub fn ipv6_login(&mut self) {
        self.v6 = None;
        self.v6_reasked = None;
    }

    /// `GetServerKeyUDP64` and `GetObfuscationPortUDP64` (aMule-org #2898):
    /// the key and UDP obfuscation port of `server`'s IPv6 status answer,
    /// while `source`, the IPv6 our NAT-T datagrams leave from, is on the
    /// /64 it was asked from; both nonzero.
    pub fn key64(
        &self,
        server: SocketAddrV4,
        source: Option<std::net::Ipv6Addr>,
    ) -> Option<(u32, u16)> {
        let k = self.key64.filter(|k| k.server == server)?;
        (source.map(prefix64) == Some(k.prefix) && k.key != 0 && k.port != 0)
            .then_some((k.key, k.port))
    }

    /// `AcceptsServerStatusReplyOverIPv6` and its obfuscated twin (aMule-org
    /// #2873, #2903): an IPv6 datagram on our UDP port that may be the
    /// connected server's status answer, `obfuscated` when it came keyed
    /// with a crypt ping's challenge, taken only from where that request
    /// went and with its challenge, while that server is still the one we
    /// are `connected` to. The answer to one request retires the other.
    /// It sets the counters and the ping on the server's entry, never its
    /// IPv4 UDP key, flags or obfuscation ports, nor its failures; its key
    /// and UDP obfuscation port are kept for `source`'s /64
    /// ([`ServerStats::key64`]). Whether it was taken.
    #[allow(clippy::too_many_arguments)]
    pub fn ipv6_datagram(
        &mut self,
        from: SocketAddrV6,
        plain: &[u8],
        obfuscated: bool,
        connected: Option<SocketAddrV4>,
        source: Option<std::net::Ipv6Addr>,
        now: Instant,
        list: &mut ServerList,
    ) -> bool {
        let Some(ask) = self.v6 else {
            return false;
        };
        let slot = if obfuscated { ask.crypt } else { ask.plain };
        let Some(slot) = slot.filter(|s| s.to == from) else {
            return false;
        };
        if connected != Some(ask.server) {
            // Disconnected since (`ClearStatusChallengeIPv6`).
            self.v6 = None;
            return false;
        }
        let Some(s) = udp::parse_ping_answer(plain) else {
            return false;
        };
        if s.challenge != slot.challenge {
            debug!("Invalid challenge on OP_GLOBSERVSTATRES over IPv6 from {from}");
            return false;
        }
        // `RetireObfuscatedOnPlainAnswer`, `RetirePlainOnObfuscatedAnswer`.
        self.v6 = None;
        if let Some(ip) = source {
            self.key64 = Some(Key64 {
                server: ask.server,
                key: s.udp_key,
                port: s.udp_obfuscation_port,
                prefix: prefix64(ip),
            });
        }
        let Some(e) = list
            .entries_mut()
            .iter_mut()
            .find(|e| addr_of(e) == Some(ask.server))
        else {
            return false;
        };
        e.ping = now.saturating_duration_since(slot.sent).as_millis() as u32;
        e.users = s.users;
        e.files = s.files;
        e.max_users = s.max_users;
        e.soft_files = s.soft_files;
        e.hard_files = s.hard_files;
        e.low_id_users = s.low_id_users;
        list.mark_changed();
        true
    }

    /// `RecoverServerKeyUDP` (`ServerKeyRecovery::RecoveryLastPingedTime`):
    /// the server at `addr` has no UDP key for our IP and something waits
    /// for it, so its next status ping is brought forward to now, or to 20
    /// minutes after its last one; never pushed later. Nothing while an
    /// obfuscated ping still waits for its answer, without UDP obfuscation
    /// on the server or our side, or while our public IP is unknown (the
    /// ping would go plain). `true` when brought forward.
    pub fn recover_key(
        &mut self,
        addr: SocketAddrV4,
        public_ip: Option<Ipv4Addr>,
        unix: u64,
        list: &mut ServerList,
    ) -> bool {
        if self.no_crypt || public_ip.is_none() {
            return false;
        }
        let st = self.state.entry(addr).or_default();
        if st.crypt_pending {
            return false;
        }
        let Some(e) = list
            .entries_mut()
            .iter_mut()
            .find(|e| addr_of(e) == Some(addr))
        else {
            return false;
        };
        if e.udp_flags & flags::UDPOBFUSCATION == 0 {
            return false;
        }
        let at = match st.real_pinged {
            r if r != 0 && unix < r + MIN_REASK_SECS => r + MIN_REASK_SECS,
            _ => unix,
        };
        let last = at.saturating_sub(REASK_SECS);
        if e.last_ping != 0 && last >= e.last_ping {
            return false;
        }
        if e.last_ping == 0 && at > unix {
            return false;
        }
        e.last_ping = last;
        st.recovery = true;
        list.mark_changed();
        debug!("Recovering the UDP key of server {addr}");
        true
    }

    /// `CheckForExpiredUDPKeys`, our public IP now `ip`: a server holding
    /// a key given for another IP is pinged again at its next turn, or once
    /// 20 minutes have passed since its last ping.
    pub fn public_ip_changed(&mut self, ip: Ipv4Addr, unix: u64, list: &mut ServerList) {
        let ours = amule_ip(Some(ip));
        let mut expired = 0;
        for e in list.entries_mut() {
            if e.udp_flags & flags::UDPOBFUSCATION == 0 || e.udp_key == 0 || e.udp_key_ip == ours {
                continue;
            }
            expired += 1;
            let real = addr_of(e)
                .and_then(|a| self.state.get(&a))
                .map_or(0, |st| st.real_pinged);
            e.last_ping = if real != 0 && unix < real + MIN_REASK_SECS {
                // Now + (the least delay - what has passed).
                (unix + MIN_REASK_SECS - (unix - real)).saturating_sub(REASK_SECS)
            } else {
                0
            };
        }
        if expired > 0 {
            debug!("Our public IP is {ip}: {expired} servers' UDP keys to recover");
            list.mark_changed();
        }
    }

    /// The key a datagram from this server is read with: the challenge of
    /// an obfuscated ping waiting for its answer, else the server's own.
    /// The keys a datagram from this server is tried with, in order: the
    /// challenge of an obfuscated ping waiting for its answer (it keys
    /// only that answer), then the server's own, which its source and
    /// search answers use meanwhile (aMule-org #2571).
    fn keys(&self, s: &ServerInfo, public_ip: Option<Ipv4Addr>) -> Vec<u32> {
        if self.no_crypt {
            return Vec::new();
        }
        let st = addr_of(s).and_then(|a| self.state.get(&a));
        let mut keys = Vec::new();
        if let Some(st) = st.filter(|st| st.crypt_pending && st.challenge != 0) {
            keys.push(st.challenge);
        }
        let own = key_for(s, public_ip);
        if own != 0 && !keys.contains(&own) {
            keys.push(own);
        }
        keys
    }

    /// `OnPacketReceived` and `ProcessPacket`: a datagram on the server UDP
    /// port, decrypted and taken. Anything from a listed server resets its
    /// failures.
    #[allow(clippy::too_many_arguments)]
    pub fn datagram<R: Rng + ?Sized>(
        &mut self,
        from: SocketAddrV4,
        datagram: &[u8],
        now: Instant,
        unix: u64,
        list: &mut ServerList,
        public_ip: Option<Ipv4Addr>,
        rng: &mut R,
    ) -> Incoming {
        let mut inc = Incoming::default();
        let idx = sender(list.entries(), from)
            .and_then(addr_of)
            .and_then(|a| list.entries().iter().position(|s| addr_of(s) == Some(a)));
        let keys = idx.map_or_else(Vec::new, |i| self.keys(&list.entries()[i], public_ip));
        let plain = keys
            .iter()
            .find_map(|&k| ed2k_crypto::udp::decrypt_server(datagram, k))
            .unwrap_or_else(|| datagram.to_vec());
        if plain.len() < 2 || plain[0] != Protocol::Edonkey as u8 {
            debug!("Received an invalid server UDP packet from {from}");
            return inc;
        }
        match Opcode::try_from(plain[1]) {
            Ok(Opcode::GlobSearchRes) => {
                inc.results = udp::parse_global_search_results(&plain);
            }
            Ok(Opcode::GlobFoundSources) => {
                // From a listed server (its obfuscation port, or any port
                // of a server at that IP).
                if idx.is_some() || list.entries().iter().any(|s| s.ip == Some(*from.ip())) {
                    inc.sources = udp::parse_global_found_sources(&plain);
                } else {
                    debug!("OP_GLOBFOUNDSOURCES packet from unknown server {from}");
                }
            }
            Ok(Opcode::GlobServStatRes) => match idx {
                Some(i) => self.status(i, &plain, now, unix, list, public_ip, rng, &mut inc),
                None => debug!("Unknown server on a OP_GLOBSERVSTATRES packet ({from})"),
            },
            Ok(Opcode::ServerDescRes) => match idx {
                Some(i) => self.description(i, &plain, list),
                None => debug!("Received OP_SERVER_DESC_RES from an unknown server"),
            },
            _ => debug!("Unknown Server UDP opcode {:x}", plain[1]),
        }
        if let Some(i) = idx {
            list.entries_mut()[i].failed = 0;
        }
        inc
    }

    #[allow(clippy::too_many_arguments)]
    fn status<R: Rng + ?Sized>(
        &mut self,
        i: usize,
        plain: &[u8],
        now: Instant,
        unix: u64,
        list: &mut ServerList,
        public_ip: Option<Ipv4Addr>,
        rng: &mut R,
        inc: &mut Incoming,
    ) {
        let e = &mut list.entries_mut()[i];
        let Some(addr) = addr_of(e) else { return };
        let st = self.state.entry(addr).or_default();
        let Some(s) = udp::parse_ping_answer(plain) else {
            debug!("Invalid OP_GLOBSERVSTATRES packet from {addr}");
            return;
        };
        if s.challenge != st.challenge {
            debug!(
                "Invalid challenge on OP_GLOBSERVSTATRES packet ({:#x} != {:#x})",
                s.challenge, st.challenge
            );
            return;
        }
        st.challenge = 0;
        st.crypt_pending = false;
        st.status_known = true;
        st.recovery = false;
        e.last_ping = unix.saturating_sub(rng.gen_range(0..3600));
        if let Some(t) = st.sent {
            e.ping = now.saturating_duration_since(t).as_millis() as u32;
        }
        e.users = s.users;
        e.files = s.files;
        e.max_users = s.max_users;
        e.soft_files = s.soft_files;
        e.hard_files = s.hard_files;
        e.udp_flags = s.udp_flags;
        e.low_id_users = s.low_id_users;
        // SetServerKeyUDP: the key is for our current public IP.
        e.udp_key = s.udp_key;
        e.udp_key_ip = amule_ip(public_ip);
        e.obfuscation_port_tcp = s.tcp_obfuscation_port;
        e.obfuscation_port_udp = s.udp_obfuscation_port;
        // A description every other answer.
        st.desc_count += 1;
        if st.desc_count < 2 {
            let c = udp::desc_challenge(rng);
            st.desc_challenge = c;
            inc.out.push(Out::Packet {
                server: e.clone(),
                packet: udp::desc_request(c),
            });
        } else {
            st.desc_count = 0;
        }
        list.mark_changed();
    }

    fn description(&mut self, i: usize, plain: &[u8], list: &mut ServerList) {
        let e = &mut list.entries_mut()[i];
        let Some(addr) = addr_of(e) else { return };
        let st = self.state.entry(addr).or_default();
        let Some(d) = udp::parse_desc_answer(plain, st.desc_challenge) else {
            // A new-style answer we did not ask for (several servers on one
            // machine answer twice), or garbage.
            return;
        };
        st.desc_challenge = 0;
        if let Some(n) = d.name {
            e.name = n;
        }
        if let Some(t) = d.description {
            e.description = t;
        }
        if let Some(t) = d.dyn_ip {
            e.dyn_ip = t;
        }
        if let Some(t) = d.version {
            e.version = t;
        }
        match d.ipv6 {
            Some(ip) => {
                self.v6_offers.insert(addr, (ip, d.natt_ipv6));
            }
            None => {
                self.v6_offers.remove(&addr);
            }
        }
        list.mark_changed();
    }

    /// The IPv6 `server`'s last description named, with its `ST_NATT_IPV6`
    /// bits (aMule-org #3049).
    pub fn v6_offer(&self, server: SocketAddrV4) -> Option<(std::net::Ipv6Addr, u8)> {
        self.v6_offers.get(&server).copied()
    }

    /// `NextDescriptionStep` (aMule-org #3049): a source of `server` needs
    /// its IPv6 offer and no description named one yet, so it is asked for
    /// its description now, at most every [`DESC_ASK_EVERY`]; a status
    /// answer may be hours away after a restart.
    pub fn ask_description<R: Rng + ?Sized>(
        &mut self,
        server: SocketAddrV4,
        now: Instant,
        list: &ServerList,
        rng: &mut R,
    ) -> Option<Out> {
        if self
            .desc_asked
            .get(&server)
            .is_some_and(|t| now.saturating_duration_since(*t) < DESC_ASK_EVERY)
        {
            return None;
        }
        let e = list.entries().iter().find(|e| addr_of(e) == Some(server))?;
        self.desc_asked.insert(server, now);
        let c = udp::desc_challenge(rng);
        self.state.entry(server).or_default().desc_challenge = c;
        debug!("Asking {server} for its description, for its IPv6 offer");
        Some(Out::Packet {
            server: e.clone(),
            packet: udp::desc_request(c),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed2k_codec::Writer;
    use std::net::SocketAddr;

    const OURS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
    const UNIX: u64 = 1_800_000_000;

    fn list() -> (ServerList, SocketAddrV4, SocketAddrV4) {
        let a = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4661);
        let b = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 4242);
        (
            ServerList::new(&[SocketAddr::V4(a), SocketAddr::V4(b)], None),
            a,
            b,
        )
    }

    fn entry(l: &ServerList, a: SocketAddrV4) -> &ServerInfo {
        l.find(a).unwrap()
    }

    /// `OP_GLOBSERVSTATRES` with every field.
    fn status(challenge: u32, key: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(0xE3).u8(0x97).u32(challenge);
        for v in [1000u32, 50_000, 5000, 10_000, 20_000] {
            w.u32(v);
        }
        w.u32(0x3FB).u32(77).u16(4669).u16(4670).u32(key);
        w.into_bytes()
    }

    /// aMule-org #2873: the connected server's IPv6 is asked once a round,
    /// with a challenge of its own in the obfuscated round, none again in
    /// the plain round after it, the IPv4 challenge in a plain round of its
    /// own; its answer is taken only from where the request went, with its
    /// challenge, while still connected, and sets the counters, never the
    /// key, flags or failures.
    #[test]
    fn the_connected_servers_ipv6_is_asked_for_its_status() {
        let mut rng = rand::thread_rng();
        let a = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4661);
        let mut l = ServerList::new(&[SocketAddr::V4(a)], None);
        let to6 = SocketAddrV6::new("2001:db8::1".parse().unwrap(), 4665, 0, 0);
        let mut s = ServerStats::default();
        let t0 = Instant::now();
        assert!(matches!(
            s.tick(t0, UNIX, &mut l, Some(OURS), Some(3), &mut rng),
            Some(Out::Raw { .. })
        ));
        let (to, p) = s
            .ipv6_request(Some(a), Some(to6), false, t0, &mut rng)
            .expect("asked");
        assert_eq!(to, to6);
        assert_eq!(p[1], u8::from(Opcode::GlobServStatReq));
        let c6 = u32::from_le_bytes(p[2..6].try_into().unwrap());
        assert_eq!(c6 >> 16, 0x55AA);
        // Not from elsewhere, nor with another challenge.
        let elsewhere = SocketAddrV6::new(*to6.ip(), 4666, 0, 0);
        let t = t0 + Duration::from_millis(40);
        assert!(!s.ipv6_datagram(elsewhere, &status(c6, 9), false, Some(a), None, t, &mut l));
        assert!(!s.ipv6_datagram(to6, &status(c6 ^ 1, 9), false, Some(a), None, t, &mut l));
        // The plain round after it asks no second time.
        let t = t0 + STAT_EVERY;
        assert!(matches!(
            s.tick(t, UNIX + 20, &mut l, Some(OURS), Some(3), &mut rng),
            Some(Out::Packet { .. })
        ));
        assert!(s
            .ipv6_request(Some(a), Some(to6), false, t, &mut rng)
            .is_none());
        assert!(s.ipv6_datagram(to6, &status(c6, 9), false, Some(a), None, t, &mut l));
        let e = entry(&l, a);
        assert_eq!((e.users, e.files, e.max_users), (1000, 50_000, 5000));
        assert_eq!(
            (e.soft_files, e.hard_files, e.low_id_users),
            (10_000, 20_000, 77)
        );
        assert_eq!((e.udp_flags, e.udp_key, e.obfuscation_port_udp), (0, 0, 0));
        assert_eq!(e.failed, 1);
        // Taken once.
        assert!(!s.ipv6_datagram(to6, &status(c6, 9), false, Some(a), None, t, &mut l));

        // A plain round of its own: the IPv4 challenge.
        let mut s = ServerStats::default();
        let mut l = ServerList::new(&[SocketAddr::V4(a)], None);
        let Some(Out::Packet { packet, .. }) = s.tick(t0, UNIX, &mut l, None, Some(3), &mut rng)
        else {
            panic!("a plain ping")
        };
        let (_, p) = s
            .ipv6_request(Some(a), Some(to6), false, t0, &mut rng)
            .unwrap();
        assert_eq!(p[2..], packet.payload[..]);
        let c = u32::from_le_bytes(p[2..6].try_into().unwrap());
        // Disconnected since: dropped.
        assert!(!s.ipv6_datagram(to6, &status(c, 9), false, None, None, t0, &mut l));
        assert!(!s.ipv6_datagram(to6, &status(c, 9), false, Some(a), None, t0, &mut l));
        // A round to a server we are not connected to asks nothing.
        let mut s = ServerStats::default();
        s.tick(t0, UNIX, &mut l, None, Some(3), &mut rng);
        let other = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4661);
        assert!(s
            .ipv6_request(Some(other), Some(to6), false, t0, &mut rng)
            .is_none());
        assert!(s
            .ipv6_request(Some(a), Some(to6), false, t0, &mut rng)
            .is_none());
    }

    /// aMule-org #2903: with the server's `ST_NATT_IPV6` bit 0x02 the
    /// request is the crypt ping to its TCP port + 12, its answer taken
    /// only from there, opened with its challenge; past 20 s unanswered the
    /// tick sends one plain `0x96`, and the rounds stay plain until a plain
    /// answer. aMule-org #2898: either answer keeps the key and UDP
    /// obfuscation port for the /64 it was asked from.
    #[test]
    fn the_ipv6_status_goes_as_a_crypt_ping_and_keeps_a_key_for_our_64() {
        let mut rng = rand::thread_rng();
        let a = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4661);
        let mut l = ServerList::new(&[SocketAddr::V4(a)], None);
        let to6 = SocketAddrV6::new("2001:db8::1".parse().unwrap(), 4665, 0, 0);
        let to12 = SocketAddrV6::new(*to6.ip(), 4673, 0, 0);
        let ours: std::net::Ipv6Addr = "2a01:4f8:1:2::10".parse().unwrap();
        let mut s = ServerStats::default();
        let t0 = Instant::now();
        s.tick(t0, UNIX, &mut l, Some(OURS), Some(3), &mut rng);
        let (to, ping) = s
            .ipv6_request(Some(a), Some(to6), true, t0, &mut rng)
            .unwrap();
        assert_eq!(to, to12);
        assert!((4..=19).contains(&ping.len()));
        let c = u32::from_le_bytes(ping[..4].try_into().unwrap());
        assert_ne!(c, 0);
        assert_eq!(s.key64(a, Some(ours)), None);
        // Not plain, not from TCP + 4, not another challenge.
        let t = t0 + Duration::from_millis(30);
        assert!(!s.ipv6_datagram(
            to12,
            &status(c, 0xAB),
            false,
            Some(a),
            Some(ours),
            t,
            &mut l
        ));
        assert!(!s.ipv6_datagram(to6, &status(c, 0xAB), true, Some(a), Some(ours), t, &mut l));
        assert!(!s.ipv6_datagram(
            to12,
            &status(c ^ 1, 0xAB),
            true,
            Some(a),
            Some(ours),
            t,
            &mut l
        ));
        // No fallback within the window.
        assert!(s
            .ipv6_fallback(Some(a), Some(to6), t0 + Duration::from_secs(19), &mut rng)
            .is_none());
        assert!(s.ipv6_datagram(to12, &status(c, 0xAB), true, Some(a), Some(ours), t, &mut l));
        assert_eq!(s.key64(a, Some(ours)), Some((0xAB, 4669)));
        // Another /64 of ours, another server: no key.
        let moved: std::net::Ipv6Addr = "2a01:4f8:1:3::10".parse().unwrap();
        assert_eq!(s.key64(a, Some(moved)), None);
        assert_eq!(s.key64(SocketAddrV4::new(*a.ip(), 4242), Some(ours)), None);
        assert_eq!(s.key64(a, None), None);
        // The IPv4 entry keeps its own key.
        assert_eq!(entry(&l, a).udp_key, 0);

        // Unanswered: after 20 s the tick's one plain request, and plain
        // rounds until a plain answer.
        let mut s = ServerStats::default();
        let mut l = ServerList::new(&[SocketAddr::V4(a)], None);
        s.tick(t0, UNIX, &mut l, Some(OURS), Some(3), &mut rng);
        let (to, _) = s
            .ipv6_request(Some(a), Some(to6), true, t0, &mut rng)
            .unwrap();
        assert_eq!(to, to12);
        assert!(s
            .ipv6_fallback(
                Some(SocketAddrV4::new(*a.ip(), 1)),
                Some(to6),
                t0 + V6_CRYPT_WINDOW,
                &mut rng
            )
            .is_none());
        let (to, p) = s
            .ipv6_fallback(Some(a), Some(to6), t0 + V6_CRYPT_WINDOW, &mut rng)
            .unwrap();
        assert_eq!(to, to6);
        assert_eq!(p[1], u8::from(Opcode::GlobServStatReq));
        assert!(
            s.ipv6_fallback(Some(a), Some(to6), t0 + V6_CRYPT_WINDOW * 2, &mut rng)
                .is_none(),
            "once"
        );
        let t = t0 + V6_CRYPT_WINDOW + STAT_EVERY;
        let (to, p) = s.ipv6_reask(a, to6, true, t, &mut rng).unwrap();
        assert_eq!(to, to6, "plain while the crypt ping is unanswered");
        let cp = u32::from_le_bytes(p[2..6].try_into().unwrap());
        assert!(s.ipv6_datagram(
            to6,
            &status(cp, 0xCD),
            false,
            Some(a),
            Some(ours),
            t,
            &mut l
        ));
        assert_eq!(s.key64(a, Some(ours)), Some((0xCD, 4669)));
        // A plain answer retired the crypt ping: obfuscated again.
        s.ipv6_login();
        let (to, _) = s.ipv6_reask(a, to6, true, t, &mut rng).unwrap();
        assert_eq!(to, to12);
    }

    /// aMule-org #2898: the IPv6 status asked for the /64 key at once after
    /// a login, then at most once in 20 minutes.
    #[test]
    fn the_ipv6_status_reask_is_paced() {
        let mut rng = rand::thread_rng();
        let a = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4661);
        let to6 = SocketAddrV6::new("2001:db8::1".parse().unwrap(), 4665, 0, 0);
        let mut s = ServerStats::default();
        let t0 = Instant::now();
        assert!(s.ipv6_reask(a, to6, false, t0, &mut rng).is_some());
        assert!(s
            .ipv6_reask(
                a,
                to6,
                false,
                t0 + Duration::from_secs(MIN_REASK_SECS - 1),
                &mut rng
            )
            .is_none());
        assert!(s
            .ipv6_reask(
                a,
                to6,
                false,
                t0 + Duration::from_secs(MIN_REASK_SECS),
                &mut rng
            )
            .is_some());
        s.ipv6_login();
        assert!(s
            .ipv6_reask(
                a,
                to6,
                false,
                t0 + Duration::from_secs(MIN_REASK_SECS + 1),
                &mut rng
            )
            .is_some());
        let other = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 4661);
        assert!(s
            .ipv6_reask(
                other,
                to6,
                false,
                t0 + Duration::from_secs(MIN_REASK_SECS + 2),
                &mut rng
            )
            .is_some());
    }

    /// Pinged in turn every 5 s, obfuscated first; the answer to the
    /// obfuscated ping, keyed with its challenge, fills in the server and
    /// asks for its description; a ping not answered within 20 s is
    /// followed by a plain one, which counts as a failure until the server
    /// answers.
    #[test]
    fn servers_are_pinged_in_turn_and_their_answers_taken() {
        let mut rng = rand::thread_rng();
        let (mut l, a, b) = list();
        let mut s = ServerStats::default();
        let t0 = Instant::now();
        let Some(Out::Raw { to, bytes }) = s.tick(t0, UNIX, &mut l, Some(OURS), Some(3), &mut rng)
        else {
            panic!("an obfuscated ping")
        };
        assert_eq!(to, SocketAddrV4::new(*a.ip(), 4661 + 12));
        let challenge = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        assert_eq!(entry(&l, a).last_ping, UNIX + 20 - REASK_SECS);
        assert_eq!(entry(&l, a).failed, 0);
        // 5 s apart.
        let t = t0 + Duration::from_secs(1);
        assert!(s
            .tick(t, UNIX, &mut l, Some(OURS), Some(3), &mut rng)
            .is_none());
        let t = t0 + STAT_EVERY;
        let Some(Out::Raw { to, .. }) = s.tick(t, UNIX + 5, &mut l, Some(OURS), Some(3), &mut rng)
        else {
            panic!()
        };
        assert_eq!(*to.ip(), *b.ip());
        // Both pinged lately: nothing.
        let t = t + STAT_EVERY;
        assert!(s
            .tick(t, UNIX + 10, &mut l, Some(OURS), Some(3), &mut rng)
            .is_none());

        // A answers the obfuscated ping from its obfuscation port.
        let wire =
            ed2k_crypto::udp::encrypt_from_server(&status(challenge, 0xABCD), challenge, 0x5A, 7);
        let inc = s.datagram(
            SocketAddrV4::new(*a.ip(), 4661 + 12),
            &wire,
            t0 + Duration::from_millis(80),
            UNIX + 12,
            &mut l,
            Some(OURS),
            &mut rng,
        );
        let e = entry(&l, a);
        assert_eq!((e.users, e.files, e.max_users), (1000, 50_000, 5000));
        assert_eq!(
            (e.soft_files, e.hard_files, e.low_id_users),
            (10_000, 20_000, 77)
        );
        assert_eq!(e.udp_flags, 0x3FB);
        assert_eq!(
            (e.obfuscation_port_udp, e.obfuscation_port_tcp),
            (4669, 4670)
        );
        assert_eq!(e.udp_key, 0xABCD);
        assert_eq!(e.udp_key_ip, u32::from_le_bytes(OURS.octets()));
        assert_eq!(e.ping, 80);
        assert!(e.last_ping <= UNIX + 12 && e.last_ping + 3600 > UNIX + 12);
        assert!(l.changed());
        // Its key is for our IP now.
        assert_eq!(key_for(e, Some(OURS)), 0xABCD);
        // Then its description is asked for (sent obfuscated with that key).
        let [Out::Packet { server, packet }] = &inc.out[..] else {
            panic!("{:?}", inc.out)
        };
        assert_eq!(server.udp_key, 0xABCD);
        assert_eq!(packet.opcode, u8::from(Opcode::ServerDescReq));
        let desc_challenge = u32::from_le_bytes(packet.payload[..4].try_into().unwrap());
        assert_eq!(desc_challenge & 0xFFFF, udp::INV_SERV_DESC_LEN);
        // The new-style answer, obfuscated with the server's key.
        let mut w = Writer::new();
        w.u8(0xE3).u8(0xA3).u32(desc_challenge).u32(2);
        for (id, text) in [(0x01u8, "Big Server"), (0x0B, "the description")] {
            ed2k_codec::Tag::string(id, text)
                .write_ed2k(&mut w, ed2k_codec::io::StrEncoding::Utf8)
                .unwrap();
        }
        let wire = ed2k_crypto::udp::encrypt_from_server(&w.into_bytes(), 0xABCD, 0x5A, 9);
        s.datagram(
            SocketAddrV4::new(*a.ip(), 4669),
            &wire,
            t0,
            UNIX,
            &mut l,
            Some(OURS),
            &mut rng,
        );
        let e = entry(&l, a);
        assert_eq!(
            (e.name.as_str(), e.description.as_str()),
            ("Big Server", "the description")
        );

        // B never answers: 20 s on, a plain ping, a failure.
        let t = t0 + Duration::from_secs(30);
        let Some(Out::Packet { server, packet }) =
            s.tick(t, UNIX + 30, &mut l, Some(OURS), Some(3), &mut rng)
        else {
            panic!()
        };
        assert_eq!(server.ip, Some(*b.ip()));
        assert_eq!(packet.opcode, u8::from(Opcode::GlobServStatReq));
        let plain_challenge = u32::from_le_bytes(packet.payload[..4].try_into().unwrap());
        assert_eq!(plain_challenge >> 16, 0x55AA);
        assert_eq!(entry(&l, b).failed, 1);
        // A wrong challenge is not taken, but anything from it resets the
        // failures.
        let from_b = SocketAddrV4::new(*b.ip(), 4242 + 4);
        s.datagram(
            from_b,
            &status(plain_challenge ^ 1, 0),
            t,
            UNIX + 31,
            &mut l,
            Some(OURS),
            &mut rng,
        );
        assert_eq!(entry(&l, b).users, 0);
        assert_eq!(entry(&l, b).failed, 0);
        // The right one: taken, a description asked for; the next answer
        // asks for none (every other one).
        let inc = s.datagram(
            from_b,
            &status(plain_challenge, 0),
            t,
            UNIX + 31,
            &mut l,
            Some(OURS),
            &mut rng,
        );
        assert_eq!(entry(&l, b).users, 1000);
        assert_eq!(inc.out.len(), 1);
        s.state.get_mut(&b).unwrap().challenge = 5;
        let inc = s.datagram(
            from_b,
            &status(5, 0),
            t,
            UNIX + 31,
            &mut l,
            Some(OURS),
            &mut rng,
        );
        assert!(inc.out.is_empty());
        // An old-style description: the description, then the name.
        let mut w = Writer::new();
        w.u8(0xE3).u8(0xA3).u16(2).bytes(b"dd").u16(2).bytes(b"nn");
        s.datagram(
            from_b,
            &w.into_bytes(),
            t,
            UNIX,
            &mut l,
            Some(OURS),
            &mut rng,
        );
        assert_eq!(
            (
                entry(&l, b).name.as_str(),
                entry(&l, b).description.as_str()
            ),
            ("nn", "dd")
        );
        // A global search answer is handed on.
        let inc = s.datagram(from_b, &[0xE3, 0x99], t, UNIX, &mut l, Some(OURS), &mut rng);
        assert!(inc.results.is_some());
    }

    /// Without our public IP the ping is plain from the start; a server
    /// that failed `DeadServerRetry` times is dropped at its turn, unless
    /// dead servers are kept; one pinged within 4.5 hours waits.
    /// `AwaitsFirstServerStatus` (aMule-org #2637): a server never heard
    /// from waits while its ping is due and for 30 s after it; once it
    /// answers, or known by its UDP flags from `server.met`, or with its
    /// next ping hours off, it is asked.
    #[test]
    fn a_server_never_heard_from_waits_for_its_first_status() {
        let mut rng = rand::thread_rng();
        let (mut l, a, b) = list();
        let mut s = ServerStats::default();
        assert!(s.awaits_first_status(entry(&l, a), UNIX), "its ping is due");
        let t0 = Instant::now();
        let Some(Out::Raw { bytes, .. }) = s.tick(t0, UNIX, &mut l, Some(OURS), Some(3), &mut rng)
        else {
            panic!("an obfuscated ping")
        };
        let challenge = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        assert!(
            s.awaits_first_status(entry(&l, a), UNIX + 10),
            "just pinged"
        );
        let wire =
            ed2k_crypto::udp::encrypt_from_server(&status(challenge, 0xABCD), challenge, 0x5A, 7);
        s.datagram(
            SocketAddrV4::new(*a.ip(), 4661 + 12),
            &wire,
            t0 + Duration::from_millis(80),
            UNIX + 12,
            &mut l,
            Some(OURS),
            &mut rng,
        );
        assert!(!s.awaits_first_status(entry(&l, a), UNIX + 12), "answered");
        let mut e = entry(&l, b).clone();
        e.last_ping = UNIX - 60;
        assert!(!s.awaits_first_status(&e, UNIX), "its ping hours off");
        e.last_ping = 0;
        e.udp_flags = 0x3FB;
        assert!(!s.awaits_first_status(&e, UNIX), "its flags known");
    }

    #[test]
    fn plain_without_our_ip_and_dead_servers_dropped() {
        let mut rng = rand::thread_rng();
        let (mut l, a, b) = list();
        let mut s = ServerStats::default();
        let t0 = Instant::now();
        let Some(Out::Packet { server, .. }) = s.tick(t0, UNIX, &mut l, None, Some(3), &mut rng)
        else {
            panic!()
        };
        assert_eq!(server.ip, Some(*a.ip()));
        l.entries_mut()[1].failed = 3;
        let t = t0 + STAT_EVERY;
        let mut kept = ServerStats {
            pos: 1,
            ..Default::default()
        };
        let mut l2 = l.clone();
        assert!(matches!(
            kept.tick(t, UNIX, &mut l2, None, None, &mut rng),
            Some(Out::Packet { .. })
        ));
        assert!(matches!(
            s.tick(t, UNIX, &mut l, None, Some(3), &mut rng),
            Some(Out::Remove(x)) if x == b
        ));
        l.entries_mut()[1].last_ping = UNIX - REASK_SECS + 1;
        l.entries_mut()[1].failed = 0;
        let t = t + STAT_EVERY;
        assert!(s.tick(t, UNIX, &mut l, None, Some(3), &mut rng).is_none());
        let t = t + STAT_EVERY;
        assert!(matches!(
            s.tick(t, UNIX + 1, &mut l, None, Some(3), &mut rng),
            Some(Out::Packet { server, .. }) if server.ip == Some(*b.ip())
        ));
    }

    /// `IsServerCryptLayerUDPEnabled` off (obfuscation not supported): the
    /// status ping goes plain though our IP is known, and an answer is not
    /// decrypted, the server's own key unused.
    #[test]
    fn plain_pings_without_obfuscation_support() {
        let mut rng = rand::thread_rng();
        let (mut l, a, _) = list();
        let mut s = ServerStats::default();
        s.set_udp_crypt(false);
        let Some(Out::Packet { server, .. }) =
            s.tick(Instant::now(), UNIX, &mut l, Some(OURS), Some(3), &mut rng)
        else {
            panic!("a plain ping")
        };
        assert_eq!(server.ip, Some(*a.ip()));
        let e = &mut l.entries_mut()[0];
        e.udp_key = 0xABCD;
        e.udp_key_ip = u32::from_le_bytes(OURS.octets());
        e.udp_flags = flags::UDPOBFUSCATION;
        e.obfuscation_port_udp = 4669;
        let e = e.clone();
        assert!(s.keys(&e, Some(OURS)).is_empty(), "its key unused");
        s.set_udp_crypt(true);
        assert_eq!(s.keys(&e, Some(OURS)), [0xABCD]);
    }

    /// aMule-org #2571: while an obfuscated ping waits for its answer, a
    /// source answer from that server (keyed with the server's own key,
    /// not the ping's challenge) is still read.
    #[test]
    fn a_server_answer_is_read_while_its_ping_waits() {
        let mut rng = rand::thread_rng();
        let (mut l, a, _) = list();
        {
            let e = l
                .entries_mut()
                .iter_mut()
                .find(|e| e.ip == Some(*a.ip()))
                .unwrap();
            e.udp_key = 0xABCD;
            e.udp_key_ip = u32::from_le_bytes(OURS.octets());
            e.udp_flags = flags::UDPOBFUSCATION;
            e.obfuscation_port_udp = 4669;
        }
        let mut s = ServerStats::default();
        let Some(Out::Raw { .. }) =
            s.tick(Instant::now(), UNIX, &mut l, Some(OURS), Some(3), &mut rng)
        else {
            panic!("an obfuscated ping")
        };
        let mut w = Writer::new();
        w.u8(0xE3).u8(0x9B).bytes(&[0x42; 16]).u8(1);
        w.bytes(&[198, 51, 100, 7]).u16(4662);
        let wire = ed2k_crypto::udp::encrypt_from_server(&w.into_bytes(), 0xABCD, 0x5A, 7);
        let from = SocketAddrV4::new(*a.ip(), 4669);
        let inc = s.datagram(
            from,
            &wire,
            Instant::now(),
            UNIX,
            &mut l,
            Some(OURS),
            &mut rng,
        );
        assert!(inc.sources.is_some(), "read with the server's key");
    }

    /// Our public IP changes: servers holding a key for another IP are
    /// pinged again (obfuscated first) at their next turn, or 20 minutes
    /// after their last ping; keys for the new IP, and servers without
    /// obfuscation, are left alone.
    #[test]
    fn keys_for_another_ip_are_recovered() {
        let mut rng = rand::thread_rng();
        let old = Ipv4Addr::new(192, 0, 2, 1);
        let addrs: Vec<SocketAddr> = (1..=4)
            .map(|i| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, i), 4661)))
            .collect();
        let mut l = ServerList::new(&addrs, None);
        for (i, e) in l.entries_mut().iter_mut().enumerate() {
            e.udp_flags = if i == 3 { 0 } else { flags::UDPOBFUSCATION };
            e.udp_key = 0x1234;
            e.udp_key_ip = amule_ip(Some(if i == 2 { OURS } else { old }));
            e.obfuscation_port_udp = 4669;
            e.last_ping = UNIX - 60;
        }
        let mut s = ServerStats::default();
        // The first was pinged (by us) 5 minutes ago.
        let a = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 4661);
        s.state.entry(a).or_default().real_pinged = UNIX - 300;
        s.public_ip_changed(OURS, UNIX, &mut l);
        let last: Vec<u64> = l.entries().iter().map(|e| e.last_ping).collect();
        assert_eq!(last, vec![UNIX + 900 - REASK_SECS, 0, UNIX - 60, UNIX - 60]);
        // The second is pinged at once, the first 15 minutes on.
        let t0 = Instant::now();
        let Some(Out::Raw { to, .. }) = s.tick(t0, UNIX, &mut l, Some(OURS), None, &mut rng) else {
            panic!()
        };
        assert_eq!(to.ip().octets()[3], 2);
        let t = t0 + STAT_EVERY;
        // (Meanwhile the second's obfuscated ping went unanswered: plain.)
        let Some(Out::Packet { server, .. }) =
            s.tick(t, UNIX + 899, &mut l, Some(OURS), None, &mut rng)
        else {
            panic!()
        };
        assert_eq!(server.ip.unwrap().octets()[3], 2);
        let t = t + STAT_EVERY;
        let Some(Out::Raw { to, .. }) = s.tick(t, UNIX + 900, &mut l, Some(OURS), None, &mut rng)
        else {
            panic!()
        };
        assert_eq!(to.ip().octets()[3], 1);
        // Nothing changes when no key is for another IP.
        let mut l2 = ServerList::new(&addrs[2..3], None);
        s.public_ip_changed(OURS, UNIX, &mut l2);
        assert!(!l2.changed());
    }

    /// `RecoverServerKeyUDP`: a server whose key we lack is pinged at its
    /// next turn (or 20 minutes after its last ping), obfuscated first; the
    /// round's unanswered plain ping counts no failure; nothing is brought
    /// forward while its obfuscated ping waits, without its obfuscation,
    /// or without our IP.
    #[test]
    fn a_missing_key_is_recovered() {
        let mut rng = rand::thread_rng();
        let (mut l, a, b) = list();
        for e in l.entries_mut() {
            e.udp_flags = flags::UDPOBFUSCATION;
            e.obfuscation_port_udp = 4669;
            e.last_ping = UNIX - 60;
        }
        let mut s = ServerStats::default();
        assert!(!s.recover_key(a, None, UNIX, &mut l), "no IP of ours");
        assert!(s.recover_key(a, Some(OURS), UNIX, &mut l));
        assert_eq!(entry(&l, a).last_ping, UNIX - REASK_SECS);
        assert!(!s.recover_key(a, Some(OURS), UNIX, &mut l), "never later");
        let t0 = Instant::now();
        let Some(Out::Raw { to, .. }) = s.tick(t0, UNIX, &mut l, Some(OURS), None, &mut rng) else {
            panic!()
        };
        assert_eq!(*to.ip(), *a.ip());
        assert!(
            !s.recover_key(a, Some(OURS), UNIX, &mut l),
            "its obfuscated ping waits"
        );
        let failed = entry(&l, a).failed;
        let Some(Out::Packet { .. }) = s.tick(
            t0 + STAT_EVERY,
            UNIX + 21,
            &mut l,
            Some(OURS),
            None,
            &mut rng,
        ) else {
            panic!()
        };
        assert_eq!(
            entry(&l, a).failed,
            failed,
            "a recovery round counts no failure"
        );
        // Pinged 39 s before: brought to 20 minutes after that ping.
        assert!(s.recover_key(a, Some(OURS), UNIX + 60, &mut l));
        assert_eq!(
            entry(&l, a).last_ping,
            UNIX + 21 + MIN_REASK_SECS - REASK_SECS
        );
        l.entries_mut().iter_mut().for_each(|e| e.udp_flags = 0);
        assert!(
            !s.recover_key(b, Some(OURS), UNIX, &mut l),
            "no obfuscation"
        );
    }

    /// IsPastDeadThreshold: a static server is pinged, never dropped.
    #[test]
    fn a_static_server_is_never_dropped() {
        let mut rng = rand::thread_rng();
        let (mut l, a, _) = list();
        l.apply_statics(&[crate::ec_servers::StaticServer {
            host: a.ip().to_string(),
            port: a.port(),
            preference: 0,
            name: "static".into(),
        }]);
        l.entries_mut()[0].failed = 9;
        let mut s = ServerStats::default();
        assert!(matches!(
            s.tick(Instant::now(), UNIX, &mut l, None, Some(3), &mut rng),
            Some(Out::Packet { server, .. }) if server.ip == Some(*a.ip())
        ));
    }
}
