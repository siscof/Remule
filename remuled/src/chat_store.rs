// SPDX-License-Identifier: GPL-2.0-or-later
//! The chat sessions a remote GUI reads and writes (`CChatSessionStore`),
//! and the EC requests on them (`EC_OP_GET_CHAT_SESSIONS`,
//! `EC_OP_GET_CHAT_MESSAGES`, `EC_OP_CHAT_SEND`, `EC_OP_CHAT_CLOSE_SESSION`).
//!
//! A session is a peer, by user hash, or by route alone until its first
//! handshake tells the hash (a provisional session, as one a client opens
//! by address): what it said and what we said to it,
//! each message with an id that grows across the whole store and is never
//! reused, so one cursor tells a client what it has not seen. Kept in
//! memory only, and bounded as aMule bounds it.

use std::collections::VecDeque;
use std::net::SocketAddrV4;

use ed2k_types::Md4Hash;
use remule_ec::codes::*;
use remule_ec::{Packet, Tag};

/// `MAX_MESSAGES_PER_SESSION`, `MAX_SESSIONS`.
pub const MAX_MESSAGES_PER_SESSION: usize = 200;
pub const MAX_SESSIONS: usize = 50;

/// `DIR_IN`, `DIR_OUT`.
pub const DIR_IN: u8 = 0;
pub const DIR_OUT: u8 = 1;

/// `MessageKind`: `TEXT`, `CAPTCHA_CHALLENGE`, `CAPTCHA_RESULT`.
pub const TEXT: u8 = 0;
pub const CAPTCHA_CHALLENGE: u8 = 1;
pub const CAPTCHA_RESULT: u8 = 2;

/// `CChatSessionStore::Message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u32,
    pub direction: u8,
    /// Unix seconds.
    pub timestamp: u32,
    pub text: String,
    /// [`TEXT`], [`CAPTCHA_CHALLENGE`] or [`CAPTCHA_RESULT`].
    pub kind: u8,
    /// A challenge's BMP, base64.
    pub captcha_image: String,
    /// A result: 0 solved, 1 wrong, 2 wrong and no more tries.
    pub captcha_status: u8,
    /// `legacy_route`: the GUI_ID of the conversation it belongs to for a
    /// client without peer hashes (0: none).
    pub route: u64,
}

/// `CChatSessionStore::Session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// None while provisional.
    pub hash: Option<Md4Hash>,
    pub name: String,
    /// Its route, when known.
    pub addr: Option<SocketAddrV4>,
    pub last_activity: u32,
    pub messages: VecDeque<Message>,
    /// The captcha waiting for our answer, by its message id (0: none),
    /// and its image, kept when its message is evicted.
    pub captcha_id: u32,
    pub captcha_image: String,
}

impl Session {
    /// `LegacyGuiId`: `(IP in network order << 16) + port`, 0 without a
    /// route.
    pub fn gui_id(&self) -> u64 {
        self.addr.map_or(0, gui_id)
    }

    /// `LastMsgId`.
    pub fn last_msg_id(&self) -> u32 {
        self.messages.back().map_or(0, |m| m.id)
    }

    /// `LegacyRoutes`: the routes its messages were on, newest first; with
    /// no messages, its route if any.
    pub fn legacy_routes(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for m in self.messages.iter().rev() {
            if m.route != 0 && !out.contains(&m.route) {
                out.push(m.route);
            }
        }
        if self.messages.is_empty() && self.gui_id() != 0 {
            out.push(self.gui_id());
        }
        out
    }

    /// `HasLegacyRoute`.
    pub fn has_legacy_route(&self, id: u64) -> bool {
        id != 0
            && if self.messages.is_empty() {
                self.gui_id() == id
            } else {
                self.messages.iter().any(|m| m.route == id)
            }
    }
}

/// `CChatSessionStore::LegacyClose`: what closing a route's conversation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyClose {
    /// No session holds that route alone.
    None,
    /// That route's messages went; the session stays for its others.
    View,
    /// The session went with its last route.
    Session,
}

/// `GUI_ID`.
pub fn gui_id(a: SocketAddrV4) -> u64 {
    (u64::from(u32::from_le_bytes(a.ip().octets())) << 16) + u64::from(a.port())
}

/// `IP_FROM_GUI_ID`, `PORT_FROM_GUI_ID`: the route a GUI_ID names, if any.
pub fn from_gui_id(id: u64) -> Option<SocketAddrV4> {
    let ip = u32::try_from(id >> 16).ok()?;
    let port = (id & 0xFFFF) as u16;
    (ip != 0 && port != 0).then(|| SocketAddrV4::new(ip.to_le_bytes().into(), port))
}

/// `CChatSessionStore`: the most recently active session first.
#[derive(Debug, Default)]
pub struct Store {
    sessions: VecDeque<Session>,
    last_id: u32,
}

impl Store {
    /// `LastMsgId`: the store's highest id.
    pub fn last_msg_id(&self) -> u32 {
        self.last_id
    }

    /// `Sessions`: the most recently active first.
    pub fn sessions(&self) -> impl Iterator<Item = &Session> {
        self.sessions.iter()
    }

    /// `Find`.
    pub fn find(&self, hash: Md4Hash) -> Option<&Session> {
        self.sessions.iter().find(|s| s.hash == Some(hash))
    }

    /// The session of a peer: by its hash; else the provisional one on
    /// its route, which the hash claims (`Promote`).
    fn position(&self, hash: Option<Md4Hash>, addr: Option<SocketAddrV4>) -> Option<usize> {
        let by_route = || {
            addr.and_then(|a| {
                self.sessions
                    .iter()
                    .position(|s| s.hash.is_none() && s.addr == Some(a))
            })
        };
        match hash {
            Some(h) => self
                .sessions
                .iter()
                .position(|s| s.hash == Some(h))
                .or_else(by_route),
            None => by_route(),
        }
    }

    /// The session a GUI_ID names: the one on that route.
    pub fn find_gui_id(&self, id: u64) -> Option<&Session> {
        self.sessions.iter().find(|s| id != 0 && s.gui_id() == id)
    }

    /// `AddIncoming`: what the peer said; its name and route updated.
    pub fn add_incoming(
        &mut self,
        hash: Option<Md4Hash>,
        name: &str,
        addr: Option<SocketAddrV4>,
        text: &str,
        now: u32,
    ) -> u32 {
        self.add(hash, name, addr, DIR_IN, text, now)
    }

    /// `AddOutgoing`: what we said to it.
    pub fn add_outgoing(
        &mut self,
        hash: Option<Md4Hash>,
        addr: Option<SocketAddrV4>,
        text: &str,
        now: u32,
    ) -> u32 {
        self.add_outgoing_on(hash, addr, text, now, 0)
    }

    /// `AddOutgoing` with a `legacyRoute`: filed under the conversation a
    /// client without peer hashes wrote in (0: the session's route).
    pub fn add_outgoing_on(
        &mut self,
        hash: Option<Md4Hash>,
        addr: Option<SocketAddrV4>,
        text: &str,
        now: u32,
        route: u64,
    ) -> u32 {
        self.add_on(hash, "", addr, DIR_OUT, text, now, route)
    }

    fn add(
        &mut self,
        hash: Option<Md4Hash>,
        name: &str,
        addr: Option<SocketAddrV4>,
        direction: u8,
        text: &str,
        now: u32,
    ) -> u32 {
        self.add_on(hash, name, addr, direction, text, now, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_on(
        &mut self,
        hash: Option<Md4Hash>,
        name: &str,
        addr: Option<SocketAddrV4>,
        direction: u8,
        text: &str,
        now: u32,
        route: u64,
    ) -> u32 {
        // `Touch`: found or made, moved to the front.
        let mut s = match self.position(hash, addr) {
            Some(i) => self.sessions.remove(i).unwrap_or_else(|| unreachable!()),
            None => Session {
                hash,
                name: String::new(),
                addr: None,
                last_activity: now,
                messages: VecDeque::new(),
                captcha_id: 0,
                captcha_image: String::new(),
            },
        };
        if hash.is_some() {
            s.hash = hash;
        }
        if !name.is_empty() {
            s.name = name.to_owned();
        }
        if addr.is_some() {
            s.addr = addr;
        }
        s.last_activity = now;
        self.last_id += 1;
        s.messages.push_back(Message {
            id: self.last_id,
            direction,
            timestamp: now,
            text: text.to_owned(),
            kind: TEXT,
            captcha_image: String::new(),
            captcha_status: 0,
            route: if route != 0 { route } else { s.gui_id() },
        });
        while s.messages.len() > MAX_MESSAGES_PER_SESSION {
            s.messages.pop_front();
        }
        self.sessions.push_front(s);
        // `EvictSessionsIfNeeded`: the least recently active go.
        self.sessions.truncate(MAX_SESSIONS);
        self.last_id
    }

    /// `AddCaptchaChallenge`: a captcha the peer sent us, in its session
    /// (none: not taken), pending until answered.
    pub fn add_captcha_challenge(&mut self, hash: Md4Hash, image: &[u8], now: u32) -> bool {
        let Some(s) = self.find(hash) else {
            return false;
        };
        let (name, addr) = (s.name.clone(), s.addr);
        self.add(
            Some(hash),
            &name,
            addr,
            DIR_IN,
            "*** Solve the CAPTCHA and send its text as a message.",
            now,
        );
        let s = &mut self.sessions[0];
        let id = s.last_msg_id();
        let m = s.messages.back_mut().expect("just added");
        m.kind = CAPTCHA_CHALLENGE;
        m.captcha_image = remule_ec::chat::base64_encode(image);
        s.captcha_id = id;
        s.captcha_image = m.captcha_image.clone();
        true
    }

    /// `AddCaptchaResult`: how our answer went; nothing pending after.
    pub fn add_captcha_result(&mut self, hash: Md4Hash, status: u8, now: u32) -> bool {
        let Some(s) = self.find(hash).filter(|_| status <= 2) else {
            return false;
        };
        let (name, addr) = (s.name.clone(), s.addr);
        let text = match status {
            0 => "*** CAPTCHA passed; your message was delivered.",
            1 => "*** CAPTCHA failed; send another message to try again.",
            _ => "*** CAPTCHA failed; no attempts remain.",
        };
        self.add(Some(hash), &name, addr, DIR_IN, text, now);
        let s = &mut self.sessions[0];
        let m = s.messages.back_mut().expect("just added");
        m.kind = CAPTCHA_RESULT;
        m.captcha_status = status;
        s.captcha_id = 0;
        s.captcha_image.clear();
        true
    }

    /// `CloseSession`: whether there was one.
    pub fn close(&mut self, hash: Md4Hash) -> bool {
        self.close_at(self.position(Some(hash), None))
    }

    fn close_at(&mut self, i: Option<usize>) -> bool {
        i.and_then(|i| self.sessions.remove(i)).is_some()
    }

    /// `FindLegacy`: the one session holding that route; none when more
    /// than one does (never an arbitrary peer).
    fn position_legacy(&self, id: u64) -> Option<usize> {
        let mut found = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| s.has_legacy_route(id))
            .map(|(i, _)| i);
        let first = found.next()?;
        found.next().is_none().then_some(first)
    }

    /// `FindLegacy`.
    pub fn find_legacy(&self, id: u64) -> Option<&Session> {
        self.position_legacy(id).map(|i| &self.sessions[i])
    }

    /// `LegacySessions`: each session's conversation per route, the routes
    /// only that session holds.
    pub fn legacy_views(&self) -> Vec<(&Session, u64)> {
        let mut out = Vec::new();
        for (i, s) in self.sessions.iter().enumerate() {
            for r in s.legacy_routes() {
                if self.position_legacy(r) == Some(i) {
                    out.push((s, r));
                }
            }
        }
        out
    }

    /// `CloseLegacy`: that route's conversation gone, and the session with
    /// it when no other route holds messages.
    pub fn close_legacy(&mut self, id: u64) -> LegacyClose {
        let Some(i) = self.position_legacy(id) else {
            return LegacyClose::None;
        };
        let s = &mut self.sessions[i];
        s.messages.retain(|m| m.route != id);
        if s.messages.is_empty() {
            self.sessions.remove(i);
            LegacyClose::Session
        } else {
            LegacyClose::View
        }
    }

    /// The index of the session a GUI_ID names.
    fn position_gui_id(&self, id: u64) -> Option<usize> {
        self.sessions
            .iter()
            .position(|s| id != 0 && s.gui_id() == id)
    }
}

/// What a session is linked to: the live client (its ECID and whether it
/// is connected) and the friend entry, by ECID.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Links {
    pub client: Option<(u32, bool)>,
    pub friend: Option<u32>,
}

/// `EncodeChatSession`: the session, and its messages newer than `cursor`;
/// with a non-zero `view`, only what a client without peer hashes holds
/// under that GUI_ID.
pub fn encode_session(
    s: &Session,
    cursor: u32,
    hash_cap: bool,
    links: Links,
    known_captchas: &[u64],
    view: u64,
) -> Tag {
    let int = |name, v: u64| Tag::int(name, v);
    let in_view = |m: &&Message| view == 0 || m.route == view;
    let last = s.messages.iter().rfind(in_view).map_or(0, |m| m.id);
    let mut t = Tag::int(
        EC_TAG_CHAT_SESSION,
        if view != 0 { view } else { s.gui_id() },
    )
    .with(Tag::string(EC_TAG_CHAT_PEER_NAME, &s.name))
    .with(int(EC_TAG_CHAT_MSG_ID, last.into()));
    // A route the peer has left keeps its transcript, not the live link.
    let links = if view == 0 || view == s.gui_id() {
        links
    } else {
        Links {
            client: None,
            ..links
        }
    };
    // Not while provisional: a route is no identity to address it by.
    if let Some(h) = s.hash.filter(|_| hash_cap) {
        t = t.with(Tag::hash(EC_TAG_CHAT_PEER_HASH, h.0));
    }
    // Connected or not, always told: aMule has a client for a peer it
    // dials (so says "not connected"), remuled only a connection attempt.
    if let Some((ecid, _)) = links.client {
        t = t.with(int(EC_TAG_CLIENT, ecid.into()));
    }
    let connected = links.client.is_some_and(|(_, c)| c);
    t = t.with(int(EC_TAG_CLIENT_CONNECTED, connected.into()));
    // The captcha waiting for an answer, its image too unless the client
    // has it (it names it, or gets it in this reply's history): it must
    // stay answerable after a reconnect or once its message is evicted.
    t = t.with(int(EC_TAG_CHAT_CAPTCHA_ID, s.captcha_id.into()));
    let in_history = s
        .messages
        .iter()
        .any(|m| m.id == s.captcha_id && m.id > cursor);
    if s.captcha_id != 0
        && !known_captchas.contains(&u64::from(s.captcha_id))
        && !in_history
        && !s.captcha_image.is_empty()
    {
        t = t.with(Tag::string(EC_TAG_CHAT_CAPTCHA_IMAGE, &s.captcha_image));
    }
    if let Some(f) = links.friend {
        t = t.with(int(EC_TAG_FRIEND, f.into()));
    }
    for m in s.messages.iter().filter(in_view).filter(|m| m.id > cursor) {
        let mut mt = Tag::string(EC_TAG_CHAT_MESSAGE, &m.text)
            .with(int(EC_TAG_CHAT_MSG_ID, m.id.into()))
            .with(int(EC_TAG_CHAT_DIRECTION, m.direction.into()))
            .with(int(EC_TAG_CHAT_TIMESTAMP, m.timestamp.into()));
        match m.kind {
            CAPTCHA_CHALLENGE => {
                mt = mt
                    .with(int(EC_TAG_CHAT_MESSAGE_KIND, m.kind.into()))
                    .with(Tag::string(EC_TAG_CHAT_CAPTCHA_IMAGE, &m.captcha_image));
            }
            CAPTCHA_RESULT => {
                mt = mt
                    .with(int(EC_TAG_CHAT_MESSAGE_KIND, m.kind.into()))
                    .with(int(EC_TAG_CHAT_CAPTCHA_STATUS, m.captcha_status.into()));
            }
            _ => {}
        }
        t = t.with(mt);
    }
    t
}

fn failed(why: &str) -> Packet {
    Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, why))
}

/// The captchas a request says the client has (`EC_TAG_CHAT_CAPTCHA_ID`s).
fn known_captchas(req: &Packet) -> Vec<u64> {
    req.tags
        .iter()
        .filter(|t| t.name == EC_TAG_CHAT_CAPTCHA_ID)
        .map(Tag::as_int)
        .collect()
}

/// `ChatCursorFrom`.
fn cursor(req: &Packet) -> u32 {
    req.tag(EC_TAG_CHAT_MSG_ID).map_or(0, |t| t.as_int() as u32)
}

/// `ChatTargetHash`: none for an absent or empty one.
fn target_hash(req: &Packet) -> Option<Md4Hash> {
    req.tag(EC_TAG_CHAT_PEER_HASH)
        .and_then(Tag::as_hash)
        .map(Md4Hash)
        .filter(|h| h.0 != [0; 16])
}

fn target_gui_id(req: &Packet) -> u64 {
    req.tag(EC_TAG_CHAT_CLIENT_ID).map_or(0, Tag::as_int)
}

/// `ResolveChatSessionTarget`: by hash, else by GUI_ID.
fn session_target<'a>(store: &'a Store, req: &Packet) -> Option<&'a Session> {
    match target_hash(req) {
        Some(h) => store.find(h),
        None => store.find_gui_id(target_gui_id(req)),
    }
}

/// `EC_OP_GET_CHAT_SESSIONS`: every session, with what is newer than the
/// client's cursor; the store's last id on top, so it moves past messages
/// evicted meanwhile.
pub fn sessions_reply(
    store: &Store,
    req: &Packet,
    hash_cap: bool,
    links: &dyn Fn(Option<Md4Hash>) -> Links,
) -> Packet {
    let c = cursor(req);
    let known = known_captchas(req);
    let mut p = Packet::new(EC_OP_CHAT_SESSIONS)
        .with(Tag::int(EC_TAG_CHAT_MSG_ID, store.last_msg_id().into()));
    if !hash_cap {
        // Keyed by GUI_ID, as 3.1.0 did: one conversation per route, so a
        // peer that changes route keeps its old one and gets a new one.
        for (s, view) in store.legacy_views() {
            p = p.with(encode_session(s, c, false, links(s.hash), &known, view));
        }
        return p;
    }
    for s in store.sessions() {
        // One a client without hashes cannot tell apart from another on the
        // same route is not shown to it.
        if !(hash_cap && s.hash.is_some())
            && !std::ptr::eq(store.find_gui_id(s.gui_id()).unwrap_or(s), s)
        {
            continue;
        }
        p = p.with(encode_session(s, c, hash_cap, links(s.hash), &known, 0));
    }
    p
}

/// `EC_OP_GET_CHAT_MESSAGES`: one session's history past the cursor.
pub fn messages_reply(
    store: &Store,
    req: &Packet,
    hash_cap: bool,
    links: &dyn Fn(Option<Md4Hash>) -> Links,
) -> Packet {
    if req.tag(EC_TAG_CHAT_PEER_HASH).is_none() && req.tag(EC_TAG_CHAT_CLIENT_ID).is_none() {
        return failed("Missing chat session id");
    }
    // A client without hashes reads the conversation it holds under that
    // GUI_ID, not the peer's whole transcript.
    let view = if hash_cap { 0 } else { target_gui_id(req) };
    let s = if view != 0 {
        store.find_legacy(view)
    } else {
        session_target(store, req)
    };
    match s {
        Some(s) => Packet::new(EC_OP_CHAT_MESSAGES)
            .with(Tag::int(EC_TAG_CHAT_MSG_ID, store.last_msg_id().into()))
            .with(encode_session(
                s,
                cursor(req),
                hash_cap,
                links(s.hash),
                &known_captchas(req),
                view,
            )),
        None => failed("No such chat session"),
    }
}

/// `EC_OP_CHAT_CLOSE_SESSION`.
/// A client without hashes closes the conversation it holds under the
/// GUI_ID; the session stays while other routes hold messages.
pub fn close_reply(store: &mut Store, req: &Packet, hash_cap: bool) -> Packet {
    if req.tag(EC_TAG_CHAT_PEER_HASH).is_none() && req.tag(EC_TAG_CHAT_CLIENT_ID).is_none() {
        return failed("Missing chat session id");
    }
    let view = if hash_cap { 0 } else { target_gui_id(req) };
    if view != 0 {
        return match store.close_legacy(view) {
            LegacyClose::None => failed("No such chat session"),
            _ => Packet::new(EC_OP_NOOP),
        };
    }
    let i = match target_hash(req) {
        Some(h) => store.position(Some(h), None),
        None => store.position_gui_id(target_gui_id(req)),
    };
    if store.close_at(i) {
        Packet::new(EC_OP_NOOP)
    } else {
        failed("No such chat session")
    }
}

/// A message to send: to whom, the route to dial if it is not connected,
/// and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Send {
    /// None for a peer known by route only.
    pub hash: Option<Md4Hash>,
    pub addr: Option<SocketAddrV4>,
    pub text: String,
    /// The answer to the captcha pending in the peer's session.
    pub answer: bool,
    /// The GUI_ID the request named (0: none), the conversation a client
    /// without hashes files the message under.
    pub route: u64,
}

/// `EC_OP_CHAT_SEND`'s request read (`ResolveChatSendTarget`): a hash,
/// with the GUI_ID beside it as the route to dial, or the session's;
/// a GUI_ID alone names a session, a peer among `clients` (hash and
/// route), or else a route to open a provisional session on. A refusal
/// for no target at all.
pub fn send_target(
    store: &Store,
    req: &Packet,
    client_at: &dyn Fn(SocketAddrV4) -> Option<Md4Hash>,
) -> Result<Send, Packet> {
    let text = req.tag(EC_TAG_CHAT).map(Tag::as_str).unwrap_or_default();
    if text.is_empty() {
        return Err(failed("Empty chat message"));
    }
    // The answer to a captcha: to an existing session, the one pending.
    if let Some(id) = req.tag(EC_TAG_CHAT_CAPTCHA_ID).map(Tag::as_int) {
        return match session_target(store, req) {
            Some(s) if id != 0 && u64::from(s.captcha_id) == id => Ok(Send {
                hash: s.hash,
                addr: s.addr,
                text: text.to_owned(),
                answer: true,
                route: target_gui_id(req),
            }),
            _ => Err(failed("CAPTCHA challenge is no longer pending")),
        };
    }
    let gui = target_gui_id(req);
    let hint = from_gui_id(gui);
    let (hash, addr) = match target_hash(req) {
        Some(h) => (Some(h), hint.or_else(|| store.find(h).and_then(|s| s.addr))),
        None => match store.find_gui_id(gui) {
            Some(s) => (s.hash, s.addr),
            None => match hint {
                Some(a) => (client_at(a), Some(a)),
                None => return Err(failed("Unknown chat target")),
            },
        },
    };
    Ok(Send {
        hash,
        addr,
        text: text.to_owned(),
        answer: false,
        route: gui,
    })
}

/// `EC_OP_CHAT_SEND`'s answer once the message went (or waits for the
/// peer to answer): recorded, and the session told.
pub fn sent(store: &mut Store, s: &Send, went: bool, hash_cap: bool, now: u32) -> Packet {
    if !went {
        return failed("Chat unavailable: peer identity or route is not available");
    }
    // A client without hashes files it under the conversation it wrote in,
    // even when the peer has since moved to another route.
    let route = if hash_cap { 0 } else { s.route };
    store.add_outgoing_on(s.hash, s.addr, &s.text, now, route);
    // Answered: no longer pending (the result comes as a message).
    if s.answer {
        if let Some(x) = store
            .position(s.hash, s.addr)
            .and_then(|i| store.sessions.get_mut(i))
        {
            x.captcha_id = 0;
        }
    }
    let id = if route != 0 {
        route
    } else {
        store
            .position(s.hash, s.addr)
            .and_then(|i| store.sessions.get(i))
            .map_or(0, Session::gui_id)
    };
    let mut p = Packet::new(EC_OP_NOOP).with(Tag::int(EC_TAG_CHAT_CLIENT_ID, id));
    if let Some(h) = s.hash.filter(|_| hash_cap) {
        p = p.with(Tag::hash(EC_TAG_CHAT_PEER_HASH, h.0));
    }
    p.with(Tag::int(EC_TAG_CHAT_MSG_ID, store.last_msg_id().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Md4Hash = Md4Hash([1; 16]);
    const B: Md4Hash = Md4Hash([2; 16]);

    fn at(last: u8) -> SocketAddrV4 {
        SocketAddrV4::new([10, 0, 0, last].into(), 4662)
    }

    fn none(_: Option<Md4Hash>) -> Links {
        Links::default()
    }

    /// Ids grow across the store; the most recently active session first;
    /// a session's and the store's messages bounded.
    #[test]
    fn the_store_keeps_sessions_as_amules() {
        let mut s = Store::default();
        assert_eq!(s.add_incoming(Some(A), "alice", Some(at(1)), "hi", 10), 1);
        assert_eq!(s.add_incoming(Some(B), "bob", Some(at(2)), "yo", 11), 2);
        assert_eq!(s.add_outgoing(Some(A), None, "hello", 12), 3);
        let order: Vec<_> = s.sessions().map(|x| x.hash).collect();
        assert_eq!(order, [Some(A), Some(B)]);
        let a = s.find(A).unwrap();
        assert_eq!(
            (a.name.as_str(), a.addr, a.last_msg_id()),
            ("alice", Some(at(1)), 3)
        );
        assert_eq!(a.messages[1].direction, DIR_OUT);
        assert_eq!(from_gui_id(a.gui_id()), Some(at(1)));
        assert_eq!(s.find_gui_id(gui_id(at(2))).unwrap().hash, Some(B));
        for i in 0..MAX_MESSAGES_PER_SESSION as u32 {
            s.add_incoming(Some(A), "", None, "x", 20 + i);
        }
        assert_eq!(s.find(A).unwrap().messages.len(), MAX_MESSAGES_PER_SESSION);
        assert_eq!(s.find(A).unwrap().name, "alice", "an empty name keeps it");
        for i in 0..MAX_SESSIONS as u8 - 1 {
            s.add_incoming(Some(Md4Hash([100 + i; 16])), "", None, "x", 500);
        }
        assert_eq!(s.sessions().count(), MAX_SESSIONS);
        assert!(s.find(B).is_none(), "the least recently active went");
        assert!(s.close(A) && !s.close(A));
    }

    /// A session opened by route: no hash told, named by its GUI_ID,
    /// claimed by the hash of the peer that answers on that route.
    #[test]
    fn a_provisional_session_is_claimed_by_its_peer() {
        let mut s = Store::default();
        let to = Send {
            hash: None,
            addr: Some(at(9)),
            text: "hello".into(),
            answer: false,
            route: 0,
        };
        let p = sent(&mut s, &to, true, true, 5);
        assert_eq!(
            p.tag(EC_TAG_CHAT_CLIENT_ID).unwrap().as_int(),
            gui_id(at(9))
        );
        assert!(p.tag(EC_TAG_CHAT_PEER_HASH).is_none());
        sent(&mut s, &to, true, true, 6);
        assert_eq!(s.sessions().count(), 1, "one session for the route");
        let req = Packet::new(EC_OP_GET_CHAT_SESSIONS);
        let t = sessions_reply(&s, &req, true, &none);
        let t = t.tag(EC_TAG_CHAT_SESSION).unwrap();
        assert!(t.child(EC_TAG_CHAT_PEER_HASH).is_none());
        assert_eq!(t.child(EC_TAG_CHAT_PEER_NAME).unwrap().as_str(), "");
        assert!(t.child(EC_TAG_CLIENT).is_none());
        assert_eq!(
            t.child(EC_TAG_CLIENT_CONNECTED).map(Tag::as_int),
            Some(0),
            "told offline"
        );
        s.add_incoming(Some(A), "alice", Some(at(9)), "hi", 7);
        assert_eq!(s.sessions().count(), 1);
        assert_eq!(
            s.find(A).unwrap().messages.len(),
            3,
            "claimed, with its messages"
        );
        let close = Packet::new(EC_OP_CHAT_CLOSE_SESSION)
            .with(Tag::int(EC_TAG_CHAT_CLIENT_ID, gui_id(at(9))));
        assert_eq!(close_reply(&mut s, &close, true).opcode, EC_OP_NOOP);
        assert_eq!(s.sessions().count(), 0);
    }

    /// The EC requests: sessions past a cursor, one session's messages,
    /// closing, and a send's target or refusal.
    #[test]
    fn chat_requests_are_answered_as_amules() {
        let mut s = Store::default();
        s.add_incoming(Some(A), "alice", Some(at(1)), "hi", 10);
        s.add_outgoing(Some(A), None, "hello", 11);
        let req = Packet::new(EC_OP_GET_CHAT_SESSIONS).with(Tag::int(EC_TAG_CHAT_MSG_ID, 1));
        let links = |_| Links {
            client: Some((7, true)),
            friend: Some(9),
        };
        let p = sessions_reply(&s, &req, true, &links);
        assert_eq!(p.opcode, EC_OP_CHAT_SESSIONS);
        assert_eq!(p.tag(EC_TAG_CHAT_MSG_ID).unwrap().as_int(), 2);
        let t = p.tag(EC_TAG_CHAT_SESSION).unwrap();
        assert_eq!(t.as_int(), gui_id(at(1)));
        assert_eq!(
            t.child(EC_TAG_CHAT_PEER_HASH).and_then(Tag::as_hash),
            Some(A.0)
        );
        assert_eq!(t.child(EC_TAG_CLIENT).unwrap().as_int(), 7);
        assert_eq!(t.child(EC_TAG_FRIEND).unwrap().as_int(), 9);
        let msgs: Vec<_> = t
            .children
            .iter()
            .filter(|m| m.name == EC_TAG_CHAT_MESSAGE)
            .collect();
        assert_eq!(msgs.len(), 1, "only past the cursor");
        assert_eq!(msgs[0].as_str(), "hello");
        assert_eq!(msgs[0].child(EC_TAG_CHAT_DIRECTION).unwrap().as_int(), 1);
        let p = sessions_reply(&s, &req, false, &none);
        assert!(p
            .tag(EC_TAG_CHAT_SESSION)
            .unwrap()
            .child(EC_TAG_CHAT_PEER_HASH)
            .is_none());

        let get = |t: Tag| Packet::new(EC_OP_GET_CHAT_MESSAGES).with(t);
        let p = messages_reply(&s, &Packet::new(EC_OP_GET_CHAT_MESSAGES), true, &none);
        assert_eq!(
            p.tag(EC_TAG_STRING).unwrap().as_str(),
            "Missing chat session id"
        );
        let p = messages_reply(&s, &get(Tag::hash(EC_TAG_CHAT_PEER_HASH, B.0)), true, &none);
        assert_eq!(
            p.tag(EC_TAG_STRING).unwrap().as_str(),
            "No such chat session"
        );
        let p = messages_reply(
            &s,
            &get(Tag::int(EC_TAG_CHAT_CLIENT_ID, gui_id(at(1)))),
            true,
            &none,
        );
        assert_eq!(p.opcode, EC_OP_CHAT_MESSAGES);

        let send = |tags: Vec<Tag>| {
            let mut p = Packet::new(EC_OP_CHAT_SEND);
            for t in tags {
                p = p.with(t);
            }
            p
        };
        let nobody = |_| None;
        let e = send_target(
            &s,
            &send(vec![Tag::hash(EC_TAG_CHAT_PEER_HASH, A.0)]),
            &nobody,
        );
        assert_eq!(
            e.unwrap_err().tag(EC_TAG_STRING).unwrap().as_str(),
            "Empty chat message"
        );
        let text = Tag::string(EC_TAG_CHAT, "hey");
        let e = send_target(&s, &send(vec![text.clone()]), &nobody);
        assert_eq!(
            e.unwrap_err().tag(EC_TAG_STRING).unwrap().as_str(),
            "Unknown chat target"
        );
        // A hash: its session's route.
        let t = send_target(
            &s,
            &send(vec![text.clone(), Tag::hash(EC_TAG_CHAT_PEER_HASH, A.0)]),
            &nobody,
        )
        .unwrap();
        assert_eq!((t.hash, t.addr), (Some(A), Some(at(1))));
        // A GUI_ID of a client we see.
        let t = send_target(
            &s,
            &send(vec![text, Tag::int(EC_TAG_CHAT_CLIENT_ID, gui_id(at(5)))]),
            &|a| (a == at(5)).then_some(B),
        )
        .unwrap();
        assert_eq!((t.hash, t.addr), (Some(B), Some(at(5))));
        let p = sent(&mut s, &t, false, true, 20);
        assert!(p
            .tag(EC_TAG_STRING)
            .unwrap()
            .as_str()
            .starts_with("Chat unavailable"));
        let p = sent(&mut s, &t, true, true, 20);
        assert_eq!(p.opcode, EC_OP_NOOP);
        assert_eq!(p.tag(EC_TAG_CHAT_MSG_ID).unwrap().as_int(), 3);
        assert_eq!(s.find(B).unwrap().messages[0].direction, DIR_OUT);

        let close = |t: Tag| Packet::new(EC_OP_CHAT_CLOSE_SESSION).with(t);
        assert_eq!(
            close_reply(&mut s, &close(Tag::hash(EC_TAG_CHAT_PEER_HASH, B.0)), true).opcode,
            EC_OP_NOOP
        );
        let p = close_reply(&mut s, &close(Tag::hash(EC_TAG_CHAT_PEER_HASH, B.0)), true);
        assert_eq!(
            p.tag(EC_TAG_STRING).unwrap().as_str(),
            "No such chat session"
        );
    }

    /// A captcha sent to us: in its session only, pending with its image
    /// (told until the client names it), cleared by the result.
    #[test]
    fn captchas_are_kept_as_amules() {
        let mut s = Store::default();
        assert!(!s.add_captcha_challenge(A, b"BM..", 1), "no session");
        s.add_outgoing(Some(A), Some(at(1)), "hi", 1);
        assert!(s.add_captcha_challenge(A, b"BM..", 2));
        let x = s.find(A).unwrap();
        assert_eq!((x.captcha_id, x.messages.len()), (2, 2));
        let m = &x.messages[1];
        assert_eq!((m.kind, m.direction), (CAPTCHA_CHALLENGE, DIR_IN));
        let req = |cursor: u64, known: Option<u64>| {
            let mut p =
                Packet::new(EC_OP_GET_CHAT_SESSIONS).with(Tag::int(EC_TAG_CHAT_MSG_ID, cursor));
            if let Some(k) = known {
                p = p.with(Tag::int(EC_TAG_CHAT_CAPTCHA_ID, k));
            }
            p
        };
        let session = |p: &Packet| p.tag(EC_TAG_CHAT_SESSION).unwrap().clone();
        // In the history: told there, not again on the session.
        let t = session(&sessions_reply(&s, &req(0, None), true, &none));
        assert_eq!(t.child(EC_TAG_CHAT_CAPTCHA_ID).unwrap().as_int(), 2);
        assert!(t.child(EC_TAG_CHAT_CAPTCHA_IMAGE).is_none());
        let m = t
            .children
            .iter()
            .find(|m| m.name == EC_TAG_CHAT_MESSAGE && m.child_int(EC_TAG_CHAT_MSG_ID) == 2)
            .unwrap();
        assert_eq!(m.child_int(EC_TAG_CHAT_MESSAGE_KIND), 1);
        assert_eq!(
            remule_ec::chat::base64_decode(&m.child(EC_TAG_CHAT_CAPTCHA_IMAGE).unwrap().as_str())
                .unwrap(),
            b"BM.."
        );
        // Past the cursor: on the session, unless the client has it.
        let t = session(&sessions_reply(&s, &req(2, None), true, &none));
        assert!(t.child(EC_TAG_CHAT_CAPTCHA_IMAGE).is_some());
        let t = session(&sessions_reply(&s, &req(2, Some(2)), true, &none));
        assert!(t.child(EC_TAG_CHAT_CAPTCHA_IMAGE).is_none());
        assert!(!s.add_captcha_result(A, 3, 3));
        assert!(s.add_captcha_result(A, 1, 3));
        let x = s.find(A).unwrap();
        assert_eq!(
            (
                x.captcha_id,
                x.messages[2].kind,
                x.messages[2].captcha_status
            ),
            (0, CAPTCHA_RESULT, 1)
        );
        let t = session(&sessions_reply(&s, &req(2, None), true, &none));
        let m = t
            .children
            .iter()
            .find(|m| m.name == EC_TAG_CHAT_MESSAGE)
            .unwrap();
        assert_eq!(m.child_int(EC_TAG_CHAT_CAPTCHA_STATUS), 1);
        assert!(m.as_str().contains("send another message"));
    }

    /// A client without peer hashes sees one conversation per route a
    /// session used, each with that route's messages; it reads, writes and
    /// closes them by GUI_ID. One with hashes sees the merged session.
    #[test]
    fn a_legacy_client_sees_one_chat_per_route() {
        let mut s = Store::default();
        s.add_incoming(Some(A), "alice", Some(at(1)), "on one", 1);
        s.add_incoming(Some(A), "alice", Some(at(2)), "on two", 2);
        assert_eq!(
            s.find(A).unwrap().legacy_routes(),
            [gui_id(at(2)), gui_id(at(1))]
        );
        let links = |_| Links {
            client: Some((7, true)),
            friend: None,
        };
        let req = Packet::new(EC_OP_GET_CHAT_SESSIONS);
        let p = sessions_reply(&s, &req, false, &links);
        let views: Vec<_> = p
            .tags
            .iter()
            .filter(|t| t.name == EC_TAG_CHAT_SESSION)
            .collect();
        assert_eq!(views.len(), 2);
        let texts = |t: &Tag| -> Vec<String> {
            t.children
                .iter()
                .filter(|m| m.name == EC_TAG_CHAT_MESSAGE)
                .map(|m| m.as_str().to_string())
                .collect()
        };
        assert_eq!(views[0].as_int(), gui_id(at(2)));
        assert_eq!(texts(views[0]), ["on two"]);
        assert_eq!(views[0].child_int(EC_TAG_CHAT_MSG_ID), 2);
        assert!(
            views[0].child(EC_TAG_CLIENT).is_some(),
            "the current route is live"
        );
        assert_eq!(views[1].as_int(), gui_id(at(1)));
        assert_eq!(texts(views[1]), ["on one"]);
        assert_eq!(views[1].child_int(EC_TAG_CHAT_MSG_ID), 1);
        assert!(
            views[1].child(EC_TAG_CLIENT).is_none(),
            "a route it left is not"
        );
        let p = sessions_reply(&s, &req, true, &links);
        assert_eq!(
            p.tags
                .iter()
                .filter(|t| t.name == EC_TAG_CHAT_SESSION)
                .count(),
            1
        );

        let get = Packet::new(EC_OP_GET_CHAT_MESSAGES)
            .with(Tag::int(EC_TAG_CHAT_CLIENT_ID, gui_id(at(1))));
        let p = messages_reply(&s, &get, false, &none);
        assert_eq!(texts(p.tag(EC_TAG_CHAT_SESSION).unwrap()), ["on one"]);
        assert_eq!(messages_reply(&s, &get, true, &none).opcode, EC_OP_FAILED);

        // Written in the old conversation: filed there, and told so.
        let to = Send {
            hash: Some(A),
            addr: Some(at(2)),
            text: "back".into(),
            answer: false,
            route: gui_id(at(1)),
        };
        let p = sent(&mut s, &to, true, false, 3);
        assert_eq!(
            p.tag(EC_TAG_CHAT_CLIENT_ID).unwrap().as_int(),
            gui_id(at(1))
        );
        let p = messages_reply(&s, &get, false, &none);
        assert_eq!(
            texts(p.tag(EC_TAG_CHAT_SESSION).unwrap()),
            ["on one", "back"]
        );

        let close =
            |id| Packet::new(EC_OP_CHAT_CLOSE_SESSION).with(Tag::int(EC_TAG_CHAT_CLIENT_ID, id));
        assert_eq!(
            close_reply(&mut s, &close(gui_id(at(1))), false).opcode,
            EC_OP_NOOP
        );
        assert_eq!(
            s.find(A).unwrap().messages.len(),
            1,
            "the other route stays"
        );
        assert_eq!(
            close_reply(&mut s, &close(gui_id(at(1))), false).opcode,
            EC_OP_FAILED
        );
        assert_eq!(
            close_reply(&mut s, &close(gui_id(at(2))), false).opcode,
            EC_OP_NOOP
        );
        assert_eq!(s.sessions().count(), 0);

        // A route two sessions hold names neither.
        s.add_incoming(Some(A), "alice", Some(at(1)), "a", 4);
        s.add_incoming(Some(B), "bob", Some(at(1)), "b", 5);
        assert!(s.find_legacy(gui_id(at(1))).is_none());
        assert!(s.legacy_views().is_empty());
    }

    /// An answer goes only to the captcha pending, once.
    #[test]
    fn a_captcha_is_answered_while_pending() {
        let mut s = Store::default();
        s.add_outgoing(Some(A), Some(at(1)), "hi", 1);
        s.add_captcha_challenge(A, b"BM..", 2);
        let answer = |id: u64| {
            Packet::new(EC_OP_CHAT_SEND)
                .with(Tag::string(EC_TAG_CHAT, "ABCD"))
                .with(Tag::hash(EC_TAG_CHAT_PEER_HASH, A.0))
                .with(Tag::int(EC_TAG_CHAT_CAPTCHA_ID, id))
        };
        let nobody = |_| None;
        let refused = |r: Result<Send, Packet>| r.unwrap_err().tag(EC_TAG_STRING).unwrap().as_str();
        assert_eq!(
            refused(send_target(&s, &answer(1), &nobody)),
            "CAPTCHA challenge is no longer pending"
        );
        assert_eq!(
            refused(send_target(&s, &answer(0), &nobody)),
            "CAPTCHA challenge is no longer pending"
        );
        let a = send_target(&s, &answer(2), &nobody).unwrap();
        assert!(a.answer && a.hash == Some(A));
        sent(&mut s, &a, true, true, 3);
        assert_eq!(s.find(A).unwrap().captcha_id, 0);
        assert_eq!(
            refused(send_target(&s, &answer(2), &nobody)),
            "CAPTCHA challenge is no longer pending"
        );
    }
}
