// SPDX-License-Identifier: GPL-2.0-or-later
//! Chat (aMule's Messages window, `CChatWnd`): a tab a peer, its
//! transcript and a line to write in. The daemon keeps the sessions
//! (`EC_OP_GET_CHAT_SESSIONS`); this keeps what it was told of each, and
//! what came while it was not on screen.

use eframe::egui::{self, RichText, Ui};
use remule_ec::chat::{ChatMessage, ChatSession, ChatSessions, ChatTarget};

/// A conversation as shown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chat {
    pub target: ChatTarget,
    pub name: String,
    pub connected: bool,
    /// The live client, and the friend entry, by ECID.
    pub client: Option<u32>,
    pub friend: Option<u32>,
    pub messages: Vec<ChatMessage>,
    /// The peer's messages not seen yet.
    pub unread: usize,
    /// Opened here, not yet known to the daemon (nothing said yet).
    pub local: bool,
    /// The captcha the peer wants solved (0: none), and its BMP once told.
    pub captcha_id: u32,
    pub captcha: Option<Vec<u8>>,
}

impl Chat {
    pub fn title(&self) -> String {
        if !self.name.is_empty() {
            return self.name.clone();
        }
        let (ip, port) = remule_ec::chat::route(self.target.gui_id);
        if self.target.gui_id == 0 {
            "(unknown peer)".into()
        } else {
            format!("{}.{}.{}.{}:{port}", ip[0], ip[1], ip[2], ip[3])
        }
    }
}

/// Every conversation, the one shown, what is being written.
#[derive(Default)]
pub struct ChatState {
    pub chats: Vec<Chat>,
    /// The tab shown, by its index in `chats`.
    pub open: Option<usize>,
    pub input: String,
    /// A peer to open a conversation with, as ip:port.
    pub new_peer: String,
    /// The cursor to ask the daemon with: its newest message id seen.
    pub cursor: u32,
    /// The answer being written to the captcha shown.
    pub captcha_input: String,
    /// The captchas' images, made into textures once.
    pub textures: std::collections::HashMap<u32, egui::TextureHandle>,
}

/// A message come in: from whom, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arrived {
    pub from: String,
    pub text: String,
}

impl ChatState {
    /// The daemon's sessions, with what is new since the cursor: merged
    /// into those shown; those it no longer has dropped (closed
    /// elsewhere), unless opened here and not yet written to. The peer's
    /// new messages are returned, counted unread unless `seen` (their tab
    /// on screen).
    pub fn merge(&mut self, s: ChatSessions, on_screen: bool) -> Vec<Arrived> {
        let open = self.open.and_then(|i| self.chats.get(i)).map(|c| c.target);
        let mut arrived = Vec::new();
        let mut kept: Vec<Chat> = Vec::new();
        for x in &s.sessions {
            let mut c = match self.chats.iter().position(|c| c.target.is(x)) {
                Some(i) => self.chats.remove(i),
                None => Chat::default(),
            };
            update(&mut c, x);
            // The captcha pending: its image from the session, or from its
            // challenge among the messages.
            if let Some(img) = x.captcha_image.clone().or_else(|| {
                x.messages
                    .iter()
                    .find(|m| m.id == x.captcha_id)
                    .and_then(|m| m.captcha.clone())
            }) {
                c.captcha = Some(img);
            }
            if c.captcha_id != x.captcha_id {
                if x.captcha_id == 0 {
                    c.captcha = None;
                }
                c.captcha_id = x.captcha_id;
            }
            let seen = on_screen && open.is_some_and(|t| t.is(x));
            for m in &x.messages {
                if c.messages.iter().any(|o| o.id == m.id) {
                    continue;
                }
                if !m.outgoing {
                    arrived.push(Arrived {
                        from: c.title(),
                        text: m.text.clone(),
                    });
                    if !seen {
                        c.unread += 1;
                    }
                }
                c.messages.push(m.clone());
            }
            kept.push(c);
        }
        // Opened here, nothing said yet: kept until the daemon has it.
        kept.extend(self.chats.drain(..).filter(|c| c.local));
        self.chats = kept;
        self.open = open.and_then(|t| {
            self.chats
                .iter()
                .position(|c| c.target == t || t.is_same(c))
        });
        self.cursor = self.cursor.max(s.last_msg_id);
        let pending: Vec<u32> = self.chats.iter().map(|c| c.captcha_id).collect();
        self.textures.retain(|id, _| pending.contains(id));
        arrived
    }

    /// A tab for this peer, opened (a new one when there is none).
    pub fn open_with(&mut self, target: ChatTarget, name: &str) {
        let i = match self.chats.iter().position(|c| target.is_same(c)) {
            Some(i) => i,
            None => {
                self.chats.push(Chat {
                    target,
                    name: name.to_owned(),
                    local: true,
                    ..Default::default()
                });
                self.chats.len() - 1
            }
        };
        self.show(i);
    }

    /// The tab at `i` shown: its messages read.
    pub fn show(&mut self, i: usize) {
        if let Some(c) = self.chats.get_mut(i) {
            c.unread = 0;
            self.open = Some(i);
        }
    }

    /// The peer's messages not seen, in every tab.
    pub fn unread(&self) -> usize {
        self.chats.iter().map(|c| c.unread).sum()
    }

    /// A new connection: everything asked again.
    pub fn reset(&mut self) {
        *self = ChatState::default();
    }
}

fn update(c: &mut Chat, x: &ChatSession) {
    c.target = ChatTarget {
        hash: x.peer_hash.or(c.target.hash),
        gui_id: if x.gui_id != 0 {
            x.gui_id
        } else {
            c.target.gui_id
        },
    };
    if !x.name.is_empty() {
        c.name = x.name.clone();
    }
    c.connected = x.client.is_some() && x.connected;
    c.client = x.client;
    c.friend = x.friend;
    c.local = false;
}

trait Same {
    fn is_same(&self, c: &Chat) -> bool;
}

impl Same for ChatTarget {
    /// The same peer: by hash when both have one, else by route.
    fn is_same(&self, c: &Chat) -> bool {
        match (self.hash, c.target.hash) {
            (Some(a), Some(b)) => a == b,
            _ => self.gui_id != 0 && self.gui_id == c.target.gui_id,
        }
    }
}

/// What the user did in the panel.
#[derive(Debug, PartialEq, Eq)]
pub enum ChatAction {
    Send(ChatTarget, String),
    /// Conversations forgotten: one, all, or all but one.
    Close(Vec<ChatTarget>),
    /// "View files": of the live client, else of the friend.
    Browse {
        client: Option<u32>,
        friend: Option<u32>,
    },
    /// "Add to friends": the live client.
    Befriend(u32),
    /// "Add to Friends" on a tab with no live client: the peer by its
    /// user hash (zero when not known), address and name.
    AddFriend {
        hash: remule_ec::model::Hash,
        ip: [u8; 4],
        port: u16,
        name: String,
    },
    /// The answer to the captcha `id`.
    Captcha(ChatTarget, u32, String),
}

/// `CanAddAsFriend`: not a friend yet, and something to know the peer
/// by: its user hash, or an address and port.
pub fn can_add_as_friend(c: &Chat) -> bool {
    let (ip, port) = remule_ec::chat::route(c.target.gui_id);
    c.friend.is_none() && (c.target.hash.is_some() || (ip != [0; 4] && port != 0))
}

/// The friend added for a conversation: its live client, linked at once;
/// else by its hash, address and name, as amulegui adds it.
fn befriend(c: &Chat) -> ChatAction {
    if let Some(ecid) = c.client {
        return ChatAction::Befriend(ecid);
    }
    let (ip, port) = remule_ec::chat::route(c.target.gui_id);
    ChatAction::AddFriend {
        hash: c.target.hash.unwrap_or_default(),
        ip,
        port,
        name: c.name.clone(),
    }
}

/// The conversations a peer began since `before` (new ones, with a
/// message from the peer), by the name they show.
pub fn new_sessions(before: &[ChatTarget], now: &[Chat]) -> Vec<String> {
    now.iter()
        .filter(|c| !before.contains(&c.target))
        .filter(|c| c.messages.iter().any(|m| !m.outgoing))
        .map(Chat::title)
        .collect()
}

/// "Chat session started: NAME - DATE", from the conversation's first
/// message; none before anything is said.
pub fn session_header(c: &Chat) -> Option<String> {
    let first = c.messages.iter().map(|m| m.timestamp).min()?;
    Some(format!(
        "Chat session started: {} - {}",
        c.title(),
        crate::fmt::date(first.into())
    ))
}

/// The chat panel: the tabs, the transcript shown, the line to write.
pub fn panel(ui: &mut Ui, st: &mut ChatState, enabled: bool) -> Option<ChatAction> {
    let mut action = None;
    if !enabled {
        ui.label("This daemon keeps no chat sessions for remote GUIs.");
        return None;
    }
    // `CChatWnd`'s address field: a conversation with a peer known by its
    // address only; the daemon dials it with the first message.
    ui.horizontal(|ui| {
        ui.label("Write to:");
        let r = ui.add(
            egui::TextEdit::singleline(&mut st.new_peer)
                .hint_text("ip:port")
                .desired_width(150.0),
        );
        let peer = crate::pages::parse_peer(&st.new_peer);
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let open = ui
            .add_enabled(peer.is_some(), egui::Button::new("Open"))
            .clicked();
        if let Some((ip, port)) = peer.filter(|_| open || enter) {
            st.open_with(ChatTarget::new(None, ip, port), "");
            st.new_peer.clear();
        }
    });
    if st.chats.is_empty() {
        ui.label(
            "No conversations. Messages from peers show here; write to one with \
             \"Send message\" in the friend or client lists, or by address above.",
        );
        return None;
    }
    ui.horizontal_wrapped(|ui| {
        let mut clicked = None;
        for (i, c) in st.chats.iter().enumerate() {
            let mut label = c.title();
            if c.unread > 0 {
                label = format!("{label} ({})", c.unread);
            }
            let text = if c.unread > 0 {
                RichText::new(label).strong()
            } else {
                RichText::new(label)
            };
            let r = ui.selectable_label(st.open == Some(i), text);
            if r.clicked() {
                clicked = Some(i);
            }
            // `CMuleNotebook`: a middle click closes the tab.
            if r.middle_clicked() {
                action = Some(ChatAction::Close(vec![c.target]));
            }
            // `CChatWnd`'s tab menu: Close tab, Close other tabs, Close all.
            r.context_menu(|ui| {
                let all: Vec<ChatTarget> = st.chats.iter().map(|x| x.target).collect();
                let others: Vec<ChatTarget> = st
                    .chats
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, x)| x.target)
                    .collect();
                if ui.button("Close tab").clicked() {
                    action = Some(ChatAction::Close(vec![c.target]));
                    ui.close_menu();
                }
                if ui
                    .add_enabled(!others.is_empty(), egui::Button::new("Close other tabs"))
                    .clicked()
                {
                    action = Some(ChatAction::Close(others));
                    ui.close_menu();
                }
                if ui.button("Close all tabs").clicked() {
                    action = Some(ChatAction::Close(all));
                    ui.close_menu();
                }
                ui.separator();
                if ui
                    .add_enabled(can_add_as_friend(c), egui::Button::new("Add to Friends"))
                    .on_disabled_hover_text("Already a friend, or nothing to know the peer by")
                    .clicked()
                {
                    action = Some(befriend(c));
                    ui.close_menu();
                }
            });
        }
        if let Some(i) = clicked {
            st.show(i);
        }
    });
    ui.separator();
    let Some(i) = st.open.filter(|&i| i < st.chats.len()) else {
        ui.label("Pick a conversation above.");
        return None;
    };
    let c = &st.chats[i];
    ui.horizontal(|ui| {
        ui.strong(c.title());
        ui.label(if c.connected {
            "connected"
        } else {
            "not connected"
        });
        if c.friend.is_some() {
            ui.label("· friend");
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .button("Close")
                .on_hover_text("Forget this conversation")
                .clicked()
            {
                action = Some(ChatAction::Close(vec![c.target]));
            }
            let can_browse = c.client.is_some() || c.friend.is_some();
            if ui
                .add_enabled(can_browse, egui::Button::new("View files"))
                .on_disabled_hover_text("Neither a client the daemon sees nor a friend")
                .clicked()
            {
                action = Some(ChatAction::Browse {
                    client: c.client,
                    friend: c.friend,
                });
            }
            if let (Some(ecid), None) = (c.client, c.friend) {
                if ui.button("Add to friends").clicked() {
                    action = Some(ChatAction::Befriend(ecid));
                }
            }
        });
    });
    // `CCaptchaDialog`: the captcha the peer sent, to answer before
    // writing to it.
    if c.captcha_id != 0 {
        let id = c.captcha_id;
        let target = c.target;
        let image = c.captcha.clone();
        ui.group(|ui| {
            ui.label("This peer wants a captcha solved before it takes your messages:");
            match image.as_deref().and_then(crate::bmp::decode) {
                Some((w, h, px)) => {
                    let tex = st.textures.entry(id).or_insert_with(|| {
                        ui.ctx().load_texture(
                            format!("captcha-{id}"),
                            egui::ColorImage::from_rgba_unmultiplied([w, h], &px),
                            egui::TextureOptions::NEAREST,
                        )
                    });
                    ui.add(
                        egui::Image::new(&*tex)
                            .fit_to_exact_size(egui::vec2(w as f32 * 2.0, h as f32 * 2.0)),
                    );
                }
                None => {
                    ui.weak("(the image has not come yet)");
                }
            }
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.captcha_input)
                        .hint_text("the letters shown")
                        .desired_width(120.0),
                );
                let text = st.captcha_input.trim().to_owned();
                if ui
                    .add_enabled(!text.is_empty(), egui::Button::new("Answer"))
                    .clicked()
                {
                    action = Some(ChatAction::Captcha(target, id, text));
                    st.captcha_input.clear();
                }
            });
        });
    }
    let c = &st.chats[i];
    let input_height = 34.0;
    egui::ScrollArea::vertical()
        .id_salt("chat-transcript")
        .stick_to_bottom(true)
        .auto_shrink([false, false])
        .max_height((ui.available_height() - input_height).max(60.0))
        .show(ui, |ui| {
            let now = crate::details::now();
            // `CChatSelector::StartSession`'s first line, in its red.
            if let Some(h) = session_header(c) {
                ui.colored_label(egui::Color32::from_rgb(200, 60, 60), h);
            }
            for m in &c.messages {
                let who = if m.outgoing {
                    "me".to_owned()
                } else {
                    c.title()
                };
                ui.horizontal_wrapped(|ui| {
                    ui.weak(crate::details::ago(m.timestamp.into(), now));
                    let who = RichText::new(format!("{who}:")).strong();
                    ui.label(if m.outgoing {
                        who.color(ui.visuals().hyperlink_color)
                    } else {
                        who
                    });
                    ui.label(&m.text);
                });
            }
        });
    let target = c.target;
    ui.horizontal(|ui| {
        let r = ui.add(
            egui::TextEdit::singleline(&mut st.input)
                .hint_text("Write a message")
                .desired_width(ui.available_width() - 70.0),
        );
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let text = st.input.trim().to_owned();
        if (ui
            .add_enabled(!text.is_empty(), egui::Button::new("Send"))
            .clicked()
            || enter)
            && !text.is_empty()
        {
            action = Some(ChatAction::Send(target, text));
            st.input.clear();
            r.request_focus();
        }
    });
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: u32, outgoing: bool, text: &str) -> ChatMessage {
        ChatMessage {
            id,
            outgoing,
            timestamp: 0,
            text: text.into(),
            ..Default::default()
        }
    }

    fn session(hash: u8, messages: Vec<ChatMessage>) -> ChatSession {
        ChatSession {
            gui_id: remule_ec::chat::gui_id([10, 0, 0, hash], 4662),
            name: format!("peer{hash}"),
            peer_hash: Some([hash; 16]),
            last_msg_id: messages.last().map_or(0, |m| m.id),
            messages,
            ..Default::default()
        }
    }

    /// New messages appended once; unread unless their tab is on screen;
    /// a session gone from the daemon dropped, one opened here kept.
    #[test]
    fn sessions_merge_as_the_daemon_tells_them() {
        let mut st = ChatState::default();
        let a = st.merge(
            ChatSessions {
                last_msg_id: 2,
                sessions: vec![session(1, vec![msg(1, false, "hi"), msg(2, true, "yo")])],
            },
            true,
        );
        assert_eq!(
            a,
            [Arrived {
                from: "peer1".into(),
                text: "hi".into()
            }]
        );
        assert_eq!((st.cursor, st.unread()), (2, 1));
        st.show(0);
        assert_eq!(st.unread(), 0);
        // Again, with nothing new, and a new one while it is on screen.
        st.merge(
            ChatSessions {
                last_msg_id: 3,
                sessions: vec![session(1, vec![msg(2, true, "yo"), msg(3, false, "ok")])],
            },
            true,
        );
        assert_eq!(st.chats[0].messages.len(), 3);
        assert_eq!(st.unread(), 0, "read as it came");
        // Opened here: kept while the daemon does not have it.
        let t = ChatTarget::new(Some([2; 16]), [10, 0, 0, 2], 4662);
        st.open_with(t, "bob");
        assert_eq!(st.open, Some(1));
        st.merge(
            ChatSessions {
                last_msg_id: 3,
                sessions: vec![],
            },
            true,
        );
        assert_eq!(st.chats.len(), 1, "the first closed elsewhere");
        assert_eq!((st.chats[0].name.as_str(), st.open), ("bob", Some(0)));
        // The daemon has it now: the same tab, no longer local.
        st.merge(
            ChatSessions {
                last_msg_id: 4,
                sessions: vec![session(2, vec![msg(4, true, "hey")])],
            },
            false,
        );
        assert_eq!(st.chats.len(), 1);
        assert!(!st.chats[0].local);
        assert_eq!(st.chats[0].name, "peer2");
    }

    /// Only a conversation the peer began is new.
    #[test]
    fn a_new_session_is_one_the_peer_began() {
        let t = |n: u8| ChatTarget::new(None, [10, 0, 0, n], 4662);
        let msg = |outgoing| remule_ec::chat::ChatMessage {
            outgoing,
            ..Default::default()
        };
        let chat = |n: u8, name: &str, outgoing| Chat {
            target: t(n),
            name: name.into(),
            messages: vec![msg(outgoing)],
            ..Default::default()
        };
        let now = [
            chat(1, "old", false),
            chat(2, "bob", false),
            chat(3, "mine", true),
        ];
        assert_eq!(new_sessions(&[t(1)], &now), ["bob"]);
    }

    /// The session's first line names the peer and when it began.
    #[test]
    fn a_session_starts_with_its_header() {
        let mut c = Chat {
            name: "bob".into(),
            ..Default::default()
        };
        assert_eq!(session_header(&c), None);
        c.messages.push(remule_ec::chat::ChatMessage {
            timestamp: 86_400,
            ..Default::default()
        });
        assert_eq!(
            session_header(&c).as_deref(),
            Some(format!("Chat session started: bob - {}", crate::fmt::date(86_400)).as_str())
        );
    }

    /// A peer becomes a friend once, known by its hash or its address;
    /// its live client when there is one.
    #[test]
    fn a_conversation_adds_its_peer_as_a_friend() {
        let by_addr = Chat {
            target: ChatTarget::new(None, [198, 51, 100, 4], 4662),
            name: "bob".into(),
            ..Default::default()
        };
        assert!(can_add_as_friend(&by_addr));
        assert_eq!(
            befriend(&by_addr),
            ChatAction::AddFriend {
                hash: [0; 16],
                ip: [198, 51, 100, 4],
                port: 4662,
                name: "bob".into()
            }
        );
        let live = Chat {
            client: Some(7),
            ..by_addr.clone()
        };
        assert_eq!(befriend(&live), ChatAction::Befriend(7));
        let friend = Chat {
            friend: Some(1),
            ..by_addr
        };
        assert!(!can_add_as_friend(&friend));
        assert!(!can_add_as_friend(&Chat::default()));
    }

    /// The live client and the friend entry follow what the daemon tells,
    /// for View files and Add to friends.
    #[test]
    fn the_peer_links_follow_the_daemon() {
        let mut st = ChatState::default();
        let mut x = session(3, vec![msg(1, false, "hi")]);
        x.client = Some(4);
        x.connected = true;
        st.merge(
            ChatSessions {
                last_msg_id: 1,
                sessions: vec![x.clone()],
            },
            false,
        );
        let c = &st.chats[0];
        assert_eq!((c.client, c.friend, c.connected), (Some(4), None, true));
        x.client = None;
        x.friend = Some(9);
        st.merge(
            ChatSessions {
                last_msg_id: 1,
                sessions: vec![x],
            },
            false,
        );
        let c = &st.chats[0];
        assert_eq!((c.client, c.friend, c.connected), (None, Some(9), false));
    }

    /// A conversation opened by address: titled by it, and the daemon's
    /// provisional session for that route is the same tab.
    #[test]
    fn a_conversation_opened_by_address_is_the_daemons_by_route() {
        let mut st = ChatState::default();
        st.open_with(ChatTarget::new(None, [203, 0, 113, 42], 4662), "");
        assert_eq!(st.chats[0].title(), "203.0.113.42:4662");
        let x = ChatSession {
            gui_id: remule_ec::chat::gui_id([203, 0, 113, 42], 4662),
            last_msg_id: 1,
            messages: vec![msg(1, true, "hello")],
            ..Default::default()
        };
        st.merge(
            ChatSessions {
                last_msg_id: 1,
                sessions: vec![x],
            },
            true,
        );
        assert_eq!(st.chats.len(), 1);
        assert!(!st.chats[0].local);
        assert_eq!((st.open, st.chats[0].messages.len()), (Some(0), 1));
    }

    /// A captcha pending: its image from its challenge, kept while the
    /// daemon says it is pending, dropped once it says not.
    #[test]
    fn a_pending_captcha_is_kept_until_answered() {
        let mut st = ChatState::default();
        let mut x = session(4, vec![msg(1, true, "hi")]);
        let mut challenge = msg(2, false, "*** Solve the CAPTCHA");
        challenge.captcha = Some(b"BM".to_vec());
        x.messages.push(challenge);
        x.captcha_id = 2;
        st.merge(
            ChatSessions {
                last_msg_id: 2,
                sessions: vec![x.clone()],
            },
            true,
        );
        assert_eq!(
            (st.chats[0].captcha_id, st.chats[0].captcha.as_deref()),
            (2, Some(&b"BM"[..]))
        );
        // Polled again past it: still pending, the image kept.
        x.messages.clear();
        st.merge(
            ChatSessions {
                last_msg_id: 2,
                sessions: vec![x.clone()],
            },
            true,
        );
        assert_eq!(st.chats[0].captcha.as_deref(), Some(&b"BM"[..]));
        x.captcha_id = 0;
        st.merge(
            ChatSessions {
                last_msg_id: 3,
                sessions: vec![x],
            },
            true,
        );
        assert_eq!(
            (st.chats[0].captcha_id, st.chats[0].captcha.as_deref()),
            (0, None)
        );
    }
}
