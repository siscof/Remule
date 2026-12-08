// SPDX-License-Identifier: GPL-2.0-or-later
//! The daemon's chat sessions (`EC_OP_GET_CHAT_SESSIONS` and the rest), as
//! a client that asked for `EC_TAG_CAN_CHAT_SESSIONS` and
//! `EC_TAG_CAN_CHAT_PEER_HASH` reads them.

use crate::codes::*;
use crate::model::Hash;
use crate::tag::{Packet, Tag};

/// `DIR_OUT`.
const DIR_OUT: u64 = 1;
/// `CAPTCHA_CHALLENGE`, `CAPTCHA_RESULT`.
const KIND_CHALLENGE: u64 = 1;
const KIND_RESULT: u64 = 2;

/// A tag's `EC_TAG_CHAT_CAPTCHA_IMAGE`, decoded.
fn image(t: &Tag) -> Option<Vec<u8>> {
    base64_decode(&t.child(EC_TAG_CHAT_CAPTCHA_IMAGE)?.as_str())
}

/// One message of a session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatMessage {
    /// Grows across the daemon's whole store.
    pub id: u32,
    /// Ours, not the peer's.
    pub outgoing: bool,
    /// Unix seconds.
    pub timestamp: u32,
    pub text: String,
    /// A captcha the peer sent: the BMP to solve.
    pub captcha: Option<Vec<u8>>,
    /// How our answer to one went: 0 solved, 1 wrong, 2 no more tries.
    pub captcha_result: Option<u8>,
}

/// A peer we chat with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatSession {
    /// `GUI_ID`: the peer's route (`(IP << 16) + port`), 0 for none.
    pub gui_id: u64,
    pub name: String,
    /// When the daemon tells it (and knows it).
    pub peer_hash: Option<Hash>,
    pub last_msg_id: u32,
    /// The live client, by ECID, and whether it is connected.
    pub client: Option<u32>,
    pub connected: bool,
    /// Its friend entry, by ECID.
    pub friend: Option<u32>,
    /// The messages newer than the cursor asked with.
    pub messages: Vec<ChatMessage>,
    /// The captcha waiting for our answer, by id (0: none), and its image
    /// when the daemon tells it here rather than in a message.
    pub captcha_id: u32,
    pub captcha_image: Option<Vec<u8>>,
}

impl ChatSession {
    pub fn from_tag(t: &Tag) -> Self {
        ChatSession {
            gui_id: t.as_int(),
            name: t
                .child(EC_TAG_CHAT_PEER_NAME)
                .map(Tag::as_str)
                .unwrap_or_default()
                .to_owned(),
            peer_hash: t.child(EC_TAG_CHAT_PEER_HASH).and_then(Tag::as_hash),
            last_msg_id: t.child_int(EC_TAG_CHAT_MSG_ID) as u32,
            client: t.child(EC_TAG_CLIENT).map(|c| c.as_int() as u32),
            connected: t.child_int(EC_TAG_CLIENT_CONNECTED) != 0,
            friend: t.child(EC_TAG_FRIEND).map(|c| c.as_int() as u32),
            captcha_id: t.child_int(EC_TAG_CHAT_CAPTCHA_ID) as u32,
            captcha_image: image(t),
            messages: t
                .children
                .iter()
                .filter(|m| m.name == EC_TAG_CHAT_MESSAGE)
                .map(|m| ChatMessage {
                    id: m.child_int(EC_TAG_CHAT_MSG_ID) as u32,
                    outgoing: m.child_int(EC_TAG_CHAT_DIRECTION) == DIR_OUT,
                    timestamp: m.child_int(EC_TAG_CHAT_TIMESTAMP) as u32,
                    text: m.as_str().to_owned(),
                    captcha: (m.child_int(EC_TAG_CHAT_MESSAGE_KIND) == KIND_CHALLENGE)
                        .then(|| image(m))
                        .flatten(),
                    captcha_result: (m.child_int(EC_TAG_CHAT_MESSAGE_KIND) == KIND_RESULT)
                        .then(|| m.child_int(EC_TAG_CHAT_CAPTCHA_STATUS) as u8),
                })
                .collect(),
        }
    }

    /// The target that names it to the daemon.
    pub fn target(&self) -> ChatTarget {
        ChatTarget {
            hash: self.peer_hash,
            gui_id: self.gui_id,
        }
    }
}

/// What `EC_OP_GET_CHAT_SESSIONS` (or `EC_OP_GET_CHAT_MESSAGES`) tells:
/// the store's newest id, the cursor to ask with next, and the sessions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatSessions {
    pub last_msg_id: u32,
    pub sessions: Vec<ChatSession>,
}

impl ChatSessions {
    pub fn from_packet(p: &Packet) -> Self {
        ChatSessions {
            last_msg_id: p.tag(EC_TAG_CHAT_MSG_ID).map_or(0, |t| t.as_int() as u32),
            sessions: p
                .tags
                .iter()
                .filter(|t| t.name == EC_TAG_CHAT_SESSION)
                .map(ChatSession::from_tag)
                .collect(),
        }
    }
}

/// A peer to chat with: by user hash, with its route as a hint to reach
/// it, or by route alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChatTarget {
    pub hash: Option<Hash>,
    pub gui_id: u64,
}

impl ChatTarget {
    /// The peer at `ip` (first octet first) and TCP `port`.
    pub fn new(hash: Option<Hash>, ip: [u8; 4], port: u16) -> Self {
        ChatTarget {
            hash: hash.filter(|h| *h != [0; 16]),
            gui_id: gui_id(ip, port),
        }
    }

    /// Whether it names the same peer as `s`.
    pub fn is(&self, s: &ChatSession) -> bool {
        match (self.hash, s.peer_hash) {
            (Some(a), Some(b)) => a == b,
            _ => self.gui_id != 0 && self.gui_id == s.gui_id,
        }
    }

    pub(crate) fn add_to(&self, mut p: Packet) -> Packet {
        if let Some(h) = self.hash {
            p = p.with(Tag::hash(EC_TAG_CHAT_PEER_HASH, h));
        }
        if self.gui_id != 0 {
            p = p.with(Tag::int(EC_TAG_CHAT_CLIENT_ID, self.gui_id));
        }
        p
    }
}

/// `GUI_ID`: the IP in network order, shifted, plus the port.
pub fn gui_id(ip: [u8; 4], port: u16) -> u64 {
    (u64::from(u32::from_le_bytes(ip)) << 16) + u64::from(port)
}

/// The route a `GUI_ID` names: IP (first octet first) and port.
pub fn route(gui_id: u64) -> ([u8; 4], u16) {
    (
        ((gui_id >> 16) as u32).to_le_bytes(),
        (gui_id & 0xFFFF) as u16,
    )
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `wxBase64Encode`: how a captcha's image crosses EC.
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (k, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if k <= chunk.len() {
                out.push(char::from(B64[(n >> shift) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `wxBase64Decode`; `None` for what is not base64.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let text: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for quad in text.chunks(4) {
        let mut n = 0u32;
        let mut pad = 0;
        for &c in quad {
            let v = match c {
                b'=' => {
                    pad += 1;
                    0
                }
                _ if pad > 0 => return None,
                _ => B64.iter().position(|&x| x == c)? as u32,
            };
            n = (n << 6) | v;
        }
        if pad > 2 {
            return None;
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_are_read_as_sent() {
        let p = Packet::new(EC_OP_CHAT_SESSIONS)
            .with(Tag::int(EC_TAG_CHAT_MSG_ID, 9))
            .with(
                Tag::int(EC_TAG_CHAT_SESSION, gui_id([10, 0, 0, 1], 4662))
                    .with(Tag::string(EC_TAG_CHAT_PEER_NAME, "alice"))
                    .with(Tag::int(EC_TAG_CHAT_MSG_ID, 8))
                    .with(Tag::hash(EC_TAG_CHAT_PEER_HASH, [1; 16]))
                    .with(Tag::int(EC_TAG_CLIENT, 4))
                    .with(Tag::int(EC_TAG_CLIENT_CONNECTED, 1))
                    .with(Tag::int(EC_TAG_CHAT_CAPTCHA_ID, 0))
                    .with(
                        Tag::string(EC_TAG_CHAT_MESSAGE, "hi")
                            .with(Tag::int(EC_TAG_CHAT_MSG_ID, 8))
                            .with(Tag::int(EC_TAG_CHAT_DIRECTION, 1))
                            .with(Tag::int(EC_TAG_CHAT_TIMESTAMP, 100)),
                    ),
            );
        let s = ChatSessions::from_packet(&p);
        assert_eq!(s.last_msg_id, 9);
        let x = &s.sessions[0];
        assert_eq!(route(x.gui_id), ([10, 0, 0, 1], 4662));
        assert_eq!(
            (
                x.name.as_str(),
                x.peer_hash,
                x.client,
                x.connected,
                x.friend
            ),
            ("alice", Some([1; 16]), Some(4), true, None)
        );
        assert_eq!(
            x.messages,
            [ChatMessage {
                id: 8,
                outgoing: true,
                timestamp: 100,
                text: "hi".into(),
                ..Default::default()
            }]
        );
        let t = ChatTarget::new(Some([1; 16]), [10, 0, 0, 9], 1);
        assert!(t.is(x), "by hash, whatever the route");
        assert!(ChatTarget::new(None, [10, 0, 0, 1], 4662).is(x));
        assert!(!ChatTarget::new(Some([2; 16]), [10, 0, 0, 1], 4662).is(x));
    }

    #[test]
    fn base64_is_wxs() {
        for (raw, enc) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(raw), enc);
            assert_eq!(base64_decode(enc).as_deref(), Some(raw));
        }
        assert_eq!(base64_decode("Zm9"), None);
        assert_eq!(base64_decode("Z=9v"), None);
    }

    /// A captcha challenge and a result, and the session's pending one.
    #[test]
    fn captchas_are_read_as_sent() {
        let t = Tag::int(EC_TAG_CHAT_SESSION, 1)
            .with(Tag::int(EC_TAG_CHAT_CAPTCHA_ID, 5))
            .with(Tag::string(
                EC_TAG_CHAT_CAPTCHA_IMAGE,
                &base64_encode(b"BMx"),
            ))
            .with(
                Tag::string(EC_TAG_CHAT_MESSAGE, "*** Solve")
                    .with(Tag::int(EC_TAG_CHAT_MSG_ID, 5))
                    .with(Tag::int(EC_TAG_CHAT_MESSAGE_KIND, 1))
                    .with(Tag::string(
                        EC_TAG_CHAT_CAPTCHA_IMAGE,
                        &base64_encode(b"BMy"),
                    )),
            )
            .with(
                Tag::string(EC_TAG_CHAT_MESSAGE, "*** failed")
                    .with(Tag::int(EC_TAG_CHAT_MSG_ID, 6))
                    .with(Tag::int(EC_TAG_CHAT_MESSAGE_KIND, 2))
                    .with(Tag::int(EC_TAG_CHAT_CAPTCHA_STATUS, 1)),
            );
        let s = ChatSession::from_tag(&t);
        assert_eq!(
            (s.captcha_id, s.captcha_image.as_deref()),
            (5, Some(&b"BMx"[..]))
        );
        assert_eq!(s.messages[0].captcha.as_deref(), Some(&b"BMy"[..]));
        assert_eq!(s.messages[0].captcha_result, None);
        assert_eq!(
            (
                s.messages[1].captcha.as_deref(),
                s.messages[1].captcha_result
            ),
            (None, Some(1))
        );
    }
}
