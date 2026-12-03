// SPDX-License-Identifier: GPL-2.0-or-later
//! Chat messages from peers (`OP_MESSAGE`, `CUpDownClient::ProcessChatMessage`)
//! and the message filter of the preferences (`IsMessageFiltered`).
//!
//! remuled has no chat window: a message that passes the filters is
//! logged, as aMule logs it ("New message from ..."); a filtered one is
//! logged as filtered and its sender marked as a spammer, which bans it
//! (`SetSpammer`). We never chat back, so no peer is ever one we are
//! chatting with (`MS_CHATTING`), which would lift the filters.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use ed2k_codec::Packet;
use ed2k_types::ed2k::client_tcp::Standard;
use ed2k_types::{Md4Hash, Protocol};

/// `MAX_CLIENT_MSG_LEN`: longer messages are cut to this.
pub const MAX_MESSAGE_LEN: usize = 450;

/// Peers remembered for their chat history, at most.
const MAX_PEERS: usize = 4096;

/// The message filter preferences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatPrefs {
    /// `FilterMessages` (`MustFilterMessages`): the switch every rule
    /// below hangs from.
    pub filter: bool,
    /// `FilterAllMessages`
    pub filter_all: bool,
    /// `FilterWordMessages` (`IsFilterByKeywords`)
    pub filter_words: bool,
    /// `MessageFilter`: comma-separated keywords, `*` for any message.
    pub words: String,
    /// `MessagesFromFriendsOnly` (`MsgOnlyFriends`): remuled keeps no
    /// friends list, so with it on every message is filtered.
    pub friends_only: bool,
    /// `MessageFromValidSourcesOnly` (`MsgOnlySecure`): messages from a
    /// peer that gave no nick are filtered.
    pub valid_sources_only: bool,
    /// `ShowMessagesInLog`: a message's text in its log line.
    pub show_in_log: bool,
    /// `AdvancedSpamFilter`: a peer sending a URL, or more than three
    /// messages we did not answer, is a spammer.
    pub advanced_spam: bool,
}

impl Default for ChatPrefs {
    /// aMule's defaults.
    fn default() -> Self {
        ChatPrefs {
            filter: true,
            filter_all: false,
            filter_words: false,
            words: String::new(),
            friends_only: false,
            valid_sources_only: true,
            show_in_log: true,
            advanced_spam: true,
        }
    }
}

impl ChatPrefs {
    /// `CPreferences::IsMessageFiltered`: the message's own rules.
    fn message_filtered(&self, message: &str) -> bool {
        if self.filter_all {
            return true;
        }
        self.filter_words && (self.words == "*" || contains_any_keyword(message, &self.words))
    }
}

/// `ContainsAnyKeyword`: whether `text` holds any of the comma-separated
/// `keywords` (each trimmed, empty ones skipped), case ignored.
pub fn contains_any_keyword(text: &str, keywords: &str) -> bool {
    let haystack = text.to_lowercase();
    keywords
        .split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .any(|k| haystack.contains(&k.to_lowercase()))
}

/// The advanced spam filter's first criterion: a client that sends a URL
/// in a message before we answer is most likely advertising (aMule's
/// list, matched as it is, case and all).
fn looks_like_spam(message: &str) -> bool {
    const URL_INDICATORS: [&str; 25] = [
        "http:", "www.", ".de ", ".net ", ".com ", ".org ", ".to ", ".tk ", ".cc ", ".fr ", "ftp:",
        "ed2k:", "https:", "ftp.", ".info", ".biz", ".uk", ".eu", ".es", ".tv", ".cn", ".tw",
        ".ws", ".nu", ".jp",
    ];
    URL_INDICATORS.iter().any(|u| message.contains(u))
}

/// Who sent a message, as its hello told.
#[derive(Debug, Clone, Copy)]
pub struct ChatPeer<'a> {
    pub user_hash: Md4Hash,
    pub name: Option<&'a str>,
    pub ip: Ipv4Addr,
}

impl ChatPeer<'_> {
    fn name(&self) -> &str {
        self.name.unwrap_or("")
    }
}

/// What to do about a message.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Lines for the log.
    pub log: Vec<String>,
    /// Packets to send back to the peer.
    pub send: Vec<Packet>,
    /// Ban the peer (`SetSpammer(true)`).
    pub ban: bool,
}

/// What we know of a peer's chat (`CUpDownClient`'s chat fields).
#[derive(Debug, Default)]
struct PeerChat {
    /// `m_cMessagesReceived`: messages that passed the filters.
    received: u32,
    /// `m_fIsSpammer`
    spammer: bool,
}

/// The chat side of the client.
#[derive(Debug, Default)]
pub struct Chat {
    prefs: ChatPrefs,
    peers: HashMap<Md4Hash, PeerChat>,
}

/// Whether `p` is an `OP_MESSAGE`.
pub fn is_message(p: &Packet) -> bool {
    p.protocol == Protocol::Edonkey as u8 && p.opcode == Standard::Message as u8
}

/// The text of an `OP_MESSAGE`: a 16-bit length then the text, which must
/// fill the packet; past [`MAX_MESSAGE_LEN`] it is cut. UTF-8 from a peer
/// that said it speaks Unicode, else one byte a character.
pub fn read_message(p: &Packet, unicode: bool) -> Option<String> {
    let b = &p.payload;
    if b.len() < 2 {
        return None;
    }
    let len = usize::from(u16::from_le_bytes([b[0], b[1]]));
    if len + 2 != b.len() {
        return None;
    }
    let text = &b[2..2 + len.min(MAX_MESSAGE_LEN)];
    Some(if unicode {
        String::from_utf8_lossy(text).into_owned()
    } else {
        text.iter().map(|&c| char::from(c)).collect()
    })
}

impl Chat {
    pub fn new(prefs: ChatPrefs) -> Self {
        Chat {
            prefs,
            peers: HashMap::new(),
        }
    }

    pub fn prefs(&self) -> &ChatPrefs {
        &self.prefs
    }

    /// The preferences from now on.
    pub fn set_prefs(&mut self, prefs: ChatPrefs) {
        self.prefs = prefs;
    }

    fn peer(&mut self, hash: Md4Hash) -> &mut PeerChat {
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&hash) {
            // Forget the quiet ones first; spammers are banned anyway.
            self.peers.retain(|_, p| p.spammer);
            if self.peers.len() >= MAX_PEERS {
                self.peers.clear();
            }
        }
        self.peers.entry(hash).or_default()
    }

    /// `ProcessChatMessage`: a message from `from`.
    pub fn message(&mut self, from: ChatPeer<'_>, message: String) -> Outcome {
        let mut out = Outcome::default();
        // `HasValidHash`
        if from.user_hash == Md4Hash([0; 16]) {
            return out;
        }
        if self.filtered(from, &message) {
            out.log.push(format!(
                "Message filtered from '{}' (IP:{})",
                from.name(),
                from.ip
            ));
            out.ban = true;
            return out;
        }
        // The advanced spam filter (friends are never spammers, and we have
        // none). We never answer, so every message counts as one sent
        // before we responded (`GetMessagesSent() == 0`).
        if self.prefs.advanced_spam {
            let p = self.peer(from.user_hash);
            let spam = p.spammer || looks_like_spam(&message) || p.received > 3;
            if spam {
                p.spammer = true;
                out.ban = true;
                return out;
            }
        }
        let mut line = format!("New message from '{}' (IP:{})", from.name(), from.ip);
        if self.prefs.show_in_log {
            line = format!("{line}: {message}");
        }
        out.log.push(line);
        self.peer(from.user_hash).received += 1;
        out
    }

    /// `CUpDownClient::IsMessageFiltered`; a filtered sender is marked as
    /// a spammer.
    fn filtered(&mut self, from: ChatPeer<'_>, message: &str) -> bool {
        let p = &self.prefs;
        // `IsFriend()` is never true: remuled has no friends.
        let filtered = p.filter
            && (p.friends_only
                || (p.valid_sources_only && from.name().is_empty())
                || p.message_filtered(message));
        if filtered {
            self.peer(from.user_hash).spammer = true;
        }
        filtered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(text: &[u8]) -> Packet {
        let mut b = (text.len() as u16).to_le_bytes().to_vec();
        b.extend_from_slice(text);
        Packet::new(Protocol::Edonkey, Standard::Message, b)
    }

    /// Without the advanced spam filter, which would mark a peer filtered
    /// once as a spammer for good.
    fn plain() -> ChatPrefs {
        ChatPrefs {
            advanced_spam: false,
            ..ChatPrefs::default()
        }
    }

    fn peer(name: &str) -> ChatPeer<'_> {
        ChatPeer {
            user_hash: Md4Hash([7; 16]),
            name: Some(name),
            ip: Ipv4Addr::new(10, 0, 0, 1),
        }
    }

    #[test]
    fn messages_are_read_as_amule_reads_them() {
        assert!(is_message(&msg(b"hi")));
        assert_eq!(read_message(&msg(b"hi"), true).as_deref(), Some("hi"));
        assert_eq!(
            read_message(&msg("é".as_bytes()), true).as_deref(),
            Some("é")
        );
        assert_eq!(read_message(&msg(&[0xE9]), false).as_deref(), Some("é"));
        let mut bad = msg(b"hi");
        bad.payload.push(0);
        assert_eq!(read_message(&bad, true), None, "the length must fill it");
        let long = read_message(&msg(&[b'a'; 500]), true).unwrap();
        assert_eq!(long.len(), MAX_MESSAGE_LEN, "cut");
    }

    #[test]
    fn a_message_is_logged_unless_every_one_is_filtered() {
        let mut c = Chat::new(plain());
        let o = c.message(peer("bob"), "hello".into());
        assert_eq!(o.log, ["New message from 'bob' (IP:10.0.0.1): hello"]);
        assert!(!o.ban);

        let mut nobody = peer("x");
        nobody.user_hash = Md4Hash([0; 16]);
        assert_eq!(c.message(nobody, "hi".into()), Outcome::default());

        c.set_prefs(ChatPrefs {
            filter_all: true,
            ..plain()
        });
        let o = c.message(peer("bob"), "hello".into());
        assert_eq!(o.log, ["Message filtered from 'bob' (IP:10.0.0.1)"]);
        assert!(o.ban, "a spammer");

        // `FilterMessages` off lifts every rule below it.
        c.set_prefs(ChatPrefs {
            filter: false,
            filter_all: true,
            ..plain()
        });
        assert!(!c.message(peer("bob"), "hello".into()).ban);
    }

    #[test]
    fn messages_with_a_keyword_are_filtered() {
        assert!(contains_any_keyword("Buy CHEAP stuff", " spam , cheap"));
        assert!(!contains_any_keyword("hello", "spam,,cheap"));
        assert!(!contains_any_keyword("hello", ""));
        let words = |w: &str, on: bool| ChatPrefs {
            filter_words: on,
            words: w.into(),
            ..plain()
        };
        let mut c = Chat::new(words("spam, cheap", true));
        assert!(c.message(peer("a"), "no SPAM here".into()).ban);
        assert!(!c.message(peer("a"), "hello".into()).ban);
        c.set_prefs(words("*", true));
        assert!(c.message(peer("a"), "hello".into()).ban, "any message");
        c.set_prefs(words("spam", false));
        assert!(!c.message(peer("a"), "spam".into()).ban, "switched off");
        c.set_prefs(ChatPrefs {
            filter: false,
            ..words("spam", true)
        });
        assert!(!c.message(peer("a"), "spam".into()).ban, "not filtering");
    }

    #[test]
    fn only_friends_may_message_us_and_we_have_none() {
        let mut c = Chat::new(ChatPrefs {
            friends_only: true,
            ..plain()
        });
        let o = c.message(peer("bob"), "hello".into());
        assert_eq!(o.log, ["Message filtered from 'bob' (IP:10.0.0.1)"]);
        assert!(o.ban);
        c.set_prefs(ChatPrefs {
            filter: false,
            friends_only: true,
            ..plain()
        });
        assert!(!c.message(peer("bob"), "hello".into()).ban);
    }

    #[test]
    fn messages_from_peers_without_a_nick_are_filtered() {
        let mut c = Chat::new(plain());
        let mut anon = peer("");
        let o = c.message(anon, "hello".into());
        assert_eq!(o.log, ["Message filtered from '' (IP:10.0.0.1)"]);
        assert!(o.ban);
        anon.name = None;
        assert!(c.message(anon, "hello".into()).ban, "no name at all");
        c.set_prefs(ChatPrefs {
            valid_sources_only: false,
            ..plain()
        });
        assert!(!c.message(anon, "hello".into()).ban);
    }

    #[test]
    fn the_text_is_logged_only_when_asked() {
        let mut c = Chat::new(ChatPrefs {
            show_in_log: false,
            ..plain()
        });
        let o = c.message(peer("bob"), "secret".into());
        assert_eq!(o.log, ["New message from 'bob' (IP:10.0.0.1)"]);
    }

    #[test]
    fn advertisers_and_chatterboxes_are_spammers() {
        let mut c = Chat::default();
        let o = c.message(peer("ad"), "visit www.example.org".into());
        assert_eq!(o.log, Vec::<String>::new(), "dropped quietly");
        assert!(o.ban);
        assert!(c.message(peer("ad"), "hello".into()).ban, "once a spammer");

        let mut c = Chat::default();
        for i in 0..4 {
            assert!(!c.message(peer("bob"), format!("hi {i}")).ban);
        }
        assert!(c.message(peer("bob"), "hi again".into()).ban, "the fifth");

        let mut c = Chat::new(ChatPrefs {
            advanced_spam: false,
            ..ChatPrefs::default()
        });
        for _ in 0..6 {
            assert!(!c.message(peer("ad"), "http://x".into()).ban);
        }
        // `FilterMessages` does not switch it off.
        let mut c = Chat::new(ChatPrefs {
            filter: false,
            ..ChatPrefs::default()
        });
        assert!(c.message(peer("ad"), "http://x".into()).ban);
    }
}
