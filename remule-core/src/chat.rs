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
use ed2k_types::ed2k::client_tcp::{Extended, Standard};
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
    /// `MessagesFromFriendsOnly` (`MsgOnlyFriends`): messages from anyone
    /// but a friend are filtered.
    pub friends_only: bool,
    /// `MessageFromValidSourcesOnly` (`MsgOnlySecure`): messages from a
    /// peer that gave no nick are filtered.
    pub valid_sources_only: bool,
    /// `ShowMessagesInLog`: a message's text in its log line.
    pub show_in_log: bool,
    /// `AdvancedSpamFilter`: a peer sending a URL, or more than three
    /// messages we did not answer, is a spammer.
    pub advanced_spam: bool,
    /// `MessageUseCaptchas` (with the advanced spam filter): a peer's
    /// first message is held until it solves a captcha.
    pub captchas: bool,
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
            captchas: true,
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
    /// Its hello says it takes captchas (`m_fSupportsCaptcha`).
    pub captcha: bool,
    /// Its strings are UTF-8 (`GetUnicodeSupport`).
    pub unicode: bool,
    /// One of our friends (`IsFriend`).
    pub friend: bool,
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
    /// The message, when it got through (`AddIncoming`).
    pub delivered: Option<String>,
}

/// What we know of a peer's chat (`CUpDownClient`'s chat fields).
#[derive(Debug, Default)]
struct PeerChat {
    /// `m_cMessagesReceived`: messages that passed the filters.
    received: u32,
    /// `m_fIsSpammer`
    spammer: bool,
    /// `m_nChatCaptchaState`
    captcha: CaptchaState,
    /// `m_cCaptchasSent`
    captchas_sent: u8,
    /// `m_strCaptchaChallenge`
    challenge: String,
    /// `m_strCaptchaPendingMsg`: the message held until it is solved.
    pending: String,
    /// Where we stand with a captcha it sends us.
    ours: OurCaptcha,
}

/// `m_nChatCaptchaState` as the side that writes: a captcha is taken only
/// after we wrote, a result only after we answered.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum OurCaptcha {
    #[default]
    None,
    /// `CA_ACCEPTING`: we wrote; it may answer with a captcha.
    Accepting,
    /// `CA_CAPTCHARECV`
    Received,
    /// `CA_SOLUTIONSENT`
    SolutionSent,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum CaptchaState {
    #[default]
    None,
    ChallengeSent,
    Solved,
}

/// What a peer that cannot do captchas is told, once (always in English).
pub const NO_CAPTCHA_NOTICE: &str = "In order to avoid spam messages, this user requires you to \
solve a captcha before you can send a message to him. However your client does not supports \
captchas, so you will not be able to chat with this user.";

/// `OP_MESSAGE` carrying `text`, UTF-8 for a peer that takes it, else one
/// byte a character.
pub fn message_packet(text: &str, unicode: bool) -> Packet {
    let bytes: Vec<u8> = if unicode {
        text.as_bytes().to_vec()
    } else {
        text.chars()
            .map(|c| u8::try_from(c).unwrap_or(b'?'))
            .collect()
    };
    let mut b = (bytes.len() as u16).to_le_bytes().to_vec();
    b.extend_from_slice(&bytes);
    Packet::new(Protocol::Edonkey, Standard::Message, b)
}

/// `OP_CHATCAPTCHARES`: 0 solved, 1 wrong, 2 wrong and no more tries.
fn captcha_result(status: u8) -> Packet {
    Packet::new(Protocol::Emule, Extended::ChatCaptchaRes, vec![status])
}

/// The chat side of the client.
#[derive(Debug, Default)]
pub struct Chat {
    prefs: ChatPrefs,
    peers: HashMap<Md4Hash, PeerChat>,
}

/// Whether `p` is an `OP_CHATCAPTCHAREQ` or `OP_CHATCAPTCHARES`.
pub fn is_captcha(p: &Packet) -> bool {
    p.protocol == Protocol::Emule as u8
        && (p.opcode == Extended::ChatCaptchaReq as u8
            || p.opcode == Extended::ChatCaptchaRes as u8)
}

/// `IsValidChatCaptcha`: a BMP of a captcha's size and shape, as aMule
/// takes one (and draws it).
pub fn is_valid_captcha(data: &[u8]) -> bool {
    if data.len() <= 128 || data.len() >= 4096 || data[0] != b'B' || data[1] != b'M' {
        return false;
    }
    let r16 = |p: usize| u32::from(u16::from_le_bytes([data[p], data[p + 1]]));
    let r32 = |p: usize| u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]);
    let size = data.len() as u32;
    let (header, offset, width) = (r32(14), r32(10), r32(18));
    let encoded = r32(22);
    let height = if encoded & 0x8000_0000 != 0 {
        encoded.wrapping_neg()
    } else {
        encoded
    };
    let bits = r16(28);
    if header < 40
        || header > size - 14
        || offset < 14 + header
        || offset > size
        || r32(2) != size
        || width <= 10
        || width >= 150
        || height <= 10
        || height >= 50
        || r16(26) != 1
        || r32(30) != 0
        || ![1, 4, 8, 16, 24, 32].contains(&bits)
    {
        return false;
    }
    if bits <= 8 {
        let colors = if r32(46) != 0 { r32(46) } else { 1 << bits };
        if colors > (1 << bits) || colors * 4 > offset - (14 + header) {
            return false;
        }
    }
    let stride = (width * bits).div_ceil(32) * 4;
    u64::from(stride) * u64::from(height) <= u64::from(size - offset)
}

/// What came of a captcha packet from a peer we write to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptchaIn {
    /// `ProcessCaptchaRequest`: a captcha to solve, the BMP.
    Challenge(Vec<u8>),
    /// `ProcessCaptchaReqRes`: 0 solved, 1 wrong, 2 wrong and no more tries.
    Result(u8),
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

    /// `SendChatMessage`'s captcha step: a message we write to the peer is
    /// the answer to the captcha it sent, else what lets it send one.
    pub fn sending(&mut self, user: Md4Hash) {
        let p = self.peer(user);
        p.ours = match p.ours {
            OurCaptcha::Received | OurCaptcha::SolutionSent => OurCaptcha::SolutionSent,
            _ => OurCaptcha::Accepting,
        };
    }

    /// A captcha request or result from a peer: taken only when it is
    /// the answer to what we wrote; `None` otherwise (aMule logs and drops
    /// it), and for a captcha no captcha could be.
    pub fn captcha(&mut self, user: Md4Hash, p: &Packet) -> Option<CaptchaIn> {
        let peer = self.peers.get_mut(&user)?;
        if p.opcode == Extended::ChatCaptchaReq as u8 {
            if peer.ours != OurCaptcha::Accepting {
                return None;
            }
            // The tags before the bitmap: none is defined, none is sent.
            let (&count, image) = p.payload.split_first()?;
            if count != 0 || !is_valid_captcha(image) {
                return None;
            }
            peer.ours = OurCaptcha::Received;
            Some(CaptchaIn::Challenge(image.to_vec()))
        } else {
            let status = *p.payload.first()?;
            if peer.ours != OurCaptcha::SolutionSent || status > 2 {
                return None;
            }
            peer.ours = OurCaptcha::None;
            Some(CaptchaIn::Result(status))
        }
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
    pub fn message(&mut self, from: ChatPeer<'_>, mut message: String) -> Outcome {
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
        // The captcha outranks the other checks: once solved the peer is
        // taken not to be a spammer. A first message (we never send any)
        // from a peer that has not solved one.
        if self.prefs.advanced_spam && self.prefs.captchas && !from.friend {
            let p = self.peer(from.user_hash);
            if p.received == 0 && p.captcha != CaptchaState::Solved {
                if p.captcha != CaptchaState::ChallengeSent {
                    if from.captcha {
                        // Hold the message and send a captcha, three at most.
                        if p.captchas_sent < 3 {
                            let c = crate::captcha::Captcha::generate(4, &mut rand::thread_rng());
                            p.pending = message;
                            p.challenge = c.text;
                            p.captcha = CaptchaState::ChallengeSent;
                            p.captchas_sent += 1;
                            let mut b = vec![0]; // no tags
                            b.extend_from_slice(&c.image);
                            out.send.push(Packet::new(
                                Protocol::Emule,
                                Extended::ChatCaptchaReq,
                                b,
                            ));
                        }
                    } else if p.captchas_sent < 1 {
                        // Tell it, once, that it is not going to work out.
                        p.captchas_sent += 1;
                        out.send
                            .push(message_packet(NO_CAPTCHA_NOTICE, from.unicode));
                    }
                    return out;
                }
                // The answer to our captcha.
                if crate::captcha::matches_answer(&p.challenge, &message) {
                    p.captcha = CaptchaState::Solved;
                    message = std::mem::take(&mut p.pending);
                    p.captchas_sent = 0;
                    p.challenge.clear();
                    out.send.push(captcha_result(0));
                } else {
                    p.captcha = CaptchaState::None;
                    p.challenge.clear();
                    p.pending.clear();
                    out.send
                        .push(captcha_result(if p.captchas_sent < 3 { 1 } else { 2 }));
                    return out;
                }
            }
        }
        // The advanced spam filter; friends are never spammers. We never
        // answer, so every message counts as one sent before we responded
        // (`GetMessagesSent() == 0`).
        if self.prefs.advanced_spam && !from.friend {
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
        out.delivered = Some(message);
        out
    }

    /// `CUpDownClient::IsMessageFiltered`; a filtered sender is marked as
    /// a spammer.
    fn filtered(&mut self, from: ChatPeer<'_>, message: &str) -> bool {
        let p = &self.prefs;
        let filtered = p.filter
            && ((p.friends_only && !from.friend)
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
            captcha: false,
            unicode: true,
            friend: false,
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
        assert_eq!(o.delivered.as_deref(), Some("hello"), "for the GUI's chat");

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
        assert_eq!(o.delivered, None);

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
    fn only_friends_may_message_us() {
        let mut c = Chat::new(ChatPrefs {
            friends_only: true,
            ..plain()
        });
        let mut friend = peer("alice");
        friend.friend = true;
        friend.user_hash = Md4Hash([8; 16]);
        assert!(!c.message(friend, "hi".into()).ban, "a friend");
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
        let no_captchas = || ChatPrefs {
            captchas: false,
            ..ChatPrefs::default()
        };
        let mut c = Chat::new(no_captchas());
        let o = c.message(peer("ad"), "visit www.example.org".into());
        assert_eq!(o.log, Vec::<String>::new(), "dropped quietly");
        assert!(o.ban);
        assert!(c.message(peer("ad"), "hello".into()).ban, "once a spammer");

        let mut c = Chat::new(no_captchas());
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
            ..no_captchas()
        });
        assert!(c.message(peer("ad"), "http://x".into()).ban);
    }

    #[test]
    fn a_first_message_waits_for_a_solved_captcha() {
        let mut c = Chat::default();
        let mut bob = peer("bob");
        bob.captcha = true;
        let o = c.message(bob, "the real message".into());
        assert!(o.log.is_empty() && !o.ban, "held");
        assert_eq!(o.send.len(), 1);
        let req = &o.send[0];
        assert_eq!(req.opcode, u8::from(Extended::ChatCaptchaReq));
        assert_eq!(&req.payload[..3], b"\0BM");
        let challenge = c.peers[&bob.user_hash].challenge.clone();
        assert_eq!(challenge.len(), 4);

        // A wrong answer: told so, and another captcha for the next one.
        let o = c.message(bob, "nope".into());
        assert_eq!(o.send, [captcha_result(1)]);
        assert!(o.log.is_empty());
        let o = c.message(bob, "the real message".into());
        assert_eq!(o.send[0].opcode, u8::from(Extended::ChatCaptchaReq));
        let challenge = c.peers[&bob.user_hash].challenge.clone();
        let o = c.message(bob, format!("it says {}", challenge.to_lowercase()));
        assert_eq!(o.send, [captcha_result(0)]);
        assert_eq!(
            o.log,
            ["New message from 'bob' (IP:10.0.0.1): the real message"],
            "the held message, shown"
        );
        // Solved: no more captchas.
        let o = c.message(bob, "more".into());
        assert!(o.send.is_empty() && o.log.len() == 1);

        // Three wrong answers: no more tries.
        let mut c = Chat::default();
        for n in 1..=3u8 {
            assert_eq!(c.message(bob, "hi".into()).send.len(), 1);
            let o = c.message(bob, "wrong".into());
            assert_eq!(o.send, [captcha_result(if n < 3 { 1 } else { 2 })]);
        }
        let o = c.message(bob, "hi".into());
        assert!(o.send.is_empty() && o.log.is_empty(), "ignored");
    }

    #[test]
    fn a_peer_without_captchas_is_told_once_and_not_heard() {
        let mut c = Chat::default();
        let o = c.message(peer("old"), "hello".into());
        assert_eq!(o.send, [message_packet(NO_CAPTCHA_NOTICE, true)]);
        assert!(o.log.is_empty() && !o.ban);
        let o = c.message(peer("old"), "hello?".into());
        assert_eq!(o, Outcome::default(), "only once");
        // Off, or without the advanced filter, it is heard.
        for prefs in [
            ChatPrefs {
                captchas: false,
                ..ChatPrefs::default()
            },
            ChatPrefs {
                advanced_spam: false,
                ..ChatPrefs::default()
            },
        ] {
            let mut c = Chat::new(prefs);
            assert_eq!(c.message(peer("old"), "hello".into()).log.len(), 1);
        }
    }

    /// Friends are never asked for a captcha nor taken for spammers.
    #[test]
    fn friends_skip_the_captcha_and_the_spam_filter() {
        let mut c = Chat::default();
        let mut alice = peer("alice");
        alice.friend = true;
        let o = c.message(alice, "see www.example.org".into());
        assert!(o.send.is_empty() && !o.ban, "{o:?}");
        assert_eq!(o.log.len(), 1);
    }

    /// The side that writes: a captcha taken only after we wrote, valid,
    /// a result only after we answered it.
    #[test]
    fn a_captcha_sent_to_us_is_taken_as_amule_takes_it() {
        let mut c = Chat::new(plain());
        let user = Md4Hash([7; 16]);
        let image = crate::captcha::Captcha::generate(4, &mut rand::thread_rng()).image;
        assert!(is_valid_captcha(&image));
        assert!(!is_valid_captcha(&image[..100]));
        let req = |image: &[u8]| {
            let mut b = vec![0];
            b.extend_from_slice(image);
            Packet::new(Protocol::Emule, Extended::ChatCaptchaReq, b)
        };
        let res = |s| Packet::new(Protocol::Emule, Extended::ChatCaptchaRes, vec![s]);
        assert!(is_captcha(&req(&image)) && is_captcha(&res(0)));
        assert_eq!(c.captcha(user, &req(&image)), None, "we never wrote");
        c.sending(user);
        assert_eq!(c.captcha(user, &res(0)), None, "no answer sent yet");
        assert_eq!(
            c.captcha(user, &req(&image)),
            Some(CaptchaIn::Challenge(image.clone()))
        );
        assert_eq!(c.captcha(user, &req(&image)), None, "one at a time");
        c.sending(user); // the answer
        assert_eq!(c.captcha(user, &res(3)), None, "no such status");
        assert_eq!(c.captcha(user, &res(1)), Some(CaptchaIn::Result(1)));
        assert_eq!(c.captcha(user, &res(0)), None, "told once");
    }
}
