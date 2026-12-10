// SPDX-License-Identifier: GPL-2.0-or-later
//! The friend list (`CFriendList`, FriendList.cpp; `CFriend`, Friend.cpp)
//! and its requests over external connections (`Get_EC_Response_Friend`,
//! ExternalConn.cpp; `CEC_Friend_Tag`, ECSpecialCoreTags.cpp).
//!
//! Friends are kept in `emfriends.met`, read at start and written after each
//! change. `EC_OP_FRIEND` adds one by its address, hash and name, removes one,
//! or gives one the friend slot (only one friend holds it). Each friend has an
//! ECID for the life of the process, and is told in the incremental updates.
//!
//! The list is handed to the client core (`remule_core::friends`), where
//! the chat filters and `SeeShare` ask after friends.
//!
//! A friend's record follows it when it says hello ([`FriendList::seen`],
//! `CFriend::LinkClient`): its name, a hash it lacked, its address.
//!
//! A friend's files are browsed ("View Files", `EC_TAG_FRIEND_SHARED`) as
//! a search of their own, through [`FriendList::browse`].

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use ed2k_formats::emfriends_met::{EmfriendsMet, Friend, VERSION};
use ed2k_types::Md4Hash;
use remule_ec::codes::*;
use remule_ec::{Packet, Tag};
use tracing::{debug, info, warn};

/// `emfriends.met`.
pub const FILE_NAME: &str = "emfriends.met";

/// The friends, in the order they were added.
#[derive(Debug, Default)]
pub struct FriendList {
    path: PathBuf,
    friends: Vec<(u32, Friend)>,
}

/// A browse to start (`downloader::Command::Browse`): its search ID, the
/// peer's address and hash, and whether to obfuscate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowseStart {
    pub id: u32,
    pub addr: std::net::SocketAddrV4,
    pub user: Option<Md4Hash>,
    pub obfuscate: bool,
}

/// A friend as the update tells it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FriendView {
    pub ecid: u32,
    pub name: String,
    pub user_hash: [u8; 16],
    /// Low byte first, as EC carries addresses.
    pub ip: u32,
    pub port: u16,
    pub friend_slot: bool,
    /// The client it is linked to (`GetLinkedClient`), by ECID, 0 for
    /// none, and whether that one is connected ([`link`]).
    pub client: u32,
    pub connected: bool,
}

impl FriendView {
    /// `FindFriend`'s match: by user hash, or by address for a friend
    /// whose hash is not known.
    pub fn is(&self, c: &crate::ec::Client) -> bool {
        if self.user_hash != [0; 16] {
            self.user_hash == c.user_hash.0
        } else {
            (self.ip, self.port) == (u32::from_le_bytes(c.ip), c.port)
        }
    }
}

/// Each friend linked to the client it is among `clients`, if one is.
pub fn link(friends: &mut [FriendView], clients: &[crate::ec::Client]) {
    for f in friends {
        let c = clients.iter().find(|c| f.is(c));
        f.client = c.map_or(0, |c| c.ecid);
        f.connected = c.is_some_and(|c| c.connected);
    }
}

/// `CEC_Friend_Tag(friend, valuemap)`: every field, by ECID, with the
/// client it is linked to (0 for none) and whether that is connected.
pub fn friend_tag(f: &FriendView) -> Tag {
    Tag::int(EC_TAG_FRIEND, f.ecid.into())
        .with(Tag::string(EC_TAG_FRIEND_NAME, &f.name))
        .with(Tag::hash(EC_TAG_FRIEND_HASH, f.user_hash))
        .with(Tag::int(EC_TAG_FRIEND_IP, f.ip.into()))
        .with(Tag::int(EC_TAG_FRIEND_PORT, f.port.into()))
        .with(Tag::int(EC_TAG_FRIEND_CLIENT, f.client.into()))
        .with(Tag::int(EC_TAG_CLIENT_CONNECTED, f.connected.into()))
        .with(Tag::int(EC_TAG_FRIEND_FRIENDSLOT, f.friend_slot.into()))
}

fn failed(message: &str) -> Packet {
    Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, message))
}

impl FriendList {
    /// `LoadList`: `emfriends.met` from the config directory; none, no
    /// friends. From a damaged file, the friends that could be read.
    pub fn load(config: &Path) -> FriendList {
        let path = config.join(FILE_NAME);
        let mut list = FriendList {
            path: path.clone(),
            friends: Vec::new(),
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return list;
        };
        let records = match EmfriendsMet::read(&bytes) {
            Ok(m) => m.friends,
            Err(e) => {
                debug!("{FILE_NAME}: {:?}", e.kind);
                e.salvaged
            }
        };
        for r in &records {
            match Friend::from_record(r) {
                Ok(f) => list.push(f),
                Err(tag) => debug!("{FILE_NAME}: a friend with a bad tag {tag:#x}"),
            }
        }
        list
    }

    fn push(&mut self, f: Friend) {
        self.friends.push((crate::ec_shared::next_ecid(), f));
    }

    /// `ProcessHelloTypePacket`'s `FindFriend` then `CFriend::LinkClient`:
    /// a peer that said hello is matched to a friend (by user hash when
    /// both have one, else by address and port, never by no address), whose
    /// record then takes its name, its hash when it had none, its address
    /// and now as when last seen. Kept in `emfriends.met` when more than
    /// the time changed. Whether a friend was matched.
    pub fn seen(&mut self, user: Md4Hash, name: &str, ip: Ipv4Addr, port: u16, now: u32) -> bool {
        let known = user != Md4Hash([0; 16]);
        let Some((_, f)) = self.friends.iter_mut().find(|(_, f)| {
            if known && f.user_hash != Md4Hash([0; 16]) {
                f.user_hash == user
            } else {
                !ip.is_unspecified() && f.ip == Some(ip) && f.port == port
            }
        }) else {
            return false;
        };
        let before = (f.user_hash, f.name.clone(), f.ip, f.port);
        if !name.is_empty() {
            f.name = name.to_owned();
        } else if f.name.is_empty() {
            f.name = "?".into();
        }
        if known {
            f.user_hash = user;
        }
        if !ip.is_unspecified() {
            f.ip = Some(ip);
            f.port = port;
        }
        f.last_seen = now;
        if before != (f.user_hash, f.name.clone(), f.ip, f.port) {
            debug!("Friend {} seen: its record updated", f.name);
            self.save();
        }
        true
    }

    /// `SaveList`.
    fn save(&self) {
        if self.path.as_os_str().is_empty() {
            return;
        }
        let met = EmfriendsMet {
            version: VERSION,
            friends: self.friends.iter().map(|(_, f)| f.to_record()).collect(),
        };
        if let Err(e) = std::fs::write(&self.path, met.write()) {
            warn!("Failed to open friend list file '{FILE_NAME}' for writing! ({e})");
        }
    }

    /// The friends as the update tells them.
    /// The friends as the client core asks after them.
    pub fn shared(&self) -> Vec<remule_core::friends::Friend> {
        self.view()
            .into_iter()
            .map(|f| remule_core::friends::Friend {
                user_hash: (f.user_hash != [0; 16]).then_some(Md4Hash(f.user_hash)),
                ip: Ipv4Addr::from(f.ip.to_le_bytes()),
                port: f.port,
                slot: f.friend_slot,
            })
            .collect()
    }

    pub fn view(&self) -> Vec<FriendView> {
        self.friends
            .iter()
            .map(|(ecid, f)| FriendView {
                ecid: *ecid,
                name: f.name.clone(),
                user_hash: f.user_hash.0,
                ip: f.ip.map_or(0, |ip| u32::from_le_bytes(ip.octets())),
                port: f.port,
                friend_slot: f.friend_slot,
                client: 0,
                connected: false,
            })
            .collect()
    }

    fn find(&mut self, ecid: u64) -> Option<usize> {
        self.friends
            .iter()
            .position(|(id, _)| u64::from(*id) == ecid)
    }

    /// `Get_EC_Response_Friend`, `clients` the clients known now (the
    /// upload slots, the waiting peers, the sources).
    pub fn answer(&mut self, req: &Packet, clients: &[crate::ec::Client]) -> Packet {
        let oops = || failed("OOPS! OpCode processing error!");
        if let Some(add) = req.tag(EC_TAG_FRIEND_ADD) {
            // A client by its ECID (`FindClientByECID`, `AddFriend(client)`).
            if let Some(id) = add.child(EC_TAG_CLIENT) {
                let Some(c) = clients.iter().find(|c| u64::from(c.ecid) == id.as_int()) else {
                    return oops();
                };
                // `IsFriend`: once.
                if self.view().iter().any(|f| f.is(c)) {
                    return Packet::new(EC_OP_NOOP);
                }
                let ip = Ipv4Addr::from(c.ip);
                let f = Friend {
                    user_hash: c.user_hash,
                    ip: (!ip.is_unspecified()).then_some(ip),
                    port: c.port,
                    name: if c.name.is_empty() {
                        "?".into()
                    } else {
                        c.name.clone()
                    },
                    last_seen: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs() as u32),
                    ..Default::default()
                };
                info!("Added friend {} ({ip}:{})", f.name, f.port);
                self.push(f);
                self.save();
                return Packet::new(EC_OP_NOOP);
            }
            let (Some(hash), Some(ip), Some(port), Some(name)) = (
                add.child(EC_TAG_FRIEND_HASH),
                add.child(EC_TAG_FRIEND_IP),
                add.child(EC_TAG_FRIEND_PORT),
                add.child(EC_TAG_FRIEND_NAME),
            ) else {
                return oops();
            };
            let ip = Ipv4Addr::from((ip.as_int() as u32).to_le_bytes());
            let f = Friend {
                user_hash: Md4Hash(hash.as_hash().unwrap_or_default()),
                ip: Some(ip),
                port: port.as_int() as u16,
                name: name.as_str(),
                ..Default::default()
            };
            info!("Added friend {} ({ip}:{})", f.name, f.port);
            self.push(f);
            self.save();
            return Packet::new(EC_OP_NOOP);
        }
        if let Some(remove) = req.tag(EC_TAG_FRIEND_REMOVE) {
            let Some(id) = remove.child(EC_TAG_FRIEND) else {
                return oops();
            };
            // Idempotent: gone already is the end asked for.
            if let Some(i) = self.find(id.as_int()) {
                self.friends.remove(i);
                self.save();
            }
            return Packet::new(EC_OP_NOOP);
        }
        if let Some(slot) = req.tag(EC_TAG_FRIEND_FRIENDSLOT) {
            let Some(i) = slot
                .child(EC_TAG_FRIEND)
                .and_then(|id| self.find(id.as_int()))
            else {
                return oops();
            };
            // `SetFriendSlot`: one friend holds it at most.
            let on = slot.as_int() != 0;
            for (j, (_, f)) in self.friends.iter_mut().enumerate() {
                if j == i {
                    f.friend_slot = on;
                } else if on {
                    f.friend_slot = false;
                }
            }
            self.save();
            return Packet::new(EC_OP_NOOP);
        }
        if req.tag(EC_TAG_FRIEND_SHARED).is_some() {
            // Answered by [`FriendList::browse`], which needs the searches.
            return oops();
        }
        oops()
    }

    /// `EC_TAG_FRIEND_SHARED` ("View Files"): browse a friend
    /// (`EC_TAG_FRIEND`) or a client (`EC_TAG_CLIENT`). A peer already
    /// being browsed has that browse joined; otherwise a browse search is
    /// registered and the browse to start returned (its ID, where, and the
    /// peer's hash). A multi-search client is told the browse's ID
    /// (`BuildBrowseReply`), any other gets `EC_OP_NOOP`; a failure echoes
    /// `EC_TAG_SEARCH_REF`.
    pub fn browse(
        &self,
        shared: &Tag,
        multi: bool,
        clients: &[crate::ec::Client],
        searches: &mut crate::ec_search::Searches,
        crypt: &remule_core::obfuscation::Obfuscation,
    ) -> (Packet, Option<BrowseStart>) {
        let reftag = shared.child(EC_TAG_SEARCH_REF).map(Tag::as_int);
        let fail = |m: &str| {
            let mut p = failed(m);
            if let Some(r) = reftag {
                p = p.with(Tag::int(EC_TAG_SEARCH_REF, r));
            }
            (p, None)
        };
        let reply = |id: u32| {
            if !multi {
                return Packet::new(EC_OP_NOOP);
            }
            let mut p = Packet::new(EC_OP_STRINGS).with(Tag::int(EC_TAG_SEARCH_ID, id.into()));
            if let Some(r) = reftag {
                p = p.with(Tag::int(EC_TAG_SEARCH_REF, r));
            }
            p
        };
        // `SupportsCryptLayer`: a friend's is not known before its hello.
        let (name, peer, addr, user, supports) = if let Some(f) = shared.child(EC_TAG_FRIEND) {
            let Some((ecid, f)) = self
                .friends
                .iter()
                .find(|(id, _)| u64::from(*id) == f.as_int())
            else {
                return fail("Friend not found.");
            };
            let Some(ip) = f.ip.filter(|ip| !ip.is_unspecified() && f.port != 0) else {
                return fail("No address known for that friend yet.");
            };
            let user = (f.user_hash != Md4Hash([0; 16])).then_some(f.user_hash);
            (
                f.name.clone(),
                *ecid,
                std::net::SocketAddrV4::new(ip, f.port),
                user,
                false,
            )
        } else if let Some(c) = shared.child(EC_TAG_CLIENT) {
            let Some(c) = clients.iter().find(|x| u64::from(x.ecid) == c.as_int()) else {
                return fail("Client not found.");
            };
            let ip = Ipv4Addr::from(c.ip);
            if ip.is_unspecified() || c.port == 0 {
                return fail("Client not found.");
            }
            (
                c.name.clone(),
                c.ecid,
                std::net::SocketAddrV4::new(ip, c.port),
                Some(c.user_hash),
                // `OBST_ENCRYPTED`, `OBST_SUPPORTED`.
                matches!(c.obfuscation, 1 | 2),
            )
        } else {
            return fail("EC_TAG_FRIEND_SHARED requires EC_TAG_FRIEND or EC_TAG_CLIENT.");
        };
        // `TryToConnect`: obfuscation required, and the peer not known to
        // take it, is no connection.
        if crypt.required() && !supports {
            return fail("Obfuscation is required, and that peer is not known to support it.");
        }
        // `WantsStreamObfuscation`.
        let obfuscate = supports && crypt.requested() && user.is_some();
        if let Some(running) = searches.browse_running(addr) {
            return (reply(running), None);
        }
        let id = searches.start_browse(&name, peer, addr);
        info!("Browsing the shared files of {name} ({addr})");
        (
            reply(id),
            Some(BrowseStart {
                id,
                addr,
                user,
                obfuscate,
            }),
        )
    }
}
