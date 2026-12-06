// SPDX-License-Identifier: GPL-2.0-or-later
//! The incremental update (`EC_OP_GET_UPDATE` at `EC_DETAIL_INC_UPDATE`), as
//! amulegui's remote containers read it (`CRemoteContainer::DoRequery`).
//!
//! The daemon sends each object (a client, a server, a friend) by its ECID,
//! with only the fields that changed since its last update to this
//! connection (`CValueMap`). [`Updates`] keeps the last value of every field
//! of every object, so each update reads as the whole list again. An object
//! missing from its container is gone.

use std::collections::{BTreeMap, HashMap};

use crate::client::Client;
use crate::codes::*;
use crate::model::Hash;
use crate::tag::{Packet, Tag};
use crate::Error;

/// What the incremental updates told so far, by container and ECID.
#[derive(Debug, Default)]
pub struct Updates {
    objects: HashMap<(u16, u64), BTreeMap<u16, Tag>>,
}

/// A friend, as the friend list shows it (`CEC_Friend_Tag`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Friend {
    pub ecid: u32,
    pub name: String,
    /// None while its user hash is not known (added by address).
    pub hash: Option<Hash>,
    pub ip: [u8; 4],
    pub port: u16,
    /// The client it is linked to, 0 for none.
    pub client: u32,
    pub connected: bool,
    pub friend_slot: bool,
}

impl Friend {
    pub fn address(&self) -> String {
        if self.ip == [0; 4] {
            String::new()
        } else {
            format!(
                "{}.{}.{}.{}:{}",
                self.ip[0], self.ip[1], self.ip[2], self.ip[3], self.port
            )
        }
    }
}

/// One update, read whole.
#[derive(Clone, Debug, Default)]
pub struct UpdateView {
    pub friends: Vec<Friend>,
}

impl Updates {
    /// An object's tag with every field it has been sent, the new ones over
    /// the old.
    fn merge(&mut self, container: u16, t: &Tag) -> Tag {
        let fields = self.objects.entry((container, t.as_int())).or_default();
        for c in &t.children {
            fields.insert(c.name, c.clone());
        }
        let mut whole = t.clone();
        whole.children = fields.values().cloned().collect();
        whole
    }

    /// The objects of one container in this update, each whole; those no
    /// longer in it are forgotten.
    fn container(&mut self, p: &Packet, name: u16) -> Vec<Tag> {
        let present: Vec<Tag> = p
            .tags
            .iter()
            .filter(|t| t.name == name)
            .flat_map(|t| t.children.iter().cloned())
            .collect();
        let ids: std::collections::HashSet<u64> = present.iter().map(Tag::as_int).collect();
        self.objects
            .retain(|(c, id), _| *c != name || ids.contains(id));
        present.iter().map(|t| self.merge(name, t)).collect()
    }

    /// Read an update reply.
    pub fn read(&mut self, p: &Packet) -> UpdateView {
        UpdateView {
            friends: self
                .container(p, EC_TAG_FRIEND)
                .iter()
                .map(friend_of)
                .collect(),
        }
    }
}

fn friend_of(t: &Tag) -> Friend {
    let ip = t.child_int(EC_TAG_FRIEND_IP) as u32;
    Friend {
        ecid: t.as_int() as u32,
        name: t.child_str(EC_TAG_FRIEND_NAME),
        hash: t
            .child(EC_TAG_FRIEND_HASH)
            .and_then(Tag::as_hash)
            .filter(|h| *h != [0; 16]),
        // Low byte first, as EC carries addresses.
        ip: ip.to_le_bytes(),
        port: t.child_int(EC_TAG_FRIEND_PORT) as u16,
        client: t.child_int(EC_TAG_FRIEND_CLIENT) as u32,
        connected: t.child_int(EC_TAG_CLIENT_CONNECTED) != 0,
        friend_slot: t.child_int(EC_TAG_FRIEND_FRIENDSLOT) != 0,
    }
}

fn check(reply: Packet) -> Result<Packet, Error> {
    if reply.opcode == EC_OP_FAILED {
        Err(Error::Failed(
            reply.message().unwrap_or_else(|| "request failed".into()),
        ))
    } else {
        Ok(reply)
    }
}

impl Client {
    /// `EC_OP_GET_UPDATE` at `EC_DETAIL_INC_UPDATE`, read with what
    /// `updates` kept of the ones before.
    pub fn update(&mut self, updates: &mut Updates) -> Result<UpdateView, Error> {
        let reply =
            check(self.request(&Packet::new(EC_OP_GET_UPDATE).with_detail(EC_DETAIL_INC_UPDATE))?)?;
        Ok(updates.read(&reply))
    }

    /// `EC_TAG_FRIEND_ADD`: a friend by its address (and name, if given).
    pub fn friend_add(&mut self, ip: [u8; 4], port: u16, name: &str) -> Result<(), Error> {
        let p = Packet::new(EC_OP_FRIEND).with(
            Tag::empty(EC_TAG_FRIEND_ADD)
                .with(Tag::hash(EC_TAG_FRIEND_HASH, [0; 16]))
                .with(Tag::int(EC_TAG_FRIEND_IP, u32::from_le_bytes(ip).into()))
                .with(Tag::int(EC_TAG_FRIEND_PORT, port.into()))
                .with(Tag::string(EC_TAG_FRIEND_NAME, name)),
        );
        check(self.request(&p)?).map(drop)
    }

    /// `EC_TAG_FRIEND_REMOVE`
    pub fn friend_remove(&mut self, ecid: u32) -> Result<(), Error> {
        let p = Packet::new(EC_OP_FRIEND)
            .with(Tag::empty(EC_TAG_FRIEND_REMOVE).with(Tag::int(EC_TAG_FRIEND, ecid.into())));
        check(self.request(&p)?).map(drop)
    }

    /// `EC_TAG_FRIEND_FRIENDSLOT`: give the friend slot (one friend holds
    /// it at most), or take it back.
    pub fn friend_slot(&mut self, ecid: u32, on: bool) -> Result<(), Error> {
        let p = Packet::new(EC_OP_FRIEND).with(
            Tag::int(EC_TAG_FRIEND_FRIENDSLOT, on.into())
                .with(Tag::int(EC_TAG_FRIEND, ecid.into())),
        );
        check(self.request(&p)?).map(drop)
    }

    /// `EC_TAG_FRIEND_SHARED` ("View Files"): browse the friend; the ID of
    /// the browse search when the daemon tells it (multi-search), else 0.
    pub fn friend_browse(&mut self, ecid: u32) -> Result<u32, Error> {
        let p = Packet::new(EC_OP_FRIEND)
            .with(Tag::empty(EC_TAG_FRIEND_SHARED).with(Tag::int(EC_TAG_FRIEND, ecid.into())));
        let r = check(self.request(&p)?)?;
        Ok(r.tags
            .iter()
            .find(|t| t.name == EC_TAG_SEARCH_ID)
            .map_or(0, |t| t.as_int() as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn friend(ecid: u64, fields: Vec<Tag>) -> Tag {
        let mut t = Tag::int(EC_TAG_FRIEND, ecid);
        t.children = fields;
        t
    }

    fn update(friends: Vec<Tag>) -> Packet {
        let mut c = Tag::empty(EC_TAG_FRIEND);
        c.children = friends;
        Packet::new(EC_OP_SHARED_FILES).with(c)
    }

    /// Fields sent once are kept; a changed one replaces its old value; an
    /// object no longer listed is gone.
    #[test]
    fn updates_read_as_the_whole_list() {
        let mut u = Updates::default();
        let v = u.read(&update(vec![friend(
            7,
            vec![
                Tag::string(EC_TAG_FRIEND_NAME, "alice"),
                Tag::int(EC_TAG_FRIEND_IP, u32::from_le_bytes([10, 0, 0, 1]).into()),
                Tag::int(EC_TAG_FRIEND_PORT, 4662),
            ],
        )]));
        assert_eq!(v.friends[0].address(), "10.0.0.1:4662");
        // Only the slot changed: the name and address are still known.
        let v = u.read(&update(vec![friend(
            7,
            vec![Tag::int(EC_TAG_FRIEND_FRIENDSLOT, 1)],
        )]));
        let f = &v.friends[0];
        assert_eq!(
            (f.name.as_str(), f.port, f.friend_slot),
            ("alice", 4662, true)
        );
        // Nothing changed: listed with no fields, still whole.
        let v = u.read(&update(vec![friend(7, vec![])]));
        assert_eq!(v.friends[0].name, "alice");
        // Gone, then back with a new ECID: nothing of the old kept.
        let v = u.read(&update(vec![]));
        assert!(v.friends.is_empty());
        let v = u.read(&update(vec![friend(7, vec![])]));
        assert_eq!(v.friends[0].name, "");
    }
}
