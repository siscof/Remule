// SPDX-License-Identifier: GPL-2.0-or-later
//! Who our friends are (`CFriendList::FindFriend`), shared with what asks:
//! the chat filters and who may see our shares. The application keeps the
//! list (`emfriends.met`) and hands it over on every change.

use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use ed2k_types::Md4Hash;

/// A friend: its user hash when known, and its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Friend {
    pub user_hash: Option<Md4Hash>,
    pub ip: Ipv4Addr,
    pub port: u16,
    /// Given the friend slot (one friend at most).
    pub slot: bool,
}

/// The friends, shared.
#[derive(Debug, Clone, Default)]
pub struct Friends(Arc<RwLock<Vec<Friend>>>);

impl Friends {
    /// The list from now on.
    pub fn set(&self, friends: Vec<Friend>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = friends;
    }

    /// `LookupFriend`: a friend with a hash is matched by it, when the peer
    /// told one; else by address and port, a zero address matching none.
    pub fn is_friend(&self, user_hash: Md4Hash, ip: Ipv4Addr, port: u16) -> bool {
        self.find(user_hash, ip, port).is_some()
    }

    /// `GetFriendSlot`: the friend found holds the friend slot.
    pub fn has_friend_slot(&self, user_hash: Md4Hash, ip: Ipv4Addr, port: u16) -> bool {
        self.find(user_hash, ip, port).is_some_and(|f| f.slot)
    }

    fn find(&self, user_hash: Md4Hash, ip: Ipv4Addr, port: u16) -> Option<Friend> {
        let known = user_hash != Md4Hash([0; 16]);
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|f| match f.user_hash {
                Some(h) if known => h == user_hash,
                _ => !ip.is_unspecified() && f.ip == ip && f.port == port,
            })
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friends_are_found_as_find_friend_finds_them() {
        let f = Friends::default();
        let bob = Md4Hash([1; 16]);
        f.set(vec![
            Friend {
                user_hash: Some(bob),
                ip: Ipv4Addr::new(10, 0, 0, 1),
                port: 4662,
                slot: false,
            },
            Friend {
                user_hash: None,
                ip: Ipv4Addr::new(10, 0, 0, 2),
                port: 4662,
                slot: false,
            },
        ]);
        assert!(f.is_friend(bob, Ipv4Addr::new(9, 9, 9, 9), 1), "by hash");
        assert!(
            !f.is_friend(Md4Hash([2; 16]), Ipv4Addr::new(10, 0, 0, 1), 4662),
            "another hash"
        );
        assert!(
            f.is_friend(Md4Hash([3; 16]), Ipv4Addr::new(10, 0, 0, 2), 4662),
            "by address"
        );
        assert!(!f.is_friend(Md4Hash([3; 16]), Ipv4Addr::new(10, 0, 0, 2), 4663));
        let nobody = Friends::default();
        nobody.set(vec![Friend {
            user_hash: None,
            ip: Ipv4Addr::UNSPECIFIED,
            port: 0,
            slot: false,
        }]);
        assert!(
            !nobody.is_friend(Md4Hash([0; 16]), Ipv4Addr::UNSPECIFIED, 0),
            "no address"
        );
    }
}
