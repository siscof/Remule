// SPDX-License-Identifier: GPL-2.0-or-later
//! The EC password changed over EC, as amuled's `EC_OP_SET_PREFERENCES`
//! case changes it: `EC_TAG_EXTERNALCONN_PASSWD` in the remote-control
//! group carries the new password's digest; the verifier is made before
//! anything is applied, and takes over only once the rest applied.

use remule_ec::codes::*;
use remule_ec::srp::{is_password_digest, Verifier};
use remule_ec::tag::{Packet, Tag};

/// What a request means for the EC password.
pub enum Check {
    /// It leaves it alone.
    Keep,
    /// It sets a new one: this verifier, once the request applied.
    Change(Verifier),
    /// It is refused whole, with this reply.
    Refuse(Packet),
}

fn refuse(why: &str) -> Check {
    Check::Refuse(Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, why)))
}

/// `req` checked as amuled checks it before `Apply`: one remote-control
/// group at most, a password changed only by a session that logged in with
/// the password, and only to a well-formed digest of a non-empty one.
pub fn check(req: &Packet, password_login: bool) -> Check {
    if req.opcode != EC_OP_SET_PREFERENCES {
        return Check::Keep;
    }
    let groups: Vec<&Tag> = req
        .tags
        .iter()
        .filter(|t| t.name == EC_TAG_PREFS_REMOTECTRL)
        .collect();
    if groups.len() > 1 {
        return refuse("Duplicate remote-control preference groups are not allowed.");
    }
    let Some(password) = groups
        .first()
        .and_then(|g| g.child(EC_TAG_EXTERNALCONN_PASSWD))
    else {
        return Check::Keep;
    };
    if !password_login {
        return refuse("Only password-authenticated sessions may change the EC password.");
    }
    let digest = password
        .as_hash()
        .filter(|_| password.children.is_empty())
        .map(|h| h.iter().map(|b| format!("{b:02x}")).collect::<String>())
        .filter(|d| is_password_digest(d));
    match digest.map(|d| Verifier::create_random(&d)) {
        Some(Ok(v)) => Check::Change(v),
        _ => refuse("Could not update EC password verifier."),
    }
}
