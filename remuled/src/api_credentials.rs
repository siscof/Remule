// SPDX-License-Identifier: GPL-2.0-or-later
//! amuleapi's passwords (`amuleapi-passwords` in the config folder), as
//! libwebcommon's `Credentials.cpp` keeps them: `admin=` and `guest=`
//! records, each the MD5 of the password stretched with PBKDF2-HMAC-SHA256
//! (`pbkdf2-sha256$<iterations>$<salt>$<hash>`) or, from an old config, the
//! bare MD5. A preferences request brings MD5s (`EC_TAG_PASSWD_HASH`) that
//! become records here; only whether each is set is ever told back.

use std::path::{Path, PathBuf};

use rand::RngCore;
use sha2::Sha256;

const PREFIX: &str = "pbkdf2-sha256$";
const SALT_BYTES: usize = 16;
const HASH_BYTES: usize = 32;
/// `kPbkdf2Iterations`.
pub const ITERATIONS: u32 = 210_000;

/// The two records; empty for none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Credentials {
    pub admin: String,
    pub guest: String,
}

/// What a preferences request asks (`CredentialChange`): a new admin
/// password, guest access on or off, a new guest password. MD5s in hex.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub admin_md5: Option<String>,
    pub guest_enabled: bool,
    pub guest_md5: Option<String>,
}

/// `CredentialsFilePath`.
pub fn path(config: &Path) -> PathBuf {
    config.join("amuleapi-passwords")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn is_md5_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `Derive`: the stretched MD5 (lower case), hex.
fn derive(md5_hex: &str, salt: &[u8], iterations: u32) -> String {
    let mut out = [0u8; HASH_BYTES];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        md5_hex.to_ascii_lowercase().as_bytes(),
        salt,
        iterations,
        &mut out,
    );
    hex(&out)
}

/// `IsValidRecord`: a stretched record, or a legacy bare MD5.
pub fn is_valid_record(r: &str) -> bool {
    if is_md5_hex(r) {
        return true;
    }
    let Some(rest) = r.strip_prefix(PREFIX) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('$').collect();
    matches!(parts.as_slice(), [iters, salt, hash]
        if iters.parse::<u32>().is_ok_and(|n| n > 0)
            && unhex(salt).is_some_and(|s| !s.is_empty())
            && hash.len() == HASH_BYTES * 2
            && unhex(hash).is_some())
}

/// `HashMd5Hex`: a new record, freshly salted; `None` for a value that is
/// no MD5.
pub fn make_record(md5_hex: &str) -> Option<String> {
    if !is_md5_hex(md5_hex) {
        return None;
    }
    let mut salt = [0u8; SALT_BYTES];
    rand::thread_rng().fill_bytes(&mut salt);
    Some(format!(
        "{PREFIX}{ITERATIONS}${}${}",
        hex(&salt),
        derive(md5_hex, &salt, ITERATIONS)
    ))
}

/// `VerifyMd5Hex`: whether the MD5 of a password matches a record.
pub fn verify(md5_hex: &str, record: &str) -> bool {
    if is_md5_hex(record) {
        return record.eq_ignore_ascii_case(md5_hex);
    }
    let Some(rest) = record.strip_prefix(PREFIX) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('$').collect();
    let [iters, salt, hash] = parts.as_slice() else {
        return false;
    };
    match (iters.parse::<u32>(), unhex(salt)) {
        (Ok(n), Some(salt)) => derive(md5_hex, &salt, n).eq_ignore_ascii_case(hash),
        _ => false,
    }
}

/// `LoadCredentialsFile`: none when the file is absent; an error for an
/// unknown key or a record that is not one.
pub fn load(config: &Path) -> Result<Credentials, String> {
    let text = match std::fs::read_to_string(path(config)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Credentials::default()),
        Err(e) => return Err(e.to_string()),
    };
    let mut c = Credentials::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key != "admin" && key != "guest" {
            return Err(format!("unknown key '{key}'"));
        }
        if value.is_empty() {
            continue;
        }
        if !is_valid_record(value) {
            return Err(format!(
                "value for '{key}' is not a valid credential record"
            ));
        }
        if key == "admin" {
            c.admin = value.to_owned();
        } else {
            c.guest = value.to_owned();
        }
    }
    Ok(c)
}

/// `SaveCredentialsFile`: whole, through a temporary file, owner-only.
pub fn save(config: &Path, c: &Credentials) -> Result<(), String> {
    let text = format!(
        "# amuleapi credentials. Managed by amuleapi, amuled and aMule;\n\
         # hand edits are honoured but will be rewritten on the next change.\n\
         admin={}\nguest={}\n",
        c.admin, c.guest
    );
    let target = path(config);
    let tmp = config.join("amuleapi-passwords.tmp");
    let fail = |e: std::io::Error| format!("could not write {}: {e}", target.display());
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(fail)?;
        f.write_all(text.as_bytes()).map_err(fail)?;
        f.sync_all().map_err(fail)?;
    }
    std::fs::rename(&tmp, &target).map_err(fail)
}

/// `ApplyCredentialChange`: the records the change makes, written only
/// when they differ (a rewrite ends amuleapi's sessions).
pub fn apply(config: &Path, change: &Change) -> Result<(), String> {
    let current = load(config)?;
    let mut next = current.clone();
    if let Some(md5) = change.admin_md5.as_deref().filter(|m| !m.is_empty()) {
        next.admin = make_record(md5).ok_or("admin password is not a valid MD5 digest")?;
    }
    if !change.guest_enabled {
        next.guest.clear();
    } else if let Some(md5) = change.guest_md5.as_deref().filter(|m| !m.is_empty()) {
        next.guest = make_record(md5).ok_or("guest password is not a valid MD5 digest")?;
    }
    if next == current {
        return Ok(());
    }
    save(config, &next)
}

/// `RefreshState`: whether an admin password is set and guest access on;
/// neither for a file that cannot be read.
pub fn state(config: &Path) -> (bool, bool) {
    load(config).map_or((false, false), |c| {
        (!c.admin.is_empty(), !c.guest.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD5_A: &str = "0cc175b9c0f1b6a831c399e269772661"; // "a"
    const MD5_B: &str = "92eb5ffee6ae2fec3ad71c777531578f"; // "b"

    /// Records made, verified, and the file's rules: a new admin password,
    /// guest off clears it, nothing rewritten when nothing changed.
    #[test]
    fn passwords_are_kept_as_amule_keeps_them() {
        let dir = std::env::temp_dir().join(format!("remuled-api-creds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(state(&dir), (false, false));
        apply(
            &dir,
            &Change {
                admin_md5: Some(MD5_A.into()),
                guest_enabled: true,
                guest_md5: Some(MD5_B.into()),
            },
        )
        .unwrap();
        let c = load(&dir).unwrap();
        assert!(c.admin.starts_with("pbkdf2-sha256$210000$"));
        assert!(is_valid_record(&c.admin));
        assert!(verify(MD5_A, &c.admin) && !verify(MD5_B, &c.admin));
        assert!(verify(&MD5_B.to_uppercase(), &c.guest));
        assert_eq!(state(&dir), (true, true));
        // Unchanged: the records (and their salts) stay.
        apply(
            &dir,
            &Change {
                guest_enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(load(&dir).unwrap(), c);
        // Guest off: its record cleared, the admin one kept.
        apply(&dir, &Change::default()).unwrap();
        assert_eq!(state(&dir), (true, false));
        // A legacy bare MD5 is read, and a bad record refused.
        std::fs::write(path(&dir), format!("admin={MD5_A}\n")).unwrap();
        assert!(verify(MD5_A, &load(&dir).unwrap().admin));
        std::fs::write(path(&dir), "admin=nonsense\n").unwrap();
        assert!(load(&dir).is_err());
        assert_eq!(state(&dir), (false, false));
        assert!(apply(
            &dir,
            &Change {
                admin_md5: Some("x".into()),
                ..Default::default()
            }
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
