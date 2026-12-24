// SPDX-License-Identifier: GPL-2.0-or-later
//! Upload and download credits per user hash, in `clients.met`
//! (`CClientCreditsList`, ClientCreditsList.cpp).
//!
//! What each peer uploaded to us and downloaded from us decides its credit
//! ratio, which multiplies its upload queue score. A peer that proved its
//! identity with secure ident keeps its public key here, so another client
//! cannot take its credits. Records unseen for 150 days are dropped on
//! load; only records with traffic are written, as aMule does.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use ed2k_crypto::credits::{score_ratio, IdentState};
use ed2k_formats::clients_met::{ClientMeta, ClientsMet, CreditRecord, MetaEntry};
use ed2k_types::Md4Hash;

/// `clients.met`
pub const CLIENTS_MET: &str = "clients.met";

/// A peer's credits, and what the metadata block remembers of it.
pub type HistoryEntry = (CreditRecord, Option<ed2k_formats::clients_met::ClientMeta>);

/// The credits.
#[derive(Debug)]
pub struct Credits {
    path: PathBuf,
    records: HashMap<Md4Hash, CreditRecord>,
    /// What the metadata block after the records remembers of each peer,
    /// and what was learnt of the peers met since (`m_meta`).
    meta: HashMap<Md4Hash, ClientMeta>,
    dirty: bool,
}

/// What a peer's hello tells, for its metadata (`UpdateMeta`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetaUpdate {
    pub name: String,
    /// In aMule's in-memory order (`u32::from_le_bytes(octets)`).
    pub ip: u32,
    pub port: u16,
    pub kad_port: u16,
    pub version: u32,
    pub client_soft: u8,
    pub mod_version: String,
    pub source_from: u8,
    /// `GetObfuscationStatus` (`OBST_*`): as far as the hello tells, until
    /// [`MetaUpdate::settle_obfuscation`] knows our settings and the
    /// connection.
    pub obfuscation: u8,
    /// The hello asked for obfuscation (`RequestsCryptLayer`).
    pub requests_crypt: bool,
}

impl MetaUpdate {
    /// `UpdateClientMeta`: what to record of the peer at `ip` that sent
    /// `hello`, found as `source_from` says (`SF_*`, 0 for one that came to
    /// us).
    pub fn from_hello(hello: &ed2k_peer::Hello, ip: std::net::IpAddr, source_from: u8) -> Self {
        let soft = ed2k_peer::software::identify(hello);
        let ip = match ip {
            std::net::IpAddr::V4(v4) => u32::from_le_bytes(v4.octets()),
            std::net::IpAddr::V6(_) => 0,
        };
        // `GetObfuscationStatus` as far as the hello tells.
        let obfuscation = match hello.misc2 {
            Some(m) if m.supports_crypt => OBST_SUPPORTED,
            _ => OBST_NOT_SUPPORTED,
        };
        MetaUpdate {
            name: hello.name.clone().unwrap_or_default(),
            ip,
            port: hello.port,
            kad_port: hello.kad_port,
            version: soft.version_id,
            client_soft: soft.soft,
            mod_version: hello.mod_version.clone().unwrap_or_default(),
            source_from,
            obfuscation,
            requests_crypt: hello.misc2.is_some_and(|m| m.requests_crypt),
        }
    }

    /// `GetObfuscationStatus` with our settings, `ours`, and whether the
    /// connection the hello came on is obfuscated, `live`: read from the
    /// connection when the hello is, not left from the last one, so a dial
    /// is not always saved as only supported (aMule-org #1961).
    pub fn settle_obfuscation(&mut self, ours: &crate::obfuscation::Obfuscation, live: bool) {
        self.obfuscation = if !ours.supported {
            OBST_DISABLED
        } else if self.obfuscation != OBST_SUPPORTED {
            OBST_NOT_SUPPORTED
        } else if (self.requests_crypt || ours.requested) && live {
            OBST_ENABLED
        } else {
            OBST_SUPPORTED
        };
    }
}

/// `OBST_*`: a peer's obfuscation, as `clients.met` keeps it.
pub const OBST_ENABLED: u8 = 1;
pub const OBST_SUPPORTED: u8 = 2;
pub const OBST_NOT_SUPPORTED: u8 = 3;
pub const OBST_DISABLED: u8 = 4;

impl Credits {
    /// Load `clients.met` from the config directory `dir`, dropping
    /// records unseen for 150 days. A missing file is empty; from a damaged
    /// one, what could be read is kept.
    pub fn load(dir: &Path, now: u32) -> io::Result<Credits> {
        let path = dir.join(CLIENTS_MET);
        let (records, trailing) = match fs::read(&path) {
            Ok(b) => match ClientsMet::read(&b) {
                Ok(m) => (m.records, m.trailing),
                Err(e) => (e.salvaged, Vec::new()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (Vec::new(), Vec::new()),
            Err(e) => return Err(e),
        };
        let before = records.len();
        let records: HashMap<Md4Hash, CreditRecord> = records
            .into_iter()
            .filter(|r| !r.is_expired(now))
            .map(|r| (r.key, r))
            .collect();
        let meta = ed2k_formats::clients_met::read_trailer(&trailing)
            .entries()
            .iter()
            .filter(|e| e.meta.is_populated())
            .map(|e| (e.key, e.meta.clone()))
            .collect();
        Ok(Credits {
            path,
            dirty: records.len() != before,
            records,
            meta,
        })
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn get(&self, hash: &Md4Hash) -> Option<&CreditRecord> {
        self.records.get(hash)
    }

    fn entry(&mut self, hash: &Md4Hash, now: u32) -> &mut CreditRecord {
        self.dirty = true;
        let r = self
            .records
            .entry(*hash)
            .or_insert_with(|| CreditRecord::new(*hash));
        r.last_seen = now;
        r
    }

    /// Bytes we sent the peer (`AddUploaded`).
    pub fn add_uploaded(&mut self, hash: &Md4Hash, bytes: u64, now: u32) {
        // No identity, no credits (aMule keeps none without a valid hash).
        if hash.is_bad_user_hash() {
            return;
        }
        self.entry(hash, now).uploaded += bytes;
    }

    /// Bytes the peer sent us (`AddDownloaded`).
    pub fn add_downloaded(&mut self, hash: &Md4Hash, bytes: u64, now: u32) {
        if hash.is_bad_user_hash() {
            return;
        }
        self.entry(hash, now).downloaded += bytes;
    }

    /// The public key the peer proved before, for secure ident.
    pub fn public_key(&self, hash: &Md4Hash) -> Option<Vec<u8>> {
        self.records
            .get(hash)
            .map(|r| r.public_key().to_vec())
            .filter(|k| !k.is_empty())
    }

    /// Keep the key a peer just proved (`SetSecureIdent`, `Verified`). A
    /// key already stored is never replaced.
    pub fn set_public_key(&mut self, hash: &Md4Hash, key: &[u8], now: u32) -> bool {
        if key.is_empty() || key.len() > 80 || hash.is_bad_user_hash() {
            return false;
        }
        let r = self.entry(hash, now);
        if r.key_size != 0 {
            return r.public_key() == key;
        }
        r.secure_ident[..key.len()].copy_from_slice(key);
        r.key_size = key.len() as u8;
        true
    }

    /// `GetScoreRatio` for the peer, given how its identification stands.
    pub fn score_ratio(&self, hash: &Md4Hash, ident: IdentState, crypto_available: bool) -> f32 {
        let (down, up) = self
            .records
            .get(hash)
            .map_or((0, 0), |r| (r.downloaded, r.uploaded));
        score_ratio(ident, crypto_available, down, up)
    }

    /// `UpdateMeta` from a peer's hello at `now`: its record made if it
    /// has none; first seen once; a session counted when `count_session`;
    /// the rest as it is now (an empty name keeps the one before).
    pub fn update_meta(&mut self, hash: &Md4Hash, u: &MetaUpdate, now: u32, count_session: bool) {
        if hash.is_bad_user_hash() {
            return;
        }
        self.entry(hash, now);
        let m = self.meta.entry(*hash).or_default();
        if m.first_seen == 0 {
            m.first_seen = now;
        }
        if count_session {
            m.sessions = m.sessions.saturating_add(1);
        }
        if !u.name.is_empty() {
            m.name.clone_from(&u.name);
        }
        m.last_ip = u.ip;
        m.last_port = u.port;
        m.kad_port = u.kad_port;
        m.version = u.version;
        m.client_soft = u.client_soft;
        m.mod_version.clone_from(&u.mod_version);
        // A client that only downloads from us has no origin (`SF_NONE`):
        // it does not replace the one saved (aMule-org #2683).
        if u.source_from != 0 {
            m.source_from = u.source_from;
        }
        m.obfuscation = u.obfuscation;
    }

    /// Every peer with credits (those met this run among them), with what
    /// is known of it (`GetAllCredits`, `GetMeta`), by hash.
    pub fn history(&self) -> Vec<HistoryEntry> {
        let mut out: Vec<_> = self
            .records
            .values()
            .map(|r| (r.clone(), self.meta.get(&r.key).cloned()))
            .collect();
        out.sort_by_key(|(r, _)| r.key.0);
        out
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// `SaveList`: the records with traffic, and their metadata, through a
    /// temporary file.
    pub fn save(&mut self) -> io::Result<()> {
        let mut records: Vec<CreditRecord> = self.records.values().cloned().collect();
        records.sort_by_key(|r| r.key.0);
        let mut meta: Vec<MetaEntry> = self
            .meta
            .iter()
            .map(|(k, m)| MetaEntry {
                key: *k,
                meta: m.clone(),
            })
            .collect();
        meta.sort_by_key(|e| e.key.0);
        let met = ClientsMet::save(&records, &meta);
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".new");
        fs::write(&tmp, met.write())?;
        fs::rename(&tmp, &self.path)?;
        self.dirty = false;
        Ok(())
    }
}
