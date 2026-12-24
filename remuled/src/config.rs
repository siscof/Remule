// SPDX-License-Identifier: GPL-2.0-or-later
//! Running from an aMule config directory (`~/.aMule`): what `amuled`
//! reads at start-up, turned into a [`ClientConfig`].
//!
//! * `amule.conf`: nick, ports, limits, the temp and incoming directories,
//!   whether to connect to eD2k and Kad, `FilterLanIPs`, `UDPEnable`.
//! * `preferences.dat`: the user hash; made (and written) when missing or
//!   bad, as aMule does.
//! * `cryptkey.dat`: the secure-ident key; made when missing.
//! * `shareddir-explicit.dat` and `shareddir-recursive.dat`, else
//!   `shareddir.dat`: the shared folders. Recursive ones are expanded to
//!   every folder below them.
//! * `server.met`: the servers, high priority first.
//! * `nodes.dat`, `preferencesKad.dat` and the Kad index files, kept in
//!   the directory itself.
//! * `known.met`, `known2_64.met`, `clients.met`: as the client keeps them.
//! * `ipfilter.dat`, then `ipfilter_static.dat`: the IP filter, applied
//!   with `FilterLevel`, `IpFilterClients` and `IpFilterServers`. Missing
//!   ones are made with aMule's placeholder comments.
//! * `[ExternalConnect]` in `amule.conf`: whether, where and with what
//!   password external connections are accepted. A legacy `ECPassword` is
//!   migrated to `ECPasswordVerifier` in `amule.conf`, as aMule 3.3 does.
//!
//! Nothing aMule owns is rewritten except what aMule itself writes as it
//! runs. aMule must not run on the same directory at the same time.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ed2k_formats::amule_conf::{keys, ConfFile, Preferences};
use ed2k_formats::ipfilter::{IpFilter, IpFilterFile};
use ed2k_formats::server_met::{
    ServerInfo, ServerMet, PRIORITY_HIGH, PRIORITY_LOW, PRIORITY_NORMAL,
};
use ed2k_formats::{preferences_dat, shareddir_dat};
use ed2k_types::Md4Hash;
use rand::RngCore;
use remule_core::ip_filter::{AddressFilter, DEFAULT_LEVEL};
use remule_core::share_exclude::{ShareExclude, DEFAULT_PATTERNS};
use remule_ec::server::{Credentials, Limits};
use remule_ec::srp::{is_password_digest, Verifier};

use crate::client::{load_identity, ClientConfig, KadSettings};
use crate::ec::EcSettings;

/// Peer connections when `amule.conf` does not say
/// (`GetRecommendedMaxConnections` on a system without a lower limit).
pub const DEFAULT_MAX_CONNECTIONS: usize = 500;

/// A loaded config directory.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub client: ClientConfig,
    pub prefs: Preferences,
    /// Things worth telling the user (missing files, features off).
    pub notes: Vec<String>,
    /// What was loaded, as aMule logs it.
    pub info: Vec<String>,
}

fn read_opt(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

/// A path from `amule.conf`, relative ones taken from the config directory.
/// An integer setting of `amule.conf`, when present and readable.
fn conf_int(conf: &ConfFile, key: &str) -> Option<i64> {
    conf.get(key).and_then(ed2k_formats::amule_conf::parse_long)
}

fn conf_path(dir: &Path, p: Option<&str>, default: &str) -> PathBuf {
    match p {
        Some(p) if Path::new(p).is_absolute() => PathBuf::from(p),
        Some(p) => dir.join(p),
        None => dir.join(default),
    }
}

/// The user hash from `preferences.dat`, made and saved if it is missing or
/// bad (`CPreferences::CPreferences`); with the eMule markers.
pub fn user_hash(dir: &Path) -> Result<Md4Hash, String> {
    let path = dir.join(preferences_dat::FILE_NAME);
    let stored = read_opt(&path).and_then(|b| preferences_dat::read(&b));
    let h = match stored {
        Some(h) if !preferences_dat::is_bad(&h) => h,
        _ => {
            let h = preferences_dat::create(|b| rand::rngs::OsRng.fill_bytes(b));
            std::fs::write(&path, preferences_dat::write(&h))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            h
        }
    };
    Ok(preferences_dat::with_markers(h))
}

/// Every folder at and below `root`, in a stable order. Unreadable ones
/// are left out. Links to folders are followed when `follow` says
/// (`FollowSymlinksInShares`), each folder walked once however reached.
/// The folders below `root` whose names `exclude` leaves out are left out
/// with all they hold (`ExpandRecursiveRoot`).
fn expand_recursive(
    root: &Path,
    follow: bool,
    exclude: &ShareExclude,
    seen: &mut std::collections::HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) {
    if follow {
        let real = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if !seen.insert(real) {
            return;
        }
    }
    out.push(root.to_path_buf());
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    let mut subs: Vec<PathBuf> = rd
        .filter_map(|e| e.ok())
        .filter(|e| {
            if follow {
                std::fs::metadata(e.path()).is_ok_and(|m| m.is_dir())
            } else {
                // Not followed: a link is not a folder here.
                e.file_type().is_ok_and(|t| t.is_dir())
            }
        })
        .map(|e| e.path())
        .collect();
    subs.sort();
    for s in subs {
        if s.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| exclude.matches(n))
        {
            continue;
        }
        expand_recursive(&s, follow, exclude, seen, out);
    }
}

/// The shared folders of a config directory, recursive ones expanded
/// (links to folders followed when `follow` says, `exclude` leaving out
/// folders below a recursive root by name).
pub fn shared_dirs(dir: &Path, follow: bool, exclude: &ShareExclude) -> Vec<PathBuf> {
    let d = shared_dir_intents(dir);
    let mut out: Vec<PathBuf> = d.explicit.iter().map(PathBuf::from).collect();
    let mut seen = std::collections::HashSet::new();
    for r in &d.recursive {
        expand_recursive(Path::new(r), follow, exclude, &mut seen, &mut out);
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|p| seen.insert(p.clone()));
    out
}

/// `ExcludeSharePatterns` and `ExcludeSharePatternsUseRegex` from
/// `amule.conf`: aMule's default patterns when it says nothing.
pub fn share_exclude(conf: &ConfFile) -> ShareExclude {
    ShareExclude::new(
        conf.get("/eMule/ExcludeSharePatterns")
            .unwrap_or(DEFAULT_PATTERNS),
        conf_int(conf, "/eMule/ExcludeSharePatternsUseRegex").is_some_and(|v| v != 0),
    )
}

/// The shared folders as configured (`LoadSharedFolderIntents`): the
/// explicit ones and the recursive roots, unexpanded.
pub fn shared_dir_intents(dir: &Path) -> shareddir_dat::SharedDirs {
    shareddir_dat::intents(
        read_opt(&dir.join(shareddir_dat::EXPLICIT_FILE_NAME)).as_deref(),
        read_opt(&dir.join(shareddir_dat::RECURSIVE_FILE_NAME)).as_deref(),
        read_opt(&dir.join(shareddir_dat::LEGACY_FILE_NAME)).as_deref(),
    )
}

/// `shareddir.dat` (aMule-org #2386): read only to migrate a config that has
/// neither `shareddir-explicit.dat` nor `shareddir-recursive.dat` (its
/// folders become the explicit ones), then deleted. One that turns up next
/// to them is deleted too: with a warning naming the folders only it lists,
/// else an info line, as aMule 3.0 to 3.2 leave it. One that cannot be
/// decoded is left in place, with a warning.
pub fn settle_legacy_shared_dirs(dir: &Path) {
    use shareddir_dat::{EXPLICIT_FILE_NAME, LEGACY_FILE_NAME, RECURSIVE_FILE_NAME};
    let legacy_path = dir.join(LEGACY_FILE_NAME);
    let Some(bytes) = read_opt(&legacy_path) else {
        return;
    };
    let Some(folders) = shareddir_dat::read(&bytes) else {
        tracing::warn!("{LEGACY_FILE_NAME} cannot be decoded; it is left in place and not read");
        return;
    };
    let d = shared_dir_intents(dir);
    if d.legacy {
        let text: String = d.explicit.iter().map(|f| format!("{f}\n")).collect();
        if let Err(e) = std::fs::write(dir.join(EXPLICIT_FILE_NAME), text) {
            tracing::warn!("{EXPLICIT_FILE_NAME}: {e}; {LEGACY_FILE_NAME} is kept");
            return;
        }
        tracing::info!(
            "Shared folders moved from {LEGACY_FILE_NAME} to {EXPLICIT_FILE_NAME}; {LEGACY_FILE_NAME} deleted"
        );
    } else {
        let listed = |f: &String| {
            d.explicit
                .iter()
                .chain(&d.recursive)
                .any(|g| crate::prefs::same_dir(g, f))
        };
        let only: Vec<&String> = folders.iter().filter(|f| !listed(f)).collect();
        if only.is_empty() {
            tracing::info!(
                "{LEGACY_FILE_NAME} repeats {EXPLICIT_FILE_NAME} and {RECURSIVE_FILE_NAME}; deleted"
            );
        } else {
            let names: Vec<&str> = only.iter().map(|s| s.as_str()).collect();
            tracing::warn!(
                "{LEGACY_FILE_NAME} is no longer read and is deleted; these folders only it listed are not shared: {}",
                names.join(", ")
            );
        }
    }
    if let Err(e) = std::fs::remove_file(&legacy_path) {
        tracing::warn!("{LEGACY_FILE_NAME}: {e}");
    }
}

/// The servers of a `server.met`, high priority first, then normal, then
/// low, each in file order. Servers known only by name are left out.
pub fn servers(met: &ServerMet) -> Vec<std::net::SocketAddr> {
    with_statics(met, &[], true)
}

/// `ServerPriorityComparator`: high first, then normal, then low.
pub fn priority_rank(preference: u32) -> u8 {
    match preference {
        PRIORITY_HIGH => 0,
        PRIORITY_NORMAL => 1,
        PRIORITY_LOW => 2,
        _ => 1,
    }
}

/// [`servers`], with `staticservers.dat`'s added after the others and
/// their priority taking the place of the list's (`LoadStaticServers`).
/// With `score` (`Scoresystem`) they are tried by priority, high first
/// (`CServerList::Sort`); else in the list's order.
pub fn with_statics(
    met: &ServerMet,
    statics: &[crate::ec_servers::StaticServer],
    score: bool,
) -> Vec<std::net::SocketAddr> {
    let rank = |p: u32| if score { priority_rank(p) } else { 0 };
    let mut infos: Vec<ServerInfo> = met.servers.iter().map(ServerInfo::from_record).collect();
    // Those known by host name join once resolved.
    for (st, addr) in statics.iter().filter_map(|st| Some((st, st.addr()?))) {
        let at = infos
            .iter()
            .position(|s| s.ip == Some(*addr.ip()) && s.port == addr.port());
        match at {
            Some(i) => infos[i].preference = st.preference,
            None => infos.push(ServerInfo {
                ip: Some(*addr.ip()),
                port: addr.port(),
                preference: st.preference,
                ..Default::default()
            }),
        }
    }
    let mut v: Vec<(u8, std::net::SocketAddr)> = infos
        .into_iter()
        .filter_map(|s| {
            let ip = s.ip.filter(|ip| !ip.is_unspecified())?;
            (s.port != 0).then(|| (rank(s.preference), (ip, s.port).into()))
        })
        .collect();
    v.sort_by_key(|(r, _)| *r);
    v.into_iter().map(|(_, a)| a).collect()
}

/// `CIPFilter`'s placeholder for `ipfilter.dat` (written with a final
/// newline by `CTextFile::WriteLine`).
const IPFILTER_PLACEHOLDER: &str = concat!(
    "# This file is used by aMule to store ipfilter lists downloaded\n",
    "# through the auto-update functionality. Do not save ipfilter-\n",
    "# ranges here that should not be overwritten by aMule.\n",
    "\n",
);
/// And for `ipfilter_static.dat`.
const IPFILTER_STATIC_PLACEHOLDER: &str = concat!(
    "# This file is used to store ipfilter-ranges that should\n",
    "# not be overwritten by aMule. If you wish to keep a custom\n",
    "# set of ipfilter-ranges that take precedence over ipfilter-\n",
    "# ranges acquired through the auto-update functionality, then\n",
    "# place them in this file. aMule will not change this file.\n",
);

/// `GetLastHTTPDownloadURL(HTTP_IPFilter)`: the URL `ipfilter.dat` was last
/// downloaded from. Only an update from that same URL asks for the list if
/// newer than the file there (`checkDownloadNewer`).
pub const IPFILTER_LAST_URL: &str = "/HTTPDownload/URL_1";

/// The names an IP filter archive's list goes by (`ipfilter_files`).
pub const IPFILTER_MEMBERS: &[&str] = &["ipfilter.dat", "guardian.p2p", "guarding.p2p"];

/// One IP filter list, as `CIPFilterTask::LoadFromFile` reads it: missing
/// or empty is no ranges; a zip, gzip or tar one is unpacked in place
/// first (`UnpackArchive`), and one that is not text then is not read.
fn load_filter_list(
    path: &Path,
    notes: &mut Vec<String>,
    info: &mut Vec<String>,
) -> Option<IpFilterFile> {
    use ed2k_formats::archive::{self, FileType};
    let mut bytes = read_opt(path).filter(|b| !b.is_empty())?;
    let packed = matches!(
        archive::guess(&bytes),
        FileType::Zip | FileType::GZip | FileType::Tar
    );
    match archive::unpack(&bytes, IPFILTER_MEMBERS) {
        Some((plain, FileType::Text)) => {
            if packed {
                // As aMule: the archive is replaced by what it held.
                let _ = std::fs::write(path, &plain);
            }
            bytes = plain;
        }
        _ => {
            notes.push(format!(
                "Failed to load ipfilter.dat file '{}', unknown format encountered.",
                path.display()
            ));
            return None;
        }
    }
    let f = IpFilterFile::parse(&bytes);
    let mut msg = format!(
        "Loaded {} IP-ranges from '{}'.",
        f.range_count(),
        path.display()
    );
    if f.bad_lines() > 0 {
        msg.push_str(&format!(
            " {} malformed lines were discarded.",
            f.bad_lines()
        ));
    }
    info.push(msg);
    Some(f)
}

/// The IP filter of a config directory (`CIPFilter`, `CIPFilterTask`):
/// `ipfilter.dat` then `ipfilter_static.dat`, the later winning where they
/// overlap; missing files are made with aMule's placeholders.
pub fn ip_filter(
    dir: &Path,
    conf: &ConfFile,
    notes: &mut Vec<String>,
    info: &mut Vec<String>,
) -> Arc<AddressFilter> {
    for (name, text) in [
        ("ipfilter.dat", IPFILTER_PLACEHOLDER),
        ("ipfilter_static.dat", IPFILTER_STATIC_PLACEHOLDER),
    ] {
        let p = dir.join(name);
        if !p.exists() {
            if let Err(e) = std::fs::write(&p, text) {
                notes.push(format!("{}: {e}", p.display()));
            } else if name == "ipfilter.dat"
                && conf.get(IPFILTER_LAST_URL).is_some_and(|u| !u.is_empty())
            {
                // `CIPFilter::CIPFilter`: downloaded again in full if the
                // user deleted the file, whatever the placeholder's date.
                if let Err(e) = update_conf(dir, |c| c.set(IPFILTER_LAST_URL, "")) {
                    notes.push(e);
                }
            }
        }
    }
    let int = |key: &str| conf.get(key).and_then(ed2k_formats::amule_conf::parse_long);
    let mut lists: Vec<IpFilterFile> = Vec::new();
    let own = load_filter_list(&dir.join("ipfilter.dat"), notes, info);
    // `IPFilterSystem`: with no ranges of its own, the system-wide list.
    let none_own = own.as_ref().is_none_or(|f| f.range_count() == 0);
    lists.extend(own);
    if none_own && int("/eMule/IPFilterSystem").is_some_and(|v| v != 0) {
        lists.extend(load_filter_list(&system_ip_filter(), notes, info));
    }
    lists.extend(load_filter_list(
        &dir.join("ipfilter_static.dat"),
        notes,
        info,
    ));
    let refs: Vec<&IpFilterFile> = lists.iter().collect();
    let flag = |key: &str| int(key).is_none_or(|v| v != 0);
    let level = int("/eMule/FilterLevel").map_or(DEFAULT_LEVEL, |v| v.clamp(0, 255) as u32);
    Arc::new(AddressFilter::new(
        IpFilter::build(&refs),
        level,
        flag("/ExternalConnect/IpFilterClients"),
        flag("/ExternalConnect/IpFilterServers"),
    ))
}

/// The message filter (`FilterMessages` and the rest), aMule's defaults
/// for what `amule.conf` does not say.
pub fn chat_prefs(conf: &ConfFile) -> remule_core::chat::ChatPrefs {
    let d = remule_core::chat::ChatPrefs::default();
    let flag = |key: &str, default: bool| conf_int(conf, key).map_or(default, |v| v != 0);
    remule_core::chat::ChatPrefs {
        filter: flag("/eMule/FilterMessages", d.filter),
        filter_all: flag("/eMule/FilterAllMessages", d.filter_all),
        filter_words: flag("/eMule/FilterWordMessages", d.filter_words),
        words: conf
            .get("/eMule/MessageFilter")
            .unwrap_or_default()
            .to_owned(),
        friends_only: flag("/eMule/MessagesFromFriendsOnly", d.friends_only),
        valid_sources_only: flag("/eMule/MessageFromValidSourcesOnly", d.valid_sources_only),
        show_in_log: flag("/eMule/ShowMessagesInLog", d.show_in_log),
        advanced_spam: flag("/eMule/AdvancedSpamFilter", d.advanced_spam),
        captchas: flag("/eMule/MessageUseCaptchas", d.captchas),
    }
}

/// `CProxyData`: the proxy outgoing TCP goes through, with
/// `ProxyEnableProxy` on; none when off, or with no host or an unknown
/// type (warned of).
pub fn proxy(conf: &ConfFile) -> Option<remule_net::proxy::Proxy> {
    let int = |k: &str| conf_int(conf, k);
    let text = |k: &str| conf.get(k).unwrap_or_default().to_owned();
    proxy_of(ProxyPrefs {
        enabled: int("/Proxy/ProxyEnableProxy").is_some_and(|v| v != 0),
        kind: int("/Proxy/ProxyType").unwrap_or(0),
        host: text("/Proxy/ProxyName"),
        port: int("/Proxy/ProxyPort").unwrap_or(1080),
        auth: int("/Proxy/ProxyEnablePassword").is_some_and(|v| v != 0),
        user: text("/Proxy/ProxyUser"),
        password: text("/Proxy/ProxyPassword"),
    })
}

/// The proxy preferences, as stored.
#[derive(Debug, Clone, Default)]
pub struct ProxyPrefs {
    pub enabled: bool,
    pub kind: i64,
    pub host: String,
    pub port: i64,
    pub auth: bool,
    pub user: String,
    pub password: String,
}

/// `CProxyData` from its preferences: none when off, or with no host or an
/// unknown type (warned of).
pub fn proxy_of(p: ProxyPrefs) -> Option<remule_net::proxy::Proxy> {
    if !p.enabled {
        return None;
    }
    let host = p.host.trim().to_owned();
    let Some(kind) = remule_net::proxy::ProxyKind::from_code(p.kind) else {
        tracing::warn!("Proxy type {} is not known: no proxy used", p.kind);
        return None;
    };
    if host.is_empty() {
        tracing::warn!("A proxy is enabled but no proxy host is set: no proxy used");
        return None;
    }
    Some(remule_net::proxy::Proxy {
        kind,
        host,
        port: p.port.clamp(0, 65535) as u16,
        auth: p.auth.then_some((p.user, p.password)),
    })
}

/// `FollowSymlinksInShares`, on unless set off.
fn follow_symlinks(conf: &ConfFile) -> bool {
    conf_int(conf, "/eMule/FollowSymlinksInShares").is_none_or(|v| v != 0)
}

/// `GetMinFreeDiskSpace`: the megabytes to keep free, in bytes, when
/// `IsCheckDiskspaceEnabled`; else none.
pub fn min_free_space(check: bool, mb: u64) -> u64 {
    if check {
        mb.saturating_mul(1 << 20)
    } else {
        0
    }
}

/// aMule's `IPFilterURL` default.
pub const DEFAULT_IPFILTER_URL: &str = "https://upd.emule-security.org/ipfilter.zip";

/// `CIPFilter::CIPFilter`: with `IPFilterAutoLoad` on and a URL, the
/// filter is updated from it once loaded.
pub fn ipfilter_auto_update(conf: &ConfFile) -> Option<String> {
    let on = conf
        .get("/eMule/IPFilterAutoLoad")
        .and_then(ed2k_formats::amule_conf::parse_long)
        .is_some_and(|v| v != 0);
    let url = conf
        .get("/eMule/IPFilterURL")
        .unwrap_or(DEFAULT_IPFILTER_URL);
    (on && !url.is_empty()).then(|| url.to_owned())
}

/// The system-wide IP filter (`IPFilterSystem`): `ipfilter.dat` in the
/// shared data folder, `/usr/share/amule` (next to the program on Windows).
pub fn system_ip_filter() -> PathBuf {
    if cfg!(windows) {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("ipfilter.dat")))
            .unwrap_or_else(|| PathBuf::from("ipfilter.dat"))
    } else {
        PathBuf::from("/usr/share/amule/ipfilter.dat")
    }
}

/// `CIPFilter::Reload`: the lists and `amule.conf`'s filter settings read
/// again into `target`, which everything checking addresses shares.
pub fn reload_ip_filter(dir: &Path, target: &AddressFilter) {
    let conf = read_opt(&dir.join("amule.conf"))
        .map(|b| ConfFile::from_bytes(&b))
        .unwrap_or_default();
    let (mut notes, mut info) = (Vec::new(), Vec::new());
    let fresh = ip_filter(dir, &conf, &mut notes, &mut info);
    for line in info {
        tracing::info!("{line}");
    }
    for line in notes {
        tracing::warn!("{line}");
    }
    target.replace((*fresh).clone());
    tracing::info!("IP filter is ready");
}

/// Load `dir` as `amuled` would.
/// `CServerList::Init`: the servers of `server.met` (a `server_met.gz`
/// left by aMule unpacked first) and `staticservers.dat`, in the order
/// they are tried.
pub fn ed2k_servers(dir: &Path, score: bool, notes: &mut Vec<String>) -> Vec<std::net::SocketAddr> {
    crate::bootstrap::unpack_local_server_met(dir, notes);
    let statics = crate::ec_servers::read_static_servers(dir);
    let empty = ServerMet {
        version: 0,
        servers: Vec::new(),
        legacy_counts: false,
    };
    match read_opt(&dir.join("server.met")) {
        Some(b) => match ServerMet::read(&b) {
            Ok(m) => with_statics(&m, &statics, score),
            Err(e) => {
                notes.push(format!("server.met: {e}"));
                with_statics(
                    &ServerMet {
                        servers: e.salvaged,
                        ..empty
                    },
                    &statics,
                    score,
                )
            }
        },
        None => with_statics(&empty, &statics, score),
    }
}

pub fn load(dir: &Path) -> Result<Loaded, String> {
    if !dir.is_dir() {
        return Err(format!("{}: not a directory", dir.display()));
    }
    let mut notes = Vec::new();
    // It holds the EC password verifier: tightened here, not only when
    // written, so a config made before is covered too; its backups are
    // full copies (aMule-org #746).
    if ed2k_formats::amule_conf::restrict_to_owner(&dir.join("amule.conf")) {
        notes.push("Restricted permissions on amule.conf to owner-only.".to_owned());
    }
    for backup in ["amule.conf.bak", "amule.conf.backup"] {
        ed2k_formats::amule_conf::restrict_to_owner(&dir.join(backup));
    }
    let conf = match read_opt(&dir.join("amule.conf")) {
        Some(b) => ConfFile::from_bytes(&b),
        None => {
            notes.push("no amule.conf: aMule's defaults".to_owned());
            ConfFile::new()
        }
    };
    let mut conf = conf;
    migrate_exec_on_completion(dir, &mut conf);
    bump_max_conn_per_five(dir, &mut conf);
    migrate_udp_disable(dir, &mut conf);
    migrate_geoip_source(dir, &mut conf);
    drop_unused_keys(dir, &mut conf);
    let conf = conf;
    let prefs = Preferences::read(&conf);
    let filter_lan = conf
        .get("/eMule/FilterLanIPs")
        .and_then(ed2k_formats::amule_conf::parse_long)
        .is_none_or(|v| v != 0);
    // `UDPEnable` off (`IsUDPDisabled`): no client UDP port, so no UDP
    // reasks and no Kad ("Kad makes no sense without the Client-UDP
    // socket", `StartKad`).
    let udp_disabled = !prefs.udp_enabled;

    // `Scoresystem`, on unless set off.
    let score = conf
        .get("/eMule/Scoresystem")
        .and_then(ed2k_formats::amule_conf::parse_long)
        .is_none_or(|v| v != 0);
    let servers = if prefs.connect_to_ed2k {
        ed2k_servers(dir, score, &mut notes)
    } else {
        Vec::new()
    };
    if prefs.connect_to_ed2k && servers.is_empty() {
        notes.push("no servers in server.met: eD2k off".to_owned());
    }
    let mut info = Vec::new();
    if udp_disabled {
        info.push("Client UDP socket (extended eMule) disabled on preferences".to_owned());
    }
    let mut conf = conf;
    let ec = ec_settings(dir, &mut conf, &prefs, &mut notes, &mut info);
    let ip_filter = ip_filter(dir, &conf, &mut notes, &mut info);
    if prefs.connect_to_kad && udp_disabled {
        notes.push(crate::client::KAD_NEEDS_UDP.to_owned());
    }
    let kad = if prefs.connect_to_kad && !udp_disabled {
        if dir.join("nodes.dat").is_file() {
            Some(KadSettings {
                dir: dir.to_path_buf(),
                nodes: None,
                bootstrap: Vec::new(),
                warmup: crate::client::KAD_WARMUP,
            })
        } else {
            notes.push("no nodes.dat (none could be fetched): Kad off".to_owned());
            None
        }
    } else {
        None
    };

    settle_legacy_shared_dirs(dir);
    let share_exclude = share_exclude(&conf);
    let mut client = ClientConfig {
        temp: conf_path(dir, prefs.temp_dir.as_deref(), "Temp"),
        incoming: conf_path(dir, prefs.incoming_dir.as_deref(), "Incoming"),
        config: dir.to_path_buf(),
        overhead: Default::default(),
        bans: Default::default(),
        reverify_days: conf
            .get("/eMule/SharedFileReverifyDays")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0),
        user_hash: user_hash(dir)?,
        identity: load_identity(&dir.join("cryptkey.dat"))?,
        // `InitalizeCrypting`: at start only.
        sec_ident: conf_int(&conf, "/ExternalConnect/UseSecIdent").is_none_or(|v| v != 0),
        servers,
        // `IsServerCryptLayerTCPRequested`: requested, and supported.
        obfuscate_server: conf_int(&conf, "/Obfuscation/IsClientCryptLayerSupported")
            .is_none_or(|v| v != 0)
            && conf_int(&conf, "/Obfuscation/IsCryptLayerRequested").is_none_or(|v| v != 0),
        obfuscate_given_ports: false,
        autoconnect: prefs.autoconnect,
        reconnect: prefs.reconnect,
        score,
        new_files_paused: conf
            .get("/eMule/AddNewFilesPaused")
            .and_then(ed2k_formats::amule_conf::parse_long)
            .is_some_and(|v| v != 0),
        add_servers_from_client: conf_int(&conf, "/eMule/AddServerListFromClient")
            .is_some_and(|v| v != 0),
        add_servers_from_server: conf
            .get("/eMule/AddServerListFromServer")
            .and_then(ed2k_formats::amule_conf::parse_long)
            .is_some_and(|v| v != 0),
        static_only: conf
            .get("/eMule/AutoConnectStaticOnly")
            .and_then(ed2k_formats::amule_conf::parse_long)
            .is_some_and(|v| v != 0),
        // RemoveDeadServer (on by default), DeadServerRetry (3).
        dead_server_retries: (conf
            .get("/eMule/RemoveDeadServer")
            .and_then(ed2k_formats::amule_conf::parse_long)
            .unwrap_or(1)
            != 0)
            .then(|| {
                conf.get("/eMule/DeadServerRetry")
                    .and_then(ed2k_formats::amule_conf::parse_long)
                    .map_or(3, |n| n.clamp(0, i64::from(u32::MAX)) as u32)
            }),
        kad,
        tcp_port: prefs.tcp_port,
        udp_port: if udp_disabled { 0 } else { prefs.udp_port },
        udp_disabled,
        nick: prefs.nick.clone(),
        max_connections: prefs
            .max_connections
            .map_or(DEFAULT_MAX_CONNECTIONS, usize::from),
        max_download: prefs.max_download,
        max_upload: prefs.max_upload,
        // `SetSlotAllocation` at load: at least 1.
        slot_allocation: conf_int(&conf, "/eMule/SlotAllocation")
            .map_or(10, |n| n.clamp(1, i64::from(u32::MAX)) as u32),
        // aMule keeps it in a byte (`s_iQueueSize`), in hundreds.
        // `GetMaxSourcePerFile`, kept in 16 bits.
        max_sources_per_file: usize::from(
            conf_int(&conf, "/eMule/MaxSourcesPerFile").map_or(300, |n| n as u16),
        ),
        queue_size: usize::from(conf_int(&conf, "/eMule/QueueSizePref").map_or(50, |n| n as u8))
            * 100,
        upload: true,
        share: shared_dirs(dir, follow_symlinks(&conf), &share_exclude),
        share_exclude: share_exclude.clone(),
        new_auto_down: conf_int(&conf, "/eMule/DAPPref").is_none_or(|v| v != 0),
        alloc_full: conf_int(&conf, "/eMule/AllocateFullFile").is_some_and(|v| v != 0),
        sparse: conf_int(&conf, "/eMule/CreateSparseFiles").is_none_or(|v| v != 0),
        online_sig: conf_int(&conf, "/eMule/OnlineSignature").is_some_and(|v| v != 0),
        online_sig_dir: conf
            .get("/eMule/OSDirectory")
            .filter(|d| !d.is_empty())
            .map_or_else(|| dir.to_owned(), PathBuf::from),
        online_sig_every: Duration::from_secs(
            conf_int(&conf, "/eMule/OnlineSignatureUpdate").map_or(5, |s| s.max(0) as u64),
        ),
        min_free_space: min_free_space(
            conf_int(&conf, "/eMule/CheckDiskspace").is_none_or(|v| v != 0),
            conf_int(&conf, "/eMule/MinFreeDiskSpace").map_or(500, |m| m.max(0) as u64),
        ),
        kad_max_searches: crate::client::kad_max_searches(
            conf_int(&conf, "/eMule/KadMaxSourceSearches").map_or(30, |n| n.max(0) as u64),
        ),
        max_served_buddies: conf_int(&conf, "/eMule/KadMaxServedBuddies")
            .map_or(8, |n| n.clamp(4, 16) as usize),
        kad_reask: crate::client::kad_reask(
            conf_int(&conf, "/eMule/KadSourceReaskMinutes").map_or(30, |m| m.max(0) as u64),
        ),
        // In minutes.
        server_keepalive: Duration::from_secs(
            60 * conf_int(&conf, "/eMule/ServerKeepAliveTimeout").map_or(0, |m| m.max(0) as u64),
        ),
        src_seeds: conf_int(&conf, "/ExternalConnect/UseSrcSeeds").is_some_and(|v| v != 0),
        endgame: conf_int(&conf, "/eMule/Endgame").is_none_or(|v| v != 0),
        see_shares: conf_int(&conf, "/eMule/SeeShare").map_or(2, |v| v.clamp(0, 2) as u8),
        chat: chat_prefs(&conf),
        verbose: conf_log_level(&conf) == 0,
        log_level: conf_log_level(&conf),
        verbose_logfile: conf_int(&conf, "/eMule/VerboseDebugLogfile").is_some_and(|v| v != 0),
        // `AdvertiseIPv6Mode`; the old `AdvertiseIPv6=1` alone is Always.
        advertise_ipv6: match conf_int(&conf, "/eMule/AdvertiseIPv6Mode") {
            Some(v @ 0..=2) => v as u8,
            Some(_) => 0,
            None => u8::from(conf_int(&conf, "/eMule/AdvertiseIPv6").is_some_and(|v| v != 0)),
        },
        natt_utp_first: conf_int(&conf, "/eMule/NatTPreferredTransport") == Some(1),
        // `/Debug/Cat_<name>`, each off unless set on.
        debug_categories: crate::applog::CATEGORIES
            .iter()
            .filter(|c| conf_int(&conf, &format!("/Debug/Cat_{c}")).is_some_and(|v| v != 0))
            .map(|c| c.to_string())
            .collect(),
        user_events: crate::user_events::UserEvents::from_conf(&conf),
        test_ips: Default::default(),
        egress: {
            let bind = conf.get("/eMule/Address").unwrap_or_default();
            let (e, warning) = remule_net::Egress::from_conf(bind);
            // `P2PBindAddress`: an address that cannot be bound, an IPv6 one
            // included, falls back to every IPv4 address, IPv6 off.
            let unbound = warning.is_some();
            if let Some(w) = warning {
                tracing::warn!("{w}");
            }
            let mut e = e
                .with_interface(conf.get("/eMule/NetworkInterface").unwrap_or_default())
                .with_proxy(proxy(&conf));
            // `AddressFamilies` 1 (the default): dual-stack; an IPv4 address
            // set keeps us on IPv4 whatever it says.
            e.dual_stack =
                conf_int(&conf, "/eMule/AddressFamilies").is_none_or(|v| v == 1) && !unbound;
            if e.dual_stack && e.address.is_some() {
                tracing::info!(
                    "IPv6 is off: \"Bind local address to IP\" is set to {}. Clear it, or use \
                     \"Bind to network interface\" instead, to use IPv6.",
                    bind.trim()
                );
            }
            e
        },
        obfuscation: remule_core::obfuscation::Obfuscation {
            supported: conf_int(&conf, "/Obfuscation/IsClientCryptLayerSupported")
                .is_none_or(|v| v != 0),
            requested: conf_int(&conf, "/Obfuscation/IsCryptLayerRequested").is_none_or(|v| v != 0),
            required: conf_int(&conf, "/Obfuscation/IsClientCryptLayerRequired")
                .is_some_and(|v| v != 0),
        },
        safe_connect: conf_int(&conf, "/eMule/SafeServerConnect").is_some_and(|v| v != 0),
        smart_id: crate::server_conn::SmartId {
            on: conf_int(&conf, "/eMule/SmartIdCheck").is_none_or(|v| v != 0),
            state: conf_int(&conf, "/eMule/SmartIdState").map_or(0, |v| v.clamp(0, 3) as u8),
        },
        kad_strict_aich: conf_int(&conf, "/eMule/KadStrictAichPublishers").is_some_and(|v| v != 0),
        kad_node_protection: conf_int(&conf, "/eMule/KadNodeProtection").is_none_or(|v| v != 0),
        kad_buddy_pointer: conf_int(&conf, "/eMule/KadBuddyPointer").is_none_or(|v| v != 0),
        remember_searches: conf_int(&conf, "/eMule/SearchHistoryEnabled").is_none_or(|v| v != 0),
        sleep_mode: crate::power::SleepMode::load(&conf),
        kad_udp_key: kad_udp_key(dir, &conf),
        drop_slow_sources: conf_int(&conf, "/eMule/DropSlowSources").is_some_and(|v| v != 0),
        helpers: crate::helpers::HelperSettings::load(&conf),
        crypt_padding: crypt_padding(&conf),
        accelerated_publication: conf_int(&conf, "/eMule/ED2KAcceleratedPublication")
            .is_none_or(|v| v != 0),
        kad_protocol10: conf_int(&conf, "/eMule/KadProtocol10").is_none_or(|v| v != 0),
        share_hidden: conf_int(&conf, "/eMule/ShareHiddenFiles").is_some_and(|v| v != 0),
        auto_rescan: conf_int(&conf, "/eMule/AutoRescanSharedDirs").is_none_or(|v| v != 0),
        media_metadata: conf_int(&conf, "/MediaMetadata/Enabled").is_none_or(|v| v != 0),
        // `KAD_SOURCE_PUBLISH_SLOTS.Clamp`: 3 to 32; keywords 2 to 32.
        kad_max_publishes: {
            use remule_core::publish::{KEYWORD_SLOTS, SOURCE_SLOTS};
            let get = |k: &str, (min, def, max): (usize, usize, usize)| {
                conf_int(&conf, k).map_or(def, |v| (v.max(0) as usize).clamp(min, max))
            };
            (
                get("/eMule/KadMaxSourcePublishes", SOURCE_SLOTS),
                get("/eMule/KadMaxKeywordPublishes", KEYWORD_SLOTS),
            )
        },
        follow_symlinks: follow_symlinks(&conf),
        ipfilter_auto_update: ipfilter_auto_update(&conf),
        new_auto_up: conf_int(&conf, "/eMule/UAPPref").is_none_or(|v| v != 0),
        // Not assumed: a HighID login or Kad's firewall check tell as it runs.
        reachable: false,
        allow_lan: !filter_lan,
        reask: Duration::from_secs(
            60 * conf
                .get("/eMule/SourceReaskMinutes")
                .and_then(ed2k_formats::amule_conf::parse_long)
                .map_or(15, |m| m.clamp(15, 60)) as u64,
        ),
        ip_filter: Some(ip_filter),
        stop_when_done: false,
        status_every: Duration::from_secs(60),
        ec,
    };
    if let Some(e) = client.ec.as_mut() {
        e.prefs = crate::prefs::PrefStore::load(
            dir,
            &conf,
            &crate::prefs::Runtime {
                user_hash: client.user_hash.0,
                incoming: client.incoming.display().to_string(),
                temp: client.temp.display().to_string(),
                shared: client
                    .share
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect(),
                max_connections: client.max_connections.min(usize::from(u16::MAX)) as u16,
                listening: (client.tcp_port, client.udp_port),
            },
        );
    }
    Ok(Loaded {
        client,
        prefs,
        notes,
        info,
    })
}

/// `amule.conf` read again, changed by `f` and written back: for what the
/// daemon itself changes while it runs.
/// aMule 2.x's `ExecOnCompletion` and `ExecOnCompletionCommand`, taken as
/// the download-completed event's core switch and command where those are
/// not set (`CPreferences::LoadAllItems` assigns them as their defaults),
/// then removed, here and in `amule.conf`.
pub fn migrate_exec_on_completion(dir: &Path, conf: &mut ConfFile) {
    let on = conf.get("/eMule/ExecOnCompletion").map(str::to_owned);
    let cmd = conf
        .get("/eMule/ExecOnCompletionCommand")
        .map(str::to_owned);
    if on.is_none() && cmd.is_none() {
        return;
    }
    let edit = |c: &mut ConfFile| {
        if let Some(v) = &on {
            let key = "/UserEvents/DownloadCompleted/CoreEnabled";
            if c.get(key).is_none() {
                let set = ed2k_formats::amule_conf::parse_long(v).is_some_and(|n| n != 0);
                c.set(key, if set { "1" } else { "0" });
            }
            c.remove("/eMule/ExecOnCompletion");
        }
        if let Some(v) = &cmd {
            let key = "/UserEvents/DownloadCompleted/CoreCommand";
            if c.get(key).is_none() {
                c.set(key, v);
            }
            c.remove("/eMule/ExecOnCompletionCommand");
        }
    };
    edit(conf);
    if let Err(e) = update_conf(dir, edit) {
        tracing::warn!("{e}");
    }
}

/// `CryptoPaddingLenght` as aMule loads it: 254 by default, kept in a byte,
/// and past 254 a random length below it.
fn crypt_padding(conf: &ConfFile) -> u8 {
    match conf_int(conf, "/Obfuscation/CryptoPaddingLenght") {
        None => remule_net::conn::DEFAULT_MAX_PADDING,
        Some(v) => {
            let v = v as u8;
            if v > 254 {
                rand::random::<u8>() % 254
            } else {
                v
            }
        }
    }
}

/// Keys aMule no longer uses and removes at load (#1596).
pub const UNUSED_KEYS: [&str; 3] = [
    "/eMule/DateTimeFormat",
    "/eMule/ShowAllNotCats",
    "/eMule/SplitterbarPosition",
];

/// `DeleteEntry` of each of [`UNUSED_KEYS`] found, saved when any was.
pub fn drop_unused_keys(dir: &Path, conf: &mut ConfFile) {
    if !UNUSED_KEYS.iter().any(|k| conf.get(k).is_some()) {
        return;
    }
    let edit = |c: &mut ConfFile| {
        for k in UNUSED_KEYS {
            c.remove(k);
        }
    };
    edit(conf);
    if let Err(e) = update_conf(dir, edit) {
        tracing::warn!("{e}");
    }
}

/// `IsLegacyGeoIPDatUrl`: a URL of a libGeoIP `.dat` (aMule 2.3's default
/// `GeoLiteCountryUpdateUrl` was `.../GeoIP.dat.gz`), through any `.gz`,
/// `.bz2`, `.zip` or `.tar` wrapper, its query and fragment left out: a
/// file the MaxMindDB reader can never read.
pub fn is_legacy_geoip_dat_url(url: &str) -> bool {
    let mut path = url
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    while let Some(p) = [".gz", ".bz2", ".zip", ".tar"]
        .iter()
        .find_map(|w| path.strip_suffix(w))
    {
        path = p.to_owned();
    }
    path.ends_with(".dat")
}

/// `LoadPreferences`' GeoIP steps: aMule 2.x's single
/// `GeoLiteCountryUpdateUrl` becomes the Custom source's URL, once, when
/// the source was never chosen; and a Custom source whose URL names a
/// legacy `.dat` goes back to DB-IP, its provenance cleared, so country
/// flags are not off for good (aMule-org #1085).
pub fn migrate_geoip_source(dir: &Path, conf: &mut ConfFile) {
    let get = |c: &ConfFile, k: &str| c.get(k).unwrap_or_default().to_owned();
    let mut source = conf.get("/eMule/GeoIPSource").unwrap_or("dbip").to_owned();
    let mut custom = get(conf, "/eMule/GeoIPCustomUrl");
    let legacy = get(conf, "/eMule/GeoLiteCountryUpdateUrl");
    let mut changes: Vec<(&str, String)> = Vec::new();
    if !legacy.is_empty() && source == "dbip" && custom.is_empty() {
        custom = legacy;
        source = "custom".into();
        changes.push(("/eMule/GeoIPCustomUrl", custom.clone()));
        changes.push(("/eMule/GeoIPSource", source.clone()));
        changes.push(("/eMule/GeoLiteCountryUpdateUrl", String::new()));
    }
    if source == "custom" && is_legacy_geoip_dat_url(&custom) {
        changes.push(("/eMule/GeoIPCustomUrl", String::new()));
        changes.push(("/eMule/GeoIPSource", "dbip".into()));
        changes.push(("/eMule/GeoIPLoadedSource", String::new()));
    }
    if changes.is_empty() {
        return;
    }
    let edit = |c: &mut ConfFile| {
        for (k, v) in &changes {
            c.set(k, v);
        }
    };
    edit(conf);
    if let Err(e) = update_conf(dir, edit) {
        tracing::warn!("{e}");
    }
}

/// "Preserve old value of UDPDisable": an older profile's
/// `/eMule/UDPDisable` becomes `UDPEnable`'s opposite, and is removed.
pub fn migrate_udp_disable(dir: &Path, conf: &mut ConfFile) {
    let Some(v) = conf.get("/eMule/UDPDisable").map(str::to_owned) else {
        return;
    };
    let disabled = ed2k_formats::amule_conf::parse_long(&v).is_some_and(|n| n != 0);
    let edit = |c: &mut ConfFile| {
        c.set("/eMule/UDPEnable", if disabled { "0" } else { "1" });
        c.remove("/eMule/UDPDisable");
    };
    edit(conf);
    if let Err(e) = update_conf(dir, edit) {
        tracing::warn!("{e}");
    }
}

/// The one-time bump of `MaxConnectionsPerFiveSeconds`' default from 20 to
/// 50: a profile without `MaxConPerFiveDefaultBumped` that still holds 20
/// gets 50, and the marker, so a 20 the user sets later stays.
pub fn bump_max_conn_per_five(dir: &Path, conf: &mut ConfFile) {
    if conf.get("/eMule/MaxConPerFiveDefaultBumped").is_some() {
        return;
    }
    let bump = conf_int(conf, "/eMule/MaxConnectionsPerFiveSeconds") == Some(20);
    let edit = |c: &mut ConfFile| {
        if bump {
            c.set("/eMule/MaxConnectionsPerFiveSeconds", "50");
        }
        c.set("/eMule/MaxConPerFiveDefaultBumped", "1");
    };
    edit(conf);
    if let Err(e) = update_conf(dir, edit) {
        tracing::warn!("{e}");
    }
}

/// `CryptoKadUDPKey`: as stored, or (aMule's default, `GetRandomUint32`)
/// made now and saved, so it stays the same from one start to the next.
pub fn kad_udp_key(dir: &Path, conf: &ConfFile) -> u32 {
    if let Some(k) = conf_int(conf, "/Obfuscation/CryptoKadUDPKey") {
        return k as u32;
    }
    let k: u32 = rand::random();
    if let Err(e) = update_conf(dir, |c| {
        c.set("/Obfuscation/CryptoKadUDPKey", &k.to_string())
    }) {
        tracing::warn!("{e}");
    }
    k
}

pub fn update_conf(dir: &Path, f: impl FnOnce(&mut ConfFile)) -> Result<(), String> {
    let mut conf = match std::fs::read(dir.join("amule.conf")) {
        Ok(b) => ConfFile::from_bytes(&b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfFile::new(),
        Err(e) => return Err(format!("{}: {e}", dir.join("amule.conf").display())),
    };
    f(&mut conf);
    save_conf(dir, &conf)
}

/// `amule.conf` written back, through a temporary file as wxFileConfig does.
fn save_conf(dir: &Path, conf: &ConfFile) -> Result<(), String> {
    let path = dir.join("amule.conf");
    let tmp = dir.join("amule.conf.tmp");
    std::fs::write(&tmp, conf.to_bytes())
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // A fresh install's first save: owner-only from the start.
    ed2k_formats::amule_conf::restrict_to_owner(&path);
    Ok(())
}

/// What `ECSRP::LoadCredential` makes of the two EC password keys: the
/// verifier (`None`: no EC password), or why external connections are off.
/// A legacy `ECPassword` digest becomes a verifier with a fresh salt,
/// written to `amule.conf`, and the legacy key is removed; a verifier left
/// behind by a downgrade that changed the password is replaced the same way.
pub fn ec_credential(
    dir: &Path,
    conf: &mut ConfFile,
    notes: &mut Vec<String>,
) -> Result<Option<Verifier>, String> {
    let legacy = conf
        .get(keys::EC_PASSWORD_LEGACY)
        .unwrap_or_default()
        .to_owned();
    if !legacy.is_empty() && !is_password_digest(&legacy) {
        return Err(concat!(
            "ECPassword contains an invalid or empty-password digest. ",
            "Run remuled --set-ec-pass-stdin to set a new EC password."
        )
        .into());
    }
    let has_legacy = conf.get(keys::EC_PASSWORD_LEGACY).is_some();
    // Remove the legacy key (Cleanup), saying so if that cannot be saved.
    let cleanup = |conf: &mut ConfFile, notes: &mut Vec<String>| {
        if conf.remove(keys::EC_PASSWORD_LEGACY) && save_conf(dir, conf).is_err() {
            notes.push(
                "Could not remove legacy ECPassword; cleanup will be retried on restart.".into(),
            );
        }
    };
    // A new verifier for the legacy digest (Migrate).
    let migrate = |conf: &mut ConfFile, notes: &mut Vec<String>| -> Result<Verifier, String> {
        let v = Verifier::create_random(&legacy).map_err(|_| {
            "Could not generate ECPasswordVerifier; external connections are disabled.".to_owned()
        })?;
        conf.set(keys::EC_PASSWORD_VERIFIER, &v.encode());
        if save_conf(dir, conf).is_ok() {
            cleanup(conf, notes);
        } else {
            notes.push(
                concat!(
                    "Could not persist ECPasswordVerifier; using the legacy ECPassword in ",
                    "memory for this run. Migration will be retried on restart."
                )
                .into(),
            );
        }
        Ok(v)
    };
    let Some(stored) = conf.get(keys::EC_PASSWORD_VERIFIER).map(str::to_owned) else {
        return if legacy.is_empty() {
            Ok(None)
        } else {
            migrate(conf, notes).map(Some)
        };
    };
    let verifier = if stored.is_empty() {
        None
    } else {
        Some(Verifier::decode(&stored).map_err(|_| {
            "Invalid or unsupported ECPasswordVerifier; refusing external connections.".to_owned()
        })?)
    };
    if has_legacy {
        // A downgraded core recreates an empty key on any save; only a
        // non-empty digest can carry a newer password.
        let matches = match &verifier {
            _ if legacy.is_empty() => true,
            Some(v) => v.matches(&legacy),
            None => false,
        };
        if !matches {
            let v = migrate(conf, notes)?;
            notes.push(
                concat!(
                    "Migrating a changed legacy ECPassword after downgrade; ",
                    "the previous verifier no longer authenticates this run."
                )
                .into(),
            );
            return Ok(Some(v));
        }
    }
    cleanup(conf, notes);
    Ok(verifier)
}

/// `[ExternalConnect]`: `None` when external connections are off, with the
/// reason noted as aMule logs it.
fn ec_settings(
    dir: &Path,
    conf: &mut ConfFile,
    prefs: &Preferences,
    notes: &mut Vec<String>,
    info: &mut Vec<String>,
) -> Option<EcSettings> {
    // The credential is loaded (and migrated) with the preferences, whether
    // or not external connections are on.
    let credential = ec_credential(dir, conf, notes);
    if !prefs.accept_external_connections {
        info.push("External connections disabled in config file".into());
        return None;
    }
    let verifier = match credential {
        Ok(Some(v)) => v,
        Ok(None) => {
            notes.push("External connections disabled due to empty password!".into());
            return None;
        }
        Err(e) => {
            notes.push(e);
            return None;
        }
    };
    let ip = if prefs.ec_address.is_empty() {
        Ipv4Addr::UNSPECIFIED
    } else {
        let found = prefs.ec_address.parse().ok().or_else(|| {
            (prefs.ec_address.as_str(), 0)
                .to_socket_addrs()
                .ok()?
                .find_map(|a| match a {
                    SocketAddr::V4(v4) => Some(*v4.ip()),
                    SocketAddr::V6(_) => None,
                })
        });
        found.unwrap_or_else(|| {
            notes.push(format!(
                "External connection: could not bind to '{}', listening on 127.0.0.1 only.",
                prefs.ec_address
            ));
            Ipv4Addr::LOCALHOST
        })
    };
    let limit = |key: &str, default: u64| {
        conf.get(key)
            .and_then(ed2k_formats::amule_conf::parse_long)
            .map_or(default, |v| u64::from(v as u32))
    };
    Some(EcSettings {
        addr: SocketAddrV4::new(ip, prefs.ec_port as u16),
        only_uploading_clients: conf
            .get("/ExternalConnect/TransmitOnlyUploadingClients")
            .and_then(ed2k_formats::amule_conf::parse_long)
            .is_some_and(|v| v != 0),
        interface: conf
            .get("/ExternalConnect/ECNetworkInterface")
            .map(str::trim)
            .filter(|i| !i.is_empty())
            .map(str::to_owned),
        credentials: Credentials::new(Some(verifier)),
        limits: Limits {
            window_seconds: limit("/ExternalConnect/AuthFailureWindowSeconds", 60),
            threshold: limit("/ExternalConnect/AuthFailureThreshold", 10) as usize,
            lockout_seconds: limit("/ExternalConnect/AuthLockoutSeconds", 300),
        },
        ed2k: prefs.connect_to_ed2k,
        kad: prefs.connect_to_kad,
        // Read with the client, which supplies what amule.conf does not.
        prefs: Default::default(),
    })
}

/// `/eMule/LogLevel` by name (`debug`, `info`, `warn`, `error`; INFO when
/// unknown); without it, `VerboseDebug=1` is DEBUG (aMule-org #2819).
pub fn conf_log_level(conf: &ConfFile) -> u8 {
    match conf
        .get("/eMule/LogLevel")
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("debug") => 0,
        Some("warn") => 2,
        Some("error") => 3,
        Some(_) => 1,
        None if conf_int(conf, "/eMule/VerboseDebug").is_some_and(|v| v != 0) => 0,
        None => 1,
    }
}
