// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule download`: download files from ed2k links, finding sources on
//! eD2k servers and Kad, and resume the downloads in the temp directory,
//! including aMule's. The client itself is [`remuled::client`].
//!
//! The temp directory holds `NNN.part` / `NNN.part.met` pairs in aMule's
//! format: point it at aMule's `Temp` directory (with aMule closed) and
//! remule carries on aMule's downloads; aMule resumes remule's the same way.
//!
//! With `REMULE_TRACE` set, every peer packet's protocol, opcode and size
//! is printed to stderr.

use std::net::{SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed2k_types::Md4Hash;
use remule_core::PartFile;
use remuled::client::{self, existing_downloads, human, ClientConfig, KadSettings};

use remule_core::link;

/// What `remule download` was asked.
#[derive(Debug, Clone)]
pub struct DownloadArgs {
    pub links: Vec<String>,
    pub temp: PathBuf,
    pub incoming: PathBuf,
    pub servers: Vec<SocketAddr>,
    pub obfuscate_server: bool,
    /// Find sources on Kad, keeping its state here.
    pub kad: Option<PathBuf>,
    pub kad_nodes: Option<PathBuf>,
    /// Kad nodes to bootstrap from as well.
    pub kad_bootstrap: Vec<std::net::SocketAddrV4>,
    /// Seconds after Kad connects before the first source searches.
    pub kad_warmup: u64,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub nick: String,
    /// Seconds to run (0: until every file is done).
    pub duration: u64,
    pub status_every: u64,
    pub max_connections: usize,
    /// KiB/s, 0 for no limit.
    pub max_download: u32,
    pub max_upload: u32,
    /// Directories to share; finished downloads are shared too.
    pub share: Vec<PathBuf>,
    /// Where known.met, known2_64.met and clients.met are kept.
    pub config: PathBuf,
    /// Others can connect to our TCP port: publish sources on Kad.
    pub reachable: bool,
    /// Take sources on LAN and loopback addresses (aMule's FilterLanIPs off).
    pub allow_lan: bool,
    /// NAT-T dials try uTP first.
    pub natt_utp_first: bool,
    /// Debug lines logged too.
    pub debug_log: bool,
    /// Seconds before asking a source again.
    pub reask: u64,
    /// Let everybody see our shared files (`SeeShare` everybody), else nobody.
    pub show_shares: bool,
    /// Connect through this proxy (`CProxyData`).
    pub proxy: Option<Box<remule_net::proxy::Proxy>>,
}

/// Our user hash, kept in the temp directory so peers recognise us.
fn user_hash(temp: &Path) -> Md4Hash {
    let path = temp.join("remule.userhash");
    if let Some(h) = std::fs::read(&path)
        .ok()
        .and_then(|b| Md4Hash::from_slice(&b))
    {
        return h;
    }
    let h = ed2k_server::packets::new_user_hash(&mut rand::thread_rng());
    let _ = std::fs::write(&path, h.0);
    h
}

/// Ctrl-C, or the time limit.
async fn stopped(duration: u64) {
    let limit = async {
        if duration > 0 {
            tokio::time::sleep(Duration::from_secs(duration)).await;
            println!("time is up: saving");
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => println!("interrupted: saving"),
        _ = limit => {}
    }
}

/// `muleLock` taken on `config` as remuled takes it (made first if
/// missing); refused when a daemon holds it.
pub fn take_lock(
    config: &std::path::Path,
) -> Result<Option<remuled::instance_lock::InstanceLock>, String> {
    use remuled::instance_lock::{acquire, Taken};
    std::fs::create_dir_all(config).map_err(|e| format!("{}: {e}", config.display()))?;
    match acquire(config, "remule") {
        Taken::Acquired(l) => Ok(Some(l)),
        Taken::Held { pid, kind } => Err(format!(
            "{} is in use by {}{}",
            config.display(),
            if kind.is_empty() {
                "another program"
            } else {
                &kind
            },
            pid.map_or(String::new(), |p| format!(" (pid {p})"))
        )),
        Taken::Error(e) => {
            eprintln!("Could not access lock file ({e}); going on without it.");
            Ok(None)
        }
    }
}

/// `ExpandPassedCollection`: each `.emulecollection` among `links` (a
/// path, or a `file://` URL of one) stands for the links in it; one that
/// is missing or holds none is told and left out.
pub fn expand_collections(links: &[String]) -> Vec<String> {
    use ed2k_formats::collection;
    let mut out = Vec::new();
    for l in links {
        let path = l.strip_prefix("file://").unwrap_or(l);
        if !collection::is_collection_path(path) {
            out.push(l.clone());
            continue;
        }
        let path = Path::new(path);
        if !path.exists() {
            eprintln!("Collection file not found: {}", path.display());
            continue;
        }
        match collection::open(path) {
            Some(found) => {
                println!("{}: {} links", path.display(), found.len());
                out.extend(found);
            }
            None => eprintln!("Invalid or empty collection file: {}", path.display()),
        }
    }
    out
}

/// Run.
pub async fn run(a: DownloadArgs) -> Result<(), String> {
    for d in [&a.temp, &a.incoming] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    // The daemons' instance lock on the config directory: a remuled (or an
    // aMule) running on it is not raced for known.met and the rest.
    let _lock = take_lock(&a.config)?;
    let mut files = existing_downloads(&a.temp)?;
    for f in &files {
        println!(
            "resuming {} ({} of {}, {})",
            f.name(),
            human(f.completed()),
            human(f.size()),
            f.met_path().display()
        );
    }
    let mut link_sources: Vec<(Md4Hash, SocketAddrV4)> = Vec::new();
    for l in &expand_collections(&a.links) {
        let l = link::parse(l)?;
        link_sources.extend(l.sources.iter().map(|s| (l.hash, *s)));
        if files.iter().any(|f| f.hash() == l.hash) {
            continue;
        }
        let mut f = PartFile::create(&a.temp, &l.name, l.hash, l.size)
            .map_err(|e| format!("{}: {e}", l.name))?;
        if let Some(root) = l.aich {
            f.set_aich_root(root);
        }
        println!(
            "new download {} ({}, {})",
            l.name,
            human(l.size),
            f.met_path().display()
        );
        files.push(f);
    }
    let sharing = !a.share.is_empty();
    if files.is_empty() && !sharing {
        return Err(
            "nothing to do: give ed2k links, a temp directory with downloads, or --share".into(),
        );
    }
    if !files.is_empty() && a.servers.is_empty() && a.kad.is_none() && link_sources.is_empty() {
        return Err("no way to find sources: give --server, --kad or links with sources".into());
    }
    let c = ClientConfig {
        temp: a.temp.clone(),
        incoming: a.incoming.clone(),
        config: a.config.clone(),
        overhead: Default::default(),
        bans: Default::default(),
        reverify_days: 0,
        user_hash: user_hash(&a.temp),
        identity: client::load_identity(&a.temp.join("cryptkey.dat"))?,
        sec_ident: true,
        servers: a.servers.clone(),
        obfuscate_server: a.obfuscate_server,
        obfuscate_given_ports: a.obfuscate_server,
        autoconnect: true,
        reconnect: true,
        static_only: false,
        score: true,
        add_servers_from_server: false,
        add_servers_from_client: false,
        new_files_paused: false,
        new_auto_down: true,
        alloc_full: false,
        sparse: true,
        min_free_space: 0,
        online_sig: false,
        online_sig_dir: PathBuf::new(),
        online_sig_every: Duration::from_secs(5),
        dead_server_retries: None,
        kad: a.kad.clone().map(|dir| KadSettings {
            dir,
            nodes: a.kad_nodes.clone(),
            bootstrap: a.kad_bootstrap.clone(),
            warmup: a.kad_warmup,
        }),
        tcp_port: a.tcp_port,
        udp_port: a.udp_port,
        udp_disabled: false,
        nick: a.nick.clone(),
        max_connections: a.max_connections,
        max_download: a.max_download,
        max_upload: a.max_upload,
        slot_allocation: 10,
        queue_size: 5000,
        max_sources_per_file: 300,
        upload: sharing,
        share: a.share.clone(),
        share_hidden: false,
        auto_rescan: false,
        media_metadata: false,
        kad_max_publishes: (12, 8),
        follow_symlinks: true,
        ipfilter_auto_update: None,
        share_exclude: Default::default(),
        kad_strict_aich: false,
        kad_node_protection: true,
        kad_buddy_pointer: true,
        accelerated_publication: false,
        remember_searches: false,
        sleep_mode: Default::default(),
        helpers: Default::default(),
        crypt_padding: remule_net::conn::DEFAULT_MAX_PADDING,
        kad_udp_key: rand::random(),
        drop_slow_sources: false,
        kad_protocol10: true,
        src_seeds: false,
        endgame: true,
        see_shares: if a.show_shares { 0 } else { 2 },
        chat: Default::default(),
        verbose: a.debug_log,
        log_level: if a.debug_log { 0 } else { 1 },
        verbose_logfile: false,
        advertise_ipv6: 0,
        natt_utp_first: a.natt_utp_first,
        debug_categories: Vec::new(),
        user_events: Default::default(),
        test_ips: Default::default(),
        egress: remule_net::Egress::default().with_proxy(a.proxy.as_deref().cloned()),
        obfuscation: Default::default(),
        safe_connect: false,
        smart_id: Default::default(),
        server_keepalive: Duration::ZERO,
        kad_reask: Duration::from_secs(30 * 60),
        kad_max_searches: 30,
        max_served_buddies: 8,
        new_auto_up: true,
        reachable: a.reachable,
        allow_lan: a.allow_lan,
        reask: Duration::from_secs(a.reask.max(1)),
        ip_filter: None,
        stop_when_done: true,
        status_every: Duration::from_secs(a.status_every.max(1)),
        ec: None,
    };
    client::run(c, files, link_sources, stopped(a.duration)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A collection given stands for its links; links pass as they are; a
    /// missing or empty one is left out.
    #[test]
    fn collections_given_stand_for_their_links() {
        let dir = std::env::temp_dir().join(format!("remule-coll-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = format!("ed2k://|file|one.iso|1000|{}|/", "ab".repeat(16));
        let b = format!("ed2k://|file|two.iso|2000|{}|/", "cd".repeat(16));
        let coll = dir.join("set.emulecollection");
        std::fs::write(
            &coll,
            ed2k_formats::collection::write_text(&[a.clone(), b.clone()]),
        )
        .unwrap();
        let empty = dir.join("empty.emulecollection");
        std::fs::write(&empty, "nothing\n").unwrap();
        let given = [
            "ed2k://|server|1.2.3.4|4661|/".to_owned(),
            format!("file://{}", coll.display()),
            empty.display().to_string(),
            dir.join("gone.emulecollection").display().to_string(),
        ];
        assert_eq!(
            expand_collections(&given),
            ["ed2k://|server|1.2.3.4|4661|/".to_owned(), a, b]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
