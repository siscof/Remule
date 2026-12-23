// SPDX-License-Identifier: GPL-2.0-or-later
//! Starting a Kad node from the files aMule keeps for it (`nodes.dat`,
//! `preferencesKad.dat`, the index files), and saving them again.

use std::net::SocketAddrV4;
use std::path::PathBuf;

use ed2k_formats::nodes_dat::NodesDat;
use ed2k_kad::driver::{self, KadHandle};
use ed2k_kad::node::{Config, Wire, WireForm};
use ed2k_kad::prefs::{self, KadPrefs};
use ed2k_kad::Kad;
use ed2k_types::kad::v2::Opcode;
use ed2k_types::{Md4Hash, UInt128};
use rand::Rng;
use tracing::info;

/// Whether `REMULE_TRACE` asks for every datagram.
pub fn trace_from_env() -> bool {
    std::env::var_os("REMULE_TRACE").is_some()
}

/// A traced datagram as one line: direction, peer, opcode and how it was
/// obfuscated, e.g. `kad <- 10.0.0.2:4672 HelloRes obfuscated (Kad ID), receiver key valid`.
pub fn wire_line(w: &Wire) -> String {
    let op = Opcode::try_from(w.opcode)
        .map(|o| format!("{o:?}"))
        .unwrap_or_else(|_| format!("{:#04x}", w.opcode));
    let form = match w.form {
        WireForm::Plain => "plain",
        WireForm::KadId => "obfuscated (Kad ID)",
        WireForm::KadVerifyKey => "obfuscated (verify key)",
        WireForm::Ed2k => "obfuscated (user hash)",
    };
    format!(
        "kad {} {} {op} {form}{}",
        if w.incoming { "<-" } else { "->" },
        w.peer,
        if w.receiver_key_valid {
            ", receiver key valid"
        } else {
            ""
        }
    )
}

/// The index files in the state directory.
pub const INDEX_FILES: [&str; 3] = ["load_index.dat", "key_index.dat", "src_index.dat"];

fn load_or_make_prefs(dir: &std::path::Path) -> KadPrefs {
    let path = dir.join(prefs::FILE_NAME);
    if let Some(p) = std::fs::read(&path).ok().and_then(|b| KadPrefs::read(&b)) {
        return p;
    }
    KadPrefs {
        public_ip: 0,
        kad_id: UInt128::new(rand::thread_rng().gen()),
    }
}

/// A running Kad node and where its state is kept.
pub struct KadNode {
    pub handle: KadHandle,
    pub prefs: KadPrefs,
    /// Where its state is kept.
    pub dir: PathBuf,
}

/// How to start a Kad node.
#[derive(Debug, Clone)]
pub struct KadStart {
    /// Where nodes.dat, preferencesKad.dat and the index files are kept.
    pub dir: PathBuf,
    /// The nodes.dat to start from (default: DIR/nodes.dat).
    pub nodes: Option<PathBuf>,
    pub bootstrap: Vec<SocketAddrV4>,
    pub udp_port: u16,
    pub tcp_port: u16,
    pub user_hash: Md4Hash,
    /// Others can reach our UDP port: store what they publish.
    pub reachable: bool,
    /// Something listens on `tcp_port`, and will hand the node the firewall
    /// check acks that come there and connect back when it is asked to:
    /// the TCP firewall check runs.
    pub listening: bool,
    /// Take contacts on LAN addresses (aMule's `FilterLanIPs` off).
    pub allow_lan: bool,
    /// Hand every datagram to the application as an `Event::Wire`.
    pub trace_wire: bool,
    /// `KadStrictAichPublishers`: see `Kad::strict_aich_publishers`.
    pub strict_aich_publishers: bool,
    /// `KadNodeProtection`: see [`ed2k_kad::safe_kad`].
    pub node_protection: bool,
    /// `KadProtocol10`: see `Kad::set_protocol10`.
    pub protocol10: bool,
    /// Our connect options (`GetMyConnectOptions`).
    pub connect_options: u8,
    /// The NAT-T transports we serve, declared in our `0x51`.
    pub natt_transports: u8,
    /// See `Kad::test_ips`.
    pub test_ips: remule_core::obfuscation::TestIps,
    /// Where its UDP port binds (`/eMule/Address`).
    pub egress: remule_net::Egress,
    /// `CryptoKadUDPKey`: the secret our UDP verify keys come from, kept
    /// across restarts so the keys others hold for us stay good.
    pub udp_key: u32,
    /// The IP filter: contacts it blocks stay out of the routing table
    /// (`CRoutingZone::Add`) and lookups. Reloads are seen through the `Arc`.
    pub ip_filter: Option<std::sync::Arc<remule_core::ip_filter::AddressFilter>>,
}

/// Load the state, bind the UDP port and start the node.
pub async fn start(a: &KadStart) -> Result<KadNode, String> {
    let (kad, prefs) = load(a)?;
    let socket = a
        .egress
        .udp(a.udp_port)
        .await
        .map_err(|e| format!("UDP port {}: {e}", a.udp_port))?;
    finish(a, prefs, driver::spawn(kad, socket)).await
}

/// Load the state and start the node on the client's UDP port, which it
/// shares with eD2k as in aMule.
pub async fn start_on(a: &KadStart, port: &crate::udp_port::UdpPort) -> Result<KadNode, String> {
    let (kad, prefs) = load(a)?;
    let (incoming, outgoing) = port.kad_transport();
    finish(a, prefs, driver::spawn_on(kad, incoming, outgoing)).await
}

async fn finish(a: &KadStart, prefs: KadPrefs, handle: KadHandle) -> Result<KadNode, String> {
    for b in &a.bootstrap {
        handle.bootstrap(*b).await;
    }
    Ok(KadNode {
        handle,
        prefs,
        dir: a.dir.clone(),
    })
}

/// The node, from its state files.
fn load(a: &KadStart) -> Result<(Kad, KadPrefs), String> {
    std::fs::create_dir_all(&a.dir).map_err(|e| format!("{}: {e}", a.dir.display()))?;
    let prefs = load_or_make_prefs(&a.dir);
    let nodes_path = a.nodes.clone().unwrap_or_else(|| a.dir.join("nodes.dat"));
    let nodes = match std::fs::read(&nodes_path) {
        Ok(b) => Some(NodesDat::read(&b).map_err(|e| format!("{}: {e}", nodes_path.display()))?),
        Err(e) if a.bootstrap.is_empty() => {
            return Err(format!(
                "{}: {e} (give a nodes.dat with --nodes, or --bootstrap IP:PORT)",
                nodes_path.display()
            ))
        }
        Err(_) => None,
    };
    let cfg = Config {
        kad_id: prefs.kad_id,
        udp_key_secret: a.udp_key,
        user_hash: a.user_hash,
        tcp_port: a.tcp_port,
        udp_port: a.udp_port,
        tcp_firewalled: !a.listening,
        udp_firewalled: !a.reachable,
    };
    let now = driver::unix_now();
    let mut kad = Kad::new(cfg, now);
    kad.load_public_ip(prefs.public_ip);
    kad.routing.filter_lan = !a.allow_lan;
    if let Some(f) = a.ip_filter.clone() {
        kad.routing.ip_filter = Some(ed2k_kad::routing::AddressCheck(std::sync::Arc::new(
            move |ip| f.blocks_client(std::net::Ipv4Addr::from(ip)),
        )));
    }
    // Told we are reachable, and listening: not firewalled until the
    // check says so.
    if a.reachable && a.listening {
        kad.assume_tcp_open();
    }
    kad.trace_wire = a.trace_wire;
    kad.strict_aich_publishers = a.strict_aich_publishers;
    kad.routing.safe_kad.set_enabled(a.node_protection);
    kad.set_protocol10(a.protocol10);
    kad.connect_options = a.connect_options;
    kad.natt_transports = a.natt_transports;
    kad.test_ips = Some(a.test_ips.clone());
    for (i, name) in INDEX_FILES.iter().enumerate() {
        let Ok(b) = std::fs::read(a.dir.join(name)) else {
            continue;
        };
        let r = match i {
            0 => kad.index.read_load_file(&b, now),
            1 => kad.index.read_keyword_file(&b, now),
            _ => kad.index.read_source_file(&b, now),
        };
        if let Err(e) = r {
            info!("{name}: {e} (ignored)");
        }
    }
    // `LoadPublishSeeds`
    let seeds_path = a.dir.join(ed2k_kad::publish_seeds::FILE_NAME);
    if let Ok(b) = std::fs::read(&seeds_path) {
        if !ed2k_kad::publish_seeds::read(&b, now as u32, &mut kad.publish_seeds) {
            info!(
                "{}: damaged or newer; keeping what was read",
                seeds_path.display()
            );
        }
    }
    let st = kad.index.stats();
    if st.keywords + st.sources + st.loads > 0 {
        info!(
            "index: {} keyword entries, {} sources, {} loads",
            st.keywords, st.sources, st.loads
        );
    }
    if let Some(n) = &nodes {
        let taken = kad.load_nodes(n, now);
        info!(
            "{}: {} contacts, {} taken into the routing table",
            nodes_path.display(),
            n.contacts.len(),
            taken
        );
    }
    info!(
        "Kad ID {}",
        prefs
            .kad_id
            .to_be_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
    );
    Ok((kad, prefs))
}

impl KadNode {
    /// Save what was learned, as aMule does on exit.
    pub async fn save(&self) -> Result<(), String> {
        match self.handle.nodes().await {
            Some(n) => {
                let path = self.dir.join("nodes.dat");
                std::fs::write(&path, n.write()).map_err(|e| format!("{}: {e}", path.display()))?;
                info!("wrote {} ({} contacts)", path.display(), n.contacts.len());
            }
            None => info!("fewer than 25 contacts: nodes.dat not written"),
        }
        if let Some(f) = self.handle.index_files().await {
            for (name, bytes) in INDEX_FILES.iter().zip([f.load, f.keywords, f.sources]) {
                let path = self.dir.join(name);
                std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            }
        }
        if let Some(b) = self.handle.publish_seeds().await {
            let path = self.dir.join(ed2k_kad::publish_seeds::FILE_NAME);
            remule_core::shared::write_safe(&path, &b)
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        // With our public IP as nodes last told it.
        let mut p = self.prefs;
        if let Some(s) = self.handle.snapshot().await {
            if !s.public_ip.is_unspecified() {
                p.public_ip = u32::from(s.public_ip);
            }
        }
        let path = self.dir.join(prefs::FILE_NAME);
        std::fs::write(&path, p.write()).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed2k_kad::publish_seeds::{self, Entry, Seed};

    /// The seeds of the last publishes are read back at start, and not
    /// written again on save while no publish changed them (aMule-org #2524).
    #[tokio::test]
    async fn publish_seeds_are_kept_across_restarts() {
        let dir = std::env::temp_dir().join(format!("remuled-kadseeds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = driver::unix_now() as u32;
        let target = UInt128::new(77);
        let seed = Seed {
            id: UInt128::new(5),
            ip: 0x5000_0001,
            udp_port: 4672,
            tcp_port: 4662,
            version: 9,
            key: Default::default(),
            verified: true,
        };
        let mut seeds = publish_seeds::Seeds::new();
        seeds.insert(
            target,
            Entry {
                saved: now - 60,
                seeds: vec![seed.clone()],
            },
        );
        let path = dir.join(publish_seeds::FILE_NAME);
        std::fs::write(&path, publish_seeds::write(&seeds, now)).unwrap();
        let a = KadStart {
            dir: dir.clone(),
            nodes: None,
            bootstrap: vec![SocketAddrV4::new(
                std::net::Ipv4Addr::new(80, 0, 0, 2),
                4672,
            )],
            udp_port: 0,
            tcp_port: 4662,
            user_hash: Md4Hash([1; 16]),
            reachable: false,
            listening: false,
            allow_lan: false,
            trace_wire: false,
            strict_aich_publishers: false,
            node_protection: true,
            protocol10: false,
            connect_options: 0,
            natt_transports: 0,
            test_ips: Default::default(),
            egress: Default::default(),
            udp_key: 1,
            ip_filter: None,
        };
        let (kad, _) = load(&a).unwrap();
        assert_eq!(kad.publish_seeds, seeds);
        // Unchanged: not written again.
        std::fs::remove_file(&path).unwrap();
        let node = start(&a).await.unwrap();
        node.save().await.unwrap();
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
