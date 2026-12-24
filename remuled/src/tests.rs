// SPDX-License-Identifier: GPL-2.0-or-later
//! The daemon: loading an aMule config directory, and running from one.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use ed2k_codec::{Tag, TagValue};
use ed2k_formats::preferences_dat;
use ed2k_formats::server_met::{ServerMet, ServerRecord};
use ed2k_formats::statistics_dat::{self, Totals};
use ed2k_types::tags::ServerTag;
use ed2k_types::Md4Hash;

use crate::client::{self, ClientConfig};
use crate::config;
use crate::test_ports::free_port;

/// A directory under the system's temp dir, removed on drop.
pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("remuled-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn server(ip: [u8; 4], port: u16, prio: Option<u8>) -> ServerRecord {
    ServerRecord {
        ip: Ipv4Addr::from(ip),
        port,
        tags: prio
            .map(|p| vec![Tag::new(ServerTag::Preference.value(), TagValue::U8(p))])
            .unwrap_or_default(),
    }
}

#[test]
fn the_user_hash_is_kept_or_made() {
    let d = TempDir::new("hash");
    // Missing: made, saved, with the eMule markers in memory only.
    let h = config::user_hash(&d.0).unwrap();
    assert_eq!((h.0[5], h.0[14]), (14, 111));
    let stored =
        preferences_dat::read(&std::fs::read(d.0.join("preferences.dat")).unwrap()).unwrap();
    assert!(!preferences_dat::is_bad(&stored));
    assert_eq!(preferences_dat::with_markers(stored), h);
    assert_eq!(config::user_hash(&d.0).unwrap(), h);
    // aMule's own file is read as it is.
    let theirs = Md4Hash([0x5A; 16]);
    std::fs::write(d.0.join("preferences.dat"), preferences_dat::write(&theirs)).unwrap();
    assert_eq!(
        config::user_hash(&d.0).unwrap(),
        preferences_dat::with_markers(theirs)
    );
    // A bad one is replaced.
    std::fs::write(
        d.0.join("preferences.dat"),
        preferences_dat::write(&Md4Hash([0; 16])),
    )
    .unwrap();
    let h = config::user_hash(&d.0).unwrap();
    assert!(!preferences_dat::is_bad(&h));
}

#[test]
fn servers_go_high_priority_first() {
    let met = ServerMet {
        version: 0x0E,
        servers: vec![
            server([1, 1, 1, 1], 4661, None),
            server([2, 2, 2, 2], 4662, Some(2)),
            server([3, 3, 3, 3], 4663, Some(1)),
            server([0, 0, 0, 0], 4664, Some(1)),
            server([5, 5, 5, 5], 4665, Some(0)),
        ],
        legacy_counts: false,
    };
    let got: Vec<String> = config::servers(&met)
        .iter()
        .map(|a| a.to_string())
        .collect();
    assert_eq!(
        got,
        [
            "3.3.3.3:4663",
            "1.1.1.1:4661",
            "5.5.5.5:4665",
            "2.2.2.2:4662"
        ]
    );
}

/// `UDPEnable` off: no client UDP port, and Kad is not started, with
/// aMule's words; on (the default), the port is used.
#[test]
fn udp_enable_off_leaves_no_udp_port_and_no_kad() {
    let d = TempDir::new("udp-off");
    let dir = &d.0;
    std::fs::write(dir.join("nodes.dat"), [0u8; 4]).unwrap();
    std::fs::write(
        dir.join("amule.conf"),
        "[eMule]\nUDPPort=4998\nUDPEnable=0\nConnectToKad=1\n",
    )
    .unwrap();
    let l = config::load(dir).unwrap();
    assert_eq!(l.client.udp_port, 0);
    assert!(l.client.udp_disabled);
    assert!(l.client.kad.is_none());
    assert!(
        l.notes
            .iter()
            .any(|n| n.contains("Kad network cannot be used if UDP port is disabled")),
        "{:?}",
        l.notes
    );
    assert!(l.info.iter().any(|i| i.contains("disabled on preferences")));
    // An older profile's UDPDisable is taken over ("Preserve old value of
    // UDPDisable") as UDPEnable's opposite, and removed.
    std::fs::write(
        dir.join("amule.conf"),
        "[eMule]\nUDPPort=4998\nUDPDisable=1\n",
    )
    .unwrap();
    let l = config::load(dir).unwrap();
    assert!(l.client.udp_disabled);
    let saved = std::fs::read_to_string(dir.join("amule.conf")).unwrap();
    assert!(
        saved.contains("UDPEnable=0") && !saved.contains("UDPDisable"),
        "{saved}"
    );
    std::fs::write(
        dir.join("amule.conf"),
        "[eMule]\nUDPPort=4998\nUDPDisable=0\n",
    )
    .unwrap();
    let l = config::load(dir).unwrap();
    assert_eq!(l.client.udp_port, 4998);
    assert!(l.client.kad.is_some());
}

#[test]
fn an_amule_directory_loads() {
    let d = TempDir::new("load");
    let dir = &d.0;
    let shared = dir.join("files");
    std::fs::create_dir_all(shared.join("a/b")).unwrap();
    std::fs::create_dir_all(shared.join("c")).unwrap();
    std::fs::write(
        dir.join("amule.conf"),
        "[eMule]\nNick=tester\nPort=4999\nAddress=127.0.0.1\nNetworkInterface=lo\nVerboseDebug=1\nUDPPort=4998\nMaxUpload=40\nMaxDownload=0\n\
         MaxConnections=77\nTempDir=tmp\nFilterLanIPs=0\nConnectToKad=1\nConnectToED2K=1\n\
         SlotAllocation=0\nQueueSizePref=7\nMaxSourcesPerFile=80\nShareHiddenFiles=1\n\
         ServerKeepAliveTimeout=3\nKadSourceReaskMinutes=40\nKadStrictAichPublishers=1\nKadProtocol10=0\nAutoRescanSharedDirs=0\n\
         FilterMessages=0\nFilterAllMessages=1\nFilterWordMessages=1\nMessageFilter=spam, ads\n\
         MessagesFromFriendsOnly=1\nMessageFromValidSourcesOnly=0\nShowMessagesInLog=0\nAdvancedSpamFilter=0\nMessageUseCaptchas=0\n\
         [ExternalConnect]\nUseSrcSeeds=1\n[Obfuscation]\nIsClientCryptLayerSupported=0\nIsCryptLayerRequested=1\n\
         IsClientCryptLayerRequired=1\n[Debug]\nCat_Servers=1\nCat_HTTP=0\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("shareddir-recursive.dat"),
        format!("{}\n", shared.display()),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![
            server([9, 9, 9, 9], 4242, None),
            server([8, 8, 8, 8], 4243, Some(1)),
        ],
        legacy_counts: false,
    };
    std::fs::write(dir.join("server.met"), met.write()).unwrap();

    let l = config::load(dir).unwrap();
    let c = &l.client;
    assert_eq!(c.nick, "tester");
    assert_eq!((c.tcp_port, c.udp_port), (4999, 4998));
    assert_eq!(
        (c.max_upload, c.max_download, c.max_connections),
        (40, 0, 77)
    );
    assert_eq!(c.temp, dir.join("tmp"));
    assert_eq!(c.incoming, dir.join("Incoming"));
    assert_eq!(c.config, *dir);
    assert!(c.allow_lan && c.upload && !c.stop_when_done);
    // `SetSlotAllocation`: at least 1.
    assert_eq!(c.slot_allocation, 1);
    assert_eq!(c.queue_size, 700);
    assert_eq!(c.max_sources_per_file, 80);
    assert!(c.share_hidden);
    assert!(c.kad_strict_aich);
    assert!(!c.kad_protocol10);
    assert!(!c.auto_rescan);
    assert!(c.src_seeds);
    assert_eq!(c.egress.address, Some(std::net::Ipv4Addr::LOCALHOST));
    assert_eq!(c.egress.interface.as_deref(), Some("lo"));
    assert!(c.verbose);
    assert_eq!(c.debug_categories, ["Servers"]);
    assert!(!c.chat.filter && c.chat.filter_all);
    assert!(c.chat.filter_words);
    assert_eq!(c.chat.words, "spam, ads");
    assert!(c.chat.friends_only);
    assert!(!c.chat.valid_sources_only);
    assert!(!c.chat.show_in_log);
    assert!(!c.chat.advanced_spam);
    assert!(!c.chat.captchas);
    assert!(!c.obfuscation.supported());
    assert!(!c.obfuscation.requested(), "not without support");
    assert!(c.obfuscation.required && !c.obfuscation.required());
    assert_eq!(c.server_keepalive, Duration::from_secs(180), "in minutes");
    assert_eq!(c.kad_reask, Duration::from_secs(40 * 60));
    assert_eq!(
        c.servers,
        [
            "8.8.8.8:4243".parse::<SocketAddr>().unwrap(),
            "9.9.9.9:4242".parse().unwrap()
        ]
    );
    // Kad wants a nodes.dat.
    assert!(c.kad.is_none());
    assert!(
        l.notes.iter().any(|n| n.contains("nodes.dat")),
        "{:?}",
        l.notes
    );
    // Everything below the recursive folder.
    assert_eq!(
        c.share,
        [
            shared.clone(),
            shared.join("a"),
            shared.join("a/b"),
            shared.join("c")
        ]
    );
    assert!(dir.join("preferences.dat").is_file());
    assert!(dir.join("cryptkey.dat").is_file());

    // With a nodes.dat, Kad keeps its state in the directory.
    std::fs::write(dir.join("nodes.dat"), [0u8; 4]).unwrap();
    let l = config::load(dir).unwrap();
    assert_eq!(l.client.kad.unwrap().dir, *dir);
    // An empty directory: aMule's defaults.
    let e = TempDir::new("load-empty");
    let l = config::load(&e.0).unwrap();
    assert_eq!(
        (l.client.tcp_port, l.client.nick.as_str()),
        (4662, ed2k_formats::amule_conf::DEFAULT_NICK)
    );
    assert!(!l.client.allow_lan);
    assert_eq!(l.client.max_connections, config::DEFAULT_MAX_CONNECTIONS);
    assert_eq!(l.client.slot_allocation, 10);
    assert_eq!(l.client.queue_size, 5000);
    assert_eq!(l.client.max_sources_per_file, 300);
    assert!(!l.client.share_hidden);
    assert!(!l.client.kad_strict_aich, "off by default");
    assert!(l.client.kad_protocol10, "on by default");
    assert!(l.client.auto_rescan, "on by default");
    assert!(!l.client.src_seeds, "off by default");
    assert!(l.client.endgame, "on by default");
    assert_eq!(l.client.see_shares, 2, "nobody by default");
    assert!(!l.client.verbose, "off by default");
    assert_eq!(l.client.chat, remule_core::chat::ChatPrefs::default());
    assert_eq!(
        l.client.egress,
        remule_net::Egress {
            dual_stack: true,
            ..Default::default()
        },
        "every address, IPv6 too"
    );
    assert!(l.client.sparse, "on by default");
    assert_eq!(
        l.client.obfuscation,
        remule_core::obfuscation::Obfuscation::default()
    );
    assert!(l.client.server_keepalive.is_zero());
    assert!(config::load(&e.0.join("missing")).is_err());
}

/// aMule-org #2386: a `shareddir.dat` next to the two lists is not read:
/// deleted, the folders only it listed not shared; one that cannot be
/// decoded is left in place.
#[test]
fn a_leftover_shareddir_dat_is_deleted_unread() {
    let d = TempDir::new("leftover-shareddir");
    let (a, b) = (d.0.join("a"), d.0.join("b"));
    std::fs::write(
        d.0.join("shareddir-explicit.dat"),
        format!("{}\n", a.display()),
    )
    .unwrap();
    std::fs::write(
        d.0.join("shareddir.dat"),
        format!("{}\n{}\n", a.display(), b.display()),
    )
    .unwrap();
    config::settle_legacy_shared_dirs(&d.0);
    assert!(!d.0.join("shareddir.dat").exists());
    let intents = config::shared_dir_intents(&d.0);
    assert_eq!(intents.explicit, [a.display().to_string()]);
    // UTF-16 without its BOM's even length: undecodable, kept.
    std::fs::write(d.0.join("shareddir.dat"), [0xFF, 0xFE, 0x41]).unwrap();
    config::settle_legacy_shared_dirs(&d.0);
    assert!(d.0.join("shareddir.dat").exists());
}

/// aMule 2.x's `GeoLiteCountryUpdateUrl` becomes the Custom source, and a
/// Custom source naming a libGeoIP `.dat` goes back to DB-IP, also in a
/// profile 3.0.1 migrated already (aMule-org #1085).
#[test]
fn a_legacy_geoip_dat_source_goes_back_to_dbip() {
    use ed2k_formats::amule_conf::ConfFile;
    for (url, dat) in [
        (
            "http://geolite.maxmind.com/GeoLiteCountry/GeoIP.dat.gz",
            true,
        ),
        ("https://x.org/GeoIP.DAT.tar.gz?key=1#f", true),
        ("https://x.org/geo.mmdb.gz", false),
        ("https://x.org/data?file=a.dat", false),
    ] {
        assert_eq!(config::is_legacy_geoip_dat_url(url), dat, "{url}");
    }
    let d = TempDir::new("geoip-legacy");
    let saved =
        |d: &TempDir| ConfFile::parse(&std::fs::read_to_string(d.0.join("amule.conf")).unwrap());
    // 2.x's URL, unread by any 3.x: kept as the Custom source when it can
    // be read, sent back to DB-IP when it is a .dat.
    for (url, source, custom) in [
        (
            "https://x.org/geo.mmdb.gz",
            "custom",
            "https://x.org/geo.mmdb.gz",
        ),
        ("http://x.org/GeoIP.dat.gz", "dbip", ""),
    ] {
        let text = format!("[eMule]\nGeoLiteCountryUpdateUrl={url}\n");
        std::fs::write(d.0.join("amule.conf"), &text).unwrap();
        let mut conf = ConfFile::parse(&text);
        config::migrate_geoip_source(&d.0, &mut conf);
        for c in [conf, saved(&d)] {
            assert_eq!(c.get("/eMule/GeoIPSource"), Some(source), "{url}");
            assert_eq!(c.get("/eMule/GeoIPCustomUrl"), Some(custom), "{url}");
            assert_eq!(c.get("/eMule/GeoLiteCountryUpdateUrl"), Some(""), "{url}");
        }
    }
    // Migrated by 3.0.1 already.
    let text = "[eMule]\nGeoIPSource=custom\nGeoIPCustomUrl=http://x.org/GeoIP.dat.gz\nGeoIPLoadedSource=custom\n";
    std::fs::write(d.0.join("amule.conf"), text).unwrap();
    let mut conf = ConfFile::parse(text);
    config::migrate_geoip_source(&d.0, &mut conf);
    assert_eq!(conf.get("/eMule/GeoIPSource"), Some("dbip"));
    assert_eq!(conf.get("/eMule/GeoIPLoadedSource"), Some(""));
    // A source the user chose is left alone.
    let text = "[eMule]\nGeoIPSource=maxmind\nGeoLiteCountryUpdateUrl=http://x.org/a.mmdb\n";
    let mut conf = ConfFile::parse(text);
    config::migrate_geoip_source(&d.0, &mut conf);
    assert_eq!(conf.get("/eMule/GeoIPSource"), Some("maxmind"));
    assert_eq!(conf.get("/eMule/GeoIPCustomUrl"), None);
}

/// The daemon, run from an aMule config directory with a legacy
/// `shareddir.dat`, serves a file to another remule client on this
/// machine, then stops and leaves `known.met` and `clients.met` behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_shares_from_an_amule_directory() {
    let d = TempDir::new("serve");
    let amule = d.0.join("amule");
    let shared = d.0.join("shared");
    std::fs::create_dir_all(&amule).unwrap();
    std::fs::create_dir_all(&shared).unwrap();
    let content: Vec<u8> = (0..(9_728_000u64 + 54_321))
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    std::fs::write(shared.join("book.bin"), &content).unwrap();
    let port = free_port();
    // The totals of older versions in amule.conf are neither read nor
    // touched, as in today's aMule.
    let conf = format!(
        "[eMule]\nNick=daemon\nPort={port}\nConnectToKad=0\nConnectToED2K=0\n\
         [Statistics]\r\nTotalUploadedBytes=5\nMaxClientVersions=0\n[Obfuscation]\nCryptoKadUDPKey=7\n\
         [eMule]\nMaxConPerFiveDefaultBumped=1\n"
    );
    std::fs::write(amule.join("amule.conf"), &conf).unwrap();
    // The totals of earlier sessions, as aMule left them.
    let before = Totals {
        sent: 1_000_000,
        received: 77,
    };
    std::fs::write(
        amule.join(statistics_dat::FILE_NAME),
        statistics_dat::write(&before),
    )
    .unwrap();
    // eMule style: a trailing separator.
    std::fs::write(
        amule.join("shareddir.dat"),
        format!("{}{}\n", shared.display(), std::path::MAIN_SEPARATOR),
    )
    .unwrap();

    let loaded = config::load(&amule).unwrap();
    assert_eq!(loaded.client.share, std::slice::from_ref(&shared));
    // Migrated, then deleted (aMule-org #2386).
    assert!(!amule.join("shareddir.dat").exists());
    assert_eq!(
        std::fs::read_to_string(amule.join("shareddir-explicit.dat")).unwrap(),
        format!("{}\n", shared.display())
    );
    assert_eq!(
        config::load(&amule).unwrap().client.share,
        std::slice::from_ref(&shared)
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));
    // Let it hash the file and listen.
    let mut tries = 0;
    while tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_err()
    {
        tries += 1;
        assert!(tries < 100, "the daemon never listened");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Another client downloads it, with the daemon as the source.
    let mut h = ed2k_hash::Hasher::new();
    h.update(&content);
    let h = h.finish();
    let getter = d.0.join("getter");
    let temp = getter.join("temp");
    std::fs::create_dir_all(&temp).unwrap();
    let pf = remule_core::PartFile::create(&temp, "book.bin", h.ed2k, h.size).unwrap();
    let c = ClientConfig {
        temp: temp.clone(),
        incoming: getter.join("incoming"),
        config: getter.join("config"),
        overhead: Default::default(),
        bans: Default::default(),
        reverify_days: 0,
        user_hash: Md4Hash([0x33; 16]),
        identity: client::load_identity(&getter.join("cryptkey.dat")).unwrap(),
        sec_ident: true,
        servers: Vec::new(),
        obfuscate_server: false,
        obfuscate_given_ports: false,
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
        kad: None,
        tcp_port: free_port(),
        udp_port: 0,
        udp_disabled: false,
        nick: "getter".into(),
        max_connections: 10,
        max_download: 0,
        max_upload: 0,
        slot_allocation: 10,
        queue_size: 5000,
        max_sources_per_file: 300,
        upload: false,
        share: Vec::new(),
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
        kad_udp_key: 1,
        drop_slow_sources: false,
        kad_protocol10: true,
        src_seeds: false,
        endgame: true,
        see_shares: 2,
        chat: Default::default(),
        verbose: false,
        log_level: 1,
        verbose_logfile: false,
        advertise_ipv6: 0,
        natt_utp_first: false,
        debug_categories: Vec::new(),
        user_events: Default::default(),
        test_ips: Default::default(),
        egress: Default::default(),
        obfuscation: Default::default(),
        safe_connect: false,
        smart_id: Default::default(),
        server_keepalive: Duration::ZERO,
        kad_reask: Duration::from_secs(30 * 60),
        kad_max_searches: 30,
        max_served_buddies: 8,
        new_auto_up: true,
        reachable: false,
        allow_lan: true,
        reask: Duration::from_secs(900),
        ip_filter: None,
        stop_when_done: true,
        status_every: Duration::from_secs(3600),
        ec: None,
    };
    let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let s = tokio::time::timeout(
        Duration::from_secs(120),
        client::run(c, vec![pf], vec![(h.ed2k, source)], std::future::pending()),
    )
    .await
    .expect("the download timed out")
    .unwrap();
    assert_eq!(s.completed, 1);
    assert_eq!(
        std::fs::read(getter.join("incoming").join("book.bin")).unwrap(),
        content
    );
    // The getter's first session: its totals are what it received.
    assert!(s.received >= content.len() as u64, "{}", s.received);
    let got = Totals {
        sent: 0,
        received: s.received,
    };
    assert_eq!(s.totals, got);
    assert_eq!(
        statistics_dat::read(&std::fs::read(getter.join("config/statistics.dat")).unwrap()),
        Ok(got)
    );

    stop_tx.send(()).unwrap();
    let s = daemon.await.unwrap().unwrap();
    assert!(s.uploaded >= content.len() as u64, "{}", s.uploaded);
    // What it sent is added to the totals in statistics.dat; amule.conf is
    // left as it was, byte for byte.
    let after = Totals {
        sent: before.sent + s.uploaded,
        received: before.received + s.received,
    };
    assert_eq!(s.totals, after);
    assert_eq!(
        std::fs::read(amule.join(statistics_dat::FILE_NAME)).unwrap(),
        statistics_dat::write(&after)
    );
    assert_eq!(
        std::fs::read(amule.join("amule.conf")).unwrap(),
        conf.as_bytes()
    );
    // aMule's files, in aMule's directory.
    for f in [
        "known.met",
        "known2_64.met",
        "clients.met",
        "preferences.dat",
        "cryptkey.dat",
    ] {
        assert!(amule.join(f).is_file(), "{f} missing");
    }
    assert!(amule.join("Incoming").is_dir() && amule.join("Temp").is_dir());
}

/// `AddLinksFromFile`: links appended to `ED2KLinks` in the config
/// directory, as aMule's `ed2k` tool writes them, become downloads of the
/// running daemon (EC off), and the file is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn links_handed_over_in_ed2klinks_are_added() {
    let d = TempDir::new("links");
    let amule = d.0.join("amule");
    std::fs::create_dir_all(&amule).unwrap();
    let port = free_port();
    std::fs::write(
        amule.join("amule.conf"),
        format!("[eMule]\nPort={port}\nConnectToKad=0\nConnectToED2K=0\n"),
    )
    .unwrap();
    let loaded = config::load(&amule).unwrap();
    let temp = loaded.client.temp.clone();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));
    let links = [
        format!("ed2k://|file|one.bin|1000|{}|/", "a1".repeat(16)),
        format!("ed2k://|file|two.bin|2000|{}|/", "b2".repeat(16)),
    ];
    crate::links_file::append(&amule, &links, 0).unwrap();
    let mets = || {
        std::fs::read_dir(&temp)
            .map(|r| {
                r.filter_map(Result::ok)
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".part.met"))
                    .count()
            })
            .unwrap_or(0)
    };
    let mut tries = 0;
    while mets() < 2 {
        tries += 1;
        assert!(tries < 100, "the links were never added");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!amule.join(crate::links_file::FILE).exists());
    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// A scripted eD2k server for [`the_daemon_logs_in_again_when_the_server_drops_it`]:
/// each connection's login is answered with `OP_IDCHANGE`; what arrives is
/// reported as (connection number, opcode). The first connection is closed
/// once an `OP_OFFERFILES` came on it.
async fn dropping_server(
    listener: tokio::net::TcpListener,
    seen: tokio::sync::mpsc::UnboundedSender<(usize, u8)>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for n in 0.. {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let seen = seen.clone();
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 5];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                let len = u32::from_le_bytes(head[1..5].try_into().unwrap()) as usize;
                let mut body = vec![0u8; len];
                if len == 0 || s.read_exact(&mut body).await.is_err() {
                    return;
                }
                let _ = seen.send((n, body[0]));
                match body[0] {
                    // OP_LOGINREQUEST: a HighID, 127.0.0.1.
                    0x01 => {
                        let mut p = vec![0xE3, 5, 0, 0, 0, 0x40];
                        p.extend_from_slice(&[127, 0, 0, 1]);
                        if s.write_all(&p).await.is_err() {
                            return;
                        }
                    }
                    // OP_OFFERFILES on the first connection: hang up.
                    0x15 if n == 0 => return,
                    _ => {}
                }
            }
        });
    }
}

/// The server drops the daemon after its login and offer: it logs in again
/// at once (aMule's `Reconnect`) and offers its files on the new connection
/// too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_logs_in_again_when_the_server_drops_it() {
    let d = TempDir::new("reconnect");
    let amule = d.0.join("amule");
    std::fs::create_dir_all(amule.join("Incoming")).unwrap();
    std::fs::write(amule.join("Incoming").join("shared.bin"), vec![7u8; 5000]).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    std::fs::write(
        amule.join("amule.conf"),
        format!(
            "[eMule]\nNick=daemon\nPort={}\nConnectToKad=0\nConnectToED2K=1\n",
            free_port()
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![server([127, 0, 0, 1], server_port, None)],
        legacy_counts: false,
    };
    std::fs::write(amule.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&amule).unwrap();
    assert!(loaded.client.autoconnect && loaded.client.reconnect);

    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(dropping_server(listener, seen_tx));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));

    // A login and an offer on each of the two connections.
    let mut got = Vec::new();
    let want = [(0, 0x01), (0, 0x15), (1, 0x01), (1, 0x15)];
    tokio::time::timeout(Duration::from_secs(20), async {
        while !want.iter().all(|w| got.contains(w)) {
            got.push(seen.recv().await.unwrap());
        }
    })
    .await
    .unwrap_or_else(|_| panic!("got only {got:x?}"));

    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// A scripted eD2k server that answers the login with a HighID and an
/// ident advertising `offerfiles_v` 1 with batches of `batch` (`late`:
/// only after the first `OP_OFFERFILES`), then reports each
/// `OP_OFFERFILES`' file count and when it came.
async fn advertising_server(
    listener: tokio::net::TcpListener,
    batch: u32,
    late: bool,
    seen: tokio::sync::mpsc::UnboundedSender<(u8, u32, std::time::Instant)>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok((mut s, _)) = listener.accept().await else {
        return;
    };
    let ident = |batch: u32| {
        let mut w = ed2k_codec::Writer::new();
        w.hash(Md4Hash([4; 16])).u32(0x0100_007F).u16(4661).u32(5);
        for t in [
            Tag::new("offerfiles_v", TagValue::U32(1)),
            Tag::new("offerfiles_batch_max", TagValue::U32(batch)),
            Tag::new("offerfiles_min_interval_ms", TagValue::U32(100)),
            Tag::new(ServerTag::SoftFiles.value(), TagValue::U32(1000)),
            Tag::new(ServerTag::HardFiles.value(), TagValue::U32(2000)),
        ] {
            t.write_kad(&mut w).unwrap();
        }
        let ident = w.into_bytes();
        let mut p = vec![0xE3];
        p.extend_from_slice(&(ident.len() as u32 + 1).to_le_bytes());
        p.push(0x41);
        p.extend_from_slice(&ident);
        p
    };
    let mut told = false;
    loop {
        let mut head = [0u8; 5];
        if s.read_exact(&mut head).await.is_err() {
            return;
        }
        let len = u32::from_le_bytes(head[1..5].try_into().unwrap()) as usize;
        let mut body = vec![0u8; len];
        if len == 0 || s.read_exact(&mut body).await.is_err() {
            return;
        }
        let count = body
            .get(1..5)
            .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
        match body[0] {
            0x01 => {
                // The login asks for the advertisement (its tag count, then
                // `offerfiles_v` last).
                let asked = body.windows(12).any(|w| w == b"offerfiles_v");
                let _ = seen.send((0x01, u32::from(asked), std::time::Instant::now()));
                let mut p = vec![0xE3, 5, 0, 0, 0, 0x40];
                p.extend_from_slice(&[127, 0, 0, 1]);
                if !late {
                    p.extend(ident(batch));
                    told = true;
                }
                if s.write_all(&p).await.is_err() {
                    return;
                }
            }
            0x15 => {
                let _ = seen.send((0x15, count, std::time::Instant::now()));
                if !told && count > 0 {
                    told = true;
                    if s.write_all(&ident(batch)).await.is_err() {
                        return;
                    }
                }
            }
            _ => {}
        }
    }
}

/// `ED2KAcceleratedPublication`: the login asks for the server's
/// advertisement, and the files go in its batches, half a second apart at
/// the soonest, not a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn files_are_offered_at_the_pace_the_server_advertises() {
    let d = TempDir::new("offerfiles");
    let amule = d.0.join("amule");
    let incoming = amule.join("Incoming");
    std::fs::create_dir_all(&incoming).unwrap();
    for i in 0..5u8 {
        std::fs::write(incoming.join(format!("shared{i}.bin")), vec![i; 3000]).unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    std::fs::write(
        amule.join("amule.conf"),
        format!(
            "[eMule]\nNick=daemon\nPort={}\nConnectToKad=0\nConnectToED2K=1\n",
            free_port()
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![server([127, 0, 0, 1], server_port, None)],
        legacy_counts: false,
    };
    std::fs::write(amule.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&amule).unwrap();
    assert!(loaded.client.accelerated_publication, "on by default");

    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(advertising_server(listener, 2, false, seen_tx));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));

    let mut offers = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (op, asked, _) = seen.recv().await.unwrap();
        assert_eq!((op, asked), (0x01, 1), "the login asks");
        while offers.iter().map(|(n, _)| n).sum::<u32>() < 5 {
            let (op, n, at) = seen.recv().await.unwrap();
            if op == 0x15 && n > 0 {
                offers.push((n, at));
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("offered only {offers:?}"));
    // No batch over the advertised two (how they split depends on how
    // fast the files were hashed).
    assert!(
        offers.len() >= 3 && offers.iter().all(|(n, _)| *n <= 2),
        "{offers:?}"
    );
    for w in offers.windows(2) {
        let gap = w[1].1 - w[0].1;
        assert!(gap >= Duration::from_millis(450), "{gap:?}");
        assert!(gap < Duration::from_secs(30), "{gap:?}");
    }
    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// `RepublishOffered`: without an advertisement five seconds after the
/// ID, the files go in one batch; when it then comes allowing fewer, they
/// are offered again in its batches.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_early_batch_too_large_is_offered_again() {
    let d = TempDir::new("offerfiles-late");
    let amule = d.0.join("amule");
    let incoming = amule.join("Incoming");
    std::fs::create_dir_all(&incoming).unwrap();
    for i in 0..3u8 {
        std::fs::write(incoming.join(format!("shared{i}.bin")), vec![i; 3000]).unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    std::fs::write(
        amule.join("amule.conf"),
        format!(
            "[eMule]\nNick=daemon\nPort={}\nConnectToKad=0\nConnectToED2K=1\n",
            free_port()
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![server([127, 0, 0, 1], server_port, None)],
        legacy_counts: false,
    };
    std::fs::write(amule.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&amule).unwrap();
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(advertising_server(listener, 1, true, seen_tx));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));

    let mut login = None;
    let mut offers = Vec::new();
    tokio::time::timeout(Duration::from_secs(25), async {
        while offers.iter().map(|(n, _)| n).sum::<u32>() < 6 {
            let (op, n, at) = seen.recv().await.unwrap();
            match op {
                0x01 => login = Some(at),
                0x15 if n > 0 => offers.push((n, at)),
                _ => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("offered only {offers:?}"));
    // The first batch waited for the advertisement.
    assert!(offers[0].1 - login.unwrap() >= Duration::from_millis(4500));
    // Then each file again, one a batch.
    assert!(offers[1..].iter().all(|(n, _)| *n == 1), "{offers:?}");
    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// The IP filter of an aMule directory: aMule's placeholders when missing,
/// `ipfilter_static.dat` winning over `ipfilter.dat`, `FilterLevel` and the
/// client/server switches, a packed list left unread.
#[test]
fn the_ip_filter_loads_as_amule_does() {
    use ed2k_formats::amule_conf::ConfFile;

    let d = TempDir::new("ipfilter");
    let dir = &d.0;
    let mut notes = Vec::new();
    let f = config::ip_filter(dir, &ConfFile::new(), &mut notes, &mut Vec::new());
    assert_eq!(f.ban_count(), 0);
    let placeholder = std::fs::read_to_string(dir.join("ipfilter.dat")).unwrap();
    assert!(placeholder.starts_with("# This file is used by aMule to store ipfilter lists"));
    assert!(placeholder.ends_with("overwritten by aMule.\n\n"));
    let placeholder = std::fs::read_to_string(dir.join("ipfilter_static.dat")).unwrap();
    assert!(placeholder.ends_with("aMule will not change this file.\n"));

    // Two lists; the static one lifts part of a blocked range.
    std::fs::write(
        dir.join("ipfilter.dat"),
        "1.0.0.0 - 1.0.0.255 , 100 , blocked\n2.0.0.0 - 2.0.0.255 , 140 , mild\nnonsense\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("ipfilter_static.dat"),
        "1.0.0.128 - 1.0.0.255 , 200 , friends\n",
    )
    .unwrap();
    let mut info = Vec::new();
    let f = config::ip_filter(dir, &ConfFile::new(), &mut Vec::new(), &mut info);
    assert!(f.blocks_client(Ipv4Addr::new(1, 0, 0, 5)));
    assert!(!f.blocks_client(Ipv4Addr::new(1, 0, 0, 200)));
    // 140 is not below the default level, 127.
    assert!(!f.blocks_client(Ipv4Addr::new(2, 0, 0, 1)));
    assert!(f.blocks_server(Ipv4Addr::new(1, 0, 0, 5)));
    assert!(
        info.iter().any(|n| n.starts_with("Loaded 2 IP-ranges")
            && n.ends_with("1 malformed lines were discarded.")),
        "{info:?}"
    );

    // A higher level blocks more; clients unfiltered, servers still.
    let conf = ConfFile::parse(
        "[eMule]\nFilterLevel=150\n[ExternalConnect]\nIpFilterClients=0\nIpFilterServers=1\n",
    );
    let f = config::ip_filter(dir, &conf, &mut Vec::new(), &mut Vec::new());
    assert!(!f.blocks_client(Ipv4Addr::new(2, 0, 0, 1)));
    assert!(f.blocks_server(Ipv4Addr::new(2, 0, 0, 1)));

    // A broken archive is not read, and says so as aMule does.
    std::fs::write(dir.join("ipfilter.dat"), b"PK\x03\x04rest of a zip").unwrap();
    let mut notes = Vec::new();
    let f = config::ip_filter(dir, &ConfFile::new(), &mut notes, &mut Vec::new());
    assert!(!f.blocks_client(Ipv4Addr::new(1, 0, 0, 5)));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("unknown format encountered")),
        "{notes:?}"
    );
    // A gzipped list is read, and left unpacked on disk (`UnpackArchive`).
    let list = b"1.0.0.0 - 1.0.0.255 , 0 , packed\n";
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, list).unwrap();
    std::fs::write(dir.join("ipfilter.dat"), gz.finish().unwrap()).unwrap();
    let f = config::ip_filter(dir, &ConfFile::new(), &mut Vec::new(), &mut Vec::new());
    assert!(f.blocks_client(Ipv4Addr::new(1, 0, 0, 5)));
    assert_eq!(std::fs::read(dir.join("ipfilter.dat")).unwrap(), list);
}

/// An IP filter update asks for the list only if newer than `ipfilter.dat`
/// when that came from the same URL (`checkDownloadNewer`), keeps the file
/// on a 304 (`HTTP_Skipped`), and asks in full again once the file was
/// deleted (`CIPFilter::CIPFilter`).
#[tokio::test]
async fn an_ip_filter_update_is_skipped_when_not_newer() {
    use ed2k_formats::amule_conf::ConfFile;

    let d = TempDir::new("ipfilter-newer");
    let dir = &d.0;
    let conf = || ConfFile::from_bytes(&std::fs::read(dir.join("amule.conf")).unwrap_or_default());
    let f = config::ip_filter(dir, &conf(), &mut Vec::new(), &mut Vec::new());
    let (url, mut seen) =
        crate::http::tests::conditional_web(b"1.0.0.0 - 1.0.0.255 , 0 , a\n").await;
    let dat = dir.join("ipfilter.dat");

    // Not downloaded before: in full, and the URL remembered.
    client::update_ip_filter(dir.clone(), url.clone(), f.clone()).await;
    assert!(!seen.recv().await.unwrap().contains("if-modified-since"));
    assert!(f.blocks_client(Ipv4Addr::new(1, 0, 0, 5)));
    assert_eq!(conf().get(config::IPFILTER_LAST_URL), Some(url.as_str()));

    // From the same URL: dated as the file, which a 304 leaves alone.
    std::fs::write(&dat, "2.0.0.0 - 2.0.0.255 , 0 , mine\n").unwrap();
    let mtime = std::fs::metadata(&dat).unwrap().modified().unwrap();
    client::update_ip_filter(dir.clone(), url.clone(), f.clone()).await;
    let head = seen.recv().await.unwrap();
    let date = crate::http::http_date(mtime).to_ascii_lowercase();
    assert!(
        head.contains(&format!("\r\nif-modified-since: {date}\r\n")),
        "{head}"
    );
    assert_eq!(
        std::fs::read_to_string(&dat).unwrap(),
        "2.0.0.0 - 2.0.0.255 , 0 , mine\n"
    );

    // From another URL: in full.
    let other = format!("{url}?mirror");
    client::update_ip_filter(dir.clone(), other.clone(), f.clone()).await;
    assert!(!seen.recv().await.unwrap().contains("if-modified-since"));
    assert_eq!(conf().get(config::IPFILTER_LAST_URL), Some(other.as_str()));
    assert!(std::fs::read_to_string(&dat).unwrap().ends_with(", a\n"));

    // The file deleted: the placeholder made, the URL forgotten.
    std::fs::remove_file(&dat).unwrap();
    config::ip_filter(dir, &conf(), &mut Vec::new(), &mut Vec::new());
    assert_eq!(conf().get(config::IPFILTER_LAST_URL), Some(""));
    client::update_ip_filter(dir.clone(), other, f.clone()).await;
    assert!(!seen.recv().await.unwrap().contains("if-modified-since"));
}

/// With loopback blocked in `ipfilter_static.dat`, the daemon neither logs
/// into a server on 127.0.0.1 nor talks to a peer connecting from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_keeps_away_from_filtered_addresses() {
    use tokio::io::AsyncReadExt;

    let d = TempDir::new("ipfilter-run");
    let amule = d.0.join("amule");
    std::fs::create_dir_all(&amule).unwrap();
    let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = srv.local_addr().unwrap().port();
    let port = free_port();
    std::fs::write(
        amule.join("amule.conf"),
        format!("[eMule]\nNick=daemon\nPort={port}\nConnectToKad=0\nConnectToED2K=1\n"),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![server([127, 0, 0, 1], server_port, None)],
        legacy_counts: false,
    };
    std::fs::write(amule.join("server.met"), met.write()).unwrap();
    std::fs::write(
        amule.join("ipfilter_static.dat"),
        "127.0.0.0 - 127.255.255.255 , 0 , loopback\n",
    )
    .unwrap();
    let loaded = config::load(&amule).unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));

    // A peer from 127.0.0.1: the connection is accepted, then closed with
    // nothing sent.
    let mut tries = 0;
    let mut peer = loop {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(s) => break s,
            Err(_) => {
                tries += 1;
                assert!(tries < 100, "the daemon never listened");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut buf))
        .await
        .expect("the daemon kept a filtered peer")
        .unwrap_or(0);
    assert_eq!(n, 0);
    // The server on 127.0.0.1 is never tried.
    assert!(
        tokio::time::timeout(Duration::from_secs(2), srv.accept())
            .await
            .is_err(),
        "the daemon connected to a filtered server"
    );

    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// `IPFilterAutoLoad`: the filter loaded at start is then updated from
/// `IPFilterURL` (`m_updateAfterLoading`); off, or with no URL, it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ip_filter_is_updated_at_start_when_asked() {
    use ed2k_formats::amule_conf::ConfFile;
    let off = ConfFile::parse(
        "[eMule]
IPFilterAutoLoad=0
",
    );
    assert_eq!(config::ipfilter_auto_update(&off), None);
    let empty = ConfFile::parse(
        "[eMule]
IPFilterAutoLoad=1
IPFilterURL=
",
    );
    assert_eq!(config::ipfilter_auto_update(&empty), None);
    let default = ConfFile::parse(
        "[eMule]
IPFilterAutoLoad=1
",
    );
    assert_eq!(
        config::ipfilter_auto_update(&default).as_deref(),
        Some(config::DEFAULT_IPFILTER_URL)
    );

    let d = TempDir::new("ipfilter-autoload");
    let amule = d.0.join("amule");
    std::fs::create_dir_all(&amule).unwrap();
    let (url, mut seen) = crate::http::tests::conditional_web(
        b"1.0.0.0 - 1.0.0.255 , 0 , fetched
",
    )
    .await;
    std::fs::write(
        amule.join("amule.conf"),
        format!(
            "[eMule]
Nick=daemon
Port={}
ConnectToKad=0
ConnectToED2K=0
             IPFilterAutoLoad=1
IPFilterURL={url}
",
            free_port()
        ),
    )
    .unwrap();
    let loaded = config::load(&amule).unwrap();
    let filter = loaded.client.ip_filter.clone().unwrap();
    assert!(!filter.blocks_client(Ipv4Addr::new(1, 0, 0, 5)));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));
    tokio::time::timeout(Duration::from_secs(10), seen.recv())
        .await
        .expect("the filter was never asked for")
        .unwrap();
    let mut tries = 0;
    while !filter.blocks_client(Ipv4Addr::new(1, 0, 0, 5)) {
        tries += 1;
        assert!(tries < 100, "the fetched filter was never applied");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// `OnlineSignature`: the daemon writes `onlinesig.dat` and `amulesig.dat`
/// in `OSDirectory` while running, and zeroes them on the way out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_online_signature_is_written_and_zeroed() {
    let d = TempDir::new("onlinesig");
    let amule = d.0.join("amule");
    let sig = d.0.join("sig");
    std::fs::create_dir_all(&amule).unwrap();
    std::fs::create_dir_all(&sig).unwrap();
    std::fs::write(
        amule.join("amule.conf"),
        format!(
            "[eMule]
Nick=signer
Port={}
ConnectToKad=0
ConnectToED2K=0
             OnlineSignature=1
OnlineSignatureUpdate=1
OSDirectory={}
",
            free_port(),
            // Backslashes are escapes in amule.conf.
            sig.display().to_string().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    let loaded = config::load(&amule).unwrap();
    assert!(loaded.client.online_sig);
    assert_eq!(loaded.client.online_sig_dir, sig);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));
    let mut tries = 0;
    while !sig.join("amulesig.dat").exists() {
        tries += 1;
        assert!(tries < 100, "no signature written");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
    let emule = std::fs::read_to_string(sig.join("onlinesig.dat")).unwrap();
    assert_eq!(emule.lines().collect::<Vec<_>>(), ["0", "0.0|0.0|0"]);
    let amule_sig = std::fs::read_to_string(sig.join("amulesig.dat")).unwrap();
    assert_eq!(amule_sig.lines().nth(10), Some("signer"));
}

/// `FollowSymlinksInShares`: on, a link below a recursive root is walked
/// as a folder (a loop walked once) and a linked file is shared; off
/// (`wxDIR_NO_FOLLOW`), links are left out.
#[cfg(unix)]
#[test]
fn links_in_the_shares_are_followed_only_when_asked() {
    use remule_core::shared::{ScanOptions, SharedFiles};
    use std::os::unix::fs::symlink;
    let d = TempDir::new("follow-links");
    let config = d.0.join("config");
    let root = d.0.join("root");
    let elsewhere = d.0.join("elsewhere");
    for p in [&config, &root, &elsewhere] {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::create_dir_all(root.join("sub")).unwrap();
    symlink(&elsewhere, root.join("linked")).unwrap();
    // A loop back to the root.
    symlink(&root, root.join("sub").join("up")).unwrap();
    std::fs::write(
        config.join("shareddir-recursive.dat"),
        format!(
            "{}
",
            root.display()
        ),
    )
    .unwrap();
    let followed = config::shared_dirs(&config, true, &Default::default());
    assert_eq!(
        followed,
        [root.clone(), root.join("linked"), root.join("sub")]
    );
    let not = config::shared_dirs(&config, false, &Default::default());
    assert_eq!(not, [root.clone(), root.join("sub")]);
    assert!(config::load(&config).unwrap().client.follow_symlinks);

    // A linked file.
    std::fs::write(elsewhere.join("real.bin"), b"data").unwrap();
    symlink(elsewhere.join("real.bin"), root.join("link.bin")).unwrap();
    let scan = |no_follow_symlinks| {
        let mut s = SharedFiles::load(&d.0).unwrap();
        s.scan(
            &ScanOptions {
                dirs: vec![root.clone()],
                no_follow_symlinks,
                ..Default::default()
            },
            1,
        )
        .to_hash
    };
    assert_eq!(scan(false), [root.join("link.bin")]);
    assert!(scan(true).is_empty());
}

/// `UseSecIdent`: read at start; off, our hellos offer no secure
/// identification (`CryptoAvailable` false).
#[test]
fn secure_identification_is_offered_only_when_asked() {
    let d = TempDir::new("sec-ident");
    assert!(
        config::load(&d.0).unwrap().client.sec_ident,
        "on by default"
    );
    std::fs::write(
        d.0.join("amule.conf"),
        "[ExternalConnect]
UseSecIdent=0
",
    )
    .unwrap();
    assert!(!config::load(&d.0).unwrap().client.sec_ident);
    let mut ours = ed2k_peer::Hello::amule(Md4Hash([1; 16]), 0, 4662, "me");
    client::sec_ident_offered(&mut ours, true);
    assert_eq!(ours.misc1.unwrap().secure_ident, 3);
    client::sec_ident_offered(&mut ours, false);
    assert_eq!(ours.misc1.unwrap().secure_ident, 0);
}

/// `CheckDiskspace` and `MinFreeDiskSpace` (megabytes) as
/// `GetMinFreeDiskSpace` reads them, at start.
#[test]
fn the_free_disk_space_kept_is_read_at_start() {
    assert_eq!(config::min_free_space(true, 500), 500 << 20);
    assert_eq!(config::min_free_space(false, 500), 0);
    let d = TempDir::new("min-free-space");
    std::fs::write(
        d.0.join("amule.conf"),
        "[eMule]
CheckDiskspace=1
MinFreeDiskSpace=7
",
    )
    .unwrap();
    assert_eq!(config::load(&d.0).unwrap().client.min_free_space, 7 << 20);
    std::fs::write(
        d.0.join("amule.conf"),
        "[eMule]
CheckDiskspace=0
",
    )
    .unwrap();
    assert_eq!(config::load(&d.0).unwrap().client.min_free_space, 0);
}

/// A new download as `AddDownload` and `CPartFile`'s constructor start it:
/// `DAPPref` on, automatic priority starting high; off, normal; paused when
/// `AddNewFilesPaused` says so.
#[test]
fn new_downloads_start_as_the_preferences_say() {
    use ed2k_formats::part_met::priority;
    let d = TempDir::new("new-download-prefs");
    let mut f = remule_core::PartFile::create(&d.0, "a.bin", Md4Hash([1; 16]), 100).unwrap();
    client::new_download_settings(&mut f, false, true);
    assert_eq!(
        (f.info().down_priority, f.info().auto_down_priority),
        (priority::HIGH, true)
    );
    assert!(!f.is_paused());
    let mut f = remule_core::PartFile::create(&d.0, "b.bin", Md4Hash([2; 16]), 100).unwrap();
    client::new_download_settings(&mut f, true, false);
    assert_eq!(
        (f.info().down_priority, f.info().auto_down_priority),
        (priority::NORMAL, false)
    );
    assert!(f.is_paused());
}

/// `KadSourceReaskMinutes` as `SetKadSourceReaskTime` keeps it: 30 to 60.
#[test]
fn kad_source_searches_are_repeated_within_amules_range() {
    assert_eq!(client::kad_reask(0), Duration::from_secs(30 * 60));
    assert_eq!(client::kad_reask(45), Duration::from_secs(45 * 60));
    assert_eq!(client::kad_reask(600), Duration::from_secs(60 * 60));
}

/// `KadMaxSourceSearches` as `SetKadMaxSourceSearches` keeps it: 5 to 50.
#[test]
fn kad_source_searches_at_once_within_amules_range() {
    assert_eq!(client::kad_max_searches(0), 5);
    assert_eq!(client::kad_max_searches(30), 30);
    assert_eq!(client::kad_max_searches(1000), 50);
}

/// `ExcludeSharePatterns` from `amule.conf`: aMule's defaults when it
/// says nothing; the folders below a recursive root whose names match are
/// left out with all they hold (`ExpandRecursiveRoot`), the root itself
/// never.
#[test]
fn share_exclusion_is_read_and_prunes_recursive_folders() {
    let d = TempDir::new("load-exclude");
    let dir = &d.0;
    let shared = dir.join(".Trashes");
    for sub in ["keep/deep", "Backup/old", ".fseventsd"] {
        std::fs::create_dir_all(shared.join(sub)).unwrap();
    }
    std::fs::write(
        dir.join("shareddir-recursive.dat"),
        format!("{}\n", shared.display()),
    )
    .unwrap();

    // Nothing in amule.conf: the default patterns, as globs.
    let l = config::load(dir).unwrap();
    let c = &l.client;
    assert_eq!(
        c.share_exclude,
        remule_core::share_exclude::ShareExclude::amule_default()
    );
    assert_eq!(
        c.share,
        [
            shared.clone(),
            shared.join("Backup"),
            shared.join("Backup/old"),
            shared.join("keep"),
            shared.join("keep/deep"),
        ]
    );

    std::fs::write(
        dir.join("amule.conf"),
        "[eMule]\nExcludeSharePatterns=^back\nExcludeSharePatternsUseRegex=1\n",
    )
    .unwrap();
    let l = config::load(dir).unwrap();
    let c = &l.client;
    assert!(c.share_exclude.matches("BACKUP"));
    assert_eq!(
        c.share,
        [
            shared.clone(),
            shared.join(".fseventsd"),
            shared.join("keep"),
            shared.join("keep/deep"),
        ]
    );

    // Empty: nothing left out.
    std::fs::write(dir.join("amule.conf"), "[eMule]\nExcludeSharePatterns=\n").unwrap();
    let l = config::load(dir).unwrap();
    assert!(!l.client.share_exclude.is_active());
    assert_eq!(l.client.share.len(), 6);
}

/// A scripted eD2k server that answers every login with a LowID and
/// reports what arrives as (`server`, opcode).
async fn lowid_server(
    listener: tokio::net::TcpListener,
    server: usize,
    seen: tokio::sync::mpsc::UnboundedSender<(usize, u8)>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    while let Ok((mut s, _)) = listener.accept().await {
        let seen = seen.clone();
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 5];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                let len = u32::from_le_bytes(head[1..5].try_into().unwrap()) as usize;
                let mut body = vec![0u8; len];
                if len == 0 || s.read_exact(&mut body).await.is_err() {
                    return;
                }
                let _ = seen.send((server, body[0]));
                // OP_LOGINREQUEST: OP_IDCHANGE with LowID 5.
                let id_change = [0xE3, 5, 0, 0, 0, 0x40, 5, 0, 0, 0];
                if body[0] == 0x01 && s.write_all(&id_change).await.is_err() {
                    return;
                }
            }
        });
    }
}

/// `SmartIdCheck` (on by default): with `SmartIdState` at 3, the first
/// LowID is refused and the next server tried, whose LowID is then taken;
/// the state is written back to `amule.conf` as it changes.
/// One attempt at a time (`SafeServerConnect`), so which server is
/// refused is known.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lowid_after_a_highid_is_refused_once_more() {
    let d = TempDir::new("smart-id");
    let amule = d.0.join("amule");
    std::fs::create_dir_all(amule.join("Incoming")).unwrap();
    std::fs::write(amule.join("Incoming").join("shared.bin"), vec![7u8; 5000]).unwrap();
    let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (port_a, port_b) = (
        a.local_addr().unwrap().port(),
        b.local_addr().unwrap().port(),
    );
    std::fs::write(
        amule.join("amule.conf"),
        format!(
            "[eMule]\nNick=daemon\nPort={}\nConnectToKad=0\nConnectToED2K=1\nSmartIdState=3\n\
             SafeServerConnect=1\n",
            free_port()
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![
            server([127, 0, 0, 1], port_a, None),
            server([127, 0, 0, 1], port_b, None),
        ],
        legacy_counts: false,
    };
    std::fs::write(amule.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&amule).unwrap();
    assert_eq!(
        loaded.client.smart_id,
        crate::server_conn::SmartId { on: true, state: 3 }
    );
    let first = *loaded.client.servers.first().unwrap();

    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(lowid_server(a, 0, seen_tx.clone()));
    tokio::spawn(lowid_server(b, 1, seen_tx));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));

    // The files are offered only to the server whose LowID was taken.
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        while !got.iter().any(|(_, op)| *op == 0x15) {
            got.push(seen.recv().await.unwrap());
        }
    })
    .await
    .unwrap_or_else(|_| panic!("got only {got:x?}"));
    let refused = usize::from(first.port() != port_a);
    assert_eq!(
        got,
        [(refused, 0x01), (1 - refused, 0x01), (1 - refused, 0x15)]
    );
    let conf = std::fs::read_to_string(amule.join("amule.conf")).unwrap();
    assert!(conf.contains("SmartIdState=0"), "{conf}");

    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// `SafeServerConnect` off (aMule's default): while the first server sits
/// on the login, a second attempt starts within a second or so and logs
/// in, long before the first attempt would time out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_server_is_tried_while_the_first_is_silent() {
    let d = TempDir::new("two-at-once");
    let amule = d.0.join("amule");
    std::fs::create_dir_all(amule.join("Incoming")).unwrap();
    std::fs::write(amule.join("Incoming").join("shared.bin"), vec![7u8; 5000]).unwrap();
    let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (port_a, port_b) = (
        a.local_addr().unwrap().port(),
        b.local_addr().unwrap().port(),
    );
    std::fs::write(
        amule.join("amule.conf"),
        format!(
            "[eMule]\nNick=daemon\nPort={}\nConnectToKad=0\nConnectToED2K=1\n",
            free_port()
        ),
    )
    .unwrap();
    let met = ServerMet {
        version: 0x0E,
        servers: vec![
            server([127, 0, 0, 1], port_a, None),
            server([127, 0, 0, 1], port_b, None),
        ],
        legacy_counts: false,
    };
    std::fs::write(amule.join("server.met"), met.write()).unwrap();
    let loaded = config::load(&amule).unwrap();
    assert!(!loaded.client.safe_connect);
    // The server tried first stays silent; the other answers.
    let (silent, answering) = if loaded.client.servers[0].port() == port_a {
        (a, b)
    } else {
        (b, a)
    };
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            held.push(s);
        }
    });
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(lowid_server(answering, 1, seen_tx));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(client::run(loaded.client, Vec::new(), Vec::new(), async {
        let _ = stop_rx.await;
    }));

    // Logged in and offering, well inside the first attempt's 25 s.
    let started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(10), async {
        while seen.recv().await.unwrap() != (1, 0x15) {}
    })
    .await
    .expect("no login to the second server");
    assert!(started.elapsed() < Duration::from_secs(10));

    stop_tx.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// `CProxyData` from `amule.conf`: on with a host and a known type; off,
/// with no host or an unknown type, none.
#[test]
fn the_proxy_is_read_as_amule_stores_it() {
    use ed2k_formats::amule_conf::ConfFile;
    use remule_net::proxy::ProxyKind;
    let p = |text: &str| config::proxy(&ConfFile::parse(text));
    let on = "[Proxy]\nProxyEnableProxy=1\nProxyName=proxy.lan\n";
    let socks5 = p(on).unwrap();
    assert_eq!(
        (socks5.kind, socks5.host.as_str(), socks5.port, socks5.auth),
        (ProxyKind::Socks5, "proxy.lan", 1080, None)
    );
    let http = p(&format!(
        "{on}ProxyType=2\nProxyPort=3128\nProxyEnablePassword=1\nProxyUser=u\nProxyPassword=pw\n"
    ))
    .unwrap();
    assert_eq!(http.kind, ProxyKind::Http);
    assert_eq!(http.port, 3128);
    assert_eq!(http.auth, Some(("u".to_owned(), "pw".to_owned())));
    assert_eq!(
        p(&format!("{on}ProxyType=3\n")).unwrap().kind,
        ProxyKind::Socks4a
    );
    assert!(p("[Proxy]\nProxyEnableProxy=0\nProxyName=proxy.lan\n").is_none());
    assert!(p("[Proxy]\nProxyEnableProxy=1\n").is_none(), "no host");
    assert!(p(&format!("{on}ProxyType=9\n")).is_none(), "unknown type");
}

/// `CryptoPaddingLenght` (aMule's spelling): read at start, 254 without it.
#[test]
fn the_obfuscation_padding_is_read_as_amule_keeps_it() {
    let d = TempDir::new("padding");
    assert_eq!(config::load(&d.0).unwrap().client.crypt_padding, 254);
    std::fs::write(
        d.0.join("amule.conf"),
        "[Obfuscation]\nCryptoPaddingLenght=16\n",
    )
    .unwrap();
    assert_eq!(config::load(&d.0).unwrap().client.crypt_padding, 16);
}

/// `CryptoKadUDPKey`: made once and kept, so the keys others hold for us
/// stay good from one start to the next.
#[test]
fn the_kad_udp_key_is_kept_across_starts() {
    let d = TempDir::new("kadkey");
    let first = config::load(&d.0).unwrap().client.kad_udp_key;
    let saved = std::fs::read_to_string(d.0.join("amule.conf")).unwrap();
    assert!(
        saved.contains(&format!("CryptoKadUDPKey={first}")),
        "{saved}"
    );
    assert_eq!(config::load(&d.0).unwrap().client.kad_udp_key, first);
}

/// aMule 2.x's `ExecOnCompletion` and its command: the download-completed
/// event's core command where it is not set, the old keys removed.
#[test]
fn exec_on_completion_becomes_the_download_completed_event() {
    let d = TempDir::new("exec-on-completion");
    std::fs::write(
        d.0.join("amule.conf"),
        "[eMule]\nExecOnCompletion=1\nExecOnCompletionCommand=notify %NAME\n\
         [Obfuscation]\nCryptoKadUDPKey=7\n",
    )
    .unwrap();
    let loaded = config::load(&d.0).unwrap();
    assert_eq!(
        loaded
            .client
            .user_events
            .command(ed2k_formats::user_events::Event::DownloadCompleted),
        Some("notify %NAME")
    );
    let saved = std::fs::read_to_string(d.0.join("amule.conf")).unwrap();
    assert!(!saved.contains("ExecOnCompletion"), "{saved}");
    assert!(saved.contains("CoreCommand=notify %NAME"), "{saved}");
    // Set already: the event's own settings win.
    std::fs::write(
        d.0.join("amule.conf"),
        "[eMule]\nExecOnCompletion=1\nExecOnCompletionCommand=old\n\
         [UserEvents/DownloadCompleted]\nCoreEnabled=0\nCoreCommand=new\n\
         [Obfuscation]\nCryptoKadUDPKey=7\n",
    )
    .unwrap();
    let loaded = config::load(&d.0).unwrap();
    assert_eq!(
        loaded
            .client
            .user_events
            .command(ed2k_formats::user_events::Event::DownloadCompleted),
        None
    );
}

/// Load-time fix-ups as aMule makes them: `MaxConnectionsPerFiveSeconds`
/// at the old default 20 bumped to 50 once (a marker keeps a later 20), and
/// a padding past 254 made a random length below it.
#[test]
fn old_defaults_are_bumped_once() {
    let d = TempDir::new("bump");
    std::fs::write(
        d.0.join("amule.conf"),
        "[eMule]\nMaxConnectionsPerFiveSeconds=20\n[Obfuscation]\nCryptoPaddingLenght=255\n",
    )
    .unwrap();
    let l = config::load(&d.0).unwrap();
    assert!(l.client.crypt_padding < 254);
    let saved = std::fs::read_to_string(d.0.join("amule.conf")).unwrap();
    assert!(saved.contains("MaxConnectionsPerFiveSeconds=50"), "{saved}");
    assert!(saved.contains("MaxConPerFiveDefaultBumped=1"), "{saved}");
    // Set to 20 again by the user: left.
    let again = saved.replace(
        "MaxConnectionsPerFiveSeconds=50",
        "MaxConnectionsPerFiveSeconds=20",
    );
    std::fs::write(d.0.join("amule.conf"), &again).unwrap();
    config::load(&d.0).unwrap();
    let kept = std::fs::read_to_string(d.0.join("amule.conf")).unwrap();
    assert!(kept.contains("MaxConnectionsPerFiveSeconds=20"), "{kept}");
}

/// `CCanceledFileList`: a cancelled download is kept in canceled.met,
/// sorted, across starts; completed, it leaves the list.
#[test]
fn cancelled_downloads_are_remembered() {
    use crate::client::Canceled;
    let d = TempDir::new("canceled");
    let (a, b) = (Md4Hash([2; 16]), Md4Hash([1; 16]));
    let mut c = Canceled::load(&d.0);
    c.add(a);
    c.add(b);
    let again = Canceled::load(&d.0);
    assert!(again.contains(&a) && again.contains(&b));
    let m = ed2k_formats::canceled_met::CanceledMet::read(
        &std::fs::read(d.0.join("canceled.met")).unwrap(),
    )
    .unwrap();
    assert_eq!(m.hashes, [b, a], "sorted, as aMule's set writes them");
    c.remove(&a);
    assert!(!Canceled::load(&d.0).contains(&a));
}

/// `IsFileExisting`: a shared file on the disk is not downloaded again; one
/// deleted from the disk is unshared and may be (aMule #815).
#[test]
fn a_shared_file_gone_from_the_disk_can_be_downloaded_again() {
    use remule_core::shared::SharedFiles;
    let d = TempDir::new("gone");
    let file = d.0.join("a.bin");
    std::fs::write(&file, vec![1u8; 1000]).unwrap();
    let hashes = ed2k_hash::hash_reader(std::fs::File::open(&file).unwrap()).unwrap();
    let mut sh = SharedFiles::load(&d.0).unwrap();
    sh.add_hashed(&file, &hashes, 1, 1);
    assert!(client::already_have(&mut sh, &hashes.ed2k, "a.bin"));
    std::fs::remove_file(&file).unwrap();
    assert!(!client::already_have(&mut sh, &hashes.ed2k, "a.bin"));
    assert!(
        sh.files().iter().all(|(f, _)| f.hash != hashes.ed2k),
        "unshared"
    );
}

/// #1596: the keys aMule stopped using are removed at load, the rest kept.
#[test]
fn unused_keys_are_dropped_at_load() {
    let tmp = std::env::temp_dir().join(format!("remuled-unused-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        tmp.join("amule.conf"),
        "[eMule]\nNick=kept\nDateTimeFormat=%A\nShowAllNotCats=1\nSplitterbarPosition=75\n",
    )
    .unwrap();
    config::load(&tmp).unwrap();
    let saved = std::fs::read_to_string(tmp.join("amule.conf")).unwrap();
    assert!(saved.contains("Nick=kept"), "{saved}");
    for k in ["DateTimeFormat", "ShowAllNotCats", "SplitterbarPosition"] {
        assert!(!saved.contains(k), "{saved}");
    }
    std::fs::remove_dir_all(&tmp).unwrap();
}

/// `TestSocketBindInterface`'s three warnings, by what went wrong.
#[test]
fn interface_failures_are_told_as_amule_tells_them() {
    use std::io::{Error, ErrorKind};
    let w = |k| crate::client::interface_warning("tun9", &Error::new(k, "x"));
    assert!(w(ErrorKind::NotFound).contains("'tun9' was not found"));
    assert!(w(ErrorKind::PermissionDenied).contains("requires elevated privileges"));
    assert!(w(ErrorKind::Other).starts_with("WARNING: could not bind to network interface 'tun9'"));
    // The real thing: an interface that is not there.
    let e = remule_net::Egress::default()
        .with_interface("no-such-if0")
        .check_interface()
        .unwrap_err();
    assert!(crate::client::interface_warning("no-such-if0", &e).contains("was not found"));
}

/// `IsFirewalledKadUDP` (aMule-org #2599): Kad's UDP is told firewalled
/// while not connected and until the test has a verified answer; open only
/// once verified open.
#[test]
fn kad_udp_reads_firewalled_until_verified() {
    use crate::client::kad_udp_firewalled;
    assert!(kad_udp_firewalled(false, true, false));
    assert!(kad_udp_firewalled(true, false, false));
    assert!(kad_udp_firewalled(true, true, true));
    assert!(!kad_udp_firewalled(true, true, false));
}

/// The buddy search waits for a shared file, a download counting as one
/// as aMule's part files do (aMule-org #2459).
#[test]
fn a_download_counts_as_a_shared_file_for_the_buddy_search() {
    use crate::client::has_shared_file;
    assert!(!has_shared_file(0, 0));
    assert!(has_shared_file(0, 1), "only downloading");
    assert!(has_shared_file(3, 0));
}
