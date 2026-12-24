// SPDX-License-Identifier: GPL-2.0-or-later
//! The preferences over external connections ([`crate::prefs`]): the pages
//! as aMule builds them, and changes applied, refused and saved.

use std::path::{Path, PathBuf};

use ed2k_formats::amule_conf::ConfFile;
use remule_ec::codes::*;
use remule_ec::{Packet, Tag};

use crate::prefs::{ul_dl_ratio, PrefStore, Runtime, DEFAULT_TCP_PORT};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("remuled-prefs-{name}-{}", std::process::id()));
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

fn conf(dir: &Path) -> ConfFile {
    ConfFile::from_bytes(&std::fs::read(dir.join("amule.conf")).unwrap_or_default())
}

fn store(dir: &Path, amule_conf: &str) -> PrefStore {
    std::fs::write(dir.join("amule.conf"), amule_conf).unwrap();
    PrefStore::load(
        dir,
        &conf(dir),
        &Runtime {
            user_hash: [7; 16],
            incoming: dir.join("in").display().to_string(),
            temp: dir.join("tmp").display().to_string(),
            shared: vec!["/a".into(), "/b".into()],
            max_connections: 500,
            listening: (0, 0),
        },
    )
}

fn get(s: &PrefStore, selection: u32) -> Packet {
    s.reply(
        &Packet::new(EC_OP_GET_PREFERENCES)
            .with_detail(EC_DETAIL_UPDATE)
            .with(Tag::int(EC_TAG_SELECT_PREFS, selection.into())),
    )
}

fn set(s: &mut PrefStore, page: Tag) -> Packet {
    s.apply(
        &Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(page),
    )
}

/// `KadMaxServedBuddies` reaches the queues, held to 4..16 (aMule-org
/// #2457).
#[test]
fn kad_max_served_buddies_is_read_within_its_range() {
    let d = TempDir::new("served-buddies");
    for (conf, want) in [
        ("", 8),
        ("KadMaxServedBuddies=12\n", 12),
        ("KadMaxServedBuddies=99\n", 16),
        ("KadMaxServedBuddies=1\n", 4),
    ] {
        let s = store(&d.0, &format!("[eMule]\n{conf}"));
        assert_eq!(s.tuning().max_served_buddies, want, "{conf:?}");
    }
}

/// With no folder in `allowed-remote-dirs.dat` the daemon names the file
/// at startup (aMule-org #2172); comments alone list none.
#[test]
fn a_missing_or_empty_allowed_remote_dirs_is_named() {
    let d = TempDir::new("no-roots");
    assert_eq!(
        crate::prefs::no_allowed_remote_dirs(&d.0),
        Some(d.0.join("allowed-remote-dirs.dat"))
    );
    std::fs::write(d.0.join("allowed-remote-dirs.dat"), "# none yet\n").unwrap();
    assert!(crate::prefs::no_allowed_remote_dirs(&d.0).is_some());
    std::fs::write(d.0.join("allowed-remote-dirs.dat"), "/srv\n").unwrap();
    assert_eq!(crate::prefs::no_allowed_remote_dirs(&d.0), None);
}

#[test]
fn the_pages_are_the_ones_asked_for_with_amule_conf_s_values() {
    let d = TempDir::new("pages");
    std::fs::write(d.0.join("allowed-remote-dirs.dat"), "# roots\n/srv\n").unwrap();
    std::fs::write(
        d.0.join("addresses.dat"),
        "http://one/server.met\nhttp://two/\n",
    )
    .unwrap();
    // The shared folders as their lists say now.
    std::fs::write(d.0.join("shareddir-explicit.dat"), "/a\n").unwrap();
    std::fs::write(d.0.join("shareddir-recursive.dat"), "/b\n").unwrap();
    let s = store(
        &d.0,
        "[eMule]\nNick=me\nMaxUpload=50\nUDPEnable=0\nReconnect=0\nFileBufferSizePref=2\n\
         GeoIPSource=maxmind\nSeeShare=0\n",
    );
    let r = get(&s, EC_PREFS_GENERAL | EC_PREFS_CONNECTIONS);
    assert_eq!(r.opcode, EC_OP_SET_PREFERENCES);
    let g = r.tag(EC_TAG_PREFS_GENERAL).unwrap();
    assert_eq!(g.child_str(EC_TAG_USER_NICK), "me");
    assert_eq!(g.child(EC_TAG_USER_HASH).unwrap().as_hash(), Some([7; 16]));
    assert_eq!(g.child_int(EC_TAG_GENERAL_VERSION_CHECK_AVAILABLE), 1);
    let c = r.tag(EC_TAG_PREFS_CONNECTIONS).unwrap();
    assert_eq!(c.child_int(EC_TAG_CONN_MAX_UL), 50);
    assert_eq!(c.child_int(EC_TAG_CONN_MAX_CONN), 500);
    // Flags present when on: UDP off is UDP_DISABLE on.
    assert!(c.has(EC_TAG_CONN_UDP_DISABLE));
    assert!(!c.has(EC_TAG_CONN_RECONNECT) && c.has(EC_TAG_CONN_AUTOCONNECT));
    // A password is never told.
    assert!(!c.has(EC_TAG_PROXY_PASSWORD));
    assert!(r.tag(EC_TAG_PREFS_FILES).is_none(), "only what was asked");

    let r = get(
        &s,
        EC_PREFS_DIRECTORIES
            | EC_PREFS_SERVERS
            | EC_PREFS_CORETWEAKS
            | EC_PREFS_IP2COUNTRY
            | EC_PREFS_SECURITY
            | EC_PREFS_REMOTECONTROLS
            | EC_PREFS_KADEMLIA,
    );
    let dirs = r.tag(EC_TAG_PREFS_DIRECTORIES).unwrap();
    assert_eq!(
        dirs.child_str(EC_TAG_DIRECTORIES_INCOMING),
        d.0.join("in").display().to_string()
    );
    let shared = dirs.child(EC_TAG_DIRECTORIES_SHARED).unwrap();
    assert_eq!(shared.as_int(), 2);
    assert_eq!(shared.children[1].as_str(), "/b");
    let roots = dirs.child(EC_TAG_DIRECTORIES_ALLOWED_ROOTS).unwrap();
    assert_eq!(
        (roots.as_int(), roots.children[0].as_str()),
        (1, "/srv".to_string())
    );
    let srv = r.tag(EC_TAG_PREFS_SERVERS).unwrap();
    assert_eq!(
        srv.child(EC_TAG_SERVERS_URL_LIST).unwrap().children.len(),
        2
    );
    assert_eq!(
        srv.child_str(EC_TAG_SERVERS_UPDATE_URL),
        "http://one/server.met"
    );
    // Stored in 15000-byte steps.
    let tw = r.tag(EC_TAG_PREFS_CORETWEAKS).unwrap();
    assert_eq!(tw.child_int(EC_TAG_CORETW_FILEBUFFER), 30000);
    assert_eq!(tw.child_int(EC_TAG_CORETW_SOURCE_REASK_MS), 15 * 60000);
    assert!(tw.has(EC_TAG_CORETW_WRITE_BUFFER_LIMIT_MIB));
    assert!(
        tw.has(EC_TAG_CORETW_DEBUG_CATEGORIES),
        "aMule's debug categories"
    );
    assert_eq!(
        r.tag(EC_TAG_PREFS_IP2COUNTRY)
            .unwrap()
            .child_int(EC_TAG_IP2COUNTRY_SOURCE),
        1
    );
    assert_eq!(
        r.tag(EC_TAG_PREFS_SECURITY)
            .unwrap()
            .child_int(EC_TAG_SECURITY_CAN_SEE_SHARES),
        0
    );
    let rc = r.tag(EC_TAG_PREFS_REMOTECTRL).unwrap();
    assert_eq!(rc.child_int(EC_TAG_EXTERNALCONN_PASSWD_SET), 1);
    assert_eq!(rc.child_int(EC_TAG_EXTERNALCONN_PORT), 4712);
    assert_eq!(
        r.tag(EC_TAG_PREFS_KADEMLIA)
            .unwrap()
            .child_int(EC_TAG_KADEMLIA_PROTOCOL10),
        1
    );
}

#[test]
fn a_change_is_applied_saved_and_read_back() {
    let d = TempDir::new("apply");
    let mut s = store(&d.0, "[eMule]\nNick=me\n");
    let r = set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CONNECTIONS)
            .with(Tag::int(EC_TAG_CONN_MAX_UL, 42))
            // Flags by value at FULL.
            .with(Tag::int(EC_TAG_CONN_AUTOCONNECT, 0))
            .with(Tag::int(EC_TAG_CONN_UDP_DISABLE, 1))
            .with(Tag::string(EC_TAG_PROXY_PASSWORD, "s3cret")),
    );
    assert_eq!(r.opcode, EC_OP_NOOP);
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CORETWEAKS)
            .with(Tag::int(EC_TAG_CORETW_FILEBUFFER, 45000))
            .with(Tag::int(EC_TAG_CORETW_KAD_REASK_MS, 31 * 60000)),
    );
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_IP2COUNTRY).with(Tag::int(EC_TAG_IP2COUNTRY_SOURCE, 2)),
    );
    let c = get(&s, EC_PREFS_CONNECTIONS);
    let c = c.tag(EC_TAG_PREFS_CONNECTIONS).unwrap();
    assert_eq!(c.child_int(EC_TAG_CONN_MAX_UL), 42);
    assert!(!c.has(EC_TAG_CONN_AUTOCONNECT) && c.has(EC_TAG_CONN_UDP_DISABLE));
    assert!(!c.has(EC_TAG_PROXY_PASSWORD));

    // In amule.conf as aMule keeps them.
    let f = conf(&d.0);
    assert_eq!(f.get("/eMule/MaxUpload"), Some("42"));
    assert_eq!(f.get("/eMule/Autoconnect"), Some("0"));
    assert_eq!(f.get("/eMule/UDPEnable"), Some("0"));
    assert_eq!(f.get("/eMule/FileBufferSizePref"), Some("3"));
    assert_eq!(f.get("/eMule/KadSourceReaskMinutes"), Some("31"));
    assert_eq!(f.get("/eMule/GeoIPSource"), Some("custom"));
    assert_eq!(f.get("/Proxy/ProxyPassword"), Some("s3cret"));
    assert_eq!(f.get("/eMule/Nick"), Some("me"), "the rest kept");

    // And read back so after a restart.
    let again = PrefStore::load(&d.0, &f, &Runtime::default());
    let t = get(&again, EC_PREFS_CORETWEAKS);
    let t = t.tag(EC_TAG_PREFS_CORETWEAKS).unwrap();
    assert_eq!(t.child_int(EC_TAG_CORETW_FILEBUFFER), 45000);
    assert_eq!(t.child_int(EC_TAG_CORETW_KAD_REASK_MS), 31 * 60000);
}

#[test]
fn read_only_and_daemon_local_settings_are_not_changed() {
    let d = TempDir::new("readonly");
    let mut s = store(&d.0, "");
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_REMOTECTRL)
            .with(Tag::int(EC_TAG_EXTERNALCONN_PORT, 1))
            .with(Tag::int(EC_TAG_WEBSERVER_REFRESH, 99)),
    );
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_ONLINESIG)
            .with(Tag::string(EC_TAG_ONLINESIG_DIRECTORY, "/elsewhere")),
    );
    let r = get(&s, EC_PREFS_REMOTECONTROLS | EC_PREFS_ONLINESIG);
    let rc = r.tag(EC_TAG_PREFS_REMOTECTRL).unwrap();
    assert_eq!(rc.child_int(EC_TAG_EXTERNALCONN_PORT), 4712);
    assert_eq!(rc.child_int(EC_TAG_WEBSERVER_REFRESH), 99);
    assert_eq!(
        r.tag(EC_TAG_PREFS_ONLINESIG)
            .unwrap()
            .child_str(EC_TAG_ONLINESIG_DIRECTORY),
        d.0.display().to_string()
    );
}

#[test]
fn a_flag_left_out_is_off_below_full_detail() {
    let d = TempDir::new("detail");
    let mut s = store(&d.0, "");
    s.apply(
        &Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_WEB)
            .with(Tag::empty(EC_TAG_PREFS_FILES).with(Tag::empty(EC_TAG_FILES_NEW_PAUSED))),
    );
    let f = get(&s, EC_PREFS_FILES);
    let f = f.tag(EC_TAG_PREFS_FILES).unwrap();
    assert!(f.has(EC_TAG_FILES_NEW_PAUSED));
    // ICH is on by default, and was not in the request.
    assert!(!f.has(EC_TAG_FILES_ICH_ENABLED));
}

#[test]
fn amule_s_rules_for_ports_and_limits() {
    let d = TempDir::new("rules");
    let mut s = store(&d.0, "");
    let conn = |s: &PrefStore, tag: u16| {
        get(s, EC_PREFS_CONNECTIONS)
            .tag(EC_TAG_PREFS_CONNECTIONS)
            .unwrap()
            .child_int(tag)
    };
    // TCP+3 past 65535: the default port (here the one already set).
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_CONN_TCP_PORT, 65534)),
    );
    assert_eq!(conn(&s, EC_TAG_CONN_TCP_PORT), u64::from(DEFAULT_TCP_PORT));
    // A low upload limit caps the download limit.
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CONNECTIONS)
            .with(Tag::int(EC_TAG_CONN_MAX_UL, 3))
            .with(Tag::int(EC_TAG_CONN_MAX_DL, 100)),
    );
    assert_eq!(conn(&s, EC_TAG_CONN_MAX_DL), 9);
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_CONN_SLOT_ALLOCATION, 0)),
    );
    assert_eq!(conn(&s, EC_TAG_CONN_SLOT_ALLOCATION), 1);

    assert_eq!(ul_dl_ratio(0, 0), 0);
    assert_eq!(ul_dl_ratio(3, 0), 9);
    assert_eq!(ul_dl_ratio(3, 5), 5);
    assert_eq!(ul_dl_ratio(5, 100), 20);
    assert_eq!(ul_dl_ratio(10, 100), 100);
}

/// `RebindP2PSockets`: ports that would clash are refused, the old ones
/// kept and the rest applied.
#[test]
fn clashing_ports_are_refused() {
    let d = TempDir::new("port-clash");
    let mut s = store(
        &d.0,
        "[eMule]\nPort=4662\nUDPPort=4672\n[ExternalConnect]\nECPort=4712\n",
    );
    let conn = |s: &PrefStore, tag: u16| {
        get(s, EC_PREFS_CONNECTIONS)
            .tag(EC_TAG_PREFS_CONNECTIONS)
            .unwrap()
            .child_int(tag)
    };
    for (tcp, udp, why) in [
        (4712, 4672, "conflicts with the External Connections port"),
        (4669, 4672, "conflicts with the server UDP port (TCP+3)"),
        (4662, 4665, "conflicts with the server UDP port (TCP+3)"),
    ] {
        let r = set(
            &mut s,
            Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                .with(Tag::int(EC_TAG_CONN_TCP_PORT, tcp))
                .with(Tag::int(EC_TAG_CONN_UDP_PORT, udp))
                .with(Tag::int(EC_TAG_CONN_MAX_UL, 55)),
        );
        assert_eq!(r.opcode, EC_OP_FAILED);
        assert!(r.message().unwrap().contains(why), "{r:?}");
        assert!(r.message().unwrap().contains("No sockets were changed."));
        assert_eq!(conn(&s, EC_TAG_CONN_TCP_PORT), 4662);
        assert_eq!(conn(&s, EC_TAG_CONN_UDP_PORT), 4672);
        assert_eq!(conn(&s, EC_TAG_CONN_MAX_UL), 55);
    }
    assert!(crate::prefs::rebind_refusal(65533, 0, 4712).is_some());
    assert!(crate::prefs::rebind_refusal(4662, 4672, 4712).is_none());
}

#[test]
fn a_port_in_use_is_refused_and_the_rest_applied() {
    let d = TempDir::new("port");
    let mut s = store(&d.0, "[eMule]\nPort=4662\n");
    let held = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let r = set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CONNECTIONS)
            .with(Tag::int(EC_TAG_CONN_TCP_PORT, port.into()))
            .with(Tag::int(EC_TAG_CONN_MAX_UL, 77)),
    );
    assert_eq!(r.opcode, EC_OP_FAILED);
    assert!(
        r.message().unwrap().contains(&format!("TCP port {port}")),
        "{r:?}"
    );
    let c = get(&s, EC_PREFS_CONNECTIONS);
    let c = c.tag(EC_TAG_PREFS_CONNECTIONS).unwrap();
    assert_eq!(c.child_int(EC_TAG_CONN_TCP_PORT), 4662);
    assert_eq!(c.child_int(EC_TAG_CONN_MAX_UL), 77);
    assert_eq!(conf(&d.0).get("/eMule/Port"), Some("4662"));

    // The port the daemon itself listens on is its own to go back to.
    let mut s = PrefStore::load(
        &d.0,
        &conf(&d.0),
        &Runtime {
            listening: (port, 0),
            ..Default::default()
        },
    );
    let r = set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_CONN_TCP_PORT, port.into())),
    );
    assert_eq!(r.opcode, EC_OP_NOOP, "{r:?}");
}

#[test]
fn folders_move_only_inside_the_allowed_roots() {
    let d = TempDir::new("dirs");
    let inside = d.0.join("root").join("downloads");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::write(
        d.0.join("allowed-remote-dirs.dat"),
        format!("{}\n", d.0.join("root").display()),
    )
    .unwrap();
    let mut s = store(&d.0, "");
    let current = d.0.join("in").display().to_string();
    let dirs = |s: &PrefStore| {
        get(s, EC_PREFS_DIRECTORIES | EC_PREFS_ONLINESIG)
            .tag(EC_TAG_PREFS_DIRECTORIES)
            .unwrap()
            .child_str(EC_TAG_DIRECTORIES_INCOMING)
    };
    // The current value passes, whatever the roots.
    let r = set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_DIRECTORIES)
            .with(Tag::string(EC_TAG_DIRECTORIES_INCOMING, &current)),
    );
    assert_eq!(r.opcode, EC_OP_NOOP);
    // Outside: refused, named with reason 3; the rest applied.
    let r = s.apply(
        &Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(
                Tag::empty(EC_TAG_PREFS_DIRECTORIES)
                    .with(Tag::string(EC_TAG_DIRECTORIES_INCOMING, "/outside")),
            )
            .with(Tag::empty(EC_TAG_PREFS_ONLINESIG).with(Tag::int(EC_TAG_ONLINESIG_UPDATE, 321))),
    );
    assert_eq!(r.opcode, EC_OP_FAILED);
    let rejected = r.tag(EC_TAG_SHAREDDIR_REJECTED).unwrap();
    assert_eq!(rejected.as_str(), "/outside");
    assert_eq!(rejected.child_int(EC_TAG_SHAREDDIR_ERROR), 3);
    assert_eq!(dirs(&s), current);
    assert_eq!(
        get(&s, EC_PREFS_ONLINESIG)
            .tag(EC_TAG_PREFS_ONLINESIG)
            .unwrap()
            .child_int(EC_TAG_ONLINESIG_UPDATE),
        321
    );
    // Inside: taken, as its canonical path.
    let r = set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_DIRECTORIES).with(Tag::string(
            EC_TAG_DIRECTORIES_INCOMING,
            &inside.display().to_string(),
        )),
    );
    assert_eq!(r.opcode, EC_OP_NOOP);
    assert_eq!(
        dirs(&s),
        crate::prefs::canonical(&inside).display().to_string()
    );
}

#[test]
fn server_list_urls_and_the_ip_filter_url_are_kept() {
    let d = TempDir::new("urls");
    let mut s = store(&d.0, "");
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_SERVERS).with(
            Tag::int(EC_TAG_SERVERS_URL_LIST, 2)
                .with(Tag::string(EC_TAG_STRING, "http://a/"))
                .with(Tag::string(EC_TAG_STRING, "http://b/")),
        ),
    );
    assert_eq!(
        std::fs::read_to_string(d.0.join("addresses.dat")).unwrap(),
        "http://a/\nhttp://b/\n"
    );
    assert_eq!(
        s.ipfilter_url(),
        "https://upd.emule-security.org/ipfilter.zip",
        "aMule's default"
    );
    s.set_ipfilter_url("http://example/ipfilter.dat");
    assert_eq!(
        conf(&d.0).get("/eMule/IPFilterURL"),
        Some("http://example/ipfilter.dat")
    );
}

#[test]
fn containment_is_judged_as_amule_judges_it() {
    use crate::prefs::{canonical_for_containment, within_roots};
    let d = TempDir::new("contain");
    let root = d.0.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let roots = [root.display().to_string()];
    // Not made yet: its existing part resolved, the rest put back.
    let new = canonical_for_containment(&root.join("a").join("b")).unwrap();
    assert!(new.ends_with(Path::new("a").join("b")));
    assert!(within_roots(&new, &roots));
    // A `..` is refused, whatever it would resolve to.
    assert_eq!(
        canonical_for_containment(&root.join("..").join("root")),
        None
    );
    assert_eq!(
        canonical_for_containment(&root.join("x").join("..").join("..")),
        None
    );
    // Beside the root is outside it.
    let beside = canonical_for_containment(&d.0.join("rootless")).unwrap();
    assert!(!within_roots(&beside, &roots));
    // No roots, nothing inside.
    assert!(!within_roots(&new, &[]));
    #[cfg(unix)]
    {
        // A symlink inside a root that leads out of it.
        let out = d.0.join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::os::unix::fs::symlink(&out, root.join("link")).unwrap();
        let through = canonical_for_containment(&root.join("link").join("x")).unwrap();
        assert!(!within_roots(&through, &roots));
    }
}

/// A changed speed limit is applied while running: the EC handler tells
/// the client loop (`Control::Limits`), once per change.
#[tokio::test]
async fn changed_limits_reach_the_client() {
    use crate::ec::{self, Control};
    let d = TempDir::new("limits-live");
    let prefs = std::sync::Mutex::new(store(&d.0, ""));
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: crate::applog::global().cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let s = ec::Status::default();
    let set = |up: u64| {
        Packet::new(EC_OP_SET_PREFERENCES)
            .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_CONN_MAX_UL, up)))
    };
    ec::answer(&set(50), &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Limits { up_kbps, down_kbps }) => assert_eq!((up_kbps, down_kbps), (50, 0)),
        other => panic!("{other:?}"),
    }
    // The same again: nothing to apply.
    ec::answer(&set(50), &s, false, &tx, &mut cv).await;
    assert!(rx.try_recv().is_err());
}

/// A changed `SharedFileReverifyDays`, nick or switch reaches the client
/// at once (`Control::ReverifyDays`, `Nick`, `Switches`), once per change.
#[tokio::test]
async fn changed_settings_reach_the_client() {
    use crate::ec::{self, Control};
    let d = TempDir::new("reverify-live");
    let prefs = std::sync::Mutex::new(store(&d.0, ""));
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: crate::applog::global().cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let s = ec::Status::default();
    let set = |days: u64| {
        Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_FILES).with(Tag::int(EC_TAG_FILES_SHARED_REVERIFY_DAYS, days)),
        )
    };
    ec::answer(&set(7), &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::ReverifyDays(7)) => {}
        other => panic!("{other:?}"),
    }
    ec::answer(&set(7), &s, false, &tx, &mut cv).await;
    assert!(rx.try_recv().is_err());
    // A new nick, the same way.
    let nick = |n: &str| {
        Packet::new(EC_OP_SET_PREFERENCES)
            .with(Tag::empty(EC_TAG_PREFS_GENERAL).with(Tag::string(EC_TAG_USER_NICK, n)))
    };
    ec::answer(&nick("someone"), &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Nick(n)) => assert_eq!(n, "someone"),
        other => panic!("{other:?}"),
    }
    ec::answer(&nick("someone"), &s, false, &tx, &mut cv).await;
    assert!(rx.try_recv().is_err());
    // The switches aMule reads when it needs them.
    let paused = |on: bool| {
        Packet::new(EC_OP_SET_PREFERENCES)
            .with(Tag::empty(EC_TAG_PREFS_FILES).with(Tag::int(EC_TAG_FILES_NEW_PAUSED, on.into())))
    };
    ec::answer(&paused(true), &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Switches(sw)) => {
            assert!(sw.new_files_paused);
            assert!(sw.reconnect, "unchanged, on by default");
            assert!(!sw.add_servers_from_server && !sw.static_only);
            assert!(!sw.add_servers_from_client, "off by default");
            assert_eq!(sw.dead_server_retries, Some(3), "on by default, 3 tries");
            assert!(!sw.share_hidden, "off by default");
            assert!(!sw.kad_strict_aich, "off by default");
            assert!(sw.kad_protocol10, "on by default");
            assert!(sw.auto_rescan, "on by default");
            assert!(sw.smart_id_check, "on by default");
            assert!(!sw.safe_connect, "off by default: two attempts at a time");
            assert_eq!(
                sw.share_exclude,
                remule_core::share_exclude::ShareExclude::amule_default(),
                "aMule's patterns by default"
            );
            assert!(sw.new_auto_up, "on by default");
            assert!(sw.new_auto_down, "on by default");
            assert!(!sw.alloc_full, "off by default");
            assert!(sw.sparse, "on by default");
            assert!(!sw.verbose, "off by default");
            assert_eq!(
                sw.obfuscation,
                remule_core::obfuscation::Obfuscation::default(),
                "supported and requested by default"
            );
            assert!(sw.score, "on by default");
            assert!(!sw.online_sig, "off by default");
            assert_eq!(sw.online_sig_every, std::time::Duration::from_secs(5));
            assert_eq!(sw.min_free_space, 500 << 20, "checked, 500 MB");
            assert!(sw.server_keepalive.is_zero(), "off by default");
            assert_eq!(sw.kad_reask, std::time::Duration::from_secs(30 * 60));
            assert_eq!(sw.kad_max_searches, 30);
        }
        other => panic!("{other:?}"),
    }
    ec::answer(&paused(true), &s, false, &tx, &mut cv).await;
    assert!(rx.try_recv().is_err());
    // `KadStrictAichPublishers`.
    let strict = Packet::new(EC_OP_SET_PREFERENCES).with(
        Tag::empty(EC_TAG_PREFS_KADEMLIA).with(Tag::int(EC_TAG_KADEMLIA_STRICT_AICH_PUBLISHERS, 1)),
    );
    ec::answer(&strict, &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Switches(sw)) => assert!(sw.kad_strict_aich),
        other => panic!("{other:?}"),
    }
    // `KadProtocol10`.
    let legacy = Packet::new(EC_OP_SET_PREFERENCES)
        .with(Tag::empty(EC_TAG_PREFS_KADEMLIA).with(Tag::int(EC_TAG_KADEMLIA_PROTOCOL10, 0)));
    ec::answer(&legacy, &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Switches(sw)) => assert!(!sw.kad_protocol10),
        other => panic!("{other:?}"),
    }
    // `IsCryptLayerRequested`.
    let shy = Packet::new(EC_OP_SET_PREFERENCES).with(
        Tag::empty(EC_TAG_PREFS_SECURITY).with(Tag::int(EC_TAG_SECURITY_OBFUSCATION_REQUESTED, 0)),
    );
    ec::answer(&shy, &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Switches(sw)) => {
            assert!(sw.obfuscation.supported() && !sw.obfuscation.requested());
        }
        other => panic!("{other:?}"),
    }
    // `ExcludeSharePatterns`, with its regex switch.
    let exclude = |p: &str, re: bool| {
        Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_DIRECTORIES)
                .with(Tag::string(EC_TAG_DIRECTORIES_EXCLUDE_PATTERNS, p))
                .with(Tag::int(EC_TAG_DIRECTORIES_EXCLUDE_REGEX, re.into())),
        )
    };
    ec::answer(&exclude(r"\.iso$", true), &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Switches(sw)) => {
            assert!(sw.share_exclude.matches("disc.ISO"));
            assert!(!sw.share_exclude.matches("disc.iso.txt"));
        }
        other => panic!("{other:?}"),
    }
    // `RemoveDeadServer` and `DeadServerRetry`.
    let servers = |tags: Vec<Tag>| {
        let mut page = Tag::empty(EC_TAG_PREFS_SERVERS);
        for t in tags {
            page = page.with(t);
        }
        Packet::new(EC_OP_SET_PREFERENCES).with(page)
    };
    ec::answer(
        &servers(vec![
            Tag::int(EC_TAG_SERVERS_REMOVE_DEAD, 1),
            Tag::int(EC_TAG_SERVERS_DEAD_SERVER_RETRIES, 5),
        ]),
        &s,
        false,
        &tx,
        &mut cv,
    )
    .await;
    match rx.try_recv() {
        Ok(Control::Switches(sw)) => assert_eq!(sw.dead_server_retries, Some(5)),
        other => panic!("{other:?}"),
    }
    ec::answer(
        &servers(vec![Tag::int(EC_TAG_SERVERS_REMOVE_DEAD, 0)]),
        &s,
        false,
        &tx,
        &mut cv,
    )
    .await;
    match rx.try_recv() {
        Ok(Control::Switches(sw)) => assert_eq!(sw.dead_server_retries, None),
        other => panic!("{other:?}"),
    }
}

/// A changed queue setting reaches the client at once
/// (`Control::Tuning`), once per change.
#[tokio::test]
async fn changed_tuning_reaches_the_client() {
    use crate::ec::{self, Control};
    use remule_core::downloader::Tuning;
    let d = TempDir::new("tuning-live");
    let prefs = std::sync::Mutex::new(store(&d.0, ""));
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: crate::applog::global().cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let s = ec::Status::default();
    const CONN: u16 = EC_TAG_PREFS_CONNECTIONS;
    const TWEAKS: u16 = EC_TAG_PREFS_CORETWEAKS;
    const FILES: u16 = EC_TAG_PREFS_FILES;
    let mut expect = Tuning::default();
    assert_eq!(prefs.lock().unwrap().tuning(), expect, "aMule's defaults");
    // Each change: its page, its tag and value, and the settings after it.
    let mut changes: Vec<(Packet, Tuning)> = Vec::new();
    let mut change = |page: u16, tag: u16, v: u64, expect: Tuning| {
        let req = Packet::new(EC_OP_SET_PREFERENCES).with(Tag::empty(page).with(Tag::int(tag, v)));
        changes.push((req, expect));
    };
    expect.slot_allocation_kbps = 25;
    change(CONN, EC_TAG_CONN_SLOT_ALLOCATION, 25, expect.clone());
    expect.extra_upload_slots = true;
    change(CONN, EC_TAG_CONN_EXTRA_UPLOAD_SLOTS, 1, expect.clone());
    // `SetQueueSize`: in hundreds.
    expect.queue_size = 1200;
    change(TWEAKS, EC_TAG_CORETW_UL_QUEUE, 1250, expect.clone());
    expect.max_sources_per_file = 40;
    change(CONN, EC_TAG_CONN_MAX_FILE_SOURCES, 40, expect.clone());
    expect.max_connections = 120;
    change(CONN, EC_TAG_CONN_MAX_CONN, 120, expect.clone());
    expect.start_next_file = true;
    change(FILES, EC_TAG_FILES_START_NEXT_PAUSED, 1, expect.clone());
    expect.start_next_same_cat = true;
    change(FILES, EC_TAG_FILES_RESUME_SAME_CAT, 1, expect.clone());
    expect.start_next_alpha = true;
    change(FILES, EC_TAG_FILES_START_NEXT_ALPHA, 1, expect.clone());
    expect.paranoid = false;
    change(
        EC_TAG_PREFS_SECURITY,
        EC_TAG_IPFILTER_PARANOID,
        0,
        expect.clone(),
    );
    expect.preview_prio = true;
    change(FILES, EC_TAG_FILES_PREVIEW_PRIO, 1, expect.clone());
    expect.file_buffer = 3 * 15000;
    change(TWEAKS, EC_TAG_CORETW_FILEBUFFER, 3 * 15000, expect.clone());
    expect.write_buffer_limit = 64 << 20;
    change(
        TWEAKS,
        EC_TAG_CORETW_WRITE_BUFFER_LIMIT_MIB,
        64,
        expect.clone(),
    );
    expect.write_buffer_limit = 1024 << 20;
    change(
        TWEAKS,
        EC_TAG_CORETW_WRITE_BUFFER_LIMIT_MIB,
        5000,
        expect.clone(),
    );
    expect.ich = false;
    change(FILES, EC_TAG_FILES_ICH_ENABLED, 0, expect.clone());
    expect.aich_trust_every_hash = true;
    change(FILES, EC_TAG_FILES_AICH_TRUST, 1, expect.clone());
    expect.max_conn_per_five = 20;
    change(TWEAKS, EC_TAG_CORETW_MAX_CONN_PER_FIVE, 20, expect.clone());
    expect.src_seeds = true;
    change(FILES, EC_TAG_FILES_SAVE_SOURCES, 1, expect.clone());
    expect.endgame = false;
    change(FILES, EC_TAG_FILES_ENDGAME, 0, expect.clone());
    expect.see_shares = 0;
    change(
        EC_TAG_PREFS_SECURITY,
        EC_TAG_SECURITY_CAN_SEE_SHARES,
        0,
        expect.clone(),
    );
    // `SetSourceReaskTime`: whole minutes, 15 to 60.
    expect.reask = std::time::Duration::from_secs(20 * 60);
    change(
        TWEAKS,
        EC_TAG_CORETW_SOURCE_REASK_MS,
        20 * 60000 + 59999,
        expect.clone(),
    );
    expect.reask = std::time::Duration::from_secs(15 * 60);
    change(TWEAKS, EC_TAG_CORETW_SOURCE_REASK_MS, 60000, expect.clone());
    expect.filter_lan = false;
    change(
        EC_TAG_PREFS_SECURITY,
        EC_TAG_IPFILTER_FILTER_LAN,
        0,
        expect.clone(),
    );
    expect.chat.filter_all = true;
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_ALL,
        1,
        expect.clone(),
    );
    expect.chat.filter = false;
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_ENABLED,
        0,
        expect.clone(),
    );
    expect.chat.filter_words = true;
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_BY_KEYWORD,
        1,
        expect.clone(),
    );
    expect.chat.friends_only = true;
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_FRIENDS,
        1,
        expect.clone(),
    );
    expect.chat.valid_sources_only = false;
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_SECURE,
        0,
        expect.clone(),
    );
    expect.chat.show_in_log = false;
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_SHOW_IN_LOG,
        0,
        expect.clone(),
    );
    expect.chat.advanced_spam = false;
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_ADVANCED,
        0,
        expect.clone(),
    );
    expect.chat.captchas = false;
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_CAPTCHA,
        0,
        expect.clone(),
    );
    expect.comment_filter = Some(String::new());
    change(
        EC_TAG_PREFS_MESSAGEFILTER,
        EC_TAG_MSGFILTER_FILTER_COMMENTS,
        1,
        expect.clone(),
    );
    expect.chat.words = "spam".into();
    changes.push((
        Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_MESSAGEFILTER)
                .with(Tag::string(EC_TAG_MSGFILTER_KEYWORDS, "spam")),
        ),
        expect.clone(),
    ));
    expect.comment_filter = Some("spam".into());
    changes.push((
        Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_MESSAGEFILTER)
                .with(Tag::string(EC_TAG_MSGFILTER_COMMENT_KEYWORDS, "spam")),
        ),
        expect.clone(),
    ));
    for (req, expect) in changes {
        ec::answer(&req, &s, false, &tx, &mut cv).await;
        match rx.try_recv() {
            Ok(Control::Tuning(t)) => assert_eq!(t, expect),
            other => panic!("{other:?}"),
        }
        // The same again: nothing to apply.
        ec::answer(&req, &s, false, &tx, &mut cv).await;
        assert!(rx.try_recv().is_err());
    }
}

/// A new incoming folder inside the allowed roots reaches the client at
/// once (`Control::Incoming`), as its canonical path; a refused one does
/// not.
#[tokio::test]
async fn a_changed_incoming_folder_reaches_the_client() {
    use crate::ec::{self, Control};
    let d = TempDir::new("incoming-live");
    let inside = d.0.join("root").join("done");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::write(
        d.0.join("allowed-remote-dirs.dat"),
        format!("{}\n", d.0.join("root").display()),
    )
    .unwrap();
    let prefs = std::sync::Mutex::new(store(&d.0, ""));
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: crate::applog::global().cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let s = ec::Status::default();
    let set = |dir: &str| {
        Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_DIRECTORIES)
                .with(Tag::string(EC_TAG_DIRECTORIES_INCOMING, dir)),
        )
    };
    ec::answer(&set("/outside"), &s, false, &tx, &mut cv).await;
    assert!(rx.try_recv().is_err(), "refused: nothing to apply");
    ec::answer(&set(&inside.display().to_string()), &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Incoming(dir)) => assert_eq!(dir, crate::prefs::canonical(&inside)),
        other => panic!("{other:?}"),
    }
    ec::answer(&set(&inside.display().to_string()), &s, false, &tx, &mut cv).await;
    assert!(rx.try_recv().is_err());
}

/// `ED2KAcceleratedPublication`: on unless stored off, and changed for the
/// running client.
#[test]
fn accelerated_publication_follows_the_preference() {
    let d = TempDir::new("accelerated");
    let mut s = store(&d.0, "");
    assert!(s.switches().accelerated_publication);
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_SERVERS)
            .with(Tag::int(EC_TAG_SERVERS_ED2K_ACCELERATED_PUBLICATION, 0)),
    );
    assert!(!s.switches().accelerated_publication);
    let s = store(&d.0, "[eMule]\nED2KAcceleratedPublication=0\n");
    assert!(!s.switches().accelerated_publication);
}

/// `UseSecIdent`: on unless stored off, and changed for the running client.
#[test]
fn secure_identification_follows_the_preference() {
    let d = TempDir::new("secident");
    let mut s = store(&d.0, "");
    assert!(s.switches().sec_ident);
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_SECURITY).with(Tag::int(EC_TAG_SECURITY_USE_SECIDENT, 0)),
    );
    assert!(!s.switches().sec_ident);
    let s = store(&d.0, "[ExternalConnect]\nUseSecIdent=0\n");
    assert!(!s.switches().sec_ident);
}

/// `KadNodeProtection` (aMule-org #2987): on unless stored off, and changed
/// for the running client; the EC page has it only when on.
#[test]
fn kad_node_protection_follows_the_preference() {
    let d = TempDir::new("kad-node-protection");
    let mut s = store(&d.0, "");
    assert!(s.switches().kad_node_protection);
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_SECURITY).with(Tag::int(EC_TAG_SECURITY_KAD_NODE_PROTECTION, 0)),
    );
    assert!(!s.switches().kad_node_protection);
    assert_eq!(conf(&d.0).get("/eMule/KadNodeProtection"), Some("0"));
    let s = store(&d.0, "[eMule]\nKadNodeProtection=0\n");
    assert!(!s.switches().kad_node_protection);
}

/// `UDPEnable` (EC carries its opposite): followed by the running client.
#[test]
fn udp_disabled_follows_the_preference() {
    let d = TempDir::new("udp-disable");
    let mut s = store(&d.0, "");
    assert!(!s.switches().udp_disabled);
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_CONN_UDP_DISABLE, 1)),
    );
    assert!(s.switches().udp_disabled);
    assert_eq!(conf(&d.0).get("/eMule/UDPEnable"), Some("0"));
}

/// `SetKadMaxSourceSearches`: kept within 5 to 50 when changed.
#[test]
fn kad_source_searches_at_once_are_kept_in_range() {
    let d = TempDir::new("kad-max");
    let mut s = store(&d.0, "");
    let max = |s: &PrefStore| {
        get(s, EC_PREFS_CORETWEAKS)
            .tag(EC_TAG_PREFS_CORETWEAKS)
            .unwrap()
            .child_int(EC_TAG_CORETW_KAD_MAX_SEARCHES)
    };
    assert_eq!(max(&s), 30);
    for (asked, kept) in [(1000, 50), (1, 5), (12, 12)] {
        set(
            &mut s,
            Tag::empty(EC_TAG_PREFS_CORETWEAKS)
                .with(Tag::int(EC_TAG_CORETW_KAD_MAX_SEARCHES, asked)),
        );
        assert_eq!(max(&s), kept);
        assert_eq!(s.switches().kad_max_searches, kept as usize);
    }
}

#[tokio::test]
async fn changed_ip_filter_settings_reach_the_client() {
    use crate::ec::{self, Control};
    let d = TempDir::new("ipfilter-live");
    let prefs = std::sync::Mutex::new(store(&d.0, ""));
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: crate::applog::global().cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let s = ec::Status::default();
    let security = |tags: Vec<Tag>| {
        let mut page = Tag::empty(EC_TAG_PREFS_SECURITY);
        for t in tags {
            page = page.with(t);
        }
        Packet::new(EC_OP_SET_PREFERENCES).with(page)
    };
    let mut expect = crate::prefs::FilterSettings {
        clients: true,
        servers: true,
        level: 127,
    };
    assert_eq!(prefs.lock().unwrap().ip_filter_settings(), expect);
    // `IpFilterClients` off, then on again.
    expect.clients = false;
    ec::answer(
        &security(vec![Tag::int(EC_TAG_IPFILTER_CLIENTS, 0)]),
        &s,
        false,
        &tx,
        &mut cv,
    )
    .await;
    match rx.try_recv() {
        Ok(Control::IpFilterSettings(f)) => assert_eq!(f, expect),
        other => panic!("{other:?}"),
    }
    ec::answer(
        &security(vec![Tag::int(EC_TAG_IPFILTER_CLIENTS, 0)]),
        &s,
        false,
        &tx,
        &mut cv,
    )
    .await;
    assert!(rx.try_recv().is_err(), "unchanged");
    expect.clients = true;
    ec::answer(
        &security(vec![Tag::int(EC_TAG_IPFILTER_CLIENTS, 1)]),
        &s,
        false,
        &tx,
        &mut cv,
    )
    .await;
    match rx.try_recv() {
        Ok(Control::IpFilterSettings(f)) => assert_eq!(f, expect),
        other => panic!("{other:?}"),
    }
    // `IpFilterServers` off.
    expect.servers = false;
    ec::answer(
        &security(vec![Tag::int(EC_TAG_IPFILTER_SERVERS, 0)]),
        &s,
        false,
        &tx,
        &mut cv,
    )
    .await;
    match rx.try_recv() {
        Ok(Control::IpFilterSettings(f)) => assert_eq!(f, expect),
        other => panic!("{other:?}"),
    }
    // A new `FilterLevel`.
    expect.level = 200;
    ec::answer(
        &security(vec![Tag::int(EC_TAG_IPFILTER_LEVEL, 200)]),
        &s,
        false,
        &tx,
        &mut cv,
    )
    .await;
    match rx.try_recv() {
        Ok(Control::IpFilterSettings(f)) => assert_eq!(f, expect),
        other => panic!("{other:?}"),
    }
}

/// The debug categories (`AddDebugSettingsTags`, `ApplyDebugSettingsTags`):
/// all of aMule's but GUI listed, the enabled ones listed too; a change
/// turns them on and off and is kept in `amule.conf`.
#[test]
fn debug_categories_are_listed_and_changed() {
    let _categories = crate::applog::CATEGORIES_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let d = TempDir::new("debug-cats");
    let mut s = store(&d.0, "");
    crate::applog::set_enabled_categories(&["Servers"]);
    let t = get(&s, EC_PREFS_CORETWEAKS);
    let page = t.tag(EC_TAG_PREFS_CORETWEAKS).unwrap();
    let all = page.child(EC_TAG_CORETW_DEBUG_CATEGORIES).unwrap();
    assert_eq!(all.as_int(), crate::applog::CATEGORIES.len() as u64);
    let on = page.child(EC_TAG_CORETW_DEBUG_CATEGORIES_ENABLED).unwrap();
    assert_eq!(on.children.len(), 1);
    assert_eq!(on.children[0].as_str(), "Servers");
    assert_eq!(page.child_int(EC_TAG_CORETW_VERBOSE_LOGFILE), 0);
    // `VerboseDebugLogfile` is kept as set (amuleapi writes it).
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CORETWEAKS).with(Tag::int(EC_TAG_CORETW_VERBOSE_LOGFILE, 1)),
    );
    let t = get(&s, EC_PREFS_CORETWEAKS);
    let page = t.tag(EC_TAG_PREFS_CORETWEAKS).unwrap();
    assert_eq!(page.child_int(EC_TAG_CORETW_VERBOSE_LOGFILE), 1);

    let mut list = Tag::int(EC_TAG_CORETW_DEBUG_CATEGORIES_ENABLED, 2);
    for c in ["ED2k Client", "HTTP"] {
        list.children.push(Tag::string(EC_TAG_STRING, c));
    }
    set(&mut s, Tag::empty(EC_TAG_PREFS_CORETWEAKS).with(list));
    assert_eq!(crate::applog::enabled_categories(), ["ED2k Client", "HTTP"]);
    let conf = ed2k_formats::amule_conf::ConfFile::parse(
        &std::fs::read_to_string(d.0.join("amule.conf")).unwrap(),
    );
    assert_eq!(conf.get("/Debug/Cat_HTTP"), Some("1"));
    assert_eq!(
        conf.get("/Debug/Cat_ED2k Client"),
        Some("1"),
        "read back as written"
    );
    assert_eq!(conf.get("/Debug/Cat_Servers"), Some("0"));
    crate::applog::set_enabled_categories::<&str>(&[]);
}

/// The proxy as the preferences set it (`CProxyData`): on with a host and a
/// known type, off otherwise.
#[test]
fn the_proxy_follows_the_preferences() {
    use remule_net::proxy::ProxyKind;
    let d = TempDir::new("proxy-prefs");
    let mut s = store(&d.0, "");
    assert_eq!(s.proxy(), None);
    s.apply(
        &Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                .with(Tag::int(EC_TAG_PROXY_ENABLE, 1))
                .with(Tag::int(EC_TAG_PROXY_TYPE, 2))
                .with(Tag::string(EC_TAG_PROXY_HOST, "proxy.lan"))
                .with(Tag::int(EC_TAG_PROXY_PORT, 3128))
                .with(Tag::int(EC_TAG_PROXY_AUTH, 1))
                .with(Tag::string(EC_TAG_PROXY_USER, "u"))
                .with(Tag::string(EC_TAG_PROXY_PASSWORD, "pw")),
        ),
    );
    let p = s.proxy().expect("a proxy");
    assert_eq!(
        (p.kind, p.host.as_str(), p.port, p.auth),
        (
            ProxyKind::Http,
            "proxy.lan",
            3128,
            Some(("u".to_owned(), "pw".to_owned()))
        )
    );
    s.apply(
        &Packet::new(EC_OP_SET_PREFERENCES)
            .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(Tag::int(EC_TAG_PROXY_ENABLE, 0))),
    );
    assert_eq!(s.proxy(), None);
}

/// `CPath::IsBareFileName`: the web template must be a name alone.
#[test]
fn a_web_template_is_a_bare_name() {
    use crate::prefs::is_bare_file_name;
    for ok in ["default", "dark.v2", "a..b"] {
        assert!(is_bare_file_name(ok), "{ok}");
    }
    for bad in ["", ".", "..", "../etc", "/etc/passwd", "a/b", "a\\b", "C:x"] {
        assert!(!is_bare_file_name(bad), "{bad}");
    }
}

/// `EC_TAG_SERVERS_URL_LIST` as aMule's `Apply` takes it: an empty
/// container or a matching count, string children each a valid URL, kept
/// once each; anything else refused.
#[test]
fn server_list_sources_are_checked_as_amule_checks_them() {
    use crate::prefs::server_url_list;
    let s = |u: &str| Tag::string(EC_TAG_STRING, u);
    let (a, b) = ("http://example.org/a.met", "https://example.org/b.met");
    let empty = Tag::empty(EC_TAG_SERVERS_URL_LIST)
        .with(s(a))
        .with(s(b))
        .with(s(a));
    assert_eq!(server_url_list(&empty), Some(vec![a.into(), b.into()]));
    let counted = Tag::int(EC_TAG_SERVERS_URL_LIST, 1).with(s(a));
    assert_eq!(server_url_list(&counted), Some(vec![a.into()]));
    let miscounted = Tag::int(EC_TAG_SERVERS_URL_LIST, 2).with(s(a));
    assert_eq!(server_url_list(&miscounted), None);
    let bad = Tag::empty(EC_TAG_SERVERS_URL_LIST).with(s("ftp://example.org/x"));
    assert_eq!(server_url_list(&bad), None);
    let not_a_string = Tag::empty(EC_TAG_SERVERS_URL_LIST).with(Tag::int(EC_TAG_STRING, 1));
    assert_eq!(server_url_list(&not_a_string), None);
}

/// The web server's passwords kept as MD5s and told as hashes; amuleapi's
/// stretched into `amuleapi-passwords`, only whether each is set told; the
/// guest turned off by value; an admin password never cleared.
#[test]
fn remote_passwords_are_kept_as_amule_keeps_them() {
    let d = TempDir::new("passwords");
    let mut s = store(&d.0, "");
    let (web, low, admin, guest) = ([1u8; 16], [2u8; 16], [3u8; 16], [4u8; 16]);
    let hash = |h: [u8; 16]| Tag::hash(EC_TAG_PASSWD_HASH, h);
    let r = set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_REMOTECTRL)
            .with(hash(web))
            .with(Tag::int(EC_TAG_WEBSERVER_GUEST, 1).with(hash(low)))
            .with(Tag::empty(EC_TAG_AMULEAPI_PASSWD).with(hash(admin)))
            .with(Tag::int(EC_TAG_AMULEAPI_GUEST_PASSWD, 1).with(hash(guest))),
    );
    assert_eq!(r.opcode, EC_OP_NOOP);
    let f = conf(&d.0);
    assert_eq!(f.get("/WebServer/Password"), Some("01".repeat(16).as_str()));
    assert_eq!(
        f.get("/WebServer/PasswordLow"),
        Some("02".repeat(16).as_str())
    );
    assert_eq!(f.get("/WebServer/UseLowRightsUser"), Some("1"));
    let creds = crate::api_credentials::load(&d.0).unwrap();
    assert!(crate::api_credentials::verify(
        &"03".repeat(16),
        &creds.admin
    ));
    assert!(crate::api_credentials::verify(
        &"04".repeat(16),
        &creds.guest
    ));

    let told = |s: &PrefStore| {
        get(s, EC_PREFS_REMOTECONTROLS)
            .tag(EC_TAG_PREFS_REMOTECTRL)
            .unwrap()
            .clone()
    };
    let t = told(&s);
    assert_eq!(t.child(EC_TAG_PASSWD_HASH).unwrap().as_hash(), Some(web));
    let g = t.child(EC_TAG_WEBSERVER_GUEST).unwrap();
    assert_eq!(g.child(EC_TAG_PASSWD_HASH).unwrap().as_hash(), Some(low));
    let a = t.child(EC_TAG_AMULEAPI_PASSWD).unwrap();
    assert!(a.children.is_empty(), "set, not told");
    assert!(t
        .child(EC_TAG_AMULEAPI_GUEST_PASSWD)
        .unwrap()
        .children
        .is_empty());

    // Guests off by value; the admin password stays.
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_REMOTECTRL)
            .with(Tag::int(EC_TAG_WEBSERVER_GUEST, 0))
            .with(Tag::int(EC_TAG_AMULEAPI_GUEST_PASSWD, 0)),
    );
    let t = told(&s);
    assert!(t.child(EC_TAG_WEBSERVER_GUEST).is_none());
    assert!(t.child(EC_TAG_AMULEAPI_GUEST_PASSWD).is_none());
    assert!(t.child(EC_TAG_AMULEAPI_PASSWD).is_some());
    assert_eq!(t.child(EC_TAG_PASSWD_HASH).unwrap().as_hash(), Some(web));
    assert_eq!(crate::api_credentials::state(&d.0), (true, false));
}

/// `ApplyNetworkChange`: switching eD2k or Kad tells the running client,
/// once per change.
#[tokio::test]
async fn switched_networks_reach_the_client() {
    use crate::ec::{self, Control};
    let d = TempDir::new("networks-live");
    let prefs = std::sync::Mutex::new(store(&d.0, ""));
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: crate::applog::global().cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let s = ec::Status::default();
    assert_eq!(prefs.lock().unwrap().networks(), (true, true));
    let conn = |ed2k: u64, kad: u64| {
        Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(
                Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                    .with(Tag::int(EC_TAG_NETWORK_ED2K, ed2k))
                    .with(Tag::int(EC_TAG_NETWORK_KADEMLIA, kad)),
            )
    };
    ec::answer(&conn(0, 1), &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Networks {
            ed2k: false,
            kad: true,
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(prefs.lock().unwrap().networks(), (false, true));
    ec::answer(&conn(0, 1), &s, false, &tx, &mut cv).await;
    assert!(rx.try_recv().is_err(), "nothing changed");
    ec::answer(&conn(1, 0), &s, false, &tx, &mut cv).await;
    match rx.try_recv() {
        Ok(Control::Networks {
            ed2k: true,
            kad: false,
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
}

/// `RebindP2PSockets` failed after the ports were found free: the old
/// ports are put back and saved, the rest of the change stays, and the
/// client is told why.
#[tokio::test]
async fn a_failed_rebind_puts_the_old_ports_back() {
    use crate::ec::{self, Control};
    let d = TempDir::new("rebind-fails");
    let (tcp, udp) = (
        crate::test_ports::free_port(),
        crate::test_ports::free_port(),
    );
    let prefs = std::sync::Mutex::new(store(
        &d.0,
        &format!("[eMule]\nPort={tcp}\nUDPPort={udp}\n"),
    ));
    let history = std::sync::Mutex::new(crate::graphs::History::new());
    let mut cv = ec::ConnView {
        log: crate::applog::global().cursor(),
        partial: false,
        chat_hash: false,
        search: Default::default(),
        update: Default::default(),
        prefs: &prefs,
        history: &history,
        version: "remuled test",
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    // The client: the rebind fails.
    tokio::spawn(async move {
        while let Some(c) = rx.recv().await {
            if let Control::Ports { reply, .. } = c {
                let _ = reply.send(Err("Could not rebind the P2P TCP port: taken.\n".into()));
            }
        }
    });
    let s = ec::Status::default();
    let new = crate::test_ports::free_port();
    let set = Packet::new(EC_OP_SET_PREFERENCES)
        .with_detail(EC_DETAIL_FULL)
        .with(
            Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                .with(Tag::int(EC_TAG_CONN_TCP_PORT, new.into()))
                .with(Tag::int(EC_TAG_CONN_MAX_UL, 66)),
        );
    let (r, _) = ec::answer(&set, &s, false, &tx, &mut cv).await;
    assert_eq!(r.opcode, EC_OP_FAILED);
    assert!(r.message().unwrap().contains("Could not rebind"), "{r:?}");
    let p = prefs.lock().unwrap();
    assert_eq!(p.ports(), (tcp, udp));
    drop(p);
    assert_eq!(
        conf(&d.0).get("/eMule/Port"),
        Some(tcp.to_string().as_str())
    );
    let c = get(&prefs.lock().unwrap(), EC_PREFS_CONNECTIONS);
    assert_eq!(
        c.tag(EC_TAG_PREFS_CONNECTIONS)
            .unwrap()
            .child_int(EC_TAG_CONN_MAX_UL),
        66
    );
}

/// `LogLevel` (aMule-org #2819): stored by name, carried as 0 to 3, the
/// verbose flag told at DEBUG only; `VerboseDebug=1` without it loads as
/// DEBUG; an older client's verbose on sets DEBUG, off INFO only from
/// DEBUG.
#[test]
fn the_log_level_replaces_verbose() {
    let tweaks = |s: &PrefStore| {
        let p = get(s, EC_PREFS_CORETWEAKS);
        p.tag(EC_TAG_PREFS_CORETWEAKS).unwrap().clone()
    };
    let set = |s: &mut PrefStore, t: Tag| {
        let req = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_UPDATE)
            .with(Tag::empty(EC_TAG_PREFS_CORETWEAKS).with(t));
        s.apply(&req)
    };
    let d = TempDir::new("log-level");
    let mut s = store(&d.0, "[eMule]\nVerboseDebug=1\n");
    let t = tweaks(&s);
    assert_eq!(t.child_int(EC_TAG_CORETW_LOG_LEVEL), 0);
    assert!(t.child(EC_TAG_CORETW_VERBOSE).is_some());
    assert!(s.switches().verbose);
    set(&mut s, Tag::int(EC_TAG_CORETW_LOG_LEVEL, 2));
    let t = tweaks(&s);
    assert_eq!(t.child_int(EC_TAG_CORETW_LOG_LEVEL), 2);
    assert!(t.child(EC_TAG_CORETW_VERBOSE).is_none());
    assert_eq!(conf(&d.0).get("/eMule/LogLevel"), Some("warn"));
    assert_eq!(s.switches().log_level, 2);
    // An older client: verbose off leaves WARN, on gives DEBUG, off INFO.
    set(&mut s, Tag::int(EC_TAG_CORETW_VERBOSE, 0));
    assert_eq!(tweaks(&s).child_int(EC_TAG_CORETW_LOG_LEVEL), 2);
    set(&mut s, Tag::int(EC_TAG_CORETW_VERBOSE, 1));
    assert_eq!(tweaks(&s).child_int(EC_TAG_CORETW_LOG_LEVEL), 0);
    assert_eq!(conf(&d.0).get("/eMule/LogLevel"), Some("debug"));
    set(&mut s, Tag::int(EC_TAG_CORETW_VERBOSE, 0));
    assert_eq!(tweaks(&s).child_int(EC_TAG_CORETW_LOG_LEVEL), 1);
    // Read back: the name wins over the old switch.
    let again = store(
        &d.0,
        &std::fs::read_to_string(d.0.join("amule.conf")).unwrap(),
    );
    assert_eq!(tweaks(&again).child_int(EC_TAG_CORETW_LOG_LEVEL), 1);
}

/// A store with no level held reads INFO, never DEBUG.
#[test]
fn no_log_level_held_is_info() {
    let s = PrefStore::default();
    assert_eq!(s.switches().log_level, 1);
    assert!(!s.switches().verbose);
}

/// IPv6's preferences (aMule-org docs/IPv6.md): the address families (1 by
/// default; only 0 or 1 taken) and the advertising mode, the old boolean
/// following it and, from an older client, setting it: true is Always,
/// false takes Always back to When verified and leaves Never.
#[test]
fn the_ipv6_preferences() {
    let conn = |s: &PrefStore| {
        get(s, EC_PREFS_CONNECTIONS)
            .tag(EC_TAG_PREFS_CONNECTIONS)
            .unwrap()
            .clone()
    };
    let set1 = |s: &mut PrefStore, t: Tag| {
        s.apply(
            &Packet::new(EC_OP_SET_PREFERENCES)
                .with_detail(EC_DETAIL_UPDATE)
                .with(Tag::empty(EC_TAG_PREFS_CONNECTIONS).with(t)),
        )
    };
    let d = TempDir::new("ipv6-prefs");
    let mut s = store(&d.0, "");
    let c = conn(&s);
    assert_eq!(c.child_int(EC_TAG_CONN_ADDRESS_FAMILIES), 1);
    assert_eq!(c.child_int(EC_TAG_CONN_ADVERTISE_IPV6_MODE), 0);
    assert_eq!(c.child_int(EC_TAG_CONN_ADVERTISE_IPV6), 0);
    set1(&mut s, Tag::int(EC_TAG_CONN_ADVERTISE_IPV6_MODE, 1));
    assert_eq!(conn(&s).child_int(EC_TAG_CONN_ADVERTISE_IPV6), 1);
    assert_eq!(conf(&d.0).get("/eMule/AdvertiseIPv6Mode"), Some("1"));
    set1(&mut s, Tag::int(EC_TAG_CONN_ADVERTISE_IPV6, 0));
    assert_eq!(conn(&s).child_int(EC_TAG_CONN_ADVERTISE_IPV6_MODE), 0);
    set1(&mut s, Tag::int(EC_TAG_CONN_ADVERTISE_IPV6_MODE, 2));
    set1(&mut s, Tag::int(EC_TAG_CONN_ADVERTISE_IPV6, 0));
    assert_eq!(
        conn(&s).child_int(EC_TAG_CONN_ADVERTISE_IPV6_MODE),
        2,
        "Never stays"
    );
    set1(&mut s, Tag::int(EC_TAG_CONN_ADVERTISE_IPV6, 1));
    assert_eq!(conn(&s).child_int(EC_TAG_CONN_ADVERTISE_IPV6_MODE), 1);
    set1(&mut s, Tag::int(EC_TAG_CONN_ADVERTISE_IPV6_MODE, 9));
    assert_eq!(
        conn(&s).child_int(EC_TAG_CONN_ADVERTISE_IPV6_MODE),
        1,
        "out of range kept out"
    );
    set1(&mut s, Tag::int(EC_TAG_CONN_ADDRESS_FAMILIES, 0));
    assert_eq!(conn(&s).child_int(EC_TAG_CONN_ADDRESS_FAMILIES), 0);
    set1(&mut s, Tag::int(EC_TAG_CONN_ADDRESS_FAMILIES, 4));
    assert_eq!(conn(&s).child_int(EC_TAG_CONN_ADDRESS_FAMILIES), 0);
    // aMule-org #2776: an IPv6 bind address is not stored; an IPv4 one or a
    // host name is.
    set1(&mut s, Tag::string(EC_TAG_CONN_BIND_ADDRESS, "192.0.2.7"));
    set1(
        &mut s,
        Tag::string(EC_TAG_CONN_BIND_ADDRESS, "2001:db8::10"),
    );
    assert_eq!(
        conn(&s)
            .child(EC_TAG_CONN_BIND_ADDRESS)
            .map(Tag::as_str)
            .as_deref(),
        Some("192.0.2.7")
    );
    assert_eq!(conf(&d.0).get("/eMule/Address"), Some("192.0.2.7"));
    set1(
        &mut s,
        Tag::string(EC_TAG_CONN_BIND_ADDRESS, "host.example"),
    );
    assert_eq!(conf(&d.0).get("/eMule/Address"), Some("host.example"));
    // The old switch, read as Always.
    let old = store(&d.0, "[eMule]\nAdvertiseIPv6=1\n");
    assert_eq!(conn(&old).child_int(EC_TAG_CONN_ADVERTISE_IPV6_MODE), 1);
}

/// `NatTPreferredTransport`: QUIC first unless set to 1, saved and read
/// back; both transports told available, which no client changes.
#[test]
fn the_nat_traversal_preferences() {
    let d = TempDir::new("natt-prefs");
    let mut s = store(&d.0, "");
    let r = get(&s, EC_PREFS_GENERAL | EC_PREFS_CONNECTIONS);
    let g = r.tag(EC_TAG_PREFS_GENERAL).unwrap();
    assert_eq!(g.child_int(EC_TAG_GENERAL_NATT_UTP_AVAILABLE), 1);
    assert_eq!(g.child_int(EC_TAG_GENERAL_NATT_QUIC_AVAILABLE), 1);
    let c = r.tag(EC_TAG_PREFS_CONNECTIONS).unwrap();
    assert_eq!(c.child_int(EC_TAG_CONN_NATT_PREFERRED_TRANSPORT), 0);
    assert!(!s.switches().natt_utp_first);
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_CONNECTIONS)
            .with(Tag::int(EC_TAG_CONN_NATT_PREFERRED_TRANSPORT, 1)),
    );
    assert!(s.switches().natt_utp_first);
    assert_eq!(conf(&d.0).get("/eMule/NatTPreferredTransport"), Some("1"));
    set(
        &mut s,
        Tag::empty(EC_TAG_PREFS_GENERAL).with(Tag::int(EC_TAG_GENERAL_NATT_QUIC_AVAILABLE, 0)),
    );
    let r = get(&s, EC_PREFS_GENERAL);
    assert_eq!(
        r.tag(EC_TAG_PREFS_GENERAL)
            .unwrap()
            .child_int(EC_TAG_GENERAL_NATT_QUIC_AVAILABLE),
        1
    );
    let s = store(&d.0, "[eMule]\nNatTPreferredTransport=1\n");
    assert!(s.switches().natt_utp_first);
}
