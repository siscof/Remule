// SPDX-License-Identifier: GPL-2.0-or-later
//! The statistics tree: aMule's nodes in aMule's order with aMule's IDs,
//! the values and their types, what is hidden when, and what is followed
//! a second at a time.

use ed2k_formats::server_met::ServerInfo;
use remule_ec::codes::*;
use remule_ec::{Packet, Tag};

use crate::ec_stats::{tree, tree_reply, ClientSoft, Moment, TreeData, TreeTrack};

fn find<'a>(t: &'a Tag, key: &str) -> Option<&'a Tag> {
    if t.child(EC_TAG_STAT_NODE_KEY).map(Tag::as_str).as_deref() == Some(key) {
        return Some(t);
    }
    t.children
        .iter()
        .filter(|c| c.name == EC_TAG_STATTREE_NODE)
        .find_map(|c| find(c, key))
}

fn nodes(t: &Tag) -> Vec<&Tag> {
    t.children
        .iter()
        .filter(|c| c.name == EC_TAG_STATTREE_NODE)
        .collect()
}

fn labels(t: &Tag) -> Vec<String> {
    nodes(t).iter().map(|n| n.as_str()).collect()
}

fn id(t: &Tag) -> u64 {
    t.child_int(EC_TAG_STATTREE_NODEID)
}

fn val(t: &Tag) -> &Tag {
    t.child(EC_TAG_STAT_NODE_VALUE).expect("a value")
}

#[test]
fn the_tree_is_amules_nodes_in_amules_order() {
    let t = tree(&TreeData::default(), 0);
    assert_eq!(
        (t.name, t.as_str()),
        (EC_TAG_STATTREE_NODE, "Statistics".into())
    );
    assert_eq!(id(&t), 1);
    assert_eq!(
        labels(&t),
        [
            "Uptime: %s",
            "Transfer",
            "Connection",
            "Clients",
            "Servers",
            "Shared Files",
            "Diagnostics"
        ]
    );
    // The developer counters, under one branch (aMule-org #2475).
    let diagnostics = find(&t, "diagnostics").unwrap();
    assert_eq!(
        labels(diagnostics),
        [
            "Kad Buddies",
            "Kad Receiver Keys",
            "NAT Traversal (Session)",
            "IPv6 (Session)",
            "Source Contact Routes (Session)",
            "Publishing",
            "Source Exchange (Session)",
            "Kad Buddy Pointer"
        ]
    );
    // Transfer's children by their sort IDs, highest first.
    let transfer = find(&t, "transfer").unwrap();
    assert_eq!(
        labels(transfer),
        ["Session UL:DL Ratio (Total): %s", "Uploads", "Downloads"]
    );
    // IDs as aMule hands them out, in the order it makes the nodes (the
    // total upload time, outside the tree, takes 16).
    for (key, want) in [
        ("uptime", 2),
        ("uploads", 4),
        ("upload_data", 5),
        ("upload_sessions_failed", 15),
        ("downloads", 18),
        ("active_downloads", 27),
        ("ul_dl_ratio", 28),
        ("connection", 29),
        ("peak_connections", 40),
        ("clients", 41),
        ("clients_banned", 44),
        ("clients_total", 45),
        ("servers", 46),
        ("servers_occupation", 56),
        ("shared_size", 59),
        ("diagnostics", 61),
        ("kad_buddies", 62),
        ("kad_buddies_own_reasks", 89),
        ("kad_receiver_keys", 90),
        ("kad_recv_key_callback_missing", 111),
    ] {
        assert_eq!(
            id(find(&t, key).unwrap_or_else(|| panic!("{key}"))),
            want,
            "{key}"
        );
    }
    let clients = find(&t, "clients").unwrap();
    assert_eq!(
        labels(clients),
        [
            "Total: %i Known: %i",
            "Unknown: %s",
            "Filtered: %s",
            "Banned: %s"
        ]
    );
    assert_eq!(nodes(find(&t, "kad_receiver_keys").unwrap()).len(), 7);
    // aMule-org's 16, the NAT-T requests among them.
    assert_eq!(nodes(find(&t, "kad_buddies_serving").unwrap()).len(), 16);
    // aMule-org's 11, the searches held among them, and its 13 rendezvous
    // rows (aMule-org #2765).
    assert_eq!(nodes(find(&t, "kad_buddies_own").unwrap()).len(), 11 + 13);
    // Averages over nothing, and the time since a first transfer that
    // never happened, are hidden.
    for hidden in ["upload_avg_time", "since_first_transfer", "shared_avg_size"] {
        assert!(find(&t, hidden).is_none(), "{hidden}");
    }
}

fn typ(v: &Tag) -> Option<u64> {
    v.child(EC_TAG_STAT_VALUE_TYPE).map(Tag::as_int)
}

#[test]
fn values_carry_their_types() {
    let d = TreeData {
        uptime: 100,
        session_sent: 1_000,
        session_received: 3_000,
        total_sent: 1_000,
        total_received: 3_000,
        since_first_transfer: Some(40),
        connected_since: Some(90),
        logins: 3,
        max_download_rate: 2048,
        connections: 7,
        peak_connections: 9,
        average_connections: 4.5,
        servers_total: 4,
        servers_failed: 1,
        users_on_working: 500,
        server_occupation: 12.5,
        shared_count: 2,
        shared_size: 3_000,
        ..Default::default()
    };
    let t = tree(&d, 0);
    let v = val(find(&t, "uptime").unwrap());
    assert_eq!((v.as_int(), typ(v)), (100, Some(EC_VALUE_TIME.into())));
    // Session bytes, with every session's beside them.
    let v = val(find(&t, "download_data").unwrap());
    assert_eq!((v.as_int(), typ(v)), (3_000, Some(EC_VALUE_BYTES.into())));
    assert_eq!(v.child(EC_TAG_STAT_NODE_VALUE).unwrap().as_int(), 3_000);
    // Packets: bytes, with the count as a short number.
    let v = val(find(&t, "upload_total_overhead").unwrap());
    assert_eq!(
        typ(v.child(EC_TAG_STAT_NODE_VALUE).unwrap()),
        Some(EC_VALUE_ISHORT.into())
    );
    // The ratio: text, and the raw numbers.
    let r = find(&t, "ul_dl_ratio").unwrap();
    assert_eq!(val(r).as_str(), "1 : 3.00 (1 : 3.00)");
    assert_eq!(r.child(EC_TAG_STAT_NODE_RATIO).unwrap().as_double(), 3.0);
    assert_eq!(
        r.child(EC_TAG_STAT_NODE_RATIO_TOTAL).unwrap().as_double(),
        3.0
    );
    // Speeds: the session average, and the highest.
    let v = val(find(&t, "avg_download_rate").unwrap());
    assert_eq!((v.as_int(), typ(v)), (30, Some(EC_VALUE_SPEED.into())));
    assert_eq!(val(find(&t, "max_download_rate").unwrap()).as_int(), 2048);
    // The first login is not a reconnect.
    let v = val(find(&t, "reconnects").unwrap());
    assert_eq!((v.as_int(), typ(v)), (2, None));
    assert_eq!(val(find(&t, "since_first_transfer").unwrap()).as_int(), 40);
    assert_eq!(val(find(&t, "connected_since").unwrap()).as_int(), 90);
    let v = val(find(&t, "max_conn_limit_reached").unwrap());
    assert_eq!(v.as_str(), "Never");
    assert_eq!(v.child_str(EC_TAG_STAT_VALUE_ENUM), "never");
    let v = val(find(&t, "avg_connections").unwrap());
    assert_eq!((v.as_double(), typ(v)), (4.5, Some(EC_VALUE_DOUBLE.into())));
    assert_eq!(val(find(&t, "servers_working").unwrap()).as_int(), 3);
    assert_eq!(val(find(&t, "servers_failed").unwrap()).as_int(), 1);
    let v = val(find(&t, "servers_total").unwrap());
    assert_eq!((v.as_int(), typ(v)), (4, Some(EC_VALUE_ISTRING.into())));
    assert_eq!(
        val(find(&t, "servers_occupation").unwrap()).as_double(),
        12.5
    );
    let v = val(find(&t, "shared_avg_size").unwrap());
    assert_eq!((v.as_int(), typ(v)), (1_500, Some(EC_VALUE_BYTES.into())));
    // Two plain values: total, known.
    let total = find(&t, "clients_total").unwrap();
    assert_eq!(
        total
            .children
            .iter()
            .filter(|c| c.name == EC_TAG_STAT_NODE_VALUE)
            .count(),
        2
    );
    let v = val(find(&t, "kad_buddies_time_served").unwrap());
    assert_eq!(typ(v), Some(EC_VALUE_TIME.into()));

    // Nothing transferred: no ratio, said so.
    let t = tree(&TreeData::default(), 0);
    let r = find(&t, "ul_dl_ratio").unwrap();
    assert_eq!(val(r).as_str(), "Not available");
    assert_eq!(val(r).child_str(EC_TAG_STAT_VALUE_ENUM), "not_available");
    assert!(r.child(EC_TAG_STAT_NODE_RATIO).is_none());
    // Uploading more than downloading.
    let t = tree(
        &TreeData {
            session_sent: 500,
            session_received: 100,
            ..Default::default()
        },
        0,
    );
    assert_eq!(
        val(find(&t, "ul_dl_ratio").unwrap()).as_str(),
        "5.00 : 1 (5.00 : 1)"
    );
}

/// Upload sessions, filtered and deleted: counted, and the average upload
/// time shown once a session succeeded.
#[test]
fn sessions_and_filtered_and_deleted_are_counted() {
    use remule_core::upload_queue::SessionStats;
    let d = TreeTrack::default().data(Moment {
        active_uploads: 2,
        upload_sessions: SessionStats {
            successful: 3,
            failed: 4,
            upload_secs: 3 * 600 + 2,
        },
        clients_filtered: 5,
        servers_filtered: 6,
        servers_deleted: 7,
        ..Default::default()
    });
    let t = tree(&d, 0);
    for (key, want) in [
        ("active_uploads", 2),
        ("upload_sessions_success", 3),
        ("upload_sessions_failed", 4),
        ("clients_filtered", 5),
        ("servers_filtered", 6),
        ("servers_deleted", 7),
    ] {
        let v = val(find(&t, key).unwrap());
        assert_eq!(
            (v.as_int(), typ(v)),
            (want, Some(EC_VALUE_ISTRING.into())),
            "{key}"
        );
    }
    // Whole seconds, rounded down.
    let v = val(find(&t, "upload_avg_time").unwrap());
    assert_eq!((v.as_int(), typ(v)), (600, Some(EC_VALUE_TIME.into())));
    // Only failed sessions: nothing to average.
    let t = tree(
        &TreeData {
            upload_sessions_failed: 1,
            ..Default::default()
        },
        0,
    );
    assert!(find(&t, "upload_avg_time").is_none());
}

#[test]
fn the_tracker_follows_rates_connections_and_the_first_transfer() {
    let mut tr = TreeTrack::default();
    tr.sample(1, 0, 0, false, 2);
    // A burst of one second: its 30-second average is what counts.
    tr.sample(2, 3_000, 0, true, 6);
    for s in 3..=31 {
        tr.sample(s, 0, 0, true, 4);
    }
    tr.logins = 1;
    let servers = vec![
        ServerInfo {
            users: 100,
            max_users: 400,
            files: 10,
            ..Default::default()
        },
        ServerInfo {
            users: 50,
            failed: 2,
            files: 5,
            ..Default::default()
        },
        // Failed, but its capacity still counts.
        ServerInfo {
            users: 100,
            max_users: 100,
            failed: 1,
            ..Default::default()
        },
    ];
    let d = tr.data(Moment {
        uptime: 31,
        servers,
        ..Default::default()
    });
    assert_eq!(d.max_download_rate, 3_000 / 2);
    assert_eq!(d.since_first_transfer, Some(29));
    assert_eq!(d.peak_connections, 6);
    assert_eq!(d.average_connections, (2 + 6 + 29 * 4) as f64 / 31.0);
    assert_eq!(d.logins, 1);
    assert_eq!((d.servers_total, d.servers_failed), (3, 2));
    assert_eq!((d.users_on_working, d.total_users), (100, 250));
    assert_eq!((d.files_on_working, d.total_files), (10, 15));
    // The servers that say their capacity count, failed or not.
    assert_eq!(d.server_occupation, 40.0);
}

#[test]
fn the_web_detail_adds_the_version_and_nick() {
    let req = Packet::new(EC_OP_GET_STATSTREE).with(Tag::int(EC_TAG_STATTREE_CAPPING, 5));
    let r = tree_reply(&req, &TreeData::default(), "remuled 1", "me");
    assert_eq!(r.opcode, EC_OP_STATSTREE);
    assert_eq!(r.tags.len(), 1);
    let r = tree_reply(
        &req.clone().with_detail(EC_DETAIL_WEB),
        &TreeData::default(),
        "remuled 1",
        "me",
    );
    assert_eq!(r.tag(EC_TAG_SERVER_VERSION).unwrap().as_str(), "remuled 1");
    assert_eq!(r.tag(EC_TAG_USER_NICK).unwrap().as_str(), "me");
}

/// Clients by software and version (`AddKnownClient`), unknown ones
/// apart; sources by origin (`AddSourceOrigin`): the nodes aMule makes as
/// it runs, numbered after every fixed node, sorted by count ahead of the
/// fixed ones, each with its share; version lists capped on request.
#[test]
fn clients_and_source_origins_are_counted() {
    use ed2k_peer::software::{make_client_version as v, so};
    let c = |soft: u8, version_id: u32, version: &str| ClientSoft {
        soft,
        version_id,
        version: version.into(),
        os: String::new(),
    };
    let d = TreeData {
        clients: vec![
            c(so::AMULE, v(2, 3, 3), "v2.3.3"),
            c(so::AMULE, v(2, 3, 3), "v2.3.3"),
            c(so::AMULE, v(2, 3, 1), "v2.3.1"),
            c(so::EMULE, v(0, 50, 0), "v0.50a"),
            c(so::UNKNOWN, 0, "Unknown"),
        ],
        found_sources: 4,
        source_origins: vec![(1, 3), (3, 1), (4, 0), (6, 0)],
        sources_gained_origin: 2,
        ..Default::default()
    };
    let t = tree(&d, 0);
    // aMule-org #2501: beside Found Sources, not among its children.
    assert_eq!(val(find(&t, "sources_gained_origin").unwrap()).as_int(), 2);
    // aMule-org #2500: Diagnostics, what we published.
    let d2 = TreeData {
        shared_count: 4,
        publishing: remule_core::publish::PublishStats {
            offered_now: 1,
            offer_lists: 2,
            files_offered: 5,
            kad_lookups: 7,
            kad_stores_sent: 11,
            kad_stores_acked: 9,
            kad_published_now: 3,
            kad_published_well: 1,
            kad_pointer_reachable: 2,
        },
        kad_pointer: remule_core::download_queue::PointerStats {
            lookups: 6,
            found: 4,
            missed: 1,
            busy: 3,
            reached: 2,
        },
        ..Default::default()
    };
    let t2 = tree(&d2, 0);
    let p = find(&t2, "publishing").unwrap();
    assert_eq!(labels(p), ["Kad Sources", "eD2k Server"]);
    for (key, n) in [
        ("publishing_kad_lookups", 7),
        ("publishing_kad_stores_sent", 11),
        ("publishing_kad_stores_acknowledged", 9),
        ("publishing_kad_published", 3),
        ("publishing_kad_published_5_nodes", 1),
    ] {
        assert_eq!(val(find(&t2, key).unwrap()).as_int(), n, "{key}");
    }
    assert_eq!(
        val(find(&t2, "publishing_ed2k_files_offered").unwrap()).as_int(),
        5
    );
    let share = val(find(&t2, "publishing_ed2k_offered_share").unwrap());
    assert_eq!(share.as_double(), 25.0);
    // aMule-org #2582: the Kad Buddy Pointer group, after Source Exchange.
    let keys = |t: &Tag| -> Vec<String> {
        nodes(t)
            .iter()
            .filter_map(|n| n.child(EC_TAG_STAT_NODE_KEY).map(Tag::as_str))
            .collect()
    };
    let diag = keys(find(&t2, "diagnostics").unwrap());
    let at = |k: &str| diag.iter().position(|x| x == k).unwrap();
    assert_eq!(at("kad_pointer"), at("source_exchange") + 1, "{diag:?}");
    assert_eq!(
        keys(find(&t2, "kad_pointer").unwrap()),
        [
            "kad_pointer_reachable",
            "kad_pointer_reachable_share",
            "kad_pointer_lookups",
            "kad_pointer_lookups_found",
            "kad_pointer_lookups_missed",
            "kad_pointer_lookups_busy",
            "kad_pointer_sources_reached",
        ]
    );
    for (key, n) in [
        ("kad_pointer_reachable", 2),
        ("kad_pointer_lookups", 6),
        ("kad_pointer_lookups_found", 4),
        ("kad_pointer_lookups_missed", 1),
        ("kad_pointer_lookups_busy", 3),
        ("kad_pointer_sources_reached", 2),
    ] {
        assert_eq!(val(find(&t2, key).unwrap()).as_int(), n, "{key}");
    }
    let share = val(find(&t2, "kad_pointer_reachable_share").unwrap());
    assert_eq!(share.as_double(), 50.0);
    // `%llu`: a plain integer, which amulecmd fills in; a counter's
    // string it leaves as `%llu`.
    assert_eq!(typ(val(find(&t2, "kad_pointer_reachable").unwrap())), None);
    // Diagnostics, the source requests peers sent us.
    let x = find(&t, "source_exchange").unwrap();
    assert_eq!(labels(x).len(), 10);
    assert_eq!(labels(x)[0], "Requests Received: %s");
    // aMule-org #2477: the IPv6 figures.
    let v6 = find(&t, "ipv6").unwrap();
    assert_eq!(labels(v6).len(), 7);
    assert_eq!(labels(v6)[0], "Connections Dialled: %s");
    assert_eq!(val(find(&t, "ipv6_dials").unwrap()).as_int(), 0);
    // aMule-org #2491: and how sources were reached past a failed route.
    let r = find(&t, "source_routes").unwrap();
    assert_eq!(labels(r).len(), 4);
    assert_eq!(labels(r)[0], "Next Route Tried After a Failed One: %s");
    assert_eq!(
        val(find(&t, "source_exchange_too_soon").unwrap()).as_int(),
        0
    );
    let clients = find(&t, "clients").unwrap();
    assert_eq!(
        labels(clients),
        [
            "Total: %i Known: %i",
            "aMule: %s",
            "eMule: %s",
            "Unknown: %s",
            "Filtered: %s",
            "Banned: %s"
        ]
    );
    let total = find(&t, "clients_total").unwrap();
    let values: Vec<u64> = total
        .children
        .iter()
        .filter(|c| c.name == EC_TAG_STAT_NODE_VALUE)
        .map(Tag::as_int)
        .collect();
    assert_eq!(values, [5, 4]);
    assert_eq!(val(find(&t, "clients_unknown").unwrap()).as_int(), 1);
    // aMule: three of four known (75 %), its versions and OS apart.
    let amule = nodes(clients)[1];
    let v_amule = val(amule);
    assert_eq!(v_amule.as_int(), 3);
    assert_eq!(
        v_amule.child(EC_TAG_STAT_NODE_VALUE).unwrap().as_double(),
        75.0
    );
    assert_eq!(labels(amule), ["Version", "Operating System"]);
    let versions = nodes(amule)[0];
    assert_eq!(labels(versions), ["v2.3.3: %s", "v2.3.1: %s"]);
    assert!(
        versions.child(EC_TAG_STAT_NODE_RAW).is_none(),
        "no raw value on the list node"
    );
    let first = nodes(versions)[0];
    assert_eq!(val(first).as_int(), 2);
    assert_eq!(
        first.child(EC_TAG_STAT_NODE_RAW).unwrap().as_str(),
        "v2.3.3"
    );
    assert_eq!(labels(nodes(amule)[1]), ["Not Received: %s"]);
    // eMule: its versions right under it, with their share.
    let emule = nodes(clients)[2];
    assert_eq!(labels(emule), ["v0.50a: %s"]);
    let ev = val(nodes(emule)[0]);
    assert_eq!(ev.child(EC_TAG_STAT_NODE_VALUE).unwrap().as_double(), 100.0);
    // Found sources: by origin, the empty ones hidden.
    let found = find(&t, "found_sources").unwrap();
    assert_eq!(labels(found), ["Local Server: %s", "Kad: %s"]);
    assert_eq!(
        val(nodes(found)[0])
            .child(EC_TAG_STAT_NODE_VALUE)
            .unwrap()
            .as_double(),
        75.0
    );
    // The nodes made as the client runs come after every fixed one.
    let fixed_max = id(find(&tree(&TreeData::default(), 0), "statistics").unwrap()).max(
        all_ids(&tree(&TreeData::default(), 0))
            .into_iter()
            .max()
            .unwrap(),
    );
    for n in [amule, emule, versions, nodes(found)[0]] {
        assert!(id(n) > fixed_max, "{} after the fixed nodes", n.as_str());
    }
    let mut ids = all_ids(&t);
    let count = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), count, "every ID once");
    // Capped at one: one version of aMule's.
    let capped = tree(&d, 1);
    let versions = nodes(nodes(find(&capped, "clients").unwrap())[1])[0];
    assert_eq!(labels(versions), ["v2.3.3: %s"]);
    // As EC_OP_GET_STATSTREE asks for it.
    let req = Packet::new(EC_OP_GET_STATSTREE).with(Tag::int(EC_TAG_STATTREE_CAPPING, 1));
    let r = tree_reply(&req, &d, "v", "n");
    let versions = nodes(nodes(find(&r.tags[0], "clients").unwrap())[1])[0];
    assert_eq!(nodes(versions).len(), 1);
}

fn all_ids(t: &Tag) -> Vec<u64> {
    let mut out = vec![id(t)];
    for c in nodes(t) {
        out.extend(all_ids(c));
    }
    out
}

/// Each Kad request's receiver keys, valid and missing, under its handler
/// in aMule's order (`EKadReceiverKeyHandler`).
#[test]
fn kad_receiver_keys_are_counted_per_handler() {
    use ed2k_kad::node::ReceiverKeyCount;
    let mut keys = crate::ec::KadReceiverKeys::default();
    for (i, k) in keys.iter_mut().enumerate() {
        *k = ReceiverKeyCount {
            valid: 10 + i as u64,
            missing: 20 + i as u64,
        };
    }
    let d = TreeTrack::default().data(Moment {
        kad_receiver_keys: keys,
        ..Default::default()
    });
    let t = tree(&d, 0);
    let handlers = [
        "keyword_publish",
        "source_publish",
        "notes_publish",
        "firewall_check",
        "firewall_check2",
        "find_buddy",
        "callback",
    ];
    for (i, h) in handlers.iter().enumerate() {
        for (kind, want) in [("valid", 10 + i as u64), ("missing", 20 + i as u64)] {
            let key = format!("kad_recv_key_{h}_{kind}");
            let v = val(find(&t, &key).unwrap());
            assert_eq!(
                (v.as_int(), typ(v)),
                (want, Some(EC_VALUE_ISTRING.into())),
                "{key}"
            );
        }
    }
}

/// The session's counts: the stopped Kad nodes' added to the running one's.
#[test]
fn receiver_keys_add_up() {
    use ed2k_kad::node::ReceiverKeyCount;
    let mut a = crate::ec::KadReceiverKeys::default();
    a[0] = ReceiverKeyCount {
        valid: 1,
        missing: 2,
    };
    let mut b = crate::ec::KadReceiverKeys::default();
    b[0] = ReceiverKeyCount {
        valid: 3,
        missing: 4,
    };
    b[6] = ReceiverKeyCount {
        valid: 5,
        missing: 0,
    };
    crate::ec::add_receiver_keys(&mut a, &b);
    assert_eq!(
        a[0],
        ReceiverKeyCount {
            valid: 4,
            missing: 6
        }
    );
    assert_eq!(
        a[6],
        ReceiverKeyCount {
            valid: 5,
            missing: 0
        }
    );
}

/// The Kad buddy rows (`KadBuddyRowValues`): each counter, the refusals,
/// unused offers and drops summed, times in seconds, bytes as bytes.
#[test]
fn kad_buddies_are_counted() {
    let d = TreeTrack::default().data(Moment {
        buddy: crate::tests_ec::buddy_status(),
        ..Default::default()
    });
    let t = tree(&d, 0);
    let plain = None;
    let time = Some(u64::from(EC_VALUE_TIME));
    let bytes = Some(u64::from(EC_VALUE_BYTES));
    for (key, want, ty) in [
        ("kad_buddies_served", 1, plain),
        ("kad_buddies_requests_received", 11, plain),
        ("kad_buddies_offers_sent", 12, plain),
        ("kad_buddies_requests_refused", 13 + 14 + 58, plain),
        ("kad_buddies_requests_rate_limited", 15, plain),
        ("kad_buddies_requests_natt", 61, plain),
        ("kad_buddies_offers_unused", 31 + 32 + 59 + 60, plain),
        ("kad_buddies_served_started", 33, plain),
        ("kad_buddies_served_timed_out", 35, plain),
        ("kad_buddies_time_served", 40, time),
        ("kad_buddies_callbacks_relayed", 37, plain),
        ("kad_buddies_reasks_relayed", 41, plain),
        ("kad_buddies_relayed_data", 38 + 42, bytes),
        (
            "kad_buddies_callbacks_dropped",
            39 + 40 + 16 + 57 + 55,
            plain,
        ),
        ("kad_buddies_reasks_dropped", 43 + 44 + 45 + 56, plain),
        ("kad_buddies_busiest_minute", 46, bytes),
        ("kad_buddies_own_searches", 18, plain),
        ("kad_buddies_own_searches_held", 3, plain),
        ("kad_buddies_own_requests_sent", 19, plain),
        ("kad_buddies_own_offers_received", 20, plain),
        ("kad_buddies_own_connect_failures", 48, plain),
        ("kad_buddies_own_connected", 49, plain),
        ("kad_buddies_own_timed_out", 51, plain),
        ("kad_buddies_own_needed", 21, time),
        ("kad_buddies_own_missing", 22, time),
        ("kad_buddies_own_callbacks", 53, plain),
        ("kad_buddies_own_reasks", 54, plain),
    ] {
        let v = val(find(&t, key).unwrap());
        assert_eq!((v.as_int(), typ(v)), (want, ty), "{key}");
    }
    // The NAT-T requests come after the refused ones, as aMule-org's
    // `kadBuddyRows` has them.
    let serving = find(&t, "kad_buddies_serving").unwrap();
    let keys: Vec<String> = nodes(serving)
        .iter()
        .take(6)
        .map(|c| c.child_str(EC_TAG_STAT_NODE_KEY))
        .collect();
    assert_eq!(
        keys[3..],
        [
            "kad_buddies_requests_refused",
            "kad_buddies_requests_natt",
            "kad_buddies_requests_rate_limited"
        ]
    );
    let own = find(&t, "kad_buddies_own").unwrap();
    let keys: Vec<String> = nodes(own)
        .iter()
        .take(2)
        .map(|c| c.child_str(EC_TAG_STAT_NODE_KEY))
        .collect();
    assert_eq!(
        keys,
        ["kad_buddies_own_searches", "kad_buddies_own_searches_held"]
    );
}

/// The NAT traversal counters (aMule-org #2228, #2765): the rendezvous
/// rows after our own buddy's others, and `NAT Traversal (Session)` before
/// IPv6 in Diagnostics, its direct NAT-T nodes after its four counters.
#[test]
fn nat_traversal_is_counted() {
    let d = TreeTrack::default().data(Moment {
        buddy: crate::tests_ec::buddy_status(),
        ..Default::default()
    });
    let t = tree(&d, 0);
    for (key, want) in [
        ("kad_buddies_own_rendezvous_received", 62),
        ("kad_buddies_own_rendezvous_malformed", 63),
        ("kad_buddies_own_rendezvous_no_shared_transport", 101),
        ("kad_buddies_own_rendezvous_accepted", 102),
        ("kad_buddies_own_rendezvous_connected", 103),
        ("kad_buddies_own_requested_rendezvous_started", 110),
        ("kad_buddies_own_requested_rendezvous_sent", 111),
        ("kad_buddies_own_requested_rendezvous_punched", 112),
        ("kad_buddies_own_requested_rendezvous_fallback_dials", 113),
        ("kad_buddies_own_requested_rendezvous_connected", 114),
        ("kad_buddies_own_requested_rendezvous_timed_out", 115),
        ("kad_buddies_own_requested_rendezvous_no_rendezvous", 116),
        ("kad_buddies_own_requested_rendezvous_failed", 117),
        ("natt_server_punch_attempts", 1),
        ("natt_server_punch_successes", 2),
        ("natt_callback_attempts", 3),
        ("natt_callback_successes", 4),
        ("natt_direct_served_received", 120),
        ("natt_direct_served_no_shared_transport", 121),
        ("natt_direct_served_accepted", 122),
        ("natt_direct_served_connected", 123),
        ("natt_direct_requested_started", 130),
        ("natt_direct_requested_sent", 131),
        ("natt_direct_requested_punched", 132),
        ("natt_direct_requested_fallback_dials", 133),
        ("natt_direct_requested_connected", 134),
        ("natt_direct_requested_timed_out", 135),
        ("natt_direct_requested_failed", 137),
    ] {
        let n = find(&t, key).unwrap_or_else(|| panic!("{key}"));
        assert_eq!(val(n).as_int(), want, "{key}");
        assert!(id(n) > 111, "{key}: numbered after aMule's nodes");
    }
    let own = find(&t, "kad_buddies_own").unwrap();
    assert_eq!(
        labels(own).last().map(String::as_str),
        Some("Requested Rendezvous Failed: %llu")
    );
    let diagnostics = find(&t, "diagnostics").unwrap();
    let keys: Vec<String> = nodes(diagnostics)
        .iter()
        .map(|c| c.child_str(EC_TAG_STAT_NODE_KEY))
        .collect();
    let at = keys.iter().position(|k| k == "nat_traversal").unwrap();
    assert_eq!(keys[at + 1], "ipv6");
    let natt = find(&t, "nat_traversal").unwrap();
    assert_eq!(
        labels(natt),
        [
            "Server Hole Punches: %s",
            "Successful Server Hole Punches: %s",
            "NAT Callbacks: %s",
            "Successful NAT Callbacks: %s",
            "Direct NAT-T, Served",
            "Direct NAT-T, Requested"
        ]
    );
    assert_eq!(labels(find(&t, "natt_direct_served").unwrap()).len(), 4);
    assert_eq!(labels(find(&t, "natt_direct_requested").unwrap()).len(), 7);
}

/// A stopped Kad node's buddy counts are added to the running one's; the
/// peak is the higher.
#[test]
fn kad_buddy_counts_add_up() {
    use ed2k_kad::node::BuddyStats;
    let mut a = BuddyStats {
        searches: 1,
        callback_requests_peak: 5,
        needed_secs: 10,
        ..Default::default()
    };
    let b = BuddyStats {
        searches: 2,
        callback_requests_peak: 3,
        needed_secs: 20,
        ..Default::default()
    };
    crate::ec::add_kad_buddy(&mut a, &b);
    assert_eq!(
        (a.searches, a.callback_requests_peak, a.needed_secs),
        (3, 5, 30)
    );
}

/// The overheads: each kind's bytes and packets, the total of them all
/// (Other only there), and the crypt bytes, each way.
#[test]
fn overheads_are_counted() {
    use remule_net::overhead::{Counts, Kind, Totals};
    let mut up = Counts::default();
    up.add(Kind::FileRequest, 40);
    up.add(Kind::FileRequest, 24);
    up.add(Kind::SourceExchange, 16);
    up.add(Kind::Server, 100);
    up.add(Kind::Kad, 35);
    up.add(Kind::Other, 60);
    up.crypt = 18;
    let mut down = Counts::default();
    down.add(Kind::Kad, 70);
    down.crypt = 7;
    let d = TreeData {
        overhead: Totals { up, down },
        ..Default::default()
    };
    let t = tree(&d, 0);
    let packets = |key: &str| {
        let v = val(find(&t, key).unwrap());
        let n = v.child(EC_TAG_STAT_NODE_VALUE).unwrap();
        (v.as_int(), n.as_int(), typ(v), typ(n))
    };
    let (b, s) = (Some(EC_VALUE_BYTES.into()), Some(EC_VALUE_ISHORT.into()));
    assert_eq!(packets("upload_total_overhead"), (275, 6, b, s));
    assert_eq!(packets("upload_filereq_overhead"), (64, 2, b, s));
    assert_eq!(packets("upload_srcexch_overhead"), (16, 1, b, s));
    assert_eq!(packets("upload_server_overhead"), (100, 1, b, s));
    assert_eq!(packets("upload_kad_overhead"), (35, 1, b, s));
    assert_eq!(packets("download_total_overhead"), (70, 1, b, s));
    assert_eq!(packets("download_kad_overhead"), (70, 1, b, s));
    assert_eq!(packets("download_server_overhead"), (0, 0, b, s));
    let crypt = |key: &str| {
        let v = val(find(&t, key).unwrap());
        (v.as_int(), typ(v))
    };
    assert_eq!(crypt("upload_crypt_overhead"), (18, b));
    assert_eq!(crypt("download_crypt_overhead"), (7, b));
}

/// The banned peers, under the clients.
#[test]
fn banned_peers_are_counted() {
    let d = TreeData {
        banned: 3,
        ..Default::default()
    };
    let t = tree(&d, 0);
    let v = val(find(&t, "clients_banned").unwrap());
    assert_eq!(v.as_int(), 3);
}

/// The clients that tell their OS (aMule's family): under "Operating
/// System", a counter for each OS told, by count, "Not Received" last.
#[test]
fn clients_are_counted_by_their_os() {
    use ed2k_peer::software::{make_client_version as v, so};
    let c = |os: &str| ClientSoft {
        soft: so::AMULE,
        version_id: v(2, 3, 3),
        version: "v2.3.3".into(),
        os: os.into(),
    };
    let d = TreeData {
        clients: vec![c("Linux"), c("Windows"), c("Linux"), c("")],
        ..Default::default()
    };
    let t = tree(&d, 0);
    let clients = find(&t, "clients").unwrap();
    let amule = nodes(clients)
        .into_iter()
        .find(|n| n.as_str() == "aMule: %s")
        .unwrap();
    let os = nodes(amule)[1];
    assert_eq!(labels(os), ["Linux: %s", "Windows: %s", "Not Received: %s"]);
    let linux = nodes(os)[0];
    assert_eq!(val(linux).as_int(), 2);
}

/// The session traffic rows (aMule-org #2957): after each way's crypt
/// overhead, in aMule's order, with their bytes; numbered after aMule's
/// nodes.
#[test]
fn the_session_traffic_rows_follow_the_crypt_overhead() {
    use remule_core::statistics::SessionTraffic;
    let d = TreeData {
        traffic_up: SessionTraffic {
            low_id_to_low_id: 1,
            nat_traversal: 2,
            ipv6: 3,
        },
        traffic_down: SessionTraffic {
            low_id_to_low_id: 4,
            nat_traversal: 5,
            ipv6: 6,
        },
        ..Default::default()
    };
    let t = tree(&d, 0);
    for (parent, crypt, way, base) in [
        ("uploads", "upload_crypt_overhead", "upload", 0),
        ("downloads", "download_crypt_overhead", "download", 3),
    ] {
        let p = find(&t, parent).unwrap();
        let l = labels(p);
        let at = nodes(p)
            .iter()
            .position(|n| find(n, crypt).is_some())
            .unwrap();
        assert_eq!(
            l[at + 1..at + 4],
            [
                "LowID to LowID Data (Session): %s",
                "NAT Traversal Data (Session): %s",
                "IPv6 Data (Session): %s"
            ]
        );
        for (i, k) in ["lowid_to_lowid", "nat_traversal", "ipv6"]
            .iter()
            .enumerate()
        {
            let n = find(&t, &format!("{way}_{k}_data")).unwrap();
            assert_eq!(val(n).as_int(), base + i as u64 + 1);
            assert!(id(n) > 111, "{k}: numbered after aMule's nodes");
        }
    }
}
