// SPDX-License-Identifier: GPL-2.0-or-later
//! The statistics tree (`CStatistics::InitStatsTree`, `UpdateStatsTree`,
//! `CStatTreeItem*::CreateECTag`): what `EC_OP_GET_STATSTREE` answers,
//! for `amulegui`'s statistics page and `amulecmd`'s `statistics`.
//!
//! Each node is its label, an untranslated format string ("Uptime: %s"),
//! with its ID and key, its values (typed so the client can format them),
//! and its visible children. The nodes, their order, IDs, keys and value
//! types are aMule's.

use remule_ec::codes::*;
use remule_ec::{Packet, Tag};
use remule_net::overhead::Kind;

/// A client as the statistics count it: its software (`SO_*`), version
/// (`GetVersion`) and version string (`GetVersionString`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientSoft {
    pub soft: u8,
    pub version_id: u32,
    pub version: String,
    /// The OS it told (`GetClientOSInfo`), empty when it told none.
    pub os: String,
}

/// `GetIdFromString`: the ID an OS name's node takes.
fn id_from_string(s: &str) -> u32 {
    let mut id: u32 = 0;
    for c in s.encode_utf16() {
        let old = id;
        id = id.wrapping_add(u32::from(c));
        id <<= 2;
        id ^= old;
        id = id.wrapping_sub(old);
    }
    ((id >> 1).wrapping_add(id) | 0x0000_0100) & 0x7fff_ffff
}

/// What the tree's values come from.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TreeData {
    pub uptime: u64,
    pub session_sent: u64,
    pub session_received: u64,
    /// Every session's, this one's included.
    pub total_sent: u64,
    pub total_received: u64,
    /// Seconds since the first byte went either way, if one has.
    pub since_first_transfer: Option<u64>,
    /// Seconds since the server login, if logged in.
    pub connected_since: Option<u64>,
    /// Server logins this session.
    pub logins: u64,
    /// Bytes per second, the highest 30-second average this session.
    pub max_download_rate: u32,
    pub max_upload_rate: u32,
    pub connections: u64,
    pub peak_connections: u64,
    pub average_connections: f64,
    pub active_uploads: u64,
    pub waiting_uploads: u64,
    /// Upload slots ended this session having sent something, and not
    /// (`AddSuccessfulUpload`, `AddFailedUpload`).
    pub upload_sessions_success: u64,
    pub upload_sessions_failed: u64,
    /// Seconds the successful ones lasted, together (`AddUploadTime`).
    pub upload_time_total: u64,
    pub found_sources: u64,
    /// The sources by origin (`SF_*`, count).
    pub source_origins: Vec<(u8, u64)>,
    /// Sources that turned up on another channel this session
    /// (aMule-org #2501).
    pub sources_gained_origin: u64,
    /// The source requests peers sent us (aMule-org #2500).
    pub source_exchange: remule_core::download_queue::SxStats,
    /// IPv6 dials, hellos and server sources (aMule-org #2477).
    pub ipv6_stats: remule_core::download_queue::Ipv6Stats,
    /// What we published (aMule-org #2500).
    pub publishing: remule_core::publish::PublishStats,
    /// How sources were reached past a failed route (aMule-org #2491).
    pub source_routes: remule_core::download_queue::RouteStats,
    /// Our lookups of sources' buddy pointers (aMule-org #2582).
    pub kad_pointer: remule_core::download_queue::PointerStats,
    /// The session's payload by connection, each way.
    pub traffic_up: remule_core::statistics::SessionTraffic,
    pub traffic_down: remule_core::statistics::SessionTraffic,
    /// Every client's software and version.
    pub clients: Vec<ClientSoft>,
    /// Sources sending us data.
    pub active_downloads: u64,
    /// Peers the IP filter blocked, each check counted (`AddFilteredClient`).
    pub clients_filtered: u64,
    pub servers_total: u64,
    pub servers_failed: u64,
    /// Servers removed this session (`DeleteServer`).
    pub servers_deleted: u64,
    /// Servers the IP filter blocked, each check counted (`AddFilteredServer`).
    pub servers_filtered: u64,
    /// The Kad requests with and without our receiver key, by handler.
    pub kad_receiver_keys: crate::ec::KadReceiverKeys,
    /// The Kad buddies.
    pub buddy: crate::ec::BuddyStatus,
    /// What the protocols cost, each way.
    pub overhead: remule_net::overhead::Totals,
    /// The peers banned now (`GetBannedCount`).
    pub banned: u64,
    pub users_on_working: u64,
    pub files_on_working: u64,
    pub total_users: u64,
    pub total_files: u64,
    /// Percent of the working servers' capacity in use.
    pub server_occupation: f64,
    pub shared_count: u64,
    pub shared_size: u64,
}

/// One node, being built.
struct Node {
    label: std::borrow::Cow<'static, str>,
    /// 0 until [`Ids::number_new`] numbers it: a node made as the client
    /// runs (a client software, a version, a source origin), which aMule
    /// makes after every fixed one.
    id: u32,
    key: Option<&'static str>,
    /// `SetRawValue`.
    raw: Option<String>,
    values: Vec<Tag>,
    visible: bool,
    /// `stCapChildren`: at most the request's capping of its children.
    cap: bool,
    children: Vec<Node>,
}

impl Node {
    /// `CreateECTag(max_children)`: `max` is the request's capping less
    /// one, so no capping (0) lets every child through.
    fn tag(&self, max: u32) -> Option<Tag> {
        if !self.visible {
            return None;
        }
        let mut t = Tag::string(EC_TAG_STATTREE_NODE, &self.label)
            .with(Tag::int(EC_TAG_STATTREE_NODEID, self.id.into()));
        if let Some(k) = self.key {
            t = t.with(Tag::string(EC_TAG_STAT_NODE_KEY, k));
        }
        if let Some(r) = self.raw.as_deref().filter(|r| !r.is_empty()) {
            t = t.with(Tag::string(EC_TAG_STAT_NODE_RAW, r));
        }
        t.children.extend(self.values.iter().cloned());
        let mut left = max;
        for c in &self.children {
            if let Some(ct) = c.tag(max) {
                t.children.push(ct);
                if self.cap {
                    if left == 0 {
                        break;
                    }
                    left -= 1;
                }
            }
        }
        Some(t)
    }

    /// A node made as the client runs, numbered later.
    fn new(label: String, key: Option<&'static str>, values: Vec<Tag>) -> Node {
        Node {
            label: label.into(),
            id: 0,
            key,
            raw: None,
            values,
            visible: true,
            cap: false,
            children: Vec::new(),
        }
    }
}

/// `NewStatTreeItemId`: IDs in the order aMule makes the nodes.
struct Ids(u32);

impl Ids {
    fn next(&mut self) -> u32 {
        self.0 += 1;
        self.0
    }

    fn node(&mut self, label: &'static str, key: Option<&'static str>, values: Vec<Tag>) -> Node {
        Node {
            label: label.into(),
            id: self.next(),
            key,
            raw: None,
            values,
            visible: true,
            cap: false,
            children: Vec::new(),
        }
    }

    /// The nodes made as the client runs, after every fixed one, in tree
    /// order.
    fn number_new(&mut self, n: &mut Node) {
        if n.id == 0 {
            n.id = self.next();
        }
        for c in &mut n.children {
            self.number_new(c);
        }
    }
}

/// The node named `key`, anywhere under `n`.
fn find_node<'a>(n: &'a mut Node, key: &str) -> Option<&'a mut Node> {
    if n.key == Some(key) {
        return Some(n);
    }
    n.children.iter_mut().find_map(|c| find_node(c, key))
}

fn value(v: u64) -> Tag {
    Tag::int(EC_TAG_STAT_NODE_VALUE, v)
}

fn typed(v: u64, ty: u8) -> Tag {
    value(v).with(Tag::int(EC_TAG_STAT_VALUE_TYPE, ty.into()))
}

fn text(s: &str) -> Tag {
    Tag::string(EC_TAG_STAT_NODE_VALUE, s)
        .with(Tag::int(EC_TAG_STAT_VALUE_TYPE, EC_VALUE_STRING.into()))
}

fn double(v: f64) -> Tag {
    Tag::double(EC_TAG_STAT_NODE_VALUE, v)
        .with(Tag::int(EC_TAG_STAT_VALUE_TYPE, EC_VALUE_DOUBLE.into()))
}

/// A `CStatTreeItemCounter` / `NativeCounter` shown as a number.
fn counter(v: u64) -> Vec<Tag> {
    vec![typed(v, EC_VALUE_ISTRING)]
}

/// A counter with `stShowPercent`: its share of its parent's count.
fn counter_pct(v: u64, of: u64) -> Vec<Tag> {
    let pct = if of == 0 {
        0.0
    } else {
        v as f64 / of as f64 * 100.0
    };
    vec![typed(v, EC_VALUE_ISTRING).with(
        Tag::double(EC_TAG_STAT_NODE_VALUE, pct)
            .with(Tag::int(EC_TAG_STAT_VALUE_TYPE, EC_VALUE_DOUBLE.into())),
    )]
}

/// `ValueSort`: children whose ID is in `0x100..=0x7fffffff` (made as the
/// client runs) by count, highest first, ahead of the fixed ones, which go
/// by ID, highest first. `ids` are the children's IDs within their parent.
fn value_sort(children: Vec<(u32, u64, Node)>) -> Vec<Node> {
    let dynamic = |id: u32| (0x100..=0x7fff_ffff).contains(&id);
    let mut c = children;
    c.sort_by(|a, b| {
        if dynamic(a.0) && dynamic(b.0) {
            b.1.cmp(&a.1)
        } else {
            b.0.cmp(&a.0)
        }
    });
    c.into_iter().map(|(_, _, n)| n).collect()
}

/// `OriginToText`.
fn origin_text(sf: u8) -> &'static str {
    match sf {
        1 => "Local Server",
        2 => "Remote Server",
        3 => "Kad",
        4 => "Source Exchange",
        5 => "Passive",
        6 => "Link",
        7 => "Source Seeds",
        8 => "Search Result",
        _ => "Unknown",
    }
}

/// `GetSoftID`: one node for the names that read alike.
fn soft_id(soft: u8) -> u32 {
    use ed2k_peer::software::so;
    0x100
        + u32::from(match soft {
            so::OLDEMULE => so::EMULE,
            so::NEW_SHAREAZA | so::NEW2_SHAREAZA => so::SHAREAZA,
            so::NEW2_MLDONKEY => so::NEW_MLDONKEY,
            s => s,
        })
}

/// `SupportsOSInfo`.
fn supports_os_info(soft: u8) -> bool {
    use ed2k_peer::software::so;
    matches!(soft, so::AMULE | so::HYDRANODE | so::NEW2_MLDONKEY)
}

/// `AddKnownClient` for every known client: a node for each software
/// (`GetSoftName`), its count and share; under it its versions (or, for
/// clients that tell their OS, a "Version" and an "Operating System"
/// node, a counter for each OS told, "Not Received" for none).
fn software_nodes(clients: &[ClientSoft]) -> Vec<(u32, u64, Node)> {
    use ed2k_peer::software::{so, soft_name};
    let known: Vec<&ClientSoft> = clients.iter().filter(|c| c.soft != so::UNKNOWN).collect();
    let total = known.len() as u64;
    let mut by_soft: std::collections::BTreeMap<u32, Vec<&ClientSoft>> = Default::default();
    for c in &known {
        by_soft.entry(soft_id(c.soft)).or_default().push(c);
    }
    let mut out = Vec::new();
    for (id, group) in by_soft {
        // The node is made for the first of its kind: its name and flags.
        let first = group[0].soft;
        let count = group.len() as u64;
        let os = supports_os_info(first);
        let mut versions: std::collections::BTreeMap<u32, (String, u64)> = Default::default();
        for c in &group {
            versions
                .entry(c.version_id)
                .or_insert_with(|| (c.version.clone(), 0))
                .1 += 1;
        }
        let version_nodes: Vec<(u32, u64, Node)> = versions
            .into_iter()
            .map(|(vid, (text, n))| {
                let label = if text.is_empty() {
                    "Unknown".to_owned()
                } else {
                    text.clone()
                };
                // Its share only where its parent is the software's counter.
                let values = if os {
                    counter(n)
                } else {
                    counter_pct(n, count)
                };
                let mut v = Node::new(format!("{label}: %s"), Some("client_version"), values);
                v.raw = Some(text);
                (vid, n, v)
            })
            .collect();
        let mut node = Node::new(
            format!("{}: %s", soft_name(first)),
            None,
            counter_pct(count, total),
        );
        if os {
            let mut ver = Node::new("Version".into(), Some("client_versions"), Vec::new());
            ver.cap = true;
            ver.children = value_sort(version_nodes);
            let mut osn = Node::new(
                "Operating System".into(),
                Some("client_operating_system"),
                Vec::new(),
            );
            let mut by_os: std::collections::BTreeMap<&str, u64> = Default::default();
            for c in &group {
                *by_os.entry(c.os.as_str()).or_default() += 1;
            }
            let os_nodes = by_os
                .into_iter()
                .map(|(name, n)| {
                    let (id, label, raw) = if name.is_empty() {
                        (0, "Not Received".to_owned(), None)
                    } else {
                        (id_from_string(name), name.to_owned(), Some(name.to_owned()))
                    };
                    let mut o = Node::new(format!("{label}: %s"), Some("client_os"), counter(n));
                    o.raw = raw;
                    (id, n, o)
                })
                .collect();
            osn.children = value_sort(os_nodes);
            node.children = vec![ver, osn];
        } else {
            node.cap = true;
            node.children = value_sort(version_nodes);
        }
        out.push((id, count, node));
    }
    out
}

/// `CStatTreeItemPackets` / `PacketTotals`: bytes, with the packet count.
fn packets(bytes: u64, count: u64) -> Vec<Tag> {
    vec![typed(bytes, EC_VALUE_BYTES).with(typed(count, EC_VALUE_ISHORT))]
}

/// `CStatTreeItemPackets`: one kind's bytes and packets.
fn overhead_packets(c: &remule_net::overhead::Counts, kind: Kind) -> Vec<Tag> {
    packets(c.bytes[kind as usize], c.packets[kind as usize])
}

/// `CStatTreeItemUlDlCounter`: the session's bytes, with every session's.
fn ul_dl(session: u64, total: u64) -> Vec<Tag> {
    vec![typed(session, EC_VALUE_BYTES).with(typed(total, EC_VALUE_BYTES))]
}

/// `CStatTreeItemTimer`: seconds, 0 while not started.
fn timer(secs: Option<u64>) -> Vec<Tag> {
    vec![typed(secs.unwrap_or(0).min(u32::MAX.into()), EC_VALUE_TIME)]
}

/// `CStatTreeItemRatio::GetString(true)` and its raw ratios: C-locale
/// numbers to two places, English text.
fn ratio(sent: u64, received: u64, total_sent: u64, total_received: u64) -> Vec<Tag> {
    let (v1, v2) = (sent as f64, received as f64);
    let mut s = if v1 > 0.0 && v2 > 0.0 {
        if v2 < v1 {
            format!("{:.2} : 1", v1 / v2)
        } else {
            format!("1 : {:.2}", v2 / v1)
        }
    } else {
        "Not available".to_owned()
    };
    // As aMule: the cumulative figures already hold the session's, and
    // the session's are added again.
    let (t1, t2) = (total_sent as f64 + v1, total_received as f64 + v2);
    if t1 > 0.0 && t2 > 0.0 {
        s += &if t2 < t1 {
            format!(" ({:.2} : 1)", t1 / t2)
        } else {
            format!(" (1 : {:.2})", t2 / t1)
        };
    }
    let mut v = text(&s);
    if !(v1 > 0.0 && v2 > 0.0) {
        v = v.with(Tag::string(EC_TAG_STAT_VALUE_ENUM, "not_available"));
    }
    let mut out = vec![v];
    if v1 > 0.0 && v2 > 0.0 {
        out.push(Tag::double(EC_TAG_STAT_NODE_RATIO, v2 / v1));
    }
    if t1 > 0.0 && t2 > 0.0 {
        out.push(Tag::double(EC_TAG_STAT_NODE_RATIO_TOTAL, t2 / t1));
    }
    out
}

/// `CStatTreeItemAverageSpeed`: bytes over the uptime, per second.
fn average_speed(bytes: u64, uptime: u64) -> Vec<Tag> {
    let v = bytes.checked_div(uptime).unwrap_or(0);
    vec![typed(v.min(u32::MAX.into()), EC_VALUE_SPEED)]
}

/// The whole tree, as `CreateECTag` makes it from the root.
pub fn tree(d: &TreeData, cap: u32) -> Tag {
    let mut ids = Ids(0);
    let mut root = ids.node("Statistics", Some("statistics"), Vec::new());
    root.children
        .push(ids.node("Uptime: %s", Some("uptime"), timer(Some(d.uptime))));

    // Transfer: its children sorted by their IDs, highest first.
    let mut transfer = ids.node("Transfer", Some("transfer"), Vec::new());
    let mut uploads = ids.node("Uploads", Some("uploads"), Vec::new());
    let up = [
        (
            "Uploaded Data (Session (Total)): %s",
            "upload_data",
            ul_dl(d.session_sent, d.total_sent),
        ),
        ("Total Overhead (Packets): %s", "upload_total_overhead", {
            let (bytes, count) = d.overhead.up.total();
            packets(bytes, count)
        }),
        (
            "File Request Overhead (Packets): %s",
            "upload_filereq_overhead",
            overhead_packets(&d.overhead.up, Kind::FileRequest),
        ),
        (
            "Source Exchange Overhead (Packets): %s",
            "upload_srcexch_overhead",
            overhead_packets(&d.overhead.up, Kind::SourceExchange),
        ),
        (
            "Server Overhead (Packets): %s",
            "upload_server_overhead",
            overhead_packets(&d.overhead.up, Kind::Server),
        ),
        (
            "Kad Overhead (Packets): %s",
            "upload_kad_overhead",
            overhead_packets(&d.overhead.up, Kind::Kad),
        ),
        (
            "Crypt overhead (UDP): %s",
            "upload_crypt_overhead",
            vec![typed(d.overhead.up.crypt, EC_VALUE_BYTES)],
        ),
        (
            "Active Uploads: %s",
            "active_uploads",
            counter(d.active_uploads),
        ),
        (
            "Waiting Uploads: %s",
            "waiting_uploads",
            counter(d.waiting_uploads),
        ),
        (
            "Total successful upload sessions: %s",
            "upload_sessions_success",
            counter(d.upload_sessions_success),
        ),
        (
            "Total failed upload sessions: %s",
            "upload_sessions_failed",
            counter(d.upload_sessions_failed),
        ),
    ];
    for (label, key, values) in up {
        uploads.children.push(ids.node(label, Some(key), values));
    }
    // The total upload time, a counter outside the tree, takes an ID.
    ids.next();
    // `CStatTreeItemAverage` (dmTime): the total time over the successful
    // sessions, as a 32-bit time; hidden over none.
    let avg_time = d
        .upload_time_total
        .checked_div(d.upload_sessions_success)
        .unwrap_or(0);
    let mut avg = ids.node(
        "Average upload time: %s",
        Some("upload_avg_time"),
        vec![typed(avg_time & u64::from(u32::MAX), EC_VALUE_TIME)],
    );
    avg.visible = d.upload_sessions_success != 0;
    uploads.children.push(avg);

    let mut downloads = ids.node("Downloads", Some("downloads"), Vec::new());
    let down = [
        (
            "Downloaded Data (Session (Total)): %s",
            "download_data",
            ul_dl(d.session_received, d.total_received),
        ),
        ("Total Overhead (Packets): %s", "download_total_overhead", {
            let (bytes, count) = d.overhead.down.total();
            packets(bytes, count)
        }),
        (
            "File Request Overhead (Packets): %s",
            "download_filereq_overhead",
            overhead_packets(&d.overhead.down, Kind::FileRequest),
        ),
        (
            "Source Exchange Overhead (Packets): %s",
            "download_srcexch_overhead",
            overhead_packets(&d.overhead.down, Kind::SourceExchange),
        ),
        (
            "Server Overhead (Packets): %s",
            "download_server_overhead",
            overhead_packets(&d.overhead.down, Kind::Server),
        ),
        (
            "Kad Overhead (Packets): %s",
            "download_kad_overhead",
            overhead_packets(&d.overhead.down, Kind::Kad),
        ),
        (
            "Crypt overhead (UDP): %s",
            "download_crypt_overhead",
            vec![typed(d.overhead.down.crypt, EC_VALUE_BYTES)],
        ),
        (
            "Found Sources: %s",
            "found_sources",
            counter(d.found_sources),
        ),
        (
            "Active Downloads (chunks): %s",
            "active_downloads",
            counter(d.active_downloads),
        ),
    ];
    for (label, key, values) in down {
        let mut n = ids.node(label, Some(key), values);
        // Its children: the sources by origin (`AddSourceOrigin`), each
        // shown while it has any, with its share.
        if key == "found_sources" {
            let origins = d
                .source_origins
                .iter()
                .filter(|(_, c)| *c > 0)
                .map(|&(sf, c)| {
                    let o = Node::new(
                        format!("{}: %s", origin_text(sf)),
                        None,
                        counter_pct(c, d.found_sources),
                    );
                    (0x100 + u32::from(sf), c, o)
                })
                .collect();
            n.children = value_sort(origins);
        }
        downloads.children.push(n);
    }
    let ratio_node = ids.node(
        "Session UL:DL Ratio (Total): %s",
        Some("ul_dl_ratio"),
        ratio(
            d.session_sent,
            d.session_received,
            d.total_sent,
            d.total_received,
        ),
    );
    // Sort IDs 3, 2, 1.
    transfer.children = vec![ratio_node, uploads, downloads];
    root.children.push(transfer);

    let mut conn = ids.node("Connection", Some("connection"), Vec::new());
    let items = [
        (
            "Average download rate (Session): %s",
            "avg_download_rate",
            average_speed(d.session_received, d.uptime),
        ),
        (
            "Average upload rate (Session): %s",
            "avg_upload_rate",
            average_speed(d.session_sent, d.uptime),
        ),
        (
            "Max download rate (Session): %s",
            "max_download_rate",
            vec![typed(d.max_download_rate.into(), EC_VALUE_SPEED)],
        ),
        (
            "Max upload rate (Session): %s",
            "max_upload_rate",
            vec![typed(d.max_upload_rate.into(), EC_VALUE_SPEED)],
        ),
        // The first login is not a reconnect.
        (
            "Reconnects: %i",
            "reconnects",
            vec![value(d.logins.saturating_sub(1))],
        ),
        (
            "Time Since First Transfer: %s",
            "since_first_transfer",
            timer(d.since_first_transfer),
        ),
        (
            "Connected To Server Since: %s",
            "connected_since",
            timer(d.connected_since),
        ),
        (
            "Active Connections (estimate): %i",
            "active_connections",
            vec![value(d.connections)],
        ),
        (
            "Max Connection Limit Reached: %s",
            "max_conn_limit_reached",
            vec![text("Never").with(Tag::string(EC_TAG_STAT_VALUE_ENUM, "never"))],
        ),
        (
            "Average Connections (estimate): %g",
            "avg_connections",
            vec![double(d.average_connections)],
        ),
        (
            "Peak Connections (estimate): %i",
            "peak_connections",
            vec![value(d.peak_connections)],
        ),
    ];
    for (label, key, values) in items {
        let mut n = ids.node(label, Some(key), values);
        if key == "since_first_transfer" {
            // stHideIfZero: until the first byte.
            n.visible = d.since_first_transfer.is_some();
        }
        conn.children.push(n);
    }
    root.children.push(conn);

    // Clients: sorted by ID, highest first; "Total" comes last in the
    // making but first in the list.
    let mut clients = ids.node("Clients", Some("clients"), Vec::new());
    let unknown_count = d
        .clients
        .iter()
        .filter(|c| c.soft == ed2k_peer::software::so::UNKNOWN)
        .count() as u64;
    let known_count = d.clients.len() as u64 - unknown_count;
    let unknown = ids.node(
        "Unknown: %s",
        Some("clients_unknown"),
        counter(unknown_count),
    );
    let filtered = ids.node(
        "Filtered: %s",
        Some("clients_filtered"),
        counter(d.clients_filtered),
    );
    let banned = ids.node("Banned: %s", Some("clients_banned"), counter(d.banned));
    // CStatTreeItemTotalClients: known and unknown, then known.
    let total = ids.node(
        "Total: %i Known: %i",
        Some("clients_total"),
        vec![value(known_count + unknown_count), value(known_count)],
    );
    // ValueSort: Total (0x80000000), the software by count, then Unknown
    // (6), Filtered (2), Banned (1).
    let mut fixed = vec![
        (0x8000_0000, 0, total),
        (6, 0, unknown),
        (2, 0, filtered),
        (1, 0, banned),
    ];
    fixed.extend(software_nodes(&d.clients));
    clients.children = value_sort(fixed);
    root.children.push(clients);

    let mut servers = ids.node("Servers", Some("servers"), Vec::new());
    let s = [
        (
            "Working Servers: %i",
            "servers_working",
            vec![value(d.servers_total.saturating_sub(d.servers_failed))],
        ),
        (
            "Failed Servers: %i",
            "servers_failed",
            vec![value(d.servers_failed)],
        ),
        ("Total: %s", "servers_total", counter(d.servers_total)),
        (
            "Deleted Servers: %s",
            "servers_deleted",
            counter(d.servers_deleted),
        ),
        (
            "Filtered Servers: %s",
            "servers_filtered",
            counter(d.servers_filtered),
        ),
        (
            "Users on Working Servers: %llu",
            "servers_users_working",
            vec![value(d.users_on_working)],
        ),
        (
            "Files on Working Servers: %llu",
            "servers_files_working",
            vec![value(d.files_on_working)],
        ),
        (
            "Total Users: %llu",
            "servers_total_users",
            vec![value(d.total_users)],
        ),
        (
            "Total Files: %llu",
            "servers_total_files",
            vec![value(d.total_files)],
        ),
        (
            "Server Occupation: %.2f%%",
            "servers_occupation",
            vec![double(d.server_occupation)],
        ),
    ];
    for (label, key, values) in s {
        servers.children.push(ids.node(label, Some(key), values));
    }
    root.children.push(servers);

    let mut shared = ids.node("Shared Files", Some("shared_files"), Vec::new());
    shared.children.push(ids.node(
        "Number of Shared Files: %s",
        Some("shared_count"),
        counter(d.shared_count),
    ));
    shared.children.push(ids.node(
        "Total size of Shared Files: %s",
        Some("shared_size"),
        vec![typed(d.shared_size, EC_VALUE_BYTES)],
    ));
    let mut avg = ids.node(
        "Average file size: %s",
        Some("shared_avg_size"),
        vec![typed(
            d.shared_size.checked_div(d.shared_count).unwrap_or(0),
            EC_VALUE_BYTES,
        )],
    );
    // Averaged over no file: hidden.
    avg.visible = d.shared_count != 0;
    shared.children.push(avg);
    root.children.push(shared);

    // `Diagnostics` (aMule-org #2500, #2475): counters for bug reports,
    // English only: Kad Buddies, Kad Receiver Keys, NAT Traversal, IPv6,
    // the source contact routes, publishing and source exchange.
    let mut diagnostics = ids.node("Diagnostics", Some("diagnostics"), Vec::new());
    let mut buddies = ids.node("Kad Buddies", Some("kad_buddies"), Vec::new());
    let mut serving = ids.node(
        "Serving Firewalled Nodes",
        Some("kad_buddies_serving"),
        Vec::new(),
    );
    let mut own = ids.node("Our Own Buddy", Some("kad_buddies_own"), Vec::new());
    // `kadBuddyRows`, each in its display mode, with `KadBuddyRowValues`.
    const PLAIN: u8 = 0;
    const TIME: u8 = 1;
    const BYTES: u8 = 2;
    let (k, l) = (&d.buddy.kad, &d.buddy.links.stats);
    let values: [u64; 25] = [
        d.buddy.links.served_now.into(),
        k.requests_received,
        k.requests_offered,
        // Refused firewalled, full or in conflict (remule refuses no node
        // for being known already).
        k.requests_refused_firewalled + k.requests_refused_full + k.requests_refused_same_ip,
        k.requests_rate_limited,
        // Expired, superseded, duplicate or evicted.
        l.offers_expired + l.offers_superseded + l.offers_duplicate + l.offers_evicted,
        l.served_started,
        l.served_timed_out,
        crate::ec::buddy_served_secs(&d.buddy),
        l.callbacks,
        l.reasks,
        l.callback_bytes + l.reask_bytes,
        l.callbacks_no_buddy
            + l.callbacks_mismatched
            + k.callbacks_rate_limited
            + l.callbacks_throttled
            + l.callbacks_over_budget,
        l.reasks_no_buddy
            + l.reasks_mismatched
            + l.reasks_malformed
            + l.reasks_over_budget
            + l.rendezvous_no_shared_transport,
        l.peak_relay_bytes_per_minute,
        k.searches,
        k.requests_sent,
        k.offers_received,
        l.own_connect_failures,
        l.own_connected,
        l.own_timed_out,
        k.needed_secs,
        k.without_buddy_secs,
        l.own_callbacks_received,
        l.own_reasks_received,
    ];
    let rows: [(bool, &str, &str, u8); 25] = [
        (true, "kad_buddies_served", "Served Now: %llu", PLAIN),
        (
            true,
            "kad_buddies_requests_received",
            "Buddy Requests Received: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_offers_sent",
            "Buddy Offers Sent: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_requests_refused",
            "Buddy Requests Refused: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_requests_rate_limited",
            "Buddy Requests Over the Rate Limit: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_offers_unused",
            "Unused Buddy Offers: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_served_started",
            "Buddies Served: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_served_timed_out",
            "Served Buddies Timed Out: %llu",
            PLAIN,
        ),
        (true, "kad_buddies_time_served", "Time Served: %s", TIME),
        (
            true,
            "kad_buddies_callbacks_relayed",
            "Callbacks Relayed: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_reasks_relayed",
            "Reasks Relayed: %llu",
            PLAIN,
        ),
        (true, "kad_buddies_relayed_data", "Data Relayed: %s", BYTES),
        (
            true,
            "kad_buddies_callbacks_dropped",
            "Callbacks Dropped: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_reasks_dropped",
            "Reasks Dropped: %llu",
            PLAIN,
        ),
        (
            true,
            "kad_buddies_busiest_minute",
            "Busiest Minute to One Buddy: %s",
            BYTES,
        ),
        (
            false,
            "kad_buddies_own_searches",
            "Buddy Searches: %llu",
            PLAIN,
        ),
        (
            false,
            "kad_buddies_own_requests_sent",
            "Buddy Requests Sent: %llu",
            PLAIN,
        ),
        (
            false,
            "kad_buddies_own_offers_received",
            "Buddy Offers Received: %llu",
            PLAIN,
        ),
        (
            false,
            "kad_buddies_own_connect_failures",
            "Failed Buddy Connections: %llu",
            PLAIN,
        ),
        (
            false,
            "kad_buddies_own_connected",
            "Buddies Connected: %llu",
            PLAIN,
        ),
        (
            false,
            "kad_buddies_own_timed_out",
            "Buddies Timed Out: %llu",
            PLAIN,
        ),
        (
            false,
            "kad_buddies_own_needed",
            "Time a Buddy Was Needed: %s",
            TIME,
        ),
        (
            false,
            "kad_buddies_own_missing",
            "Time Without a Buddy: %s",
            TIME,
        ),
        (
            false,
            "kad_buddies_own_callbacks",
            "Callbacks Received: %llu",
            PLAIN,
        ),
        (
            false,
            "kad_buddies_own_reasks",
            "Reasks Received: %llu",
            PLAIN,
        ),
    ];
    for ((is_serving, key, label, mode), n) in rows.into_iter().zip(values) {
        let v = match mode {
            TIME => typed(n, EC_VALUE_TIME),
            BYTES => typed(n, EC_VALUE_BYTES),
            _ => value(n),
        };
        let n = ids.node(label, Some(key), vec![v]);
        if is_serving {
            serving.children.push(n);
        } else {
            own.children.push(n);
        }
    }
    buddies.children = vec![serving, own];
    diagnostics.children.push(buddies);
    // What each Kad request handler learned about receiver keys.
    let mut keys = ids.node("Kad Receiver Keys", Some("kad_receiver_keys"), Vec::new());
    for ((name, valid, missing), count) in [
        (
            "Keyword publish",
            "kad_recv_key_keyword_publish_valid",
            "kad_recv_key_keyword_publish_missing",
        ),
        (
            "Source publish",
            "kad_recv_key_source_publish_valid",
            "kad_recv_key_source_publish_missing",
        ),
        (
            "Notes publish",
            "kad_recv_key_notes_publish_valid",
            "kad_recv_key_notes_publish_missing",
        ),
        (
            "Firewall check",
            "kad_recv_key_firewall_check_valid",
            "kad_recv_key_firewall_check_missing",
        ),
        (
            "Firewall check 2",
            "kad_recv_key_firewall_check2_valid",
            "kad_recv_key_firewall_check2_missing",
        ),
        (
            "Find buddy",
            "kad_recv_key_find_buddy_valid",
            "kad_recv_key_find_buddy_missing",
        ),
        (
            "Callback",
            "kad_recv_key_callback_valid",
            "kad_recv_key_callback_missing",
        ),
    ]
    .into_iter()
    .zip(d.kad_receiver_keys)
    {
        let mut h = ids.node(name, None, Vec::new());
        h.children
            .push(ids.node("Keys valid: %s", Some(valid), counter(count.valid)));
        h.children
            .push(ids.node("Keys missing: %s", Some(missing), counter(count.missing)));
        keys.children.push(h);
    }
    diagnostics.children.push(keys);

    // `IPv6 (Session)` (aMule-org #2477), English only like the rest.
    let mut ipv6 = ids.node("IPv6 (Session)", Some("ipv6"), Vec::new());
    let v = &d.ipv6_stats;
    for (label, key, n) in [
        ("Connections Dialled: %s", "ipv6_dials", v.dials),
        (
            "Dials Answered: %s",
            "ipv6_dials_answered",
            v.dials_answered,
        ),
        (
            "Dials Not Answered: %s",
            "ipv6_dials_unanswered",
            v.dials_unanswered,
        ),
        (
            "Inbound Hellos From Outside Our /48: %s",
            "ipv6_inbound_hellos",
            v.inbound_hellos,
        ),
        (
            "Hellos With an IPv6 Address: %s",
            "ipv6_hellos_with_address",
            v.hellos_with_address,
        ),
        (
            "Server Sources Accepted: %s",
            "ipv6_server_sources_accepted",
            v.server_sources_accepted,
        ),
        (
            "Server Sources Ignored: %s",
            "ipv6_server_sources_ignored",
            v.server_sources_ignored,
        ),
    ] {
        ipv6.children.push(ids.node(label, Some(key), counter(n)));
    }
    diagnostics.children.push(ipv6);
    // Source Contact Routes (aMule-org #2491): how sources were reached
    // when a route failed, and what merged copies brought.
    let mut routes = ids.node(
        "Source Contact Routes (Session)",
        Some("source_routes"),
        Vec::new(),
    );
    let r = &d.source_routes;
    for (label, key, n) in [
        (
            "Next Route Tried After a Failed One: %s",
            "source_routes_next_route",
            r.next_route,
        ),
        (
            "Sources Reached After a Failed Route: %s",
            "source_routes_reached_after_failure",
            r.reached_after_failure,
        ),
        (
            "Copies That Added a Route: %s",
            "source_routes_merge_took_route",
            r.merge_took_route,
        ),
        (
            "Copies Kept Only as a Fallback: %s",
            "source_routes_merge_kept_fallback",
            r.merge_kept_fallback,
        ),
    ] {
        routes.children.push(ids.node(label, Some(key), counter(n)));
    }
    diagnostics.children.push(routes);
    // Publishing: the eD2k server's offers, and the Kad source lookups.
    let mut publishing = ids.node("Publishing", Some("publishing"), Vec::new());
    let mut kad = ids.node("Kad Sources", Some("publishing_kad"), Vec::new());
    let mut ed2k = ids.node("eD2k Server", Some("publishing_ed2k"), Vec::new());
    let p = &d.publishing;
    let shared = d.shared_count.max(1) as f64;
    kad.children.push(ids.node(
        "Files Published Now: %s",
        Some("publishing_kad_published"),
        counter(p.kad_published_now),
    ));
    kad.children.push(ids.node(
        "Shared Files Published Now: %.1f%%",
        Some("publishing_kad_published_share"),
        vec![double(100.0 * p.kad_published_now as f64 / shared)],
    ));
    kad.children.push(ids.node(
        "Files Acknowledged by 5 or More Nodes: %s",
        Some("publishing_kad_published_5_nodes"),
        counter(p.kad_published_well),
    ));
    for (label, key, n) in [
        (
            "Lookups Started (Session): %s",
            "publishing_kad_lookups",
            p.kad_lookups,
        ),
        (
            "Stores Sent (Session): %s",
            "publishing_kad_stores_sent",
            p.kad_stores_sent,
        ),
        (
            "Stores Acknowledged (Session): %s",
            "publishing_kad_stores_acknowledged",
            p.kad_stores_acked,
        ),
    ] {
        kad.children.push(ids.node(label, Some(key), counter(n)));
    }
    ed2k.children.push(ids.node(
        "Files Offered to the Connected Server: %s",
        Some("publishing_ed2k_offered"),
        counter(p.offered_now),
    ));
    ed2k.children.push(ids.node(
        "Shared Files Offered: %.1f%%",
        Some("publishing_ed2k_offered_share"),
        vec![double(100.0 * p.offered_now as f64 / shared)],
    ));
    ed2k.children.push(ids.node(
        "Offer Lists Sent (Session): %s",
        Some("publishing_ed2k_offer_lists"),
        counter(p.offer_lists),
    ));
    ed2k.children.push(ids.node(
        "Files Offered (Session): %s",
        Some("publishing_ed2k_files_offered"),
        counter(p.files_offered),
    ));
    publishing.children = vec![kad, ed2k];
    diagnostics.children.push(publishing);
    let mut exchange = ids.node(
        "Source Exchange (Session)",
        Some("source_exchange"),
        Vec::new(),
    );
    let x = &d.source_exchange;
    for (label, key, n) in [
        (
            "Requests Received: %s",
            "source_exchange_requests",
            x.requests,
        ),
        (
            "Requests Answered: %s",
            "source_exchange_answered",
            x.answered,
        ),
        (
            "Not Answered, Asked Too Soon: %s",
            "source_exchange_too_soon",
            x.too_soon,
        ),
        (
            "Not Answered, No Sources to Give: %s",
            "source_exchange_no_sources",
            x.no_sources,
        ),
        (
            "Not Answered, Unknown File: %s",
            "source_exchange_unknown_file",
            x.unknown_file,
        ),
        (
            "Not Answered, Unsupported Version: %s",
            "source_exchange_unsupported",
            x.unsupported,
        ),
        (
            "Sources Sent: %s",
            "source_exchange_sources_sent",
            x.sources_sent,
        ),
        (
            "Extended Answers Sent: %s",
            "source_exchange_extended_answers",
            x.extended_answers,
        ),
        (
            "Extended Sources Sent: %s",
            "source_exchange_extended_sources",
            x.extended_sources,
        ),
        (
            "LowID Sources Sent With a Buddy Route: %s",
            "source_exchange_lowid_routed_sources",
            x.low_id_buddy_sources,
        ),
    ] {
        exchange
            .children
            .push(ids.node(label, Some(key), counter(n)));
    }
    diagnostics.children.push(exchange);
    // Kad Buddy Pointer (aMule-org #2582): the files our pointer reaches
    // now, and what our lookups of other sources' pointers did.
    let mut pointer = ids.node("Kad Buddy Pointer", Some("kad_pointer"), Vec::new());
    pointer.children.push(ids.node(
        "Files Reachable by Pointer Now: %llu",
        Some("kad_pointer_reachable"),
        // A plain integer, as aMule's `SetValue(uint64)` sends it: a
        // client fills `%llu` only from that, not from a counter's string.
        vec![value(p.kad_pointer_reachable)],
    ));
    pointer.children.push(ids.node(
        "Shared Files Reachable by Pointer Now: %.1f%%",
        Some("kad_pointer_reachable_share"),
        vec![double(100.0 * p.kad_pointer_reachable as f64 / shared)],
    ));
    let k = &d.kad_pointer;
    for (label, key, n) in [
        (
            "Source Pointer Lookups (Session): %s",
            "kad_pointer_lookups",
            k.lookups,
        ),
        (
            "Lookups That Found a Buddy (Session): %s",
            "kad_pointer_lookups_found",
            k.found,
        ),
        (
            "Lookups That Found None (Session): %s",
            "kad_pointer_lookups_missed",
            k.missed,
        ),
        (
            "Lookups Not Started, Too Many Running (Session): %s",
            "kad_pointer_lookups_busy",
            k.busy,
        ),
        (
            "Sources Reached Through a Pointer (Session): %s",
            "kad_pointer_sources_reached",
            k.reached,
        ),
    ] {
        pointer
            .children
            .push(ids.node(label, Some(key), counter(n)));
    }
    diagnostics.children.push(pointer);
    root.children.push(diagnostics);

    // A server source that a peer's source exchange also lists, a Kad
    // source our server then offers... (aMule-org #2501): beside Found
    // Sources, whose children partition its count. Made after every node
    // aMule has, so their IDs stay aMule's.
    let gained = ids.node(
        "Sources That Gained Another Origin: %s",
        Some("sources_gained_origin"),
        counter(d.sources_gained_origin),
    );
    if let Some(downloads) = find_node(&mut root, "downloads") {
        let at = downloads
            .children
            .iter()
            .position(|c| c.key == Some("found_sources"))
            .map_or(downloads.children.len(), |i| i + 1);
        downloads.children.insert(at, gained);
    }

    // `kadBuddyRows`' NAT-T requests, after the refused ones; made after
    // every node aMule numbered, so their IDs stay aMule's.
    let natt = ids.node(
        "Buddy Requests From NAT-T Nodes: %llu",
        Some("kad_buddies_requests_natt"),
        vec![value(d.buddy.kad.requests_natt)],
    );
    if let Some(serving) = find_node(&mut root, "kad_buddies_serving") {
        let at = serving
            .children
            .iter()
            .position(|c| c.key == Some("kad_buddies_requests_refused"))
            .map_or(serving.children.len(), |i| i + 1);
        serving.children.insert(at, natt);
    }
    // And the searches held, after the searches.
    let held = ids.node(
        "Buddy Searches Held for a Shared File: %llu",
        Some("kad_buddies_own_searches_held"),
        vec![value(d.buddy.kad.searches_held)],
    );
    if let Some(own) = find_node(&mut root, "kad_buddies_own") {
        let at = own
            .children
            .iter()
            .position(|c| c.key == Some("kad_buddies_own_searches"))
            .map_or(own.children.len(), |i| i + 1);
        own.children.insert(at, held);
    }

    // The session traffic rows (`AddSessionTrafficUpload` /
    // `AddSessionTrafficDownload`, aMule-org #2957) after each way's crypt
    // overhead; made after every node aMule numbered, so their IDs stay
    // aMule's.
    for (parent, after, t, keys) in [
        (
            "uploads",
            "upload_crypt_overhead",
            d.traffic_up,
            [
                "upload_lowid_to_lowid_data",
                "upload_nat_traversal_data",
                "upload_ipv6_data",
            ],
        ),
        (
            "downloads",
            "download_crypt_overhead",
            d.traffic_down,
            [
                "download_lowid_to_lowid_data",
                "download_nat_traversal_data",
                "download_ipv6_data",
            ],
        ),
    ] {
        let rows = [
            (
                "LowID to LowID Data (Session): %s",
                keys[0],
                t.low_id_to_low_id,
            ),
            ("NAT Traversal Data (Session): %s", keys[1], t.nat_traversal),
            ("IPv6 Data (Session): %s", keys[2], t.ipv6),
        ]
        .map(|(label, key, v)| ids.node(label, Some(key), vec![typed(v, EC_VALUE_BYTES)]));
        if let Some(n) = find_node(&mut root, parent) {
            let at = n
                .children
                .iter()
                .position(|c| c.key == Some(after))
                .map_or(n.children.len(), |i| i + 1);
            n.children.splice(at..at, rows);
        }
    }

    // `kadRendezvousRows` (aMule-org #2765) after the other rows of our
    // own buddy, and `NAT Traversal (Session)` (aMule-org #2228) before
    // IPv6 in Diagnostics, its direct NAT-T nodes after its counters;
    // made after every node aMule numbered, so their IDs stay aMule's.
    let (l, n) = (&d.buddy.links.stats, &d.buddy.natt);
    let rendezvous = [
        (
            "kad_buddies_own_rendezvous_received",
            "Rendezvous Received: %llu",
            l.own_rendezvous_received,
        ),
        (
            "kad_buddies_own_rendezvous_malformed",
            "Rendezvous Malformed: %llu",
            l.own_rendezvous_malformed,
        ),
        (
            "kad_buddies_own_rendezvous_no_shared_transport",
            "Rendezvous Without Shared Transport: %llu",
            n.kad_served.no_shared_transport,
        ),
        (
            "kad_buddies_own_rendezvous_accepted",
            "Rendezvous Accepted: %llu",
            n.kad_served.accepted,
        ),
        (
            "kad_buddies_own_rendezvous_connected",
            "Rendezvous Connected: %llu",
            n.kad_served.connected,
        ),
        (
            "kad_buddies_own_requested_rendezvous_started",
            "Requested Rendezvous Started: %llu",
            n.kad_requested.started,
        ),
        (
            "kad_buddies_own_requested_rendezvous_sent",
            "Requested Rendezvous Sent: %llu",
            n.kad_requested.sent,
        ),
        (
            "kad_buddies_own_requested_rendezvous_punched",
            "Requested Rendezvous Punched Back: %llu",
            n.kad_requested.punched,
        ),
        (
            "kad_buddies_own_requested_rendezvous_fallback_dials",
            "Requested Rendezvous Fallback Dials: %llu",
            n.kad_requested.fallback_dials,
        ),
        (
            "kad_buddies_own_requested_rendezvous_connected",
            "Requested Rendezvous Connected: %llu",
            n.kad_requested.connected,
        ),
        (
            "kad_buddies_own_requested_rendezvous_timed_out",
            "Requested Rendezvous Timed Out: %llu",
            n.kad_requested.timed_out,
        ),
        (
            "kad_buddies_own_requested_rendezvous_no_rendezvous",
            "Requested Rendezvous Refused, File Not Found: %llu",
            n.kad_requested.no_rendezvous,
        ),
        (
            "kad_buddies_own_requested_rendezvous_failed",
            "Requested Rendezvous Failed: %llu",
            n.kad_requested.failed,
        ),
    ]
    .map(|(key, label, v)| ids.node(label, Some(key), vec![value(v)]));
    if let Some(own) = find_node(&mut root, "kad_buddies_own") {
        own.children.extend(rendezvous);
    }
    let mut natt = ids.node("NAT Traversal (Session)", Some("nat_traversal"), Vec::new());
    for (label, key, v) in [
        (
            "Server Hole Punches: %s",
            "natt_server_punch_attempts",
            n.server_punch_attempts,
        ),
        (
            "Successful Server Hole Punches: %s",
            "natt_server_punch_successes",
            n.server_punch_successes,
        ),
        (
            "NAT Callbacks: %s",
            "natt_callback_attempts",
            n.nat_callback_attempts,
        ),
        (
            "Successful NAT Callbacks: %s",
            "natt_callback_successes",
            n.nat_callback_successes,
        ),
    ] {
        natt.children.push(ids.node(label, Some(key), counter(v)));
    }
    // One node per role: both have a "Requests Connected" row.
    let mut served = ids.node(
        "Direct NAT-T, Served",
        Some("natt_direct_served"),
        Vec::new(),
    );
    let s = &n.direct_served;
    for (key, label, v) in [
        (
            "natt_direct_served_received",
            "Requests Received: %llu",
            s.received,
        ),
        (
            "natt_direct_served_no_shared_transport",
            "Requests Without Shared Transport: %llu",
            s.no_shared_transport,
        ),
        (
            "natt_direct_served_accepted",
            "Requests Accepted: %llu",
            s.accepted,
        ),
        (
            "natt_direct_served_connected",
            "Requests Connected: %llu",
            s.connected,
        ),
    ] {
        served
            .children
            .push(ids.node(label, Some(key), vec![value(v)]));
    }
    let mut requested = ids.node(
        "Direct NAT-T, Requested",
        Some("natt_direct_requested"),
        Vec::new(),
    );
    let r = &n.direct_requested;
    for (key, label, v) in [
        (
            "natt_direct_requested_started",
            "Requests Started: %llu",
            r.started,
        ),
        ("natt_direct_requested_sent", "Requests Sent: %llu", r.sent),
        (
            "natt_direct_requested_punched",
            "Punched Back: %llu",
            r.punched,
        ),
        (
            "natt_direct_requested_fallback_dials",
            "Fallback Dials: %llu",
            r.fallback_dials,
        ),
        (
            "natt_direct_requested_connected",
            "Requests Connected: %llu",
            r.connected,
        ),
        (
            "natt_direct_requested_timed_out",
            "Requests Timed Out: %llu",
            r.timed_out,
        ),
        (
            "natt_direct_requested_failed",
            "Requests Failed: %llu",
            r.failed,
        ),
    ] {
        requested
            .children
            .push(ids.node(label, Some(key), vec![value(v)]));
    }
    natt.children.push(served);
    natt.children.push(requested);
    if let Some(diagnostics) = find_node(&mut root, "diagnostics") {
        let at = diagnostics
            .children
            .iter()
            .position(|c| c.key == Some("ipv6"))
            .unwrap_or(diagnostics.children.len());
        diagnostics.children.insert(at, natt);
    }

    ids.number_new(&mut root);
    root.tag(cap.wrapping_sub(1)).expect("the root is visible")
}

/// `EC_OP_GET_STATSTREE`: the tree, its version lists capped at the
/// request's `EC_TAG_STATTREE_CAPPING` (none without one); for the web
/// interface also the daemon's version and nick.
pub fn tree_reply(req: &Packet, d: &TreeData, version: &str, nick: &str) -> Packet {
    let cap = req
        .tag(EC_TAG_STATTREE_CAPPING)
        .map_or(0, |t| t.as_int() as u32);
    let mut p = Packet::new(EC_OP_STATSTREE).with(tree(d, cap));
    let detail = req
        .tag(EC_TAG_DETAIL_LEVEL)
        .map_or(EC_DETAIL_FULL, |t| t.as_int() as u8);
    if detail == EC_DETAIL_WEB {
        p = p
            .with(Tag::string(EC_TAG_SERVER_VERSION, version))
            .with(Tag::string(EC_TAG_USER_NICK, nick));
    }
    p
}

/// What the tree shows that the client does not keep: followed a second
/// at a time.
#[derive(Debug, Default)]
pub struct TreeTrack {
    /// Uptime (s) of the first second anything was transferred.
    first_transfer: Option<u64>,
    /// The last 30 seconds' rates, down and up (`CPreciseRateCounter(30000)`).
    window: std::collections::VecDeque<(u64, u64)>,
    max_down: u32,
    max_up: u32,
    peak_connections: u64,
    connection_samples: u64,
    connection_sum: u64,
    /// Server logins this session.
    pub logins: u64,
}

impl TreeTrack {
    /// One second: the rates of the last second, the connections now.
    pub fn sample(&mut self, uptime: u64, down: u64, up: u64, transferred: bool, connections: u64) {
        if transferred && self.first_transfer.is_none() {
            self.first_transfer = Some(uptime);
        }
        self.window.push_back((down, up));
        if self.window.len() > 30 {
            self.window.pop_front();
        }
        let n = self.window.len() as u64;
        let (d, u) = self
            .window
            .iter()
            .fold((0u64, 0u64), |(a, b), (x, y)| (a + x, b + y));
        self.max_down = self.max_down.max((d / n).min(u32::MAX.into()) as u32);
        self.max_up = self.max_up.max((u / n).min(u32::MAX.into()) as u32);
        self.peak_connections = self.peak_connections.max(connections);
        self.connection_samples += 1;
        self.connection_sum += connections;
    }

    /// The tree's data, with what the client gives of the moment.
    pub fn data(&self, now: Moment) -> TreeData {
        TreeData {
            since_first_transfer: self.first_transfer.map(|t| now.uptime.saturating_sub(t)),
            logins: self.logins,
            max_download_rate: self.max_down,
            max_upload_rate: self.max_up,
            peak_connections: self.peak_connections,
            average_connections: if self.connection_samples == 0 {
                0.0
            } else {
                self.connection_sum as f64 / self.connection_samples as f64
            },
            uptime: now.uptime,
            session_sent: now.session_sent,
            session_received: now.session_received,
            total_sent: now.total_sent,
            total_received: now.total_received,
            connected_since: now.connected_since,
            connections: now.connections,
            active_uploads: now.active_uploads,
            waiting_uploads: now.waiting_uploads,
            upload_sessions_success: now.upload_sessions.successful,
            upload_sessions_failed: now.upload_sessions.failed,
            upload_time_total: now.upload_sessions.upload_secs,
            found_sources: now.found_sources,
            source_origins: now.source_origins,
            sources_gained_origin: now.sources_gained_origin,
            source_exchange: now.source_exchange,
            ipv6_stats: now.ipv6_stats,
            publishing: now.publishing,
            source_routes: now.source_routes,
            kad_pointer: now.kad_pointer,
            traffic_up: now.traffic_up,
            traffic_down: now.traffic_down,
            clients: now.clients,
            active_downloads: now.active_downloads,
            clients_filtered: now.clients_filtered,
            servers_deleted: now.servers_deleted,
            servers_filtered: now.servers_filtered,
            kad_receiver_keys: now.kad_receiver_keys,
            buddy: now.buddy,
            overhead: now.overhead,
            banned: now.banned,
            servers_total: now.servers.len() as u64,
            servers_failed: now.servers.iter().filter(|s| s.failed > 0).count() as u64,
            users_on_working: now
                .servers
                .iter()
                .filter(|s| s.failed == 0)
                .map(|s| u64::from(s.users))
                .sum(),
            files_on_working: now
                .servers
                .iter()
                .filter(|s| s.failed == 0)
                .map(|s| u64::from(s.files))
                .sum(),
            total_users: now.servers.iter().map(|s| u64::from(s.users)).sum(),
            total_files: now.servers.iter().map(|s| u64::from(s.files)).sum(),
            server_occupation: occupation(&now.servers),
            shared_count: now.shared_count,
            shared_size: now.shared_size,
        }
    }
}

/// `CServerList::GetStatus`'s occupation: the users of the servers that
/// say their capacity, over that capacity, in percent.
fn occupation(servers: &[ed2k_formats::server_met::ServerInfo]) -> f64 {
    let (users, max) = servers
        .iter()
        .filter(|s| s.max_users > 0)
        .fold((0u64, 0u64), |(u, m), s| {
            (u + u64::from(s.users), m + u64::from(s.max_users))
        });
    if max == 0 {
        0.0
    } else {
        users as f64 * 100.0 / max as f64
    }
}

/// What the client gives of the moment a tree is asked for.
#[derive(Debug, Default)]
pub struct Moment {
    pub uptime: u64,
    pub session_sent: u64,
    pub session_received: u64,
    pub total_sent: u64,
    pub total_received: u64,
    pub connected_since: Option<u64>,
    pub connections: u64,
    pub active_uploads: u64,
    pub waiting_uploads: u64,
    /// How the upload slots ended so far.
    pub upload_sessions: remule_core::upload_queue::SessionStats,
    pub found_sources: u64,
    /// The sources by origin (`SF_*`, count).
    pub source_origins: Vec<(u8, u64)>,
    /// Sources that turned up on another channel this session.
    pub sources_gained_origin: u64,
    /// The source requests peers sent us.
    pub source_exchange: remule_core::download_queue::SxStats,
    /// IPv6 dials, hellos and server sources (aMule-org #2477).
    pub ipv6_stats: remule_core::download_queue::Ipv6Stats,
    /// What we published.
    pub publishing: remule_core::publish::PublishStats,
    /// How sources were reached past a failed route.
    pub source_routes: remule_core::download_queue::RouteStats,
    /// Our lookups of sources' buddy pointers.
    pub kad_pointer: remule_core::download_queue::PointerStats,
    /// The session's payload by connection, each way.
    pub traffic_up: remule_core::statistics::SessionTraffic,
    pub traffic_down: remule_core::statistics::SessionTraffic,
    /// Every client: its software and version (`AddKnownClient`, or
    /// `AddUnknownClient` for `SO_UNKNOWN`).
    pub clients: Vec<ClientSoft>,
    pub active_downloads: u64,
    /// What the IP filter blocked so far, peers and servers.
    pub clients_filtered: u64,
    pub servers_filtered: u64,
    /// Servers removed this session.
    pub servers_deleted: u64,
    /// The Kad requests with and without our receiver key, by handler.
    pub kad_receiver_keys: crate::ec::KadReceiverKeys,
    /// The Kad buddies.
    pub buddy: crate::ec::BuddyStatus,
    /// What the protocols cost, each way.
    pub overhead: remule_net::overhead::Totals,
    /// The peers banned now.
    pub banned: u64,
    pub servers: Vec<ed2k_formats::server_met::ServerInfo>,
    pub shared_count: u64,
    pub shared_size: u64,
}
