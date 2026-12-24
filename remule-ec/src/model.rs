// SPDX-License-Identifier: GPL-2.0-or-later
//! Typed views of the EC replies a GUI needs, and builders for its requests.
//!
//! Tag layouts follow `ECSpecialCoreTags.cpp` (what the daemon writes) and
//! `ECSpecialTags.h` (what amulegui reads). Every field is optional on the
//! wire; a missing one reads as zero or empty, as in the C++ accessors.

use crate::client::Client;
use crate::codes::*;
use crate::tag::{Packet, Tag};
use crate::Error;

pub type Hash = [u8; 16];

pub fn hash_hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02X}")).collect()
}

/// `CreateMagnetLink`: a file's magnet link, its name cleaned as
/// `CPath::Cleanup(false)` does (no `/`, no control characters, spaces as
/// `%20`), both ed2k URNs and its size. (aMule adds an AICH URN when it has
/// one; EC does not tell it here.)
pub fn magnet_link(name: &str, hash: &Hash, size: u64) -> String {
    let dn: String = name
        .chars()
        .filter(|&c| c != '/' && c >= ' ')
        .map(|c| {
            if c == ' ' {
                "%20".to_owned()
            } else {
                c.to_string()
            }
        })
        .collect();
    let h = hash_hex(hash).to_lowercase();
    format!("magnet:?dn={dn}&xt=urn:ed2k:{h}&xt=urn:ed2khash:{h}&xl={size}")
}

pub fn ip_string(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// `EC_TAG_CONNSTATE` bits.
#[derive(Clone, Debug, Default)]
pub struct ConnState {
    pub bits: u8,
    pub ed2k_enabled: bool,
    pub kad_enabled: bool,
    pub server: Option<Server>,
    pub ed2k_id: u32,
    pub client_id: u32,
    pub kad_id: Option<String>,
    /// When the server and Kad connections came up (Unix seconds), when
    /// told (`EC_TAG_ED2K_CONNECTED_SINCE`, `EC_TAG_KAD_CONNECTED_SINCE`).
    pub ed2k_since: Option<u64>,
    pub kad_since: Option<u64>,
    /// Our IPv6 for peers, from a daemon with IPv6 (`EC_TAG_IPV6_STATE`,
    /// `EC_TAG_IPV6_PUBLIC_IP`): why it is or is not advertised, and the
    /// address chosen (empty for none).
    pub ipv6: Option<(u8, String)>,
}

/// `EIPv6AdvertisingState` as aMule-org's ED2K Info tab words it
/// (docs/IPv6.md, "Checking the advertising state").
pub fn ipv6_state_text(state: u8) -> &'static str {
    match state {
        0 => "Off: IPv4 only",
        1 => "Off: a proxy is in use",
        2 => "Off: the listener does not accept IPv6",
        3 => "No global IPv6 address",
        4 => "Not advertised: set to Never",
        5 => "Not advertised: peers see us from another prefix",
        6 => "Not advertised: the server could not reach this address",
        7 => "Advertised: verified by the server",
        8 => "Advertised: verified by an incoming connection",
        9 => "Waiting for the server's probe",
        10 => "Not advertised: not verified yet",
        11 => "Advertised (Always), but the server could not reach it",
        12 => "Advertised: set to Always",
        _ => "Unknown",
    }
}

impl ConnState {
    pub fn ed2k_connected(&self) -> bool {
        self.bits & 0x01 != 0
    }
    pub fn ed2k_connecting(&self) -> bool {
        self.bits & 0x02 != 0
    }
    pub fn kad_connected(&self) -> bool {
        self.bits & 0x04 != 0
    }
    pub fn kad_firewalled(&self) -> bool {
        self.bits & 0x08 != 0
    }
    pub fn kad_running(&self) -> bool {
        self.bits & 0x10 != 0
    }
    /// eD2k "low ID": an ID below 16777216 means we are firewalled.
    pub fn low_id(&self) -> bool {
        self.ed2k_connected() && self.ed2k_id < 0x0100_0000
    }

    fn from_tag(t: &Tag) -> Self {
        let nets = t.child(EC_TAG_NETWORKS_ENABLED).map(Tag::as_int);
        ConnState {
            bits: t.as_int() as u8,
            // Absent on older daemons: assume both, as amulegui does.
            ed2k_enabled: nets.is_none_or(|n| n & 1 != 0),
            kad_enabled: nets.is_none_or(|n| n & 2 != 0),
            server: t.child(EC_TAG_SERVER).map(Server::from_tag),
            ed2k_id: t.child_int(EC_TAG_ED2K_ID) as u32,
            client_id: t.child_int(EC_TAG_CLIENT_ID) as u32,
            kad_id: t
                .child(EC_TAG_KAD_ID)
                .map(|k| k.data.iter().map(|b| format!("{b:02X}")).collect()),
            ed2k_since: t.child(EC_TAG_ED2K_CONNECTED_SINCE).map(Tag::as_int),
            kad_since: t.child(EC_TAG_KAD_CONNECTED_SINCE).map(Tag::as_int),
            ipv6: t
                .child(EC_TAG_IPV6_STATE)
                .map(|s| (s.as_int() as u8, t.child_str(EC_TAG_IPV6_PUBLIC_IP))),
        }
    }
}

/// What the Kad info panel shows (`CServerWnd::UpdateKadInfo`), from the
/// statistics: told only while Kad is connected, but for the index's
/// totals, told once it is loaded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KadInfo {
    pub udp_firewalled: bool,
    pub ip: [u8; 4],
    pub lan_mode: bool,
    /// `EBuddyState`: 0 none, 1 connecting, 2 connected.
    pub buddy_status: u8,
    pub buddy_ip: [u8; 4],
    pub buddy_port: u16,
    /// The firewalled peers we serve as their buddy, and how many at most.
    pub served: u64,
    pub served_limit: u64,
}

/// The routing table's contacts over the ID space, as
/// `ContactDistribution::Decode` reads `EC_TAG_STATS_KAD_DISTRIBUTION`:
/// per bin of the twelve most significant ID bits, the contacts and those
/// verified; the subnets; our own ID's most significant word.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KadDistribution {
    /// The bins used: (bin, contacts, verified), in order.
    pub bins: Vec<(u16, u32, u32)>,
    pub subnets: u32,
    pub local_id: Option<u32>,
}

impl KadDistribution {
    pub const BIN_COUNT: usize = 4096;

    /// `Decode`, refusing what it refuses.
    pub fn decode(w: &[u8]) -> Option<KadDistribution> {
        if w.len() < 12 || w[0] != 2 || w[1] > 1 {
            return None;
        }
        let be32 = |o: usize| u32::from_be_bytes([w[o], w[o + 1], w[o + 2], w[o + 3]]);
        let entries = usize::from(u16::from_be_bytes([w[10], w[11]]));
        if entries > Self::BIN_COUNT || w.len() != 12 + entries * 10 {
            return None;
        }
        let mut d = KadDistribution {
            bins: Vec::with_capacity(entries),
            subnets: be32(6),
            local_id: (w[1] != 0).then(|| be32(2)),
        };
        let mut total = 0u64;
        for e in 0..entries {
            let o = 12 + e * 10;
            let bin = u16::from_be_bytes([w[o], w[o + 1]]);
            let (contacts, verified) = (be32(o + 2), be32(o + 6));
            if usize::from(bin) >= Self::BIN_COUNT
                || d.bins.last().is_some_and(|l| bin <= l.0)
                || contacts == 0
                || verified > contacts
            {
                return None;
            }
            d.bins.push((bin, contacts, verified));
            total += u64::from(contacts);
        }
        (total <= u64::from(u32::MAX) && u64::from(d.subnets) <= total).then_some(d)
    }

    pub fn total(&self) -> u64 {
        self.bins.iter().map(|b| u64::from(b.1)).sum()
    }

    pub fn verified(&self) -> u64 {
        self.bins.iter().map(|b| u64::from(b.2)).sum()
    }

    /// The contacts and verified ones in `groups` equal spans of the ID
    /// space, for a histogram narrower than 4096 bars.
    pub fn grouped(&self, groups: usize) -> Vec<(u64, u64)> {
        let groups = groups.clamp(1, Self::BIN_COUNT);
        let mut out = vec![(0, 0); groups];
        for &(bin, c, v) in &self.bins {
            let g = usize::from(bin) * groups / Self::BIN_COUNT;
            out[g].0 += u64::from(c);
            out[g].1 += u64::from(v);
        }
        out
    }
}

/// How a buddy counter reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuddyUnit {
    Count,
    Seconds,
    Bytes,
}

/// `MakeKadBuddyTag`'s counters, grouped as amuleapi groups them
/// (`KadBuddyServingSnapshot`, `KadBuddyOwnSnapshot`): the section, the
/// label, the tag, and how it reads.
pub const BUDDY_COUNTERS: &[(&str, &str, u16, BuddyUnit)] = {
    use BuddyUnit::*;
    &[
        (
            "Serving",
            "Pending requests",
            EC_TAG_KAD_BUDDY_PENDING,
            Count,
        ),
        (
            "Serving",
            "Time served",
            EC_TAG_KAD_BUDDY_SERVING_SECONDS,
            Seconds,
        ),
        (
            "Serving requests",
            "Received",
            EC_TAG_KAD_BUDDY_SERVING_REQUESTS,
            Count,
        ),
        (
            "Serving requests",
            "Offered",
            EC_TAG_KAD_BUDDY_SERVING_OFFERED,
            Count,
        ),
        (
            "Serving requests",
            "Refused, firewalled",
            EC_TAG_KAD_BUDDY_SERVING_REFUSED_FIREWALLED,
            Count,
        ),
        (
            "Serving requests",
            "Refused, full",
            EC_TAG_KAD_BUDDY_SERVING_REFUSED_FULL,
            Count,
        ),
        (
            "Serving requests",
            "Refused, conflict",
            EC_TAG_KAD_BUDDY_SERVING_REFUSED_CONFLICT,
            Count,
        ),
        (
            "Serving requests",
            "Refused, same address",
            EC_TAG_KAD_BUDDY_SERVING_REFUSED_SAME_IP,
            Count,
        ),
        (
            "Serving requests",
            "Rate limited",
            EC_TAG_KAD_BUDDY_SERVING_RATE_LIMITED,
            Count,
        ),
        (
            "Serving requests",
            "Offers expired",
            EC_TAG_KAD_BUDDY_SERVING_OFFERS_EXPIRED,
            Count,
        ),
        (
            "Serving requests",
            "Offers superseded",
            EC_TAG_KAD_BUDDY_SERVING_OFFERS_SUPERSEDED,
            Count,
        ),
        (
            "Serving requests",
            "Offers duplicate",
            EC_TAG_KAD_BUDDY_SERVING_OFFERS_DUPLICATE,
            Count,
        ),
        (
            "Serving requests",
            "Offers evicted",
            EC_TAG_KAD_BUDDY_SERVING_OFFERS_EVICTED,
            Count,
        ),
        (
            "Serving buddies",
            "Started",
            EC_TAG_KAD_BUDDY_SERVING_STARTED,
            Count,
        ),
        (
            "Serving buddies",
            "Released as extra",
            EC_TAG_KAD_BUDDY_SERVING_RELEASED_EXTRA,
            Count,
        ),
        (
            "Serving buddies",
            "Ended",
            EC_TAG_KAD_BUDDY_SERVING_ENDED,
            Count,
        ),
        (
            "Serving buddies",
            "Timed out",
            EC_TAG_KAD_BUDDY_SERVING_TIMED_OUT,
            Count,
        ),
        (
            "Serving callbacks",
            "Relayed",
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS,
            Count,
        ),
        (
            "Serving callbacks",
            "Relayed bytes",
            EC_TAG_KAD_BUDDY_SERVING_CALLBACK_BYTES,
            Bytes,
        ),
        (
            "Serving callbacks",
            "No buddy",
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_NO_BUDDY,
            Count,
        ),
        (
            "Serving callbacks",
            "Mismatched",
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_MISMATCHED,
            Count,
        ),
        (
            "Serving callbacks",
            "Rate limited",
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_RATE_LIMITED,
            Count,
        ),
        (
            "Serving callbacks",
            "Peak requests a minute",
            EC_TAG_KAD_BUDDY_SERVING_CALLBACK_REQUESTS_PEAK,
            Count,
        ),
        (
            "Serving reasks",
            "Relayed",
            EC_TAG_KAD_BUDDY_SERVING_REASKS,
            Count,
        ),
        (
            "Serving reasks",
            "Relayed bytes",
            EC_TAG_KAD_BUDDY_SERVING_REASK_BYTES,
            Bytes,
        ),
        (
            "Serving reasks",
            "No buddy",
            EC_TAG_KAD_BUDDY_SERVING_REASKS_NO_BUDDY,
            Count,
        ),
        (
            "Serving reasks",
            "Mismatched",
            EC_TAG_KAD_BUDDY_SERVING_REASKS_MISMATCHED,
            Count,
        ),
        (
            "Serving reasks",
            "Malformed",
            EC_TAG_KAD_BUDDY_SERVING_REASKS_MALFORMED,
            Count,
        ),
        (
            "Serving callbacks",
            "Over budget",
            EC_TAG_KAD_BUDDY_SERVING_CALLBACKS_OVER_BUDGET,
            Count,
        ),
        (
            "Serving reasks",
            "Over budget",
            EC_TAG_KAD_BUDDY_SERVING_REASKS_OVER_BUDGET,
            Count,
        ),
        (
            "Serving",
            "Peak relayed bytes a minute",
            EC_TAG_KAD_BUDDY_SERVING_RELAY_BYTES_PEAK,
            Bytes,
        ),
        (
            "Own buddy",
            "Searches",
            EC_TAG_KAD_BUDDY_OWN_SEARCHES,
            Count,
        ),
        (
            "Own buddy",
            "Time needed",
            EC_TAG_KAD_BUDDY_OWN_NEEDED_SECONDS,
            Seconds,
        ),
        (
            "Own buddy",
            "Time without one",
            EC_TAG_KAD_BUDDY_OWN_MISSING_SECONDS,
            Seconds,
        ),
        (
            "Own buddy",
            "Time connected",
            EC_TAG_KAD_BUDDY_OWN_SECONDS,
            Seconds,
        ),
        ("Own requests", "Sent", EC_TAG_KAD_BUDDY_OWN_REQUESTS, Count),
        (
            "Own requests",
            "Skipped",
            EC_TAG_KAD_BUDDY_OWN_REQUESTS_SKIPPED,
            Count,
        ),
        (
            "Own requests",
            "Offers received",
            EC_TAG_KAD_BUDDY_OWN_OFFERS,
            Count,
        ),
        (
            "Own connections",
            "Attempted",
            EC_TAG_KAD_BUDDY_OWN_CONNECT_ATTEMPTS,
            Count,
        ),
        (
            "Own connections",
            "Failed",
            EC_TAG_KAD_BUDDY_OWN_CONNECT_FAILURES,
            Count,
        ),
        (
            "Own buddies",
            "Started",
            EC_TAG_KAD_BUDDY_OWN_CONNECTED,
            Count,
        ),
        ("Own buddies", "Ended", EC_TAG_KAD_BUDDY_OWN_ENDED, Count),
        (
            "Own buddies",
            "Timed out",
            EC_TAG_KAD_BUDDY_OWN_TIMED_OUT,
            Count,
        ),
        (
            "Own buddy",
            "Callbacks received",
            EC_TAG_KAD_BUDDY_OWN_CALLBACKS,
            Count,
        ),
        (
            "Own buddy",
            "Reasks received",
            EC_TAG_KAD_BUDDY_OWN_REASKS,
            Count,
        ),
    ]
};

/// One buddy counter: its section, label, unit and value.
pub type BuddyCounter = (&'static str, &'static str, BuddyUnit, u64);

/// The buddy counters a daemon told, in [`BUDDY_COUNTERS`]' order, each
/// with its value (those it did not send left out).
pub fn buddy_counters(t: &Tag) -> Vec<BuddyCounter> {
    BUDDY_COUNTERS
        .iter()
        .filter_map(|&(section, label, name, unit)| {
            t.child(name).map(|c| (section, label, unit, c.as_int()))
        })
        .collect()
}

/// The index's totals: sources, keywords, notes and load
/// (`EC_TAG_STATS_KAD_INDEXED_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KadIndexed {
    pub sources: u64,
    pub keywords: u64,
    pub notes: u64,
    pub load: u64,
}

impl KadInfo {
    /// The firewalled state's line (`UpdateKadInfo`'s buddy state), for a
    /// Kad firewalled on TCP or UDP.
    pub fn buddy_text(&self, tcp_firewalled: bool) -> String {
        match self.buddy_status {
            1 => "Connecting to buddy".into(),
            2 => format!(
                "Connected to buddy at {}:{}",
                ip_string(self.buddy_ip),
                self.buddy_port
            ),
            _ if !tcp_firewalled => "No buddy required - TCP port open".into(),
            _ if !self.udp_firewalled => "No buddy required - UDP port open".into(),
            _ => "No buddy".into(),
        }
    }
}

/// One point of the daemon's graph history, as `CStatGraphRem::HandlePacket`
/// reads it: speeds in bytes a second.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GraphPoint {
    /// Seconds of the daemon's uptime.
    pub timestamp: f64,
    pub dl_speed: u32,
    pub ul_speed: u32,
    pub connections: u32,
    pub kad_nodes: u32,
    pub uploads: u32,
    pub downloads: u32,
}

/// `EC_OP_STATSGRAPHS`: the points newer than asked for, oldest first.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Graphs {
    /// The newest point's timestamp: what to ask from next time.
    pub last: f64,
    /// How many points a reply can hold at the scale asked
    /// (`EC_TAG_STATSGRAPH_DEPTH`), when the daemon says.
    pub depth: Option<u16>,
    pub points: Vec<GraphPoint>,
    /// The session's totals as of the newest point, when the daemon tells
    /// them (`EC_TAG_STATSGRAPH_SESSION_*`).
    pub session: Option<SessionTotals>,
}

/// What the session has done as of the newest graph point, for the
/// averages aMule plots (`kBytesReceived / sTimestamp`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SessionTotals {
    /// kB received and sent.
    pub kb_received: u64,
    pub kb_sent: u64,
    /// The Kad node count summed over each second.
    pub kad_node_seconds: u64,
    /// Seconds the session has run.
    pub seconds: f64,
}

impl SessionTotals {
    /// The averages over the session: kB/s down and up, Kad nodes; None
    /// before a second has passed.
    pub fn averages(&self) -> Option<(f64, f64, f64)> {
        (self.seconds >= 1.0).then_some((
            self.kb_received as f64 / self.seconds,
            self.kb_sent as f64 / self.seconds,
            self.kad_node_seconds as f64 / self.seconds,
        ))
    }
}

impl Graphs {
    /// Four big-endian `u32`s a point (down, up, connections, Kad nodes),
    /// and, when sent, two more (uploads, downloads); `scale` seconds apart.
    pub fn from_packet(p: &Packet, scale: u16) -> Option<Graphs> {
        if p.opcode != EC_OP_STATSGRAPHS {
            return None;
        }
        let data = &p.tag(EC_TAG_STATSGRAPH_DATA)?.data;
        let last = p.tag(EC_TAG_STATSGRAPH_LAST)?.as_double();
        let words = |b: &[u8]| -> Vec<u32> {
            b.as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_be_bytes(*w))
                .collect()
        };
        let main = words(data);
        let conn = p
            .tag(EC_TAG_STATSGRAPH_DATA_CONN)
            .map_or_else(Vec::new, |t| words(&t.data));
        let n = main.len() / 4;
        let points = (0..n)
            .map(|i| GraphPoint {
                timestamp: last - (n - 1 - i) as f64 * f64::from(scale.max(1)),
                dl_speed: main[i * 4],
                ul_speed: main[i * 4 + 1],
                connections: main[i * 4 + 2],
                kad_nodes: main[i * 4 + 3],
                uploads: conn.get(i * 2).copied().unwrap_or(0),
                downloads: conn.get(i * 2 + 1).copied().unwrap_or(0),
            })
            .collect();
        Some(Graphs {
            last,
            depth: p
                .tag(EC_TAG_STATSGRAPH_DEPTH)
                .map(|t| (t.as_int() as u16).max(1)),
            points,
            session: p
                .tag(EC_TAG_STATSGRAPH_SESSION_TIMESPAN)
                .map(|ts| SessionTotals {
                    kb_received: p.tag(EC_TAG_STATSGRAPH_SESSION_DL).map_or(0, Tag::as_int),
                    kb_sent: p.tag(EC_TAG_STATSGRAPH_SESSION_UL).map_or(0, Tag::as_int),
                    kad_node_seconds: p.tag(EC_TAG_STATSGRAPH_SESSION_KAD).map_or(0, Tag::as_int),
                    seconds: ts.as_double(),
                }),
        })
    }
}

/// A peer the credit store knows (`EC_OP_CLIENT_HISTORY`), as
/// `CClientsWnd::CHistoryHandler` reads it. What the store remembers
/// beyond the totals (`first_seen` on) is absent for older records.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KnownClient {
    pub hash: Hash,
    pub uploaded: u64,
    pub downloaded: u64,
    pub ratio: Option<f64>,
    /// Unix seconds.
    pub last_seen: u64,
    pub first_seen: Option<u64>,
    pub sessions: u64,
    pub name: String,
    pub ip: [u8; 4],
    pub port: u16,
    pub software: Option<u8>,
    pub version: String,
    pub mod_version: String,
}

impl KnownClient {
    pub fn from_tag(t: &Tag) -> KnownClient {
        let has = |n| t.child(n).is_some();
        KnownClient {
            hash: t.as_hash().unwrap_or_default(),
            uploaded: t.child_int(EC_TAG_CLIENT_UPLOAD_TOTAL),
            downloaded: t.child_int(EC_TAG_CLIENT_DOWNLOAD_TOTAL),
            ratio: t.child(EC_TAG_CLIENT_SCORE_RATIO).map(Tag::as_double),
            last_seen: t.child_int(EC_TAG_CLIENT_LAST_SEEN),
            first_seen: has(EC_TAG_CLIENT_FIRST_SEEN)
                .then(|| t.child_int(EC_TAG_CLIENT_FIRST_SEEN)),
            sessions: t.child_int(EC_TAG_CLIENT_SESSIONS),
            name: t.child_str(EC_TAG_CLIENT_NAME),
            ip: (t.child_int(EC_TAG_CLIENT_USER_IP) as u32).to_le_bytes(),
            port: t.child_int(EC_TAG_CLIENT_USER_PORT) as u16,
            software: has(EC_TAG_CLIENT_SOFTWARE)
                .then(|| t.child_int(EC_TAG_CLIENT_SOFTWARE) as u8),
            version: t.child_str(EC_TAG_CLIENT_SOFT_VER_STR),
            mod_version: t.child_str(EC_TAG_CLIENT_MOD_VERSION),
        }
    }

    /// The software and its version, blank when the store has none.
    pub fn software_text(&self) -> String {
        let Some(s) = self.software else {
            return String::new();
        };
        let name = crate::updates::software_name(s);
        match (self.version.as_str(), self.mod_version.as_str()) {
            ("", _) => name.to_owned(),
            (v, "") => format!("{name} {v}"),
            (v, m) => format!("{name} {v} [{m}]"),
        }
    }

    /// The last address, blank when unknown.
    pub fn address(&self) -> String {
        if self.ip == [0; 4] {
            return String::new();
        }
        let [a, b, c, d] = self.ip;
        format!("{a}.{b}.{c}.{d}:{}", self.port)
    }
}

/// `EC_OP_STATS`, requested at `EC_DETAIL_FULL`.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub ul_speed: u64,
    pub dl_speed: u64,
    pub ul_limit: u64,
    pub dl_limit: u64,
    pub ul_overhead: u64,
    pub dl_overhead: u64,
    pub queue_len: u64,
    pub total_sources: u64,
    pub banned: u64,
    pub ed2k_users: u64,
    pub ed2k_files: u64,
    pub kad_users: u64,
    pub kad_files: u64,
    pub kad_nodes: u64,
    pub session_sent: u64,
    pub session_received: u64,
    pub total_sent: u64,
    pub total_received: u64,
    pub shared_files: u64,
    pub uptime_secs: u64,
    pub active_connections: u64,
    /// The daemon's own CPU time and resident memory, where it can tell
    /// them (`EC_TAG_STATS_CPU_MILLISECONDS`,
    /// `EC_TAG_STATS_RESIDENT_MEMORY_BYTES`).
    pub cpu_ms: Option<u64>,
    pub resident_bytes: Option<u64>,
    pub temp_free: Option<u64>,
    pub incoming_free: Option<u64>,
    /// The daemon's last version check, once one has finished.
    pub version_check: Option<VersionCheck>,
    pub conn: ConnState,
    /// Kad's state, while it is connected.
    pub kad: Option<KadInfo>,
    pub kad_indexed: Option<KadIndexed>,
    /// New log lines since the previous FULL stats request on this
    /// connection. The daemon keeps the cursor per connection.
    pub new_log_lines: Vec<String>,
}

/// The outcome of the daemon's version check, as the statistics relay it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionCheck {
    /// The newest release.
    pub latest: String,
    /// When it was checked, Unix seconds.
    pub at: u64,
    /// Whether the daemon is older than it.
    pub outdated: bool,
}

impl Stats {
    /// The daemon's CPU time and its average share of one core since it
    /// started: "1m 2s (3.4%)"; None when it does not tell it.
    pub fn cpu_text(&self) -> Option<String> {
        let ms = self.cpu_ms?;
        let mut t = if ms < 60_000 {
            format!("{:.1} s", ms as f64 / 1000.0)
        } else {
            let s = ms / 1000;
            if s < 3600 {
                format!("{}m {}s", s / 60, s % 60)
            } else {
                format!("{}h {}m", s / 3600, s % 3600 / 60)
            }
        };
        if self.uptime_secs > 0 {
            t += &format!(" ({:.1}%)", ms as f64 / 10.0 / self.uptime_secs as f64);
        }
        Some(t)
    }

    fn from_packet(p: &Packet) -> Self {
        let g = |n| p.tag(n).map_or(0, Tag::as_int);
        Stats {
            ul_speed: g(EC_TAG_STATS_UL_SPEED),
            dl_speed: g(EC_TAG_STATS_DL_SPEED),
            ul_limit: g(EC_TAG_STATS_UL_SPEED_LIMIT),
            dl_limit: g(EC_TAG_STATS_DL_SPEED_LIMIT),
            ul_overhead: g(EC_TAG_STATS_UP_OVERHEAD),
            dl_overhead: g(EC_TAG_STATS_DOWN_OVERHEAD),
            queue_len: g(EC_TAG_STATS_UL_QUEUE_LEN),
            total_sources: g(EC_TAG_STATS_TOTAL_SRC_COUNT),
            banned: g(EC_TAG_STATS_BANNED_COUNT),
            ed2k_users: g(EC_TAG_STATS_ED2K_USERS),
            ed2k_files: g(EC_TAG_STATS_ED2K_FILES),
            kad_users: g(EC_TAG_STATS_KAD_USERS),
            kad_files: g(EC_TAG_STATS_KAD_FILES),
            kad_nodes: g(EC_TAG_STATS_KAD_NODES),
            session_sent: g(EC_TAG_STATS_SESSION_SENT_BYTES),
            session_received: g(EC_TAG_STATS_SESSION_RECEIVED_BYTES),
            total_sent: g(EC_TAG_STATS_TOTAL_SENT_BYTES),
            total_received: g(EC_TAG_STATS_TOTAL_RECEIVED_BYTES),
            shared_files: g(EC_TAG_STATS_SHARED_FILE_COUNT),
            uptime_secs: g(EC_TAG_STATS_UPTIME_SECONDS),
            active_connections: g(EC_TAG_STATS_ACTIVE_CONNECTIONS),
            cpu_ms: p.tag(EC_TAG_STATS_CPU_MILLISECONDS).map(Tag::as_int),
            resident_bytes: p.tag(EC_TAG_STATS_RESIDENT_MEMORY_BYTES).map(Tag::as_int),
            temp_free: p.tag(EC_TAG_STATS_TEMP_FREE_SPACE).map(Tag::as_int),
            incoming_free: p.tag(EC_TAG_STATS_INCOMING_FREE_SPACE).map(Tag::as_int),
            version_check: p
                .tag(EC_TAG_GENERAL_VERSION_CHECK_LATEST)
                .map(|t| VersionCheck {
                    latest: t.as_str(),
                    at: g(EC_TAG_GENERAL_VERSION_CHECK_TIMESTAMP),
                    outdated: p.tag(EC_TAG_GENERAL_VERSION_CHECK_OUTDATED).is_some(),
                }),
            conn: p
                .tag(EC_TAG_CONNSTATE)
                .map(ConnState::from_tag)
                .unwrap_or_default(),
            kad: p.tag(EC_TAG_STATS_KAD_IP_ADDRESS).map(|ip| KadInfo {
                udp_firewalled: g(EC_TAG_STATS_KAD_FIREWALLED_UDP) != 0,
                // Low byte first, as EC carries addresses.
                ip: (ip.as_int() as u32).to_le_bytes(),
                lan_mode: g(EC_TAG_STATS_KAD_IN_LAN_MODE) != 0,
                buddy_status: g(EC_TAG_STATS_BUDDY_STATUS) as u8,
                buddy_ip: (g(EC_TAG_STATS_BUDDY_IP) as u32).to_le_bytes(),
                buddy_port: g(EC_TAG_STATS_BUDDY_PORT) as u16,
                served: g(EC_TAG_STATS_BUDDY_SERVED),
                served_limit: g(EC_TAG_STATS_BUDDY_SERVED_LIMIT),
            }),
            kad_indexed: p.tag(EC_TAG_STATS_KAD_INDEXED_SOURCES).map(|_| KadIndexed {
                sources: g(EC_TAG_STATS_KAD_INDEXED_SOURCES),
                keywords: g(EC_TAG_STATS_KAD_INDEXED_KEYWORDS),
                notes: g(EC_TAG_STATS_KAD_INDEXED_NOTES),
                load: g(EC_TAG_STATS_KAD_INDEXED_LOAD),
            }),
            new_log_lines: p
                .tag(EC_TAG_STATS_LOGGER_MESSAGE)
                .map(|t| {
                    t.children
                        .iter()
                        .filter(|c| c.name == EC_TAG_STRING)
                        .map(Tag::as_str)
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

/// Part file status (`PS_*` in Constants.h).
pub fn part_status_text(status: u64, stopped: bool, sources_xfer: u64) -> &'static str {
    if stopped {
        return "Stopped";
    }
    match status {
        0 | 1 if sources_xfer > 0 => "Downloading",
        0 | 1 => "Waiting",
        2 => "Waiting for hash",
        3 => "Hashing",
        4 => "Error",
        5 => "Insufficient disk space",
        6 => "Unknown",
        7 => "Paused",
        8 => "Completing",
        9 => "Complete",
        10 => "Allocating",
        _ => "?",
    }
}

pub const PS_READY: u64 = 0;
pub const PS_EMPTY: u64 = 1;
pub const PS_ERROR: u64 = 4;
pub const PS_INSUFFICIENT: u64 = 5;
pub const PS_PAUSED: u64 = 7;
pub const PS_COMPLETING: u64 = 8;
pub const PS_COMPLETE: u64 = 9;
pub const PS_ALLOCATING: u64 = 10;

/// Download priority (`PR_*`); the daemon adds 10 when it is automatic.
pub fn priority_text(prio: u64) -> &'static str {
    let auto = prio >= 10;
    match (prio % 10, auto) {
        (0, false) => "Low",
        (1, false) => "Normal",
        (2, false) => "High",
        (3, false) => "Very high",
        (4, false) => "Very low",
        (0, true) => "Auto (Low)",
        (1, true) => "Auto (Normal)",
        (2, true) => "Auto (High)",
        (5, _) => "Auto",
        (6, _) => "Release",
        _ => "?",
    }
}

pub const PR_LOW: u8 = 0;
pub const PR_NORMAL: u8 = 1;
pub const PR_HIGH: u8 = 2;
pub const PR_AUTO: u8 = 5;
/// The shared files' other upload priorities (`PR_VERYHIGH`,
/// `PR_VERY_LOW`, `PR_POWERSHARE`: "Release").
pub const PR_VERY_HIGH: u8 = 3;
pub const PR_VERY_LOW: u8 = 4;
pub const PR_RELEASE: u8 = 6;

/// A download (`CEC_PartFile_Tag`).
#[derive(Clone, Debug, Default)]
pub struct PartFile {
    pub ecid: u32,
    pub hash: Hash,
    pub name: String,
    pub path: String,
    pub size: u64,
    pub transferred: u64,
    pub completed: u64,
    pub speed: u64,
    /// The rate its time left is reckoned from, in KiB/s (`GetKBpsDown`,
    /// `EC_TAG_PARTFILE_SPEED_SMOOTHED`); None when the daemon does not
    /// tell it.
    pub speed_smoothed: Option<f64>,
    pub status: u64,
    pub stopped: bool,
    pub priority: u64,
    pub category: u64,
    pub sources: u64,
    pub sources_not_current: u64,
    pub sources_xfer: u64,
    pub sources_a4af: u64,
    /// Sources asked for another file swapped to this one when they can
    /// be (`EC_TAG_PARTFILE_A4AFAUTO`).
    pub a4af_auto: bool,
    /// The ECIDs of its sources asked for another file
    /// (`EC_TAG_PARTFILE_A4AF_SOURCES`, sent at full detail).
    pub a4af_ids: Vec<u32>,
    pub available_parts: u64,
    pub last_seen_complete: u64,
    pub last_received: u64,
    pub ed2k_link: String,
    /// Others' ratings and comments: its sources', then the Kad notes
    /// found (`EC_TAG_PARTFILE_COMMENTS`).
    pub comments: Vec<FileComment>,
    /// A Kad notes search for it is running.
    pub kad_comment_searching: bool,
    /// Its parts bar, from the incremental update (`m_PartFileEncoderData`);
    /// None until the daemon sent one.
    pub bars: Option<PartBars>,
    /// Bytes lost to corruption, gained by compression, and the parts
    /// saved by intelligent corruption handling (`GetLostDueToCorruption`,
    /// `GetGainDueToCompression`, `TotalPacketsSavedDueToICH`).
    pub lost_to_corruption: u64,
    pub gained_by_compression: u64,
    pub saved_by_ich: u64,
    /// Seconds spent downloading it (`GetDlActiveTime`).
    pub download_active: u64,
    /// Its `NNN.part.met` number (`GetPartMetNumber`).
    pub part_met_id: u64,
    /// Its `.part` file's name in the temp folder (`EC_TAG_KNOWNFILE_FILENAME`).
    pub file_name: String,
    /// What its sources call it, with how many do, most first
    /// (`GetSourcenameItemMap`, from the incremental update).
    pub source_names: Vec<(String, u32)>,
    /// The parts hashed so far while it is being checked
    /// (`EC_TAG_PARTFILE_HASHED_PART_COUNT`, `GetHashingProgress`).
    pub hashed_parts: u64,
}

/// What a download's bar is drawn from, as amulegui keeps it in its
/// `CPartFile`: how many sources have each part (`m_SrcpartFrequency`), the
/// ranges still missing (`m_gaplist`) and the blocks being asked for
/// (`m_requestedblocks_list`), each range's ends inclusive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartBars {
    pub part_frequency: Vec<u8>,
    pub gaps: Vec<(u64, u64)>,
    pub requested: Vec<(u64, u64)>,
}

/// The core settings the preferences dialog edits: the general page's
/// nick and the connection page (`CEC_Prefs_Packet`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorePrefs {
    pub nick: String,
    /// The host name told to others (`YourHostname`).
    pub hostname: String,
    /// Look for a newer aMule at start; whether the daemon can at all
    /// (told only; an old daemon says nothing: taken as able).
    pub check_new_version: bool,
    pub version_check_available: bool,
    /// Our user hash, told only.
    pub user_hash: Option<Hash>,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub udp_disabled: bool,
    /// KiB/s; 0 for no limit.
    pub max_upload: u32,
    pub max_download: u32,
    /// The line's capacity, KiB/s, for the statistics' scale.
    pub upload_capacity: u32,
    pub download_capacity: u32,
    pub max_connections: u32,
    pub max_sources_per_file: u32,
    /// The upload slot allocation, KiB/s (`GetSlotAllocation`).
    pub slot_allocation: u32,
    /// More upload slots while the upload is below the limit
    /// (`ExtraUploadSlots`, aMule-org's since #2902).
    pub extra_upload_slots: bool,
    pub autoconnect: bool,
    pub reconnect: bool,
    pub ed2k: bool,
    pub kad: bool,
}

impl CorePrefs {
    fn from_packet(p: &Packet) -> CorePrefs {
        let page = |name: u16| p.tags.iter().find(|t| t.name == name);
        let general = page(EC_TAG_PREFS_GENERAL);
        let conn = page(EC_TAG_PREFS_CONNECTIONS);
        let int = |t: u16| conn.map_or(0, |c| c.child_int(t));
        // A flag: present when on.
        let flag = |t: u16| conn.is_some_and(|c| c.child(t).is_some());
        CorePrefs {
            nick: general
                .map(|g| g.child_str(EC_TAG_USER_NICK))
                .unwrap_or_default(),
            hostname: general
                .map(|g| g.child_str(EC_TAG_USER_HOST))
                .unwrap_or_default(),
            check_new_version: general
                .is_some_and(|g| g.child_int(EC_TAG_GENERAL_CHECK_NEW_VERSION) != 0),
            version_check_available: general
                .and_then(|g| g.child(EC_TAG_GENERAL_VERSION_CHECK_AVAILABLE))
                .is_none_or(|t| t.as_int() != 0),
            user_hash: general
                .and_then(|g| g.child(EC_TAG_USER_HASH))
                .and_then(Tag::as_hash),
            tcp_port: int(EC_TAG_CONN_TCP_PORT) as u16,
            udp_port: int(EC_TAG_CONN_UDP_PORT) as u16,
            udp_disabled: flag(EC_TAG_CONN_UDP_DISABLE),
            max_upload: int(EC_TAG_CONN_MAX_UL) as u32,
            max_download: int(EC_TAG_CONN_MAX_DL) as u32,
            upload_capacity: int(EC_TAG_CONN_UL_CAP) as u32,
            download_capacity: int(EC_TAG_CONN_DL_CAP) as u32,
            max_connections: int(EC_TAG_CONN_MAX_CONN) as u32,
            max_sources_per_file: int(EC_TAG_CONN_MAX_FILE_SOURCES) as u32,
            slot_allocation: int(EC_TAG_CONN_SLOT_ALLOCATION) as u32,
            extra_upload_slots: flag(EC_TAG_CONN_EXTRA_UPLOAD_SLOTS),
            autoconnect: flag(EC_TAG_CONN_AUTOCONNECT),
            reconnect: flag(EC_TAG_CONN_RECONNECT),
            ed2k: flag(EC_TAG_NETWORK_ED2K),
            kad: flag(EC_TAG_NETWORK_KADEMLIA),
        }
    }

    /// As `EC_OP_SET_PREFERENCES` carries them at full detail: every flag
    /// by value.
    fn to_packet(&self) -> Packet {
        let flag = |t: u16, on: bool| Tag::int(t, on.into());
        Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(
                Tag::empty(EC_TAG_PREFS_GENERAL)
                    .with(Tag::string(EC_TAG_USER_NICK, &self.nick))
                    .with(Tag::string(EC_TAG_USER_HOST, &self.hostname))
                    .with(Tag::int(
                        EC_TAG_GENERAL_CHECK_NEW_VERSION,
                        self.check_new_version.into(),
                    )),
            )
            .with(
                Tag::empty(EC_TAG_PREFS_CONNECTIONS)
                    .with(Tag::int(EC_TAG_CONN_TCP_PORT, self.tcp_port.into()))
                    .with(Tag::int(EC_TAG_CONN_UDP_PORT, self.udp_port.into()))
                    .with(flag(EC_TAG_CONN_UDP_DISABLE, self.udp_disabled))
                    .with(Tag::int(EC_TAG_CONN_MAX_UL, self.max_upload.into()))
                    .with(Tag::int(EC_TAG_CONN_MAX_DL, self.max_download.into()))
                    .with(Tag::int(EC_TAG_CONN_UL_CAP, self.upload_capacity.into()))
                    .with(Tag::int(EC_TAG_CONN_DL_CAP, self.download_capacity.into()))
                    .with(Tag::int(EC_TAG_CONN_MAX_CONN, self.max_connections.into()))
                    .with(Tag::int(
                        EC_TAG_CONN_MAX_FILE_SOURCES,
                        self.max_sources_per_file.into(),
                    ))
                    .with(Tag::int(
                        EC_TAG_CONN_SLOT_ALLOCATION,
                        self.slot_allocation.into(),
                    ))
                    .with(flag(
                        EC_TAG_CONN_EXTRA_UPLOAD_SLOTS,
                        self.extra_upload_slots,
                    ))
                    .with(flag(EC_TAG_CONN_AUTOCONNECT, self.autoconnect))
                    .with(flag(EC_TAG_CONN_RECONNECT, self.reconnect))
                    .with(flag(EC_TAG_NETWORK_ED2K, self.ed2k))
                    .with(flag(EC_TAG_NETWORK_KADEMLIA, self.kad)),
            )
    }
}

/// A preference page read from a reply: its flags (on when present) and
/// numbers.
fn page_of(p: &Packet, page: u16) -> Option<&Tag> {
    p.tags.iter().find(|t| t.name == page)
}

/// The Files page (`PrefsUnifiedDlg`'s Files): how downloads are made and
/// kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilePrefs {
    /// Intelligent Corruption Handling, and trusting AICH.
    pub ich: bool,
    pub aich_trust: bool,
    /// New downloads paused; at automatic priority; previews first.
    pub new_paused: bool,
    pub new_auto_download_prio: bool,
    pub preview_prio: bool,
    pub endgame: bool,
    /// New shared files at automatic upload priority.
    pub new_auto_upload_prio: bool,
    /// Start the next paused download when one completes; from its
    /// category; alphabetically.
    pub start_next_paused: bool,
    pub start_next_same_cat: bool,
    pub start_next_alpha: bool,
    /// Keep rare downloads' sources between sessions.
    pub save_sources: bool,
    /// Allocate the whole file at once.
    pub alloc_full: bool,
    /// Stop when the temp folder's free space falls below this (MiB).
    pub check_free_space: bool,
    pub min_free_space: u32,
    /// Verify shared files again every so many days (0: never).
    pub reverify_days: u32,
    /// Create new downloads as normal files, not sparse ones.
    pub create_normal: bool,
    /// Probe shared files' media metadata; whether the daemon can (told:
    /// None from a daemon that does not say).
    pub media_metadata: bool,
    pub media_metadata_available: Option<bool>,
    /// Memory-mapped file access: None where the daemon cannot
    /// (`EC_TAG_FILES_MMAP_SUPPORTED` absent), else whether it is on
    /// (`EC_TAG_FILES_MMAP_ENABLED`).
    pub mmap: Option<bool>,
}

impl FilePrefs {
    fn from_packet(p: &Packet) -> FilePrefs {
        let page = page_of(p, EC_TAG_PREFS_FILES);
        let flag = |t: u16| page.is_some_and(|c| c.child(t).is_some());
        let int = |t: u16| page.map_or(0, |c| c.child_int(t));
        FilePrefs {
            ich: flag(EC_TAG_FILES_ICH_ENABLED),
            aich_trust: flag(EC_TAG_FILES_AICH_TRUST),
            new_paused: flag(EC_TAG_FILES_NEW_PAUSED),
            new_auto_download_prio: flag(EC_TAG_FILES_NEW_AUTO_DL_PRIO),
            preview_prio: flag(EC_TAG_FILES_PREVIEW_PRIO),
            endgame: flag(EC_TAG_FILES_ENDGAME),
            new_auto_upload_prio: flag(EC_TAG_FILES_NEW_AUTO_UL_PRIO),
            start_next_paused: flag(EC_TAG_FILES_START_NEXT_PAUSED),
            start_next_same_cat: flag(EC_TAG_FILES_RESUME_SAME_CAT),
            start_next_alpha: flag(EC_TAG_FILES_START_NEXT_ALPHA),
            save_sources: flag(EC_TAG_FILES_SAVE_SOURCES),
            alloc_full: flag(EC_TAG_FILES_ALLOC_FULL_SIZE),
            check_free_space: flag(EC_TAG_FILES_CHECK_FREE_SPACE),
            min_free_space: int(EC_TAG_FILES_MIN_FREE_SPACE) as u32,
            reverify_days: int(EC_TAG_FILES_SHARED_REVERIFY_DAYS) as u32,
            create_normal: flag(EC_TAG_FILES_CREATE_NORMAL),
            media_metadata: flag(EC_TAG_FILES_MEDIA_METADATA_ENABLED),
            media_metadata_available: page
                .and_then(|c| c.child(EC_TAG_FILES_MEDIA_METADATA_AVAILABLE))
                .map(|t| t.as_int() != 0),
            mmap: flag(EC_TAG_FILES_MMAP_SUPPORTED).then(|| flag(EC_TAG_FILES_MMAP_ENABLED)),
        }
    }

    fn to_tag(&self) -> Tag {
        let flag = |t: u16, on: bool| Tag::int(t, on.into());
        let mut t = Tag::empty(EC_TAG_PREFS_FILES);
        // Only to a daemon that said it can: by value, as every flag here
        // (sent at full detail, a flag left out is left as it is).
        if let Some(on) = self.mmap {
            t = t
                .with(Tag::empty(EC_TAG_FILES_MMAP_SUPPORTED))
                .with(flag(EC_TAG_FILES_MMAP_ENABLED, on));
        }
        t.with(flag(EC_TAG_FILES_ICH_ENABLED, self.ich))
            .with(flag(EC_TAG_FILES_AICH_TRUST, self.aich_trust))
            .with(flag(EC_TAG_FILES_NEW_PAUSED, self.new_paused))
            .with(flag(
                EC_TAG_FILES_NEW_AUTO_DL_PRIO,
                self.new_auto_download_prio,
            ))
            .with(flag(EC_TAG_FILES_PREVIEW_PRIO, self.preview_prio))
            .with(flag(EC_TAG_FILES_ENDGAME, self.endgame))
            .with(flag(
                EC_TAG_FILES_NEW_AUTO_UL_PRIO,
                self.new_auto_upload_prio,
            ))
            .with(flag(EC_TAG_FILES_START_NEXT_PAUSED, self.start_next_paused))
            .with(flag(EC_TAG_FILES_RESUME_SAME_CAT, self.start_next_same_cat))
            .with(flag(EC_TAG_FILES_START_NEXT_ALPHA, self.start_next_alpha))
            .with(flag(EC_TAG_FILES_SAVE_SOURCES, self.save_sources))
            .with(flag(EC_TAG_FILES_ALLOC_FULL_SIZE, self.alloc_full))
            .with(flag(EC_TAG_FILES_CHECK_FREE_SPACE, self.check_free_space))
            .with(Tag::int(
                EC_TAG_FILES_MIN_FREE_SPACE,
                self.min_free_space.into(),
            ))
            .with(Tag::int(
                EC_TAG_FILES_SHARED_REVERIFY_DAYS,
                self.reverify_days.into(),
            ))
            .with(flag(EC_TAG_FILES_CREATE_NORMAL, self.create_normal))
            .with(flag(
                EC_TAG_FILES_MEDIA_METADATA_ENABLED,
                self.media_metadata,
            ))
    }
}

/// The Server list page (`PrefsUnifiedDlg`'s Server).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerPrefs {
    /// Remove a server after so many failed tries.
    pub remove_dead: bool,
    pub dead_retries: u32,
    /// Update the list from its URLs at start.
    pub auto_update: bool,
    /// Add servers a server or a client tells of.
    pub add_from_server: bool,
    pub add_from_client: bool,
    /// Pick servers by their score; check our ID; connect to one at a time.
    pub score_system: bool,
    pub smart_id_check: bool,
    pub safe_connect: bool,
    /// Connect only to static servers; servers added by hand at high
    /// priority.
    pub autoconnect_static_only: bool,
    pub manual_high_prio: bool,
    /// Where the list is updated from (`addresses.dat`), in order.
    pub urls: Vec<String>,
    /// Offer new shared files to the server at once; None from a daemon
    /// that does not tell it, and then not sent.
    pub accelerated_publication: Option<bool>,
}

impl ServerPrefs {
    fn from_packet(p: &Packet) -> ServerPrefs {
        let page = page_of(p, EC_TAG_PREFS_SERVERS);
        let flag = |t: u16| page.is_some_and(|c| c.child(t).is_some());
        ServerPrefs {
            remove_dead: flag(EC_TAG_SERVERS_REMOVE_DEAD),
            dead_retries: page.map_or(0, |c| c.child_int(EC_TAG_SERVERS_DEAD_SERVER_RETRIES))
                as u32,
            auto_update: flag(EC_TAG_SERVERS_AUTO_UPDATE),
            add_from_server: flag(EC_TAG_SERVERS_ADD_FROM_SERVER),
            add_from_client: flag(EC_TAG_SERVERS_ADD_FROM_CLIENT),
            score_system: flag(EC_TAG_SERVERS_USE_SCORE_SYSTEM),
            smart_id_check: flag(EC_TAG_SERVERS_SMART_ID_CHECK),
            safe_connect: flag(EC_TAG_SERVERS_SAFE_SERVER_CONNECT),
            autoconnect_static_only: flag(EC_TAG_SERVERS_AUTOCONN_STATIC_ONLY),
            manual_high_prio: flag(EC_TAG_SERVERS_MANUAL_HIGH_PRIO),
            urls: page
                .and_then(|c| c.child(EC_TAG_SERVERS_URL_LIST))
                .map(|l| {
                    l.children
                        .iter()
                        .filter(|t| t.name == EC_TAG_STRING)
                        .map(Tag::as_str)
                        .collect()
                })
                .unwrap_or_default(),
            // By value.
            accelerated_publication: page
                .and_then(|c| c.child(EC_TAG_SERVERS_ED2K_ACCELERATED_PUBLICATION))
                .map(|t| t.as_int() != 0),
        }
    }

    fn to_tag(&self) -> Tag {
        let flag = |t: u16, on: bool| Tag::int(t, on.into());
        let mut t = Tag::empty(EC_TAG_PREFS_SERVERS);
        if let Some(on) = self.accelerated_publication {
            t = t.with(flag(EC_TAG_SERVERS_ED2K_ACCELERATED_PUBLICATION, on));
        }
        t.with(flag(EC_TAG_SERVERS_REMOVE_DEAD, self.remove_dead))
            .with(Tag::int(
                EC_TAG_SERVERS_DEAD_SERVER_RETRIES,
                self.dead_retries.into(),
            ))
            .with(flag(EC_TAG_SERVERS_AUTO_UPDATE, self.auto_update))
            .with(flag(EC_TAG_SERVERS_ADD_FROM_SERVER, self.add_from_server))
            .with(flag(EC_TAG_SERVERS_ADD_FROM_CLIENT, self.add_from_client))
            .with(flag(EC_TAG_SERVERS_USE_SCORE_SYSTEM, self.score_system))
            .with(flag(EC_TAG_SERVERS_SMART_ID_CHECK, self.smart_id_check))
            .with(flag(EC_TAG_SERVERS_SAFE_SERVER_CONNECT, self.safe_connect))
            .with(flag(
                EC_TAG_SERVERS_AUTOCONN_STATIC_ONLY,
                self.autoconnect_static_only,
            ))
            .with(flag(EC_TAG_SERVERS_MANUAL_HIGH_PRIO, self.manual_high_prio))
            .with(self.urls.iter().fold(
                // An empty container: the daemon takes the list as it is.
                Tag::empty(EC_TAG_SERVERS_URL_LIST),
                |l, u| l.with(Tag::string(EC_TAG_STRING, u)),
            ))
    }
}

/// Who may see the shared files (`EC_TAG_SECURITY_CAN_SEE_SHARES`), as
/// `PrefsUnifiedDlg` lists them.
pub const SEE_SHARES: [&str; 3] = ["Everybody", "Friends only", "Nobody"];

/// The Security page (`PrefsUnifiedDlg`'s Security): the IP filter,
/// protocol obfuscation, who sees the shared files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityPrefs {
    /// 0 everybody, 1 friends, 2 nobody ([`SEE_SHARES`]).
    pub can_see_shares: u32,
    /// Filter clients and servers by `ipfilter.dat`.
    pub filter_clients: bool,
    pub filter_servers: bool,
    /// Ranges at or below this level are blocked (0..=255).
    pub filter_level: u32,
    /// Fetch the filter from `filter_url` at start.
    pub filter_auto_update: bool,
    pub filter_url: String,
    pub filter_lan: bool,
    /// Block when unsure whether an address is filtered.
    pub paranoid: bool,
    /// Also read the system-wide filter.
    pub filter_system: bool,
    /// Secure user identification.
    pub secure_ident: bool,
    /// `KadNodeProtection`: nodes that keep changing their Kad ID refused,
    /// then banned from Kad.
    pub kad_node_protection: bool,
    /// Protocol obfuscation: supported, asked for, required.
    pub obfuscation_supported: bool,
    pub obfuscation_requested: bool,
    pub obfuscation_required: bool,
}

impl SecurityPrefs {
    fn from_packet(p: &Packet) -> SecurityPrefs {
        let page = page_of(p, EC_TAG_PREFS_SECURITY);
        let flag = |t: u16| page.is_some_and(|c| c.child(t).is_some());
        let int = |t: u16| page.map_or(0, |c| c.child_int(t)) as u32;
        SecurityPrefs {
            can_see_shares: int(EC_TAG_SECURITY_CAN_SEE_SHARES),
            filter_clients: flag(EC_TAG_IPFILTER_CLIENTS),
            filter_servers: flag(EC_TAG_IPFILTER_SERVERS),
            filter_level: int(EC_TAG_IPFILTER_LEVEL),
            filter_auto_update: flag(EC_TAG_IPFILTER_AUTO_UPDATE),
            filter_url: page
                .map(|c| c.child_str(EC_TAG_IPFILTER_UPDATE_URL))
                .unwrap_or_default(),
            filter_lan: flag(EC_TAG_IPFILTER_FILTER_LAN),
            paranoid: flag(EC_TAG_IPFILTER_PARANOID),
            filter_system: flag(EC_TAG_IPFILTER_SYSTEM),
            secure_ident: flag(EC_TAG_SECURITY_USE_SECIDENT),
            kad_node_protection: flag(EC_TAG_SECURITY_KAD_NODE_PROTECTION),
            obfuscation_supported: flag(EC_TAG_SECURITY_OBFUSCATION_SUPPORTED),
            obfuscation_requested: flag(EC_TAG_SECURITY_OBFUSCATION_REQUESTED),
            obfuscation_required: flag(EC_TAG_SECURITY_OBFUSCATION_REQUIRED),
        }
    }

    fn to_tag(&self) -> Tag {
        let flag = |t: u16, on: bool| Tag::int(t, on.into());
        Tag::empty(EC_TAG_PREFS_SECURITY)
            .with(Tag::int(
                EC_TAG_SECURITY_CAN_SEE_SHARES,
                self.can_see_shares.into(),
            ))
            .with(flag(EC_TAG_IPFILTER_CLIENTS, self.filter_clients))
            .with(flag(EC_TAG_IPFILTER_SERVERS, self.filter_servers))
            .with(flag(EC_TAG_IPFILTER_AUTO_UPDATE, self.filter_auto_update))
            .with(Tag::string(EC_TAG_IPFILTER_UPDATE_URL, &self.filter_url))
            .with(Tag::int(EC_TAG_IPFILTER_LEVEL, self.filter_level.into()))
            .with(flag(EC_TAG_IPFILTER_FILTER_LAN, self.filter_lan))
            .with(flag(EC_TAG_SECURITY_USE_SECIDENT, self.secure_ident))
            .with(flag(
                EC_TAG_SECURITY_KAD_NODE_PROTECTION,
                self.kad_node_protection,
            ))
            .with(flag(
                EC_TAG_SECURITY_OBFUSCATION_SUPPORTED,
                self.obfuscation_supported,
            ))
            .with(flag(
                EC_TAG_SECURITY_OBFUSCATION_REQUESTED,
                self.obfuscation_requested,
            ))
            .with(flag(
                EC_TAG_SECURITY_OBFUSCATION_REQUIRED,
                self.obfuscation_required,
            ))
            .with(flag(EC_TAG_IPFILTER_PARANOID, self.paranoid))
            .with(flag(EC_TAG_IPFILTER_SYSTEM, self.filter_system))
    }
}

/// The proxy kinds (`CProxyType`), as `EC_TAG_PROXY_TYPE` numbers them.
pub const PROXY_TYPES: [&str; 4] = ["SOCKS5", "SOCKS4", "HTTP", "SOCKS4a"];

/// The connection page's network settings (`PrefsUnifiedDlg`'s Connection
/// and Proxy): which address to bind, UPnP, the proxy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkPrefs {
    /// Listen on this address or interface only (empty: all).
    pub bind_address: String,
    pub bind_interface: String,
    /// Forward the ports with UPnP; whether the daemon can.
    pub upnp: bool,
    pub upnp_tcp_port: u16,
    pub upnp_available: bool,
    /// The daemon opens IPv6 pinholes through PCP (absent: it cannot).
    pub pcp_available: bool,
    pub proxy: bool,
    /// [`PROXY_TYPES`]' index.
    pub proxy_type: u32,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub proxy_auth: bool,
    pub proxy_user: String,
    /// Never read back: set only when given.
    pub proxy_password: Option<String>,
    /// IPv6, where the daemon tells it (`EC_TAG_CONN_ADDRESS_FAMILIES`,
    /// never sent to one that did not): the address families and when
    /// our IPv6 address is advertised.
    pub ipv6: Option<Ipv6Prefs>,
}

/// The IPv6 box of the Connection page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ipv6Prefs {
    /// [`ADDRESS_FAMILIES`]' index: IPv4 only, or IPv4 and IPv6.
    pub families: u32,
    /// [`IPV6_ADVERTISING`]' index (`EIPv6AdvertisingMode`).
    pub advertise: u32,
}

/// `IDC_ADDRESSFAMILIES`' choices.
pub const ADDRESS_FAMILIES: [&str; 2] = ["IPv4 only", "IPv4 and IPv6"];
/// `EIPv6AdvertisingMode`, as `IDC_ADVERTISEIPV6MODE` names it.
pub const IPV6_ADVERTISING: [&str; 3] = ["When verified", "Always", "Never"];

impl Ipv6Prefs {
    /// The mode tag rules; a daemon that sends only the boolean has
    /// Always for true, When verified for false (`LegacyAdvertiseIPv6Mode`).
    fn from_page(conn: &Tag) -> Option<Ipv6Prefs> {
        let families = conn.child(EC_TAG_CONN_ADDRESS_FAMILIES)?.as_int() as u32;
        let advertise = match conn.child(EC_TAG_CONN_ADVERTISE_IPV6_MODE) {
            Some(m) if m.as_int() < IPV6_ADVERTISING.len() as u64 => m.as_int() as u32,
            Some(_) => 0,
            None => u32::from(conn.child_int(EC_TAG_CONN_ADVERTISE_IPV6) != 0),
        };
        Some(Ipv6Prefs {
            families,
            advertise,
        })
    }

    /// The three tags amulegui sends: the boolean for a daemon that
    /// predates the mode (`IPv6AdvertisingModeAsECBool`: Always only).
    fn tags(&self) -> [Tag; 3] {
        [
            Tag::int(EC_TAG_CONN_ADDRESS_FAMILIES, self.families.into()),
            Tag::int(EC_TAG_CONN_ADVERTISE_IPV6, u64::from(self.advertise == 1)),
            Tag::int(EC_TAG_CONN_ADVERTISE_IPV6_MODE, self.advertise.into()),
        ]
    }
}

impl NetworkPrefs {
    fn from_packet(p: &Packet) -> NetworkPrefs {
        let conn = page_of(p, EC_TAG_PREFS_CONNECTIONS);
        let int = |t: u16| conn.map_or(0, |c| c.child_int(t));
        let text = |t: u16| conn.map(|c| c.child_str(t)).unwrap_or_default();
        NetworkPrefs {
            bind_address: text(EC_TAG_CONN_BIND_ADDRESS),
            bind_interface: text(EC_TAG_CONN_BIND_INTERFACE),
            upnp: int(EC_TAG_CONN_UPNP_ENABLED) != 0,
            upnp_tcp_port: int(EC_TAG_CONN_UPNP_TCP_PORT) as u16,
            // An old daemon tells nothing: take it as able.
            upnp_available: page_of(p, EC_TAG_PREFS_GENERAL)
                .and_then(|g| g.child(EC_TAG_GENERAL_UPNP_AVAILABLE))
                .is_none_or(|t| t.as_int() != 0),
            pcp_available: page_of(p, EC_TAG_PREFS_GENERAL)
                .and_then(|g| g.child(EC_TAG_GENERAL_PCP_AVAILABLE))
                .is_some_and(|t| t.as_int() != 0),
            proxy: int(EC_TAG_PROXY_ENABLE) != 0,
            proxy_type: int(EC_TAG_PROXY_TYPE) as u32,
            proxy_host: text(EC_TAG_PROXY_HOST),
            proxy_port: int(EC_TAG_PROXY_PORT) as u16,
            proxy_auth: int(EC_TAG_PROXY_AUTH) != 0,
            proxy_user: text(EC_TAG_PROXY_USER),
            proxy_password: None,
            ipv6: conn.and_then(Ipv6Prefs::from_page),
        }
    }

    fn to_tag(&self) -> Tag {
        let mut t = Tag::empty(EC_TAG_PREFS_CONNECTIONS)
            .with(Tag::string(EC_TAG_CONN_BIND_ADDRESS, &self.bind_address))
            .with(Tag::string(
                EC_TAG_CONN_BIND_INTERFACE,
                &self.bind_interface,
            ))
            .with(Tag::int(EC_TAG_CONN_UPNP_ENABLED, self.upnp.into()))
            .with(Tag::int(
                EC_TAG_CONN_UPNP_TCP_PORT,
                self.upnp_tcp_port.into(),
            ))
            .with(Tag::int(EC_TAG_PROXY_ENABLE, self.proxy.into()))
            .with(Tag::int(EC_TAG_PROXY_TYPE, self.proxy_type.into()))
            .with(Tag::string(EC_TAG_PROXY_HOST, &self.proxy_host))
            .with(Tag::int(EC_TAG_PROXY_PORT, self.proxy_port.into()))
            .with(Tag::int(EC_TAG_PROXY_AUTH, self.proxy_auth.into()))
            .with(Tag::string(EC_TAG_PROXY_USER, &self.proxy_user));
        if let Some(pw) = &self.proxy_password {
            t = t.with(Tag::string(EC_TAG_PROXY_PASSWORD, pw));
        }
        if let Some(v6) = &self.ipv6 {
            for x in v6.tags() {
                t = t.with(x);
            }
        }
        t
    }
}

#[cfg(test)]
mod ipv6_tests {
    use super::*;

    fn conn(tags: Vec<Tag>) -> Packet {
        let mut c = Tag::empty(EC_TAG_PREFS_CONNECTIONS);
        c.children = tags;
        Packet::new(EC_OP_SET_PREFERENCES).with(c)
    }

    /// Told only by a daemon with IPv6; the mode over the boolean; the
    /// boolean alone read as `LegacyAdvertiseIPv6Mode` reads it.
    #[test]
    fn ipv6_read_as_told() {
        assert_eq!(NetworkPrefs::from_packet(&conn(vec![])).ipv6, None);
        let n = NetworkPrefs::from_packet(&conn(vec![
            Tag::int(EC_TAG_CONN_ADDRESS_FAMILIES, 1),
            Tag::int(EC_TAG_CONN_ADVERTISE_IPV6, 0),
            Tag::int(EC_TAG_CONN_ADVERTISE_IPV6_MODE, 2),
        ]));
        assert_eq!(
            n.ipv6,
            Some(Ipv6Prefs {
                families: 1,
                advertise: 2
            })
        );
        let old = NetworkPrefs::from_packet(&conn(vec![
            Tag::int(EC_TAG_CONN_ADDRESS_FAMILIES, 0),
            Tag::int(EC_TAG_CONN_ADVERTISE_IPV6, 1),
        ]));
        assert_eq!(old.ipv6.map(|v| v.advertise), Some(1));
    }

    /// Sent back with the boolean true only for Always; not at all when
    /// not told.
    #[test]
    fn ipv6_sent_as_amulegui_sends_it() {
        let none = NetworkPrefs::default().to_tag();
        assert!(none.child(EC_TAG_CONN_ADDRESS_FAMILIES).is_none());
        let t = NetworkPrefs {
            ipv6: Some(Ipv6Prefs {
                families: 1,
                advertise: 1,
            }),
            ..Default::default()
        }
        .to_tag();
        assert_eq!(t.child_int(EC_TAG_CONN_ADDRESS_FAMILIES), 1);
        assert_eq!(t.child_int(EC_TAG_CONN_ADVERTISE_IPV6), 1);
        assert_eq!(t.child_int(EC_TAG_CONN_ADVERTISE_IPV6_MODE), 1);
    }
}

/// The Folders page (`PrefsUnifiedDlg`'s Directories): where downloads
/// are made and put, and what sharing leaves out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirPrefs {
    pub incoming: String,
    pub temp: String,
    pub share_hidden: bool,
    /// Rescan the shared folders when they change.
    pub auto_rescan: bool,
    /// The daemon's own: told, not set remotely.
    pub follow_symlinks: bool,
    /// Names left out of sharing, `;`-separated globs (or regexes).
    pub exclude_patterns: String,
    pub exclude_regex: bool,
    /// The folders below which the daemon takes remote folder settings
    /// (`allowed_remote_dir_roots`), told only; empty when not limited.
    pub allowed_roots: Vec<String>,
}

impl DirPrefs {
    fn from_packet(p: &Packet) -> DirPrefs {
        let page = page_of(p, EC_TAG_PREFS_DIRECTORIES);
        let flag = |t: u16| page.is_some_and(|c| c.child(t).is_some());
        let text = |t: u16| page.map(|c| c.child_str(t)).unwrap_or_default();
        DirPrefs {
            incoming: text(EC_TAG_DIRECTORIES_INCOMING),
            temp: text(EC_TAG_DIRECTORIES_TEMP),
            share_hidden: flag(EC_TAG_DIRECTORIES_SHARE_HIDDEN),
            auto_rescan: flag(EC_TAG_DIRECTORIES_AUTO_RESCAN),
            follow_symlinks: flag(EC_TAG_DIRECTORIES_FOLLOW_SYMLINKS),
            exclude_patterns: text(EC_TAG_DIRECTORIES_EXCLUDE_PATTERNS),
            exclude_regex: page.is_some_and(|c| c.child_int(EC_TAG_DIRECTORIES_EXCLUDE_REGEX) != 0),
            allowed_roots: page
                .and_then(|c| c.child(EC_TAG_DIRECTORIES_ALLOWED_ROOTS))
                .map(|l| {
                    l.children
                        .iter()
                        .filter(|t| t.name == EC_TAG_STRING)
                        .map(Tag::as_str)
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    fn to_tag(&self) -> Tag {
        let flag = |t: u16, on: bool| Tag::int(t, on.into());
        Tag::empty(EC_TAG_PREFS_DIRECTORIES)
            .with(Tag::string(EC_TAG_DIRECTORIES_INCOMING, &self.incoming))
            .with(Tag::string(EC_TAG_DIRECTORIES_TEMP, &self.temp))
            .with(flag(EC_TAG_DIRECTORIES_SHARE_HIDDEN, self.share_hidden))
            .with(flag(EC_TAG_DIRECTORIES_AUTO_RESCAN, self.auto_rescan))
            .with(Tag::string(
                EC_TAG_DIRECTORIES_EXCLUDE_PATTERNS,
                &self.exclude_patterns,
            ))
            .with(flag(EC_TAG_DIRECTORIES_EXCLUDE_REGEX, self.exclude_regex))
    }
}

/// A shared folder (`EC_TAG_SHAREDDIR`): with its subfolders or not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedDir {
    pub path: String,
    pub recursive: bool,
}

/// Why the daemon refused a folder (`EC_TAG_SHAREDDIR_ERROR`), as
/// amulegui words it.
pub fn shared_dir_refusal(code: u64) -> &'static str {
    match code {
        2 => "not readable",
        3 => "outside the folders the daemon allows (configured on the daemon)",
        _ => "not found",
    }
}

/// The Messages page (`PrefsUnifiedDlg`'s Messages and Comments): which
/// chat messages and comments are dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessagePrefs {
    pub filter: bool,
    /// Drop every message; or all but friends'; or those from clients not
    /// identified securely.
    pub filter_all: bool,
    pub friends_only: bool,
    pub secure_only: bool,
    /// Drop those with any of these words (`|`-separated).
    pub by_keyword: bool,
    pub keywords: String,
    pub show_in_log: bool,
    /// Hide comments with any of these words.
    pub filter_comments: bool,
    pub comment_keywords: String,
    /// The advanced spam filter and chat captchas; `None` when the daemon
    /// has neither (not told, not sent).
    pub advanced_spam: Option<bool>,
    pub captcha: Option<bool>,
}

impl MessagePrefs {
    fn from_packet(p: &Packet) -> MessagePrefs {
        let page = page_of(p, EC_TAG_PREFS_MESSAGEFILTER);
        let flag = |t: u16| page.is_some_and(|c| c.child(t).is_some());
        let text = |t: u16| page.map(|c| c.child_str(t)).unwrap_or_default();
        let value = |t: u16| page.and_then(|c| c.child(t)).map(|v| v.as_int() != 0);
        MessagePrefs {
            filter: flag(EC_TAG_MSGFILTER_ENABLED),
            filter_all: flag(EC_TAG_MSGFILTER_ALL),
            friends_only: flag(EC_TAG_MSGFILTER_FRIENDS),
            secure_only: flag(EC_TAG_MSGFILTER_SECURE),
            by_keyword: flag(EC_TAG_MSGFILTER_BY_KEYWORD),
            keywords: text(EC_TAG_MSGFILTER_KEYWORDS),
            show_in_log: flag(EC_TAG_MSGFILTER_SHOW_IN_LOG),
            filter_comments: flag(EC_TAG_MSGFILTER_FILTER_COMMENTS),
            comment_keywords: text(EC_TAG_MSGFILTER_COMMENT_KEYWORDS),
            advanced_spam: value(EC_TAG_MSGFILTER_ADVANCED),
            captcha: value(EC_TAG_MSGFILTER_CAPTCHA),
        }
    }

    fn to_tag(&self) -> Tag {
        let flag = |t: u16, on: bool| Tag::int(t, on.into());
        let mut t = Tag::empty(EC_TAG_PREFS_MESSAGEFILTER)
            .with(flag(EC_TAG_MSGFILTER_ENABLED, self.filter))
            .with(flag(EC_TAG_MSGFILTER_ALL, self.filter_all))
            .with(flag(EC_TAG_MSGFILTER_FRIENDS, self.friends_only))
            .with(flag(EC_TAG_MSGFILTER_SECURE, self.secure_only))
            .with(flag(EC_TAG_MSGFILTER_BY_KEYWORD, self.by_keyword))
            .with(Tag::string(EC_TAG_MSGFILTER_KEYWORDS, &self.keywords))
            .with(flag(EC_TAG_MSGFILTER_SHOW_IN_LOG, self.show_in_log))
            .with(flag(EC_TAG_MSGFILTER_FILTER_COMMENTS, self.filter_comments))
            .with(Tag::string(
                EC_TAG_MSGFILTER_COMMENT_KEYWORDS,
                &self.comment_keywords,
            ));
        if let Some(on) = self.advanced_spam {
            t = t.with(flag(EC_TAG_MSGFILTER_ADVANCED, on));
        }
        if let Some(on) = self.captcha {
            t = t.with(flag(EC_TAG_MSGFILTER_CAPTCHA, on));
        }
        t
    }
}

/// The Core tweaks page (`PrefsUnifiedDlg`'s Core Tweaks), in the units
/// the wire carries them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TweakPrefs {
    /// New connections allowed every five seconds.
    pub max_conn_per_five: u32,
    pub verbose: bool,
    /// The log level, 0 DEBUG, 1 INFO, 2 WARN, 3 ERROR (aMule-org's
    /// `LogLevel`); `None` for a daemon that tells only verbose.
    pub log_level: Option<u8>,
    /// Bytes kept per download before writing.
    pub file_buffer: u32,
    /// The cap on all downloads' write buffers, MiB; `None` when the
    /// daemon has none (not told, not sent).
    pub write_buffer_limit_mib: Option<u32>,
    /// Clients the upload queue holds.
    pub upload_queue: u32,
    /// Milliseconds between keep-alives to the server (0: none).
    pub server_keepalive_ms: u32,
    /// Kad source searches at once.
    pub kad_max_searches: u32,
    /// Milliseconds before asking Kad, and a source, again.
    pub kad_reask_ms: u32,
    pub source_reask_ms: u32,
    /// The daemon's debug log categories, each on or off, and whether
    /// verbose lines go to the logfile only; empty when it tells none
    /// (an older daemon: then nothing of them is sent).
    pub debug_categories: Vec<(String, bool)>,
    pub verbose_logfile_only: bool,
}

impl TweakPrefs {
    fn from_packet(p: &Packet) -> TweakPrefs {
        let page = page_of(p, EC_TAG_PREFS_CORETWEAKS);
        let int = |t: u16| page.map_or(0, |c| c.child_int(t)) as u32;
        TweakPrefs {
            max_conn_per_five: int(EC_TAG_CORETW_MAX_CONN_PER_FIVE),
            verbose: page.is_some_and(|c| c.child(EC_TAG_CORETW_VERBOSE).is_some()),
            log_level: page
                .and_then(|c| c.child(EC_TAG_CORETW_LOG_LEVEL))
                .map(|t| t.as_int().min(3) as u8),
            file_buffer: int(EC_TAG_CORETW_FILEBUFFER),
            write_buffer_limit_mib: page
                .and_then(|c| c.child(EC_TAG_CORETW_WRITE_BUFFER_LIMIT_MIB))
                .map(|t| t.as_int() as u32),
            upload_queue: int(EC_TAG_CORETW_UL_QUEUE),
            server_keepalive_ms: int(EC_TAG_CORETW_SRV_KEEPALIVE_TIMEOUT),
            kad_max_searches: int(EC_TAG_CORETW_KAD_MAX_SEARCHES),
            kad_reask_ms: int(EC_TAG_CORETW_KAD_REASK_MS),
            source_reask_ms: int(EC_TAG_CORETW_SOURCE_REASK_MS),
            debug_categories: {
                let list = |t: u16| -> Vec<String> {
                    page.and_then(|c| c.child(t))
                        .map(|l| {
                            l.children
                                .iter()
                                .filter(|c| c.name == EC_TAG_STRING)
                                .map(Tag::as_str)
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let on = list(EC_TAG_CORETW_DEBUG_CATEGORIES_ENABLED);
                list(EC_TAG_CORETW_DEBUG_CATEGORIES)
                    .into_iter()
                    .map(|n| {
                        let enabled = on.contains(&n);
                        (n, enabled)
                    })
                    .collect()
            },
            verbose_logfile_only: int(EC_TAG_CORETW_VERBOSE_LOGFILE) != 0,
        }
    }

    fn to_tag(&self) -> Tag {
        let int = |t: u16, v: u32| Tag::int(t, v.into());
        let mut t = Tag::empty(EC_TAG_PREFS_CORETWEAKS)
            .with(int(EC_TAG_CORETW_MAX_CONN_PER_FIVE, self.max_conn_per_five))
            .with(Tag::int(
                EC_TAG_CORETW_VERBOSE,
                self.log_level.map_or(self.verbose, |l| l == 0).into(),
            ))
            .with(int(EC_TAG_CORETW_FILEBUFFER, self.file_buffer))
            .with(int(EC_TAG_CORETW_UL_QUEUE, self.upload_queue))
            .with(int(
                EC_TAG_CORETW_SRV_KEEPALIVE_TIMEOUT,
                self.server_keepalive_ms,
            ))
            .with(int(EC_TAG_CORETW_KAD_MAX_SEARCHES, self.kad_max_searches))
            .with(int(EC_TAG_CORETW_KAD_REASK_MS, self.kad_reask_ms))
            .with(int(EC_TAG_CORETW_SOURCE_REASK_MS, self.source_reask_ms));
        if let Some(mib) = self.write_buffer_limit_mib {
            t = t.with(int(EC_TAG_CORETW_WRITE_BUFFER_LIMIT_MIB, mib));
        }
        // `ApplyDebugSettingsTags`: those listed on, the rest off; as
        // `MakeStringListTag` makes it, a count of strings.
        if !self.debug_categories.is_empty() {
            let on: Vec<&String> = self
                .debug_categories
                .iter()
                .filter(|(_, e)| *e)
                .map(|(n, _)| n)
                .collect();
            let mut list = Tag::int(EC_TAG_CORETW_DEBUG_CATEGORIES_ENABLED, on.len() as u64);
            list.children = on.iter().map(|n| Tag::string(EC_TAG_STRING, n)).collect();
            t = t
                .with(Tag::int(
                    EC_TAG_CORETW_VERBOSE_LOGFILE,
                    self.verbose_logfile_only.into(),
                ))
                .with(list);
        }
        if let Some(l) = self.log_level {
            t = t.with(Tag::int(EC_TAG_CORETW_LOG_LEVEL, l.into()));
        }
        t
    }
}

/// Where the country database comes from (`GeoIPSource`'s order).
pub const GEOIP_SOURCES: [&str; 3] = ["DB-IP", "MaxMind", "Custom URL"];

/// The Kad and GeoIP pages: where Kad's nodes come from and how it
/// talks, and the country database's settings and state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KadGeoPrefs {
    /// `nodes.dat`'s URL, for a Kad start without contacts.
    pub kad_nodes_url: String,
    pub kad_protocol10: bool,
    /// Trust only AICH hashes published by several sources.
    pub kad_strict_aich: bool,
    /// Whether the daemon has a GeoIP resolver at all (told only).
    pub geoip_supported: bool,
    pub geoip_enabled: bool,
    /// [`GEOIP_SOURCES`]' index.
    pub geoip_source: u32,
    pub geoip_custom_url: String,
    pub geoip_maxmind_license: String,
    pub geoip_auto_update: bool,
    /// The database's state, told only: loaded, a download running, the
    /// last update's outcome, where the loaded one came from.
    pub geoip_loaded: bool,
    pub geoip_downloading: bool,
    pub geoip_last_result: String,
    pub geoip_loaded_source: String,
    /// The database file on the daemon's machine (told only).
    pub geoip_db_path: String,
}

impl KadGeoPrefs {
    fn from_packet(p: &Packet) -> KadGeoPrefs {
        let kad = page_of(p, EC_TAG_PREFS_KADEMLIA);
        let geo = page_of(p, EC_TAG_PREFS_IP2COUNTRY);
        let kint = |t: u16| kad.map_or(0, |c| c.child_int(t));
        let gint = |t: u16| geo.map_or(0, |c| c.child_int(t));
        let gtext = |t: u16| geo.map(|c| c.child_str(t)).unwrap_or_default();
        KadGeoPrefs {
            kad_nodes_url: kad
                .map(|c| c.child_str(EC_TAG_KADEMLIA_UPDATE_URL))
                .unwrap_or_default(),
            kad_protocol10: kint(EC_TAG_KADEMLIA_PROTOCOL10) != 0,
            kad_strict_aich: kint(EC_TAG_KADEMLIA_STRICT_AICH_PUBLISHERS) != 0,
            geoip_supported: gint(EC_TAG_IP2COUNTRY_SUPPORTED) != 0,
            geoip_enabled: gint(EC_TAG_IP2COUNTRY_ENABLED) != 0,
            geoip_source: gint(EC_TAG_IP2COUNTRY_SOURCE) as u32,
            geoip_custom_url: gtext(EC_TAG_IP2COUNTRY_CUSTOM_URL),
            geoip_maxmind_license: gtext(EC_TAG_IP2COUNTRY_MAXMIND_LICENSE),
            geoip_auto_update: gint(EC_TAG_IP2COUNTRY_AUTO_UPDATE) != 0,
            geoip_loaded: gint(EC_TAG_IP2COUNTRY_DB_LOADED) != 0,
            geoip_downloading: gint(EC_TAG_IP2COUNTRY_DOWNLOADING) != 0,
            geoip_last_result: gtext(EC_TAG_IP2COUNTRY_LAST_RESULT),
            geoip_loaded_source: gtext(EC_TAG_IP2COUNTRY_LOADED_SOURCE),
            geoip_db_path: gtext(EC_TAG_IP2COUNTRY_DB_PATH),
        }
    }

    /// The settings; the state and `SUPPORTED` flow from the daemon only.
    fn to_tags(&self) -> Vec<Tag> {
        let b = |t: u16, on: bool| Tag::int(t, on.into());
        vec![
            Tag::empty(EC_TAG_PREFS_KADEMLIA)
                .with(Tag::string(EC_TAG_KADEMLIA_UPDATE_URL, &self.kad_nodes_url))
                .with(b(EC_TAG_KADEMLIA_PROTOCOL10, self.kad_protocol10))
                .with(b(
                    EC_TAG_KADEMLIA_STRICT_AICH_PUBLISHERS,
                    self.kad_strict_aich,
                )),
            Tag::empty(EC_TAG_PREFS_IP2COUNTRY)
                .with(b(EC_TAG_IP2COUNTRY_ENABLED, self.geoip_enabled))
                .with(Tag::int(EC_TAG_IP2COUNTRY_SOURCE, self.geoip_source.into()))
                .with(Tag::string(
                    EC_TAG_IP2COUNTRY_CUSTOM_URL,
                    &self.geoip_custom_url,
                ))
                .with(Tag::string(
                    EC_TAG_IP2COUNTRY_MAXMIND_LICENSE,
                    &self.geoip_maxmind_license,
                ))
                .with(b(EC_TAG_IP2COUNTRY_AUTO_UPDATE, self.geoip_auto_update)),
        ]
    }
}

/// The Remote controls and Online signature pages: the web server's and
/// amuleapi's settings, the EC listener as it is (told only: the daemon
/// rereads it on restart), and the online signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemotePrefs {
    pub web_enabled: bool,
    pub web_port: u16,
    pub web_gzip: bool,
    /// Seconds between page refreshes.
    pub web_refresh: u32,
    /// A template's bare name (a path is refused).
    pub web_template: String,
    /// The web server's passwords: whether set (told), whether guests may
    /// log in, and new ones typed (sent as their MD5; empty: unchanged).
    pub web_password_set: bool,
    pub web_guest: bool,
    pub web_guest_password_set: bool,
    pub new_web_password: String,
    pub new_web_guest_password: String,
    pub api_enabled: bool,
    pub api_port: u16,
    pub api_bind: String,
    /// amuleapi's: whether an admin password is set and guests are let in
    /// (told), and new ones typed. An admin password cannot be removed
    /// over EC, as in aMule.
    pub api_password_set: bool,
    pub api_guest: bool,
    pub new_api_password: String,
    pub new_api_guest_password: String,
    pub ec_enabled: bool,
    pub ec_address: String,
    pub ec_interface: String,
    pub ec_port: u16,
    pub ec_upnp: bool,
    pub ec_password_set: bool,
    /// Whether this listener requires encryption (told only; amuled always
    /// does).
    pub ec_requires_encryption: bool,
    pub osig_enabled: bool,
    /// Where the signature files go: the daemon's own, told only.
    pub osig_dir: String,
    /// Seconds between updates.
    pub osig_update: u32,
}

impl RemotePrefs {
    fn from_packet(p: &Packet) -> RemotePrefs {
        let rc = page_of(p, EC_TAG_PREFS_REMOTECTRL);
        let os = page_of(p, EC_TAG_PREFS_ONLINESIG);
        let flag = |t: u16| rc.is_some_and(|c| c.child(t).is_some());
        let int = |t: u16| rc.map_or(0, |c| c.child_int(t));
        let text = |t: u16| rc.map(|c| c.child_str(t)).unwrap_or_default();
        RemotePrefs {
            web_enabled: flag(EC_TAG_WEBSERVER_AUTORUN),
            web_port: int(EC_TAG_WEBSERVER_PORT) as u16,
            web_gzip: flag(EC_TAG_WEBSERVER_USEGZIP),
            web_refresh: int(EC_TAG_WEBSERVER_REFRESH) as u32,
            web_template: text(EC_TAG_WEBSERVER_TEMPLATE),
            web_password_set: flag(EC_TAG_PASSWD_HASH),
            web_guest: flag(EC_TAG_WEBSERVER_GUEST),
            web_guest_password_set: rc
                .and_then(|c| c.child(EC_TAG_WEBSERVER_GUEST))
                .is_some_and(|g| g.child(EC_TAG_PASSWD_HASH).is_some()),
            new_web_password: String::new(),
            new_web_guest_password: String::new(),
            api_enabled: flag(EC_TAG_AMULEAPI_AUTORUN),
            api_port: int(EC_TAG_AMULEAPI_PORT) as u16,
            api_bind: text(EC_TAG_AMULEAPI_BIND),
            api_password_set: flag(EC_TAG_AMULEAPI_PASSWD),
            api_guest: flag(EC_TAG_AMULEAPI_GUEST_PASSWD),
            new_api_password: String::new(),
            new_api_guest_password: String::new(),
            ec_enabled: int(EC_TAG_EXTERNALCONN_ENABLED) != 0,
            ec_address: text(EC_TAG_EXTERNALCONN_ADDRESS),
            ec_interface: text(EC_TAG_EXTERNALCONN_INTERFACE),
            ec_port: int(EC_TAG_EXTERNALCONN_PORT) as u16,
            ec_upnp: int(EC_TAG_EXTERNALCONN_UPNP) != 0,
            ec_password_set: int(EC_TAG_EXTERNALCONN_PASSWD_SET) != 0,
            ec_requires_encryption: int(EC_TAG_EXTERNALCONN_REQUIRE_ENCRYPTION) != 0,
            osig_enabled: os.is_some_and(|c| c.child(EC_TAG_ONLINESIG_ENABLED).is_some()),
            osig_dir: os
                .map(|c| c.child_str(EC_TAG_ONLINESIG_DIRECTORY))
                .unwrap_or_default(),
            osig_update: os.map_or(0, |c| c.child_int(EC_TAG_ONLINESIG_UPDATE)) as u32,
        }
    }

    /// The settings; the EC listener and the signature's folder are the
    /// daemon's, never sent.
    fn to_tags(&self) -> Vec<Tag> {
        let b = |t: u16, on: bool| Tag::int(t, on.into());
        // A new password as `CMD4Hash` of its MD5, as amulegui sends it.
        let md5 = |pw: &str| -> Option<Tag> {
            if pw.is_empty() {
                return None;
            }
            let hex = crate::srp::password_digest(pw);
            let mut h = [0u8; 16];
            for (i, b) in h.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
            }
            Some(Tag::hash(EC_TAG_PASSWD_HASH, h))
        };
        let with = |t: Tag, child: Option<Tag>| match child {
            Some(c) => t.with(c),
            None => t,
        };
        let mut rc = Tag::empty(EC_TAG_PREFS_REMOTECTRL);
        rc.children.extend(md5(&self.new_web_password));
        rc.children.push(with(
            b(EC_TAG_WEBSERVER_GUEST, self.web_guest),
            md5(&self.new_web_guest_password).filter(|_| self.web_guest),
        ));
        // The admin password only when a new one is typed: absent leaves
        // it as it is.
        if let Some(h) = md5(&self.new_api_password) {
            rc.children.push(Tag::empty(EC_TAG_AMULEAPI_PASSWD).with(h));
        }
        rc.children.push(with(
            b(EC_TAG_AMULEAPI_GUEST_PASSWD, self.api_guest),
            md5(&self.new_api_guest_password).filter(|_| self.api_guest),
        ));
        vec![
            rc.with(b(EC_TAG_WEBSERVER_AUTORUN, self.web_enabled))
                .with(Tag::int(EC_TAG_WEBSERVER_PORT, self.web_port.into()))
                .with(b(EC_TAG_WEBSERVER_USEGZIP, self.web_gzip))
                .with(Tag::int(EC_TAG_WEBSERVER_REFRESH, self.web_refresh.into()))
                .with(Tag::string(EC_TAG_WEBSERVER_TEMPLATE, &self.web_template))
                .with(b(EC_TAG_AMULEAPI_AUTORUN, self.api_enabled))
                .with(Tag::int(EC_TAG_AMULEAPI_PORT, self.api_port.into()))
                .with(Tag::string(EC_TAG_AMULEAPI_BIND, &self.api_bind)),
            Tag::empty(EC_TAG_PREFS_ONLINESIG)
                .with(b(EC_TAG_ONLINESIG_ENABLED, self.osig_enabled))
                .with(Tag::int(EC_TAG_ONLINESIG_UPDATE, self.osig_update.into())),
        ]
    }
}

/// The remote-control page's tags with the new EC password's digest added
/// to its group; the other pages as they are.
pub fn with_ec_password(mut pages: Vec<Tag>, digest: [u8; 16]) -> Vec<Tag> {
    for p in pages
        .iter_mut()
        .filter(|p| p.name == EC_TAG_PREFS_REMOTECTRL)
    {
        p.children
            .push(Tag::hash(EC_TAG_EXTERNALCONN_PASSWD, digest));
    }
    pages
}

/// A download category (`Category_Struct`): 0 is the default, "all".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Category {
    pub index: u32,
    pub title: String,
    /// Where its finished downloads go.
    pub path: String,
    pub comment: String,
    /// `0xRRGGBB`.
    pub color: u32,
    pub prio: u8,
}

impl Category {
    fn from_tag(t: &Tag) -> Category {
        Category {
            index: t.as_int() as u32,
            title: t.child_str(EC_TAG_CATEGORY_TITLE),
            path: t.child_str(EC_TAG_CATEGORY_PATH),
            comment: t.child_str(EC_TAG_CATEGORY_COMMENT),
            color: t.child_int(EC_TAG_CATEGORY_COLOR) as u32,
            prio: t.child_int(EC_TAG_CATEGORY_PRIO) as u8,
        }
    }

    /// `CEC_Category_Tag`: as create and update send it.
    fn to_tag(&self) -> Tag {
        Tag::int(EC_TAG_CATEGORY, self.index.into())
            .with(Tag::string(EC_TAG_CATEGORY_TITLE, &self.title))
            .with(Tag::string(EC_TAG_CATEGORY_PATH, &self.path))
            .with(Tag::string(EC_TAG_CATEGORY_COMMENT, &self.comment))
            .with(Tag::int(EC_TAG_CATEGORY_COLOR, self.color.into()))
            .with(Tag::int(EC_TAG_CATEGORY_PRIO, self.prio.into()))
    }
}

/// A category request's answer: done; done with the folder asked for not
/// made, the old one (or the incoming one) kept (`EC_TAG_CATEGORY_PATH`,
/// `Some`); or refused, with the daemon's text.
fn category_check(reply: Packet) -> Result<Option<String>, Error> {
    if reply.opcode != EC_OP_FAILED {
        return Ok(None);
    }
    if let Some(m) = reply.message() {
        return Err(Error::Failed(m));
    }
    match reply.tags.iter().find(|t| t.name == EC_TAG_CATEGORY_PATH) {
        Some(kept) => Ok(Some(kept.as_str())),
        None => Err(Error::Failed("request failed".into())),
    }
}

/// Someone's rating and comment of a file (`SFileRating`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileComment {
    pub user: String,
    pub file_name: String,
    /// 0 (none) to 5.
    pub rating: u8,
    pub comment: String,
}

impl FileComment {
    /// `GetRateString`
    pub fn rating_text(&self) -> &'static str {
        rate_string(self.rating)
    }
}

/// `GetRateString`: a rating, 0 to 5, in words.
pub fn rate_string(rating: u8) -> &'static str {
    match rating {
        1 => "Invalid / Corrupt / Fake",
        2 => "Poor",
        3 => "Fair",
        4 => "Good",
        5 => "Excellent",
        _ => "Not rated",
    }
}

/// `EC_TAG_PARTFILE_COMMENTS`: four children each, read by position.
fn comments_of(t: &Tag) -> Vec<FileComment> {
    let Some(c) = t.child(EC_TAG_PARTFILE_COMMENTS) else {
        return Vec::new();
    };
    c.children
        .as_chunks::<4>()
        .0
        .iter()
        .map(|[user, file_name, rating, comment]| FileComment {
            user: user.as_str(),
            file_name: file_name.as_str(),
            rating: rating.as_int().min(5) as u8,
            comment: comment.as_str(),
        })
        .collect()
}

impl PartFile {
    /// `CPartFile::getTimeRemaining`: seconds until done at the smoothed
    /// rate (`UpdateDownloadRates`: the shown rate when the daemon tells
    /// none); None when stalled.
    pub fn time_remaining(&self) -> Option<u64> {
        let kbps = self.speed_smoothed.unwrap_or(self.speed as f64 / 1024.0);
        // Whole bytes per second, as aMule divides by them.
        let bps = (kbps * 1024.0) as u64;
        (kbps >= 0.001 && bps > 0).then(|| self.size.saturating_sub(self.completed) / bps)
    }

    pub(crate) fn from_tag(t: &Tag) -> Self {
        PartFile {
            ecid: t.as_int() as u32,
            hash: t
                .child(EC_TAG_PARTFILE_HASH)
                .and_then(Tag::as_hash)
                .unwrap_or_default(),
            name: t.child_str(EC_TAG_PARTFILE_NAME),
            path: t.child_str(EC_TAG_KNOWNFILE_PATH),
            size: t.child_int(EC_TAG_PARTFILE_SIZE_FULL),
            transferred: t.child_int(EC_TAG_PARTFILE_SIZE_XFER),
            completed: t.child_int(EC_TAG_PARTFILE_SIZE_DONE),
            speed: t.child_int(EC_TAG_PARTFILE_SPEED),
            speed_smoothed: t.child(EC_TAG_PARTFILE_SPEED_SMOOTHED).map(Tag::as_double),
            status: t.child_int(EC_TAG_PARTFILE_STATUS),
            stopped: t.child_int(EC_TAG_PARTFILE_STOPPED) != 0,
            priority: t.child_int(EC_TAG_PARTFILE_PRIO),
            category: t.child_int(EC_TAG_PARTFILE_CAT),
            sources: t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT),
            sources_not_current: t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT_NOT_CURRENT),
            sources_xfer: t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT_XFER),
            sources_a4af: t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT_A4AF),
            a4af_auto: t.child_int(EC_TAG_PARTFILE_A4AFAUTO) != 0,
            a4af_ids: t
                .child(EC_TAG_PARTFILE_A4AF_SOURCES)
                .map_or_else(Vec::new, |a| {
                    a.children
                        .iter()
                        .filter(|c| c.name == EC_TAG_ECID)
                        .map(|c| c.as_int() as u32)
                        .collect()
                }),
            available_parts: t.child_int(EC_TAG_PARTFILE_AVAILABLE_PARTS),
            last_seen_complete: t.child_int(EC_TAG_PARTFILE_LAST_SEEN_COMP),
            last_received: t.child_int(EC_TAG_PARTFILE_LAST_RECV),
            ed2k_link: t.child_str(EC_TAG_PARTFILE_ED2K_LINK),
            comments: comments_of(t),
            kad_comment_searching: t.child_int(EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING) != 0,
            bars: None,
            lost_to_corruption: t.child_int(EC_TAG_PARTFILE_LOST_CORRUPTION),
            gained_by_compression: t.child_int(EC_TAG_PARTFILE_GAINED_COMPRESSION),
            saved_by_ich: t.child_int(EC_TAG_PARTFILE_SAVED_ICH),
            download_active: t.child_int(EC_TAG_PARTFILE_DOWNLOAD_ACTIVE),
            part_met_id: t.child_int(EC_TAG_PARTFILE_PARTMETID),
            file_name: t.child_str(EC_TAG_KNOWNFILE_FILENAME),
            source_names: Vec::new(),
            hashed_parts: t.child_int(EC_TAG_PARTFILE_HASHED_PART_COUNT),
        }
    }

    pub fn progress(&self) -> f32 {
        if self.size == 0 {
            0.0
        } else {
            (self.completed as f64 / self.size as f64).clamp(0.0, 1.0) as f32
        }
    }

    pub fn status_text(&self) -> &'static str {
        part_status_text(self.status, self.stopped, self.sources_xfer)
    }

    pub fn is_complete(&self) -> bool {
        self.status == PS_COMPLETE
    }
}

/// `kCodecMap` (`MediaCodecName.cpp`): codec ids (FFmpeg names, eMule
/// FOURCCs and audio format defines) to the label shown.
const CODEC_LABELS: &[(&str, &str)] = &[
    ("H264", "H.264"),
    ("X264", "H.264"),
    ("AVC1", "H.264"),
    ("HEVC", "H.265"),
    ("HVC1", "H.265"),
    ("HEV1", "H.265"),
    ("X265", "H.265"),
    ("AV1", "AV1"),
    ("AV01", "AV1"),
    ("VP8", "VP8"),
    ("VP80", "VP8"),
    ("VP9", "VP9"),
    ("VP90", "VP9"),
    ("MPEG4", "MPEG-4"),
    ("XVID", "MPEG-4"),
    ("DIVX", "MPEG-4"),
    ("DX50", "MPEG-4"),
    ("FMP4", "MPEG-4"),
    ("MP4V", "MPEG-4"),
    ("DIV3", "MS MPEG-4 v3"),
    ("DIV4", "MS MPEG-4 v3"),
    ("MP43", "MS MPEG-4 v3"),
    ("MSMPEG4V3", "MS MPEG-4 v3"),
    ("MP42", "MS MPEG-4 v2"),
    ("MSMPEG4V2", "MS MPEG-4 v2"),
    ("MPG4", "MS MPEG-4 v1"),
    ("MSMPEG4V1", "MS MPEG-4 v1"),
    ("MPEG1VIDEO", "MPEG-1"),
    ("MPEG2VIDEO", "MPEG-2"),
    ("H263", "H.263"),
    ("WMV1", "WMV 7"),
    ("WMV2", "WMV 8"),
    ("WMV3", "WMV 9"),
    ("WMVA", "VC-1"),
    ("WVC1", "VC-1"),
    ("VC1", "VC-1"),
    ("RV10", "RealVideo 1"),
    ("RV13", "RealVideo 1"),
    ("RV20", "RealVideo 2"),
    ("RV30", "RealVideo 3"),
    ("RV40", "RealVideo 4"),
    ("THEORA", "Theora"),
    ("FLV1", "Sorenson Spark"),
    ("MJPG", "Motion JPEG"),
    ("MJPEG", "Motion JPEG"),
    ("IV32", "Indeo 3"),
    ("INDEO3", "Indeo 3"),
    ("IV40", "Indeo 4"),
    ("INDEO4", "Indeo 4"),
    ("IV50", "Indeo 5"),
    ("INDEO5", "Indeo 5"),
    ("CVID", "Cinepak"),
    ("CINEPAK", "Cinepak"),
    ("CRAM", "MS Video 1"),
    ("MSVIDEO1", "MS Video 1"),
    ("VP6", "VP6"),
    ("VP6F", "VP6"),
    ("VP6A", "VP6"),
    ("SVQ1", "Sorenson Video 1"),
    ("SVQ3", "Sorenson Video 3"),
    ("TSCC", "TechSmith Screen Capture"),
    ("TSCC2", "TechSmith Screen Capture"),
    ("MP1", "MP1"),
    ("MP2", "MP2"),
    ("MP3", "MP3"),
    ("AAC", "AAC"),
    ("MPEG_ADTS_AAC", "AAC"),
    ("MPEG_RAW_AAC", "AAC"),
    ("RAAC", "AAC"),
    ("RACP", "AAC"),
    ("AAC_LATM", "AAC"),
    ("AC3", "AC-3"),
    ("DOLBY_AC3_SPDIF", "AC-3"),
    ("ESST_AC3", "AC-3"),
    ("DNET", "AC-3"),
    ("EAC3", "E-AC-3"),
    ("DTS", "DTS"),
    ("TRUEHD", "TrueHD"),
    ("FLAC", "FLAC"),
    ("ALAC", "ALAC"),
    ("OPUS", "Opus"),
    ("VORBIS", "Vorbis"),
    ("VORB", "Vorbis"),
    ("SPEEX", "Speex"),
    ("APE", "Monkey's Audio"),
    ("WAVPACK", "WavPack"),
    ("MUSEPACK7", "Musepack"),
    ("MUSEPACK8", "Musepack"),
    ("TTA", "TTA"),
    ("WMAV1", "WMA 1"),
    ("WMA1", "WMA 1"),
    ("MSAUDIO1", "WMA 1"),
    ("WMAV2", "WMA 2"),
    ("WMA2", "WMA 2"),
    ("WMAUDIO2", "WMA 2"),
    ("WMAPRO", "WMA Pro"),
    ("WMAUDIO3", "WMA Pro"),
    ("WMALOSSLESS", "WMA Lossless"),
    ("WMAUDIO_LOSSLESS", "WMA Lossless"),
    ("WMAVOICE", "WMA Voice"),
    ("WMAVOICE9", "WMA Voice"),
    ("WMAVOICE10", "WMA Voice"),
    ("COOK", "Cook"),
    ("SIPR", "Sipro"),
    ("RA14", "RealAudio 14.4"),
    ("RA_144", "RealAudio 14.4"),
    ("RA28", "RealAudio 28.8"),
    ("RA_288", "RealAudio 28.8"),
    ("AMR_NB", "AMR-NB"),
    ("AMR_WB", "AMR-WB"),
    ("GSM610", "GSM 6.10"),
    ("GSM_MS", "GSM 6.10"),
    ("GSM", "GSM 6.10"),
    ("PCM", "PCM"),
    ("IEEE_FLOAT", "PCM"),
    ("ALAW", "G.711"),
    ("MULAW", "G.711"),
    ("PCM_ALAW", "G.711"),
    ("PCM_MULAW", "G.711"),
    ("ADPCM", "ADPCM"),
    ("DVI_ADPCM", "ADPCM"),
];

/// `MediaCodecLabel`: the label for a codec id, matched without case; the
/// PCM and ADPCM variants by prefix; anything else as it came.
pub fn media_codec_label(raw: &str) -> String {
    let upper = raw.to_ascii_uppercase();
    if let Some((_, l)) = CODEC_LABELS.iter().find(|(id, _)| *id == upper) {
        return (*l).to_owned();
    }
    for (prefix, l) in [("PCM_", "PCM"), ("ADPCM_", "ADPCM")] {
        if upper.starts_with(prefix) {
            return l.to_owned();
        }
    }
    raw.to_owned()
}

fn flag_letters(flags: u64, letters: &[(u64, char)]) -> String {
    letters
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, c)| *c)
        .collect()
}

/// A shared file (`CEC_SharedFile_Tag`).
#[derive(Clone, Debug, Default)]
pub struct SharedFile {
    pub ecid: u32,
    pub hash: Hash,
    pub name: String,
    pub path: String,
    pub size: u64,
    pub transferred: u64,
    pub transferred_all: u64,
    pub requests: u64,
    pub requests_all: u64,
    pub accepts: u64,
    pub accepts_all: u64,
    pub priority: u64,
    pub complete_sources: u64,
    /// The range the complete sources are guessed to be in
    /// (`m_nCompleteSourcesCountLo`, `_Hi`).
    pub complete_sources_low: u64,
    pub complete_sources_high: u64,
    pub on_queue: u64,
    pub upload_speed: u64,
    /// The peers it is being sent to now (`GetTransferringClientCount`).
    pub uploading: u64,
    /// When it was last sent from and first shared (Unix seconds, 0 never).
    pub last_upload: u64,
    pub shared_since: u64,
    /// Its AICH master hash (base32), empty while not known.
    pub aich: String,
    /// The last Verify Local Data: when (0 never), and the parts found
    /// corrupt, as known.met keeps them (`FT_VERIFY_CORRUPTMD4` "p,p",
    /// `FT_VERIFY_CORRUPTAICH` "p:b.b;p:b").
    pub verify_date: u64,
    pub verify_corrupt_md4: String,
    pub verify_corrupt_aich: String,
    /// Its media metadata, once probed (`FT_MEDIA_*`): length in seconds,
    /// bitrate in kbps, codec id, artist, album, title.
    pub media_length: u64,
    pub media_bitrate: u64,
    pub media_codec: String,
    pub media_artist: String,
    pub media_album: String,
    pub media_title: String,
    pub ed2k_link: String,
    /// Our comment and rating of it (0 to 5), told to its downloaders and
    /// published on Kad.
    pub comment: String,
    pub rating: u8,
    /// Others' (the Kad notes found).
    pub others: Vec<FileComment>,
    pub kad_comment_searching: bool,
    /// Parts re-hashed so far while it is being hashed again
    /// (`GetHashingProgress`, the part + 1 last done; 0 while not).
    pub hashed_parts: u64,
    /// How many sources each part has, as the incremental update tells it
    /// (`CKnownFile_Encoder`: what uploads saw, or a download's sources);
    /// None while not told.
    pub availability: Option<Vec<u8>>,
}

impl SharedFile {
    /// The Complete Sources column (`CSharedFilesCtrl`): the range the
    /// count is guessed in, "< hi" when it may be none.
    pub fn complete_sources_text(&self) -> String {
        let (lo, hi) = (self.complete_sources_low, self.complete_sources_high);
        if lo == 0 {
            if hi > 0 {
                format!("< {hi}")
            } else {
                "0".into()
            }
        } else if lo == hi {
            lo.to_string()
        } else {
            format!("{lo} - {hi}")
        }
    }

    /// The last verification found a part corrupt
    /// (`CVerifyLocalDataResult::IsCorrupt`).
    pub fn verify_corrupt(&self) -> bool {
        !self.verify_corrupt_md4.is_empty() || !self.verify_corrupt_aich.is_empty()
    }

    /// What the last verification found corrupt, as aMule's log tells it:
    /// "parts 3, 7" and "AICH blocks 4: (1,2), 9: (0)"
    /// (`FormatCorruptedAICH`); empty when nothing was.
    pub fn verify_corrupt_text(&self) -> String {
        let mut out = Vec::new();
        if !self.verify_corrupt_md4.is_empty() {
            out.push(format!(
                "parts {}",
                self.verify_corrupt_md4
                    .split(',')
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.verify_corrupt_aich.is_empty() {
            let blocks: Vec<String> = self
                .verify_corrupt_aich
                .split(';')
                .filter(|p| !p.is_empty())
                .map(|p| match p.split_once(':') {
                    Some((part, b)) => format!("{part}: ({})", b.replace('.', ",")),
                    None => p.to_owned(),
                })
                .collect();
            out.push(format!("AICH blocks {}", blocks.join(", ")));
        }
        out.join("; ")
    }

    pub(crate) fn from_tag(t: &Tag) -> Self {
        SharedFile {
            ecid: t.as_int() as u32,
            hash: t
                .child(EC_TAG_PARTFILE_HASH)
                .and_then(Tag::as_hash)
                .unwrap_or_default(),
            name: t.child_str(EC_TAG_PARTFILE_NAME),
            path: t.child_str(EC_TAG_KNOWNFILE_PATH),
            size: t.child_int(EC_TAG_PARTFILE_SIZE_FULL),
            transferred: t.child_int(EC_TAG_KNOWNFILE_XFERRED),
            transferred_all: t.child_int(EC_TAG_KNOWNFILE_XFERRED_ALL),
            requests: t.child_int(EC_TAG_KNOWNFILE_REQ_COUNT),
            requests_all: t.child_int(EC_TAG_KNOWNFILE_REQ_COUNT_ALL),
            accepts: t.child_int(EC_TAG_KNOWNFILE_ACCEPT_COUNT),
            accepts_all: t.child_int(EC_TAG_KNOWNFILE_ACCEPT_COUNT_ALL),
            priority: t.child_int(EC_TAG_KNOWNFILE_PRIO),
            complete_sources: t.child_int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES),
            complete_sources_low: t.child_int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES_LOW),
            complete_sources_high: t.child_int(EC_TAG_KNOWNFILE_COMPLETE_SOURCES_HIGH),
            on_queue: t.child_int(EC_TAG_KNOWNFILE_ON_QUEUE),
            upload_speed: t.child_int(EC_TAG_KNOWNFILE_UPLOAD_SPEED),
            uploading: t.child_int(EC_TAG_KNOWNFILE_UPLOADING_COUNT),
            last_upload: t.child_int(EC_TAG_KNOWNFILE_LAST_UPLOAD),
            shared_since: t.child_int(EC_TAG_KNOWNFILE_SHARED_SINCE),
            aich: t.child_str(EC_TAG_KNOWNFILE_AICH_MASTERHASH),
            verify_date: t.child_int(EC_TAG_KNOWNFILE_VERIFY_DATE),
            verify_corrupt_md4: t.child_str(EC_TAG_KNOWNFILE_VERIFY_CORRUPT_MD4),
            verify_corrupt_aich: t.child_str(EC_TAG_KNOWNFILE_VERIFY_CORRUPT_AICH),
            media_length: t.child_int(EC_TAG_KNOWNFILE_MEDIA_LENGTH),
            media_bitrate: t.child_int(EC_TAG_KNOWNFILE_MEDIA_BITRATE),
            media_codec: t.child_str(EC_TAG_KNOWNFILE_MEDIA_CODEC),
            media_artist: t.child_str(EC_TAG_KNOWNFILE_MEDIA_ARTIST),
            media_album: t.child_str(EC_TAG_KNOWNFILE_MEDIA_ALBUM),
            media_title: t.child_str(EC_TAG_KNOWNFILE_MEDIA_TITLE),
            ed2k_link: t.child_str(EC_TAG_PARTFILE_ED2K_LINK),
            comment: t.child_str(EC_TAG_KNOWNFILE_COMMENT),
            rating: t.child_int(EC_TAG_KNOWNFILE_RATING).min(5) as u8,
            others: comments_of(t),
            kad_comment_searching: t.child_int(EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING) != 0,
            // A shared download tells it as a download does.
            hashed_parts: t
                .child(EC_TAG_KNOWNFILE_HASHED_PART_COUNT)
                .or_else(|| t.child(EC_TAG_PARTFILE_HASHED_PART_COUNT))
                .map_or(0, Tag::as_int),
            availability: None,
        }
    }
}

/// An ed2k server (`CEC_Server_Tag`, non-incremental form: the tag value is
/// the address).
#[derive(Clone, Debug, Default)]
pub struct Server {
    pub ip: [u8; 4],
    pub port: u16,
    pub name: String,
    pub description: String,
    pub version: String,
    pub users: u64,
    pub max_users: u64,
    pub files: u64,
    pub ping: u64,
    pub priority: u64,
    pub failed: u64,
    pub is_static: bool,
    /// Its host's country code (GeoIP on in the daemon), or empty.
    pub country: String,
    /// How many of a user's files it indexes at most, softly and hardly
    /// (`GetSoftFiles`, `GetHardFiles`; 0 untold).
    pub soft_files: u64,
    pub hard_files: u64,
    /// What it said it supports (`SRV_TCPFLG_*`, `SRV_UDPFLG_*`).
    pub tcp_flags: u64,
    pub udp_flags: u64,
}

impl Server {
    fn from_tag(t: &Tag) -> Self {
        let (ip, port) = t.as_ipv4().unwrap_or(([0; 4], 0));
        Server {
            ip,
            port,
            name: t.child_str(EC_TAG_SERVER_NAME),
            description: t.child_str(EC_TAG_SERVER_DESC),
            version: t.child_str(EC_TAG_SERVER_VERSION),
            users: t.child_int(EC_TAG_SERVER_USERS),
            max_users: t.child_int(EC_TAG_SERVER_USERS_MAX),
            files: t.child_int(EC_TAG_SERVER_FILES),
            ping: t.child_int(EC_TAG_SERVER_PING),
            priority: t.child_int(EC_TAG_SERVER_PRIO),
            failed: t.child_int(EC_TAG_SERVER_FAILED),
            is_static: t.child_int(EC_TAG_SERVER_STATIC) != 0,
            country: t.child_str(EC_TAG_SERVER_COUNTRY),
            soft_files: t.child_int(EC_TAG_SERVER_FILES_SOFT),
            hard_files: t.child_int(EC_TAG_SERVER_FILES_HARD),
            tcp_flags: t.child_int(EC_TAG_SERVER_TCP_FLAGS),
            udp_flags: t.child_int(EC_TAG_SERVER_UDP_FLAGS),
        }
    }

    /// The TCP Flags column (`CServerListCtrl`): a letter for each
    /// `SRV_TCPFLG_*` set.
    pub fn tcp_flags_text(&self) -> String {
        flag_letters(
            self.tcp_flags,
            &[
                (0x01, 'c'),
                (0x08, 'n'),
                (0x10, 'u'),
                (0x40, 'r'),
                (0x80, 't'),
                (0x100, 'l'),
                (0x400, 'o'),
            ],
        )
    }

    /// The UDP Flags column: a letter for each `SRV_UDPFLG_*` set.
    pub fn udp_flags_text(&self) -> String {
        flag_letters(
            self.udp_flags,
            &[
                (0x01, 'g'),
                (0x02, 'f'),
                (0x08, 'n'),
                (0x10, 'u'),
                (0x20, 'G'),
                (0x100, 'l'),
                (0x200, 'o'),
                (0x400, 'O'),
            ],
        )
    }

    pub fn address(&self) -> String {
        format!("{}:{}", ip_string(self.ip), self.port)
    }

    pub fn priority_text(&self) -> &'static str {
        // SRV_PR_* in Server.h: 0 normal, 1 high, 2 low.
        match self.priority {
            0 => "Normal",
            1 => "High",
            2 => "Low",
            _ => "?",
        }
    }
}

/// A search hit (`CEC_SearchFile_Tag`).
#[derive(Clone, Debug, Default)]
pub struct SearchResult {
    pub ecid: u32,
    pub hash: Hash,
    pub name: String,
    pub size: u64,
    pub sources: u64,
    pub complete_sources: u64,
    /// `CSearchFile::DownloadStatus`; see [`SearchResult::status_text`].
    pub status: u64,
    pub parent: Option<u32>,
    /// Its sources by network, when the daemon tells them
    /// (`EC_TAG_SEARCHFILE_ED2K_SOURCES`, `_KAD_SOURCES`).
    pub ed2k_sources: Option<u64>,
    pub kad_sources: Option<u64>,
    /// The folder a browsed peer keeps it in (`EC_TAG_SEARCHFILE_DIRECTORY`).
    pub directory: String,
    /// The peer it came from (`EC_TAG_SEARCHFILE_CLIENT_ID`, `_PORT`):
    /// its hybrid ID and port, set for a browse of a peer's files.
    pub client_id: u32,
    pub client_port: u16,
    /// How many children (other names of the same file) it has.
    pub child_count: u32,
    /// What others say of it: the sources' comments and the Kad notes
    /// found (`EC_TAG_PARTFILE_COMMENTS`, `GetRatingAndComments`).
    pub comments: Vec<FileComment>,
    /// Its media metadata, as the server or Kad told it (`FT_MEDIA_*`).
    pub media_length: u64,
    pub media_bitrate: u64,
    pub media_codec: String,
    pub media_artist: String,
    pub media_album: String,
    pub media_title: String,
    /// The rating its sources give it, 0 (none) to 5
    /// (`EC_TAG_KNOWNFILE_RATING`, `UserRating`).
    pub rating: u8,
}

/// Each result's count of children (its other names).
pub fn count_children(results: &mut [SearchResult]) {
    let mut n: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    for p in results.iter().filter_map(|r| r.parent) {
        *n.entry(p).or_default() += 1;
    }
    for r in results.iter_mut() {
        r.child_count = n.get(&r.ecid).copied().unwrap_or(0);
    }
}

/// Every search's results as amulegui keeps them from its union poll
/// (`EC_OP_SEARCH_RESULTS` at `EC_DETAIL_INC_UPDATE`, multi-search): each
/// result's tag as last merged (a poll tells only what changed), and the
/// search it belongs to.
#[derive(Debug, Default)]
pub struct SearchUnion {
    tags: std::collections::BTreeMap<u32, (u32, Tag)>,
}

impl SearchUnion {
    /// One poll's answer, merged. `partial`: the daemon echoed
    /// `EC_TAG_CAN_PARTIAL_SEARCH`, so a result missing from the answer is
    /// unchanged and a removed one is named; otherwise a missing one is
    /// gone.
    pub fn merge(&mut self, reply: &Packet, partial: bool) {
        let mut seen = std::collections::HashSet::new();
        for t in &reply.tags {
            match t.name {
                EC_TAG_SEARCHFILE => {
                    let ecid = t.as_int() as u32;
                    seen.insert(ecid);
                    // 0 is "not told" (aMule omits it, but be safe).
                    let sid = t
                        .child(EC_TAG_SEARCH_ID)
                        .map(|c| c.as_int() as u32)
                        .filter(|&s| s != 0);
                    match self.tags.get_mut(&ecid) {
                        Some((id, held)) => {
                            if let Some(sid) = sid {
                                *id = sid;
                            }
                            for c in t.children.iter().filter(|c| c.name != EC_TAG_SEARCH_ID) {
                                match held.children.iter_mut().find(|h| h.name == c.name) {
                                    Some(h) => *h = c.clone(),
                                    None => held.children.push(c.clone()),
                                }
                            }
                        }
                        // A result is first told with its search's ID.
                        None => {
                            if let Some(sid) = sid {
                                self.tags.insert(ecid, (sid, t.clone()));
                            }
                        }
                    }
                }
                EC_TAG_FILE_REMOVED if partial => {
                    self.tags.remove(&(t.as_int() as u32));
                }
                _ => {}
            }
        }
        if !partial {
            self.tags.retain(|ecid, _| seen.contains(ecid));
        }
    }

    /// The results of the search by this ID, children counted.
    pub fn results(&self, search: u32) -> Vec<SearchResult> {
        let mut v: Vec<SearchResult> = self
            .tags
            .values()
            .filter(|(id, _)| *id == search)
            .map(|(_, t)| SearchResult::from_tag(t))
            .collect();
        count_children(&mut v);
        v
    }

    /// How many results are held in all.
    pub fn len(&self) -> usize {
        self.tags.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }
}

impl SearchResult {
    /// The peer it came from: its address for a HighID (the ID being the
    /// IPv4 address, first octet lowest), "LowID n" for a LowID; None when
    /// not told.
    pub fn from_peer(&self) -> Option<String> {
        if self.client_id == 0 {
            return None;
        }
        Some(if self.client_id < 0x0100_0000 {
            format!("LowID {}", self.client_id)
        } else {
            let ip = std::net::Ipv4Addr::from(self.client_id.to_le_bytes());
            format!("{ip}:{}", self.client_port)
        })
    }

    fn from_tag(t: &Tag) -> Self {
        SearchResult {
            ecid: t.as_int() as u32,
            hash: t
                .child(EC_TAG_PARTFILE_HASH)
                .and_then(Tag::as_hash)
                .unwrap_or_default(),
            name: t.child_str(EC_TAG_PARTFILE_NAME),
            size: t.child_int(EC_TAG_PARTFILE_SIZE_FULL),
            sources: t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT),
            complete_sources: t.child_int(EC_TAG_PARTFILE_SOURCE_COUNT_XFER),
            status: t.child_int(EC_TAG_PARTFILE_STATUS),
            parent: t.child(EC_TAG_SEARCH_PARENT).map(|p| p.as_int() as u32),
            ed2k_sources: t.child(EC_TAG_SEARCHFILE_ED2K_SOURCES).map(Tag::as_int),
            kad_sources: t.child(EC_TAG_SEARCHFILE_KAD_SOURCES).map(Tag::as_int),
            directory: t.child_str(EC_TAG_SEARCHFILE_DIRECTORY),
            client_id: t.child_int(EC_TAG_SEARCHFILE_CLIENT_ID) as u32,
            client_port: t.child_int(EC_TAG_SEARCHFILE_CLIENT_PORT) as u16,
            child_count: 0,
            comments: comments_of(t),
            media_length: t.child_int(EC_TAG_KNOWNFILE_MEDIA_LENGTH),
            media_bitrate: t.child_int(EC_TAG_KNOWNFILE_MEDIA_BITRATE),
            media_codec: t.child_str(EC_TAG_KNOWNFILE_MEDIA_CODEC),
            media_artist: t.child_str(EC_TAG_KNOWNFILE_MEDIA_ARTIST),
            media_album: t.child_str(EC_TAG_KNOWNFILE_MEDIA_ALBUM),
            media_title: t.child_str(EC_TAG_KNOWNFILE_MEDIA_TITLE),
            rating: t.child_int(EC_TAG_KNOWNFILE_RATING).min(5) as u8,
        }
    }

    /// The networks told, as `CSearchSourceCount` keeps them: None when
    /// the daemon told neither.
    fn networks(&self) -> Option<(u64, u64)> {
        (self.ed2k_sources.is_some() || self.kad_sources.is_some()).then(|| {
            (
                self.ed2k_sources.unwrap_or(0),
                self.kad_sources.unwrap_or(0),
            )
        })
    }

    /// `FormatSearchSources`: "E:n K:m" by network, or the total.
    pub fn sources_text(&self) -> String {
        let mut parts = Vec::new();
        if let Some((e, k)) = self.networks() {
            if e > 0 {
                parts.push(format!("E:{e}"));
            }
            if k > 0 {
                parts.push(format!("K:{k}"));
            }
        }
        if parts.is_empty() {
            self.sources.to_string()
        } else {
            parts.join(" ")
        }
    }

    /// `FormatSearchSourcesTooltip`.
    pub fn sources_tooltip(&self) -> String {
        let mut t = format!("Estimated availability: {}", self.sources);
        match self.networks() {
            Some((e, k)) => {
                if e > 0 {
                    t += &format!("\neD2k sources: {e}");
                }
                if k > 0 {
                    t += &format!("\nKad sources: {k}");
                }
                if e > 0 && k > 0 {
                    t += "\nNetwork counts may overlap; they are not added together.";
                }
            }
            None => t += "\nNetwork breakdown unavailable.",
        }
        t + &format!("\nComplete sources: {}", self.complete_sources)
    }

    pub fn status_text(&self) -> &'static str {
        // CSearchFile::DownloadStatus in SearchFile.h.
        match self.status {
            1 => "Known / shared",
            2 => "Downloading",
            3 => "Canceled",
            4 => "Downloading (was canceled)",
            _ => "",
        }
    }
}

/// `EC_SEARCH_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchKind {
    Local,
    Global,
    Kad,
    All,
}

impl SearchKind {
    /// `HasKadComponent`: Kad is asked, so "More" can widen it.
    pub fn has_kad(self) -> bool {
        matches!(self, SearchKind::Kad | SearchKind::All)
    }

    pub const ALL: [SearchKind; 4] = [
        SearchKind::Local,
        SearchKind::Global,
        SearchKind::Kad,
        SearchKind::All,
    ];

    /// The kind a search's `EC_TAG_SEARCH_LIFECYCLE_KIND` names; None for
    /// a browse or a kind not known.
    pub fn from_code(code: u8) -> Option<SearchKind> {
        SearchKind::ALL.into_iter().find(|k| k.code() == code)
    }

    /// Its `EC_SEARCH_*` code.
    pub fn code(self) -> u8 {
        match self {
            SearchKind::Local => EC_SEARCH_LOCAL,
            SearchKind::Global => EC_SEARCH_GLOBAL,
            SearchKind::Kad => EC_SEARCH_KAD,
            SearchKind::All => EC_SEARCH_ALL,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SearchKind::Local => "Local (server)",
            SearchKind::Global => "Global (servers)",
            SearchKind::Kad => "Kad",
            SearchKind::All => "eD2k + Kad",
        }
    }
}

/// Parameters for [`Client::search_start`] (see `CEC_Search_Tag`).
#[derive(Clone, Debug, Default)]
pub struct SearchParams {
    pub text: String,
    /// "" for any, or an `ED2KFTSTR_*` value: Audio, Video, Image, Doc, Pro, Arc, Iso.
    pub file_type: String,
    pub extension: String,
    pub min_size: u64,
    pub max_size: u64,
    pub availability: u32,
    /// The media filters (`CSearchMetadataPanel`), sent only to a daemon
    /// that echoed `EC_TAG_CAN_SEARCH_METADATA`: the least length in
    /// seconds and bitrate in kbps, and words the codec, title, album and
    /// artist must hold.
    pub min_length: u64,
    pub min_bitrate: u64,
    pub codec: String,
    pub title: String,
    pub album: String,
    pub artist: String,
}

/// `SEARCH_MAX_MIN_DURATION_SECONDS`, `SEARCH_MAX_MIN_BITRATE_KBPS`: the
/// most a media filter may ask; the daemon refuses more.
pub const SEARCH_MAX_MIN_LENGTH: u64 = 86_400;
pub const SEARCH_MAX_MIN_BITRATE: u64 = 1_000_000;

impl SearchParams {
    /// Any media filter set (`SearchFormHasMediaFilters`).
    pub fn has_media_filters(&self) -> bool {
        self.min_length > 0
            || self.min_bitrate > 0
            || [&self.codec, &self.title, &self.album, &self.artist]
                .iter()
                .any(|s| !s.trim().is_empty())
    }
}

pub const FILE_TYPES: [(&str, &str); 8] = [
    ("Any", ""),
    ("Archive", "Arc"),
    ("Audio", "Audio"),
    ("CD image", "Iso"),
    ("Document", "Doc"),
    ("Image", "Image"),
    ("Program", "Pro"),
    ("Video", "Video"),
];

/// `EC_OP_SEARCH_PROGRESS` for the single (legacy) search.
/// A search the daemon keeps (multi-search): a query, or a browse of one
/// peer's files (`browse_peer` its ECID, `kind` 4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchTab {
    pub id: u32,
    /// The query, or the browsed peer's name.
    pub name: String,
    /// `SearchType`: 0 local, 1 global, 2 Kad, 4 browse, 5 all.
    pub kind: u8,
    pub running: bool,
    pub result_count: u64,
    pub browse_peer: u32,
    /// Whether its eD2k part and its Kad part still run
    /// (`EC_TAG_SEARCH_ED2K_ACTIVE`, `_KAD_ACTIVE`); None when the daemon
    /// does not tell.
    pub ed2k_active: Option<bool>,
    pub kad_active: Option<bool>,
}

impl SearchTab {
    /// `HasKadComponent`: a Kad search, or one of every network.
    pub fn has_kad(&self) -> bool {
        self.kind == EC_SEARCH_KAD || self.kind == EC_SEARCH_ALL
    }

    /// A browse of a peer's files ("View Files").
    pub fn is_browse(&self) -> bool {
        self.kind == 4
    }
}

#[derive(Clone, Debug, Default)]
pub struct SearchProgress {
    pub percent: Option<u8>,
    pub result_count: u64,
    pub finished: bool,
    /// The search this is about, as the daemon echoes it.
    pub id: Option<u32>,
    /// The daemon no longer holds the search asked about (closed by
    /// another client, or evicted): `EC_TAG_SEARCH_EXPIRED`.
    pub expired: bool,
    /// Its eD2k and Kad parts still running, when the daemon tells.
    pub ed2k_active: Option<bool>,
    pub kad_active: Option<bool>,
    /// A browse's state (`EBrowseStatus`), for a browse of a peer's files.
    pub browse: Option<BrowseStatus>,
}

/// `EBrowseStatus`, as `EC_TAG_SEARCH_BROWSE_STATUS` carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowseStatus {
    None,
    InProgress,
    Finished,
    Failed,
}

impl BrowseStatus {
    pub fn from_wire(v: u64) -> BrowseStatus {
        match v {
            1 => BrowseStatus::InProgress,
            2 => BrowseStatus::Finished,
            3 => BrowseStatus::Failed,
            _ => BrowseStatus::None,
        }
    }

    /// How the browse tab's marker reads.
    pub fn text(self) -> &'static str {
        match self {
            BrowseStatus::None => "",
            BrowseStatus::InProgress => "browsing",
            BrowseStatus::Finished => "finished",
            BrowseStatus::Failed => "failed",
        }
    }
}

impl SearchProgress {
    /// `EC_OP_SEARCH_PROGRESS`'s reply for one search.
    pub fn from_packet(reply: &Packet) -> SearchProgress {
        let state = reply.tag(EC_TAG_SEARCH_LIFECYCLE_STATE).map(Tag::as_int);
        let flag = |name| reply.tag(name).map(|t| t.as_int() != 0);
        SearchProgress {
            percent: reply
                .tag(EC_TAG_SEARCH_LIFECYCLE_PERCENT)
                .map(|t| t.as_int().min(100) as u8),
            result_count: reply.tag(EC_TAG_SEARCH_RESULT_COUNT).map_or(0, Tag::as_int),
            // SearchLifecycleState: 0 idle, 1 running, 2 finished. An
            // expired search is over too.
            finished: state.is_some_and(|s| s != 1) || reply.tag(EC_TAG_SEARCH_EXPIRED).is_some(),
            id: reply.tag(EC_TAG_SEARCH_ID).map(|t| t.as_int() as u32),
            expired: reply.tag(EC_TAG_SEARCH_EXPIRED).is_some(),
            ed2k_active: flag(EC_TAG_SEARCH_ED2K_ACTIVE),
            kad_active: flag(EC_TAG_SEARCH_KAD_ACTIVE),
            browse: reply
                .tag(EC_TAG_SEARCH_BROWSE_STATUS)
                .map(|t| BrowseStatus::from_wire(t.as_int())),
        }
    }

    /// Which networks it still asks, as the progress bar says it: None
    /// when the daemon does not tell, or neither runs.
    pub fn networks_text(&self) -> Option<&'static str> {
        match (self.ed2k_active?, self.kad_active?) {
            (true, true) => Some("eD2k and Kad"),
            (true, false) => Some("eD2k"),
            (false, true) => Some("Kad"),
            (false, false) => None,
        }
    }
}

/// The `EC_OP_FAILED` text, or `Ok` for anything else.
fn check(reply: Packet) -> Result<Packet, Error> {
    if reply.opcode == EC_OP_FAILED {
        Err(Error::Failed(
            reply.message().unwrap_or_else(|| "request failed".into()),
        ))
    } else {
        Ok(reply)
    }
}

/// A server list update's reply: started, already running (the refusal
/// marked `EC_TAG_SERVER_UPDATE_BUSY`), or refused.
fn server_update_outcome(reply: Packet) -> Result<bool, Error> {
    if reply.opcode == EC_OP_FAILED
        && reply
            .tag(EC_TAG_SERVER_UPDATE_BUSY)
            .is_some_and(|t| t.as_int() != 0)
    {
        return Ok(false);
    }
    check(reply).map(|_| true)
}

/// Address a download by hash, guarded by its ECID so a stale selection
/// cannot hit a replacement file (see Get_EC_Response_PartFile_Cmd).
fn partfile_target(hash: Hash, ecid: u32) -> Tag {
    Tag::hash(EC_TAG_PARTFILE, hash).with(Tag::int(EC_TAG_ECID, u64::from(ecid)))
}

/// The C++ `EC_OP_PARTFILE_*` commands that need only a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartFileCmd {
    Pause,
    Resume,
    Stop,
    Cancel,
    /// Every source asked for another file (A4AF) swapped to this one
    /// now; to the others; swapped automatically from now on, or not.
    SwapA4afHere,
    SwapA4afOthers,
    SwapA4afAuto,
    /// The automatic swap set on or off (`EC_OP_PARTFILE_SET_A4AF_AUTO`),
    /// not flipped: every file selected ends the same, and a request sent
    /// twice does not undo itself.
    SetA4afAuto(bool),
}

impl Client {
    pub fn stats(&mut self) -> Result<Stats, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_STAT_REQ).with_detail(EC_DETAIL_FULL))?)?;
        Ok(Stats::from_packet(&reply))
    }

    /// `EC_OP_SHUTDOWN`: the daemon exits (amulecmd's `shutdown`); the
    /// connection goes with it. Refused once it is already shutting down.
    pub fn shutdown(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_SHUTDOWN))?).map(drop)
    }

    /// `MakeKadBuddyTag`'s counters (`EC_TAG_KAD_BUDDY` in a statistics
    /// request, at `EC_DETAIL_CMD`); None when the daemon does not tell
    /// them.
    pub fn kad_buddy_counters(&mut self) -> Result<Option<Vec<BuddyCounter>>, Error> {
        let req = Packet::new(EC_OP_STAT_REQ)
            .with_detail(EC_DETAIL_CMD)
            .with(Tag::empty(EC_TAG_KAD_BUDDY));
        let reply = check(self.request(&req)?)?;
        Ok(reply.tag(EC_TAG_KAD_BUDDY).map(buddy_counters))
    }

    /// The routing table's contacts over the ID space, as amulegui asks
    /// for them (`EC_TAG_STATS_KAD_DISTRIBUTION` in a statistics request,
    /// here at `EC_DETAIL_CMD` so no log lines are taken). None when the
    /// daemon does not tell it (`ContactDistributionState::Unsupported`);
    /// an error when it cannot be read (`Invalid`).
    pub fn kad_distribution(&mut self) -> Result<Option<KadDistribution>, Error> {
        let req = Packet::new(EC_OP_STAT_REQ)
            .with_detail(EC_DETAIL_CMD)
            .with(Tag::empty(EC_TAG_STATS_KAD_DISTRIBUTION));
        let reply = check(self.request(&req)?)?;
        match reply.tag(EC_TAG_STATS_KAD_DISTRIBUTION) {
            None => Ok(None),
            Some(t) => KadDistribution::decode(&t.data).map(Some).ok_or_else(|| {
                Error::Failed("The Kad contact distribution could not be read".into())
            }),
        }
    }

    /// One source, by ECID, asked for this download from now on
    /// (`EC_OP_CLIENT_SWAP_TO_ANOTHER_FILE`, "Swap to this file"); the
    /// daemon says why when it cannot.
    pub fn swap_client_to(&mut self, ecid: u32, file: Hash) -> Result<(), Error> {
        let p = Packet::new(EC_OP_CLIENT_SWAP_TO_ANOTHER_FILE)
            .with(Tag::int(EC_TAG_CLIENT, ecid.into()))
            .with(Tag::hash(EC_TAG_PARTFILE, file));
        check(self.request(&p)?).map(drop)
    }

    /// One client, by ECID, banned for uploads (`EC_OP_CLIENT_BAN`) or its
    /// ban lifted (`EC_OP_CLIENT_UNBAN`), for a daemon that echoed
    /// `EC_TAG_CAN_CLIENT_BAN` at login; the daemon says why when it
    /// cannot (the client is gone).
    pub fn ban_client(&mut self, ecid: u32, ban: bool) -> Result<(), Error> {
        let op = if ban {
            EC_OP_CLIENT_BAN
        } else {
            EC_OP_CLIENT_UNBAN
        };
        check(self.request(&Packet::new(op).with(Tag::int(EC_TAG_CLIENT, ecid.into())))?).map(drop)
    }

    /// The Kad lookups running and ended lately (`EC_OP_GET_KAD_LOOKUPS`),
    /// for a daemon that echoed `EC_TAG_CAN_KAD_LOOKUPS` at login.
    pub fn kad_lookups(&mut self) -> Result<Vec<crate::lookups::Lookup>, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_GET_KAD_LOOKUPS))?)?;
        crate::lookups::from_packet(&reply)
            .ok_or_else(|| Error::Failed("Unexpected reply to the Kad lookups request".into()))
    }

    /// The chat sessions, each with its messages newer than `cursor`
    /// (`EC_OP_GET_CHAT_SESSIONS`), for a daemon that echoed
    /// `EC_TAG_CAN_CHAT_SESSIONS` at login. Ask next with the
    /// `last_msg_id` it gives.
    pub fn chat_sessions(&mut self, cursor: u32) -> Result<crate::chat::ChatSessions, Error> {
        self.chat_sessions_knowing(cursor, &[])
    }

    /// The same, naming the captchas whose images the client already has,
    /// so the daemon does not send them again.
    pub fn chat_sessions_knowing(
        &mut self,
        cursor: u32,
        captchas: &[u32],
    ) -> Result<crate::chat::ChatSessions, Error> {
        let mut p =
            Packet::new(EC_OP_GET_CHAT_SESSIONS).with(Tag::int(EC_TAG_CHAT_MSG_ID, cursor.into()));
        for &id in captchas {
            p = p.with(Tag::int(EC_TAG_CHAT_CAPTCHA_ID, id.into()));
        }
        Ok(crate::chat::ChatSessions::from_packet(&check(
            self.request(&p)?,
        )?))
    }

    /// One session's messages newer than `cursor` (`EC_OP_GET_CHAT_MESSAGES`).
    pub fn chat_messages(
        &mut self,
        target: crate::chat::ChatTarget,
        cursor: u32,
    ) -> Result<crate::chat::ChatSession, Error> {
        let p = target.add_to(
            Packet::new(EC_OP_GET_CHAT_MESSAGES).with(Tag::int(EC_TAG_CHAT_MSG_ID, cursor.into())),
        );
        let reply = check(self.request(&p)?)?;
        crate::chat::ChatSessions::from_packet(&reply)
            .sessions
            .pop()
            .ok_or_else(|| Error::Failed("Unexpected reply to the chat messages request".into()))
    }

    /// Say `text` to a peer (`EC_OP_CHAT_SEND`): sent, or waiting for it to
    /// answer the connection the daemon opened. The session's route.
    pub fn chat_send(&mut self, target: crate::chat::ChatTarget, text: &str) -> Result<u64, Error> {
        let p = target.add_to(Packet::new(EC_OP_CHAT_SEND).with(Tag::string(EC_TAG_CHAT, text)));
        let reply = check(self.request(&p)?)?;
        Ok(reply.tag(EC_TAG_CHAT_CLIENT_ID).map_or(0, Tag::as_int))
    }

    /// The answer to the captcha `id` a peer sent (`EC_OP_CHAT_SEND` with
    /// `EC_TAG_CHAT_CAPTCHA_ID`): refused once it is no longer pending.
    pub fn chat_answer_captcha(
        &mut self,
        target: crate::chat::ChatTarget,
        id: u32,
        text: &str,
    ) -> Result<(), Error> {
        let p = target.add_to(
            Packet::new(EC_OP_CHAT_SEND)
                .with(Tag::string(EC_TAG_CHAT, text))
                .with(Tag::int(EC_TAG_CHAT_CAPTCHA_ID, id.into())),
        );
        check(self.request(&p)?).map(drop)
    }

    /// Forget a chat session (`EC_OP_CHAT_CLOSE_SESSION`).
    pub fn chat_close(&mut self, target: crate::chat::ChatTarget) -> Result<(), Error> {
        check(self.request(&target.add_to(Packet::new(EC_OP_CHAT_CLOSE_SESSION)))?).map(drop)
    }

    /// Ask the daemon to look for a newer release now
    /// (`EC_OP_VERSION_CHECK`); the outcome comes with the statistics.
    pub fn version_check(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_VERSION_CHECK))?).map(drop)
    }

    /// Every peer the credit store knows (`EC_OP_GET_CLIENT_HISTORY`), for
    /// a daemon that echoed `EC_TAG_CAN_CLIENT_HISTORY` at login.
    pub fn client_history(&mut self) -> Result<Vec<KnownClient>, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_GET_CLIENT_HISTORY))?)?;
        Ok(reply
            .tags
            .iter()
            .filter(|t| t.name == EC_TAG_CLIENT)
            .map(KnownClient::from_tag)
            .collect())
    }

    /// The graph history newer than `last` (0: all the daemon has), up to
    /// `width` points `scale` seconds apart, as `CStatGraphRem::DoRequery`
    /// asks; `None` when there is nothing new ("No points for graph.").
    pub fn stats_graphs(
        &mut self,
        last: f64,
        scale: u16,
        width: u16,
    ) -> Result<Option<Graphs>, Error> {
        let p = Packet::new(EC_OP_GET_STATSGRAPHS)
            .with_detail(EC_DETAIL_FULL)
            .with(Tag::double(EC_TAG_STATSGRAPH_LAST, last))
            .with(Tag::int(EC_TAG_STATSGRAPH_SCALE, scale.into()))
            .with(Tag::int(EC_TAG_STATSGRAPH_WIDTH, width.into()));
        Ok(Graphs::from_packet(&self.request(&p)?, scale))
    }

    pub fn download_queue(&mut self) -> Result<Vec<PartFile>, Error> {
        let reply =
            check(self.request(&Packet::new(EC_OP_GET_DLOAD_QUEUE).with_detail(EC_DETAIL_FULL))?)?;
        Ok(reply
            .tags_named(EC_TAG_PARTFILE)
            .map(PartFile::from_tag)
            .collect())
    }

    pub fn shared_files(&mut self) -> Result<Vec<SharedFile>, Error> {
        let reply =
            check(self.request(&Packet::new(EC_OP_GET_SHARED_FILES).with_detail(EC_DETAIL_FULL))?)?;
        Ok(reply
            .tags_named(EC_TAG_KNOWNFILE)
            .map(SharedFile::from_tag)
            .collect())
    }

    pub fn servers(&mut self) -> Result<Vec<Server>, Error> {
        let reply =
            check(self.request(&Packet::new(EC_OP_GET_SERVER_LIST).with_detail(EC_DETAIL_FULL))?)?;
        Ok(reply
            .tags_named(EC_TAG_SERVER)
            .map(Server::from_tag)
            .collect())
    }

    /// The whole daemon log (`EC_OP_GET_LOG`), one string.
    pub fn log(&mut self) -> Result<String, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_GET_LOG))?)?;
        Ok(reply.message().unwrap_or_default())
    }

    /// A line written into the daemon's log (`EC_OP_ADDLOGLINE`), or its
    /// debug log (`EC_OP_ADDDEBUGLOGLINE`, under General); `important`
    /// (`EC_TAG_LOG_TO_STATUS`) makes it one aMule also shows on its
    /// status line (`AddLogLineC`).
    pub fn add_log_line(&mut self, text: &str, debug: bool, important: bool) -> Result<(), Error> {
        let op = if debug {
            EC_OP_ADDDEBUGLOGLINE
        } else {
            EC_OP_ADDLOGLINE
        };
        let mut p = Packet::new(op);
        if important {
            p = p.with(Tag::empty(EC_TAG_LOG_TO_STATUS));
        }
        check(self.request(&p.with(Tag::string(EC_TAG_STRING, text)))?).map(drop)
    }

    /// The debug log (`EC_OP_GET_DEBUGLOG`): in aMule, the same log, with
    /// the debug lines verbose logging lets in.
    pub fn debug_log(&mut self) -> Result<String, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_GET_DEBUGLOG))?)?;
        if reply.opcode != EC_OP_DEBUGLOG {
            return Err(Error::Failed(format!(
                "Unexpected reply to the debug log request: {:#x}",
                reply.opcode
            )));
        }
        Ok(reply.message().unwrap_or_default())
    }

    /// The debug log cleared (`EC_OP_RESET_DEBUGLOG`).
    pub fn reset_debug_log(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_RESET_DEBUGLOG))?).map(drop)
    }

    /// [`add_links`](Self::add_links) into a category (`CDownQueueRem::AddLink`
    /// with one: `EC_TAG_PARTFILE_CAT` inside each link's tag).
    pub fn add_links_in(&mut self, links: &[String], category: u32) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_ADD_LINK);
        for l in links {
            let mut t = Tag::string(EC_TAG_STRING, l.trim());
            if category != 0 {
                t = t.with(Tag::int(EC_TAG_PARTFILE_CAT, category.into()));
            }
            p = p.with(t);
        }
        check(self.request(&p)?).map(drop)
    }

    pub fn add_links(&mut self, links: &[String]) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_ADD_LINK);
        for l in links {
            p = p.with(Tag::string(EC_TAG_STRING, l.trim()));
        }
        check(self.request(&p)?).map(drop)
    }

    pub fn partfile_cmd(&mut self, cmd: PartFileCmd, files: &[(Hash, u32)]) -> Result<(), Error> {
        let op = match cmd {
            PartFileCmd::Pause => EC_OP_PARTFILE_PAUSE,
            PartFileCmd::Resume => EC_OP_PARTFILE_RESUME,
            PartFileCmd::Stop => EC_OP_PARTFILE_STOP,
            PartFileCmd::Cancel => EC_OP_PARTFILE_DELETE,
            PartFileCmd::SwapA4afHere => EC_OP_PARTFILE_SWAP_A4AF_THIS,
            PartFileCmd::SwapA4afOthers => EC_OP_PARTFILE_SWAP_A4AF_OTHERS,
            // Flips it, as amulegui's checked menu item does.
            PartFileCmd::SwapA4afAuto => EC_OP_PARTFILE_SWAP_A4AF_THIS_AUTO,
            PartFileCmd::SetA4afAuto(_) => EC_OP_PARTFILE_SET_A4AF_AUTO,
        };
        let mut p = Packet::new(op);
        for &(h, id) in files {
            p = p.with(match cmd {
                // The value is the target's first child, as both daemons
                // read it; the ECID guard after it.
                PartFileCmd::SetA4afAuto(on) => Tag::hash(EC_TAG_PARTFILE, h)
                    .with(Tag::int(EC_TAG_PARTFILE_A4AFAUTO, u64::from(on)))
                    .with(Tag::int(EC_TAG_ECID, u64::from(id))),
                _ => partfile_target(h, id),
            });
        }
        check(self.request(&p)?).map(drop)
    }

    /// `prio` is `PR_LOW`, `PR_NORMAL`, `PR_HIGH` or `PR_AUTO`. The daemon
    /// reads the value as the target's first child.
    pub fn set_download_priority(&mut self, files: &[(Hash, u32)], prio: u8) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_PARTFILE_PRIO_SET);
        for &(h, _) in files {
            p = p.with(
                Tag::hash(EC_TAG_PARTFILE, h).with(Tag::int(EC_TAG_PARTFILE_PRIO, u64::from(prio))),
            );
        }
        check(self.request(&p)?).map(drop)
    }

    pub fn clear_completed(&mut self, ecids: &[u32]) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_CLEAR_COMPLETED);
        for &id in ecids {
            p = p.with(Tag::int(EC_TAG_ECID, u64::from(id)));
        }
        check(self.request(&p)?).map(drop)
    }

    /// Upload priority for shared files (same values as downloads).
    pub fn set_shared_priority(&mut self, files: &[Hash], prio: u8) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_SHARED_SET_PRIO);
        for &h in files {
            p = p.with(
                Tag::hash(EC_TAG_PARTFILE, h).with(Tag::int(EC_TAG_PARTFILE_PRIO, u64::from(prio))),
            );
        }
        check(self.request(&p)?).map(drop)
    }

    pub fn shared_reload(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_SHAREDFILES_RELOAD))?).map(drop)
    }

    /// Connect to one server, or to any when `server` is `None`.
    pub fn server_connect(&mut self, server: Option<([u8; 4], u16)>) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_SERVER_CONNECT);
        if let Some((ip, port)) = server {
            p = p.with(Tag::ipv4(EC_TAG_SERVER, ip, port));
        }
        check(self.request(&p)?).map(drop)
    }

    pub fn server_disconnect(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_SERVER_DISCONNECT))?).map(drop)
    }

    pub fn server_remove(&mut self, ip: [u8; 4], port: u16) -> Result<(), Error> {
        check(
            self.request(&Packet::new(EC_OP_SERVER_REMOVE).with(Tag::ipv4(
                EC_TAG_SERVER,
                ip,
                port,
            )))?,
        )
        .map(drop)
    }

    /// `address` is "host:port".
    pub fn server_add(&mut self, address: &str, name: &str) -> Result<(), Error> {
        let p = Packet::new(EC_OP_SERVER_ADD)
            .with(Tag::string(EC_TAG_SERVER_ADDRESS, address))
            .with(Tag::string(EC_TAG_SERVER_NAME, name));
        check(self.request(&p)?).map(drop)
    }

    /// Connect every enabled network (`EC_OP_CONNECT`).
    pub fn connect_all(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_CONNECT))?).map(drop)
    }

    pub fn disconnect_all(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_DISCONNECT))?).map(drop)
    }

    pub fn kad_start(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_KAD_START))?).map(drop)
    }

    pub fn kad_stop(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_KAD_STOP))?).map(drop)
    }

    /// Start a search, replacing the previous one. Returns the daemon's note.
    pub fn search_start(
        &mut self,
        kind: SearchKind,
        params: &SearchParams,
    ) -> Result<String, Error> {
        let mut t = Tag::int(EC_TAG_SEARCH_TYPE, u64::from(kind.code()))
            .with(Tag::string(EC_TAG_SEARCH_NAME, params.text.trim()))
            .with(Tag::string(EC_TAG_SEARCH_FILE_TYPE, &params.file_type));
        if !params.extension.is_empty() {
            t = t.with(Tag::string(EC_TAG_SEARCH_EXTENSION, &params.extension));
        }
        if params.availability != 0 {
            t = t.with(Tag::int(
                EC_TAG_SEARCH_AVAILABILITY,
                u64::from(params.availability),
            ));
        }
        if params.min_size != 0 {
            t = t.with(Tag::int(EC_TAG_SEARCH_MIN_SIZE, params.min_size));
        }
        if params.max_size != 0 {
            t = t.with(Tag::int(EC_TAG_SEARCH_MAX_SIZE, params.max_size));
        }
        if params.min_bitrate != 0 {
            t = t.with(Tag::int(EC_TAG_SEARCH_MIN_BITRATE, params.min_bitrate));
        }
        if params.min_length != 0 {
            t = t.with(Tag::int(EC_TAG_SEARCH_MIN_LENGTH, params.min_length));
        }
        for (name, v) in [
            (EC_TAG_SEARCH_CODEC, &params.codec),
            (EC_TAG_SEARCH_TITLE, &params.title),
            (EC_TAG_SEARCH_ALBUM, &params.album),
            (EC_TAG_SEARCH_ARTIST, &params.artist),
        ] {
            if !v.trim().is_empty() {
                t = t.with(Tag::string(name, v.trim()));
            }
        }
        let reply = check(self.request(&Packet::new(EC_OP_SEARCH_START).with(t))?)?;
        Ok(reply.message().unwrap_or_default())
    }

    pub fn search_stop(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_SEARCH_STOP))?).map(drop)
    }

    pub fn search_results(&mut self) -> Result<Vec<SearchResult>, Error> {
        self.search_results_of(None)
    }

    pub fn search_progress(&mut self) -> Result<SearchProgress, Error> {
        self.search_progress_of(None)
    }

    /// The results of the search by this ID (multi-search), or of the
    /// current one.
    pub fn search_results_of(&mut self, id: Option<u32>) -> Result<Vec<SearchResult>, Error> {
        // The empty `EC_TAG_SEARCH_PARENT` asks for each result's other
        // names too (same file, other names), each naming its parent.
        let mut p = Packet::new(EC_OP_SEARCH_RESULTS)
            .with_detail(EC_DETAIL_FULL)
            .with(Tag::empty(EC_TAG_SEARCH_PARENT));
        if let Some(id) = id {
            p = p.with(Tag::int(EC_TAG_SEARCH_ID, id.into()));
        }
        let reply = check(self.request(&p)?)?;
        let mut results: Vec<SearchResult> = reply
            .tags_named(EC_TAG_SEARCHFILE)
            .map(SearchResult::from_tag)
            .collect();
        count_children(&mut results);
        Ok(results)
    }

    /// amulegui's union poll: every search's results, merged into
    /// `union`; with the daemon's `EC_TAG_CAN_PARTIAL_SEARCH` echo,
    /// unchanged results are not sent again and removals are named.
    pub fn poll_search_union(&mut self, union: &mut SearchUnion) -> Result<(), Error> {
        let partial = self.info().echoed(EC_TAG_CAN_PARTIAL_SEARCH);
        let reply = check(
            self.request(&Packet::new(EC_OP_SEARCH_RESULTS).with_detail(EC_DETAIL_INC_UPDATE))?,
        )?;
        union.merge(&reply, partial);
        Ok(())
    }

    /// The searches this daemon keeps (multi-search, `EC_OP_SEARCH_LIST`),
    /// browses of a peer's files among them.
    pub fn search_list(&mut self) -> Result<Vec<SearchTab>, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_SEARCH_LIST))?)?;
        Ok(reply
            .tags
            .iter()
            .filter(|t| t.name == EC_TAG_SEARCH_ID)
            .map(|t| SearchTab {
                id: t.as_int() as u32,
                name: t.child_str(EC_TAG_SEARCH_NAME),
                kind: t.child_int(EC_TAG_SEARCH_LIFECYCLE_KIND) as u8,
                running: t.child_int(EC_TAG_SEARCH_LIFECYCLE_STATE) == 1,
                result_count: t.child_int(EC_TAG_SEARCH_RESULT_COUNT),
                browse_peer: t.child_int(EC_TAG_CLIENT) as u32,
                ed2k_active: t.child(EC_TAG_SEARCH_ED2K_ACTIVE).map(|x| x.as_int() != 0),
                kad_active: t.child(EC_TAG_SEARCH_KAD_ACTIVE).map(|x| x.as_int() != 0),
            })
            .collect())
    }

    /// `EC_OP_SEARCH_REQUEST_MORE`, as amulegui's `RequestMoreResults`
    /// sends it: Kad asked to widen the search by this ID (the current one
    /// when `None`). `Some(false)` when it cannot be widened any more
    /// (`EC_TAG_SEARCH_MORE_REASKABLE`), `None` when the daemon does not
    /// tell.
    pub fn search_more(&mut self, id: Option<u32>) -> Result<Option<bool>, Error> {
        let mut p = Packet::new(EC_OP_SEARCH_REQUEST_MORE);
        if let Some(id) = id {
            p = p.with(Tag::int(EC_TAG_SEARCH_ID, id.into()));
        }
        let reply = check(self.request(&p)?)?;
        Ok(reply
            .tag(EC_TAG_SEARCH_MORE_REASKABLE)
            .map(|t| t.as_int() != 0))
    }

    /// Close a search's tab: stopped, its results freed.
    pub fn search_close(&mut self, id: u32) -> Result<(), Error> {
        check(
            self.request(
                &Packet::new(EC_OP_SEARCH_STOP)
                    .with(Tag::int(EC_TAG_SEARCH_ID, id.into()))
                    .with(Tag::empty(EC_TAG_SEARCH_CLOSE)),
            )?,
        )
        .map(drop)
    }

    /// The progress of the search by this ID, or of the current one.
    pub fn search_progress_of(&mut self, id: Option<u32>) -> Result<SearchProgress, Error> {
        let mut p = Packet::new(EC_OP_SEARCH_PROGRESS);
        if let Some(id) = id {
            p = p.with(Tag::int(EC_TAG_SEARCH_ID, id.into()));
        }
        let reply = check(self.request(&p)?)?;
        Ok(SearchProgress::from_packet(&reply))
    }

    /// The download categories (`EC_PREFS_CATEGORIES`): none but the
    /// default one when the daemon lists none.
    pub fn categories(&mut self) -> Result<Vec<Category>, Error> {
        let reply = check(
            self.request(
                &Packet::new(EC_OP_GET_PREFERENCES)
                    .with_detail(EC_DETAIL_FULL)
                    .with(Tag::int(EC_TAG_SELECT_PREFS, EC_PREFS_CATEGORIES.into())),
            )?,
        )?;
        let cats: Vec<Category> = reply
            .tags
            .iter()
            .filter(|t| t.name == EC_TAG_PREFS_CATEGORIES)
            .flat_map(|t| t.children.iter())
            .filter(|t| t.name == EC_TAG_CATEGORY)
            .map(Category::from_tag)
            .collect();
        Ok(if cats.is_empty() {
            vec![Category::default()]
        } else {
            cats
        })
    }

    /// `EC_OP_SHARED_FILE_SET_COMMENT`: our comment and rating of a shared
    /// file (neither: none).
    pub fn set_shared_comment(
        &mut self,
        hash: Hash,
        comment: &str,
        rating: u8,
    ) -> Result<(), Error> {
        let p = Packet::new(EC_OP_SHARED_FILE_SET_COMMENT)
            .with(Tag::hash(EC_TAG_KNOWNFILE, hash))
            .with(Tag::string(EC_TAG_KNOWNFILE_COMMENT, comment))
            .with(Tag::int(EC_TAG_KNOWNFILE_RATING, rating.min(5).into()));
        check(self.request(&p)?).map(drop)
    }

    /// The general and connection preferences (`EC_OP_GET_PREFERENCES`).
    pub fn core_prefs(&mut self) -> Result<CorePrefs, Error> {
        let reply = check(
            self.request(
                &Packet::new(EC_OP_GET_PREFERENCES)
                    .with_detail(EC_DETAIL_FULL)
                    .with(Tag::int(
                        EC_TAG_SELECT_PREFS,
                        (EC_PREFS_GENERAL | EC_PREFS_CONNECTIONS).into(),
                    )),
            )?,
        )?;
        Ok(CorePrefs::from_packet(&reply))
    }

    /// `EC_OP_SET_PREFERENCES`: applied as the daemon's rules allow (a
    /// port past 65532 falls back, a low upload limit caps the download
    /// one...); what it refused, as its text.
    pub fn set_core_prefs(&mut self, p: &CorePrefs) -> Result<(), Error> {
        check(self.request(&p.to_packet())?).map(drop)
    }

    /// The Files and Server list pages.
    pub fn file_and_server_prefs(&mut self) -> Result<(FilePrefs, ServerPrefs), Error> {
        let reply = check(
            self.request(
                &Packet::new(EC_OP_GET_PREFERENCES)
                    .with_detail(EC_DETAIL_FULL)
                    .with(Tag::int(
                        EC_TAG_SELECT_PREFS,
                        (EC_PREFS_FILES | EC_PREFS_SERVERS).into(),
                    )),
            )?,
        )?;
        Ok((
            FilePrefs::from_packet(&reply),
            ServerPrefs::from_packet(&reply),
        ))
    }

    /// Both pages set, at full detail (every flag by value).
    pub fn set_file_and_server_prefs(
        &mut self,
        f: &FilePrefs,
        s: &ServerPrefs,
    ) -> Result<(), Error> {
        let p = Packet::new(EC_OP_SET_PREFERENCES)
            .with_detail(EC_DETAIL_FULL)
            .with(f.to_tag())
            .with(s.to_tag());
        check(self.request(&p)?).map(drop)
    }

    /// The pages `selection` (`EC_PREFS_*`) picks, at full detail.
    fn prefs_pages(&mut self, selection: u32) -> Result<Packet, Error> {
        check(
            self.request(
                &Packet::new(EC_OP_GET_PREFERENCES)
                    .with_detail(EC_DETAIL_FULL)
                    .with(Tag::int(EC_TAG_SELECT_PREFS, selection.into())),
            )?,
        )
    }

    /// Pages set at full detail (every flag by value).
    fn set_prefs_pages(&mut self, pages: Vec<Tag>) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_SET_PREFERENCES).with_detail(EC_DETAIL_FULL);
        for t in pages {
            p = p.with(t);
        }
        check(self.request(&p)?).map(drop)
    }

    /// The Security page.
    pub fn security_prefs(&mut self) -> Result<SecurityPrefs, Error> {
        Ok(SecurityPrefs::from_packet(
            &self.prefs_pages(EC_PREFS_SECURITY)?,
        ))
    }

    pub fn set_security_prefs(&mut self, s: &SecurityPrefs) -> Result<(), Error> {
        self.set_prefs_pages(vec![s.to_tag()])
    }

    /// The bind address, UPnP and the proxy.
    pub fn network_prefs(&mut self) -> Result<NetworkPrefs, Error> {
        Ok(NetworkPrefs::from_packet(
            &self.prefs_pages(EC_PREFS_GENERAL | EC_PREFS_CONNECTIONS)?,
        ))
    }

    /// The Messages page.
    pub fn message_prefs(&mut self) -> Result<MessagePrefs, Error> {
        Ok(MessagePrefs::from_packet(
            &self.prefs_pages(EC_PREFS_MESSAGEFILTER)?,
        ))
    }

    pub fn set_message_prefs(&mut self, m: &MessagePrefs) -> Result<(), Error> {
        self.set_prefs_pages(vec![m.to_tag()])
    }

    /// The Core tweaks page.
    pub fn tweak_prefs(&mut self) -> Result<TweakPrefs, Error> {
        Ok(TweakPrefs::from_packet(
            &self.prefs_pages(EC_PREFS_CORETWEAKS)?,
        ))
    }

    /// Applied within the daemon's bounds (a source re-asked every 15 to
    /// 60 minutes...).
    pub fn set_tweak_prefs(&mut self, t: &TweakPrefs) -> Result<(), Error> {
        self.set_prefs_pages(vec![t.to_tag()])
    }

    /// The Kad and GeoIP pages.
    pub fn kad_geo_prefs(&mut self) -> Result<KadGeoPrefs, Error> {
        Ok(KadGeoPrefs::from_packet(
            &self.prefs_pages(EC_PREFS_KADEMLIA | EC_PREFS_IP2COUNTRY)?,
        ))
    }

    pub fn set_kad_geo_prefs(&mut self, k: &KadGeoPrefs) -> Result<(), Error> {
        self.set_prefs_pages(k.to_tags())
    }

    /// Fetch the country database now, from the source set
    /// (`EC_TAG_IP2COUNTRY_UPDATE_NOW`); its outcome shows in the state.
    pub fn geoip_update_now(&mut self) -> Result<(), Error> {
        self.set_prefs_pages(vec![
            Tag::empty(EC_TAG_PREFS_IP2COUNTRY).with(Tag::int(EC_TAG_IP2COUNTRY_UPDATE_NOW, 1))
        ])
    }

    /// The Remote controls and Online signature pages.
    pub fn remote_prefs(&mut self) -> Result<RemotePrefs, Error> {
        Ok(RemotePrefs::from_packet(&self.prefs_pages(
            EC_PREFS_REMOTECONTROLS | EC_PREFS_ONLINESIG,
        )?))
    }

    pub fn set_remote_prefs(&mut self, r: &RemotePrefs) -> Result<(), Error> {
        self.set_prefs_pages(r.to_tags())
    }

    /// The EC password changed (`EC_TAG_EXTERNALCONN_PASSWD`, the MD5 of
    /// the new one as a hash): the next login needs it. Only a session that
    /// logged in with the password may.
    ///
    /// Sent inside the remote-control page as just read, as amulegui sends
    /// it: at full detail a flag left out reads as off, so a group holding
    /// the password alone would also stop the web server and amuleapi.
    pub fn set_ec_password(&mut self, digest: &str) -> Result<(), Error> {
        let h = crate::srp::unhex_digest(digest)?;
        let page = self.remote_prefs()?;
        self.set_prefs_pages(with_ec_password(page.to_tags(), h))
    }

    /// `server.met` fetched and merged (`EC_OP_SERVER_UPDATE_FROM_URL`):
    /// from `url`, or from the configured sources when it is empty.
    /// `Ok(false)` when one is already being fetched
    /// (`EC_TAG_SERVER_UPDATE_BUSY` on the refusal): not this request's
    /// fault, and nothing to fix but waiting.
    pub fn server_list_update(&mut self, url: &str) -> Result<bool, Error> {
        let mut p = Packet::new(EC_OP_SERVER_UPDATE_FROM_URL);
        if !url.is_empty() {
            p = p.with(Tag::string(EC_TAG_SERVERS_UPDATE_URL, url));
        }
        server_update_outcome(self.request(&p)?)
    }

    /// `nodes.dat` fetched from `url` (remembered) and Kad started from it.
    pub fn kad_nodes_update(&mut self, url: &str) -> Result<(), Error> {
        let p = Packet::new(EC_OP_KAD_UPDATE_FROM_URL)
            .with(Tag::string(EC_TAG_KADEMLIA_UPDATE_URL, url));
        check(self.request(&p)?).map(drop)
    }

    /// Kad started from one known node (`EC_OP_KAD_BOOTSTRAP_FROM_IP`).
    pub fn kad_bootstrap(&mut self, ip: [u8; 4], port: u16) -> Result<(), Error> {
        let p = Packet::new(EC_OP_KAD_BOOTSTRAP_FROM_IP)
            // As amulegui sends it: the first octet most significant.
            .with(Tag::int(EC_TAG_BOOTSTRAP_IP, u32::from_be_bytes(ip).into()))
            .with(Tag::int(EC_TAG_BOOTSTRAP_PORT, port.into()));
        check(self.request(&p)?).map(drop)
    }

    /// `ipfilter.dat` read again.
    pub fn ipfilter_reload(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_IPFILTER_RELOAD))?).map(drop)
    }

    /// The IP filter fetched from `url` (remembered), or from the one set
    /// when empty.
    pub fn ipfilter_update(&mut self, url: &str) -> Result<(), Error> {
        let p = Packet::new(EC_OP_IPFILTER_UPDATE).with(Tag::string(EC_TAG_STRING, url));
        check(self.request(&p)?).map(drop)
    }

    /// The daemon's log emptied (`EC_OP_RESET_LOG`).
    pub fn reset_log(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_RESET_LOG))?).map(drop)
    }

    /// A file renamed (`EC_OP_RENAME_FILE`, as amulegui's `RenameFile`
    /// sends it): a download in progress, or a complete shared file on
    /// disk. The name must be a plain file name.
    pub fn rename_file(&mut self, hash: Hash, name: &str) -> Result<(), Error> {
        let p = Packet::new(EC_OP_RENAME_FILE)
            .with(Tag::hash(EC_TAG_KNOWNFILE, hash))
            .with(Tag::string(EC_TAG_PARTFILE_NAME, name));
        check(self.request(&p)?).map(drop)
    }

    /// A shared file checked against its hashes (`EC_OP_VERIFY_LOCAL_DATA`):
    /// answered at once, the outcome logged by the daemon.
    pub fn verify_local_data(&mut self, hash: Hash) -> Result<(), Error> {
        let p = Packet::new(EC_OP_VERIFY_LOCAL_DATA).with(Tag::hash(EC_TAG_KNOWNFILE, hash));
        check(self.request(&p)?).map(drop)
    }

    /// Media metadata probed again (`EC_OP_REFRESH_MEDIA_METADATA`, as
    /// amulegui sends it): for these files, every one in one request, or
    /// for the whole share when none is named. How many probes were queued
    /// (`EC_TAG_KNOWNFILE_MEDIA_QUEUED`); refused, with the daemon's reason,
    /// when extraction is off or unavailable, or a single file is not
    /// audio or video.
    pub fn refresh_media_metadata(&mut self, hashes: &[Hash]) -> Result<u32, Error> {
        let mut p = Packet::new(EC_OP_REFRESH_MEDIA_METADATA);
        for &h in hashes {
            p = p.with(Tag::hash(EC_TAG_KNOWNFILE, h));
        }
        let reply = check(self.request(&p)?)?;
        Ok(reply
            .tag(EC_TAG_KNOWNFILE_MEDIA_QUEUED)
            .map_or(0, |t| t.as_int() as u32))
    }

    /// A complete shared file deleted from disk (`EC_OP_KNOWNFILE_DELETE`,
    /// as amulegui's `DeleteFileFromDisk` sends it): the daemon deletes it
    /// only if its hash, ECID, folder and name still match what it told.
    /// Only for a daemon that echoed `EC_TAG_CAN_DELETE_COMPLETE`.
    pub fn delete_from_disk(&mut self, f: &SharedFile) -> Result<(), Error> {
        let p = Packet::new(EC_OP_KNOWNFILE_DELETE)
            .with(Tag::hash(EC_TAG_KNOWNFILE, f.hash))
            .with(Tag::int(EC_TAG_ECID, f.ecid.into()))
            .with(Tag::string(EC_TAG_KNOWNFILE_PATH, &f.path))
            .with(Tag::string(EC_TAG_PARTFILE_NAME, &f.name));
        check(self.request(&p)?).map(drop)
    }

    /// The servers' messages so far (`EC_OP_GET_SERVERINFO`): the whole
    /// text, as amuled keeps it.
    pub fn server_info(&mut self) -> Result<String, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_GET_SERVERINFO))?)?;
        Ok(reply.tags.first().map(Tag::as_str).unwrap_or_default())
    }

    /// The log's last line (`EC_OP_GET_LAST_LOG_ENTRY`), as amuled cuts it
    /// from its log: empty when the log is.
    pub fn last_log_entry(&mut self) -> Result<String, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_GET_LAST_LOG_ENTRY))?)?;
        Ok(reply
            .tag(EC_TAG_STRING)
            .map(Tag::as_str)
            .unwrap_or_default())
    }

    /// The servers' messages emptied (`EC_OP_CLEAR_SERVERINFO`).
    pub fn clear_server_info(&mut self) -> Result<(), Error> {
        check(self.request(&Packet::new(EC_OP_CLEAR_SERVERINFO))?).map(drop)
    }

    /// The Folders page.
    pub fn dir_prefs(&mut self) -> Result<DirPrefs, Error> {
        Ok(DirPrefs::from_packet(
            &self.prefs_pages(EC_PREFS_DIRECTORIES)?,
        ))
    }

    /// A folder the daemon may not use is left as it was: an error naming
    /// it, the rest applied.
    pub fn set_dir_prefs(&mut self, d: &DirPrefs) -> Result<(), Error> {
        self.set_prefs_pages(vec![d.to_tag()])
    }

    /// The shared folders as configured (`EC_OP_GET_SHARED_DIRS`).
    pub fn shared_dirs(&mut self) -> Result<Vec<SharedDir>, Error> {
        let reply = check(self.request(&Packet::new(EC_OP_GET_SHARED_DIRS))?)?;
        Ok(reply
            .tags_named(EC_TAG_SHAREDDIR)
            .map(|t| SharedDir {
                path: t.as_str(),
                recursive: t.child_int(EC_TAG_SHAREDDIR_RECURSIVE) != 0,
            })
            .collect())
    }

    /// The shared folders replaced (`EC_OP_SET_SHARED_DIRS`); those
    /// refused, each with why ([`shared_dir_refusal`]).
    pub fn set_shared_dirs(&mut self, dirs: &[SharedDir]) -> Result<Vec<(String, u64)>, Error> {
        let mut p = Packet::new(EC_OP_SET_SHARED_DIRS);
        for d in dirs {
            let mut t = Tag::string(EC_TAG_SHAREDDIR, &d.path);
            if d.recursive {
                t = t.with(Tag::int(EC_TAG_SHAREDDIR_RECURSIVE, 1));
            }
            p = p.with(t);
        }
        let reply = check(self.request(&p)?)?;
        Ok(reply
            .tags_named(EC_TAG_SHAREDDIR_REJECTED)
            .map(|t| (t.as_str(), t.child_int(EC_TAG_SHAREDDIR_ERROR)))
            .collect())
    }

    /// The proxy's password only when given; the rest as they are.
    pub fn set_network_prefs(&mut self, n: &NetworkPrefs) -> Result<(), Error> {
        self.set_prefs_pages(vec![n.to_tag()])
    }

    /// The daemon's incoming folder (`EC_PREFS_DIRECTORIES`): a new
    /// category's folder when none is given.
    pub fn incoming_dir(&mut self) -> Result<String, Error> {
        let reply = check(
            self.request(
                &Packet::new(EC_OP_GET_PREFERENCES)
                    .with_detail(EC_DETAIL_FULL)
                    .with(Tag::int(EC_TAG_SELECT_PREFS, EC_PREFS_DIRECTORIES.into())),
            )?,
        )?;
        Ok(reply
            .tags
            .iter()
            .find(|t| t.name == EC_TAG_PREFS_DIRECTORIES)
            .map(|t| t.child_str(EC_TAG_DIRECTORIES_INCOMING))
            .unwrap_or_default())
    }

    /// `EC_OP_CREATE_CATEGORY` (its index is the daemon's to choose).
    /// `Some(folder)`: created, its folder that one (none given, or the one
    /// given could not be made).
    pub fn create_category(&mut self, c: &Category) -> Result<Option<String>, Error> {
        category_check(self.request(&Packet::new(EC_OP_CREATE_CATEGORY).with(c.to_tag()))?)
    }

    /// `EC_OP_UPDATE_CATEGORY`; `Some(folder)` as for [`Client::create_category`].
    pub fn update_category(&mut self, c: &Category) -> Result<Option<String>, Error> {
        category_check(self.request(&Packet::new(EC_OP_UPDATE_CATEGORY).with(c.to_tag()))?)
    }

    /// `EC_OP_DELETE_CATEGORY`: its downloads go back to the default one.
    pub fn delete_category(&mut self, index: u32) -> Result<(), Error> {
        check(self.request(
            &Packet::new(EC_OP_DELETE_CATEGORY).with(Tag::int(EC_TAG_CATEGORY, index.into())),
        )?)
        .map(drop)
    }

    /// `EC_OP_PARTFILE_SET_CAT`
    pub fn set_download_category(&mut self, files: &[(Hash, u32)], cat: u32) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_PARTFILE_SET_CAT);
        // The category as the file's first child: the daemon reads it so
        // (`GetFirstTagSafe`), as amulegui sends it.
        for &(h, _) in files {
            p = p.with(
                Tag::hash(EC_TAG_PARTFILE, h).with(Tag::int(EC_TAG_PARTFILE_CAT, cat.into())),
            );
        }
        check(self.request(&p)?).map(drop)
    }

    /// `EC_OP_SHARED_FILE_SEARCH_KAD_NOTES`: look up others' Kad notes of
    /// a file (a download, a shared file or a search result); they come
    /// in with its comments.
    pub fn search_kad_notes(&mut self, hash: Hash) -> Result<(), Error> {
        let p =
            Packet::new(EC_OP_SHARED_FILE_SEARCH_KAD_NOTES).with(Tag::hash(EC_TAG_KNOWNFILE, hash));
        check(self.request(&p)?).map(drop)
    }

    pub fn download_search_results(&mut self, hashes: &[Hash], category: u32) -> Result<(), Error> {
        let mut p = Packet::new(EC_OP_DOWNLOAD_SEARCH_RESULT);
        for &h in hashes {
            p = p.with(
                Tag::hash(EC_TAG_PARTFILE, h)
                    .with(Tag::int(EC_TAG_PARTFILE_CAT, u64::from(category))),
            );
        }
        check(self.request(&p)?).map(drop)
    }
}

#[cfg(test)]
mod magnet_tests {
    /// As `CreateMagnetLink` makes it.
    #[test]
    fn a_magnet_link_is_amules() {
        let h = [0xABu8; 16];
        assert_eq!(
            super::magnet_link("My File/1.iso", &h, 1234),
            format!(
                "magnet:?dn=My%20File1.iso&xt=urn:ed2k:{0}&xt=urn:ed2khash:{0}&xl=1234",
                "ab".repeat(16)
            )
        );
    }
}

#[cfg(test)]
mod tests {

    /// A download's comments, four children each read by position; a
    /// rating as `GetRateString` names it.
    #[test]
    fn comments_are_read_by_position() {
        let mut c = Tag::empty(EC_TAG_PARTFILE_COMMENTS);
        c.children = vec![
            Tag::string(EC_TAG_PARTFILE_COMMENTS, "10.0.0.1"),
            Tag::string(EC_TAG_PARTFILE_COMMENTS, "theirs.iso"),
            Tag::int(EC_TAG_PARTFILE_COMMENTS, 4),
            Tag::string(EC_TAG_PARTFILE_COMMENTS, "works"),
        ];
        let t = Tag::int(EC_TAG_PARTFILE, 1)
            .with(c)
            .with(Tag::int(EC_TAG_PARTFILE_KAD_COMMENT_SEARCHING, 1));
        let f = PartFile::from_tag(&t);
        assert_eq!(f.comments.len(), 1);
        let x = &f.comments[0];
        assert_eq!(
            (
                x.user.as_str(),
                x.file_name.as_str(),
                x.rating_text(),
                x.comment.as_str()
            ),
            ("10.0.0.1", "theirs.iso", "Good", "works")
        );
        assert!(f.kad_comment_searching);
    }
    use super::*;

    /// `CSharedFilesCtrl`'s Complete Sources: a range, a count, or "< hi".
    #[test]
    fn complete_sources_as_a_range() {
        let f = |lo, hi| SharedFile {
            complete_sources_low: lo,
            complete_sources_high: hi,
            ..Default::default()
        };
        assert_eq!(f(0, 0).complete_sources_text(), "0");
        assert_eq!(f(0, 4).complete_sources_text(), "< 4");
        assert_eq!(f(3, 3).complete_sources_text(), "3");
        assert_eq!(f(2, 9).complete_sources_text(), "2 - 9");
    }

    /// The distribution as `ContactDistribution::Encode` writes it: read,
    /// grouped; what `Decode` refuses refused.
    #[test]
    fn kad_distribution_read() {
        let w = [
            2, 1, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 2, 0, 2, // header
            0, 1, 0, 0, 0, 2, 0, 0, 0, 1, // bin 1
            0x0F, 0xFF, 0, 0, 0, 1, 0, 0, 0, 1, // bin 4095
        ];
        let d = KadDistribution::decode(&w).unwrap();
        assert_eq!(d.bins, [(1, 2, 1), (4095, 1, 1)]);
        assert_eq!((d.subnets, d.local_id), (2, Some(0x1234_5678)));
        assert_eq!((d.total(), d.verified()), (3, 2));
        assert_eq!(d.grouped(2), [(2, 1), (1, 1)]);
        let mut bad = w;
        bad[12..14].copy_from_slice(&[0x0F, 0xFF]); // out of order
        assert!(KadDistribution::decode(&bad).is_none());
        assert!(KadDistribution::decode(&w[..20]).is_none());
    }

    /// The daemon's CPU time, with its average share since it started.
    #[test]
    fn cpu_told() {
        let mut s = Stats::default();
        assert_eq!(s.cpu_text(), None);
        s.cpu_ms = Some(1500);
        assert_eq!(s.cpu_text().unwrap(), "1.5 s");
        s.cpu_ms = Some(90_000);
        s.uptime_secs = 3600;
        assert_eq!(s.cpu_text().unwrap(), "1m 30s (2.5%)");
    }

    /// Accelerated publication is by value and sent back only when told;
    /// the allowed roots are told only; the files page's two flags by
    /// presence.
    #[test]
    fn newer_prefs_read_and_sent() {
        let page = |name: u16, children: Vec<Tag>| {
            let mut t = Tag::empty(name);
            t.children = children;
            t
        };
        let p = Packet::new(EC_OP_SET_PREFERENCES)
            .with(page(
                EC_TAG_PREFS_SERVERS,
                vec![Tag::int(EC_TAG_SERVERS_ED2K_ACCELERATED_PUBLICATION, 0)],
            ))
            .with(page(
                EC_TAG_PREFS_FILES,
                vec![
                    Tag::empty(EC_TAG_FILES_CREATE_NORMAL),
                    Tag::int(EC_TAG_FILES_MEDIA_METADATA_AVAILABLE, 0),
                ],
            ));
        let s = ServerPrefs::from_packet(&p);
        assert_eq!(s.accelerated_publication, Some(false));
        assert!(s
            .to_tag()
            .child(EC_TAG_SERVERS_ED2K_ACCELERATED_PUBLICATION)
            .is_some());
        let old = ServerPrefs::from_packet(&Packet::new(EC_OP_SET_PREFERENCES));
        assert!(old
            .to_tag()
            .child(EC_TAG_SERVERS_ED2K_ACCELERATED_PUBLICATION)
            .is_none());
        let f = FilePrefs::from_packet(&p);
        assert!(f.create_normal && !f.media_metadata);
        assert_eq!(f.media_metadata_available, Some(false));
        // No mmap told: none sent back.
        assert_eq!(f.mmap, None);
        assert!(f.to_tag().child(EC_TAG_FILES_MMAP_ENABLED).is_none());
        let m = FilePrefs::from_packet(&Packet::new(EC_OP_SET_PREFERENCES).with(page(
            EC_TAG_PREFS_FILES,
            vec![Tag::empty(EC_TAG_FILES_MMAP_SUPPORTED)],
        )));
        assert_eq!(m.mmap, Some(false));
        let back = FilePrefs {
            mmap: Some(true),
            ..m
        }
        .to_tag();
        assert!(back.child(EC_TAG_FILES_MMAP_SUPPORTED).is_some());
        assert_eq!(back.child_int(EC_TAG_FILES_MMAP_ENABLED), 1);
        let d = DirPrefs::from_packet(&Packet::new(EC_OP_SET_PREFERENCES).with(page(
            EC_TAG_PREFS_DIRECTORIES,
            vec![Tag::int(EC_TAG_DIRECTORIES_ALLOWED_ROOTS, 1)
                .with(Tag::string(EC_TAG_STRING, "/srv"))],
        )));
        assert_eq!(d.allowed_roots, ["/srv"]);
        // Told only: never sent.
        assert!(d.to_tag().child(EC_TAG_DIRECTORIES_ALLOWED_ROOTS).is_none());
    }

    /// The buddy counters read by tag, in their table's order.
    #[test]
    fn buddy_counters_read() {
        let t = Tag::empty(EC_TAG_KAD_BUDDY)
            .with(Tag::int(EC_TAG_KAD_BUDDY_OWN_SEARCHES, 4))
            .with(Tag::int(EC_TAG_KAD_BUDDY_PENDING, 1));
        let c = buddy_counters(&t);
        assert_eq!(
            c,
            [
                ("Serving", "Pending requests", BuddyUnit::Count, 1),
                ("Own buddy", "Searches", BuddyUnit::Count, 4)
            ]
        );
        // Every counter MakeKadBuddyTag sends, once.
        let mut names: Vec<u16> = BUDDY_COUNTERS.iter().map(|c| c.2).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 45);
    }

    /// The buddy's line, as `UpdateKadInfo` words it.
    #[test]
    fn kad_buddy_worded() {
        let mut k = KadInfo::default();
        assert_eq!(k.buddy_text(false), "No buddy required - TCP port open");
        assert_eq!(k.buddy_text(true), "No buddy required - UDP port open");
        k.udp_firewalled = true;
        assert_eq!(k.buddy_text(true), "No buddy");
        k.buddy_status = 2;
        k.buddy_ip = [10, 0, 0, 2];
        k.buddy_port = 4672;
        assert_eq!(k.buddy_text(true), "Connected to buddy at 10.0.0.2:4672");
    }

    /// The servers' flags, lettered as `CServerListCtrl` letters them.
    #[test]
    fn server_flags_lettered() {
        let s = Server {
            tcp_flags: 0x01 | 0x10 | 0x100 | 0x400 | 0x1000,
            udp_flags: 0x01 | 0x20 | 0x200 | 0x400,
            ..Default::default()
        };
        assert_eq!(s.tcp_flags_text(), "culo");
        assert_eq!(s.udp_flags_text(), "gGoO");
    }

    /// A result's sources by network, as `FormatSearchSources` puts them.
    #[test]
    fn search_sources_by_network() {
        let r = SearchResult {
            sources: 7,
            complete_sources: 2,
            ..Default::default()
        };
        assert_eq!(r.sources_text(), "7");
        assert!(r
            .sources_tooltip()
            .contains("Network breakdown unavailable."));
        let r = SearchResult {
            ed2k_sources: Some(5),
            kad_sources: Some(3),
            ..r
        };
        assert_eq!(r.sources_text(), "E:5 K:3");
        assert_eq!(
            r.sources_tooltip(),
            "Estimated availability: 7\neD2k sources: 5\nKad sources: 3\n\
             Network counts may overlap; they are not added together.\nComplete sources: 2"
        );
        let r = SearchResult {
            ed2k_sources: Some(0),
            kad_sources: Some(0),
            ..r
        };
        assert_eq!(r.sources_text(), "7");
    }

    /// Codec ids named as aMule names them.
    #[test]
    fn codecs_labelled() {
        assert_eq!(media_codec_label("h264"), "H.264");
        assert_eq!(media_codec_label("XVID"), "MPEG-4");
        assert_eq!(media_codec_label("pcm_s16le"), "PCM");
        assert_eq!(media_codec_label("pcm_alaw"), "G.711");
        assert_eq!(media_codec_label("weird"), "weird");
        assert_eq!(media_codec_label(""), "");
    }

    /// The verification's findings, read from known.met's notation.
    #[test]
    fn verify_results_told() {
        let mut f = SharedFile::default();
        assert!(!f.verify_corrupt());
        assert_eq!(f.verify_corrupt_text(), "");
        f.verify_corrupt_md4 = "3,7".into();
        f.verify_corrupt_aich = "4:1.2;9:0".into();
        assert!(f.verify_corrupt());
        assert_eq!(
            f.verify_corrupt_text(),
            "parts 3, 7; AICH blocks 4: (1,2), 9: (0)"
        );
    }

    #[test]
    fn partfile_reads_the_tags_the_daemon_writes() {
        let t = Tag::int(EC_TAG_PARTFILE, 42)
            .with(Tag::int(EC_TAG_PARTFILE_STATUS, 0))
            .with(Tag::int(EC_TAG_PARTFILE_SOURCE_COUNT_XFER, 3))
            .with(Tag::int(EC_TAG_PARTFILE_SIZE_DONE, 50))
            .with(Tag::int(EC_TAG_PARTFILE_SIZE_FULL, 200))
            .with(Tag::int(EC_TAG_PARTFILE_PRIO, 11))
            .with(Tag::string(EC_TAG_PARTFILE_NAME, "a.iso"))
            .with(Tag::hash(EC_TAG_PARTFILE_HASH, [0xAB; 16]));
        let f = PartFile::from_tag(&t);
        assert_eq!(f.ecid, 42);
        assert_eq!(f.name, "a.iso");
        assert_eq!(f.progress(), 0.25);
        assert_eq!(f.status_text(), "Downloading");
        assert_eq!(priority_text(f.priority), "Auto (Normal)");
        assert_eq!(hash_hex(&f.hash), "AB".repeat(16));
    }

    #[test]
    fn connstate_bits_and_server() {
        let t = Tag::int(EC_TAG_CONNSTATE, 0x01 | 0x04 | 0x10)
            .with(Tag::int(EC_TAG_NETWORKS_ENABLED, 3))
            .with(
                Tag::ipv4(EC_TAG_SERVER, [10, 0, 0, 1], 4661)
                    .with(Tag::string(EC_TAG_SERVER_NAME, "srv")),
            )
            .with(Tag::int(EC_TAG_ED2K_ID, 1234));
        let c = ConnState::from_tag(&t);
        assert!(c.ed2k_connected() && c.kad_connected() && c.kad_running());
        assert!(!c.kad_firewalled());
        assert!(c.low_id());
        let s = c.server.unwrap();
        assert_eq!(
            (s.address(), s.name.as_str()),
            ("10.0.0.1:4661".to_string(), "srv")
        );
    }
}

#[cfg(test)]
mod graph_tests {
    use super::*;

    /// The version check's outcome, when the statistics carry one.
    #[test]
    fn the_version_check_comes_with_the_statistics() {
        let p = Packet::new(EC_OP_STATS)
            .with(Tag::string(EC_TAG_GENERAL_VERSION_CHECK_LATEST, "3.0.1"))
            .with(Tag::int(
                EC_TAG_GENERAL_VERSION_CHECK_TIMESTAMP,
                1_700_000_000,
            ))
            .with(Tag::empty(EC_TAG_GENERAL_VERSION_CHECK_OUTDATED));
        assert_eq!(
            Stats::from_packet(&p).version_check,
            Some(VersionCheck {
                latest: "3.0.1".into(),
                at: 1_700_000_000,
                outdated: true,
            })
        );
        assert!(Stats::from_packet(&Packet::new(EC_OP_STATS))
            .version_check
            .is_none());
    }

    /// Points spaced by the scale back from the newest; the connection
    /// breakdown read when sent, zero when not.
    #[test]
    fn graph_points_are_read_as_amulegui_reads_them() {
        let be = |v: &[u32]| v.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>();
        let p = Packet::new(EC_OP_STATSGRAPHS)
            .with(Tag::custom(
                EC_TAG_STATSGRAPH_DATA,
                be(&[100, 200, 3, 40, 101, 201, 4, 41]),
            ))
            .with(Tag::custom(EC_TAG_STATSGRAPH_DATA_CONN, be(&[1, 2, 5, 6])))
            .with(Tag::int(EC_TAG_STATSGRAPH_DEPTH, 1800))
            .with(Tag::double(EC_TAG_STATSGRAPH_LAST, 50.0));
        let g = Graphs::from_packet(&p, 2).unwrap();
        assert_eq!((g.last, g.depth), (50.0, Some(1800)));
        assert_eq!(
            g.points,
            [
                GraphPoint {
                    timestamp: 48.0,
                    dl_speed: 100,
                    ul_speed: 200,
                    connections: 3,
                    kad_nodes: 40,
                    uploads: 1,
                    downloads: 2,
                },
                GraphPoint {
                    timestamp: 50.0,
                    dl_speed: 101,
                    ul_speed: 201,
                    connections: 4,
                    kad_nodes: 41,
                    uploads: 5,
                    downloads: 6,
                },
            ]
        );
        let mut old = p.clone();
        old.tags.retain(|t| t.name != EC_TAG_STATSGRAPH_DATA_CONN);
        assert_eq!(Graphs::from_packet(&old, 2).unwrap().points[1].uploads, 0);
        let none =
            Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, "No points for graph."));
        assert!(Graphs::from_packet(&none, 2).is_none());
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;

    /// The A4AF sources' ECIDs, at full detail.
    #[test]
    fn a_download_lists_its_a4af_sources() {
        let t = Tag::hash(EC_TAG_PARTFILE, [1; 16]).with(
            Tag::empty(EC_TAG_PARTFILE_A4AF_SOURCES)
                .with(Tag::int(EC_TAG_ECID, 5))
                .with(Tag::int(EC_TAG_ECID, 6)),
        );
        assert_eq!(PartFile::from_tag(&t).a4af_ids, [5, 6]);
        let bare = Tag::hash(EC_TAG_PARTFILE, [1; 16]);
        assert!(PartFile::from_tag(&bare).a4af_ids.is_empty());
    }

    /// A full record and one from before the store kept metadata.
    #[test]
    fn known_clients_are_read_as_amulegui_reads_them() {
        let full = Tag::hash(EC_TAG_CLIENT, [7; 16])
            .with(Tag::int(EC_TAG_CLIENT_UPLOAD_TOTAL, 1000))
            .with(Tag::int(EC_TAG_CLIENT_DOWNLOAD_TOTAL, 2000))
            .with(Tag::double(EC_TAG_CLIENT_SCORE_RATIO, 1.5))
            .with(Tag::int(EC_TAG_CLIENT_LAST_SEEN, 1_700_000_000))
            .with(Tag::int(EC_TAG_CLIENT_FIRST_SEEN, 1_600_000_000))
            .with(Tag::int(EC_TAG_CLIENT_SESSIONS, 3))
            .with(Tag::string(EC_TAG_CLIENT_NAME, "peer"))
            .with(Tag::int(
                EC_TAG_CLIENT_USER_IP,
                u32::from_le_bytes([10, 0, 0, 9]).into(),
            ))
            .with(Tag::int(EC_TAG_CLIENT_USER_PORT, 4662))
            .with(Tag::int(EC_TAG_CLIENT_SOFTWARE, 3))
            .with(Tag::string(EC_TAG_CLIENT_SOFT_VER_STR, "2.3.3"));
        let k = KnownClient::from_tag(&full);
        assert_eq!(k.hash, [7; 16]);
        assert_eq!((k.uploaded, k.downloaded, k.ratio), (1000, 2000, Some(1.5)));
        assert_eq!((k.first_seen, k.sessions), (Some(1_600_000_000), 3));
        assert_eq!(k.address(), "10.0.0.9:4662");
        assert_eq!(k.software_text(), "aMule 2.3.3");
        let old = Tag::hash(EC_TAG_CLIENT, [8; 16])
            .with(Tag::int(EC_TAG_CLIENT_UPLOAD_TOTAL, 5))
            .with(Tag::int(EC_TAG_CLIENT_LAST_SEEN, 9));
        let k = KnownClient::from_tag(&old);
        assert_eq!((k.first_seen, k.software, k.ratio), (None, None, None));
        assert_eq!(
            (k.address(), k.software_text()),
            (String::new(), String::new())
        );
    }
}

#[cfg(test)]
mod remote_password_tests {
    use super::*;

    /// Told: whether each is set. Sent: a new one as its MD5, guests on or
    /// off by value, the admin password of amuleapi only when typed.
    #[test]
    fn remote_passwords_go_as_amulegui_sends_them() {
        let told = Packet::new(EC_OP_SET_PREFERENCES).with(
            Tag::empty(EC_TAG_PREFS_REMOTECTRL)
                .with(Tag::hash(EC_TAG_PASSWD_HASH, [1; 16]))
                .with(Tag::empty(EC_TAG_WEBSERVER_GUEST))
                .with(Tag::empty(EC_TAG_AMULEAPI_PASSWD)),
        );
        let mut r = RemotePrefs::from_packet(&told);
        assert!(r.web_password_set && r.web_guest && !r.web_guest_password_set);
        assert!(r.api_password_set && !r.api_guest);
        let rc = |r: &RemotePrefs| r.to_tags().remove(0);
        let t = rc(&r);
        assert!(t.child(EC_TAG_PASSWD_HASH).is_none(), "unchanged");
        assert!(t.child(EC_TAG_AMULEAPI_PASSWD).is_none(), "left alone");
        assert_eq!(t.child_int(EC_TAG_AMULEAPI_GUEST_PASSWD), 0);
        r.new_web_password = "a".into();
        r.new_api_password = "a".into();
        r.api_guest = true;
        r.new_api_guest_password = "b".into();
        let t = rc(&r);
        let a: [u8; 16] = [
            0x0c, 0xc1, 0x75, 0xb9, 0xc0, 0xf1, 0xb6, 0xa8, 0x31, 0xc3, 0x99, 0xe2, 0x69, 0x77,
            0x26, 0x61,
        ];
        assert_eq!(t.child(EC_TAG_PASSWD_HASH).unwrap().as_hash(), Some(a));
        let admin = t.child(EC_TAG_AMULEAPI_PASSWD).unwrap();
        assert_eq!(admin.child(EC_TAG_PASSWD_HASH).unwrap().as_hash(), Some(a));
        let g = t.child(EC_TAG_AMULEAPI_GUEST_PASSWD).unwrap();
        assert_eq!(g.as_int(), 1);
        assert!(g.child(EC_TAG_PASSWD_HASH).is_some());
    }
}

#[cfg(test)]
mod search_progress_tests {
    use super::*;

    /// The children counted by their parents.
    #[test]
    fn children_are_counted() {
        let r = |ecid: u32, parent: Option<u32>| SearchResult {
            ecid,
            parent,
            ..Default::default()
        };
        let mut v = vec![r(1, None), r(2, Some(1)), r(3, Some(1)), r(4, None)];
        count_children(&mut v);
        assert_eq!(
            v.iter().map(|r| r.child_count).collect::<Vec<_>>(),
            [2, 0, 0, 0]
        );
    }

    /// A search tab's kind read back as the form's.
    #[test]
    fn a_kind_is_found_by_its_code() {
        for k in SearchKind::ALL {
            assert_eq!(SearchKind::from_code(k.code()), Some(k));
        }
        assert_eq!(SearchKind::from_code(200), None);
    }

    /// The new EC password rides in the remote-control page as read, its
    /// other settings kept.
    #[test]
    fn the_ec_password_goes_with_the_page_as_read() {
        let r = RemotePrefs {
            web_enabled: true,
            api_enabled: true,
            ..Default::default()
        };
        let pages = with_ec_password(r.to_tags(), [7; 16]);
        let rc = pages
            .iter()
            .find(|p| p.name == EC_TAG_PREFS_REMOTECTRL)
            .unwrap();
        assert_eq!(
            rc.child(EC_TAG_EXTERNALCONN_PASSWD).and_then(Tag::as_hash),
            Some([7; 16])
        );
        assert_eq!(
            rc.child_int(EC_TAG_WEBSERVER_AUTORUN),
            1,
            "the web server left running"
        );
        assert_eq!(rc.child_int(EC_TAG_AMULEAPI_AUTORUN), 1);
        assert!(pages.iter().any(|p| p.name == EC_TAG_PREFS_ONLINESIG));
    }

    /// A result's rating as its sources give it, in aMule's words.
    #[test]
    fn a_result_carries_its_rating() {
        let r = SearchResult::from_tag(
            &Tag::int(EC_TAG_SEARCHFILE, 1).with(Tag::int(EC_TAG_KNOWNFILE_RATING, 4)),
        );
        assert_eq!((r.rating, rate_string(r.rating)), (4, "Good"));
        assert_eq!(rate_string(0), "Not rated");
    }

    /// A browsed result names its peer: by address for a HighID.
    #[test]
    fn a_browsed_result_names_its_peer() {
        let t = |id: u64, port: u64| {
            SearchResult::from_tag(
                &Tag::int(EC_TAG_SEARCHFILE, 1)
                    .with(Tag::int(EC_TAG_SEARCHFILE_CLIENT_ID, id))
                    .with(Tag::int(EC_TAG_SEARCHFILE_CLIENT_PORT, port)),
            )
        };
        assert_eq!(
            t(u64::from(u32::from_le_bytes([10, 0, 0, 7])), 4662).from_peer(),
            Some("10.0.0.7:4662".into())
        );
        assert_eq!(t(1234, 4662).from_peer(), Some("LowID 1234".into()));
        assert_eq!(t(0, 0).from_peer(), None);
    }

    /// The session's totals with the graph points, and its averages.
    #[test]
    fn session_totals_give_the_averages() {
        let p = Packet::new(EC_OP_STATSGRAPHS)
            .with(Tag::custom(EC_TAG_STATSGRAPH_DATA, vec![0; 16]))
            .with(Tag::double(EC_TAG_STATSGRAPH_LAST, 100.0))
            .with(Tag::int(EC_TAG_STATSGRAPH_SESSION_DL, 2000))
            .with(Tag::int(EC_TAG_STATSGRAPH_SESSION_UL, 500))
            .with(Tag::int(EC_TAG_STATSGRAPH_SESSION_KAD, 3000))
            .with(Tag::double(EC_TAG_STATSGRAPH_SESSION_TIMESPAN, 100.0));
        let g = Graphs::from_packet(&p, 1).unwrap();
        assert_eq!(g.session.unwrap().averages(), Some((20.0, 5.0, 30.0)));
        let p = Packet::new(EC_OP_STATSGRAPHS)
            .with(Tag::custom(EC_TAG_STATSGRAPH_DATA, vec![0; 16]))
            .with(Tag::double(EC_TAG_STATSGRAPH_LAST, 100.0));
        assert_eq!(Graphs::from_packet(&p, 1).unwrap().session, None);
        assert_eq!(SessionTotals::default().averages(), None);
    }

    /// The time left from the smoothed rate when told, the shown one
    /// otherwise; none when stalled.
    #[test]
    fn time_left_as_get_time_remaining_reckons_it() {
        let mut f = PartFile {
            size: 10 * 1024 * 1024,
            completed: 1024 * 1024,
            speed: 1024,
            ..Default::default()
        };
        assert_eq!(f.time_remaining(), Some(9 * 1024));
        f.speed_smoothed = Some(512.0);
        assert_eq!(f.time_remaining(), Some(18));
        f.speed_smoothed = Some(0.0);
        assert_eq!(f.time_remaining(), None);
        f.speed_smoothed = None;
        f.speed = 0;
        assert_eq!(f.time_remaining(), None);
    }

    /// Started; already running; refused for another reason.
    #[test]
    fn a_server_list_update_already_running_is_told_apart() {
        assert!(server_update_outcome(Packet::new(EC_OP_NOOP)).unwrap());
        let busy = Packet::new(EC_OP_FAILED)
            .with(Tag::string(
                EC_TAG_STRING,
                "A server list download is already in progress.",
            ))
            .with(Tag::int(EC_TAG_SERVER_UPDATE_BUSY, 1));
        assert!(!server_update_outcome(busy).unwrap());
        let bad = Packet::new(EC_OP_FAILED).with(Tag::string(EC_TAG_STRING, "Invalid URL"));
        assert!(matches!(server_update_outcome(bad), Err(Error::Failed(m)) if m == "Invalid URL"));
    }

    /// A search's progress: its networks; an expired one, over; a
    /// browse's state.
    #[test]
    fn progress_tells_networks_expiry_and_browse() {
        let p = SearchProgress::from_packet(
            &Packet::new(EC_OP_SEARCH_PROGRESS)
                .with(Tag::int(EC_TAG_SEARCH_STATUS, 40))
                .with(Tag::int(EC_TAG_SEARCH_ID, 7))
                .with(Tag::int(EC_TAG_SEARCH_LIFECYCLE_STATE, 1))
                .with(Tag::int(EC_TAG_SEARCH_ED2K_ACTIVE, 0))
                .with(Tag::int(EC_TAG_SEARCH_KAD_ACTIVE, 1)),
        );
        assert_eq!((p.id, p.finished, p.expired), (Some(7), false, false));
        assert_eq!(p.networks_text(), Some("Kad"));
        let p = SearchProgress::from_packet(
            &Packet::new(EC_OP_SEARCH_PROGRESS)
                .with(Tag::empty(EC_TAG_SEARCH_EXPIRED))
                .with(Tag::int(EC_TAG_SEARCH_ID, 7)),
        );
        assert!(p.expired && p.finished);
        assert_eq!(p.networks_text(), None);
        let p = SearchProgress::from_packet(
            &Packet::new(EC_OP_SEARCH_PROGRESS)
                .with(Tag::int(EC_TAG_SEARCH_STATUS, 0xffff))
                .with(Tag::int(EC_TAG_SEARCH_BROWSE_STATUS, 3))
                .with(Tag::int(EC_TAG_SEARCH_ID, 9)),
        );
        assert_eq!(p.browse, Some(BrowseStatus::Failed));
        assert_eq!(p.browse.unwrap().text(), "failed");
    }
}
