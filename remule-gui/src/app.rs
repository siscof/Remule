// SPDX-License-Identifier: GPL-2.0-or-later
//! The main window: toolbar, pages, status bar, and the connect dialog.
//!
//! Layout follows aMule's `CamuleDlg` (amuleDlg.cpp): a toolbar that switches
//! between Networks / Searches / Transfers / Shared files / Statistics, and a
//! status bar with the last log line, user/file counts, speeds and the eD2k /
//! Kad connection state. The connect dialog stands in for amulegui's
//! `CEConnectDlg`.

use std::collections::VecDeque;
use std::time::Instant;

use eframe::egui::{self, Color32, RichText};
use remule_ec::model::{
    GraphPoint, Hash, PartFile, SearchKind, SearchProgress, SearchResult, Server, SharedFile, Stats,
};
use remule_ec::{srp, ConnectOptions, ServerInfo};

use crate::table::TableState;
use crate::worker::{Page, Update, Worker};

/// The downloads list's Part column, by its place.
pub const DOWNLOAD_PART_COLUMN: usize = 11;

/// The longest tooltip delay offered, in seconds (aMule's spin control).
pub const MAX_TOOLTIP_DELAY: u8 = 9;

/// What survives a restart (eframe storage).
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    pub host: String,
    /// The daemon's folders as reached from here (aMule's path mappings,
    /// `/PathMapping#n`), for opening its files from another machine.
    pub path_mappings: Vec<crate::local::PathMapping>,
    pub port: u16,
    pub remember_password: bool,
    /// MD5 hex of the EC password, only when `remember_password`. It is a
    /// login credential, the same thing amulegui keeps in remote.conf.
    pub password_digest: Option<String>,
    pub page: Page,
    /// Daemons saved to pick from: a name, host and port.
    pub profiles: Vec<Profile>,
    /// The look: light, dark or as the system has it; the text's size.
    pub theme: Theme,
    pub zoom: f32,
    /// The transfer rates in the window title (aMule's
    /// `ShowRatesOnTitle`): 0 not, 1 after the name, 2 before it.
    pub rates_in_title: u8,
    /// Each list's sorting: its column and whether reversed, by the
    /// list's name.
    pub sorting: std::collections::BTreeMap<String, (usize, bool)>,
    /// Each list's hidden columns, by the list's name.
    pub hidden_columns: std::collections::BTreeMap<String, Vec<usize>>,
    /// The last searches, newest first.
    pub search_history: Vec<String>,
    /// A tray icon, where the desktop has a tray.
    pub tray: bool,
    /// When a download completes or a message comes while the window is
    /// not in front: ask for the user's attention (the taskbar flashes).
    pub attention: bool,
    /// The site that tells about a file by its hash (aMule's
    /// `StatsServerName`, `StatsServerURL`): "Get NAME for this file".
    pub stats_site_name: String,
    pub stats_site_url: String,
    /// The running average's window on the graphs, minutes (aMule's
    /// `StatsAverageMinutes`, 5 by default).
    pub average_minutes: u8,
    /// How many client versions each list of the statistics tree shows
    /// (aMule's `MaxClientVersions`; 0: all).
    pub client_versions: u8,
    /// The version after the name in the window title (aMule's
    /// `ShowVersionOnTitle`).
    pub version_in_title: bool,
    /// Ask before the window closes (aMule's `ConfirmExit`, "Prompt on
    /// exit").
    pub prompt_on_exit: bool,
    /// Start with the window minimized (aMule's `StartMinimized`).
    pub start_minimized: bool,
    /// The protocol overhead after each rate in the status bar (aMule's
    /// `ShowOverhead`).
    pub show_overhead: bool,
    /// The percentage on the downloads' bars (aMule's `ShowPercent`).
    pub show_percent: bool,
    /// The progress bars on the downloads and clients (`ShowProgBar`).
    pub show_bars: bool,
    /// The category tabs count their downloads, receiving and all
    /// (aMule's `ShowCatTabInfos`).
    pub category_infos: bool,
    /// The searches remembered at all (aMule's "Remember search
    /// history"); turned off, the list is forgotten.
    pub keep_search_history: bool,
    /// How often the graphs take new points, seconds (aMule's
    /// `StatGraphsInterval`, 3; 0 stops them).
    pub graph_seconds: u8,
    /// How often the statistics tree is read while shown, seconds (aMule's
    /// `statsInterval`: 5 to 100, 30 by default).
    pub tree_seconds: u8,
    /// The connections graph's top (aMule's `VariousStatisticsMaxValue`:
    /// 2 to 200, 100 by default).
    pub connections_scale: u8,
    /// The graphs' line colours, first to third line.
    pub graph_colours: [[u8; 3]; 3],
    /// A desktop notification for each download completed (aMule's
    /// `NotifyOnDownloadComplete`, "Show notifications when finished
    /// downloading").
    pub desktop_notify: bool,
    /// `VideoPlayer`: previews and media files opened with this command
    /// (`%PARTFILE`, `%PARTNAME`; the path added when neither is there).
    pub video_player: String,
    /// `CustomBrowserString`: web pages opened with this command (`%s` is
    /// the address; added at the end without it); the desktop's browser
    /// when empty.
    pub browser: String,
    /// `ToolTipDelay`: seconds before a tooltip shows (aMule's default 1).
    pub tooltip_delay: u8,
    /// `DefaultSearchType`: the search kind last chosen, as its
    /// `EC_SEARCH_*` code; All when none was.
    pub search_kind: Option<u8>,
    /// `3DDepth`: the progress bars' roundness, 0 (flat) to 5.
    pub bar_depth: u8,
    /// `VerticalToolbar`: the toolbar down the left side.
    pub vertical_toolbar: bool,
    /// `AllcatType`: the downloads' state filter, kept for next time.
    pub downloads_state: crate::pages::StateFilter,
    /// Replies compressed even from a daemon on this machine or the LAN
    /// (amulegui's "Force ZLIB compression", `/EC/ForceZLIB`).
    pub force_zlib: bool,
    /// Rows re-sorted as their values change (aMule's "Live column
    /// sorting"); off, they stay put until a header is clicked.
    pub live_sort: bool,
    /// aMule-org #3008: when the window gets focus, the ed2k and magnet
    /// file links copied to the clipboard are put in the empty links box,
    /// to be added with a click. Off by default.
    pub clipboard_links: bool,
    /// aMule's GUI commands for the user events this window sees: on or
    /// off, and the command (`/UserEvents/<Event>/GUIEnabled`, `GUICommand`).
    pub event_commands: Vec<EventCommand>,
}

/// A user event's GUI command.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct EventCommand {
    /// `CUserEvents::GetKey`: "DownloadCompleted", "NewChatSession".
    pub key: String,
    pub enabled: bool,
    pub command: String,
}

/// The events a remote GUI sees, as amulegui runs GUI commands for them.
pub const GUI_EVENTS: [ed2k_formats::user_events::Event; 2] = [
    ed2k_formats::user_events::Event::DownloadCompleted,
    ed2k_formats::user_events::Event::NewChatSession,
];

impl Settings {
    /// The command set and on for `event`.
    pub fn event_command(&self, event: ed2k_formats::user_events::Event) -> Option<&str> {
        self.event_commands
            .iter()
            .find(|c| c.key == event.key() && c.enabled && !c.command.trim().is_empty())
            .map(|c| c.command.as_str())
    }
}

/// What the Desktop menu offers to open with remule-gui.
const DESKTOP_TARGETS: [(crate::desktop::Target, &str); 3] = [
    (
        crate::desktop::Target::Ed2k,
        "Open ed2k:// links with remule-gui",
    ),
    (
        crate::desktop::Target::Magnet,
        "Open magnet: links with remule-gui",
    ),
    (
        crate::desktop::Target::Collection,
        "Open .emulecollection files with remule-gui",
    ),
];

/// The graphs' line colours to start with.
pub const GRAPH_COLOURS: [[u8; 3]; 3] = [[70, 140, 220], [220, 120, 50], [90, 170, 90]];

/// How many searches are remembered.
pub const SEARCH_HISTORY: usize = 10;

/// A search remembered: first, once, the oldest dropped past the limit.
pub fn remember_search(history: &mut Vec<String>, text: &str) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    history.retain(|h| h != text);
    history.insert(0, text.to_owned());
    history.truncate(SEARCH_HISTORY);
}

/// The GUI's colours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

/// The text sizes offered, as zoom factors.
pub const ZOOMS: [(f32, &str); 5] = [
    (0.85, "Small"),
    (1.0, "Normal"),
    (1.15, "Large"),
    (1.3, "Larger"),
    (1.5, "Largest"),
];

/// A zoom factor kept within those offered (a hand-edited setting).
pub fn clamp_zoom(z: f32) -> f32 {
    if z.is_finite() {
        z.clamp(ZOOMS[0].0, ZOOMS[ZOOMS.len() - 1].0)
    } else {
        1.0
    }
}

/// A daemon saved on the connect screen.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Profile {
    pub name: String,
    pub host: String,
    pub port: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            host: "localhost".into(),
            path_mappings: Vec::new(),
            port: 4712,
            remember_password: false,
            password_digest: None,
            page: Page::Transfers,
            profiles: Vec::new(),
            theme: Theme::System,
            zoom: 1.0,
            rates_in_title: 0,
            tray: true,
            attention: true,
            average_minutes: 5,
            stats_site_name: "Shorty's ED2K stats".into(),
            stats_site_url: "https://ed2k.shortypower.org/?hash=".into(),
            client_versions: 0,
            version_in_title: false,
            prompt_on_exit: false,
            start_minimized: false,
            show_overhead: false,
            show_percent: true,
            show_bars: true,
            category_infos: true,
            keep_search_history: true,
            graph_seconds: 3,
            tree_seconds: 30,
            connections_scale: 100,
            graph_colours: GRAPH_COLOURS,
            desktop_notify: false,
            video_player: String::new(),
            browser: String::new(),
            tooltip_delay: 1,
            search_kind: None,
            bar_depth: 3,
            vertical_toolbar: false,
            downloads_state: crate::pages::StateFilter::All,
            force_zlib: false,
            live_sort: true,
            clipboard_links: false,
            event_commands: Vec::new(),
            sorting: Default::default(),
            hidden_columns: Default::default(),
            search_history: Vec::new(),
        }
    }
}

/// The ed2k and magnet links in a text, each once, in order: words that
/// start with `ed2k://` or `magnet:` (any case).
pub fn links_in(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in text.split_whitespace() {
        let w = w.trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>');
        let lower = w.to_ascii_lowercase();
        if (lower.starts_with("ed2k://") || lower.starts_with("magnet:"))
            && !out.iter().any(|x| x == w)
        {
            out.push(w.to_owned());
        }
    }
    out
}

/// The hash of an ed2k file link or an ed2k magnet link, if it names one.
pub fn link_file_hash(link: &str) -> Option<Hash> {
    let lower = link.to_ascii_lowercase();
    let hex = if let Some(rest) = lower.strip_prefix("ed2k://|file|") {
        // name|size|hash|...
        rest.split('|').nth(2)?.to_owned()
    } else if lower.starts_with("magnet:") {
        let at = lower
            .find("urn:ed2k:")
            .map(|i| i + 9)
            .or_else(|| lower.find("urn:ed2khash:").map(|i| i + 13))?;
        lower[at..].chars().take(32).collect()
    } else {
        return None;
    };
    if hex.len() != 32 {
        return None;
    }
    let mut h = [0u8; 16];
    for (i, b) in h.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(h)
}

/// aMule-org #3008: what the links box is offered from the clipboard's
/// `text`: its file links, but those `offered` before and those of a file
/// in `known` (queued or shared); `None` when none is left. Other text is
/// neither kept nor logged.
pub fn clipboard_offer(
    text: &str,
    offered: &mut Vec<String>,
    known: &std::collections::HashSet<Hash>,
) -> Option<String> {
    let links: Vec<String> = links_in(text)
        .into_iter()
        .filter(|l| link_file_hash(l).is_some_and(|h| !known.contains(&h)))
        .filter(|l| !offered.contains(l))
        .collect();
    if links.is_empty() {
        return None;
    }
    offered.extend(links.iter().cloned());
    Some(links.join(" "))
}

/// The clipboard's text, read once.
fn clipboard_text() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

/// The ed2k links of the rows selected on `page`: the downloads on
/// Transfers, the shared files on Shared, the results on Searches, the
/// servers on Networks.
fn selected_links(app: &App, page: Page) -> Vec<String> {
    match page {
        Page::Transfers => app
            .downloads
            .iter()
            .filter(|f| app.downloads_table.selected.contains(&u64::from(f.ecid)))
            .map(|f| crate::links::plain(&f.ed2k_link).to_owned())
            .filter(|l| !l.is_empty())
            .collect(),
        Page::Shared => app
            .shared
            .iter()
            .filter(|f| app.shared_table.selected.contains(&u64::from(f.ecid)))
            .map(|f| crate::links::plain(&f.ed2k_link).to_owned())
            .filter(|l| !l.is_empty())
            .collect(),
        Page::Searches => app
            .search_results
            .iter()
            .filter(|r| app.search_table.selected.contains(&u64::from(r.ecid)))
            .map(crate::pages::result_link)
            .collect(),
        Page::Networks => app
            .servers
            .iter()
            .filter(|s| {
                app.servers_table
                    .selected
                    .contains(&crate::pages::server_id(s))
            })
            .map(crate::pages::server_link)
            .collect(),
        _ => Vec::new(),
    }
}

/// The downloads complete now that were known and not complete before.
pub fn newly_completed(before: &[PartFile], now: &[PartFile]) -> Vec<String> {
    completed_files(before, now)
        .into_iter()
        .map(|f| f.name.clone())
        .collect()
}

/// The downloads complete in `now` that were not in `before`.
pub fn completed_files<'a>(before: &[PartFile], now: &'a [PartFile]) -> Vec<&'a PartFile> {
    now.iter()
        .filter(|f| f.is_complete())
        .filter(|f| before.iter().any(|b| b.hash == f.hash && !b.is_complete()))
        .collect()
}

/// How long to wait before reconnecting, after `tries` failed: 5 seconds,
/// doubling, at most 2 minutes.
pub fn reconnect_wait(tries: u32) -> std::time::Duration {
    std::time::Duration::from_secs((5u64 << tries.min(5)).min(120))
}

/// Whether `host:port` can be saved: not empty, not saved already.
pub fn can_save_profile(list: &[Profile], host: &str, port: u16) -> bool {
    !host.is_empty() && !list.iter().any(|p| p.host == host && p.port == port)
}

/// `host:port` saved, named after its host (and port when not the
/// default).
pub fn add_profile(list: &mut Vec<Profile>, host: &str, port: u16) {
    if can_save_profile(list, host, port) {
        list.push(Profile {
            name: if port == 4712 {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            },
            host: host.to_owned(),
            port,
        });
    }
}

/// The limits the status bar offers, KiB/s (0: none).
use crate::tray::LIMIT_PRESETS;

/// A speed's limit as the status bar adds it: none, or " (max N)".
fn limit_suffix(bytes_per_sec: u64) -> String {
    if bytes_per_sec == 0 {
        String::new()
    } else {
        format!(" (max {})", crate::fmt::speed(bytes_per_sec))
    }
}

/// What a shortcut does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Page(Page),
    Prefs,
    Refresh,
    /// amuleDlg's Ctrl+Q: the window closed (asked first when so set).
    Quit,
    /// F1: aMule's documentation in the browser (`CamuleDlg::OnKeyPressed`).
    Help,
}

/// What F1 opens, as aMule's F1 does.
pub const DOCS_URL: &str = "https://amule-org.github.io/docs";

/// A key, with Ctrl (Cmd on macOS) or not, and what it does.
pub struct Shortcut {
    pub key: egui::Key,
    pub command: bool,
    /// With Alt (aMule's Alt+letter page keys).
    pub alt: bool,
    pub action: Action,
}

impl Shortcut {
    /// Ctrl+1 to Ctrl+6 the pages in the toolbar's order, Ctrl+P the
    /// preferences, F5 everything fetched again, Ctrl+Q quits.
    pub const ALL: [Shortcut; 18] = [
        Shortcut {
            key: egui::Key::Num1,
            command: true,
            alt: false,
            action: Action::Page(Page::Networks),
        },
        Shortcut {
            key: egui::Key::Num2,
            command: true,
            alt: false,
            action: Action::Page(Page::Searches),
        },
        Shortcut {
            key: egui::Key::Num3,
            command: true,
            alt: false,
            action: Action::Page(Page::Transfers),
        },
        Shortcut {
            key: egui::Key::Num4,
            command: true,
            alt: false,
            action: Action::Page(Page::Shared),
        },
        Shortcut {
            key: egui::Key::Num5,
            command: true,
            alt: false,
            action: Action::Page(Page::Statistics),
        },
        Shortcut {
            key: egui::Key::Num6,
            command: true,
            alt: false,
            action: Action::Page(Page::Messages),
        },
        Shortcut {
            key: egui::Key::P,
            command: true,
            alt: false,
            action: Action::Prefs,
        },
        Shortcut {
            key: egui::Key::F5,
            command: false,
            alt: false,
            action: Action::Refresh,
        },
        Shortcut {
            key: egui::Key::Q,
            command: true,
            alt: false,
            action: Action::Quit,
        },
        Shortcut {
            key: egui::Key::F1,
            command: false,
            alt: false,
            action: Action::Help,
        },
        // amuleDlg's Alt+letter keys: Networks, Searches, Transfers, shared
        // Files, Messages, Clients (under the transfers here), Graphs,
        // Preferences.
        Shortcut {
            key: egui::Key::N,
            command: false,
            alt: true,
            action: Action::Page(Page::Networks),
        },
        Shortcut {
            key: egui::Key::S,
            command: false,
            alt: true,
            action: Action::Page(Page::Searches),
        },
        Shortcut {
            key: egui::Key::T,
            command: false,
            alt: true,
            action: Action::Page(Page::Transfers),
        },
        Shortcut {
            key: egui::Key::F,
            command: false,
            alt: true,
            action: Action::Page(Page::Shared),
        },
        Shortcut {
            key: egui::Key::M,
            command: false,
            alt: true,
            action: Action::Page(Page::Messages),
        },
        Shortcut {
            key: egui::Key::C,
            command: false,
            alt: true,
            action: Action::Page(Page::Transfers),
        },
        Shortcut {
            key: egui::Key::G,
            command: false,
            alt: true,
            action: Action::Page(Page::Statistics),
        },
        Shortcut {
            key: egui::Key::P,
            command: false,
            alt: true,
            action: Action::Prefs,
        },
    ];
}

/// A page's Alt key, as the tooltips tell it.
fn alt_key(page: Page) -> String {
    Shortcut::ALL
        .iter()
        .find(|s| s.alt && s.action == Action::Page(page))
        .map_or_else(String::new, |s| format!("Alt+{}", s.key.name()))
}

/// The tabs under the downloads, as aMule's transfer window has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientsTab {
    Uploads,
    Queue,
    Clients,
    /// The selected download's sources.
    Sources,
    /// The selected download's comments and Kad notes.
    Comments,
    /// What the selected download's sources call it.
    Names,
    /// Every peer the daemon's credit store knows (`ClientsWnd`'s Known).
    Known,
}

pub enum Conn {
    Disconnected { error: Option<String> },
    Connecting,
    Connected(ServerInfo),
}

/// The daemon's graph history (`EC_OP_GET_STATSGRAPHS`), a point a
/// second: an hour of them.
pub const HISTORY_LEN: usize = 3600;

/// A graph's line: its name and its value at a point.
pub type GraphLine = (&'static str, fn(&GraphPoint) -> f64);

/// What the statistics graph plots, as aMule's three scopes do.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum GraphKind {
    #[default]
    Rates,
    Connections,
    KadNodes,
}

impl GraphKind {
    pub const ALL: [GraphKind; 3] = [
        GraphKind::Rates,
        GraphKind::Connections,
        GraphKind::KadNodes,
    ];

    pub fn label(self) -> &'static str {
        match self {
            GraphKind::Rates => "Transfer rates",
            GraphKind::Connections => "Connections",
            GraphKind::KadNodes => "Kad nodes",
        }
    }

    /// Its lines: name and value at a point.
    pub fn lines(self) -> &'static [GraphLine] {
        match self {
            GraphKind::Rates => &[
                ("Download", |p| f64::from(p.dl_speed) / 1024.0),
                ("Upload", |p| f64::from(p.ul_speed) / 1024.0),
            ],
            GraphKind::Connections => &[
                ("Active connections", |p| f64::from(p.connections)),
                ("Active uploads", |p| f64::from(p.uploads)),
                ("Active downloads", |p| f64::from(p.downloads)),
            ],
            GraphKind::KadNodes => &[("Kad nodes", |p| f64::from(p.kad_nodes))],
        }
    }

    /// The session's averages it draws as flat lines, as aMule plots the
    /// session average: name and value, from the daemon's totals.
    pub fn averages(self, s: &remule_ec::model::SessionTotals) -> Vec<(&'static str, f64)> {
        let Some((down, up, kad)) = s.averages() else {
            return Vec::new();
        };
        match self {
            GraphKind::Rates => vec![
                ("Download (session average)", down),
                ("Upload (session average)", up),
            ],
            GraphKind::Connections => Vec::new(),
            GraphKind::KadNodes => vec![("Kad nodes (session average)", kad)],
        }
    }

    /// Whether aMule draws a running average of its lines (the rates and
    /// Kad, not the connections).
    pub fn has_running_average(self) -> bool {
        self != GraphKind::Connections
    }

    pub fn unit(self) -> &'static str {
        match self {
            GraphKind::Rates => "kB/s",
            GraphKind::Connections => "connections",
            GraphKind::KadNodes => "nodes",
        }
    }
}

/// A line's running average (aMule's `m_graphRunningAvg*`, over
/// `StatsAverageMinutes`): at each point, the mean of the values over the
/// `window` seconds up to it, from the points before it in `history`.
pub fn running_average(
    history: &VecDeque<GraphPoint>,
    value: fn(&GraphPoint) -> f64,
    window: f64,
) -> Vec<[f64; 2]> {
    let mut out = Vec::with_capacity(history.len());
    let (mut from, mut sum) = (0, 0.0);
    for (i, p) in history.iter().enumerate() {
        sum += value(p);
        while history[from].timestamp < p.timestamp - window {
            sum -= value(&history[from]);
            from += 1;
        }
        out.push([p.timestamp, sum / (i + 1 - from) as f64]);
    }
    out
}

/// The points shown, as CSV: the time (seconds of the daemon's clock)
/// and each line's value in the graph's unit, a row a point.
pub fn graph_csv(kind: GraphKind, points: &[GraphPoint]) -> String {
    let mut out = String::from("seconds");
    for (name, _) in kind.lines() {
        out += &format!(",{name} ({})", kind.unit());
    }
    out.push('\n');
    for p in points {
        out += &format!("{:.3}", p.timestamp);
        for (_, value) in kind.lines() {
            out += &format!(",{}", value(p));
        }
        out.push('\n');
    }
    out
}

/// Points added to the history: newer ones only, an hour kept.
pub fn add_points(history: &mut VecDeque<GraphPoint>, points: Vec<GraphPoint>) {
    for p in points {
        if history.back().is_none_or(|b| p.timestamp > b.timestamp) {
            history.push_back(p);
        }
    }
    while history.len() > HISTORY_LEN {
        history.pop_front();
    }
}

/// The spans the graph offers, seconds, and their names.
pub const GRAPH_SPANS: [(u64, &str); 5] = [
    (60, "1 minute"),
    (300, "5 minutes"),
    (600, "10 minutes"),
    (1800, "30 minutes"),
    (3600, "1 hour"),
];

/// The samples within `span` seconds of the newest.
pub fn in_span(history: &VecDeque<GraphPoint>, span: u64) -> Vec<GraphPoint> {
    let Some(newest) = history.back() else {
        return Vec::new();
    };
    let from = newest.timestamp - span as f64;
    history
        .iter()
        .filter(|s| s.timestamp >= from)
        .copied()
        .collect()
}

pub struct App {
    pub settings: Settings,
    pub worker: Worker,
    pub conn: Conn,
    pub password: String,

    pub stats: Option<Stats>,
    pub history: VecDeque<GraphPoint>,
    /// The session's totals as the graphs last told them.
    pub graph_session: Option<remule_ec::model::SessionTotals>,
    /// How much of it the graph shows, seconds.
    pub graph_span: u64,
    pub graph_kind: GraphKind,
    pub log: VecDeque<String>,
    /// A download completed or a message came since the last frame.
    pub attention_due: bool,
    /// The daemon's last log line when we logged in
    /// (`EC_OP_GET_LAST_LOG_ENTRY`): the status bar's until a new one.
    pub last_log: String,
    /// An export of shared files to a collection being saved: where, the
    /// links, and whether a file there may be replaced.
    pub export: Option<(String, Vec<String>, bool)>,
    /// The log being saved: where, its text, and whether to replace a file
    /// there.
    pub log_save: Option<(String, String, bool)>,
    /// The daemon's user nick, read at login.
    pub nick: String,
    /// What our links name us by, read at login.
    pub identity: crate::links::Identity,
    pub notices: VecDeque<(Instant, bool, String)>,

    pub downloads: Vec<PartFile>,
    pub downloads_table: TableState,
    pub link_input: String,
    /// The window had focus at the last frame.
    pub window_focused: bool,
    /// Links the clipboard offered already, not offered again.
    pub clipboard_offered: Vec<String>,
    /// The lists' filters (`table::filter_box`).
    pub downloads_filter: String,
    pub shared_filter: String,
    pub results_filter: String,
    /// The filter's sense reversed, and known files hidden (aMule's
    /// `CSearchListCtrl::SetFilter`).
    pub results_invert: bool,
    pub results_hide_known: bool,
    /// Hide the results reported as fake (aMule-org #2997); kept across
    /// searches.
    pub results_hide_fake: bool,
    /// Only the results with a complete source (aMule-org #2993).
    pub results_complete_only: bool,
    /// Hide the programs, by any of their names (aMule-org #2993).
    pub results_hide_programs: bool,
    /// Hide the results whose download was cancelled (aMule-org #3006).
    pub results_hide_cancelled: bool,
    /// The results queued from the list since the filter was last set:
    /// still shown while known files are hidden, as aMule keeps them.
    pub queued_here: std::collections::HashSet<remule_ec::model::Hash>,
    /// No text field had the keys when this frame began: a key pressed is
    /// for the lists (Enter in the search box both searches and lets go of
    /// the keys in the same frame).
    pub keys_free: bool,
    /// The category search results are downloaded into.
    pub search_category: u32,
    pub servers_filter: String,
    pub log_filter: String,
    /// The options of the session last established, to log in again with
    /// when it is lost; none once the user disconnects.
    pub session: Option<ConnectOptions>,
    /// A reconnection under way: tries so far, and when the next is due.
    pub reconnect: Option<(u32, Instant)>,
    /// Links from the command line, added once logged in.
    pub pending_links: Vec<String>,
    /// Whether a downloads list has come since logging in: the first
    /// tells no completions (they were complete before).
    pub downloads_seen: bool,
    /// Since when a connection's first update (the downloads and shared
    /// files) is awaited (aMule-org #2846: the daemon builds it before it
    /// sends a byte, which with a big share can take minutes); `None` once
    /// it is in.
    pub lists_awaited: Option<std::time::Instant>,
    /// The details window open, if any.
    pub details: Option<crate::details::Details>,
    /// Which downloads the list shows, by state.
    pub downloads_state: crate::pages::StateFilter,
    pub confirm_cancel: Option<Vec<(remule_ec::model::Hash, u32, String)>>,
    /// The Kad lookup diagnostics window (`CKadLookupView`): its text, when
    /// open.
    pub kad_lookups: Option<String>,
    /// The Kad contact distribution window, while open: what the daemon
    /// last told (None: not yet, or it does not tell it).
    pub kad_distribution: Option<Option<remule_ec::model::KadDistribution>>,
    /// The path mappings being edited (`OnPathMappingAdd` and the list),
    /// while their window is open.
    pub path_mappings_edit: Option<Vec<crate::local::PathMapping>>,
    /// The Kad buddy diagnostics window, while open.
    pub kad_buddy: Option<Option<Vec<remule_ec::model::BuddyCounter>>>,
    /// Asking whether to shut the daemon down.
    pub confirm_shutdown: bool,
    /// "Quit remule-gui?" asked; and answered yes, so the close goes on.
    pub confirm_quit: bool,
    pub quit_confirmed: bool,
    pub tray: crate::tray::TrayState,
    /// The About window is open.
    pub about: bool,
    /// The license text is shown (aMule-org #3037).
    pub licenses: bool,
    /// Shared files to delete from disk, once confirmed.
    pub confirm_delete: Option<Vec<remule_ec::model::SharedFile>>,
    /// A program about to be opened, while it waits for a yes.
    pub confirm_open: Option<std::path::PathBuf>,
    /// Whether that question's "No" is still to take the focus.
    pub confirm_open_focus: bool,
    /// Anything else asked before it is done (servers or friends removed
    /// with the Delete key).
    pub confirm: Option<crate::pages::Confirm>,
    /// "Clear search history" asked, not yet answered.
    pub confirm_clear_history: bool,
    /// The event commands window is open.
    pub events_open: bool,
    /// When `ED2KLinks` was last looked at (`AddLinksFromFile`, a second
    /// apart).
    links_checked: Option<Instant>,

    pub shared: Vec<SharedFile>,
    pub shared_table: TableState,

    pub servers: Vec<Server>,
    pub servers_table: TableState,
    pub new_server_addr: String,
    pub new_server_name: String,
    /// The Networks page's fields: a server.met URL, a Kad node to start
    /// from, a nodes.dat URL, an IP filter URL.
    pub server_met_url: String,
    pub kad_node: String,
    pub nodes_url: String,
    pub ipfilter_url: String,
    /// A line to write into the daemon's log: its text, whether to the
    /// debug log, whether important.
    pub log_note: String,
    pub log_note_debug: bool,
    pub log_note_important: bool,

    pub stats_tree: Option<remule_ec::stattree::StatNode>,
    /// The searches the daemon keeps, and the tab shown (0: the current).
    pub search_tabs: Vec<remule_ec::model::SearchTab>,
    pub search_tab: u32,
    /// The searches "More" can no longer widen (`m_moreExhausted`; 0 the
    /// current one, cleared by a new search).
    pub more_exhausted: std::collections::HashSet<u32>,
    /// Each browse tab's state, as its progress last told it.
    pub browse_states: std::collections::HashMap<u32, remule_ec::model::BrowseStatus>,
    /// The search results whose other names are shown, by ECID.
    pub results_expanded: std::collections::HashSet<u32>,
    /// The preferences dialog: open, and the settings being edited (none
    /// until read).
    pub prefs_open: bool,
    /// The shared folders' question, while it waits for an answer.
    pub prefs_share_question: Option<String>,
    /// The category being edited, in its dialog.
    pub category_edit: Option<remule_ec::model::Category>,
    /// A shared file's comment and rating being edited: its hash and name,
    /// the comment, the rating.
    pub comment_edit: Option<(remule_ec::model::Hash, String, String, u8)>,
    /// A file being renamed: its hash, its name, the name typed.
    pub rename_edit: Option<(remule_ec::model::Hash, String, String)>,
    pub prefs_edit: Option<crate::prefs::PrefsEdit>,
    /// The settings as read, to send only what was changed.
    pub prefs_read: Option<crate::prefs::PrefsEdit>,
    /// `--prefs`: the dialog opened on this page once logged in.
    pub prefs_at_start: Option<crate::prefs::PrefsPage>,
    /// `--geometry`: placed on the first frame, once the screen is known.
    pub geometry: Option<crate::geometry::Geometry>,
    /// The download categories, the one shown (0: all), a new one's title.
    pub categories: Vec<remule_ec::model::Category>,
    pub category_shown: u32,
    pub new_category: String,
    pub clients: Vec<remule_ec::updates::Peer>,
    /// The servers' ECIDs, by address (from the incremental update).
    pub server_ids: Vec<remule_ec::updates::ServerId>,
    /// The servers' messages, and whether they are shown instead of the
    /// log.
    pub server_info: String,
    pub show_server_info: bool,
    pub clients_table: TableState,
    /// Under the shared files: the selected file's peers rather than its
    /// comments (`SharedFilePeersListCtrl`).
    pub shared_peers: bool,
    pub shared_peers_table: TableState,
    pub clients_tab: ClientsTab,
    pub known_clients: Vec<remule_ec::model::KnownClient>,
    pub known_table: TableState,

    pub friends: Vec<remule_ec::updates::Friend>,
    pub friends_table: TableState,
    /// The client lists' filter (Uploads, Queue, Clients) and the friends'.
    pub clients_filter: String,
    pub friends_filter: String,
    /// The conversations, and whether the daemon keeps them for us.
    pub chat: crate::chat::ChatState,
    pub chat_enabled: bool,
    /// The window title set last.
    pub title: String,
    pub new_friend_addr: String,
    /// "Add a friend" chosen: the address field takes the keys.
    pub add_friend_asked: bool,
    pub new_friend_name: String,
    pub new_friend_hash: String,

    pub search_results: Vec<SearchResult>,
    pub search_progress: SearchProgress,
    /// The search a new one replaced, while the new one's ID is not known.
    pub search_replaced: Option<u32>,
    pub search_table: TableState,
    pub search: SearchForm,
    /// `GetSearchForm`: the form each search tab was started from, by its
    /// ID, for Repeat search (aMule-org #2805); and those started but not
    /// yet seen as a tab.
    pub tab_forms: std::collections::HashMap<u32, SearchForm>,
    pub pending_forms: Vec<SearchForm>,
    /// Repeat search asked: the form, loaded, is started at once.
    pub repeat_search: bool,
}

/// Each new search tab takes the form it was started from (the oldest
/// waiting with its words and kind); tabs gone forget theirs.
pub fn assign_tab_forms(
    pending: &mut Vec<SearchForm>,
    forms: &mut std::collections::HashMap<u32, SearchForm>,
    tabs: &[remule_ec::model::SearchTab],
) {
    for tab in tabs {
        if forms.contains_key(&tab.id) {
            continue;
        }
        if let Some(i) = pending
            .iter()
            .position(|f| f.text.trim() == tab.name && f.kind.code() == tab.kind)
        {
            forms.insert(tab.id, pending.remove(i));
        }
    }
    forms.retain(|id, _| tabs.iter().any(|x| x.id == *id));
}

/// The most characters a connection field of the status bar shows.
const STATUS_FIELD_CHARS: usize = 40;

/// A connection field of the status bar, a long one cut with an ellipsis
/// (aMule-org #2482: a long server name squeezed the log out).
pub fn status_field(text: &str) -> String {
    if text.chars().count() <= STATUS_FIELD_CHARS {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(STATUS_FIELD_CHARS - 1).collect();
    short.push('…');
    short
}

/// The log record header's length (`LogRecordHeaderLength`): the time to
/// the millisecond, its UTC offset and the severity, padded.
const LOG_HEADER_LEN: usize = 36;

/// `FormatStatusBarLogLine` (aMule-org #2479): the status bar's log line
/// with a compact `2026-10-18 17:42:31` time and no severity, its first
/// line only; a line without a record header as it is.
pub fn status_log_line(line: &str) -> String {
    let line = line.lines().next().unwrap_or("");
    let b = line.as_bytes();
    const PATTERN: &[u8] = b"0000-00-00T00:00:00.000+00:00 ";
    let header = b.len() >= LOG_HEADER_LEN
        && PATTERN.iter().zip(b).all(|(&p, &c)| match p {
            b'0' => c.is_ascii_digit(),
            b'+' => c == b'+' || c == b'-',
            p => c == p,
        })
        && matches!(
            &line[PATTERN.len()..LOG_HEADER_LEN],
            "TRACE " | "DEBUG " | "INFO  " | "WARN  " | "ERROR "
        );
    if !header {
        return line.to_owned();
    }
    format!(
        "{} {} {}",
        &line[..10],
        &line[11..19],
        &line[LOG_HEADER_LEN..]
    )
}

/// The seconds the first lists have been awaited, once the splash is due:
/// after a second, so a fast link never sees it.
pub fn splash_wait(awaited: Option<std::time::Instant>, now: std::time::Instant) -> Option<u64> {
    let waited = now.saturating_duration_since(awaited?);
    (waited >= std::time::Duration::from_secs(1)).then_some(waited.as_secs())
}

/// Whether the search started is still running after progress `p`: a
/// finished one ends it, but not the progress of the search it replaced,
/// which a poll already under way can still bring (aMule-org #2807:
/// Search came back while the new search ran). Progress of another search
/// tells the new one is known.
pub fn still_running(running: bool, p: &SearchProgress, replaced: &mut Option<u32>) -> bool {
    if p.id.is_some() && p.id == *replaced {
        return running;
    }
    if p.id.is_some() {
        *replaced = None;
    }
    running && !p.finished
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchForm {
    pub text: String,
    pub kind: SearchKind,
    pub file_type: usize,
    pub extension: String,
    pub min_mb: String,
    pub max_mb: String,
    pub availability: String,
    /// The media filters, as typed: the least duration (in minutes, or
    /// seconds), the least bitrate, and the words to find.
    pub min_length: String,
    pub length_in_seconds: bool,
    pub min_bitrate: String,
    pub codec: String,
    pub title: String,
    pub album: String,
    pub artist: String,
    pub running: bool,
}

impl Default for SearchForm {
    fn default() -> Self {
        SearchForm {
            text: String::new(),
            kind: SearchKind::All,
            file_type: 0,
            extension: String::new(),
            min_mb: String::new(),
            max_mb: String::new(),
            availability: String::new(),
            min_length: String::new(),
            length_in_seconds: false,
            min_bitrate: String::new(),
            codec: String::new(),
            title: String::new(),
            album: String::new(),
            artist: String::new(),
            running: false,
        }
    }
}

impl SearchForm {
    /// `OnBnClickedReset`: the name, the type and every filter cleared;
    /// the search kind kept, as the running state.
    pub fn reset(&mut self) {
        *self = SearchForm {
            kind: self.kind,
            running: self.running,
            ..SearchForm::default()
        };
    }

    /// Whether there is anything to reset.
    pub fn is_reset(&self) -> bool {
        let blank = SearchForm {
            kind: self.kind,
            running: self.running,
            ..SearchForm::default()
        };
        *self == blank
    }
}

const MAX_LOG: usize = 5000;

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, args: crate::Args) -> Self {
        let mut settings: Settings = cc
            .storage
            .and_then(|s| eframe::get_value(s, eframe::APP_KEY))
            .unwrap_or_default();
        // Not for a run told what to show (a page or the preferences).
        if starts_minimized(
            settings.start_minimized,
            args.page.is_some() || args.prefs.is_some(),
        ) {
            cc.egui_ctx
                .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        if let Some(h) = args.host {
            settings.host = h;
        }
        if let Some(p) = args.port {
            settings.port = p;
        }
        if let Some(p) = args.page {
            settings.page = p;
        }
        let prefs_at_start = args.prefs;
        let worker = Worker::spawn(cc.egui_ctx.clone());
        worker.set_page(settings.page);
        worker.set_tree_cap(settings.client_versions);
        worker.set_graph_every(settings.graph_seconds);
        worker.set_tree_every(settings.tree_seconds);
        let downloads_state = settings.downloads_state;
        let search_kind = settings
            .search_kind
            .and_then(SearchKind::from_code)
            .unwrap_or(SearchKind::All);
        let mut app = App {
            settings,
            worker,
            conn: Conn::Disconnected { error: None },
            password: String::new(),
            stats: None,
            history: VecDeque::with_capacity(HISTORY_LEN),
            graph_session: None,
            graph_span: 600,
            graph_kind: GraphKind::default(),
            log: VecDeque::new(),
            attention_due: false,
            last_log: String::new(),
            nick: String::new(),
            identity: Default::default(),
            export: None,
            log_save: None,
            notices: VecDeque::new(),
            downloads: Vec::new(),
            // #1592: the Part column (the .part.met's number) hidden in a
            // new profile, as aMule hides it.
            downloads_table: TableState::sorted_by(0, false).with_hidden([DOWNLOAD_PART_COLUMN]),
            link_input: String::new(),
            window_focused: false,
            clipboard_offered: Vec::new(),
            downloads_filter: String::new(),
            shared_filter: String::new(),
            results_filter: String::new(),
            results_invert: false,
            results_hide_known: false,
            results_hide_fake: false,
            results_complete_only: false,
            results_hide_programs: false,
            results_hide_cancelled: false,
            queued_here: Default::default(),
            keys_free: true,
            search_category: 0,
            servers_filter: String::new(),
            log_filter: String::new(),
            session: None,
            reconnect: None,
            pending_links: args.links.clone(),
            downloads_seen: false,
            lists_awaited: None,
            details: None,
            downloads_state,
            confirm_cancel: None,
            kad_lookups: None,
            kad_distribution: None,
            path_mappings_edit: None,
            kad_buddy: None,
            confirm_shutdown: false,
            confirm_quit: false,
            quit_confirmed: false,
            tray: Default::default(),
            about: false,
            licenses: false,
            confirm_delete: None,
            confirm_open: None,
            confirm_open_focus: true,
            confirm: None,
            confirm_clear_history: false,
            events_open: false,
            links_checked: None,
            shared: Vec::new(),
            // The media columns hidden until asked for, as aMule has them.
            shared_table: TableState::sorted_by(0, false).with_hidden(14..20),
            servers: Vec::new(),
            // The flags are diagnostics, hidden until asked for, as in
            // aMule's release builds.
            servers_table: TableState::sorted_by(2, true).with_hidden([12, 13]),
            new_server_addr: String::new(),
            new_server_name: String::new(),
            server_met_url: String::new(),
            kad_node: String::new(),
            nodes_url: String::new(),
            ipfilter_url: String::new(),
            log_note: String::new(),
            log_note_debug: false,
            log_note_important: false,
            stats_tree: None,
            search_tabs: Vec::new(),
            search_tab: 0,
            more_exhausted: Default::default(),
            browse_states: Default::default(),
            results_expanded: Default::default(),
            prefs_open: false,
            prefs_share_question: None,
            category_edit: None,
            comment_edit: None,
            rename_edit: None,
            prefs_edit: None,
            prefs_read: None,
            prefs_at_start,
            geometry: args.geometry,
            categories: Vec::new(),
            category_shown: 0,
            new_category: String::new(),
            clients: Vec::new(),
            server_ids: Vec::new(),
            server_info: String::new(),
            show_server_info: false,
            clients_table: TableState::default(),
            shared_peers: false,
            shared_peers_table: TableState::default(),
            known_clients: Vec::new(),
            known_table: TableState::default(),
            clients_tab: ClientsTab::Uploads,
            friends: Vec::new(),
            friends_table: TableState::default(),
            clients_filter: String::new(),
            friends_filter: String::new(),
            chat: Default::default(),
            chat_enabled: false,
            title: window_title(0, 0, None, false),
            new_friend_addr: String::new(),
            add_friend_asked: false,
            new_friend_name: String::new(),
            new_friend_hash: String::new(),
            search_results: Vec::new(),
            search_progress: SearchProgress::default(),
            search_replaced: None,
            search_table: TableState::sorted_by(2, true),
            tab_forms: Default::default(),
            pending_forms: Vec::new(),
            repeat_search: false,
            search: SearchForm {
                text: String::new(),
                kind: search_kind,
                file_type: 0,
                extension: String::new(),
                min_mb: String::new(),
                max_mb: String::new(),
                availability: String::new(),
                min_length: String::new(),
                length_in_seconds: false,
                min_bitrate: String::new(),
                codec: String::new(),
                title: String::new(),
                album: String::new(),
                artist: String::new(),
                running: false,
            },
        };
        // Like amulegui with a saved or given password: connect straight away.
        if let Some(pw) = args.password {
            app.password = pw;
            app.connect();
        } else if (app.settings.remember_password && app.settings.password_digest.is_some())
            || args.skip
        {
            // `--skip`: the dialog's saved values as they are, once.
            app.connect();
        }
        let sorting = app.settings.sorting.clone();
        let hidden = app.settings.hidden_columns.clone();
        for (name, t) in app.tables() {
            if let Some(&(col, desc)) = sorting.get(name) {
                t.sort_col = col;
                t.descending = desc;
            }
        }
        apply_hidden_columns(app.tables(), &hidden);
        app
    }

    /// The lists whose sorting and hidden columns are kept, by name.
    fn tables(&mut self) -> [(&'static str, &mut TableState); 7] {
        [
            ("downloads", &mut self.downloads_table),
            ("shared", &mut self.shared_table),
            ("servers", &mut self.servers_table),
            ("clients", &mut self.clients_table),
            ("known", &mut self.known_table),
            ("friends", &mut self.friends_table),
            ("results", &mut self.search_table),
        ]
    }

    fn connect(&mut self) {
        let digest = if self.password.is_empty() {
            match &self.settings.password_digest {
                Some(d) => d.clone(),
                None => srp::password_digest(""),
            }
        } else {
            srp::password_digest(&self.password)
        };
        self.settings.password_digest = self.settings.remember_password.then(|| digest.clone());
        self.password.clear();
        self.conn = Conn::Connecting;
        let mut o = ConnectOptions::new(self.settings.host.trim(), self.settings.port, digest);
        o.force_zlib = self.settings.force_zlib;
        // Searches by ID, as amulegui: tabs, and the browses of peers'
        // files among them.
        o.capabilities
            .push(remule_ec::codes::EC_TAG_CAN_MULTI_SEARCH);
        // The daemon's searches listed and its shared folders set, each
        // sent only once it echoes that it serves them.
        o.capabilities.extend([
            remule_ec::codes::EC_TAG_CAN_SEARCH_LIST,
            remule_ec::codes::EC_TAG_CAN_SHAREDDIRS_CONFIG,
            // Every search's results in one poll, unchanged ones not sent
            // again (amulegui's union with partial search).
            remule_ec::codes::EC_TAG_CAN_PARTIAL_SEARCH,
        ]);
        self.reconnect = None;
        self.session = Some(o.clone());
        self.worker.connect(o);
    }

    /// After a session is lost: log in again with its options, after a
    /// wait that grows with each try. Never for a login that never
    /// succeeded, nor once the user disconnected.
    fn reconnect_if_due(&mut self, ctx: &egui::Context) {
        let Some((tries, at)) = self.reconnect else {
            return;
        };
        if !matches!(self.conn, Conn::Disconnected { .. }) {
            return;
        }
        let Some(o) = self.session.clone() else {
            self.reconnect = None;
            return;
        };
        if Instant::now() >= at {
            self.conn = Conn::Connecting;
            self.reconnect = Some((tries + 1, at));
            self.worker.connect(o);
        } else {
            ctx.request_repaint_after(at - Instant::now());
        }
    }

    /// The user's own disconnect: no reconnecting after it.
    pub fn forget_session(&mut self) {
        self.session = None;
        self.reconnect = None;
    }

    pub fn notify(&mut self, ok: bool, text: impl Into<String>) {
        self.notices.push_back((Instant::now(), ok, text.into()));
        while self.notices.len() > 4 {
            self.notices.pop_front();
        }
    }

    fn drain_updates(&mut self) {
        while let Ok(u) = self.worker.rx.try_recv() {
            match u {
                Update::Connected(info) => {
                    self.downloads_seen = false;
                    self.lists_awaited = Some(std::time::Instant::now());
                    self.chat.reset();
                    self.chat_enabled = info.echoed(remule_ec::codes::EC_TAG_CAN_CHAT_SESSIONS);
                    // Another daemon, or the same one restarted: its own clock.
                    self.history.clear();
                    self.graph_session = None;
                    self.reconnect = None;
                    if !self.pending_links.is_empty() {
                        let links = std::mem::take(&mut self.pending_links);
                        let n = links.len();
                        self.worker.job(move |c| {
                            c.add_links(&links).map(|()| format!("Added {n} link(s)"))
                        });
                    }
                    self.log.push_back(format!(
                        "Connected to aMule {} ({})",
                        info.version, info.cipher
                    ));
                    self.conn = Conn::Connected(info);
                    if self.prefs_at_start.is_some() {
                        self.open_prefs();
                    }
                }
                Update::ConnectFailed(e, auth) => {
                    // Reconnecting: try again later, unless the password
                    // was refused (retrying could lock it out).
                    self.reconnect = match self.reconnect {
                        Some((tries, _)) if !auth && self.session.is_some() => {
                            Some((tries, Instant::now() + reconnect_wait(tries)))
                        }
                        _ => None,
                    };
                    if auth {
                        self.session = None;
                    }
                    self.conn = Conn::Disconnected { error: Some(e) };
                }
                Update::Lost(e) => {
                    // The reconnect is told of instead.
                    self.lists_awaited = None;
                    self.conn = Conn::Disconnected {
                        error: Some(format!("Connection lost: {e}")),
                    };
                    self.stats = None;
                    if self.session.is_some() {
                        self.reconnect = Some((0, Instant::now() + reconnect_wait(0)));
                    }
                }
                Update::KnownClients(k) => self.known_clients = k,
                Update::Chat(s) => {
                    let here = self.settings.page == Page::Messages;
                    let before: Vec<remule_ec::chat::ChatTarget> =
                        self.chat.chats.iter().map(|c| c.target).collect();
                    let new_messages = self.chat.merge(s, here);
                    // `CChatSelector::StartSession`: a conversation a peer
                    // began, the GUI command for New chat session, %SENDER
                    // its name.
                    if let Some(cmd) = self
                        .settings
                        .event_command(ed2k_formats::user_events::Event::NewChatSession)
                        .map(str::to_owned)
                    {
                        for sender in crate::chat::new_sessions(&before, &self.chat.chats) {
                            if let Err(e) = crate::local::run_event_command(
                                ed2k_formats::user_events::Event::NewChatSession,
                                &cmd,
                                &[("SENDER", sender)],
                            ) {
                                self.log.push_back(e);
                            }
                        }
                    }
                    for m in new_messages {
                        if !here {
                            self.notify(true, format!("New message from {}: {}", m.from, m.text));
                        }
                        self.attention_due = true;
                    }
                }
                Update::KadLookups(text) => self.kad_lookups = Some(text),
                Update::KadBuddy(b) => {
                    if self.kad_buddy.is_some() {
                        self.kad_buddy = Some(b);
                    }
                }
                Update::KadDistribution(d) => {
                    // Only while its window is open.
                    if self.kad_distribution.is_some() {
                        self.kad_distribution = Some(d);
                    }
                }
                Update::Graphs(points, session) => {
                    add_points(&mut self.history, points);
                    if session.is_some() {
                        self.graph_session = session;
                    }
                }
                Update::Stats(s) => {
                    for l in &s.new_log_lines {
                        self.log.extend(l.lines().map(str::to_owned));
                    }
                    while self.log.len() > MAX_LOG {
                        self.log.pop_front();
                    }
                    self.stats = Some(*s);
                }
                Update::Downloads(d) => {
                    self.downloads_table
                        .retain(|id| d.iter().any(|f| u64::from(f.ecid) == id));
                    if self.downloads_seen {
                        // amulegui's GUI command for Download completed,
                        // %FILE empty as on a remote GUI.
                        if let Some(cmd) = self
                            .settings
                            .event_command(ed2k_formats::user_events::Event::DownloadCompleted)
                            .map(str::to_owned)
                        {
                            for f in completed_files(&self.downloads, &d) {
                                let values = [
                                    ("FILE", String::new()),
                                    ("NAME", f.name.clone()),
                                    ("HASH", remule_ec::model::hash_hex(&f.hash)),
                                    ("SIZE", f.size.to_string()),
                                    (
                                        "DLACTIVETIME",
                                        ed2k_formats::user_events::seconds_to_hm(f.download_active),
                                    ),
                                ];
                                if let Err(e) = crate::local::run_event_command(
                                    ed2k_formats::user_events::Event::DownloadCompleted,
                                    &cmd,
                                    &values,
                                ) {
                                    self.log.push_back(e);
                                }
                            }
                        }
                        for name in newly_completed(&self.downloads, &d) {
                            self.log.push_back(format!("Download completed: {name}"));
                            self.notify(true, format!("Download completed: {name}"));
                            self.attention_due = true;
                            if self.settings.desktop_notify {
                                if let Err(e) =
                                    crate::local::desktop_notify("Download completed", &name)
                                {
                                    self.log.push_back(e);
                                }
                            }
                        }
                    }
                    self.downloads_seen = true;
                    self.lists_awaited = None;
                    self.downloads = d;
                }
                Update::Shared(s) => {
                    self.shared_table
                        .retain(|id| s.iter().any(|f| u64::from(f.ecid) == id));
                    self.shared = s;
                }
                Update::StatsTree(t) => self.stats_tree = Some(*t),
                Update::SearchTabs(t) => {
                    if self.search_tab != 0 && !t.iter().any(|x| x.id == self.search_tab) {
                        self.search_tab = 0;
                        self.worker.set_search_tab(0);
                    }
                    self.browse_states
                        .retain(|id, _| t.iter().any(|x| x.id == *id));
                    assign_tab_forms(&mut self.pending_forms, &mut self.tab_forms, &t);
                    self.search_tabs = t;
                }
                Update::Prefs(mut p) => {
                    if self.prefs_open {
                        if let Some(page) = self.prefs_at_start.take() {
                            p.page = page;
                            // For scripts (the CI's GUI tour): read and shown.
                            eprintln!("remule-gui: preferences read ({})", page.name());
                        }
                        self.prefs_read = Some((*p).clone());
                        self.prefs_edit = Some(*p);
                    }
                }
                Update::Categories(c) => {
                    if !c.iter().any(|x| x.index == self.category_shown) {
                        self.category_shown = 0;
                    }
                    self.categories = c;
                }
                Update::Clients(c) => {
                    self.clients_table
                        .retain(|id| c.iter().any(|x| u64::from(x.ecid) == id));
                    self.clients = c;
                }
                Update::ServerIds(s) => self.server_ids = s,
                Update::ServerInfo(t) => self.server_info = t,
                Update::LastLog(l) => self.last_log = l,
                Update::Nick(n) => self.nick = n,
                Update::Identity(i) => self.identity = i,
                // The next login needs the new one: kept as the saved one
                // when a password is kept.
                Update::EcPassword(d) => {
                    // A reconnect logs in with the new one too.
                    if let Some(o) = &mut self.session {
                        o.password_digest = d.clone();
                    }
                    if self.settings.remember_password {
                        self.settings.password_digest = Some(d);
                    }
                }
                Update::Friends(f) => {
                    self.friends_table
                        .retain(|id| f.iter().any(|x| u64::from(x.ecid) == id));
                    self.friends = f;
                }
                Update::Servers(s) => {
                    self.servers_table
                        .retain(|id| s.iter().any(|x| crate::pages::server_id(x) == id));
                    self.servers = s;
                }
                Update::Search(r, p) => {
                    // Gone from the daemon (another client closed it, or it
                    // was evicted): its tab closed here, as amulegui's
                    // `ApplySearchProgress` closes it, rather than left
                    // showing results that can no longer be downloaded.
                    if p.expired
                        && self.search_tab != 0
                        && p.id.is_none_or(|id| id == self.search_tab)
                    {
                        let id = self.search_tab;
                        self.search_tabs.retain(|t| t.id != id);
                        self.browse_states.remove(&id);
                        self.search_tab = 0;
                        self.worker.set_search_tab(0);
                        self.notify(
                            false,
                            "That search is no longer held by the daemon; its tab was closed",
                        );
                        continue;
                    }
                    if let (Some(id), Some(b)) = (p.id, p.browse) {
                        self.browse_states.insert(id, b);
                    }
                    self.search.running =
                        still_running(self.search.running, &p, &mut self.search_replaced);
                    self.search_table
                        .retain(|id| r.iter().any(|x| u64::from(x.ecid) == id));
                    self.search_results = r;
                    self.search_progress = p;
                }
                Update::SearchMore { id, reaskable } => {
                    if reaskable == Some(false) {
                        self.more_exhausted.insert(id);
                        self.notify(
                            true,
                            "Asked Kad for more; this search cannot be widened again",
                        );
                    } else {
                        self.notify(true, "Asked Kad for more results");
                    }
                }
                Update::Notice { ok, text } => self.notify(ok, text),
            }
        }
    }

    pub fn connected(&self) -> bool {
        matches!(self.conn, Conn::Connected(_))
    }

    /// Whether the daemon deletes complete files from disk (it echoed
    /// `EC_TAG_CAN_DELETE_COMPLETE` at login, as amulegui checks).
    pub fn can_delete_complete(&self) -> bool {
        matches!(&self.conn, Conn::Connected(i)
            if i.echoed(remule_ec::codes::EC_TAG_CAN_DELETE_COMPLETE))
    }

    /// Whether the daemon bans and unbans clients when asked (it echoed
    /// `EC_TAG_CAN_CLIENT_BAN` at login).
    pub fn can_ban_clients(&self) -> bool {
        matches!(&self.conn, Conn::Connected(i)
            if i.echoed(remule_ec::codes::EC_TAG_CAN_CLIENT_BAN))
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        // `VerticalToolbar`: down the left side, or across the top.
        let vertical = self.settings.vertical_toolbar;
        let outer = if vertical {
            egui::Layout::top_down(egui::Align::Min)
        } else {
            egui::Layout::left_to_right(egui::Align::Center)
        };
        ui.with_layout(outer, |ui| {
            ui.spacing_mut().button_padding = egui::vec2(10.0, 6.0);
            let conn = self
                .stats
                .as_ref()
                .map(|s| s.conn.clone())
                .unwrap_or_default();
            let online = conn.ed2k_connected() || conn.ed2k_connecting() || conn.kad_running();
            ui.add_enabled_ui(self.connected(), |ui| {
                if online {
                    if ui
                        .button(RichText::new("⏹ Disconnect").size(15.0))
                        .on_hover_text("Disconnect from eD2k and Kad")
                        .clicked()
                    {
                        self.worker
                            .job(|c| c.disconnect_all().map(|()| String::new()));
                    }
                } else if ui
                    .button(RichText::new("▶ Connect").size(15.0))
                    .on_hover_text("Connect to eD2k and Kad")
                    .clicked()
                {
                    self.worker.job(|c| c.connect_all().map(|()| String::new()));
                }
            });
            ui.separator();
            for (page, label) in [
                (Page::Networks, "🌐 Networks"),
                (Page::Searches, "🔍 Searches"),
                (Page::Transfers, "⬇ Transfers"),
                (Page::Shared, "📂 Shared files"),
                (Page::Statistics, "📊 Statistics"),
                (Page::Messages, "💬 Messages"),
            ] {
                let unread = self.chat.unread();
                let label = if page == Page::Messages && unread > 0 {
                    format!("{label} ({unread})")
                } else {
                    label.to_owned()
                };
                if ui
                    .selectable_label(self.settings.page == page, RichText::new(label).size(15.0))
                    .on_hover_text(format!("Ctrl+{} or {}", page as u8 + 1, alt_key(page)))
                    .clicked()
                {
                    self.show_page(page);
                }
            }
            ui.separator();
            if ui
                .button(RichText::new("⚙ Preferences").size(15.0))
                .on_hover_text("Ctrl+P")
                .clicked()
            {
                self.open_prefs();
            }
            ui.menu_button(RichText::new("View").size(15.0), |ui| {
                ui.label(RichText::new("Colours").strong());
                for (t, label) in [
                    (Theme::System, "As the system"),
                    (Theme::Light, "Light"),
                    (Theme::Dark, "Dark"),
                ] {
                    ui.radio_value(&mut self.settings.theme, t, label);
                }
                ui.separator();
                ui.label(RichText::new("Rates in the title").strong());
                for (m, label) in [(0, "Not shown"), (1, "After the name"), (2, "Before the name")] {
                    ui.radio_value(&mut self.settings.rates_in_title, m, label);
                }
                ui.checkbox(&mut self.settings.version_in_title, "Version in the title");
                ui.separator();
                if ui
                    .button("Path mappings…")
                    .on_hover_text("The daemon's folders as reached from this machine, to open its files from here")
                    .clicked()
                {
                    self.path_mappings_edit = Some(self.settings.path_mappings.clone());
                    ui.close_menu();
                }
                ui.checkbox(&mut self.settings.prompt_on_exit, "Ask before quitting");
                ui.checkbox(&mut self.settings.start_minimized, "Start minimized");
                ui.checkbox(&mut self.settings.live_sort, "Live sorting")
                    .on_hover_text("Rows move as their values change; off, they stay put until a header is clicked");
                ui.checkbox(&mut self.settings.clipboard_links, "Offer copied links")
                    .on_hover_text("When this window gets focus, ed2k and magnet file links copied to the clipboard go in the empty links box; nothing is added without a click");
                ui.checkbox(&mut self.settings.show_bars, "Progress bars");
                ui.add_enabled_ui(self.settings.show_bars, |ui| {
                    ui.checkbox(&mut self.settings.show_percent, "Percentage on the progress bars");
                    ui.horizontal(|ui| {
                        ui.label("3D depth:");
                        ui.add(egui::DragValue::new(&mut self.settings.bar_depth).range(0..=5))
                            .on_hover_text("0 draws the bars flat; 1 to 5 round them, 5 the most");
                    });
                });
                if ui
                    .checkbox(&mut self.settings.keep_search_history, "Remember searches")
                    .changed()
                    && !self.settings.keep_search_history
                {
                    self.settings.search_history.clear();
                }
                ui.checkbox(&mut self.settings.category_infos, "Counts on the category tabs")
                    .on_hover_text("Downloads receiving / all, after each category's name");
                ui.checkbox(&mut self.settings.show_overhead, "Overhead in the status bar")
                    .on_hover_text("The protocol's own traffic, KiB/s, after each rate");
                ui.separator();
                ui.checkbox(&mut self.settings.tray, "Tray icon").on_hover_text(
                    if self.tray.running() || !self.settings.tray {
                        "The rates on hover; a click brings the window back"
                    } else {
                        "No tray answered on this desktop"
                    },
                );
                ui.menu_button("File statistics site", |ui| {
                    ui.label("Offered as \"Get NAME for this file\" on search results and shared files");
                    ui.horizontal(|ui| {
                        ui.label("Name");
                        ui.text_edit_singleline(&mut self.settings.stats_site_name);
                    });
                    ui.horizontal(|ui| {
                        ui.label("URL (the hash goes after it)");
                        ui.text_edit_singleline(&mut self.settings.stats_site_url);
                    });
                    ui.label(RichText::new("An empty name offers none.").weak());
                });
                // aMule's "Register aMule for ed2k:// links" and the like.
                if ui.button("Event commands…").clicked() {
                    self.events_open = true;
                    ui.close_menu();
                }
                ui.menu_button("Desktop", |ui| {
                    // `AutostartManager`'s "Start aMule automatically when I
                    // log in".
                    let mut at_login = crate::desktop::starts_at_login();
                    if ui.checkbox(&mut at_login, "Start remule-gui when I log in").changed() {
                        if let Err(e) = crate::desktop::set_start_at_login(at_login) {
                            self.notify(false, e);
                        }
                    }
                    for (t, label) in DESKTOP_TARGETS {
                        let mut on = crate::desktop::is_handler(t);
                        if ui.checkbox(&mut on, label).changed() {
                            match crate::desktop::set_handler(t, on) {
                                Ok(()) => self.notify(true, format!("{label}: {}", if on { "yes" } else { "no" })),
                                Err(e) => self.notify(false, e),
                            }
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Video player:");
                    ui.text_edit_singleline(&mut self.settings.video_player)
                        .on_hover_text("For previews of unfinished downloads and for finished video and audio files. %PARTFILE is the file, %PARTNAME its name; with neither, the file is added at the end.");
                });
                ui.horizontal(|ui| {
                    ui.label("Browser:");
                    ui.text_edit_singleline(&mut self.settings.browser)
                        .on_hover_text("The command web pages are opened with; %s is the address (added at the end without it). Empty: the desktop's browser.");
                });
                ui.horizontal(|ui| {
                    ui.label("Tooltip delay:");
                    ui.add(
                        egui::DragValue::new(&mut self.settings.tooltip_delay)
                            .range(0..=MAX_TOOLTIP_DELAY)
                            .suffix(" s"),
                    );
                });
                ui.checkbox(&mut self.settings.desktop_notify, "Notify the desktop of completed downloads")
                    .on_hover_text("A desktop notification for each download completed (notify-send, or macOS's notifications)");
                ui.checkbox(&mut self.settings.attention, "Ask for attention")
                    .on_hover_text(
                        "When a download completes or a message comes while the window is behind others",
                    );
                ui.separator();
                if ui.button("About remule-gui…").clicked() {
                    self.about = true;
                    ui.close_menu();
                }
                ui.checkbox(&mut self.settings.vertical_toolbar, "Vertical toolbar");
                ui.separator();
                ui.label(RichText::new("Text size").strong());
                for (z, label) in ZOOMS {
                    if ui
                        .radio((self.settings.zoom - z).abs() < 0.01, label)
                        .clicked()
                    {
                        self.settings.zoom = z;
                    }
                }
            });
            let end = if vertical {
                egui::Layout::bottom_up(egui::Align::Min)
            } else {
                egui::Layout::right_to_left(egui::Align::Center)
            };
            ui.with_layout(end, |ui| {
                if let Conn::Connected(info) = &self.conn {
                    let detail = format!(
                        "Daemon {}:{}, aMule {}\nEncrypted with {} (X25519 key exchange, SRP login)",
                        self.settings.host, self.settings.port, info.version, info.cipher
                    );
                    if ui
                        .small_button("⏻")
                        .on_hover_text("Shut the daemon down…")
                        .clicked()
                    {
                        self.confirm_shutdown = true;
                    }
                    if ui.small_button("⏏ Daemon").on_hover_text(format!("{detail}\n\nClick to disconnect from the daemon")).clicked() {
                        self.worker.disconnect();
                        self.forget_session();
                        self.conn = Conn::Disconnected { error: None };
                        self.stats = None;
                        return;
                    }
                    ui.label(RichText::new(format!("🔒 {}", self.settings.host)).weak()).on_hover_text(detail);
                }
            });
        });
    }

    /// An upload or download limit set (KiB/s, 0 for none): the core
    /// settings read afresh, only that limit changed, and the limits the
    /// daemon then has told (a low upload limit caps the download one).
    /// aMule's Events page, the GUI's side: a command for each event the
    /// window sees, with the variables it may use.
    fn events_window(&mut self, ctx: &egui::Context) {
        if !self.events_open {
            return;
        }
        let mut open = true;
        egui::Window::new("Event commands")
            .open(&mut open)
            .collapsible(false)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.label("A command run on this computer when an event happens; %VARIABLES are filled in, each as one argument (no shell).");
                for e in GUI_EVENTS {
                    let i = match self.settings.event_commands.iter().position(|c| c.key == e.key()) {
                        Some(i) => i,
                        None => {
                            self.settings.event_commands.push(EventCommand {
                                key: e.key().to_owned(),
                                ..Default::default()
                            });
                            self.settings.event_commands.len() - 1
                        }
                    };
                    let c = &mut self.settings.event_commands[i];
                    ui.separator();
                    ui.checkbox(&mut c.enabled, e.name());
                    ui.add_enabled(
                        c.enabled,
                        egui::TextEdit::singleline(&mut c.command)
                            .hint_text("command")
                            .desired_width(f32::INFINITY),
                    );
                    let vars: Vec<String> = e.vars().iter().map(|v| format!("%{v}")).collect();
                    ui.label(RichText::new(vars.join("  ")).weak());
                }
            });
        if !open {
            self.events_open = false;
        }
    }

    /// The dialog in front closed, nothing done: the questions first, then
    /// the editors, then the windows that only show. Whether one was.
    fn close_front_dialog(&mut self) -> bool {
        let flags: [&mut bool; 3] = [
            &mut self.confirm_quit,
            &mut self.confirm_clear_history,
            &mut self.confirm_shutdown,
        ];
        if self.confirm.take().is_some()
            || self.confirm_cancel.take().is_some()
            || self.confirm_delete.take().is_some()
            || self.confirm_open.take().is_some()
        {
            return true;
        }
        if let Some(f) = flags.into_iter().find(|f| **f) {
            *f = false;
            return true;
        }
        if self.rename_edit.take().is_some()
            || self.comment_edit.take().is_some()
            || self.category_edit.take().is_some()
            || self.log_save.take().is_some()
            || self.export.take().is_some()
            || self.details.take().is_some()
            || self.kad_lookups.take().is_some()
            || self.kad_distribution.take().is_some()
            || self.kad_buddy.take().is_some()
        {
            return true;
        }
        if self.about {
            self.about = false;
            return true;
        }
        false
    }

    /// What the tray's menu asked.
    fn tray_action(&mut self, a: crate::tray::TrayAction) {
        use crate::tray::TrayAction;
        if !self.connected() {
            return;
        }
        match a {
            TrayAction::Connect => self.worker.job(|c| c.connect_all().map(|()| String::new())),
            TrayAction::Disconnect => self
                .worker
                .job(|c| c.disconnect_all().map(|()| String::new())),
            TrayAction::Limit(up, kib) => self.set_limit(up, kib),
        }
    }

    fn set_limit(&self, up: bool, kib: u32) {
        self.worker.job(move |c| {
            let mut p = c.core_prefs()?;
            if up {
                p.max_upload = kib;
            } else {
                p.max_download = kib;
            }
            c.set_core_prefs(&p)?;
            let now = c.core_prefs()?;
            let show = |v: u32| {
                if v == 0 {
                    "unlimited".to_owned()
                } else {
                    format!("{v} kB/s")
                }
            };
            Ok(format!(
                "Limits: upload {}, download {}",
                show(now.max_upload),
                show(now.max_download)
            ))
        });
    }

    /// A page shown, its data asked for.
    pub fn show_page(&mut self, page: Page) {
        self.settings.page = page;
        self.worker.set_page(page);
        if page == Page::Shared {
            self.worker.refresh_shared();
        }
    }

    /// Files dropped on the window: the ed2k and magnet links in them
    /// added (an emulecollection, binary or text; a list saved from a
    /// page...).
    fn dropped_links(&mut self, ctx: &egui::Context) {
        let files = ctx.input(|i| i.raw.dropped_files.clone());
        if files.is_empty() {
            return;
        }
        let mut links = Vec::new();
        for f in &files {
            let bytes = match (&f.bytes, &f.path) {
                (Some(b), _) => b.to_vec(),
                (None, Some(p)) => match std::fs::read(p) {
                    Ok(b) => b,
                    Err(e) => {
                        self.notify(false, format!("{}: {e}", p.display()));
                        continue;
                    }
                },
                (None, None) => continue,
            };
            // A binary emulecollection read as one, never searched as text.
            match crate::collection::links_of(&bytes) {
                Some(l) => links.extend(l),
                None => self.notify(
                    false,
                    format!("{}: not a collection remule can read", f.name),
                ),
            }
        }
        if links.is_empty() {
            self.notify(false, "No ed2k or magnet links in what was dropped");
            return;
        }
        let n = links.len();
        self.worker
            .job(move |c| c.add_links(&links).map(|()| format!("Added {n} link(s)")));
    }

    /// The keyboard shortcuts, unless a text field has the keys.
    fn shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() {
            return;
        }
        // Ctrl+C: the selected downloads' (or shared files') ed2k links;
        // Ctrl+V: the links in what is pasted added, as when dropped.
        let (copy, pasted) = ctx.input(|i| {
            let copy = i.events.iter().any(|e| matches!(e, egui::Event::Copy));
            let pasted: Vec<String> = i
                .events
                .iter()
                .filter_map(|e| match e {
                    egui::Event::Paste(t) => Some(t.clone()),
                    _ => None,
                })
                .collect();
            (copy, pasted)
        });
        if copy {
            let page = self.settings.page;
            let links = selected_links(self, page);
            if !links.is_empty() {
                let n = links.len();
                ctx.copy_text(links.join("\n"));
                self.notify(true, format!("Copied {n} link(s)"));
            }
        }
        if !pasted.is_empty() {
            let links: Vec<String> = pasted.iter().flat_map(|t| links_in(t)).collect();
            if links.is_empty() {
                if self.settings.page == Page::Transfers {
                    self.notify(false, "No ed2k or magnet links in what was pasted");
                }
            } else {
                let n = links.len();
                self.worker
                    .job(move |c| c.add_links(&links).map(|()| format!("Added {n} link(s)")));
            }
        }
        let pressed = ctx.input(|i| {
            Shortcut::ALL
                .iter()
                .find(|s| {
                    i.key_pressed(s.key)
                        && i.modifiers.command == s.command
                        && i.modifiers.alt == s.alt
                })
                .map(|s| s.action)
        });
        match pressed {
            Some(Action::Page(p)) => self.show_page(p),
            Some(Action::Prefs) => self.open_prefs(),
            Some(Action::Refresh) => {
                self.worker.refresh_all();
                self.notify(true, "Refreshing");
            }
            Some(Action::Quit) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Some(Action::Help) => {
                if let Err(e) = crate::local::open_url_in(&self.settings.browser, DOCS_URL) {
                    self.notify(false, e);
                }
            }
            None => {}
        }
    }

    /// The startup splash (`OnSplashTimer`): once the first lists have
    /// been awaited a second, how long the daemon has been preparing them.
    fn loading_splash(&mut self, ctx: &egui::Context) {
        let Some(waited) = splash_wait(self.lists_awaited, std::time::Instant::now()) else {
            return;
        };
        let mut quit = false;
        egui::Window::new("Loading")
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("The core is preparing the file list ({waited} s)…"));
                });
                ui.add_space(6.0);
                quit = ui
                    .button("Cancel")
                    .on_hover_text("Quit remule-gui")
                    .clicked();
            });
        if quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
    }

    fn status_bar(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let Some(s) = &self.stats else {
                ui.label("Not connected to a daemon");
                return;
            };
            let now = crate::details::now();
            let dot = |ui: &mut egui::Ui, on: bool, warn: bool, label: &str, since: Option<u64>| {
                let c = if !on {
                    Color32::from_rgb(200, 60, 60)
                } else if warn {
                    Color32::from_rgb(220, 170, 40)
                } else {
                    Color32::from_rgb(60, 170, 80)
                };
                // Right-to-left layout: the label first puts the dot before it.
                // A long server name ends in an ellipsis, so the log keeps
                // its room; the tooltip has it whole (aMule-org #2482).
                let short = status_field(label);
                let r = ui.label(short.as_str());
                // How long it has been up, when the daemon tells it.
                let mut hover = if short == label {
                    String::new()
                } else {
                    label.to_owned()
                };
                if let Some(t) = since.filter(|t| on && *t > 0) {
                    if !hover.is_empty() {
                        hover.push('\n');
                    }
                    hover += &format!(
                        "Connected since {} UTC ({})",
                        crate::fmt::date(t),
                        crate::details::ago(t, now)
                    );
                }
                if !hover.is_empty() {
                    r.on_hover_text(hover);
                }
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 4.5, c);
            };
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let c = &s.conn;
                let kad = if !c.kad_enabled {
                    "Kad: disabled"
                } else if c.kad_connected() {
                    if c.kad_firewalled() {
                        "Kad: firewalled"
                    } else {
                        "Kad: connected"
                    }
                } else if c.kad_running() {
                    "Kad: connecting"
                } else {
                    "Kad: off"
                };
                dot(ui, c.kad_connected(), c.kad_firewalled(), kad, c.kad_since);
                ui.separator();
                let ed2k = if !c.ed2k_enabled {
                    "eD2k: disabled".to_owned()
                } else if c.ed2k_connected() {
                    let name = c
                        .server
                        .as_ref()
                        .map(|s| s.name.clone())
                        .unwrap_or_default();
                    format!(
                        "eD2k: {} {name}",
                        if c.low_id() { "low ID" } else { "high ID" }
                    )
                } else if c.ed2k_connecting() {
                    "eD2k: connecting".into()
                } else {
                    "eD2k: not connected".into()
                };
                dot(ui, c.ed2k_connected(), c.low_id(), &ed2k, c.ed2k_since);
                ui.separator();
                let overhead = self.settings.show_overhead;
                ui.menu_button(
                    format!(
                        "Up: {}{}{}  Down: {}{}{}",
                        crate::fmt::rate(s.ul_speed),
                        overhead_suffix(overhead, s.ul_overhead),
                        limit_suffix(s.ul_limit),
                        crate::fmt::rate(s.dl_speed),
                        overhead_suffix(overhead, s.dl_overhead),
                        limit_suffix(s.dl_limit)
                    ),
                    |ui| {
                        for (label, up) in [("Upload limit", true), ("Download limit", false)] {
                            ui.menu_button(label, |ui| {
                                for kib in LIMIT_PRESETS {
                                    let text = if kib == 0 {
                                        "Unlimited".to_owned()
                                    } else {
                                        format!("{kib} kB/s")
                                    };
                                    if ui.button(text).clicked() {
                                        self.set_limit(up, kib);
                                        ui.close_menu();
                                    }
                                }
                            });
                        }
                    },
                )
                .response
                .on_hover_text("Speeds; click to set the limits");
                ui.separator();
                ui.label(format!(
                    "Users: {}  Files: {}",
                    s.ed2k_users + s.kad_users,
                    s.ed2k_files + s.kad_files
                ))
                .on_hover_text(format!(
                    "eD2k: {} users, {} files\nKad: {} users, {} files, {} nodes",
                    s.ed2k_users, s.ed2k_files, s.kad_users, s.kad_files, s.kad_nodes
                ));
                ui.separator();
                ui.label(format!(
                    "Session: ↑ {} ↓ {}",
                    crate::fmt::bytes(s.session_sent),
                    crate::fmt::bytes(s.session_received)
                ))
                .on_hover_text(format!(
                    "In all: sent {}, received {}\nUp for {}",
                    crate::fmt::bytes(s.total_sent),
                    crate::fmt::bytes(s.total_received),
                    crate::fmt::duration(s.uptime_secs)
                ));
                ui.separator();
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let line = self
                        .log
                        .back()
                        .map_or(self.last_log.as_str(), String::as_str);
                    if !line.is_empty() {
                        // The full line in the tooltip (aMule-org #2479).
                        ui.add(egui::Label::new(status_log_line(line)).truncate())
                            .on_hover_text(line);
                    }
                });
            });
        });
    }

    /// Shutting the daemon down, once confirmed: it exits, and the GUI
    /// does not log in again (as after its own disconnect).
    /// `ConfirmExit`: the window's close held until confirmed.
    fn quit_dialog(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested())
            && closing_asks(self.settings.prompt_on_exit, self.quit_confirmed)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_quit = true;
        }
        if !self.confirm_quit {
            return;
        }
        let (mut quit, mut stay) = (false, false);
        egui::Window::new("Quit remule-gui?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("The daemon keeps running; only this window closes.");
                // amuleDlg's "Don't ask again": the prompt turned off.
                let mut dont = !self.settings.prompt_on_exit;
                if ui.checkbox(&mut dont, "Don't ask again").changed() {
                    self.settings.prompt_on_exit = !dont;
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    quit = ui.button("Quit").clicked();
                    stay = ui.button("Cancel").clicked();
                });
            });
        if quit {
            self.quit_confirmed = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if quit || stay {
            self.confirm_quit = false;
        }
    }

    fn shutdown_dialog(&mut self, ctx: &egui::Context) {
        if !self.confirm_shutdown {
            return;
        }
        let mut close = false;
        let mut shut = false;
        egui::Window::new("Shut the daemon down?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "Shut down the daemon at {}:{}? Its downloads and uploads stop until it is started again, which this GUI cannot do.",
                    self.settings.host, self.settings.port
                ));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new("Shut down").color(Color32::from_rgb(220, 80, 80)))
                        .clicked()
                    {
                        shut = true;
                        close = true;
                    }
                    if ui.button("Keep it running").clicked() {
                        close = true;
                    }
                });
            });
        if shut {
            self.worker.job(|c| {
                c.shutdown()
                    .map(|()| "The daemon is shutting down".to_owned())
            });
            // After the request, in order: the session is let go.
            self.worker.disconnect();
            self.forget_session();
            self.conn = Conn::Disconnected {
                error: Some("The daemon was shut down".into()),
            };
            self.stats = None;
        }
        if close {
            self.confirm_shutdown = false;
        }
    }

    fn connect_dialog(&mut self, ctx: &egui::Context) {
        let connecting = matches!(self.conn, Conn::Connecting);
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.15);
                ui.heading("remule");
                ui.label("Connect to an aMule daemon (amuled) over External Connections");
                ui.add_space(16.0);
            });
            const FORM_WIDTH: f32 = 420.0;
            let margin = ((ui.available_width() - FORM_WIDTH) / 2.0).max(0.0);
            ui.horizontal(|ui| {
            ui.add_space(margin);
            ui.vertical(|ui| {
            egui::Frame::group(ui.style()).inner_margin(16.0).show(ui, |ui| {
                ui.set_width(FORM_WIDTH - 32.0);
                egui::Grid::new("connect").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    if !self.settings.profiles.is_empty() {
                        ui.label("Saved");
                        let mut pick = None;
                        let mut forget = None;
                        ui.add_enabled_ui(!connecting, |ui| {
                            egui::ComboBox::from_id_salt("profiles")
                                .selected_text("Pick a daemon…")
                                .show_ui(ui, |ui| {
                                    for (i, p) in self.settings.profiles.iter().enumerate() {
                                        ui.horizontal(|ui| {
                                            if ui
                                                .selectable_label(false, format!("{} ({}:{})", p.name, p.host, p.port))
                                                .clicked()
                                            {
                                                pick = Some(p.clone());
                                            }
                                            if ui.small_button("✖").on_hover_text("Forget it").clicked() {
                                                forget = Some(i);
                                            }
                                        });
                                    }
                                });
                        });
                        if let Some(p) = pick {
                            self.settings.host = p.host;
                            self.settings.port = p.port;
                        }
                        if let Some(i) = forget {
                            self.settings.profiles.remove(i);
                        }
                        ui.end_row();
                    }
                    ui.label("Host");
                    ui.add_enabled(!connecting, egui::TextEdit::singleline(&mut self.settings.host).desired_width(240.0));
                    ui.end_row();
                    ui.label("Port");
                    ui.add_enabled(!connecting, egui::DragValue::new(&mut self.settings.port).range(1..=65535));
                    ui.end_row();
                    ui.label("Password");
                    let hint = if self.settings.password_digest.is_some() { "(saved)" } else { "" };
                    let pw = ui.add_enabled(
                        !connecting,
                        egui::TextEdit::singleline(&mut self.password).password(true).hint_text(hint).desired_width(240.0),
                    );
                    if pw.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !connecting {
                        self.connect();
                    }
                    ui.end_row();
                    ui.label("");
                    ui.checkbox(&mut self.settings.force_zlib, "Force compression")
                        .on_hover_text("Compressed replies even from a daemon on this machine or the LAN");
                    ui.checkbox(&mut self.settings.remember_password, "Remember password")
                        .on_hover_text("Stores the password's MD5 digest, which is enough to log in, in remule's settings.");
                    ui.end_row();
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if connecting {
                        ui.spinner();
                        ui.label("Connecting and authenticating…");
                    } else {
                        if ui.button(RichText::new("Connect").size(15.0)).clicked() {
                            self.connect();
                        }
                        let host = self.settings.host.trim().to_owned();
                        let port = self.settings.port;
                        if ui
                            .add_enabled(
                                can_save_profile(&self.settings.profiles, &host, port),
                                egui::Button::new("Save this daemon"),
                            )
                            .on_hover_text("Keep its host and port to pick later (not its password)")
                            .clicked()
                        {
                            add_profile(&mut self.settings.profiles, &host, port);
                        }
                    }
                });
                if let Some((tries, at)) = self.reconnect.filter(|_| !connecting) {
                    ui.horizontal(|ui| {
                        let secs = at.saturating_duration_since(Instant::now()).as_secs();
                        ui.label(format!("Reconnecting in {secs}s (try {})", tries + 1));
                        if ui.button("Stop").clicked() {
                            self.forget_session();
                        }
                    });
                }
                if let Conn::Disconnected { error: Some(e) } = &self.conn {
                    ui.add_space(8.0);
                    ui.colored_label(Color32::from_rgb(210, 70, 70), e);
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("Needs aMule 3.3 or later with External Connections enabled (amuled --set-ec-pass-stdin).")
                    .weak()
                    .small(),
            );
            });
            });
        });
    }

    fn notices(&mut self, ctx: &egui::Context) {
        self.notices.retain(|(t, _, _)| t.elapsed().as_secs() < 6);
        if self.notices.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::new("notices"))
            .anchor(egui::Align2::RIGHT_BOTTOM, [-12.0, -36.0])
            .show(ctx, |ui| {
                for (_, ok, text) in &self.notices {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_max_width(360.0);
                        let c = if *ok {
                            ui.visuals().text_color()
                        } else {
                            Color32::from_rgb(220, 80, 80)
                        };
                        ui.colored_label(c, text);
                    });
                }
            });
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
    }
}

impl App {
    /// aMule-org #3008: on the window's activation, the clipboard read
    /// once when the option is on and the links box is shown and empty.
    fn links_from_clipboard(&mut self, ctx: &egui::Context) {
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(false));
        let gained = focused && !self.window_focused;
        self.window_focused = focused;
        if !gained
            || !self.settings.clipboard_links
            || self.settings.page != Page::Transfers
            || !self.link_input.trim().is_empty()
            || !self.connected()
        {
            return;
        }
        let Some(text) = clipboard_text() else {
            return;
        };
        let known: std::collections::HashSet<Hash> = self
            .downloads
            .iter()
            .map(|f| f.hash)
            .chain(self.shared.iter().map(|f| f.hash))
            .collect();
        if let Some(links) = clipboard_offer(&text, &mut self.clipboard_offered, &known) {
            self.link_input = links;
        }
    }

    /// amulegui's `AddLinksFromFile`, once a second while connected: the
    /// links waiting in `ED2KLinks` in the aMule config directory (where
    /// `remule ed2k` and aMule's `ed2k` tool put them) sent to the daemon,
    /// each in its category, and the file deleted.
    fn links_from_file(&mut self) {
        if !self.connected()
            || self
                .links_checked
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(1))
        {
            return;
        }
        self.links_checked = Some(Instant::now());
        let Some(dir) = links_dir() else { return };
        if !dir.join(ed2k_formats::links_file::FILE).exists() {
            return;
        }
        self.worker.job(move |c| {
            let links = ed2k_formats::links_file::take(&dir)
                .map_err(|_| remule_ec::Error::Protocol("Failed to open ED2KLinks file.".into()))?;
            // Grouped by category, in order (`AddLinks` per batch).
            let mut batches: Vec<(u32, Vec<String>)> = Vec::new();
            for (link, cat) in links {
                match batches.iter_mut().find(|(c, _)| *c == cat) {
                    Some((_, b)) => b.push(link),
                    None => batches.push((cat, vec![link])),
                }
            }
            let n: usize = batches.iter().map(|(_, b)| b.len()).sum();
            for (cat, b) in &batches {
                c.add_links_in(b, *cat)?;
            }
            Ok(if n == 0 {
                String::new()
            } else {
                format!("Added {n} link(s)")
            })
        });
    }
}

/// The aMule config directory, where `ED2KLinks` is looked for.
fn links_dir() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(std::path::PathBuf::from(home).join(".aMule"))
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.keys_free = !ctx.wants_keyboard_input();
        if let Some(g) = self.geometry {
            let screen = ctx.input(|i| i.viewport().monitor_size);
            // From the right or bottom: once the screen's size is known.
            let from_end = [g.x, g.y].iter().flatten().any(|o| o.from_end);
            if screen.is_some() || !from_end {
                let (x, y) = g.position(screen.map_or((0.0, 0.0), |s| (s.x, s.y)));
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(x, y)));
                self.geometry = None;
            }
        }
        crate::bars::SHOW_PERCENT.store(
            self.settings.show_percent,
            std::sync::atomic::Ordering::Relaxed,
        );
        crate::bars::SHOW_BARS.store(
            self.settings.show_bars,
            std::sync::atomic::Ordering::Relaxed,
        );
        crate::bars::DEPTH.store(
            self.settings.bar_depth.min(5),
            std::sync::atomic::Ordering::Relaxed,
        );
        ctx.set_theme(match self.settings.theme {
            Theme::System => egui::ThemePreference::System,
            Theme::Light => egui::ThemePreference::Light,
            Theme::Dark => egui::ThemePreference::Dark,
        });
        // `wxToolTip::SetDelay(GetToolTipDelay() * 1000)`.
        let delay = f32::from(self.settings.tooltip_delay.min(MAX_TOOLTIP_DELAY));
        if (ctx.style().interaction.tooltip_delay - delay).abs() > f32::EPSILON {
            ctx.style_mut(|s| s.interaction.tooltip_delay = delay);
        }
        let zoom = clamp_zoom(self.settings.zoom);
        if (ctx.zoom_factor() - zoom).abs() > f32::EPSILON {
            ctx.set_zoom_factor(zoom);
        }
        self.drain_updates();
        self.links_from_file();
        self.links_from_clipboard(ctx);
        // Something new while the window is behind others: the taskbar
        // asked to flash, once, as aMule's notification would.
        if std::mem::take(&mut self.attention_due)
            && self.settings.attention
            && !ctx.input(|i| i.viewport().focused.unwrap_or(true))
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
        // Messages waiting, in the window title (the taskbar shows it).
        // The rates too, when asked for.
        let rates = self
            .stats
            .as_ref()
            .filter(|_| self.connected())
            .map(|s| title_rates(s.ul_speed, s.dl_speed));
        let title = window_title(
            self.chat.unread(),
            self.settings.rates_in_title,
            rates,
            self.settings.version_in_title,
        );
        if title != self.title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.title = title;
        }
        // The tray icon, as wanted, with the state on hover.
        let stats = self.stats.as_ref().filter(|_| self.connected());
        let host = self.settings.host.clone();
        let (nick, me) = (&self.nick, &self.identity);
        let minimized = ctx.input(|i| i.viewport().minimized);
        self.tray
            .sync(ctx, self.settings.tray, || crate::tray::TrayStatus {
                minimized,
                ..crate::tray::status(stats, &host, nick, me)
            });
        for a in self.tray.take_actions() {
            self.tray_action(a);
        }
        self.reconnect_if_due(ctx);
        if !self.connected() {
            self.connect_dialog(ctx);
            return;
        }
        self.shortcuts(ctx);
        self.dropped_links(ctx);
        if self.settings.vertical_toolbar {
            egui::SidePanel::left("toolbar_vertical")
                .resizable(false)
                .show(ctx, |ui| {
                    ui.add_space(4.0);
                    self.toolbar(ui);
                });
        } else {
            egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
                ui.add_space(4.0);
                self.toolbar(ui);
                ui.add_space(2.0);
            });
        }
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| self.status_bar(ui));
        egui::CentralPanel::default().show(ctx, |ui| match self.settings.page {
            Page::Networks => self.networks_page(ui),
            Page::Searches => self.search_page(ui),
            Page::Transfers => self.transfers_page(ui),
            Page::Shared => self.shared_page(ui),
            Page::Statistics => self.statistics_page(ui),
            Page::Messages => self.messages_page(ui),
        });
        // Esc cancels the dialog in front, as a wx dialog's Cancel does.
        if !ctx.wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.close_front_dialog();
        }
        self.cancel_dialog(ctx);
        self.shutdown_dialog(ctx);
        self.quit_dialog(ctx);
        self.log_save_dialog(ctx);
        self.kad_lookups_window(ctx);
        self.kad_distribution_window(ctx);
        self.path_mappings_window(ctx);
        self.kad_buddy_window(ctx);
        self.about_window(ctx);
        self.licenses_window(ctx);
        self.delete_dialog(ctx);
        self.loading_splash(ctx);
        self.open_program_dialog(ctx);
        self.confirm_dialog(ctx);
        self.clear_history_dialog(ctx);
        self.events_window(ctx);
        self.prefs_dialog(ctx);
        self.category_dialog(ctx);
        self.comment_dialog(ctx);
        self.rename_dialog(ctx);
        self.details_dialog(ctx);
        self.notices(ctx);
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        if !self.settings.remember_password {
            self.settings.password_digest = None;
        }
        let sorting: std::collections::BTreeMap<String, (usize, bool)> = self
            .tables()
            .into_iter()
            .map(|(name, t)| (name.to_owned(), (t.sort_col, t.descending)))
            .collect();
        self.settings.sorting = sorting;
        self.settings.hidden_columns = hidden_columns(self.tables());
        eframe::set_value(storage, eframe::APP_KEY, &self.settings);
    }
}

/// Each list's hidden columns, to keep: every list, those showing every
/// column too (left out, one would start with its defaults again).
fn hidden_columns<'a>(
    tables: impl IntoIterator<Item = (&'static str, &'a mut TableState)>,
) -> std::collections::BTreeMap<String, Vec<usize>> {
    tables
        .into_iter()
        .map(|(name, t)| (name.to_owned(), t.hidden.iter().copied().collect()))
        .collect()
}

/// The hidden columns kept, put back; a list not kept keeps its defaults.
fn apply_hidden_columns<'a>(
    tables: impl IntoIterator<Item = (&'static str, &'a mut TableState)>,
    kept: &std::collections::BTreeMap<String, Vec<usize>>,
) {
    for (name, t) in tables {
        if let Some(h) = kept.get(name) {
            t.hidden = h.iter().copied().collect();
        }
    }
}

/// The overhead after a rate, as aMule's status bar shows it with
/// `ShowOverhead`: its KiB/s in brackets; nothing when not asked for.
fn overhead_suffix(shown: bool, bytes_per_sec: u64) -> String {
    if shown {
        format!(" ({:.1})", bytes_per_sec as f64 / 1024.0)
    } else {
        String::new()
    }
}

/// Whether the window starts minimized: when asked to, unless the run was
/// told what to show.
fn starts_minimized(asked: bool, told_what_to_show: bool) -> bool {
    asked && !told_what_to_show
}

/// Whether closing the window asks first: when asked to, until answered.
fn closing_asks(prompt: bool, confirmed: bool) -> bool {
    prompt && !confirmed
}

/// The window title: the messages waiting, when there are some; the
/// rates after the name (`rates_at` 1) or before it (2), as aMule's
/// `ShowRatesOnTitle` puts them.
fn window_title(unread: usize, rates_at: u8, rates: Option<String>, version: bool) -> String {
    let app = if version {
        concat!("remule ", env!("CARGO_PKG_VERSION"))
    } else {
        "remule"
    };
    let name = match unread {
        0 => app.to_owned(),
        1 => format!("{app} (1 new message)"),
        n => format!("{app} ({n} new messages)"),
    };
    match (rates_at, rates) {
        (1, Some(r)) => format!("{name} -- {r}"),
        (2, Some(r)) => format!("{r} -- {name}"),
        _ => name,
    }
}

/// The rates (bytes a second) as aMule's title shows them: KiB/s, MiB/s
/// from 1 MiB/s, a unit at nothing too (aMule-org #2478).
fn title_rates(up: u64, down: u64) -> String {
    use crate::fmt::rate;
    format!("Up: {} | Down: {}", rate(up), rate(down))
}

#[cfg(test)]
mod settings_tests {
    use super::{add_profile, can_save_profile, Settings};
    use crate::table::TableState;

    /// The overhead in brackets, in KiB/s, only when asked for.
    #[test]
    fn the_overhead_follows_the_rates() {
        assert_eq!(super::overhead_suffix(true, 1536), " (1.5)");
        assert_eq!(super::overhead_suffix(false, 1536), "");
    }

    /// Reset clears the fields and keeps the kind of search.
    #[test]
    fn the_search_form_is_reset_as_amule_resets_it() {
        let mut f = super::SearchForm {
            text: "x".into(),
            kind: remule_ec::model::SearchKind::Kad,
            file_type: 2,
            min_mb: "5".into(),
            ..Default::default()
        };
        assert!(!f.is_reset());
        f.reset();
        assert!(f.is_reset());
        assert_eq!(
            (f.text.as_str(), f.file_type, f.kind),
            ("", 0, remule_ec::model::SearchKind::Kad)
        );
    }

    /// Only a command set on and not blank is run.
    #[test]
    fn an_event_command_is_run_only_when_set() {
        use ed2k_formats::user_events::Event;
        let mut s = Settings::default();
        s.event_commands.push(super::EventCommand {
            key: "DownloadCompleted".into(),
            enabled: true,
            command: "notify-send %NAME".into(),
        });
        s.event_commands.push(super::EventCommand {
            key: "NewChatSession".into(),
            enabled: false,
            command: "beep".into(),
        });
        assert_eq!(
            s.event_command(Event::DownloadCompleted),
            Some("notify-send %NAME")
        );
        assert_eq!(s.event_command(Event::NewChatSession), None);
    }

    /// Closing asks only when asked to, and once answered goes on.
    #[test]
    fn closing_asks_once_when_asked_to() {
        assert!(!super::closing_asks(false, false));
        assert!(super::closing_asks(true, false));
        assert!(!super::closing_asks(true, true));
        let s: Settings = ron::from_str("(host:\"h\")").unwrap();
        assert!(
            !s.prompt_on_exit && !s.version_in_title,
            "off for older settings"
        );
    }

    /// The columns hidden by default are still the media and flag ones:
    /// new columns go after them.
    #[test]
    fn the_default_hidden_columns_keep_their_titles() {
        let titles = |cols: Vec<&'static str>,
                      hidden: std::ops::Range<usize>|
         -> Vec<&'static str> { cols[hidden].to_vec() };
        assert_eq!(
            titles(crate::pages::shared_titles(), 14..20),
            ["Length", "Bitrate", "Codec", "Artist", "Album", "Title"]
        );
        assert_eq!(
            titles(crate::pages::server_titles(), 12..14),
            ["TCP flags", "UDP flags"]
        );
    }

    /// A list showing every column stays so; one never saved keeps its
    /// defaults.
    #[test]
    fn every_column_shown_is_kept() {
        let mut shared = TableState::default().with_hidden(14..20);
        shared.show_all_columns();
        let kept = super::hidden_columns([("shared", &mut shared)]);
        assert_eq!(kept.get("shared"), Some(&Vec::new()));
        let mut again = TableState::default().with_hidden(14..20);
        let mut servers = TableState::default().with_hidden([12, 13]);
        super::apply_hidden_columns([("shared", &mut again), ("servers", &mut servers)], &kept);
        assert!(again.hidden.is_empty());
        assert_eq!(servers.hidden, [12, 13].into());
    }

    /// Settings saved before the saved daemons existed still load, as
    /// they were; the new list starts empty.
    #[test]
    fn older_settings_still_load() {
        let old = r#"(host:"nas.local",port:4713,remember_password:false,password_digest:None,page:Shared)"#;
        let s: Settings = ron::from_str(old).unwrap();
        assert_eq!((s.host.as_str(), s.port), ("nas.local", 4713));
        assert!(s.profiles.is_empty());
        assert_eq!((s.theme, s.zoom), (super::Theme::System, 1.0), "defaults");
        assert!(s.sorting.is_empty());
        assert!(s.hidden_columns.is_empty());
        let back: Settings = ron::from_str(&ron::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.host, "nas.local");
    }

    /// A daemon is saved once, named after its host (and port when not
    /// the default).
    #[test]
    fn a_daemon_is_saved_once() {
        let mut l = Vec::new();
        add_profile(&mut l, "nas.local", 4712);
        add_profile(&mut l, "nas.local", 4712);
        add_profile(&mut l, "nas.local", 5000);
        add_profile(&mut l, "", 4712);
        let names: Vec<&str> = l.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["nas.local", "nas.local:5000"]);
        assert!(!can_save_profile(&l, "nas.local", 5000));
    }
}

#[cfg(test)]
mod graph_tests {
    use std::collections::VecDeque;

    use remule_ec::model::GraphPoint;

    fn at(t: u32) -> GraphPoint {
        GraphPoint {
            timestamp: f64::from(t),
            dl_speed: 2048,
            ..Default::default()
        }
    }

    /// Only the samples within the span of the newest; none, none.
    #[test]
    fn the_graph_shows_its_span() {
        let h: VecDeque<_> = (0..100).map(at).collect();
        let s = super::in_span(&h, 10);
        assert_eq!(s.len(), 11);
        assert_eq!(s[0].timestamp, 89.0);
        assert!(super::in_span(&VecDeque::new(), 10).is_empty());
        assert_eq!(
            super::GRAPH_SPANS.last().unwrap().0 as usize,
            super::HISTORY_LEN
        );
    }

    /// Points the history already has are not added twice; an hour kept.
    #[test]
    fn graph_points_are_added_once() {
        let mut h = VecDeque::new();
        super::add_points(&mut h, (0..10).map(at).collect());
        super::add_points(&mut h, (5..12).map(at).collect());
        assert_eq!(h.len(), 12);
        super::add_points(&mut h, (12..5000).map(at).collect());
        assert_eq!(h.len(), super::HISTORY_LEN);
        assert_eq!(h.back().unwrap().timestamp, 4999.0);
        let rates = super::GraphKind::Rates.lines();
        assert_eq!((rates[0].1)(&h[0]), 2.0);
    }
}

#[cfg(test)]
mod history_tests {
    /// Newest first, each once, at most ten; blanks not kept.
    #[test]
    fn searches_are_remembered_newest_first() {
        let mut h = Vec::new();
        for t in ["a", "b", " a ", ""] {
            super::remember_search(&mut h, t);
        }
        assert_eq!(h, ["a", "b"]);
        for i in 0..20 {
            super::remember_search(&mut h, &i.to_string());
        }
        assert_eq!(h.len(), super::SEARCH_HISTORY);
        assert_eq!(h[0], "19");
    }
}

#[cfg(test)]
mod view_tests {
    /// A zoom outside those offered is brought within them.
    #[test]
    fn the_zoom_stays_within_those_offered() {
        assert_eq!(super::clamp_zoom(1.15), 1.15);
        assert_eq!(super::clamp_zoom(9.0), 1.5);
        assert_eq!(super::clamp_zoom(0.1), 0.85);
        assert_eq!(super::clamp_zoom(f32::NAN), 1.0);
    }
}

#[cfg(test)]
mod reconnect_tests {
    /// 5 s, doubling, capped at 2 minutes.
    #[test]
    fn reconnecting_waits_longer_each_time() {
        let w: Vec<u64> = (0..8).map(|t| super::reconnect_wait(t).as_secs()).collect();
        assert_eq!(w, [5, 10, 20, 40, 80, 120, 120, 120]);
    }
}

#[cfg(test)]
mod completion_tests {
    use remule_ec::model::{PartFile, PS_COMPLETE};

    fn file(hash: u8, complete: bool) -> PartFile {
        PartFile {
            hash: [hash; 16],
            name: format!("f{hash}"),
            status: if complete { PS_COMPLETE } else { 0 },
            ..Default::default()
        }
    }

    /// Only a download that went from not complete to complete; one new
    /// and already complete, or complete before too, is not told.
    /// The graph's points as CSV: a header, then a row a point.
    #[test]
    fn the_graph_is_copied_as_csv() {
        use remule_ec::model::GraphPoint;
        let p = GraphPoint {
            timestamp: 1.5,
            dl_speed: 2048,
            ul_speed: 1024,
            ..Default::default()
        };
        assert_eq!(
            super::graph_csv(super::GraphKind::Rates, &[p]),
            "seconds,Download (kB/s),Upload (kB/s)\n1.500,2,1\n"
        );
    }

    /// The running average: each point the mean over the window up to it.
    #[test]
    fn the_running_average_follows_the_window() {
        use remule_ec::model::GraphPoint;
        let h: std::collections::VecDeque<GraphPoint> =
            [(0.0, 10), (1.0, 20), (2.0, 30), (3.0, 40)]
                .into_iter()
                .map(|(t, v)| GraphPoint {
                    timestamp: t,
                    dl_speed: v,
                    ..Default::default()
                })
                .collect();
        let avg = super::running_average(&h, |p| f64::from(p.dl_speed), 1.0);
        assert_eq!(avg, [[0.0, 10.0], [1.0, 15.0], [2.0, 25.0], [3.0, 35.0]]);
    }

    #[test]
    fn a_completion_is_a_change() {
        let before = [file(1, false), file(2, true), file(3, false)];
        let now = [file(1, true), file(2, true), file(3, false), file(4, true)];
        assert_eq!(super::newly_completed(&before, &now), ["f1"]);
        assert!(super::newly_completed(&now, &now).is_empty());
    }
}

#[cfg(test)]
mod drop_tests {
    /// The links in a dropped file, each once; the rest left out.
    #[test]
    fn links_are_found_in_a_text() {
        let text = "My list\n\
                    ed2k://|file|a.iso|10|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/\n\
                    see <MAGNET:?xt=urn:ed2k:aa&xl=1> too\n\
                    ed2k://|file|a.iso|10|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/\n\
                    http://example.org/not-a-link";
        assert_eq!(
            super::links_in(text),
            [
                "ed2k://|file|a.iso|10|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/",
                "MAGNET:?xt=urn:ed2k:aa&xl=1",
            ]
        );
        assert!(super::links_in("nothing here").is_empty());
    }

    /// aMule-org #3008: the clipboard offers its file links, not those of
    /// a file queued or shared, not a server link, and none twice.
    #[test]
    fn the_clipboard_offers_new_file_links_once() {
        let a = format!("ed2k://|file|a.iso|10|{}|/", "AA".repeat(16));
        let b = format!("magnet:?xt=urn:ed2k:{}&xl=5&dn=b", "bb".repeat(16));
        let shared = format!("ed2k://|file|c.iso|10|{}|/", "CC".repeat(16));
        assert_eq!(super::link_file_hash(&a), Some([0xAA; 16]));
        assert_eq!(super::link_file_hash(&b), Some([0xBB; 16]));
        assert_eq!(super::link_file_hash("ed2k://|server|1.2.3.4|4661|/"), None);
        assert_eq!(super::link_file_hash("ed2k://|file|x|1|ABC|/"), None);
        let text = format!("secret words {a} {b} {shared} ed2k://|server|1.2.3.4|4661|/");
        let known = std::collections::HashSet::from([[0xCC; 16]]);
        let mut offered = Vec::new();
        assert_eq!(
            super::clipboard_offer(&text, &mut offered, &known),
            Some(format!("{a} {b}"))
        );
        assert_eq!(
            super::clipboard_offer(&text, &mut offered, &known),
            None,
            "once"
        );
        assert_eq!(
            super::clipboard_offer("no links", &mut offered, &known),
            None
        );
    }
}

#[cfg(test)]
mod limit_tests {
    /// No limit adds nothing; a limit is told in kB/s.
    #[test]
    fn limits_are_told_after_the_speed() {
        assert_eq!(super::limit_suffix(0), "");
        assert_eq!(super::limit_suffix(50 * 1024), " (max 50.0 kB/s)");
        assert_eq!(super::LIMIT_PRESETS[0], 0, "unlimited first");
    }
}

#[cfg(test)]
mod shortcut_tests {
    use super::{Action, Shortcut};
    use crate::worker::Page;

    /// Ctrl+N is the toolbar's Nth page, no key is used twice.
    #[test]
    fn shortcuts_follow_the_toolbar() {
        let keys = [
            eframe::egui::Key::Num1,
            eframe::egui::Key::Num2,
            eframe::egui::Key::Num3,
            eframe::egui::Key::Num4,
            eframe::egui::Key::Num5,
            eframe::egui::Key::Num6,
        ];
        for s in Shortcut::ALL.iter().filter(|s| s.command) {
            if let Action::Page(p) = s.action {
                assert_eq!(s.key, keys[p as usize], "{p:?}");
            }
        }
        for (i, a) in Shortcut::ALL.iter().enumerate() {
            for b in &Shortcut::ALL[i + 1..] {
                assert!(
                    a.key != b.key || a.command != b.command || a.alt != b.alt,
                    "{:?}",
                    a.key
                );
            }
        }
        // Alt+G the graphs, as in aMule.
        assert!(Shortcut::ALL.iter().any(|s| s.alt
            && s.key == eframe::egui::Key::G
            && s.action == Action::Page(Page::Statistics)));
        assert!(Shortcut::ALL
            .iter()
            .any(|s| s.action == Action::Page(Page::Messages)));
        assert!(Shortcut::ALL
            .iter()
            .any(|s| s.action == Action::Quit && s.key == eframe::egui::Key::Q && s.command));
    }
}

#[cfg(test)]
mod title_tests {
    #[test]
    fn the_title_counts_the_messages_waiting() {
        assert_eq!(super::window_title(0, 0, None, false), "remule");
        assert_eq!(
            super::window_title(1, 0, None, false),
            "remule (1 new message)"
        );
        assert_eq!(
            super::window_title(3, 0, None, false),
            "remule (3 new messages)"
        );
        let r = super::title_rates(2048, 3 * 1024 * 1024);
        assert_eq!(r, "Up: 2.0 KiB/s | Down: 3.0 MiB/s");
        assert_eq!(super::title_rates(0, 0), "Up: 0.0 KiB/s | Down: 0.0 KiB/s");
        assert_eq!(
            super::window_title(0, 1, Some(r.clone()), false),
            format!("remule -- {r}")
        );
        assert_eq!(
            super::window_title(1, 2, Some(r.clone()), false),
            format!("{r} -- remule (1 new message)")
        );
        assert_eq!(super::window_title(0, 0, Some(r), false), "remule");
        assert_eq!(
            super::window_title(1, 0, None, true),
            format!("remule {} (1 new message)", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[cfg(test)]
mod search_form_tests {
    /// Repeat search's forms (aMule-org #2805): a new tab takes the form
    /// started with its words and kind; one gone forgets it.
    #[test]
    fn a_search_tab_keeps_the_form_it_was_started_from() {
        use remule_ec::model::{SearchKind, SearchTab};
        let form = |text: &str, ext: &str| super::SearchForm {
            text: text.into(),
            kind: SearchKind::Kad,
            extension: ext.into(),
            ..Default::default()
        };
        let mut pending = vec![form("film", "avi"), form("song", "mp3")];
        let mut forms = std::collections::HashMap::new();
        let tab = |id: u32, name: &str| SearchTab {
            id,
            name: name.into(),
            kind: SearchKind::Kad.code(),
            ..Default::default()
        };
        super::assign_tab_forms(&mut pending, &mut forms, &[tab(7, "song")]);
        assert_eq!(forms[&7].extension, "mp3");
        assert_eq!(pending.len(), 1);
        super::assign_tab_forms(&mut pending, &mut forms, &[tab(8, "film")]);
        assert!(!forms.contains_key(&7), "gone");
        assert_eq!(forms[&8].extension, "avi");
    }
}

#[cfg(test)]
mod search_running_tests {
    use super::{splash_wait, status_field, status_log_line, still_running};

    /// aMule-org #2482: a long server name cut, a short status whole.
    #[test]
    fn long_connection_fields_are_cut() {
        assert_eq!(status_field("eD2k: high ID Srv"), "eD2k: high ID Srv");
        let long = format!("eD2k: high ID {}", "x".repeat(60));
        let short = status_field(&long);
        assert_eq!(short.chars().count(), 40);
        assert!(short.ends_with('…') && long.starts_with(short.trim_end_matches('…')));
    }

    /// aMule-org #2479: the status bar's time is short, its severity gone.
    #[test]
    fn status_bar_log_lines_are_compact() {
        assert_eq!(
            status_log_line("2026-10-18T17:42:31.123+02:00 WARN  Disk is full\nmore"),
            "2026-10-18 17:42:31 Disk is full"
        );
        assert_eq!(status_log_line("no header here"), "no header here");
        assert_eq!(
            status_log_line("2026-10-18T17:42:31.123+02:00 LOUD  x"),
            "2026-10-18T17:42:31.123+02:00 LOUD  x",
            "not a severity"
        );
    }

    /// aMule-org #2846: the splash only after a second's wait.
    #[test]
    fn the_splash_waits_a_second() {
        let t = std::time::Instant::now();
        let at = |s| t + std::time::Duration::from_millis(s);
        assert_eq!(splash_wait(None, at(5000)), None);
        assert_eq!(splash_wait(Some(t), at(900)), None);
        assert_eq!(splash_wait(Some(t), at(1000)), Some(1));
        assert_eq!(splash_wait(Some(t), at(62_500)), Some(62));
    }
    use remule_ec::model::SearchProgress;

    /// aMule-org #2807: the old search's late "finished" leaves the new one
    /// running; the new one's own "finished" ends it.
    #[test]
    fn a_late_finish_of_the_replaced_search_does_not_end_the_new_one() {
        let progress = |id, finished| SearchProgress {
            id,
            finished,
            ..Default::default()
        };
        let mut replaced = Some(5);
        assert!(still_running(true, &progress(Some(5), true), &mut replaced));
        assert!(still_running(
            true,
            &progress(Some(6), false),
            &mut replaced
        ));
        assert_eq!(replaced, None, "the new search is known");
        assert!(!still_running(
            true,
            &progress(Some(6), true),
            &mut replaced
        ));
        // A daemon without search IDs: as before.
        let mut none = None;
        assert!(!still_running(true, &progress(None, true), &mut none));
        assert!(!still_running(false, &progress(None, false), &mut none));
    }
}
