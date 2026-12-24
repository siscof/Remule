// SPDX-License-Identifier: GPL-2.0-or-later
//! The pages of the main window. Each one corresponds to an aMule window:
//!
//! | Page        | aMule                                                  |
//! |-------------|--------------------------------------------------------|
//! | Networks    | `ServerWnd` + `ServerListCtrl`, Kad panel, log          |
//! | Searches    | `SearchDlg` + `SearchListCtrl`                          |
//! | Transfers   | `TransferWnd` + `DownloadListCtrl`, fast ed2k links     |
//! | Shared      | `SharedFilesWnd` + `SharedFilesCtrl`                    |
//! | Statistics  | `StatisticsDlg` (speed graphs + counters)               |
//! | Messages    | `ChatWnd`'s friend list (`FriendListCtrl`)              |

use eframe::egui::{self, Color32, RichText, Ui};
use egui_extras::Column;
use egui_plot::{Bar, BarChart, HLine, Legend, Line, LineStyle, Plot, PlotPoints, VLine};
use remule_ec::model::{
    self, PartFile, PartFileCmd, SearchKind, SearchParams, SearchResult, Server, SharedFile,
    FILE_TYPES,
};

use crate::app::App;
use crate::fmt;
use crate::table::{self, by_name, right, Col};

/// The downloads shown by their state, as aMule's download list filter
/// offers it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StateFilter {
    #[default]
    All,
    /// In the All tab, those in no category (`acfAllOthers`).
    AllOthers,
    Incomplete,
    Completed,
    /// Ready but no source sending (`acfWaiting`).
    Waiting,
    /// Ready with a source sending (`acfDownloading`).
    Downloading,
    Erroneous,
    /// Paused, not stopped.
    Paused,
    Stopped,
    Video,
    Audio,
    Archive,
    DiscImages,
    Pictures,
    Text,
    /// Neither stopped nor paused.
    Active,
}

impl StateFilter {
    /// `CTransferWnd`'s view filters, in its order.
    pub const ALL: [(StateFilter, &'static str); 16] = [
        (StateFilter::All, "All"),
        (StateFilter::AllOthers, "All others"),
        (StateFilter::Incomplete, "Incomplete"),
        (StateFilter::Completed, "Completed"),
        (StateFilter::Waiting, "Waiting"),
        (StateFilter::Downloading, "Downloading"),
        (StateFilter::Erroneous, "Erroneous"),
        (StateFilter::Paused, "Paused"),
        (StateFilter::Stopped, "Stopped"),
        (StateFilter::Video, "Video"),
        (StateFilter::Audio, "Audio"),
        (StateFilter::Archive, "Archive"),
        (StateFilter::DiscImages, "Disc images"),
        (StateFilter::Pictures, "Pictures"),
        (StateFilter::Text, "Text"),
        (StateFilter::Active, "Active"),
    ];

    /// `CheckShowItemInGivenCat`'s filter: whether this download shows
    /// in the category tab `cat` (0: All).
    pub fn passes(self, f: &PartFile, cat: u32) -> bool {
        use ed2k_types::tags::FileType;
        let ready = f.status == model::PS_READY || f.status == PS_EMPTY;
        let part_file = f.status != model::PS_COMPLETE;
        let kind = || FileType::of_name(&f.name);
        match self {
            StateFilter::All => true,
            StateFilter::AllOthers => f.category == 0 || cat > 0,
            StateFilter::Incomplete => part_file,
            StateFilter::Completed => !part_file,
            StateFilter::Waiting => ready && f.sources_xfer == 0,
            StateFilter::Downloading => ready && f.sources_xfer > 0,
            StateFilter::Erroneous => f.status == PS_ERROR,
            StateFilter::Paused => f.status == model::PS_PAUSED && !f.stopped,
            StateFilter::Stopped => f.stopped,
            StateFilter::Video => kind() == Some(FileType::Video),
            StateFilter::Audio => kind() == Some(FileType::Audio),
            StateFilter::Archive => kind() == Some(FileType::Archive),
            StateFilter::DiscImages => kind() == Some(FileType::CdImage),
            StateFilter::Pictures => kind() == Some(FileType::Image),
            StateFilter::Text => kind() == Some(FileType::Document),
            StateFilter::Active => !f.stopped && f.status != model::PS_PAUSED,
        }
    }
}

use model::{PS_EMPTY, PS_ERROR};

/// What a download's menu offers, as `CDownloadListCtrl::OnItemRightClicked`
/// enables it from the file clicked: nothing while its space is being
/// allocated.
#[derive(Debug, PartialEq, Eq)]
pub struct DownloadGates {
    pub stop: bool,
    pub pause: bool,
    pub resume: bool,
    pub cancel: bool,
}

impl DownloadGates {
    pub fn of(f: &PartFile) -> DownloadGates {
        if f.status == model::PS_ALLOCATING {
            return DownloadGates {
                stop: false,
                pause: false,
                resume: false,
                cancel: false,
            };
        }
        let stop = f.status != PS_ERROR && f.status != model::PS_COMPLETE && !f.stopped;
        DownloadGates {
            stop,
            pause: f.status != model::PS_PAUSED && stop,
            resume: matches!(
                f.status,
                model::PS_PAUSED | PS_ERROR | model::PS_INSUFFICIENT
            ),
            cancel: f.status != model::PS_COMPLETE,
        }
    }
}

/// A category as a choice: the default one is "All (none)".
/// A category tab's text: with `ShowCatTabInfos`, how many of its
/// downloads are receiving and how many it has ("Films (2/5)").
pub fn category_tab_text(name: &str, files: &[&PartFile], infos: bool) -> String {
    if !infos {
        return name.to_owned();
    }
    let receiving = files.iter().filter(|f| f.sources_xfer > 0).count();
    format!("{name} ({receiving}/{})", files.len())
}

/// The categories aMule supports, besides the default one.
pub const MAX_CATEGORIES: usize = 99;

/// `LICENSE.md`, built in so that the text is there in every package and
/// matches the source (aMule-org #3037).
pub const LICENSE_TEXT: &str = include_str!("../../LICENSE.md");

fn category_label(c: &model::Category) -> String {
    if c.index == 0 {
        "All (none)".to_owned()
    } else {
        c.title.clone()
    }
}

/// What a server's filter looks in: its name, address and description.
fn server_filter_text(s: &Server) -> String {
    format!("{} {} {}", s.name, s.address(), s.description)
}

/// What the server list's menu offers for the servers chosen, as
/// `CServerListCtrl::OnItemRightClicked` sets it: Reconnect for the one we
/// are on, connecting to one server only, static on or off for those not
/// or already so, and link or links.
#[derive(Debug, PartialEq, Eq)]
pub struct ServerMenu {
    pub connect: bool,
    pub connect_label: &'static str,
    pub static_on: bool,
    pub static_off: bool,
    pub copy_label: &'static str,
}

impl ServerMenu {
    pub fn of(chosen: &[&Server], current: Option<u64>) -> ServerMenu {
        let single = chosen.len() == 1;
        let on_it = chosen.iter().any(|s| Some(server_id(s)) == current);
        ServerMenu {
            connect: single,
            connect_label: if single && on_it {
                "Reconnect to server"
            } else {
                "Connect to server"
            },
            static_on: chosen.iter().any(|s| !s.is_static),
            static_off: chosen.iter().any(|s| s.is_static),
            copy_label: if chosen.len() > 1 {
                "Copy ed2k links"
            } else {
                "Copy ed2k link"
            },
        }
    }
}

pub fn server_id(s: &Server) -> u64 {
    (u64::from(u32::from_be_bytes(s.ip)) << 16) | u64::from(s.port)
}

fn selected<'a, T>(
    items: &'a [T],
    sel: &std::collections::BTreeSet<u64>,
    id: fn(&T) -> u64,
) -> Vec<&'a T> {
    items.iter().filter(|x| sel.contains(&id(x))).collect()
}

fn copy(ui: &Ui, text: String) {
    ui.output_mut(|o| o.copied_text = text);
}

// ------------------------------------------------------------- Transfers ---

/// Whether a download is in category `cat`: any is, in 0 ("All").
fn in_category(f: &PartFile, cat: u32) -> bool {
    cat == 0 || f.category == u64::from(cat)
}

fn sf_id(f: &SharedFile) -> u64 {
    u64::from(f.ecid)
}

fn pf_id(f: &PartFile) -> u64 {
    u64::from(f.ecid)
}

/// `CPartFile::UpdateFileRatingCommentAvail`: the sources' ratings
/// averaged (whole), or a mark that some comment on it; with its words.
pub fn rating_mark(f: &PartFile) -> Option<(String, String)> {
    let rated: Vec<u32> = f
        .comments
        .iter()
        .filter(|c| c.rating > 0)
        .map(|c| u32::from(c.rating))
        .collect();
    if !rated.is_empty() {
        let avg = (rated.iter().sum::<u32>() / rated.len() as u32) as u8;
        return Some((
            format!("★{avg}"),
            format!(
                "Rated {} by {} source(s)",
                model::rate_string(avg),
                rated.len()
            ),
        ));
    }
    f.comments
        .iter()
        .any(|c| !c.comment.is_empty())
        .then(|| ("💬".to_owned(), "Commented on by its sources".to_owned()))
}

/// The download whose sources are shown: its name, for theirs to be
/// told apart.
static SOURCES_OF: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// [`remule_ec::updates::connection_route_text`] of a client, empty
/// before its first connection or from a daemon that does not tell it.
fn connection_text(c: &remule_ec::updates::Peer) -> String {
    c.connection_route
        .and_then(remule_ec::updates::connection_route_text)
        .unwrap_or_default()
}

/// Whether a source names the file otherwise than we do (case aside); a
/// source that names none does not.
fn names_differ(theirs: &str, ours: &str) -> bool {
    !theirs.is_empty() && theirs.to_lowercase() != ours.to_lowercase()
}

/// The categories' colours (index, `0x00RRGGBB`), set each frame for the
/// download cells, drawn by plain functions.
static CATEGORY_COLOURS: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());

/// A download's colour, as `CDownloadListCtrl::GetItemAttr` gives it: its
/// category's, for one in a category whose colour was chosen (0 is unset).
fn category_colour(cat: u64) -> Option<Color32> {
    colour_of(
        &CATEGORY_COLOURS.lock().unwrap_or_else(|e| e.into_inner()),
        cat,
    )
}

fn colour_of(colours: &[(u32, u32)], cat: u64) -> Option<Color32> {
    if cat == 0 {
        return None;
    }
    let &(_, c) = colours
        .iter()
        .find(|(i, c)| u64::from(*i) == cat && *c != 0)?;
    let [_, r, g, b] = c.to_be_bytes();
    Some(Color32::from_rgb(r, g, b))
}

/// `COLUMN_DL_SOURCES`: the current sources, then `/` all of them when
/// some are not current, `+` those asked for another file (A4AF), and the
/// transferring ones in brackets: `8/10+2 (3)`.
pub fn sources_text(f: &PartFile) -> String {
    let mut s = if f.sources_not_current > 0 {
        format!(
            "{}/{}",
            f.sources.saturating_sub(f.sources_not_current),
            f.sources
        )
    } else {
        f.sources.to_string()
    };
    if f.sources_a4af > 0 {
        s += &format!("+{}", f.sources_a4af);
    }
    if f.sources_xfer > 0 {
        s += &format!(" ({})", f.sources_xfer);
    }
    s
}

fn download_cols() -> Vec<Col<PartFile>> {
    vec![
        Col {
            title: "File name",
            width: Column::remainder().at_least(200.0).clip(true),
            cmp: |a, b| by_name(&a.name, &b.name),
            show: |ui, f| {
                // `GetItemIcon`: what its sources rate it, or that they
                // comment on it, before its name.
                if let Some((mark, says)) = rating_mark(f) {
                    ui.label(mark).on_hover_text(says);
                }
                let mut t = RichText::new(&f.name);
                if let Some(c) = category_colour(f.category) {
                    t = t.color(c);
                }
                ui.label(t).on_hover_text(&f.name);
            },
        },
        Col {
            title: "Size",
            width: Column::initial(80.0),
            cmp: |a, b| a.size.cmp(&b.size),
            show: |ui, f| right(ui, fmt::bytes(f.size)),
        },
        Col {
            title: "Completed",
            width: Column::initial(80.0),
            cmp: |a, b| a.completed.cmp(&b.completed),
            show: |ui, f| right(ui, fmt::bytes(f.completed)),
        },
        Col {
            title: "Speed",
            width: Column::initial(80.0),
            cmp: |a, b| a.speed.cmp(&b.speed),
            show: |ui, f| {
                right(
                    ui,
                    if f.speed > 0 {
                        fmt::speed(f.speed)
                    } else {
                        String::new()
                    },
                )
            },
        },
        Col {
            title: "Progress",
            width: Column::initial(150.0),
            cmp: |a, b| a.progress().total_cmp(&b.progress()),
            show: crate::bars::download_cell,
        },
        Col {
            title: "Sources",
            width: Column::initial(80.0),
            cmp: |a, b| a.sources.cmp(&b.sources),
            show: |ui, f| right(ui, sources_text(f)),
        },
        Col {
            title: "Priority",
            width: Column::initial(90.0),
            cmp: |a, b| a.priority.cmp(&b.priority),
            show: |ui, f| {
                ui.label(model::priority_text(f.priority));
            },
        },
        Col {
            title: "Status",
            width: Column::initial(100.0),
            cmp: |a, b| a.status_text().cmp(b.status_text()),
            show: |ui, f| {
                ui.label(f.status_text());
            },
        },
        Col {
            title: "Time left",
            width: Column::initial(80.0),
            // From the smoothed rate, as aMule's column reckons it; the
            // stalled last.
            cmp: |a, b| {
                let left = |f: &PartFile| f.time_remaining().unwrap_or(u64::MAX);
                left(a).cmp(&left(b))
            },
            show: |ui, f| {
                if f.is_complete() || f.status == model::PS_COMPLETING {
                    return;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(time_left_text(f));
                });
            },
        },
        Col {
            title: "Last complete",
            width: Column::initial(100.0),
            cmp: |a, b| a.last_seen_complete.cmp(&b.last_seen_complete),
            show: |ui, f| {
                ui.label(crate::details::ago(
                    f.last_seen_complete,
                    crate::details::now(),
                ));
            },
        },
        Col {
            title: "Last received",
            width: Column::initial(100.0),
            cmp: |a, b| a.last_received.cmp(&b.last_received),
            show: |ui, f| {
                ui.label(crate::details::ago(f.last_received, crate::details::now()));
            },
        },
        // New columns go last: the columns hidden and sorted by are kept
        // by their place.
        Col {
            title: "Part",
            width: Column::initial(50.0),
            cmp: |a, b| a.part_met_id.cmp(&b.part_met_id),
            show: |ui, f| right(ui, part_text(f)),
        },
        // `COLUMN_DL_TRANSFERRED`: what came in, corrupt data included.
        Col {
            title: "Transferred",
            width: Column::initial(90.0),
            cmp: |a, b| a.transferred.cmp(&b.transferred),
            show: |ui, f| right(ui, fmt::bytes(f.transferred)),
        },
    ]
}

/// `ColumnUserQueueRankLocal`: where a peer stands for our upload: its
/// place in the queue, waiting for a slot, uploading, or none.
pub fn upload_status_text(c: &remule_ec::updates::Peer) -> String {
    use remule_ec::updates::upload_state;
    match c.upload_state {
        upload_state::ON_QUEUE if c.waiting_position == 0 => "Waiting for upload slot".into(),
        upload_state::ON_QUEUE => format!("On Queue: {}", c.waiting_position),
        upload_state::UPLOADING => "Uploading".into(),
        _ => "None".into(),
    }
}

/// `COLUMN_DL_TIMEREMAINING`: the time left, or Unknown while nothing
/// comes, then what is left to get ("1h 5m (230.0 MB)").
pub fn time_left_text(f: &PartFile) -> String {
    let left = f.size.saturating_sub(f.completed);
    let time = f
        .time_remaining()
        .map_or_else(|| "Unknown".to_owned(), fmt::duration);
    format!("{time} ({})", fmt::bytes(left))
}

/// `COLUMN_DL_PART`: the `.part.met` number, while it downloads.
pub fn part_text(f: &PartFile) -> String {
    if f.is_complete() {
        String::new()
    } else {
        format!("{:03}", f.part_met_id)
    }
}

fn shared_cols() -> Vec<Col<SharedFile>> {
    vec![
        Col {
            title: "File name",
            width: Column::remainder().at_least(200.0).clip(true),
            cmp: |a, b| by_name(&a.name, &b.name),
            show: |ui, f| {
                ui.label(&f.name).on_hover_text(&f.path);
            },
        },
        Col {
            title: "Size",
            width: Column::initial(80.0),
            cmp: |a, b| a.size.cmp(&b.size),
            show: |ui, f| right(ui, fmt::bytes(f.size)),
        },
        Col {
            title: "Transferred",
            width: Column::initial(130.0),
            cmp: |a, b| a.transferred_all.cmp(&b.transferred_all),
            show: |ui, f| {
                right(
                    ui,
                    format!(
                        "{} ({})",
                        fmt::bytes(f.transferred),
                        fmt::bytes(f.transferred_all)
                    ),
                )
            },
        },
        Col {
            title: "Ratio",
            width: Column::initial(60.0),
            cmp: |a, b| crate::details::share_ratio(a).total_cmp(&crate::details::share_ratio(b)),
            show: |ui, f| right(ui, format!("{:.2}", crate::details::share_ratio(f))),
        },
        Col {
            title: "Requests",
            width: Column::initial(80.0),
            cmp: |a, b| a.requests_all.cmp(&b.requests_all),
            show: |ui, f| right(ui, format!("{} ({})", f.requests, f.requests_all)),
        },
        Col {
            title: "Accepted",
            width: Column::initial(80.0),
            cmp: |a, b| a.accepts_all.cmp(&b.accepts_all),
            show: |ui, f| right(ui, format!("{} ({})", f.accepts, f.accepts_all)),
        },
        Col {
            title: "Priority",
            width: Column::initial(90.0),
            cmp: |a, b| a.priority.cmp(&b.priority),
            show: |ui, f| {
                ui.label(model::priority_text(f.priority));
            },
        },
        Col {
            title: "Complete sources",
            width: Column::initial(70.0),
            cmp: |a, b| {
                (a.complete_sources_low, a.complete_sources_high)
                    .cmp(&(b.complete_sources_low, b.complete_sources_high))
            },
            show: |ui, f| right(ui, f.complete_sources_text()),
        },
        Col {
            title: "Folder",
            width: Column::initial(220.0).clip(true),
            cmp: |a, b| a.path.cmp(&b.path),
            show: |ui, f| {
                ui.label(RichText::new(&f.path).weak());
            },
        },
        Col {
            title: "Rating",
            width: Column::initial(70.0),
            cmp: |a, b| a.rating.cmp(&b.rating),
            show: |ui, f| {
                let stars = "★".repeat(usize::from(f.rating));
                let r = ui.label(stars);
                if !f.comment.is_empty() {
                    r.on_hover_text(&f.comment);
                }
            },
        },
        Col {
            title: "Speed",
            width: Column::initial(80.0),
            cmp: |a, b| a.upload_speed.cmp(&b.upload_speed),
            show: |ui, f| {
                // Blank under 1 kB/s, as aMule shows it.
                let text = if f.upload_speed >= 1024 {
                    fmt::speed(f.upload_speed)
                } else {
                    String::new()
                };
                let hint = format!("Uploading to {}, {} queued", f.uploading, f.on_queue);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(text).on_hover_text(hint);
                });
            },
        },
        Col {
            title: "Shared since",
            width: Column::initial(120.0),
            cmp: |a, b| a.shared_since.cmp(&b.shared_since),
            show: |ui, f| {
                ui.label(fmt::date(f.shared_since)).on_hover_text("UTC");
            },
        },
        Col {
            title: "Last upload",
            width: Column::initial(120.0),
            cmp: |a, b| a.last_upload.cmp(&b.last_upload),
            show: |ui, f| {
                ui.label(fmt::date(f.last_upload)).on_hover_text("UTC");
            },
        },
        Col {
            title: "Verified",
            width: Column::initial(150.0),
            cmp: |a, b| {
                (a.verify_date, a.verify_corrupt()).cmp(&(b.verify_date, b.verify_corrupt()))
            },
            show: |ui, f| {
                let text = crate::details::verify_cell(f);
                if f.verify_corrupt() {
                    ui.colored_label(Color32::from_rgb(220, 60, 60), text)
                        .on_hover_text(f.verify_corrupt_text());
                } else {
                    ui.label(text);
                }
            },
        },
        Col {
            title: "Length",
            width: Column::initial(80.0),
            cmp: |a, b| a.media_length.cmp(&b.media_length),
            show: |ui, f| {
                ui.label(fmt::media_length(f.media_length));
            },
        },
        Col {
            title: "Bitrate",
            width: Column::initial(80.0),
            cmp: |a, b| a.media_bitrate.cmp(&b.media_bitrate),
            show: |ui, f| {
                if f.media_bitrate > 0 {
                    ui.label(format!("{} kbps", f.media_bitrate));
                }
            },
        },
        Col {
            title: "Codec",
            width: Column::initial(80.0),
            cmp: |a, b| a.media_codec.cmp(&b.media_codec),
            show: |ui, f| {
                ui.label(model::media_codec_label(&f.media_codec));
            },
        },
        Col {
            title: "Artist",
            width: Column::initial(120.0).clip(true),
            cmp: |a, b| by_name(&a.media_artist, &b.media_artist),
            show: |ui, f| {
                ui.label(&f.media_artist);
            },
        },
        Col {
            title: "Album",
            width: Column::initial(120.0).clip(true),
            cmp: |a, b| by_name(&a.media_album, &b.media_album),
            show: |ui, f| {
                ui.label(&f.media_album);
            },
        },
        Col {
            title: "Title",
            width: Column::initial(140.0).clip(true),
            cmp: |a, b| by_name(&a.media_title, &b.media_title),
            show: |ui, f| {
                ui.label(&f.media_title);
            },
        },
        Col {
            title: "Parts",
            width: Column::initial(140.0),
            cmp: |a, b| a.hashed_parts.cmp(&b.hashed_parts),
            show: |ui, f| {
                if let Some((mode, spans)) = crate::bars::shared_spans(f) {
                    let hint = match mode {
                        crate::bars::SharedBar::Hashing(done, all) => {
                            format!("Hashing again: {done} of {all} parts")
                        }
                        crate::bars::SharedBar::Availability => {
                            "Each part's sources: red none, darker blue more".to_owned()
                        }
                    };
                    ui.scope(|ui| crate::bars::cell(ui, f.size, &spans))
                        .response
                        .on_hover_text(hint);
                }
            },
        },
        // `COLUMN_SHARED_TYPE`: its kind, by its extension.
        Col {
            title: "Type",
            width: Column::initial(80.0),
            cmp: |a, b| fmt::file_type(&a.name).cmp(fmt::file_type(&b.name)),
            show: |ui, f| {
                ui.label(fmt::file_type(&f.name));
            },
        },
    ]
}

/// The server we are on, by [`server_id`] (0: none), for its row to stand
/// out: set each frame, as the cells are drawn by plain functions.
static CURRENT_SERVER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A server's cell text, bold when it is the one we are on, as
/// `CServerListCtrl::GetItemAttr` makes its row.
fn on_server_text(s: &Server, text: &str) -> RichText {
    let t = RichText::new(text);
    if server_id(s) == CURRENT_SERVER.load(std::sync::atomic::Ordering::Relaxed) {
        t.strong()
    } else {
        t
    }
}

fn server_cols() -> Vec<Col<Server>> {
    vec![
        Col {
            title: "Server name",
            width: Column::remainder().at_least(160.0).clip(true),
            cmp: |a, b| by_name(&a.name, &b.name),
            show: |ui, s| {
                ui.label(on_server_text(s, &s.name))
                    .on_hover_text(&s.description);
            },
        },
        Col {
            title: "Address",
            width: Column::initial(150.0),
            cmp: |a, b| server_id(a).cmp(&server_id(b)),
            show: |ui, s| {
                ui.label(on_server_text(s, &s.address()));
            },
        },
        Col {
            title: "Country",
            width: Column::initial(60.0),
            cmp: |a, b| a.country.cmp(&b.country),
            show: |ui, s| {
                ui.label(&s.country);
            },
        },
        Col {
            title: "Users",
            width: Column::initial(80.0),
            cmp: |a, b| a.users.cmp(&b.users),
            show: |ui, s| right(ui, s.users.to_string()),
        },
        Col {
            title: "Max users",
            width: Column::initial(80.0),
            cmp: |a, b| a.max_users.cmp(&b.max_users),
            show: |ui, s| right(ui, s.max_users.to_string()),
        },
        Col {
            title: "Files",
            width: Column::initial(90.0),
            cmp: |a, b| a.files.cmp(&b.files),
            show: |ui, s| right(ui, s.files.to_string()),
        },
        Col {
            title: "Ping",
            width: Column::initial(60.0),
            cmp: |a, b| a.ping.cmp(&b.ping),
            show: |ui, s| {
                right(
                    ui,
                    if s.ping > 0 {
                        s.ping.to_string()
                    } else {
                        String::new()
                    },
                )
            },
        },
        Col {
            title: "Priority",
            width: Column::initial(70.0),
            cmp: |a, b| a.priority.cmp(&b.priority),
            show: |ui, s| {
                ui.label(s.priority_text());
            },
        },
        Col {
            title: "Failed",
            width: Column::initial(50.0),
            cmp: |a, b| a.failed.cmp(&b.failed),
            show: |ui, s| right(ui, s.failed.to_string()),
        },
        Col {
            title: "Version",
            width: Column::initial(80.0),
            cmp: |a, b| a.version.cmp(&b.version),
            show: |ui, s| {
                ui.label(&s.version);
            },
        },
        Col {
            title: "Soft files",
            width: Column::initial(70.0),
            cmp: |a, b| a.soft_files.cmp(&b.soft_files),
            show: |ui, s| {
                if s.soft_files > 0 {
                    right(ui, s.soft_files.to_string());
                }
            },
        },
        Col {
            title: "Hard files",
            width: Column::initial(70.0),
            cmp: |a, b| a.hard_files.cmp(&b.hard_files),
            show: |ui, s| {
                if s.hard_files > 0 {
                    right(ui, s.hard_files.to_string());
                }
            },
        },
        Col {
            title: "TCP flags",
            width: Column::initial(70.0),
            cmp: |a, b| a.tcp_flags.cmp(&b.tcp_flags),
            show: |ui, s| {
                ui.monospace(s.tcp_flags_text()).on_hover_text(
                    "c compression, n new tags, u Unicode, r related search, \
                     t type tags as integers, l large files, o obfuscation",
                );
            },
        },
        Col {
            title: "UDP flags",
            width: Column::initial(70.0),
            cmp: |a, b| a.udp_flags.cmp(&b.udp_flags),
            show: |ui, s| {
                ui.monospace(s.udp_flags_text()).on_hover_text(
                    "g extended get sources, f extended get files, n new tags, \
                     u Unicode, G get sources 2, l large files, o UDP obfuscation, \
                     O TCP obfuscation",
                );
            },
        },
        // `COLUMN_SERVER_DESC`: what the server says of itself.
        Col {
            title: "Description",
            width: Column::initial(180.0).clip(true),
            cmp: |a, b| table::by_name(&a.description, &b.description),
            show: |ui, s| {
                ui.label(&s.description);
            },
        },
        // `COLUMN_SERVER_STATIC`: kept in the static list.
        Col {
            title: "Static",
            width: Column::initial(50.0),
            cmp: |a, b| a.is_static.cmp(&b.is_static),
            show: |ui, s| {
                ui.label(if s.is_static { "Yes" } else { "No" });
            },
        },
        // `COLUMN_SERVER_PORT`: sorted as a number.
        Col {
            title: "Port",
            width: Column::initial(55.0),
            cmp: |a, b| a.port.cmp(&b.port),
            show: |ui, s| right(ui, s.port.to_string()),
        },
    ]
}

/// The shared files' column titles, in their order.
#[cfg(test)]
pub fn shared_titles() -> Vec<&'static str> {
    shared_cols().iter().map(|c| c.title).collect()
}

/// The servers' column titles, in their order.
#[cfg(test)]
pub fn server_titles() -> Vec<&'static str> {
    server_cols().iter().map(|c| c.title).collect()
}

impl App {
    pub fn transfers_page(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label("ed2k link:");
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.link_input)
                    .hint_text(
                        "ed2k://|file|…|/, ed2k://|server|…|/ or magnet:?xt=urn:ed2k:…   (several: space-separated; Ctrl+V anywhere)",
                    )
                    .desired_width(ui.available_width() - 70.0),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Add").clicked() || enter) && !self.link_input.trim().is_empty() {
                let links: Vec<String> = self
                    .link_input
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
                let n = links.len();
                self.worker
                    .job(move |c| c.add_links(&links).map(|()| format!("Added {n} link(s)")));
                self.link_input.clear();
            }
        });
        ui.add_space(2.0);
        self.category_tabs(ui);

        let sel: Vec<(model::Hash, u32, String)> =
            selected(&self.downloads, &self.downloads_table.selected, pf_id)
                .into_iter()
                .map(|f| (f.hash, f.ecid, f.name.clone()))
                .collect();
        if !sel.is_empty() && table::delete_pressed(ui) {
            self.confirm_cancel = Some(sel.clone());
        }
        // `CDownloadListCtrl::OnListKey`'s F2: one download still in
        // progress renamed.
        if let [(hash, _, name)] = sel.as_slice() {
            let downloading = self
                .downloads
                .iter()
                .any(|f| f.hash == *hash && !f.is_complete());
            if downloading && table::key_free(ui, egui::Key::F2) {
                self.rename_edit = Some((*hash, name.clone(), name.clone()));
            }
        }
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!sel.is_empty(), |ui| {
                self.partfile_buttons(ui, &sel);
            });
            ui.separator();
            if ui
                .add_enabled(
                    self.downloads.iter().any(|f| f.is_complete()),
                    egui::Button::new("Clear completed"),
                )
                .clicked()
            {
                self.clear_completed();
            }
            ui.separator();
            let state = self.downloads_state;
            egui::ComboBox::from_id_salt("downloads_state")
                .selected_text(
                    StateFilter::ALL
                        .iter()
                        .find(|s| s.0 == state)
                        .map_or("All", |s| s.1),
                )
                .show_ui(ui, |ui| {
                    for (s, label) in StateFilter::ALL {
                        // `AllcatType` written when it changes.
                        if ui
                            .selectable_value(&mut self.downloads_state, s, label)
                            .changed()
                        {
                            self.settings.downloads_state = s;
                        }
                    }
                });
            let shown = self
                .downloads
                .iter()
                .filter(|f| table::matches(&self.downloads_filter, &f.name))
                .filter(|f| self.downloads_state.passes(f, self.category_shown))
                .count();
            table::filter_box(
                ui,
                "downloads_filter",
                &mut self.downloads_filter,
                shown,
                self.downloads.len(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let total: u64 = self.downloads.iter().map(|f| f.speed).sum();
                ui.label(format!(
                    "{} downloads · {}",
                    self.downloads.len(),
                    fmt::speed(total)
                ));
                if let Some(free) = self.stats.as_ref().and_then(|s| s.temp_free) {
                    ui.label(RichText::new(format!("Temp free: {}  ·", fmt::bytes(free))).weak());
                }
            });
        });
        ui.separator();

        *CATEGORY_COLOURS.lock().unwrap_or_else(|e| e.into_inner()) =
            self.categories.iter().map(|c| (c.index, c.color)).collect();
        let cols = download_cols();
        let mut action: Option<(PartFileCmd, Vec<(model::Hash, u32)>)> = None;
        let mut prio: Option<u8> = None;
        let mut cancel = false;
        let mut clear_done = false;
        let any_done = self.downloads.iter().any(|f| f.is_complete());
        let can_delete = self.can_delete_complete();
        let mut delete: Option<Vec<SharedFile>> = None;
        let kad_up = self.stats.as_ref().is_some_and(|s| s.conn.kad_connected());
        let mut show_comments: Option<u64> = None;
        let mut comment: Option<(model::Hash, String, String, u8)> = None;
        let mut copy_links: Option<String> = None;
        let mut rename: Option<(model::Hash, String)> = None;
        let mut details: Option<PartFile> = None;
        let mut set_cat: Option<(Vec<(model::Hash, u32)>, u32)> = None;
        let mut preview: Option<std::path::PathBuf> = None;
        let shared_now = self.shared.clone();
        let nick = self.nick.clone();
        let mut stats_page: Option<String> = None;
        let stats_site = (
            self.settings.stats_site_name.clone(),
            self.settings.stats_site_url.clone(),
        );
        let here = crate::local::daemon_is_here(&self.settings.host);
        // Where the daemon's folders are from here (`LocalDirectory`).
        let maps = self.settings.path_mappings.clone();
        let dir = |remote: &str| crate::local::local_dir(here, &maps, remote);
        // The category tab shown: its downloads only (0, "All": every one).
        let shown: Vec<PartFile> = self
            .downloads
            .iter()
            .filter(|f| in_category(f, self.category_shown))
            .filter(|f| table::matches(&self.downloads_filter, &f.name))
            .filter(|f| self.downloads_state.passes(f, self.category_shown))
            .cloned()
            .collect();
        let downloads = &shown;
        let categories = self.categories.clone();
        // What the downloads shown come to, as one line.
        if !shown.is_empty() {
            ui.label(RichText::new(downloads_totals(&shown)).weak());
        }
        // The downloads above, the clients below (aMule's transfer window).
        let list_height = (ui.available_height() * 0.62).max(160.0);
        let dbl = ui
            .allocate_ui(egui::vec2(ui.available_width(), list_height), |ui| {
                table::show(
                    ui,
                    "downloads",
                    &mut self.downloads_table,
                    downloads,
                    pf_id,
                    &cols,
                    |ui, f, sel| {
                        let targets: Vec<(model::Hash, u32)> = downloads
                            .iter()
                            .filter(|f| sel.contains(&pf_id(f)))
                            .map(|f| (f.hash, f.ecid))
                            .collect();
                        let gates = DownloadGates::of(f);
                        for (label, cmd, on) in [
                            ("Pause", PartFileCmd::Pause, gates.pause),
                            ("Resume", PartFileCmd::Resume, gates.resume),
                            ("Stop", PartFileCmd::Stop, gates.stop),
                        ] {
                            if ui.add_enabled(on, egui::Button::new(label)).clicked() {
                                action = Some((cmd, targets.clone()));
                                ui.close_menu();
                            }
                        }
                        // As the button beside the list.
                        if ui
                            .add_enabled(any_done, egui::Button::new("Clear completed"))
                            .clicked()
                        {
                            clear_done = true;
                            ui.close_menu();
                        }
                        // The file's priority checked, automatic as Auto.
                        ui.menu_button("Priority", |ui| {
                            let now = priority_checked(f.priority);
                            for (label, p) in [
                                ("Low", model::PR_LOW),
                                ("Normal", model::PR_NORMAL),
                                ("High", model::PR_HIGH),
                                ("Auto", model::PR_AUTO),
                            ] {
                                if ui.radio(now == p, label).clicked() {
                                    prio = Some(p);
                                    ui.close_menu();
                                }
                            }
                        });
                        // aMule's extended options: sources asked for
                        // another file (A4AF), while it could be paused.
                        ui.add_enabled_ui(gates.pause, |ui| {
                            ui.menu_button("A4AF sources", |ui| {
                                if ui.button("Swap every A4AF to this file now").clicked() {
                                    action = Some((PartFileCmd::SwapA4afHere, targets.clone()));
                                    ui.close_menu();
                                }
                                let mut auto = f.a4af_auto;
                                if ui
                                    .checkbox(&mut auto, "Swap every A4AF to this file (Auto)")
                                    .clicked()
                                {
                                    // Set, not flipped: every file selected
                                    // ends as this one now shows.
                                    action =
                                        Some((PartFileCmd::SetA4afAuto(auto), targets.clone()));
                                    ui.close_menu();
                                }
                                if ui.button("Swap every A4AF to any other file now").clicked() {
                                    action = Some((PartFileCmd::SwapA4afOthers, targets.clone()));
                                    ui.close_menu();
                                }
                            })
                        });
                        if categories.len() > 1 {
                            ui.menu_button("Set category", |ui| {
                                for c in &categories {
                                    let name = if c.index == 0 {
                                        "All (none)".to_owned()
                                    } else {
                                        c.title.clone()
                                    };
                                    if ui.button(name).clicked() {
                                        set_cat = Some((targets.clone(), c.index));
                                        ui.close_menu();
                                    }
                                }
                            });
                        }
                        ui.separator();
                        let one = downloads
                            .iter()
                            .filter(|f| sel.contains(&pf_id(f)))
                            .collect::<Vec<_>>();
                        if ui.button("Details…").clicked() {
                            details = Some(f.clone());
                            ui.close_menu();
                        }
                        // `MP_CMT`: one's own comment and rating, for a
                        // file that is shared (`CCommentDialog::CanEdit`).
                        let mine = shared_now.iter().find(|s| s.hash == f.hash);
                        let label = comment_menu_label(mine);
                        if ui
                            .add_enabled(one.len() == 1 && mine.is_some(), egui::Button::new(label))
                            .on_disabled_hover_text("For one file, once it is shared")
                            .clicked()
                        {
                            if let Some(sh) = mine {
                                comment =
                                    Some((sh.hash, sh.name.clone(), sh.comment.clone(), sh.rating));
                            }
                            ui.close_menu();
                        }
                        // `MP_VIEWFILECOMMENTS`: its Comments tab, when
                        // there are some or Kad can be asked for notes.
                        if ui
                            .add_enabled(
                                !f.comments.is_empty() || kad_up,
                                egui::Button::new("Show all comments"),
                            )
                            .on_disabled_hover_text("No comments, and Kad is not connected to ask")
                            .clicked()
                        {
                            show_comments = Some(pf_id(f));
                            ui.close_menu();
                        }
                        // `DownloadListCtrl`'s "Get NAME for this file".
                        if let Some(u) = stats_site_item(ui, &stats_site, Some(f.hash)) {
                            stats_page = Some(u);
                        }
                        if ui.button("Copy feedback to clipboard").clicked() {
                            let parts: Vec<String> = one
                                .iter()
                                .map(|d| {
                                    let up = shared_now
                                        .iter()
                                        .find(|s| s.hash == d.hash)
                                        .map(UploadFigures::of)
                                        .unwrap_or_default();
                                    download_feedback(d, up)
                                })
                                .collect();
                            copy_links = Some(feedback(&nick, &parts));
                            ui.close_menu();
                        }
                        // aMule's Preview: the .part file opened, where
                        // the daemon is this machine; a completed file
                        // opened as it is ("Open the file").
                        let part = here
                            .then(|| {
                                if f.is_complete() {
                                    crate::local::completed_file(true, &f.path, &f.name)
                                } else {
                                    crate::local::part_file(&f.path, &f.file_name, f.part_met_id)
                                }
                            })
                            .flatten()
                            .filter(|p| p.exists());
                        // And only what aMule previews (`PreviewAvailable`).
                        let why = if f.is_complete() {
                            Ok(())
                        } else {
                            crate::local::preview_available(
                                &f.name,
                                f.size,
                                f.bars.as_ref().map(|b| b.gaps.as_slice()),
                            )
                        };
                        let why_not = match (&part, why) {
                            (None, _) => "Only with a daemon on this machine",
                            (Some(_), Err(w)) => w,
                            (Some(_), Ok(())) => "",
                        };
                        if ui
                            .add_enabled(why_not.is_empty(), egui::Button::new(preview_label(f)))
                            .on_disabled_hover_text(why_not)
                            .clicked()
                        {
                            preview = part;
                            ui.close_menu();
                        }
                        // `MP_SHOWINFOLDER`: a completed file's folder,
                        // where the daemon is this machine.
                        let folder = dir(&f.path).and_then(|d| {
                            crate::local::completed_file(f.is_complete(), &d, &f.name)
                                .filter(|p| p.exists())
                                .map(|_| std::path::PathBuf::from(&d))
                        });
                        if ui
                            .add_enabled(
                                folder.is_some(),
                                egui::Button::new("Show in file manager"),
                            )
                            .on_disabled_hover_text(
                                "Only a completed file, with a daemon on this machine or a path mapping",
                            )
                            .clicked()
                        {
                            preview = folder;
                            ui.close_menu();
                        }
                        if ui
                            .add_enabled(one.len() == 1, egui::Button::new("Rename…"))
                            .clicked()
                        {
                            rename = one.first().map(|f| (f.hash, f.name.clone()));
                            ui.close_menu();
                        }
                        if ui.button("Copy ed2k link").clicked() {
                            copy_links = Some(
                                downloads
                                    .iter()
                                    .filter(|f| sel.contains(&pf_id(f)))
                                    .map(|f| crate::links::plain(&f.ed2k_link).to_owned())
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            );
                            ui.close_menu();
                        }
                        if ui.button("Copy magnet link").clicked() {
                            copy_links = Some(
                                downloads
                                    .iter()
                                    .filter(|f| sel.contains(&pf_id(f)))
                                    .map(|f| model::magnet_link(&f.name, &f.hash, f.size))
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            );
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui
                            .add_enabled(gates.cancel, egui::Button::new("Cancel…"))
                            .clicked()
                        {
                            cancel = true;
                            ui.close_menu();
                        }
                        // `MP_DELETEFROMDISK`: the finished ones, as the
                        // shared files they now are; one still
                        // downloading is cancelled instead.
                        let finished = completed_shared(&one, &shared_now);
                        if ui
                            .add_enabled(
                                f.is_complete() && can_delete && !finished.is_empty(),
                                egui::Button::new("Delete file from disk…"),
                            )
                            .on_disabled_hover_text(if can_delete {
                                "Only a completed file, once shared"
                            } else {
                                "The daemon does not delete files"
                            })
                            .clicked()
                        {
                            delete = Some(finished);
                            ui.close_menu();
                        }
                    },
                )
            })
            .inner;
        if let Some(i) = dbl {
            // `CDownloadListCtrl::OnItemActivated`: the file opened (or
            // previewed) when it can be, its details otherwise.
            let f = &shown[i];
            match openable_download(f, dir(&f.path)) {
                Some(p) => preview = Some(p),
                None => details = Some(f.clone()),
            }
        }
        if let Some((cmd, t)) = action {
            self.worker
                .job(move |c| c.partfile_cmd(cmd, &t).map(|()| String::new()));
        }
        if let Some(p) = prio {
            let t: Vec<_> = sel.iter().map(|(h, id, _)| (*h, *id)).collect();
            self.worker
                .job(move |c| c.set_download_priority(&t, p).map(|()| String::new()));
        }
        if cancel {
            self.confirm_cancel = Some(sel);
        }
        if clear_done {
            self.clear_completed();
        }
        if delete.is_some() {
            self.confirm_delete = delete;
        }
        if comment.is_some() {
            self.comment_edit = comment;
        }
        if let Some(id) = show_comments {
            self.downloads_table.selected = [id].into();
            self.clients_tab = crate::app::ClientsTab::Comments;
        }
        if let Some(text) = copy_links {
            copy(ui, text);
            self.notify(true, "Link copied");
        }
        if let Some((t, cat)) = set_cat {
            self.worker
                .job(move |c| c.set_download_category(&t, cat).map(|()| String::new()));
        }
        if let Some(p) = preview {
            self.open_local(p);
        }
        if let Some(url) = stats_page {
            if let Err(e) = crate::local::open_url_in(&self.settings.browser, &url) {
                self.notify(false, e);
            }
        }
        if let Some((hash, name)) = rename {
            self.rename_edit = Some((hash, name.clone(), name));
        }
        if let Some(f) = details {
            self.show_download(&f);
        }
        ui.separator();
        self.clients_panel(ui);
    }

    /// `MP_CLEARCOMPLETED`: the completed downloads taken off the list.
    fn clear_completed(&mut self) {
        let done: Vec<u32> = self
            .downloads
            .iter()
            .filter(|f| f.is_complete())
            .map(|f| f.ecid)
            .collect();
        if !done.is_empty() {
            self.worker
                .job(move |c| c.clear_completed(&done).map(|()| String::new()));
        }
    }

    /// The search tabs (multi-search): the current search, then each the
    /// daemon keeps, browses of a peer's files marked; ✖ closes one, its
    /// menu all of them or all the others.
    fn search_tab_row(&mut self, ui: &mut Ui) {
        if self.search_tabs.is_empty() {
            return;
        }
        let mut pick = None;
        // Those to close: one, all, or all but one (`CMuleNotebook`'s
        // Close tab, Close all tabs, Close other tabs).
        let mut close: Option<Vec<u32>> = None;
        let mut load: Option<(String, model::SearchKind)> = None;
        let mut repeat: Option<u32> = None;
        let ids: Vec<u32> = self.search_tabs.iter().map(|t| t.id).collect();
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(self.search_tab == 0, "Current")
                .clicked()
            {
                pick = Some(0);
            }
            for t in &self.search_tabs {
                let icon = if t.is_browse() { "📂 " } else { "" };
                // A browse's marker from its progress (`SetBrowseStatus`);
                // a search's from its running parts.
                let busy = match self.browse_states.get(&t.id) {
                    Some(b) if t.is_browse() && !b.text().is_empty() => format!(" — {}", b.text()),
                    _ if t.running => " …".to_owned(),
                    _ => String::new(),
                };
                let label = format!("{icon}{} ({}){busy}", t.name, t.result_count);
                let r = ui.selectable_label(self.search_tab == t.id, label);
                let r = match search_tab_hover(t) {
                    Some(h) => r.on_hover_text(h),
                    None => r,
                };
                // `CMuleNotebook`: a middle click closes the tab.
                if r.middle_clicked() {
                    close = Some(vec![t.id]);
                }
                if r.clicked() {
                    pick = Some(t.id);
                }
                // `CSearchDlg`'s "Load into search form": its words and
                // kind, for a search (not a browse, nor a related one); a
                // double-click on the tab does it too (aMule-org #2805).
                let kind = model::SearchKind::from_code(t.kind);
                let loadable = !t.is_browse() && !t.name.starts_with(RELATED_PREFIX);
                if r.double_clicked() && loadable {
                    load = kind.map(|k| (t.name.clone(), k));
                }
                r.context_menu(|ui| {
                    if ui
                        .add_enabled(
                            loadable && kind.is_some(),
                            egui::Button::new("Load into search form"),
                        )
                        .clicked()
                    {
                        load = kind.map(|k| (t.name.clone(), k));
                        ui.close_menu();
                    }
                    // `CSearchDlg`'s Repeat search (aMule-org #2805): run
                    // again in its place, the old results gone; not while
                    // it still runs.
                    if ui
                        .add_enabled(
                            loadable && kind.is_some() && !t.running,
                            egui::Button::new("Repeat search"),
                        )
                        .clicked()
                    {
                        repeat = Some(t.id);
                        ui.close_menu();
                    }
                    ui.separator();
                    let others: Vec<u32> = ids.iter().copied().filter(|&i| i != t.id).collect();
                    if ui.button("Close tab").clicked() {
                        close = Some(vec![t.id]);
                        ui.close_menu();
                    }
                    if ui
                        .add_enabled(!others.is_empty(), egui::Button::new("Close other tabs"))
                        .clicked()
                    {
                        close = Some(others);
                        ui.close_menu();
                    }
                    if ui.button("Close all tabs").clicked() {
                        close = Some(ids.clone());
                        ui.close_menu();
                    }
                });
                if ui.small_button("✖").on_hover_text("Close").clicked() {
                    close = Some(vec![t.id]);
                }
            }
        });
        if let Some(id) = pick {
            self.search_tab = id;
            self.worker.set_search_tab(id);
        }
        if let Some((text, kind)) = load {
            self.search.text = text;
            self.search.kind = kind;
        }
        if let Some(id) = repeat {
            if let Some(t) = self.search_tabs.iter().find(|t| t.id == id) {
                // The whole form it was started from, else its words and
                // kind (a search started elsewhere).
                let form = self.tab_forms.get(&id).cloned().or_else(|| {
                    model::SearchKind::from_code(t.kind).map(|kind| crate::app::SearchForm {
                        text: t.name.clone(),
                        kind,
                        ..Default::default()
                    })
                });
                if let Some(f) = form {
                    self.search = crate::app::SearchForm {
                        running: false,
                        ..f
                    };
                    self.repeat_search = true;
                    // The old search freed, its tab gone.
                    let mut closing = close.take().unwrap_or_default();
                    closing.push(id);
                    close = Some(closing);
                }
            }
        }
        if let Some(ids) = close {
            if ids.contains(&self.search_tab) {
                self.search_tab = 0;
                self.worker.set_search_tab(0);
            }
            // Gone from the row at once; the daemon's list agrees later.
            self.search_tabs.retain(|t| !ids.contains(&t.id));
            self.worker.job(move |c| {
                for id in &ids {
                    c.search_close(*id)?;
                }
                Ok(String::new())
            });
        }
        ui.separator();
    }

    /// `CSearchDlg::OnBnClickedClear`: the search stopped, its results
    /// and every tab gone (the daemon told to close them).
    fn clear_search_results(&mut self) {
        if self.search.running {
            self.worker.search_stop();
            self.search.running = false;
        }
        let ids: Vec<u32> = self.search_tabs.iter().map(|t| t.id).collect();
        self.search_tabs.clear();
        self.search_results.clear();
        self.search_tab = 0;
        self.worker.set_search_tab(0);
        if !ids.is_empty() {
            self.worker.job(move |c| {
                for id in &ids {
                    c.search_close(*id)?;
                }
                Ok(String::new())
            });
        }
    }

    /// The category tabs over the downloads (`CMuleNotebook` of
    /// categories): All, then each category in its colour; right-click a
    /// category to delete it; a field to add one.
    fn category_tabs(&mut self, ui: &mut Ui) {
        let mut delete = None;
        let mut edit = None;
        let mut all: Option<(PartFileCmd, u32)> = None;
        let mut cancel_all: Option<u32> = None;
        let mut open_folder: Option<std::path::PathBuf> = None;
        let mut add_asked = false;
        let here = crate::local::daemon_is_here(&self.settings.host);
        // Where the daemon's folders are from here (`LocalDirectory`).
        let maps = self.settings.path_mappings.clone();
        let dir = |remote: &str| crate::local::local_dir(here, &maps, remote);
        ui.horizontal(|ui| {
            for c in &self.categories {
                let (name, color) = if c.index == 0 {
                    ("All".to_owned(), None)
                } else {
                    let [_, r, g, b] = c.color.to_be_bytes();
                    (c.title.clone(), Some(Color32::from_rgb(r, g, b)))
                };
                let files: Vec<&PartFile> = self
                    .downloads
                    .iter()
                    .filter(|f| in_category(f, c.index))
                    .collect();
                let n = files.len();
                let mut text = RichText::new(category_tab_text(
                    &name,
                    &files,
                    self.settings.category_infos,
                ));
                if let Some(col) = color.filter(|_| c.color != 0) {
                    text = text.color(col);
                }
                let r = ui
                    .selectable_label(self.category_shown == c.index, text)
                    .on_hover_text(if c.comment.is_empty() {
                        &c.path
                    } else {
                        &c.comment
                    });
                if r.clicked() {
                    self.category_shown = c.index;
                }
                r.context_menu(|ui| {
                    // `CTransferWnd::OnSetCatStatus`: every download of
                    // the category, of the list for "All".
                    for (label, cmd) in [
                        ("Pause all", PartFileCmd::Pause),
                        ("Stop all", PartFileCmd::Stop),
                        ("Resume all", PartFileCmd::Resume),
                    ] {
                        if ui.add_enabled(n > 0, egui::Button::new(label)).clicked() {
                            all = Some((cmd, c.index));
                            ui.close_menu();
                        }
                    }
                    // `MP_SHOWINFOLDER`: the category's folder, where the
                    // daemon is this machine.
                    let folder = std::path::PathBuf::from(dir(&c.path).unwrap_or_default());
                    let can = !folder.as_os_str().is_empty() && folder.is_dir();
                    if ui
                        .add_enabled(can, egui::Button::new("Show in file manager"))
                        .on_disabled_hover_text(
                            "Only a category with a folder, with a daemon on this machine",
                        )
                        .clicked()
                    {
                        open_folder = Some(folder);
                        ui.close_menu();
                    }
                    // `MP_CAT_ADD`: the new category's name to type.
                    if ui.button("Add category…").clicked() {
                        add_asked = true;
                        ui.close_menu();
                    }
                    // `OnSetCatStatus`'s MP_CANCEL, asked first.
                    if ui
                        .add_enabled(n > 0, egui::Button::new("Cancel all…"))
                        .clicked()
                    {
                        cancel_all = Some(c.index);
                        ui.close_menu();
                    }
                    if c.index != 0 {
                        ui.separator();
                        if ui.button("Edit…").clicked() {
                            edit = Some(c.clone());
                            ui.close_menu();
                        }
                        if ui.button("Delete category").clicked() {
                            delete = Some((c.index, c.title.clone()));
                            ui.close_menu();
                        }
                    }
                });
            }
            ui.separator();
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.new_category)
                    .hint_text("new category")
                    .desired_width(120.0),
            );
            if add_asked {
                field.request_focus();
            }
            let title = self.new_category.trim().to_owned();
            // `CTransferWnd::OnAddCategory`: 99 at most.
            let full = self.categories.len() > MAX_CATEGORIES;
            if ui
                .add_enabled(!title.is_empty() && !full, egui::Button::new("Add"))
                .on_disabled_hover_text(if full {
                    "Only 99 categories are supported."
                } else {
                    "Name it first"
                })
                .clicked()
            {
                self.worker.job(move |c| {
                    let cat = model::Category {
                        title: title.clone(),
                        ..Default::default()
                    };
                    c.create_category(&cat).map(|kept| match kept {
                        Some(dir) => format!("Category {title} added; its downloads go to {dir}"),
                        None => format!("Category {title} added"),
                    })
                });
                self.new_category.clear();
            }
        });
        if edit.is_some() {
            self.category_edit = edit;
        }
        if let Some(p) = open_folder {
            if let Err(e) = crate::local::open(&p) {
                self.notify(false, e);
            }
        }
        if let Some(cat) = cancel_all {
            let files: Vec<&PartFile> = self
                .downloads
                .iter()
                .filter(|f| in_category(f, cat) && !f.is_complete())
                .collect();
            let t: Vec<_> = files.iter().map(|f| (f.hash, f.ecid)).collect();
            self.confirm = Some(Confirm {
                title: "Confirmation Required",
                question: "Are you sure you wish to cancel and delete all files in this category?"
                    .into(),
                names: files.iter().map(|f| f.name.clone()).collect(),
                button: "Cancel them",
                job: Box::new(move |c| {
                    c.partfile_cmd(PartFileCmd::Cancel, &t)
                        .map(|()| format!("Cancelled {} download(s)", t.len()))
                }),
            });
        }
        if let Some((cmd, cat)) = all {
            let t: Vec<_> = self
                .downloads
                .iter()
                .filter(|f| in_category(f, cat))
                .map(|f| (f.hash, f.ecid))
                .collect();
            self.worker
                .job(move |c| c.partfile_cmd(cmd, &t).map(|()| String::new()));
        }
        if let Some((index, title)) = delete {
            if self.category_shown == index {
                self.category_shown = 0;
            }
            self.worker.job(move |c| {
                c.delete_category(index)
                    .map(|()| format!("Category {title} deleted"))
            });
        }
    }

    /// The selected download's sources (aMule shows them under the file):
    /// the clients whose request file it is.
    fn sources_tab(&mut self, ui: &mut Ui, file: Option<&PartFile>) {
        use remule_ec::updates::Peer;
        let Some(f) = file else {
            ui.label("Select a download to see its sources.");
            return;
        };
        *SOURCES_OF.lock().unwrap_or_else(|e| e.into_inner()) = f.name.clone();
        // Its sources, then those asked for another file (A4AF).
        let shown: Vec<Peer> = self
            .clients
            .iter()
            .filter(|c| c.request_file == f.ecid)
            .chain(
                self.clients
                    .iter()
                    .filter(|c| c.request_file != f.ecid && f.a4af_ids.contains(&c.ecid)),
            )
            .cloned()
            .collect();
        // An A4AF row says which file the peer is asked for instead; a
        // source of this file has its parts bar.
        use crate::bars::Bar;
        let shown: Vec<(Peer, Option<String>, Bar)> = shown
            .into_iter()
            .map(|c| {
                let other = (c.request_file != f.ecid).then(|| {
                    self.downloads
                        .iter()
                        .find(|d| d.ecid == c.request_file)
                        .map_or_else(String::new, |d| d.name.clone())
                });
                let bar = if other.is_none() {
                    crate::bars::source_spans(&c, f).map(|s| (f.size, s))
                } else {
                    None
                };
                (c, other, bar)
            })
            .collect();
        if shown.is_empty() {
            ui.label(format!("No sources of {} known yet.", f.name));
            return;
        }
        let cols: Vec<Col<(Peer, Option<String>, Bar)>> = vec![
            Col {
                title: "User name",
                width: Column::initial(150.0).clip(true),
                cmp: |(a, ..), (b, ..)| by_name(&a.name, &b.name),
                show: |ui, (c, ..)| client_name_cell(ui, c, &c.name),
            },
            Col {
                title: "Client software",
                width: Column::initial(130.0).clip(true),
                cmp: |(a, ..), (b, ..)| (a.software, &a.version).cmp(&(b.software, &b.version)),
                show: |ui, (c, ..)| {
                    ui.label(c.software_text());
                },
            },
            Col {
                title: "Their file name",
                width: Column::remainder().at_least(120.0).clip(true),
                cmp: |(a, ..), (b, ..)| by_name(&a.remote_filename, &b.remote_filename),
                show: |ui, (c, other, _)| {
                    // `ColumnUserFileNameDownloadRemote`'s warning: the
                    // peer names the file otherwise, in red.
                    let ours = SOURCES_OF.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let mut t = RichText::new(&c.remote_filename);
                    if other.is_none() && names_differ(&c.remote_filename, &ours) {
                        t = t.color(if ui.visuals().dark_mode {
                            Color32::from_rgb(255, 100, 100)
                        } else {
                            Color32::from_rgb(220, 0, 0)
                        });
                    }
                    ui.label(t);
                },
            },
            Col {
                title: "Status",
                width: Column::initial(150.0),
                cmp: |(a, x, _), (b, y, _)| (x, a.download_state).cmp(&(y, b.download_state)),
                show: |ui, (c, other, _)| {
                    if let Some(other) = other {
                        ui.label(format!("A4AF: {other}"));
                    } else if let Some((text, diff)) = c.queue_rank() {
                        // The move's colour, as amulegui's: down (better)
                        // blue, up red.
                        let dark = ui.visuals().dark_mode;
                        let colour = match diff.signum() {
                            -1 if dark => Some(Color32::from_rgb(120, 170, 255)),
                            -1 => Some(Color32::from_rgb(0, 80, 200)),
                            1 if dark => Some(Color32::from_rgb(255, 100, 100)),
                            1 => Some(Color32::from_rgb(220, 0, 0)),
                            _ => None,
                        };
                        let mut t = RichText::new(text);
                        if let Some(c) = colour {
                            t = t.color(c);
                        }
                        ui.label(t);
                    } else {
                        ui.label(c.download_state_at(crate::details::now()));
                    }
                },
            },
            Col {
                title: "Speed",
                width: Column::initial(80.0),
                cmp: |(a, ..), (b, ..)| a.down_speed.total_cmp(&b.down_speed),
                show: |ui, (c, ..)| right(ui, fmt::speed((c.down_speed * 1024.0) as u64)),
            },
            Col {
                title: "Address",
                width: Column::initial(140.0),
                cmp: |(a, ..), (b, ..)| (a.ip, a.port).cmp(&(b.ip, b.port)),
                show: |ui, (c, ..)| {
                    ui.label(c.address());
                },
            },
            Col {
                title: "Country",
                width: Column::initial(60.0),
                cmp: |(a, ..), (b, ..)| a.country.cmp(&b.country),
                show: |ui, (c, ..)| {
                    ui.label(&c.country);
                },
            },
            Col {
                title: "Parts",
                width: Column::initial(150.0),
                // By how many parts it has, as amulegui sorts its
                // progress column (`GetAvailablePartCount`).
                cmp: |(a, ..), (b, ..)| a.parts_had(u64::MAX).cmp(&b.parts_had(u64::MAX)),
                show: |ui, (c, _, bar)| {
                    if let Some((size, spans)) = bar.as_ref().filter(|_| crate::bars::bars_shown())
                    {
                        let parts = size.div_ceil(crate::bars::PARTSIZE).max(1);
                        let r = crate::bars::cell(ui, *size, spans);
                        if let Some(n) = c.parts_had(parts) {
                            r.on_hover_text(format!("{n} of {parts} parts"));
                        }
                    }
                },
            },
            // `ColumnUserDownloaded`: what it sent us this session.
            Col {
                title: "Downloaded",
                width: Column::initial(85.0),
                cmp: |(a, ..), (b, ..)| a.transferred_down.cmp(&b.transferred_down),
                show: |ui, (c, other, _)| {
                    if other.is_none() && c.transferred_down > 0 {
                        right(ui, fmt::bytes(c.transferred_down));
                    }
                },
            },
            // `ColumnUserUploaded`: what we sent it this session.
            Col {
                title: "Uploaded",
                width: Column::initial(80.0),
                cmp: |(a, ..), (b, ..)| a.session_up.cmp(&b.session_up),
                show: |ui, (c, other, _)| {
                    if other.is_none() && c.session_up > 0 {
                        right(ui, fmt::bytes(c.session_up));
                    }
                },
            },
            // `ColumnUserOrigin`: where we learnt of it.
            Col {
                title: "Origin",
                width: Column::initial(100.0),
                // Every channel it was seen on (aMule-org #2497).
                cmp: |(a, ..), (b, ..)| {
                    remule_ec::updates::origins_text(a.source_origins, a.source_from).cmp(
                        &remule_ec::updates::origins_text(b.source_origins, b.source_from),
                    )
                },
                show: |ui, (c, ..)| {
                    ui.label(remule_ec::updates::origins_text(
                        c.source_origins,
                        c.source_from,
                    ));
                },
            },
            // `ColumnUserSharedFiles`: whether it lets us view its files.
            Col {
                title: "Shares file list",
                width: Column::initial(70.0),
                cmp: |(a, ..), (b, ..)| a.hides_shared.cmp(&b.hides_shared),
                show: |ui, (c, ..)| {
                    ui.label(if c.hides_shared { "No" } else { "Yes" });
                },
            },
            // `ColumnUserFileNameDownload`: the download it is asked for,
            // this one or, for an A4AF row, the other.
            Col {
                title: "Local file name",
                width: Column::initial(160.0).clip(true),
                cmp: |(_, a, _), (_, b, _)| a.cmp(b),
                show: |ui, (_, other, _)| {
                    let ours = SOURCES_OF.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    ui.label(other.clone().unwrap_or(ours));
                },
            },
            // How its current or last connection came about (aMule-org
            // #2561); last, so saved column choices keep their places.
            Col {
                title: "Connection",
                width: Column::initial(170.0).clip(true),
                cmp: |(a, ..), (b, ..)| connection_text(a).cmp(&connection_text(b)),
                show: |ui, (c, ..)| {
                    ui.label(connection_text(c));
                },
            },
        ];
        let mut swap = None;
        let mut details = None;
        let dbl = table::show(
            ui,
            "sources",
            &mut self.clients_table,
            &shown,
            |(c, ..)| u64::from(c.ecid),
            &cols,
            |ui, (c, other, _), _sel| {
                if ui.button("Details…").clicked() {
                    details = Some(crate::details::client(c));
                    ui.close_menu();
                }
                // `GenericClientListCtrl`'s "Swap to this file", for a
                // source asked for another file.
                if other.is_some() && ui.button("Swap to this file").clicked() {
                    swap = Some(c.ecid);
                    ui.close_menu();
                }
                if ui.button("Copy address").clicked() {
                    copy(ui, c.address());
                    ui.close_menu();
                }
                crate::bars::legend_menu(ui, &[crate::bars::Legend::SourceParts]);
            },
        );
        // `CGenericClientListCtrl::OnItemActivated`, and a middle click
        // (`OnMouseMiddleClick`): its details.
        let picked = dbl.or(self.clients_table.middle_clicked);
        if let Some((c, ..)) = picked.and_then(|i| shown.get(i)) {
            details = Some(crate::details::client(c));
        }
        if details.is_some() {
            self.details = details;
        }
        if let Some(ecid) = swap {
            let (hash, name) = (f.hash, f.name.clone());
            self.worker.job(move |c| {
                c.swap_client_to(ecid, hash)
                    .map(|()| format!("Source swapped to {name}"))
            });
        }
    }

    /// The selected download's comments (`CommentDialogLst`): its sources'
    /// and the Kad notes, and a Kad notes search.
    /// What the selected download's sources call it, with how many do
    /// (`CFileDetailDialog::FillSourcenameList`); a name taken for the
    /// file with Rename to this (its "Takeover").
    fn names_tab(&mut self, ui: &mut Ui, file: Option<&PartFile>) {
        let Some(f) = file else {
            ui.label("Select a download to see the names its sources give it.");
            return;
        };
        if f.source_names.is_empty() {
            ui.label("No source has named it yet.");
            return;
        }
        let total: u32 = f.source_names.iter().map(|n| n.1).sum();
        let mut rename = None;
        egui::ScrollArea::vertical()
            .id_salt("source_names")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("source_names_grid")
                    .striped(true)
                    .num_columns(3)
                    .show(ui, |ui| {
                        ui.strong("File name");
                        ui.strong("Sources");
                        ui.label("");
                        ui.end_row();
                        for (name, count) in &f.source_names {
                            let mut text = RichText::new(name);
                            if *name == f.name {
                                text = text.strong();
                            }
                            ui.label(text);
                            ui.label(format!(
                                "{count} ({:.0}%)",
                                100.0 * f64::from(*count) / f64::from(total.max(1))
                            ));
                            if *name != f.name
                                && ui
                                    .small_button("Rename to this")
                                    .on_hover_text("Edit it before renaming the download")
                                    .clicked()
                            {
                                rename = Some(name.clone());
                            }
                            ui.end_row();
                        }
                    });
            });
        if let Some(name) = rename {
            self.rename_edit = Some((f.hash, f.name.clone(), name));
        }
    }

    fn comments_tab(&mut self, ui: &mut Ui, file: Option<&PartFile>) {
        let Some(f) = file else {
            ui.label("Select a download to see its comments.");
            return;
        };
        ui.horizontal(|ui| {
            let searching = f.kad_comment_searching;
            let label = if searching {
                "Searching Kad…"
            } else {
                "Search Kad for notes"
            };
            if ui
                .add_enabled(!searching, egui::Button::new(label))
                .clicked()
            {
                let hash = f.hash;
                self.worker.job(move |c| {
                    c.search_kad_notes(hash)
                        .map(|()| "Looking for Kad notes…".to_owned())
                });
            }
        });
        if f.comments.is_empty() {
            ui.label("No comments yet.");
            return;
        }
        if let Some(text) = crate::details::rating_breakdown(&f.comments) {
            ui.label(format!("Ratings: {text}"));
        }
        egui::ScrollArea::vertical()
            .id_salt("comments")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("comments_grid")
                    .striped(true)
                    .num_columns(4)
                    .show(ui, |ui| {
                        ui.strong("User");
                        ui.strong("Rating");
                        ui.strong("Comment");
                        ui.strong("Their file name");
                        ui.end_row();
                        for c in &f.comments {
                            ui.label(&c.user);
                            ui.label(c.rating_text());
                            ui.label(&c.comment);
                            ui.label(&c.file_name);
                            ui.end_row();
                        }
                    });
            });
    }

    /// The tabs under the downloads: the upload slots, the upload queue,
    /// and every client known (aMule's `UploadListCtrl`, `QueueListCtrl`,
    /// `ClientListCtrl`).
    fn clients_panel(&mut self, ui: &mut Ui) {
        use crate::app::ClientsTab;
        use remule_ec::updates::{upload_state, Peer};
        let count = |s: u8| self.clients.iter().filter(|c| c.upload_state == s).count();
        let (up, queue, all) = (
            count(upload_state::UPLOADING),
            count(upload_state::ON_QUEUE),
            self.clients.len(),
        );
        // The download the details are of: the first selected.
        let file = selected(&self.downloads, &self.downloads_table.selected, pf_id)
            .first()
            .map(|f| (*f).clone());
        let sources = file.as_ref().map_or(0, |f| {
            self.clients
                .iter()
                .filter(|c| c.request_file == f.ecid)
                .count()
        });
        let comments = file.as_ref().map_or(0, |f| f.comments.len());
        let names = file.as_ref().map_or(0, |f| f.source_names.len());
        // Only offered by a daemon that answers it, as in aMule.
        let history = matches!(&self.conn, crate::app::Conn::Connected(i)
            if i.echoed(remule_ec::codes::EC_TAG_CAN_CLIENT_HISTORY));
        ui.horizontal(|ui| {
            let mut tabs = vec![
                (ClientsTab::Uploads, format!("Uploads ({up})")),
                (ClientsTab::Queue, format!("Queue ({queue})")),
                (ClientsTab::Clients, format!("Clients ({all})")),
                (ClientsTab::Sources, format!("Sources ({sources})")),
                (ClientsTab::Comments, format!("Comments ({comments})")),
                (ClientsTab::Names, format!("Names ({names})")),
            ];
            if history {
                tabs.push((ClientsTab::Known, "Known".to_owned()));
            }
            for (tab, label) in tabs {
                if ui
                    .selectable_label(self.clients_tab == tab, label)
                    .clicked()
                {
                    // Asked anew each time, so the totals are current.
                    if tab == ClientsTab::Known {
                        self.worker.client_history();
                    }
                    self.clients_tab = tab;
                }
            }
        });
        match self.clients_tab {
            ClientsTab::Comments => return self.comments_tab(ui, file.as_ref()),
            ClientsTab::Names => return self.names_tab(ui, file.as_ref()),
            ClientsTab::Sources => return self.sources_tab(ui, file.as_ref()),
            ClientsTab::Known if history => return self.known_tab(ui),
            ClientsTab::Known => self.clients_tab = ClientsTab::Clients,
            _ => {}
        }
        let in_tab: Vec<&Peer> = self
            .clients
            .iter()
            .filter(|c| match self.clients_tab {
                ClientsTab::Uploads => c.upload_state == upload_state::UPLOADING,
                ClientsTab::Queue => c.upload_state == upload_state::ON_QUEUE,
                _ => true,
            })
            .collect();
        let total = in_tab.len();
        let filter = self.clients_filter.clone();
        let shown: Vec<(Peer, crate::bars::Bar)> = in_tab
            .into_iter()
            .filter(|c| table::matches(&filter, &client_filter_text(c)))
            .map(|c| {
                // What it has of the file it asks for (`ColumnUserAvailable`).
                let file = self.shared.iter().find(|f| f.ecid == c.upload_file_id);
                let bar = file.and_then(|f| crate::bars::peer_spans(c, f.size));
                (c.clone(), bar)
            })
            .collect();
        let cols: Vec<Col<(Peer, crate::bars::Bar)>> = vec![
            Col {
                title: "User name",
                width: Column::initial(150.0).clip(true),
                cmp: |(a, _), (b, _)| by_name(&a.name, &b.name),
                show: |ui, (c, _)| {
                    let name = if c.is_friend {
                        format!("★ {}", c.name)
                    } else {
                        c.name.clone()
                    };
                    client_name_cell(ui, c, &name);
                },
            },
            Col {
                title: "Client software",
                width: Column::initial(130.0).clip(true),
                cmp: |(a, _), (b, _)| (a.software, &a.version).cmp(&(b.software, &b.version)),
                show: |ui, (c, _)| {
                    ui.label(c.software_text());
                },
            },
            Col {
                title: "File",
                width: Column::remainder().at_least(120.0).clip(true),
                cmp: |(a, _), (b, _)| by_name(&a.upload_file, &b.upload_file),
                show: |ui, (c, _)| {
                    ui.label(&c.upload_file);
                },
            },
            Col {
                title: "Speed",
                width: Column::initial(80.0),
                cmp: |(a, _), (b, _)| a.up_speed.cmp(&b.up_speed),
                show: |ui, (c, _)| right(ui, fmt::speed(c.up_speed)),
            },
            Col {
                title: "Transferred",
                width: Column::initial(90.0),
                cmp: |(a, _), (b, _)| a.session_up.cmp(&b.session_up),
                show: |ui, (c, _)| right(ui, fmt::bytes(c.session_up)),
            },
            Col {
                title: "Queue",
                width: Column::initial(60.0),
                cmp: |(a, _), (b, _)| a.waiting_position.cmp(&b.waiting_position),
                show: |ui, (c, _)| {
                    right(
                        ui,
                        if c.waiting_position > 0 {
                            c.waiting_position.to_string()
                        } else {
                            String::new()
                        },
                    )
                },
            },
            Col {
                title: "Status",
                width: Column::initial(80.0),
                cmp: |(a, _), (b, _)| a.upload_state.cmp(&b.upload_state),
                show: |ui, (c, _)| {
                    ui.label(c.upload_state_text());
                },
            },
            Col {
                title: "Address",
                width: Column::initial(140.0),
                cmp: |(a, _), (b, _)| (a.ip, a.port).cmp(&(b.ip, b.port)),
                show: |ui, (c, _)| {
                    ui.label(c.address());
                },
            },
            Col {
                title: "Country",
                width: Column::initial(60.0),
                cmp: |(a, _), (b, _)| a.country.cmp(&b.country),
                show: |ui, (c, _)| {
                    ui.label(&c.country);
                },
            },
            Col {
                title: "Their parts",
                width: Column::initial(150.0),
                cmp: |(a, _), (b, _)| {
                    let n = |p: &Peer| {
                        p.upload_part_status
                            .as_ref()
                            .map_or(0, |b| b.iter().map(|x| x.count_ones()).sum::<u32>())
                    };
                    n(a).cmp(&n(b))
                },
                show: |ui, (_, bar)| {
                    if let Some((size, spans)) = bar.as_ref().filter(|_| crate::bars::bars_shown())
                    {
                        crate::bars::cell(ui, *size, spans);
                    }
                },
            },
            // `COLUMN_CLIENTS_DOWN_SPEED`: what it sends us now.
            Col {
                title: "Download speed",
                width: Column::initial(90.0),
                cmp: |(a, _), (b, _)| a.down_speed.total_cmp(&b.down_speed),
                show: |ui, (c, _)| {
                    if c.down_speed > 0.001 {
                        right(ui, fmt::speed((c.down_speed * 1024.0) as u64));
                    }
                },
            },
            // `COLUMN_CLIENTS_SESSION_DOWN`: what it sent us this session.
            Col {
                title: "Downloaded",
                width: Column::initial(85.0),
                cmp: |(a, _), (b, _)| a.transferred_down.cmp(&b.transferred_down),
                show: |ui, (c, _)| right(ui, fmt::bytes(c.transferred_down)),
            },
            // `COLUMN_CLIENTS_TOTAL_UP`: what we sent it, all sessions.
            Col {
                title: "Total uploaded",
                width: Column::initial(95.0),
                cmp: |(a, _), (b, _)| a.uploaded_total.cmp(&b.uploaded_total),
                show: |ui, (c, _)| right(ui, fmt::bytes(c.uploaded_total)),
            },
            // `COLUMN_CLIENTS_TOTAL_DOWN`: what it sent us, all sessions.
            Col {
                title: "Total downloaded",
                width: Column::initial(105.0),
                cmp: |(a, _), (b, _)| a.downloaded_total.cmp(&b.downloaded_total),
                show: |ui, (c, _)| right(ui, fmt::bytes(c.downloaded_total)),
            },
            // `COLUMN_CLIENTS_RATIO`: the DL/UP modifier its credits earn.
            Col {
                title: "DL/UP modifier",
                width: Column::initial(90.0),
                cmp: |(a, _), (b, _)| {
                    a.score_ratio
                        .partial_cmp(&b.score_ratio)
                        .unwrap_or(std::cmp::Ordering::Equal)
                },
                show: |ui, (c, _)| {
                    if let Some(r) = c.score_ratio {
                        right(ui, format!("{r:.2}"));
                    }
                },
            },
            // `COLUMN_CLIENTS_ORIGIN`: where we learnt of it.
            Col {
                title: "Origin",
                width: Column::initial(100.0),
                cmp: |(a, _), (b, _)| {
                    remule_ec::updates::origins_text(a.source_origins, a.source_from).cmp(
                        &remule_ec::updates::origins_text(b.source_origins, b.source_from),
                    )
                },
                show: |ui, (c, _)| {
                    ui.label(remule_ec::updates::origins_text(
                        c.source_origins,
                        c.source_from,
                    ));
                },
            },
            // How its connection came about (aMule-org #2561); last, so
            // saved column choices keep their places.
            Col {
                title: "Connection",
                width: Column::initial(170.0).clip(true),
                cmp: |(a, _), (b, _)| connection_text(a).cmp(&connection_text(b)),
                show: |ui, (c, _)| {
                    ui.label(connection_text(c));
                },
            },
        ];
        let mut browse = None;
        let mut befriend = None;
        let mut ban = None;
        let can_ban = self.can_ban_clients();
        let mut details = None;
        let mut write = None;
        let chat = self.chat_enabled;
        ui.horizontal(|ui| {
            table::filter_box(
                ui,
                "clients_filter",
                &mut self.clients_filter,
                shown.len(),
                total,
            );
        });
        let dbl = table::show(
            ui,
            "clients",
            &mut self.clients_table,
            &shown,
            |(c, _)| u64::from(c.ecid),
            &cols,
            |ui, (c, _), _sel| {
                if ui.button("Details…").clicked() {
                    details = Some(crate::details::client(c));
                    ui.close_menu();
                }
                crate::bars::legend_menu(ui, &[crate::bars::Legend::PeerParts]);
                // Greyed for a peer that hides its files, as aMule greys
                // `MP_SHOWLIST`.
                if ui
                    .add_enabled(!c.hides_shared, egui::Button::new("View files"))
                    .on_disabled_hover_text("This client does not share its file list")
                    .clicked()
                {
                    browse = Some(c.ecid);
                    ui.close_menu();
                }
                if chat && ui.button("Send message").clicked() {
                    write = Some((
                        remule_ec::chat::ChatTarget::new(Some(c.hash), c.ip, c.port),
                        c.name.clone(),
                    ));
                    ui.close_menu();
                }
                if !c.is_friend && ui.button("Add to friends").clicked() {
                    befriend = Some(c.ecid);
                    ui.close_menu();
                }
                // Banning for uploads, where the daemon takes it.
                if can_ban {
                    let banned = c.upload_state == upload_state::BANNED;
                    if ui.button(if banned { "Unban" } else { "Ban" }).clicked() {
                        ban = Some((c.ecid, !banned, c.name.clone()));
                        ui.close_menu();
                    }
                }
                if ui.button("Copy address").clicked() {
                    copy(ui, c.address());
                    ui.close_menu();
                }
            },
        );
        // `CGenericClientListCtrl::OnItemActivated`, and a middle click
        // (`OnMouseMiddleClick`): its details.
        let picked = dbl.or(self.clients_table.middle_clicked);
        if let Some((c, _)) = picked.and_then(|i| shown.get(i)) {
            details = Some(crate::details::client(c));
        }
        if let Some(ecid) = browse {
            self.worker.job(move |c| {
                c.client_browse(ecid)
                    .map(|_| "Asked for the client's files: they come as a search".to_owned())
            });
        }
        if let Some(ecid) = befriend {
            self.worker.job(move |c| {
                c.friend_add_client(ecid)
                    .map(|()| "Added to friends".to_owned())
            });
        }
        if let Some((ecid, on, name)) = ban {
            self.worker.job(move |c| {
                c.ban_client(ecid, on).map(|()| {
                    if on {
                        format!("{name} banned for uploads")
                    } else {
                        format!("{name} unbanned")
                    }
                })
            });
        }
        if details.is_some() {
            self.details = details;
        }
        if let Some((to, name)) = write {
            self.write_to(to, &name);
        }
    }

    /// The credit store's peers: totals, ratio, when seen, whether online.
    fn known_tab(&mut self, ui: &mut Ui) {
        use remule_ec::model::KnownClient;
        ui.horizontal(|ui| {
            ui.label(format!("{} known clients", self.known_clients.len()));
            if ui.button("⟳ Refresh").clicked() {
                self.worker.client_history();
            }
        });
        let online: std::collections::HashSet<model::Hash> =
            self.clients.iter().map(|c| c.hash).collect();
        let shown: Vec<(KnownClient, bool)> = self
            .known_clients
            .iter()
            .map(|k| (k.clone(), online.contains(&k.hash)))
            .collect();
        let cols: Vec<Col<(KnownClient, bool)>> = vec![
            Col {
                title: "User name",
                width: Column::initial(150.0).clip(true),
                cmp: |a, b| by_name(&a.0.name, &b.0.name),
                show: |ui, (k, on)| {
                    let name = if k.name.is_empty() {
                        model::hash_hex(&k.hash)
                    } else {
                        k.name.clone()
                    };
                    let text = if *on { format!("● {name}") } else { name };
                    ui.label(text)
                        .on_hover_text(if *on { "Connected now" } else { "" });
                },
            },
            Col {
                title: "Client software",
                width: Column::initial(130.0).clip(true),
                cmp: |a, b| a.0.software_text().cmp(&b.0.software_text()),
                show: |ui, (k, _)| {
                    ui.label(k.software_text());
                },
            },
            Col {
                title: "Uploaded",
                width: Column::initial(90.0),
                cmp: |a, b| a.0.uploaded.cmp(&b.0.uploaded),
                show: |ui, (k, _)| right(ui, fmt::bytes(k.uploaded)),
            },
            Col {
                title: "Downloaded",
                width: Column::initial(90.0),
                cmp: |a, b| a.0.downloaded.cmp(&b.0.downloaded),
                show: |ui, (k, _)| right(ui, fmt::bytes(k.downloaded)),
            },
            Col {
                title: "Ratio",
                width: Column::initial(60.0),
                cmp: |a, b| {
                    a.0.ratio
                        .partial_cmp(&b.0.ratio)
                        .unwrap_or(std::cmp::Ordering::Equal)
                },
                show: |ui, (k, _)| right(ui, k.ratio.map_or(String::new(), |r| format!("{r:.1}"))),
            },
            Col {
                title: "Sessions",
                width: Column::initial(60.0),
                cmp: |a, b| a.0.sessions.cmp(&b.0.sessions),
                show: |ui, (k, _)| {
                    right(
                        ui,
                        if k.first_seen.is_some() {
                            k.sessions.to_string()
                        } else {
                            String::new()
                        },
                    )
                },
            },
            Col {
                title: "Last seen",
                width: Column::initial(100.0),
                cmp: |a, b| a.0.last_seen.cmp(&b.0.last_seen),
                show: |ui, (k, _)| {
                    ui.label(crate::details::ago(k.last_seen, crate::details::now()));
                },
            },
            Col {
                title: "Address",
                width: Column::remainder().at_least(120.0),
                cmp: |a, b| (a.0.ip, a.0.port).cmp(&(b.0.ip, b.0.port)),
                show: |ui, (k, _)| {
                    ui.label(k.address());
                },
            },
            // `COLUMN_HISTORY_FIRST_SEEN`: blank for an older record.
            Col {
                title: "First seen",
                width: Column::initial(100.0),
                cmp: |a, b| a.0.first_seen.cmp(&b.0.first_seen),
                show: |ui, (k, _)| {
                    if let Some(t) = k.first_seen.filter(|&t| t > 0) {
                        ui.label(crate::details::ago(t, crate::details::now()));
                    }
                },
            },
        ];
        let mut copy_hash = None;
        let mut write = None;
        let mut details = None;
        let dbl = table::show(
            ui,
            "known",
            &mut self.known_table,
            &shown,
            |(k, _)| u64::from_le_bytes(k.hash[..8].try_into().expect("8 bytes")),
            &cols,
            |ui, (k, _), _sel| {
                if ui.button("Details…").clicked() {
                    details = Some(crate::details::known(k, crate::details::now()));
                    ui.close_menu();
                }
                if self.chat_enabled && ui.button("Send message").clicked() {
                    write = Some((
                        remule_ec::chat::ChatTarget::new(Some(k.hash), k.ip, k.port),
                        k.name.clone(),
                    ));
                    ui.close_menu();
                }
                if ui.button("Copy user hash").clicked() {
                    copy_hash = Some(model::hash_hex(&k.hash));
                    ui.close_menu();
                }
                if !k.address().is_empty() && ui.button("Copy address").clicked() {
                    copy(ui, k.address());
                    ui.close_menu();
                }
            },
        );
        // `CClientRowListCtrl::OnItemActivated`: its details.
        if let Some((k, _)) = dbl.and_then(|i| shown.get(i)) {
            details = Some(crate::details::known(k, crate::details::now()));
        }
        if details.is_some() {
            self.details = details;
        }
        if let Some(h) = copy_hash {
            copy(ui, h);
        }
        if let Some((to, name)) = write {
            self.write_to(to, &name);
        }
    }

    /// "Send message": the peer's conversation opened on the Messages page.
    pub fn write_to(&mut self, to: remule_ec::chat::ChatTarget, name: &str) {
        self.chat.open_with(to, name);
        self.show_page(crate::worker::Page::Messages);
    }

    fn partfile_buttons(&mut self, ui: &mut Ui, sel: &[(model::Hash, u32, String)]) {
        let targets: Vec<(model::Hash, u32)> = sel.iter().map(|(h, id, _)| (*h, *id)).collect();
        for (label, cmd) in [
            ("⏸ Pause", PartFileCmd::Pause),
            ("▶ Resume", PartFileCmd::Resume),
            ("⏹ Stop", PartFileCmd::Stop),
        ] {
            if ui.button(label).clicked() {
                let t = targets.clone();
                self.worker
                    .job(move |c| c.partfile_cmd(cmd, &t).map(|()| String::new()));
            }
        }
        if ui.button("✖ Cancel").clicked() {
            self.confirm_cancel = Some(sel.to_vec());
        }
        egui::ComboBox::from_id_salt("prio")
            .selected_text("Priority")
            .show_ui(ui, |ui| {
                for (label, p) in [
                    ("Low", model::PR_LOW),
                    ("Normal", model::PR_NORMAL),
                    ("High", model::PR_HIGH),
                    ("Auto", model::PR_AUTO),
                ] {
                    if ui.selectable_label(false, label).clicked() {
                        let t = targets.clone();
                        self.worker
                            .job(move |c| c.set_download_priority(&t, p).map(|()| String::new()));
                    }
                }
            });
    }

    /// `CAboutDialog`: this program's version and the daemon's, the
    /// credits, and the daemon's check for a newer release.
    pub fn about_window(&mut self, ctx: &egui::Context) {
        if !self.about {
            return;
        }
        let mut open = true;
        let mut check = false;
        let daemon = match &self.conn {
            crate::app::Conn::Connected(i) => Some(i.version.clone()),
            _ => None,
        };
        let outcome = self.stats.as_ref().and_then(|s| s.version_check.clone());
        egui::Window::new("About remule-gui")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.heading(format!("remule-gui {}", env!("CARGO_PKG_VERSION")));
                ui.label("A remote control for aMule and remuled, after aMule's own (amulegui).");
                ui.add_space(6.0);
                match &daemon {
                    Some(v) => {
                        ui.label(format!("Connected to aMule {v}"));
                        // amuleDlg's "The core and aMuleGUI are the same
                        // (different) versions.", for remuled, built with us.
                        if let Some(same) = same_version(v, env!("CARGO_PKG_VERSION")) {
                            ui.label(if same {
                                "The daemon and remule-gui are the same version."
                            } else {
                                "The daemon and remule-gui are different versions."
                            });
                        }
                    }
                    None => {
                        ui.label(RichText::new("Not connected to a daemon").weak());
                    }
                };
                ui.add_space(6.0);
                ui.label(
                    "'All-Platform' p2p client based on eMule. Part of aMule is based on                      Kademlia: Peer-to-peer routing based on the XOR metric,                      Copyright (c) 2002-2011 Petar Maymounkov.",
                );
                ui.label("Released under the GNU General Public License, version 2 or later.");
                ui.horizontal(|ui| {
                    if ui
                        .button("Licenses")
                        .on_hover_text("The full license text")
                        .clicked()
                    {
                        self.licenses = true;
                    }
                    ui.hyperlink_to("aMule's website", "https://amule-org.github.io");
                });
                ui.separator();
                ui.horizontal(|ui| {
                    check = ui
                        .add_enabled(daemon.is_some(), egui::Button::new("Check for updates"))
                        .on_hover_text("The daemon asks for the newest aMule release")
                        .clicked();
                    let text = match &outcome {
                        None => "Click to check for a newer version.".to_owned(),
                        Some(v) if v.outdated => {
                            format!("A new version ({}) is available.", v.latest)
                        }
                        Some(_) => "You are running the latest version.".to_owned(),
                    };
                    ui.label(text);
                });
                if outcome.as_ref().is_some_and(|v| v.outdated) {
                    ui.hyperlink_to(
                        "The latest release",
                        "https://github.com/amule-org/amule/releases/latest",
                    );
                }
            });
        if check {
            self.worker.job(|c| {
                c.version_check()
                    .map(|()| "Checking for updates...".to_owned())
            });
        }
        if !open {
            self.about = false;
        }
    }

    /// `CLicensesDialog` (aMule-org #3037): the license text, as written
    /// (its Markdown marks kept), from the top, not to be edited.
    pub fn licenses_window(&mut self, ctx: &egui::Context) {
        if !self.licenses {
            return;
        }
        let mut open = true;
        egui::Window::new("Licenses")
            .open(&mut open)
            .default_size([640.0, 480.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let mut text = LICENSE_TEXT;
                    ui.add(
                        egui::TextEdit::multiline(&mut text)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                });
            });
        if !open || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.licenses = false;
        }
    }

    /// `CKadLookupView`: the lookup diagnostics, refreshed on request.
    pub fn kad_lookups_window(&mut self, ctx: &egui::Context) {
        let Some(text) = &self.kad_lookups else {
            return;
        };
        let mut open = true;
        let mut refresh = false;
        egui::Window::new("Kad lookup diagnostics")
            .open(&mut open)
            .default_size([720.0, 420.0])
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    refresh = ui.button("⟳ Refresh").clicked();
                    if ui.button("Copy").clicked() {
                        copy(ui, text.clone());
                    }
                });
                egui::ScrollArea::both().show(ui, |ui| {
                    ui.add(egui::Label::new(RichText::new(text).monospace()).extend());
                });
            });
        if refresh {
            self.worker.kad_lookups();
        }
        if !open {
            self.kad_lookups = None;
        }
    }

    /// The path mappings (amulegui's Preferences, "Path mappings"): each a
    /// daemon folder and where it is reached here; kept once saved, a
    /// remote prefix's trailing separators trimmed, an empty row dropped.
    pub fn path_mappings_window(&mut self, ctx: &egui::Context) {
        let Some(edit) = self.path_mappings_edit.as_mut() else {
            return;
        };
        let (mut open, mut save, mut close) = (true, false, false);
        egui::Window::new("Path mappings")
            .open(&mut open)
            .resizable(true)
            .show(ctx, |ui| {
                ui.label(
                    "With the daemon on another machine, its folders as this machine reaches \
                     them (a mounted share): files are then opened and shown from here.",
                );
                let mut remove = None;
                egui::Grid::new("path_mappings")
                    .num_columns(3)
                    .show(ui, |ui| {
                        ui.strong("Daemon folder");
                        ui.strong("Here");
                        ui.end_row();
                        for (i, m) in edit.iter_mut().enumerate() {
                            ui.add(
                                egui::TextEdit::singleline(&mut m.remote)
                                    .hint_text("/srv/amule/Incoming"),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut m.local)
                                    .hint_text("/mnt/amule/Incoming"),
                            );
                            if ui.button("Remove").clicked() {
                                remove = Some(i);
                            }
                            ui.end_row();
                        }
                    });
                if let Some(i) = remove {
                    edit.remove(i);
                }
                ui.horizontal(|ui| {
                    if ui.button("Add").clicked() {
                        edit.push(crate::local::PathMapping {
                            remote: String::new(),
                            local: String::new(),
                        });
                    }
                    if ui.button("Save").clicked() {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if save {
            if let Some(edit) = self.path_mappings_edit.take() {
                self.settings.path_mappings = crate::local::kept_mappings(edit);
            }
        } else if close || !open {
            self.path_mappings_edit = None;
        }
    }

    /// `KadDlg`'s contact distribution: how the routing table's contacts
    /// spread over the ID space (by the twelve most significant ID bits,
    /// here in 64 groups), the verified ones darker, our own ID marked.
    pub fn kad_distribution_window(&mut self, ctx: &egui::Context) {
        let Some(dist) = &self.kad_distribution else {
            return;
        };
        let mut open = true;
        let mut refresh = false;
        egui::Window::new("Kad contact distribution")
            .open(&mut open)
            .default_size([640.0, 360.0])
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    refresh = ui.button("⟳ Refresh").clicked();
                    if let Some(d) = dist {
                        ui.label(format!(
                            "{} contacts, {} verified, {} subnets",
                            d.total(),
                            d.verified(),
                            d.subnets
                        ));
                    }
                });
                let Some(d) = dist else {
                    ui.label("Loading… (a daemon that does not tell it shows nothing)");
                    return;
                };
                const GROUPS: usize = 64;
                let width = 4096.0 / GROUPS as f64;
                let groups = d.grouped(GROUPS);
                let bar = |i: usize, n: u64| {
                    Bar::new((i as f64 + 0.5) * width, n as f64).width(width * 0.9)
                };
                let verified = BarChart::new(
                    groups
                        .iter()
                        .enumerate()
                        .map(|(i, g)| bar(i, g.1))
                        .collect(),
                )
                .name("Verified")
                .color(Color32::from_rgb(13, 59, 102));
                let others = BarChart::new(
                    groups
                        .iter()
                        .enumerate()
                        .map(|(i, g)| bar(i, g.0 - g.1))
                        .collect(),
                )
                .name("Not verified")
                .color(Color32::from_rgb(166, 212, 238))
                .stack_on(&[&verified]);
                Plot::new("kad_distribution")
                    .legend(Legend::default())
                    .allow_drag(false)
                    .allow_zoom(false)
                    .allow_scroll(false)
                    .include_x(0.0)
                    .include_x(4096.0)
                    .include_y(0.0)
                    .x_axis_label("Kad ID (most significant 12 bits)")
                    .show(ui, |p| {
                        p.bar_chart(verified);
                        p.bar_chart(others);
                        if let Some(id) = d.local_id {
                            p.vline(VLine::new(f64::from(id >> 20)).name("Our ID"));
                        }
                    });
            });
        if refresh {
            self.worker.kad_distribution();
        }
        if !open {
            self.kad_distribution = None;
        }
    }

    /// The Kad buddy counters (`MakeKadBuddyTag`), by section.
    pub fn kad_buddy_window(&mut self, ctx: &egui::Context) {
        let Some(counters) = &self.kad_buddy else {
            return;
        };
        let mut open = true;
        let mut refresh = false;
        egui::Window::new("Kad buddy diagnostics")
            .open(&mut open)
            .default_size([420.0, 520.0])
            .resizable(true)
            .show(ctx, |ui| {
                refresh = ui.button("⟳ Refresh").clicked();
                let Some(counters) = counters else {
                    ui.label("Loading… (a daemon that does not tell them shows nothing)");
                    return;
                };
                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::Grid::new("kad_buddy_grid")
                        .num_columns(2)
                        .striped(true)
                        .show(ui, |ui| {
                            let mut section = "";
                            for &(sec, label, unit, v) in counters {
                                if sec != section {
                                    section = sec;
                                    ui.strong(sec);
                                    ui.end_row();
                                }
                                ui.label(label);
                                ui.label(match unit {
                                    model::BuddyUnit::Count => v.to_string(),
                                    model::BuddyUnit::Seconds => fmt::duration(v),
                                    model::BuddyUnit::Bytes => fmt::bytes(v),
                                });
                                ui.end_row();
                            }
                        });
                });
            });
        if refresh {
            self.worker.kad_buddy();
        }
        if !open {
            self.kad_buddy = None;
        }
    }

    /// aMule asks before cancelling: the partial data is deleted.
    pub fn cancel_dialog(&mut self, ctx: &egui::Context) {
        let Some(files) = &self.confirm_cancel else {
            return;
        };
        let mut close = false;
        egui::Window::new("Cancel downloads?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "Cancel {} download(s) and delete what was downloaded so far?",
                    files.len()
                ));
                for (_, _, name) in files.iter().take(8) {
                    ui.label(RichText::new(name).weak());
                }
                if files.len() > 8 {
                    ui.label(RichText::new(format!("… and {} more", files.len() - 8)).weak());
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(
                            RichText::new("Cancel downloads").color(Color32::from_rgb(220, 80, 80)),
                        )
                        .clicked()
                    {
                        let t: Vec<_> = files.iter().map(|(h, id, _)| (*h, *id)).collect();
                        self.worker.job(move |c| {
                            c.partfile_cmd(PartFileCmd::Cancel, &t)
                                .map(|()| String::new())
                        });
                        close = true;
                    }
                    if ui.button("Keep them").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.confirm_cancel = None;
        }
    }

    /// Asked before what `confirm` holds is done.
    pub fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(c) = &self.confirm else {
            return;
        };
        let (mut close, mut go) = (false, false);
        egui::Window::new(c.title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(&c.question);
                for name in c.names.iter().take(8) {
                    ui.label(RichText::new(name).weak());
                }
                if c.names.len() > 8 {
                    ui.label(RichText::new(format!("… and {} more", c.names.len() - 8)).weak());
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new(c.button).color(Color32::from_rgb(220, 80, 80)))
                        .clicked()
                    {
                        go = true;
                    }
                    if ui.button("Keep them").clicked() {
                        close = true;
                    }
                });
            });
        if go {
            if let Some(c) = self.confirm.take() {
                self.worker.job(c.job);
            }
        } else if close {
            self.confirm = None;
        }
    }

    /// "Clear the saved search history? This cannot be undone."
    pub fn clear_history_dialog(&mut self, ctx: &egui::Context) {
        if !self.confirm_clear_history {
            return;
        }
        let (mut go, mut close) = (false, false);
        egui::Window::new("Clear Search History")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("Clear the saved search history? This cannot be undone.");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    go = ui.button("Clear").clicked();
                    close = ui.button("Keep it").clicked();
                });
            });
        if go {
            self.settings.search_history.clear();
        }
        if go || close {
            self.confirm_clear_history = false;
        }
    }

    /// A file on this machine opened, a program only once the user says so
    /// (aMule-org #2992).
    pub fn open_local(&mut self, p: std::path::PathBuf) {
        if crate::local::is_program(&p) {
            self.confirm_open = Some(p);
            self.confirm_open_focus = true;
        } else if let Err(e) = crate::local::open_with_player(&self.settings.video_player, &p) {
            self.notify(false, e);
        }
    }

    /// Asked before opening a program: it may run code on this machine.
    pub fn open_program_dialog(&mut self, ctx: &egui::Context) {
        let Some(path) = self.confirm_open.clone() else {
            return;
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut close = false;
        let mut open = false;
        egui::Window::new("Open executable file?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "The file '{name}' is a program. Opening it may execute code on this \
                     computer. Do you want to open it?"
                ));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    // "No" first and focused: the default.
                    let no = ui.button("No");
                    if self.confirm_open_focus {
                        no.request_focus();
                        self.confirm_open_focus = false;
                    }
                    close = no.clicked();
                    open = ui.button("Yes").clicked();
                });
            });
        if open {
            if let Err(e) = crate::local::open_with_player(&self.settings.video_player, &path) {
                self.notify(false, e);
            }
        }
        if open || close {
            self.confirm_open = None;
        }
    }

    /// Asked before deleting shared files from disk: it cannot be undone.
    pub fn delete_dialog(&mut self, ctx: &egui::Context) {
        let Some(files) = &self.confirm_delete else {
            return;
        };
        let mut close = false;
        egui::Window::new("Delete from disk?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "Delete {} file(s) from the daemon's disk? This cannot be undone.",
                    files.len()
                ));
                for f in files.iter().take(8) {
                    ui.label(RichText::new(&f.name).weak());
                }
                if files.len() > 8 {
                    ui.label(RichText::new(format!("… and {} more", files.len() - 8)).weak());
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new("Delete").color(Color32::from_rgb(220, 80, 80)))
                        .clicked()
                    {
                        let files = files.clone();
                        self.worker.job(move |c| {
                            for f in &files {
                                c.delete_from_disk(f)?;
                            }
                            Ok(format!("Deleted {} file(s)", files.len()))
                        });
                        self.worker.refresh_shared();
                        close = true;
                    }
                    if ui.button("Keep them").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.confirm_delete = None;
        }
    }

    // --------------------------------------------------------- Shared ---

    pub fn shared_page(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui
                .button("⟳ Reload")
                .on_hover_text("Rescan the shared folders on the daemon")
                .clicked()
            {
                self.worker.job(|c| {
                    c.shared_reload()
                        .map(|()| "Reloading shared files".to_owned())
                });
                self.worker.refresh_shared();
            }
            ui.separator();
            let shown = self
                .shared
                .iter()
                .filter(|f| table::matches(&self.shared_filter, &f.name))
                .count();
            table::filter_box(
                ui,
                "shared_filter",
                &mut self.shared_filter,
                shown,
                self.shared.len(),
            );
            // What the files shown come to, their uploads summed on hover.
            let filter = &self.shared_filter;
            let shown: Vec<&SharedFile> = self
                .shared
                .iter()
                .filter(|f| table::matches(filter, &f.name))
                .collect();
            let (line, more) = shared_totals(&shown);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(line).on_hover_text(more);
            });
        });
        ui.separator();
        let cols = shared_cols();
        let mut copy_links = None;
        let mut prio = None;
        let mut comment = None;
        let mut rename: Option<(model::Hash, String)> = None;
        let mut verify: Vec<model::Hash> = Vec::new();
        let mut media: Option<Vec<model::Hash>> = None;
        let mut delete: Option<Vec<model::SharedFile>> = None;
        let mut details = None;
        let mut open_local: Option<std::path::PathBuf> = None;
        let mut export: Option<Vec<String>> = None;
        let mut add_collection: Option<std::path::PathBuf> = None;
        let nick = self.nick.clone();
        let mut stats_page: Option<String> = None;
        let stats_site = (
            self.settings.stats_site_name.clone(),
            self.settings.stats_site_url.clone(),
        );
        let here = crate::local::daemon_is_here(&self.settings.host);
        // Where the daemon's folders are from here (`LocalDirectory`).
        let maps = self.settings.path_mappings.clone();
        let dir = |remote: &str| crate::local::local_dir(here, &maps, remote);
        let can_delete = self.can_delete_complete();
        let shared_shown: Vec<SharedFile> = self
            .shared
            .iter()
            .filter(|f| table::matches(&self.shared_filter, &f.name))
            .cloned()
            .collect();
        let shared = &shared_shown;
        let conn = self
            .stats
            .as_ref()
            .map(|s| s.conn.clone())
            .unwrap_or_default();
        let reachable = crate::links::reachable(&conn);
        let identity = &self.identity;
        // The selected files' links of one kind, a line each.
        let source_links = |kind, sel: &std::collections::BTreeSet<u64>| {
            shared
                .iter()
                .filter(|f| sel.contains(&sf_id(f)))
                .map(|f| crate::links::link(&f.ed2k_link, &f.aich, kind, identity, &conn))
                .collect::<Vec<_>>()
                .join("\n")
        };
        // The files above, the selected one's comments below.
        let list_height = (ui.available_height() * 0.7).max(160.0);
        let dbl = ui.allocate_ui(egui::vec2(ui.available_width(), list_height), |ui| {
            table::show(
                ui,
                "shared",
                &mut self.shared_table,
                shared,
                sf_id,
                &cols,
                |ui, f, sel| {
                    if ui.button("Details…").clicked() {
                        details = Some(crate::details::shared(f));
                        ui.close_menu();
                    }
                    // The file, or its folder, opened by the desktop: with
                    // a daemon on this machine, and the file there.
                    let local = dir(&f.path);
                    let file = local
                        .as_ref()
                        .map(|d| std::path::Path::new(d).join(&f.name))
                        .filter(|p| p.exists());
                    for (label, target) in [
                        ("Open", file.clone()),
                        ("Open folder", file.as_ref().and(local.as_ref()).map(std::path::PathBuf::from)),
                    ] {
                        if ui
                            .add_enabled(target.is_some(), egui::Button::new(label))
                            .on_disabled_hover_text("Only with a daemon on this machine")
                            .clicked()
                        {
                            open_local = target;
                            ui.close_menu();
                        }
                    }
                    if let Some(u) = stats_site_item(ui, &stats_site, Some(f.hash)) {
                        stats_page = Some(u);
                    }
                    crate::bars::legend_menu(
                        ui,
                        &[crate::bars::Legend::SharedAvailability, crate::bars::Legend::SharedHashing],
                    );
                    // `MP_ADDCOLLECTION`: a shared collection's files
                    // downloaded, read where the daemon keeps it (so only
                    // with a daemon on this machine).
                    if crate::collection::is_collection_name(&f.name) {
                        let at = std::path::Path::new(&dir(&f.path).unwrap_or_default()).join(&f.name);
                        let readable = !f.path.is_empty() && dir(&f.path).is_some() && at.exists();
                        if ui
                            .add_enabled(readable, egui::Button::new("Add files in collection to transfer list"))
                            .on_disabled_hover_text("Only with a daemon on this machine")
                            .clicked()
                        {
                            add_collection = Some(at);
                            ui.close_menu();
                        }
                    }
                    if ui.button("Export selected files to an emulecollection…").clicked() {
                        let links: Vec<String> = shared
                            .iter()
                            .filter(|x| sel.contains(&sf_id(x)))
                            .map(|x| crate::links::plain(&x.ed2k_link).to_owned())
                            .collect();
                        export = Some(links);
                        ui.close_menu();
                    }
                    if ui.button("Copy feedback to clipboard").clicked() {
                        let parts: Vec<String> = shared
                            .iter()
                            .filter(|x| sel.contains(&sf_id(x)))
                            .map(|x| known_feedback(&x.name, x.size, UploadFigures::of(x)))
                            .collect();
                        copy_links = Some(feedback(&nick, &parts));
                        ui.close_menu();
                    }
                    if ui.button("Comment and rate…").clicked() {
                        comment = Some((f.hash, f.name.clone(), f.comment.clone(), f.rating));
                        ui.close_menu();
                    }
                    if ui
                        .add_enabled(sel.len() == 1, egui::Button::new("Rename…"))
                        .clicked()
                    {
                        rename = Some((f.hash, f.name.clone()));
                        ui.close_menu();
                    }
                    if ui
                        .button("Verify local data")
                        .on_hover_text(
                            "Check the files against their hashes; the outcome is logged",
                        )
                        .clicked()
                    {
                        verify = shared
                            .iter()
                            .filter(|f| sel.contains(&sf_id(f)))
                            .map(|f| f.hash)
                            .collect();
                        ui.close_menu();
                    }
                    if ui
                        .button("Refresh media metadata")
                        .on_hover_text("Probe the audio and video files again for their length, codec and tags")
                        .clicked()
                    {
                        media = Some(
                            shared
                                .iter()
                                .filter(|f| sel.contains(&sf_id(f)))
                                .map(|f| f.hash)
                                .collect(),
                        );
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui
                        .add_enabled(can_delete, egui::Button::new("Delete from disk…"))
                        .on_disabled_hover_text("The daemon does not delete files")
                        .clicked()
                    {
                        delete = Some(
                            shared
                                .iter()
                                .filter(|f| sel.contains(&sf_id(f)))
                                .cloned()
                                .collect(),
                        );
                        ui.close_menu();
                    }
                    if ui.button("Copy ed2k link").clicked() {
                        copy_links = Some(
                            shared
                                .iter()
                                .filter(|f| sel.contains(&sf_id(f)))
                                .map(|f| crate::links::plain(&f.ed2k_link).to_owned())
                                .collect::<Vec<_>>()
                                .join("\n"),
                        );
                        ui.close_menu();
                    }
                    // `MP_GETSOURCEED2KLINK`: with us as a source, which
                    // needs others able to reach us.
                    if ui
                        .add_enabled(reachable, egui::Button::new("Copy ed2k link (source)"))
                        .on_disabled_hover_text("You need a HighID to create a valid source link")
                        .clicked()
                    {
                        copy_links = Some(source_links(crate::links::Kind::SOURCE, sel));
                        ui.close_menu();
                    }
                    // `MP_GETCRYPTSOURCEDED2KLINK`: with our obfuscation
                    // settings and user hash too.
                    if ui
                        .add_enabled(
                            reachable,
                            egui::Button::new("Copy ed2k link (source, with crypt options)"),
                        )
                        .on_disabled_hover_text("You need a HighID to create a valid source link")
                        .clicked()
                    {
                        copy_links = Some(source_links(crate::links::Kind::SOURCE_CRYPT, sel));
                        ui.close_menu();
                    }
                    // `MP_GETHOSTNAMESOURCEED2KLINK`: by our host name,
                    // when one is set (the source left off while others
                    // cannot reach us, as aMule leaves it off).
                    let named = !identity.hostname.is_empty();
                    if ui
                        .add_enabled(named, egui::Button::new("Copy ed2k link (host name)"))
                        .on_disabled_hover_text("No host name is set in the daemon's preferences")
                        .clicked()
                    {
                        copy_links = Some(source_links(crate::links::Kind::HOSTNAME, sel));
                        ui.close_menu();
                    }
                    // `MP_GETHOSTNAMECRYPTSOURCEED2KLINK`
                    if ui
                        .add_enabled(
                            named,
                            egui::Button::new("Copy ed2k link (host name, with crypt options)"),
                        )
                        .on_disabled_hover_text("No host name is set in the daemon's preferences")
                        .clicked()
                    {
                        copy_links = Some(source_links(crate::links::Kind::HOSTNAME_CRYPT, sel));
                        ui.close_menu();
                    }
                    // `MP_GETAICHED2KLINK`: with the file's AICH root,
                    // once it has a complete AICH hash set.
                    if ui
                        .add_enabled(!f.aich.is_empty(), egui::Button::new("Copy ed2k link (AICH info)"))
                        .on_disabled_hover_text("The file has no complete AICH hash set")
                        .clicked()
                    {
                        copy_links = Some(source_links(crate::links::Kind::AICH, sel));
                        ui.close_menu();
                    }
                    // `MP_GETAICHED2KLINKSRC`: both, on the same gate (the
                    // source left off while others cannot reach us).
                    if ui
                        .add_enabled(
                            !f.aich.is_empty(),
                            egui::Button::new("Copy ed2k link (AICH info and source)"),
                        )
                        .on_disabled_hover_text("The file has no complete AICH hash set")
                        .clicked()
                    {
                        copy_links = Some(source_links(crate::links::Kind::AICH_SOURCE, sel));
                        ui.close_menu();
                    }
                    if ui.button("Copy magnet link").clicked() {
                        copy_links = Some(
                            shared
                                .iter()
                                .filter(|f| sel.contains(&sf_id(f)))
                                .map(|f| crate::links::magnet(&f.name, &f.hash, f.size, &f.aich))
                                .collect::<Vec<_>>()
                                .join("\n"),
                        );
                        ui.close_menu();
                    }
                    // `CSharedFilesCtrl`'s priorities, the one set checked.
                    ui.menu_button("Priority", |ui| {
                        for (label, p) in [
                            ("Very low", model::PR_VERY_LOW),
                            ("Low", model::PR_LOW),
                            ("Normal", model::PR_NORMAL),
                            ("High", model::PR_HIGH),
                            ("Very high", model::PR_VERY_HIGH),
                            ("Release", model::PR_RELEASE),
                            ("Auto", model::PR_AUTO),
                        ] {
                            let now = priority_checked(f.priority);
                            if ui.radio(now == p, label).clicked() {
                                prio = Some((
                                    p,
                                    shared
                                        .iter()
                                        .filter(|f| sel.contains(&sf_id(f)))
                                        .map(|f| f.hash)
                                        .collect::<Vec<_>>(),
                                ));
                                ui.close_menu();
                            }
                        }
                    });
                },
            )
        })
        .inner;
        // `CSharedFilesCtrl::OnItemActivated`: the file opened when it can
        // be, its details otherwise.
        if let Some(f) = dbl.and_then(|i| shared.get(i)) {
            let local = dir(&f.path);
            let file = std::path::Path::new(local.as_deref().unwrap_or_default()).join(&f.name);
            if local.is_some() && file.exists() {
                open_local = Some(file);
            } else {
                details = Some(crate::details::shared(f));
            }
        }
        if let Some(text) = copy_links {
            copy(ui, text);
            self.notify(true, "Link copied");
        }
        if let Some((p, hashes)) = prio {
            self.worker
                .job(move |c| c.set_shared_priority(&hashes, p).map(|()| String::new()));
            self.worker.refresh_shared();
        }
        if comment.is_some() {
            self.comment_edit = comment;
        }
        if let Some(p) = open_local {
            self.open_local(p);
        }
        if let Some(url) = stats_page {
            if let Err(e) = crate::local::open_url_in(&self.settings.browser, &url) {
                self.notify(false, e);
            }
        }
        if let Some(links) = export.filter(|l| !l.is_empty()) {
            let dir = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(std::path::PathBuf::from)
                .unwrap_or_default();
            let name = crate::collection::export_name(crate::details::now());
            self.export = Some((dir.join(name).display().to_string(), links, false));
        }
        self.export_dialog(ui.ctx());
        if let Some(at) = add_collection {
            let links = std::fs::read(&at)
                .map_err(|e| format!("{}: {e}", at.display()))
                .and_then(|b| {
                    crate::collection::links_of(&b)
                        .filter(|l| !l.is_empty())
                        .ok_or_else(|| format!("{}: no files remule can read in it", at.display()))
                });
            match links {
                Ok(links) => {
                    let n = links.len();
                    self.worker
                        .job(move |c| c.add_links(&links).map(|()| format!("Added {n} link(s)")));
                }
                Err(e) => self.notify(false, e),
            }
        }
        // `CSharedFilesCtrl::OnListKey`'s F2: one shared file renamed.
        if rename.is_none() && table::key_free(ui, egui::Key::F2) {
            if let [f] = selected(shared, &self.shared_table.selected, sf_id).as_slice() {
                rename = Some((f.hash, f.name.clone()));
            }
        }
        if let Some((hash, name)) = rename {
            self.rename_edit = Some((hash, name.clone(), name));
        }
        if delete.is_none() && can_delete && table::delete_pressed(ui) {
            delete = Some(
                shared_shown
                    .iter()
                    .filter(|f| self.shared_table.selected.contains(&sf_id(f)))
                    .cloned()
                    .collect(),
            );
        }
        if let Some(files) = delete.filter(|f| !f.is_empty()) {
            self.confirm_delete = Some(files);
        }
        if details.is_some() {
            self.details = details;
        }
        // One request for the whole selection, as amulegui sends it.
        if let Some(files) = media.filter(|f| !f.is_empty()) {
            self.worker.job(move |c| {
                let queued = c.refresh_media_metadata(&files)?;
                Ok(format!(
                    "Media metadata: {queued} file(s) queued to be probed"
                ))
            });
        }
        if !verify.is_empty() {
            let n = verify.len();
            self.worker.job(move |c| {
                for h in &verify {
                    c.verify_local_data(*h)?;
                }
                Ok(format!("Verifying {n} file(s): see the log"))
            });
        }
        ui.separator();
        // `CSharedFilesWnd`'s two views of the file chosen.
        let peers = selected(&self.shared, &self.shared_table.selected, sf_id)
            .first()
            .map_or(0, |f| {
                self.clients
                    .iter()
                    .filter(|c| c.upload_file_id == f.ecid)
                    .count()
            });
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.shared_peers, false, "Comments");
            ui.selectable_value(&mut self.shared_peers, true, format!("Peers ({peers})"));
        });
        if self.shared_peers {
            self.shared_file_peers(ui);
        } else {
            self.shared_comments(ui);
        }
    }

    /// `SharedFilePeersListCtrl`: the peers asking for the selected shared
    /// file, uploading it or waiting for it.
    fn shared_file_peers(&mut self, ui: &mut Ui) {
        use remule_ec::updates::Peer;
        let Some(f) = selected(&self.shared, &self.shared_table.selected, sf_id)
            .first()
            .map(|f| (*f).clone())
        else {
            ui.label("Select a file to see who asks for it.");
            return;
        };
        let shown: Vec<(Peer, crate::bars::Bar)> = self
            .clients
            .iter()
            .filter(|c| c.upload_file_id == f.ecid)
            .map(|c| (c.clone(), crate::bars::peer_spans(c, f.size)))
            .collect();
        let cols: Vec<Col<(Peer, crate::bars::Bar)>> = vec![
            Col {
                title: "User name",
                width: Column::initial(150.0).clip(true),
                cmp: |(a, _), (b, _)| by_name(&a.name, &b.name),
                show: |ui, (c, _)| client_name_cell(ui, c, &c.name),
            },
            Col {
                title: "Upload status",
                width: Column::initial(140.0),
                cmp: |(a, _), (b, _)| {
                    (a.upload_state, a.waiting_position).cmp(&(b.upload_state, b.waiting_position))
                },
                show: |ui, (c, _)| {
                    ui.label(upload_status_text(c));
                },
            },
            Col {
                title: "Upload speed",
                width: Column::initial(85.0),
                cmp: |(a, _), (b, _)| a.up_speed.cmp(&b.up_speed),
                show: |ui, (c, _)| {
                    if c.up_speed >= 1024 {
                        right(ui, fmt::speed(c.up_speed));
                    }
                },
            },
            Col {
                title: "Uploaded",
                width: Column::initial(80.0),
                cmp: |(a, _), (b, _)| a.session_up.cmp(&b.session_up),
                show: |ui, (c, _)| {
                    if c.session_up > 0 {
                        right(ui, fmt::bytes(c.session_up));
                    }
                },
            },
            // The download side (`SharedFilePeersListCtrl`'s Downloaded,
            // Download Speed and Download Status).
            Col {
                title: "Downloaded",
                width: Column::initial(85.0),
                cmp: |(a, _), (b, _)| a.transferred_down.cmp(&b.transferred_down),
                show: |ui, (c, _)| {
                    if c.transferred_down > 0 {
                        right(ui, fmt::bytes(c.transferred_down));
                    }
                },
            },
            Col {
                title: "Download speed",
                width: Column::initial(90.0),
                cmp: |(a, _), (b, _)| a.down_speed.total_cmp(&b.down_speed),
                show: |ui, (c, _)| {
                    if c.down_speed > 0.001 {
                        right(ui, fmt::speed((c.down_speed * 1024.0) as u64));
                    }
                },
            },
            Col {
                title: "Download status",
                width: Column::initial(130.0),
                cmp: |(a, _), (b, _)| a.download_state.cmp(&b.download_state),
                show: |ui, (c, _)| {
                    ui.label(c.download_state_at(crate::details::now()));
                },
            },
            // `ColumnUserAvailable` ("Parts on Peer"): what it has of the
            // file.
            Col {
                title: "Parts on peer",
                width: Column::initial(150.0),
                cmp: |(a, _), (b, _)| {
                    let n = |p: &Peer| {
                        p.upload_part_status
                            .as_ref()
                            .map_or(0, |b| b.iter().map(|x| x.count_ones()).sum::<u32>())
                    };
                    n(a).cmp(&n(b))
                },
                show: |ui, (_, bar)| {
                    if let Some((size, spans)) = bar.as_ref().filter(|_| crate::bars::bars_shown())
                    {
                        crate::bars::cell(ui, *size, spans);
                    }
                },
            },
            // Version, Origin and Shares File List.
            Col {
                title: "Version",
                width: Column::initial(120.0).clip(true),
                cmp: |(a, _), (b, _)| a.software_text().cmp(&b.software_text()),
                show: |ui, (c, _)| {
                    ui.label(c.software_text());
                },
            },
            Col {
                title: "Origin",
                width: Column::initial(100.0),
                cmp: |(a, _), (b, _)| {
                    remule_ec::updates::origins_text(a.source_origins, a.source_from).cmp(
                        &remule_ec::updates::origins_text(b.source_origins, b.source_from),
                    )
                },
                show: |ui, (c, _)| {
                    ui.label(remule_ec::updates::origins_text(
                        c.source_origins,
                        c.source_from,
                    ));
                },
            },
            Col {
                title: "Shares file list",
                width: Column::initial(70.0),
                cmp: |(a, _), (b, _)| a.hides_shared.cmp(&b.hides_shared),
                show: |ui, (c, _)| {
                    ui.label(if c.hides_shared { "No" } else { "Yes" });
                },
            },
            // How its connection came about (aMule-org #2561); last, so
            // saved column choices keep their places.
            Col {
                title: "Connection",
                width: Column::initial(170.0).clip(true),
                cmp: |(a, _), (b, _)| connection_text(a).cmp(&connection_text(b)),
                show: |ui, (c, _)| {
                    ui.label(connection_text(c));
                },
            },
        ];
        let mut details = None;
        let mut write = None;
        let chat = self.chat_enabled;
        let dbl = table::show(
            ui,
            "shared_peers",
            &mut self.shared_peers_table,
            &shown,
            |(c, _)| u64::from(c.ecid),
            &cols,
            |ui, (c, _), _sel| {
                if ui.button("Details…").clicked() {
                    details = Some(crate::details::client(c));
                    ui.close_menu();
                }
                if chat && ui.button("Send message").clicked() {
                    write = Some((
                        remule_ec::chat::ChatTarget::new(Some(c.hash), c.ip, c.port),
                        c.name.clone(),
                    ));
                    ui.close_menu();
                }
                if ui.button("Copy address").clicked() {
                    copy(ui, c.address());
                    ui.close_menu();
                }
            },
        );
        // As the client lists: details on a double or middle click.
        let picked = dbl.or(self.shared_peers_table.middle_clicked);
        if let Some((c, _)) = picked.and_then(|i| shown.get(i)) {
            details = Some(crate::details::client(c));
        }
        if details.is_some() {
            self.details = details;
        }
        if let Some((to, name)) = write {
            self.write_to(to, &name);
        }
    }

    /// The selected shared file's comments: ours, and others' Kad notes,
    /// with a Kad notes search.
    fn shared_comments(&mut self, ui: &mut Ui) {
        let Some(f) = selected(&self.shared, &self.shared_table.selected, sf_id)
            .first()
            .map(|f| (*f).clone())
        else {
            ui.label("Select a file to see its comments.");
            return;
        };
        ui.horizontal(|ui| {
            ui.strong(&f.name);
            ui.separator();
            if f.comment.is_empty() && f.rating == 0 {
                ui.label(RichText::new("Not commented or rated by you").weak());
            } else {
                let rated = model::FileComment {
                    rating: f.rating,
                    ..Default::default()
                };
                ui.label(format!("You: {} — {}", rated.rating_text(), f.comment));
            }
            ui.separator();
            let searching = f.kad_comment_searching;
            let label = if searching {
                "Searching Kad…"
            } else {
                "Search Kad for notes"
            };
            if ui
                .add_enabled(!searching, egui::Button::new(label))
                .clicked()
            {
                let hash = f.hash;
                self.worker.job(move |c| {
                    c.search_kad_notes(hash)
                        .map(|()| "Looking for Kad notes…".to_owned())
                });
                self.worker.refresh_shared();
            }
        });
        if f.others.is_empty() {
            ui.label("No one else's comments found yet.");
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("shared_comments")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("shared_comments_grid")
                    .striped(true)
                    .num_columns(4)
                    .show(ui, |ui| {
                        ui.strong("User");
                        ui.strong("Rating");
                        ui.strong("Comment");
                        ui.strong("Their file name");
                        ui.end_row();
                        for c in &f.others {
                            ui.label(&c.user);
                            ui.label(c.rating_text());
                            ui.label(&c.comment);
                            ui.label(&c.file_name);
                            ui.end_row();
                        }
                    });
            });
    }

    // ------------------------------------------------------- Networks ---

    /// `CServerWnd::UpdateKadInfo`'s panel, under the Kad line.
    fn kad_info(&mut self, ui: &mut Ui, conn: &model::ConnState) {
        egui::CollapsingHeader::new("Kad info")
            .id_salt("kad_info")
            .show(ui, |ui| {
                if ui
                    .button("Buddy diagnostics…")
                    .on_hover_text("How finding and serving Kad buddies has gone")
                    .clicked()
                {
                    self.kad_buddy = Some(None);
                    self.worker.kad_buddy();
                }
                let stats = self.stats.as_ref();
                let rows = kad_info_rows(conn, stats, crate::details::now());
                egui::Grid::new("kad_info_grid")
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        for (k, v) in rows {
                            ui.label(k);
                            ui.label(v);
                            ui.end_row();
                        }
                    });
            });
    }

    pub fn networks_page(&mut self, ui: &mut Ui) {
        let conn = self
            .stats
            .as_ref()
            .map(|s| s.conn.clone())
            .unwrap_or_default();
        ui.horizontal(|ui| {
            ui.strong("eD2k servers");
            ui.separator();
            if ui.button("Connect to any server").clicked() {
                self.worker
                    .job(|c| c.server_connect(None).map(|()| String::new()));
            }
            if ui
                .add_enabled(
                    conn.ed2k_connected() || conn.ed2k_connecting(),
                    egui::Button::new("Disconnect"),
                )
                .clicked()
            {
                self.worker
                    .job(|c| c.server_disconnect().map(|()| String::new()));
            }
            ui.separator();
            ui.label("Add:");
            ui.add(
                egui::TextEdit::singleline(&mut self.new_server_addr)
                    .hint_text("host:port")
                    .desired_width(150.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.new_server_name)
                    .hint_text("name (optional)")
                    .desired_width(130.0),
            );
            let check = server_addr_check(&self.new_server_addr);
            if ui
                .add_enabled(
                    !self.new_server_addr.trim().is_empty(),
                    egui::Button::new("Add server"),
                )
                .clicked()
            {
                if let Err(why) = check {
                    self.notify(false, why);
                    return;
                }
                let (addr, name) = (
                    self.new_server_addr.trim().to_owned(),
                    self.new_server_name.trim().to_owned(),
                );
                self.worker.job(move |c| {
                    c.server_add(&addr, &name)
                        .map(|()| format!("Added server {addr}"))
                });
                self.new_server_addr.clear();
                self.new_server_name.clear();
            }
        });
        egui::CollapsingHeader::new("eD2k info")
            .id_salt("ed2k_info")
            .show(ui, |ui| {
                let rows = ed2k_info_rows(&conn, crate::details::now());
                egui::Grid::new("ed2k_info_grid")
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        for (k, v) in rows {
                            ui.label(k);
                            ui.label(v);
                            ui.end_row();
                        }
                    });
            });
        ui.horizontal(|ui| {
            ui.label("Update the list from:");
            ui.add(
                egui::TextEdit::singleline(&mut self.server_met_url)
                    .hint_text("server.met URL (empty: the ones configured)")
                    .desired_width(320.0),
            );
            if ui.button("Update").clicked() {
                let url = self.server_met_url.trim().to_owned();
                self.worker.job(move |c| {
                    c.server_list_update(&url).map(|started| {
                        if started {
                            "Updating the server list…".to_owned()
                        } else {
                            // `EC_TAG_SERVER_UPDATE_BUSY`: one is on its
                            // way; this one is not needed.
                            "The server list is already being updated; it will show once fetched"
                                .to_owned()
                        }
                    })
                });
            }
            ui.separator();
            let shown = self
                .servers
                .iter()
                .filter(|s| table::matches(&self.servers_filter, &server_filter_text(s)))
                .count();
            table::filter_box(
                ui,
                "servers_filter",
                &mut self.servers_filter,
                shown,
                self.servers.len(),
            );
        });
        ui.separator();

        let current = conn
            .server
            .as_ref()
            .filter(|_| conn.ed2k_connected())
            .map(server_id);
        CURRENT_SERVER.store(current.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
        let cols = server_cols();

        let log_height = (ui.available_height() * 0.35).max(120.0);
        let table_height = ui.available_height() - log_height - 40.0;
        let mut connect_to = None;
        let mut remove = None;
        let mut set_static: Option<(Vec<u32>, bool)> = None;
        let mut set_prio: Option<(Vec<u32>, u32)> = None;
        let mut remove_all = false;
        let mut server_details = None;
        let server_ids = &self.server_ids;
        let servers_shown: Vec<Server> = self
            .servers
            .iter()
            .filter(|s| table::matches(&self.servers_filter, &server_filter_text(s)))
            .cloned()
            .collect();
        let servers = &servers_shown;
        ui.allocate_ui(egui::vec2(ui.available_width(), table_height), |ui| {
            if let Some(cur) = current {
                if let Some(s) = servers.iter().find(|s| server_id(s) == cur) {
                    ui.label(
                        RichText::new(format!("Connected to {} ({})", s.name, s.address()))
                            .color(Color32::from_rgb(60, 170, 80)),
                    );
                }
            }
            let dbl = table::show(
                ui,
                "servers",
                &mut self.servers_table,
                servers,
                server_id,
                &cols,
                |ui, s, sel| {
                    if ui.button("Details…").clicked() {
                        server_details = Some(crate::details::server(s));
                        ui.close_menu();
                    }
                    let gates = {
                        let chosen: Vec<&Server> = servers
                            .iter()
                            .filter(|x| sel.contains(&server_id(x)))
                            .collect();
                        ServerMenu::of(&chosen, current)
                    };
                    if ui
                        .add_enabled(gates.connect, egui::Button::new(gates.connect_label))
                        .on_disabled_hover_text("One server at a time")
                        .clicked()
                    {
                        connect_to = Some((s.ip, s.port));
                        ui.close_menu();
                    }
                    if ui.button(gates.copy_label).clicked() {
                        // Every server selected, as aMule copies them.
                        let links: Vec<String> = servers
                            .iter()
                            .filter(|s| sel.contains(&server_id(s)))
                            .map(server_link)
                            .collect();
                        copy(ui, links.join("\n"));
                        ui.close_menu();
                    }
                    ui.separator();
                    // Every server selected, as `CServerListCtrl` acts on
                    // them, each by its ECID as amulegui addresses it
                    // (known once the incremental update has told it).
                    let chosen: Vec<&Server> = servers
                        .iter()
                        .filter(|x| sel.contains(&server_id(x)))
                        .collect();
                    let n = chosen.len();
                    let ecids: Vec<u32> = chosen
                        .iter()
                        .filter_map(|x| {
                            server_ids
                                .iter()
                                .find(|i| i.ip == x.ip && i.port == x.port)
                                .map(|i| i.ecid)
                        })
                        .collect();
                    let plural = |one: &str, many: &str| {
                        if n > 1 {
                            many.to_owned()
                        } else {
                            one.to_owned()
                        }
                    };
                    ui.add_enabled_ui(!ecids.is_empty(), |ui| {
                        if ui
                            .add_enabled(
                                gates.static_on,
                                egui::Button::new(plural(
                                    "Mark server as static",
                                    "Mark servers as static",
                                )),
                            )
                            .clicked()
                        {
                            set_static = Some((ecids.clone(), true));
                            ui.close_menu();
                        }
                        if ui
                            .add_enabled(
                                gates.static_off,
                                egui::Button::new(plural(
                                    "Mark server as non-static",
                                    "Mark servers as non-static",
                                )),
                            )
                            .clicked()
                        {
                            set_static = Some((ecids.clone(), false));
                            ui.close_menu();
                        }
                        ui.menu_button("Priority", |ui| {
                            // SRV_PR_*: 2 low, 0 normal, 1 high.
                            for (label, p) in [("Low", 2), ("Normal", 0), ("High", 1)] {
                                let all = chosen.iter().all(|x| x.priority == u64::from(p));
                                if ui.radio(all, label).clicked() {
                                    set_prio = Some((ecids.clone(), p));
                                    ui.close_menu();
                                }
                            }
                        });
                    });
                    ui.separator();
                    if ui
                        .button(plural("Remove server", "Remove servers"))
                        .clicked()
                    {
                        remove = Some(chosen.iter().map(|x| (x.ip, x.port)).collect::<Vec<_>>());
                        ui.close_menu();
                    }
                    // `MP_REMOVEALL`, once confirmed.
                    if ui.button("Remove all servers").clicked() {
                        remove_all = true;
                        ui.close_menu();
                    }
                },
            );
            if let Some(i) = dbl {
                connect_to = Some((servers[i].ip, servers[i].port));
            }
        });
        if let Some(target) = connect_to {
            self.worker.job(move |c| {
                c.server_connect(Some(target))
                    .map(|()| "Connecting…".to_owned())
            });
        }
        if server_details.is_some() {
            self.details = server_details;
        }
        if let Some((ecids, on)) = set_static {
            self.worker.job(move |c| {
                for e in &ecids {
                    c.server_set_static(*e, on)?;
                }
                Ok(String::new())
            });
        }
        if let Some((ecids, p)) = set_prio {
            self.worker.job(move |c| {
                for e in &ecids {
                    c.server_set_priority(*e, p)?;
                }
                Ok(String::new())
            });
        }
        if let Some(addrs) = remove {
            self.worker.job(move |c| {
                for (ip, port) in &addrs {
                    c.server_remove(*ip, *port)?;
                }
                Ok(String::new())
            });
        }
        if remove_all && !self.servers.is_empty() {
            let addrs: Vec<([u8; 4], u16)> = self.servers.iter().map(|s| (s.ip, s.port)).collect();
            self.confirm = Some(Confirm {
                title: "Remove all servers?",
                question: format!("Remove every server ({}) from the list?", addrs.len()),
                names: Vec::new(),
                button: "Remove all servers",
                job: Box::new(move |c| {
                    for (ip, port) in &addrs {
                        c.server_remove(*ip, *port)?;
                    }
                    Ok(format!("Removed {} server(s)", addrs.len()))
                }),
            });
        }
        let gone: Vec<&Server> = servers_shown
            .iter()
            .filter(|s| self.servers_table.selected.contains(&server_id(s)))
            .collect();
        if !gone.is_empty() && table::delete_pressed(ui) {
            let addrs: Vec<([u8; 4], u16)> = gone.iter().map(|s| (s.ip, s.port)).collect();
            self.confirm = Some(Confirm {
                title: "Remove servers?",
                question: format!("Remove {} server(s) from the list?", gone.len()),
                names: gone
                    .iter()
                    .map(|s| format!("{} ({})", s.name, s.address()))
                    .collect(),
                button: "Remove servers",
                job: Box::new(move |c| {
                    for (ip, port) in &addrs {
                        c.server_remove(*ip, *port)?;
                    }
                    Ok(format!("Removed {} server(s)", addrs.len()))
                }),
            });
        }

        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Kad");
            ui.separator();
            let state = if !conn.kad_enabled {
                "disabled in the daemon's preferences"
            } else if conn.kad_connected() {
                if conn.kad_firewalled() {
                    "connected (firewalled)"
                } else {
                    "connected"
                }
            } else if conn.kad_running() {
                "connecting"
            } else {
                "not running"
            };
            ui.label(state);
            if let Some(s) = &self.stats {
                if s.kad_nodes > 0 {
                    ui.label(
                        RichText::new(format!(
                            "· {} nodes · {} users · {} files",
                            s.kad_nodes, s.kad_users, s.kad_files
                        ))
                        .weak(),
                    );
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // `KadDlg`'s lookup diagnostics, from a daemon that serves them.
                let lookups = matches!(&self.conn, crate::app::Conn::Connected(i)
                    if i.echoed(remule_ec::codes::EC_TAG_CAN_KAD_LOOKUPS));
                let b = ui
                    .add_enabled(lookups, egui::Button::new("Lookups…"))
                    .on_hover_text("What the recent Kad lookups asked and heard")
                    .on_disabled_hover_text(
                        "The connected core does not support Kad lookup diagnostics.",
                    );
                if b.clicked() {
                    self.kad_lookups = Some("Requesting Kad lookup diagnostics...".into());
                    self.worker.kad_lookups();
                }
                if ui
                    .button("Distribution…")
                    .on_hover_text("How the known Kad contacts spread over the ID space")
                    .clicked()
                {
                    self.kad_distribution = Some(None);
                    self.worker.kad_distribution();
                }
                if conn.kad_running() {
                    if ui.button("Stop Kad").clicked() {
                        self.worker.job(|c| c.kad_stop().map(|()| String::new()));
                    }
                } else if ui
                    .add_enabled(conn.kad_enabled, egui::Button::new("Start Kad"))
                    .clicked()
                {
                    self.worker.job(|c| c.kad_start().map(|()| String::new()));
                }
            });
        });
        self.kad_info(ui, &conn);
        ui.add_enabled_ui(conn.kad_enabled, |ui| {
            ui.horizontal(|ui| {
                ui.label("Start from a node:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.kad_node)
                        .hint_text("ip:port")
                        .desired_width(150.0),
                );
                if ui
                    .add_enabled(
                        !self.kad_node.trim().is_empty(),
                        egui::Button::new("Bootstrap"),
                    )
                    .clicked()
                {
                    // `OnBnClickedBootstrapClient`: what is wrong, said.
                    match kad_node_check(&self.kad_node) {
                        Ok((ip, port)) => self.worker.job(move |c| {
                            c.kad_bootstrap(ip, port)
                                .map(|()| "Bootstrapping Kad…".to_owned())
                        }),
                        Err(why) => self.notify(false, why),
                    }
                }
                ui.separator();
                ui.label("or from nodes.dat at:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.nodes_url)
                        .hint_text("URL")
                        .desired_width(220.0),
                );
                if ui
                    .add_enabled(
                        !self.nodes_url.trim().is_empty(),
                        egui::Button::new("Update"),
                    )
                    .clicked()
                {
                    // Asked first, as `CKadDlg::OnBnClickedUpdateNodeList`
                    // asks: the nodes known are replaced.
                    let url = self.nodes_url.trim().to_owned();
                    self.confirm = Some(Confirm {
                        title: "Continue?",
                        question: "Are you sure you want to download a new nodes.dat file?\nDoing so will remove your current nodes and restart Kademlia connection.".into(),
                        names: vec![url.clone()],
                        button: "Download",
                        job: Box::new(move |c| {
                            c.kad_nodes_update(&url)
                                .map(|()| "Fetching nodes.dat…".to_owned())
                        }),
                    });
                }
            });
        });
        ui.separator();
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.show_server_info, false, "aMule log");
            ui.selectable_value(&mut self.show_server_info, true, "Server info");
            ui.separator();
            let lines = self.log_lines();
            let total = if self.show_server_info {
                self.server_info.lines().count()
            } else {
                self.log.len()
            };
            table::filter_box(ui, "log_filter", &mut self.log_filter, lines.len(), total);
            if ui
                .button("Copy")
                .on_hover_text("Copy the lines shown")
                .clicked()
            {
                copy(ui, lines.join("\n"));
                self.notify(true, format!("{} line(s) copied", lines.len()));
            }
            // The lines shown, to a text file (in the home folder to start).
            if ui
                .add_enabled(!lines.is_empty(), egui::Button::new("Save…"))
                .on_hover_text("Save the lines shown to a text file")
                .clicked()
            {
                let dir = std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(std::path::PathBuf::from)
                    .unwrap_or_default();
                let name = log_file_name(crate::details::now());
                self.log_save = Some((
                    dir.join(name).display().to_string(),
                    lines.join("\n") + "\n",
                    false,
                ));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Clear").clicked() {
                    if self.show_server_info {
                        self.server_info.clear();
                        self.worker
                            .job(|c| c.clear_server_info().map(|()| String::new()));
                    } else {
                        self.log.clear();
                        self.worker.job(|c| c.reset_log().map(|()| String::new()));
                    }
                }
                ui.separator();
                if ui
                    .button("Update IP filter")
                    .on_hover_text("From the URL given, or the one in Preferences ▸ Security")
                    .clicked()
                {
                    let url = self.ipfilter_url.trim().to_owned();
                    self.worker.job(move |c| {
                        c.ipfilter_update(&url)
                            .map(|()| "Updating the IP filter…".to_owned())
                    });
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.ipfilter_url)
                        .hint_text("IP filter URL (optional)")
                        .desired_width(200.0),
                );
                if ui.button("Reload IP filter").clicked() {
                    self.worker.job(|c| {
                        c.ipfilter_reload()
                            .map(|()| "IP filter reloaded".to_owned())
                    });
                }
            });
        });
        egui::ScrollArea::vertical()
            .id_salt("log")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .max_height((ui.available_height() - 30.0).max(60.0))
            .show(ui, |ui| {
                for l in self.log_lines() {
                    ui.label(RichText::new(l).monospace().size(12.0));
                }
            });
        if !self.show_server_info {
            self.log_note_row(ui);
        }
    }

    /// A line written into the daemon's log (`EC_OP_ADDLOGLINE`), or its
    /// debug log; marked important, aMule shows it on its status line too.
    fn log_note_row(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.log_note)
                    .hint_text("A line to write into the daemon's log")
                    .desired_width(320.0),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.checkbox(&mut self.log_note_important, "Important")
                .on_hover_text("aMule also shows it on its status line");
            ui.checkbox(&mut self.log_note_debug, "To the debug log");
            let text = self.log_note.trim().to_owned();
            if (ui
                .add_enabled(!text.is_empty(), egui::Button::new("Write"))
                .clicked()
                || enter)
                && !text.is_empty()
            {
                let (debug, important) = (self.log_note_debug, self.log_note_important);
                self.log_note.clear();
                self.worker.job(move |c| {
                    c.add_log_line(&text, debug, important).map(|()| {
                        if debug {
                            "Written to the debug log".to_owned()
                        } else {
                            "Written to the log".to_owned()
                        }
                    })
                });
            }
        });
    }

    /// The log's lines, or the servers' messages, that pass the filter.
    fn log_lines(&self) -> Vec<String> {
        let f = &self.log_filter;
        if self.show_server_info {
            self.server_info
                .lines()
                .filter(|l| table::matches(f, l))
                .map(str::to_owned)
                .collect()
        } else {
            self.log
                .iter()
                .filter(|l| table::matches(f, l))
                .cloned()
                .collect()
        }
    }

    // ------------------------------------------------------- Searches ---

    /// Where the log's lines go: a file there replaced only when told to.
    pub fn log_save_dialog(&mut self, ctx: &egui::Context) {
        let Some((path, text, overwrite)) = &mut self.log_save else {
            return;
        };
        let mut done = None;
        let mut close = false;
        egui::Window::new("Save the log")
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!("{} line(s).", text.lines().count()));
                ui.horizontal(|ui| {
                    ui.label("Save as");
                    ui.add(egui::TextEdit::singleline(path).desired_width(360.0));
                });
                let target = std::path::PathBuf::from(path.trim());
                let exists = target.exists();
                if exists {
                    ui.checkbox(overwrite, format!("Replace '{}'", target.display()));
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !path.trim().is_empty() && (!exists || *overwrite),
                            egui::Button::new("Save"),
                        )
                        .clicked()
                    {
                        done = Some(
                            std::fs::write(&target, text.as_bytes())
                                .map(|()| format!("The log was saved to {}", target.display()))
                                .map_err(|e| format!("Could not save {}: {e}", target.display())),
                        );
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if let Some(r) = done {
            match r {
                Ok(t) => {
                    self.notify(true, t);
                    close = true;
                }
                Err(e) => self.notify(false, e),
            }
        }
        if close {
            self.log_save = None;
        }
    }

    /// `OnExportCollection`'s dialog: where the selected shared files'
    /// links go, as a text collection; a file there replaced only when
    /// told to.
    fn export_dialog(&mut self, ctx: &egui::Context) {
        let Some((path, links, overwrite)) = &mut self.export else {
            return;
        };
        let mut done = None;
        let mut close = false;
        egui::Window::new("Export to emulecollection")
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!(
                    "{} file(s), as a text collection of their links.",
                    links.len()
                ));
                ui.horizontal(|ui| {
                    ui.label("Save as");
                    ui.add(egui::TextEdit::singleline(path).desired_width(360.0));
                });
                let target = crate::collection::export_path(path);
                let exists = target.exists();
                if exists {
                    ui.checkbox(overwrite, format!("Replace '{}'", target.display()));
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !path.trim().is_empty() && (!exists || *overwrite),
                            egui::Button::new("Save"),
                        )
                        .clicked()
                    {
                        done = Some(crate::collection::save(&target, links).map(|()| {
                            format!("Exported {} file(s) to {}", links.len(), target.display())
                        }));
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if let Some(r) = done {
            match r {
                Ok(t) => {
                    self.notify(true, t);
                    close = true;
                }
                Err(e) => self.notify(false, e),
            }
        }
        if close {
            self.export = None;
        }
    }

    /// Whether the eD2k server we are on answers related-files searches
    /// (`GetRelatedSearchSupport`: `SRV_TCPFLG_RELATEDSEARCH`).
    fn related_search_offered(&self) -> bool {
        let Some(conn) = self.stats.as_ref().map(|s| &s.conn) else {
            return false;
        };
        let Some(cur) = conn.server.as_ref().filter(|_| conn.ed2k_connected()) else {
            return false;
        };
        self.servers
            .iter()
            .find(|s| server_id(s) == server_id(cur))
            .is_some_and(|s| s.tcp_flags & SRV_TCPFLG_RELATEDSEARCH != 0)
    }

    /// `OnRelatedSearch`: a local search for `related::HASH::HASH`, shown
    /// as the current search.
    fn related_search(&mut self, hashes: &[model::Hash]) {
        if hashes.is_empty() {
            return;
        }
        let text = related_query(hashes);
        self.search.text = text.clone();
        self.search.kind = model::SearchKind::Local;
        self.search_results.clear();
        self.queued_here.clear();
        self.search.running = true;
        // Until this one is known, a late "finished" of the search it
        // replaces is not this one's (aMule-org #2807).
        self.search_replaced = self.search_progress.id;
        self.search_tab = 0;
        self.more_exhausted.remove(&0);
        let params = SearchParams {
            text,
            ..Default::default()
        };
        self.worker.search(model::SearchKind::Local, params);
    }

    pub fn search_page(&mut self, ui: &mut Ui) {
        // Repeat search: the tab's form, loaded, started again.
        let mut start = std::mem::take(&mut self.repeat_search);
        ui.horizontal(|ui| {
            ui.label("Name:");
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.search.text)
                    .hint_text("search terms")
                    .desired_width(260.0),
            );
            start |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if !self.settings.search_history.is_empty() {
                let mut again = None;
                let mut clear = false;
                ui.menu_button("▾", |ui| {
                    for h in &self.settings.search_history {
                        if ui.button(h).clicked() {
                            again = Some(h.clone());
                            ui.close_menu();
                        }
                    }
                    // `CSearchDlg`'s "Clear Search History".
                    ui.separator();
                    if ui.button("Clear search history").clicked() {
                        clear = true;
                        ui.close_menu();
                    }
                })
                .response
                .on_hover_text("Recent searches");
                if let Some(h) = again {
                    self.search.text = h;
                }
                // Asked first, as `CSearchDlg` asks.
                if clear {
                    self.confirm_clear_history = true;
                }
            }
            egui::ComboBox::from_id_salt("kind")
                .selected_text(self.search.kind.label())
                .show_ui(ui, |ui| {
                    for k in SearchKind::ALL {
                        // `OnSearchTypeChanged`: the choice kept for next time.
                        if ui
                            .selectable_value(&mut self.search.kind, k, k.label())
                            .changed()
                        {
                            self.settings.search_kind = Some(k.code());
                        }
                    }
                });
            egui::ComboBox::from_id_salt("ftype")
                .selected_text(FILE_TYPES[self.search.file_type].0)
                .show_ui(ui, |ui| {
                    for (i, (label, _)) in FILE_TYPES.iter().enumerate() {
                        ui.selectable_value(&mut self.search.file_type, i, *label);
                    }
                });
            if self.search.running {
                ui.spinner();
                if ui.button("⏹ Stop").clicked() {
                    self.worker.search_stop();
                    self.search.running = false;
                }
            } else {
                start |= ui
                    .add_enabled(
                        !self.search.text.trim().is_empty(),
                        egui::Button::new("🔍 Start"),
                    )
                    .clicked();
            }
            // `OnBnClickedClear` ("Clear Search Results"): the search
            // stopped and every tab closed.
            if ui
                .add_enabled(
                    !self.search_results.is_empty() || !self.search_tabs.is_empty(),
                    egui::Button::new("Clear results"),
                )
                .on_hover_text("Stop the search and close every search tab")
                .clicked()
            {
                self.clear_search_results();
            }
            // `OnBnClickedReset`: the fields cleared, the search kind and
            // the category kept.
            if ui
                .add_enabled(!self.search.is_reset(), egui::Button::new("Reset"))
                .on_hover_text("Clear the name and the filters")
                .clicked()
            {
                self.search.reset();
            }
        });
        ui.collapsing("Filters", |ui| {
            ui.horizontal(|ui| {
                ui.label("Extension:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.search.extension)
                        .hint_text("avi")
                        .desired_width(60.0),
                );
                ui.label("Min size (MB):");
                ui.add(egui::TextEdit::singleline(&mut self.search.min_mb).desired_width(60.0));
                ui.label("Max size (MB):");
                ui.add(egui::TextEdit::singleline(&mut self.search.max_mb).desired_width(60.0));
                ui.label("Min. sources:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.search.availability).desired_width(40.0),
                );
            });
            // The media filters (`CSearchMetadataPanel`), when the daemon
            // takes them.
            let media = matches!(&self.conn, crate::app::Conn::Connected(i)
                if i.echoed(remule_ec::codes::EC_TAG_CAN_SEARCH_METADATA));
            ui.add_enabled_ui(media, |ui| {
                ui.horizontal(|ui| {
                    for (label, field) in [
                        ("Artist:", &mut self.search.artist),
                        ("Album:", &mut self.search.album),
                        ("Title:", &mut self.search.title),
                        ("Codec:", &mut self.search.codec),
                    ] {
                        ui.label(label);
                        ui.add(egui::TextEdit::singleline(field).desired_width(90.0));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Minimum duration:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search.min_length).desired_width(40.0),
                    );
                    egui::ComboBox::from_id_salt("length_unit")
                        .selected_text(if self.search.length_in_seconds {
                            "seconds"
                        } else {
                            "minutes"
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.search.length_in_seconds,
                                false,
                                "minutes",
                            );
                            ui.selectable_value(
                                &mut self.search.length_in_seconds,
                                true,
                                "seconds",
                            );
                        });
                    ui.label("Minimum bitrate (kbps):");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search.min_bitrate)
                            .desired_width(50.0),
                    );
                });
            })
            .response
            .on_hover_text(if media {
                "Kad applies these filters; eD2k servers may ignore them"
            } else {
                "The connected daemon does not support media filters"
            });
        });
        if start && !self.search.text.trim().is_empty() {
            match (
                fmt::parse_mb(&self.search.min_mb),
                fmt::parse_mb(&self.search.max_mb),
                self.search.availability.trim().parse::<u32>().or_else(|e| {
                    if self.search.availability.trim().is_empty() {
                        Ok(0)
                    } else {
                        Err(e)
                    }
                }),
            ) {
                (Some(min_size), Some(max_size), Ok(availability)) => {
                    // `ReadSearchParams`: a maximum below the minimum is
                    // dropped, so told.
                    let max_size = match sizes_checked(min_size, max_size) {
                        Ok(m) => m,
                        Err(m) => {
                            self.notify(
                                false,
                                "Min size must be smaller than max size. Max size ignored.",
                            );
                            m
                        }
                    };
                    let media = matches!(&self.conn, crate::app::Conn::Connected(i)
                        if i.echoed(remule_ec::codes::EC_TAG_CAN_SEARCH_METADATA));
                    let Some((min_length, min_bitrate)) = media_numbers(&self.search) else {
                        self.notify(
                            false,
                            "The duration and bitrate must be numbers, at most a day and 1000000 kbps",
                        );
                        return;
                    };
                    let text = |s: &String| {
                        if media {
                            s.trim().to_owned()
                        } else {
                            String::new()
                        }
                    };
                    let params = SearchParams {
                        min_length: if media { min_length } else { 0 },
                        min_bitrate: if media { min_bitrate } else { 0 },
                        codec: text(&self.search.codec),
                        title: text(&self.search.title),
                        album: text(&self.search.album),
                        artist: text(&self.search.artist),
                        text: self.search.text.clone(),
                        file_type: FILE_TYPES[self.search.file_type].1.to_owned(),
                        extension: self
                            .search
                            .extension
                            .trim()
                            .trim_start_matches('.')
                            .to_owned(),
                        min_size,
                        max_size,
                        availability,
                    };
                    if self.settings.keep_search_history {
                        crate::app::remember_search(
                            &mut self.settings.search_history,
                            &self.search.text,
                        );
                    }
                    self.search_results.clear();
                    self.queued_here.clear();
                    self.search.running = true;
                    // Until this one is known, a late "finished" of the search it
                    // replaces is not this one's (aMule-org #2807).
                    self.search_replaced = self.search_progress.id;
                    self.search_tab = 0;
                    self.more_exhausted.remove(&0);
                    // Kept for the tab it becomes (at most a few waiting).
                    self.pending_forms.push(self.search.clone());
                    if self.pending_forms.len() > 8 {
                        self.pending_forms.remove(0);
                    }
                    self.worker.search(self.search.kind, params);
                }
                _ => self.notify(false, "Sizes and sources must be numbers"),
            }
        }

        self.search_tab_row(ui);
        // "More" (`MoreAllowed`): the search shown asks Kad and can still
        // be widened.
        let kad = if self.search_tab == 0 {
            self.search.kind.has_kad()
        } else {
            self.search_tabs
                .iter()
                .any(|t| t.id == self.search_tab && t.has_kad())
        };
        if kad {
            let allowed = !self.more_exhausted.contains(&self.search_tab);
            if ui
                .add_enabled(allowed, egui::Button::new("➕ More"))
                .on_hover_text("Ask Kad's nodes for more results of this search")
                .clicked()
            {
                self.worker.search_more(self.search_tab);
            }
        }
        let percent = self.search_progress.percent;
        ui.horizontal(|ui| {
            let frac = percent.map_or(0.0, |v| f32::from(v) / 100.0);
            let n = self.search_results.len();
            let browse = self.search_progress.browse.filter(|_| {
                self.search_tab != 0 && self.search_progress.id == Some(self.search_tab)
            });
            let label = match browse {
                Some(model::BrowseStatus::InProgress) => format!("Browsing… {n} files"),
                Some(model::BrowseStatus::Finished) => format!("Browsed: {n} files"),
                Some(model::BrowseStatus::Failed) => {
                    format!("Browse failed (denied, could not connect, or disconnected): {n} files")
                }
                _ if self.search.running => match self.search_progress.networks_text() {
                    Some(nets) => format!("Searching {nets}… {n} results"),
                    None => format!("Searching… {n} results"),
                },
                _ => format!("{n} results"),
            };
            ui.add(
                egui::ProgressBar::new(if self.search.running { frac } else { 1.0 })
                    .text(label)
                    .desired_width(300.0),
            );
            let sel: Vec<model::Hash> =
                selected(&self.search_results, &self.search_table.selected, sr_id)
                    .into_iter()
                    .map(|r| r.hash)
                    .collect();
            if ui
                .add_enabled(
                    !sel.is_empty(),
                    egui::Button::new(format!("⬇ Download ({})", sel.len())),
                )
                .clicked()
            {
                self.download(sel);
            }
            if self.categories.len() > 1 {
                ui.label("into");
                let shown_cat = self
                    .categories
                    .iter()
                    .find(|c| c.index == self.search_category)
                    .map_or_else(|| "All (none)".to_owned(), category_label);
                egui::ComboBox::from_id_salt("search_category")
                    .selected_text(shown_cat)
                    .show_ui(ui, |ui| {
                        for c in &self.categories {
                            ui.selectable_value(
                                &mut self.search_category,
                                c.index,
                                category_label(c),
                            );
                        }
                    });
            }
            ui.separator();
            let shown = self
                .search_results
                .iter()
                .filter(|r| self.result_shown(r))
                .count();
            table::filter_box(
                ui,
                "results_filter",
                &mut self.results_filter,
                shown,
                self.search_results.len(),
            );
            let invert = ui
                .checkbox(&mut self.results_invert, "Invert")
                .on_hover_text("Show the results the filter does not match");
            let known = ui
                .checkbox(&mut self.results_hide_known, "Hide known files")
                .on_hover_text("Hide the files already downloaded or downloading");
            let fake = ui
                .checkbox(&mut self.results_hide_fake, "Hide files reported as fake")
                .on_hover_text(
                    "Hide the files rated \"Invalid / Corrupt / Fake\", by us or in a Kad note",
                );
            // `Result filters` (aMule-org #2993): a Kad search does not
            // tell complete sources.
            let complete = ui
                .add_enabled(
                    self.search.kind != model::SearchKind::Kad,
                    egui::Checkbox::new(&mut self.results_complete_only, "Only complete"),
                )
                .on_hover_text("Only the files with a complete source");
            let cancelled = ui
                .checkbox(&mut self.results_hide_cancelled, "Hide cancelled")
                .on_hover_text("Hide the files whose download was cancelled");
            let programs = ui
                .checkbox(&mut self.results_hide_programs, "Hide programs")
                .on_hover_text("Hide programs, also when only another name is one");
            if invert.changed()
                || known.changed()
                || fake.changed()
                || complete.changed()
                || programs.changed()
                || cancelled.changed()
            {
                self.queued_here.clear();
            }
        });
        ui.separator();
        // A row a filter hides is not selected: Download takes only what
        // can be seen (aMule-org #2993).
        if !self.search_table.selected.is_empty() {
            let shown: std::collections::BTreeSet<u64> = self
                .search_results
                .iter()
                .filter(|r| self.result_shown(r))
                .map(|r| u64::from(r.ecid))
                .collect();
            self.search_table.selected.retain(|id| shown.contains(id));
        }

        fn sr_id(r: &SearchResult) -> u64 {
            u64::from(r.ecid)
        }
        let cols: Vec<Col<SearchResult>> = vec![
            Col {
                title: "File name",
                width: Column::remainder().at_least(240.0).clip(true),
                cmp: |a, b| by_name(&a.name, &b.name),
                show: |ui, r| {
                    // A child (another name of the same file) under its
                    // parent; a parent tells how many it has.
                    let text = if r.parent.is_some() {
                        format!("    ↳ {}", r.name)
                    } else if r.child_count > 0 {
                        format!("{}  (+{} names)", r.name, r.child_count)
                    } else {
                        r.name.clone()
                    };
                    let mut t = RichText::new(text).color(result_colour(r, ui));
                    if r.parent.is_some() {
                        t = t.italics();
                    }
                    ui.label(t).on_hover_text(&r.name);
                },
            },
            Col {
                title: "Size",
                width: Column::initial(90.0),
                cmp: |a, b| a.size.cmp(&b.size),
                show: |ui, r| {
                    right(
                        ui,
                        RichText::new(fmt::bytes(r.size)).color(result_colour(r, ui)),
                    )
                },
            },
            Col {
                title: "Sources",
                width: Column::initial(90.0),
                cmp: |a, b| a.sources.cmp(&b.sources),
                show: |ui, r| {
                    let t = RichText::new(r.sources_text()).color(result_colour(r, ui));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(t).on_hover_text(r.sources_tooltip());
                    });
                },
            },
            Col {
                title: "Status",
                width: Column::initial(140.0),
                cmp: |a, b| a.status.cmp(&b.status),
                show: |ui, r| {
                    ui.label(RichText::new(r.status_text()).color(result_colour(r, ui)));
                },
            },
            Col {
                title: "Hash",
                width: Column::initial(260.0).clip(true),
                cmp: |a, b| a.hash.cmp(&b.hash),
                show: |ui, r| {
                    ui.label(
                        RichText::new(model::hash_hex(&r.hash))
                            .monospace()
                            .weak()
                            .size(11.0),
                    );
                },
            },
            Col {
                title: "Length",
                width: Column::initial(80.0),
                cmp: |a, b| a.media_length.cmp(&b.media_length),
                show: |ui, r| {
                    ui.label(fmt::media_length(r.media_length));
                },
            },
            Col {
                title: "Bitrate",
                width: Column::initial(70.0),
                cmp: |a, b| a.media_bitrate.cmp(&b.media_bitrate),
                show: |ui, r| {
                    if r.media_bitrate > 0 {
                        ui.label(format!("{} kbps", r.media_bitrate));
                    }
                },
            },
            Col {
                title: "Codec",
                width: Column::initial(70.0),
                cmp: |a, b| a.media_codec.cmp(&b.media_codec),
                show: |ui, r| {
                    ui.label(model::media_codec_label(&r.media_codec));
                },
            },
            Col {
                title: "Artist",
                width: Column::initial(120.0).clip(true),
                cmp: |a, b| by_name(&a.media_artist, &b.media_artist),
                show: |ui, r| {
                    ui.label(&r.media_artist);
                },
            },
            Col {
                title: "Album",
                width: Column::initial(120.0).clip(true),
                cmp: |a, b| by_name(&a.media_album, &b.media_album),
                show: |ui, r| {
                    ui.label(&r.media_album);
                },
            },
            Col {
                title: "Title",
                width: Column::initial(140.0).clip(true),
                cmp: |a, b| by_name(&a.media_title, &b.media_title),
                show: |ui, r| {
                    ui.label(&r.media_title);
                },
            },
            // Filled only for a browse of a peer's files.
            Col {
                title: "Folder",
                width: Column::initial(200.0).clip(true),
                cmp: |a, b| a.directory.cmp(&b.directory),
                show: |ui, r| {
                    ui.label(RichText::new(&r.directory).weak());
                },
            },
            // The peer browsed (`EC_TAG_SEARCHFILE_CLIENT_ID`, `_PORT`).
            Col {
                title: "From",
                width: Column::initial(130.0).clip(true),
                cmp: |a, b| (a.client_id, a.client_port).cmp(&(b.client_id, b.client_port)),
                show: |ui, r| {
                    if let Some(p) = r.from_peer() {
                        ui.label(RichText::new(p).weak());
                    }
                },
            },
            // `COL_TYPE`: its kind, by its extension.
            Col {
                title: "Type",
                width: Column::initial(80.0),
                cmp: |a, b| fmt::file_type(&a.name).cmp(fmt::file_type(&b.name)),
                show: |ui, r| {
                    ui.label(fmt::file_type(&r.name));
                },
            },
            // `COL_RATING`: what its sources rate it, blank when none do.
            Col {
                title: "Rating",
                width: Column::initial(90.0),
                cmp: |a, b| a.rating.cmp(&b.rating),
                show: |ui, r| {
                    if r.rating > 0 {
                        ui.label(model::rate_string(r.rating));
                    }
                },
            },
        ];
        let mut dl = None;
        let mut dl_in: Option<(Vec<model::Hash>, u32)> = None;
        let categories = self.categories.clone();
        let mut copy_links = None;
        let mut related: Option<Vec<model::Hash>> = None;
        let mut comments = None;
        let mut stats_page: Option<String> = None;
        let stats_site = (
            self.settings.stats_site_name.clone(),
            self.settings.stats_site_url.clone(),
        );
        let related_ok = self.related_search_offered();
        // The rows, and the children of those expanded (`CSearchListCtrl`'s
        // tree), each after its parent.
        let results_shown: Vec<SearchResult> = self
            .search_results
            .iter()
            .filter(|r| match r.parent {
                None => self.result_shown(r),
                Some(p) => self.results_expanded.contains(&p),
            })
            .cloned()
            .collect();
        let mut expand: Option<(Vec<u32>, bool)> = None;
        let parents: Vec<u32> = self
            .search_results
            .iter()
            .filter(|r| r.child_count > 0)
            .map(|r| r.ecid)
            .collect();
        let results = &results_shown;
        let expanded = &self.results_expanded;
        let dbl = table::show_grouped(
            ui,
            "results",
            &mut self.search_table,
            results,
            sr_id,
            &cols,
            |ui, r, sel| {
                // `MP_EXPANDALL`, `MP_COLLAPSEALL`, and the one row.
                if r.child_count > 0 {
                    let open = expanded.contains(&r.ecid);
                    if ui
                        .button(if open { "Collapse" } else { "Expand" })
                        .clicked()
                    {
                        expand = Some((vec![r.ecid], !open));
                        ui.close_menu();
                    }
                }
                if !parents.is_empty() {
                    if ui.button("Expand all").clicked() {
                        expand = Some((parents.clone(), true));
                        ui.close_menu();
                    }
                    if ui.button("Collapse all").clicked() {
                        expand = Some((parents.clone(), false));
                        ui.close_menu();
                    }
                    ui.separator();
                }
                let chosen: Vec<&SearchResult> =
                    results.iter().filter(|r| sel.contains(&sr_id(r))).collect();
                if ui.button("Download").clicked() {
                    dl = Some(chosen.iter().map(|r| r.hash).collect::<Vec<_>>());
                    ui.close_menu();
                }
                // `MP_MENU_CATS`: into a category named here, Main first.
                ui.add_enabled_ui(categories.len() > 1, |ui| {
                    ui.menu_button("Download in category", |ui| {
                        for c in &categories {
                            let name = if c.index == 0 {
                                "Main"
                            } else {
                                c.title.as_str()
                            };
                            if ui.button(name).clicked() {
                                dl_in = Some((chosen.iter().map(|r| r.hash).collect(), c.index));
                                ui.close_menu();
                            }
                        }
                    })
                });
                // Singular or plural, as the results chosen.
                let single = chosen.len() == 1;
                if ui
                    .button(if single {
                        "Copy ed2k link"
                    } else {
                        "Copy ed2k links"
                    })
                    .clicked()
                {
                    copy_links = Some(
                        chosen
                            .iter()
                            .map(|r| result_link(r))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                    ui.close_menu();
                }
                if ui
                    .button(if single {
                        "Copy magnet link"
                    } else {
                        "Copy magnet links"
                    })
                    .clicked()
                {
                    copy_links = Some(
                        chosen
                            .iter()
                            .map(|r| model::magnet_link(&r.name, &r.hash, r.size))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                    ui.close_menu();
                }
                // `MP_GETCOMMENTS`: what others say of it, for one
                // result (it opens one window).
                if ui
                    .add_enabled(
                        single && !r.comments.is_empty(),
                        egui::Button::new("Show all comments"),
                    )
                    .on_disabled_hover_text(if single {
                        "Nobody has commented on it"
                    } else {
                        "For one result at a time"
                    })
                    .clicked()
                {
                    comments = Some(crate::details::result_comments(r));
                    ui.close_menu();
                }
                ui.separator();
                // `OnRelatedSearch`: the files like these, asked of the
                // server we are on, when it answers such searches.
                if ui
                    .add_enabled(
                        related_ok,
                        egui::Button::new("Search related files (eD2k, local server)"),
                    )
                    .on_disabled_hover_text("The server we are connected to does not offer it")
                    .clicked()
                {
                    related = Some(chosen.iter().map(|r| r.hash).collect::<Vec<_>>());
                    ui.close_menu();
                }
                if let Some(h) = stats_site_item(ui, &stats_site, chosen.first().map(|r| r.hash)) {
                    stats_page = Some(h);
                }
            },
            |r| r.parent.map(u64::from),
        );
        if comments.is_some() {
            self.details = comments;
        }
        if let Some((ids, open)) = expand {
            for id in ids {
                if open {
                    self.results_expanded.insert(id);
                } else {
                    self.results_expanded.remove(&id);
                }
            }
        }
        if let Some(url) = stats_page {
            if let Err(e) = crate::local::open_url_in(&self.settings.browser, &url) {
                self.notify(false, e);
            }
        }
        if let Some(hashes) = related {
            self.related_search(&hashes);
        }
        // `CSearchListCtrl::OnItemActivated`: a result with other names
        // opened or closed, any other downloaded.
        if let Some(r) = dbl.and_then(|i| results.get(i)) {
            if r.child_count > 0 {
                if !self.results_expanded.remove(&r.ecid) {
                    self.results_expanded.insert(r.ecid);
                }
            } else {
                dl = Some(vec![r.hash]);
            }
        }
        // Enter: the selected results downloaded, as a double-click does.
        if dl.is_none() && self.keys_free && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            let chosen: Vec<model::Hash> = results
                .iter()
                .filter(|r| self.search_table.selected.contains(&sr_id(r)))
                .map(|r| r.hash)
                .collect();
            if !chosen.is_empty() {
                dl = Some(chosen);
            }
        }
        if let Some(h) = dl {
            self.download(h);
        }
        if let Some((h, cat)) = dl_in {
            self.download_in(h, cat);
        }
        if let Some(text) = copy_links {
            copy(ui, text);
            self.notify(true, "Link copied");
        }
    }

    /// Whether a search result passes the list's filter and its options.
    fn result_shown(&self, r: &SearchResult) -> bool {
        result_passes(
            &self.results_filter,
            self.results_invert,
            self.results_hide_known && !self.queued_here.contains(&r.hash),
            r,
        ) && !(self.results_hide_fake
            && !self.queued_here.contains(&r.hash)
            && reported_fake(r, &self.search_results))
            && !(self.results_complete_only
                && self.search.kind != model::SearchKind::Kad
                && root_of(r, &self.search_results).complete_sources == 0)
            && !(self.results_hide_programs && named_program(r, &self.search_results))
            && !(self.results_hide_cancelled
                && !self.queued_here.contains(&r.hash)
                && cancelled(r, &self.search_results))
    }

    fn download(&mut self, hashes: Vec<model::Hash>) {
        self.download_in(hashes, self.search_category);
    }

    /// Download into category `cat`, while it still exists (else none).
    fn download_in(&mut self, hashes: Vec<model::Hash>, cat: u32) {
        self.queued_here.extend(hashes.iter().copied());
        let n = hashes.len();
        let cat = self
            .categories
            .iter()
            .find(|c| c.index == cat)
            .map_or(0, |c| c.index);
        self.worker.job(move |c| {
            c.download_search_results(&hashes, cat)
                .map(|()| format!("Queued {n} download(s)"))
        });
    }

    // ----------------------------------------------------- Statistics ---

    pub fn statistics_page(&mut self, ui: &mut Ui) {
        let Some(s) = self.stats.clone() else {
            ui.label("Waiting for statistics…");
            return;
        };
        let graph_h = (ui.available_height() * 0.5).max(180.0);
        ui.horizontal(|ui| {
            for k in crate::app::GraphKind::ALL {
                ui.selectable_value(&mut self.graph_kind, k, k.label());
            }
            ui.separator();
            ui.label("over the last");
            let span = self.graph_span;
            egui::ComboBox::from_id_salt("graph_span")
                .selected_text(
                    crate::app::GRAPH_SPANS
                        .iter()
                        .find(|s| s.0 == span)
                        .map_or("10 minutes", |s| s.1),
                )
                .show_ui(ui, |ui| {
                    for (secs, label) in crate::app::GRAPH_SPANS {
                        ui.selectable_value(&mut self.graph_span, secs, label);
                    }
                });
            // The lines' colours, first, second and third line of each
            // graph (`CStatisticsDlg`'s colour list).
            ui.separator();
            ui.label("colours");
            for c in self.settings.graph_colours.iter_mut() {
                ui.color_edit_button_srgb(c);
            }
            if ui
                .small_button("↺")
                .on_hover_text("The colours as they were")
                .clicked()
            {
                self.settings.graph_colours = crate::app::GRAPH_COLOURS;
            }
            if self.graph_kind == crate::app::GraphKind::Connections {
                ui.separator();
                ui.label("scale");
                ui.add(egui::DragValue::new(&mut self.settings.connections_scale).range(2..=200))
                    .on_hover_text("The connections shown at the top of the graph, at least");
            }
            // aMule's graph "Update delay" (`StatGraphsInterval`).
            ui.separator();
            ui.label("new points every");
            if ui
                .add(
                    egui::DragValue::new(&mut self.settings.graph_seconds)
                        .range(0..=120)
                        .custom_formatter(|v, _| {
                            if v == 0.0 {
                                "never".to_owned()
                            } else {
                                format!("{v} s")
                            }
                        }),
                )
                .on_hover_text("How often the graphs ask the daemon for new points (0: they stop)")
                .changed()
            {
                self.worker.set_graph_every(self.settings.graph_seconds);
            }
            if self.graph_kind.has_running_average() {
                ui.separator();
                ui.label("running average over");
                ui.add(
                    egui::DragValue::new(&mut self.settings.average_minutes)
                        .range(1..=100)
                        .suffix(" min"),
                );
            }
        });
        let shown = crate::app::in_span(&self.history, self.graph_span);
        let kind = self.graph_kind;
        // The points shown, for a spreadsheet.
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!shown.is_empty(), egui::Button::new("Copy as CSV"))
                .on_hover_text("The points shown, a row each")
                .clicked()
            {
                copy(ui, crate::app::graph_csv(kind, &shown));
                self.notify(true, format!("{} point(s) copied", shown.len()));
            }
        });
        let averages = self
            .graph_session
            .map(|t| kind.averages(&t))
            .unwrap_or_default();
        // The lines' colours, as chosen (aMule's graph colours).
        let colours = self.settings.graph_colours;
        let line_colours: [Color32; 3] = colours.map(|[r, g, b]| Color32::from_rgb(r, g, b));
        // aMule's "Connections Graph Scale" (`VariousStatisticsMaxValue`):
        // the connections graph's height at least that many.
        let top = if kind == crate::app::GraphKind::Connections {
            f64::from(self.settings.connections_scale)
        } else {
            0.0
        };
        Plot::new(("graph", kind.label()))
            .height(graph_h)
            .legend(Legend::default())
            .allow_drag(false)
            .allow_zoom(false)
            .allow_scroll(false)
            .include_y(0.0)
            .include_y(top)
            .y_axis_label(kind.unit())
            .x_axis_formatter(|m, _| {
                let s = m.value.max(0.0) as u64;
                if s >= 3600 {
                    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
                } else {
                    format!("{}:{:02}", s / 60, s % 60)
                }
            })
            .show(ui, |p| {
                for (i, (name, value)) in kind.lines().iter().enumerate() {
                    let points: PlotPoints =
                        shown.iter().map(|g| [g.timestamp, value(g)]).collect();
                    p.line(
                        Line::new(points)
                            .name(*name)
                            .color(line_colours[i % line_colours.len()])
                            .width(2.0_f32),
                    );
                }
                // The running averages, thinner, in their line's colour.
                if kind.has_running_average() {
                    let from = shown.first().map_or(0.0, |g| g.timestamp);
                    let window = f64::from(self.settings.average_minutes.max(1)) * 60.0;
                    for (i, (name, value)) in kind.lines().iter().enumerate() {
                        let avg: PlotPoints =
                            crate::app::running_average(&self.history, *value, window)
                                .into_iter()
                                .filter(|p| p[0] >= from)
                                .collect();
                        p.line(
                            Line::new(avg)
                                .name(format!("{name} (running average)"))
                                .color(line_colours[i % line_colours.len()].gamma_multiply(0.6))
                                .width(1.0_f32),
                        );
                    }
                }
                // The session's averages (`EC_TAG_STATSGRAPH_SESSION_*`),
                // dashed in their line's colour.
                for (i, (name, v)) in averages.iter().enumerate() {
                    p.hline(
                        HLine::new(*v)
                            .name(*name)
                            .color(line_colours[i % line_colours.len()].gamma_multiply(0.7))
                            .style(LineStyle::dashed_loose()),
                    );
                }
            });
        if let Some(t) = self.graph_session.filter(|t| t.averages().is_some()) {
            let (down, up, kad) = t.averages().unwrap_or_default();
            ui.label(
                RichText::new(format!(
                    "Session average over {}: download {}, upload {}, {:.0} Kad nodes",
                    fmt::duration(t.seconds as u64),
                    fmt::speed((down * 1024.0) as u64),
                    fmt::speed((up * 1024.0) as u64),
                    kad
                ))
                .weak(),
            );
        }
        ui.add_space(8.0);

        let row = |ui: &mut Ui, k: &str, v: String| {
            ui.label(k);
            right(ui, v);
            ui.end_row();
        };
        ui.columns(3, |cols| {
            cols[0].strong("Transfer");
            egui::Grid::new("st_xfer")
                .striped(true)
                .num_columns(2)
                .show(&mut cols[0], |ui| {
                    row(
                        ui,
                        "Download speed",
                        format!("{} (limit {})", fmt::speed(s.dl_speed), limit(s.dl_limit)),
                    );
                    row(
                        ui,
                        "Upload speed",
                        format!("{} (limit {})", fmt::speed(s.ul_speed), limit(s.ul_limit)),
                    );
                    row(
                        ui,
                        "Overhead down / up",
                        format!(
                            "{} / {}",
                            fmt::speed(s.dl_overhead),
                            fmt::speed(s.ul_overhead)
                        ),
                    );
                    row(ui, "Session received", fmt::bytes(s.session_received));
                    row(ui, "Session sent", fmt::bytes(s.session_sent));
                    row(ui, "Total received", fmt::bytes(s.total_received));
                    row(ui, "Total sent", fmt::bytes(s.total_sent));
                });
            cols[1].strong("Connection");
            egui::Grid::new("st_conn")
                .striped(true)
                .num_columns(2)
                .show(&mut cols[1], |ui| {
                    row(ui, "Uptime", fmt::duration(s.uptime_secs));
                    row(ui, "Active connections", s.active_connections.to_string());
                    row(ui, "Upload queue", s.queue_len.to_string());
                    row(ui, "Found sources", s.total_sources.to_string());
                    row(ui, "Banned clients", s.banned.to_string());
                    row(
                        ui,
                        "eD2k ID",
                        if s.conn.ed2k_connected() {
                            s.conn.ed2k_id.to_string()
                        } else {
                            "—".into()
                        },
                    );
                    row(
                        ui,
                        "Kad ID",
                        s.conn.kad_id.clone().unwrap_or_else(|| "—".into()),
                    );
                });
            cols[2].strong("Networks");
            egui::Grid::new("st_net")
                .striped(true)
                .num_columns(2)
                .show(&mut cols[2], |ui| {
                    row(
                        ui,
                        "eD2k users / files",
                        format!("{} / {}", s.ed2k_users, s.ed2k_files),
                    );
                    row(
                        ui,
                        "Kad users / files",
                        format!("{} / {}", s.kad_users, s.kad_files),
                    );
                    row(ui, "Kad nodes", s.kad_nodes.to_string());
                    row(ui, "Shared files", s.shared_files.to_string());
                    row(
                        ui,
                        "Temp free space",
                        s.temp_free.map_or("—".into(), fmt::bytes),
                    );
                    row(
                        ui,
                        "Incoming free space",
                        s.incoming_free.map_or("—".into(), fmt::bytes),
                    );
                    // The daemon's own load, when it tells it.
                    if let Some(cpu) = s.cpu_text() {
                        row(ui, "Daemon CPU time", cpu);
                    }
                    if let Some(rss) = s.resident_bytes {
                        row(ui, "Daemon memory", fmt::bytes(rss));
                    }
                });
        });
        // aMule's statistics tree (`StatisticsDlg`'s tree), as the daemon
        // keeps it.
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Statistics tree");
            if let Some(tree) = &self.stats_tree {
                if ui
                    .small_button("Copy")
                    .on_hover_text("Copy the whole tree as text")
                    .clicked()
                {
                    let text = tree_text(tree);
                    copy(ui, text);
                    self.notify(true, "Statistics copied");
                }
            }
            ui.separator();
            // aMule's "Client versions to show" (`MaxClientVersions`),
            // sent with the request (`EC_TAG_STATTREE_CAPPING`).
            ui.label("Client versions shown:");
            let r = ui
                .add(
                    egui::DragValue::new(&mut self.settings.client_versions)
                        .range(0..=255)
                        .custom_formatter(|v, _| {
                            if v == 0.0 {
                                "all".to_owned()
                            } else {
                                format!("{v}")
                            }
                        })
                        .custom_parser(|t| {
                            let t = t.trim();
                            if t.eq_ignore_ascii_case("all") {
                                Some(0.0)
                            } else {
                                t.parse().ok()
                            }
                        }),
                )
                .on_hover_text("How many versions of each client the tree lists (0: all)");
            if r.changed() {
                self.worker.set_tree_cap(self.settings.client_versions);
            }
            // aMule's tree "Update delay" (`statsInterval`).
            ui.separator();
            ui.label("Read every");
            if ui
                .add(
                    egui::DragValue::new(&mut self.settings.tree_seconds)
                        .range(5..=100)
                        .suffix(" s"),
                )
                .on_hover_text("How often the tree is read again while it is shown")
                .changed()
            {
                self.worker.set_tree_every(self.settings.tree_seconds);
            }
        });
        match &self.stats_tree {
            None => {
                ui.label("Waiting for the statistics tree…");
            }
            Some(tree) => {
                egui::ScrollArea::vertical()
                    .id_salt("stats_tree")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (i, n) in tree.children.iter().enumerate() {
                            stat_node(ui, n, &i.to_string(), 0);
                        }
                    });
            }
        }
    }
}

fn limit(bytes_per_sec: u64) -> String {
    if bytes_per_sec == 0 {
        "none".into()
    } else {
        fmt::speed(bytes_per_sec)
    }
}

/// The statistics tree as text, a line a node, each level indented by
/// two spaces (the root's own label left out, as on the page).
fn tree_text(root: &remule_ec::stattree::StatNode) -> String {
    fn walk(n: &remule_ec::stattree::StatNode, depth: usize, out: &mut String) {
        out.push_str(&"  ".repeat(depth));
        out.push_str(&n.label);
        out.push('\n');
        for c in &n.children {
            walk(c, depth + 1, out);
        }
    }
    let mut out = String::new();
    for c in &root.children {
        walk(c, 0, &mut out);
    }
    out
}

/// A node of the statistics tree: a branch that opens, or a line.
fn stat_node(ui: &mut Ui, n: &remule_ec::stattree::StatNode, path: &str, depth: usize) {
    if n.children.is_empty() {
        // The exact figures the daemon tells beside the text, on hover;
        // the line or its value copied from its menu.
        let mut r = ui.label(&n.label);
        let detail = n.detail();
        if !detail.is_empty() {
            r = r.on_hover_text(detail);
        }
        r.context_menu(|ui| {
            if ui.button("Copy line").clicked() {
                ui.ctx().copy_text(n.label.clone());
                ui.close_menu();
            }
            if let Some(raw) = &n.raw {
                if ui.button("Copy exact value").clicked() {
                    ui.ctx().copy_text(raw.clone());
                    ui.close_menu();
                }
            }
        });
        return;
    }
    egui::CollapsingHeader::new(&n.label)
        .id_salt(format!("stat/{path}"))
        .default_open(depth == 0)
        .show(ui, |ui| {
            for (i, c) in n.children.iter().enumerate() {
                stat_node(ui, c, &format!("{path}/{i}"), depth + 1);
            }
        });
}

/// What a client list's filter looks in: the name, the software, the
/// address, the files it is sent and asks for.
fn client_filter_text(c: &remule_ec::updates::Peer) -> String {
    format!(
        "{} {} {} {} {}",
        c.name,
        c.software_text(),
        c.address(),
        c.upload_file,
        c.remote_filename
    )
}

/// What the friends' filter looks in: the name, the address, the hash.
fn friend_filter_text(f: &remule_ec::updates::Friend) -> String {
    format!(
        "{} {} {}",
        f.name,
        f.address(),
        f.hash.map(|h| model::hash_hex(&h)).unwrap_or_default()
    )
}

/// The downloads shown, summed: how many, their size and what is done of
/// it, the speed, the sources and those transferring.
/// What double-clicking a download opens: the completed file, or the
/// `.part` of one aMule would preview, when the daemon is this machine and
/// the file is there.
pub fn openable_download(f: &PartFile, dir: Option<String>) -> Option<std::path::PathBuf> {
    let dir = dir?;
    let path = if f.is_complete() {
        crate::local::completed_file(true, &dir, &f.name)
    } else {
        crate::local::preview_available(&f.name, f.size, f.bars.as_ref().map(|b| b.gaps.as_slice()))
            .ok()
            .and_then(|()| crate::local::part_file(&dir, &f.file_name, f.part_met_id))
    }?;
    path.exists().then_some(path)
}

/// The Preview entry's label, as `CDownloadListCtrl` sets it: the `.part`
/// file named ("Preview [001.part]"), or "Open the file" once complete.
pub fn preview_label(f: &PartFile) -> String {
    if f.is_complete() {
        return "Open the file".to_owned();
    }
    let part = if f.file_name.is_empty() {
        format!("{:03}.part", f.part_met_id)
    } else {
        f.file_name.clone()
    };
    format!("Preview [{part}]")
}

/// The name a saved log is offered under: timestamped (UTC), so saves
/// sit side by side.
pub fn log_file_name(now: u64) -> String {
    let stamp: String = crate::fmt::date(now)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let (day, time) = stamp.split_at(stamp.len().min(8));
    format!("remule-log-{day}-{time}{:02}.txt", now % 60)
}

/// Whether a remuled daemon is the same version as this GUI; None for
/// another daemon (the C++ amuled has its own numbering).
pub fn same_version(daemon: &str, ours: &str) -> Option<bool> {
    let v = daemon.strip_prefix("remuled ")?;
    Some(v.trim() == ours)
}

/// A Kad node to start from, checked as `CKadDlg::OnBnClickedBootstrapClient`
/// checks it: a dotted IPv4 address (not 0.0.0.0) and a port.
pub fn kad_node_check(s: &str) -> Result<([u8; 4], u16), &'static str> {
    let s = s.trim();
    let (ip, port) = s.rsplit_once(':').unwrap_or((s, ""));
    let ip: std::net::Ipv4Addr = ip
        .trim()
        .parse()
        .ok()
        .filter(|ip: &std::net::Ipv4Addr| !ip.is_unspecified())
        .ok_or("Invalid ip to bootstrap")?;
    let port: u16 = port
        .trim()
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or("Invalid port to bootstrap")?;
    Ok((ip.octets(), port))
}

/// A server to add, checked as `CServerWnd::OnBnClickedAddserver` checks
/// it: a host or address, and a port from 1 to 65535.
pub fn server_addr_check(addr: &str) -> Result<(), &'static str> {
    let addr = addr.trim();
    let (host, port) = addr.rsplit_once(':').unwrap_or((addr, ""));
    if host.trim().is_empty() {
        return Err("Server not added: No IP or hostname specified.");
    }
    match port.trim().parse::<u16>() {
        Ok(p) if p > 0 => Ok(()),
        _ => Err("Server not added: Invalid server-port specified."),
    }
}

/// A search's maximum size as aMule takes it: Err(0) when it is below the
/// minimum (and not none), to be ignored with a warning.
pub fn sizes_checked(min: u64, max: u64) -> Result<u64, u64> {
    if max != 0 && max < min {
        Err(0)
    } else {
        Ok(max)
    }
}

/// The completed downloads among `files`, as the shared files they
/// became (by hash): what deleting them from disk addresses.
pub fn completed_shared(files: &[&PartFile], shared: &[SharedFile]) -> Vec<SharedFile> {
    files
        .iter()
        .filter(|f| f.is_complete())
        .filter_map(|f| shared.iter().find(|s| s.hash == f.hash).cloned())
        .collect()
}

/// `CCommentDialog::MenuLabel`: Add, or Edit once there is a comment or
/// a rating.
pub fn comment_menu_label(f: Option<&SharedFile>) -> &'static str {
    match f {
        Some(f) if !f.comment.is_empty() || f.rating > 0 => "Edit comment/rating…",
        _ => "Add comment/rating…",
    }
}

/// The priority a menu checks: Auto for one the daemon sets itself (told
/// with 10 added), else the one set.
pub fn priority_checked(priority: u64) -> u8 {
    if priority >= 10 {
        model::PR_AUTO
    } else {
        priority as u8
    }
}

pub fn downloads_totals(files: &[PartFile]) -> String {
    let size: u64 = files.iter().map(|f| f.size).sum();
    let done: u64 = files.iter().map(|f| f.completed.min(f.size)).sum();
    let speed: u64 = files.iter().map(|f| f.speed).sum();
    let sources: u64 = files.iter().map(|f| f.sources).sum();
    let xfer: u64 = files.iter().map(|f| f.sources_xfer).sum();
    let pct = if size == 0 {
        0.0
    } else {
        done as f64 * 100.0 / size as f64
    };
    format!(
        "{} download(s): {} of {} ({pct:.1}%), {}; {sources} source(s), {xfer} transferring",
        files.len(),
        fmt::bytes(done),
        fmt::bytes(size),
        fmt::speed(speed),
    )
}

/// The shared files shown, summed: a line (how many, their size, the
/// upload speed now) and, for its hover, their uploads this session and
/// in all.
pub fn shared_totals(files: &[&SharedFile]) -> (String, String) {
    let sum = |f: fn(&SharedFile) -> u64| files.iter().map(|x| f(x)).sum::<u64>();
    let line = format!(
        "{} files · {} · ↑ {}",
        files.len(),
        fmt::bytes(sum(|f| f.size)),
        fmt::speed(sum(|f| f.upload_speed))
    );
    let more = format!(
        "This session: {} requested, {} accepted, {} sent\n\
         In all: {} requested, {} accepted, {} sent\n\
         Now: {} uploading, {} waiting",
        sum(|f| f.requests),
        sum(|f| f.accepts),
        fmt::bytes(sum(|f| f.transferred)),
        sum(|f| f.requests_all),
        sum(|f| f.accepts_all),
        fmt::bytes(sum(|f| f.transferred_all)),
        sum(|f| f.uploading),
        sum(|f| f.on_queue),
    );
    (line, more)
}

/// `RELATED_SEARCH_PREFIX`: a search for files related to others, by
/// their hashes (`related::HASH::HASH`).
pub const RELATED_PREFIX: &str = "related::";

/// `SRV_TCPFLG_RELATEDSEARCH`: the server answers related-files searches.
const SRV_TCPFLG_RELATEDSEARCH: u64 = 0x40;

/// The words of a related-files search: the prefix, then each file's hash
/// in hex, `::` between them (`OnRelatedSearch`).
pub fn related_query(hashes: &[model::Hash]) -> String {
    let joined: Vec<String> = hashes.iter().map(model::hash_hex).collect();
    format!("{RELATED_PREFIX}{}", joined.join("::"))
}

/// "Get NAME for this file" (`MP_RAZORSTATS`), when a site is set: the
/// page to open for `hash` once clicked.
fn stats_site_item(
    ui: &mut Ui,
    site: &(String, String),
    hash: Option<model::Hash>,
) -> Option<String> {
    let (name, url) = site;
    let hash = hash?;
    if name.trim().is_empty() || url.trim().is_empty() {
        return None;
    }
    if ui
        .button(format!("Get {} for this file", name.trim()))
        .clicked()
    {
        ui.close_menu();
        return Some(crate::local::stats_url(url, &model::hash_hex(&hash)));
    }
    None
}

/// A known file's upload figures, as `CKnownFile::GetFeedback` reads
/// them: session's and all time's.
#[derive(Clone, Copy, Default)]
pub struct UploadFigures {
    pub transferred: u64,
    pub transferred_all: u64,
    pub requests: u64,
    pub requests_all: u64,
    pub accepts: u64,
    pub accepts_all: u64,
    pub on_queue: u64,
    pub complete_sources: u64,
}

impl UploadFigures {
    pub fn of(f: &SharedFile) -> UploadFigures {
        UploadFigures {
            transferred: f.transferred,
            transferred_all: f.transferred_all,
            requests: f.requests,
            requests_all: f.requests_all,
            accepts: f.accepts,
            accepts_all: f.accepts_all,
            on_queue: f.on_queue,
            complete_sources: f.complete_sources,
        }
    }
}

/// `CKnownFile::GetFeedback`: a file's name, size, share ratio and upload
/// figures, a line each.
pub fn known_feedback(name: &str, size: u64, u: UploadFigures) -> String {
    let ratio = if size == 0 {
        0.0
    } else {
        u.transferred_all as f64 / size as f64 * 100.0
    };
    format!(
        "File name: {name}\nFile size: {}\nShare ratio: {ratio:.2}%\n\
         Uploaded: {} ({})\nRequested: {} ({})\nAccepted: {} ({})\n\
         On Queue: {}\nComplete sources: {}\n",
        fmt::bytes(size),
        fmt::bytes(u.transferred),
        fmt::bytes(u.transferred_all),
        u.requests,
        u.requests_all,
        u.accepts,
        u.accepts_all,
        u.on_queue,
        u.complete_sources,
    )
}

/// `CPartFile::GetFeedback`: the known file's, then, while incomplete,
/// what is downloaded and the sources, then the status.
pub fn download_feedback(f: &PartFile, u: UploadFigures) -> String {
    let mut out = known_feedback(&f.name, f.size, u);
    if !f.is_complete() {
        let pct = if f.size == 0 {
            0.0
        } else {
            f.completed as f64 * 100.0 / f.size as f64
        };
        out += &format!(
            "Downloaded: {} ({pct:.2}%)\nSources: {}\n",
            fmt::bytes(f.completed),
            f.sources
        );
    }
    out + &format!("Status: {}\n", f.status_text())
}

/// The feedback of several files, as `OnGetFeedback` joins them: a
/// header naming who sends it, then each file's, a blank line between.
pub fn feedback(nick: &str, files: &[String]) -> String {
    let mut out = format!(
        "Feedback from: {nick} (remule-gui {})\n\n",
        env!("CARGO_PKG_VERSION")
    );
    out += &files.join("\n");
    out
}

/// What is asked before it is done: a window titled `title` asks
/// `question` over the `names` concerned; `button` does `job`.
pub struct Confirm {
    pub title: &'static str,
    pub question: String,
    pub names: Vec<String>,
    pub button: &'static str,
    pub job: crate::worker::Job,
}

/// A server's ed2k link, as `CServerListCtrl` copies it.
pub fn server_link(s: &Server) -> String {
    let ip = std::net::Ipv4Addr::from(s.ip);
    format!("ed2k://|server|{ip}|{}|/", s.port)
}

/// A search result's ed2k link.
pub fn result_link(r: &SearchResult) -> String {
    format!(
        "ed2k://|file|{}|{}|{}|/",
        r.name.replace('|', "_"),
        r.size,
        model::hash_hex(&r.hash)
    )
}

/// `CSearchListCtrl::IsFiltered`: the name matches the filter (or, with
/// `invert`, does not; an empty filter is no filter either way), and with
/// `hide_known` the file is new to us.
fn result_passes(filter: &str, invert: bool, hide_known: bool, r: &SearchResult) -> bool {
    let matched = filter.trim().is_empty() || table::matches(filter, &r.name) != invert;
    // A cancelled file is not known: "Hide canceled files" hides it, so
    // both on leave only new files (aMule-org #3047). One queued again is.
    matched && (!hide_known || matches!(r.status, 0 | 3))
}

/// aMule's `SearchRatingFilter::HidesGroup`: the file (judged by its parent
/// result, so a group is hidden whole) is rated 1, "Invalid / Corrupt /
/// Fake", or a Kad note on it is.
fn reported_fake(r: &SearchResult, results: &[SearchResult]) -> bool {
    let root = root_of(r, results);
    root.rating == 1 || root.comments.iter().any(|c| c.rating == 1)
}

/// aMule-org #3006's "Hide canceled files": only a download cancelled
/// (`CANCELED`), not one queued again after it (`QUEUEDCANCELED`), judged
/// by its parent result so a group is hidden whole (aMule-org #3047's
/// `SearchCanceledFilter::HidesGroup`).
fn cancelled(r: &SearchResult, results: &[SearchResult]) -> bool {
    root_of(r, results).status == 3
}

/// The result a name is another name of, or the result itself.
fn root_of<'a>(r: &'a SearchResult, results: &'a [SearchResult]) -> &'a SearchResult {
    r.parent
        .and_then(|p| results.iter().find(|x| x.ecid == p))
        .unwrap_or(r)
}

/// aMule-org #2993's "Hide programs": the file, or any other name of it,
/// has a program's suffix.
fn named_program(r: &SearchResult, results: &[SearchResult]) -> bool {
    use ed2k_types::tags::FileType;
    let root = root_of(r, results);
    let program = |x: &SearchResult| FileType::of_name(&x.name) == Some(FileType::Program);
    program(root)
        || results
            .iter()
            .any(|x| x.parent == Some(root.ecid) && program(x))
}

/// A search result's colour, as aMule's search list has it: green for a
/// file we have, red for one downloading, purple for one cancelled; the
/// rest bluer the more sources they have.
fn result_colour(r: &SearchResult, ui: &Ui) -> Color32 {
    result_palette(r.status, r.sources, ui.visuals().dark_mode)
}

/// `CSearchListModel`'s palette: by `CSearchFile::DownloadStatus` and the
/// sources, on a dark list or a light one.
fn result_palette(status: u64, sources: u64, dark: bool) -> Color32 {
    let rgb = Color32::from_rgb;
    match (status, dark) {
        // DOWNLOADED
        (1, true) => rgb(80, 220, 80),
        (1, false) => rgb(0, 160, 0),
        // QUEUED, QUEUEDCANCELED
        (2 | 4, true) => rgb(255, 100, 100),
        (2 | 4, false) => rgb(220, 0, 0),
        // CANCELED
        (3, true) => rgb(255, 120, 200),
        (3, false) => rgb(180, 0, 180),
        _ => {
            let shift = sources.saturating_mul(5).min(180) as u8;
            if dark {
                rgb(255 - shift, 255 - shift, 255)
            } else {
                rgb(0, 0, shift)
            }
        }
    }
}

fn friend_id(f: &remule_ec::updates::Friend) -> u64 {
    u64::from(f.ecid)
}

/// "a.b.c.d:port" as the four bytes and the port.
/// A user hash typed: 32 hex digits, or none (all zero, as an unknown
/// one is sent); None for anything else.
pub(crate) fn parse_user_hash(s: &str) -> Option<model::Hash> {
    let s = s.trim();
    if s.is_empty() {
        return Some([0; 16]);
    }
    if s.len() != 32 || !s.is_ascii() {
        return None;
    }
    let mut h = [0u8; 16];
    for (i, b) in h.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(h)
}

pub(crate) fn parse_peer(s: &str) -> Option<([u8; 4], u16)> {
    let a: std::net::SocketAddrV4 = s.trim().parse().ok()?;
    Some((a.ip().octets(), a.port()))
}

impl App {
    /// aMule's Messages window: the conversations (`CChatWnd`) above, the
    /// friend list (`FriendListCtrl`) below: add a friend by address,
    /// remove one, give it the friend slot, view its files, write to it.
    pub fn messages_page(&mut self, ui: &mut Ui) {
        use remule_ec::updates::Friend;
        let height = (ui.available_height() * 0.55).max(160.0);
        let width = ui.available_width();
        let action = ui
            .allocate_ui(egui::vec2(width, height), |ui| {
                ui.set_min_height(height);
                crate::chat::panel(ui, &mut self.chat, self.chat_enabled)
            })
            .inner;
        match action {
            Some(crate::chat::ChatAction::Send(to, text)) => self.worker.chat_send(to, text),
            Some(crate::chat::ChatAction::Close(tos)) => {
                for to in tos {
                    self.worker.chat_close(to);
                }
            }
            Some(crate::chat::ChatAction::Browse { client, friend }) => {
                self.worker.job(move |c| {
                    match (client, friend) {
                        (Some(ecid), _) => c.client_browse(ecid),
                        (None, Some(ecid)) => c.friend_browse(ecid),
                        (None, None) => return Ok(String::new()),
                    }
                    .map(|_| "Asked for the peer's files: they come as a search".to_owned())
                });
            }
            Some(crate::chat::ChatAction::Captcha(to, id, text)) => {
                self.worker.chat_captcha(to, id, text)
            }
            Some(crate::chat::ChatAction::AddFriend {
                hash,
                ip,
                port,
                name,
            }) => {
                self.worker.job(move |c| {
                    c.friend_add_peer(hash, ip, port, &name)
                        .map(|()| "Friend added".to_owned())
                });
            }
            Some(crate::chat::ChatAction::Befriend(ecid)) => {
                self.worker.job(move |c| {
                    c.friend_add_client(ecid)
                        .map(|()| "Added to friends".to_owned())
                });
            }
            None => {}
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Friends");
            ui.separator();
            ui.label("Add:");
            let addr = ui.add(
                egui::TextEdit::singleline(&mut self.new_friend_addr)
                    .hint_text("ip:port")
                    .desired_width(150.0),
            );
            // "Add a friend" from the list's menu: the address to type.
            if std::mem::take(&mut self.add_friend_asked) {
                addr.request_focus();
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.new_friend_name)
                    .hint_text("name (optional)")
                    .desired_width(130.0),
            );
            // `CAddFriend`'s user hash: optional, 32 hex digits.
            ui.add(
                egui::TextEdit::singleline(&mut self.new_friend_hash)
                    .hint_text("user hash (optional)")
                    .desired_width(150.0),
            );
            let peer = parse_peer(&self.new_friend_addr);
            let hash = parse_user_hash(&self.new_friend_hash);
            if ui
                .add_enabled(
                    peer.is_some() && hash.is_some(),
                    egui::Button::new("Add friend"),
                )
                .on_disabled_hover_text(
                    "An address as ip:port, and a user hash of 32 hex digits or none",
                )
                .clicked()
            {
                if let (Some((ip, port)), Some(hash)) = (peer, hash) {
                    let name = self.new_friend_name.trim().to_owned();
                    self.worker.job(move |c| {
                        c.friend_add_peer(hash, ip, port, &name)
                            .map(|()| "Friend added".to_owned())
                    });
                }
                self.new_friend_addr.clear();
                self.new_friend_name.clear();
                self.new_friend_hash.clear();
            }
        });
        ui.separator();
        let cols: Vec<Col<Friend>> = vec![
            Col {
                title: "Name",
                width: Column::remainder().at_least(160.0).clip(true),
                cmp: |a, b| by_name(&a.name, &b.name),
                show: |ui, f| {
                    let name = if f.name.is_empty() {
                        "(no name yet)"
                    } else {
                        &f.name
                    };
                    // `CFriendListCtrl::GetItemAttr`: a friend linked to a
                    // client the daemon sees now, in blue.
                    let mut t = RichText::new(name);
                    if f.client != 0 {
                        t = t.color(if ui.visuals().dark_mode {
                            Color32::from_rgb(120, 170, 255)
                        } else {
                            Color32::BLUE
                        });
                    }
                    ui.label(t);
                },
            },
            Col {
                title: "Address",
                width: Column::initial(150.0),
                cmp: |a, b| (a.ip, a.port).cmp(&(b.ip, b.port)),
                show: |ui, f| {
                    ui.label(f.address());
                },
            },
            Col {
                title: "User hash",
                width: Column::initial(250.0),
                cmp: |a, b| a.hash.cmp(&b.hash),
                show: |ui, f| {
                    ui.monospace(f.hash.map(|h| model::hash_hex(&h)).unwrap_or_default());
                },
            },
            Col {
                title: "Connected",
                width: Column::initial(80.0),
                cmp: |a, b| a.connected.cmp(&b.connected),
                show: |ui, f| {
                    ui.label(if f.connected { "yes" } else { "" });
                },
            },
            Col {
                title: "Friend slot",
                width: Column::initial(80.0),
                cmp: |a, b| a.friend_slot.cmp(&b.friend_slot),
                show: |ui, f| {
                    ui.label(if f.friend_slot { "yes" } else { "" });
                },
            },
        ];
        let mut remove = None;
        let mut slot = None;
        let mut browse = None;
        let mut add_friend = false;
        let mut friend_details = None;
        let clients = &self.clients;
        let mut write = None;
        let chat = self.chat_enabled;
        if self.friends.is_empty() {
            ui.label("No friends yet. Add one by address, as ip:port.");
        } else {
            let shown = self
                .friends
                .iter()
                .filter(|f| table::matches(&self.friends_filter, &friend_filter_text(f)))
                .count();
            let total = self.friends.len();
            ui.horizontal(|ui| {
                table::filter_box(ui, "friends_filter", &mut self.friends_filter, shown, total);
            });
        }
        let friends: Vec<remule_ec::updates::Friend> = self
            .friends
            .iter()
            .filter(|f| table::matches(&self.friends_filter, &friend_filter_text(f)))
            .cloned()
            .collect();
        let friends = &friends;
        let dbl = table::show(
            ui,
            "friends",
            &mut self.friends_table,
            friends,
            friend_id,
            &cols,
            |ui, f, _sel| {
                if ui.button("Show details…").clicked() {
                    let c = clients.iter().find(|c| f.client != 0 && c.ecid == f.client);
                    friend_details = Some(crate::details::friend(f, c));
                    ui.close_menu();
                }
                if chat && ui.button("Send message").clicked() {
                    write = Some((
                        remule_ec::chat::ChatTarget::new(f.hash, f.ip, f.port),
                        f.name.clone(),
                    ));
                    ui.close_menu();
                }
                if ui.button("View files").clicked() {
                    browse = Some(f.ecid);
                    ui.close_menu();
                }
                // `MP_FRIENDSLOT`, checked while the friend holds it.
                let mut held = f.friend_slot;
                if ui.checkbox(&mut held, "Establish friend slot").clicked() {
                    slot = Some((f.ecid, held));
                    ui.close_menu();
                }
                if ui.button("Copy address").clicked() {
                    copy(ui, f.address());
                    ui.close_menu();
                }
                ui.separator();
                // `MP_ADDFRIEND`: another, by address.
                if ui.button("Add a friend…").clicked() {
                    add_friend = true;
                    ui.close_menu();
                }
                if ui.button("Remove friend").clicked() {
                    remove = Some(f.ecid);
                    ui.close_menu();
                }
            },
        );
        // `CFriendListCtrl::OnItemActivated`: a message to the friend.
        if let Some(f) = dbl.and_then(|i| friends.get(i)).filter(|_| chat) {
            write = Some((
                remule_ec::chat::ChatTarget::new(f.hash, f.ip, f.port),
                f.name.clone(),
            ));
        }
        if friend_details.is_some() {
            self.details = friend_details;
        }
        if add_friend {
            self.add_friend_asked = true;
        }
        if let Some(ecid) = browse {
            self.worker.job(move |c| {
                c.friend_browse(ecid)
                    .map(|_| "Asked for the friend's files: they come as a search".to_owned())
            });
        }
        if let Some((ecid, on)) = slot {
            self.worker
                .job(move |c| c.friend_slot(ecid, on).map(|()| String::new()));
        }
        if let Some(ecid) = remove {
            self.worker
                .job(move |c| c.friend_remove(ecid).map(|()| "Friend removed".to_owned()));
        }
        let gone: Vec<&remule_ec::updates::Friend> = self
            .friends
            .iter()
            .filter(|f| self.friends_table.selected.contains(&friend_id(f)))
            .collect();
        if !gone.is_empty() && table::delete_pressed(ui) {
            let ids: Vec<u32> = gone.iter().map(|f| f.ecid).collect();
            self.confirm = Some(Confirm {
                title: "Remove friends?",
                question: format!("Remove {} friend(s)?", gone.len()),
                names: gone
                    .iter()
                    .map(|f| {
                        if f.name.is_empty() {
                            f.address()
                        } else {
                            f.name.clone()
                        }
                    })
                    .collect(),
                button: "Remove friends",
                job: Box::new(move |c| {
                    for id in &ids {
                        c.friend_remove(*id)?;
                    }
                    Ok(format!("Removed {} friend(s)", ids.len()))
                }),
            });
        }
        if let Some((to, name)) = write {
            self.write_to(to, &name);
        }
    }
}

#[cfg(test)]
mod tree_tests {
    use remule_ec::stattree::StatNode;

    fn n(label: &str, children: Vec<StatNode>) -> StatNode {
        StatNode {
            key: None,
            raw: None,
            ratio: None,
            ratio_total: None,
            label: label.into(),
            children,
        }
    }

    /// A line a node, indented by its depth, the root left out.
    #[test]
    fn the_tree_is_copied_as_indented_lines() {
        let root = n(
            "root",
            vec![
                n("Uptime: 1h", vec![]),
                n(
                    "Transfer",
                    vec![n("Uploaded: 2 MB", vec![n("Session", vec![])])],
                ),
            ],
        );
        assert_eq!(
            super::tree_text(&root),
            "Uptime: 1h\nTransfer\n  Uploaded: 2 MB\n    Session\n"
        );
    }
}

#[cfg(test)]
mod state_tests {
    use super::StateFilter;
    use remule_ec::model::{PartFile, PS_COMPLETE, PS_PAUSED};

    /// The server menu as aMule sets it for the servers chosen.
    #[test]
    fn the_server_menu_follows_the_servers_chosen() {
        let sv = |n: u8, is_static: bool| remule_ec::model::Server {
            ip: [10, 0, 0, n],
            port: 4661,
            is_static,
            ..Default::default()
        };
        let (a, b) = (sv(1, false), sv(2, true));
        let on_a = Some(super::server_id(&a));
        let one = super::ServerMenu::of(&[&a], on_a);
        assert_eq!(
            (
                one.connect,
                one.connect_label,
                one.static_on,
                one.static_off
            ),
            (true, "Reconnect to server", true, false)
        );
        assert_eq!(
            super::ServerMenu::of(&[&b], on_a).connect_label,
            "Connect to server"
        );
        let both = super::ServerMenu::of(&[&a, &b], on_a);
        assert_eq!(
            (
                both.connect,
                both.static_on,
                both.static_off,
                both.copy_label
            ),
            (false, true, true, "Copy ed2k links")
        );
    }

    /// Preview names the .part file; a finished one is opened.
    #[test]
    fn preview_is_labelled_as_amule_labels_it() {
        let mut f = PartFile {
            part_met_id: 7,
            ..Default::default()
        };
        assert_eq!(super::preview_label(&f), "Preview [007.part]");
        f.file_name = "012.part".into();
        assert_eq!(super::preview_label(&f), "Preview [012.part]");
        f.status = PS_COMPLETE;
        assert_eq!(super::preview_label(&f), "Open the file");
    }

    /// Only finished downloads are deleted, as the shared files they are.
    #[test]
    fn finished_downloads_are_deleted_as_shared_files() {
        let pf = |h: u8, status: u64| PartFile {
            hash: [h; 16],
            status,
            ..Default::default()
        };
        let (done, going, gone) = (pf(1, PS_COMPLETE), pf(2, 0), pf(3, PS_COMPLETE));
        let shared: Vec<_> = [1u8, 2]
            .iter()
            .map(|&h| remule_ec::model::SharedFile {
                hash: [h; 16],
                ecid: u32::from(h),
                ..Default::default()
            })
            .collect();
        let out = super::completed_shared(&[&done, &going, &gone], &shared);
        assert_eq!(out.iter().map(|s| s.ecid).collect::<Vec<_>>(), [1]);
    }

    /// Nothing opens without a daemon here, or a file that is not there.
    #[test]
    fn a_download_opens_only_when_it_can() {
        let f = PartFile {
            status: PS_COMPLETE,
            path: "/nowhere".into(),
            name: "a.iso".into(),
            ..Default::default()
        };
        assert_eq!(super::openable_download(&f, None), None);
        assert_eq!(super::openable_download(&f, Some(f.path.clone())), None);
        let dir = std::env::temp_dir();
        let name = format!("remule-gui-open-{}.iso", std::process::id());
        std::fs::write(dir.join(&name), b"x").unwrap();
        let here = PartFile {
            path: dir.display().to_string(),
            name: name.clone(),
            ..f
        };
        assert_eq!(
            super::openable_download(&here, Some(here.path.clone())),
            Some(dir.join(&name))
        );
        // A daemon elsewhere whose folder is mapped here: opened from here.
        let maps = vec![crate::local::PathMapping {
            remote: "/daemon/incoming".into(),
            local: dir.display().to_string(),
        }];
        let remote = PartFile {
            path: "/daemon/incoming".into(),
            ..here
        };
        let mapped = crate::local::local_dir(false, &maps, &remote.path);
        assert_eq!(
            super::openable_download(&remote, mapped).map(|p| p.file_name().map(|n| n.to_owned())),
            Some(Some(std::ffi::OsString::from(&name)))
        );
        std::fs::remove_file(dir.join(&name)).unwrap();
    }

    /// Add until there is something to edit.
    #[test]
    fn the_comment_entry_says_add_or_edit() {
        let mut f = remule_ec::model::SharedFile::default();
        assert_eq!(super::comment_menu_label(Some(&f)), "Add comment/rating…");
        f.rating = 3;
        assert_eq!(super::comment_menu_label(Some(&f)), "Edit comment/rating…");
        assert_eq!(super::comment_menu_label(None), "Add comment/rating…");
    }

    /// remuled's version against ours; amuled's not compared.
    #[test]
    fn versions_are_compared_for_remuled() {
        assert_eq!(super::same_version("remuled 0.1.0", "0.1.0"), Some(true));
        assert_eq!(super::same_version("remuled 0.2.0", "0.1.0"), Some(false));
        assert_eq!(super::same_version("3.3.0", "0.1.0"), None);
    }

    /// A node needs an address and a port, each so told.
    #[test]
    fn a_kad_node_is_checked() {
        assert_eq!(
            super::kad_node_check(" 10.0.0.1:4672 "),
            Ok(([10, 0, 0, 1], 4672))
        );
        assert_eq!(
            super::kad_node_check("0.0.0.0:4672"),
            Err("Invalid ip to bootstrap")
        );
        assert_eq!(
            super::kad_node_check("host:4672"),
            Err("Invalid ip to bootstrap")
        );
        assert_eq!(
            super::kad_node_check("10.0.0.1:x"),
            Err("Invalid port to bootstrap")
        );
    }

    /// A server needs a host and a port, as aMule's form checks.
    #[test]
    fn a_server_to_add_is_checked() {
        assert_eq!(super::server_addr_check("srv.example.org:4661"), Ok(()));
        assert!(super::server_addr_check(":4661")
            .unwrap_err()
            .contains("No IP"));
        assert!(super::server_addr_check("10.0.0.1")
            .unwrap_err()
            .contains("port"));
        assert!(super::server_addr_check("10.0.0.1:0")
            .unwrap_err()
            .contains("port"));
        assert!(super::server_addr_check("10.0.0.1:70000")
            .unwrap_err()
            .contains("port"));
    }

    /// A maximum below the minimum is ignored; none is no limit.
    #[test]
    fn sizes_are_checked_as_amule_checks_them() {
        assert_eq!(super::sizes_checked(10, 5), Err(0));
        assert_eq!(super::sizes_checked(10, 0), Ok(0));
        assert_eq!(super::sizes_checked(5, 10), Ok(10));
    }

    /// A saved log is named by when it was saved.
    #[test]
    fn a_saved_log_is_named_by_its_time() {
        assert_eq!(
            super::log_file_name(86_400 + 3_661),
            "remule-log-19700102-010101.txt"
        );
    }

    /// A user hash is 32 hex digits, or left out.
    #[test]
    fn a_friends_hash_is_read() {
        assert_eq!(super::parse_user_hash(""), Some([0; 16]));
        assert_eq!(super::parse_user_hash(&"aB".repeat(16)), Some([0xab; 16]));
        assert_eq!(super::parse_user_hash("abc"), None);
        assert_eq!(super::parse_user_hash(&"zz".repeat(16)), None);
    }

    /// A tab counts its receiving downloads and all of them, when asked.
    #[test]
    fn category_tabs_count_as_amule_counts() {
        let a = PartFile {
            sources_xfer: 2,
            ..Default::default()
        };
        let b = PartFile::default();
        assert_eq!(
            super::category_tab_text("Films", &[&a, &b], true),
            "Films (1/2)"
        );
        assert_eq!(super::category_tab_text("Films", &[&a, &b], false), "Films");
    }

    /// A peer's place for our upload, as aMule words it.
    #[test]
    fn a_peers_upload_status() {
        use remule_ec::updates::{upload_state, Peer};
        let p = |state, pos| Peer {
            upload_state: state,
            waiting_position: pos,
            ..Default::default()
        };
        assert_eq!(
            super::upload_status_text(&p(upload_state::ON_QUEUE, 3)),
            "On Queue: 3"
        );
        assert_eq!(
            super::upload_status_text(&p(upload_state::ON_QUEUE, 0)),
            "Waiting for upload slot"
        );
        assert_eq!(
            super::upload_status_text(&p(upload_state::UPLOADING, 0)),
            "Uploading"
        );
        assert_eq!(super::upload_status_text(&p(upload_state::NONE, 0)), "None");
    }

    /// The time left with what is left, Unknown while nothing comes.
    #[test]
    fn the_time_left_says_what_is_left() {
        let f = PartFile {
            size: 2048,
            completed: 1024,
            ..Default::default()
        };
        assert_eq!(
            super::time_left_text(&f),
            format!("Unknown ({})", crate::fmt::bytes(1024))
        );
    }

    /// The sources' ratings averaged, whole; a comment alone marked.
    #[test]
    fn a_downloads_rating_is_marked() {
        let c = |rating, comment: &str| remule_ec::model::FileComment {
            rating,
            comment: comment.into(),
            ..Default::default()
        };
        let mut f = PartFile::default();
        assert_eq!(super::rating_mark(&f), None);
        f.comments = vec![c(0, "nice")];
        assert_eq!(super::rating_mark(&f).unwrap().0, "💬");
        f.comments = vec![c(5, ""), c(2, ""), c(0, "x")];
        let (mark, says) = super::rating_mark(&f).unwrap();
        assert_eq!(mark, "★3");
        assert!(says.contains("Fair") && says.contains("2 source"));
    }

    /// Another name stands out; case and no name do not.
    #[test]
    fn a_sources_other_name_is_told() {
        assert!(super::names_differ("b.iso", "a.iso"));
        assert!(!super::names_differ("A.ISO", "a.iso"));
        assert!(!super::names_differ("", "a.iso"));
    }

    /// aMule-org #2561: the Connection column names how a source's
    /// connection came about; blank before one, or from an older daemon.
    #[test]
    fn a_sources_connection_is_named() {
        let mut c = remule_ec::updates::Peer {
            connection_route: Some(0x04),
            ..Default::default()
        };
        assert_eq!(super::connection_text(&c), "Kad buddy callback (TCP, IPv4)");
        c.connection_route = None;
        assert_eq!(super::connection_text(&c), "");
    }

    /// A download takes its category's colour, unless none was chosen.
    #[test]
    fn downloads_take_their_categorys_colour() {
        let colours = [(1, 0x00FF_8000), (2, 0)];
        assert_eq!(
            super::colour_of(&colours, 1),
            Some(eframe::egui::Color32::from_rgb(255, 128, 0))
        );
        assert_eq!(super::colour_of(&colours, 2), None, "unset");
        assert_eq!(super::colour_of(&colours, 0), None, "no category");
    }

    /// The part number as aMule shows it, none once complete.
    #[test]
    fn the_part_number_is_shown_while_downloading() {
        let mut f = PartFile {
            part_met_id: 7,
            ..Default::default()
        };
        assert_eq!(super::part_text(&f), "007");
        f.status = PS_COMPLETE;
        assert_eq!(super::part_text(&f), "");
    }

    /// Auto checked for a priority the daemon sets itself.
    #[test]
    fn the_priority_set_is_checked() {
        use remule_ec::model::{PR_AUTO, PR_HIGH, PR_LOW};
        assert_eq!(super::priority_checked(u64::from(PR_HIGH)), PR_HIGH);
        assert_eq!(super::priority_checked(10 + u64::from(PR_LOW)), PR_AUTO);
    }

    /// The menu's entries as aMule enables them for the file clicked.
    #[test]
    fn a_downloads_menu_follows_its_state() {
        let g = |status: u64, stopped: bool| {
            let d = super::DownloadGates::of(&PartFile {
                status,
                stopped,
                ..Default::default()
            });
            (d.stop, d.pause, d.resume, d.cancel)
        };
        assert_eq!(g(0, false), (true, true, false, true), "downloading");
        assert_eq!(g(PS_PAUSED, false), (true, false, true, true), "paused");
        assert_eq!(g(PS_PAUSED, true), (false, false, true, true), "stopped");
        assert_eq!(g(4, false), (false, false, true, true), "in error");
        assert_eq!(g(5, false), (true, true, true, true), "out of space");
        assert_eq!(g(PS_COMPLETE, false), (false, false, false, false));
        assert_eq!(g(10, false), (false, false, false, false), "allocating");
    }

    /// As `CheckShowItemInGivenCat` sorts them: by state, by type, and
    /// All others only uncategorised ones in the All tab.
    #[test]
    fn the_view_filters_are_amules() {
        let f = |status: u64, xfer: u64, stopped: bool, name: &str| PartFile {
            status,
            sources_xfer: xfer,
            stopped,
            name: name.into(),
            ..Default::default()
        };
        let receiving = f(0, 2, false, "a.avi");
        let waiting = f(0, 0, false, "a.mp3");
        let paused = f(PS_PAUSED, 0, false, "a.zip");
        let stopped = f(PS_PAUSED, 0, true, "a.iso");
        let complete = f(PS_COMPLETE, 0, false, "a.jpg");
        let error = f(4, 0, false, "a.txt");
        let yes = |s: StateFilter, x: &PartFile| s.passes(x, 0);
        assert!(
            yes(StateFilter::Downloading, &receiving) && !yes(StateFilter::Waiting, &receiving)
        );
        assert!(yes(StateFilter::Waiting, &waiting));
        assert!(yes(StateFilter::Paused, &paused) && !yes(StateFilter::Paused, &stopped));
        assert!(yes(StateFilter::Stopped, &stopped) && !yes(StateFilter::Active, &stopped));
        assert!(yes(StateFilter::Active, &receiving) && !yes(StateFilter::Active, &paused));
        assert!(yes(StateFilter::Completed, &complete) && !yes(StateFilter::Incomplete, &complete));
        assert!(yes(StateFilter::Erroneous, &error));
        for (s, x) in [
            (StateFilter::Video, &receiving),
            (StateFilter::Audio, &waiting),
            (StateFilter::Archive, &paused),
            (StateFilter::DiscImages, &stopped),
            (StateFilter::Pictures, &complete),
            (StateFilter::Text, &error),
        ] {
            assert!(yes(s, x), "{s:?}");
            assert!(!yes(s, &f(0, 0, false, "x.unknownext")), "{s:?}");
        }
        let in_cat = PartFile {
            category: 2,
            ..Default::default()
        };
        assert!(!StateFilter::AllOthers.passes(&in_cat, 0));
        assert!(StateFilter::AllOthers.passes(&in_cat, 2));
        assert!(StateFilter::AllOthers.passes(&waiting, 0));
    }
}

#[cfg(test)]
mod friend_tests {
    #[test]
    fn peers_are_read_as_ip_and_port() {
        assert_eq!(
            super::parse_peer(" 203.0.113.42:4662 "),
            Some(([203, 0, 113, 42], 4662))
        );
        assert_eq!(super::parse_peer("host:4662"), None);
        assert_eq!(super::parse_peer("203.0.113.42"), None);
    }
}

#[cfg(test)]
mod result_colour_tests {
    use super::result_palette;
    use eframe::egui::Color32;

    /// aMule's colours by status; the rest bluer with more sources, up to
    /// a limit.
    #[test]
    fn results_coloured_as_amule_colours_them() {
        let rgb = Color32::from_rgb;
        assert_eq!(result_palette(1, 0, false), rgb(0, 160, 0));
        assert_eq!(result_palette(2, 0, false), rgb(220, 0, 0));
        assert_eq!(result_palette(4, 0, true), rgb(255, 100, 100));
        assert_eq!(result_palette(3, 0, true), rgb(255, 120, 200));
        assert_eq!(result_palette(0, 10, false), rgb(0, 0, 50));
        assert_eq!(result_palette(0, 1000, false), rgb(0, 0, 180));
        assert_eq!(result_palette(0, 10, true), rgb(205, 205, 255));
    }
}

#[cfg(test)]
mod result_filter_tests {
    use super::{cancelled, named_program, reported_fake, result_passes};
    /// aMule-org #3006: cancelled, not queued again.
    #[test]
    fn only_cancelled_files_hidden_as_cancelled() {
        let r = |status| SearchResult {
            status,
            ..Default::default()
        };
        assert!(cancelled(&r(3), &[]));
        assert!(!cancelled(&r(4), &[]), "queued again");
        assert!(!cancelled(&r(0), &[]) && !cancelled(&r(1), &[]) && !cancelled(&r(2), &[]));
    }

    /// aMule-org #2993: a program hidden by any of its names.
    #[test]
    fn programs_hidden_by_any_name() {
        let r = |ecid, name: &str, parent| SearchResult {
            ecid,
            name: name.into(),
            parent,
            ..Default::default()
        };
        let results = vec![
            r(1, "movie.mp4", None),
            r(2, "movie.mp4.exe", Some(1)),
            r(3, "song.mp3", None),
        ];
        assert!(named_program(&results[0], &results), "another name is one");
        assert!(named_program(&results[1], &results));
        assert!(!named_program(&results[2], &results));
    }
    use remule_ec::model::{FileComment, SearchResult};

    /// A file rated fake, by us or in a Kad note, is hidden with its
    /// other names; a poor rating that is not "fake" is not.
    #[test]
    fn results_reported_as_fake_hidden_as_a_group() {
        let r = |ecid, rating, parent| SearchResult {
            ecid,
            rating,
            parent,
            ..Default::default()
        };
        let noted = SearchResult {
            ecid: 3,
            comments: vec![FileComment {
                rating: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let results = vec![r(1, 1, None), r(2, 0, Some(1)), noted, r(4, 2, None)];
        assert!(reported_fake(&results[0], &results));
        assert!(reported_fake(&results[1], &results), "the parent decides");
        assert!(
            reported_fake(&results[2], &results),
            "a Kad note rated fake"
        );
        assert!(!reported_fake(&results[3], &results), "poor, not fake");
    }

    /// The filter, its inverse, and known files hidden.
    #[test]
    fn results_filtered_as_amule_filters_them() {
        let r = |name: &str, status| SearchResult {
            name: name.into(),
            status,
            ..Default::default()
        };
        let iso = r("Debian 12.iso", 0);
        let known = r("Debian 11.iso", 1);
        assert!(result_passes("debian", false, false, &iso));
        assert!(!result_passes("debian", true, false, &iso));
        assert!(result_passes("ubuntu", true, false, &iso));
        assert!(
            result_passes("", true, false, &iso),
            "no filter, nothing inverted"
        );
        assert!(result_passes("debian", false, false, &known));
        assert!(!result_passes("debian", false, true, &known));
        assert!(result_passes("debian", false, true, &iso));
        // Cancelled: left to "Hide canceled files"; queued again: known.
        assert!(result_passes("debian", false, true, &r("Debian 10.iso", 3)));
        assert!(!result_passes("debian", false, true, &r("Debian 9.iso", 4)));
    }
}

#[cfg(test)]
mod link_tests {
    use remule_ec::model::{SearchResult, Server};

    /// A server's link as aMule copies it; a result's with its name made
    /// safe for the link.
    #[test]
    fn links_copied_as_amule_copies_them() {
        let s = Server {
            ip: [10, 0, 0, 1],
            port: 4661,
            ..Default::default()
        };
        assert_eq!(super::server_link(&s), "ed2k://|server|10.0.0.1|4661|/");
        let r = SearchResult {
            name: "a|b.iso".into(),
            size: 5,
            hash: [0xAB; 16],
            ..Default::default()
        };
        assert_eq!(
            super::result_link(&r),
            format!("ed2k://|file|a_b.iso|5|{}|/", "AB".repeat(16))
        );
    }
}

/// The media filter's numbers as typed: the least duration in seconds and
/// the least bitrate, blank as 0; None when either is not a number or
/// is more than the daemon takes.
fn media_numbers(f: &crate::app::SearchForm) -> Option<(u64, u64)> {
    let num = |s: &str| {
        let s = s.trim();
        if s.is_empty() {
            Some(0)
        } else {
            s.parse::<u64>().ok()
        }
    };
    let length = num(&f.min_length)?.checked_mul(if f.length_in_seconds { 1 } else { 60 })?;
    let bitrate = num(&f.min_bitrate)?;
    (length <= model::SEARCH_MAX_MIN_LENGTH && bitrate <= model::SEARCH_MAX_MIN_BITRATE)
        .then_some((length, bitrate))
}

/// The eD2k info panel's rows, as `CServerWnd::UpdateED2KInfo` lists them.
pub fn ed2k_info_rows(conn: &model::ConnState, now: u64) -> Vec<(&'static str, String)> {
    // Our IPv6 and why it is or is not advertised, connected or not.
    let ipv6 = conn.ipv6.as_ref().map(|(state, ip)| {
        [
            (
                "IPv6 address",
                if ip.is_empty() {
                    "None".to_owned()
                } else {
                    ip.clone()
                },
            ),
            ("IPv6", model::ipv6_state_text(*state).to_owned()),
        ]
    });
    let mut rows = ed2k_rows(conn, now);
    rows.extend(ipv6.into_iter().flatten());
    rows
}

fn ed2k_rows(conn: &model::ConnState, now: u64) -> Vec<(&'static str, String)> {
    if !conn.ed2k_connected() {
        return vec![("eD2k status", "Not connected".to_owned())];
    }
    let low = conn.low_id();
    let mut rows = vec![("eD2k status", "Connected".to_owned())];
    if let Some(srv) = &conn.server {
        rows.push(("Server", format!("{} ({})", srv.name, srv.address())));
    }
    rows.push((
        "IP",
        if low {
            "Server".to_owned()
        } else {
            model::ip_string(conn.ed2k_id.to_le_bytes())
        },
    ));
    rows.push(("ID", conn.ed2k_id.to_string()));
    rows.push((
        "Connection type",
        if low { "LowID" } else { "HighID" }.to_owned(),
    ));
    if let Some(since) = conn.ed2k_since.filter(|s| *s > 0) {
        rows.push((
            "Connected since",
            format!(
                "{} UTC ({})",
                fmt::date(since),
                crate::details::ago(since, now)
            ),
        ));
    }
    rows
}

/// The Kad info panel's rows, as `CServerWnd::UpdateKadInfo` lists them;
/// the index's counts "-" until the daemon tells them.
pub fn kad_info_rows(
    conn: &model::ConnState,
    stats: Option<&model::Stats>,
    now: u64,
) -> Vec<(&'static str, String)> {
    let mut rows = vec![];
    if !conn.kad_running() {
        rows.push(("Kademlia status", "Not running".to_owned()));
        return rows;
    }
    let kad = stats.and_then(|s| s.kad.as_ref());
    let lan = kad.is_some_and(|k| k.lan_mode);
    rows.push((
        "Kademlia status",
        if lan {
            "Running in LAN mode"
        } else {
            "Running"
        }
        .to_owned(),
    ));
    if let Some(id) = &conn.kad_id {
        rows.push(("Kademlia client ID", id.clone()));
    }
    let connected = conn.kad_connected();
    rows.push((
        "Status",
        if connected {
            "Connected"
        } else {
            "Disconnected"
        }
        .to_owned(),
    ));
    if !connected {
        return rows;
    }
    if let Some(since) = conn.kad_since.filter(|s| *s > 0) {
        rows.push((
            "Connected since",
            format!(
                "{} UTC ({})",
                fmt::date(since),
                crate::details::ago(since, now)
            ),
        ));
    }
    let tcp_fw = conn.kad_firewalled();
    rows.push((
        "Connection state",
        if tcp_fw {
            "Firewalled - open the TCP port in your router or firewall"
        } else {
            "OK"
        }
        .to_owned(),
    ));
    if let Some(k) = kad {
        rows.push((
            "UDP connection state",
            if k.udp_firewalled {
                "Firewalled - open the UDP port in your router or firewall"
            } else {
                "OK"
            }
            .to_owned(),
        ));
        if tcp_fw || k.udp_firewalled {
            rows.push(("Firewalled state", k.buddy_text(tcp_fw)));
        } else if k.served_limit != 0 {
            rows.push((
                "Served buddies",
                format!("{} of {}", k.served, k.served_limit),
            ));
        }
        rows.push(("IP address", model::ip_string(k.ip)));
    }
    let idx = stats.and_then(|s| s.kad_indexed);
    let count = |f: fn(&model::KadIndexed) -> u64| {
        idx.as_ref().map_or("-".to_owned(), |i| f(i).to_string())
    };
    rows.push(("Indexed sources", count(|i| i.sources)));
    rows.push(("Indexed keywords", count(|i| i.keywords)));
    rows.push(("Indexed notes", count(|i| i.notes)));
    rows.push(("Indexed load", count(|i| i.load)));
    if let Some(s) = stats {
        rows.push(("Average users", s.kad_users.to_string()));
        rows.push(("Average files", s.kad_files.to_string()));
    }
    rows
}

/// A search tab's hover: which of its networks still run, when the daemon
/// tells (`EC_TAG_SEARCH_ED2K_ACTIVE`, `_KAD_ACTIVE`).
fn search_tab_hover(t: &model::SearchTab) -> Option<String> {
    if t.is_browse() {
        return None;
    }
    let word = |on: bool| if on { "searching" } else { "done" };
    match (t.ed2k_active, t.kad_active) {
        (None, None) => None,
        (e, k) => Some(
            [
                e.map(|e| format!("eD2k: {}", word(e))),
                k.map(|k| format!("Kad: {}", word(k))),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("\n"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// aMule-org #3037: the Licenses window shows `LICENSE.md` in full,
    /// the GPL with it.
    #[test]
    fn the_license_text_is_built_in_whole() {
        let file = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../LICENSE.md"));
        assert_eq!(LICENSE_TEXT, file.unwrap());
        assert!(LICENSE_TEXT.starts_with("# remule License"));
        assert!(LICENSE_TEXT.contains("GNU GENERAL PUBLIC LICENSE"));
    }

    /// The shared files' line and its hover, summed.
    #[test]
    fn the_shared_files_are_summed() {
        let f = |size, requests, transferred_all| SharedFile {
            size,
            requests,
            transferred_all,
            ..Default::default()
        };
        let (a, b) = (f(1024, 2, 10), f(1024, 3, 20));
        let (line, more) = shared_totals(&[&a, &b]);
        assert!(line.starts_with("2 files · "), "{line}");
        assert!(more.starts_with("This session: 5 requested"), "{more}");
        assert!(
            more.contains("In all: 0 requested, 0 accepted, 30 "),
            "{more}"
        );
    }

    /// A related search names every file's hash after the prefix.
    #[test]
    fn a_related_search_names_the_files() {
        assert_eq!(
            related_query(&[[0xab; 16], [1; 16]]),
            format!("related::{}::{}", "AB".repeat(16), "01".repeat(16))
        );
    }

    /// The feedback as aMule writes it, a header first.
    #[test]
    fn feedback_is_written_as_amule_writes_it() {
        let f = PartFile {
            name: "a.iso".into(),
            size: 2048,
            completed: 1024,
            sources: 3,
            ..Default::default()
        };
        let up = UploadFigures {
            transferred_all: 1024,
            requests: 2,
            requests_all: 5,
            ..Default::default()
        };
        let text = feedback("me", &[download_feedback(&f, up)]);
        assert!(text.starts_with("Feedback from: me (remule-gui "), "{text}");
        assert!(
            text.contains("File name: a.iso\nFile size: 2.00 kB\nShare ratio: 50.00%\n"),
            "{text}"
        );
        assert!(text.contains("Requested: 2 (5)\n"), "{text}");
        assert!(
            text.contains("Downloaded: 1.00 kB (50.00%)\nSources: 3\nStatus: "),
            "{text}"
        );
    }

    /// The downloads' line: summed, the done part capped at each size.
    #[test]
    fn the_downloads_are_summed() {
        let f = |size, completed, speed, sources| PartFile {
            size,
            completed,
            speed,
            sources,
            ..Default::default()
        };
        let t = downloads_totals(&[f(100, 50, 1024, 2), f(100, 150, 0, 1)]);
        assert!(t.starts_with("2 download(s): "), "{t}");
        assert!(t.contains("(75.0%)") && t.contains("3 source(s)"), "{t}");
    }

    /// A tab's hover names the networks it still asks; none for a browse
    /// or a daemon that does not tell.
    #[test]
    fn a_search_tab_tells_its_networks() {
        let mut t = model::SearchTab {
            kind: 5,
            ed2k_active: Some(false),
            kad_active: Some(true),
            ..Default::default()
        };
        assert_eq!(search_tab_hover(&t).unwrap(), "eD2k: done\nKad: searching");
        t.ed2k_active = None;
        assert_eq!(search_tab_hover(&t).unwrap(), "Kad: searching");
        t.kad_active = None;
        assert_eq!(search_tab_hover(&t), None);
        t.kind = 4;
        t.kad_active = Some(true);
        assert_eq!(search_tab_hover(&t), None);
    }

    /// The eD2k info panel: not connected; a HighID, its address and
    /// since when.
    #[test]
    fn ed2k_info_as_amule_lists_it() {
        let rows = ed2k_info_rows(&model::ConnState::default(), 0);
        assert_eq!(rows, [("eD2k status", "Not connected".to_owned())]);
        let conn = model::ConnState {
            bits: 0x01,
            ed2k_id: u32::from_le_bytes([10, 1, 2, 3]),
            ed2k_since: Some(400),
            ..Default::default()
        };
        let rows = ed2k_info_rows(&conn, 1000);
        let get = |k: &str| rows.iter().find(|r| r.0 == k).map(|r| r.1.clone());
        assert_eq!(get("IP").unwrap(), "10.1.2.3");
        assert_eq!(get("Connection type").unwrap(), "HighID");
        assert!(get("Connected since").unwrap().ends_with("(10m 0s ago)"));
        // Our IPv6, connected or not (docs/IPv6.md).
        let off = model::ConnState {
            ipv6: Some((10, "2a00:1::5".into())),
            ..Default::default()
        };
        assert_eq!(
            ed2k_info_rows(&off, 0),
            [
                ("eD2k status", "Not connected".to_owned()),
                ("IPv6 address", "2a00:1::5".to_owned()),
                ("IPv6", "Not advertised: not verified yet".to_owned()),
            ]
        );
        let none = model::ConnState {
            ipv6: Some((3, String::new())),
            ..Default::default()
        };
        assert_eq!(ed2k_info_rows(&none, 0)[1].1, "None");
    }

    /// The Kad info panel: not running; connected and firewalled on TCP
    /// only, with the index's counts told and not.
    #[test]
    fn kad_info_as_amule_lists_it() {
        let rows = kad_info_rows(&model::ConnState::default(), None, 0);
        assert_eq!(rows, [("Kademlia status", "Not running".to_owned())]);
        let conn = model::ConnState {
            bits: 0x04 | 0x08 | 0x10,
            kad_since: Some(940),
            ..Default::default()
        };
        let mut stats = model::Stats {
            kad: Some(model::KadInfo {
                ip: [1, 2, 3, 4],
                ..Default::default()
            }),
            ..Default::default()
        };
        let get =
            |rows: &[(&str, String)], k: &str| rows.iter().find(|r| r.0 == k).map(|r| r.1.clone());
        let rows = kad_info_rows(&conn, Some(&stats), 1000);
        assert_eq!(get(&rows, "Kademlia status").unwrap(), "Running");
        assert!(get(&rows, "Connected since")
            .unwrap()
            .ends_with("(1m 0s ago)"));
        assert!(get(&rows, "Connection state")
            .unwrap()
            .starts_with("Firewalled"));
        assert_eq!(get(&rows, "UDP connection state").unwrap(), "OK");
        assert_eq!(
            get(&rows, "Firewalled state").unwrap(),
            "No buddy required - UDP port open"
        );
        assert_eq!(get(&rows, "IP address").unwrap(), "1.2.3.4");
        assert_eq!(get(&rows, "Indexed sources").unwrap(), "-");
        stats.kad_indexed = Some(model::KadIndexed {
            sources: 12,
            ..Default::default()
        });
        let rows = kad_info_rows(&conn, Some(&stats), 1000);
        assert_eq!(get(&rows, "Indexed sources").unwrap(), "12");
    }
}

/// `ClientNameCell`'s badges before a client's name: secure ident verified
/// (✔) or failed or a bad guy (✖), an obfuscated connection (🔒), credits
/// that move it up our queue faster (▲); and `ClientNameCellToolTip`'s
/// lines for them, in the Client Details dialog's words.
pub fn client_badges(c: &remule_ec::updates::Peer) -> (String, Vec<String>) {
    let mut badges = String::new();
    let mut tips = Vec::new();
    match c.ident_state {
        2 => badges.push('✔'),
        3 | 4 => badges.push('✖'),
        _ => {}
    }
    if matches!(c.ident_state, 2..=4) {
        tips.push(format!(
            "Secure ident: {}",
            remule_ec::updates::ident_text(c.ident_state)
        ));
    }
    if c.obfuscation == 1 {
        badges.push('🔒');
        tips.push("Obfuscation: Enabled".to_owned());
    }
    if c.score_ratio.is_some_and(|r| r > 1.0) {
        badges.push('▲');
        tips.push("Credits: Moves up faster in our upload queue".to_owned());
    }
    if !c.ext_protocol {
        tips.push("Does not support the eMule extended protocol".to_owned());
    }
    (badges, tips)
}

/// A client's name with its badges, its address and their meaning on
/// hover.
fn client_name_cell(ui: &mut egui::Ui, c: &remule_ec::updates::Peer, name: &str) {
    let (badges, tips) = client_badges(c);
    let text = if badges.is_empty() {
        name.to_owned()
    } else {
        format!("{badges} {name}")
    };
    let mut hover = c.address();
    for t in tips {
        hover.push('\n');
        hover.push_str(&t);
    }
    ui.label(text).on_hover_text(hover);
}

#[cfg(test)]
mod sources_text_tests {
    #[test]
    fn source_counts_read_as_amule_writes_them() {
        let mut f = remule_ec::model::PartFile {
            sources: 10,
            sources_not_current: 2,
            sources_a4af: 2,
            sources_xfer: 3,
            ..Default::default()
        };
        assert_eq!(super::sources_text(&f), "8/10+2 (3)");
        f.sources_not_current = 0;
        f.sources_a4af = 0;
        assert_eq!(super::sources_text(&f), "10 (3)");
        f.sources_xfer = 0;
        assert_eq!(super::sources_text(&f), "10");
    }
}

#[cfg(test)]
mod part_column_tests {
    /// The column hidden by default is the Part column.
    #[test]
    fn the_part_column_is_hidden_by_default() {
        let cols = super::download_cols();
        assert_eq!(cols[crate::app::DOWNLOAD_PART_COLUMN].title, "Part");
    }
}

#[cfg(test)]
mod badge_tests {
    use super::client_badges;
    use remule_ec::updates::Peer;

    /// The badges and their words, as aMule's client-name cell shows them.
    #[test]
    fn client_names_carry_amules_badges() {
        let verified = Peer {
            ident_state: 2,
            obfuscation: 1,
            ext_protocol: true,
            score_ratio: Some(1.5),
            ..Default::default()
        };
        let (b, tips) = client_badges(&verified);
        assert_eq!(b, "✔🔒▲");
        assert_eq!(
            tips,
            [
                "Secure ident: Verified - OK",
                "Obfuscation: Enabled",
                "Credits: Moves up faster in our upload queue"
            ]
        );
        let bad = Peer {
            ident_state: 4,
            obfuscation: 2,
            score_ratio: Some(1.0),
            ..Default::default()
        };
        let (b, tips) = client_badges(&bad);
        assert_eq!(b, "✖");
        assert_eq!(
            tips,
            [
                "Secure ident: Bad Guy",
                "Does not support the eMule extended protocol"
            ]
        );
        let plain = Peer {
            ext_protocol: true,
            ..Default::default()
        };
        assert_eq!(client_badges(&plain), (String::new(), Vec::new()));
    }
}
