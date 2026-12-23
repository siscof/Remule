// SPDX-License-Identifier: GPL-2.0-or-later
//! The details windows (aMule's `FileDetailDialog`, `ClientDetailDialog`,
//! a server's tooltip): a download's, a shared file's, a client's or a
//! server's fields, label and value, as they were when opened.

use eframe::egui::{self, RichText};
use remule_ec::model::{self, PartFile, Server, SharedFile};
use remule_ec::updates::{self, Peer};

use crate::app::App;
use crate::fmt;

/// A details window's title and rows.
pub type Details = (String, Vec<(&'static str, String)>);

/// How long ago a time (Unix seconds) was, as of `now`; 0 is never.
pub fn ago(when: u64, now: u64) -> String {
    if when == 0 {
        "never".into()
    } else if when >= now {
        "now".into()
    } else {
        format!("{} ago", fmt::duration(now - when))
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A download's details.
pub fn download(f: &PartFile, now: u64) -> Details {
    let rows = vec![
        ("Name", f.name.clone()),
        ("Size", fmt::bytes(f.size)),
        (
            "Completed",
            format!("{} ({:.1}%)", fmt::bytes(f.completed), f.progress() * 100.0),
        ),
        ("Transferred", fmt::bytes(f.transferred)),
        ("Status", f.status_text().to_owned()),
        ("Priority", model::priority_text(f.priority).to_owned()),
        ("Speed", fmt::speed(f.speed)),
        (
            "Sources",
            format!(
                "{} ({} transferring, {} not current, {} A4AF)",
                f.sources, f.sources_xfer, f.sources_not_current, f.sources_a4af
            ),
        ),
        // "Filepart-Count" and "Available": the parts some source has,
        // of all the file's parts.
        (
            "Parts available",
            format!("{} of {}", f.available_parts, part_count(f.size)),
        ),
        ("Last seen complete", ago(f.last_seen_complete, now)),
        ("Last received", ago(f.last_received, now)),
        // FileDetailDialog's statistics.
        ("Download active time", fmt::duration(f.download_active)),
        ("Lost to corruption", fmt::bytes(f.lost_to_corruption)),
        ("Gained by compression", fmt::bytes(f.gained_by_compression)),
        ("Packets saved by ICH", f.saved_by_ich.to_string()),
        ("Hash", model::hash_hex(&f.hash)),
        ("Folder", f.path.clone()),
    ];
    let mut rows = rows;
    // Its .part.met, once the daemon told it (not in updates).
    if f.part_met_id > 0 {
        rows.push(("Part file", format!("{:03}.part.met", f.part_met_id)));
    }
    rows.push(("ed2k link", crate::links::plain(&f.ed2k_link).to_owned()));
    (format!("Download: {}", f.name), rows)
}

/// A file's part count (`GetPartCount`): 9500 kB parts, at least one.
pub fn part_count(size: u64) -> u64 {
    size.div_ceil(crate::bars::PARTSIZE).max(1)
}

/// What a shared file has sent in all, over its size.
pub fn share_ratio(f: &SharedFile) -> f64 {
    if f.size == 0 {
        0.0
    } else {
        f.transferred_all as f64 / f.size as f64
    }
}

fn or_untold(n: u64) -> String {
    if n == 0 {
        "untold".into()
    } else {
        n.to_string()
    }
}

fn or_unknown(s: &str) -> String {
    if s.is_empty() {
        "not known".into()
    } else {
        s.to_owned()
    }
}

/// The Verify Local Data column (`COLUMN_SHARED_VERIFY`): "OK (date)" or
/// "Failed (date)", empty when never verified.
pub fn verify_cell(f: &SharedFile) -> String {
    if f.verify_date == 0 {
        String::new()
    } else {
        let what = if f.verify_corrupt() { "Failed" } else { "OK" };
        format!("{what} ({})", fmt::date(f.verify_date))
    }
}

/// The last verification, with what it found corrupt.
fn verify_text(f: &SharedFile) -> String {
    if f.verify_date == 0 {
        return "never".into();
    }
    let mut t = format!("{} UTC", verify_cell(f));
    if f.verify_corrupt() {
        t += &format!(": {}", f.verify_corrupt_text());
    }
    t
}

/// A date, or "never" for none.
fn or_never(d: String) -> String {
    if d.is_empty() {
        "never".into()
    } else {
        format!("{d} UTC")
    }
}

/// What a shared file has been asked for and sent (`FileDetailDialog`'s
/// sharing panel): for the shared files, and for a download being shared.
pub fn sharing_rows(f: &SharedFile) -> Vec<(&'static str, String)> {
    let ratio = share_ratio(f);
    vec![
        (
            "Requests",
            format!("{} ({} in all)", f.requests, f.requests_all),
        ),
        (
            "Accepted",
            format!("{} ({} in all)", f.accepts, f.accepts_all),
        ),
        (
            "Transferred",
            format!(
                "{} ({} in all, ratio {ratio:.2})",
                fmt::bytes(f.transferred),
                fmt::bytes(f.transferred_all)
            ),
        ),
        ("Complete sources", f.complete_sources_text()),
        (
            "Uploading",
            format!(
                "to {} at {}, {} on the queue",
                f.uploading,
                fmt::speed(f.upload_speed),
                f.on_queue
            ),
        ),
        ("Shared since", or_never(fmt::date(f.shared_since))),
        ("Last upload", or_never(fmt::date(f.last_upload))),
    ]
}

/// `FileDetailDialog`'s media panel in one row: what was probed of the
/// file, none when nothing was.
pub fn media_row(f: &SharedFile) -> Option<(&'static str, String)> {
    let media: Vec<String> = [
        fmt::media_length(f.media_length),
        if f.media_bitrate > 0 {
            format!("{} kbps", f.media_bitrate)
        } else {
            String::new()
        },
        model::media_codec_label(&f.media_codec),
        f.media_artist.clone(),
        f.media_album.clone(),
        f.media_title.clone(),
    ]
    .into_iter()
    .filter(|m| !m.is_empty())
    .collect();
    (!media.is_empty()).then(|| ("Media", media.join(" · ")))
}

/// A shared file's details.
pub fn shared(f: &SharedFile) -> Details {
    let rows = vec![
        ("Name", f.name.clone()),
        ("Size", fmt::bytes(f.size)),
        ("Folder", f.path.clone()),
        ("Priority", model::priority_text(f.priority).to_owned()),
    ];
    let mut rows = rows;
    rows.extend(sharing_rows(f));
    rows.extend([
        ("Comment", f.comment.clone()),
        ("Rating", "★".repeat(usize::from(f.rating))),
        ("Hash", model::hash_hex(&f.hash)),
        ("AICH hash", or_unknown(&f.aich)),
        ("Verified", verify_text(f)),
    ]);
    // Its media metadata, once probed.
    rows.extend(media_row(f));
    rows.push(("ed2k link", crate::links::plain(&f.ed2k_link).to_owned()));
    (format!("Shared file: {}", f.name), rows)
}

/// A client's details.
pub fn client(c: &Peer) -> Details {
    let rows = vec![
        ("User name", c.name.clone()),
        ("User hash", model::hash_hex(&c.hash)),
        ("Software", client_software(c)),
        ("Address", c.address()),
        ("Country", c.country.clone()),
        ("Upload", c.upload_state_text().to_owned()),
        ("Download", c.download_state_at(now())),
        // The route of the last contact, kept past its end (aMule-org
        // #2495).
        (
            "Contact route",
            c.contact_route
                .and_then(updates::contact_route_text)
                .unwrap_or_default()
                .to_owned(),
        ),
        (
            "Connection",
            c.connection_route
                .and_then(updates::connection_route_text)
                .unwrap_or_default(),
        ),
        ("File asked for", c.upload_file.clone()),
        ("Their file name", c.remote_filename.clone()),
        ("Queue place", c.waiting_position.to_string()),
        ("Score", c.score.to_string()),
        ("Their queue rank", c.remote_rank.to_string()),
        (
            "Parts they have",
            c.available_parts
                .map_or_else(String::new, |n| n.to_string()),
        ),
        (
            "Sent to them",
            format!(
                "{} this session, {} in all",
                fmt::bytes(c.session_up),
                fmt::bytes(c.uploaded_total)
            ),
        ),
        // `ID_DAVUR`, `ID_DAVDR`: the rates each way now.
        ("Upload speed", fmt::speed(c.up_speed)),
        ("Download speed", fmt::speed((c.down_speed * 1024.0) as u64)),
        ("Received from them", fmt::bytes(c.downloaded_total)),
        ("Received this session", fmt::bytes(c.transferred_down)),
        // `ID_DRATIO`: what its credits earn it.
        (
            "DL/UP modifier",
            c.score_ratio
                .map_or_else(|| "-".into(), |r| format!("{r:.2}")),
        ),
        ("Friend", if c.is_friend { "yes" } else { "no" }.into()),
        ("Connected", if c.connected { "yes" } else { "no" }.into()),
        // ClientDetailDialog's.
        ("ID", id_text(c.user_id)),
        ("Server", client_server(c)),
        (
            "Secure ident",
            updates::ident_text(c.ident_state).to_owned(),
        ),
        (
            "Obfuscation",
            updates::obfuscation_text(c.obfuscation).to_owned(),
        ),
        (
            "Kad",
            if c.kad_port > 0 {
                format!("Connected (port {})", c.kad_port)
            } else {
                "Disconnected".into()
            },
        ),
        (
            "Extended protocol",
            if c.ext_protocol { "yes" } else { "no" }.into(),
        ),
        (
            "Found by",
            updates::origins_text(c.source_origins, c.source_from),
        ),
        // `ColumnUserSharedFiles`, the friend slot, and what it says it
        // can do beyond eMule (`GetModCapabilitiesText`).
        (
            "Shares its file list",
            if c.hides_shared { "no" } else { "yes" }.into(),
        ),
        (
            "Friend slot",
            if c.friend_slot { "yes" } else { "no" }.into(),
        ),
        ("Capabilities", {
            let t = updates::mod_capabilities_text(c.mod_capabilities);
            if t.is_empty() {
                "-".into()
            } else {
                t
            }
        }),
    ];
    (format!("Client: {}", c.name), rows)
}

/// `CClientDetailDialog`'s ID: the number, and whether it is a LowID
/// (below 2^24).
fn id_text(id: u32) -> String {
    if id == 0 {
        "-".into()
    } else {
        let low = if id < 0x0100_0000 { "LowID" } else { "HighID" };
        format!("{id} ({low})")
    }
}

/// Its software, its mod, and its operating system when told
/// (`FormatClientSoftware`, then " (os)").
fn client_software(c: &Peer) -> String {
    let mut t = c.software_text();
    if !c.mod_version.is_empty() {
        t += &format!(" [{}]", c.mod_version);
    }
    if !c.os_info.is_empty() {
        t += &format!(" ({})", c.os_info);
    }
    t
}

/// The server a client is on, "Unknown" when not told.
fn client_server(c: &Peer) -> String {
    if c.server_ip == [0; 4] {
        "Unknown".into()
    } else {
        let [a, b, x, d] = c.server_ip;
        let addr = format!("{a}.{b}.{x}.{d}:{}", c.server_port);
        if c.server_name.is_empty() {
            addr
        } else {
            format!("{} ({addr})", c.server_name)
        }
    }
}

/// A peer the credit store knows (`CClientHistoryListCtrl`'s details):
/// who it is, what went each way and what that earns it, and when it was
/// met.
pub fn known(k: &model::KnownClient, now: u64) -> Details {
    let rows = vec![
        ("User name", k.name.clone()),
        ("User hash", model::hash_hex(&k.hash)),
        ("Software", k.software_text()),
        ("Address", k.address()),
        ("Sent to them", fmt::bytes(k.uploaded)),
        ("Received from them", fmt::bytes(k.downloaded)),
        (
            "DL/UP modifier",
            k.ratio.map_or_else(|| "-".into(), |r| format!("{r:.2}")),
        ),
        ("Sessions", k.sessions.to_string()),
        (
            "First seen",
            k.first_seen
                .filter(|&t| t > 0)
                .map_or_else(|| "-".into(), |t| ago(t, now)),
        ),
        ("Last seen", ago(k.last_seen, now)),
    ];
    (format!("Known client: {}", k.name), rows)
}

/// A server's details.
pub fn server(s: &Server) -> Details {
    let rows = vec![
        ("Name", s.name.clone()),
        ("Address", s.address()),
        ("Country", s.country.clone()),
        ("Description", s.description.clone()),
        ("Version", s.version.clone()),
        ("Users", format!("{} of at most {}", s.users, s.max_users)),
        ("Files", s.files.to_string()),
        ("Ping", format!("{} ms", s.ping)),
        ("Priority", s.priority_text().to_owned()),
        ("Failed tries", s.failed.to_string()),
        ("Static", if s.is_static { "yes" } else { "no" }.into()),
        (
            "Files per user",
            format!(
                "{} soft, {} hard",
                or_untold(s.soft_files),
                or_untold(s.hard_files)
            ),
        ),
        ("TCP flags", s.tcp_flags_text()),
        ("UDP flags", s.udp_flags_text()),
    ];
    (format!("Server: {}", s.name), rows)
}

/// A search result's comments (`CSearchListCtrl`'s Show all comments,
/// `CCommentDialogLst`): who wrote each, the rating, the name they have
/// it under and what they said.
pub fn result_comments(r: &model::SearchResult) -> Details {
    let rows = rating_breakdown(&r.comments)
        .map(|t| ("Ratings", t))
        .into_iter()
        .chain(r.comments.iter().map(|c| {
            let mut v = format!("{}: {} — {}", c.user, c.rating_text(), c.comment);
            if !c.file_name.is_empty() && c.file_name != r.name {
                v += &format!(" (as {})", c.file_name);
            }
            ("Comment", v)
        }))
        .collect();
    (format!("Comments: {}", r.name), rows)
}

/// aMule-org #2990: how many gave the file each rating, best first; the
/// comments without one not counted, a rating nobody gave not listed.
pub fn rating_breakdown(comments: &[model::FileComment]) -> Option<String> {
    let parts: Vec<String> = (1..=5u8)
        .rev()
        .filter_map(|r| {
            let n = comments.iter().filter(|c| c.rating == r).count();
            (n > 0).then(|| format!("{}: {n}", model::rate_string(r)))
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// A friend (`FriendListCtrl`'s Show Details): who it is and where, its
/// slot, and, while the daemon sees it as a client, that client's
/// details after.
pub fn friend(f: &updates::Friend, client: Option<&Peer>) -> Details {
    let mut rows = vec![
        ("User name", f.name.clone()),
        (
            "User hash",
            f.hash
                .map(|h| model::hash_hex(&h))
                .unwrap_or_else(|| "not known yet".into()),
        ),
        ("Address", f.address()),
        ("Connected", if f.connected { "yes" } else { "no" }.into()),
        (
            "Friend slot",
            if f.friend_slot { "given" } else { "not given" }.into(),
        ),
    ];
    if let Some(c) = client {
        let (_, more) = self::client(c);
        rows.extend(
            more.into_iter()
                .filter(|(k, _)| !matches!(*k, "User name" | "User hash" | "Address")),
        );
    }
    (format!("Friend: {}", f.name), rows)
}

impl App {
    pub fn show_download(&mut self, f: &PartFile) {
        let mut d = download(f, now());
        // `FileDetailDialog`'s sharing panel, for a download being shared.
        if let Some(sh) = self.shared.iter().find(|s| s.hash == f.hash) {
            d.1.push((
                "Upload priority",
                model::priority_text(sh.priority).to_owned(),
            ));
            d.1.extend(sharing_rows(sh));
            d.1.extend(media_row(sh));
        }
        self.details = Some(d);
    }

    /// The details window, while one is open: its rows, each value
    /// selectable for copying.
    pub fn details_dialog(&mut self, ctx: &egui::Context) {
        let Some((title, rows)) = &self.details else {
            return;
        };
        let mut open = true;
        egui::Window::new(title.as_str())
            .id(egui::Id::new("details"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(520.0)
            .show(ctx, |ui| {
                egui::Grid::new("details_rows")
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        for (label, value) in rows {
                            ui.label(RichText::new(*label).strong());
                            ui.add(egui::Label::new(value.as_str()).selectable(true).wrap());
                            ui.end_row();
                        }
                    });
            });
        if !open {
            self.details = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A known client's record, its modifier and when it was met.
    #[test]
    fn a_known_clients_details() {
        let k = remule_ec::model::KnownClient {
            name: "bob".into(),
            ratio: Some(2.5),
            sessions: 3,
            ..Default::default()
        };
        let (title, rows) = super::known(&k, 1000);
        assert_eq!(title, "Known client: bob");
        let get = |n: &str| rows.iter().find(|r| r.0 == n).map(|r| r.1.clone());
        assert_eq!(get("DL/UP modifier").as_deref(), Some("2.50"));
        assert_eq!(get("Sessions").as_deref(), Some("3"));
        assert_eq!(get("First seen").as_deref(), Some("-"));
    }

    /// Parts as aMule counts them: 9500 kB each, at least one.
    #[test]
    fn parts_are_counted_as_amule_counts_them() {
        assert_eq!(super::part_count(0), 1);
        assert_eq!(super::part_count(9_728_000), 1);
        assert_eq!(super::part_count(9_728_001), 2);
    }

    /// A result's comments, a row each, its other name told.
    #[test]
    fn a_results_comments() {
        let r = model::SearchResult {
            name: "a.iso".into(),
            comments: vec![model::FileComment {
                user: "bob".into(),
                file_name: "b.iso".into(),
                rating: 5,
                comment: "fine".into(),
            }],
            ..Default::default()
        };
        let (title, rows) = result_comments(&r);
        assert_eq!(title, "Comments: a.iso");
        assert_eq!(rows[0], ("Ratings", "Excellent: 1".to_owned()));
        assert!(
            rows[1].1.starts_with("bob: ") && rows[1].1.ends_with("fine (as b.iso)"),
            "{rows:?}"
        );
    }

    /// aMule-org #2990: the votes by rating, unrated ones left out.
    #[test]
    fn ratings_are_counted_by_rating() {
        let c = |rating| model::FileComment {
            rating,
            ..Default::default()
        };
        assert_eq!(
            rating_breakdown(&[c(5), c(1), c(5), c(0), c(3)]).unwrap(),
            "Excellent: 2 · Fair: 1 · Invalid / Corrupt / Fake: 1"
        );
        assert_eq!(rating_breakdown(&[c(4)]).unwrap(), "Good: 1");
        assert_eq!(rating_breakdown(&[c(0)]), None);
        assert_eq!(rating_breakdown(&[]), None);
    }

    /// A friend's details, with its client's when there is one.
    #[test]
    fn a_friends_details() {
        let f = updates::Friend {
            name: "pal".into(),
            ip: [10, 0, 0, 1],
            port: 4662,
            friend_slot: true,
            ..Default::default()
        };
        let (title, rows) = friend(&f, None);
        assert_eq!(title, "Friend: pal");
        assert!(rows.contains(&("User hash", "not known yet".into())));
        assert!(rows.contains(&("Friend slot", "given".into())));
        let c = Peer {
            software: 0,
            ..Default::default()
        };
        let (_, more) = friend(&f, Some(&c));
        assert!(more.len() > rows.len());
        assert_eq!(more.iter().filter(|(k, _)| *k == "User name").count(), 1);
    }

    /// Never, now, or how long ago.
    #[test]
    fn times_are_told_as_how_long_ago() {
        assert_eq!(ago(0, 1000), "never");
        assert_eq!(ago(1000, 1000), "now");
        assert_eq!(ago(10_000 - 3725, 10_000), "1h 2m ago");
    }

    /// A download's rows: its sources broken down, its times told.
    #[test]
    fn a_download_is_detailed() {
        let f = PartFile {
            name: "a.iso".into(),
            size: 2048,
            completed: 1024,
            sources: 5,
            sources_xfer: 2,
            last_seen_complete: 940,
            lost_to_corruption: 9_728_000,
            saved_by_ich: 3,
            part_met_id: 7,
            ..Default::default()
        };
        let (title, rows) = download(&f, 1000);
        assert_eq!(title, "Download: a.iso");
        let get = |k: &str| rows.iter().find(|r| r.0 == k).unwrap().1.clone();
        assert_eq!(get("Completed"), "1.00 kB (50.0%)");
        assert!(get("Sources").starts_with("5 (2 transferring"));
        assert_eq!(get("Last seen complete"), "1m 0s ago");
        assert_eq!(get("Last received"), "never");
        assert_eq!(get("Lost to corruption"), fmt::bytes(9_728_000));
        assert_eq!(get("Packets saved by ICH"), "3");
        assert_eq!(get("Part file"), "007.part.met");
    }

    /// A client's identification, server, Kad and where it was found.
    #[test]
    fn a_client_is_detailed() {
        let c = Peer {
            name: "bob".into(),
            user_id: 1234,
            server_ip: [10, 0, 0, 1],
            server_port: 4242,
            server_name: "srv".into(),
            ident_state: 2,
            obfuscation: 1,
            kad_port: 4672,
            source_from: 4,
            os_info: "Linux".into(),
            ..Default::default()
        };
        let (_, rows) = client(&c);
        let get = |k: &str| rows.iter().find(|r| r.0 == k).unwrap().1.clone();
        assert_eq!(get("ID"), "1234 (LowID)");
        assert_eq!(get("Server"), "srv (10.0.0.1:4242)");
        assert_eq!(get("Secure ident"), "Verified - OK");
        assert_eq!(get("Obfuscation"), "Enabled");
        assert_eq!(get("Kad"), "Connected (port 4672)");
        assert_eq!(get("Found by"), "Source exchange");
        assert!(get("Software").ends_with("(Linux)"));
        let (_, rows) = client(&Peer::default());
        let get = |k: &str| rows.iter().find(|r| r.0 == k).unwrap().1.clone();
        assert_eq!((get("ID"), get("Server")), ("-".into(), "Unknown".into()));
    }

    /// A shared file's ratio: all it sent over its size.
    #[test]
    fn a_shared_file_tells_its_ratio() {
        let f = SharedFile {
            size: 1000,
            transferred_all: 2500,
            complete_sources_low: 2,
            complete_sources_high: 5,
            shared_since: 1_796_601_600,
            ..Default::default()
        };
        let (_, rows) = shared(&f);
        let get = |k: &str| rows.iter().find(|r| r.0 == k).unwrap().1.clone();
        let t = get("Transferred");
        assert!(t.ends_with("ratio 2.50)"), "{t}");
        assert_eq!(get("Complete sources"), "2 - 5");
        assert_eq!(get("Shared since"), "2026-12-07 00:00 UTC");
        assert_eq!(get("Last upload"), "never");
        assert_eq!(get("Verified"), "never");
        assert!(!rows.iter().any(|r| r.0 == "Media"));
        let m = SharedFile {
            media_length: 245,
            media_codec: "h264".into(),
            ..Default::default()
        };
        let (_, rows) = shared(&m);
        let media = &rows.iter().find(|r| r.0 == "Media").unwrap().1;
        assert_eq!(media, "4:05 mins · H.264");
        let f = SharedFile {
            verify_date: 1_796_601_600,
            verify_corrupt_md4: "2".into(),
            ..f
        };
        assert_eq!(verify_cell(&f), "Failed (2026-12-07 00:00)");
        let (_, rows) = shared(&f);
        let v = &rows.iter().find(|r| r.0 == "Verified").unwrap().1;
        assert_eq!(v, "Failed (2026-12-07 00:00) UTC: parts 2");
    }
}
