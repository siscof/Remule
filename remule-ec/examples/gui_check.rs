// SPDX-License-Identifier: GPL-2.0-or-later
//! MIGRATION_PLAN.md 13.M: what remule-gui's EC worker asks of a daemon,
//! through the same `remule_ec::model` calls, against any running daemon,
//! `amuled` or `remuled`, logged into `scripts/interop/fake_ed2k_server.py`.
//!
//!     cargo run -p remule-ec --example gui_check -- HOST PORT PASSWORD INCOMING_DIR [--shutdown]
//!
//! The status bar's connection and HighID, the server list, a local search
//! to its end and its result downloaded, a link added, paused, resumed, set
//! to high and cancelled, a file put in the incoming folder found after a
//! reload and its priority set, the log; with `--shutdown`, the daemon
//! stopped. Then what the GUI writes: the download renamed and its A4AF
//! sources swapped, the shared file verified and renamed, a server made
//! static and given a priority (by the ECID the update tells), the servers'
//! messages read and cleared, and every preference page sent back as read
//! and read again unchanged. Each reply is read as the GUI reads it. Prints a line a step;
//! exits with 1 at the first step that fails.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use remule_ec::codes::*;
use remule_ec::model::{
    priority_text, PartFile, PartFileCmd, SearchKind, SearchParams, SharedFile,
};
use remule_ec::updates::Updates;
use remule_ec::{srp, Client, ConnectOptions};

/// What `fake_ed2k_server.py` finds for every search.
/// The one server `server.met` lists, `fake_ed2k_server.py`.
const SERVER_NAME: &str = "remule interop server";
const RESULT_NAME: &str = "remule interop result.iso";
const RESULT_SIZE: u64 = 7_340_032;
const LINK_NAME: &str = "GUI Check.iso";

type R<T> = Result<T, String>;

fn e(err: remule_ec::Error) -> String {
    err.to_string()
}

/// Ask until `ok` holds, at most `secs` seconds.
fn until(c: &mut Client, secs: u64, what: &str, ok: &dyn Fn(&mut Client) -> R<bool>) -> R<()> {
    for _ in 0..secs * 4 {
        if ok(c)? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(format!("never: {what}"))
}

fn check(cond: bool, what: impl Into<String>) -> R<()> {
    if cond {
        Ok(())
    } else {
        Err(what.into())
    }
}

/// The downloads the incremental update tells, read as the GUI reads them,
/// against `download_queue`: the same files, names, sizes, links,
/// priorities and categories. Asked again for a while, as a file can
/// change between the two.
fn update_like_queue(c: &mut Client, u: &mut Updates) -> R<()> {
    let key = |f: &PartFile| {
        let link = f.ed2k_link.clone();
        (
            f.hash,
            f.ecid,
            f.name.clone(),
            f.size,
            link,
            f.priority,
            f.category,
            f.stopped,
        )
    };
    let mut last = String::new();
    for _ in 0..20 {
        let mut a: Vec<_> = c.update(u).map_err(e)?.downloads.iter().map(key).collect();
        let mut b: Vec<_> = c.download_queue().map_err(e)?.iter().map(key).collect();
        a.sort();
        b.sort();
        if a == b {
            return Ok(());
        }
        last = format!("update {a:?}, queue {b:?}");
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!("the update's downloads differ: {last}"))
}

/// The shared files the incremental update tells against `shared_files`,
/// as `update_like_queue` compares the downloads.
fn update_like_shared(c: &mut Client, u: &mut Updates) -> R<()> {
    let key = |f: &SharedFile| {
        let link = f.ed2k_link.clone();
        (f.hash, f.ecid, f.name.clone(), f.size, link, f.priority)
    };
    let mut last = String::new();
    for _ in 0..20 {
        let mut a: Vec<_> = c.update(u).map_err(e)?.shared.iter().map(key).collect();
        let mut b: Vec<_> = c.shared_files().map_err(e)?.iter().map(key).collect();
        a.sort();
        b.sort();
        if a == b {
            return Ok(());
        }
        last = format!("update {a:?}, list {b:?}");
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!("the update's shared files differ: {last}"))
}

fn run(host: &str, port: u16, password: &str, incoming: &Path, shutdown: bool) -> R<()> {
    // As the GUI connects: its own name, and the chat it keeps.
    let mut opts = ConnectOptions::new(host, port, srp::password_digest(password));
    opts.client_name = "remule-gui".into();
    opts.capabilities = vec![
        EC_TAG_CAN_CHAT_SESSIONS,
        EC_TAG_CAN_CHAT_PEER_HASH,
        EC_TAG_CAN_SEARCH_LIST,
        EC_TAG_CAN_SHAREDDIRS_CONFIG,
    ];
    let mut c = Client::connect(&opts).map_err(e)?;
    println!("ok: logged in to {}", c.info().version);
    // The requests the GUI sends only once echoed: both daemons serve them.
    for (cap, what) in [
        (EC_TAG_CAN_SEARCH_LIST, "the search list"),
        (EC_TAG_CAN_SHAREDDIRS_CONFIG, "the shared folders' settings"),
    ] {
        check(c.info().echoed(cap), format!("{what} not echoed"))?;
    }
    println!("ok: the search list and shared folders' settings echoed");

    // The status bar: connected to the server, with a HighID.
    until(&mut c, 60, "connected to the server", &|c| {
        Ok(c.stats().map_err(e)?.conn.ed2k_connected())
    })?;
    let s = c.stats().map_err(e)?;
    check(!s.conn.low_id(), "a LowID")?;
    let server = s.conn.server.clone().ok_or("no server in the status")?;
    check(
        server.name == SERVER_NAME,
        format!(
            "connected to {} ({}), not the fake server",
            server.name,
            server.address()
        ),
    )?;
    // The free space the Downloads and Shared panels show.
    check(
        s.temp_free.is_some() && s.incoming_free.is_some(),
        "no free disk space in the statistics",
    )?;
    println!("ok: connected to {} with a HighID", server.address());
    // Since when (the eD2k info panel, the status bar).
    check(
        s.conn.ed2k_since.is_some_and(|t| t > 0),
        format!("connected since {:?}", s.conn.ed2k_since),
    )?;
    println!("ok: connected since {:?}", s.conn.ed2k_since);
    // The daemon's own load (both run on Linux in CI).
    check(
        s.cpu_ms.is_some() && s.resident_bytes.is_some_and(|b| b > 0),
        format!("CPU {:?}, memory {:?}", s.cpu_ms, s.resident_bytes),
    )?;
    println!(
        "ok: the daemon's CPU time {:?} ms, memory {:?} bytes",
        s.cpu_ms, s.resident_bytes
    );

    // Networks: the server list.
    let servers = c.servers().map_err(e)?;
    check(servers.len() == 1, format!("{} servers", servers.len()))?;
    check(
        servers[0].ip == server.ip && servers[0].port == server.port,
        "the listed server is not the one connected to",
    )?;
    println!("ok: the server list: {}", servers[0].name);
    // The flags it gave at login (fake_ed2k_server.py's TCP_FLAGS).
    check(
        servers[0].tcp_flags_text() == "cnulo",
        format!("its TCP flags: {:?}", servers[0].tcp_flags_text()),
    )?;
    println!("ok: its TCP flags: {}", servers[0].tcp_flags_text());

    // The graphs: the daemon's history, then only what is newer.
    until(&mut c, 15, "graph history", &|c| {
        Ok(c.stats_graphs(0.0, 1, 1800).map_err(e)?.is_some())
    })?;
    let g = c
        .stats_graphs(0.0, 1, 1800)
        .map_err(e)?
        .ok_or("no graph history")?;
    check(
        !g.points.is_empty() && g.points.last().unwrap().timestamp == g.last,
        format!("{} points to {}", g.points.len(), g.last),
    )?;
    // The session's totals come with them, over the session so far.
    let t = g.session.ok_or("no session totals with the graphs")?;
    check(
        t.seconds > 0.0,
        format!("a session of {}s at {}s", t.seconds, g.last),
    )?;
    // The statistics tree, whole and with its client versions capped.
    let whole = c.stats_tree().map_err(e)?;
    let capped = c.stats_tree_capped(1).map_err(e)?;
    check(
        !whole.children.is_empty() && !capped.children.is_empty(),
        "an empty statistics tree",
    )?;
    println!("ok: the statistics tree, whole and capped at one client version");
    // The figures behind its lines, as the hover shows them.
    fn count(n: &remule_ec::stattree::StatNode, keyed: &mut usize, exact: &mut usize) {
        *keyed += usize::from(n.key.is_some());
        *exact += usize::from(n.raw.is_some() || n.ratio.is_some());
        for c in &n.children {
            count(c, keyed, exact);
        }
    }
    let (mut keyed, mut exact) = (0, 0);
    count(&whole, &mut keyed, &mut exact);
    check(keyed > 0, "no statistics line with a key")?;
    println!("ok: {keyed} statistics lines with a key, {exact} with an exact figure");
    // The lower bound is inclusive in both daemons: the newest point may
    // come again (the GUI keeps only points newer than its own).
    let newer = c.stats_graphs(g.last, 1, 1800).map_err(e)?;
    check(
        newer.as_ref().is_none_or(|n| n.last >= g.last),
        format!("{:?} after {}", newer.map(|n| n.last), g.last),
    )?;
    println!(
        "ok: {} graph points, the newest at {}s, the session's totals over {}s",
        g.points.len(),
        g.last,
        t.seconds
    );

    // The known clients: offered at login, and answered.
    check(
        c.info().echoed(EC_TAG_CAN_CLIENT_HISTORY),
        "no EC_TAG_CAN_CLIENT_HISTORY at login",
    )?;
    let known = c.client_history().map_err(e)?;
    println!("ok: {} known clients", known.len());

    // The Kad lookup diagnostics: offered at login, and answered.
    check(
        c.info().echoed(EC_TAG_CAN_KAD_LOOKUPS),
        "no EC_TAG_CAN_KAD_LOOKUPS at login",
    )?;
    let lookups = c.kad_lookups().map_err(e)?;
    println!("ok: {} Kad lookups reported", lookups.len());
    // The Kad buddy counters: at least the 41 an aMule without the
    // evicted, same-address and over-budget ones (0x222D, 0x222E, 0x2240,
    // 0x2241) tells; a newer one, or remuled, tells those too.
    let buddy = c
        .kad_buddy_counters()
        .map_err(e)?
        .ok_or("no EC_TAG_KAD_BUDDY in the statistics")?;
    check(
        (41..=remule_ec::model::BUDDY_COUNTERS.len()).contains(&buddy.len()),
        format!("{} of the Kad buddy counters", buddy.len()),
    )?;
    println!("ok: the {} Kad buddy counters", buddy.len());
    // The Kad contact distribution: told, and read as aMule reads it.
    let dist = c
        .kad_distribution()
        .map_err(e)?
        .ok_or("no EC_TAG_STATS_KAD_DISTRIBUTION in the statistics")?;
    println!(
        "ok: the Kad contact distribution: {} contacts in {} bins",
        dist.total(),
        dist.bins.len()
    );

    // Chat: offered as asked; the sessions listed; a peer with no route
    // cannot be written to, a session not had cannot be closed or read.
    check(
        c.info().echoed(EC_TAG_CAN_CHAT_SESSIONS) && c.info().echoed(EC_TAG_CAN_CHAT_PEER_HASH),
        "no chat capabilities at login",
    )?;
    let chats = c.chat_sessions(0).map_err(e)?;
    println!(
        "ok: {} chat sessions, the last message {}",
        chats.sessions.len(),
        chats.last_msg_id
    );
    let nobody = remule_ec::chat::ChatTarget {
        hash: Some([0x5A; 16]),
        gui_id: 0,
    };
    let refused = |r: Result<(), remule_ec::Error>, want: &str| -> R<()> {
        match r {
            Err(remule_ec::Error::Failed(m)) if m == want => Ok(()),
            other => Err(format!("{other:?}, not {want:?}")),
        }
    };
    refused(
        c.chat_send(nobody, "hello").map(drop),
        "Chat unavailable: peer identity or route is not available",
    )?;
    refused(c.chat_close(nobody), "No such chat session")?;
    refused(c.chat_messages(nobody, 0).map(drop), "No such chat session")?;
    refused(
        c.chat_send(remule_ec::chat::ChatTarget::default(), "hello")
            .map(drop),
        "Unknown chat target",
    )?;
    refused(
        c.chat_answer_captcha(nobody, 5, "ABCD"),
        "CAPTCHA challenge is no longer pending",
    )?;
    println!("ok: chat to an unknown peer refused as aMule refuses it");
    // By address only (TEST-NET-3, never reached): a provisional session,
    // no hash told, the message kept; then closed.
    let route = remule_ec::chat::ChatTarget::new(None, [203, 0, 113, 42], 4662);
    let id = c.chat_send(route, "gui_check hello").map_err(e)?;
    check(
        id == route.gui_id,
        format!("sent to {id:#x}, not {:#x}", route.gui_id),
    )?;
    let s = c.chat_messages(route, 0).map_err(e)?;
    check(
        s.peer_hash.is_none()
            && s.messages
                .iter()
                .any(|m| m.outgoing && m.text == "gui_check hello"),
        format!("the provisional session: {s:?}"),
    )?;
    c.chat_close(route).map_err(e)?;
    refused(c.chat_close(route), "No such chat session")?;
    println!("ok: a conversation by address opened, kept and closed");

    // The About window's update check: started, or refused with a reason
    // (throttled, or a daemon built without it).
    match c.version_check() {
        Ok(()) => println!("ok: the version check started"),
        Err(remule_ec::Error::Failed(m)) => println!("ok: the version check refused: {m}"),
        Err(x) => return Err(format!("version check: {x}")),
    }

    // The media filters: offered, and a duration over a day refused.
    check(
        c.info().echoed(EC_TAG_CAN_SEARCH_METADATA),
        "no EC_TAG_CAN_SEARCH_METADATA at login",
    )?;
    match c.search_start(
        SearchKind::Local,
        &SearchParams {
            text: "interop".into(),
            min_length: remule_ec::model::SEARCH_MAX_MIN_LENGTH + 1,
            ..Default::default()
        },
    ) {
        Err(remule_ec::Error::Failed(m)) if m == "Invalid media search filter." => {}
        other => return Err(format!("a duration over a day: {other:?}")),
    }
    println!("ok: media filters offered, one out of range refused");

    // Searches: a local search, its progress until done, its result.
    let note = c
        .search_start(
            SearchKind::Local,
            &SearchParams {
                text: "interop".into(),
                ..Default::default()
            },
        )
        .map_err(e)?;
    println!("ok: search started: {note}");
    until(&mut c, 30, "the search finished", &|c| {
        Ok(c.search_progress().map_err(e)?.finished)
    })?;
    let p = c.search_progress().map_err(e)?;
    check(
        p.percent == Some(100) && p.result_count == 1,
        format!("progress {:?}, {} results", p.percent, p.result_count),
    )?;
    let results = c.search_results().map_err(e)?;
    let found = results
        .iter()
        .find(|r| r.name == RESULT_NAME)
        .ok_or_else(|| format!("no {RESULT_NAME} in {} results", results.len()))?
        .clone();
    check(
        found.size == RESULT_SIZE,
        format!("result size {}", found.size),
    )?;
    // Nothing shown for a file not had yet, as in aMule's list.
    check(found.status_text().is_empty(), found.status_text())?;
    println!("ok: the search finished with {RESULT_NAME}");
    // "More" on a server search: answered, and never to be widened again.
    let more = c.search_more(None).map_err(e)?;
    check(more == Some(false), format!("more results: {more:?}"))?;
    println!("ok: asking for more says the search cannot widen");

    // Downloaded: in the transfers list, and the result says so.
    c.download_search_results(&[found.hash], 0).map_err(e)?;
    until(&mut c, 10, "the result in the queue", &|c| {
        Ok(c.download_queue()
            .map_err(e)?
            .iter()
            .any(|f| f.name == RESULT_NAME))
    })?;
    until(&mut c, 10, "the result marked as downloading", &|c| {
        Ok(c.search_results()
            .map_err(e)?
            .iter()
            .any(|r| r.hash == found.hash && r.status_text() == "Downloading"))
    })?;
    println!("ok: the result is downloading");
    // A source swapped to it: refused for a client the daemon has not.
    match c.swap_client_to(0xFFFF_FFF0, found.hash) {
        Err(remule_ec::Error::Failed(m)) if m == "Client not found." => {}
        r => return Err(format!("swapping an unknown client: {r:?}")),
    }
    println!("ok: swapping an unknown client is refused");
    // Banning one, where the daemon says it bans (aMule-org since #2901).
    if c.info().echoed(EC_TAG_CAN_CLIENT_BAN) {
        for on in [true, false] {
            match c.ban_client(0xFFFF_FFF0, on) {
                Err(remule_ec::Error::Failed(m)) if m == "Client not found." => {}
                r => return Err(format!("banning an unknown client ({on}): {r:?}")),
            }
        }
        println!("ok: banning an unknown client is refused");
    }

    // Transfers: a link added, paused, resumed, set to high and cancelled.
    let link = format!(
        "ed2k://|file|{}|5000000|{}|/",
        LINK_NAME.replace(' ', "%20"),
        "AB".repeat(16)
    );
    c.add_links(&[link]).map_err(e)?;
    let file = |c: &mut Client| -> R<Option<remule_ec::model::PartFile>> {
        Ok(c.download_queue()
            .map_err(e)?
            .into_iter()
            .find(|f| f.name == LINK_NAME))
    };
    until(&mut c, 10, "the link in the queue", &|c| {
        Ok(file(c)?.is_some())
    })?;
    let f = file(&mut c)?.unwrap();
    check(f.size == 5_000_000, format!("link size {}", f.size))?;
    check(
        f.ed2k_link.contains("GUI%20Check.iso"),
        format!("its link: {}", f.ed2k_link),
    )?;
    let target = [(f.hash, f.ecid)];
    c.partfile_cmd(PartFileCmd::Pause, &target).map_err(e)?;
    until(&mut c, 10, "paused", &|c| {
        Ok(file(c)?.is_some_and(|f| f.status_text() == "Paused"))
    })?;
    c.partfile_cmd(PartFileCmd::Resume, &target).map_err(e)?;
    until(&mut c, 10, "resumed", &|c| {
        Ok(file(c)?.is_some_and(|f| f.status_text() != "Paused"))
    })?;
    c.set_download_priority(&target, 2).map_err(e)?;
    until(&mut c, 10, "high priority", &|c| {
        Ok(file(c)?.is_some_and(|f| priority_text(f.priority) == "High"))
    })?;
    println!("ok: a link added, paused, resumed and set to high");
    // One reader for the connection: after the first update the daemon
    // sends only what changed.
    let mut u = Updates::default();
    update_like_queue(&mut c, &mut u)?;
    println!("ok: the downloads read from the incremental update as listed");
    // Each with its .part file, as Preview opens it on this machine.
    let v = c.update(&mut u).map_err(e)?;
    let d = v.downloads.first().ok_or("no download in the update")?;
    check(
        d.file_name.ends_with(".part") && !d.path.is_empty(),
        format!("a download's .part file {:?} in {:?}", d.file_name, d.path),
    )?;
    let part = std::path::Path::new(&d.path).join(&d.file_name);
    check(part.exists(), format!("{} not on disk", part.display()))?;
    println!("ok: its .part file to preview: {}", part.display());
    // Its bar: nothing downloaded, so one gap over the whole file. Read
    // on a connection of its own, as the GUI reads bars: only updates on
    // it. (amuled's download queue at full detail starts the bars it
    // encodes for a connection over, so this one's would be no change.)
    let mut fresh = Client::connect(&opts).map_err(e)?;
    let bars = fresh
        .update(&mut Updates::default())
        .map_err(e)?
        .downloads
        .into_iter()
        .find(|d| d.ecid == f.ecid)
        .and_then(|d| d.bars)
        .ok_or("no bars for the link's download")?;
    drop(fresh);
    check(
        bars.gaps == [(0, 4_999_999)],
        format!("its gaps: {:?}", bars.gaps),
    )?;
    println!("ok: its parts bar: one gap over the whole file");

    // Renamed, then its A4AF sources: the auto swap flipped on and off,
    // and swapped both ways.
    const RENAMED: &str = "GUI Check renamed.iso";
    c.rename_file(f.hash, RENAMED).map_err(e)?;
    let renamed = |c: &mut Client| -> R<Option<remule_ec::model::PartFile>> {
        Ok(c.download_queue()
            .map_err(e)?
            .into_iter()
            .find(|f| f.name == RENAMED))
    };
    until(&mut c, 10, "renamed", &|c| Ok(renamed(c)?.is_some()))?;
    check(
        c.rename_file(f.hash, "../escape.iso").is_err(),
        "a path taken as a new name",
    )?;
    println!("ok: the download renamed, a path refused");
    update_like_queue(&mut c, &mut u)?;
    let auto = renamed(&mut c)?.map(|f| f.a4af_auto).unwrap_or_default();
    c.partfile_cmd(PartFileCmd::SwapA4afAuto, &target)
        .map_err(e)?;
    until(&mut c, 10, "the A4AF auto swap flipped", &|c| {
        Ok(renamed(c)?.is_some_and(|f| f.a4af_auto != auto))
    })?;
    c.partfile_cmd(PartFileCmd::SwapA4afAuto, &target)
        .map_err(e)?;
    until(&mut c, 10, "the A4AF auto swap back", &|c| {
        Ok(renamed(c)?.is_some_and(|f| f.a4af_auto == auto))
    })?;
    // Set rather than flipped: sent twice, it stays.
    for _ in 0..2 {
        c.partfile_cmd(PartFileCmd::SetA4afAuto(!auto), &target)
            .map_err(e)?;
    }
    until(&mut c, 10, "the A4AF auto swap set", &|c| {
        Ok(renamed(c)?.is_some_and(|f| f.a4af_auto != auto))
    })?;
    c.partfile_cmd(PartFileCmd::SetA4afAuto(auto), &target)
        .map_err(e)?;
    until(&mut c, 10, "the A4AF auto swap set back", &|c| {
        Ok(renamed(c)?.is_some_and(|f| f.a4af_auto == auto))
    })?;
    c.partfile_cmd(PartFileCmd::SwapA4afHere, &target)
        .map_err(e)?;
    c.partfile_cmd(PartFileCmd::SwapA4afOthers, &target)
        .map_err(e)?;
    println!("ok: its A4AF sources swapped, the auto swap flipped and back, set twice and back");

    c.partfile_cmd(PartFileCmd::Cancel, &target).map_err(e)?;
    until(&mut c, 10, "cancelled", &|c| Ok(renamed(c)?.is_none()))?;
    println!("ok: cancelled");

    // A magnet link, as the GUI copies one, added: the daemon takes it as
    // its ed2k link.
    const MAGNET_NAME: &str = "GUI Magnet.iso";
    let mhash = [0xCDu8; 16];
    let magnet = remule_ec::model::magnet_link(MAGNET_NAME, &mhash, 3_000_000);
    c.add_links(&[magnet]).map_err(e)?;
    let by_magnet = |c: &mut Client| -> R<Option<remule_ec::model::PartFile>> {
        Ok(c.download_queue()
            .map_err(e)?
            .into_iter()
            .find(|f| f.hash == mhash))
    };
    until(&mut c, 10, "the magnet's download in the queue", &|c| {
        Ok(by_magnet(c)?.is_some())
    })?;
    let m = by_magnet(&mut c)?.unwrap();
    check(
        m.name == MAGNET_NAME && m.size == 3_000_000,
        format!("from the magnet: {} of {} bytes", m.name, m.size),
    )?;
    c.partfile_cmd(PartFileCmd::Cancel, &[(m.hash, m.ecid)])
        .map_err(e)?;
    until(&mut c, 10, "the magnet's download cancelled", &|c| {
        Ok(by_magnet(c)?.is_none())
    })?;
    println!("ok: a magnet link added as its ed2k link, then cancelled");

    // Shared files: a file in the incoming folder, after a reload.
    let name = "gui check shared.bin";
    std::fs::write(incoming.join(name), vec![7u8; 4096])
        .map_err(|err| format!("writing into {}: {err}", incoming.display()))?;
    c.shared_reload().map_err(e)?;
    let shared = |c: &mut Client| -> R<Option<remule_ec::model::SharedFile>> {
        Ok(c.shared_files()
            .map_err(e)?
            .into_iter()
            .find(|f| f.name == name))
    };
    until(&mut c, 60, "the new file shared", &|c| {
        Ok(shared(c)?.is_some())
    })?;
    let sf = shared(&mut c)?.unwrap();
    check(sf.size == 4096, format!("shared size {}", sf.size))?;
    // Its folder, as Open finds the file on this machine.
    let on_disk = std::path::Path::new(&sf.path).join(&sf.name);
    check(
        on_disk.exists(),
        format!("{} not on disk", on_disk.display()),
    )?;
    c.set_shared_priority(&[sf.hash], 3).map_err(e)?;
    until(&mut c, 10, "the shared file's priority", &|c| {
        Ok(shared(c)?.is_some_and(|f| f.priority == 3))
    })?;
    // aMule's other upload priorities: Release, then Very low, then back.
    for p in [6u8, 4, 3] {
        c.set_shared_priority(&[sf.hash], p).map_err(e)?;
        until(
            &mut c,
            10,
            &format!("the shared file's priority {p}"),
            &|c| Ok(shared(c)?.is_some_and(|f| f.priority == u64::from(p))),
        )?;
    }
    println!("ok: a new file shared after a reload, its priority set, Release and Very low too");
    update_like_shared(&mut c, &mut u)?;
    println!("ok: the shared files read from the incremental update as listed");
    // Each with its availability, a count per part, as its parts bar
    // shows it (`CKnownFile_Encoder`), on a connection of its own so the
    // first update carries it whole.
    let mut fresh = Client::connect(&opts).map_err(e)?;
    let mut fu = Updates::default();
    let v = fresh.update(&mut fu).map_err(e)?;
    let f = v
        .shared
        .iter()
        .find(|f| f.name == name)
        .ok_or("the new file not in a fresh update")?;
    let parts = f
        .availability
        .as_ref()
        .ok_or("no availability for the shared file")?;
    check(!parts.is_empty(), "an empty availability")?;
    println!(
        "ok: the shared file's availability over {} part(s)",
        parts.len()
    );

    // Verified (answered at once; its result told with the file once the
    // check is done), then renamed on disk.
    c.verify_local_data(sf.hash).map_err(e)?;
    until(&mut c, 20, "the verification's result", &|c| {
        Ok(c.shared_files()
            .map_err(e)?
            .iter()
            .any(|f| f.hash == sf.hash && f.verify_date > 0))
    })?;
    let v = c
        .shared_files()
        .map_err(e)?
        .into_iter()
        .find(|f| f.hash == sf.hash)
        .ok_or("the shared file is gone")?;
    check(
        !v.verify_corrupt(),
        format!("verified corrupt: {}", v.verify_corrupt_text()),
    )?;
    println!("ok: verified intact");
    // Its media metadata probed again: queued, or refused for a reason the
    // daemon names (no helper, turned off, not audio or video).
    match c.refresh_media_metadata(&[sf.hash]) {
        Ok(n) => println!("ok: media metadata refresh queued {n}"),
        Err(remule_ec::Error::Failed(m))
            if m.starts_with("Media metadata extraction is")
                || m.starts_with("File is not eligible") =>
        {
            println!("ok: media metadata refresh refused: {m}")
        }
        Err(x) => return Err(format!("media metadata refresh: {x}")),
    }
    let new_name = "gui check renamed.bin";
    c.rename_file(sf.hash, new_name).map_err(e)?;
    until(&mut c, 10, "the shared file renamed", &|c| {
        Ok(c.shared_files()
            .map_err(e)?
            .iter()
            .any(|f| f.hash == sf.hash && f.name == new_name))
    })?;
    check(
        incoming.join(new_name).exists() && !incoming.join(name).exists(),
        "not renamed on disk",
    )?;
    println!("ok: the shared file verified and renamed on disk");
    update_like_shared(&mut c, &mut u)?;

    // A server made static and given a priority, by its ECID; then as it
    // was.
    let srv = c.servers().map_err(e)?.remove(0);
    let mut id = None;
    for _ in 0..40 {
        let ids = c.update(&mut u).map_err(e)?.servers;
        id = ids
            .iter()
            .find(|i| i.ip == srv.ip && i.port == srv.port)
            .map(|i| i.ecid);
        if id.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let ecid = id.ok_or("no ECID for the server in the update")?;
    c.server_set_static(ecid, !srv.is_static).map_err(e)?;
    c.server_set_priority(ecid, 1).map_err(e)?;
    until(&mut c, 10, "the server static and high", &|c| {
        let s = c.servers().map_err(e)?.remove(0);
        Ok(s.is_static != srv.is_static && s.priority == 1)
    })?;
    c.server_set_static(ecid, srv.is_static).map_err(e)?;
    c.server_set_priority(ecid, srv.priority as u32)
        .map_err(e)?;
    println!("ok: the server made static and high by its ECID, then as it was");

    // A server link pasted, as the GUI adds it (`EC_OP_ADD_LINK`): the
    // server listed, then removed. TEST-NET-3, never reached, and not
    // among the ranges aMule's `IsGoodIP` refuses (192.0.2.0/24 is).
    const LINKED: [u8; 4] = [203, 0, 113, 10];
    c.add_links(&["ed2k://|server|203.0.113.10|4665|/".to_owned()])
        .map_err(e)?;
    let listed = |c: &mut Client| -> R<bool> {
        Ok(c.servers()
            .map_err(e)?
            .iter()
            .any(|s| s.ip == LINKED && s.port == 4665))
    };
    until(&mut c, 10, "the linked server listed", &|c| listed(c))?;
    c.server_remove(LINKED, 4665).map_err(e)?;
    until(&mut c, 10, "the linked server removed", &|c| {
        Ok(!listed(c)?)
    })?;
    println!("ok: a server link added the server, then it was removed");

    // The servers' messages, read and cleared.
    c.server_info().map_err(e)?;
    c.clear_server_info().map_err(e)?;
    println!("ok: the servers' messages read and cleared");

    prefs_round_trip(&mut c)?;

    // The log, as the Networks page asks for it.
    let log = c.log().map_err(e)?;
    check(!log.trim().is_empty(), "an empty log")?;
    println!("ok: the log ({} lines)", log.lines().count());
    // Its last line alone, as the status bar starts with it.
    let last = c.last_log_entry().map_err(e)?;
    // (A line may have come since: only that there is one is checked.)
    check(
        !last.is_empty() && !last.contains('\n'),
        format!("the last log line {last:?}"),
    )?;
    println!("ok: the log's last line: {last}");
    // A line written into it, then read back there.
    let note = format!("remule gui_check note {}", std::process::id());
    c.add_log_line(&note, false, true).map_err(e)?;
    until(&mut c, 10, "the line written into the log", &|c| {
        Ok(c.log().map_err(e)?.contains(&note))
    })?;
    c.add_log_line(&note, true, false).map_err(e)?;
    println!("ok: a line written into the log and read back, one into the debug log");

    // The debug log: aMule's is its log; read, then cleared.
    let debug = c.debug_log().map_err(e)?;
    check(!debug.trim().is_empty(), "an empty debug log")?;
    c.reset_debug_log().map_err(e)?;
    let after = c.debug_log().map_err(e)?;
    check(
        after.len() < debug.len(),
        format!(
            "{} bytes after the reset, {} before",
            after.len(),
            debug.len()
        ),
    )?;
    println!(
        "ok: the debug log ({} lines) read and cleared",
        debug.lines().count()
    );

    // A category, as the transfers' tabs make one: created, its title and
    // comment edited, deleted.
    let before = c.categories().map_err(e)?;
    let cat = remule_ec::model::Category {
        title: "GUI check".into(),
        comment: "made by gui_check".into(),
        ..Default::default()
    };
    c.create_category(&cat).map_err(e)?;
    let made = |c: &mut Client, title: &str| -> R<Option<remule_ec::model::Category>> {
        Ok(c.categories()
            .map_err(e)?
            .into_iter()
            .find(|x| x.title == title))
    };
    until(&mut c, 10, "the category listed", &|c| {
        Ok(made(c, "GUI check")?.is_some())
    })?;
    let mut mine = made(&mut c, "GUI check")?.unwrap();
    mine.title = "GUI check edited".into();
    mine.comment = "edited".into();
    c.update_category(&mine).map_err(e)?;
    until(&mut c, 10, "the category edited", &|c| {
        Ok(made(c, "GUI check edited")?.is_some_and(|x| x.comment == "edited"))
    })?;
    c.delete_category(mine.index).map_err(e)?;
    until(&mut c, 10, "the category deleted", &|c| {
        Ok(c.categories().map_err(e)?.len() == before.len())
    })?;
    println!("ok: a category created, edited and deleted");

    // A download put into a category and back, as its menu's Set
    // category does.
    c.create_category(&remule_ec::model::Category {
        title: "GUI check downloads".into(),
        ..Default::default()
    })
    .map_err(e)?;
    let cat_index = |c: &mut Client| -> R<Option<u32>> {
        Ok(c.categories()
            .map_err(e)?
            .into_iter()
            .find(|x| x.title == "GUI check downloads")
            .map(|x| x.index))
    };
    until(&mut c, 10, "the downloads' category listed", &|c| {
        Ok(cat_index(c)?.is_some())
    })?;
    let index = cat_index(&mut c)?.unwrap();
    const CAT_LINK_NAME: &str = "GUI Category.iso";
    let chash = [0x5Au8; 16];
    c.add_links(&[format!(
        "ed2k://|file|{}|4000000|{}|/",
        CAT_LINK_NAME.replace(' ', "%20"),
        "5A".repeat(16)
    )])
    .map_err(e)?;
    let in_queue = |c: &mut Client| -> R<Option<remule_ec::model::PartFile>> {
        Ok(c.download_queue()
            .map_err(e)?
            .into_iter()
            .find(|f| f.hash == chash))
    };
    until(&mut c, 10, "the category's download in the queue", &|c| {
        Ok(in_queue(c)?.is_some())
    })?;
    let d = in_queue(&mut c)?.unwrap();
    let target = [(d.hash, d.ecid)];
    c.set_download_category(&target, index).map_err(e)?;
    until(&mut c, 10, "the download in the category", &|c| {
        Ok(in_queue(c)?.is_some_and(|f| f.category == u64::from(index)))
    })?;
    c.set_download_category(&target, 0).map_err(e)?;
    until(&mut c, 10, "the download out of the category", &|c| {
        Ok(in_queue(c)?.is_some_and(|f| f.category == 0))
    })?;
    c.partfile_cmd(PartFileCmd::Cancel, &target).map_err(e)?;
    until(&mut c, 10, "the category's download cancelled", &|c| {
        Ok(in_queue(c)?.is_none())
    })?;
    c.delete_category(index).map_err(e)?;
    println!("ok: a download put into a category and back");

    // A friend added with its user hash, as the friends' form adds one,
    // given the friend slot and back, then removed.
    let fhash = [0x3Cu8; 16];
    c.friend_add_peer(fhash, [198, 51, 100, 23], 4662, "GUI check friend")
        .map_err(e)?;
    let mut fu = Updates::default();
    let friend = |c: &mut Client, fu: &mut Updates| -> R<Option<remule_ec::updates::Friend>> {
        Ok(c.update(fu)
            .map_err(e)?
            .friends
            .into_iter()
            .find(|f| f.name == "GUI check friend"))
    };
    let mut found = None;
    for _ in 0..40 {
        found = friend(&mut c, &mut fu)?;
        if found.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let f = found.ok_or("never: the friend listed")?;
    check(
        f.hash == Some(fhash),
        format!("the friend's hash {:?}", f.hash),
    )?;
    c.friend_slot(f.ecid, true).map_err(e)?;
    let mut slotted = false;
    for _ in 0..40 {
        if friend(&mut c, &mut fu)?.is_some_and(|f| f.friend_slot) {
            slotted = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    check(slotted, "never: the friend slot given")?;
    c.friend_slot(f.ecid, false).map_err(e)?;
    c.friend_remove(f.ecid).map_err(e)?;
    let mut gone = false;
    for _ in 0..40 {
        if friend(&mut c, &mut fu)?.is_none() {
            gone = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    check(gone, "never: the friend removed")?;
    println!("ok: a friend added with its hash, given the slot, removed");

    // A server added by its address, as the Networks page's form adds one
    // (`EC_OP_SERVER_ADD`), then removed. TEST-NET-3, never reached.
    const ADDED: [u8; 4] = [203, 0, 113, 11];
    c.server_add("203.0.113.11:4667", "GUI check server")
        .map_err(e)?;
    let added = |c: &mut Client| -> R<bool> {
        Ok(c.servers()
            .map_err(e)?
            .iter()
            .any(|s| s.ip == ADDED && s.port == 4667))
    };
    until(&mut c, 10, "the server added by address", &|c| added(c))?;
    c.server_remove(ADDED, 4667).map_err(e)?;
    until(&mut c, 10, "the added server removed", &|c| Ok(!added(c)?))?;
    println!("ok: a server added by address, then removed");

    // The IP filter reloaded, as the Networks page's button asks.
    c.ipfilter_reload().map_err(e)?;
    println!("ok: the IP filter reloaded");

    // The log cleared, as the Networks page's Clear does: shorter after.
    let full = c.log().map_err(e)?;
    c.reset_log().map_err(e)?;
    let cleared = c.log().map_err(e)?;
    check(
        cleared.len() < full.len(),
        format!(
            "{} bytes after clearing, {} before",
            cleared.len(),
            full.len()
        ),
    )?;
    println!("ok: the log cleared");

    // The shared file deleted from disk, as the shared files' Delete from
    // disk does (`EC_OP_KNOWNFILE_DELETE`, the file named by hash, ECID,
    // folder and name as the daemon told them): gone from the list and the
    // disk.
    let gone_name = "gui check renamed.bin";
    let sf = c
        .shared_files()
        .map_err(e)?
        .into_iter()
        .find(|f| f.name == gone_name)
        .ok_or("the renamed shared file not listed")?;
    c.delete_from_disk(&sf).map_err(e)?;
    until(&mut c, 10, "the shared file unshared", &|c| {
        Ok(!c
            .shared_files()
            .map_err(e)?
            .iter()
            .any(|f| f.hash == sf.hash))
    })?;
    check(
        !incoming.join(gone_name).exists(),
        "the shared file still on disk",
    )?;
    println!("ok: a shared file deleted from disk");

    // Off the server and back on it, as the Networks page's Disconnect and
    // "Connect to this server" do: a HighID again.
    let srv = c.servers().map_err(e)?.remove(0);
    c.server_disconnect().map_err(e)?;
    until(&mut c, 20, "off the server", &|c| {
        Ok(!c.stats().map_err(e)?.conn.ed2k_connected())
    })?;
    c.server_connect(Some((srv.ip, srv.port))).map_err(e)?;
    until(&mut c, 40, "on the server again", &|c| {
        let conn = c.stats().map_err(e)?.conn;
        Ok(conn.ed2k_connected() && !conn.low_id())
    })?;
    println!("ok: off the server and back on it, with a HighID");

    if shutdown {
        // As the GUI's ⏻ asks it.
        c.shutdown().map_err(e)?;
        println!("ok: shutdown acknowledged");
    }
    Ok(())
}

/// Every preference page the GUI edits, sent back as read and read
/// again: it must come back the same (the daemon's own state, GeoIP's
/// download and the like, left out).
fn prefs_round_trip(c: &mut Client) -> R<()> {
    fn same<T: PartialEq + std::fmt::Debug>(page: &str, a: &T, b: &T) -> R<()> {
        check(a == b, format!("{page}: sent back {a:?}, read {b:?}"))
    }
    let core = c.core_prefs().map_err(e)?;
    c.set_core_prefs(&core).map_err(e)?;
    same("general", &core, &c.core_prefs().map_err(e)?)?;

    let net = c.network_prefs().map_err(e)?;
    c.set_network_prefs(&net).map_err(e)?;
    same("network", &net, &c.network_prefs().map_err(e)?)?;

    let (f, s) = c.file_and_server_prefs().map_err(e)?;
    c.set_file_and_server_prefs(&f, &s).map_err(e)?;
    same(
        "files and servers",
        &(f, s),
        &c.file_and_server_prefs().map_err(e)?,
    )?;

    let sec = c.security_prefs().map_err(e)?;
    c.set_security_prefs(&sec).map_err(e)?;
    same("security", &sec, &c.security_prefs().map_err(e)?)?;

    let msg = c.message_prefs().map_err(e)?;
    c.set_message_prefs(&msg).map_err(e)?;
    same("messages", &msg, &c.message_prefs().map_err(e)?)?;

    let tw = c.tweak_prefs().map_err(e)?;
    c.set_tweak_prefs(&tw).map_err(e)?;
    same("core tweaks", &tw, &c.tweak_prefs().map_err(e)?)?;
    // A debug category turned the other way and read back, then as it was
    // (when the daemon tells them).
    if !tw.debug_categories.is_empty() {
        let mut d = tw.clone();
        d.debug_categories[0].1 = !d.debug_categories[0].1;
        c.set_tweak_prefs(&d).map_err(e)?;
        same(
            "a debug category changed",
            &d.debug_categories,
            &c.tweak_prefs().map_err(e)?.debug_categories,
        )?;
        c.set_tweak_prefs(&tw).map_err(e)?;
        same(
            "core tweaks as they were",
            &tw,
            &c.tweak_prefs().map_err(e)?,
        )?;
        println!(
            "ok: the debug category {} turned the other way and back",
            tw.debug_categories[0].0
        );
    }

    // GeoIP's state is the daemon's: left out.
    let settings = |mut k: remule_ec::model::KadGeoPrefs| {
        k.geoip_loaded = false;
        k.geoip_downloading = false;
        k.geoip_last_result.clear();
        k.geoip_loaded_source.clear();
        k.geoip_db_path.clear();
        k
    };
    let kg = c.kad_geo_prefs().map_err(e)?;
    if kg.geoip_supported {
        println!("ok: the GeoIP database's file told: {:?}", kg.geoip_db_path);
    }
    c.set_kad_geo_prefs(&kg).map_err(e)?;
    same(
        "kad and geoip",
        &settings(kg),
        &settings(c.kad_geo_prefs().map_err(e)?),
    )?;

    let rc = c.remote_prefs().map_err(e)?;
    c.set_remote_prefs(&rc).map_err(e)?;
    same("remote controls", &rc, &c.remote_prefs().map_err(e)?)?;
    // The passwords: set, then told only as set; guests let in, then out.
    let mut pw = rc.clone();
    pw.new_web_password = "interop-web".into();
    pw.web_guest = true;
    pw.new_web_guest_password = "interop-guest".into();
    pw.new_api_password = "interop-api".into();
    pw.api_guest = true;
    pw.new_api_guest_password = "interop-api-guest".into();
    c.set_remote_prefs(&pw).map_err(e)?;
    let told = c.remote_prefs().map_err(e)?;
    check(
        told.web_password_set
            && told.web_guest
            && told.web_guest_password_set
            && told.api_password_set
            && told.api_guest,
        format!("passwords told as {told:?}"),
    )?;
    let mut off = told.clone();
    off.web_guest = false;
    off.api_guest = false;
    c.set_remote_prefs(&off).map_err(e)?;
    let told = c.remote_prefs().map_err(e)?;
    check(
        !told.web_guest && !told.api_guest && told.web_password_set && told.api_password_set,
        format!("guests off told as {told:?}"),
    )?;
    println!("ok: the web server's and amuleapi's passwords set, guests let in and out");

    let dirs = c.dir_prefs().map_err(e)?;
    c.set_dir_prefs(&dirs).map_err(e)?;
    same("folders", &dirs, &c.dir_prefs().map_err(e)?)?;

    let shared = c.shared_dirs().map_err(e)?;
    let refused = c.set_shared_dirs(&shared).map_err(e)?;
    check(
        refused.is_empty(),
        format!("shared folders refused: {refused:?}"),
    )?;
    same("shared folders", &shared, &c.shared_dirs().map_err(e)?)?;
    println!("ok: every preference page sent back as read, read again the same");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (host, port, password, incoming) = match args.as_slice() {
        [h, p, pw, dir, ..] => match p.parse::<u16>() {
            Ok(p) => (h.as_str(), p, pw.as_str(), Path::new(dir)),
            Err(_) => {
                eprintln!("bad port {p}");
                return ExitCode::from(2);
            }
        },
        _ => {
            eprintln!("usage: gui_check HOST PORT PASSWORD INCOMING_DIR [--shutdown]");
            return ExitCode::from(2);
        }
    };
    let shutdown = args.iter().any(|a| a == "--shutdown");
    match run(host, port, password, incoming, shutdown) {
        Ok(()) => {
            println!("PASS: remule-gui's requests against {host}:{port}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!("FAIL: {err}");
            ExitCode::FAILURE
        }
    }
}
