// SPDX-License-Identifier: GPL-2.0-or-later
//! The EC worker thread.
//!
//! amulegui drives `CRemoteConnect` from wx timers on the GUI thread. Here
//! one thread owns the blocking [`Client`]: it polls the daemon on a schedule
//! that favours the page on screen, runs the commands the UI queues, and
//! sends everything back as [`Update`]s. The UI never blocks on the network.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use remule_ec::model::{
    PartFile, SearchKind, SearchParams, SearchProgress, SearchResult, Server, SharedFile, Stats,
};
use remule_ec::{Client, ConnectOptions, Error, ServerInfo};

/// The pages, as the buttons of aMule's main toolbar (amuleDlg.cpp).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum Page {
    Networks = 0,
    Searches = 1,
    Transfers = 2,
    Shared = 3,
    Statistics = 4,
    /// aMule's Messages window: the chats and the friend list.
    Messages = 5,
}

impl Page {
    fn from_u8(v: u8) -> Page {
        match v {
            0 => Page::Networks,
            1 => Page::Searches,
            3 => Page::Shared,
            4 => Page::Statistics,
            5 => Page::Messages,
            _ => Page::Transfers,
        }
    }
}

pub enum Update {
    /// Graph points newer than those sent before, oldest first.
    Graphs(
        Vec<remule_ec::model::GraphPoint>,
        Option<remule_ec::model::SessionTotals>,
    ),
    Connected(ServerInfo),
    /// The login failed: why, and whether the daemon refused the password
    /// (then trying again cannot help).
    ConnectFailed(String, bool),
    /// The connection died after login.
    Lost(String),
    Stats(Box<Stats>),
    Downloads(Vec<PartFile>),
    Shared(Vec<SharedFile>),
    Servers(Vec<Server>),
    Search(Vec<SearchResult>, SearchProgress),
    Friends(Vec<remule_ec::updates::Friend>),
    StatsTree(Box<remule_ec::stattree::StatNode>),
    Categories(Vec<remule_ec::model::Category>),
    SearchTabs(Vec<remule_ec::model::SearchTab>),
    /// The settings, for the preferences dialog.
    Prefs(Box<crate::prefs::PrefsEdit>),
    /// The upload slots, the queue and the sources' peers.
    Clients(Vec<remule_ec::updates::Peer>),
    ServerIds(Vec<remule_ec::updates::ServerId>),
    /// The servers' messages, whole.
    ServerInfo(String),
    /// The daemon's latest log line, asked at login, for the status bar
    /// until new lines come with the statistics.
    LastLog(String),
    /// The user's nick, asked at login (for the feedback copied).
    Nick(String),
    /// What our links name us by, asked at login.
    Identity(crate::links::Identity),
    /// The EC password changed to this digest.
    EcPassword(String),
    /// "More" asked of a search (0: the current one): whether it can be
    /// widened again, when the daemon tells.
    SearchMore {
        id: u32,
        reaskable: Option<bool>,
    },
    /// The Kad lookup diagnostics, as text.
    KadLookups(String),
    /// The Kad contacts over the ID space; None when the daemon does not
    /// tell it.
    KadDistribution(Option<remule_ec::model::KadDistribution>),
    /// The Kad buddy counters; None when the daemon does not tell them.
    KadBuddy(Option<Vec<remule_ec::model::BuddyCounter>>),
    /// The chat sessions, with the messages new since the last ones.
    Chat(remule_ec::chat::ChatSessions),
    /// The peers the daemon's credit store knows.
    KnownClients(Vec<remule_ec::model::KnownClient>),
    /// The outcome of a user command, for the notice area.
    Notice {
        ok: bool,
        text: String,
    },
}

/// The nick, and what our links name us by: the general and connection
/// settings and the obfuscation ones (left empty where not told).
fn identity_of(c: &mut Client) -> (String, crate::links::Identity) {
    let core = c.core_prefs().unwrap_or_default();
    let crypt = c
        .security_prefs()
        .map(|p| {
            (
                p.obfuscation_supported,
                p.obfuscation_requested,
                p.obfuscation_required,
            )
        })
        .unwrap_or_default();
    (
        core.nick,
        crate::links::Identity {
            hostname: core.hostname,
            port: core.tcp_port,
            user_hash: core.user_hash,
            crypt,
            download_capacity: core.download_capacity,
        },
    )
}

/// A command to run against the daemon. Returns the text to show on success.
pub type Job = Box<dyn FnOnce(&mut Client) -> Result<String, Error> + Send>;

enum Cmd {
    Connect(ConnectOptions),
    Disconnect,
    Job(Job),
    Search(SearchKind, SearchParams),
    SearchStop,
    /// Kad asked for more results of a search (0: the current one).
    SearchMore(u32),
    RefreshShared,
    /// Everything fetched again at the next poll.
    RefreshAll,
    LoadPrefs,
    EcPassword(String),
    Identity,
    ClientHistory,
    KadLookups,
    KadDistribution,
    KadBuddy,
    /// Show this search's results (0: the current search's).
    SearchTab(u32),
    TreeCap(u8),
    GraphEvery(u8),
    TreeEvery(u8),
    ChatSend(remule_ec::chat::ChatTarget, String),
    ChatClose(remule_ec::chat::ChatTarget),
    ChatCaptcha(remule_ec::chat::ChatTarget, u32, String),
}

pub struct Worker {
    tx: Sender<Cmd>,
    pub rx: Receiver<Update>,
    page: Arc<AtomicU8>,
}

impl Worker {
    pub fn spawn(ctx: eframe::egui::Context) -> Worker {
        let (tx, cmd_rx) = mpsc::channel();
        let (up_tx, rx) = mpsc::channel();
        let page = Arc::new(AtomicU8::new(Page::Transfers as u8));
        let page2 = page.clone();
        thread::Builder::new()
            .name("ec-worker".into())
            .spawn(move || Loop::new(cmd_rx, up_tx, page2, ctx).run())
            .expect("spawn EC worker");
        Worker { tx, rx, page }
    }

    pub fn set_page(&self, p: Page) {
        self.page.store(p as u8, Ordering::Relaxed);
    }

    pub fn connect(&self, o: ConnectOptions) {
        let _ = self.tx.send(Cmd::Connect(o));
    }

    pub fn disconnect(&self) {
        let _ = self.tx.send(Cmd::Disconnect);
    }

    pub fn job(&self, f: impl FnOnce(&mut Client) -> Result<String, Error> + Send + 'static) {
        let _ = self.tx.send(Cmd::Job(Box::new(f)));
    }

    pub fn search(&self, kind: SearchKind, params: SearchParams) {
        let _ = self.tx.send(Cmd::Search(kind, params));
    }

    pub fn search_stop(&self) {
        let _ = self.tx.send(Cmd::SearchStop);
    }

    /// "More": the search by this ID widened (0: the current one).
    pub fn search_more(&self, id: u32) {
        let _ = self.tx.send(Cmd::SearchMore(id));
    }

    pub fn refresh_shared(&self) {
        let _ = self.tx.send(Cmd::RefreshShared);
    }

    pub fn refresh_all(&self) {
        let _ = self.tx.send(Cmd::RefreshAll);
    }

    /// The client versions each list of the statistics tree shows (0:
    /// all), the tree asked again.
    /// How often the graphs are asked for, seconds (aMule's
    /// `StatGraphsInterval`; 0: not at all).
    pub fn set_graph_every(&self, secs: u8) {
        let _ = self.tx.send(Cmd::GraphEvery(secs));
    }

    /// How often the statistics tree is asked for while shown, seconds
    /// (aMule's `statsInterval`).
    pub fn set_tree_every(&self, secs: u8) {
        let _ = self.tx.send(Cmd::TreeEvery(secs));
    }

    pub fn set_tree_cap(&self, cap: u8) {
        let _ = self.tx.send(Cmd::TreeCap(cap));
    }

    /// The search tab shown (0: the current search).
    pub fn set_search_tab(&self, id: u32) {
        let _ = self.tx.send(Cmd::SearchTab(id));
    }

    /// Our nick and what our links name us by, read again (after the
    /// preferences changed).
    pub fn reload_identity(&self) {
        let _ = self.tx.send(Cmd::Identity);
    }

    /// The EC password changed to `digest` (answered with
    /// [`Update::EcPassword`] once the daemon took it).
    pub fn set_ec_password(&self, digest: String) {
        let _ = self.tx.send(Cmd::EcPassword(digest));
    }

    /// Read the settings (answered with [`Update::Prefs`]).
    pub fn load_prefs(&self) {
        let _ = self.tx.send(Cmd::LoadPrefs);
    }

    /// The Kad lookup diagnostics, sent as [`Update::KadLookups`].
    pub fn kad_lookups(&self) {
        let _ = self.tx.send(Cmd::KadLookups);
    }

    /// The Kad contact distribution, sent as [`Update::KadDistribution`].
    pub fn kad_distribution(&self) {
        let _ = self.tx.send(Cmd::KadDistribution);
    }

    /// The Kad buddy counters, sent as [`Update::KadBuddy`].
    pub fn kad_buddy(&self) {
        let _ = self.tx.send(Cmd::KadBuddy);
    }

    /// The credit store's peers, sent as [`Update::KnownClients`].
    pub fn client_history(&self) {
        let _ = self.tx.send(Cmd::ClientHistory);
    }

    /// Say `text` to a peer; the sessions asked again after.
    pub fn chat_send(&self, to: remule_ec::chat::ChatTarget, text: String) {
        let _ = self.tx.send(Cmd::ChatSend(to, text));
    }

    /// The answer to a peer's captcha.
    pub fn chat_captcha(&self, to: remule_ec::chat::ChatTarget, id: u32, text: String) {
        let _ = self.tx.send(Cmd::ChatCaptcha(to, id, text));
    }

    /// Forget a conversation.
    pub fn chat_close(&self, to: remule_ec::chat::ChatTarget) {
        let _ = self.tx.send(Cmd::ChatClose(to));
    }
}

/// When each kind of data was last fetched.
#[derive(Default)]
struct Due {
    stats: Option<Instant>,
    servers: Option<Instant>,
    search: Option<Instant>,
    update: Option<Instant>,
    tree: Option<Instant>,
    categories: Option<Instant>,
    search_tabs: Option<Instant>,
    server_info: Option<Instant>,
    graphs: Option<Instant>,
    chat: Option<Instant>,
}

fn stale(last: Option<Instant>, every: Duration) -> bool {
    last.is_none_or(|t| t.elapsed() >= every)
}

struct Loop {
    cmds: Receiver<Cmd>,
    out: Sender<Update>,
    page: Arc<AtomicU8>,
    ctx: eframe::egui::Context,
    client: Option<Client>,
    due: Due,
    /// Poll search results while a search runs, and once more after.
    search_active: bool,
    /// What the incremental updates told on this connection.
    updates: remule_ec::updates::Updates,
    /// The search tab shown: its results are polled (0: the current).
    search_tab: u32,
    /// The client versions each list of the statistics tree shows (0: all).
    tree_cap: u8,
    graph_every: u8,
    tree_every: u8,
    /// The newest graph point had (0: none yet, so all the daemon has).
    graphs_last: f64,
    /// How many points to ask for: what the daemon says it can answer,
    /// at most [`GRAPH_WIDTH`].
    graph_width: u16,
    /// The daemon keeps chat sessions for us (`EC_TAG_CAN_CHAT_SESSIONS`).
    chat: bool,
    /// Whether the daemon serves `EC_OP_SEARCH_LIST` and the shared
    /// folders' requests (`EC_TAG_CAN_SEARCH_LIST`,
    /// `EC_TAG_CAN_SHAREDDIRS_CONFIG` echoed): one that does not asserts
    /// on them, so they are not sent.
    search_list: bool,
    shared_config: bool,
    /// The daemon skips unchanged results in its union poll
    /// (`EC_TAG_CAN_PARTIAL_SEARCH` echoed): a tab's results are read from
    /// [`Self::union`], kept from those polls.
    partial_search: bool,
    union: remule_ec::model::SearchUnion,
    /// The newest chat message had.
    chat_cursor: u32,
    /// The captchas whose images were told, not to be sent again.
    chat_captchas: Vec<u32>,
}

/// amulegui's `kMaxHistoryPoints`: the daemon's 1-second range.
const GRAPH_WIDTH: u16 = 1800;

impl Loop {
    fn new(
        cmds: Receiver<Cmd>,
        out: Sender<Update>,
        page: Arc<AtomicU8>,
        ctx: eframe::egui::Context,
    ) -> Self {
        Loop {
            cmds,
            out,
            page,
            ctx,
            client: None,
            due: Due::default(),
            search_active: false,
            updates: Default::default(),
            search_tab: 0,
            tree_cap: 0,
            graph_every: 3,
            tree_every: 30,
            graphs_last: 0.0,
            graph_width: GRAPH_WIDTH,
            chat: false,
            search_list: false,
            shared_config: false,
            partial_search: false,
            union: Default::default(),
            chat_cursor: 0,
            chat_captchas: Vec::new(),
        }
    }

    fn send(&self, u: Update) {
        let _ = self.out.send(u);
        self.ctx.request_repaint();
    }

    fn run(mut self) {
        loop {
            match self.cmds.recv_timeout(Duration::from_millis(200)) {
                Ok(cmd) => self.handle(cmd),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return, // UI closed
            }
            if self.client.is_some() {
                if let Err(e) = self.poll() {
                    self.lose(e);
                }
            }
        }
    }

    fn lose(&mut self, e: Error) {
        self.client = None;
        self.search_active = false;
        self.send(Update::Lost(e.to_string()));
    }

    /// Run `f` on the client; a fatal error drops the connection.
    fn with_client<T>(
        &mut self,
        f: impl FnOnce(&mut Client) -> Result<T, Error>,
    ) -> Option<Result<T, Error>> {
        let c = self.client.as_mut()?;
        let r = f(c);
        match r {
            Err(e) if e.is_fatal() => {
                self.lose(e);
                None
            }
            r => Some(r),
        }
    }

    fn notice(&self, r: Result<String, Error>) {
        match r {
            Ok(text) if text.is_empty() => {}
            Ok(text) => self.send(Update::Notice { ok: true, text }),
            Err(e) => self.send(Update::Notice {
                ok: false,
                text: e.to_string(),
            }),
        }
    }

    fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Connect(o) => {
                self.client = None;
                match Client::connect(&o) {
                    Ok(mut c) => {
                        let info = c.info().clone();
                        let last = c.last_log_entry().unwrap_or_default();
                        let (nick, identity) = identity_of(&mut c);
                        self.client = Some(c);
                        self.due = Due::default();
                        // A new connection: the daemon sends everything anew.
                        self.updates = Default::default();
                        self.graphs_last = 0.0;
                        self.chat = info.echoed(remule_ec::codes::EC_TAG_CAN_CHAT_SESSIONS);
                        self.search_list = info.echoed(remule_ec::codes::EC_TAG_CAN_SEARCH_LIST);
                        self.partial_search =
                            info.echoed(remule_ec::codes::EC_TAG_CAN_PARTIAL_SEARCH);
                        self.union = Default::default();
                        self.shared_config =
                            info.echoed(remule_ec::codes::EC_TAG_CAN_SHAREDDIRS_CONFIG);
                        self.chat_cursor = 0;
                        self.chat_captchas.clear();
                        self.send(Update::Connected(info));
                        self.send(Update::LastLog(last));
                        self.send(Update::Nick(nick));
                        self.send(Update::Identity(identity));
                    }
                    Err(e) => {
                        let auth = matches!(e, Error::Auth(_));
                        self.send(Update::ConnectFailed(e.to_string(), auth))
                    }
                }
            }
            Cmd::Disconnect => {
                self.client = None;
                self.search_active = false;
            }
            Cmd::Job(f) => {
                if let Some(r) = self.with_client(f) {
                    self.notice(r);
                    // Show the effect of the command at once.
                    self.due.servers = None;
                    self.due.stats = None;
                    self.due.update = None;
                    self.due.categories = None;
                }
            }
            Cmd::Search(kind, params) => {
                // A new search: shown as the current one.
                self.search_tab = 0;
                if let Some(r) = self.with_client(|c| c.search_start(kind, &params)) {
                    self.search_active = r.is_ok();
                    self.due.search = None;
                    self.notice(r);
                }
            }
            Cmd::SearchStop => {
                if let Some(r) = self.with_client(Client::search_stop) {
                    self.notice(r.map(|()| String::new()));
                    self.due.search = None;
                }
            }
            Cmd::SearchMore(id) => {
                let tab = (id != 0).then_some(id);
                if let Some(r) = self.with_client(|c| c.search_more(tab)) {
                    match r {
                        Ok(reaskable) => {
                            // Results are polled again while it widens.
                            self.search_active = true;
                            self.due.search = None;
                            self.send(Update::SearchMore { id, reaskable });
                        }
                        Err(e) => self.notice(Err(e)),
                    }
                }
            }
            Cmd::RefreshShared => self.due.update = None,
            Cmd::RefreshAll => self.due = Due::default(),
            Cmd::SearchTab(id) => {
                self.search_tab = id;
                self.due.search = None;
            }
            Cmd::GraphEvery(secs) => {
                self.graph_every = secs;
            }
            Cmd::TreeEvery(secs) => {
                self.tree_every = secs.max(5);
            }
            Cmd::TreeCap(cap) => {
                self.tree_cap = cap;
                self.due.tree = None;
            }
            Cmd::KadLookups => {
                if let Some(r) = self.with_client(Client::kad_lookups) {
                    match r {
                        Ok(l) => self.send(Update::KadLookups(remule_ec::lookups::format(&l))),
                        Err(e) => self.notice(Err(e)),
                    }
                }
            }
            Cmd::KadDistribution => {
                if let Some(r) = self.with_client(Client::kad_distribution) {
                    match r {
                        Ok(d) => self.send(Update::KadDistribution(d)),
                        Err(e) => self.notice(Err(e)),
                    }
                }
            }
            Cmd::KadBuddy => {
                if let Some(r) = self.with_client(Client::kad_buddy_counters) {
                    match r {
                        Ok(b) => self.send(Update::KadBuddy(b)),
                        Err(e) => self.notice(Err(e)),
                    }
                }
            }
            Cmd::ClientHistory => {
                if let Some(r) = self.with_client(Client::client_history) {
                    match r {
                        Ok(k) => self.send(Update::KnownClients(k)),
                        Err(e) => self.notice(Err(e)),
                    }
                }
            }
            Cmd::ChatSend(to, text) => {
                if let Some(r) = self.with_client(|c| c.chat_send(to, &text)) {
                    self.notice(r.map(|_| String::new()));
                    self.due.chat = None;
                }
            }
            Cmd::ChatCaptcha(to, id, text) => {
                if let Some(r) = self.with_client(|c| c.chat_answer_captcha(to, id, &text)) {
                    self.notice(r.map(|()| String::new()));
                    self.due.chat = None;
                }
            }
            Cmd::ChatClose(to) => {
                if let Some(r) = self.with_client(|c| c.chat_close(to)) {
                    self.notice(r.map(|()| String::new()));
                    self.due.chat = None;
                }
            }
            Cmd::Identity => {
                if let Some(c) = self.client.as_mut() {
                    let (nick, identity) = identity_of(c);
                    self.send(Update::Nick(nick));
                    self.send(Update::Identity(identity));
                }
            }
            Cmd::EcPassword(digest) => {
                let Some(c) = self.client.as_mut() else {
                    return;
                };
                match c.set_ec_password(&digest) {
                    Ok(()) => {
                        self.send(Update::EcPassword(digest));
                        self.send(Update::Notice {
                            ok: true,
                            text: "The EC password was changed".into(),
                        });
                    }
                    Err(e) => self.send(Update::Notice {
                        ok: false,
                        text: format!("The EC password was not changed: {e}"),
                    }),
                }
            }
            Cmd::LoadPrefs => {
                let shared_config = self.shared_config;
                let read = |c: &mut Client| {
                    let core = c.core_prefs()?;
                    let (files, servers) = c.file_and_server_prefs()?;
                    let security = c.security_prefs()?;
                    let network = c.network_prefs()?;
                    let dirs = c.dir_prefs()?;
                    let messages = c.message_prefs()?;
                    let tweaks = c.tweak_prefs()?;
                    let kad_geo = c.kad_geo_prefs()?;
                    let remote = c.remote_prefs()?;
                    let shared = if shared_config {
                        c.shared_dirs()?
                    } else {
                        Vec::new()
                    };
                    Ok(crate::prefs::PrefsEdit {
                        core,
                        network,
                        proxy_password: String::new(),
                        new_ec_password: String::new(),
                        new_ec_password_again: String::new(),
                        files,
                        servers,
                        security,
                        dirs,
                        messages,
                        tweaks,
                        kad_geo,
                        remote,
                        geoip_fetch: false,
                        shared_config,
                        shared_read: shared.clone(),
                        shared,
                        new_shared: Default::default(),
                        new_server_url: String::new(),
                        page: crate::prefs::PrefsPage::General,
                    })
                };
                if let Some(r) = self.with_client(read) {
                    match r {
                        Ok(p) => self.send(Update::Prefs(Box::new(p))),
                        Err(e) => self.notice(Err(e)),
                    }
                }
            }
        }
    }

    fn poll(&mut self) -> Result<(), Error> {
        let page = Page::from_u8(self.page.load(Ordering::Relaxed));
        let secs = Duration::from_secs;
        let c = self.client.as_mut().expect("connected");

        if stale(self.due.stats, secs(1)) {
            let s = c.stats()?;
            self.due.stats = Some(Instant::now());
            let _ = self.out.send(Update::Stats(Box::new(s)));
        }
        if self.graph_every > 0 && stale(self.due.graphs, secs(self.graph_every.into())) {
            let g = c.stats_graphs(self.graphs_last, 1, self.graph_width)?;
            self.due.graphs = Some(Instant::now());
            if let Some(g) = g {
                self.graphs_last = g.last;
                if let Some(d) = g.depth {
                    self.graph_width = d.min(GRAPH_WIDTH);
                }
                let _ = self.out.send(Update::Graphs(g.points, g.session));
            }
        }
        // The incremental update, as amulegui polls it: the downloads and
        // the shared files (each sent with only what changed), the friends,
        // the clients and the servers' ECIDs in one reply. Often on the pages that show
        // them, now and then elsewhere for the downloads' totals.
        let update_every = match page {
            Page::Transfers => secs(1),
            Page::Messages | Page::Networks | Page::Shared => secs(2),
            _ => secs(4),
        };
        if stale(self.due.update, update_every) {
            let v = c.update(&mut self.updates)?;
            self.due.update = Some(Instant::now());
            let _ = self.out.send(Update::Downloads(v.downloads));
            let _ = self.out.send(Update::Friends(v.friends));
            let _ = self.out.send(Update::Clients(v.clients));
            let _ = self.out.send(Update::ServerIds(v.servers));
            // The shared list can be large: handed over for its page only.
            if page == Page::Shared {
                let _ = self.out.send(Update::Shared(v.shared));
            }
        }
        let srv_every = if page == Page::Networks {
            secs(5)
        } else {
            secs(60)
        };
        if stale(self.due.servers, srv_every) {
            let s = c.servers()?;
            self.due.servers = Some(Instant::now());
            let _ = self.out.send(Update::Servers(s));
        }
        // The search tabs, for their page.
        if self.search_list && page == Page::Searches && stale(self.due.search_tabs, secs(2)) {
            let t = c.search_list()?;
            self.due.search_tabs = Some(Instant::now());
            let _ = self.out.send(Update::SearchTabs(t));
        }
        // The categories, for the downloads' tabs and for where search
        // results go.
        if matches!(page, Page::Transfers | Page::Searches) && stale(self.due.categories, secs(10))
        {
            let cats = c.categories()?;
            self.due.categories = Some(Instant::now());
            let _ = self.out.send(Update::Categories(cats));
        }
        // The statistics tree, for its page.
        if page == Page::Statistics && stale(self.due.tree, secs(self.tree_every.into())) {
            let t = c.stats_tree_capped(self.tree_cap)?;
            self.due.tree = Some(Instant::now());
            let _ = self.out.send(Update::StatsTree(Box::new(t)));
        }
        // The servers' messages, while the Networks page shows them (as
        // amulegui asks while its server window is up).
        if page == Page::Networks && stale(self.due.server_info, secs(3)) {
            let text = c.server_info()?;
            self.due.server_info = Some(Instant::now());
            let _ = self.out.send(Update::ServerInfo(text));
        }
        // Chat: often while its page shows, now and then otherwise, so a
        // message is noticed anywhere.
        let chat_every = if page == Page::Messages {
            secs(1)
        } else {
            secs(3)
        };
        if self.chat && stale(self.due.chat, chat_every) {
            let s = c.chat_sessions_knowing(self.chat_cursor, &self.chat_captchas)?;
            // Pending ones only; their images, once had.
            self.chat_captchas = s
                .sessions
                .iter()
                .filter(|x| {
                    x.captcha_id != 0
                        && (x.captcha_image.is_some()
                            || self.chat_captchas.contains(&x.captcha_id)
                            || x.messages
                                .iter()
                                .any(|m| m.id == x.captcha_id && m.captcha.is_some()))
                })
                .map(|x| x.captcha_id)
                .collect();
            self.due.chat = Some(Instant::now());
            self.chat_cursor = self.chat_cursor.max(s.last_msg_id);
            let _ = self.out.send(Update::Chat(s));
        }
        let search_every = if page == Page::Searches {
            secs(1)
        } else {
            secs(5)
        };
        if (self.search_active || self.due.search.is_none()) && stale(self.due.search, search_every)
        {
            let tab = (self.search_tab != 0).then_some(self.search_tab);
            let progress = c.search_progress_of(tab)?;
            let results = match tab {
                // By the union: one request for every tab, only what changed.
                Some(id) if self.partial_search => {
                    c.poll_search_union(&mut self.union)?;
                    self.union.results(id)
                }
                _ => c.search_results_of(tab)?,
            };
            self.due.search = Some(Instant::now());
            if progress.finished {
                self.search_active = false;
            }
            let _ = self.out.send(Update::Search(results, progress));
        }
        self.ctx.request_repaint();
        Ok(())
    }
}
