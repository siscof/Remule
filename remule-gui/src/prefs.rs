// SPDX-License-Identifier: GPL-2.0-or-later
//! The preferences dialog (`PrefsUnifiedDlg`), the settings most changed:
//! the nick, the ports, the speed limits and the line's capacity, the
//! connection and source limits, and which networks to use. Read from the
//! daemon when opened, sent back with Apply; the daemon applies its rules
//! (a low upload limit caps the download one, a port must be free...).

use eframe::egui::{self, Ui};
use remule_ec::model::{
    shared_dir_refusal, CorePrefs, DirPrefs, FilePrefs, KadGeoPrefs, MessagePrefs, NetworkPrefs,
    RemotePrefs, SecurityPrefs, ServerPrefs, SharedDir, TweakPrefs, GEOIP_SOURCES, PROXY_TYPES,
    SEE_SHARES,
};

/// The dialog's pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefsPage {
    General,
    Network,
    Files,
    Folders,
    Servers,
    Security,
    Messages,
    Tweaks,
    KadGeo,
    Remote,
}

impl PrefsPage {
    /// Each page: its tab's label and its name on the command line
    /// (`--prefs`), in the dialog's order.
    pub const ALL: [(PrefsPage, &'static str, &'static str); 10] = [
        (PrefsPage::General, "General", "general"),
        (PrefsPage::Network, "Network", "network"),
        (PrefsPage::Files, "Files", "files"),
        (PrefsPage::Folders, "Folders", "folders"),
        (PrefsPage::Servers, "Server list", "servers"),
        (PrefsPage::Security, "Security", "security"),
        (PrefsPage::Messages, "Messages", "messages"),
        (PrefsPage::Tweaks, "Core tweaks", "tweaks"),
        (PrefsPage::KadGeo, "Kad and GeoIP", "kad"),
        (PrefsPage::Remote, "Remote controls", "remote"),
    ];

    pub fn from_name(name: &str) -> Option<PrefsPage> {
        Self::ALL.iter().find(|p| p.2 == name).map(|p| p.0)
    }

    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|p| p.0 == self).map_or("", |p| p.2)
    }
}

/// What the dialog edits: every page's settings, and the page shown.
#[derive(Clone, Debug)]
pub struct PrefsEdit {
    pub core: CorePrefs,
    pub network: NetworkPrefs,
    /// The proxy password typed, sent only when not empty.
    pub proxy_password: String,
    pub files: FilePrefs,
    pub servers: ServerPrefs,
    pub security: SecurityPrefs,
    pub dirs: DirPrefs,
    pub messages: MessagePrefs,
    pub tweaks: TweakPrefs,
    pub kad_geo: KadGeoPrefs,
    pub remote: RemotePrefs,
    /// A new EC password typed twice: sent on its own once both agree.
    pub new_ec_password: String,
    pub new_ec_password_again: String,
    /// "Update now" pressed: fetched once applied.
    pub geoip_fetch: bool,
    /// Whether the daemon lets its shared folders be read and set
    /// (`EC_TAG_CAN_SHAREDDIRS_CONFIG` echoed); else they are neither.
    pub shared_config: bool,
    /// The shared folders as read, and as edited.
    pub shared_read: Vec<SharedDir>,
    pub shared: Vec<SharedDir>,
    /// A folder being added.
    pub new_shared: SharedDir,
    /// A server list URL being added.
    pub new_server_url: String,
    pub page: PrefsPage,
}

/// The Files page's fields.
pub fn file_fields(ui: &mut Ui, f: &mut FilePrefs) {
    ui.strong("New downloads");
    ui.checkbox(&mut f.new_paused, "Add new downloads paused");
    ui.checkbox(
        &mut f.new_auto_download_prio,
        "New downloads at automatic priority",
    );
    ui.checkbox(
        &mut f.preview_prio,
        "Try to download the first and last parts first",
    );
    ui.checkbox(&mut f.alloc_full, "Allocate the whole file when starting");
    ui.separator();
    ui.strong("When a download completes");
    ui.checkbox(&mut f.start_next_paused, "Start the next paused download");
    ui.add_enabled_ui(f.start_next_paused, |ui| {
        ui.checkbox(&mut f.start_next_same_cat, "…from the same category");
        ui.checkbox(&mut f.start_next_alpha, "…in alphabetical order");
    });
    ui.separator();
    ui.strong("Integrity");
    ui.checkbox(&mut f.ich, "Intelligent Corruption Handling (ICH)");
    ui.checkbox(&mut f.aich_trust, "Trust every AICH hash");
    ui.checkbox(
        &mut f.endgame,
        "Endgame: ask several sources for the last blocks",
    );
    ui.separator();
    ui.strong("Sharing and disk");
    ui.checkbox(
        &mut f.new_auto_upload_prio,
        "New shared files at automatic priority",
    );
    ui.checkbox(&mut f.save_sources, "Keep the sources of rare downloads");
    ui.checkbox(
        &mut f.create_normal,
        "Create new downloads as normal files, not sparse ones",
    );
    // Only when the daemon can probe (a daemon that does not say may).
    let probe = f.media_metadata_available != Some(false);
    ui.add_enabled(
        probe,
        egui::Checkbox::new(&mut f.media_metadata, "Read shared files' media metadata"),
    )
    .on_disabled_hover_text("The daemon has no media prober (ffprobe)");
    // Only where the daemon can map files (`EC_TAG_FILES_MMAP_SUPPORTED`).
    if let Some(on) = &mut f.mmap {
        ui.checkbox(on, "Access files through memory mapping (mmap)");
    }
    ui.checkbox(
        &mut f.check_free_space,
        "Stop downloading when the temp folder runs low",
    );
    egui::Grid::new("prefs_files")
        .num_columns(3)
        .show(ui, |ui| {
            number(
                ui,
                "Keep free",
                &mut f.min_free_space,
                1 << 20,
                "MiB in the temp folder",
            );
            number(
                ui,
                "Verify shared files every",
                &mut f.reverify_days,
                3650,
                "days, 0: never",
            );
        });
}

/// Which of the dialog's requests have something to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changed {
    pub core: bool,
    pub network: bool,
    pub files_servers: bool,
    pub security: bool,
    pub messages: bool,
    pub tweaks: bool,
    pub kad_geo: bool,
    pub remote: bool,
    pub shared: bool,
    pub dirs: bool,
    /// "Update it when applied" ticked: a request of its own.
    pub geoip_fetch: bool,
}

impl Changed {
    pub const ALL: Changed = Changed {
        core: true,
        network: true,
        files_servers: true,
        security: true,
        messages: true,
        tweaks: true,
        kad_geo: true,
        remote: true,
        shared: true,
        dirs: true,
        geoip_fetch: false,
    };

    /// What differs between the settings read and those edited; a proxy
    /// password typed is a change of its own.
    pub fn between(read: &PrefsEdit, now: &PrefsEdit) -> Changed {
        Changed {
            core: read.core != now.core,
            network: read.network != now.network || !now.proxy_password.is_empty(),
            files_servers: read.files != now.files || read.servers != now.servers,
            security: read.security != now.security,
            messages: read.messages != now.messages,
            tweaks: read.tweaks != now.tweaks,
            kad_geo: read.kad_geo != now.kad_geo,
            remote: read.remote != now.remote,
            shared: now.shared != now.shared_read,
            dirs: read.dirs != now.dirs,
            geoip_fetch: now.geoip_fetch,
        }
    }

    pub fn any(&self) -> bool {
        *self
            != Changed {
                core: false,
                network: false,
                files_servers: false,
                security: false,
                messages: false,
                tweaks: false,
                kad_geo: false,
                remote: false,
                shared: false,
                dirs: false,
                geoip_fetch: false,
            }
    }
}

/// The Server list page's fields.
pub fn server_fields(ui: &mut Ui, s: &mut ServerPrefs, new_url: &mut String) {
    ui.checkbox(&mut s.auto_update, "Update the server list at start");
    ui.checkbox(&mut s.add_from_server, "Add the servers a server tells of");
    ui.checkbox(&mut s.add_from_client, "Add the servers clients tell of");
    ui.checkbox(&mut s.score_system, "Pick servers by their score");
    ui.checkbox(&mut s.smart_id_check, "Smart LowID check on connecting");
    ui.checkbox(&mut s.safe_connect, "Connect to one server at a time");
    ui.checkbox(
        &mut s.autoconnect_static_only,
        "Connect only to static servers",
    );
    ui.checkbox(
        &mut s.manual_high_prio,
        "Servers added by hand at high priority",
    );
    if let Some(on) = s.accelerated_publication.as_mut() {
        ui.checkbox(on, "Offer new shared files to the server at once");
    }
    ui.checkbox(&mut s.remove_dead, "Remove dead servers");
    egui::Grid::new("prefs_servers")
        .num_columns(3)
        .show(ui, |ui| {
            number(ui, "…after", &mut s.dead_retries, 100, "failed tries");
        });
    ui.separator();
    ui.strong("Update the list from");
    let mut remove = None;
    for (i, u) in s.urls.iter().enumerate() {
        ui.horizontal(|ui| {
            if ui.small_button("✖").on_hover_text("Remove").clicked() {
                remove = Some(i);
            }
            ui.label(u);
        });
    }
    if let Some(i) = remove {
        s.urls.remove(i);
    }
    if s.urls.is_empty() {
        ui.label(egui::RichText::new("No sources: the list is updated by hand only.").weak());
    }
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(new_url)
                .hint_text("https://…/server.met")
                .desired_width(300.0),
        );
        let url = new_url.trim();
        let ok = is_list_url(url) && !s.urls.iter().any(|u| u == url);
        if ui.add_enabled(ok, egui::Button::new("Add")).clicked() {
            s.urls.push(url.to_owned());
            new_url.clear();
        }
    });
}

/// A server list source the daemon takes: http or https, with a host, and
/// no spaces.
fn is_list_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"));
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/') && !url.contains(char::is_whitespace))
}

/// A port field.
fn port(ui: &mut Ui, label: &str, v: &mut u16, hint: &str) {
    let mut n = u32::from(*v);
    number(ui, label, &mut n, 65535, hint);
    *v = n as u16;
}

/// A text field in a grid row.
/// A new password: typed hidden, what is set now said beside it.
fn new_password(ui: &mut Ui, label: &str, v: &mut String, set: bool) {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(v)
            .password(true)
            .hint_text(if set { "unchanged" } else { "none set" })
            .desired_width(200.0),
    );
    ui.label(egui::RichText::new(password_state(set, v)).weak());
    ui.end_row();
}

/// What a password field says: kept, replaced, or none.
fn password_state(set: bool, typed: &str) -> &'static str {
    match (set, typed.is_empty()) {
        (_, false) => "set when applied",
        (true, true) => "a password is set",
        (false, true) => "",
    }
}

fn text(ui: &mut Ui, label: &str, v: &mut String, hint: &str) {
    ui.label(label);
    ui.add(egui::TextEdit::singleline(v).desired_width(200.0));
    ui.label(egui::RichText::new(hint).weak());
    ui.end_row();
}

/// The Network page's fields: binding, UPnP, the proxy.
pub fn network_fields(ui: &mut Ui, n: &mut NetworkPrefs, password: &mut String) {
    egui::Grid::new("prefs_bind").num_columns(3).show(ui, |ui| {
        text(
            ui,
            "Bind to address",
            &mut n.bind_address,
            "IPv4 or host name; empty: all",
        );
        // aMule-org #2776: an IPv4 address or a host name, never an IPv6
        // one, so no colon or bracket is taken, typed or pasted.
        n.bind_address.retain(|c| !matches!(c, ':' | '[' | ']'));
        text(ui, "…or interface", &mut n.bind_interface, "empty: any");
    });
    ui.separator();
    // aMule-org #2687: one switch for UPnP and PCP.
    ui.add_enabled_ui(n.upnp_available || n.pcp_available, |ui| {
        ui.checkbox(&mut n.upnp, "Open ports on the router (UPnP, PCP)")
            .on_hover_text(
                "Asks the router to forward the IPv4 ports with UPnP, and to open the TCP and \
                 UDP ports in its IPv6 firewall with UPnP or PCP. Other peers can then connect to you.",
            );
        egui::Grid::new("prefs_upnp").num_columns(3).show(ui, |ui| {
            port(ui, "Gateway's TCP port", &mut n.upnp_tcp_port, "");
        });
    });
    if !n.upnp_available && !n.pcp_available {
        ui.label(egui::RichText::new("The daemon was built without UPnP or PCP.").weak());
    }
    // IPv6, where the daemon has it (`EC_TAG_CONN_ADDRESS_FAMILIES`).
    if let Some(v6) = &mut n.ipv6 {
        ui.separator();
        ui.strong("IPv6");
        egui::Grid::new("prefs_ipv6").num_columns(2).show(ui, |ui| {
            ui.label("Address families");
            choice(
                ui,
                "prefs_families",
                &mut v6.families,
                &remule_ec::model::ADDRESS_FAMILIES,
            );
            ui.end_row();
            // As `UpdateAddressFamiliesControls`: only with IPv6 on.
            ui.label("Advertise my IPv6 address");
            ui.add_enabled_ui(v6.families == 1, |ui| {
                choice(
                    ui,
                    "prefs_advertise6",
                    &mut v6.advertise,
                    &remule_ec::model::IPV6_ADVERTISING,
                );
            });
            ui.end_row();
        });
        ui.label(egui::RichText::new("Takes effect after the daemon restarts.").weak());
    }
    ui.separator();
    ui.checkbox(&mut n.proxy, "Connect through a proxy");
    ui.add_enabled_ui(n.proxy, |ui| {
        egui::Grid::new("prefs_proxy")
            .num_columns(3)
            .show(ui, |ui| {
                ui.label("Type");
                let shown = PROXY_TYPES
                    .get(n.proxy_type as usize)
                    .copied()
                    .unwrap_or("?");
                egui::ComboBox::from_id_salt("proxy_type")
                    .selected_text(shown)
                    .show_ui(ui, |ui| {
                        for (i, name) in PROXY_TYPES.iter().enumerate() {
                            ui.selectable_value(&mut n.proxy_type, i as u32, *name);
                        }
                    });
                ui.label("");
                ui.end_row();
                text(ui, "Host", &mut n.proxy_host, "");
                port(ui, "Port", &mut n.proxy_port, "");
            });
        ui.checkbox(&mut n.proxy_auth, "The proxy asks for a user and password");
        ui.add_enabled_ui(n.proxy_auth, |ui| {
            egui::Grid::new("prefs_proxy_auth")
                .num_columns(3)
                .show(ui, |ui| {
                    text(ui, "User", &mut n.proxy_user, "");
                    ui.label("Password");
                    ui.add(
                        egui::TextEdit::singleline(password)
                            .password(true)
                            .desired_width(200.0),
                    );
                    ui.label(egui::RichText::new("empty: kept as it is").weak());
                    ui.end_row();
                });
        });
    });
}

/// `SharedFolderHint` (aMule-org #2200): said under every folder whose
/// files are shared, the Incoming one and a category's.
pub const SHARED_FOLDER_HINT: &str = "(All files in this folder are shared with other peers)";

/// The Folders page's fields: the download folders, the shared ones and
/// what sharing leaves out.
pub fn folder_fields(ui: &mut Ui, p: &mut PrefsEdit) {
    let d = &mut p.dirs;
    egui::Grid::new("prefs_dirs").num_columns(3).show(ui, |ui| {
        text(ui, "Incoming", &mut d.incoming, "finished downloads");
        ui.label("");
        ui.label(egui::RichText::new(SHARED_FOLDER_HINT).weak());
        ui.end_row();
        text(ui, "Temp", &mut d.temp, "downloads in progress");
    });
    ui.label(
        egui::RichText::new("A folder outside those the daemon allows is left as it was.").weak(),
    );
    ui.separator();
    ui.strong("Shared folders");
    // As amulegui: only with a daemon that serves them.
    if !p.shared_config {
        ui.label(
            egui::RichText::new("This daemon does not let its shared folders be set from here.")
                .weak(),
        );
    } else {
        shared_folders(ui, p);
    }
    ui.separator();
    let d = &mut p.dirs;
    ui.checkbox(&mut d.share_hidden, "Share hidden files");
    ui.checkbox(
        &mut d.auto_rescan,
        "Rescan the shared folders when they change",
    );
    ui.add_enabled(
        false,
        egui::Checkbox::new(
            &mut d.follow_symlinks,
            "Follow symbolic links (set on the daemon)",
        ),
    );
    // Where remote folder settings may point (the daemon's own).
    if !d.allowed_roots.is_empty() {
        ui.label(
            egui::RichText::new(format!(
                "Folders set from here must be under: {}",
                d.allowed_roots.join(", ")
            ))
            .weak(),
        );
    }
    ui.label("Leave out of sharing (separated by ;):");
    ui.add(egui::TextEdit::singleline(&mut d.exclude_patterns).desired_width(360.0));
    ui.checkbox(&mut d.exclude_regex, "The patterns are regular expressions");
}

/// The shared folders listed, added and removed.
fn shared_folders(ui: &mut Ui, p: &mut PrefsEdit) {
    let mut remove = None;
    egui::ScrollArea::vertical()
        .max_height(140.0)
        .show(ui, |ui| {
            if p.shared.is_empty() {
                ui.label(egui::RichText::new("None").weak());
            }
            for (i, f) in p.shared.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("✖").on_hover_text("Stop sharing").clicked() {
                        remove = Some(i);
                    }
                    ui.checkbox(&mut f.recursive, "with subfolders");
                    ui.label(&f.path);
                });
            }
        });
    if let Some(i) = remove {
        p.shared.remove(i);
    }
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut p.new_shared.path)
                .hint_text("/path/to/folder")
                .desired_width(260.0),
        );
        ui.checkbox(&mut p.new_shared.recursive, "with subfolders");
        let path = p.new_shared.path.trim();
        let fresh = !path.is_empty() && !p.shared.iter().any(|f| f.path == path);
        if ui.add_enabled(fresh, egui::Button::new("Add")).clicked() {
            let mut f = std::mem::take(&mut p.new_shared);
            f.path = f.path.trim().to_owned();
            p.shared.push(f);
        }
    });
}

/// What applying the shared folders told: the ones refused and why.
pub fn refused_text(refused: &[(String, u64)]) -> String {
    refused
        .iter()
        .map(|(dir, code)| format!("\n{dir} ({})", shared_dir_refusal(*code)))
        .collect()
}

/// The Messages page's fields: which messages and comments are dropped.
pub fn message_fields(ui: &mut Ui, m: &mut MessagePrefs) {
    ui.checkbox(&mut m.filter, "Filter incoming messages");
    ui.add_enabled_ui(m.filter, |ui| {
        ui.checkbox(&mut m.filter_all, "Drop every message");
        ui.add_enabled_ui(!m.filter_all, |ui| {
            ui.checkbox(&mut m.friends_only, "…but my friends'");
            ui.checkbox(
                &mut m.secure_only,
                "Drop those from clients not securely identified",
            );
            ui.checkbox(&mut m.by_keyword, "Drop those with any of these words:");
            ui.add_enabled(
                m.by_keyword,
                egui::TextEdit::singleline(&mut m.keywords)
                    .hint_text("word1|word2")
                    .desired_width(360.0),
            );
        });
        ui.checkbox(&mut m.show_in_log, "Log the messages dropped");
    });
    if let Some(on) = m.advanced_spam.as_mut() {
        ui.checkbox(on, "Advanced spam filter");
    }
    if let Some(on) = m.captcha.as_mut() {
        ui.checkbox(on, "Ask unknown clients to solve a captcha first");
    }
    ui.separator();
    ui.checkbox(
        &mut m.filter_comments,
        "Hide comments with any of these words:",
    );
    ui.add_enabled(
        m.filter_comments,
        egui::TextEdit::singleline(&mut m.comment_keywords)
            .hint_text("word1|word2")
            .desired_width(360.0),
    );
}

/// A number shown in `scale`s of what it holds (minutes of milliseconds):
/// left exact unless edited.
fn scaled(ui: &mut Ui, label: &str, v: &mut u32, scale: u32, max: u32, hint: &str) {
    let mut n = *v / scale;
    let before = n;
    number(ui, label, &mut n, max, hint);
    if n != before {
        *v = n.saturating_mul(scale);
    }
}

/// The Core tweaks page's fields.
/// `OnButtonTweaksReset`: every setting on the Core tweaks page back to
/// aMule's default (`ResetToDefault` of each), the write buffer cap only
/// where the daemon has one; the debug categories are left as they are.
/// Applied on OK, like any other change.
pub fn reset_tweaks(t: &mut TweakPrefs) {
    t.max_conn_per_five = 50;
    t.verbose = false;
    if t.log_level.is_some() {
        t.log_level = Some(1);
    }
    t.verbose_logfile_only = false;
    t.file_buffer = 16 * 15000;
    if let Some(mib) = t.write_buffer_limit_mib.as_mut() {
        *mib = 128;
    }
    t.upload_queue = 50 * 100;
    t.server_keepalive_ms = 0;
    t.kad_max_searches = 30;
    t.kad_reask_ms = 30 * 60000;
    t.source_reask_ms = 15 * 60000;
}

pub fn tweak_fields(ui: &mut Ui, t: &mut TweakPrefs) {
    ui.label(
        egui::RichText::new(
            "Change these only if you know why: the daemon keeps each within its bounds.",
        )
        .weak(),
    );
    let asking = ui.id().with("tweaks_reset_asking");
    if ui.memory(|m| m.data.get_temp::<bool>(asking).unwrap_or(false)) {
        ui.horizontal(|ui| {
            ui.label("Reset the settings on this page to their default values?");
            if ui.button("Yes").clicked() {
                reset_tweaks(t);
                ui.memory_mut(|m| m.data.insert_temp(asking, false));
            }
            if ui.button("No").clicked() {
                ui.memory_mut(|m| m.data.insert_temp(asking, false));
            }
        });
    } else if ui.button("Reset page to defaults").clicked() {
        ui.memory_mut(|m| m.data.insert_temp(asking, true));
    }
    egui::Grid::new("prefs_tweaks")
        .num_columns(3)
        .show(ui, |ui| {
            number(
                ui,
                "Connections every 5 seconds",
                &mut t.max_conn_per_five,
                200,
                "",
            );
            scaled(
                ui,
                "File buffer",
                &mut t.file_buffer,
                1000,
                1000,
                "KB per download",
            );
            if let Some(mib) = t.write_buffer_limit_mib.as_mut() {
                number(ui, "Write buffers, all downloads", mib, 1024, "MiB");
            }
            number(ui, "Upload queue", &mut t.upload_queue, 10000, "clients");
            scaled(
                ui,
                "Server keep-alive",
                &mut t.server_keepalive_ms,
                60000,
                60,
                "minutes, 0: none",
            );
            number(
                ui,
                "Kad source searches at once",
                &mut t.kad_max_searches,
                50,
                "",
            );
            scaled(
                ui,
                "Ask Kad again after",
                &mut t.kad_reask_ms,
                60000,
                60,
                "minutes",
            );
            scaled(
                ui,
                "Ask a source again after",
                &mut t.source_reask_ms,
                60000,
                60,
                "minutes",
            );
        });
    // aMule-org's log level, where the daemon tells it; the verbose switch
    // it replaced otherwise.
    if let Some(level) = &mut t.log_level {
        const LEVELS: [&str; 4] = ["Debug", "Info", "Warning", "Error"];
        ui.horizontal(|ui| {
            ui.label("Log level");
            egui::ComboBox::from_id_salt("log_level")
                .selected_text(LEVELS[usize::from((*level).min(3))])
                .show_ui(ui, |ui| {
                    for (i, name) in LEVELS.iter().enumerate() {
                        ui.selectable_value(level, i as u8, *name);
                    }
                });
        });
        t.verbose = *level == 0;
    } else {
        ui.checkbox(&mut t.verbose, "Verbose log");
    }
    if !t.debug_categories.is_empty() {
        ui.add_enabled_ui(t.verbose, |ui| {
            ui.checkbox(
                &mut t.verbose_logfile_only,
                "Verbose lines to the logfile only",
            );
            egui::CollapsingHeader::new("Debug categories")
                .id_salt("debug_categories")
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(160.0)
                        .show(ui, |ui| {
                            for (name, on) in &mut t.debug_categories {
                                ui.checkbox(on, name.as_str());
                            }
                        });
                });
        });
    }
}

/// The Kad and GeoIP page's fields.
pub fn kad_geo_fields(ui: &mut Ui, k: &mut KadGeoPrefs, fetch: &mut bool) {
    ui.strong("Kad");
    ui.label("Nodes list (nodes.dat) to start from:");
    ui.add(egui::TextEdit::singleline(&mut k.kad_nodes_url).desired_width(360.0));
    ui.checkbox(&mut k.kad_protocol10, "Use Kad protocol version 10");
    ui.checkbox(
        &mut k.kad_strict_aich,
        "Trust only AICH hashes several publishers agree on",
    );
    ui.separator();
    ui.strong("Countries (GeoIP)");
    if !k.geoip_supported {
        ui.label(egui::RichText::new("The daemon was built without GeoIP.").weak());
        return;
    }
    ui.checkbox(
        &mut k.geoip_enabled,
        "Show the countries of clients and servers",
    );
    ui.add_enabled_ui(k.geoip_enabled, |ui| {
        ui.horizontal(|ui| {
            ui.label("Database from");
            let shown = GEOIP_SOURCES
                .get(k.geoip_source as usize)
                .copied()
                .unwrap_or("?");
            egui::ComboBox::from_id_salt("geoip_source")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    for (i, name) in GEOIP_SOURCES.iter().enumerate() {
                        ui.selectable_value(&mut k.geoip_source, i as u32, *name);
                    }
                });
        });
        match k.geoip_source {
            1 => {
                ui.label("MaxMind licence key:");
                ui.add(
                    egui::TextEdit::singleline(&mut k.geoip_maxmind_license)
                        .password(true)
                        .desired_width(360.0),
                );
            }
            2 => {
                ui.label("URL:");
                ui.add(egui::TextEdit::singleline(&mut k.geoip_custom_url).desired_width(360.0));
            }
            _ => {}
        }
        ui.checkbox(&mut k.geoip_auto_update, "Keep the database up to date");
        let state = if k.geoip_downloading {
            "downloading…".to_owned()
        } else if k.geoip_loaded {
            format!("loaded ({})", k.geoip_loaded_source)
        } else {
            "not loaded".to_owned()
        };
        ui.horizontal(|ui| {
            ui.label(format!("Database: {state}"));
            ui.add_enabled_ui(!k.geoip_downloading, |ui| {
                ui.checkbox(fetch, "Update it when applied");
            });
        });
        if !k.geoip_last_result.is_empty() {
            ui.label(egui::RichText::new(format!("Last update: {}", k.geoip_last_result)).weak());
        }
        // Where the daemon keeps it (`EC_TAG_IP2COUNTRY_DB_PATH`), told
        // only; copied from its menu.
        if !k.geoip_db_path.is_empty() {
            let r = ui
                .label(egui::RichText::new(format!("File: {}", k.geoip_db_path)).weak())
                .on_hover_text("On the daemon's machine");
            r.context_menu(|ui| {
                if ui.button("Copy the path").clicked() {
                    ui.ctx().copy_text(k.geoip_db_path.clone());
                    ui.close_menu();
                }
            });
        }
    });
}

/// The Remote controls page's fields, with the online signature.
pub fn remote_fields(ui: &mut Ui, r: &mut RemotePrefs) {
    ui.strong("Web server");
    ui.checkbox(&mut r.web_enabled, "Run the web server with the daemon");
    egui::Grid::new("prefs_web").num_columns(3).show(ui, |ui| {
        port(ui, "Port", &mut r.web_port, "");
        number(
            ui,
            "Refresh pages every",
            &mut r.web_refresh,
            3600,
            "seconds",
        );
        text(ui, "Template", &mut r.web_template, "a name, not a path");
        new_password(ui, "Password", &mut r.new_web_password, r.web_password_set);
    });
    ui.checkbox(&mut r.web_gzip, "Compress pages (gzip)");
    ui.checkbox(&mut r.web_guest, "Let guests in (read only)");
    ui.add_enabled_ui(r.web_guest, |ui| {
        egui::Grid::new("prefs_web_guest")
            .num_columns(3)
            .show(ui, |ui| {
                new_password(
                    ui,
                    "Guest password",
                    &mut r.new_web_guest_password,
                    r.web_guest_password_set,
                );
            });
    });
    ui.separator();
    ui.strong("amuleapi (REST)");
    ui.checkbox(&mut r.api_enabled, "Run amuleapi with the daemon");
    egui::Grid::new("prefs_api").num_columns(3).show(ui, |ui| {
        port(ui, "Port", &mut r.api_port, "");
        text(ui, "Address", &mut r.api_bind, "to listen on");
        new_password(ui, "Password", &mut r.new_api_password, r.api_password_set);
    });
    ui.checkbox(&mut r.api_guest, "Let guests in (read only)");
    ui.add_enabled_ui(r.api_guest, |ui| {
        egui::Grid::new("prefs_api_guest")
            .num_columns(3)
            .show(ui, |ui| {
                new_password(ui, "Guest password", &mut r.new_api_guest_password, false);
            });
    });
    ui.label(
        egui::RichText::new(
            "amuleapi keeps its passwords salted and stretched; an admin password              can be replaced here, not removed.",
        )
        .weak(),
    );
    ui.separator();
    ui.strong("External connections (this link)");
    ui.label(listener_text(r));
    ui.label(egui::RichText::new("Set on the daemon; read again when it restarts.").weak());
    ui.separator();
    ui.strong("Online signature");
    ui.checkbox(&mut r.osig_enabled, "Write the online signature files");
    ui.add_enabled_ui(r.osig_enabled, |ui| {
        egui::Grid::new("prefs_osig").num_columns(3).show(ui, |ui| {
            number(ui, "Update every", &mut r.osig_update, 86400, "seconds");
        });
        if !r.osig_dir.is_empty() {
            ui.label(egui::RichText::new(format!("In {} (set on the daemon)", r.osig_dir)).weak());
        }
    });
}

/// The EC password: a new one, typed twice.
pub fn ec_password_fields(ui: &mut Ui, new: &mut String, again: &mut String) {
    ui.separator();
    ui.strong("EC password (this link's)");
    egui::Grid::new("prefs_ec_password")
        .num_columns(2)
        .show(ui, |ui| {
            ui.label("New password");
            ui.add(
                egui::TextEdit::singleline(new)
                    .password(true)
                    .hint_text("unchanged"),
            );
            ui.end_row();
            ui.label("Again");
            ui.add(egui::TextEdit::singleline(again).password(true));
            ui.end_row();
        });
    match ec_password_typed(new, again) {
        Err(why) => {
            ui.colored_label(ui.visuals().error_fg_color, why);
        }
        Ok(Some(_)) => {
            ui.label(egui::RichText::new("Changed on Apply; the next login needs it.").weak());
        }
        Ok(None) => {}
    }
}

/// The new EC password's digest, when one is typed the same twice; why
/// not when the two differ.
pub fn ec_password_typed(new: &str, again: &str) -> Result<Option<String>, &'static str> {
    match (new.is_empty(), new == again) {
        (true, true) => Ok(None),
        (false, true) => Ok(Some(remule_ec::srp::password_digest(new))),
        _ => Err("The two passwords differ"),
    }
}

/// The EC listener, as told.
fn listener_text(r: &RemotePrefs) -> String {
    if !r.ec_enabled {
        return "Off".to_owned();
    }
    let at = if r.ec_interface.is_empty() {
        r.ec_address.clone()
    } else {
        format!("{} ({})", r.ec_address, r.ec_interface)
    };
    format!(
        "On, at {at} port {}{}{}",
        r.ec_port,
        if r.ec_upnp {
            ", forwarded with UPnP"
        } else {
            ""
        },
        if r.ec_password_set {
            ", with a password"
        } else {
            ", no password set"
        }
    ) + if r.ec_requires_encryption {
        ", encryption required"
    } else {
        ""
    }
}

/// A name the daemon takes for a file (`IsBareFileName`): not empty, no
/// folder in it, not `.` or `..`.
pub fn plain_name(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty() && n != "." && n != ".." && !n.contains(['/', '\\'])
}

/// The Security page's fields.
const CONFIRM_REQUIRED: &str = "confirm_require_obfuscation";

/// What turning "Accept only obfuscated connections" on costs, as aMule
/// says it (aMule-org #2726).
pub const REQUIRE_OBFUSCATION_WARNING: &str = "With this option, the daemon connects only to \
     peers and servers that support protocol obfuscation. You lose:\n\n\
     - every peer that cannot obfuscate, in both directions;\n\
     - sources whose obfuscation support it cannot learn, such as sources found on other \
     servers;\n\
     - servers that do not support obfuscation;\n\
     - if both your TCP and UDP ports are firewalled: only peers with NAT traversal can \
     reach you through Kad over IPv4, and none if the daemon has no NAT traversal;\n\
     - NAT traversal with peers and servers that cannot obfuscate.\n\n\
     Downloads can get slower, most of all with a LowID. Turn it on?";

/// The obfuscation flags as the core reads them, a chain (aMule-org
/// #2745): asking needs support, accepting only obfuscated needs asking.
/// One stored on below one off is shown, and sent, off.
pub fn obfuscation_in_effect(s: &mut SecurityPrefs) {
    s.obfuscation_requested &= s.obfuscation_supported;
    s.obfuscation_required &= s.obfuscation_requested;
}

pub fn security_fields(ui: &mut Ui, s: &mut SecurityPrefs) {
    ui.strong("IP filter");
    ui.checkbox(&mut s.filter_clients, "Filter clients");
    ui.checkbox(&mut s.filter_servers, "Filter servers");
    egui::Grid::new("prefs_security")
        .num_columns(3)
        .show(ui, |ui| {
            number(
                ui,
                "Filter level",
                &mut s.filter_level,
                255,
                "ranges at or below it are blocked",
            );
        });
    ui.checkbox(
        &mut s.filter_auto_update,
        "Update the filter at start from:",
    );
    ui.add(egui::TextEdit::singleline(&mut s.filter_url).desired_width(360.0));
    ui.checkbox(&mut s.filter_lan, "Filter LAN addresses");
    ui.checkbox(&mut s.paranoid, "Paranoid: block when unsure");
    ui.checkbox(&mut s.filter_system, "Also use the system-wide filter");
    ui.separator();
    ui.strong("Protocol obfuscation");
    obfuscation_in_effect(s);
    ui.checkbox(&mut s.obfuscation_supported, "Support obfuscation");
    ui.add_enabled_ui(s.obfuscation_supported, |ui| {
        // Not turned off while "Accept only" stands on it.
        ui.add_enabled_ui(!s.obfuscation_required, |ui| {
            ui.checkbox(&mut s.obfuscation_requested, "Ask for obfuscation");
        });
        ui.add_enabled_ui(s.obfuscation_requested, |ui| {
            let mut on = s.obfuscation_required;
            if ui
                .checkbox(&mut on, "Accept only obfuscated connections")
                .changed()
            {
                if on {
                    // Asked first (aMule-org #2726); off until Yes.
                    ui.ctx()
                        .data_mut(|d| d.insert_temp(egui::Id::new(CONFIRM_REQUIRED), true));
                } else {
                    s.obfuscation_required = false;
                }
            }
        });
    });
    let asking = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(egui::Id::new(CONFIRM_REQUIRED)))
        .unwrap_or(false);
    if asking {
        let mut answer = None;
        egui::Window::new("Accept only obfuscated connections?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ui.ctx(), |ui| {
                ui.label(REQUIRE_OBFUSCATION_WARNING);
                ui.horizontal(|ui| {
                    if ui.button("Yes").clicked() {
                        answer = Some(true);
                    }
                    if ui.button("No").clicked() {
                        answer = Some(false);
                    }
                });
            });
        if let Some(yes) = answer {
            s.obfuscation_required = yes;
            ui.ctx()
                .data_mut(|d| d.remove::<bool>(egui::Id::new(CONFIRM_REQUIRED)));
        }
    }
    ui.separator();
    ui.checkbox(&mut s.secure_ident, "Secure user identification");
    ui.checkbox(
        &mut s.kad_node_protection,
        "Protect Kad from nodes that keep changing their ID",
    );
    ui.horizontal(|ui| {
        ui.label("Who can see my shared files:");
        let shown = SEE_SHARES
            .get(s.can_see_shares as usize)
            .copied()
            .unwrap_or("?");
        egui::ComboBox::from_id_salt("see_shares")
            .selected_text(shown)
            .show_ui(ui, |ui| {
                for (i, name) in SEE_SHARES.iter().enumerate() {
                    ui.selectable_value(&mut s.can_see_shares, i as u32, *name);
                }
            });
    });
}

use crate::app::App;

/// What a number field holds: its digits, at most `max`.
fn digits(text: &str, max: u32) -> u32 {
    let d: String = text.chars().filter(char::is_ascii_digit).collect();
    d.parse::<u64>().map_or(0, |n| n.min(u64::from(max)) as u32)
}

/// A number field: digits only, at most `max`.
fn number(ui: &mut Ui, label: &str, v: &mut u32, max: u32, hint: &str) {
    ui.label(label);
    let mut text = v.to_string();
    let r = ui.add(egui::TextEdit::singleline(&mut text).desired_width(80.0));
    if r.changed() {
        *v = digits(&text, max);
    }
    ui.label(egui::RichText::new(hint).weak());
    ui.end_row();
}

/// The dialog's fields, on `p`.
pub fn fields(ui: &mut Ui, p: &mut CorePrefs) {
    egui::Grid::new("prefs_general")
        .num_columns(3)
        .show(ui, |ui| {
            ui.label("Nick");
            ui.add(egui::TextEdit::singleline(&mut p.nick).desired_width(200.0));
            ui.label("");
            ui.end_row();
            text(
                ui,
                "Host name",
                &mut p.hostname,
                "told to others; empty: none",
            );
            if let Some(h) = p.user_hash {
                ui.label("User hash");
                ui.label(egui::RichText::new(remule_ec::model::hash_hex(&h)).monospace());
                ui.label("");
                ui.end_row();
            }
        });
    ui.add_enabled_ui(p.version_check_available, |ui| {
        ui.checkbox(&mut p.check_new_version, "Check for a newer aMule at start");
    });
    if !p.version_check_available {
        ui.label(egui::RichText::new("The daemon was built without the version check.").weak());
    }
    ui.separator();
    ui.strong("Connection");
    egui::Grid::new("prefs_conn").num_columns(3).show(ui, |ui| {
        let mut tcp = u32::from(p.tcp_port);
        number(ui, "TCP port", &mut tcp, 65535, "");
        p.tcp_port = tcp as u16;
        let mut udp = u32::from(p.udp_port);
        number(ui, "UDP port", &mut udp, 65535, "");
        p.udp_port = udp as u16;
        number(
            ui,
            "Max upload",
            &mut p.max_upload,
            1 << 20,
            "KiB/s, 0: no limit",
        );
        number(
            ui,
            "Max download",
            &mut p.max_download,
            1 << 20,
            "KiB/s, 0: no limit",
        );
        // `OnBandwidthCalculator`: the two limits in Mbit/s.
        ui.collapsing("Bandwidth calculator (Mbit/s)", |ui| {
            ui.label("Enter limits in Mbit/s. Zero means unlimited.");
            for (label, rate) in [
                ("Download (Mbit/s)", &mut p.max_download),
                ("Upload (Mbit/s)", &mut p.max_upload),
            ] {
                ui.horizontal(|ui| {
                    ui.label(label);
                    let mut mbit = to_megabits(*rate);
                    if ui
                        .add(
                            egui::DragValue::new(&mut mbit)
                                .speed(0.1)
                                .max_decimals(4)
                                .range(0.0..=to_megabits(RATE_MAX)),
                        )
                        .changed()
                    {
                        *rate = from_megabits(mbit, RATE_MAX);
                    }
                    ui.label(if *rate == 0 {
                        "Unlimited".to_owned()
                    } else {
                        format!("{} KiB/s ({:.2} MiB/s)", *rate, f64::from(*rate) / 1024.0)
                    });
                });
            }
        });
        number(
            ui,
            "Upload capacity",
            &mut p.upload_capacity,
            1 << 20,
            "KiB/s, the line's",
        );
        number(
            ui,
            "Download capacity",
            &mut p.download_capacity,
            1 << 20,
            "KiB/s, the line's",
        );
        number(ui, "Max connections", &mut p.max_connections, 65535, "");
        number(
            ui,
            "Max sources per file",
            &mut p.max_sources_per_file,
            65535,
            "",
        );
        number(
            ui,
            "Upload slot allocation",
            &mut p.slot_allocation,
            1 << 20,
            "KiB/s for each slot",
        );
    });
    // As aMule's Connection page: only with an upload limit, which should
    // sit just below what the line really takes.
    ui.add_enabled(
        p.max_upload > 0,
        egui::Checkbox::new(
            &mut p.extra_upload_slots,
            "Extra upload slots while the upload is below the limit",
        ),
    )
    .on_hover_text(
        "Opens more slots while the slots given go to slow peers. Keep the \
         upload limit just below the line's real speed.",
    )
    .on_disabled_hover_text("Needs an upload limit");
    ui.checkbox(&mut p.udp_disabled, "Disable the client UDP port");
    ui.separator();
    ui.strong("Networks");
    ui.checkbox(&mut p.ed2k, "eD2k");
    ui.checkbox(&mut p.kad, "Kademlia");
    ui.checkbox(&mut p.autoconnect, "Connect at start");
    ui.checkbox(&mut p.reconnect, "Reconnect when the connection is lost");
}

/// `CatDialog`'s priority choices: what new files put in the category get.
pub const CATEGORY_PRIOS: [&str; 5] = ["Don't change", "Low", "Normal", "High", "Auto"];

/// The category dialog's fields, on `c`.
pub fn category_fields(ui: &mut Ui, c: &mut remule_ec::model::Category) {
    egui::Grid::new("category").num_columns(2).show(ui, |ui| {
        ui.label("Title");
        ui.add(egui::TextEdit::singleline(&mut c.title).desired_width(260.0));
        ui.end_row();
        ui.label("Folder");
        ui.add(
            egui::TextEdit::singleline(&mut c.path)
                .desired_width(260.0)
                .hint_text("where its finished downloads go"),
        );
        ui.end_row();
        // Shared like the main Incoming folder (aMule-org #2200).
        ui.label("");
        ui.label(egui::RichText::new(SHARED_FOLDER_HINT).weak());
        ui.end_row();
        ui.label("Comment");
        ui.add(egui::TextEdit::singleline(&mut c.comment).desired_width(260.0));
        ui.end_row();
        ui.label("Colour");
        let [_, r, g, b] = c.color.to_be_bytes();
        let mut rgb = [r, g, b];
        if ui.color_edit_button_srgb(&mut rgb).changed() {
            c.color = u32::from_be_bytes([0, rgb[0], rgb[1], rgb[2]]);
        }
        ui.end_row();
        ui.label("Priority of new files");
        let current = CATEGORY_PRIOS
            .get(usize::from(c.prio))
            .copied()
            .unwrap_or("Don't change");
        egui::ComboBox::from_id_salt("category_prio")
            .selected_text(current)
            .show_ui(ui, |ui| {
                for (i, name) in CATEGORY_PRIOS.iter().enumerate() {
                    ui.selectable_value(&mut c.prio, i as u8, *name);
                }
            });
        ui.end_row();
    });
}

/// `CommentDialog`'s ratings, by value 0 to 5.
pub const RATINGS: [&str; 6] = [
    "Not rated",
    "Invalid / Corrupt / Fake",
    "Poor",
    "Fair",
    "Good",
    "Excellent",
];

impl App {
    /// Our comment and rating of a shared file (`CommentDialog`): told to
    /// those who download it and published on Kad.
    pub fn comment_dialog(&mut self, ctx: &egui::Context) {
        let Some((hash, name, comment, rating)) = self.comment_edit.as_mut() else {
            return;
        };
        let (hash, name) = (*hash, name.clone());
        let mut open = true;
        let mut apply = false;
        let mut cancel = false;
        egui::Window::new("Comment and rate")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(&name);
                egui::Grid::new("comment_edit")
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.label("Comment");
                        ui.add(
                            egui::TextEdit::singleline(comment)
                                .char_limit(50)
                                .desired_width(300.0),
                        );
                        ui.end_row();
                        ui.label("Rating");
                        egui::ComboBox::from_id_salt("comment_rating")
                            .selected_text(RATINGS[usize::from(*rating).min(5)])
                            .show_ui(ui, |ui| {
                                for (i, r) in RATINGS.iter().enumerate() {
                                    ui.selectable_value(rating, i as u8, *r);
                                }
                            });
                        ui.end_row();
                    });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Apply").clicked() {
                        apply = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if apply {
            if let Some((_, _, comment, rating)) = self.comment_edit.take() {
                self.worker.job(move |c| {
                    c.set_shared_comment(hash, &comment, rating)
                        .map(|()| format!("Comment on {name} saved"))
                });
                self.worker.refresh_shared();
            }
        }
        if cancel || !open {
            self.comment_edit = None;
        }
    }

    /// The rename dialog, while a file is renamed: a download, or a
    /// complete shared file.
    pub fn rename_dialog(&mut self, ctx: &egui::Context) {
        let Some((hash, old, new)) = self.rename_edit.as_mut() else {
            return;
        };
        let (hash, old) = (*hash, old.clone());
        let mut open = true;
        let mut apply = false;
        let mut cancel = false;
        egui::Window::new("Rename")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!("New name for {old}:"));
                let r = ui.add(egui::TextEdit::singleline(new).desired_width(360.0));
                let ok = plain_name(new);
                if !ok && !new.trim().is_empty() {
                    ui.label(egui::RichText::new("A plain file name, not a path.").weak());
                }
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.add_enabled(ok, egui::Button::new("Rename")).clicked() || (ok && enter) {
                        apply = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if apply {
            if let Some((_, _, new)) = self.rename_edit.take() {
                let new = new.trim().to_owned();
                self.worker.job(move |c| {
                    c.rename_file(hash, &new)
                        .map(|()| format!("Renamed to {new}"))
                });
                self.worker.refresh_shared();
            }
        }
        if cancel || !open {
            self.rename_edit = None;
        }
    }

    /// The category dialog (`CatDialog`), while a category is edited.
    pub fn category_dialog(&mut self, ctx: &egui::Context) {
        if self.category_edit.is_none() {
            return;
        }
        let mut open = true;
        let mut apply = false;
        let mut cancel = false;
        egui::Window::new("Edit category")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                if let Some(c) = self.category_edit.as_mut() {
                    category_fields(ui, c);
                }
                ui.separator();
                // `CCatDialog::OnBnClickedOk`: a name is needed.
                let named = self
                    .category_edit
                    .as_ref()
                    .is_some_and(|c| !c.title.trim().is_empty());
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(named, egui::Button::new("Apply"))
                        .on_disabled_hover_text("You must specify a name for the category!")
                        .clicked()
                    {
                        apply = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if apply {
            if let Some(mut c) = self.category_edit.take() {
                c.title = c.title.trim().to_owned();
                self.worker.job(move |ec| {
                    ec.update_category(&c).map(|kept| match kept {
                        Some(dir) => format!(
                            "Category {} saved; its folder stays {dir} (the one given could not be used)",
                            c.title
                        ),
                        None => format!("Category {} saved", c.title),
                    })
                });
            }
        }
        if cancel || !open {
            self.category_edit = None;
        }
    }

    /// The dialog, while open.
    pub fn prefs_dialog(&mut self, ctx: &egui::Context) {
        if !self.prefs_open {
            return;
        }
        let mut open = true;
        let mut apply = false;
        egui::Window::new("Preferences")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| match self.prefs_edit.as_mut() {
                None => {
                    ui.label("Reading the settings…");
                }
                Some(p) => {
                    ui.horizontal_wrapped(|ui| {
                        for (page, label, _) in PrefsPage::ALL {
                            ui.selectable_value(&mut p.page, page, label);
                        }
                    });
                    ui.separator();
                    match p.page {
                        PrefsPage::General => fields(ui, &mut p.core),
                        PrefsPage::Network => {
                            network_fields(ui, &mut p.network, &mut p.proxy_password)
                        }
                        PrefsPage::Files => file_fields(ui, &mut p.files),
                        PrefsPage::Folders => folder_fields(ui, p),
                        PrefsPage::Servers => {
                            server_fields(ui, &mut p.servers, &mut p.new_server_url)
                        }
                        PrefsPage::Security => security_fields(ui, &mut p.security),
                        PrefsPage::Messages => message_fields(ui, &mut p.messages),
                        PrefsPage::Tweaks => tweak_fields(ui, &mut p.tweaks),
                        PrefsPage::Remote => {
                            remote_fields(ui, &mut p.remote);
                            ec_password_fields(
                                ui,
                                &mut p.new_ec_password,
                                &mut p.new_ec_password_again,
                            );
                        }
                        PrefsPage::KadGeo => kad_geo_fields(ui, &mut p.kad_geo, &mut p.geoip_fetch),
                    }
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("Apply").clicked() {
                            apply = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.prefs_open = false;
                        }
                    });
                }
            });
        if !open {
            self.prefs_open = false;
        }
        // aMule-org #3007: a system or private folder newly shared, with its
        // subfolders or alone, asks first.
        let mut confirmed = false;
        if let Some(q) = self.prefs_share_question.clone() {
            egui::Window::new("Confirm shared folders")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(q);
                    ui.horizontal(|ui| {
                        if ui.button("Yes").clicked() {
                            self.prefs_share_question = None;
                            apply = true;
                            confirmed = true;
                        }
                        if ui.button("No").clicked() {
                            self.prefs_share_question = None;
                        }
                    });
                });
        }
        if apply && !confirmed {
            if let Some(p) = self.prefs_edit.as_ref().filter(|p| p.shared_config) {
                let (recursive, alone) = crate::sensitive_share::to_confirm(
                    &p.shared,
                    &p.shared_read,
                    &crate::sensitive_share::home(),
                    cfg!(windows),
                );
                if let Some(q) = crate::sensitive_share::question(&recursive, &alone) {
                    self.prefs_share_question = Some(q);
                    apply = false;
                }
            }
        }
        if apply {
            if let Some(mut p) = self.prefs_edit.clone() {
                // Only the pages changed since they were read: an unchanged
                // one is not sent back (all of them, when nothing was kept).
                let ch = self
                    .prefs_read
                    .as_ref()
                    .map_or(Changed::ALL, |r| Changed::between(r, &p));
                if !p.proxy_password.is_empty() {
                    p.network.proxy_password = Some(std::mem::take(&mut p.proxy_password));
                }
                // The EC password last and on its own, once typed alike twice.
                let ec_password =
                    match ec_password_typed(&p.new_ec_password, &p.new_ec_password_again) {
                        Ok(d) => d,
                        Err(why) => {
                            self.notify(false, format!("The EC password was not changed: {why}"));
                            None
                        }
                    };
                self.worker.job(move |c| {
                    if !ch.any() {
                        return Ok("Nothing changed".to_owned());
                    }
                    if ch.core {
                        c.set_core_prefs(&p.core)?;
                    }
                    if ch.network {
                        c.set_network_prefs(&p.network)?;
                    }
                    if ch.files_servers {
                        c.set_file_and_server_prefs(&p.files, &p.servers)?;
                    }
                    if ch.security {
                        c.set_security_prefs(&p.security)?;
                    }
                    if ch.messages {
                        c.set_message_prefs(&p.messages)?;
                    }
                    if ch.tweaks {
                        c.set_tweak_prefs(&p.tweaks)?;
                    }
                    if ch.kad_geo {
                        c.set_kad_geo_prefs(&p.kad_geo)?;
                    }
                    if ch.remote {
                        c.set_remote_prefs(&p.remote)?;
                    }
                    if ch.geoip_fetch {
                        c.geoip_update_now()?;
                    }
                    let mut told = String::new();
                    if ch.shared && p.shared_config {
                        let refused = c.set_shared_dirs(&p.shared)?;
                        if !refused.is_empty() {
                            told = format!("Not shared:{}", refused_text(&refused));
                        }
                    }
                    // Last: a refused folder fails it, the rest applied.
                    if ch.dirs {
                        if let Err(e) = c.set_dir_prefs(&p.dirs) {
                            told = format!("{e}\n{told}");
                        }
                    }
                    if told.is_empty() {
                        Ok("Preferences applied".to_owned())
                    } else {
                        Err(remule_ec::Error::Failed(told.trim().to_owned()))
                    }
                });
                if let Some(d) = ec_password {
                    self.worker.set_ec_password(d);
                }
                // The port, host name or obfuscation may have changed: the
                // links copied name us as the daemon now has it.
                self.worker.reload_identity();
                self.prefs_open = false;
            }
        }
    }

    /// Open the dialog: the settings read afresh.
    pub fn open_prefs(&mut self) {
        self.prefs_edit = None;
        self.prefs_open = true;
        self.worker.load_prefs();
    }
}

/// A choice among `names`, by index.
fn choice(ui: &mut Ui, id: &str, value: &mut u32, names: &[&str]) {
    let shown = names.get(*value as usize).copied().unwrap_or("?");
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            for (i, n) in names.iter().enumerate() {
                ui.selectable_value(value, i as u32, *n);
            }
        });
}

#[cfg(test)]
mod ec_password_tests {
    /// Sent only typed alike twice, as its digest.
    #[test]
    fn a_new_ec_password_is_typed_twice() {
        use super::ec_password_typed as t;
        assert_eq!(t("", ""), Ok(None));
        assert_eq!(
            t("secret", "secret"),
            Ok(Some("5ebe2294ecd0e0f08eab7690d2a6ee69".into()))
        );
        assert!(t("secret", "secreT").is_err());
        assert!(t("", "x").is_err());
    }
}

/// The largest rate the limit fields take, in KiB/s.
const RATE_MAX: u32 = 1 << 20;

/// `BandwidthRateConversion::ToMegabits`: KiB/s as Mbit/s.
pub fn to_megabits(rate: u32) -> f64 {
    f64::from(rate) * 8192.0 / 1_000_000.0
}

/// `FromMegabits`: Mbit/s as KiB/s, at most `maximum`; 0 (unlimited) only
/// for nothing, anything above it at least 1.
pub fn from_megabits(rate: f64, maximum: u32) -> u32 {
    if !rate.is_finite() || rate <= 0.0 {
        return 0;
    }
    ((rate.min(to_megabits(maximum)) * 1_000_000.0 / 8192.0).round() as u32).max(1)
}

#[cfg(test)]
mod tests {
    use super::{from_megabits, obfuscation_in_effect, to_megabits};

    /// aMule-org #2200: the hint says what aMule's says, for the Incoming
    /// folder and a category's alike.
    #[test]
    fn a_shared_folder_says_so() {
        assert_eq!(
            super::SHARED_FOLDER_HINT,
            "(All files in this folder are shared with other peers)"
        );
    }

    /// aMule-org #2745: a flag stored on below one that is off is off.
    #[test]
    fn obfuscation_flags_show_as_in_effect() {
        let mut s = remule_ec::model::SecurityPrefs {
            obfuscation_supported: false,
            obfuscation_requested: true,
            obfuscation_required: true,
            ..Default::default()
        };
        obfuscation_in_effect(&mut s);
        assert!(!s.obfuscation_requested && !s.obfuscation_required);
        let mut s = remule_ec::model::SecurityPrefs {
            obfuscation_supported: true,
            obfuscation_requested: false,
            obfuscation_required: true,
            ..Default::default()
        };
        obfuscation_in_effect(&mut s);
        assert!(s.obfuscation_supported && !s.obfuscation_required);
    }

    #[test]
    fn the_tweaks_page_resets_to_amules_defaults() {
        let mut t = remule_ec::model::TweakPrefs {
            max_conn_per_five: 9,
            verbose: true,
            log_level: Some(0),
            file_buffer: 1,
            write_buffer_limit_mib: Some(1),
            upload_queue: 1,
            server_keepalive_ms: 1,
            kad_max_searches: 1,
            kad_reask_ms: 1,
            source_reask_ms: 1,
            debug_categories: vec![("General".into(), true)],
            verbose_logfile_only: true,
        };
        super::reset_tweaks(&mut t);
        assert_eq!(t.max_conn_per_five, 50);
        assert!(!t.verbose && !t.verbose_logfile_only);
        assert_eq!(t.log_level, Some(1), "INFO");
        assert_eq!((t.file_buffer, t.upload_queue), (240_000, 5000));
        assert_eq!(t.write_buffer_limit_mib, Some(128));
        assert_eq!((t.server_keepalive_ms, t.kad_max_searches), (0, 30));
        assert_eq!((t.kad_reask_ms, t.source_reask_ms), (1_800_000, 900_000));
        assert_eq!(
            t.debug_categories,
            [("General".to_owned(), true)],
            "left alone"
        );
    }

    #[test]
    fn megabits_convert_as_amules_calculator() {
        assert_eq!(from_megabits(100.0, 1 << 20), 12207);
        assert_eq!(from_megabits(0.0, 1 << 20), 0);
        assert_eq!(from_megabits(0.001, 1 << 20), 1, "never 0 above nothing");
        assert_eq!(from_megabits(1e9, 100), 100, "capped");
        assert_eq!(from_megabits(f64::NAN, 100), 0);
        assert!((to_megabits(12207) - 99.999744).abs() < 1e-6);
    }

    /// The category priorities as `CatDialog` lists them.
    #[test]
    fn category_priorities_are_amules() {
        assert_eq!(super::CATEGORY_PRIOS[0], "Don't change");
        assert_eq!(super::CATEGORY_PRIOS[4], "Auto");
    }

    /// The EC listener as the page tells it.
    #[test]
    fn the_listener_is_told_as_it_is() {
        let mut r = remule_ec::model::RemotePrefs {
            ec_enabled: true,
            ec_address: "127.0.0.1".into(),
            ec_port: 4712,
            ec_password_set: true,
            ..Default::default()
        };
        assert_eq!(
            super::listener_text(&r),
            "On, at 127.0.0.1 port 4712, with a password"
        );
        r.ec_requires_encryption = true;
        assert!(super::listener_text(&r).ends_with(", encryption required"));
        r.ec_enabled = false;
        assert_eq!(super::listener_text(&r), "Off");
    }

    /// A password field says what will happen to it.
    #[test]
    fn password_fields_say_what_happens() {
        assert_eq!(super::password_state(true, ""), "a password is set");
        assert_eq!(super::password_state(false, "x"), "set when applied");
        assert_eq!(super::password_state(false, ""), "");
    }

    /// Server list sources as the daemon takes them.
    #[test]
    fn server_list_urls_are_http_with_a_host() {
        assert!(super::is_list_url("http://example.org/server.met"));
        assert!(super::is_list_url("https://example.org"));
        for bad in [
            "",
            "ftp://x/y",
            "http://",
            "http:///x",
            "https://a b/c",
            "example.org",
        ] {
            assert!(!super::is_list_url(bad), "{bad}");
        }
    }

    /// Every page has a name on the command line, found again by it.
    #[test]
    fn every_page_is_named_once() {
        use super::PrefsPage;
        for (page, _, name) in PrefsPage::ALL {
            assert_eq!(PrefsPage::from_name(name), Some(page));
            assert_eq!(page.name(), name);
        }
        assert_eq!(PrefsPage::from_name("nope"), None);
    }

    /// A file is renamed to a plain name only.
    #[test]
    fn a_new_name_is_a_plain_name() {
        assert!(super::plain_name("film (2).mkv"));
        for bad in ["", "  ", ".", "..", "a/b", "../x", "a\\b"] {
            assert!(!super::plain_name(bad), "{bad}");
        }
    }

    /// Only what was edited is sent: an untouched dialog sends nothing, a
    /// page changed is sent alone, a proxy password typed sends the
    /// network page.
    #[test]
    fn only_the_pages_changed_are_sent() {
        use super::{Changed, PrefsEdit, PrefsPage};
        let read = PrefsEdit {
            new_ec_password: String::new(),
            new_ec_password_again: String::new(),
            core: Default::default(),
            network: Default::default(),
            proxy_password: String::new(),
            files: Default::default(),
            servers: Default::default(),
            security: Default::default(),
            dirs: Default::default(),
            shared_config: true,
            shared_read: Vec::new(),
            shared: Vec::new(),
            new_shared: Default::default(),
            new_server_url: String::new(),
            messages: Default::default(),
            tweaks: Default::default(),
            kad_geo: Default::default(),
            remote: Default::default(),
            geoip_fetch: false,
            page: PrefsPage::General,
        };
        let mut now = read.clone();
        assert!(!Changed::between(&read, &now).any());
        now.page = PrefsPage::Security;
        assert!(!Changed::between(&read, &now).any(), "a page looked at");
        now.security.filter_level = 100;
        let ch = Changed::between(&read, &now);
        assert!(ch.security && !ch.core && !ch.dirs && ch.any());
        let mut pw = read.clone();
        pw.proxy_password = "secret".into();
        assert!(Changed::between(&read, &pw).network);
        let mut sh = read.clone();
        sh.shared.push(Default::default());
        let ch = Changed::between(&read, &sh);
        assert!(ch.shared && !ch.dirs);
        // "Update it when applied" alone is something to send.
        let mut fetch = read.clone();
        fetch.geoip_fetch = true;
        let ch = Changed::between(&read, &fetch);
        assert!(ch.any() && ch.geoip_fetch && !ch.kad_geo);
    }

    /// A number field keeps digits only, within its maximum.
    #[test]
    fn numbers_are_digits_within_their_maximum() {
        let parse = super::digits;
        assert_eq!(parse("4662", 65535), 4662);
        assert_eq!(parse("99999", 65535), 65535);
        assert_eq!(parse("12a3", 65535), 123);
        assert_eq!(parse("", 65535), 0);
    }
}
