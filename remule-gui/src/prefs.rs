// SPDX-License-Identifier: GPL-2.0-or-later
//! The preferences dialog (`PrefsUnifiedDlg`), the settings most changed:
//! the nick, the ports, the speed limits and the line's capacity, the
//! connection and source limits, and which networks to use. Read from the
//! daemon when opened, sent back with Apply; the daemon applies its rules
//! (a low upload limit caps the download one, a port must be free...).

use eframe::egui::{self, Ui};
use remule_ec::model::{CorePrefs, FilePrefs, SecurityPrefs, ServerPrefs, SEE_SHARES};

/// The dialog's pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefsPage {
    General,
    Files,
    Servers,
    Security,
}

/// What the dialog edits: the three pages' settings, and the page shown.
#[derive(Clone, Debug)]
pub struct PrefsEdit {
    pub core: CorePrefs,
    pub files: FilePrefs,
    pub servers: ServerPrefs,
    pub security: SecurityPrefs,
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

/// The Server list page's fields.
pub fn server_fields(ui: &mut Ui, s: &mut ServerPrefs) {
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
    ui.checkbox(&mut s.remove_dead, "Remove dead servers");
    egui::Grid::new("prefs_servers")
        .num_columns(3)
        .show(ui, |ui| {
            number(ui, "…after", &mut s.dead_retries, 100, "failed tries");
        });
}

/// The Security page's fields.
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
    ui.checkbox(&mut s.obfuscation_supported, "Support obfuscation");
    ui.add_enabled_ui(s.obfuscation_supported, |ui| {
        ui.checkbox(&mut s.obfuscation_requested, "Ask for obfuscation");
        ui.add_enabled_ui(s.obfuscation_requested, |ui| {
            ui.checkbox(
                &mut s.obfuscation_required,
                "Accept only obfuscated connections",
            );
        });
    });
    ui.separator();
    ui.checkbox(&mut s.secure_ident, "Secure user identification");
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
        });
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
    });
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
            if let Some(c) = self.category_edit.take() {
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
                    ui.horizontal(|ui| {
                        for (page, label) in [
                            (PrefsPage::General, "General"),
                            (PrefsPage::Files, "Files"),
                            (PrefsPage::Servers, "Server list"),
                            (PrefsPage::Security, "Security"),
                        ] {
                            ui.selectable_value(&mut p.page, page, label);
                        }
                    });
                    ui.separator();
                    match p.page {
                        PrefsPage::General => fields(ui, &mut p.core),
                        PrefsPage::Files => file_fields(ui, &mut p.files),
                        PrefsPage::Servers => server_fields(ui, &mut p.servers),
                        PrefsPage::Security => security_fields(ui, &mut p.security),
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
        if apply {
            if let Some(p) = self.prefs_edit.clone() {
                self.worker.job(move |c| {
                    c.set_core_prefs(&p.core)?;
                    c.set_file_and_server_prefs(&p.files, &p.servers)?;
                    c.set_security_prefs(&p.security)
                        .map(|()| "Preferences applied".to_owned())
                });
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

#[cfg(test)]
mod tests {
    /// The category priorities as `CatDialog` lists them.
    #[test]
    fn category_priorities_are_amules() {
        assert_eq!(super::CATEGORY_PRIOS[0], "Don't change");
        assert_eq!(super::CATEGORY_PRIOS[4], "Auto");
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
