// SPDX-License-Identifier: GPL-2.0-or-later
//! The preferences dialog (`PrefsUnifiedDlg`), the settings most changed:
//! the nick, the ports, the speed limits and the line's capacity, the
//! connection and source limits, and which networks to use. Read from the
//! daemon when opened, sent back with Apply; the daemon applies its rules
//! (a low upload limit caps the download one, a port must be free...).

use eframe::egui::{self, Ui};
use remule_ec::model::CorePrefs;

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

impl App {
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
                    fields(ui, p);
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
                    c.set_core_prefs(&p)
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
