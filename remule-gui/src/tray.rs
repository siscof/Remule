// SPDX-License-Identifier: GPL-2.0-or-later
//! The tray icon (amulegui's `CMuleTrayIcon`): the transfer rates and the
//! networks' state on hover, a click to bring the window back, and a menu
//! to show or minimize it and to quit.
//!
//! On Linux it is a StatusNotifierItem over D-Bus (ksni, no GTK); where no
//! tray host runs (no session bus, as under Xvfb) it is simply not there.
//! Elsewhere there is none yet.

// Elsewhere the stub is never built and the status never read.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use eframe::egui;

/// What the tray shows: its tooltip's title and lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayStatus {
    pub title: String,
    pub lines: Vec<String>,
}

/// The tray's tooltip for the daemon's state, as `CMuleTrayIcon::SetTrayToolTip`
/// lists it: the networks, then the rates.
pub fn status(stats: Option<&remule_ec::model::Stats>, host: &str) -> TrayStatus {
    let Some(s) = stats else {
        return TrayStatus {
            title: "remule-gui".into(),
            lines: vec!["Not connected to a daemon".into()],
        };
    };
    let c = &s.conn;
    let ed2k = if c.ed2k_connected() {
        let name = c.server.as_ref().map_or("", |s| s.name.as_str());
        format!(
            "eD2k: {} {name}",
            if c.low_id() { "LowID" } else { "HighID" }
        )
    } else if c.ed2k_connecting() {
        "eD2k: connecting".into()
    } else {
        "eD2k: not connected".into()
    };
    let kad = if c.kad_connected() {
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
    TrayStatus {
        title: format!("remule-gui — {host}"),
        lines: vec![
            ed2k,
            kad.into(),
            format!(
                "Download: {}  Upload: {}",
                crate::fmt::speed(s.dl_speed),
                crate::fmt::speed(s.ul_speed)
            ),
        ],
    }
}

/// A 32×32 icon: a ring in remule's blue with a down arrow, ARGB32 in
/// network byte order as the StatusNotifierItem wants it.
pub fn icon_argb() -> (i32, i32, Vec<u8>) {
    const N: i32 = 32;
    let mut data = Vec::with_capacity((N * N * 4) as usize);
    let c = (N as f32 - 1.0) / 2.0;
    for y in 0..N {
        for x in 0..N {
            let (dx, dy) = (x as f32 - c, y as f32 - c);
            let r = (dx * dx + dy * dy).sqrt();
            let ring = (12.0..=15.5).contains(&r);
            // The arrow: a stem and a head, inside the ring.
            let stem = dx.abs() <= 2.0 && (-8.0..=3.0).contains(&dy);
            let head = (3.0..=9.0).contains(&dy) && dx.abs() <= 9.0 - dy;
            let (a, rgb) = if ring || stem || head {
                (255, [70, 140, 220])
            } else if r < 12.0 {
                (255, [255, 255, 255])
            } else {
                (0, [0, 0, 0])
            };
            data.extend([a, rgb[0], rgb[1], rgb[2]]);
        }
    }
    (N, N, data)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{icon_argb, TrayStatus};
    use eframe::egui;
    use ksni::blocking::TrayMethods;
    use ksni::menu::{MenuItem, StandardItem};

    struct RemuleTray {
        ctx: egui::Context,
        status: TrayStatus,
    }

    impl RemuleTray {
        fn show(&self) {
            self.ctx
                .send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            self.ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            self.ctx.request_repaint();
        }
    }

    impl ksni::Tray for RemuleTray {
        fn id(&self) -> String {
            "remule-gui".into()
        }

        fn title(&self) -> String {
            self.status.title.clone()
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let (width, height, data) = icon_argb();
            vec![ksni::Icon {
                width,
                height,
                data,
            }]
        }

        fn tool_tip(&self) -> ksni::ToolTip {
            ksni::ToolTip {
                title: self.status.title.clone(),
                description: self.status.lines.join("\n"),
                ..Default::default()
            }
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            self.show();
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            vec![
                StandardItem {
                    label: "Show remule-gui".into(),
                    activate: Box::new(|t: &mut Self| t.show()),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: "Minimize".into(),
                    activate: Box::new(|t: &mut Self| {
                        t.ctx
                            .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        t.ctx.request_repaint();
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: "Quit".into(),
                    activate: Box::new(|t: &mut Self| {
                        t.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        t.ctx.request_repaint();
                    }),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    pub struct Tray {
        handle: ksni::blocking::Handle<RemuleTray>,
        status: TrayStatus,
    }

    impl Tray {
        pub fn start(ctx: &egui::Context) -> Option<Tray> {
            let tray = RemuleTray {
                ctx: ctx.clone(),
                status: TrayStatus::default(),
            };
            tray.spawn().ok().map(|handle| Tray {
                handle,
                status: TrayStatus::default(),
            })
        }

        pub fn set(&mut self, status: TrayStatus) {
            if status != self.status {
                self.status = status.clone();
                self.handle.update(|t| t.status = status);
            }
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            // Not waited for: the service ends on its own thread.
            let _ = self.handle.shutdown();
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::TrayStatus;
    use eframe::egui;

    pub struct Tray;

    impl Tray {
        pub fn start(_ctx: &egui::Context) -> Option<Tray> {
            None
        }

        pub fn set(&mut self, _status: TrayStatus) {}
    }
}

pub use imp::Tray;

/// The tray as the settings want it: started once when wanted (not tried
/// again if no tray host answered), dropped when not.
#[derive(Default)]
pub struct TrayState {
    tray: Option<Tray>,
    tried: bool,
}

impl TrayState {
    pub fn sync(&mut self, ctx: &egui::Context, wanted: bool, status: impl FnOnce() -> TrayStatus) {
        if !wanted {
            self.tray = None;
            self.tried = false;
            return;
        }
        if self.tray.is_none() && !self.tried {
            self.tried = true;
            self.tray = Tray::start(ctx);
        }
        if let Some(t) = &mut self.tray {
            t.set(status());
        }
    }

    pub fn running(&self) -> bool {
        self.tray.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not connected; connected with the rates.
    #[test]
    fn the_tooltip_tells_the_state() {
        assert_eq!(status(None, "h").lines, ["Not connected to a daemon"]);
        let s = remule_ec::model::Stats {
            dl_speed: 2048,
            conn: remule_ec::model::ConnState {
                bits: 0x01 | 0x04 | 0x10,
                ed2k_id: 0x0A00_0001,
                ..Default::default()
            },
            ..Default::default()
        };
        let t = status(Some(&s), "box");
        assert_eq!(t.title, "remule-gui — box");
        assert!(t.lines[0].starts_with("eD2k: HighID"));
        assert_eq!(t.lines[1], "Kad: connected");
        assert!(t.lines[2].starts_with(&format!("Download: {}", crate::fmt::speed(2048))));
    }

    /// The icon is 32×32 ARGB, its corner clear, its middle drawn.
    #[test]
    fn the_icon_is_argb() {
        let (w, h, d) = icon_argb();
        assert_eq!((w, h, d.len()), (32, 32, 32 * 32 * 4));
        assert_eq!(d[0], 0);
        let mid = ((16 * 32 + 16) * 4) as usize;
        assert_eq!(d[mid], 255);
    }
}
