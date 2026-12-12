// SPDX-License-Identifier: GPL-2.0-or-later
//! The tray icon (amulegui's `CMuleTrayIcon`): the transfer rates and the
//! networks' state on hover, a click to bring the window back, and a menu
//! to show or minimize it and to quit.
//!
//! On Linux it is a StatusNotifierItem over D-Bus (ksni, no GTK); where no
//! tray host runs (no session bus, as under Xvfb) it is simply not there.
//! On Windows it is an icon in the notification area (tray-icon).
//! Elsewhere (macOS) there is none yet.

// Elsewhere the stub is never built and the status never read.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use eframe::egui;

/// What the tray shows: its tooltip's title and lines; whether the
/// networks are on (Connect or Disconnect offered), None when no daemon.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayStatus {
    pub title: String,
    pub lines: Vec<String>,
    pub online: Option<bool>,
    /// The "Client Information" submenu's lines; empty when no daemon.
    pub info: Vec<String>,
    /// The speed limits now, KiB/s (0: none), upload then download; None
    /// when no daemon.
    pub limits: Option<(u32, u32)>,
    /// The window is minimized, as the backend tells it (None where it
    /// cannot tell, as on Wayland).
    pub minimized: Option<bool>,
    /// The icon's state, as `CMuleTrayIcon`'s: disconnected, LowID, HighID.
    pub state: IconState,
    /// The download rate as a share of the line, 0 to 100: the icon's bar
    /// (`UpdateTrayIcon(percentDown)`).
    pub down_percent: u8,
}

/// The download rate's share of the line's capacity (KiB/s; none set,
/// no bar), at most 100, as `BandwidthRateConversion::ToPercent`.
pub fn down_percent(bytes_per_sec: u64, capacity_kib: u32) -> u8 {
    if capacity_kib == 0 {
        return 0;
    }
    (bytes_per_sec * 100 / (u64::from(capacity_kib) * 1024)).min(100) as u8
}

/// `TRAY_ICON_DISCONNECTED`, `_LOWID`, `_HIGHID`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IconState {
    #[default]
    Disconnected,
    LowId,
    HighId,
}

impl IconState {
    /// As amuleDlg picks the tray icon: a HighID (eD2k, or Kad open), a
    /// LowID while connected otherwise, disconnected else.
    pub fn of(c: &remule_ec::model::ConnState) -> IconState {
        if crate::links::reachable(c) {
            IconState::HighId
        } else if c.ed2k_connected() || c.kad_connected() {
            IconState::LowId
        } else {
            IconState::Disconnected
        }
    }

    /// The ring's colour for the state.
    fn colour(self) -> [u8; 3] {
        match self {
            IconState::Disconnected => [150, 150, 150],
            IconState::LowId => [230, 160, 40],
            IconState::HighId => [70, 140, 220],
        }
    }
}

/// Whether the window is hidden: as the backend tells it, else as the
/// tray itself last left it.
pub fn window_hidden(reported: Option<bool>, hidden_by_us: bool) -> bool {
    reported.unwrap_or(hidden_by_us)
}

/// The limits the tray's menu offers, KiB/s: none first.
pub const LIMIT_PRESETS: [u32; 8] = [0, 10, 25, 50, 100, 250, 500, 1000];

/// What the tray's menu asks of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    /// `TRAY_MENU_CONNECT`, `TRAY_MENU_DISCONNECT`: eD2k and Kad.
    Connect,
    Disconnect,
    /// `TRAY_ACTION_SET_UPLOAD_LIMIT` (true) or `_DOWNLOAD_LIMIT`: KiB/s,
    /// 0 for none.
    Limit(bool, u32),
}

/// The tray's tooltip for the daemon's state, as `CMuleTrayIcon::SetTrayToolTip`
/// lists it: the networks, then the rates.
pub fn status(
    stats: Option<&remule_ec::model::Stats>,
    host: &str,
    nick: &str,
    me: &crate::links::Identity,
) -> TrayStatus {
    let Some(s) = stats else {
        return TrayStatus {
            title: "remule-gui".into(),
            lines: vec!["Not connected to a daemon".into()],
            online: None,
            info: Vec::new(),
            limits: None,
            minimized: None,
            state: IconState::Disconnected,
            down_percent: 0,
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
        down_percent: down_percent(s.dl_speed, me.download_capacity),
        state: IconState::of(c),
        minimized: None,
        limits: Some(((s.ul_limit / 1024) as u32, (s.dl_limit / 1024) as u32)),
        info: client_info(s, nick, me),
        online: Some(c.ed2k_connected() || c.ed2k_connecting() || c.kad_running()),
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

/// `CMuleTrayIcon`'s "Client Information": the nick, our ID, the server
/// we are on, our address and port, the uptime, what we share and queue,
/// and the totals.
pub fn client_info(
    s: &remule_ec::model::Stats,
    nick: &str,
    me: &crate::links::Identity,
) -> Vec<String> {
    let c = &s.conn;
    let mut v = vec![if nick.is_empty() {
        "Nickname: No Nickname Selected!".to_owned()
    } else {
        format!("Nickname: {nick}")
    }];
    v.push(if c.ed2k_connected() {
        format!("ClientID: {}", c.ed2k_id)
    } else {
        "ClientID: Not connected".into()
    });
    match c.server.as_ref().filter(|_| c.ed2k_connected()) {
        Some(sv) => {
            v.push(format!("ServerName: {}", sv.name));
            v.push(format!("ServerIP: {}", sv.address()));
        }
        None => {
            v.push("ServerName: Not connected".into());
            v.push("ServerIP: Not Connected".into());
        }
    }
    // Our public address: our ID when it is one (a HighID).
    v.push(if c.client_id >= 0x0100_0000 {
        format!(
            "IP: {}",
            std::net::Ipv4Addr::from(c.client_id.to_le_bytes())
        )
    } else {
        "IP: Unknown".into()
    });
    v.push(if me.port > 0 {
        format!("TCP port: {}", me.port)
    } else {
        "TCP port: Not ready".into()
    });
    v.push(format!("Uptime: {}", crate::fmt::duration(s.uptime_secs)));
    v.push(format!("Shared files: {}", s.shared_files));
    v.push(format!("Queued clients: {}", s.queue_len));
    v.push(format!("Total DL: {}", crate::fmt::bytes(s.total_received)));
    v.push(format!("Total UL: {}", crate::fmt::bytes(s.total_sent)));
    v
}

/// A 32×32 icon: a ring with a down arrow, in the state's colour, ARGB32
/// in network byte order as the StatusNotifierItem wants it.
pub fn icon_argb(state: IconState, percent: u8) -> (i32, i32, Vec<u8>) {
    let colour = state.colour();
    // `MakeIconBundle`'s bar: at the right edge, as tall as the share.
    let bar_w = 3;
    let bar_h = 32 * i32::from(percent.min(100)) / 100;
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
            let bar = x >= 32 - bar_w && y >= 32 - bar_h;
            let (a, rgb) = if bar {
                (255, [90, 200, 90])
            } else if ring || stem || head {
                (255, colour)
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

/// The window's icon: the HighID artwork without a bar, as RGBA.
pub fn window_icon() -> egui::IconData {
    let (width, height, argb) = icon_argb(IconState::HighId, 0);
    let rgba = argb
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|&[a, r, g, b]| [r, g, b, a])
        .collect();
    egui::IconData {
        rgba,
        width: width as u32,
        height: height as u32,
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{icon_argb, TrayAction, TrayStatus};
    use eframe::egui;
    use ksni::blocking::TrayMethods;
    use ksni::menu::{CheckmarkItem, MenuItem, StandardItem, SubMenu};
    use std::sync::mpsc::Sender;

    struct RemuleTray {
        ctx: egui::Context,
        status: TrayStatus,
        actions: Sender<TrayAction>,
        /// What the tray last did to the window: hid it, or showed it.
        hidden: bool,
    }

    impl RemuleTray {
        fn hide(&mut self) {
            self.hidden = true;
            self.ctx
                .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            self.ctx.request_repaint();
        }

        fn is_hidden(&self) -> bool {
            super::window_hidden(self.status.minimized, self.hidden)
        }

        /// An action for the window, which wakes to take it.
        fn ask(&self, a: TrayAction) {
            let _ = self.actions.send(a);
            self.ctx.request_repaint();
        }

        fn show(&mut self) {
            self.hidden = false;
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
            let (width, height, data) = icon_argb(self.status.state, self.status.down_percent);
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

        // `CMuleTrayIcon::SwitchShow`: shown when hidden, hidden when shown.
        fn activate(&mut self, _x: i32, _y: i32) {
            if self.is_hidden() {
                self.show();
            } else {
                self.hide();
            }
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            let mut items: Vec<MenuItem<Self>> = Vec::new();
            // `CMuleTrayIcon`'s Connect or Disconnect, by the networks' state.
            if let Some(online) = self.status.online {
                let (label, a) = if online {
                    ("Disconnect", TrayAction::Disconnect)
                } else {
                    ("Connect", TrayAction::Connect)
                };
                items.push(
                    StandardItem {
                        label: label.into(),
                        activate: Box::new(move |t: &mut Self| t.ask(a)),
                        ..Default::default()
                    }
                    .into(),
                );
                items.push(MenuItem::Separator);
            }
            // "Upload limit", "Download limit": the presets, the one set
            // checked.
            if let Some((up_now, down_now)) = self.status.limits {
                for (label, up, now) in [
                    ("Upload limit", true, up_now),
                    ("Download limit", false, down_now),
                ] {
                    items.push(
                        SubMenu {
                            label: label.into(),
                            submenu: super::LIMIT_PRESETS
                                .iter()
                                .map(|&kib| {
                                    CheckmarkItem {
                                        label: if kib == 0 {
                                            "Unlimited".into()
                                        } else {
                                            format!("{kib} kB/s")
                                        },
                                        checked: kib == now,
                                        activate: Box::new(move |t: &mut Self| {
                                            t.ask(TrayAction::Limit(up, kib))
                                        }),
                                        ..Default::default()
                                    }
                                    .into()
                                })
                                .collect(),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
                items.push(MenuItem::Separator);
            }
            // "Client Information": lines to read, not to click.
            if !self.status.info.is_empty() {
                items.push(
                    SubMenu {
                        label: "Client information".into(),
                        submenu: self
                            .status
                            .info
                            .iter()
                            .map(|l| {
                                StandardItem {
                                    label: l.clone(),
                                    enabled: false,
                                    ..Default::default()
                                }
                                .into()
                            })
                            .collect(),
                        ..Default::default()
                    }
                    .into(),
                );
                items.push(MenuItem::Separator);
            }
            // `TRAY_MENU_SHOW` or `TRAY_MENU_HIDE`, by the window's state.
            let shown = StandardItem {
                label: if self.is_hidden() {
                    "Show remule-gui"
                } else {
                    "Hide remule-gui"
                }
                .into(),
                activate: Box::new(
                    |t: &mut Self| {
                        if t.is_hidden() {
                            t.show()
                        } else {
                            t.hide()
                        }
                    },
                ),
                ..Default::default()
            };
            items.extend([
                shown.into(),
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
            ]);
            items
        }
    }

    pub struct Tray {
        handle: ksni::blocking::Handle<RemuleTray>,
        status: TrayStatus,
    }

    impl Tray {
        pub fn start(ctx: &egui::Context, actions: Sender<TrayAction>) -> Option<Tray> {
            let tray = RemuleTray {
                ctx: ctx.clone(),
                status: TrayStatus::default(),
                actions,
                hidden: false,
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

/// Windows: an icon in the notification area (tray-icon), its tooltip,
/// a left click to show or hide the window, and the same menu as on
/// Linux.
#[cfg(windows)]
mod imp {
    use super::{icon_argb, TrayAction, TrayStatus};
    use eframe::egui;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::Sender;
    use std::sync::{Arc, Mutex};
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    /// What the event handlers (on any thread) share with the window.
    struct Shared {
        ctx: egui::Context,
        actions: Sender<TrayAction>,
        /// What the tray last did to the window.
        hidden: AtomicBool,
        /// The window's state as the status last told it.
        minimized: Mutex<Option<bool>>,
    }

    impl Shared {
        fn is_hidden(&self) -> bool {
            let m = *self.minimized.lock().unwrap_or_else(|e| e.into_inner());
            super::window_hidden(m, self.hidden.load(Ordering::SeqCst))
        }

        fn toggle(&self) {
            let hide = !self.is_hidden();
            self.hidden.store(hide, Ordering::SeqCst);
            self.ctx
                .send_viewport_cmd(egui::ViewportCommand::Minimized(hide));
            if !hide {
                self.ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            self.ctx.request_repaint();
        }

        /// A menu item's ID acted on.
        fn on_menu(&self, id: &str) {
            let ask = |a: TrayAction| {
                let _ = self.actions.send(a);
                self.ctx.request_repaint();
            };
            match id {
                "connect" => ask(TrayAction::Connect),
                "disconnect" => ask(TrayAction::Disconnect),
                "toggle" => self.toggle(),
                "quit" => {
                    self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    self.ctx.request_repaint();
                }
                other => {
                    if let Some((dir, kib)) = other.split_once(':') {
                        if let Ok(kib) = kib.parse() {
                            ask(TrayAction::Limit(dir == "up", kib));
                        }
                    }
                }
            }
        }
    }

    /// The icon as tray-icon takes it: RGBA, from the ARGB the Linux tray
    /// uses.
    fn icon(status: &TrayStatus) -> Option<Icon> {
        let (w, h, argb) = icon_argb(status.state, status.down_percent);
        let rgba: Vec<u8> = argb
            .chunks_exact(4)
            .flat_map(|p| [p[1], p[2], p[3], p[0]])
            .collect();
        Icon::from_rgba(rgba, w as u32, h as u32).ok()
    }

    /// The tooltip: the title and the lines, within what Windows shows.
    fn tooltip(status: &TrayStatus) -> String {
        let mut t = status.title.clone();
        for l in &status.lines {
            t.push('\n');
            t.push_str(l);
        }
        t.chars().take(127).collect()
    }

    /// The menu for `status`, as the Linux tray's.
    fn menu(status: &TrayStatus, hidden: bool) -> Menu {
        let m = Menu::new();
        let sep = PredefinedMenuItem::separator;
        if let Some(online) = status.online {
            let (id, label) = if online {
                ("disconnect", "Disconnect")
            } else {
                ("connect", "Connect")
            };
            let _ = m.append(&MenuItem::with_id(id, label, true, None));
            let _ = m.append(&sep());
        }
        if let Some((up_now, down_now)) = status.limits {
            for (label, dir, now) in [
                ("Upload limit", "up", up_now),
                ("Download limit", "down", down_now),
            ] {
                let sub = Submenu::new(label, true);
                for &kib in super::LIMIT_PRESETS.iter() {
                    let text = if kib == 0 {
                        "Unlimited".to_owned()
                    } else {
                        format!("{kib} kB/s")
                    };
                    let _ = sub.append(&CheckMenuItem::with_id(
                        format!("{dir}:{kib}"),
                        text,
                        true,
                        kib == now,
                        None,
                    ));
                }
                let _ = m.append(&sub);
            }
            let _ = m.append(&sep());
        }
        if !status.info.is_empty() {
            let sub = Submenu::new("Client information", true);
            for l in &status.info {
                let _ = sub.append(&MenuItem::new(l, false, None));
            }
            let _ = m.append(&sub);
            let _ = m.append(&sep());
        }
        let label = if hidden {
            "Show remule-gui"
        } else {
            "Hide remule-gui"
        };
        let _ = m.append(&MenuItem::with_id("toggle", label, true, None));
        let _ = m.append(&sep());
        let _ = m.append(&MenuItem::with_id("quit", "Quit", true, None));
        m
    }

    pub struct Tray {
        icon: TrayIcon,
        shared: Arc<Shared>,
        status: TrayStatus,
        hidden_shown: bool,
    }

    impl Tray {
        pub fn start(ctx: &egui::Context, actions: Sender<TrayAction>) -> Option<Tray> {
            let status = TrayStatus::default();
            let shared = Arc::new(Shared {
                ctx: ctx.clone(),
                actions,
                hidden: AtomicBool::new(false),
                minimized: Mutex::new(None),
            });
            let mut b = TrayIconBuilder::new()
                .with_tooltip(tooltip(&status))
                .with_menu(Box::new(menu(&status, false)))
                .with_menu_on_left_click(false);
            if let Some(i) = icon(&status) {
                b = b.with_icon(i);
            }
            let icon = b.build().ok()?;
            *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.clone());
            // The handlers can be set once only: they act on the tray
            // there is now, whichever that is.
            HANDLERS.call_once(|| {
                MenuEvent::set_event_handler(Some(|e: MenuEvent| {
                    if let Some(s) = current() {
                        s.on_menu(e.id.0.as_str());
                    }
                }));
                TrayIconEvent::set_event_handler(Some(|e: TrayIconEvent| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = e
                    {
                        if let Some(s) = current() {
                            s.toggle();
                        }
                    }
                }));
            });
            Some(Tray {
                icon,
                shared,
                status,
                hidden_shown: false,
            })
        }

        pub fn set(&mut self, status: TrayStatus) {
            *self
                .shared
                .minimized
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = status.minimized;
            let hidden = self.shared.is_hidden();
            if status == self.status && hidden == self.hidden_shown {
                return;
            }
            let _ = self.icon.set_tooltip(Some(tooltip(&status)));
            let _ = self.icon.set_icon(icon(&status));
            self.icon.set_menu(Some(Box::new(menu(&status, hidden))));
            self.status = status;
            self.hidden_shown = hidden;
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    /// The tray the event handlers act on.
    static CURRENT: Mutex<Option<Arc<Shared>>> = Mutex::new(None);
    static HANDLERS: std::sync::Once = std::sync::Once::new();

    fn current() -> Option<Arc<Shared>> {
        CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::{TrayAction, TrayStatus};
    use eframe::egui;

    pub struct Tray;

    impl Tray {
        pub fn start(
            _ctx: &egui::Context,
            _actions: std::sync::mpsc::Sender<TrayAction>,
        ) -> Option<Tray> {
            None
        }

        pub fn set(&mut self, _status: TrayStatus) {}
    }
}

pub use imp::Tray;

/// The tray as the settings want it: started once when wanted (not tried
/// again if no tray host answered), dropped when not.
pub struct TrayState {
    tray: Option<Tray>,
    tried: bool,
    /// What the menu asked, for the window to do.
    actions: (
        std::sync::mpsc::Sender<TrayAction>,
        std::sync::mpsc::Receiver<TrayAction>,
    ),
}

impl Default for TrayState {
    fn default() -> Self {
        TrayState {
            tray: None,
            tried: false,
            actions: std::sync::mpsc::channel(),
        }
    }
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
            self.tray = Tray::start(ctx, self.actions.0.clone());
        }
        if let Some(t) = &mut self.tray {
            t.set(status());
        }
    }

    /// What the menu asked since the last frame.
    pub fn take_actions(&self) -> Vec<TrayAction> {
        self.actions.1.try_iter().collect()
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
        let me = crate::links::Identity::default();
        assert_eq!(
            status(None, "h", "", &me).lines,
            ["Not connected to a daemon"]
        );
        let s = remule_ec::model::Stats {
            dl_speed: 2048,
            conn: remule_ec::model::ConnState {
                bits: 0x01 | 0x04 | 0x10,
                ed2k_id: 0x0A00_0001,
                ..Default::default()
            },
            ..Default::default()
        };
        let t = status(Some(&s), "box", "", &me);
        assert_eq!(t.title, "remule-gui — box");
        assert!(t.lines[0].starts_with("eD2k: HighID"));
        assert_eq!(t.lines[1], "Kad: connected");
        assert!(t.lines[2].starts_with(&format!("Download: {}", crate::fmt::speed(2048))));
        // Connected: Disconnect offered; no daemon: neither.
        assert_eq!(t.online, Some(true));
        assert_eq!(status(None, "h", "", &me).online, None);
        assert_eq!(t.limits, Some((0, 0)), "none set");
    }

    /// The client information as aMule's tray lists it.
    #[test]
    fn the_client_information_is_listed() {
        let s = remule_ec::model::Stats {
            shared_files: 3,
            queue_len: 2,
            uptime_secs: 3_660,
            conn: remule_ec::model::ConnState {
                bits: 0x01,
                ed2k_id: 42,
                client_id: u32::from_le_bytes([192, 0, 2, 9]),
                ..Default::default()
            },
            ..Default::default()
        };
        let me = crate::links::Identity {
            port: 4662,
            ..Default::default()
        };
        let i = client_info(&s, "", &me);
        assert_eq!(i[0], "Nickname: No Nickname Selected!");
        assert_eq!(i[1], "ClientID: 42");
        assert_eq!(i[4], "IP: 192.0.2.9");
        assert_eq!(i[5], "TCP port: 4662");
        assert!(i.contains(&"Shared files: 3".to_owned()));
        assert!(i.contains(&"Queued clients: 2".to_owned()));
    }

    /// Where the backend cannot tell, the tray goes by what it did last.
    #[test]
    fn the_window_state_falls_back_to_the_trays_own() {
        assert!(window_hidden(Some(true), false));
        assert!(!window_hidden(Some(false), true));
        assert!(window_hidden(None, true));
        assert!(!window_hidden(None, false));
    }

    /// The icon follows the connection: grey, amber for a LowID, blue for
    /// a HighID.
    #[test]
    fn the_icon_follows_the_connection() {
        use remule_ec::model::ConnState;
        assert_eq!(
            IconState::of(&ConnState::default()),
            IconState::Disconnected
        );
        let low = ConnState {
            bits: 0x01,
            ed2k_id: 5,
            ..Default::default()
        };
        assert_eq!(IconState::of(&low), IconState::LowId);
        let high = ConnState {
            ed2k_id: 0x0A00_0001,
            ..low
        };
        assert_eq!(IconState::of(&high), IconState::HighId);
        // The ring's pixel takes the state's colour.
        let (_, _, d) = icon_argb(IconState::LowId, 0);
        let ring = ((16 * 32 + 2) * 4) as usize;
        assert_eq!(&d[ring..ring + 4], &[255, 230, 160, 40]);
    }

    /// The bar rises with the rate's share of the line, at the right edge.
    #[test]
    fn the_icon_shows_the_download_rate() {
        assert_eq!(down_percent(512 * 1024, 1024), 50);
        assert_eq!(down_percent(9 << 20, 1024), 100);
        assert_eq!(down_percent(1 << 20, 0), 0, "no capacity, no bar");
        let (_, _, d) = icon_argb(IconState::HighId, 50);
        let px = |x: usize, y: usize| d[(y * 32 + x) * 4];
        assert_eq!(px(31, 31), 255, "bottom of the bar");
        assert_eq!(px(31, 10), 0, "above half: clear");
    }

    /// The window's icon is the same artwork in RGBA.
    #[test]
    fn the_window_icon_is_rgba() {
        let i = window_icon();
        assert_eq!((i.width, i.height, i.rgba.len()), (32, 32, 32 * 32 * 4));
        let mid = (16 * 32 + 16) * 4;
        assert_eq!(i.rgba[mid + 3], 255, "alpha last");
    }

    /// The icon is 32×32 ARGB, its corner clear, its middle drawn.
    #[test]
    fn the_icon_is_argb() {
        let (w, h, d) = icon_argb(IconState::HighId, 0);
        assert_eq!((w, h, d.len()), (32, 32, 32 * 32 * 4));
        assert_eq!(d[0], 0);
        let mid = ((16 * 32 + 16) * 4) as usize;
        assert_eq!(d[mid], 255);
    }
}
