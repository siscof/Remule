// SPDX-License-Identifier: GPL-2.0-or-later
//! `--configure-protocols` and `--configure-file-assoc`
//! (`ProtocolHandlerManager`): remule-gui made, or no longer, what opens
//! `ed2k://` and `magnet:` links and `.emulecollection` files, then exit
//! (0, or 1 on failure).
//!
//! Linux and the BSDs: the per-user defaults in `mimeapps.list`
//! (`$XDG_CONFIG_HOME`, `~/.config`), `[Default Applications]`, naming
//! `remule-gui.desktop`, which is written to `$XDG_DATA_HOME/applications`
//! (`~/.local/share/applications`) as a desktop needs it to declare the
//! types; turning one off removes only a default that names us. Windows:
//! the per-user classes (`HKCU\Software\Classes`), through `reg.exe`.
//! macOS is not done.
// The XDG parts serve Linux and the BSDs (and the tests) only.
#![cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]

use std::path::{Path, PathBuf};

/// What can be handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Ed2k,
    Magnet,
    Collection,
}

impl Target {
    /// The `mimeapps.list` key (`SchemeKey`).
    pub fn mime_key(self) -> &'static str {
        match self {
            Target::Ed2k => "x-scheme-handler/ed2k",
            Target::Magnet => "x-scheme-handler/magnet",
            Target::Collection => "application/x-emule-collection",
        }
    }
}

/// Our desktop entry's id.
pub const DESKTOP_ID: &str = "remule-gui.desktop";

/// `--configure-protocols`: `on`/`off` for both schemes, or
/// `ed2k:on`, `magnet:off` and the like for one.
pub fn parse_protocols(v: &str) -> Option<Vec<(Target, bool)>> {
    let onoff = |s: &str| match s {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    };
    match v.split_once(':') {
        None => onoff(v).map(|on| vec![(Target::Ed2k, on), (Target::Magnet, on)]),
        Some(("ed2k", s)) => onoff(s).map(|on| vec![(Target::Ed2k, on)]),
        Some(("magnet", s)) => onoff(s).map(|on| vec![(Target::Magnet, on)]),
        _ => None,
    }
}

/// `--configure-file-assoc`: `on` or `off`.
pub fn parse_file_assoc(v: &str) -> Option<Vec<(Target, bool)>> {
    match v {
        "on" => Some(vec![(Target::Collection, true)]),
        "off" => Some(vec![(Target::Collection, false)]),
        _ => None,
    }
}

/// Each target on or off for this program.
pub fn configure(targets: &[(Target, bool)]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = exe.canonicalize().unwrap_or(exe);
    platform::configure(targets, &exe)
}

/// Our desktop entry, declaring every type it can open.
pub fn desktop_entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=remule\nComment=Remote control for remuled and aMule\nExec=\"{}\" %u\nTerminal=false\nCategories=Network;P2P;\nMimeType=x-scheme-handler/ed2k;x-scheme-handler/magnet;application/x-emule-collection;\n",
        exe.display()
    )
}

/// `mimeapps.list` with `key` set to us, or (off) without our default
/// for it. Other lines, sections and handlers are left as they are.
pub fn edit_mimeapps(text: &str, key: &str, on: bool) -> String {
    const SECTION: &str = "[Default Applications]";
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut section = String::new();
    let mut last_in_section = None;
    let mut found = None;
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.starts_with('[') {
            section = t.to_owned();
            continue;
        }
        if section == SECTION {
            last_in_section = Some(i);
            if t.split_once('=').is_some_and(|(k, _)| k.trim() == key) {
                found = Some(i);
            }
        }
    }
    let ours = format!("{key}={DESKTOP_ID}");
    match (on, found) {
        (true, Some(i)) => lines[i] = ours,
        (true, None) => match last_in_section {
            Some(i) => lines.insert(i + 1, ours),
            None => match lines.iter().position(|l| l.trim() == SECTION) {
                Some(h) => lines.insert(h + 1, ours),
                None => {
                    if !lines.is_empty() {
                        lines.push(String::new());
                    }
                    lines.push(SECTION.into());
                    lines.push(ours);
                }
            },
        },
        (false, Some(i)) => {
            let value = lines[i].split_once('=').map_or("", |(_, v)| v.trim());
            if value.split(';').next().map(str::trim) == Some(DESKTOP_ID) {
                lines.remove(i);
            }
        }
        (false, None) => {}
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// The XDG folders: config (for `mimeapps.list`) and data.
pub fn xdg_dir(var: &str, fallback: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(fallback)))
}

/// On Linux: the desktop entry and `mimeapps.list` under these folders.
pub fn configure_xdg(
    config: &Path,
    data: &Path,
    targets: &[(Target, bool)],
    exe: &Path,
) -> std::io::Result<()> {
    if targets.iter().any(|t| t.1) {
        let apps = data.join("applications");
        std::fs::create_dir_all(&apps)?;
        std::fs::write(apps.join(DESKTOP_ID), desktop_entry(exe))?;
    }
    let path = config.join("mimeapps.list");
    let before = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut text = before.clone();
    for &(t, on) in targets {
        text = edit_mimeapps(&text, t.mime_key(), on);
    }
    if text != before && !(before.is_empty() && text.trim().is_empty()) {
        std::fs::create_dir_all(config)?;
        std::fs::write(&path, text)?;
    }
    Ok(())
}

#[cfg(windows)]
mod platform {
    use super::Target;
    use std::path::Path;
    use std::process::Command;

    fn reg(args: &[&str]) -> Result<(), String> {
        let out = Command::new("reg")
            .args(args)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    }

    /// The default value of a key, when there is one.
    fn default_value(key: &str) -> Option<String> {
        let out = Command::new("reg")
            .args(["query", key, "/ve"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.lines()
            .find_map(|l| l.split_once("REG_SZ").map(|(_, v)| v.trim().to_owned()))
    }

    const CLASSES: &str = r"HKCU\Software\Classes";
    const PROGID: &str = "remule.emulecollection";

    pub fn configure(targets: &[(Target, bool)], exe: &Path) -> Result<(), String> {
        let command = format!("\"{}\" \"%1\"", exe.display());
        let ours = |key: &str| {
            default_value(&format!(r"{key}\shell\open\command"))
                .is_some_and(|c| c.eq_ignore_ascii_case(&command))
        };
        for &(t, on) in targets {
            let base = match t {
                Target::Ed2k => format!(r"{CLASSES}\ed2k"),
                Target::Magnet => format!(r"{CLASSES}\magnet"),
                Target::Collection => format!(r"{CLASSES}\{PROGID}"),
            };
            if on {
                if let Target::Collection = t {
                    reg(&[
                        "add",
                        &format!(r"{CLASSES}\.emulecollection"),
                        "/ve",
                        "/d",
                        PROGID,
                        "/f",
                    ])?;
                    reg(&["add", &base, "/ve", "/d", "eMule collection", "/f"])?;
                } else {
                    let name = if t == Target::Ed2k { "ed2k" } else { "magnet" };
                    reg(&[
                        "add",
                        &base,
                        "/ve",
                        "/d",
                        &format!("URL:{name} Protocol"),
                        "/f",
                    ])?;
                    reg(&["add", &base, "/v", "URL Protocol", "/d", "", "/f"])?;
                }
                reg(&[
                    "add",
                    &format!(r"{base}\shell\open\command"),
                    "/ve",
                    "/d",
                    &command,
                    "/f",
                ])?;
            } else if ours(&base) {
                reg(&["delete", &base, "/f"])?;
                if t == Target::Collection
                    && default_value(&format!(r"{CLASSES}\.emulecollection")).as_deref()
                        == Some(PROGID)
                {
                    reg(&[
                        "delete",
                        &format!(r"{CLASSES}\.emulecollection"),
                        "/ve",
                        "/f",
                    ])?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::Target;
    use std::path::Path;

    pub fn configure(_: &[(Target, bool)], _: &Path) -> Result<(), String> {
        Err("not done on macOS".into())
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod platform {
    use super::Target;
    use std::path::Path;

    pub fn configure(targets: &[(Target, bool)], exe: &Path) -> Result<(), String> {
        let config = super::xdg_dir("XDG_CONFIG_HOME", ".config").ok_or("no XDG config folder")?;
        let data = super::xdg_dir("XDG_DATA_HOME", ".local/share").ok_or("no XDG data folder")?;
        super::configure_xdg(&config, &data, targets, exe).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_read_as_amule_reads_them() {
        assert_eq!(
            parse_protocols("on"),
            Some(vec![(Target::Ed2k, true), (Target::Magnet, true)])
        );
        assert_eq!(
            parse_protocols("magnet:off"),
            Some(vec![(Target::Magnet, false)])
        );
        assert_eq!(parse_protocols("http:on"), None);
        assert_eq!(
            parse_file_assoc("off"),
            Some(vec![(Target::Collection, false)])
        );
        assert_eq!(parse_file_assoc("yes"), None);
    }

    #[test]
    fn mimeapps_list_keeps_what_is_not_ours() {
        let text = "[Added Associations]\nx-scheme-handler/ed2k=other.desktop;\n\n[Default Applications]\ntext/html=firefox.desktop\nx-scheme-handler/magnet=qbittorrent.desktop\n";
        let on = edit_mimeapps(text, "x-scheme-handler/ed2k", true);
        assert_eq!(
            on,
            "[Added Associations]\nx-scheme-handler/ed2k=other.desktop;\n\n[Default Applications]\ntext/html=firefox.desktop\nx-scheme-handler/magnet=qbittorrent.desktop\nx-scheme-handler/ed2k=remule-gui.desktop\n"
        );
        let magnet = edit_mimeapps(&on, "x-scheme-handler/magnet", true);
        assert!(magnet.contains("x-scheme-handler/magnet=remule-gui.desktop\n"));
        // Off: only our default goes.
        assert_eq!(edit_mimeapps(&on, "x-scheme-handler/ed2k", false), text);
        assert_eq!(edit_mimeapps(text, "x-scheme-handler/magnet", false), text);
        // No section yet.
        assert_eq!(
            edit_mimeapps("", "x-scheme-handler/ed2k", true),
            "[Default Applications]\nx-scheme-handler/ed2k=remule-gui.desktop\n"
        );
    }

    #[test]
    fn the_desktop_entry_and_defaults_are_written() {
        let d = std::env::temp_dir().join(format!("remule-gui-handlers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (config, data) = (d.join("config"), d.join("data"));
        let exe = Path::new("/opt/remule/remule-gui");
        configure_xdg(&config, &data, &parse_protocols("on").unwrap(), exe).unwrap();
        configure_xdg(&config, &data, &parse_file_assoc("on").unwrap(), exe).unwrap();
        let entry = std::fs::read_to_string(data.join("applications").join(DESKTOP_ID)).unwrap();
        assert!(entry.contains("Exec=\"/opt/remule/remule-gui\" %u"));
        let list = std::fs::read_to_string(config.join("mimeapps.list")).unwrap();
        for t in [Target::Ed2k, Target::Magnet, Target::Collection] {
            assert!(
                list.contains(&format!("{}={DESKTOP_ID}", t.mime_key())),
                "{list}"
            );
        }
        configure_xdg(&config, &data, &parse_protocols("ed2k:off").unwrap(), exe).unwrap();
        let list = std::fs::read_to_string(config.join("mimeapps.list")).unwrap();
        assert!(
            !list.contains("x-scheme-handler/ed2k") && list.contains("x-scheme-handler/magnet")
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
