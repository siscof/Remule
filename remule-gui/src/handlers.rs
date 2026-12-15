// SPDX-License-Identifier: GPL-2.0-or-later
//! `--configure-protocols`, `--configure-file-assoc` and
//! `--configure-autostart` (`ProtocolHandlerManager`,
//! `AutostartManager`): remule-gui made, or no longer, what opens
//! `ed2k://` and `magnet:` links and `.emulecollection` files, or started
//! at login, then exit (0, or 1 on failure).
//!
//! On the XDG desktops through [`crate::desktop`], as the preferences do
//! it. Links and collections on Windows too: the per-user classes
//! (`HKCU\Software\Classes`), through `reg.exe`. Not on macOS.

use crate::desktop::Target;

fn on_off(s: &str) -> Option<bool> {
    match s {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// `--configure-protocols`: `on`/`off` for both schemes, or
/// `ed2k:on`, `magnet:off` and the like for one.
pub fn parse_protocols(v: &str) -> Option<Vec<(Target, bool)>> {
    match v.split_once(':') {
        None => on_off(v).map(|on| vec![(Target::Ed2k, on), (Target::Magnet, on)]),
        Some(("ed2k", s)) => on_off(s).map(|on| vec![(Target::Ed2k, on)]),
        Some(("magnet", s)) => on_off(s).map(|on| vec![(Target::Magnet, on)]),
        _ => None,
    }
}

/// `--configure-file-assoc`: `on` or `off`.
pub fn parse_file_assoc(v: &str) -> Option<Vec<(Target, bool)>> {
    on_off(v).map(|on| vec![(Target::Collection, on)])
}

/// `--configure-autostart`: `on` or `off`.
pub fn parse_autostart(v: &str) -> Option<bool> {
    on_off(v)
}

/// Each target on or off for this program.
pub fn configure(targets: &[(Target, bool)]) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        windows::configure(targets, &exe)
    }
    #[cfg(not(windows))]
    {
        targets
            .iter()
            .try_for_each(|&(t, on)| crate::desktop::set_handler(t, on))
    }
}

#[cfg(windows)]
mod windows {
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
        let ext = format!(r"{CLASSES}\.emulecollection");
        for &(t, on) in targets {
            let base = match t {
                Target::Ed2k => format!(r"{CLASSES}\ed2k"),
                Target::Magnet => format!(r"{CLASSES}\magnet"),
                Target::Collection => format!(r"{CLASSES}\{PROGID}"),
            };
            let open = format!(r"{base}\shell\open\command");
            if on {
                if t == Target::Collection {
                    reg(&["add", &ext, "/ve", "/d", PROGID, "/f"])?;
                    reg(&["add", &base, "/ve", "/d", "eMule collection", "/f"])?;
                } else {
                    let scheme = if t == Target::Ed2k { "ed2k" } else { "magnet" };
                    let label = format!("URL:{scheme} Protocol");
                    reg(&["add", &base, "/ve", "/d", &label, "/f"])?;
                    reg(&["add", &base, "/v", "URL Protocol", "/d", "", "/f"])?;
                }
                reg(&["add", &open, "/ve", "/d", &command, "/f"])?;
            } else if ours(&base) {
                reg(&["delete", &base, "/f"])?;
                if t == Target::Collection && default_value(&ext).as_deref() == Some(PROGID) {
                    reg(&["delete", &ext, "/ve", "/f"])?;
                }
            }
        }
        Ok(())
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
        assert_eq!(parse_autostart("on"), Some(true));
    }
}
