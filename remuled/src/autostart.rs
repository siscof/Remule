// SPDX-License-Identifier: GPL-2.0-or-later
//! `--configure-autostart on|off` (`AutostartManager`): start remuled
//! when the user logs in, or stop doing so, then exit (0, or 1 on
//! failure).
//!
//! Linux and the BSDs: an XDG autostart entry, `remuled.desktop` in
//! `$XDG_CONFIG_HOME/autostart` (`~/.config/autostart`), with the switch
//! lines a desktop's settings use (kept when it was switched off there).
//! Windows: the per-user `Run` registry key (value `remuled`), the one
//! Task Manager's Startup tab reads. macOS: a launch agent,
//! `~/Library/LaunchAgents/org.remule.remuled.plist`. The entry runs this
//! very program (its resolved path).

use std::path::{Path, PathBuf};

/// The entry's name in each store.
pub const NAME: &str = "remuled";

/// `--configure-autostart`'s value.
pub fn parse(value: &str) -> Option<bool> {
    match value {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// The resolved path of this program (`GetCanonicalExecutablePath`).
pub fn target() -> std::io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.canonicalize().unwrap_or(exe))
}

/// `--configure-autostart`: on or off for this program.
pub fn configure(on: bool) -> Result<(), String> {
    let exe = target().map_err(|e| e.to_string())?;
    platform::configure(on, &exe)
}

/// The XDG desktop entry for `exe`. `switch` holds the two lines a
/// desktop switches an entry off with, when it had.
pub fn desktop_entry(exe: &Path, switch: Option<(String, String)>) -> String {
    let (enabled, hidden) = switch.unwrap_or_else(|| {
        (
            "X-GNOME-Autostart-enabled=true".into(),
            "Hidden=false".into(),
        )
    });
    format!(
        "[Desktop Entry]\nType=Application\nName=remuled\nComment=Start remuled when the user logs in\nExec=\"{}\"\nTerminal=false\n{enabled}\n{hidden}\n",
        exe.display()
    )
}

/// The switch lines of an entry, when they switch it off
/// (`ReadSwitchLines`, `BackendIsSwitchedOff`).
pub fn switched_off(entry: &str) -> Option<(String, String)> {
    let line = |key: &str| {
        entry
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with(key))
            .map(str::to_owned)
    };
    let enabled = line("x-gnome-autostart-enabled=")
        .unwrap_or_else(|| "X-GNOME-Autostart-enabled=true".into());
    let hidden = line("hidden=").unwrap_or_else(|| "Hidden=false".into());
    let off = enabled.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
        || hidden.eq_ignore_ascii_case("Hidden=true");
    off.then_some((enabled, hidden))
}

/// On or off in an XDG autostart folder.
pub fn configure_xdg(dir: &Path, on: bool, exe: &Path) -> std::io::Result<()> {
    let file = dir.join(format!("{NAME}.desktop"));
    if !on {
        return match std::fs::remove_file(&file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => r,
        };
    }
    std::fs::create_dir_all(dir)?;
    let switch = std::fs::read_to_string(&file)
        .ok()
        .and_then(|t| switched_off(&t));
    std::fs::write(&file, desktop_entry(exe, switch))
}

/// `XdgAutostartDir`
pub fn xdg_autostart_dir() -> Option<PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(config.join("autostart"))
}

#[cfg(windows)]
mod platform {
    use std::path::Path;

    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

    pub fn configure(on: bool, exe: &Path) -> Result<(), String> {
        let mut c = std::process::Command::new("reg");
        if on {
            c.args(["add", RUN_KEY, "/v", super::NAME, "/t", "REG_SZ", "/d"])
                .arg(format!("\"{}\"", exe.display()))
                .arg("/f");
        } else {
            // Absent already: done.
            let q = std::process::Command::new("reg")
                .args(["query", RUN_KEY, "/v", super::NAME])
                .output()
                .map_err(|e| e.to_string())?;
            if !q.status.success() {
                return Ok(());
            }
            c.args(["delete", RUN_KEY, "/v", super::NAME, "/f"]);
        }
        let out = c.output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::path::Path;

    pub fn configure(on: bool, exe: &Path) -> Result<(), String> {
        let home = std::env::var_os("HOME").ok_or("no home folder")?;
        let dir = Path::new(&home).join("Library/LaunchAgents");
        let file = dir.join("org.remule.remuled.plist");
        if !on {
            return match std::fs::remove_file(&file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            };
        }
        let esc = exe
            .display()
            .to_string()
            .replace('&', "&amp;")
            .replace('<', "&lt;");
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>org.remule.remuled</string>\n\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>{esc}</string>\n\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n</dict>\n</plist>\n"
        );
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        std::fs::write(&file, plist).map_err(|e| e.to_string())
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod platform {
    use std::path::Path;

    pub fn configure(on: bool, exe: &Path) -> Result<(), String> {
        let dir = super::xdg_autostart_dir().ok_or("no XDG config folder")?;
        super::configure_xdg(&dir, on, exe).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_xdg_entry_is_written_and_removed() {
        let d = std::env::temp_dir().join(format!("remuled-autostart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let exe = Path::new("/opt/My Apps/remuled");
        configure_xdg(&d, true, exe).unwrap();
        let text = std::fs::read_to_string(d.join("remuled.desktop")).unwrap();
        assert!(text.contains("Exec=\"/opt/My Apps/remuled\"\n"), "{text}");
        assert!(text.contains("X-GNOME-Autostart-enabled=true"));
        // Switched off in the desktop's settings: a rewrite keeps that.
        std::fs::write(
            d.join("remuled.desktop"),
            text.replace("Hidden=false", "Hidden=true"),
        )
        .unwrap();
        configure_xdg(&d, true, Path::new("/usr/bin/remuled")).unwrap();
        let text = std::fs::read_to_string(d.join("remuled.desktop")).unwrap();
        assert!(text.contains("Hidden=true") && text.contains("Exec=\"/usr/bin/remuled\""));
        configure_xdg(&d, false, exe).unwrap();
        assert!(!d.join("remuled.desktop").exists());
        configure_xdg(&d, false, exe).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(parse("on"), Some(true));
        assert_eq!(parse("maybe"), None);
    }
}
