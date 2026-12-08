// SPDX-License-Identifier: GPL-2.0-or-later
//! remule-gui made the desktop's handler for ed2k and magnet links and for
//! eMule collections, and started at login, as aMule's
//! `ProtocolHandlerManager` and `AutostartManager` do on Linux: a desktop
//! entry of ours, and the per-user `mimeapps.list` written directly (no
//! `xdg-mime` needed), the other entries kept as they were.
//!
//! On the XDG desktops (Linux and the BSDs) only; elsewhere every call
//! says it is not available.

use std::path::PathBuf;

/// Our desktop entry's id.
pub const DESKTOP_ID: &str = "remule-gui.desktop";

/// What the desktop can hand us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Ed2k,
    Magnet,
    Collection,
}

impl Target {
    /// Its `mimeapps.list` key: a scheme's pseudo-type, or the
    /// collection's MIME type (aMule's `SchemeKey`).
    pub fn key(self) -> &'static str {
        match self {
            Target::Ed2k => "x-scheme-handler/ed2k",
            Target::Magnet => "x-scheme-handler/magnet",
            Target::Collection => "application/x-emule-collection",
        }
    }
}

/// Our desktop entry: the program given links (or a collection's path)
/// on its command line.
pub fn desktop_entry(exe: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=remule-gui\n\
         Comment=Remote control for aMule and remuled\n\
         Exec=\"{}\" %u\nTerminal=false\nCategories=Network;P2P;\n\
         MimeType={};{};{};\n",
        exe.replace('\\', "\\\\").replace('"', "\\\""),
        Target::Ed2k.key(),
        Target::Magnet.key(),
        Target::Collection.key()
    )
}

/// The handler `mimeapps.list` names for `key` in `[Default Applications]`:
/// the first of a chain.
pub fn handler_of(mimeapps: &str, key: &str) -> Option<String> {
    let mut section = "";
    for line in mimeapps.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            section = &t[1..t.len() - 1];
        } else if section == "Default Applications" {
            if let Some((k, v)) = t.split_once('=') {
                if k.trim() == key {
                    return v.split(';').next().map(|s| s.trim().to_owned());
                }
            }
        }
    }
    None
}

/// `mimeapps.list` with `key` set to `id` in `[Default Applications]`
/// (`None`: the entry taken out), every other line kept in its place; the
/// section added when missing. Each line ends with a newline.
pub fn with_default(mimeapps: &str, key: &str, id: Option<&str>) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut done = false;
    let mut in_defaults_end = None;
    for line in mimeapps.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if section == "Default Applications" {
                in_defaults_end = Some(out.len());
            }
            section = t[1..t.len() - 1].to_owned();
            out.push(line.to_owned());
            continue;
        }
        if section == "Default Applications" {
            if let Some((k, _)) = t.split_once('=') {
                if k.trim() == key {
                    if let Some(id) = id {
                        out.push(format!("{key}={id};"));
                    }
                    done = true;
                    continue;
                }
            }
        }
        out.push(line.to_owned());
    }
    if section == "Default Applications" {
        in_defaults_end = Some(out.len());
    }
    if let (false, Some(id)) = (done, id) {
        let entry = format!("{key}={id};");
        match in_defaults_end {
            Some(at) => out.insert(at, entry),
            None => {
                out.push("[Default Applications]".into());
                out.push(entry);
            }
        }
    }
    let mut s = out.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

/// `$XDG_CONFIG_HOME`, else `~/.config`.
fn config_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
}

/// `$XDG_DATA_HOME`, else `~/.local/share`.
fn data_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
}

/// Where these files go on this system; why not when they cannot.
fn xdg() -> Result<(PathBuf, PathBuf), String> {
    if cfg!(any(target_os = "windows", target_os = "macos")) {
        return Err("Only on Linux and the BSDs' desktops yet".into());
    }
    match (config_dir(), data_dir()) {
        (Some(c), Some(d)) => Ok((c, d)),
        _ => Err("No home folder to write the desktop's settings in".into()),
    }
}

/// Whether we are the desktop's handler for `t`.
pub fn is_handler(t: Target) -> bool {
    let Ok((config, _)) = xdg() else {
        return false;
    };
    let text = std::fs::read_to_string(config.join("mimeapps.list")).unwrap_or_default();
    handler_of(&text, t.key()).as_deref() == Some(DESKTOP_ID)
}

/// Make us the handler for `t`, or stop being it (another handler set
/// since is left alone).
pub fn set_handler(t: Target, on: bool) -> Result<(), String> {
    let (config, data) = xdg()?;
    if on {
        write_entry(&data)?;
        if t == Target::Collection {
            write_collection_type(&data)?;
        }
    }
    let path = config.join("mimeapps.list");
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    if !on && handler_of(&text, t.key()).as_deref() != Some(DESKTOP_ID) {
        return Ok(());
    }
    let new = with_default(&text, t.key(), on.then_some(DESKTOP_ID));
    std::fs::create_dir_all(&config)
        .and_then(|()| std::fs::write(&path, new))
        .map_err(|e| format!("Could not write {}: {e}", path.display()))
}

/// The collection's file type for the desktop (shared-mime-info): files
/// ending `.emulecollection`.
pub const COLLECTION_MIME_XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n\
  <mime-type type=\"application/x-emule-collection\">\n\
    <comment>eMule collection</comment>\n\
    <glob pattern=\"*.emulecollection\"/>\n\
  </mime-type>\n\
</mime-info>\n";

/// The collection's type made known to the desktop: its package written
/// and the user's MIME database rebuilt (when `update-mime-database` is
/// there; desktops also rebuild it themselves).
fn write_collection_type(data: &std::path::Path) -> Result<(), String> {
    let mime = data.join("mime");
    let dir = mime.join("packages");
    let path = dir.join("remule-gui-collection.xml");
    std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(&path, COLLECTION_MIME_XML))
        .map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    if let Ok(mut child) = std::process::Command::new("update-mime-database")
        .arg(&mime)
        .spawn()
    {
        std::thread::spawn(move || child.wait());
    }
    Ok(())
}

/// The entry that starts us at login (`AutostartManager`): the program
/// alone, no link.
pub fn autostart_entry(exe: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=remule-gui\n\
         Comment=Remote control for aMule and remuled\n\
         Exec=\"{}\"\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
        exe.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// Whether we start at login: our entry in the autostart folder.
pub fn starts_at_login() -> bool {
    xdg().is_ok_and(|(config, _)| config.join("autostart").join(DESKTOP_ID).exists())
}

/// Start at login, or not ("Start aMule automatically when I log in").
pub fn set_start_at_login(on: bool) -> Result<(), String> {
    let (config, _) = xdg()?;
    let dir = config.join("autostart");
    let path = dir.join(DESKTOP_ID);
    if !on {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("Could not remove {}: {e}", path.display()))
            }
            _ => Ok(()),
        };
    }
    let exe = std::env::current_exe().map_err(|e| format!("Where is remule-gui? {e}"))?;
    std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(&path, autostart_entry(&exe.display().to_string())))
        .map_err(|e| format!("Could not write {}: {e}", path.display()))
}

/// Our desktop entry, written for the program running now.
fn write_entry(data: &std::path::Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Where is remule-gui? {e}"))?;
    let dir = data.join("applications");
    let path = dir.join(DESKTOP_ID);
    std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(&path, desktop_entry(&exe.display().to_string())))
        .map_err(|e| format!("Could not write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Our entry runs this program with the link, and claims the three.
    #[test]
    fn the_desktop_entry_names_the_program_and_the_types() {
        let e = desktop_entry("/opt/remule/remule-gui");
        assert!(e.contains("Exec=\"/opt/remule/remule-gui\" %u\n"));
        assert!(e.contains(
            "MimeType=x-scheme-handler/ed2k;x-scheme-handler/magnet;application/x-emule-collection;"
        ));
    }

    /// Started at login: the program alone, quoted.
    #[test]
    fn the_autostart_entry_runs_the_program() {
        let e = autostart_entry("/opt/my remule/remule-gui");
        assert!(e.contains("Exec=\"/opt/my remule/remule-gui\"\n"));
        assert!(!e.contains("%u"));
    }

    /// Set in place, added to the section, the section added; taken out;
    /// the rest kept.
    #[test]
    fn mimeapps_list_is_edited_in_place() {
        let text = "[Added Associations]\nx=y\n[Default Applications]\ntext/plain=gedit.desktop\nx-scheme-handler/ed2k=amule.desktop;\n";
        let on = with_default(text, Target::Ed2k.key(), Some(DESKTOP_ID));
        assert_eq!(
            handler_of(&on, "x-scheme-handler/ed2k").as_deref(),
            Some(DESKTOP_ID)
        );
        assert!(on.contains("text/plain=gedit.desktop\n") && on.contains("x=y\n"));
        let magnet = with_default(&on, Target::Magnet.key(), Some(DESKTOP_ID));
        assert_eq!(
            handler_of(&magnet, "x-scheme-handler/magnet").as_deref(),
            Some(DESKTOP_ID)
        );
        let off = with_default(&magnet, Target::Ed2k.key(), None);
        assert_eq!(handler_of(&off, "x-scheme-handler/ed2k"), None);
        assert_eq!(
            with_default("", Target::Ed2k.key(), Some(DESKTOP_ID)),
            "[Default Applications]\nx-scheme-handler/ed2k=remule-gui.desktop;\n"
        );
    }
}
