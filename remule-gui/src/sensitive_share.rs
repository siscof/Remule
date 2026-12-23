//! aMule's `SensitiveShareSelection` (aMule-org #3007): whether a folder
//! about to be shared looks like a system or private one, with its
//! subfolders or alone, so the preferences ask first. Advisory only: the
//! path is looked at, never the disk.

use std::collections::HashSet;

/// `IsWindowsDriveRoot`: `C:`, `C:\` or `C:/`.
fn is_drive_root(path: &str) -> bool {
    let b = path.as_bytes();
    (b.len() == 2 || b.len() == 3)
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || b[2] == b'\\' || b[2] == b'/')
}

/// `DirectoryKey`: the absolute path with `.` and `..` resolved and a
/// trailing separator, lower case on Windows; empty for a relative one.
pub fn dir_key(raw: &str, windows: bool) -> String {
    let raw = raw.trim();
    if windows {
        if is_drive_root(raw) {
            return format!("{}\\", raw[..2].to_lowercase());
        }
        let b = raw.as_bytes();
        if b.len() < 3
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || !matches!(b[2], b'\\' | b'/')
        {
            return String::new();
        }
        let parts = normalise(raw[3..].split(['\\', '/']));
        let mut key = raw[..2].to_lowercase() + "\\";
        for p in parts {
            key.push_str(&p.to_lowercase());
            key.push('\\');
        }
        key
    } else {
        if !raw.starts_with('/') {
            return String::new();
        }
        let mut key = String::from("/");
        for p in normalise(raw.split('/')) {
            key.push_str(p);
            key.push('/');
        }
        key
    }
}

fn normalise<'a>(parts: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out = Vec::new();
    for p in parts {
        match p {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    out
}

/// One folder that asks: the folder and what is under it, or (with
/// `recursive_only`) only what is shared under it with its subfolders.
struct Root {
    key: String,
    recursive_only: bool,
}

fn add(roots: &mut Vec<Root>, path: &str, recursive_only: bool, windows: bool) {
    let key = dir_key(path, windows);
    if !key.is_empty() {
        roots.push(Root {
            key,
            recursive_only,
        });
    }
}

/// A home: itself only with its subfolders, its private folders always.
fn add_profile(roots: &mut Vec<Root>, profile: &str, windows: bool) {
    if profile.is_empty() {
        return;
    }
    add(roots, profile, true, windows);
    for f in [
        "Documents",
        "Desktop",
        "Pictures",
        "Library",
        "AppData",
        ".aMule",
        ".config",
    ] {
        add(roots, &format!("{profile}{f}"), false, windows);
    }
}

/// The usual parent of homes, and the home below it that `key` is in, not
/// only ours.
fn add_profile_parent(roots: &mut Vec<Root>, path: &str, key: &str, windows: bool) {
    let sep = if windows { "\\" } else { "/" };
    let parent = dir_key(path, windows);
    add(roots, &parent, true, windows);
    if let Some(rest) = key.strip_prefix(&parent) {
        if let Some(i) = rest.find(sep).filter(|&i| i > 0) {
            add_profile(roots, &format!("{parent}{}{sep}", &rest[..i]), windows);
        }
    }
}

/// `BuildSensitivePathList`, for the folder `key`.
fn roots(key: &str, home: &str, windows: bool) -> Vec<Root> {
    let sep = if windows { "\\" } else { "/" };
    let mut roots = Vec::new();
    add_profile(&mut roots, home, windows);
    if windows {
        if key.len() >= 3 && key.as_bytes()[1] == b':' {
            let drive = &key[..3];
            for f in [
                "Windows",
                "Program Files",
                "Program Files (x86)",
                "ProgramData",
            ] {
                add(&mut roots, &format!("{drive}{f}"), false, windows);
            }
            add_profile_parent(&mut roots, &format!("{drive}Users"), key, windows);
        }
    } else {
        for f in [
            "/etc",
            "/var",
            "/tmp",
            "/boot",
            "/usr",
            "/root",
            "/Applications",
            "/System",
        ] {
            add(&mut roots, f, false, windows);
        }
        add_profile_parent(&mut roots, "/home", key, windows);
        add_profile_parent(&mut roots, "/Users", key, windows);
    }
    // Credential folders anywhere in the path, as a whole component.
    for f in [".ssh", ".gnupg", ".aws", ".kube"] {
        let component = format!("{sep}{f}{sep}");
        if let Some(i) = key.find(&component) {
            add(&mut roots, &key[..i + component.len()], false, windows);
        }
    }
    roots
}

/// `NeedsConfirmation`: whether sharing `raw` (with its subfolders, when
/// `recursive`) asks first. A folder already shared so (`saved`, by key)
/// does not ask again; our own home alone is refused by the daemon anyway.
pub fn needs_confirmation(
    raw: &str,
    home: &str,
    saved: &HashSet<String>,
    windows: bool,
    recursive: bool,
) -> bool {
    let key = dir_key(raw, windows);
    if key.is_empty() || (!recursive && key == home) || saved.contains(&key) {
        return false;
    }
    let sep = if windows { '\\' } else { '/' };
    let root_len = if windows { 3 } else { 1 };
    if !key[root_len..].contains(sep) {
        return true; // a disk's root
    }
    roots(&key, home, windows)
        .iter()
        .any(|r| key == r.key || ((recursive || !r.recursive_only) && key.starts_with(&r.key)))
}

/// The folders of `shared` that ask before they are shared, against those
/// shared now (`saved`): with their subfolders, and alone. Turning a folder
/// shared alone into one shared with its subfolders asks again.
pub fn to_confirm(
    shared: &[remule_ec::model::SharedDir],
    saved: &[remule_ec::model::SharedDir],
    home: &str,
    windows: bool,
) -> (Vec<String>, Vec<String>) {
    let home = dir_key(home, windows);
    let saved_recursive: HashSet<String> = saved
        .iter()
        .filter(|d| d.recursive)
        .map(|d| dir_key(&d.path, windows))
        .collect();
    let saved_all: HashSet<String> = saved.iter().map(|d| dir_key(&d.path, windows)).collect();
    let mut recursive = Vec::new();
    let mut alone = Vec::new();
    for d in shared {
        if d.recursive {
            if needs_confirmation(&d.path, &home, &saved_recursive, windows, true) {
                recursive.push(d.path.clone());
            }
        } else if needs_confirmation(&d.path, &home, &saved_all, windows, false) {
            alone.push(d.path.clone());
        }
    }
    (recursive, alone)
}

/// The question asked, or `None` when no folder asks.
pub fn question(recursive: &[String], alone: &[String]) -> Option<String> {
    if recursive.is_empty() && alone.is_empty() {
        return None;
    }
    let mut msg =
        String::from("The following folders look like system or sensitive locations:\n\n");
    for (label, paths) in [
        ("Folders and their subfolders:", recursive),
        ("Folders only (without subfolders):", alone),
    ] {
        if !paths.is_empty() {
            msg.push_str(label);
            msg.push('\n');
            for p in paths {
                msg.push_str(&format!("  {p}\n"));
            }
            msg.push('\n');
        }
    }
    msg.push_str(
        "Files in these folders may become available to other users on the eD2k/Kad \
         networks. Do you want to continue?",
    );
    Some(msg)
}

/// The home folder of whoever runs the GUI (`wxGetUserHome`).
pub fn home() -> String {
    std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use remule_ec::model::SharedDir;

    fn ask(raw: &str, recursive: bool) -> bool {
        needs_confirmation(
            raw,
            &dir_key("/home/me", false),
            &HashSet::new(),
            false,
            recursive,
        )
    }

    fn ask_win(raw: &str, recursive: bool) -> bool {
        needs_confirmation(
            raw,
            &dir_key("C:\\Users\\me", true),
            &HashSet::new(),
            true,
            recursive,
        )
    }

    #[test]
    fn keys_are_normalised() {
        assert_eq!(dir_key("/home/me/../you/./x", false), "/home/you/x/");
        assert_eq!(dir_key("relative/x", false), "");
        assert_eq!(dir_key("C:", true), "c:\\");
        assert_eq!(dir_key("D:/Media/Music", true), "d:\\media\\music\\");
        assert_eq!(dir_key("Media", true), "");
    }

    #[test]
    fn unix_folders_ask_as_amule_asks() {
        // Private folders, alone or not.
        assert!(ask("/home/me/Documents", false));
        assert!(ask("/home/me/Documents/Tax", true));
        assert!(ask("/etc", false));
        assert!(ask("/", false), "the disk's root");
        assert!(ask("/media/disk/.ssh/keys", false));
        assert!(!ask("/media/disk/.ssh-backup", false));
        // Media folders ask only with their subfolders.
        assert!(!ask("/home/me/Music", false));
        assert!(ask("/home/me/Music", true));
        // Someone else's home too, below /home.
        assert!(ask("/home/you/Desktop", false));
        assert!(!ask("/home/you/Music", false));
        // Elsewhere: no question.
        assert!(!ask("/srv/share", true));
        assert!(!ask("/homework", true), "not under /home");
        assert!(!ask("/home/me", false), "the daemon refuses it alone");
        assert!(ask("/home/me", true));
    }

    #[test]
    fn windows_folders_ask_on_every_drive() {
        assert!(ask_win("D:\\", false));
        assert!(ask_win("E:", false));
        assert!(ask_win("d:/Windows/System32", false));
        assert!(ask_win("C:\\Users\\me\\AppData\\Local", false));
        assert!(ask_win("C:\\users\\YOU\\desktop", false), "case blind");
        assert!(!ask_win("C:\\Users\\me\\Music", false));
        assert!(ask_win("C:\\Users\\me\\Music", true));
        assert!(!ask_win("D:\\Media", true));
    }

    #[test]
    fn only_new_selections_ask() {
        let dir = |p: &str, recursive| SharedDir {
            path: p.into(),
            recursive,
        };
        let saved = [dir("/etc", false), dir("/home/me/Music", true)];
        let shared = [
            dir("/etc", false),
            dir("/home/me/Music", true),
            dir("/home/me/Desktop", false),
            dir("/srv", true),
        ];
        let (rec, alone) = to_confirm(&shared, &saved, "/home/me", false);
        assert!(rec.is_empty());
        assert_eq!(alone, ["/home/me/Desktop"]);
        // Shared alone before, with its subfolders now: asks.
        let (rec, _) = to_confirm(&[dir("/etc", true)], &saved, "/home/me", false);
        assert_eq!(rec, ["/etc"]);
        let q = question(&rec, &alone).unwrap();
        assert!(q.contains("Folders and their subfolders:\n  /etc\n"));
        assert!(q.contains("Folders only (without subfolders):\n  /home/me/Desktop\n"));
        assert!(question(&[], &[]).is_none());
    }
}
