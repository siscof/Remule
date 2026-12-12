// SPDX-License-Identifier: GPL-2.0-or-later
//! Files of a daemon on this machine: opened with what the desktop opens
//! them with, as aMule previews a download or opens a shared file. Only
//! when the daemon is here and the file is there to open.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Whether the daemon at `host` runs on this machine: localhost or a
/// loopback address.
pub fn daemon_is_here(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// `PathMapping`: a daemon's folder (`remote`) as it is reached from this
/// machine (`local`), a share mounted here, say.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PathMapping {
    pub remote: String,
    pub local: String,
}

/// `TrimRemotePrefix`: a remote prefix without trailing separators.
pub fn trim_remote_prefix(p: &str) -> String {
    p.trim_end_matches(['/', '\\']).to_owned()
}

/// What is kept of edited mappings (`LoadPathMappings`' rule): the remote
/// prefix without trailing separators, the local one without them either;
/// a row missing either side dropped ("Invalid path mapping").
pub fn kept_mappings(edited: Vec<PathMapping>) -> Vec<PathMapping> {
    edited
        .into_iter()
        .map(|m| PathMapping {
            remote: trim_remote_prefix(m.remote.trim()),
            local: m.local.trim().trim_end_matches(['/', '\\']).to_owned(),
        })
        .filter(|m| !m.remote.is_empty() && !m.local.is_empty())
        .collect()
}

/// `ApplyPathMapping`: the first mapping whose remote prefix the path
/// starts with, as a whole folder ("/mnt/data" maps "/mnt/data/f", not
/// "/mnt/data-old/f"; either separator), its local folder put in its place.
pub fn apply_mapping(maps: &[PathMapping], remote: &str) -> Option<String> {
    maps.iter().find_map(|m| {
        let prefix = trim_remote_prefix(&m.remote);
        let rest = remote.strip_prefix(prefix.as_str())?;
        if prefix.is_empty() || !(rest.is_empty() || rest.starts_with(['/', '\\'])) {
            return None;
        }
        let local = m.local.trim_end_matches(['/', '\\']);
        let mapped = format!("{local}{rest}");
        // A daemon's '/' handed to Windows as '\\' (never the other way:
        // '\\' is an ordinary character in a POSIX name).
        #[cfg(windows)]
        let mapped = mapped.replace('/', "\\");
        Some(mapped)
    })
}

/// `LocalDirectory`: where a daemon's folder is on this machine: through a
/// path mapping, else itself with a daemon on this machine, else nowhere.
pub fn local_dir(here: bool, maps: &[PathMapping], remote: &str) -> Option<String> {
    if remote.is_empty() {
        return None;
    }
    apply_mapping(maps, remote).or_else(|| here.then(|| remote.to_owned()))
}

/// A download's `.part` file: in its temp folder (`EC_TAG_KNOWNFILE_PATH`),
/// named as the daemon tells (`EC_TAG_KNOWNFILE_FILENAME`), else from its
/// `.part.met` number as aMule names it (`%03u.part`).
pub fn part_file(dir: &str, file_name: &str, part_met_id: u64) -> Option<PathBuf> {
    if dir.is_empty() {
        return None;
    }
    let name = if file_name.is_empty() {
        format!("{part_met_id:03}.part")
    } else {
        file_name.to_owned()
    };
    Some(Path::new(dir).join(name))
}

/// A completed download's file (`ResolvePath`): its name in the folder
/// the daemon moved it to. None while it downloads: its `.part` in the
/// temp folder is not what opening or showing it means.
pub fn completed_file(complete: bool, dir: &str, name: &str) -> Option<PathBuf> {
    (complete && !dir.is_empty() && !name.is_empty()).then(|| Path::new(dir).join(name))
}

/// `LaunchUrl` with `CustomBrowserString`: the browser command, the URL
/// (its `|` written `%7C`) in place of `%s` or added at the end; the
/// desktop's browser when no command is set. An http or https URL only.
pub fn open_url_in(browser: &str, url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(format!("Not a web address: {url}"));
    }
    let Some(args) = browser_command(browser, url) else {
        return open_url(url);
    };
    let mut c = std::process::Command::new(&args[0]);
    c.args(&args[1..]);
    let mut child = c.spawn().map_err(|e| {
        format!("Unable to launch browser ({e}). Please set correct browser executable path in Preferences.")
    })?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// The custom browser's command line for `url`; None when none is set.
pub fn browser_command(browser: &str, url: &str) -> Option<Vec<String>> {
    let url = url.replace('|', "%7C");
    let mut args = ed2k_formats::user_events::split(browser);
    if args.is_empty() {
        return None;
    }
    let mut used = false;
    for a in &mut args {
        if a.contains("%s") {
            *a = a.replace("%s", &url);
            used = true;
        }
    }
    if !used {
        args.push(url);
    }
    Some(args)
}

/// A web page opened in the desktop's browser (`LaunchUrl`): an http or
/// https URL only.
pub fn open_url(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(format!("Not a web address: {url}"));
    }
    launch(std::ffi::OsStr::new(url)).map_err(|e| format!("Could not open {url}: {e}"))
}

/// `PreviewAvailable`'s least: the start of the file that must be there.
pub const PREVIEW_MIN: u64 = 256 * 1024;

/// `CPartFile::PreviewAvailable`: a video or audio file of at least
/// 256 kB whose first 256 kB are downloaded (no gap there); why not
/// otherwise. `gaps` are inclusive ranges, None while not known.
pub fn preview_available(
    name: &str,
    size: u64,
    gaps: Option<&[(u64, u64)]>,
) -> Result<(), &'static str> {
    use ed2k_types::tags::FileType;
    if !matches!(
        FileType::of_name(name),
        Some(FileType::Video | FileType::Audio)
    ) {
        return Err("Only video and audio files are previewed");
    }
    if size < PREVIEW_MIN {
        return Err("Too small to preview");
    }
    let gaps = gaps.ok_or("Its parts are not known yet")?;
    if gaps.iter().any(|&(start, _)| start < PREVIEW_MIN) {
        return Err("Its first 256 kB are not downloaded yet");
    }
    Ok(())
}

/// The video player's command line for `path` (`LaunchWithPlayer`): the
/// template split as a shell would, `%PARTFILE` (and the older `$file`)
/// the full path and `%PARTNAME` the bare name, each within its own
/// argument and not expanded again; with neither, the path is added at
/// the end. None for an empty template.
pub fn player_command(player: &str, path: &Path) -> Option<Vec<String>> {
    let full = path.display().to_string();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut args = ed2k_formats::user_events::split(player);
    if args.is_empty() {
        return None;
    }
    // `ExternalCommand::Build` refuses a substituted executable: the
    // downloaded file is never the program run.
    if ["%PARTFILE", "%PARTNAME", "$file"]
        .iter()
        .any(|k| args[0].contains(k))
    {
        return None;
    }
    let mut used = false;
    for a in &mut args {
        let mut out = String::new();
        let mut rest = a.as_str();
        while !rest.is_empty() {
            let hit = [("%PARTFILE", &full), ("%PARTNAME", &name), ("$file", &full)]
                .into_iter()
                .find(|(k, _)| rest.starts_with(k));
            match hit {
                Some((k, v)) => {
                    out.push_str(v);
                    rest = &rest[k.len()..];
                    used = true;
                }
                None => {
                    let c = rest.chars().next().unwrap_or_default();
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        *a = out;
    }
    if !used {
        args.push(full);
    }
    Some(args)
}

/// `FileLaunch::Open`: an unfinished download (a `.part`) can only be
/// previewed with the video player, which must then be set; a finished
/// video or audio file goes to the player when there is one (the desktop's
/// handler if it cannot be started); anything else, and folders, to the
/// desktop.
pub fn open_with_player(player: &str, path: &Path) -> Result<(), String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let incomplete = name.ends_with(".part") && !path.is_dir();
    let spawn = |args: Vec<String>| -> Result<(), String> {
        let mut c = std::process::Command::new(&args[0]);
        c.args(&args[1..]);
        let mut child = c
            .spawn()
            .map_err(|e| format!("Media-player command '{player}' was not run: {e}"))?;
        std::thread::spawn(move || child.wait());
        Ok(())
    };
    if incomplete {
        if !path.exists() {
            return Err(format!("{} is not on this machine", path.display()));
        }
        let args = player_command(player, path).ok_or_else(|| {
            if player.trim().is_empty() {
                "Previewing an unfinished download needs a video player: the partly-downloaded \
                 file has no type the system can open on its own. One can be set in Preferences \
                 -> General."
                    .to_owned()
            } else {
                format!(
                    "Media-player command '{player}' was not run: the file cannot be the program"
                )
            }
        })?;
        return spawn(args);
    }
    use ed2k_types::tags::FileType;
    let media = matches!(
        FileType::of_name(&name),
        Some(FileType::Video | FileType::Audio)
    );
    if media && path.exists() {
        if let Some(args) = player_command(player, path) {
            if spawn(args).is_ok() {
                return Ok(());
            }
        }
    }
    open(path)
}

/// `path` opened by the desktop (`xdg-open`, `open`, `start`), not waited
/// for.
pub fn open(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("{} is not on this machine", path.display()));
    }
    launch(path.as_os_str()).map_err(|e| format!("Could not open {}: {e}", path.display()))
}

/// A desktop notification (aMule's "Show notifications when finished
/// downloading"): `notify-send` on Linux and the BSDs, AppleScript's
/// `display notification` on macOS, a toast through PowerShell on
/// Windows; started, and waited for on a thread of its own.
pub fn desktop_notify(title: &str, body: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        /// `CREATE_NO_WINDOW`: no console flashes up.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut child = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                WINDOWS_TOAST_SCRIPT,
            ])
            // The texts go as data, never as script.
            .env("REMULE_NOTIFY_TITLE", title)
            .env("REMULE_NOTIFY_BODY", body)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Could not show a desktop notification: {e}"))?;
        std::thread::spawn(move || child.wait());
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        #[cfg(target_os = "macos")]
        let mut cmd = {
            let mut c = std::process::Command::new("osascript");
            c.arg("-e").arg(format!(
                "display notification {} with title {}",
                applescript_string(body),
                applescript_string(title)
            ));
            c
        };
        #[cfg(not(target_os = "macos"))]
        let mut cmd = {
            let mut c = std::process::Command::new("notify-send");
            c.args(["--app-name=remule-gui", "--", title, body]);
            c
        };
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Could not show a desktop notification: {e}"))?;
        std::thread::spawn(move || child.wait());
        Ok(())
    }
}

/// The toast Windows shows (Windows 10 and later): the title and body
/// read from the environment and XML-escaped there, shown in the name of
/// PowerShell, whose app ID every Windows has registered.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub const WINDOWS_TOAST_SCRIPT: &str = concat!(
    "$t=[System.Security.SecurityElement]::Escape($env:REMULE_NOTIFY_TITLE);",
    "$b=[System.Security.SecurityElement]::Escape($env:REMULE_NOTIFY_BODY);",
    "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]>$null;",
    "[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]>$null;",
    "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;",
    "$x.LoadXml(\"<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>\");",
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier(",
    "'{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'",
    ").Show([Windows.UI.Notifications.ToastNotification]::new($x))"
);

/// `text` as an AppleScript string literal: quoted, its backslashes and
/// quotes escaped.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn applescript_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// aMule's GUI command for a user event (`GUIEnabled`, `GUICommand`):
/// `command` with the event's values (names without `%`) put in, as
/// `ExternalCommand::Build` puts them, started without a shell and reaped
/// on a thread; why not, when it may not or cannot run.
pub fn run_event_command(
    event: ed2k_formats::user_events::Event,
    command: &str,
    values: &[(&str, String)],
) -> Result<(), String> {
    let keyed: Vec<(String, &str)> = values
        .iter()
        .map(|(k, v)| (format!("%{k}"), v.as_str()))
        .collect();
    let pairs: Vec<(&str, &str)> = keyed.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let args = ed2k_formats::user_events::build(command, &pairs).map_err(|r| {
        format!(
            "Command '{command}' was not run on '{}' event: {}",
            event.name(),
            r.describe()
        )
    })?;
    let mut child = std::process::Command::new(&args[0])
        .args(&args[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| {
            format!(
                "Failed to execute command '{command}' on '{}' event.",
                event.name()
            )
        })?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// What the desktop opens `what` with, started and not waited for.
fn launch(what: &std::ffi::OsStr) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        // The empty title keeps a quoted path from being taken as one.
        c.args(["/C", "start", ""]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut cmd = std::process::Command::new("xdg-open");
    cmd.arg(what).spawn().map(drop)
}

/// The page a file-statistics site shows for a file: its URL with the
/// hash after it (`GetStatsServerURL() + hash`).
pub fn stats_url(base: &str, hash_hex: &str) -> String {
    format!("{}{hash_hex}", base.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name with quotes stays one AppleScript string.
    #[test]
    fn an_applescript_string_is_escaped() {
        assert_eq!(applescript_string(r#"a "b" \c"#), r#""a \"b\" \\c""#);
    }

    /// Only a completed download is found where it was moved.
    #[test]
    fn a_completed_download_is_in_its_folder() {
        assert_eq!(
            completed_file(true, "/in", "a.iso"),
            Some(Path::new("/in").join("a.iso"))
        );
        assert_eq!(completed_file(false, "/tmp", "a.iso"), None);
        assert_eq!(completed_file(true, "", "a.iso"), None);
    }

    #[test]
    fn only_web_pages_are_opened_as_urls() {
        assert!(open_url("file:///etc/passwd").is_err());
        assert!(open_url("javascript:x").is_err());
        assert_eq!(
            stats_url("https://ed2k.shortypower.org/?hash=", "AB"),
            "https://ed2k.shortypower.org/?hash=AB"
        );
    }

    /// The Windows toast takes its texts from the environment, escaped,
    /// so a file name can never be read as script or markup.
    #[test]
    fn the_windows_toast_reads_its_texts_as_data() {
        let s = WINDOWS_TOAST_SCRIPT;
        assert!(s.contains("Escape($env:REMULE_NOTIFY_TITLE)"));
        assert!(s.contains("Escape($env:REMULE_NOTIFY_BODY)"));
        assert!(s.contains("<text>$t</text><text>$b</text>"));
        assert!(s.contains(r"WindowsPowerShell\v1.0\powershell.exe"), "{s}");
        assert_eq!(s.matches('"').count() % 2, 0, "balanced quotes");
    }

    #[test]
    fn the_custom_browser_gets_the_url() {
        assert_eq!(
            browser_command("firefox --new-tab", "https://a.org/x|y").unwrap(),
            ["firefox", "--new-tab", "https://a.org/x%7Cy"]
        );
        assert_eq!(
            browser_command("'my browser' --url=%s --private", "https://a.org").unwrap(),
            ["my browser", "--url=https://a.org", "--private"]
        );
        assert_eq!(browser_command("", "https://a.org"), None);
        assert!(open_url_in("firefox", "file:///etc/passwd").is_err());
    }

    #[test]
    fn the_player_is_given_the_file_as_amule_gives_it() {
        let p = Path::new("/tmp/My Files/001.part");
        assert_eq!(
            player_command("vlc --play-and-exit", p).unwrap(),
            ["vlc", "--play-and-exit", "/tmp/My Files/001.part"]
        );
        assert_eq!(
            player_command("'my player' --title=%PARTNAME %PARTFILE", p).unwrap(),
            ["my player", "--title=001.part", "/tmp/My Files/001.part"]
        );
        assert_eq!(
            player_command("mpv $file", p).unwrap(),
            ["mpv", "/tmp/My Files/001.part"]
        );
        assert_eq!(player_command("  ", p), None);
        assert_eq!(
            player_command("%PARTFILE", p),
            None,
            "never the file as the program"
        );
        assert_eq!(player_command("$file --x", p), None);
        // A .part with no player set: said why.
        let tmp =
            std::env::temp_dir().join(format!("remule-gui-player-{}.part", std::process::id()));
        std::fs::write(&tmp, b"x").unwrap();
        assert!(open_with_player("", &tmp)
            .unwrap_err()
            .contains("needs a video player"));
        std::fs::remove_file(&tmp).unwrap();
    }

    #[test]
    fn previews_as_amule_allows_them() {
        let big = 10 * PREVIEW_MIN;
        assert!(preview_available("a.mkv", big, Some(&[(PREVIEW_MIN, big - 1)])).is_ok());
        assert!(preview_available("a.mp3", big, Some(&[])).is_ok());
        assert!(preview_available("a.mkv", big, Some(&[(1000, 2000)])).is_err());
        assert!(preview_available("a.iso", big, Some(&[])).is_err());
        assert!(preview_available("a.mkv", 1000, Some(&[])).is_err());
        assert!(preview_available("a.mkv", big, None).is_err());
    }

    #[test]
    fn here_is_loopback_only() {
        for h in ["localhost", "127.0.0.1", "::1", "[::1]", " LocalHost "] {
            assert!(daemon_is_here(h), "{h}");
        }
        for h in ["nas.local", "192.168.1.5", ""] {
            assert!(!daemon_is_here(h), "{h}");
        }
    }

    #[test]
    fn a_part_file_is_named_as_told_or_by_its_number() {
        assert_eq!(part_file("/t", "", 7), Some(PathBuf::from("/t/007.part")));
        assert_eq!(
            part_file("/t", "012.part", 7),
            Some(PathBuf::from("/t/012.part"))
        );
        assert_eq!(part_file("", "", 7), None);
    }

    #[test]
    fn remote_folders_are_mapped_as_amule_maps_them() {
        let maps = vec![
            PathMapping {
                remote: "/mnt/data/".into(),
                local: "/home/me/data".into(),
            },
            PathMapping {
                remote: "C:\\Downloads".into(),
                local: "/srv/dl/".into(),
            },
        ];
        if !cfg!(windows) {
            assert_eq!(
                apply_mapping(&maps, "/mnt/data/incoming/a.avi").as_deref(),
                Some("/home/me/data/incoming/a.avi")
            );
        }
        assert_eq!(
            apply_mapping(&maps, "/mnt/data-old/f"),
            None,
            "a whole folder only"
        );
        if !cfg!(windows) {
            assert_eq!(
                apply_mapping(&maps, "/mnt/data").as_deref(),
                Some("/home/me/data")
            );
        }
        if !cfg!(windows) {
            assert_eq!(
                apply_mapping(&maps, "C:\\Downloads\\x.iso").as_deref(),
                Some("/srv/dl\\x.iso")
            );
        }
        // Without a mapping: the folder itself only with a daemon here.
        assert_eq!(local_dir(true, &[], "/a").as_deref(), Some("/a"));
        assert_eq!(local_dir(false, &[], "/a"), None);
        assert_eq!(local_dir(false, &maps, "").as_deref(), None);
        assert_eq!(trim_remote_prefix("/x//"), "/x");
        let kept = kept_mappings(vec![
            PathMapping {
                remote: " /srv/in/ ".into(),
                local: "/mnt/in/".into(),
            },
            PathMapping {
                remote: "/only/remote".into(),
                local: " ".into(),
            },
        ]);
        assert_eq!(
            kept,
            [PathMapping {
                remote: "/srv/in".into(),
                local: "/mnt/in".into(),
            }]
        );
    }
}
