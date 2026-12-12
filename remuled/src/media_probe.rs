// SPDX-License-Identifier: GPL-2.0-or-later
//! Media metadata from aMule's own helper (`MediaProbe.cpp`,
//! `src/mediaprobe`): `amule-media-probe` reads one file on its standard
//! input, inside its own OS restrictions, and answers on its standard
//! output with `AMMP 1`, seven fixed fields (`format.duration=`,
//! `format.bit_rate=`, the codec type and name, the artist, album and
//! title tags) and `END`.
//!
//! The helper is looked for as aMule looks for it, never on `PATH`: next
//! to this program (bundles, a build tree), then in `../libexec/amule`
//! from its folder (an install); remuled, installed apart from aMule, also
//! looks in the system's `libexec/amule` folders. One run per file, killed
//! after 30 s (`kTimeoutMs`) or when the reply passes 64 KiB.
//!
//! What a run tells: metadata (`Extracted`); a verdict on the file, which
//! is kept so that it is not probed again (`NoUsableMetadata`, exit 10;
//! `UnreadableFile`, exit 11 or a crash after the header); or nothing
//! about the file (the helper missing or broken, a timeout, the file gone),
//! which is never held against it. An exit of 13 (the helper could not
//! set up its restrictions) leaves the helper unused until restart.
//!
//! Without the helper, remule reads the files itself
//! ([`crate::media_parse`]): extraction is always available.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ed2k_types::tags::Media;

/// `probe::sandbox::kTimeoutMs`
pub const TIMEOUT: Duration = Duration::from_secs(30);
/// The most of a reply read.
pub const REPLY_CAP: usize = 64 * 1024;
/// `kMaxTagChars`: a tag value's characters kept.
pub const MAX_TAG_CHARS: usize = 256;
/// `probe::sandbox::kSetupFailed`
pub const SETUP_FAILED: i32 = 13;

#[cfg(windows)]
const HELPER: &str = "amule-media-probe.exe";
#[cfg(not(windows))]
const HELPER: &str = "amule-media-probe";

/// `ProbeOutcome`: why a probe gave metadata or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Extracted(Media),
    /// The helper found nothing usable (exit 10).
    NoUsableMetadata,
    /// The helper rejected the file (exit 11), or died parsing it.
    UnreadableFile,
    /// No helper, a bad reply or another exit: nothing about the file.
    Unavailable(String),
    /// Timed out.
    Cancelled,
    /// The file was gone.
    Vanished,
    /// The helper could not confine itself (exit 13): extraction is off
    /// until restart.
    SetupFailed(String),
}

impl Outcome {
    /// `IsFileVerdict`: an outcome that may be recorded against the file.
    pub fn is_file_verdict(&self) -> bool {
        matches!(self, Outcome::NoUsableMetadata | Outcome::UnreadableFile)
    }
}

/// `HelperCandidates`: where the helper may be, in order.
pub fn candidates(self_exe: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = self_exe.parent() {
        out.push(dir.join(HELPER));
        if let Some(prefix) = dir.parent() {
            out.push(prefix.join("libexec").join("amule").join(HELPER));
        }
    }
    #[cfg(unix)]
    for d in ["/usr/local/libexec/amule", "/usr/libexec/amule"] {
        let p = Path::new(d).join(HELPER);
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// `AutoDetectPath`: the first candidate that is there.
pub fn detect(self_exe: &Path) -> Option<PathBuf> {
    candidates(self_exe).into_iter().find(|p| p.is_file())
}

/// `ParseNumber`: 1 to 13 ASCII digits.
fn number(v: &str) -> Option<u64> {
    if v.is_empty() || v.len() > 13 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// `Unquote`: a quoted string with only `\n`, `\r`, `\\` and `\"` escapes,
/// no raw quote or control character but tab.
fn unquote(raw: &str) -> Option<String> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => out.push(match chars.next()? {
                'n' => '\n',
                'r' => '\r',
                '\\' => '\\',
                '"' => '"',
                _ => return None,
            }),
            c if (c < ' ' && c != '\t') || c == '\u{7F}' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

/// `SanitiseTagValue`: at most [`MAX_TAG_CHARS`] characters, control
/// characters (C0 but tab, DEL, C1) left out, trimmed.
pub(crate) fn sanitise(v: &str) -> String {
    let kept: String = v
        .chars()
        .filter(|&c| {
            c == '\t' || (c > '\u{1F}' && c != '\u{7F}' && !('\u{80}'..='\u{9F}').contains(&c))
        })
        .take(MAX_TAG_CHARS)
        .collect();
    kept.trim().to_owned()
}

/// `ParseHelperOutput`: the reply's nine lines; `None` for any protocol
/// error, and for a reply with neither a duration nor a codec (it would
/// clear the file's tags).
pub fn parse_reply(reply: &str) -> Option<Media> {
    let lines: Vec<&str> = reply.lines().collect();
    if lines.len() != 9 || lines[0] != "AMMP 1" || lines[8] != "END" {
        return None;
    }
    const KEYS: [&str; 7] = [
        "format.duration=",
        "format.bit_rate=",
        "streams.stream.0.codec_type=",
        "streams.stream.0.codec_name=",
        "format.tags.artist=",
        "format.tags.album=",
        "format.tags.title=",
    ];
    let mut v = [""; 7];
    for (i, key) in KEYS.iter().enumerate() {
        v[i] = lines[i + 1].strip_prefix(key)?;
    }
    let seconds = number(v[0]).filter(|&s| s <= u64::from(u32::MAX))?;
    let bits = number(v[1]).filter(|&b| b % 1000 == 0 && b / 1000 <= u64::from(u32::MAX))?;
    if unquote(v[2])? != "audio" {
        return None;
    }
    let codec = unquote(v[3])?;
    if codec.chars().count() > 32
        || !codec
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let artist = unquote(v[4])?;
    let album = unquote(v[5])?;
    let title = unquote(v[6])?;
    if seconds == 0 && codec.is_empty() {
        return None;
    }
    Some(Media {
        length: seconds as u32,
        bitrate: (bits / 1000) as u32,
        codec,
        artist: sanitise(&artist),
        album: sanitise(&album),
        title: sanitise(&title),
    })
}

/// `Probe`: run `helper` on `file`, at most `timeout`.
pub fn probe(helper: &Path, file: &Path, timeout: Duration) -> Outcome {
    let input = match std::fs::File::open(file) {
        Ok(f) if f.metadata().is_ok_and(|m| m.is_file()) => f,
        Ok(_) => return Outcome::Unavailable("cannot open a regular input file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Outcome::Vanished,
        Err(e) => return Outcome::Unavailable(format!("cannot open the input file ({e})")),
    };
    let mut cmd = Command::new(helper);
    cmd.stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear();
    // What a bundled or AppImage helper needs to load its own libraries,
    // as aMule passes it on; nothing else.
    for name in [
        "LD_LIBRARY_PATH",
        "DYLD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "APPDIR",
        "APPIMAGE",
    ] {
        if let Some(v) = std::env::var_os(name) {
            cmd.env(name, v);
        }
    }
    // Its own process group, killed whole (`POSIX_SPAWN_SETPGROUP`).
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Outcome::Unavailable(format!("cannot start the helper ({e})")),
    };
    // Read off the pipe meanwhile, so that a full pipe never stalls it.
    let mut stdout = child.stdout.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout)
            .take(REPLY_CAP as u64 + 1)
            .read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() >= timeout => {
                #[cfg(unix)]
                // SAFETY: a plain kill(2) of the group we made.
                unsafe {
                    libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break None,
        }
    };
    // Killed: what it said does not matter, and the reader is not waited
    // for (it ends with the pipe).
    let Some(status) = status else {
        return Outcome::Cancelled;
    };
    let reply = reader.join().unwrap_or_default();
    if reply.len() > REPLY_CAP {
        return Outcome::Unavailable("metadata or diagnostics exceeded output limit".into());
    }
    let text = String::from_utf8_lossy(&reply);
    match status.code() {
        Some(0) => match parse_reply(&text) {
            Some(m) => Outcome::Extracted(m),
            None => Outcome::Unavailable(
                "invalid or incomplete metadata reply; discarding all fields".into(),
            ),
        },
        Some(10) => Outcome::NoUsableMetadata,
        Some(11) => Outcome::UnreadableFile,
        Some(SETUP_FAILED) => Outcome::SetupFailed("the helper could not restrict itself".into()),
        Some(c) => Outcome::Unavailable(format!("helper exited with status {c}")),
        // Killed by a signal: the file's doing once the header is out.
        None if text.starts_with("AMMP 1\n") => Outcome::UnreadableFile,
        None => Outcome::Unavailable("helper terminated by a signal".into()),
    }
}

/// `IsMediaProbeCandidate`: an audio or video file, by its name.
pub fn is_candidate(name: &str) -> bool {
    use ed2k_types::tags::FileType;
    matches!(
        FileType::of_name(name),
        Some(FileType::Audio) | Some(FileType::Video)
    )
}

/// How often the shared files are walked for files to probe.
pub const WALK_EVERY: Duration = Duration::from_secs(10);

/// The media worker's state the daemon reads and sets.
#[derive(Debug, Default)]
pub struct MediaState {
    /// `/MediaMetadata/Enabled`.
    pub enabled: std::sync::atomic::AtomicBool,
    /// `IsMediaMetadataAvailable`: a helper found, and not turned off by a
    /// failed setup.
    pub available: std::sync::atomic::AtomicBool,
}

/// `MaybeScheduleMediaProbe`'s gate for a walk (`MediaProbeMode::Normal`):
/// an audio or video file without metadata (or whose failure was the old
/// ffprobe's, retried once), and not found unusable before.
pub fn wants_probe(f: &ed2k_formats::known_met::KnownFile) -> bool {
    let failed = f.media_probe_failed();
    is_candidate(&f.name) && (!f.media().is_known() || failed == 1) && failed != 2
}

/// A request for the worker: probe these files again, gate or not
/// (`MediaProbeMode::Refresh`).
pub type Refresh = Vec<(ed2k_types::Md4Hash, PathBuf)>;

/// `CMediaProbeThread`: one thread that probes the shared files, one at a
/// time, off the client's loop: every [`WALK_EVERY`] those the gate wants
/// (each tried once a run; a missing helper or a timeout is tried again
/// at the next start, as aMule retries them at the next reload), and at
/// once those a refresh names. A result is written into the file's record
/// (`known.met`); a verdict on the file marks it unusable.
pub fn start(
    shares: std::sync::Arc<std::sync::Mutex<remule_core::shared::SharedFiles>>,
    state: std::sync::Arc<MediaState>,
    helper: Option<PathBuf>,
) -> std::sync::mpsc::Sender<Refresh> {
    use std::sync::atomic::Ordering;
    let (tx, rx) = std::sync::mpsc::channel::<Refresh>();
    // Always available: remule reads files itself
    // ([`crate::media_parse`]) where aMule's helper is not installed.
    state.available.store(true, Ordering::SeqCst);
    match &helper {
        Some(h) => tracing::info!("Media metadata: using aMule's helper {}", h.display()),
        None => tracing::debug!("Media metadata: no amule-media-probe; read by remule itself"),
    }
    std::thread::Builder::new()
        .name("media-probe".into())
        .spawn(move || {
            let mut helper = helper;
            let mut tried = std::collections::HashSet::new();
            loop {
                let jobs: Refresh = match rx.recv_timeout(WALK_EVERY) {
                    Ok(jobs) => jobs,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if !state.enabled.load(Ordering::SeqCst) {
                            continue;
                        }
                        let s = shares.lock().unwrap_or_else(|e| e.into_inner());
                        s.files()
                            .into_iter()
                            .filter(|(f, _)| !tried.contains(&f.hash) && wants_probe(f))
                            .map(|(f, p)| (f.hash, p.to_path_buf()))
                            .collect()
                    }
                    Err(_) => return,
                };
                let (mut probed, mut failed) = (0u32, 0u32);
                for (hash, path) in jobs {
                    if !state.enabled.load(Ordering::SeqCst)
                        || !state.available.load(Ordering::SeqCst)
                    {
                        break;
                    }
                    tried.insert(hash);
                    let outcome = match &helper {
                        Some(h) => probe(h, &path, TIMEOUT),
                        None => crate::media_parse::probe(&path),
                    };
                    if outcome == Outcome::Vanished {
                        continue;
                    }
                    probed += 1;
                    let mut s = shares.lock().unwrap_or_else(|e| e.into_inner());
                    match &outcome {
                        Outcome::Extracted(m) => {
                            if let Some(f) = s.get_mut(&hash) {
                                f.set_media(m);
                            }
                        }
                        o => {
                            failed += 1;
                            if o.is_file_verdict() {
                                if let Some(f) = s.get_mut(&hash) {
                                    f.mark_media_probe_failed();
                                }
                            }
                            match o {
                                // The helper cannot confine itself: remule
                                // reads the files itself from now on.
                                Outcome::SetupFailed(why) => {
                                    helper = None;
                                    tried.remove(&hash);
                                    tracing::info!("Media metadata: aMule's helper is not used until restart ({why}); remule reads the files itself");
                                }
                                Outcome::Unavailable(why) => tracing::info!(
                                    "Media metadata: no result for {}: {why}",
                                    path.display()
                                ),
                                _ => {}
                            }
                        }
                    }
                }
                if probed > 0 {
                    let mut s = shares.lock().unwrap_or_else(|e| e.into_inner());
                    if s.is_dirty() {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_secs() as u32);
                        if let Err(e) = s.save(now) {
                            tracing::warn!("known.met: {e}");
                        }
                    }
                    drop(s);
                    if failed > 0 {
                        tracing::info!("Finished extracting media metadata from {probed} shared files ({failed} failed)");
                    } else {
                        tracing::info!("Finished extracting media metadata from {probed} shared files");
                    }
                }
            }
        })
        .expect("the media probe thread starts");
    tx
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "AMMP 1\nformat.duration=241\nformat.bit_rate=128000\n\
        streams.stream.0.codec_type=\"audio\"\nstreams.stream.0.codec_name=\"mp3\"\n\
        format.tags.artist=\"Some\tBody\"\nformat.tags.album=\"\"\n\
        format.tags.title=\"  A \\\"song\\\"  \"\nEND\n";

    /// `ParseHelperOutput`'s rules: the nine lines in order, numbers of
    /// digits only, a bitrate in whole kbit/s, an audio type, a codec of
    /// lower-case letters, digits and underscores; tags unquoted and
    /// cleaned; neither duration nor codec is no result.
    #[test]
    fn helper_replies_are_read_as_amule_reads_them() {
        let m = parse_reply(GOOD).unwrap();
        assert_eq!((m.length, m.bitrate, m.codec.as_str()), (241, 128, "mp3"));
        assert_eq!(m.artist, "Some\tBody");
        assert_eq!(m.album, "");
        assert_eq!(m.title, "A \"song\"");
        for bad in [
            GOOD.replace("AMMP 1", "AMMP 2"),
            GOOD.replace("END", "DONE"),
            GOOD.replace("=241", "=-1"),
            GOOD.replace("128000", "128500"),
            GOOD.replace("\"audio\"", "\"video\""),
            GOOD.replace("\"mp3\"", "\"MP3\""),
            GOOD.replace("\"mp3\"", "mp3"),
            GOOD.replace("\\\"song", "\"song"),
            GOOD.replace("=241", "=0").replace("\"mp3\"", "\"\""),
            GOOD.replace("format.tags.album=\"\"\n", ""),
        ] {
            assert!(parse_reply(&bad).is_none(), "{bad}");
        }
        // A codec alone, or a length alone, is a result.
        assert!(parse_reply(&GOOD.replace("=241", "=0")).is_some());
        let long = format!("\"{}\"", "x".repeat(300));
        let m = parse_reply(&GOOD.replace("\"Some\tBody\"", &long)).unwrap();
        assert_eq!(m.artist.chars().count(), MAX_TAG_CHARS);
    }

    #[test]
    fn candidates_are_audio_and_video() {
        assert!(is_candidate("a.mp3") && is_candidate("b.MKV"));
        assert!(!is_candidate("c.iso") && !is_candidate("d.txt") && !is_candidate("e"));
    }

    #[test]
    fn the_helper_is_looked_for_beside_us_then_in_libexec() {
        let c = candidates(Path::new("/opt/remule/bin/remuled"));
        assert_eq!(c[0], Path::new("/opt/remule/bin").join(HELPER));
        assert_eq!(c[1], Path::new("/opt/remule/libexec/amule").join(HELPER));
    }

    /// A scripted helper: its exit tells the outcome; the file comes on
    /// its standard input.
    #[cfg(unix)]
    #[test]
    fn a_helper_run_tells_what_it_found() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("remule-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("song.mp3");
        std::fs::write(&file, b"ID3 fake").unwrap();
        let helper = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        // (No escaped quotes inside the shell's own quoting.)
        let reply = GOOD
            .replace("\"  A \\\"song\\\"  \"", "\"A song\"")
            .replace('\n', "\\n")
            .replace('"', "\\\"");
        // It reads the file from its input before answering.
        let ok = helper(
            "ok",
            &format!(
                "IFS= read -r head\ncase \"$head\" in ID3*) ;; *) exit 12;; esac\nprintf \"{reply}\""
            ),
        );
        let got = probe(&ok, &file, TIMEOUT);
        let Outcome::Extracted(m) = got else {
            panic!("{got:?} from {}", std::fs::read_to_string(&ok).unwrap())
        };
        assert_eq!(m.length, 241);
        assert_eq!(
            probe(&helper("none", "exit 10"), &file, TIMEOUT),
            Outcome::NoUsableMetadata
        );
        assert_eq!(
            probe(&helper("bad", "exit 11"), &file, TIMEOUT),
            Outcome::UnreadableFile
        );
        assert!(matches!(
            probe(&helper("setup", "exit 13"), &file, TIMEOUT),
            Outcome::SetupFailed(_)
        ));
        assert!(matches!(
            probe(&helper("junk", "echo nonsense"), &file, TIMEOUT),
            Outcome::Unavailable(_)
        ));
        assert_eq!(
            probe(
                &helper("slow", "sleep 5"),
                &file,
                Duration::from_millis(200)
            ),
            Outcome::Cancelled
        );
        assert_eq!(
            probe(&ok, &dir.join("gone.mp3"), TIMEOUT),
            Outcome::Vanished
        );
        assert!(Outcome::NoUsableMetadata.is_file_verdict());
        assert!(!Outcome::Cancelled.is_file_verdict());

        // The worker: a refresh probes the shared file, its record gets the
        // metadata, and known.met is written; a file the helper finds
        // nothing in is marked, and the walk's gate then passes it over.
        use remule_core::shared::SharedFiles;
        use std::sync::{Arc, Mutex};
        let config = dir.join("config");
        std::fs::create_dir_all(&config).unwrap();
        let mut s = SharedFiles::load(&config).unwrap();
        let h = SharedFiles::hash(&file).unwrap();
        s.add_hashed(&file, &h, 1, 1);
        let shares = Arc::new(Mutex::new(s));
        let state = Arc::new(MediaState::default());
        state
            .enabled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let tx = start(shares.clone(), state.clone(), Some(ok.clone()));
        assert!(state.available.load(std::sync::atomic::Ordering::SeqCst));
        tx.send(vec![(h.ed2k, file.clone())]).unwrap();
        let mut got = None;
        for _ in 0..100 {
            let s = shares.lock().unwrap();
            let m = s.get(&h.ed2k).unwrap().0.media();
            if m.is_known() {
                got = Some(m);
                break;
            }
            drop(s);
            std::thread::sleep(Duration::from_millis(50));
        }
        let m = got.expect("the metadata landed");
        assert_eq!((m.length, m.codec.as_str()), (241, "mp3"));
        let s = shares.lock().unwrap();
        assert!(!wants_probe(s.get(&h.ed2k).unwrap().0), "probed already");
        drop(s);
        let mut known = None;
        for _ in 0..100 {
            use ed2k_formats::known_met::{KnownFile, KnownMet};
            let saved = std::fs::read(config.join("known.met"))
                .ok()
                .and_then(|b| KnownMet::read(&b).ok());
            if saved.is_some_and(|k| {
                k.records.iter().any(|r| {
                    KnownFile::from_record(r)
                        .is_ok_and(|f| f.hash == h.ed2k && f.media().is_known())
                })
            }) {
                known = Some(());
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(known.is_some(), "known.met has it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No helper installed: the worker reads the file itself
    /// ([`crate::media_parse`]) and the record gets its metadata.
    #[test]
    fn without_a_helper_remule_reads_the_file_itself() {
        use remule_core::shared::SharedFiles;
        use std::sync::{Arc, Mutex};
        let dir = std::env::temp_dir().join(format!("remule-builtin-probe-{}", std::process::id()));
        let config = dir.join("config");
        std::fs::create_dir_all(&config).unwrap();
        // One second of 8-bit mono PCM at 8 kHz.
        let mut fmt = Vec::new();
        for v in [1u16, 1] {
            fmt.extend(v.to_le_bytes());
        }
        fmt.extend(8000u32.to_le_bytes());
        fmt.extend(8000u32.to_le_bytes());
        fmt.extend(1u16.to_le_bytes());
        fmt.extend(8u16.to_le_bytes());
        let mut body = b"WAVEfmt ".to_vec();
        body.extend((fmt.len() as u32).to_le_bytes());
        body.extend(&fmt);
        body.extend(b"data");
        body.extend(8000u32.to_le_bytes());
        body.extend(vec![0x80u8; 8000]);
        let mut wav = b"RIFF".to_vec();
        wav.extend((body.len() as u32).to_le_bytes());
        wav.extend(body);
        let file = dir.join("beep.wav");
        std::fs::write(&file, wav).unwrap();
        let mut s = SharedFiles::load(&config).unwrap();
        let h = SharedFiles::hash(&file).unwrap();
        s.add_hashed(&file, &h, 1, 1);
        let shares = Arc::new(Mutex::new(s));
        let state = Arc::new(MediaState::default());
        state
            .enabled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let tx = start(shares.clone(), state.clone(), None);
        assert!(state.available.load(std::sync::atomic::Ordering::SeqCst));
        tx.send(vec![(h.ed2k, file.clone())]).unwrap();
        let mut got = None;
        for _ in 0..100 {
            let m = shares.lock().unwrap().get(&h.ed2k).unwrap().0.media();
            if m.is_known() {
                got = Some(m);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let m = got.expect("the metadata landed");
        assert_eq!((m.length, m.codec.as_str()), (1, "pcm_u8"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
