// SPDX-License-Identifier: GPL-2.0-or-later
//! The upload reads on a pool of workers, one read per volume at a time
//! (aMule-org #2067, `CUploadDiskIOThread`'s coordinator and
//! `UploadStorageMap`).
//!
//! The uploader reading every block itself let one slow or stalled volume
//! hold up the uploads from all the others. Each read is now handed to one
//! of [`WORKERS`] threads, with at most one read in flight per storage
//! volume; a volume that comes free goes to the client served least
//! lately, so the peers of a slow volume take turns. A read's result comes
//! back on a channel, for the uploader to send ([`Done`]).
//!
//! Volumes are told apart from the mount table, without touching the
//! shared paths: `/proc/self/mountinfo` on Linux (the longest mount point
//! a path is under; its device, so bind mounts are one volume), the drive
//! or the UNC `\\server\share` on Windows. Elsewhere every path is one
//! volume, which reads one block at a time as before. The table is read
//! again every [`REFRESH`].

use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ed2k_types::Md4Hash;
use tokio::sync::mpsc;

use crate::download_queue::ConnId;

/// The reader threads.
pub const WORKERS: usize = 4;

/// How often the mount table is read again.
pub const REFRESH: Duration = Duration::from_secs(5);

/// One block to read for an upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub conn: ConnId,
    /// Whose upload: the turns go by it.
    pub client: Md4Hash,
    pub file: Md4Hash,
    pub path: PathBuf,
    pub range: Range<u64>,
}

/// A block read, or why not.
#[derive(Debug)]
pub struct Done {
    pub job: Job,
    pub data: std::io::Result<Vec<u8>>,
}

/// Which volume a path is on (`UploadStorageMap`).
#[derive(Debug, Clone, Default)]
pub struct Volumes {
    /// Mount points, longest first, and their volume.
    mounts: Vec<(PathBuf, String)>,
}

impl Volumes {
    /// The mount table as the OS tells it.
    pub fn read() -> Volumes {
        #[cfg(target_os = "linux")]
        if let Ok(t) = std::fs::read_to_string("/proc/self/mountinfo") {
            return Volumes::of_mountinfo(&t);
        }
        Volumes::default()
    }

    /// From `/proc/self/mountinfo`: each line's mount point (field 5,
    /// with `\040`-style escapes) and device (field 3).
    pub fn of_mountinfo(text: &str) -> Volumes {
        let mut mounts: Vec<(PathBuf, String)> = text
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split(' ').collect();
                Some((PathBuf::from(unescape(f.get(4)?)), f.get(2)?.to_string()))
            })
            .collect();
        // Longest first; a later mount over the same point hides the earlier.
        mounts.reverse();
        mounts.sort_by_key(|(p, _)| std::cmp::Reverse(p.as_os_str().len()));
        Volumes { mounts }
    }

    /// The volume `path` is on.
    pub fn of(&self, path: &Path) -> String {
        if let Some(v) = windows_volume(path) {
            return v;
        }
        self.mounts
            .iter()
            .find(|(m, _)| path.starts_with(m))
            .map_or_else(String::new, |(_, v)| v.clone())
    }
}

/// `\040` and the like, as mountinfo escapes spaces.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A Windows path's volume: its drive (`C:`), or `\\server\share`, in one
/// spelling whatever the case or a `\\?\` prefix. `None` for others.
pub fn windows_volume(path: &Path) -> Option<String> {
    let s = path.to_string_lossy().replace('/', "\\");
    let s = s
        .strip_prefix(r"\\?\UNC\")
        .map(|r| format!(r"\\{r}"))
        .or_else(|| s.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or(s);
    let b = s.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        return Some(format!("{}:", (b[0] as char).to_ascii_uppercase()));
    }
    let rest = s.strip_prefix(r"\\")?;
    let mut parts = rest.split('\\').filter(|p| !p.is_empty());
    let (server, share) = (parts.next()?, parts.next()?);
    Some(format!(r"\\{}\{}", server, share).to_lowercase())
}

#[derive(Debug, Default)]
struct State {
    /// Waiting reads, by volume.
    queued: HashMap<String, VecDeque<Job>>,
    /// Volumes with a read in flight.
    busy: std::collections::HashSet<String>,
    /// When each client was last served.
    served: HashMap<Md4Hash, u64>,
    turn: u64,
    in_flight: usize,
    stop: bool,
}

impl State {
    /// A read to start: on a free volume, the first of the client served
    /// least lately.
    fn next(&mut self) -> Option<(String, Job)> {
        let mut best: Option<(u64, String, usize)> = None;
        for (v, q) in &self.queued {
            if self.busy.contains(v) {
                continue;
            }
            // The first job of each client on this volume.
            let mut seen = std::collections::HashSet::new();
            for (i, j) in q.iter().enumerate() {
                if !seen.insert(j.client) {
                    continue;
                }
                let t = self.served.get(&j.client).copied().unwrap_or(0);
                if best.as_ref().is_none_or(|(bt, bv, _)| (t, v) < (*bt, bv)) {
                    best = Some((t, v.clone(), i));
                }
            }
        }
        let (_, v, i) = best?;
        let q = self.queued.get_mut(&v)?;
        let job = q.remove(i)?;
        if q.is_empty() {
            self.queued.remove(&v);
        }
        self.busy.insert(v.clone());
        self.turn += 1;
        self.served.insert(job.client, self.turn);
        self.in_flight += 1;
        Some((v, job))
    }
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
    volumes: Mutex<(Volumes, Instant)>,
}

/// The reader threads, and where their reads go.
pub struct ReadPool {
    shared: Arc<Shared>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for ReadPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReadPool")
    }
}

impl ReadPool {
    /// Start the workers; what they read comes on the receiver.
    pub fn start() -> (ReadPool, mpsc::UnboundedReceiver<Done>) {
        Self::start_with(WORKERS, Volumes::read(), read_range)
    }

    /// With `n` workers, a mount table, and a reader (tests).
    pub fn start_with(
        n: usize,
        volumes: Volumes,
        read: fn(&Path, Range<u64>) -> std::io::Result<Vec<u8>>,
    ) -> (ReadPool, mpsc::UnboundedReceiver<Done>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            volumes: Mutex::new((volumes, Instant::now())),
        });
        let workers = (0..n.max(1))
            .map(|_| {
                let (shared, tx) = (shared.clone(), tx.clone());
                std::thread::spawn(move || worker(&shared, &tx, read))
            })
            .collect();
        (ReadPool { shared, workers }, rx)
    }

    /// Queue a read.
    pub fn submit(&self, job: Job) {
        let volume = {
            let mut v = self
                .shared
                .volumes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if v.1.elapsed() >= REFRESH && !v.0.mounts.is_empty() {
                *v = (Volumes::read(), Instant::now());
            }
            v.0.of(&job.path)
        };
        let mut s = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        s.queued.entry(volume).or_default().push_back(job);
        drop(s);
        self.shared.wake.notify_one();
    }

    /// Drop the reads not started for `conn` (its slot ended).
    pub fn cancel(&self, conn: ConnId) {
        let mut s = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        s.queued.retain(|_, q| {
            q.retain(|j| j.conn != conn);
            !q.is_empty()
        });
    }

    /// Reads queued or in flight.
    pub fn pending(&self) -> usize {
        let s = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        s.in_flight + s.queued.values().map(VecDeque::len).sum::<usize>()
    }
}

impl Drop for ReadPool {
    /// Waits for the reads in flight; those not started are dropped.
    fn drop(&mut self) {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop = true;
        self.shared.wake.notify_all();
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

fn worker(
    shared: &Shared,
    tx: &mpsc::UnboundedSender<Done>,
    read: fn(&Path, Range<u64>) -> std::io::Result<Vec<u8>>,
) {
    loop {
        let (volume, job) = {
            let mut s = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if s.stop {
                    return;
                }
                if let Some(n) = s.next() {
                    break n;
                }
                s = shared.wake.wait(s).unwrap_or_else(|e| e.into_inner());
            }
        };
        let data = read(&job.path, job.range.clone());
        let _ = tx.send(Done { job, data });
        let mut s = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        s.busy.remove(&volume);
        s.in_flight -= 1;
        drop(s);
        // The volume is free: another worker may take its next read.
        shared.wake.notify_all();
    }
}

/// Read `range` of the file at `path`.
pub fn read_range(path: &Path, range: Range<u64>) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(range.start))?;
    let mut buf = vec![0u8; (range.end - range.start) as usize];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volumes_come_from_the_mount_table() {
        let t = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 30 22 8:17 / /srv/my\\040disk rw - ext4 /dev/sdb1 rw\n\
                 31 22 0:50 / /srv/net rw - nfs host:/x rw\n";
        let v = Volumes::of_mountinfo(t);
        assert_eq!(v.of(Path::new("/home/u/a.iso")), "8:1");
        assert_eq!(v.of(Path::new("/srv/my disk/a.iso")), "8:17");
        assert_eq!(v.of(Path::new("/srv/net/b")), "0:50");
        assert_eq!(v.of(Path::new("/srv/network/b")), "8:1");
    }

    #[test]
    fn windows_volumes_are_one_spelling() {
        let w = |s: &str| windows_volume(Path::new(s));
        assert_eq!(w(r"c:\Users\a.iso").as_deref(), Some("C:"));
        assert_eq!(w(r"\\?\C:\a.iso").as_deref(), Some("C:"));
        assert_eq!(
            w(r"\\NAS\Share\films\a.mkv").as_deref(),
            Some(r"\\nas\share")
        );
        assert_eq!(
            w(r"\\?\UNC\nas\share\a.mkv").as_deref(),
            Some(r"\\nas\share")
        );
        assert_eq!(w("/home/u/a"), None);
    }

    fn job(conn: ConnId, client: u8, path: &str, at: u64) -> Job {
        Job {
            conn,
            client: Md4Hash([client; 16]),
            file: Md4Hash([0; 16]),
            path: PathBuf::from(path),
            range: at..at + 1,
        }
    }

    /// A volume that comes free goes to the client served least lately;
    /// each client's reads stay in order.
    #[test]
    fn a_free_volume_goes_to_the_client_served_least_lately() {
        let mut s = State::default();
        let q = s.queued.entry("v".into()).or_default();
        q.extend([job(1, 1, "a", 0), job(1, 1, "a", 1), job(2, 2, "b", 0)]);
        let take = |s: &mut State| {
            let (v, j) = s.next().unwrap();
            s.busy.remove(&v);
            (j.conn, j.range.start)
        };
        assert_eq!(take(&mut s), (1, 0));
        assert_eq!(take(&mut s), (2, 0));
        assert_eq!(take(&mut s), (1, 1));
        assert!(s.next().is_none());
    }

    /// One read per volume at a time: a stalled volume holds up only its
    /// own reads.
    #[test]
    fn a_stalled_volume_holds_up_only_its_own_reads() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        static RELEASE: AtomicBool = AtomicBool::new(false);
        static ON_SLOW: AtomicUsize = AtomicUsize::new(0);
        static MOST_ON_SLOW: AtomicUsize = AtomicUsize::new(0);
        fn read(p: &Path, r: Range<u64>) -> std::io::Result<Vec<u8>> {
            if p.starts_with("/slow") {
                let n = ON_SLOW.fetch_add(1, Ordering::SeqCst) + 1;
                MOST_ON_SLOW.fetch_max(n, Ordering::SeqCst);
                while !RELEASE.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                ON_SLOW.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(vec![r.start as u8])
        }
        let recv = |rx: &mut mpsc::UnboundedReceiver<Done>| {
            let until = Instant::now() + Duration::from_secs(20);
            loop {
                match rx.try_recv() {
                    Ok(d) => return (d.job.conn, d.data.unwrap()[0]),
                    Err(_) if Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => panic!("no read came: {e:?}"),
                }
            }
        };
        let t = "1 0 1:1 / / rw - x x rw\n2 1 2:2 / /slow rw - x x rw\n";
        let (pool, mut rx) = ReadPool::start_with(4, Volumes::of_mountinfo(t), read);
        pool.submit(job(1, 1, "/slow/a", 0));
        pool.submit(job(1, 1, "/slow/a", 1));
        for i in 0..5 {
            pool.submit(job(2, 2, "/fast/b", 10 + i));
        }
        // The fast volume's five come while the slow one is stalled.
        let fast: Vec<_> = (0..5).map(|_| recv(&mut rx)).collect();
        assert_eq!(fast, (10..15).map(|i| (2, i)).collect::<Vec<_>>());
        RELEASE.store(true, Ordering::SeqCst);
        assert_eq!([recv(&mut rx), recv(&mut rx)], [(1, 0), (1, 1)]);
        // The slow one's reads went one at a time.
        assert_eq!(MOST_ON_SLOW.load(Ordering::SeqCst), 1);
        // The last worker counts its read done just after sending it.
        let until = Instant::now() + Duration::from_secs(20);
        while pool.pending() != 0 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(pool.pending(), 0);
    }
}
