// SPDX-License-Identifier: GPL-2.0-or-later
//! `-f`/`--full-daemon` (`AmuledDaemonizeEarly`, `ReportDaemonStartup`).
//!
//! The process forks before anything starts (no runtime, no threads). The
//! parent waits on a pipe until the child says it has opened its log file
//! (`S`), or why it could not (`E` and a message, which the parent prints),
//! and exits with that outcome; a child gone without a word is an error
//! too. The child leaves the terminal's session and points its standard
//! input and output at `/dev/null`. Windows never forks.

use std::sync::Mutex;

/// The pipe's writing end, in the child until it has reported.
static STARTUP: Mutex<Option<i32>> = Mutex::new(None);

/// Fork to the background; returns in the child only. Unix.
#[cfg(unix)]
pub fn fork_early() {
    use std::io::Write;
    println!("remuled: forking to background - see you");
    let _ = std::io::stdout().flush();
    let fail = |what: &str| -> ! {
        eprintln!("remuled: {what}: {}", std::io::Error::last_os_error());
        // SAFETY: leaving at once, as the C code does.
        unsafe { libc::_exit(1) }
    };
    let mut fds = [0i32; 2];
    // SAFETY: plain POSIX calls on descriptors this function owns; nothing
    // else runs yet (no threads before the fork).
    unsafe {
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            fail("cannot create startup pipe");
        }
        let (read_end, mut write_end) = (fds[0], fds[1]);
        if write_end < 3 {
            let moved = libc::fcntl(write_end, libc::F_DUPFD, 3);
            if moved < 0 {
                fail("cannot reserve startup descriptor");
            }
            libc::close(write_end);
            write_end = moved;
        }
        if libc::fcntl(write_end, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            fail("cannot protect startup descriptor");
        }
        let pid = libc::fork();
        if pid < 0 {
            fail("cannot fork");
        }
        if pid > 0 {
            libc::close(write_end);
            libc::_exit(parent_waits(read_end));
        }
        libc::close(read_end);
        *STARTUP.lock().unwrap() = Some(write_end);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        if libc::setsid() < 0 {
            report(Err("ERROR: unable to detach daemon session"));
            libc::_exit(1);
        }
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null < 0 {
            report(Err("ERROR: unable to open /dev/null"));
            libc::_exit(1);
        }
        for fd in 0..3 {
            if libc::dup2(null, fd) < 0 {
                report(Err("ERROR: unable to detach daemon stdio"));
                libc::_exit(1);
            }
        }
        if null > 2 {
            libc::close(null);
        }
    }
}

/// The parent's side: the exit status the child's word calls for.
#[cfg(unix)]
fn parent_waits(read_end: i32) -> i32 {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    // SAFETY: the descriptor is the pipe's reading end, owned from here.
    let mut pipe = unsafe { std::fs::File::from_raw_fd(read_end) };
    let mut all = Vec::new();
    let _ = pipe.read_to_end(&mut all);
    match all.first() {
        Some(b'S') => 0,
        Some(b'E') => {
            let mut err = std::io::stderr();
            let _ = err.write_all(&all[1..]);
            let _ = err.flush();
            1
        }
        _ => {
            eprintln!("ERROR: daemon exited before reporting its log file startup result");
            1
        }
    }
}

/// `--pid-file`: the daemon's own process ID and a newline, so a service
/// manager can follow it.
pub fn write_pid_file(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::write(path, format!("{}\n", std::process::id()))
}

/// Whether this process is a forked daemon that has not reported yet.
pub fn pending() -> bool {
    STARTUP.lock().unwrap().is_some()
}

/// `ReportDaemonStartup`: tell the waiting parent (once; nothing to do
/// when not forked).
pub fn report(outcome: Result<(), &str>) {
    let Some(fd) = STARTUP.lock().unwrap().take() else {
        return;
    };
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        // SAFETY: the pipe's writing end, closed when this goes.
        let mut pipe = unsafe { std::fs::File::from_raw_fd(fd) };
        let msg = match outcome {
            Ok(()) => b"S".to_vec(),
            Err(e) => [b"E", e.as_bytes(), b"\n"].concat(),
        };
        let _ = pipe.write_all(&msg);
    }
    #[cfg(not(unix))]
    let _ = (fd, outcome);
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_pid_file_holds_the_process_id() {
        let p = std::env::temp_dir().join(format!("remuled-pid-{}", std::process::id()));
        super::write_pid_file(&p).unwrap();
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            format!("{}\n", std::process::id())
        );
        std::fs::remove_file(&p).unwrap();
    }
}
