// SPDX-License-Identifier: GPL-2.0-or-later
//! The daemon's own CPU time and memory (`ProcessUsage.cpp`), for the
//! statistics (`EC_TAG_STATS_CPU_MILLISECONDS`,
//! `EC_TAG_STATS_RESIDENT_MEMORY_BYTES`). None where they cannot be told,
//! and the tags are then left out, as amuled leaves them.

/// `GetProcessCpuMilliseconds`: user and system time, in milliseconds.
#[cfg(unix)]
pub fn cpu_milliseconds() -> Option<u64> {
    // SAFETY: getrusage fills the struct it is given and reads nothing else.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return None;
    }
    let ms = |t: libc::timeval| t.tv_sec as u64 * 1000 + t.tv_usec as u64 / 1000;
    Some(ms(usage.ru_utime) + ms(usage.ru_stime))
}

#[cfg(not(unix))]
pub fn cpu_milliseconds() -> Option<u64> {
    None
}

/// `GetProcessResidentBytes`: the resident set, from `/proc/self/statm`'s
/// second field in pages.
#[cfg(target_os = "linux")]
pub fn resident_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: sysconf only reads a configuration value.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    (page > 0).then(|| pages * page as u64)
}

#[cfg(not(target_os = "linux"))]
pub fn resident_bytes() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    /// Told on Linux, where CI runs: some CPU spent, some memory held.
    #[cfg(target_os = "linux")]
    #[test]
    fn usage_told_on_linux() {
        let mut x = 0u64;
        for i in 0..2_000_000u64 {
            x = x.wrapping_add(i * i);
        }
        assert!(x > 0);
        assert!(super::cpu_milliseconds().is_some());
        assert!(super::resident_bytes().is_some_and(|b| b > 1024 * 1024));
    }
}
