// SPDX-License-Identifier: GPL-2.0-or-later
//! Number formatting, after `CastItoXBytes` / `CastSecondsToHM` in
//! aMule's `OtherFunctions.cpp` (binary units, short labels).

/// `GetFiletypeByName`: a file's kind, by its extension, as the Type
/// columns name it.
pub fn file_type(name: &str) -> &'static str {
    use ed2k_types::tags::FileType;
    match FileType::of_name(name) {
        Some(FileType::Video) => "Videos",
        Some(FileType::Audio) => "Audio",
        Some(FileType::Archive) => "Archives",
        Some(FileType::CdImage) => "Disc images",
        Some(FileType::Image) => "Pictures",
        Some(FileType::Document) => "Texts",
        Some(FileType::Program) => "Programs",
        None => "Any",
    }
}

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["bytes", "kB", "MB", "GB", "TB", "PB"];
    if n < 1024 {
        return format!("{n} bytes");
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.2} {}", UNITS[u])
}

pub fn speed(bytes_per_sec: u64) -> String {
    format!("{:.1} kB/s", bytes_per_sec as f64 / 1024.0)
}

/// A rate as aMule's status bar, title and tray show it (aMule-org #2478):
/// always with its unit, `0.0 KiB/s` too, and in MiB/s from 1 MiB/s.
pub fn rate(bytes_per_sec: u64) -> String {
    let k = bytes_per_sec as f64 / 1024.0;
    if k >= 1024.0 {
        format!("{:.1} MiB/s", k / 1024.0)
    } else {
        format!("{k:.1} KiB/s")
    }
}

pub fn duration(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// `CastSecondsToHM`, as the media Length column shows it; "" for none.
pub fn media_length(secs: u64) -> String {
    match secs {
        0 => String::new(),
        1..60 => format!("{secs:02} secs"),
        60..3600 => format!("{}:{:02} mins", secs / 60, secs % 60),
        3600..86_400 => format!("{}:{:02} hours", secs / 3600, secs % 3600 / 60),
        _ => format!(
            "{} days {:02}:{:02} hours",
            secs / 86_400,
            secs % 86_400 / 3600,
            secs % 3600 / 60
        ),
    }
}

/// A time (Unix seconds) as a UTC date and time, "" for 0 (never).
pub fn date(secs: u64) -> String {
    if secs == 0 {
        return String::new();
    }
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let days = (secs / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let t = secs % 86_400;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", t / 3600, t % 3600 / 60)
}

/// Parse a size typed in MB ("" means no limit).
pub fn parse_mb(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return Some(0);
    }
    s.replace(',', ".")
        .parse::<f64>()
        .ok()
        .filter(|v| *v >= 0.0)
        .map(|v| (v * 1024.0 * 1024.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// aMule-org #2478: a unit always, MiB/s from 1 MiB/s.
    #[test]
    fn rates_carry_their_unit() {
        assert_eq!(rate(0), "0.0 KiB/s");
        assert_eq!(rate(1536), "1.5 KiB/s");
        assert_eq!(rate(1024 * 1024 - 1), "1024.0 KiB/s");
        assert_eq!(rate(3 * 1024 * 1024), "3.0 MiB/s");
    }

    /// Kinds as aMule names them, Any for the rest.
    #[test]
    fn file_types_are_named_as_amule_names_them() {
        assert_eq!(file_type("a.MKV"), "Videos");
        assert_eq!(file_type("b.iso"), "Disc images");
        assert_eq!(file_type("c.txt"), "Texts");
        assert_eq!(file_type("noext"), "Any");
    }

    #[test]
    fn formats() {
        assert_eq!(bytes(512), "512 bytes");
        assert_eq!(bytes(1536), "1.50 kB");
        assert_eq!(bytes(3 * 1024 * 1024 * 1024), "3.00 GB");
        assert_eq!(speed(10 * 1024), "10.0 kB/s");
        assert_eq!(duration(3725), "1h 2m");
        assert_eq!(parse_mb("1.5"), Some(1_572_864));
        assert_eq!(parse_mb(""), Some(0));
        assert_eq!(parse_mb("x"), None);
        assert_eq!(date(0), "");
        assert_eq!(media_length(0), "");
        assert_eq!(media_length(7), "07 secs");
        assert_eq!(media_length(245), "4:05 mins");
        assert_eq!(media_length(5400), "1:30 hours");
        assert_eq!(date(951_782_400 + 3_660), "2000-02-29 01:01");
        assert_eq!(date(1_796_601_600), "2026-12-07 00:00");
    }
}
