// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule view FILE...`: aMule's `fileview` (MuleFileView). Each file is
//! decoded by its name, wherever it is, and what it holds printed: the
//! config files `remule inspect` reads (entry by entry), `.part.met`
//! files, and the ones inspect leaves out: `preferences.dat`,
//! `statistics.dat`, `preferencesKad.dat` and Kad's `key_index.dat`,
//! `src_index.dat` and `load_index.dat`.

use std::path::Path;

use crate::inspect;

/// The decoded file: its lines, or why it could not be.
pub fn view(path: &Path) -> Result<Vec<String>, String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(lines) = inspect::describe(&name, &bytes) {
        return lines;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match name.as_str() {
        "preferences.dat" => ed2k_formats::preferences_dat::read(&bytes)
            .map(|h| vec![format!("UserHash : {h}")])
            .ok_or_else(|| "not a preferences.dat".into()),
        "statistics.dat" => ed2k_formats::statistics_dat::read(&bytes)
            .map(|t| {
                vec![
                    format!("Total sent     : {}", t.sent),
                    format!("Total received : {}", t.received),
                ]
            })
            .map_err(|e| e.to_string()),
        "preferencesKad.dat" => ed2k_kad::prefs::KadPrefs::read(&bytes)
            .map(|p| {
                vec![
                    format!("IP     : {}", p.public_ip()),
                    format!("Kad ID : {}", p.kad_id),
                ]
            })
            .ok_or_else(|| "not a preferencesKad.dat".into()),
        "key_index.dat" | "src_index.dat" | "load_index.dat" => {
            let mut index = ed2k_kad::index::Index::default();
            let read = match name.as_str() {
                "key_index.dat" => index.read_keyword_file(&bytes, now),
                "src_index.dat" => index.read_source_file(&bytes, now),
                _ => index.read_load_file(&bytes, now),
            };
            read.map_err(|e| format!("{e:?}"))?;
            let s = index.stats();
            Ok(vec![
                format!("Keywords : {} under {} keys", s.keywords, s.keyword_keys),
                format!("Sources  : {} under {} keys", s.sources, s.source_keys),
                format!("Loads    : {}", s.loads),
                "(entries already expired are left out)".to_owned(),
            ])
        }
        _ => Err(format!("Don't know how to decode {}", path.display())),
    }
}

/// The tool: each file decoded in turn; false when any could not be.
pub fn run(files: &[std::path::PathBuf]) -> bool {
    let mut ok = true;
    for (i, f) in files.iter().enumerate() {
        if i > 0 {
            println!();
        }
        match view(f) {
            Ok(lines) => {
                println!("Decoding file: {}", f.display());
                for l in lines {
                    println!("{l}");
                }
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ok = false;
            }
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_decoded_by_name() {
        let d = std::env::temp_dir().join(format!("remule-view-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let stats = d.join("statistics.dat");
        std::fs::write(
            &stats,
            ed2k_formats::statistics_dat::write(&ed2k_formats::statistics_dat::Totals {
                sent: 5,
                received: 7,
            }),
        )
        .unwrap();
        assert_eq!(
            view(&stats).unwrap(),
            ["Total sent     : 5", "Total received : 7"]
        );
        let canceled = d.join("canceled.met");
        let set: std::collections::BTreeSet<_> = [ed2k_types::Md4Hash([3; 16])].into();
        std::fs::write(
            &canceled,
            ed2k_formats::canceled_met::CanceledMet::from_set(&set).write(),
        )
        .unwrap();
        let lines = view(&canceled).unwrap();
        assert!(lines[0].contains('1'), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("03030303")), "{lines:?}");
        assert!(view(&d.join("x.bin")).is_err());
        std::fs::write(d.join("other.txt"), "x").unwrap();
        assert!(view(&d.join("other.txt"))
            .unwrap_err()
            .starts_with("Don't know"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
