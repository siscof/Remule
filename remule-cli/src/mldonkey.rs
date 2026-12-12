// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule import --mldonkey`: aMule's `mldonkey_importer.pl`. MLDonkey's
//! downloads, as its `files.ini` lists them (eD2k ones only), brought into
//! a temp folder: for each, a `.part.met` in aMule's layout under the next
//! free number, with the name, size, file and part hashes and the gaps
//! (the complement of MLDonkey's present chunks), and the swarmer file
//! copied beside it as the `.part`. The met's date is 0, so the client
//! checks the parts it is given again before trusting them.

use std::path::{Path, PathBuf};

use ed2k_formats::part_met::PartFile;
use ed2k_types::Md4Hash;

/// One download of `files.ini`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MlFile {
    pub network: String,
    pub name: String,
    pub size: u64,
    pub hash: String,
    /// The data file, relative to the MLDonkey folder (`file_swarmer`).
    pub swarmer: String,
    pub part_hashes: Vec<String>,
    /// What is there, as MLDonkey's (start, end) pairs, end exclusive.
    pub present: Vec<(u64, u64)>,
}

fn quoted(v: &str) -> String {
    v.trim().trim_matches('"').to_owned()
}

/// `files.ini`'s `files = [ ... ]` section, each `{ ... }` a download.
/// None when there is no such section (not MLDonkey's files.ini).
pub fn parse_files_ini(text: &str) -> Option<Vec<MlFile>> {
    let mut lines = text.lines();
    lines.find(|l| {
        let t = l.trim();
        t.starts_with("files") && t.trim_start_matches("files").trim() == "= ["
    })?;
    let mut out = Vec::new();
    let mut cur = MlFile::default();
    let mut in_list: Option<&str> = None;
    for l in lines {
        let t = l.trim();
        if let Some(list) = in_list {
            let end = t.ends_with(']');
            let item = t.trim_end_matches(']').trim_end_matches(';').trim();
            match list {
                "md4s" => {
                    let h = quoted(item);
                    if !h.is_empty() {
                        cur.part_hashes.push(h);
                    }
                }
                _ => {
                    let pair = item.trim_start_matches('(').trim_end_matches(')');
                    if let Some((a, b)) = pair.split_once(',') {
                        if let (Ok(a), Ok(b)) = (a.trim().parse(), b.trim().parse()) {
                            cur.present.push((a, b));
                        }
                    }
                }
            }
            if end {
                in_list = None;
            }
            continue;
        }
        if t.starts_with('}') {
            out.push(std::mem::take(&mut cur));
            if t.contains("];") || t.ends_with(']') {
                break;
            }
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "file_network" => cur.network = quoted(v),
            "file_size" => cur.size = v.parse().unwrap_or(0),
            "file_swarmer" => cur.swarmer = quoted(v),
            "file_md4" => cur.hash = quoted(v),
            "file_filename" => cur.name = quoted(v),
            "file_md4s" if v.starts_with('[') && v != "[]" => in_list = Some("md4s"),
            "file_present_chunks" if v.starts_with('[') && v != "[]" => in_list = Some("present"),
            _ => {}
        }
    }
    Some(out)
}

/// `convert_gap_format`: what is missing, inclusive ranges, from what is
/// there.
pub fn gaps_from_present(size: u64, present: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut have: Vec<(u64, u64)> = present
        .iter()
        .map(|&(a, b)| (a.min(size), b.min(size)))
        .filter(|(a, b)| a < b)
        .collect();
    have.sort();
    let mut gaps = Vec::new();
    let mut at = 0u64;
    for (a, b) in have {
        if a > at {
            gaps.push((at, a - 1));
        }
        at = at.max(b);
    }
    if at < size {
        gaps.push((at, size - 1));
    }
    gaps
}

/// The `.part.met` for a download, or why it cannot be imported.
pub fn part_file(f: &MlFile) -> Result<PartFile, String> {
    if f.network != "Donkey" {
        return Err("Cannot import non-ed2k part file, skipping".into());
    }
    if f.name.is_empty() || f.size == 0 || f.swarmer.is_empty() {
        return Err("Some data is missing, skipping".into());
    }
    let hash: Md4Hash = f.hash.parse().map_err(|_| "bad file hash".to_owned())?;
    let part_hashes = f
        .part_hashes
        .iter()
        .map(|h| h.parse::<Md4Hash>())
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default();
    Ok(PartFile {
        date: 0,
        hash,
        part_hashes,
        name: f.name.clone(),
        size: f.size,
        down_priority: ed2k_formats::part_met::priority::NORMAL,
        auto_down_priority: true,
        auto_up_priority: true,
        gaps: gaps_from_present(f.size, &f.present),
        ..Default::default()
    })
}

/// The tool: every download of `ml_dir/files.ini` into `temp`; what was
/// done with each.
pub fn import(ml_dir: &Path, temp: &Path) -> Result<Vec<String>, String> {
    let ini = std::fs::read_to_string(ml_dir.join("files.ini")).map_err(|e| {
        format!(
            "Cannot open input file {}: {e}",
            ml_dir.join("files.ini").display()
        )
    })?;
    let files = parse_files_ini(&ini).ok_or_else(|| {
        format!(
            "{} seems not to be a mldonkey files.ini",
            ml_dir.join("files.ini").display()
        )
    })?;
    std::fs::create_dir_all(temp).map_err(|e| format!("{}: {e}", temp.display()))?;
    let mut said = Vec::new();
    for f in files {
        let pf = match part_file(&f) {
            Ok(p) => p,
            Err(e) => {
                said.push(format!(
                    "{}: {e}",
                    if f.name.is_empty() { "?" } else { &f.name }
                ));
                continue;
            }
        };
        let n = crate::import::next_free_number(temp);
        let met: PathBuf = temp.join(format!("{n:03}.part.met"));
        let data = temp.join(format!("{n:03}.part"));
        std::fs::copy(ml_dir.join(&f.swarmer), &data).map_err(|e| {
            format!(
                "CRITICAL: File {} cannot be copied to {}: {e}",
                f.swarmer,
                data.display()
            )
        })?;
        std::fs::write(&met, pf.to_met().write()).map_err(|e| format!("{}: {e}", met.display()))?;
        said.push(format!("{}: imported as {}", f.name, met.display()));
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INI: &str = r#"
(* the files *)
files = [
  {
    file_network = Donkey
    file_size = 25000000
    file_swarmer = "temp/urn_ed2k_ONE"
    file_md4 = 0123456789ABCDEF0123456789ABCDEF
    file_filename = "My Film.avi"
    file_md4s = [
      "11111111111111111111111111111111";
      "22222222222222222222222222222222";
      "33333333333333333333333333333333";]
    file_present_chunks = [
      (0, 9728000);
      (19456000, 20000000)]
  };
  {
    file_network = BitTorrent
    file_size = 10
    file_swarmer = "temp/bt"
    file_filename = "torrent.iso"
  };]
"#;

    #[test]
    fn files_ini_is_read_as_the_importer_reads_it() {
        let files = parse_files_ini(INI).unwrap();
        assert_eq!(files.len(), 2);
        let f = &files[0];
        assert_eq!((f.name.as_str(), f.size), ("My Film.avi", 25_000_000));
        assert_eq!(f.swarmer, "temp/urn_ed2k_ONE");
        assert_eq!(f.part_hashes.len(), 3);
        assert_eq!(f.present, [(0, 9_728_000), (19_456_000, 20_000_000)]);
        assert!(part_file(&files[1]).unwrap_err().contains("non-ed2k"));
        assert_eq!(parse_files_ini("x = 1\n"), None);
    }

    #[test]
    fn present_chunks_become_gaps() {
        assert_eq!(
            gaps_from_present(25_000_000, &[(0, 9_728_000), (19_456_000, 20_000_000)]),
            [(9_728_000, 19_455_999), (20_000_000, 24_999_999)]
        );
        assert_eq!(gaps_from_present(100, &[]), [(0, 99)]);
        assert_eq!(gaps_from_present(100, &[(0, 100)]), []);
        assert_eq!(gaps_from_present(100, &[(10, 20)]), [(0, 9), (20, 99)]);
    }

    #[test]
    fn a_download_is_brought_into_the_temp_folder() {
        let d = std::env::temp_dir().join(format!("remule-mldonkey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (ml, temp) = (d.join("ml"), d.join("Temp"));
        std::fs::create_dir_all(ml.join("temp")).unwrap();
        std::fs::write(ml.join("files.ini"), INI).unwrap();
        std::fs::write(ml.join("temp/urn_ed2k_ONE"), vec![7u8; 1000]).unwrap();
        let said = import(&ml, &temp).unwrap();
        assert_eq!(said.len(), 2, "{said:?}");
        let met = ed2k_formats::part_met::PartMet::read(
            &std::fs::read(temp.join("001.part.met")).unwrap(),
        )
        .unwrap();
        let pf = PartFile::from_met(&met).unwrap();
        assert_eq!(pf.name, "My Film.avi");
        assert_eq!(pf.size, 25_000_000);
        assert_eq!(pf.date, 0, "parts checked again");
        assert_eq!(pf.gaps, [(9_728_000, 19_455_999), (20_000_000, 24_999_999)]);
        assert_eq!(std::fs::read(temp.join("001.part")).unwrap().len(), 1000);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
