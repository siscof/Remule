// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule import`: downloads left by another client brought into a temp
//! folder, as aMule's part file importer (`CPartFileConvert`) brings them:
//! each `.part.met` of a folder read (aMule's and eMule's layout, and
//! eDonkey's two), its data copied beside a new `.part.met` written in
//! aMule's layout, under the next free number. remuled (or aMule) then
//! takes them up at its next start.

use std::path::{Path, PathBuf};

use ed2k_formats::part_met::{Layout, PartFile, PartMet};

/// A `.part.met` found, and what was read of it.
#[derive(Debug)]
pub struct Found {
    pub met: PathBuf,
    /// The name before `.part.met` (`filepartindex`): "001".
    pub index: String,
    pub read: Result<(Layout, PartFile), String>,
}

/// The `.part.met` files of `dir` (`ScanFolderToAdd`), in name order.
pub fn scan(dir: &Path) -> Result<Vec<Found>, String> {
    let mut mets: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.to_string_lossy().ends_with(".part.met"))
        .collect();
    mets.sort();
    Ok(mets
        .into_iter()
        .map(|met| {
            let name = met
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let index = name.trim_end_matches(".part.met").to_owned();
            let read = read_met(&met);
            Found { met, index, read }
        })
        .collect())
}

/// `LoadPartFile` in import mode: any of the layouts, typed.
fn read_met(path: &Path) -> Result<(Layout, PartFile), String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let met = PartMet::read(&bytes).map_err(|e| format!("not a download's .part.met: {e}"))?;
    let file = PartFile::from_met(&met).map_err(|t| format!("bad {t:?} tag"))?;
    Ok((met.layout, file))
}

/// A layout as the list names it.
pub fn layout_name(l: Layout) -> &'static str {
    match l {
        Layout::Amule => "aMule/eMule",
        Layout::EdonkeyOld => "eDonkey (old)",
        Layout::Splitted => "eDonkey (split)",
    }
}

/// What `remule import` was asked.
#[derive(Debug, Clone)]
pub struct ImportArgs {
    /// Where the other client's downloads are.
    pub from: PathBuf,
    /// Only list what would be imported.
    pub list: bool,
}

pub fn run(a: ImportArgs) -> Result<(), String> {
    let found = scan(&a.from)?;
    if found.is_empty() {
        println!("{}: no .part.met files", a.from.display());
        return Ok(());
    }
    for f in &found {
        match &f.read {
            Ok((layout, p)) => println!(
                "{}  {}  {} bytes  {}  [{}]",
                f.index,
                p.hash,
                p.size,
                p.name,
                layout_name(*layout)
            ),
            Err(e) => println!("{}  cannot be imported: {e}", f.index),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary folder, removed when dropped.
    pub(crate) struct Dir(pub PathBuf);
    impl Dir {
        pub(crate) fn new(name: &str) -> Dir {
            let d =
                std::env::temp_dir().join(format!("remule-import-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A download's met as aMule writes it.
    pub(crate) fn met_bytes(name: &str, size: u64, hash: u8) -> Vec<u8> {
        let f = PartFile {
            hash: ed2k_types::Md4Hash([hash; 16]),
            name: name.into(),
            size,
            gaps: vec![(0, size - 1)],
            ..Default::default()
        };
        f.to_met().write()
    }

    /// The mets of a folder are read, a broken one said so.
    #[test]
    fn a_folders_downloads_are_listed() {
        let d = Dir::new("list");
        std::fs::write(d.0.join("002.part.met"), met_bytes("b.iso", 10, 2)).unwrap();
        std::fs::write(d.0.join("001.part.met"), met_bytes("a.iso", 10, 1)).unwrap();
        std::fs::write(d.0.join("003.part.met"), b"junk").unwrap();
        std::fs::write(d.0.join("001.part"), b"").unwrap();
        let f = scan(&d.0).unwrap();
        assert_eq!(
            f.iter().map(|f| f.index.as_str()).collect::<Vec<_>>(),
            ["001", "002", "003"]
        );
        let (layout, p) = f[0].read.as_ref().unwrap();
        assert_eq!(
            (*layout, p.name.as_str(), p.size),
            (Layout::Amule, "a.iso", 10)
        );
        assert!(f[2].read.is_err());
    }
}
