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
    /// The temp folder to bring them into (remuled's, or aMule's).
    pub temp: Option<PathBuf>,
    /// Move the downloads rather than copy them, and remove what is left
    /// of each (`removeSource`).
    pub remove_source: bool,
    /// Added paused (aMule's `AddNewFilesPaused`), to be resumed by hand.
    pub paused: bool,
    /// The category to put them in (`AddDownload`'s category; 0: none).
    pub category: u32,
}

/// The hashes of the downloads already in `temp` (`GetFileByID`): one of
/// them is not imported again.
pub fn hashes_in(temp: &Path) -> Vec<ed2k_types::Md4Hash> {
    scan(temp)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|f| f.read.ok().map(|(_, p)| p.hash))
        .collect()
}

/// `CPartFile::CreatePartFile`'s number: the first from 1 whose
/// `%03u.part.met` and `.part` are both free in `temp`.
pub fn next_free_number(temp: &Path) -> u32 {
    (1..)
        .find(|n| {
            !temp.join(format!("{n:03}.part.met")).exists()
                && !temp.join(format!("{n:03}.part")).exists()
        })
        .unwrap_or(1)
}

/// `performConvertToeMule` for a download whose data is one file (aMule's,
/// eMule's or eDonkey's old layout): the data copied to `NNN.part` (an
/// empty one when there is none, as aMule makes it) and the met written
/// beside it in aMule's layout, dated with the copy's time so it is not
/// hashed again. The new met's path.
pub fn import_one(
    f: &Found,
    temp: &Path,
    remove_source: bool,
    paused: bool,
    category: Option<u32>,
) -> Result<PathBuf, String> {
    let (layout, file) = f.read.as_ref().map_err(|e| e.clone())?;
    // `AddDownload(file, AddNewFilesPaused)`: paused when asked, else as
    // the other client left it.
    let mut file = file.clone();
    file.paused |= paused;
    if let Some(cat) = category {
        file.category = cat;
    }
    let from = f.met.parent().unwrap_or(Path::new("."));
    // `CONV_OUTOFDISKSPACE`: what it takes checked against what the temp
    // folder's disk has.
    let needed = space_needed(
        *layout,
        file.size,
        &from.join(format!("{}.part", f.index)),
        remove_source,
    );
    if !enough_space(remuled::disk::free_space(temp), needed) {
        return Err(format!(
            "not enough free space in {} ({needed} bytes needed)",
            temp.display()
        ));
    }
    let n = next_free_number(temp);
    let data = temp.join(format!("{n:03}.part"));
    let met = temp.join(format!("{n:03}.part.met"));
    let old = from.join(format!("{}.part", f.index));
    let copied = if *layout == Layout::Splitted {
        assemble(from, &f.index, file.size, &data)
    } else if old.exists() && remove_source {
        // Moved when it can be (the same disk), copied otherwise.
        std::fs::rename(&old, &data).or_else(|_| std::fs::copy(&old, &data).map(drop))
    } else if old.exists() {
        std::fs::copy(&old, &data).map(drop)
    } else {
        std::fs::File::create(&data).map(drop)
    };
    copied.map_err(|e| format!("{}: {e}", data.display()))?;
    write_met(&file, &data, &met).inspect_err(|_| {
        let _ = std::fs::remove_file(&data);
    })?;
    if remove_source {
        remove_source_files(from, &f.index);
    }
    Ok(met)
}

/// What is left of an imported download in its folder: every
/// `INDEX.*` file (its met, its data, a split one's parts, backups).
fn remove_source_files(dir: &Path, index: &str) {
    let prefix = format!("{index}.");
    if let Ok(entries) = std::fs::read_dir(dir) {
        for p in entries.filter_map(|e| e.ok().map(|e| e.path())) {
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
            {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// The space an import takes: a split download up to its size, a single
/// data file its length (nothing when it is moved).
pub fn space_needed(layout: Layout, size: u64, data: &Path, moved: bool) -> u64 {
    match layout {
        Layout::Splitted => size,
        _ if moved => 0,
        _ => std::fs::metadata(data).map_or(0, |m| m.len()),
    }
}

/// Whether the space is there; when the disk cannot tell, it is tried.
pub fn enough_space(free: Option<u64>, needed: u64) -> bool {
    free.is_none_or(|f| f >= needed)
}

/// eDonkey's split layout put together: each `INDEX.K.part` (K from 1) is
/// part K, written at `(K - 1) × PARTSIZE` of one file as long as the
/// last part there, the file's size at most (`PMT_SPLITTED`).
pub fn assemble(dir: &Path, index: &str, size: u64, out: &Path) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    const PARTSIZE: u64 = ed2k_types::ed2k::PARTSIZE;
    let prefix = format!("{index}.");
    let mut chunks: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?.to_owned();
            let k: u64 = name
                .strip_prefix(&prefix)?
                .strip_suffix(".part")?
                .parse()
                .ok()?;
            (k > 0).then_some((k, p))
        })
        .collect();
    chunks.sort();
    let last = chunks.last().map_or(0, |(k, _)| *k);
    let mut w = std::fs::File::create(out)?;
    w.set_len((last * PARTSIZE).min(size))?;
    let mut buf = Vec::new();
    for (k, path) in chunks {
        buf.clear();
        std::fs::File::open(&path)?
            .take(PARTSIZE)
            .read_to_end(&mut buf)?;
        w.seek(SeekFrom::Start((k - 1) * PARTSIZE))?;
        w.write_all(&buf)?;
    }
    Ok(())
}

/// The met written in aMule's layout, its date the data file's mtime.
fn write_met(file: &PartFile, data: &Path, met: &Path) -> Result<(), String> {
    let mut bytes = file.to_met().write();
    let when = std::fs::metadata(data)
        .map(|m| remule_core::shared::mtime(&m))
        .map_err(|e| format!("{}: {e}", data.display()))?;
    ed2k_formats::part_met::patch_mtime(&mut bytes, when)
        .map_err(|_| "the met written is too short".to_owned())?;
    std::fs::write(met, bytes).map_err(|e| format!("{}: {e}", met.display()))
}

pub fn run(a: ImportArgs) -> Result<(), String> {
    let found = scan(&a.from)?;
    if found.is_empty() {
        println!("{}: no .part.met files", a.from.display());
        return Ok(());
    }
    if a.list {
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
        return Ok(());
    }
    let temp = a
        .temp
        .ok_or("--temp TEMP is needed to import (or --list to look)")?;
    std::fs::create_dir_all(&temp).map_err(|e| format!("{}: {e}", temp.display()))?;
    let mut ok = 0;
    let mut have = hashes_in(&temp);
    for f in &found {
        // `CONV_ALREADYEXISTS`: one the temp folder has is left alone.
        if let Ok((_, p)) = &f.read {
            if have.contains(&p.hash) {
                println!("{}  not imported: already a download there", f.index);
                continue;
            }
            have.push(p.hash);
        }
        let category = (a.category > 0).then_some(a.category);
        match import_one(f, &temp, a.remove_source, a.paused, category) {
            Ok(met) => {
                ok += 1;
                println!("{}  imported as {}", f.index, met.display());
            }
            Err(e) => println!("{}  not imported: {e}", f.index),
        }
    }
    println!(
        "{ok} of {} download(s) imported into {}",
        found.len(),
        temp.display()
    );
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

    /// A download brought in under the next free number, its data and met
    /// side by side, the met in aMule's layout and dated by the data.
    #[test]
    fn a_download_is_imported_under_the_next_number() {
        let from = Dir::new("from");
        let temp = Dir::new("temp");
        std::fs::write(from.0.join("007.part.met"), met_bytes("a.iso", 10, 7)).unwrap();
        std::fs::write(from.0.join("007.part"), b"0123456789").unwrap();
        std::fs::write(temp.0.join("001.part.met"), b"taken").unwrap();
        let found = scan(&from.0).unwrap();
        let met = import_one(&found[0], &temp.0, false, false, None).unwrap();
        assert_eq!(met, temp.0.join("002.part.met"));
        assert_eq!(
            std::fs::read(temp.0.join("002.part")).unwrap(),
            b"0123456789"
        );
        let (layout, back) = read_met(&met).unwrap();
        assert_eq!(
            (layout, back.name.as_str(), back.size),
            (Layout::Amule, "a.iso", 10)
        );
        let mtime =
            remule_core::shared::mtime(&std::fs::metadata(temp.0.join("002.part")).unwrap());
        assert_eq!(back.date, mtime, "dated by its data, not hashed again");
        // The source is left as it was.
        assert!(from.0.join("007.part").exists());
    }

    /// Moved, not copied: nothing of it is left where it was, the other
    /// downloads untouched.
    #[test]
    fn a_download_is_moved_when_asked() {
        let from = Dir::new("move");
        let temp = Dir::new("movetemp");
        std::fs::write(from.0.join("003.part.met"), met_bytes("c.iso", 4, 3)).unwrap();
        std::fs::write(from.0.join("003.part"), b"abcd").unwrap();
        std::fs::write(from.0.join("003.part.met.bak"), b"old").unwrap();
        std::fs::write(from.0.join("0031.part"), b"other").unwrap();
        let found = scan(&from.0).unwrap();
        import_one(&found[0], &temp.0, true, false, None).unwrap();
        assert_eq!(std::fs::read(temp.0.join("001.part")).unwrap(), b"abcd");
        assert!(!from.0.join("003.part").exists() && !from.0.join("003.part.met").exists());
        assert!(!from.0.join("003.part.met.bak").exists());
        assert!(from.0.join("0031.part").exists());
    }

    /// A download the temp folder has is not brought in twice.
    #[test]
    fn a_download_there_already_is_skipped() {
        let from = Dir::new("dupfrom");
        let temp = Dir::new("duptemp");
        std::fs::write(from.0.join("001.part.met"), met_bytes("a.iso", 4, 9)).unwrap();
        std::fs::write(from.0.join("002.part.met"), met_bytes("b.iso", 4, 8)).unwrap();
        std::fs::write(temp.0.join("005.part.met"), met_bytes("a.iso", 4, 9)).unwrap();
        run(ImportArgs {
            from: from.0.clone(),
            list: false,
            temp: Some(temp.0.clone()),
            remove_source: false,
            paused: false,
            category: 0,
        })
        .unwrap();
        let hashes = hashes_in(&temp.0);
        assert_eq!(hashes.len(), 2, "b.iso added, a.iso not twice");
        assert!(temp.0.join("001.part.met").exists());
        assert!(!temp.0.join("002.part.met").exists());
    }

    /// Space is asked for what is copied or put together, not for a move.
    #[test]
    fn the_space_needed_is_checked() {
        let d = Dir::new("space");
        std::fs::write(d.0.join("x.part"), vec![0u8; 100]).unwrap();
        let data = d.0.join("x.part");
        assert_eq!(space_needed(Layout::Amule, 500, &data, false), 100);
        assert_eq!(space_needed(Layout::Amule, 500, &data, true), 0);
        assert_eq!(space_needed(Layout::Splitted, 500, &data, true), 500);
        assert!(enough_space(Some(100), 100) && !enough_space(Some(99), 100));
        assert!(enough_space(None, u64::MAX), "unknown: tried");
    }

    /// Paused when asked: the met says so.
    #[test]
    fn a_download_is_imported_paused_when_asked() {
        let from = Dir::new("pfrom");
        let temp = Dir::new("ptemp");
        std::fs::write(from.0.join("001.part.met"), met_bytes("a.iso", 4, 1)).unwrap();
        let found = scan(&from.0).unwrap();
        let met = import_one(&found[0], &temp.0, false, true, Some(2)).unwrap();
        let back = read_met(&met).unwrap().1;
        assert!(back.paused);
        assert_eq!(back.category, 2, "in the category asked");
    }

    /// A split download's parts put back together at their places.
    #[test]
    fn a_split_download_is_put_together() {
        const P: u64 = ed2k_types::ed2k::PARTSIZE;
        let from = Dir::new("split");
        std::fs::write(from.0.join("004.1.part"), vec![1u8; 8]).unwrap();
        std::fs::write(from.0.join("004.3.part"), vec![3u8; 8]).unwrap();
        std::fs::write(from.0.join("004.0.part"), vec![9u8; 8]).unwrap();
        std::fs::write(from.0.join("0045.1.part"), vec![7u8; 8]).unwrap();
        let out = from.0.join("out.part");
        assemble(&from.0, "004", 3 * P, &out).unwrap();
        let data = std::fs::read(&out).unwrap();
        assert_eq!(data.len() as u64, 3 * P);
        assert_eq!(&data[..8], &[1; 8]);
        assert_eq!(&data[(2 * P) as usize..(2 * P) as usize + 8], &[3; 8]);
        assert_eq!(data[P as usize], 0, "part 2 not there: a hole");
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
