// SPDX-License-Identifier: GPL-2.0-or-later
//! eMule collections (`.emulecollection`) for the GUI: read as
//! [`ed2k_formats::collection`] reads them (aMule's `CMuleCollection`, the
//! daemon's and `remule`'s reader too), and the shared files exported to
//! one (`OnExportCollection`).

/// The links of a collection in either form (`OpenBuffer`); None when it
/// is none, or holds no file that can be downloaded.
pub fn links_of(data: &[u8]) -> Option<Vec<String>> {
    ed2k_formats::collection::parse(data)
}

/// Whether a file is named as a collection (`.emulecollection`).
pub fn is_collection_name(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".emulecollection")
}

/// `OnExportCollection`'s file: a text collection, the links a line
/// each, UTF-8 without a byte-order mark (eMule would read the mark into
/// the first link).
pub fn text(links: &[String]) -> Vec<u8> {
    links.join("\n").into_bytes()
}

/// The name an export is offered under: timestamped (UTC), so exports
/// sit side by side.
pub fn export_name(now: u64) -> String {
    let stamp: String = crate::fmt::date(now)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let (day, time) = stamp.split_at(stamp.len().min(8));
    format!("remule-shared-{day}-{time}{:02}.emulecollection", now % 60)
}

/// Where an export goes: `path` with `.emulecollection` added when left
/// off.
pub fn export_path(path: &str) -> std::path::PathBuf {
    let path = path.trim();
    if path.to_ascii_lowercase().ends_with(".emulecollection") {
        path.into()
    } else {
        format!("{path}.emulecollection").into()
    }
}

/// The collection written; a file left half-written is removed, as
/// aMule drops a truncated export.
pub fn save(path: &std::path::Path, links: &[String]) -> Result<(), String> {
    std::fs::write(path, text(links)).map_err(|e| {
        let _ = std::fs::remove_file(path);
        format!(
            "Failed to write the collection file '{}': {e}",
            path.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An export reads back as the links it was given.
    #[test]
    fn an_export_reads_back() {
        let links = vec![
            "ed2k://|file|a.iso|1|00000000000000000000000000000001|/".to_owned(),
            "ed2k://|file|b.iso|2|00000000000000000000000000000002|/".to_owned(),
        ];
        assert_eq!(links_of(&text(&links)).unwrap(), links);
        assert_eq!(
            export_path("/t/x"),
            std::path::PathBuf::from("/t/x.emulecollection")
        );
        assert_eq!(
            export_path("/t/x.emuleCollection"),
            std::path::PathBuf::from("/t/x.emuleCollection")
        );
        assert_eq!(
            export_name(86_400 + 3_661),
            "remule-shared-19700102-010101.emulecollection"
        );
    }
}
