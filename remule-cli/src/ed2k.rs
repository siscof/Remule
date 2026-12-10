// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule ed2k`: aMule's `ed2k` tool (`ED2KLinkParser`). Links, and the
//! links of eMule collections, are handed to the client running on a
//! config directory (remuled or aMule) by appending them to its
//! `ED2KLinks` ([`remuled::links_file`]), which it reads within a second.
//! What a browser's ed2k link handler calls.

use std::path::{Path, PathBuf};

use ed2k_formats::collection;
use remule_core::link;

/// What `remule ed2k` was asked.
pub struct Ed2kArgs {
    pub links: Vec<String>,
    pub collections: Vec<PathBuf>,
    /// Collections only listed, nothing queued (`--list`).
    pub list: Vec<PathBuf>,
    pub category: u32,
    pub config: PathBuf,
}

/// `checkFileLink`, `checkServerLink`, `checkServerListLink`, and a
/// magnet the core can take as an ed2k link: whether the link is one to
/// hand over.
fn valid(l: &str) -> bool {
    if link::is_magnet(l) {
        return link::magnet_to_ed2k(l).is_some();
    }
    link::parse_any(l).is_ok()
}

/// The tool's main: every link checked, then the good ones queued under
/// the lock. An error when any was bad or a collection unreadable, as
/// the tool exits 1 then, the good ones queued all the same.
pub fn run(a: Ed2kArgs) -> Result<(), String> {
    let mut errors = Vec::new();
    for path in &a.list {
        match collection::open(path) {
            Some(links) => links.iter().for_each(|l| println!("{l}")),
            None => errors.push(format!("Invalid emulecollection file: {}", path.display())),
        }
    }
    let mut queue = Vec::new();
    for l in &a.links {
        if valid(l) {
            queue.push(l.clone());
        } else {
            errors.push(format!("Unknown or invalid link-type:\n\t{l}"));
        }
    }
    for path in &a.collections {
        match collection::open(path) {
            Some(links) => queue.extend(links),
            None => errors.push(format!("Invalid emulecollection file: {}", path.display())),
        }
    }
    if !queue.is_empty() {
        queue_links(&a.config, &queue, a.category)?;
        for _ in &queue {
            println!("Link successfully queued.");
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

fn queue_links(config: &Path, links: &[String], category: u32) -> Result<(), String> {
    std::fs::create_dir_all(config).map_err(|e| format!("{}: {e}", config.display()))?;
    remuled::links_file::append(config, links, category).map_err(|e| {
        format!(
            "ERROR! Failed to open {} for writing! ({e})",
            config.join(remuled::links_file::FILE).display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Good links and a collection's are queued, in category; a bad one
    /// is told and the rest queued all the same.
    #[test]
    fn links_are_queued_for_the_running_client() {
        let dir = std::env::temp_dir().join(format!("remule-ed2k-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = format!("ed2k://|file|one.iso|1000|{}|/", "ab".repeat(16));
        let in_coll = format!("ed2k://|file|two.iso|2000|{}|/", "cd".repeat(16));
        let coll = dir.join("c.emulecollection");
        std::fs::write(
            &coll,
            collection::write_text(std::slice::from_ref(&in_coll)),
        )
        .unwrap();
        let r = run(Ed2kArgs {
            links: vec![
                file.clone(),
                "ed2k://|server|1.2.3.4|4661|/".into(),
                "http://not.ed2k/".into(),
            ],
            collections: vec![coll],
            list: Vec::new(),
            category: 2,
            config: dir.clone(),
        });
        assert!(r.unwrap_err().contains("http://not.ed2k/"));
        assert_eq!(
            remuled::links_file::take(&dir).unwrap(),
            [
                (file, 2),
                ("ed2k://|server|1.2.3.4|4661|/".into(), 2),
                (in_coll, 2)
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
