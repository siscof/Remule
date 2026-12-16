// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule hash -p`'s links read back by remule's own link reader.

use ed2k_types::ed2k::PARTSIZE;

#[test]
fn part_hash_links_are_read_back() {
    // Exactly one part: ed2k adds an empty part, so there are two hashes.
    for size in [PARTSIZE, PARTSIZE * 2 + 7] {
        let data = vec![7u8; size as usize];
        let h = ed2k_hash::hash_reader(std::io::Cursor::new(&data)).unwrap();
        let link = h.ed2k_link_with_parts("f.bin");
        assert!(link.contains("|p="), "{link}");
        let parsed = remule_core::link::parse(&link).unwrap();
        assert_eq!(parsed.hash, h.ed2k, "{link}");
        assert_eq!(parsed.size, size);
        assert_eq!(
            parsed.aich.map(|a| a.to_string()),
            h.aich_root.map(|r| r.to_string())
        );
    }
}
