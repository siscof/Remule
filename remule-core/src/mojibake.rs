// SPDX-License-Identifier: GPL-2.0-or-later
//! Names whose UTF-8 was read as Latin-1 and encoded again, once or more
//! ("Ã©" for "é"): `RepairDoubleEncodedUTF8`, `RepairSearchResultFilename`
//! (StringFunctions.cpp).
//!
//! Up to four layers are undone. A layer is undone only when every
//! character of the name is a byte (U+0000 to U+00FF), there is at least
//! one UTF-8 lead followed by a continuation, and those bytes are strict
//! UTF-8 (no overlong forms, surrogates or values past U+10FFFF); else the
//! last good text is kept. A search result's name may also have been cut
//! short in the middle of a character: that tail is dropped, unless what is
//! left is plain ASCII (a Latin-1 "café" also ends in a possible lead).

/// `IncompleteUTF8TailLength`: how many bytes at the end make a UTF-8
/// sequence that was cut short (0 when none, or when they could never
/// have been one).
fn incomplete_tail(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let mut start = bytes.len() - 1;
    while start > 0 && bytes.len() - start < 4 && bytes[start] & 0xC0 == 0x80 {
        start -= 1;
    }
    let lead = bytes[start];
    let needed = match lead {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    };
    let available = bytes.len() - start;
    if available >= needed {
        return 0;
    }
    if available > 1 {
        let second = bytes[start + 1];
        if (lead == 0xE0 && second < 0xA0)
            || (lead == 0xED && second >= 0xA0)
            || (lead == 0xF0 && second < 0x90)
            || (lead == 0xF4 && second >= 0x90)
        {
            return 0;
        }
    }
    available
}

/// `RepairDoubleEncodedUTF8`
pub fn repair_double_encoded_utf8(name: &str, allow_truncated_tail: bool) -> String {
    let mut current = name.to_owned();
    for _ in 0..4 {
        let mut bytes = Vec::with_capacity(current.len());
        let mut has_sequence = false;
        let mut previous = 0u32;
        for c in current.chars() {
            let ch = c as u32;
            if ch > 0xFF
                || ch >= 0xF5
                || (previous == 0xED && (0xA0..=0xBF).contains(&ch))
                || (previous == 0xF4 && (0x90..=0xBF).contains(&ch))
            {
                return current;
            }
            if (0xC2..=0xF4).contains(&previous) && (0x80..=0xBF).contains(&ch) {
                has_sequence = true;
            }
            bytes.push(ch as u8);
            previous = ch;
        }
        if !has_sequence {
            break;
        }
        let tail = if allow_truncated_tail {
            incomplete_tail(&bytes)
        } else {
            0
        };
        let length = bytes.len() - tail;
        // Strict: overlong forms and surrogates are refused as well.
        let Ok(decoded) = std::str::from_utf8(&bytes[..length]) else {
            break;
        };
        if decoded.is_empty() {
            break;
        }
        // An ASCII prefix alone is no evidence of damaged UTF-8.
        if tail != 0 && decoded.is_ascii() {
            break;
        }
        current = decoded.to_owned();
    }
    current
}

/// `RepairSearchResultFilename`: as above, a cut-short tail dropped.
pub fn repair_search_result_filename(name: &str) -> String {
    repair_double_encoded_utf8(name, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UTF-8 read as Latin-1, `times` over.
    fn mangle(s: &str, times: usize) -> String {
        let mut s = s.to_owned();
        for _ in 0..times {
            s = s.bytes().map(char::from).collect();
        }
        s
    }

    #[test]
    fn layers_are_undone() {
        assert_eq!(repair_search_result_filename("Ã©tÃ©.mp3"), "été.mp3");
        for n in 1..=4 {
            assert_eq!(
                repair_search_result_filename(&mangle("日本語 Ünïcödé.avi", n)),
                "日本語 Ünïcödé.avi",
                "{n} layers"
            );
        }
        // A fifth is beyond what is undone.
        let five = mangle("é", 5);
        assert_eq!(repair_search_result_filename(&five), mangle("é", 1));
    }

    #[test]
    fn good_names_are_left_alone() {
        for s in [
            "plain.txt",
            "café",
            "été.mp3",
            "日本語.avi",
            "naïve ½ ¾",
            "Ã",
        ] {
            assert_eq!(repair_search_result_filename(s), s);
        }
        // Not strict UTF-8: an overlong form, a surrogate.
        let overlong = "\u{C0}\u{AF}x";
        assert_eq!(repair_search_result_filename(overlong), overlong);
        let surrogate = "\u{ED}\u{A0}\u{80}";
        assert_eq!(repair_search_result_filename(surrogate), surrogate);
    }

    #[test]
    fn a_cut_short_tail_is_dropped_for_search_results() {
        // "abé" + the first two bytes of "日", read as Latin-1.
        let mut bytes = "abé".as_bytes().to_vec();
        bytes.extend_from_slice(&"日".as_bytes()[..2]);
        let cut: String = bytes.iter().map(|&b| char::from(b)).collect();
        assert_eq!(repair_search_result_filename(&cut), "abé");
        assert_eq!(
            repair_double_encoded_utf8(&cut, false),
            cut,
            "not elsewhere"
        );
        // A Latin-1 name ending in a possible lead stays as it is.
        assert_eq!(repair_search_result_filename("caf\u{E9}"), "caf\u{E9}");
    }
}
