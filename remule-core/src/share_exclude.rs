// SPDX-License-Identifier: GPL-2.0-or-later
//! Files and folders left out of the shares by name (`CShareExcludeFilter`,
//! ShareExclude.cpp; `ExcludeSharePatterns` and
//! `ExcludeSharePatternsUseRegex`).
//!
//! In wildcard mode the patterns are split on `|` into globs (`*` and `?`,
//! as `wxMatchWild`), matched without regard to case. In regex mode the
//! whole string is one regex, `|` its own alternation, matched anywhere in
//! the name without regard to case. A regex that does not compile turns
//! the filter off rather than leaving everything out, as aMule does.
//!
//! aMule's regexes are Tcl's (`wxRE_ADVANCED`); these are the `regex`
//! crate's, which agree on the common forms (classes, anchors,
//! alternation, repetition) but not on every corner (backreferences).

/// `ShareExclude::kDefaultPatterns`: what `amule.conf` leaves out when it
/// says nothing.
pub const DEFAULT_PATTERNS: &str = ".DS_Store|._*|.Spotlight-V100|.Trashes|.fseventsd|\
    .DocumentRevisions-V100|.TemporaryItems|.apdisk|Thumbs.db|ehthumbs.db|desktop.ini|.directory|\
    *.doc|*.docx|*.docm|*.dot|*.dotx|*.dotm|*.xls|*.xlsx|*.xlsm|*.xlsb|*.xlt|*.xltx|*.xltm|*.xlam|\
    *.ppt|*.pptx|*.pptm|*.pot|*.potx|*.potm|*.pps|*.ppsx|*.ppsm|\
    *.odt|*.ott|*.ods|*.ots|*.odp|*.otp|*.odg|*.otg|*.odf|*.odb|*.rtf|*.csv|*.tsv";

#[derive(Debug, Clone, Default)]
enum Filter {
    /// Empty patterns, or a regex that did not compile.
    #[default]
    Off,
    /// Lowercased globs.
    Globs(Vec<Vec<char>>),
    Regex(regex::Regex),
}

/// A compiled `ExcludeSharePatterns`.
#[derive(Debug, Clone, Default)]
pub struct ShareExclude {
    patterns: String,
    use_regex: bool,
    filter: Filter,
}

impl PartialEq for ShareExclude {
    fn eq(&self, o: &Self) -> bool {
        self.patterns == o.patterns && self.use_regex == o.use_regex
    }
}
impl Eq for ShareExclude {}

impl ShareExclude {
    /// `Compile`.
    pub fn new(patterns: &str, use_regex: bool) -> ShareExclude {
        let trimmed = patterns.trim();
        let filter = if trimmed.is_empty() {
            Filter::Off
        } else if use_regex {
            match regex::RegexBuilder::new(trimmed)
                .case_insensitive(true)
                .build()
            {
                Ok(r) => Filter::Regex(r),
                // Fail open.
                Err(_) => Filter::Off,
            }
        } else {
            let globs: Vec<Vec<char>> = trimmed
                .split('|')
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(|g| g.to_lowercase().chars().collect())
                .collect();
            if globs.is_empty() {
                Filter::Off
            } else {
                Filter::Globs(globs)
            }
        };
        ShareExclude {
            patterns: patterns.to_owned(),
            use_regex,
            filter,
        }
    }

    /// aMule's default: [`DEFAULT_PATTERNS`] as globs.
    pub fn amule_default() -> ShareExclude {
        ShareExclude::new(DEFAULT_PATTERNS, false)
    }

    /// `IsActive`: whether it leaves anything out.
    pub fn is_active(&self) -> bool {
        !matches!(self.filter, Filter::Off)
    }

    /// `IsValid`: false for a regex that did not compile.
    pub fn is_valid(&self) -> bool {
        !(self.use_regex && !self.patterns.trim().is_empty() && !self.is_active())
    }

    /// `Matches`: whether a file or folder of this name is left out.
    pub fn matches(&self, name: &str) -> bool {
        match &self.filter {
            Filter::Off => false,
            Filter::Regex(r) => r.is_match(name),
            Filter::Globs(globs) => {
                let lower: Vec<char> = name.to_lowercase().chars().collect();
                globs.iter().any(|g| wild_match(g, &lower))
            }
        }
    }
}

/// `wxMatchWild`: `*` any run of characters, `?` any one; the rest as
/// itself.
fn wild_match(pat: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    // Where the last `*` was, and the text position it now stands for.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pat.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp + 1;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pat[p..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ShareExcludeTest: FilterMatchesGlobsCaseInsensitively.
    #[test]
    fn globs_match_case_ignored() {
        let f = ShareExclude::new(".unwanted|*Incomplete*", false);
        assert!(f.matches(".unwanted"));
        assert!(f.matches("My INCOMPLETE files"));
        assert!(!f.matches("Music"));
    }

    /// ShareExcludeTest: OfficeDocumentGlobsMatchExactExtensions.
    #[test]
    fn office_document_globs_match_exact_extensions() {
        let f = ShareExclude::amule_default();
        assert!(f.is_valid());
        for name in [
            "Letter.DOC",
            "letter.docx",
            "macro.DoCm",
            "template.dot",
            "template.dotx",
            "template.dotm",
            "budget.xls",
            "budget.xlsx",
            "macro.xlsm",
            "book.xlsb",
            "template.xlt",
            "template.xltx",
            "template.xltm",
            "addin.xlam",
            "slides.ppt",
            "slides.PPTX",
            "macro.pptm",
            "template.pot",
            "template.potx",
            "template.potm",
            "show.pps",
            "show.ppsx",
            "show.ppsm",
            "report.odt",
            "template.ott",
            "sheet.ods",
            "template.ots",
            "slides.odp",
            "template.otp",
            "drawing.odg",
            "template.otg",
            "formula.odf",
            "database.odb",
            "notes.rtf",
            "contacts.csv",
            "contacts.TSV",
        ] {
            assert!(f.matches(name), "{name}");
        }
        for name in [
            "music.mp3",
            "movie.mkv",
            "document.docx.zip",
            "docx",
            "report.docx.bak",
            "photo.jpeg",
            "README",
            "report.docx.exe",
        ] {
            assert!(!f.matches(name), "{name}");
        }
    }

    /// ShareExcludeTest: DefaultMetadataPatternsRemainExcluded.
    #[test]
    fn default_metadata_patterns_are_excluded() {
        let f = ShareExclude::amule_default();
        for name in [
            ".DS_Store",
            "._photo.jpg",
            ".Spotlight-V100",
            ".Trashes",
            ".fseventsd",
            ".DocumentRevisions-V100",
            ".TemporaryItems",
            ".apdisk",
            "Thumbs.db",
            "ehthumbs.db",
            "desktop.ini",
            ".directory",
        ] {
            assert!(f.matches(name), "{name}");
        }
        for name in [
            "download.part",
            "download.tmp",
            "download.!ut",
            "INCOMPLETE.bin",
            "report.docx.bak",
            "Thumbs.db.backup",
        ] {
            assert!(!f.matches(name), "{name}");
        }
    }

    #[test]
    fn globs_take_star_and_question_mark() {
        let f = ShareExclude::new(" *.tmp | file?.bin ||", false);
        assert!(f.matches("x.tmp"));
        assert!(f.matches(".tmp"));
        assert!(f.matches("file1.bin"));
        assert!(!f.matches("file12.bin"));
        assert!(!f.matches("x.tmpl"));
        let f = ShareExclude::new("a*b*c", false);
        assert!(f.matches("abc"));
        assert!(f.matches("aXbYbZc"));
        assert!(!f.matches("aXbYbZ"));
    }

    #[test]
    fn empty_patterns_leave_nothing_out() {
        for p in ["", "   ", "|", " | "] {
            let f = ShareExclude::new(p, false);
            assert!(!f.is_active());
            assert!(!f.matches(""));
            assert!(!f.matches("anything"));
        }
        assert!(!ShareExclude::new("", true).is_active());
        assert!(ShareExclude::new("", true).is_valid());
    }

    #[test]
    fn a_regex_is_one_pattern_found_anywhere_case_ignored() {
        let f = ShareExclude::new(r"\.(iso|img)$|^sample", true);
        assert!(f.is_active());
        assert!(f.matches("disc.ISO"));
        assert!(f.matches("Sample-movie.avi"));
        assert!(f.matches("my.img"));
        assert!(!f.matches("disc.iso.txt"));
        assert!(!f.matches("movie-sample.avi"));
        // Unanchored: anywhere in the name.
        assert!(ShareExclude::new("secret", true).matches("my-SECRET-file"));
    }

    #[test]
    fn a_bad_regex_turns_the_filter_off() {
        let f = ShareExclude::new("([unclosed", true);
        assert!(!f.is_active());
        assert!(!f.is_valid());
        assert!(!f.matches("([unclosed"));
        assert!(!f.matches("anything"));
    }

    #[test]
    fn equal_when_configured_alike() {
        assert_eq!(
            ShareExclude::new("*.a", false),
            ShareExclude::new("*.a", false)
        );
        assert_ne!(
            ShareExclude::new("*.a", false),
            ShareExclude::new("*.a", true)
        );
    }
}
