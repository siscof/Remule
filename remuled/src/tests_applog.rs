// SPDX-License-Identifier: GPL-2.0-or-later
//! The log as External Connections read it.

use tracing::Level;

use crate::applog::{header, AppLog, MAX_LINES};

// 2026-11-19T18:30:09.123Z
const T: u64 = 1_795_113_009_123;

#[test]
fn lines_are_written_as_amules_logfile_replays_them() {
    assert_eq!(
        header(T, Level::INFO),
        "2026-11-19T18:30:09.123+00:00 INFO  "
    );
    assert_eq!(
        header(0, Level::ERROR),
        "1970-01-01T00:00:00.000+00:00 ERROR "
    );
    assert_eq!(
        header(951_782_400_000, Level::WARN),
        "2000-02-29T00:00:00.000+00:00 WARN  ",
        "a leap day"
    );
    let log = AppLog::default();
    log.push_at(T, Level::INFO, "hello");
    // Warnings and errors are marked as aMule marks what it shows in the
    // status bar.
    log.push_at(T, Level::WARN, "careful\r\nsecond line\n");
    assert_eq!(
        log.text(),
        concat!(
            " 2026-11-19T18:30:09.123+00:00 INFO  hello\n",
            "!2026-11-19T18:30:09.123+00:00 WARN  careful\n",
            "!2026-11-19T18:30:09.123+00:00 WARN  second line\n",
        )
    );
}

#[test]
fn each_reader_gets_what_it_has_not_seen() {
    let log = AppLog::default();
    let mut a = log.cursor();
    for i in 0..5 {
        log.push_at(T, Level::INFO, &format!("line {i}"));
    }
    // At most so many at a time, then the rest.
    let first = log.read(&mut a, 3);
    assert_eq!(first.len(), 3);
    assert!(first[0].ends_with("line 0\n"));
    let rest = log.read(&mut a, 100);
    assert_eq!(rest.len(), 2);
    assert!(log.read(&mut a, 100).is_empty());
    // A new reader starts at the start.
    let mut b = log.cursor();
    assert_eq!(log.read(&mut b, 100).len(), 5);
    // After a reset everyone starts over, from the reset's own line.
    log.reset();
    let after = log.read(&mut a, 100);
    assert_eq!(after.len(), 1);
    assert!(after[0].ends_with("Log has been reset\n"));
    assert_eq!(log.text().lines().count(), 1);
}

#[test]
fn old_lines_go_and_readers_skip_them() {
    let log = AppLog::default();
    let mut c = log.cursor();
    for i in 0..MAX_LINES + 10 {
        log.push_at(T, Level::INFO, &format!("{i}"));
    }
    assert_eq!(log.text().lines().count(), MAX_LINES);
    let got = log.read(&mut c, usize::MAX);
    assert_eq!(got.len(), MAX_LINES);
    assert!(got[0].ends_with(" 10\n"), "{}", got[0]);
}

#[test]
fn server_messages_are_kept_and_logged() {
    let log = AppLog::default();
    log.server_message("welcome");
    log.server_message("be nice");
    assert_eq!(log.server_text(false), "welcome\nbe nice\n");
    assert!(log.text().contains("ServerMessage: welcome"));
    assert_eq!(log.server_text(true), "welcome\nbe nice\n");
    assert_eq!(log.server_text(false), "");
}

/// `VerboseDebug`: our debug lines reach the log only when on and their
/// category is enabled (`/Debug/Cat_<name>`), other crates' never.
#[test]
fn debug_lines_are_logged_only_when_verbose() {
    let _categories = crate::applog::CATEGORIES_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use tracing_subscriber::layer::SubscriberExt;
    let sub = tracing_subscriber::registry().with(crate::applog::EcLogLayer);
    tracing::subscriber::with_default(sub, || {
        tracing::debug!(target: "remuled::test", "quiet-debug-7d1f");
        crate::applog::set_verbose(true);
        tracing::debug!(target: "remuled::test", "no-category-7d1f");
        crate::applog::set_enabled_categories(&["General", "No Such Category"]);
        assert_eq!(crate::applog::enabled_categories(), ["General"]);
        tracing::debug!(target: "remuled::test", "verbose-debug-7d1f");
        tracing::debug!(target: "remuled::ec_search", "other-category-7d1f");
        tracing::debug!(target: "hyper::client", "library-debug-7d1f");
        tracing::trace!(target: "remuled::test", "trace-7d1f");
        crate::applog::set_verbose(false);
        tracing::debug!(target: "remule_core::x", "quiet-again-7d1f");
        crate::applog::set_enabled_categories::<&str>(&[]);
    });
    let log = crate::applog::global().text();
    assert!(log.contains("verbose-debug-7d1f"), "{log}");
    for absent in [
        "quiet-debug-7d1f",
        "no-category-7d1f",
        "other-category-7d1f",
        "library-debug-7d1f",
        "trace-7d1f",
        "quiet-again-7d1f",
    ] {
        assert!(!log.contains(absent), "{absent}");
    }
}

/// Each module's lines go to one of aMule's categories, `General` for the
/// rest.
#[test]
fn modules_have_amules_categories() {
    use crate::applog::{category_of, CATEGORIES};
    assert_eq!(category_of("remuled::ec_search"), "Searching");
    assert_eq!(category_of("remuled::ec"), "External Connect");
    assert_eq!(category_of("remuled::ec_shared"), "KnownFileList");
    assert_eq!(category_of("ed2k_kad::node"), "Kademlia Main Thread");
    assert_eq!(category_of("remuled::client"), "General");
    assert_eq!(CATEGORIES.len(), 44, "aMule's 45 but GUI");
    assert!(!CATEGORIES.contains(&"GUI"));
}

/// `VerboseDebugLogfile`: debug lines kept out of the log External
/// Connections read.
#[test]
fn debug_lines_can_stay_out_of_the_ec_log() {
    let _categories = crate::applog::CATEGORIES_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use tracing_subscriber::layer::SubscriberExt;
    let sub = tracing_subscriber::registry().with(crate::applog::EcLogLayer);
    tracing::subscriber::with_default(sub, || {
        crate::applog::set_enabled_categories(&["Searching"]);
        crate::applog::set_verbose(true);
        crate::applog::set_verbose_logfile(true);
        tracing::debug!(target: "remuled::ec_search", "logfile-only-9c2e");
        crate::applog::set_verbose_logfile(false);
        tracing::debug!(target: "remuled::ec_search", "both-9c2e");
        crate::applog::set_verbose(false);
        crate::applog::set_enabled_categories::<&str>(&[]);
    });
    let log = crate::applog::global().text();
    assert!(!log.contains("logfile-only-9c2e"), "{log}");
    assert!(log.contains("both-9c2e"), "{log}");
}
