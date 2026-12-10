// SPDX-License-Identifier: GPL-2.0-or-later
//! aMule's user events (`CUserEvents`, `ExternalCommand`): a command the
//! user sets for an event (a download completed, a chat started...), kept
//! in `amule.conf` under `/UserEvents/<Event>/`, run when it happens with
//! the event's values put in its `%VAR`s.
//!
//! Here, what is pure: the events and their variables, and the command
//! line split as wxWidgets splits it on Unix (`wxCMD_LINE_SPLIT_UNIX`).
//! Running it belongs to the program.

/// `CUserEvents::EventType`, in aMule's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    DownloadCompleted,
    NewChatSession,
    OutOfDiskSpace,
    ErrorOnCompletion,
}

impl Event {
    pub const ALL: [Event; 4] = [
        Event::DownloadCompleted,
        Event::NewChatSession,
        Event::OutOfDiskSpace,
        Event::ErrorOnCompletion,
    ];

    /// Its `amule.conf` key: `/UserEvents/<key>/...`.
    pub fn key(self) -> &'static str {
        match self {
            Event::DownloadCompleted => "DownloadCompleted",
            Event::NewChatSession => "NewChatSession",
            Event::OutOfDiskSpace => "OutOfDiskSpace",
            Event::ErrorOnCompletion => "ErrorOnCompletion",
        }
    }

    /// As aMule names it.
    pub fn name(self) -> &'static str {
        match self {
            Event::DownloadCompleted => "Download completed",
            Event::NewChatSession => "New chat session started",
            Event::OutOfDiskSpace => "Out of space",
            Event::ErrorOnCompletion => "Error on completion",
        }
    }

    /// The variables it fills, without their `%`.
    pub fn vars(self) -> &'static [&'static str] {
        match self {
            Event::DownloadCompleted => &["FILE", "NAME", "HASH", "SIZE", "DLACTIVETIME"],
            Event::NewChatSession => &["SENDER"],
            Event::OutOfDiskSpace => &["PARTITION"],
            Event::ErrorOnCompletion => &["FILE"],
        }
    }
}

/// `wxCmdLineParser::ConvertStringToArgs` with `wxCMD_LINE_SPLIT_UNIX`:
/// words split at blanks; a backslash takes the next character as it is
/// (but in single quotes); single quotes keep all, double quotes keep all
/// but a backslash's escape. Quotes do not end a word.
pub fn split(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = cmd.chars().peekable();
    #[derive(PartialEq)]
    enum Q {
        None,
        Single,
        Double,
    }
    let mut q = Q::None;
    while let Some(c) = chars.next() {
        match (&q, c) {
            (Q::Single, '\'') => q = Q::None,
            (Q::Single, c) => cur.push(c),
            (Q::Double, '"') => q = Q::None,
            (Q::Double, '\\') | (Q::None, '\\') => {
                in_word = true;
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            (Q::Double, c) => cur.push(c),
            (Q::None, '\'') => {
                q = Q::Single;
                in_word = true;
            }
            (Q::None, '"') => {
                q = Q::Double;
                in_word = true;
            }
            (Q::None, c) if c == ' ' || c == '\t' || c == '\n' || c == '\r' => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            (Q::None, c) => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Words at blanks, quotes and escapes kept together, as wx splits.
    #[test]
    fn a_command_is_split_as_wx_splits_it() {
        assert_eq!(
            split("notify-send  'Done'  %NAME"),
            ["notify-send", "Done", "%NAME"]
        );
        assert_eq!(
            split(r#"/opt/my\ tools/run "a \"b\" c" 'x\y'"#),
            ["/opt/my tools/run", r#"a "b" c"#, r"x\y"]
        );
        assert_eq!(split(r#"echo pre"fix"post ''"#), ["echo", "prefixpost", ""]);
        assert!(split("   ").is_empty());
    }

    /// Each event's key and variables, as `USEREVENTS_EVENTLIST` has them.
    #[test]
    fn the_events_are_amules() {
        assert_eq!(
            Event::ALL.map(Event::key),
            [
                "DownloadCompleted",
                "NewChatSession",
                "OutOfDiskSpace",
                "ErrorOnCompletion"
            ]
        );
        assert!(Event::DownloadCompleted.vars().contains(&"DLACTIVETIME"));
        assert_eq!(Event::NewChatSession.vars(), ["SENDER"]);
    }
}
