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

/// `CastSecondsToHM`, as `%DLACTIVETIME` gives the time: "05 secs",
/// "4:05 mins", "1:02 hours", "2 days 03:04 hours".
pub fn seconds_to_hm(count: u64) -> String {
    if count < 60 {
        format!("{count:02} secs")
    } else if count < 3600 {
        format!("{}:{:02} mins", count / 60, count % 60)
    } else if count < 86_400 {
        format!("{}:{:02} hours", count / 3600, count % 3600 / 60)
    } else {
        format!(
            "{} days {:02}:{:02} hours",
            count / 86_400,
            count % 86_400 / 3600,
            count % 3600 / 60
        )
    }
}

/// Why a command was not run (`ExternalCommand::RejectionReason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    EmptyCommand,
    EmbeddedNul,
    ExecutableSubstitution,
    InterpreterSubstitution,
}

impl Rejection {
    /// `DescribeRejection`.
    pub fn describe(self) -> &'static str {
        match self {
            Rejection::EmptyCommand => "The command has no executable.",
            Rejection::EmbeddedNul => "The command template or an argument contains a NUL character.",
            Rejection::ExecutableSubstitution => "An event value cannot select the executable.",
            Rejection::InterpreterSubstitution => {
                "An event value would be used as interpreter code, a script name, or an unsupported launcher argument."
            }
        }
    }
}

/// `ProgramName`: the program's file name, lower-cased, `.exe`/`.com` off.
fn program_name(path: &str) -> String {
    let name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_lowercase();
    match name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".com"))
    {
        Some(n) => n.to_owned(),
        None => name,
    }
}

fn is_posix_shell(n: &str) -> bool {
    matches!(n, "sh" | "bash" | "dash" | "ash" | "ksh" | "mksh" | "zsh")
}

fn is_interpreter(n: &str) -> bool {
    is_posix_shell(n)
        || matches!(
            n,
            "fish" | "csh" | "tcsh" | "py" | "perl" | "ruby" | "node" | "nodejs" | "php" | "lua"
        )
        || n.starts_with("python")
}

fn is_prohibited_launcher(n: &str) -> bool {
    matches!(
        n,
        "cmd"
            | "command"
            | "powershell"
            | "pwsh"
            | "wscript"
            | "cscript"
            | "mshta"
            | "rundll32"
            | "regsvr32"
            | "env"
            | "busybox"
    )
}

/// `ProtectedArguments`: how many leading words no value may go into: the
/// program; an interpreter's script (or `sh -c`'s code); everything for a
/// launcher that could run what follows.
fn protected(args: &[String]) -> usize {
    let name = program_name(&args[0]);
    if is_prohibited_launcher(&name) {
        return usize::MAX;
    }
    if !is_interpreter(&name) {
        return 1;
    }
    if is_posix_shell(&name) && args.len() >= 3 && args[1] == "-c" {
        return 3;
    }
    if args.len() >= 2
        && !args[1].is_empty()
        && !args[1].starts_with('-')
        && !args[1].starts_with('+')
    {
        return 2;
    }
    usize::MAX
}

/// `ExternalCommand::Build`: the command split into its words, each
/// `%VAR` of `values` (given with its `%`) put in. A value may not choose
/// the program, nor become an interpreter's code or script, nor follow a
/// launcher; a NUL anywhere refuses the whole.
pub fn build(command: &str, values: &[(&str, &str)]) -> Result<Vec<String>, Rejection> {
    if command.contains('\0') {
        return Err(Rejection::EmbeddedNul);
    }
    let mut args = split(command);
    if args.first().is_none_or(|a| a.is_empty()) {
        return Err(Rejection::EmptyCommand);
    }
    let fixed = protected(&args);
    for (index, arg) in args.iter_mut().enumerate() {
        let mut out = String::new();
        let mut rest = arg.as_str();
        while !rest.is_empty() {
            let hit = if rest.starts_with('%') || rest.starts_with('$') {
                values
                    .iter()
                    .find(|(k, _)| !k.is_empty() && rest.starts_with(k))
            } else {
                None
            };
            match hit {
                Some((k, v)) => {
                    if index < fixed {
                        return Err(if index == 0 {
                            Rejection::ExecutableSubstitution
                        } else {
                            Rejection::InterpreterSubstitution
                        });
                    }
                    if v.contains('\0') {
                        return Err(Rejection::EmbeddedNul);
                    }
                    out.push_str(v);
                    rest = &rest[k.len()..];
                }
                None => {
                    let c = rest.chars().next().unwrap_or_default();
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        *arg = out;
    }
    Ok(args)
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

    /// Times as aMule writes them for %DLACTIVETIME.
    #[test]
    fn times_are_written_as_amule_writes_them() {
        assert_eq!(seconds_to_hm(5), "05 secs");
        assert_eq!(seconds_to_hm(245), "4:05 mins");
        assert_eq!(seconds_to_hm(90_061), "1 days 01:01 hours");
    }

    /// Values go into data words only, never as one word split again.
    #[test]
    fn values_go_where_they_may() {
        let v = [("%NAME", "a b; rm -rf ~"), ("%SIZE", "10")];
        assert_eq!(
            build("notify-send Done %NAME(%SIZE)", &v).unwrap(),
            ["notify-send", "Done", "a b; rm -rf ~(10)"]
        );
        assert_eq!(build("%NAME", &v), Err(Rejection::ExecutableSubstitution));
        assert_eq!(
            build("sh -c %NAME", &v),
            Err(Rejection::InterpreterSubstitution)
        );
        assert_eq!(
            build("sh -c 'echo \"$1\"' sh %NAME", &v).unwrap()[4],
            "a b; rm -rf ~"
        );
        assert_eq!(
            build("python3 %NAME", &v),
            Err(Rejection::InterpreterSubstitution)
        );
        assert_eq!(
            build("python3 hook.py %NAME", &v).unwrap()[2],
            "a b; rm -rf ~"
        );
        assert_eq!(
            build("env X=1 run %NAME", &v),
            Err(Rejection::InterpreterSubstitution)
        );
        assert_eq!(build("  ", &v), Err(Rejection::EmptyCommand));
        assert_eq!(
            build("run %NAME", &[("%NAME", "a\0b")]),
            Err(Rejection::EmbeddedNul)
        );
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
