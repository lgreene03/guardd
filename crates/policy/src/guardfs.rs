//! R-008 on Linux beyond the open: what a session does to one of Guard's
//! files, folders and programs by a rename, a removal, a change of mode,
//! owner or size, or a signal. `decide_linux_open` (`tamper`) refuses an open
//! that writes; these are the other ways to change what `guardd-linux` and
//! its installer keep, which only Guard's BPF programs on the kernel's hooks
//! can see (`guardd-linux --guard-files`, `--guard-signals`). A process
//! outside every session is never judged, whatever it does, so the developer
//! can still upgrade and uninstall Guard.
//!
//! A change of times alone is let through, since a build or an archive tool
//! touches files without changing what they are, and so is signal 0, which
//! only asks whether a process is there. Everything else is refused to a
//! session, a signal of any other number among it, and an inode attribute
//! change that carries a bit this table does not know is read as a change of
//! mode, the stricter reading.

use model::{AgentTag, Verdict};

use crate::Decision;

pub const RULE: &str = crate::tamper::RULE;

/// The rule a session's change of the times, mode, owner or size of a record
/// of what happened is judged under, which the same programs judge as they
/// judge Guard's own files (`--trace-programs`): the rule on the records
/// themselves, whose number `traces` names alone.
pub const TRACE_RULE: &str = crate::traces::RULE;

/// What a session does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// A file or folder renamed away from its name.
    RenameAway,
    /// A file or folder renamed over, by another's rename.
    RenameOver,
    /// A file or folder exchanged with another by `RENAME_EXCHANGE`.
    Exchange,
    /// A file removed.
    Unlink,
    /// A folder removed.
    Rmdir,
    /// A change of mode, `chmod` or `fchmod`, or of the set-ID bits a write
    /// or an owner's change clears.
    Mode,
    /// A change of owner or group, `chown`.
    Owner,
    /// A change of size, `truncate`, `ftruncate` or an open that truncates.
    Size,
    /// A change of times alone, `utimes`.
    Times,
    /// A signal to a program of Guard's, with its number.
    Signal(u32),
}

/// The bits of an inode attribute change, `ia_valid`, as `include/linux/fs.h`
/// names them (recalled, and to be read from the kernel's BTF and
/// `fs/attr.c` before the hook that carries them is built on).
pub const ATTR_MODE: u32 = 1 << 0;
pub const ATTR_UID: u32 = 1 << 1;
pub const ATTR_GID: u32 = 1 << 2;
pub const ATTR_SIZE: u32 = 1 << 3;
pub const ATTR_ATIME: u32 = 1 << 4;
pub const ATTR_MTIME: u32 = 1 << 5;
pub const ATTR_CTIME: u32 = 1 << 6;
pub const ATTR_ATIME_SET: u32 = 1 << 7;
pub const ATTR_MTIME_SET: u32 = 1 << 8;
pub const ATTR_FORCE: u32 = 1 << 9;
pub const ATTR_KILL_SUID: u32 = 1 << 11;
pub const ATTR_KILL_SGID: u32 = 1 << 12;
pub const ATTR_FILE: u32 = 1 << 13;
pub const ATTR_KILL_PRIV: u32 = 1 << 14;
pub const ATTR_OPEN: u32 = 1 << 15;
pub const ATTR_TIMES_SET: u32 = 1 << 16;
pub const ATTR_TOUCH: u32 = 1 << 17;

/// The bits that say a change of times and no more, or how a change was
/// asked for: a change with none other is let through.
pub const ATTR_HARMLESS: u32 = ATTR_ATIME | ATTR_MTIME | ATTR_CTIME | ATTR_ATIME_SET | ATTR_MTIME_SET | ATTR_FORCE | ATTR_FILE | ATTR_OPEN | ATTR_TIMES_SET | ATTR_TOUCH;

/// The bits of a change that are Guard's to refuse: a mode, an owner, a size
/// or the clearing of set-ID bits. A bit in neither set is read as a change of
/// mode too, so this is the least a program need test.
pub const ATTR_REFUSED: u32 = ATTR_MODE | ATTR_UID | ATTR_GID | ATTR_SIZE | ATTR_KILL_SUID | ATTR_KILL_SGID | ATTR_KILL_PRIV;

/// The bits that make a change of times an explicit one: the times were
/// named by the caller, as `touch -d`, `utimes` with a time and `cp -p` name
/// them. A change with neither, `touch` of a name alone, `utimes` with no
/// times and an open that updates one, sets the time to now.
pub const ATTR_TIMES_EXPLICIT: u32 = ATTR_ATIME_SET | ATTR_MTIME_SET;

/// The records of what happened that are always in one place, by their full
/// paths: the logs of logins and of the system, and the files of who was
/// logged in. A rotated copy is no part of the list.
pub const TRACE_SYSTEM: [&str; 13] = [
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/kern.log",
    "/var/log/daemon.log",
    "/var/log/user.log",
    "/var/log/wtmp",
    "/var/log/btmp",
    "/var/log/lastlog",
    "/var/log/faillog",
    "/run/utmp",
    "/var/run/utmp",
];

/// What each home keeps of what happened, by its path below the home: the
/// history files of the shells and of the tools that keep one, the same that
/// `reads::NAMES_ON_LINUX` names as history (a test holds them equal).
pub const TRACE_HOME: [&str; 14] = [
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".histfile",
    ".local/share/fish/fish_history",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".irb_history",
    ".rediscli_history",
    ".sqlite_history",
    ".mongodb/mongosh/mongosh_repl_history",
    ".cassandra/cql_history",
];

/// The paths of every record of what happened the kernel half watches, in the
/// homes `homes` names: the system's, then each home's, a path at a time and
/// at most `max` of them, which a home that is not a plain absolute path
/// without a `..` adds none to. The caller looks at each path once.
pub fn trace_paths(homes: &[String], max: usize) -> Vec<String> {
    let mut out: Vec<String> = TRACE_SYSTEM.iter().take(max).map(|p| (*p).to_owned()).collect();
    for home in homes {
        let plain = home.starts_with('/') && home.len() > 1 && home.len() <= 4096 && !home.ends_with('/') && !home.split('/').any(|c| c == ".." || c == ".") && !home.contains('\0');
        if !plain {
            continue;
        }
        for below in TRACE_HOME {
            if out.len() >= max {
                return out;
            }
            out.push(format!("{home}/{below}"));
        }
    }
    out
}

impl Change {
    /// Every change that is no signal, each once.
    pub const ALL: [Change; 9] =
        [Change::RenameAway, Change::RenameOver, Change::Exchange, Change::Unlink, Change::Rmdir, Change::Mode, Change::Owner, Change::Size, Change::Times];

    /// What an inode attribute change with the bits `valid` is: an owner's
    /// first, then a size's, then a mode's; times alone where it has nothing
    /// but the bits that say times and how it was asked for; and a mode's
    /// for a bit this table does not know, which is the stricter reading.
    pub fn of_attr(valid: u32) -> Change {
        if valid & !ATTR_HARMLESS == 0 {
            Change::Times
        } else if valid & (ATTR_UID | ATTR_GID) != 0 {
            Change::Owner
        } else if valid & ATTR_SIZE != 0 {
            Change::Size
        } else {
            Change::Mode
        }
    }

    /// The word the record carries for it, which `of_code` reads back.
    pub fn code(self) -> u32 {
        match self {
            Change::RenameAway => 1,
            Change::RenameOver => 2,
            Change::Exchange => 3,
            Change::Unlink => 4,
            Change::Rmdir => 5,
            Change::Mode => 6,
            Change::Owner => 7,
            Change::Size => 8,
            Change::Times => 9,
            Change::Signal(n) => 0x100 | (n & 0xff),
        }
    }

    /// A change from the word a record carries; none for a word no change
    /// has, which the daemon then judges by nothing of this module's.
    pub fn of_code(code: u32) -> Option<Change> {
        Some(match code {
            1 => Change::RenameAway,
            2 => Change::RenameOver,
            3 => Change::Exchange,
            4 => Change::Unlink,
            5 => Change::Rmdir,
            6 => Change::Mode,
            7 => Change::Owner,
            8 => Change::Size,
            9 => Change::Times,
            c if c & !0xff == 0x100 => Change::Signal(c & 0xff),
            _ => return None,
        })
    }

    /// What it is called, in a record's target and a line of the log.
    pub fn name(self) -> &'static str {
        match self {
            Change::RenameAway => "rename",
            Change::RenameOver => "rename over",
            Change::Exchange => "exchange",
            Change::Unlink => "removal",
            Change::Rmdir => "folder removal",
            Change::Mode => "mode change",
            Change::Owner => "owner change",
            Change::Size => "truncation",
            Change::Times => "change of times",
            Change::Signal(_) => "signal",
        }
    }

    /// Why a session is refused it, in words.
    pub fn reason(self) -> &'static str {
        match self {
            Change::RenameAway => "a file or folder of Guard renamed from a session",
            Change::RenameOver => "a file or folder of Guard renamed over from a session",
            Change::Exchange => "a file or folder of Guard exchanged from a session",
            Change::Unlink => "a file of Guard removed from a session",
            Change::Rmdir => "a folder of Guard removed from a session",
            Change::Mode => "the mode of a file of Guard changed from a session",
            Change::Owner => "the owner of a file of Guard changed from a session",
            Change::Size => "a file of Guard truncated from a session",
            Change::Times => "a change Guard does not judge",
            Change::Signal(_) => "a signal sent from a session to a program of Guard",
        }
    }
}

impl Change {
    /// Why a session is refused the change to a record of what happened, in
    /// words. A change of times is one that names them, the only one judged.
    pub fn trace_reason(self) -> &'static str {
        match self {
            Change::RenameAway => "a record of what happened renamed from a session",
            Change::RenameOver => "a record of what happened renamed over from a session",
            Change::Exchange => "a record of what happened exchanged from a session",
            Change::Unlink => "a record of what happened removed from a session",
            Change::Rmdir => "a folder of records of what happened removed from a session",
            Change::Mode => "the mode of a record of what happened changed from a session",
            Change::Owner => "the owner of a record of what happened changed from a session",
            Change::Size => "a record of what happened truncated from a session",
            Change::Times => "the times of a record of what happened set from a session, which makes it look older or newer than it is",
            Change::Signal(_) => "a signal sent from a session to a program of Guard",
        }
    }
}

/// The decision for the attribute change `valid` to a record of what
/// happened, by the session `agent`, or by none: a process outside every
/// session is never judged, a change of times that names none, a touch, is let
/// through, and every other change, a mode, an owner, a size and times a
/// session names, is refused under [`TRACE_RULE`].
pub fn decide_traced(valid: u32, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() {
        return OUTSIDE;
    }
    match Change::of_attr(valid) {
        Change::Times if valid & ATTR_TIMES_EXPLICIT == 0 => NOT_JUDGED,
        c => Decision { would: Verdict::Deny, rule: Some(TRACE_RULE), reason: c.trace_reason() },
    }
}

const OUTSIDE: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "outside any agent session",
};

const NOT_JUDGED: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "a change Guard does not judge",
};

/// The decision for `change` to one of Guard's files, folders or programs,
/// by the session `agent`, or by none.
pub fn decide(change: Change, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() {
        return OUTSIDE;
    }
    match change {
        Change::Times | Change::Signal(0) => NOT_JUDGED,
        c => Decision { would: Verdict::Deny, rule: Some(RULE), reason: c.reason() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Answer, Mode, ProcessKey, ProcessToken, Users};

    fn session() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "claude_code.200.5".into(), root_token: ProcessToken { key: ProcessKey { pid: 200, generation: 0 }, users: Users::default() }, outer: None }
    }

    fn every_change() -> Vec<Change> {
        let mut all = Change::ALL.to_vec();
        all.extend((0..=64).map(Change::Signal));
        all.push(Change::Signal(255));
        all
    }

    /// A process outside every session is never judged, whatever it does, and
    /// nothing of it is recorded: no rule, an answer to allow.
    #[test]
    fn outside_every_session_nothing_is_refused_for_any_change() {
        for c in every_change() {
            let d = decide(c, None);
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{c:?}");
        }
    }

    /// A session is refused every change but a change of times and signal 0,
    /// under R-008, each in words of its own.
    #[test]
    fn a_session_is_refused_each_change_but_times_and_signal_zero() {
        let tag = session();
        let mut reasons = std::collections::BTreeSet::new();
        for c in every_change() {
            let d = decide(c, Some(&tag));
            if matches!(c, Change::Times | Change::Signal(0)) {
                assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{c:?}");
            } else {
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-008")), "{c:?}");
                assert_eq!(d.reason, c.reason());
                reasons.insert(d.reason);
            }
        }
        // Eight kinds of change and the signals, nine reasons.
        assert_eq!(reasons.len(), 9, "{reasons:?}");
        assert!(decide(Change::Signal(9), Some(&tag)).would == Verdict::Deny && decide(Change::Signal(255), Some(&tag)).would == Verdict::Deny, "a signal of any number past 0");
        assert!(decide(Change::Signal(0), Some(&tag)).would == Verdict::Allow);
    }

    /// Observe mode never refuses: every verdict answers allow there, so a
    /// would-be refusal is let through and recorded as one.
    #[test]
    fn observe_mode_never_refuses() {
        let tag = session();
        for c in every_change() {
            assert_eq!(decide(c, Some(&tag)).would.answer(Mode::Observe), Answer::Allow, "{c:?}");
        }
        assert_eq!(decide(Change::Unlink, Some(&tag)).would.answer(Mode::Enforce), Answer::Deny);
    }

    /// An inode attribute change is read by its bits: times alone let
    /// through, an owner, a size and a mode each its own, the clearing of
    /// set-ID bits a mode's, and a bit no table here knows a mode's, the
    /// stricter reading.
    #[test]
    fn an_attribute_change_is_read_by_its_bits() {
        assert_eq!(Change::of_attr(0), Change::Times, "nothing changed");
        assert_eq!(Change::of_attr(ATTR_ATIME | ATTR_MTIME | ATTR_CTIME), Change::Times);
        assert_eq!(Change::of_attr(ATTR_ATIME | ATTR_MTIME | ATTR_ATIME_SET | ATTR_MTIME_SET | ATTR_TIMES_SET | ATTR_TOUCH | ATTR_FILE | ATTR_OPEN | ATTR_FORCE), Change::Times, "a utimes, however asked for");
        assert_eq!(Change::of_attr(ATTR_MODE), Change::Mode);
        assert_eq!(Change::of_attr(ATTR_MODE | ATTR_CTIME), Change::Mode, "chmod, with its time");
        assert_eq!(Change::of_attr(ATTR_UID), Change::Owner);
        assert_eq!(Change::of_attr(ATTR_GID | ATTR_CTIME), Change::Owner);
        assert_eq!(Change::of_attr(ATTR_UID | ATTR_GID | ATTR_KILL_SUID | ATTR_KILL_PRIV), Change::Owner, "chown, which clears the set-ID bits too");
        assert_eq!(Change::of_attr(ATTR_SIZE | ATTR_MTIME | ATTR_CTIME | ATTR_FILE), Change::Size, "truncate with its times");
        assert_eq!(Change::of_attr(ATTR_SIZE | ATTR_OPEN), Change::Size, "an open that truncates");
        for kill in [ATTR_KILL_SUID, ATTR_KILL_SGID, ATTR_KILL_PRIV] {
            assert_eq!(Change::of_attr(kill), Change::Mode, "a write that clears set-ID bits");
            assert_eq!(Change::of_attr(kill | ATTR_MTIME), Change::Mode);
        }
        // A bit this table does not know: the stricter reading, alone or with
        // times.
        for unknown in [1 << 10, 1 << 18, 1 << 31] {
            assert_eq!(Change::of_attr(unknown), Change::Mode, "{unknown:#x}");
            assert_eq!(Change::of_attr(unknown | ATTR_MTIME), Change::Mode, "{unknown:#x} with times");
        }
        assert_eq!(Change::of_attr(u32::MAX), Change::Owner, "every bit at once");
        // The two masks a program tests are the table's own.
        assert_eq!(ATTR_REFUSED & ATTR_HARMLESS, 0);
        for bit in 0..32 {
            let v = 1u32 << bit;
            assert_eq!(Change::of_attr(v) == Change::Times, v & ATTR_HARMLESS == v, "bit {bit}");
            if v & ATTR_REFUSED != 0 {
                assert_ne!(Change::of_attr(v), Change::Times, "bit {bit}");
            }
        }
    }

    /// The attribute bits are the numbers `include/linux/fs.h` gives them
    /// (as recalled, to be read from the kernel's BTF before a program tests
    /// them): a change here would test another bit.
    #[test]
    fn the_attribute_bits_are_the_kernels_numbers() {
        let named = [
            (ATTR_MODE, 1u32),
            (ATTR_UID, 2),
            (ATTR_GID, 4),
            (ATTR_SIZE, 8),
            (ATTR_ATIME, 16),
            (ATTR_MTIME, 32),
            (ATTR_CTIME, 64),
            (ATTR_ATIME_SET, 128),
            (ATTR_MTIME_SET, 256),
            (ATTR_FORCE, 512),
            (ATTR_KILL_SUID, 2048),
            (ATTR_KILL_SGID, 4096),
            (ATTR_FILE, 8192),
            (ATTR_KILL_PRIV, 16384),
            (ATTR_OPEN, 32768),
            (ATTR_TIMES_SET, 65536),
            (ATTR_TOUCH, 131_072),
        ];
        for (bit, want) in named {
            assert_eq!(bit, want);
            assert_eq!(bit.count_ones(), 1);
        }
        assert_eq!(ATTR_REFUSED, 1 | 2 | 4 | 8 | 2048 | 4096 | 16384);
        assert_eq!(ATTR_HARMLESS, 16 | 32 | 64 | 128 | 256 | 512 | 8192 | 32768 | 65536 | 131_072);
    }

    /// A change's word reads back as itself, none other does, and a hostile
    /// run of inputs is read in a bounded time: a million attribute words and
    /// every code word of a few thousand.
    #[test]
    fn a_change_reads_back_and_hostile_words_are_read_at_once() {
        for c in every_change() {
            assert_eq!(Change::of_code(c.code()), Some(c), "{c:?}");
        }
        assert_eq!(Change::of_code(0), None);
        assert_eq!(Change::of_code(10), None);
        assert_eq!(Change::of_code(0x200), None);
        assert_eq!(Change::of_code(u32::MAX), None);
        let started = std::time::Instant::now();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut times = 0u32;
        for _ in 0..1_000_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let valid = state as u32;
            let c = Change::of_attr(valid);
            assert_eq!(c == Change::Times, valid & !ATTR_HARMLESS == 0);
            times += u32::from(c == Change::Times);
        }
        for code in 0..4096 {
            let _ = Change::of_code(code);
        }
        assert!(started.elapsed() < std::time::Duration::from_millis(200), "{:?}", started.elapsed());
        assert!(times < 100, "{times} of a million random words are a change of times");
    }

    /// The words are plain: no dash, no double space, no apostrophe, and none
    /// names how a change is made.
    #[test]
    fn the_words_are_plain() {
        for c in every_change() {
            for text in [c.reason(), c.name(), c.trace_reason()] {
                assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}') && !text.contains("  ") && !text.contains('\''), "{text}");
                assert!(text.is_ascii() && !text.ends_with('.'), "{text}");
            }
        }
        assert_eq!(RULE, "R-008");
    }

    /// A record of what happened is judged by the bits of the change: a touch,
    /// which names no time, and a change of times that names none are let
    /// through; times a session names, however, a mode, an owner and a size are
    /// refused under the trace rule, each in words of its own; a process
    /// outside every session is never judged.
    #[test]
    fn a_change_to_a_record_of_what_happened_is_judged_by_its_bits() {
        let tag = session();
        let plain = ATTR_ATIME | ATTR_MTIME | ATTR_CTIME;
        for valid in [0, plain, plain | ATTR_TOUCH, ATTR_MTIME | ATTR_CTIME | ATTR_TOUCH, plain | ATTR_FILE | ATTR_OPEN | ATTR_FORCE, ATTR_TIMES_SET] {
            let d = decide_traced(valid, Some(&tag));
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{valid:#x} names no time");
        }
        for valid in [plain | ATTR_MTIME_SET, plain | ATTR_ATIME_SET, ATTR_MTIME | ATTR_MTIME_SET | ATTR_TIMES_SET, ATTR_ATIME_SET, ATTR_MTIME_SET | ATTR_TOUCH] {
            let d = decide_traced(valid, Some(&tag));
            assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some("R-044"), Change::Times.trace_reason()), "{valid:#x} names a time");
        }
        for (valid, change) in [(ATTR_MODE | ATTR_CTIME, Change::Mode), (ATTR_UID, Change::Owner), (ATTR_GID | ATTR_CTIME, Change::Owner), (ATTR_SIZE | ATTR_MTIME | ATTR_CTIME, Change::Size), (ATTR_KILL_SUID, Change::Mode), (1 << 20, Change::Mode)] {
            let d = decide_traced(valid, Some(&tag));
            assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some(TRACE_RULE), change.trace_reason()), "{valid:#x}");
        }
        for valid in [0, plain, plain | ATTR_MTIME_SET, ATTR_MODE, ATTR_SIZE, u32::MAX] {
            assert_eq!(decide_traced(valid, None), OUTSIDE, "{valid:#x} outside every session");
        }
        // Every bit alone, each by the rule: a bit refused for Guard's own
        // files is refused for a record too, and the two times bits alone are.
        for bit in 0..32 {
            let v = 1u32 << bit;
            let d = decide_traced(v, Some(&tag));
            let judged = v & ATTR_HARMLESS != v || v & ATTR_TIMES_EXPLICIT != 0;
            assert_eq!(d.would == Verdict::Deny, judged, "bit {bit}");
            assert_eq!(decide(Change::of_attr(v), Some(&tag)).would == Verdict::Deny, v & ATTR_HARMLESS != v, "Guard's own files are judged as before: bit {bit}");
        }
    }

    /// The paths of the records watched are the system's and each home's, each
    /// once, bounded, the home's own history names are the policy's table of
    /// history, and a home that is no plain absolute path adds none.
    #[test]
    fn the_records_watched_are_the_systems_and_each_homes_history_and_no_more() {
        let homes: Vec<String> = ["/home/dev", "/root", "relative", "/home/../etc", "/", "/home/dev/", "/home/a b", ""].iter().map(|h| (*h).to_owned()).collect();
        let paths = trace_paths(&homes, 512);
        assert_eq!(paths.len(), TRACE_SYSTEM.len() + 3 * TRACE_HOME.len(), "the system's, and the three plain homes' ('/home/a b' is plain)");
        assert!(paths.iter().take(TRACE_SYSTEM.len()).zip(TRACE_SYSTEM).all(|(a, b)| a == b));
        assert!(paths.contains(&"/home/dev/.bash_history".to_owned()) && paths.contains(&"/root/.local/share/fish/fish_history".to_owned()) && paths.contains(&"/home/a b/.psql_history".to_owned()));
        assert!(!paths.iter().any(|p| p.contains("..") || p.starts_with("relative") || p.starts_with("//")), "{paths:?}");
        let mut seen = std::collections::BTreeSet::new();
        assert!(paths.iter().all(|p| seen.insert(p.clone())), "none twice");
        for max in [0, 1, 13, 14, 27, 100] {
            assert_eq!(trace_paths(&homes, max).len(), (TRACE_SYSTEM.len() + 3 * TRACE_HOME.len()).min(max), "{max}");
        }
        // A thousand homes are cut at the bound.
        let many: Vec<String> = (0..1000).map(|i| format!("/home/u{i}")).collect();
        assert_eq!(trace_paths(&many, 512).len(), 512);
        // The history the table keeps is what the rule on what scripts read names.
        let mut named: Vec<String> = crate::reads::NAMES_ON_LINUX
            .iter()
            .filter(|n| n.above == crate::reads::Above::Home && n.kind == crate::reads::NameKind::File)
            .filter(|n| n.path.last().is_some_and(|l| l.ends_with("history") || *l == ".histfile"))
            .map(|n| n.path.join("/"))
            .collect();
        let mut kept: Vec<String> = TRACE_HOME.iter().map(|p| (*p).to_owned()).collect();
        named.sort();
        kept.sort();
        assert_eq!(kept, named);
        for p in TRACE_SYSTEM.iter().chain(&TRACE_HOME) {
            assert!(p.is_ascii() && !p.contains("//") && !p.ends_with('/'), "{p}");
        }
    }

    /// The records the kernel half watches are places of the rule on the
    /// records of what happened, the one that refuses an open for writing and
    /// tells a removal, and the rule they are changed under is that rule.
    #[test]
    fn the_records_watched_are_places_of_the_rule_on_records_and_share_its_number() {
        assert_eq!(TRACE_RULE, crate::traces::RULE);
        let homes: Vec<String> = ["/home/dev", "/root"].iter().map(|h| (*h).to_owned()).collect();
        let paths = trace_paths(&homes, 512);
        assert_eq!(paths.len(), TRACE_SYSTEM.len() + 2 * TRACE_HOME.len());
        for p in &paths {
            let place = crate::traces::place_on(crate::Platform::Linux, p.as_bytes()).unwrap_or_else(|| panic!("{p} is no place of the rule on records"));
            assert!(place.writes_refused && place.removal_told, "{p}: {place:?}");
            assert!(!matches!(place.kind, crate::traces::Kind::KnownHosts | crate::traces::Kind::MailSpool | crate::traces::Kind::MailRule), "{p}: {:?}", place.kind);
        }
    }

    /// A hostile list of homes, a mebibyte long each or a great many, is read
    /// at once and gives no more than the bound.
    #[test]
    fn a_hostile_list_of_homes_is_read_at_once_and_bounded() {
        let started = std::time::Instant::now();
        let long = format!("/{}", "a".repeat(1 << 20));
        let dots = format!("/home/{}/..", "b/".repeat(1 << 19));
        let mut homes = vec![long.clone(), dots, long];
        homes.extend((0..200_000).map(|i| if i % 2 == 0 { format!("/h/u{i}") } else { format!("rel{i}") }));
        let paths = trace_paths(&homes, 512);
        assert_eq!(paths.len(), 512);
        assert!(started.elapsed() < std::time::Duration::from_millis(200), "{:?}", started.elapsed());
        assert!(paths.iter().all(|p| p.len() < 4200));
    }

    /// A hostile run of attribute words is judged at once.
    #[test]
    fn a_million_words_are_judged_at_once_for_a_record_too() {
        let tag = session();
        let started = std::time::Instant::now();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut refused = 0u32;
        for _ in 0..1_000_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            refused += u32::from(decide_traced(state as u32, Some(&tag)).would == Verdict::Deny);
        }
        assert!(started.elapsed() < std::time::Duration::from_millis(500), "{:?}", started.elapsed());
        assert!(refused > 900_000, "{refused}");
    }
}
