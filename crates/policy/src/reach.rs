//! Another process's memory or control, taken from a session, rule R-033.
//! A process that holds another's task port, or attaches to it, or has it
//! suspended, can read what it holds and make it run code of its own, in a
//! program Guard does not judge. No session may do that to a process outside
//! itself: its own processes, and those of a session inside it, are its own,
//! as an agent's scripts are, the same test as R-029's.
//!
//! On macOS the task control port, the task read port and a suspend, resume
//! or socket shutdown are authorisation events (`ESMessage.h`,
//! `es_event_get_task_t`, `es_event_get_task_read_t` and
//! `es_event_proc_suspend_resume_t`), so they can be refused; a trace attach
//! and a remote thread creation are notify only, so they can only be told.
//! On Linux the attach family is one kernel check, and a core-dumping signal
//! another, both decided by Guard's BPF programs. This module holds the
//! rule's words and its decision by sessions, which those hosts' tests are
//! held to; it never judges a process outside every session.

use model::{AgentTag, Verdict};

use crate::footholds::Setting;
use crate::{Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-033";

/// The signals that end or pause a program on macOS, by its numbers, where the
/// program does not handle them: `SIGINT`, `SIGABRT`, `SIGKILL`, `SIGTERM` and
/// `SIGSTOP`. `SIGHUP` has many a server read its settings again and `SIGQUIT`
/// has Java print its threads, both ordinary work, so neither is one.
pub const STOP_SIGNALS: [i32; 5] = [2, 6, 9, 15, 17];

/// Whether `sig` is one of [`STOP_SIGNALS`].
pub fn stops(sig: i32) -> bool {
    STOP_SIGNALS.contains(&sig)
}

/// The decision for a signal `sig` on macOS from `agent`'s session to a process
/// that is in the same root session (`same_session`) or not: one that stops a
/// program outside it is let through and told, since a developer asks an agent
/// to stop a program as ordinary work.
pub fn decide_stop(sig: i32, agent: Option<&AgentTag>, same_session: bool) -> Decision {
    match agent {
        Some(_) if stops(sig) && !same_session => {
            Decision { would: Verdict::Log, rule: Some(RULE), reason: "a program outside the session stopped by a signal from the session" }
        }
        _ => Decision::ALLOW,
    }
}

/// What the stop of the program at `path` is counted as: its application, or
/// the program itself.
pub fn stopped_program(path: &str) -> &str {
    path.find(".app/").map_or(path, |at| &path[..at + ".app".len()])
}

/// What a block of the rule says is kept: another process, whose memory or
/// control no session may take. Tier 0, so no exception or pause uncovers it.
pub const PROTECTED: Protected = Protected { rule: RULE, what: "another process", credential: Credential::OtherProcess, tier: Tier::Zero };

/// The ways a session reaches another process's memory or control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Its task control port, which runs code in it and reads it.
    TaskPort = 1,
    /// Its task read port, which reads its memory.
    ReadPort = 2,
    /// A suspend, a resume or a shutdown of its sockets.
    Suspend = 3,
    /// An attach by `ptrace`, a read of its memory or a copy of one of its
    /// descriptors, which Linux decides at one check.
    Attach = 4,
    /// A signal that makes it dump its memory, on Linux.
    DumpSignal = 5,
    /// A raise of its core limit, on Linux.
    CoreLimit = 6,
}

/// Every route, in its number's order.
pub const ROUTES: [Route; 6] = [Route::TaskPort, Route::ReadPort, Route::Suspend, Route::Attach, Route::DumpSignal, Route::CoreLimit];

impl Route {
    /// The route by its number, as a record writes it.
    pub fn from_u32(v: u32) -> Option<Route> {
        ROUTES.into_iter().find(|r| *r as u32 == v)
    }

    /// The route a record's arguments name, by [`Route::name`].
    pub fn from_name(name: &str) -> Option<Route> {
        ROUTES.into_iter().find(|r| r.name() == name)
    }

    /// Its name in a record's arguments.
    pub fn name(self) -> &'static str {
        match self {
            Route::TaskPort => "task_port",
            Route::ReadPort => "read_port",
            Route::Suspend => "suspend",
            Route::Attach => "attach",
            Route::DumpSignal => "dump_signal",
            Route::CoreLimit => "core_limit",
        }
    }

    /// Why it is refused, in words a line ends with.
    pub fn reason(self) -> &'static str {
        match self {
            Route::TaskPort => "the control port of a process outside the session, which would let the session read it and run code in it",
            Route::ReadPort => "the read port of a process outside the session, which would let the session read what it holds",
            Route::Suspend => "a process outside the session suspended, resumed or cut off from its sockets by the session",
            Route::Attach => "a process outside the session attached to, read or its descriptors copied by the session",
            Route::DumpSignal => "a signal from the session that makes a process outside it dump its memory, which can hold what the developer has open",
            Route::CoreLimit => "the core limit of a process outside the session raised by the session, so that a dump of its memory can be had",
        }
    }
}

/// The signals that make a process dump its memory: `SIGQUIT`, `SIGILL`,
/// `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGSEGV`, `SIGXCPU`, `SIGXFSZ`
/// and `SIGSYS`, the kernel's `SIG_KERNEL_COREDUMP_MASK` where an
/// architecture has no `SIGEMT`, by the numbers x86_64 and aarch64 share. A
/// build for either Linux target checks them against `libc`'s. No other
/// signal is ever refused: `SIGTERM` and `SIGKILL` stay allowed.
pub const DUMP_SIGNALS: [u32; 10] = [3, 4, 5, 6, 7, 8, 11, 24, 25, 31];

/// Whether `sig` is one of [`DUMP_SIGNALS`].
pub fn is_dump_signal(sig: u32) -> bool {
    DUMP_SIGNALS.contains(&sig)
}

/// Every route that passes the attach-mode check, as a status names them:
/// the ones Linux's own source gives it, `ptrace`'s attach and seize, a
/// read or write of `/proc/PID/mem`, `process_vm_readv` and
/// `process_vm_writev`, and `pidfd_getfd`; a read of `/proc/PID/syscall`,
/// `/proc/PID/stack` or `/proc/PID/personality`, which ask it through
/// `lock_trace` (`fs/proc/base.c`, 6.8); and `perf_event_open` with sigtrap,
/// for a caller without `CAP_PERFMON` and `CAP_KILL` (`kernel/events/core.c`,
/// 6.8).
pub const ATTACH_ROUTES: &str = "ptrace, /proc/PID/mem, process_vm_readv, process_vm_writev, pidfd_getfd, a read of /proc/PID/syscall, /proc/PID/stack or \
     /proc/PID/personality, and perf_event_open with sigtrap";

/// How a session can have a process outside it dump its memory with no
/// signal Guard's signal program sees: its CPU or file-size limit lowered,
/// by `prlimit`, so that the kernel raises `SIGXCPU` (`update_rlimit_cpu`,
/// `check_rlimit`, `kernel/time/posix-cpu-timers.c`, 6.8) or `SIGXFSZ`
/// (`inode_newsize_ok`, `fs/attr.c`) in it itself, a signal sent by
/// `send_signal_locked` or `send_sig_info`, neither of which calls
/// `check_kill_permission` and so the hook (`kernel/signal.c`); or any signal routed
/// through a file's owner, `F_SETOWN` with `F_SETSIG`, which
/// `send_sigio_to_task` (`fs/fcntl.c`, 6.8) sends past `security_task_kill`,
/// asking `security_file_send_sigiotask` alone. Neither is judged until the
/// programs for them are built, after the lock order is shown.
pub const DUMP_UNSEEN: &str = "by lowering its CPU or file-size limit, which makes the kernel raise SIGXCPU or SIGXFSZ in it when it passes the limit, or by \
     routing a signal through the owner of a file, F_SETOWN with F_SETSIG, which another kernel hook judges";

/// What the rule refuses, in one sentence, whichever the route.
pub const REASON: &str = "the memory or control of a process outside the session, which can hold what the developer has open and would let \
     the session run code in a program Guard does not judge";

/// What every refusal under this rule says, after what was refused.
pub const TOLD: &str = "Guard keeps a session from debugging, reading or controlling a process outside itself; if it was meant, do it outside the session";

/// The decision for `route` taken on a process in `target`'s session, or in
/// none, by a process in `caller`'s, or in none. A caller outside every
/// session is never refused.
pub fn decide(caller: Option<&AgentTag>, target: Option<&AgentTag>, route: Route) -> Decision {
    match caller {
        Some(c) if !crate::environ::within(c, target) => refused(route),
        _ => Decision::ALLOW,
    }
}

/// The decision for signal `sig` sent to a process in `target`'s session, or
/// in none, from `caller`'s: [`decide`] for the route [`Route::DumpSignal`]
/// where the signal is one of [`DUMP_SIGNALS`], and allowed for every other,
/// signal 0 and a signal outside 1 to 64 among them.
pub fn decide_signal(caller: Option<&AgentTag>, target: Option<&AgentTag>, sig: u32) -> Decision {
    if is_dump_signal(sig) { decide(caller, target, Route::DumpSignal) } else { Decision::ALLOW }
}

/// A refusal under this rule, for `route`.
pub fn refused(route: Route) -> Decision {
    Decision { would: Verdict::Deny, rule: Some(RULE), reason: route.reason() }
}

/// How many processes one told record may say were asked about: a session's
/// run of a tool of Apple's that lists every process of the account asks
/// about each, and what it asks of programs of Apple's is told as one record,
/// not one for each. Past it a record says at least this many.
pub const MANY: u32 = 4096;

/// What a record of the rule says of its route in one string, as a block
/// carries it: the route's name, and after a space how many processes were
/// asked about where it was more than one.
pub fn detail(route: Route, asked: u32) -> String {
    match asked {
        0 | 1 => route.name().to_owned(),
        n => format!("{} {}", route.name(), n.min(MANY)),
    }
}

/// How many processes, beyond the first, a told record of many names.
pub const EXAMPLES: usize = 2;

/// What stands between a detail's route and count and each example in it.
const SEPARATOR: char = '\u{1f}';

/// Whether `e` may be repeated as an example: a path of a program, so one
/// line, none empty and none long.
fn example_ok(e: &str) -> bool {
    let odd = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    !e.is_empty() && e.len() <= 200 && !e.chars().any(odd)
}

/// A record's arguments as [`detail`] says them: the route's name, then
/// optionally how many processes were asked about and, where that was many,
/// up to [`EXAMPLES`] of their programs, and nothing else. None for any other
/// shape, and an example that is not one line is left out, so nothing a
/// session chose is repeated unclean.
pub fn detail_of(args: &[String]) -> Option<String> {
    let route = Route::from_name(args.first()?)?;
    match args.len() {
        1 => Some(route.name().to_owned()),
        2..=4 => {
            let asked: u32 = args[1].parse().ok()?;
            if asked < 2 && args.len() > 2 {
                return None;
            }
            let mut d = detail(route, asked);
            for e in args[2..].iter().filter(|e| example_ok(e)) {
                d.push(SEPARATOR);
                d.push_str(e);
            }
            Some(d)
        }
        _ => None,
    }
}

/// A block's detail read back: the route, and how many processes were asked
/// about, one where it says none.
pub fn parse_detail(detail: &str) -> Option<(Route, u32)> {
    let head = detail.split(SEPARATOR).next()?;
    let (name, asked) = match head.split_once(' ') {
        Some((name, n)) => (name, n.parse::<u32>().ok().filter(|n| (2..=MANY).contains(n))?),
        None => (head, 1),
    };
    Some((Route::from_name(name)?, asked))
}

/// The programs a block's detail names as examples of the many asked about,
/// at most [`EXAMPLES`], each one line.
pub fn examples_of(detail: &str) -> Vec<&str> {
    detail.split(SEPARATOR).skip(1).filter(|e| example_ok(e)).take(EXAMPLES).collect()
}

/// Whether a program is one that lists every process and so asks for the read
/// port of each: `ps` or `top`, as Apple signed it, `platform` the system's
/// own word that it is. Neither can be made to show what the port gives of a
/// process's memory. Of the tools an agent's everyday work runs, no other was
/// seen to ask in a macOS VM.
pub fn lists(platform: bool, signing_id: Option<&str>) -> bool {
    platform && matches!(signing_id, Some("com.apple.ps" | "com.apple.top"))
}

/// What a session's `ps` comes to when the task read port is told: one
/// record, never a refusal.
pub const ENUMERATORS_TOLD: &str = "A tool of Apple's that asks about many processes at once, as ps and top do, has what it asks of programs of Apple's \
     told as one record for the session, saying how many it asked about and naming some, and is never counted as a refusal. Every other request is \
     told on a record of its own: one from a program of the session's own, and one about a process that is not Apple's or was made to be debugged.";

/// What it comes to when the task read port is refused.
pub const ENUMERATORS_REFUSED: &str = "Apple's ps and top, which ask about every process they list and cannot show its memory, are let through and recorded, \
     and never counted as a refusal. Any other program's request is refused, recorded and counted towards the probing tripwire.";

/// What it comes to for the control port and suspension when they are told.
pub const TOLD_CONTROL: &str = "What the setting tells is counted apart and never towards the probing tripwire, which counts refusals.";

/// What the rule says of how a tool that asks about many processes, and what
/// is told, is treated, for the words of `guard status` and `guard coverage`
/// and the start line: by the settings, so that each says only what is so.
/// Nothing while the rule is off or the read port is not judged and the rest
/// is refused.
pub fn treatment(setting: Setting, read_port: Setting) -> Vec<&'static str> {
    if setting == Setting::Off {
        return Vec::new();
    }
    let mut out = Vec::new();
    match read_port {
        Setting::Told => out.push(ENUMERATORS_TOLD),
        Setting::Refused => out.push(ENUMERATORS_REFUSED),
        Setting::Off => {}
    }
    if setting == Setting::Told {
        out.push(TOLD_CONTROL);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environ::{self, Entry};
    use model::{AgentKind, Outer, ProcessToken};

    fn tag(kind: AgentKind, pid: u32, outer: Option<&AgentTag>) -> AgentTag {
        AgentTag { kind, session: format!("{pid}.1"), root_token: ProcessToken::for_test(pid, 1), outer: outer.map(|o| Outer { kind: o.kind, session: o.session.clone(), outside: None }) }
    }

    const KINDS: [AgentKind; 17] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::InstallScript,
        AgentKind::SelfTest,
        AgentKind::BuildScript,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
        AgentKind::CursorAgent,
        AgentKind::Aider,
        AgentKind::KiroCli,
        AgentKind::Cline,
        AgentKind::OpenClaw,
        AgentKind::CiStep,
        AgentKind::Remote,
        AgentKind::Content,
        AgentKind::Exposed,
    ];

    #[test]
    fn only_apples_ps_and_top_list() {
        assert!(lists(true, Some("com.apple.ps")) && lists(true, Some("com.apple.top")));
        for id in ["com.apple.vmmap", "com.apple.heap", "com.apple.sample", "com.apple.leaks", "com.apple.lldb", "com.apple.ps2", "ps", ""] {
            assert!(!lists(true, Some(id)), "{id}");
        }
        assert!(!lists(false, Some("com.apple.ps")) && !lists(true, None), "a program that only claims to be one");
    }

    /// Every kind is listed, so a new one cannot slip past the tests below.
    #[test]
    fn the_kinds_listed_are_every_kind() {
        for k in KINDS {
            match k {
                AgentKind::ClaudeCode
                | AgentKind::Codex
                | AgentKind::InstallScript
                | AgentKind::SelfTest
                | AgentKind::BuildScript
                | AgentKind::GeminiCli
                | AgentKind::CopilotCli
                | AgentKind::OpenCode
                | AgentKind::CursorAgent
                | AgentKind::Aider
                | AgentKind::KiroCli
                | AgentKind::Cline
                | AgentKind::OpenClaw
                | AgentKind::CiStep
                | AgentKind::Remote
                | AgentKind::Content
                | AgentKind::Exposed => {}
            }
        }
        for (i, a) in KINDS.iter().enumerate() {
            assert!(!KINDS[i + 1..].contains(a), "{a:?} twice");
        }
    }

    /// A signal that stops a program outside the session is told and never
    /// refused, whatever kind the session is; any other signal, one inside the
    /// session and one from outside every session are not.
    #[test]
    fn a_signal_that_stops_a_program_outside_the_session_is_told() {
        for kind in KINDS {
            let agent = tag(kind, 700, None);
            for sig in 0..=64 {
                let d = decide_stop(sig, Some(&agent), false);
                let want = if [2, 6, 9, 15, 17].contains(&sig) { (Verdict::Log, Some("R-033")) } else { (Verdict::Allow, None) };
                assert_eq!((d.would, d.rule), want, "{kind:?} {sig}");
                assert_eq!(decide_stop(sig, Some(&agent), true), Decision::ALLOW, "its own: {sig}");
                assert_eq!(decide_stop(sig, None, false), Decision::ALLOW, "the developer's: {sig}");
            }
        }
    }

    /// A program is counted by its application where it is in one, so that an
    /// application's helpers are told once with it.
    #[test]
    fn a_stopped_program_is_counted_by_its_application() {
        let slack = "/Applications/Slack.app";
        assert_eq!(stopped_program("/Applications/Slack.app/Contents/MacOS/Slack"), slack);
        assert_eq!(stopped_program("/Applications/Slack.app/Contents/Frameworks/Slack Helper.app/Contents/MacOS/Slack Helper"), slack);
        for own in ["/opt/homebrew/bin/node", "/Users/dev/w/my.app", "", "/Users/dev/é.application/x"] {
            assert_eq!(stopped_program(own), own);
        }
    }

    /// The routes are numbered as a record writes them, one to six, with no
    /// other number a route.
    #[test]
    fn the_routes_are_numbered_one_to_six() {
        for (i, r) in ROUTES.into_iter().enumerate() {
            assert_eq!(r as u32, u32::try_from(i).unwrap() + 1);
            assert_eq!(Route::from_u32(r as u32), Some(r));
            assert!(!r.reason().is_empty());
            assert!(r.name().bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "{}", r.name());
        }
        let names: std::collections::HashSet<_> = ROUTES.iter().map(|r| r.name()).collect();
        assert_eq!(names.len(), ROUTES.len(), "a name for each route alone");
        for r in ROUTES {
            assert_eq!(Route::from_name(r.name()), Some(r));
        }
        assert_eq!((Route::from_name(""), Route::from_name("task"), Route::from_name("TASK_PORT")), (None, None, None));
        assert_eq!((PROTECTED.rule, PROTECTED.tier, PROTECTED.credential.name()), (RULE, Tier::Zero, "other_process"));
    }

    /// A record says its route, and for a tool that asked about many
    /// processes how many, in one string that reads back whole; a count
    /// that is none, one or past the bound is not trusted, and nothing a
    /// session chose is ever repeated.
    #[test]
    fn a_detail_names_the_route_and_how_many_were_asked_about() {
        assert_eq!(detail(Route::ReadPort, 1), "read_port");
        assert_eq!(detail(Route::ReadPort, 0), "read_port");
        assert_eq!(detail(Route::ReadPort, 484), "read_port 484");
        assert_eq!(detail(Route::ReadPort, MANY + 7), format!("read_port {MANY}"));
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(detail_of(&args(&["read_port"])).as_deref(), Some("read_port"));
        assert_eq!(detail_of(&args(&["read_port", "484"])).as_deref(), Some("read_port 484"));
        assert_eq!(detail_of(&args(&["read_port", "1"])).as_deref(), Some("read_port"));
        for bad in [&[][..], &["anything"], &["read_port", "x"], &["read_port", "-1"], &["read_port", "4", "a", "b", "c"], &["task", "4"]] {
            assert_eq!(detail_of(&args(bad)), None, "{bad:?}");
        }
        assert_eq!(parse_detail("task_port"), Some((Route::TaskPort, 1)));
        assert_eq!(parse_detail("read_port 484"), Some((Route::ReadPort, 484)));
        assert_eq!(parse_detail(&format!("read_port {MANY}")), Some((Route::ReadPort, MANY)));
        for bad in ["", "read_port 1", "read_port 0", "read_port 4097", "read_port x", "read_port 4 5", "nothing 4", " read_port"] {
            assert_eq!(parse_detail(bad), None, "{bad:?}");
        }
        for r in ROUTES {
            assert_eq!(parse_detail(&detail(r, 12)), Some((r, 12)));
        }
        assert_eq!((Route::from_u32(0), Route::from_u32(7)), (None, None));
    }

    /// A told burst names a few of the programs it covered, in its
    /// arguments and its detail, which read back whole; an example that is
    /// not one short line is left out, and examples without a count of many
    /// are no detail at all.
    #[test]
    fn a_detail_names_a_few_of_the_programs_asked_about() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let d = detail_of(&args(&["read_port", "484", "/usr/bin/a", "/usr/bin/b"])).unwrap();
        assert_eq!(d, "read_port 484\u{1f}/usr/bin/a\u{1f}/usr/bin/b");
        assert_eq!(parse_detail(&d), Some((Route::ReadPort, 484)));
        assert_eq!(examples_of(&d), ["/usr/bin/a", "/usr/bin/b"]);
        assert_eq!(examples_of("read_port 484"), Vec::<&str>::new());
        assert_eq!(EXAMPLES, 2, "the first target and two more are named");
        let one = detail_of(&args(&["task_port", "2", "/usr/bin/a"])).unwrap();
        assert_eq!((parse_detail(&one), examples_of(&one)), (Some((Route::TaskPort, 2)), vec!["/usr/bin/a"]));
        let long = "x".repeat(201);
        for left_out in [long.as_str(), "", "/tmp/a\nb", "/tmp/a\u{202e}b"] {
            let d = detail_of(&args(&["read_port", "9", left_out, "/usr/bin/b"])).unwrap();
            assert_eq!(examples_of(&d), ["/usr/bin/b"], "{left_out:?}");
            assert_eq!((d.matches(SEPARATOR).count(), d.contains(left_out) && !left_out.is_empty()), (1, false), "left out of the detail itself: {left_out:?}");
        }
        for bad in [&["read_port", "1", "/usr/bin/a"][..], &["read_port", "x", "/usr/bin/a"], &["read_port", "9", "a", "b", "c"], &["task", "9", "/usr/bin/a"]] {
            assert_eq!(detail_of(&args(bad)), None, "{bad:?}");
        }
        // More than the two a record may name are not read back.
        assert_eq!(examples_of("read_port 9\u{1f}a\u{1f}b\u{1f}c"), ["a", "b"]);
        assert_eq!(parse_detail("read_port 9\u{1f}"), Some((Route::ReadPort, 9)));
    }

    /// What `guard status`, `guard coverage` and the start line say of how a
    /// tool that asks about many processes is treated follows the settings:
    /// told as one record only while the read port is told, each a refusal
    /// counted towards the tripwire while it is refused, nothing while it is
    /// not judged or the rule is off; and that the control port's told
    /// requests are counted apart, only while that is told.
    #[test]
    fn the_words_for_how_enumerators_are_treated_follow_the_settings() {
        use Setting::{Off, Refused, Told};
        assert_eq!(treatment(Refused, Told), [ENUMERATORS_TOLD]);
        assert_eq!(treatment(Told, Told), [ENUMERATORS_TOLD, TOLD_CONTROL]);
        assert_eq!(treatment(Refused, Refused), [ENUMERATORS_REFUSED]);
        assert!(treatment(Refused, Off).is_empty() && treatment(Told, Off) == [TOLD_CONTROL]);
        assert!(treatment(Off, Off).is_empty() && treatment(Off, Told).is_empty() && treatment(Off, Refused).is_empty());
        assert!(ENUMERATORS_TOLD.contains("one record") && ENUMERATORS_TOLD.contains("never counted as a refusal"));
        assert!(ENUMERATORS_REFUSED.contains("ps and top") && ENUMERATORS_REFUSED.contains("counted towards the probing tripwire"));
        for w in [ENUMERATORS_TOLD, ENUMERATORS_REFUSED, TOLD_CONTROL] {
            assert!(w.is_ascii() || w.contains('’'), "{w}");
            assert!(!w.contains(['\u{2014}', '\u{2013}']) && !w.contains("  "), "{w}");
        }
    }

    /// Outside every session nothing is refused: every route against every
    /// kind of target, a session's, another's and none's.
    #[test]
    fn a_process_outside_every_session_is_never_refused() {
        let agent = tag(AgentKind::ClaudeCode, 200, None);
        let script = tag(AgentKind::InstallScript, 210, Some(&agent));
        for route in ROUTES {
            for target in [None, Some(&agent), Some(&script)] {
                assert_eq!(decide(None, target, route), Decision::ALLOW, "{route:?} {target:?}");
            }
        }
    }

    /// A session is refused every route to a process outside it, whether the
    /// developer's, outside every session, or another session's, for every
    /// kind of session alike.
    #[test]
    fn a_session_is_refused_every_route_to_a_process_outside_it() {
        let other = tag(AgentKind::Codex, 200, None);
        for route in ROUTES {
            for kind in KINDS {
                let caller = tag(kind, 300, None);
                for target in [None, Some(&other)] {
                    let d = decide(Some(&caller), target, route);
                    assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some("R-033"), route.reason()), "{kind:?} {route:?} {target:?}");
                }
            }
        }
        assert_eq!(refused(Route::Suspend).rule, Some(RULE));
    }

    /// A session's own processes are its own, and so are those of a session
    /// inside it, as an agent's scripts are; a script's session inside an
    /// agent's is refused the agent's processes and another script's.
    #[test]
    fn a_sessions_own_processes_and_those_inside_it_are_its_own() {
        let agent = tag(AgentKind::ClaudeCode, 200, None);
        let script = tag(AgentKind::InstallScript, 210, Some(&agent));
        let other = tag(AgentKind::InstallScript, 220, Some(&agent));
        for route in ROUTES {
            assert_eq!(decide(Some(&agent), Some(&agent), route), Decision::ALLOW, "its own");
            assert_eq!(decide(Some(&agent), Some(&script), route), Decision::ALLOW, "a script's inside it");
            assert_eq!(decide(Some(&script), Some(&script), route), Decision::ALLOW, "the script's own");
            assert_eq!(decide(Some(&script), Some(&agent), route).would, Verdict::Deny, "the agent's, outside the script's");
            assert_eq!(decide(Some(&script), Some(&other), route).would, Verdict::Deny, "another script's");
        }
    }

    /// R-033 and R-029 never disagree about who is outside: over every pair
    /// of places, a route is refused exactly where R-029 refuses an entry.
    #[test]
    fn it_agrees_with_the_environment_rule_on_who_is_outside() {
        let agent = tag(AgentKind::ClaudeCode, 200, None);
        let script = tag(AgentKind::InstallScript, 210, Some(&agent));
        let other_script = tag(AgentKind::BuildScript, 220, Some(&agent));
        let other_agent = tag(AgentKind::Codex, 230, None);
        let nested = tag(AgentKind::Aider, 240, Some(&script));
        let places = [None, Some(&agent), Some(&script), Some(&other_script), Some(&other_agent), Some(&nested)];
        for caller in places {
            for target in places {
                let by_environ = environ::decide(caller, target, Some(Entry::Environ)).would;
                for route in ROUTES {
                    assert_eq!(decide(caller, target, route).would, by_environ, "{caller:?} {target:?} {route:?}");
                }
            }
        }
    }

    /// Only the ten dumping signals are ever refused, to a process outside the
    /// session, and each of them is: every signal from 0 to 64, from every
    /// kind of session. `SIGTERM` and `SIGKILL`, and signal 0, which only
    /// asks whether a process is there, are allowed whatever the places.
    #[test]
    fn only_the_ten_dumping_signals_are_ever_refused() {
        let other = tag(AgentKind::Codex, 200, None);
        assert_eq!(DUMP_SIGNALS.len(), 10);
        for sig in 0..=64u32 {
            for kind in KINDS {
                let caller = tag(kind, 300, None);
                let d = decide_signal(Some(&caller), Some(&other), sig);
                if DUMP_SIGNALS.contains(&sig) {
                    assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some(RULE), Route::DumpSignal.reason()), "{kind:?} {sig}");
                } else {
                    assert_eq!(d, Decision::ALLOW, "{kind:?} {sig}");
                }
            }
            assert_eq!(decide_signal(None, Some(&other), sig), Decision::ALLOW, "outside every session, {sig}");
        }
        for sig in [0, 9, 15] {
            assert!(!is_dump_signal(sig), "{sig}");
        }
        assert!(!is_dump_signal(65) && !is_dump_signal(u32::MAX));
    }

    /// The ten are the kernel's, by their names on x86_64 and aarch64, and
    /// listed once each.
    #[test]
    fn the_ten_are_the_kernels_by_their_numbers() {
        let by_name = [("SIGQUIT", 3), ("SIGILL", 4), ("SIGTRAP", 5), ("SIGABRT", 6), ("SIGBUS", 7), ("SIGFPE", 8), ("SIGSEGV", 11), ("SIGXCPU", 24), ("SIGXFSZ", 25), ("SIGSYS", 31)];
        assert_eq!(by_name.map(|(_, n)| n), DUMP_SIGNALS);
        assert!(by_name.iter().all(|(_, n)| (1..=31).contains(n)), "every one is a standard signal");
    }

    /// A signal to a process in the sender's own session, or inside it, is
    /// its own: the dumping signals pass there as every route does.
    #[test]
    fn a_dumping_signal_to_the_sessions_own_processes_is_allowed() {
        let agent = tag(AgentKind::ClaudeCode, 200, None);
        let script = tag(AgentKind::InstallScript, 210, Some(&agent));
        for sig in DUMP_SIGNALS {
            assert_eq!(decide_signal(Some(&agent), Some(&agent), sig), Decision::ALLOW, "{sig}");
            assert_eq!(decide_signal(Some(&agent), Some(&script), sig), Decision::ALLOW, "{sig}");
            assert_eq!(decide_signal(Some(&script), Some(&agent), sig).would, Verdict::Deny, "{sig}");
        }
    }

    /// The words carry no character a terminal or the journal would show
    /// oddly, and no apostrophe, as the other told lines on Linux do.
    #[test]
    fn the_words_are_plain() {
        let mut words = vec![REASON, TOLD, ATTACH_ROUTES, DUMP_UNSEEN];
        words.extend(ROUTES.map(Route::reason));
        for w in words {
            assert!(w.is_ascii() && !w.contains('\'') && !w.contains("  ") && !w.ends_with(' '), "{w}");
        }
    }
}
