//! Another process's environment read from a session, rule R-029, on
//! Linux. A process's starting environment, `/proc/PID/environ`, and its
//! auxiliary vector, `/proc/PID/auxv`, are open
//! to every process of its account while it is dumpable, whatever Yama's
//! `ptrace_scope` says, since procfs checks both in read mode
//! (`environ_open` and `auxv_open` in `fs/proc/base.c`, Linux 6.8 and 7.0),
//! which Yama does not judge. So a session could read what the developer
//! exported in a shell, or what a dev server was started with, from any of
//! the developer's processes. No session may read either of a process
//! outside itself: its own processes, and those of a session inside it, are
//! its own, as an agent's scripts are.
//!
//! The decision is made in the kernel, by Guard's BPF program `procopen` on
//! `security_file_open` (`crates/linux-client/src/outside/progs.rs`), since
//! fanotify cannot mark procfs for permission events (`FS_DISALLOW_NOTIFY_PERM`
//! in `fs/proc/root.c`). This module holds the rule's words, and its
//! decision by sessions, which the program's host tests are held to.
//!
//! What it leaves, so the rule holds in part wherever it runs: command lines,
//! which every account may read; the memory maps files and the links in
//! `/proc/PID/fd`, read in read mode too; a session's own
//! environment, inherited at its start, which is its own; the attach
//! family, `ptrace`, `/proc/PID/mem`, `process_vm_readv` and `pidfd_getfd`,
//! which Yama judges at its scope until a program of Guard's on that check
//! is built, waiting for a kernel with lockdep to settle the lock order
//! it would take: Yama refuses every session only at 3, since at 1 and 2
//! it lets through a caller
//! holding `CAP_SYS_PTRACE` in the target's user namespace, as the account
//! does in every namespace it made (`security/yama/yama_lsm.c`,
//! `security/commoncap.c`, Linux 6.8), and at 1 a process that named any
//! tracer; a core dump of a process outside the session, which holds its
//! environment, since a process of the account may raise another's core
//! limit up to its hard limit (`check_prlimit_permission` in
//! `kernel/sys.c`) and signal it, neither of which Guard refuses, and the
//! dump is the account's whether apport or a file takes it, `--bind-tools`
//! included; and a script's root not yet moved into its session, which the
//! program judges by its parent's session until it is moved.

use model::{AgentTag, Verdict};

use crate::Decision;

pub const RULE: &str = "R-029";

/// The entries the rule names, in `/proc/PID/` and `/proc/PID/task/TID/`
/// alike, by the names procfs gives them, which no process can rename.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Environ = 1,
    Auxv = 2,
}

/// Every entry, in its number's order.
pub const ENTRIES: [Entry; 2] = [Entry::Environ, Entry::Auxv];

impl Entry {
    /// The entry procfs names `name`, if the rule names it.
    pub fn of(name: &[u8]) -> Option<Entry> {
        ENTRIES.into_iter().find(|e| e.name().as_bytes() == name)
    }

    /// The entry by its number, as the program writes it.
    pub fn from_u32(v: u32) -> Option<Entry> {
        ENTRIES.into_iter().find(|e| *e as u32 == v)
    }

    /// Its name in procfs.
    pub fn name(self) -> &'static str {
        match self {
            Entry::Environ => "environ",
            Entry::Auxv => "auxv",
        }
    }

    /// What it holds, in words.
    pub fn what(self) -> &'static str {
        match self {
            Entry::Environ => "environment",
            Entry::Auxv => "auxiliary vector",
        }
    }
}

/// Why a read is refused, in words a line ends with.
pub const REASON: &str = "the starting environment or auxiliary vector of a process outside the session, which can hold what the developer \
     exported or what a server was started with";

/// What every refusal under this rule says, after what was refused.
pub const TOLD: &str = "Guard keeps a session from reading the environment of a process outside itself; if it was meant, read it outside the session";

/// Whether `target`'s session is `caller`'s own or one inside it.
pub(crate) fn within(caller: &AgentTag, target: Option<&AgentTag>) -> bool {
    target.is_some_and(|t| t.session == caller.session || t.outer.as_ref().is_some_and(|o| o.session == caller.session))
}

/// The decision for a read of `entry`, or of another entry where it is none,
/// of a process in `target`'s session, or in none, by a process in
/// `caller`'s, or in none.
pub fn decide(caller: Option<&AgentTag>, target: Option<&AgentTag>, entry: Option<Entry>) -> Decision {
    match (caller, entry) {
        (Some(c), Some(_)) if !within(c, target) => REFUSED,
        _ => Decision::ALLOW,
    }
}

/// A refusal under this rule.
pub const REFUSED: Decision = Decision { would: Verdict::Deny, rule: Some(RULE), reason: REASON };

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Outer, ProcessToken};

    fn tag(kind: AgentKind, pid: u32, outer: Option<&AgentTag>) -> AgentTag {
        AgentTag { kind, session: format!("{pid}.1"), root_token: ProcessToken::for_test(pid, 1), outer: outer.map(|o| Outer { kind: o.kind, session: o.session.clone(), outside: None }) }
    }

    /// The two entries, by procfs's own names alone, byte for byte: no other
    /// entry, no other spelling and no longer name.
    #[test]
    fn the_rule_names_environ_and_auxv_alone() {
        assert_eq!(Entry::of(b"environ"), Some(Entry::Environ));
        assert_eq!(Entry::of(b"auxv"), Some(Entry::Auxv));
        for other in [&b"cmdline"[..], b"maps", b"mem", b"environ\0", b"ENVIRON", b"auxv2", b"aux", b"", b"stat"] {
            assert_eq!(Entry::of(other), None, "{other:?}");
        }
        for e in ENTRIES {
            assert_eq!(Entry::of(e.name().as_bytes()), Some(e));
            assert_eq!(Entry::from_u32(e as u32), Some(e));
            assert!(!e.what().is_empty());
        }
        assert_eq!((Entry::from_u32(0), Entry::from_u32(3)), (None, None));
        assert_eq!((Entry::Environ.what(), Entry::Auxv.what()), ("environment", "auxiliary vector"));
    }

    /// Outside every session nothing is refused, whoever the target; inside
    /// one, each entry of a process outside every session, or in another
    /// session, is refused, for every kind of session alike.
    #[test]
    fn a_session_is_refused_the_environment_of_a_process_outside_it() {
        for e in ENTRIES {
            let agent = tag(AgentKind::ClaudeCode, 200, None);
            assert_eq!(decide(None, None, Some(e)), Decision::ALLOW);
            assert_eq!(decide(None, Some(&agent), Some(e)), Decision::ALLOW, "the developer reads a session's");
            for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::SelfTest, AgentKind::Codex] {
                let caller = tag(kind, 300, None);
                assert_eq!(decide(Some(&caller), None, Some(e)), REFUSED, "{kind:?}: the developer's process");
                assert_eq!(decide(Some(&caller), Some(&agent), Some(e)), REFUSED, "{kind:?}: another session's");
            }
        }
        assert_eq!((REFUSED.would, REFUSED.rule, REFUSED.reason), (Verdict::Deny, Some("R-029"), REASON));
    }

    /// A session's own processes are its own, and so are those of a session
    /// inside it, as an agent's scripts are; a script's session inside an
    /// agent's is refused the agent's processes and another script's.
    #[test]
    fn a_sessions_own_processes_and_those_inside_it_are_its_own() {
        let agent = tag(AgentKind::ClaudeCode, 200, None);
        let script = tag(AgentKind::InstallScript, 210, Some(&agent));
        let other = tag(AgentKind::InstallScript, 220, Some(&agent));
        for e in ENTRIES {
            assert_eq!(decide(Some(&agent), Some(&agent), Some(e)), Decision::ALLOW, "its own");
            assert_eq!(decide(Some(&agent), Some(&script), Some(e)), Decision::ALLOW, "a script's inside it");
            assert_eq!(decide(Some(&script), Some(&script), Some(e)), Decision::ALLOW, "the script's own");
            assert_eq!(decide(Some(&script), Some(&agent), Some(e)), REFUSED, "the agent's, outside the script's");
            assert_eq!(decide(Some(&script), Some(&other), Some(e)), REFUSED, "another script's");
        }
    }

    /// Any other entry is not the rule's: a command line, every account's to
    /// read, stays outside it, as the claim says.
    #[test]
    fn any_other_entry_is_not_the_rules() {
        let caller = tag(AgentKind::ClaudeCode, 300, None);
        assert_eq!(decide(Some(&caller), None, None), Decision::ALLOW);
    }

    /// The words carry no character a terminal or the journal would show
    /// oddly, and no apostrophe, as the other told lines on Linux do.
    #[test]
    fn the_words_are_plain() {
        for w in [REASON, TOLD] {
            assert!(w.is_ascii() && !w.contains('\'') && !w.contains("  "), "{w}");
        }
    }
}
