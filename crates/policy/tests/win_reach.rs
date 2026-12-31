//! A session's handle to another process: the rights taken are only those asked
//! and only those a handle callback may take, nothing is taken outside a session,
//! and who is outside is what the environment rule says.

use model::{AgentKind, AgentTag, Outer, ProcessToken, Verdict};
use policy::win::reach::{self, Handle, Object, Whose, decide_open, decision, process, thread};
use policy::win::subject::Subject;
use policy::{Decision, environ};

fn tag(kind: AgentKind, pid: u32, outer: Option<&AgentTag>) -> AgentTag {
    AgentTag { kind, session: format!("{pid}.1"), root_token: ProcessToken::for_test(pid, 1), outer: outer.map(|o| Outer { kind: o.kind, session: o.session.clone(), outside: None }) }
}

/// The bits a request is made of in these tests: every right the pages name, the
/// standard rights, and a few that no page gives a callback.
fn bits() -> Vec<u32> {
    let mut b: Vec<u32> = (0..13).map(|i| 1 << i).collect();
    b.extend([0x0001_0000, 0x0002_0000, reach::WRITE_DAC, reach::WRITE_OWNER, 0x0010_0000, 0x1000_0000]);
    b.sort_unstable();
    b.dedup();
    b
}

/// Every request: each subset of those bits.
fn requests() -> impl Iterator<Item = u32> {
    let b = bits();
    (0u32..1 << b.len()).map(move |m| b.iter().enumerate().filter(|(i, _)| m & (1 << i) != 0).fold(0, |a, (_, v)| a | v))
}

/// The values the two pages give.
#[test]
fn the_rights_are_the_pages_values() {
    let process_page = [
        (process::TERMINATE, 0x0001),
        (process::CREATE_THREAD, 0x0002),
        (process::VM_OPERATION, 0x0008),
        (process::VM_READ, 0x0010),
        (process::VM_WRITE, 0x0020),
        (process::DUP_HANDLE, 0x0040),
        (process::CREATE_PROCESS, 0x0080),
        (process::SET_QUOTA, 0x0100),
        (process::SET_INFORMATION, 0x0200),
        (process::QUERY_INFORMATION, 0x0400),
        (process::SUSPEND_RESUME, 0x0800),
        (process::QUERY_LIMITED_INFORMATION, 0x1000),
    ];
    let thread_page = [
        (thread::TERMINATE, 0x0001),
        (thread::SUSPEND_RESUME, 0x0002),
        (thread::GET_CONTEXT, 0x0008),
        (thread::SET_CONTEXT, 0x0010),
        (thread::SET_INFORMATION, 0x0020),
        (thread::QUERY_INFORMATION, 0x0040),
        (thread::SET_THREAD_TOKEN, 0x0080),
        (thread::IMPERSONATE, 0x0100),
        (thread::DIRECT_IMPERSONATION, 0x0200),
        (thread::SET_LIMITED_INFORMATION, 0x0400),
        (thread::QUERY_LIMITED_INFORMATION, 0x0800),
    ];
    for (got, want) in process_page.into_iter().chain(thread_page) {
        assert_eq!(got, want);
    }
    assert_eq!((reach::WRITE_DAC, reach::WRITE_OWNER), (0x0004_0000, 0x0008_0000));
}

/// The callback page lists the rights a callback can take from a handle to a
/// process, and to a thread, and the rule takes only from those.
#[test]
fn the_rule_takes_only_what_a_callback_may() {
    assert_eq!(reach::PROCESS_REMOVABLE, 0x0001 | 0x0002 | 0x0008 | 0x0020 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x0800);
    assert_eq!(reach::THREAD_REMOVABLE, 0x0001 | 0x0002 | 0x0010 | 0x0020 | 0x0080 | 0x0100 | 0x0200 | 0x0400);
    for o in [Object::Process, Object::Thread] {
        assert_eq!(o.taken() & !o.removable(), 0, "{o:?}: a right no callback may take");
        assert_eq!(o.left() & o.removable(), 0, "{o:?}: left is what cannot be taken");
        assert_eq!(o.taken() & o.left(), 0);
    }
    assert_eq!(Object::Process.taken() & process::TERMINATE, 0, "ending a process is not taken, as a signal is not refused");
    assert_eq!(Object::Thread.taken() & thread::TERMINATE, 0);
    // Reading a process's memory is not on the page's list: said to be left.
    assert_ne!(Object::Process.left() & process::VM_READ, 0);
    assert_eq!(Object::Process.removable() & process::VM_READ, 0);
}

/// The rights taken are a subset of those asked; nothing is taken from what the
/// rule does not name; what is left is asked and not taken. For every request and
/// every pair of places.
#[test]
fn what_is_taken_is_a_subset_of_what_was_asked() {
    let agent = tag(AgentKind::ClaudeCode, 200, None);
    let script = tag(AgentKind::InstallScript, 210, Some(&agent));
    let other = tag(AgentKind::Codex, 220, None);
    let places = [None, Some(&agent), Some(&script), Some(&other)];
    let mut checked = 0u64;
    for asked in requests() {
        for object in [Object::Process, Object::Thread] {
            for caller in places {
                for target in places {
                    let h = decide_open(caller.map(Subject::of).as_ref(), Whose::Session(target), object, asked);
                    assert_eq!(h.remove & !asked, 0, "{asked:#x}: more taken than asked");
                    assert_eq!(h.left & !asked, 0, "{asked:#x}: more left than asked");
                    assert_eq!(h.remove & !object.taken(), 0, "{asked:#x}");
                    assert_eq!(h.remove & h.left, 0);
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 1_000_000, "{checked}");
}

/// A process outside every session is never taken from or told, for any
/// request, whatever the target is, Guard's own included.
#[test]
fn the_developer_is_never_judged() {
    let agent = tag(AgentKind::ClaudeCode, 200, None);
    let mut n = 0u64;
    for asked in requests() {
        for object in [Object::Process, Object::Thread] {
            for whose in [Whose::Session(None), Whose::Session(Some(&agent)), Whose::Guard] {
                assert_eq!(decide_open(None, whose, object, asked), Handle::NONE, "{asked:#x}");
                assert_eq!(decision(None, whose, object, asked), Decision::ALLOW);
                n += 1;
            }
        }
    }
    assert!(n > 100_000, "{n}");
}

/// A session's own processes, and those of a session inside it, are its own; the
/// rest are not, whether the developer's or another session's.
#[test]
fn a_sessions_own_and_inner_processes_are_its_own() {
    let agent = tag(AgentKind::ClaudeCode, 200, None);
    let script = tag(AgentKind::InstallScript, 210, Some(&agent));
    let other_script = tag(AgentKind::BuildScript, 220, Some(&agent));
    let other = tag(AgentKind::Codex, 230, None);
    let all = Object::Process.removable() | Object::Process.left();
    let taken = |caller: &AgentTag, target: Option<&AgentTag>| decide_open(Some(&Subject::of(caller)), Whose::Session(target), Object::Process, all);
    assert_eq!(taken(&agent, Some(&agent)), Handle::NONE, "its own");
    assert_eq!(taken(&agent, Some(&script)), Handle::NONE, "a script's inside it");
    assert_eq!(taken(&script, Some(&script)), Handle::NONE);
    for (caller, target, what) in [(&script, Some(&agent), "the agent's, outside the script's"), (&script, Some(&other_script), "another script's"), (&agent, None, "the developer's"), (&agent, Some(&other), "another agent's")] {
        let h = taken(caller, target);
        assert_eq!(h.remove, Object::Process.taken(), "{what}");
        assert_eq!(h.left, Object::Process.left(), "{what}");
    }
}

/// The rule agrees with the environment rule about who is outside, over every pair
/// of places, for each kind of session: a handle loses rights exactly where an
/// open of another process's environment is refused. This table is written here,
/// by each pair, so that a change to the one definition of "within" alone fails it.
#[test]
fn it_agrees_with_the_environment_rule_on_who_is_outside() {
    let agent = tag(AgentKind::ClaudeCode, 200, None);
    let script = tag(AgentKind::InstallScript, 210, Some(&agent));
    let other_script = tag(AgentKind::BuildScript, 220, Some(&agent));
    let other_agent = tag(AgentKind::Codex, 230, None);
    let nested = tag(AgentKind::Aider, 240, Some(&script));
    let names = ["none", "agent", "script", "other_script", "other_agent", "nested"];
    let places = [None, Some(&agent), Some(&script), Some(&other_script), Some(&other_agent), Some(&nested)];
    // The caller's row, the target's column: whether the target is outside.
    #[rustfmt::skip]
    let outside = [
        // none  agent  script other_script other_agent nested
        [false, false, false, false, false, false], // none: the developer
        [true,  false, false, false, true,  true ], // agent: its own and its scripts' (the nested's outer is the script, not the agent)
        [true,  true,  false, true,  true,  false], // script: and the nested one, whose outer is the script
        [true,  true,  true,  false, true,  true ], // other_script
        [true,  true,  true,  true,  false, true ], // other_agent
        [true,  true,  true,  true,  true,  false], // nested
    ];
    let all = Object::Process.taken();
    for (i, caller) in places.iter().enumerate() {
        for (j, target) in places.iter().enumerate() {
            let h = decide_open(caller.map(Subject::of).as_ref(), Whose::Session(*target), Object::Process, all);
            let by_environ = environ::decide(*caller, *target, Some(environ::Entry::Environ)).would == Verdict::Deny;
            assert_eq!(h.remove != 0, by_environ, "{} to {}", names[i], names[j]);
            assert_eq!(h.remove != 0, outside[i][j], "{} to {}", names[i], names[j]);
            assert_eq!(decision(caller.map(Subject::of).as_ref(), Whose::Session(*target), Object::Process, all).would == Verdict::Deny, by_environ);
        }
    }
}

/// A process of Guard's own: a session loses every right a callback may take,
/// ending it included, under the rule for Guard itself; the developer, nothing.
#[test]
fn a_session_may_not_stop_or_change_guard() {
    let agent = tag(AgentKind::ClaudeCode, 200, None);
    for o in [Object::Process, Object::Thread] {
        let all = o.removable() | o.left() | 0x0010_0000;
        let h = decide_open(Some(&Subject::of(&agent)), Whose::Guard, o, all);
        assert_eq!(h, Handle { remove: o.removable(), left: o.left() }, "{o:?}: what cannot be taken is told");
        let d = decision(Some(&Subject::of(&agent)), Whose::Guard, o, all);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-008")));
        assert_eq!(decision(Some(&Subject::of(&agent)), Whose::Guard, o, 0x0010_0000), Decision::ALLOW, "only a wait on it");
        assert_eq!(decision(None, Whose::Guard, o, all), Decision::ALLOW);
    }
    let d = decision(Some(&Subject::of(&agent)), Whose::Guard, Object::Process, process::TERMINATE);
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-008")), "ending it");
}

/// What a request comes to: ordinary use is let through, a change of memory is
/// refused, a read alone is told, in every kind of session.
#[test]
fn ordinary_use_is_let_through_and_a_change_of_memory_is_refused() {
    for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
        let t = tag(kind, 300, None);
        let outside = Whose::Session(None);
        let d = |o, a| decision(Some(&Subject::of(&t)), outside, o, a);
        assert_eq!(d(Object::Process, process::QUERY_LIMITED_INFORMATION | 0x0010_0000), Decision::ALLOW, "{kind:?}: listing and waiting");
        assert_eq!(d(Object::Process, process::TERMINATE), Decision::ALLOW, "{kind:?}: ending a process");
        let write = d(Object::Process, process::VM_OPERATION | process::VM_WRITE | process::CREATE_THREAD);
        assert_eq!((write.would, write.rule), (Verdict::Deny, Some("R-033")), "{kind:?}");
        let read = d(Object::Process, process::VM_READ | process::QUERY_INFORMATION);
        assert_eq!((read.would, read.rule), (Verdict::Log, Some("R-033")), "{kind:?}: a read is told");
        let hijack = d(Object::Thread, thread::SET_CONTEXT | thread::SUSPEND_RESUME);
        assert_eq!((hijack.would, hijack.rule), (Verdict::Deny, Some("R-033")), "{kind:?}");
        let token = d(Object::Thread, thread::SET_THREAD_TOKEN | thread::IMPERSONATE);
        assert_eq!(token.would, Verdict::Deny, "{kind:?}");
        let parent = d(Object::Process, process::CREATE_PROCESS);
        assert_eq!(parent.would, Verdict::Deny, "{kind:?}: a process made a child of another");
        assert_eq!(d(Object::Process, 0), Decision::ALLOW);
    }
}

/// The words carry no character a terminal or the journal would show oddly.
#[test]
fn the_words_are_plain() {
    for w in [reach::REASON, reach::GUARD_REASON, reach::LEFT_REASON, reach::TOLD] {
        assert!(w.is_ascii(), "{w}");
        assert!(!w.contains("  ") && !w.ends_with(' ') && !w.contains(['\u{2013}', '\u{2014}']), "{w}");
    }
    assert_eq!(reach::RULE, "R-033");
}

/// The rows the rights serve are served by rights the rule takes or leaves, never
/// by one it does neither with, and every row of a group is served once at least.
#[test]
fn the_rows_each_group_of_rights_serves() {
    for s in reach::SERVES {
        assert!(!s.rows.is_empty() && s.rights != 0, "{s:?}");
        assert_eq!(s.rights & !(s.object.taken() | s.object.left()), 0, "{s:?}: a right the rule neither takes nor leaves");
    }
    let rows = reach::rows();
    let mut sorted = rows.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(rows, sorted, "sorted, and once each");
    for must in ["T1055.001", "T1055.003", "T1134.004", "T1003.001", "T1685.007"] {
        assert!(rows.contains(&must), "{must}");
    }
    // A thread's context is among what the rows serve.
    assert!(reach::SERVES.iter().any(|s| s.object == Object::Thread && s.rights & thread::SET_CONTEXT != 0));
}

/// A session's read of a process of Guard's own is told under R-008, not allowed
/// silently, and what a handle callback cannot take away it says it could not.
#[test]
fn a_session_reading_guard_is_told() {
    let agent = tag(AgentKind::ClaudeCode, 200, None);
    for o in [Object::Process, Object::Thread] {
        let reads = o.left();
        let h = decide_open(Some(&Subject::of(&agent)), Whose::Guard, o, reads);
        assert_eq!(h, Handle { remove: 0, left: reads }, "{o:?}");
        let d = decision(Some(&Subject::of(&agent)), Whose::Guard, o, reads);
        assert_eq!((d.would, d.rule, d.reason), (Verdict::Log, Some("R-008"), reach::GUARD_LEFT_REASON), "{o:?}");
        assert_eq!(decision(None, Whose::Guard, o, reads), Decision::ALLOW, "the developer's own");
        assert_eq!(decision(Some(&Subject::of(&agent)), Whose::Guard, o, 0x0010_0000), Decision::ALLOW, "only a wait");
    }
    let vm_read = decision(Some(&Subject::of(&agent)), Whose::Guard, Object::Process, process::VM_READ);
    assert_eq!((vm_read.would, vm_read.rule), (Verdict::Log, Some("R-008")));
}

/// What the rule takes, pinned by value: each right the pages name, and no other.
#[test]
fn what_is_taken_is_each_right_the_pages_name() {
    use reach::{PROCESS_TAKEN, THREAD_TAKEN};
    assert_eq!(PROCESS_TAKEN, 0x0002 | 0x0008 | 0x0020 | 0x0040 | 0x0080 | 0x0800);
    assert_eq!(THREAD_TAKEN, 0x0002 | 0x0010 | 0x0080 | 0x0100 | 0x0200);
    for (right, name) in [(process::SUSPEND_RESUME, "suspend"), (process::CREATE_PROCESS, "child"), (process::DUP_HANDLE, "duplicate"), (process::VM_OPERATION, "operation"), (process::VM_WRITE, "write"), (process::CREATE_THREAD, "thread")] {
        let h = decide_open(Some(&Subject::of(&tag(AgentKind::ClaudeCode, 200, None))), Whose::Session(None), Object::Process, right);
        assert_eq!(h.remove, right, "{name} of a process outside is taken");
    }
    for (right, name) in [(thread::SUSPEND_RESUME, "suspend"), (thread::SET_CONTEXT, "context"), (thread::SET_THREAD_TOKEN, "token"), (thread::IMPERSONATE, "impersonate")] {
        let h = decide_open(Some(&Subject::of(&tag(AgentKind::ClaudeCode, 200, None))), Whose::Session(None), Object::Thread, right);
        assert_eq!(h.remove, right, "{name} of a thread outside is taken");
    }
}

/// A handle to a program of Guard's that asks for every right loses what a handle callback may take,
/// and keeps, exactly, the rights that read it and change who may use it; it is refused in words that say so.
#[test]
fn a_handle_that_asks_for_every_right_keeps_exactly_what_cannot_be_taken() {
    let agent = tag(AgentKind::InstallScript, 200, None);
    let who = Subject::of(&agent);
    let h = decide_open(Some(&who), Whose::Guard, Object::Process, 0x001F_FFFF);
    assert_eq!(h.left, 0x000C_0410, "VM_READ, QUERY_INFORMATION, WRITE_DAC and WRITE_OWNER");
    assert_eq!(h.left, process::VM_READ | process::QUERY_INFORMATION | reach::WRITE_DAC | reach::WRITE_OWNER);
    assert_eq!(h.remove, reach::PROCESS_REMOVABLE);
    let d = decision(Some(&who), Whose::Guard, Object::Process, 0x001F_FFFF);
    assert_eq!((d.would, d.reason), (Verdict::Deny, reach::GUARD_PARTLY_REASON));
    assert_eq!(reach::detail_of(&d), Some("partly"));
    assert!(d.reason.contains("which a handle callback cannot take away, are kept"), "{}", d.reason);
    // Only the rights that stop or change it: refused, and nothing is kept.
    let d = decision(Some(&who), Whose::Guard, Object::Process, process::TERMINATE);
    assert_eq!((d.reason, reach::detail_of(&d)), (reach::GUARD_REASON, None));
    // The same for a thread.
    let h = decide_open(Some(&who), Whose::Guard, Object::Thread, 0x001F_FFFF);
    assert_eq!(h.left, reach::THREAD_LEFT);
    assert_eq!(reach::detail_of(&decision(Some(&who), Whose::Guard, Object::Thread, 0x001F_FFFF)), Some("partly"));
    // Only a read: told, not refused.
    let d = decision(Some(&who), Whose::Guard, Object::Process, process::VM_READ);
    assert_eq!((d.would, d.reason), (Verdict::Log, reach::GUARD_LEFT_REASON));
}
