//! Another process's memory or control, taken from a session, on Windows:
//! rule R-033's form for a handle to a process or a thread.
//!
//! Sources, from Microsoft Learn: "Process Security and Access Rights" and
//! "Thread Security and Access Rights" (`windows/win32/procthread/`), whose
//! tables give every right's value, and `OB_PRE_CREATE_HANDLE_INFORMATION`
//! (`windows-hardware/drivers/ddi/wdm/`), which says a handle callback may
//! take rights away from the access asked, from those it lists, and may never
//! add one. A session's handle to a process outside it is asked what it may
//! keep: the rights that change its memory, run code in it, suspend it or
//! take what it holds are taken away; the rights to read it are not on the
//! page's list, so they are said to be left, not refused.
//!
//! Who is outside is not decided here. It is the test the environment rule
//! uses (`environ::decide`): a session's own processes, and those of a session
//! inside it, are its own; no one else's are.

use model::{AgentTag, Verdict};

use super::rules;
use super::subject::Subject;
use crate::{Decision, environ};

pub const RULE: &str = rules::OTHER_PROCESS;

/// What a handle is to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    Process,
    Thread,
}

/// Process access rights, by the values the page gives.
pub mod process {
    pub const TERMINATE: u32 = 0x0001;
    pub const CREATE_THREAD: u32 = 0x0002;
    pub const VM_OPERATION: u32 = 0x0008;
    pub const VM_READ: u32 = 0x0010;
    pub const VM_WRITE: u32 = 0x0020;
    pub const DUP_HANDLE: u32 = 0x0040;
    pub const CREATE_PROCESS: u32 = 0x0080;
    pub const SET_QUOTA: u32 = 0x0100;
    pub const SET_INFORMATION: u32 = 0x0200;
    pub const QUERY_INFORMATION: u32 = 0x0400;
    pub const SUSPEND_RESUME: u32 = 0x0800;
    pub const QUERY_LIMITED_INFORMATION: u32 = 0x1000;
}

/// Thread access rights, by the values the page gives.
pub mod thread {
    pub const TERMINATE: u32 = 0x0001;
    pub const SUSPEND_RESUME: u32 = 0x0002;
    pub const GET_CONTEXT: u32 = 0x0008;
    pub const SET_CONTEXT: u32 = 0x0010;
    pub const SET_INFORMATION: u32 = 0x0020;
    pub const QUERY_INFORMATION: u32 = 0x0040;
    pub const SET_THREAD_TOKEN: u32 = 0x0080;
    pub const IMPERSONATE: u32 = 0x0100;
    pub const DIRECT_IMPERSONATION: u32 = 0x0200;
    pub const SET_LIMITED_INFORMATION: u32 = 0x0400;
    pub const QUERY_LIMITED_INFORMATION: u32 = 0x0800;
}

/// The standard rights every object has: the two that change who may do what
/// to it.
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;

/// The rights a handle callback may take away from a handle to a process: the
/// flags the page lists for one.
pub const PROCESS_REMOVABLE: u32 = process::CREATE_PROCESS
    | process::CREATE_THREAD
    | process::DUP_HANDLE
    | process::SET_QUOTA
    | process::SET_INFORMATION
    | process::SUSPEND_RESUME
    | process::TERMINATE
    | process::VM_OPERATION
    | process::VM_WRITE;

/// The same for a handle to a thread.
pub const THREAD_REMOVABLE: u32 = thread::DIRECT_IMPERSONATION
    | thread::IMPERSONATE
    | thread::SET_CONTEXT
    | thread::SET_INFORMATION
    | thread::SET_LIMITED_INFORMATION
    | thread::SET_THREAD_TOKEN
    | thread::SUSPEND_RESUME
    | thread::TERMINATE;

/// What R-033 takes from a session's handle to a process outside it: the rights
/// to change its memory, to run code in it or under it, to suspend it and to
/// take what it holds. Not `TERMINATE`: a session may end a process as it may
/// signal one on the other platforms, which no rule refuses but for a signal
/// that makes a process dump its memory.
pub const PROCESS_TAKEN: u32 =
    process::CREATE_PROCESS | process::CREATE_THREAD | process::DUP_HANDLE | process::SUSPEND_RESUME | process::VM_OPERATION | process::VM_WRITE;

/// The same for a thread: to set its context, to suspend it, and to use or set
/// its token.
pub const THREAD_TAKEN: u32 = thread::DIRECT_IMPERSONATION | thread::IMPERSONATE | thread::SET_CONTEXT | thread::SET_THREAD_TOKEN | thread::SUSPEND_RESUME;

/// The rights to read a process, or to change who may use it, that the rule
/// would take if a handle callback could: not on the page's list. Said to be
/// left. That a callback cannot take the standard rights is read from the list
/// alone, unverified.
pub const PROCESS_LEFT: u32 = process::VM_READ | process::QUERY_INFORMATION | WRITE_DAC | WRITE_OWNER;

/// The same for a thread.
pub const THREAD_LEFT: u32 = thread::GET_CONTEXT | thread::QUERY_INFORMATION | WRITE_DAC | WRITE_OWNER;

impl Object {
    /// What a callback may take away.
    pub const fn removable(self) -> u32 {
        match self {
            Object::Process => PROCESS_REMOVABLE,
            Object::Thread => THREAD_REMOVABLE,
        }
    }

    /// What the rule takes from a session's handle to what is outside it.
    pub const fn taken(self) -> u32 {
        match self {
            Object::Process => PROCESS_TAKEN,
            Object::Thread => THREAD_TAKEN,
        }
    }

    /// What the rule would take if it could.
    pub const fn left(self) -> u32 {
        match self {
            Object::Process => PROCESS_LEFT,
            Object::Thread => THREAD_LEFT,
        }
    }
}

/// Whose process a handle is to.
#[derive(Clone, Copy, Debug)]
pub enum Whose<'a> {
    /// A process in this session, or in none.
    Session(Option<&'a AgentTag>),
    /// One of Guard's own, whose every removable right a session loses, since
    /// no session may stop or change Guard (R-008).
    Guard,
}

/// What a handle callback does with a handle to a process or thread: the
/// rights it takes away from those asked, and those it would take but cannot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Handle {
    pub remove: u32,
    pub left: u32,
}

impl Handle {
    /// Nothing taken, nothing left.
    pub const NONE: Handle = Handle { remove: 0, left: 0 };
}

/// What a handle callback does for `caller`'s request for the rights `asked`
/// to a process or thread of `whose`. A caller outside every session loses
/// nothing. Never more than was asked, and never a right the page does not say a
/// callback can take.
pub fn decide_open(caller: Option<&Subject<'_>>, whose: Whose<'_>, object: Object, asked: u32) -> Handle {
    let Some(subject) = caller else { return Handle::NONE };
    match whose {
        Whose::Guard => Handle { remove: asked & object.removable(), left: asked & object.left() },
        Whose::Session(target) => {
            // Whether a process is outside the caller's session is a question of sessions, which
            // the tag answers: the rule reads no column of a profile.
            if environ::decide(Some(subject.tag), target, Some(environ::Entry::Environ)).would != Verdict::Deny {
                return Handle::NONE;
            }
            Handle { remove: asked & object.taken(), left: asked & object.left() }
        }
    }
}

/// Why rights are taken from a session's handle to another process, in words a
/// line ends with.
pub const REASON: &str = "the memory or control of a process outside the session, which can hold what the developer has open and would let the session run code in a \
     program Guard does not judge";

/// Why a handle to a process of Guard's own loses rights.
pub const GUARD_REASON: &str = "a process of Guard's own, which no session may stop, suspend or change";

/// Why a handle to a process of Guard's own that asked for rights of both kinds loses the first
/// and keeps the second: what changes or stops it is taken away, and the rights that read it or
/// change who may use it are not on the list of those a handle callback can take away, so the
/// handle keeps them, and this is said.
pub const GUARD_PARTLY_REASON: &str = "a process of Guard's own, which no session may stop, suspend or change: the rights to stop, suspend or change it are taken away, and the rights to read it, which a handle callback cannot take away, are kept";

/// The detail a block of this decision carries, which chooses its words: `partly` for a refusal of
/// rights where others that read were asked for too, which the handle keeps.
pub fn detail_of(d: &Decision) -> Option<&'static str> {
    (d.reason == GUARD_PARTLY_REASON).then_some("partly")
}

/// Why a handle to a process of Guard's own keeps rights that read it, which a
/// handle callback cannot take away, so that they are told and not refused.
pub const GUARD_LEFT_REASON: &str = "a read of a process of Guard's own, which a handle callback cannot take away";

/// Why a handle keeps rights that read a process outside the session, which
/// are told and not refused.
pub const LEFT_REASON: &str = "a read of a process outside the session, which a handle callback cannot take away";

/// What every refusal under this rule says, after what was refused.
pub const TOLD: &str = "Guard keeps a session from debugging, reading or controlling a process outside itself; if it was meant, do it outside the session";

/// The decision for the same request: refused where rights are taken, told where
/// only a read is left, allowed otherwise.
pub fn decision(caller: Option<&Subject<'_>>, whose: Whose<'_>, object: Object, asked: u32) -> Decision {
    let h = decide_open(caller, whose, object, asked);
    match (whose, h) {
        (Whose::Guard, Handle { remove, left }) if remove != 0 && left != 0 => Decision { would: Verdict::Deny, rule: Some(rules::GUARD_ITSELF), reason: GUARD_PARTLY_REASON },
        (Whose::Guard, Handle { remove, .. }) if remove != 0 => Decision { would: Verdict::Deny, rule: Some(rules::GUARD_ITSELF), reason: GUARD_REASON },
        (Whose::Guard, Handle { left, .. }) if left != 0 => Decision { would: Verdict::Log, rule: Some(rules::GUARD_ITSELF), reason: GUARD_LEFT_REASON },
        (_, Handle { remove, .. }) if remove != 0 => Decision { would: Verdict::Deny, rule: Some(RULE), reason: REASON },
        (_, Handle { left, .. }) if left != 0 => Decision { would: Verdict::Log, rule: Some(RULE), reason: LEFT_REASON },
        _ => Decision::ALLOW,
    }
}

/// What a group of rights serves: the ATT&CK rows whose operation needs one of
/// them on a handle to another process or thread, by what the page for each
/// right says it is required for. The row names few calls, so a row is served by
/// the right its name and the right's page agree on.
#[derive(Clone, Copy, Debug)]
pub struct Serves {
    pub object: Object,
    pub rights: u32,
    pub rows: &'static [&'static str],
}

/// The rights the rule takes or leaves, and the rows each serves.
pub const SERVES: &[Serves] = &[
    // Memory changed and a thread made in another process.
    Serves {
        object: Object::Process,
        rights: process::VM_OPERATION | process::VM_WRITE | process::CREATE_THREAD,
        rows: &["T1055.001", "T1055.002", "T1055.005", "T1055.011", "T1055.012", "T1055.015", "T1185"],
    },
    // A thread's context set, or the thread suspended and resumed.
    Serves { object: Object::Thread, rights: thread::SET_CONTEXT | thread::SUSPEND_RESUME, rows: &["T1055.003", "T1055.004", "T1055.005"] },
    // A handle duplicated out of another process, a token used or set.
    Serves { object: Object::Process, rights: process::DUP_HANDLE, rows: &["T1134", "T1134.001", "T1134.003"] },
    Serves { object: Object::Thread, rights: thread::IMPERSONATE | thread::SET_THREAD_TOKEN | thread::DIRECT_IMPERSONATION, rows: &["T1134.001", "T1134.003"] },
    // A process made a child of another.
    Serves { object: Object::Process, rights: process::CREATE_PROCESS, rows: &["T1134.004"] },
    // What is only told: a read of memory, and the token a process holds.
    Serves { object: Object::Process, rights: process::VM_READ, rows: &["T1003.001"] },
    Serves { object: Object::Process, rights: process::QUERY_INFORMATION, rows: &["T1134.002"] },
];

/// The row served by what a session loses of Guard's own processes: an analysis
/// system that is stopped is one of them.
pub const GUARD_ROWS: &[&str] = &["T1685.007"];

/// The rows of the group that a handle's rights do not decide, and why.
pub const NO_MECHANISM: &[(&str, &str)] = &[
    ("T1055.013", "a process made from a transacted file takes no handle to another process; unverified, the row's page not opened"),
    ("T1134.005", "a security identifier added to a directory account is a change in the domain, not a handle"),
];

/// Every ATT&CK row the rights serve, sorted and once each.
pub fn rows() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = SERVES.iter().flat_map(|s| s.rows.iter().copied()).chain(GUARD_ROWS.iter().copied()).collect();
    v.sort_unstable();
    v.dedup();
    v
}
