//! A credential's own tool, bound by its file (`policy::Identity::File`):
//! the facts policy compares, read from `/proc` and the file system. They are
//! read only for an open of a protected file, from a session, by a program
//! whose executable is a path some consumer of that credential names; for
//! every other open nothing past the executable's link is read.
//!
//! The facts are these: the running image is the file at that path, by device
//! and inode, and it and every folder above it are root's and writable by no
//! one else; its contents' SHA-256; whether any of its threads has a tracer;
//! and whether the loader variables that load other code, or the files it maps
//! executable, name anything that is not root's alone. Beside them, so
//! that no other process of its user can read or change its memory: it
//! runs in the daemon's own user namespace, and no core dump of it could
//! reach its user. The loader variables and mappings are a snapshot at
//! the open: code loaded later, such as glibc's character set modules
//! that `GCONV_PATH` names, a plug-in a tool's own configuration or
//! environment names, or code an interpreter reads, is not judged.
//!
//! The digest is the one costly fact, so it is kept by the file unchanged
//! (device, inode, modification and change times, size), for a bounded
//! number of programs, and a program larger than [`MAX_HASHED`] is not
//! hashed at all, which keeps it unbound. It is a SHA-256 from RustCrypto's
//! `sha2` crate, pinned in `Cargo.lock` as the least code of Guard's own
//! to get wrong, of the file at the consumer's path as this daemon opens
//! it, and only of the file that was judged, unchanged while it is
//! read ([`sha256_file`]).
//!
//! The tracer is read once, at the open, so it shows only a tracer attached
//! then. A process of the session's user that may attach to the consumer
//! could change its code before the open and leave no tracer: by detaching
//! first, or by writing through `/proc/PID/mem`. So nothing binds unless
//! Yama's `ptrace_scope` keeps every such process out ([`attach_blocked`]),
//! read at the start and at each decision; once it is seen lower, nothing
//! binds until the daemon starts again.
//!
//! But for a set-group-ID helper, such as Guard's own credential helper for
//! git: a process whose effective and saved group are the helper's and
//! whose real group is not ([`held_group`]) is kept from every other
//! process of its user by its credentials, at any scope, since none has one
//! group equal to all three (`ptrace(2)`). So it binds whatever the scope,
//! while its file is set-group-ID to that group and nothing has left the bit
//! ignored or the process open to its user: `no_new_privs`, seccomp, a tracer,
//! a nosuid mount, a dump (`Binder::facts_seen`).
//!
//! The facts are read on the decision worker, at places a session may
//! choose: its loader variables and the files it maps. So each path's
//! folders are looked up from the root down, and the first that is not
//! root's alone refuses the path before anything below it is touched, since
//! a user may mount a file system only on a folder it can write
//! (`fusermount`'s rule; unverified here). The path itself is looked up
//! last, the image is hashed only once it is known to be root's file at
//! the consumer's path, and one decision makes at most [`MAX_LOOKUPS`]
//! lookups. Still open, and unverified on a running kernel: the first folder
//! the user can write is itself looked up, so a file system the user
//! mounted on it, such as its home folder, answers that lookup; and the
//! image and each mapped file are looked up through `/proc/PID/exe` and
//! `/proc/PID/map_files`, which reach the file wherever it is mounted, in
//! another mount namespace too. A lookup that never returns holds the
//! worker until the stuck-worker exit (`daemon.rs`). Moving every file
//! system call off the decision worker would close both; it is not built.

use std::collections::{HashMap, VecDeque};
use std::io::Read;

use control::protocol::ToolBinding;
use policy::{Consumer, Credential, FileFacts, Identity};

/// The most threads of one process whose tracer is read at a decision; a
/// process with more counts as traced. A plan, well above the threads a
/// credential's tool runs; not measured.
pub const MAX_THREADS: usize = 1024;

/// The most bytes of one program hashed at a decision; a larger program is
/// not hashed, so not bound. A plan sized to keep a first hash well inside
/// the one-second deadline: in the Ubuntu VM Ubuntu's 4 MB `git` took about 2
/// ms; this bound was not timed.
pub const MAX_HASHED: u64 = 32 * 1024 * 1024;

/// How many programs' digests are kept; the oldest is forgotten first,
/// which costs only a hash again.
pub const DIGESTS: usize = 256;

/// The most of a process's environment or memory map read; one longer is
/// not known, so stands for code that is not root's alone, since a session
/// could pad an environment to push a loader variable past any cap.
const MAX_READ: u64 = 1024 * 1024;

/// The most file system lookups, an `lstat` of a path or a `stat` of a
/// mapped file, one decision makes. Past it, whatever is left counts as not
/// root's alone, as an environment too long to read does, so a session
/// naming many places, each root's, cannot hold the worker for long. A
/// plan, set well above the libraries a program maps; not measured on
/// Linux.
pub const MAX_LOOKUPS: usize = 1024;

/// The loader variables that load other code, from `ld.so(8)`.
pub const LOADER_VARIABLES: [&str; 3] = ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"];

/// Where Yama's `ptrace_scope` is read.
pub const PTRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// Whether Yama's `ptrace_scope`, as `text` holds it, keeps every process
/// of the session's user from changing a consumer's code, so long as the
/// consumer runs in the initial user namespace ([`Facts::other_user_ns`]):
/// 2, where only a process with `CAP_SYS_PTRACE` in the user namespace of
/// the target may attach or be traced through `PTRACE_TRACEME`, or 3, where
/// none may (`ptrace(2)`, man-pages 6.7 in the Ubuntu VM). No process of
/// the session holds that capability in the initial namespace, but one
/// holds every capability in a user namespace it made, so a consumer it
/// starts there is open to it at 2: the reason for the namespace check. At
/// 1, as on the hosted runner, a process may attach to its own
/// descendants, so a session may attach to a consumer it started; at 0 to
/// any process of its user; and a kernel without Yama, where the file is
/// missing, keeps the classic rule that 0 names. Any other text, or none,
/// is not known to keep anyone out.
///
/// Reading or writing another process's memory through `/proc/PID/mem`,
/// or with `process_vm_readv` and `process_vm_writev`, asks the same
/// `PTRACE_MODE_ATTACH` check (`proc_pid_mem(5)`, `process_vm_readv(2)`),
/// and makes no tracer, so 2 or 3 closes those too; documented, not run.
pub fn attach_blocked(text: Option<&str>) -> bool {
    matches!(text.map(str::trim), Some("2" | "3"))
}

/// Whether Yama's `ptrace_scope`, its text, keeps this daemon too from
/// reading what call a process is in: at 3 no process may attach to
/// another, root's among them, and `/proc/PID/syscall` asks that same check
/// (`fs/proc/base.c`, `lock_trace()`).
pub fn calls_hidden(text: Option<&str>) -> bool {
    text.map(str::trim) == Some("3")
}

/// Where the kernel's core dump pattern is read.
pub const CORE_PATTERN: &str = "/proc/sys/kernel/core_pattern";

/// Where `fs.suid_dumpable` is read.
pub const SUID_DUMPABLE: &str = "/proc/sys/fs/suid_dumpable";

/// Whether no core dump of a process can reach its user, so that a dump
/// cannot hand the session a bound tool's memory, which neither Yama nor a
/// tracer governs: `pattern` is `kernel.core_pattern` as read,
/// `suid_dumpable` is `fs.suid_dumpable`, `dumpable` whether the process's
/// dumpable attribute is 1, and `hard_core` its hard limit on core files
/// (`u64::MAX` for none). None of any is not known, so is not kept.
///
/// A process that is not dumpable is kept when dumps go to a file, since
/// with its attribute 0 it makes none, and with 2 one readable by root
/// only (`proc_sys_fs(5)`); when dumps are piped to a program, only while
/// `fs.suid_dumpable` is 0, which leaves no attribute but 0. A dumpable
/// one is kept only when dumps go to a file and its hard core limit is 0:
/// a process of its user may raise any of its processes' soft limits up to
/// the hard limit, but only `CAP_SYS_RESOURCE` in the initial user
/// namespace raises a hard limit (`getrlimit(2)`); and a program a dump is
/// piped to is given it whatever the limit (`core(5)`). Ubuntu's own,
/// apport, wrote a crash report holding the core dump in `/var/crash`,
/// owned by the crashing account and readable by it, in the Ubuntu VM, so
/// a pipe is never taken to keep a dump from the account. A file pattern
/// naming a folder the account cannot write would keep it too; that is
/// not judged.
pub fn dump_kept(pattern: Option<&str>, suid_dumpable: Option<&str>, dumpable: Option<bool>, hard_core: Option<u64>) -> bool {
    let Some(pattern) = pattern else {
        return false;
    };
    let piped = pattern.starts_with('|');
    match dumpable {
        Some(false) => !piped || suid_dumpable.map(str::trim) == Some("0"),
        Some(true) => !piped && hard_core == Some(0),
        None => false,
    }
}

/// The effective user ID in `/proc/PID/status`'s text.
pub fn effective_uid(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("Uid:"))?.split_whitespace().nth(1)?.parse().ok()
}

/// Whether a process is dumpable, from the owner of its `/proc/PID` files
/// and its effective user ID: they are its effective user's while its
/// dumpable attribute is 1, and root's otherwise (`proc_pid(5)`). None for
/// a process whose effective user is root, which cannot be told apart.
pub fn dumpable_by_owner(owner: u32, euid: u32) -> Option<bool> {
    match (euid, owner) {
        (0, _) => None,
        (e, o) if o == e => Some(true),
        (_, 0) => Some(false),
        _ => None,
    }
}

/// The hard limit on core files in `/proc/PID/limits`'s text, `u64::MAX`
/// for `unlimited`.
pub fn hard_core(limits: &str) -> Option<u64> {
    let rest = limits.lines().find_map(|l| l.strip_prefix("Max core file size"))?;
    match rest.split_whitespace().nth(1)? {
        "unlimited" => Some(u64::MAX),
        n => n.parse().ok(),
    }
}

/// The real, effective, saved and file system group IDs in
/// `/proc/PID/status`'s text, its `Gid` line (`proc_pid_status(5)`); None
/// unless it gives exactly four.
pub fn gids(status: &str) -> Option<[u32; 4]> {
    let mut given = status.lines().find_map(|l| l.strip_prefix("Gid:"))?.split_whitespace();
    let mut out = [0; 4];
    for g in &mut out {
        *g = given.next()?.parse().ok()?;
    }
    given.next().is_none().then_some(out)
}

/// Whether `no_new_privs` is set, from `/proc/PID/status`'s `NoNewPrivs`
/// line; None if it is missing or neither 0 nor 1.
pub fn no_new_privs(status: &str) -> Option<bool> {
    match status.lines().find_map(|l| l.strip_prefix("NoNewPrivs:"))?.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// The seccomp mode in `/proc/PID/status`'s `Seccomp` line, 0 for none;
/// None if it is missing.
pub fn seccomp_mode(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("Seccomp:"))?.trim().parse().ok()
}

/// The group a process holds as a set-group-ID helper's, from the status of
/// each of its threads: the same effective and saved group on every one,
/// and a real group other than it. A set-group-ID exec leaves a process so
/// (`execve(2)`), and the kernel then keeps every process of its user out
/// of it, since none has one group equal to its real, effective and saved
/// groups at once (`ptrace(2)`). None for any other process, or if a
/// thread's groups could not be read. The file system group is not judged.
pub fn held_group(statuses: &[String]) -> Option<u32> {
    let mut held = None;
    for s in statuses {
        let [real, effective, saved, _] = gids(s)?;
        if effective != saved || real == effective || held.is_some_and(|h| h != effective) {
            return None;
        }
        held = Some(effective);
    }
    held
}

/// File type bits of `st_mode`, the same on every Unix.
const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
/// The set-group-ID bit of `st_mode`, and its group's execute bit.
const S_ISGID: u32 = 0o2000;
const S_IXGRP: u32 = 0o010;

/// A file's own metadata, as `stat(2)` gives it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub size: u64,
    /// Seconds and nanoseconds.
    pub mtime: (i64, i64),
    pub ctime: (i64, i64),
}

/// A program's file unchanged, by which its digest is kept: its device,
/// inode, modification time, change time and size. A digest is made again
/// whenever any of them differs: after a write or truncation in place
/// (modification and change time), a change of owner, mode or links
/// (change time), or another file put at the path, as a package upgrade
/// renames one over it (inode). Kept digests are also forgotten when the
/// daemon starts again, and the oldest once more than [`DIGESTS`] are kept.
/// Two changes by root within one tick of the file system's clock that kept
/// the size could leave one key for two contents; how coarse that clock is
/// was not measured. Only root can change a file root's alone down its
/// path.
type Key = (u64, u64, (i64, i64), (i64, i64), u64);

impl Meta {
    /// Owned by root and writable by no group and no other user.
    pub(crate) fn roots_alone(&self) -> bool {
        self.uid == 0 && self.mode & 0o022 == 0
    }

    pub(crate) fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }

    pub(crate) fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    /// The group an exec of this file runs with as its effective group:
    /// a regular file, set-group-ID, executable by its group, and that
    /// group not root's. None for any other.
    pub(crate) fn setgid_group(&self) -> Option<u32> {
        (self.is_file() && self.mode & (S_ISGID | S_IXGRP) == S_ISGID | S_IXGRP && self.gid != 0).then_some(self.gid)
    }

    fn key(&self) -> Key {
        (self.dev, self.ino, self.mtime, self.ctime, self.size)
    }
}

/// Where the facts are read from: `/proc` and the file system on Linux
/// ([`ProcFiles`]), and stood in for in tests.
pub trait Reader {
    /// The running image's path, `/proc/PID/exe`'s link.
    fn exe(&self, pid: u32) -> Option<String>;
    /// The running image's own metadata, through `/proc/PID/exe`.
    fn image(&self, pid: u32) -> Option<Meta>;
    /// A path's own metadata, with no link followed.
    fn lstat(&self, path: &str) -> Option<Meta>;
    /// `/proc/PID/task/TID/status` for every thread of the process, at
    /// most [`MAX_THREADS`]; None if there are more, or one that has not
    /// ended could not be read.
    fn thread_statuses(&self, pid: u32) -> Option<Vec<String>>;
    /// `/proc/PID/status`, the status of the process's first thread, its
    /// leader, alone.
    fn status(&self, pid: u32) -> Option<String>;
    /// `/proc/PID/environ`, the environment the image was started with;
    /// None if it could not be read whole.
    fn environ(&self, pid: u32) -> Option<Vec<u8>>;
    /// `/proc/PID/maps`; None if it could not be read whole.
    fn maps(&self, pid: u32) -> Option<String>;
    /// The metadata of the file mapped at `range`, `START-END` as the map
    /// gives it, through `/proc/PID/map_files`.
    fn mapped(&self, pid: u32, range: &str) -> Option<Meta>;
    /// The SHA-256 of the file at `path`, only if it is the file `judged`
    /// describes, unchanged while it is read; None if it is not, if it is
    /// longer than `limit`, or if none can be made ([`sha256_file`]).
    fn sha256(&self, path: &str, judged: &Meta, limit: u64) -> Option<[u8; 32]>;
    /// Yama's `ptrace_scope` ([`PTRACE_SCOPE`]); None if it could not be
    /// read.
    fn ptrace_scope(&self) -> Option<String>;
    /// The user namespace the process `pid` runs in, or this daemon's own
    /// for None, by the device and inode of `/proc/PID/ns/user`; None if
    /// it could not be read.
    fn user_ns(&self, pid: Option<u32>) -> Option<(u64, u64)>;
    /// `kernel.core_pattern` ([`CORE_PATTERN`]); None if it could not be
    /// read.
    fn core_pattern(&self) -> Option<String>;
    /// `fs.suid_dumpable` ([`SUID_DUMPABLE`]); None if it could not be read.
    fn suid_dumpable(&self) -> Option<String>;
    /// Whether the process is dumpable ([`dumpable_by_owner`]); None if it
    /// could not be told.
    fn dumpable(&self, pid: u32) -> Option<bool>;
    /// The process's hard limit on core files ([`hard_core`]); None if it
    /// could not be read.
    fn hard_core_limit(&self, pid: u32) -> Option<u64>;
    /// When the process started, in clock ticks after boot, the 22nd field
    /// of `/proc/PID/stat` (`proc_pid_stat(5)`); None if it could not be
    /// read, or the process has ended.
    fn start_ticks(&self, pid: u32) -> Option<u64>;
    /// Now, in the same clock ticks after boot; None if it could not be
    /// read.
    fn boot_ticks_now(&self) -> Option<u64>;
    /// Whether the running image is on a mount that ignores set-user-ID and
    /// set-group-ID bits, by `statvfs(3)` of `/proc/PID/exe`, which reaches
    /// the mount the image was run from; None if it could not be read.
    fn exe_nosuid(&self, pid: u32) -> Option<bool>;
}

/// What was read of one opener, for policy's [`FileFacts`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub path: String,
    pub sha256: Option<[u8; 32]>,
    pub roots_alone: bool,
    pub traced: bool,
    pub foreign_code: bool,
    /// Whether Yama's `ptrace_scope` has let another process of the same
    /// user change this one's code without being its tracer at the open,
    /// now or since the daemon started ([`attach_blocked`]). When it has,
    /// nothing else is read, and the other facts say nothing.
    pub attachable: bool,
    /// Whether it runs in a user namespace other than this daemon's, the
    /// initial one, or that could not be read. A process of the session
    /// holds every capability in a user namespace it made, `CAP_SYS_PTRACE`
    /// among them, so there Yama at 2 lets it attach to, or read and write
    /// the memory of, a consumer it started (`ptrace(2)`). When it does,
    /// nothing else is read. Nothing in its ancestry needs judging too: a
    /// process joins only a user namespace below its own (`setns(2)`), so
    /// one in the initial namespace was started there, or put there by
    /// root; and a process with threads may neither make nor join one
    /// (`unshare(2)`, `setns(2)`), so all its threads share it.
    pub other_user_ns: bool,
    /// Whether a core dump of it could reach its user ([`dump_kept`]),
    /// read at each decision as Yama's scope is. A dump is a read of its
    /// memory that neither Yama nor a tracer governs: a session could make
    /// the tool dump core once it holds the secret.
    pub dump_exposed: bool,
    /// Whether it started, or the program it runs started, before this
    /// daemon could vouch for its memory, or that could not be told
    /// (`Binder::facts_seen`). When it did, nothing else is read.
    pub unvouched: bool,
    /// The group its process holds as a set-group-ID helper's
    /// ([`held_group`]), when it does: then it is judged as a helper, which
    /// its credentials keep from the other processes of its user whatever
    /// Yama's scope, and neither the scope nor the time from which the
    /// daemon saw it at 2 or 3 is asked of it. None for any other process,
    /// judged as any other consumer is.
    pub helper_group: Option<u32>,
    /// What keeps a process holding a helper's group from standing as the
    /// helper ([`Binder::facts_seen`]): empty when nothing does.
    pub helper_faults: Vec<&'static str>,
}

/// A helper's faults, for the log.
pub const HELPER_NOT_SETGID: &str = "its file is not set-group-ID, executable by its group, to the group its process holds";
pub const HELPER_NO_NEW_PRIVS: &str = "no_new_privs is set on one of its threads, or this could not be read";
pub const HELPER_SECCOMP: &str = "a seccomp filter is in force on one of its threads, or this could not be read";
pub const HELPER_DUMPABLE: &str = "it is dumpable: its /proc/PID/status is not root's, or this could not be read";
pub const HELPER_NOSUID: &str = "its program is on a nosuid mount, where the set-group-ID bit is ignored, or this could not be read";
pub const HELPER_SUID_DUMPABLE: &str =
    "fs.suid_dumpable is not 0, so a core dump of it could be taken though it is not dumpable, or this could not be read";
pub const HELPER_LOADER_ENV: &str = "its environment holds a variable glibc's loader reads itself for a set-ID program, \
     GLIBC_TUNABLES or an LD_ or MALLOC_ name, none of which it needs, or it could not be read";
/// Why the agent's client, `ssh`, does not stand as itself under
/// `--agent-client-setgid` when it holds no group.
pub const AGENT_GROUP_NOT_HELD: &str = "it does not hold the group its file is set-group-ID to, as a set-group-ID exec leaves it: \
     no_new_privs, a tracer or a nosuid mount left the bit ignored, or a thread's groups could not be read";

/// Whether `environ`, `/proc/PID/environ`'s NUL-separated entries, names a
/// variable glibc's loader reads itself before it drops the variables it
/// keeps from a set-ID program (`sysdeps/generic/unsecvars.h`, removed in
/// `elf/rtld.c`'s `process_envvars_secure`): `GLIBC_TUNABLES`, a `MALLOC_`
/// name, as the malloc tunables' aliases are (`elf/dl-tunables.list`), or
/// one of its own `LD_` names. The rest it drops are read only later, by
/// the program, and so never in it. An entry is judged by its name, before
/// any `=`.
pub fn loader_reads(environ: &[u8]) -> bool {
    environ.split(|b| *b == 0).any(|entry| {
        let name = entry.split(|b| *b == b'=').next().unwrap_or(entry);
        name == b"GLIBC_TUNABLES" || name.starts_with(b"LD_") || name.starts_with(b"MALLOC_")
    })
}

impl Facts {
    /// The facts of a process whose code another of its user's processes
    /// may have changed: nothing else is read.
    fn attachable(path: String) -> Facts {
        Facts {
            path,
            sha256: None,
            roots_alone: false,
            traced: false,
            foreign_code: false,
            attachable: true,
            other_user_ns: false,
            dump_exposed: false,
            unvouched: false,
            helper_group: None,
            helper_faults: Vec::new(),
        }
    }

    /// The facts of a process in a user namespace other than the daemon's:
    /// nothing else is read.
    fn other_user_ns(path: String) -> Facts {
        Facts { other_user_ns: true, attachable: false, ..Facts::attachable(path) }
    }

    /// The facts of a process this daemon cannot vouch for, by its start or
    /// its program's, holding a helper's group or not: nothing else is
    /// read.
    fn unvouched(path: String, helper_group: Option<u32>) -> Facts {
        Facts { unvouched: true, attachable: false, helper_group, ..Facts::attachable(path) }
    }

    /// What policy compares. Code another process may have changed without
    /// staying its tracer is judged as traced code is: policy's trust check
    /// (`FileFacts::traced`).
    pub fn view(&self) -> FileFacts<'_> {
        FileFacts {
            path: &self.path,
            sha256: self.sha256,
            roots_alone: self.roots_alone,
            traced: self.traced
                || self.attachable
                || self.other_user_ns
                || self.dump_exposed
                || self.unvouched
                || !self.helper_faults.is_empty(),
            foreign_code: self.foreign_code,
        }
    }

    /// What keeps it from standing as a consumer, for the log, whatever the
    /// digest recorded for it.
    pub fn faults(&self) -> String {
        if self.attachable {
            return format!(
                "Yama's ptrace_scope ({PTRACE_SCOPE}) is below 2, or could not be read, now or since the daemon started, so \
                 another process of its user could have changed its code; nothing else was read"
            );
        }
        if self.other_user_ns {
            return "it runs in a user namespace other than guardd-linux's, or that could not be read, where a process of its \
                    user may hold the attach permission over it; nothing else was read"
                .to_owned();
        }
        if self.unvouched && self.helper_group.is_some() {
            return "it holds a set-group-ID helper's group, but guardd-linux did not see the program it runs start, by its exec, \
                    so cannot vouch that the program is the helper's; nothing else was read"
                .to_owned();
        }
        if self.unvouched {
            return "it, or the program it runs, started before guardd-linux could vouch for its memory: it binds only a program \
                    it saw start, in a process started after it first read Yama's ptrace_scope at 2 or 3, since one running \
                    before could have been changed while the scope was lower; or this could not be read. Nothing else was read"
                .to_owned();
        }
        let faults = [
            (self.sha256.is_none(), "no digest made: not hashed, too long, not read whole, or changed while read"),
            (!self.roots_alone, "it or a folder above it is not root's alone"),
            (self.traced, "it has a tracer on one of its threads, or a thread's status could not be read"),
            (self.foreign_code, "a loader variable or a mapped file is not root's alone, or not all could be read"),
            (
                self.dump_exposed,
                "a core dump of it could reach its user: dumps are piped to a program, which no core limit holds back, \
                 or it is dumpable with a hard core limit above 0, or this could not be read",
            ),
        ];
        let named: Vec<&str> = faults.iter().filter(|f| f.0).map(|f| f.1).chain(self.helper_faults.iter().copied()).collect();
        if named.is_empty() { "its digest is not the one recorded".to_owned() } else { named.join("; ") }
    }
}

/// The digests kept, by the file unchanged, the oldest forgotten first.
#[derive(Debug, Default)]
struct Digests {
    map: HashMap<Key, [u8; 32]>,
    order: VecDeque<Key>,
}

impl Digests {
    fn get(&self, key: &Key) -> Option<[u8; 32]> {
        self.map.get(key).copied()
    }

    fn insert(&mut self, key: Key, digest: [u8; 32]) {
        if self.map.insert(key, digest).is_some() {
            return;
        }
        self.order.push_back(key);
        if self.order.len() > DIGESTS
            && let Some(oldest) = self.order.pop_front()
        {
            self.map.remove(&oldest);
        }
    }
}

/// One decision's lookups: each folder's answer, looked up once, and how
/// many lookups of [`MAX_LOOKUPS`] are left.
struct Walk {
    seen: HashMap<String, bool>,
    left: usize,
}

impl Walk {
    fn new() -> Walk {
        Walk { seen: HashMap::new(), left: MAX_LOOKUPS }
    }

    /// Spend one lookup; false when none is left.
    fn spend(&mut self) -> bool {
        let some = self.left > 0;
        self.left = self.left.saturating_sub(1);
        some
    }
}

/// The consumers bound by their file, and the facts read for them.
pub struct Binder<R: Reader> {
    reader: R,
    /// Each file consumer's credential and path.
    files: Vec<(Credential, String)>,
    digests: Digests,
    /// Whether Yama's `ptrace_scope` has been found below 2, or could not be
    /// read, at the start or at any decision since ([`attach_blocked`]).
    /// It stays set: code changed while the scope was lower stays changed
    /// once it is raised. A scope lowered and raised again between two
    /// readings is not seen; only root can change it.
    attachable: bool,
    /// What is to be logged of the digests made ([`Binder::take_notes`]).
    notes: Vec<String>,
    /// This daemon's own user namespace, the initial one where systemd
    /// starts it, read once at the start; None if it could not be read,
    /// and then no file consumer binds ([`Facts::other_user_ns`]).
    own_user_ns: Option<(u64, u64)>,
    /// The time, in clock ticks after boot, from which this daemon has
    /// seen Yama's `ptrace_scope` at 2 or 3; None if it has not, or could
    /// not read the clock.
    vouched_from: Option<u64>,
    /// Guard's own git helper's path, as `--git-helper` gives it: the one
    /// program judged as a set-group-ID helper, and only for git's
    /// credentials.
    helper: Option<String>,
    /// Whether the agent's client, `ssh`, is judged as a set-group-ID
    /// program, as `--agent-client-setgid` asks ([`Binder::agent_facts`]).
    agent_setgid: bool,
}

impl<R: Reader> Binder<R> {
    /// The binder told that the agent's client is set-group-ID, so that it
    /// stands as itself only while its process holds its file's group.
    pub fn with_agent_setgid(mut self, on: bool) -> Self {
        self.agent_setgid = on;
        self
    }

    /// The binder told that `path` is Guard's own git helper, which alone is
    /// judged as the helper; with None, nothing is.
    pub fn with_helper(mut self, path: Option<&str>) -> Self {
        self.helper = path.map(str::to_owned);
        self
    }

    /// Guard's own git helper's path, if it was given.
    pub fn helper(&self) -> Option<&str> {
        self.helper.as_deref()
    }

    pub fn new(reader: R, consumers: &[Consumer]) -> Self {
        let files = file_consumers(consumers);
        // The scope is read first, whatever the consumers, so that one given
        // later by a reload is judged by what this daemon saw from its start;
        // then the clock, so that a process started after it started after
        // the scope was seen at 2 or 3.
        let attachable = !attach_blocked(reader.ptrace_scope().as_deref());
        let vouched_from = if attachable { None } else { reader.boot_ticks_now() };
        let own_user_ns = reader.user_ns(None);
        Binder {
            reader,
            files,
            digests: Digests::default(),
            attachable,
            notes: Vec::new(),
            own_user_ns,
            vouched_from,
            helper: None,
            agent_setgid: false,
        }
    }

    /// Take `consumers` in place of those it was given, as when the
    /// consumers file is read again on SIGHUP.
    /// The digests kept stay, so a tool whose file has not changed is not
    /// hashed again; so does the namespace read at the start, and the time
    /// from which the daemon vouches; and so does a scope once seen below
    /// 2, which a reload does not clear, since code changed while it was
    /// lower stays changed. The scope is read again now.
    pub fn reload(&mut self, consumers: &[Consumer]) {
        self.files = file_consumers(consumers);
        self.attachable |= !attach_blocked(self.reader.ptrace_scope().as_deref());
    }

    /// Whether no file consumer can bind until the daemon starts again:
    /// Yama's `ptrace_scope` has been seen below 2, or could not be read.
    pub fn attachable(&self) -> bool {
        self.attachable
    }

    /// Where core dumps go now, and what that means for binding, for the
    /// log at the start ([`dump_kept`]).
    pub fn core_dump_line(&self) -> String {
        let suid = self.reader.suid_dumpable().map_or_else(|| "unread".to_owned(), |s| s.trim().to_owned());
        match self.reader.core_pattern() {
            None => format!("{CORE_PATTERN} could not be read, so no file consumer binds"),
            Some(p) if p.starts_with('|') => format!(
                "core dumps are piped to {} ({CORE_PATTERN}), whatever a core limit says, so no dumpable file consumer binds \
                 while they are; one that is not dumpable binds only while fs.suid_dumpable is 0 (it is {suid})",
                p[1..].split_whitespace().next().unwrap_or("a program")
            ),
            Some(p) => format!(
                "core dumps are written to a file ({CORE_PATTERN} is {:?}), so a dumpable file consumer binds only with a hard core \
                 limit of 0, which no process of its user can raise",
                p.trim_end()
            ),
        }
    }

    /// Each file consumer's file as it is now, before any decision, one
    /// line each for the log: whether it is root's alone down its path and
    /// its SHA-256 the one recorded for it at install. A file root's alone
    /// is hashed, and its digest kept, so the first open by the tool, its
    /// file unchanged, hashes nothing. This only tells: every open is
    /// judged as it comes, so a file put right since binds then, and one
    /// changed since does not. The daemon logs these lines through
    /// [`Binder::tool_states`].
    #[cfg(test)]
    pub fn check_recorded(&mut self, consumers: &[Consumer]) -> Vec<String> {
        let mut lines: Vec<String> = self.tool_states(consumers).into_iter().map(|(_, line)| line).collect();
        lines.extend(self.helper_line(consumers));
        lines
    }

    /// The line to log when `--git-helper` names a file no git consumer is
    /// recorded at, so that no process is judged as Guard's git helper.
    pub fn helper_line(&self, consumers: &[Consumer]) -> Option<String> {
        let h = self.helper.as_ref()?;
        (!consumers.iter().any(|c| matches!(&c.identity, Identity::File { path, .. } if self.is_helper(c.credential, path))))
            .then(|| format!("--git-helper {h} is no git consumer recorded, so no process is judged as Guard's git helper"))
    }

    /// What [`Binder::check_recorded`] finds of each file consumer, for
    /// `guard status`, with its line for the log: `recorded`, `differs`,
    /// `unhashed` or `unsafe` (`control::protocol::ToolBinding`). A digest
    /// already kept for the file as it is now is not made again.
    pub fn tool_states(&mut self, consumers: &[Consumer]) -> Vec<(ToolBinding, String)> {
        let mut out = Vec::new();
        for c in consumers {
            let Identity::File { path, sha256: recorded } = &c.identity else {
                continue;
            };
            let name = &c.name;
            let tool = |file: &str| ToolBinding { name: name.clone(), path: path.clone(), file: file.to_owned() };
            let mut walk = Walk::new();
            let now = if self.file_roots_alone(path, |_| true, &mut walk) { self.lstat(path, &mut walk) } else { None };
            let Some(now) = now else {
                out.push((
                    tool("unsafe"),
                    format!(
                        "consumer {name}: {path} is missing, is not a regular file, or it or a folder above it is not root's alone, so it binds nothing"
                    ),
                ));
                continue;
            };
            out.push(match self.digest(path, now) {
                None => (
                    tool("unhashed"),
                    format!(
                        "consumer {name}: {path} could not be hashed (longer than {MAX_HASHED} bytes, not read whole, or changed while read), so it binds nothing"
                    ),
                ),
                Some(d) if d == *recorded => (
                    tool("recorded"),
                    match now.setgid_group() {
                        Some(g) if self.is_setgid_client(c.credential) => format!(
                            "consumer {name}: {path} is root's alone, set-group-ID to group {g}, and its SHA-256 is the one recorded: \
                             a session's {name} uses the agent only while its process holds that group and fs.suid_dumpable is 0"
                        ),
                        None if self.is_setgid_client(c.credential) => format!(
                            "consumer {name}: {path} is root's alone and its SHA-256 is the one recorded, but it is not set-group-ID, \
                             as --agent-client-setgid asks, so no session's {name} uses the agent until it is"
                        ),
                        Some(g) if self.is_helper(c.credential, path) => format!(
                            "consumer {name}: {path} is root's alone, set-group-ID to group {g}, and its SHA-256 is the one recorded: \
                             it binds whatever Yama's ptrace_scope, only while its process holds that group and fs.suid_dumpable is 0"
                        ),
                        Some(g) => format!(
                            "consumer {name}: {path} is root's alone and its SHA-256 is the one recorded; it is set-group-ID to group {g}, \
                             but is not the helper guardd-linux was given (--git-helper), so it is judged as any other consumer"
                        ),
                        None => format!("consumer {name}: {path} is root's alone and its SHA-256 is the one recorded"),
                    },
                ),
                Some(d) => (
                    tool("differs"),
                    format!(
                        "consumer {name}: {path}'s SHA-256 is {}, not the one recorded ({}), so it binds nothing until it is recorded again",
                        policy::sha256_hex(&d),
                        policy::sha256_hex(recorded)
                    ),
                ),
            });
        }
        out
    }

    /// Whether a consumer of `credential` at `path` is Guard's own git
    /// helper, as `--git-helper` names it: the one judged as a helper, and
    /// only for git's credentials, which are all it reads.
    fn is_helper(&self, credential: Credential, path: &str) -> bool {
        credential == Credential::GitCredentials && self.helper.as_deref() == Some(path)
    }

    /// Whether a client of `credential` is the agent's, judged as a
    /// set-group-ID program by `--agent-client-setgid`.
    fn is_setgid_client(&self, credential: Credential) -> bool {
        self.agent_setgid && credential == Credential::SshKey
    }

    /// What is to be logged of each digest made, or tried, since the last
    /// call: the file, how long it is and how long hashing it took. A
    /// digest is made only when none is kept for the file as it is now, so
    /// these are few: one for each consumer's file at the start and after
    /// each change to it.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    /// The facts policy needs to judge the process `pid` as a consumer of
    /// `credential`, bound by its file. None when no such consumer is
    /// configured, or the process's executable is not a path one names:
    /// then nothing past the executable's link is read. While Yama's
    /// `ptrace_scope` lets a process change another of its user's code
    /// ([`attach_blocked`]), only that is read, and it refuses.
    #[cfg(test)]
    pub fn facts(&mut self, pid: u32, credential: Credential) -> Option<Facts> {
        self.facts_seen(pid, credential, true)
    }

    /// As [`Binder::facts`], for a process whose program this daemon saw
    /// start, by its exec, since its own start, when `seen`. The scope and
    /// the tracer read here show only what this daemon could see: a process
    /// running before it started could have been changed while the scope
    /// was lower, and one forked since from such a process is a copy of its
    /// memory. So beside them it binds only a program it saw start, in a
    /// process started after the time from which it has seen the scope at
    /// 2 or 3, by clock ticks after boot. A restart moves that time forward,
    /// never back.
    ///
    /// A process holding a set-group-ID helper's group ([`held_group`]) is
    /// judged as the helper instead. Its credentials have kept every
    /// other process of its user out of it since its exec, whatever the
    /// scope, so neither the scope nor that
    /// time is asked of it; it must still be a program the daemon saw
    /// start, in its own user namespace. Beside the facts read of every
    /// consumer, its file must be set-group-ID to that group, `no_new_privs`
    /// and seccomp off on every thread, it not dumpable, its program on a
    /// mount that honours the bit, and `fs.suid_dumpable` 0, read at each
    /// decision ([`Facts::helper_faults`]). The scope is still read and
    /// latched for every other consumer.
    pub fn facts_seen(&mut self, pid: u32, credential: Credential, seen: bool) -> Option<Facts> {
        if !self.files.iter().any(|(c, _)| *c == credential) {
            return None;
        }
        let path = self.reader.exe(pid)?;
        if !self.files.iter().any(|(c, p)| *c == credential && *p == path) {
            return None;
        }
        // The first thread's status first, from `/proc`, where no lookup
        // can hang: whether the process holds a group decides how it is
        // judged. Only Guard's own helper is judged as one: any other consumer
        // holding a group, set-group-ID itself or left one by a set-group-ID
        // ancestor, is judged as every other. Every thread's status is read
        // here for the helper alone, and for any other consumer only past the
        // scope below, for its tracer, so that a refusal at a scope below 2
        // costs one read.
        let leader = self.reader.status(pid);
        let held = leader.as_ref().and_then(|s| held_group(std::slice::from_ref(s)));
        let as_helper = held.is_some() && self.is_helper(credential, &path);
        if let Some(g) = held
            && !as_helper
        {
            self.notes.push(format!(
                "pid {pid} {path} holds group {g} as a set-group-ID program leaves it, but is not the helper guardd-linux was given \
                 (--git-helper) for git's credentials, so it is judged as any other consumer"
            ));
        }
        let read = as_helper.then(|| self.reader.thread_statuses(pid));
        let helper = read.as_ref().and_then(|s| s.as_deref()).and_then(held_group);
        self.attachable |= !attach_blocked(self.reader.ptrace_scope().as_deref());
        if self.attachable && helper.is_none() {
            return Some(Facts::attachable(path));
        }
        if self.own_user_ns.is_none() || self.reader.user_ns(Some(pid)) != self.own_user_ns {
            return Some(Facts::other_user_ns(path));
        }
        let started_after = helper.is_some()
            || matches!((self.vouched_from, self.reader.start_ticks(pid)), (Some(from), Some(start)) if start > from);
        if !seen || !started_after {
            return Some(Facts::unvouched(path, helper));
        }
        let image = self.reader.image(pid);
        let mut walk = Walk::new();
        let roots_alone = image.is_some_and(|m| self.file_roots_alone(&path, |f| f.dev == m.dev && f.ino == m.ino, &mut walk));
        // Hashed only once the image is root's file at the consumer's path,
        // so no file a session chose is read whole on the worker.
        let sha256 = if roots_alone { image.and_then(|m| self.digest(&path, m)) } else { None };
        // A tracer attached at the open, to any thread, since `ptrace`
        // attaches to a thread and each thread shares the memory. One that
        // attaches later, or a change made before the open by a process
        // that then let go, is not seen here; the scope and the namespace
        // read above keep every process of the user from either, but only
        // since this daemon started, which is why a program it did not see
        // start was refused above. A helper's credentials keep them out
        // whatever the scope. The helper's threads were read above.
        let statuses = read.unwrap_or_else(|| self.reader.thread_statuses(pid));
        let traced = statuses.as_ref().is_none_or(|all| all.is_empty() || all.iter().any(|s| tracer(s).is_none_or(|t| t != 0)));
        let foreign_code = !self.loaders_roots_alone(pid, &mut walk) || !self.mappings_roots_alone(pid, &mut walk);
        // Read at each decision, as Yama's scope is: a core dump reads the
        // memory at the moment it is taken, so what counts is whether one
        // could reach the account while the tool holds the secret.
        let dump_exposed = !dump_kept(
            self.reader.core_pattern().as_deref(),
            self.reader.suid_dumpable().as_deref(),
            self.reader.dumpable(pid),
            self.reader.hard_core_limit(pid),
        );
        let helper_faults = match (helper, statuses.as_deref()) {
            (Some(group), Some(all)) => self.helper_faults(pid, group, image, all),
            _ => Vec::new(),
        };
        Some(Facts {
            path,
            sha256,
            roots_alone,
            traced,
            foreign_code,
            attachable: false,
            other_user_ns: false,
            dump_exposed,
            unvouched: false,
            helper_group: helper,
            helper_faults,
        })
    }

    /// The facts for the SSH agent's client, `ssh` (`agent_ask.rs`), judged
    /// by its file alone: the running image the
    /// file at a path an agent client names, root's alone
    /// down that path, with the SHA-256 recorded, in this daemon's own user
    /// namespace, with no tracer at the moment and no loader variable or
    /// mapped file that is not root's alone. Yama's scope, where core dumps
    /// go and when the process started are not judged, so it binds on
    /// Ubuntu's defaults, where no consumer does: the keys never leave the
    /// agent, which runs as an account of its own, so a session that steers
    /// its own `ssh` uses the keys while it runs, as agent only allows
    /// already, and could get past the refusal of forwarding, but never has
    /// a key. None when no client names the program, and then nothing
    /// past its executable's link is read.
    ///
    /// With `--agent-client-setgid`, where the installer has made `ssh`
    /// set-group-ID to a group no account holds, it stands as itself only
    /// while every thread holds that group ([`held_group`]) and passes the
    /// helper's checks ([`Binder::helper_faults`]). Its credentials then
    /// keep every other process of its user from attaching to it, copying
    /// its descriptors or writing its memory, at any scope, its parent's
    /// included; a session that left the bit ignored, by `no_new_privs`, a
    /// tracer or a nosuid mount, runs an `ssh` it can steer, which is
    /// refused.
    pub fn agent_facts(&mut self, pid: u32, credential: Credential) -> Option<Facts> {
        if !self.files.iter().any(|(c, _)| *c == credential) {
            return None;
        }
        let path = self.reader.exe(pid)?;
        if !self.files.iter().any(|(c, p)| *c == credential && *p == path) {
            return None;
        }
        if self.own_user_ns.is_none() || self.reader.user_ns(Some(pid)) != self.own_user_ns {
            return Some(Facts::other_user_ns(path));
        }
        // Judged with no lookup of a place a session chose: unlike a
        // consumer's, this is read on Ubuntu's defaults, where nothing returns
        // early at Yama's scope.
        let image = self.reader.image(pid);
        let mut walk = Walk::new();
        let roots_alone = image.is_some_and(|m| self.file_roots_alone(&path, |f| f.dev == m.dev && f.ino == m.ino, &mut walk));
        let sha256 = if roots_alone { image.and_then(|m| self.digest(&path, m)) } else { None };
        let statuses = self.reader.thread_statuses(pid);
        let traced = statuses.as_ref().is_none_or(|all| all.is_empty() || all.iter().any(|s| tracer(s).is_none_or(|t| t != 0)));
        let foreign_code = !agent_code_alone(self.reader.environ(pid).as_deref(), self.reader.maps(pid).as_deref(), &path);
        let held = statuses.as_deref().and_then(held_group);
        let (helper_group, helper_faults) = match (self.agent_setgid, held, statuses.as_deref()) {
            (false, _, _) => (None, Vec::new()),
            (true, Some(group), Some(all)) => (Some(group), self.helper_faults(pid, group, image, all)),
            (true, _, _) => (None, vec![AGENT_GROUP_NOT_HELD]),
        };
        Some(Facts {
            path,
            sha256,
            roots_alone,
            traced,
            foreign_code,
            attachable: false,
            other_user_ns: false,
            dump_exposed: false,
            unvouched: false,
            helper_group,
            helper_faults,
        })
    }

    /// What keeps a process holding a helper's group, `group`, from standing
    /// as the helper, beyond the facts every consumer is judged by: its
    /// file, `image`, not set-group-ID to that group; `no_new_privs` or a
    /// seccomp filter on any of its threads, `statuses`; it dumpable, by its
    /// `/proc/PID/status` not being root's (`proc_pid(5)`; its `/proc/PID`
    /// folder stays its effective user's and group's, `fs/proc/base.c`'s
    /// `task_dump_owner()`); its program on a nosuid mount; or
    /// `fs.suid_dumpable` other than 0, a choice of no set-ID core
    /// dumps over trusting apport with them. Each that could not be read
    /// counts as failing.
    fn helper_faults(&self, pid: u32, group: u32, image: Option<Meta>, statuses: &[String]) -> Vec<&'static str> {
        let faults = [
            (image.and_then(|m| m.setgid_group()) != Some(group), HELPER_NOT_SETGID),
            (!statuses.iter().all(|s| no_new_privs(s) == Some(false)), HELPER_NO_NEW_PRIVS),
            (!statuses.iter().all(|s| seccomp_mode(s) == Some(0)), HELPER_SECCOMP),
            (self.reader.dumpable(pid) != Some(false), HELPER_DUMPABLE),
            (self.reader.exe_nosuid(pid) != Some(false), HELPER_NOSUID),
            (self.reader.suid_dumpable().as_deref().map(str::trim) != Some("0"), HELPER_SUID_DUMPABLE),
            (self.reader.environ(pid).is_none_or(|e| loader_reads(&e)), HELPER_LOADER_ENV),
        ];
        faults.iter().filter(|f| f.0).map(|f| f.1).collect()
    }

    /// The digest of the image, the file at `path`, kept by the file
    /// unchanged; none for one longer than [`MAX_HASHED`].
    fn digest(&mut self, path: &str, image: Meta) -> Option<[u8; 32]> {
        if !image.is_file() || image.size > MAX_HASHED {
            return None;
        }
        if let Some(d) = self.digests.get(&image.key()) {
            return Some(d);
        }
        let started = std::time::Instant::now();
        let made = self.reader.sha256(path, &image, MAX_HASHED);
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let (dev, ino, size) = (image.dev, image.ino, image.size);
        let Some(d) = made else {
            self.notes.push(format!(
                "no digest made of {path} (device {dev}, inode {ino}) after {ms:.1} ms: not the file judged, changed while read, or not read whole"
            ));
            return None;
        };
        self.notes.push(format!(
            "hashed {path} (device {dev}, inode {ino}): {size} bytes in {ms:.1} ms, kept until its device, inode, size, modification or change time differs"
        ));
        self.digests.insert(image.key(), d);
        Some(d)
    }

    /// A path's own metadata, as one of this decision's lookups; none when
    /// none is left.
    fn lstat(&self, path: &str, walk: &mut Walk) -> Option<Meta> {
        if walk.spend() { self.reader.lstat(path) } else { None }
    }

    /// Whether every folder above `path`, absolute, is root's alone, looked
    /// up from the root down and each once per decision. The first that is
    /// not refuses the path, before any folder below it is touched.
    fn folders_roots_alone(&self, path: &str, walk: &mut Walk) -> bool {
        let folders = std::iter::once("/").chain(path.match_indices('/').skip(1).map(|(i, _)| &path[..i]));
        for folder in folders {
            let ok = match walk.seen.get(folder) {
                Some(ok) => *ok,
                None => {
                    let ok = self.lstat(folder, walk).is_some_and(|m| m.is_dir() && m.roots_alone());
                    walk.seen.insert(folder.to_owned(), ok);
                    ok
                }
            };
            if !ok {
                return false;
            }
        }
        true
    }

    /// Whether the regular file at `path`, absolute and plain, is root's
    /// alone and `is_it` holds of it, with every folder above it root's
    /// alone, which is looked up first.
    fn file_roots_alone(&self, path: &str, is_it: impl Fn(&Meta) -> bool, walk: &mut Walk) -> bool {
        plain(path)
            && self.folders_roots_alone(path, walk)
            && self.lstat(path, walk).is_some_and(|m| m.is_file() && m.roots_alone() && is_it(&m))
    }

    /// Whether every place a loader variable names is root's alone, it and
    /// every folder above it, the folders looked up first; a place that is
    /// missing or not an absolute path is not.
    fn loaders_roots_alone(&self, pid: u32, walk: &mut Walk) -> bool {
        let Some(places) = self.reader.environ(pid).as_deref().and_then(loader_places) else {
            return false;
        };
        places.iter().all(|p| {
            plain(p)
                && self.folders_roots_alone(p, walk)
                && self.lstat(p, walk).is_some_and(|m| (m.is_file() || m.is_dir()) && m.roots_alone())
        })
    }

    /// Whether every file mapped executable is root's alone, judged by the
    /// mapped file itself, and every folder above the path it was mapped
    /// from, the folders looked up first. An executable mapping of no file,
    /// such as a JIT's, is not judged here. Code put in one by another
    /// process needs the attach permission, which a tracer at the open does
    /// not stand for, since the writer may have let go first, or never
    /// attached and written through `/proc/PID/mem`: Yama's `ptrace_scope`
    /// at 2 or 3 does ([`attach_blocked`]).
    fn mappings_roots_alone(&self, pid: u32, walk: &mut Walk) -> bool {
        let Some(maps) = self.reader.maps(pid) else {
            return false;
        };
        executable_mappings(&maps).iter().all(|(range, path)| {
            plain(path)
                && self.folders_roots_alone(path, walk)
                && walk.spend()
                && self.reader.mapped(pid, range).is_some_and(|m| m.is_file() && m.roots_alone())
        })
    }
}

/// The folders, root's on every Ubuntu machine, below which the agent's
/// client may map code, compared as strings with no lookup: a session can
/// make no name below them, nor mount on them from the daemon's own
/// namespaces, which the client must be in.
pub const AGENT_CODE_PLACES: [&str; 4] = ["/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"];

/// Whether the agent's client runs only its own code and the system's, by
/// strings alone: no loader variable set at all, for `ssh` needs none, and
/// every executable mapping the image itself or below [`AGENT_CODE_PLACES`].
/// Either unread is not alone.
pub fn agent_code_alone(environ: Option<&[u8]>, maps: Option<&str>, image: &str) -> bool {
    let (Some(environ), Some(maps)) = (environ, maps) else {
        return false;
    };
    let loader_set = environ.split(|b| *b == 0).any(|entry| LOADER_VARIABLES.iter().any(|v| entry.strip_prefix(v.as_bytes()).is_some_and(|rest| rest.starts_with(b"="))));
    !loader_set
        && executable_mappings(maps)
            .iter()
            .all(|(_, path)| plain(path) && (path == image || AGENT_CODE_PLACES.iter().any(|p| path.starts_with(p))))
}

/// Whether `path` is absolute with no empty, `.` or `..` part, as the
/// kernel gives a file's path, and not one it marks deleted.
pub(crate) fn plain(path: &str) -> bool {
    !path.ends_with(" (deleted)") && path.strip_prefix('/').is_some_and(|p| p.split('/').all(|c| !c.is_empty() && c != "." && c != ".."))
}

/// Each consumer bound by its file: its credential and its path.
fn file_consumers(consumers: &[Consumer]) -> Vec<(Credential, String)> {
    consumers
        .iter()
        .filter_map(|c| match &c.identity {
            Identity::File { path, .. } => Some((c.credential, path.clone())),
            _ => None,
        })
        .collect()
}

/// The tracer's pid in `/proc/PID/status`'s text, 0 for none.
pub fn tracer(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?.trim().parse().ok()
}

/// The places the loader variables in `environ` name: each entry of
/// `LD_LIBRARY_PATH`, split at colons and semicolons, and of `LD_PRELOAD`
/// and `LD_AUDIT`, split at colons and spaces as `ld.so(8)` gives them. An
/// empty entry inside `LD_LIBRARY_PATH`, or any entry that is not absolute,
/// such as a bare library name the loader would search for, names no fixed
/// place: returned as itself, so the caller finds it not plain. Splitting
/// finer than the loader does only checks more. None if a value is not
/// UTF-8.
pub fn loader_places(environ: &[u8]) -> Option<Vec<String>> {
    let mut places = Vec::new();
    for entry in environ.split(|b| *b == 0) {
        let Some(eq) = entry.iter().position(|b| *b == b'=') else {
            continue;
        };
        let (name, value) = (&entry[..eq], &entry[eq + 1..]);
        let Some(variable) = LOADER_VARIABLES.iter().find(|v| v.as_bytes() == name) else {
            continue;
        };
        let value = std::str::from_utf8(value).ok()?;
        if *variable == "LD_LIBRARY_PATH" {
            // An empty value is ignored by the loader (unverified); an
            // empty entry within one is not.
            if !value.is_empty() {
                places.extend(value.split([':', ';']).map(str::to_owned));
            }
        } else {
            places.extend(value.split(|c: char| c == ':' || c.is_ascii_whitespace()).filter(|p| !p.is_empty()).map(str::to_owned));
        }
    }
    Some(places)
}

/// Each mapping in `/proc/PID/maps`'s text that is executable and backed by
/// a file: its address range, as `/proc/PID/map_files` names it
/// ([`map_files_name`]), and the path it was mapped from. A path holds
/// everything after the fifth field, spaces included.
pub fn executable_mappings(maps: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in maps.lines() {
        let mut rest = line;
        let mut fields = [""; 5];
        for f in &mut fields {
            let t = rest.trim_start();
            let end = t.find(char::is_whitespace).unwrap_or(t.len());
            *f = &t[..end];
            rest = &t[end..];
        }
        let path = rest.trim_start();
        if fields[1].as_bytes().get(2) == Some(&b'x') && !path.is_empty() && !path.starts_with('[') {
            out.push((map_files_name(fields[0]), path.to_owned()));
        }
    }
    out
}

/// An address range as `/proc/PID/map_files` names it, two hex numbers
/// with no leading zeros, from `/proc/PID/maps`'s, which pads each address
/// to eight digits: in the Ubuntu VM `python3`'s program, mapped at
/// 0x400000, is `00400000-00a0e000` in one and `400000-a0e000` in the
/// other. A range that is not two hex numbers is kept as it is, and then
/// found nowhere, so counts as not root's alone.
fn map_files_name(range: &str) -> String {
    let parsed = range.split_once('-').and_then(|(a, b)| Some((u64::from_str_radix(a, 16).ok()?, u64::from_str_radix(b, 16).ok()?)));
    parsed.map_or_else(|| range.to_owned(), |(a, b)| format!("{a:x}-{b:x}"))
}

/// The real `/proc` and file system. Every fact is read by a `stat`, a
/// `readlink` or a read of `/proc`, none of which raises a fanotify
/// permission event on a marked file system.
pub struct ProcFiles;

fn meta(m: &std::fs::Metadata) -> Meta {
    use std::os::unix::fs::MetadataExt;
    Meta {
        dev: m.dev(),
        ino: m.ino(),
        uid: m.uid(),
        gid: m.gid(),
        mode: m.mode(),
        size: m.size(),
        mtime: (m.mtime(), m.mtime_nsec()),
        ctime: (m.ctime(), m.ctime_nsec()),
    }
}

/// How much of a program is read at a time while it is hashed.
const CHUNK: usize = 64 * 1024;

/// The SHA-256 of the regular file at `path`, as this daemon opens it, only
/// if it is the file `judged` describes, unchanged from before its first
/// byte is read to after its last: None if it is not, if it is longer than
/// `limit`, or if it cannot be read whole.
///
/// The path is opened with no link followed at its end, and never waits on
/// a FIFO or a device; its folders were looked up before, each a folder of
/// root's alone (`Binder::facts`). The opened file must match `judged` by
/// device, inode, size, modification and change time both before the first
/// read and after the last, and must hold exactly `judged.size` bytes. So
/// what is hashed is the file that was judged root's alone, not one put at
/// its path since, and not one changed while it was read: a write, a
/// truncation, a change of owner or mode, or a rename sets its change time.
/// Only root can do any of these to a file root's alone down its path; a
/// session cannot. The hash is RustCrypto's `sha2`. On Linux the open
/// raises a permission event from this daemon, which the reader answers at
/// once (`daemon.rs`).
pub fn sha256_file(path: &str, judged: &Meta, limit: u64) -> Option<[u8; 32]> {
    use sha2::Digest;
    use std::os::unix::fs::OpenOptionsExt;
    if !judged.is_file() || judged.size > limit {
        return None;
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .ok()?;
    let unchanged = |f: &std::fs::File| f.metadata().is_ok_and(|m| meta(&m).key() == judged.key());
    if !unchanged(&file) {
        return None;
    }
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut read = 0u64;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        read += n as u64;
        if read > judged.size {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    (read == judged.size && unchanged(&file)).then(|| hasher.finalize().into())
}

/// At most [`MAX_READ`] bytes of a file; None if it holds more.
fn read_whole(path: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    std::fs::File::open(path).ok()?.take(MAX_READ + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= MAX_READ).then_some(out)
}

impl Reader for ProcFiles {
    fn exe(&self, pid: u32) -> Option<String> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()?.into_os_string().into_string().ok()
    }

    fn image(&self, pid: u32) -> Option<Meta> {
        std::fs::metadata(format!("/proc/{pid}/exe")).ok().map(|m| meta(&m))
    }

    fn lstat(&self, path: &str) -> Option<Meta> {
        std::fs::symlink_metadata(path).ok().map(|m| meta(&m))
    }

    fn thread_statuses(&self, pid: u32) -> Option<Vec<String>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(format!("/proc/{pid}/task")).ok()? {
            if out.len() == MAX_THREADS {
                return None;
            }
            let mut path = entry.ok()?.path();
            path.push("status");
            match std::fs::read(&path).map(|b| String::from_utf8_lossy(&b).into_owned()) {
                Ok(s) => out.push(s),
                // A thread that has ended since the folder was read has no
                // tracer to judge.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => {}
                Err(_) => return None,
            }
        }
        Some(out)
    }

    fn status(&self, pid: u32) -> Option<String> {
        crate::procfs::read_status(format!("/proc/{pid}/status"))
    }

    fn environ(&self, pid: u32) -> Option<Vec<u8>> {
        read_whole(&format!("/proc/{pid}/environ"))
    }

    fn maps(&self, pid: u32) -> Option<String> {
        String::from_utf8(read_whole(&format!("/proc/{pid}/maps"))?).ok()
    }

    fn mapped(&self, pid: u32, range: &str) -> Option<Meta> {
        std::fs::metadata(format!("/proc/{pid}/map_files/{range}")).ok().map(|m| meta(&m))
    }

    fn sha256(&self, path: &str, judged: &Meta, limit: u64) -> Option<[u8; 32]> {
        sha256_file(path, judged, limit)
    }

    fn ptrace_scope(&self) -> Option<String> {
        std::fs::read_to_string(PTRACE_SCOPE).ok()
    }

    fn user_ns(&self, pid: Option<u32>) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let path = pid.map_or_else(|| "/proc/self/ns/user".to_owned(), |pid| format!("/proc/{pid}/ns/user"));
        std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }

    fn core_pattern(&self) -> Option<String> {
        std::fs::read_to_string(CORE_PATTERN).ok()
    }

    fn suid_dumpable(&self) -> Option<String> {
        std::fs::read_to_string(SUID_DUMPABLE).ok()
    }

    fn dumpable(&self, pid: u32) -> Option<bool> {
        use std::os::unix::fs::MetadataExt;
        let status = format!("/proc/{pid}/status");
        let owner = std::fs::metadata(&status).ok()?.uid();
        dumpable_by_owner(owner, effective_uid(&crate::procfs::read_status(&status)?)?)
    }

    fn hard_core_limit(&self, pid: u32) -> Option<u64> {
        hard_core(&std::fs::read_to_string(format!("/proc/{pid}/limits")).ok()?)
    }

    fn start_ticks(&self, pid: u32) -> Option<u64> {
        crate::procfs::parse_stat_alive(&std::fs::read(format!("/proc/{pid}/stat")).ok()?).map(|a| a.start)
    }

    fn boot_ticks_now(&self) -> Option<u64> {
        boot_ticks()
    }

    fn exe_nosuid(&self, pid: u32) -> Option<bool> {
        exe_nosuid(pid)
    }
}

/// Whether the process's running image is on a nosuid mount, by
/// `statvfs(3)` of `/proc/PID/exe`; in the Ubuntu VM it gave `ST_NOSUID`
/// for a program run from `/dev/shm` and not for one from `/opt`.
#[cfg(target_os = "linux")]
fn exe_nosuid(pid: u32) -> Option<bool> {
    let path = std::ffi::CString::new(format!("/proc/{pid}/exe")).ok()?;
    // SAFETY: an all-zero `statvfs` is a valid value for the call to fill.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a NUL-terminated string and `s` lives across the
    // call, which only fills it.
    if unsafe { libc::statvfs(path.as_ptr(), &mut s) } != 0 {
        return None;
    }
    Some(s.f_flag & libc::ST_NOSUID != 0)
}

#[cfg(not(target_os = "linux"))]
fn exe_nosuid(_: u32) -> Option<bool> {
    None
}

/// Now, in clock ticks after boot, the unit of a process's start time in
/// `/proc/PID/stat`: the kernel gives that time from `CLOCK_BOOTTIME` at
/// the process's start, in ticks of `sysconf(_SC_CLK_TCK)`, rounded down
/// (`proc_pid_stat(5)`). None where that clock is not offered.
#[cfg(target_os = "linux")]
pub fn boot_ticks() -> Option<u64> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: fills `ts`, which lives across the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    // SAFETY: reads one configuration value.
    let hz = u128::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok().filter(|h| *h > 0)?;
    let ns = u128::try_from(ts.tv_sec).ok()? * 1_000_000_000 + u128::try_from(ts.tv_nsec).ok()?;
    u64::try_from(ns * hz / 1_000_000_000).ok()
}

#[cfg(not(target_os = "linux"))]
pub fn boot_ticks() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const GIT: &str = "/usr/bin/git";
    const DIGEST: [u8; 32] = [0x5a; 32];

    fn root_dir() -> Meta {
        Meta { uid: 0, mode: S_IFDIR | 0o755, ..Meta::default() }
    }

    fn root_file(ino: u64) -> Meta {
        Meta { dev: 2049, ino, uid: 0, gid: 0, mode: S_IFREG | 0o755, size: 1_000_000, mtime: (1, 0), ctime: (1, 0) }
    }

    /// A stand-in `/proc` and file system, with a count of each costly read.
    struct Fake {
        exe: RefCell<HashMap<u32, String>>,
        /// Each process's running image, apart from what its path holds now.
        images: RefCell<HashMap<u32, Meta>>,
        files: RefCell<HashMap<String, Meta>>,
        status: RefCell<String>,
        environ: RefCell<Option<Vec<u8>>>,
        maps: RefCell<Option<String>>,
        mapped: RefCell<HashMap<String, Meta>>,
        digest: Cell<Option<[u8; 32]>>,
        hashes: Cell<u32>,
        reads: Cell<u32>,
        /// Yama's `ptrace_scope`, 2 unless a test says otherwise.
        scope: RefCell<Option<String>>,
        /// Each lookup, in order: a path given to `lstat`, or `map:RANGE`.
        looked: RefCell<Vec<String>>,
        /// Every opener's user namespace, and the daemon's own; the
        /// initial one unless a test says otherwise.
        user_ns: RefCell<Option<(u64, u64)>>,
        own_ns: RefCell<Option<(u64, u64)>>,
        /// Core dumps: the pattern, `fs.suid_dumpable`, and every opener's
        /// dumpable attribute and hard core limit; by default written to a
        /// file, and the opener dumpable with a hard limit of 0.
        pattern: RefCell<Option<String>>,
        suid: RefCell<Option<String>>,
        dump: Cell<Option<bool>>,
        hard: Cell<Option<u64>>,
        /// The statuses of threads other than the first, whose status is
        /// `status`; and whether they could not all be read.
        threads: RefCell<Vec<String>>,
        threads_unread: Cell<bool>,
        /// Every opener's start, and now, in clock ticks after boot; by
        /// default it started after the daemon.
        start: Cell<Option<u64>>,
        boot_now: Cell<Option<u64>>,
        /// One opener's own first status, in place of `status`.
        pid_status: RefCell<HashMap<u32, String>>,
        /// Whether every opener's program is on a nosuid mount; by default
        /// on one that honours the set-ID bits.
        nosuid: Cell<Option<bool>>,
        /// How many times every thread's status was read.
        thread_reads: Cell<u32>,
    }

    impl Fake {
        /// The first thread's status of the process `pid`.
        fn leader(&self, pid: u32) -> String {
            self.pid_status.borrow().get(&pid).cloned().unwrap_or_else(|| self.status.borrow().clone())
        }
    }

    /// The initial user namespace as `/proc/PID/ns/user` gives it: the
    /// device of the namespace file system and the kernel's fixed inode
    /// for the initial namespace, 0xEFFFFFFD (the VM's `readlink` shows
    /// `user:[4026531837]`).
    const INIT_NS: (u64, u64) = (4, 0xEFFF_FFFD);

    impl Default for Fake {
        fn default() -> Self {
            let mut files = HashMap::new();
            for d in ["/", "/usr", "/usr/bin", "/usr/lib", "/usr/lib/x86_64-linux-gnu", "/home"] {
                files.insert(d.to_owned(), root_dir());
            }
            files.insert(GIT.to_owned(), root_file(1710));
            files.insert("/usr/lib/x86_64-linux-gnu/libc.so.6".to_owned(), root_file(2000));
            files.insert("/home/dev".to_owned(), Meta { uid: 1001, mode: S_IFDIR | 0o750, ..Meta::default() });
            files.insert("/home/dev/git-copy".to_owned(), Meta { uid: 1001, ..root_file(320_020) });
            files.insert("/home/dev/lib".to_owned(), Meta { uid: 1001, mode: S_IFDIR | 0o700, ..Meta::default() });
            let mapped = HashMap::from([
                ("1000-2000".to_owned(), root_file(1710)),
                ("3000-4000".to_owned(), root_file(2000)),
            ]);
            Fake {
                exe: RefCell::new(HashMap::from([(300, GIT.to_owned()), (301, "/usr/bin/cat".to_owned())])),
                images: RefCell::new(HashMap::from([(300, root_file(1710)), (301, root_file(1800))])),
                files: RefCell::new(files),
                status: RefCell::new("Name:\tgit\nTracerPid:\t0\nUid:\t1001\n".to_owned()),
                environ: RefCell::new(Some(b"HOME=/home/dev\0PATH=/usr/bin\0".to_vec())),
                maps: RefCell::new(Some(
                    "1000-2000 r-xp 00000000 08:01 1710       /usr/bin/git\n\
                     3000-4000 r-xp 00000000 08:01 2000       /usr/lib/x86_64-linux-gnu/libc.so.6\n\
                     5000-6000 rw-p 00000000 00:00 0          /home/dev/data.bin\n\
                     7000-8000 r-xp 00000000 00:00 0          [vdso]\n"
                        .to_owned(),
                )),
                mapped: RefCell::new(mapped),
                digest: Cell::new(Some(DIGEST)),
                hashes: Cell::new(0),
                reads: Cell::new(0),
                scope: RefCell::new(Some("2\n".to_owned())),
                looked: RefCell::new(Vec::new()),
                user_ns: RefCell::new(Some(INIT_NS)),
                own_ns: RefCell::new(Some(INIT_NS)),
                pattern: RefCell::new(Some("core\n".to_owned())),
                suid: RefCell::new(Some("2\n".to_owned())),
                dump: Cell::new(Some(true)),
                hard: Cell::new(Some(0)),
                threads: RefCell::new(Vec::new()),
                threads_unread: Cell::new(false),
                start: Cell::new(Some(2000)),
                boot_now: Cell::new(Some(1000)),
                pid_status: RefCell::new(HashMap::new()),
                nosuid: Cell::new(Some(false)),
                thread_reads: Cell::new(0),
            }
        }
    }

    impl Reader for &Fake {
        fn exe(&self, pid: u32) -> Option<String> {
            self.exe.borrow().get(&pid).cloned()
        }
        fn image(&self, pid: u32) -> Option<Meta> {
            self.reads.set(self.reads.get() + 1);
            self.images.borrow().get(&pid).copied()
        }
        fn lstat(&self, path: &str) -> Option<Meta> {
            self.looked.borrow_mut().push(path.to_owned());
            self.files.borrow().get(path).copied()
        }
        fn thread_statuses(&self, pid: u32) -> Option<Vec<String>> {
            self.thread_reads.set(self.thread_reads.get() + 1);
            let mut all = vec![self.leader(pid)];
            all.extend(self.threads.borrow().iter().cloned());
            (!self.threads_unread.get()).then_some(all)
        }
        fn status(&self, pid: u32) -> Option<String> {
            Some(self.leader(pid))
        }
        fn environ(&self, _: u32) -> Option<Vec<u8>> {
            self.environ.borrow().clone()
        }
        fn maps(&self, _: u32) -> Option<String> {
            self.maps.borrow().clone()
        }
        fn mapped(&self, _: u32, range: &str) -> Option<Meta> {
            self.looked.borrow_mut().push(format!("map:{range}"));
            self.mapped.borrow().get(range).copied()
        }
        fn sha256(&self, path: &str, judged: &Meta, limit: u64) -> Option<[u8; 32]> {
            assert_eq!(limit, MAX_HASHED);
            // Only the program's own file, as it was judged.
            assert_eq!(self.files.borrow().get(path).map(|f| (f.dev, f.ino)), Some((judged.dev, judged.ino)), "{path}");
            self.hashes.set(self.hashes.get() + 1);
            self.digest.get()
        }
        fn ptrace_scope(&self) -> Option<String> {
            self.scope.borrow().clone()
        }
        fn user_ns(&self, pid: Option<u32>) -> Option<(u64, u64)> {
            *if pid.is_some() { &self.user_ns } else { &self.own_ns }.borrow()
        }
        fn core_pattern(&self) -> Option<String> {
            self.pattern.borrow().clone()
        }
        fn suid_dumpable(&self) -> Option<String> {
            self.suid.borrow().clone()
        }
        fn dumpable(&self, _: u32) -> Option<bool> {
            self.dump.get()
        }
        fn hard_core_limit(&self, _: u32) -> Option<u64> {
            self.hard.get()
        }
        fn start_ticks(&self, _: u32) -> Option<u64> {
            self.start.get()
        }
        fn boot_ticks_now(&self) -> Option<u64> {
            self.boot_now.get()
        }
        fn exe_nosuid(&self, _: u32) -> Option<bool> {
            self.nosuid.get()
        }
    }

    fn consumers() -> Vec<Consumer> {
        let hex: String = DIGEST.iter().map(|b| format!("{b:02x}")).collect();
        vec![
            Consumer::parse(&format!("git:file:{GIT}:sha256:{hex}")).unwrap(),
            Consumer::parse("gh:team:VEKTX9H2N7:gh").unwrap(),
        ]
    }

    fn good() -> Facts {
        Facts {
            path: GIT.into(),
            sha256: Some(DIGEST),
            roots_alone: true,
            traced: false,
            foreign_code: false,
            attachable: false,
            other_user_ns: false,
            dump_exposed: false,
            unvouched: false,
            helper_group: None,
            helper_faults: Vec::new(),
        }
    }

    /// The rule for core dumps: a pipe is never taken to keep a dump from
    /// the account; a file is, for a dumpable process only with a hard
    /// core limit of 0, and for one that is not dumpable always.
    #[test]
    fn a_core_dump_is_kept_from_the_account_only_where_nothing_can_hand_it_over() {
        let apport = Some("|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E\n");
        let file = Some("core\n");
        for (pattern, suid, dumpable, hard, kept) in [
            (file, Some("2"), Some(true), Some(0), true),
            (file, Some("2"), Some(true), Some(4096), false),
            (file, Some("2"), Some(true), Some(u64::MAX), false),
            (file, Some("2"), Some(true), None, false),
            (file, Some("2"), Some(false), Some(u64::MAX), true),
            (apport, Some("2"), Some(true), Some(0), false),
            (apport, Some("2"), Some(false), Some(0), false),
            (apport, Some("0\n"), Some(false), Some(u64::MAX), true),
            (apport, None, Some(false), Some(0), false),
            (file, Some("2"), None, Some(0), false),
            (None, Some("0"), Some(false), Some(0), false),
        ] {
            assert_eq!(dump_kept(pattern, suid, dumpable, hard), kept, "{pattern:?} {suid:?} {dumpable:?} {hard:?}");
        }
        let limits = "Limit                     Soft Limit           Hard Limit           Units     \n\
                      Max file size             unlimited            unlimited            bytes     \n\
                      Max core file size        0                    unlimited            bytes     \n";
        assert_eq!(hard_core(limits), Some(u64::MAX));
        assert_eq!(hard_core(&limits.replace("0                    unlimited", "0                    0")), Some(0));
        assert_eq!(hard_core("Max file size 0 0 bytes\n"), None);
        assert_eq!(effective_uid("Name:\tgit\nUid:\t1001\t1002\t1001\t1001\n"), Some(1002));
        assert_eq!(effective_uid("Uid:\t1001\n"), None);
        assert_eq!(dumpable_by_owner(1001, 1001), Some(true));
        assert_eq!(dumpable_by_owner(0, 1001), Some(false));
        assert_eq!((dumpable_by_owner(0, 0), dumpable_by_owner(1002, 1001)), (None, None));
    }

    /// A mapping's range is given as `/proc/PID/map_files` names it, with
    /// no leading zeros, though `/proc/PID/maps` pads an address to eight
    /// digits: Ubuntu's `python3`, not position-independent, maps its
    /// program at 0x400000, and its range was looked up as `00400000-…`,
    /// found nowhere, so it never bound.
    #[test]
    fn a_mapping_is_looked_up_by_the_name_map_files_gives_it() {
        let maps = "00400000-00a0e000 r-xp 00000000 fd:01 2092 /usr/bin/python3.12\n\
                    f23588d60000-f23588efa000 r-xp 00000000 fd:01 2970 /usr/lib/aarch64-linux-gnu/libc.so.6\n\
                    0000x-zz r-xp 00000000 fd:01 9 /usr/lib/odd.so\n";
        assert_eq!(
            executable_mappings(maps),
            vec![
                ("400000-a0e000".to_owned(), "/usr/bin/python3.12".to_owned()),
                ("f23588d60000-f23588efa000".to_owned(), "/usr/lib/aarch64-linux-gnu/libc.so.6".to_owned()),
                ("0000x-zz".to_owned(), "/usr/lib/odd.so".to_owned()),
            ]
        );
    }

    /// A tracer on any thread of the tool is seen, not only one on its
    /// first: `ptrace` attaches to a thread, and `/proc/PID/status` shows
    /// the first thread's tracer alone. Threads whose status
    /// could not all be read count as traced.
    #[test]
    fn a_tracer_on_any_thread_of_the_tool_is_seen() {
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &consumers());
        fake.threads.borrow_mut().push("Name:\tgit\nTracerPid:\t0\n".into());
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()), "two threads, neither traced");
        fake.threads.borrow_mut().push("Name:\tgit\nTracerPid:\t4242\n".into());
        let f = b.facts(300, Credential::GitCredentials).unwrap();
        assert!(f.traced, "the third thread traced: {f:?}");
        assert!(f.faults().starts_with("it has a tracer"), "{}", f.faults());
        fake.threads.borrow_mut().clear();
        fake.threads_unread.set(true);
        assert!(b.facts(300, Credential::GitCredentials).unwrap().traced, "not all read");
    }

    /// The real reader reads every thread of a process with threads.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_real_reader_reads_every_thread() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || rx.recv());
        let statuses = ProcFiles.thread_statuses(std::process::id()).expect("read");
        assert!(statuses.len() >= 2, "{}", statuses.len());
        assert!(statuses.iter().all(|s| tracer(s) == Some(0)));
        tx.send(()).expect("sent");
        t.join().expect("joined").expect("received");
    }

    /// A tool a core dump could be taken of, into its user's reach, is no
    /// one's tool, read at each decision.
    #[test]
    fn a_tool_whose_core_dump_could_reach_its_user_is_no_ones() {
        use model::{AgentKind, AgentTag, Verdict};
        let cs = consumers();
        let agent = AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None };
        let key = Some("/home/dev/.git-credentials".as_bytes());
        let answer = |b: &mut Binder<&Fake>| crate::decide::open_bound(Some(&agent), || false, key, None, None, &[], &[], &[], &cs, |c| b.facts(300, c)).1.would;
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &cs);
        assert_eq!(answer(&mut b), Verdict::Allow, "dumps to a file, a hard core limit of 0");
        fake.hard.set(Some(u64::MAX));
        let f = b.facts(300, Credential::GitCredentials).unwrap();
        assert!(f.dump_exposed && f.view().traced, "{f:?}");
        assert!(f.faults().starts_with("a core dump of it could reach its user"), "{}", f.faults());
        assert_eq!(answer(&mut b), Verdict::Deny, "a hard core limit its user may raise the soft one to");
        fake.hard.set(Some(0));
        *fake.pattern.borrow_mut() = Some("|/usr/share/apport/apport -p%p -- %E\n".into());
        assert_eq!(answer(&mut b), Verdict::Deny, "piped to apport, which ignores the limit");
        assert!(b.core_dump_line().starts_with("core dumps are piped to /usr/share/apport/apport (/proc/sys/kernel/core_pattern)"));
        *fake.pattern.borrow_mut() = Some("core\n".into());
        assert_eq!(answer(&mut b), Verdict::Allow, "read at each decision");
        assert!(b.core_dump_line().starts_with("core dumps are written to a file (/proc/sys/kernel/core_pattern is \"core\")"));
        fake.dump.set(None);
        assert_eq!(answer(&mut b), Verdict::Deny, "not known whether dumpable");
    }

    /// A tool in a user namespace other than the daemon's is no one's tool:
    /// a process of its user may hold the attach permission over it there,
    /// which Yama at 2 does not refuse (`ptrace(2)`). Nothing past the
    /// namespace is read. Unreadable, on either side, counts as another.
    #[test]
    fn a_tool_in_a_user_namespace_other_than_the_daemons_is_no_ones() {
        use model::{AgentKind, AgentTag, Verdict};
        let cs = consumers();
        let agent = AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None };
        let key = Some("/home/dev/.git-credentials".as_bytes());
        let answer = |b: &mut Binder<&Fake>| crate::decide::open_bound(Some(&agent), || false, key, None, None, &[], &[], &[], &cs, |c| b.facts(300, c)).1.would;
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &cs);
        assert_eq!(answer(&mut b), Verdict::Allow, "in the daemon's own");
        let reads = (fake.reads.get(), fake.hashes.get());
        for theirs in [Some((4, 4_026_532_425)), Some((5, INIT_NS.1)), None] {
            *fake.user_ns.borrow_mut() = theirs;
            let f = b.facts(300, Credential::GitCredentials).unwrap();
            assert!(f.other_user_ns && f.view().traced, "{theirs:?}: {f:?}");
            assert!(f.faults().starts_with("it runs in a user namespace other than guardd-linux's"), "{}", f.faults());
            assert_eq!(answer(&mut b), Verdict::Deny, "{theirs:?}");
        }
        assert_eq!((fake.reads.get(), fake.hashes.get()), reads, "nothing past the namespace is read");
        // The daemon's own could not be read: nothing binds.
        *fake.user_ns.borrow_mut() = Some(INIT_NS);
        *fake.own_ns.borrow_mut() = None;
        let mut b = Binder::new(&fake, &cs);
        assert_eq!(answer(&mut b), Verdict::Deny);
    }

    #[test]
    fn a_program_no_file_consumer_names_has_nothing_read() {
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &consumers());
        // No file consumer of the AWS files, and `cat` is no consumer's.
        assert_eq!(b.facts(300, Credential::Aws), None);
        assert_eq!(b.facts(301, Credential::GitCredentials), None);
        // gh's consumer is a signature's, which binds nothing here.
        assert_eq!(b.facts(300, Credential::GhHosts), None);
        assert_eq!((fake.reads.get(), fake.hashes.get()), (0, 0));
        // `git` itself, with all well.
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()));
        assert_eq!((fake.reads.get(), fake.hashes.get()), (1, 1));
    }

    #[test]
    fn a_copy_elsewhere_or_a_folder_others_can_write_is_not_roots_alone() {
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &consumers());
        // `/usr/bin` writable by all, as `/usr/local/bin` was on the hosted
        // runner: the image is not root's alone, nor is what it maps from
        // there.
        fake.files.borrow_mut().insert("/usr/bin".into(), Meta { mode: S_IFDIR | 0o777, ..root_dir() });
        let f = b.facts(300, Credential::GitCredentials).unwrap();
        assert!(!f.roots_alone && f.foreign_code, "{f:?}");
        fake.files.borrow_mut().insert("/usr/bin".into(), root_dir());
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()));
        // The file at the path is not the image that runs.
        fake.files.borrow_mut().insert(GIT.into(), root_file(9999));
        let f = b.facts(300, Credential::GitCredentials).unwrap();
        assert!(!f.roots_alone);
        // Group-writable, or the user's.
        for m in [Meta { mode: S_IFREG | 0o775, ..root_file(1710) }, Meta { uid: 1001, ..root_file(1710) }] {
            fake.files.borrow_mut().insert(GIT.into(), m);
            assert!(!b.facts(300, Credential::GitCredentials).unwrap().roots_alone);
        }
        // A copy in the home folder is a path no consumer names, so it is
        // read no further: policy refuses it as it refuses `cat`.
        fake.exe.borrow_mut().insert(302, "/home/dev/git-copy".into());
        fake.images.borrow_mut().insert(302, Meta { uid: 1001, ..root_file(320_020) });
        assert_eq!(b.facts(302, Credential::GitCredentials), None);
    }

    #[test]
    fn a_tracer_or_code_others_could_write_is_found() {
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &consumers());
        *fake.status.borrow_mut() = "Name:\tgit\nTracerPid:\t4242\n".into();
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(Facts { traced: true, ..good() }));
        *fake.status.borrow_mut() = "Name:\tgit\n".into();
        assert!(b.facts(300, Credential::GitCredentials).unwrap().traced, "a status with no tracer line");
        *fake.status.borrow_mut() = "TracerPid:\t0\n".into();
        // Loader variables naming a place the user owns, an empty or
        // relative entry, or a bare library name; a root folder is fine.
        for env in [
            &b"LD_LIBRARY_PATH=/home/dev/lib\0"[..],
            b"LD_LIBRARY_PATH=/usr/lib::/usr/bin\0",
            b"LD_LIBRARY_PATH=lib\0",
            b"LD_PRELOAD=libevil.so\0",
            b"LD_PRELOAD=/usr/lib /home/dev/lib\0",
            b"LD_AUDIT=/nonexistent/audit.so\0",
        ] {
            *fake.environ.borrow_mut() = Some(env.to_vec());
            assert!(b.facts(300, Credential::GitCredentials).unwrap().foreign_code, "{}", String::from_utf8_lossy(env));
        }
        for env in [&b"LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu\0"[..], b"LD_LIBRARY_PATH=\0", b"LD_PRELOAD= /usr/lib/x86_64-linux-gnu/libc.so.6 \0"] {
            *fake.environ.borrow_mut() = Some(env.to_vec());
            assert!(!b.facts(300, Credential::GitCredentials).unwrap().foreign_code, "{}", String::from_utf8_lossy(env));
        }
        // An environment too long to read whole is not known.
        *fake.environ.borrow_mut() = None;
        assert!(b.facts(300, Credential::GitCredentials).unwrap().foreign_code);
        *fake.environ.borrow_mut() = Some(Vec::new());
        // A library the user owns mapped executable, by the mapped file
        // itself; a data file mapped without execute is not judged.
        fake.maps.borrow_mut().as_mut().unwrap().push_str("9000-a000 r-xp 00000000 08:01 77 /home/dev/lib/libevil.so\n");
        fake.mapped.borrow_mut().insert("9000-a000".into(), Meta { uid: 1001, ..root_file(77) });
        assert!(b.facts(300, Credential::GitCredentials).unwrap().foreign_code);
        fake.mapped.borrow_mut().insert("9000-a000".into(), root_file(77));
        assert!(b.facts(300, Credential::GitCredentials).unwrap().foreign_code, "root's file in the user's folder");
        *fake.maps.borrow_mut() = Some("1000-2000 r-xp 00000000 08:01 1710 /usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)\n".into());
        assert!(b.facts(300, Credential::GitCredentials).unwrap().foreign_code, "a deleted mapping");
        *fake.maps.borrow_mut() = None;
        assert!(b.facts(300, Credential::GitCredentials).unwrap().foreign_code, "a map too long to read whole");
    }

    /// A place a loader variable names, or a file mapped from, below a
    /// folder the user owns is refused at that folder. Folders are looked up
    /// from the root down, each path itself last, and nothing below the
    /// first folder that is not root's alone is touched, as a mount there
    /// that never answered would hold the worker.
    #[test]
    fn folders_are_looked_up_from_the_root_down_and_nothing_below_a_failing_one() {
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &consumers());
        // A loader variable naming a place in a mount in the home folder.
        *fake.environ.borrow_mut() = Some(b"LD_PRELOAD=/home/dev/mnt/deep/evil.so\0".to_vec());
        assert!(b.facts(300, Credential::GitCredentials).unwrap().foreign_code);
        assert_eq!(*fake.looked.borrow(), ["/", "/usr", "/usr/bin", GIT, "/home", "/home/dev"]);
        // A library mapped from there, even a file root owns.
        fake.looked.borrow_mut().clear();
        *fake.environ.borrow_mut() = Some(Vec::new());
        fake.maps.borrow_mut().as_mut().unwrap().push_str("9000-a000 r-xp 00000000 00:31 77 /home/dev/mnt/lib/libevil.so\n");
        fake.mapped.borrow_mut().insert("9000-a000".into(), root_file(77));
        assert!(b.facts(300, Credential::GitCredentials).unwrap().foreign_code);
        assert_eq!(
            *fake.looked.borrow(),
            ["/", "/usr", "/usr/bin", GIT, "map:1000-2000", "/usr/lib", "/usr/lib/x86_64-linux-gnu", "map:3000-4000", "/home", "/home/dev"]
        );
        // A program whose path is not root's alone is not hashed.
        fake.files.borrow_mut().insert("/usr/bin".into(), Meta { mode: S_IFDIR | 0o777, ..root_dir() });
        fake.images.borrow_mut().insert(300, Meta { ctime: (4, 0), ..root_file(1710) });
        let hashes = fake.hashes.get();
        assert_eq!(b.facts(300, Credential::GitCredentials).map(|f| (f.roots_alone, f.sha256)), Some((false, None)));
        assert_eq!(fake.hashes.get(), hashes);
    }

    /// One decision makes at most [`MAX_LOOKUPS`] lookups; past them,
    /// whatever is left counts as not root's alone.
    #[test]
    fn a_decision_makes_a_bounded_number_of_lookups() {
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &consumers());
        let places = |n: usize| Some(format!("LD_LIBRARY_PATH={}\0", vec!["/usr/lib"; n].join(":")).into_bytes());
        *fake.environ.borrow_mut() = places(10);
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()));
        // Each place root's, but more than the bound allows.
        *fake.environ.borrow_mut() = places(MAX_LOOKUPS);
        fake.looked.borrow_mut().clear();
        let f = b.facts(300, Credential::GitCredentials).unwrap();
        assert!(f.foreign_code && f.roots_alone, "{f:?}");
        assert_eq!(fake.looked.borrow().len(), MAX_LOOKUPS);
    }

    #[test]
    fn a_digest_is_kept_by_the_file_unchanged_and_a_large_program_is_not_hashed() {
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &consumers());
        for _ in 0..3 {
            assert_eq!(b.facts(300, Credential::GitCredentials).unwrap().sha256, Some(DIGEST));
        }
        assert_eq!(fake.hashes.get(), 1);
        // Changed: hashed again.
        fake.images.borrow_mut().insert(300, Meta { ctime: (2, 5), ..root_file(1710) });
        b.facts(300, Credential::GitCredentials);
        assert_eq!(fake.hashes.get(), 2);
        // Past the bound: not hashed, so not bound.
        fake.images.borrow_mut().insert(300, Meta { size: MAX_HASHED + 1, ..root_file(1710) });
        assert_eq!(b.facts(300, Credential::GitCredentials).unwrap().sha256, None);
        assert_eq!(fake.hashes.get(), 2);
    }

    #[test]
    fn the_digests_kept_are_bounded() {
        let mut d = Digests::default();
        for ino in 0..=DIGESTS as u64 {
            d.insert(root_file(ino).key(), DIGEST);
        }
        assert_eq!((d.map.len(), d.order.len()), (DIGESTS, DIGESTS));
        assert_eq!(d.get(&root_file(0).key()), None);
        assert_eq!(d.get(&root_file(DIGESTS as u64).key()), Some(DIGEST));
        // The same key again adds nothing.
        d.insert(root_file(DIGESTS as u64).key(), DIGEST);
        assert_eq!(d.order.len(), DIGESTS);
    }

    #[test]
    fn proc_texts_parse() {
        assert_eq!(tracer("Name:\tgit\nTracerPid:\t0\n"), Some(0));
        assert_eq!(tracer("TracerPid:\t812\n"), Some(812));
        assert_eq!(tracer("Name:\tgit\n"), None);
        let maps = "55d0-55e0 r-xp 00001000 fd:01 131 /usr/bin/git\n\
                    7f00-7f10 r--p 00000000 fd:01 200 /usr/lib/libc.so.6\n\
                    7f20-7f30 r-xp 00000000 00:00 0 \n\
                    7f40-7f50 r-xp 00000000 fd:01 9 /opt/a b/lib x.so\n\
                    ffff-ffff --xp 00000000 00:00 0 [vsyscall]\n";
        assert_eq!(
            executable_mappings(maps),
            vec![("55d0-55e0".to_owned(), "/usr/bin/git".to_owned()), ("7f40-7f50".to_owned(), "/opt/a b/lib x.so".to_owned())]
        );
        let env = b"LD_LIBRARY_PATH=/a:/b;/c\0LD_PRELOAD=/x.so /y.so:/z.so\0LD_AUDIT=/q.so\0LD_BIND_NOW=1\0";
        assert_eq!(loader_places(env).unwrap(), ["/a", "/b", "/c", "/x.so", "/y.so", "/z.so", "/q.so"]);
        assert_eq!(loader_places(b"LD_PRELOAD=\xff\0"), None);
        assert!(plain("/usr/bin/git") && !plain("/usr/bin/git (deleted)") && !plain("/usr/./bin") && !plain("rel") && !plain("/"));
    }

    #[test]
    fn faults_are_named_for_the_log() {
        assert_eq!(good().faults(), "its digest is not the one recorded");
        let f = Facts { sha256: None, traced: true, ..good() };
        assert_eq!(
            f.faults(),
            "no digest made: not hashed, too long, not read whole, or changed while read; it has a tracer on one of its threads, or a \
             thread's status could not be read"
        );
        assert_eq!(f.view().path, GIT);
    }

    /// Yama's `ptrace_scope` keeps another process of the user from changing
    /// a consumer's code only at 2 or 3; any other value, or none read, does
    /// not.
    #[test]
    fn only_ptrace_scope_2_or_3_keeps_a_user_out_of_its_own_processes() {
        for (text, blocked) in [
            (Some("2\n"), true),
            (Some("3"), true),
            (Some(" 2 "), true),
            (Some("1\n"), false),
            (Some("0\n"), false),
            (Some("4"), false),
            (Some(""), false),
            (Some("two"), false),
            (None, false),
        ] {
            assert_eq!(attach_blocked(text), blocked, "{text:?}");
            assert_eq!(calls_hidden(text), text == Some("3"), "{text:?}");
        }
    }

    /// Below 2, a session could have changed its consumer's code before the
    /// open and left no tracer, so nothing binds, and nothing past the scope
    /// is read. It is read at the start and at each decision; once seen
    /// lower, nothing binds until the daemon starts again, since code
    /// changed then stays changed.
    #[test]
    fn nothing_binds_while_ptrace_scope_lets_a_session_change_its_consumer() {
        use model::{AgentKind, AgentTag, Verdict};
        let cs = consumers();
        let agent = AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None };
        let key = Some("/home/dev/.git-credentials".as_bytes());
        let answer = |b: &mut Binder<&Fake>| crate::decide::open_bound(Some(&agent), || false, key, None, None, &[], &[], &[], &cs, |c| b.facts(300, c)).1.would;
        // Read at the start: the hosted runner's 1, and a kernel with no Yama.
        for scope in [Some("1\n"), None] {
            let fake = Fake::default();
            *fake.scope.borrow_mut() = scope.map(str::to_owned);
            let mut b = Binder::new(&fake, &cs);
            assert!(b.attachable(), "{scope:?}");
            let f = b.facts(300, Credential::GitCredentials).unwrap();
            assert!(f.attachable && f.view().traced, "{f:?}");
            assert!(f.faults().starts_with("Yama's ptrace_scope (/proc/sys/kernel/yama/ptrace_scope) is below 2"), "{}", f.faults());
            assert_eq!((fake.reads.get(), fake.hashes.get()), (0, 0), "nothing past the scope is read");
            // Raised since: still nothing binds.
            *fake.scope.borrow_mut() = Some("2\n".into());
            assert_eq!(answer(&mut b), Verdict::Deny);
        }
        // Found at a decision, after a start at 2.
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &cs);
        assert!(!b.attachable());
        assert_eq!(answer(&mut b), Verdict::Allow);
        *fake.scope.borrow_mut() = Some("0\n".into());
        assert_eq!(answer(&mut b), Verdict::Deny);
        *fake.scope.borrow_mut() = Some("3\n".into());
        assert_eq!(answer(&mut b), Verdict::Deny, "seen lower once, nothing binds until the daemon starts again");
        assert!(b.attachable());
        // With no file consumer configured, the scope is read at the start
        // all the same, so a consumer given later by a reload is judged by
        // what the daemon saw from its start.
        let fake = Fake::default();
        *fake.scope.borrow_mut() = Some("1\n".into());
        assert!(Binder::new(&fake, &cs[1..]).attachable());
    }

    /// Its client binds by its
    /// file alone, its digest the one recorded at root's path, in the
    /// daemon's own user namespace, even where a tool would not: Yama's
    /// scope at 1 from the start, dumps piped to apport, a hard core limit
    /// a session could raise, or a process started before the daemon could
    /// vouch for it. A tracer at the moment, code that is not root's alone,
    /// another user namespace, another file or another digest still keep it
    /// from binding, and a program no client names has nothing read.
    #[test]
    fn the_ssh_agents_client_binds_by_its_file_alone() {
        use policy::Code;
        let hex: String = DIGEST.iter().map(|b| format!("{b:02x}")).collect();
        let clients = vec![Consumer::parse(&format!("ssh:file:{GIT}:sha256:{hex}")).unwrap()];
        let stock = || {
            let fake = Fake::default();
            *fake.scope.borrow_mut() = Some("1\n".into());
            *fake.pattern.borrow_mut() = Some("|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E\n".into());
            fake.hard.set(Some(u64::MAX));
            fake.start.set(Some(500));
            fake
        };
        let matches = |f: &Facts| clients[0].matches(&Code { file: Some(f.view()), ..Code::UNKNOWN });
        let fake = stock();
        let mut b = Binder::new(&fake, &clients);
        assert!(b.attachable(), "no tool binds on these settings");
        assert!(b.facts_seen(300, Credential::SshKey, true).is_some_and(|f| !matches(&f)), "as a consumer it would not bind");
        let f = b.agent_facts(300, Credential::SshKey).expect("facts for the agent's client");
        assert!(matches(&f), "by its file alone: {f:?}, {}", f.faults());
        assert!(b.agent_facts(301, Credential::SshKey).is_none(), "a program no client names has nothing read");
        assert!(b.agent_facts(300, Credential::GitCredentials).is_none());
        // What still refuses it.
        let refused = |change: &dyn Fn(&Fake)| {
            let fake = stock();
            change(&fake);
            let mut b = Binder::new(&fake, &clients);
            let f = b.agent_facts(300, Credential::SshKey).expect("facts");
            (matches(&f), f.faults())
        };
        let (m, why) = refused(&|f| *f.user_ns.borrow_mut() = Some((4, 7)));
        assert!(!m && why.contains("user namespace"), "{why}");
        let (m, why) = refused(&|f| *f.status.borrow_mut() = "Name:\tgit\nTracerPid:\t77\n".into());
        assert!(!m && why.contains("tracer"), "{why}");
        let (m, why) = refused(&|f| *f.environ.borrow_mut() = Some(b"LD_PRELOAD=/home/dev/lib/x.so\0".to_vec()));
        assert!(!m && why.contains("loader variable"), "{why}");
        let (m, _) = refused(&|f| f.digest.set(Some([0; 32])));
        assert!(!m, "another digest");
        let (m, why) = refused(&|f| {
            f.files.borrow_mut().insert("/usr/bin".into(), Meta { uid: 1001, mode: S_IFDIR | 0o755, ..Meta::default() });
        });
        assert!(!m && why.contains("not root's alone"), "{why}");
    }

    /// `--agent-client-setgid`: with `ssh` made set-group-ID to a group no
    /// account holds, a session's `ssh` stands as itself at Ubuntu's
    /// defaults only while every thread holds its file's group and nothing
    /// has left it open to its user; one whose bit was ignored, as
    /// `no_new_privs` leaves it, is refused, and each fault is named.
    #[test]
    fn under_agent_client_setgid_ssh_stands_only_while_it_holds_its_files_group() {
        use policy::Code;
        let hex: String = DIGEST.iter().map(|b| format!("{b:02x}")).collect();
        let clients = vec![Consumer::parse(&format!("ssh:file:{GIT}:sha256:{hex}")).unwrap()];
        let setgid = Meta { mode: S_IFREG | 0o2755, gid: 987, ..root_file(1710) };
        let held = "Name:\tssh\nUid:\t1001\t1001\t1001\t1001\nGid:\t1001\t987\t987\t987\nNoNewPrivs:\t0\nSeccomp:\t0\nTracerPid:\t0\n";
        let stock = || {
            let fake = Fake::default();
            *fake.scope.borrow_mut() = Some("1\n".into());
            *fake.pattern.borrow_mut() = Some("|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E\n".into());
            fake.files.borrow_mut().insert(GIT.into(), setgid);
            fake.images.borrow_mut().insert(300, setgid);
            fake.pid_status.borrow_mut().insert(300, held.into());
            fake.dump.set(Some(false));
            *fake.suid.borrow_mut() = Some("0\n".into());
            fake
        };
        let judged = |change: &dyn Fn(&Fake), on: bool| {
            let fake = stock();
            change(&fake);
            let mut b = Binder::new(&fake, &clients).with_agent_setgid(on);
            let f = b.agent_facts(300, Credential::SshKey).expect("facts");
            (clients[0].matches(&Code { file: Some(f.view()), ..Code::UNKNOWN }), f.helper_group, f.faults())
        };
        let (m, group, why) = judged(&|_| {}, true);
        assert!(m && group == Some(987), "holding its group: {why}");
        let ignored = |f: &Fake| {
            f.pid_status.borrow_mut().insert(300, "Gid:\t1001\t1001\t1001\t1001\nNoNewPrivs:\t1\nSeccomp:\t0\nTracerPid:\t0\n".into());
        };
        let (m, _, _) = judged(&ignored, false);
        assert!(m, "without the flag, judged by its file alone, as before");
        let status = |s: &'static str| move |f: &Fake| drop(f.pid_status.borrow_mut().insert(300, s.into()));
        let cases: [(&str, Change, &str); 9] = [
            ("the bit ignored under no_new_privs", Box::new(ignored), "does not hold the group"),
            ("the group as its real group too", Box::new(status("Gid:\t987\t987\t987\t987\nNoNewPrivs:\t0\nSeccomp:\t0\nTracerPid:\t0\n")), "does not hold the group"),
            ("threads unread", Box::new(|f: &Fake| f.threads_unread.set(true)), "does not hold the group"),
            (
                "its file not set-group-ID",
                Box::new(|f: &Fake| {
                    f.images.borrow_mut().insert(300, root_file(1710));
                }),
                "not set-group-ID",
            ),
            ("dumpable", Box::new(|f: &Fake| f.dump.set(Some(true))), "it is dumpable"),
            ("on a nosuid mount", Box::new(|f: &Fake| f.nosuid.set(Some(true))), "nosuid mount"),
            ("fs.suid_dumpable 2, as apport's start sets it", Box::new(|f: &Fake| *f.suid.borrow_mut() = Some("2\n".into())), "fs.suid_dumpable is not 0"),
            ("GLIBC_TUNABLES", Box::new(|f: &Fake| *f.environ.borrow_mut() = Some(b"GLIBC_TUNABLES=glibc.malloc.check=3\0".to_vec())), "GLIBC_TUNABLES"),
            ("a seccomp filter", Box::new(status("Gid:\t1001\t987\t987\t987\nNoNewPrivs:\t0\nSeccomp:\t2\nTracerPid:\t0\n")), "a seccomp filter"),
        ];
        for (what, change, named) in cases {
            let (m, _, why) = judged(&*change, true);
            assert!(!m && why.contains(named), "{what}: {why}");
        }
        // What the daemon says of the client's file at its start.
        let line = |file: Meta| {
            let fake = stock();
            fake.files.borrow_mut().insert(GIT.into(), file);
            Binder::new(&fake, &clients).with_agent_setgid(true).tool_states(&clients).remove(0).1
        };
        assert!(line(setgid).contains("set-group-ID to group 987, and its SHA-256 is the one recorded: a session's ssh uses the agent only while"));
        assert!(line(root_file(1710)).contains("not set-group-ID, as --agent-client-setgid asks"));
    }

    /// On a default install the agent's client is judged with no lookup of any
    /// place a session chose. A loader variable set refuses it at once,
    /// wherever it points; an executable mapping refuses it unless it is the
    /// image or lies below a root's library folder, compared as a string; and
    /// the only lookups made are of the image's own path.
    #[test]
    fn the_agents_client_is_judged_with_no_lookup_a_session_chose() {
        let hex: String = DIGEST.iter().map(|b| format!("{b:02x}")).collect();
        let clients = vec![Consumer::parse(&format!("ssh:file:{GIT}:sha256:{hex}")).unwrap()];
        let judged = |change: &dyn Fn(&Fake)| {
            let fake = Fake::default();
            *fake.scope.borrow_mut() = Some("1\n".into());
            change(&fake);
            let mut b = Binder::new(&fake, &clients);
            let f = b.agent_facts(300, Credential::SshKey).expect("facts");
            let looked = fake.looked.borrow().clone();
            (f.foreign_code, looked)
        };
        let image_path = ["/", "/usr", "/usr/bin", GIT];
        let (foreign, looked) = judged(&|_| {});
        assert!(!foreign);
        assert!(looked.iter().all(|p| image_path.contains(&p.as_str())), "{looked:?}");
        // Set to a place of root's, and to one a session could choose: both
        // refuse, and neither is looked up.
        for value in ["/usr/lib/x86_64-linux-gnu", "/home/dev/lib/x.so", ""] {
            let (foreign, looked) = judged(&|f| *f.environ.borrow_mut() = Some(format!("LD_PRELOAD={value}\0LD_AUDIT=/home/dev/lib/a.so\0").into_bytes()));
            assert!(foreign, "LD_PRELOAD={value:?}");
            assert!(looked.iter().all(|p| image_path.contains(&p.as_str())), "{value:?}: {looked:?}");
        }
        let (foreign, looked) = judged(&|f| {
            let maps = format!("{}9000-a000 r-xp 00000000 08:01 77 /home/dev/lib/evil.so\n", f.maps.borrow().clone().unwrap());
            *f.maps.borrow_mut() = Some(maps);
        });
        assert!(foreign, "a mapping in the developer's home");
        assert!(!looked.iter().any(|p| p.starts_with("/home") || p.starts_with("map:")), "{looked:?}");
        let (foreign, _) = judged(&|f| {
            let maps = format!("{}9000-a000 r-xp 00000000 08:01 77 /usr/lib/x (deleted)\n", f.maps.borrow().clone().unwrap());
            *f.maps.borrow_mut() = Some(maps);
        });
        assert!(foreign, "a mapping of a file since deleted");
    }

    /// A fresh folder for one test's files, in the system's temporary
    /// folder.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("guardd-linux-binding-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch folder");
        dir
    }

    /// A file's metadata as it is judged: by its path, no link followed.
    fn judged(path: &std::path::Path) -> Meta {
        meta(&std::fs::symlink_metadata(path).expect("metadata"))
    }

    /// The real reader's digest of the file at `path`, as it is now, in hex.
    fn real_digest(path: &std::path::Path) -> Option<String> {
        ProcFiles.sha256(path.to_str().expect("UTF-8"), &judged(path), MAX_HASHED).map(|d| policy::sha256_hex(&d))
    }

    /// FIPS 180-2's first example, "abc" (NIST's `SHA256.pdf`).
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// NIST's known answers for SHA-256, each message written to a file and
    /// hashed by the daemon's own reader, which opens it: the two examples
    /// of FIPS 180-2's appendix, published by NIST beside FIPS 180-4 as
    /// `SHA256.pdf`, and the SHA-256 page of NIST's additional SHA-2 test
    /// data, `SHA2_Additional.pdf`, cases 1 to 10, both from
    /// csrc.nist.gov's "Examples with Intermediate Values". The lengths
    /// cross the padding's boundaries (55, 56, 57 and 64 bytes), and the
    /// last is many reads long. Cases 11 to 13, of 512 MiB and more, are
    /// longer than any program hashed here.
    #[test]
    fn nists_known_answers_from_a_file_the_daemon_opens() {
        let cases: [(&str, Vec<u8>, &str); 12] = [
            ("abc", b"abc".to_vec(), ABC),
            (
                "two blocks",
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_vec(),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            ("1 byte 0xbd", vec![0xbd], "68325720aabd7c82f30f554b313d0570c95accbb7dc4b5aae11204c08ffe732b"),
            ("4 bytes 0xc98c8e55", vec![0xc9, 0x8c, 0x8e, 0x55], "7abc22c0ae5af26ce93dbb94433a0e0b2e119d014f8e7f65bd56c61ccccd9504"),
            ("55 bytes of zeros", vec![0; 55], "02779466cdec163811d078815c633f21901413081449002f24aa3e80f0b88ef7"),
            ("56 bytes of zeros", vec![0; 56], "d4817aa5497628e7c77e6b606107042bbba3130888c5f47a375e6179be789fbb"),
            ("57 bytes of zeros", vec![0; 57], "65a16cb7861335d5ace3c60718b5052e44660726da4cd13bb745381b235a1785"),
            ("64 bytes of zeros", vec![0; 64], "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"),
            ("1000 bytes of zeros", vec![0; 1000], "541b3e9daa09b20bf85fa273e5cbd3e80185aa4ec298e765db87742b70138a53"),
            ("1000 bytes of 0x41", vec![0x41; 1000], "c2e686823489ced2017f6059b8b239318b6364f6dcd835d0a519105a1eadd6e4"),
            ("1005 bytes of 0x55", vec![0x55; 1005], "f4d62ddec0f3dd90ea1380fa16a5ff8dc4c54b21740650f24afc4120903552b0"),
            ("1000000 bytes of zeros", vec![0; 1_000_000], "d29751f2649b32ff572b5e0a9f541ea660a50f94ff0beedfb0b692b924cc8025"),
        ];
        let dir = scratch("nist");
        for (i, (what, message, want)) in cases.iter().enumerate() {
            let path = dir.join(format!("message-{i}"));
            std::fs::write(&path, message).expect("the message");
            assert_eq!(real_digest(&path).as_deref(), Some(*want), "{what}");
        }
        std::fs::remove_dir_all(&dir).expect("removed");
    }

    /// Only the file judged, unchanged, is hashed: not a file changed or
    /// put at its path since it was judged, not a link at its path to it,
    /// not a folder, and not one longer than the limit.
    #[test]
    fn only_the_file_judged_and_unchanged_is_hashed() {
        use std::io::Write;
        let dir = scratch("judged");
        let tool = dir.join("tool");
        std::fs::write(&tool, b"abc").expect("a file");
        let first = judged(&tool);
        let path = tool.to_str().expect("UTF-8");
        let hex = |d: Option<[u8; 32]>| d.map(|d| policy::sha256_hex(&d));
        assert_eq!(hex(ProcFiles.sha256(path, &first, MAX_HASHED)).as_deref(), Some(ABC));
        assert_eq!(ProcFiles.sha256(path, &first, 2), None, "longer than the limit");
        assert_eq!(ProcFiles.sha256(path, &Meta { ino: first.ino + 1, ..first }, MAX_HASHED), None, "another file's metadata");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&tool, &link).expect("a link");
        assert_eq!(ProcFiles.sha256(link.to_str().expect("UTF-8"), &first, MAX_HASHED), None, "a link at the path, to the file judged");
        assert_eq!(ProcFiles.sha256(dir.to_str().expect("UTF-8"), &judged(&dir), MAX_HASHED), None, "a folder");
        // Changed in place since it was judged: the same inode, so only its
        // size and times tell.
        std::fs::OpenOptions::new().append(true).open(&tool).expect("opened").write_all(b"d").expect("written");
        assert_eq!(ProcFiles.sha256(path, &first, MAX_HASHED), None, "changed in place");
        // Put back as it was, by another file renamed over it: a new inode.
        let back = dir.join("back");
        std::fs::write(&back, b"abc").expect("a file");
        std::fs::rename(&back, &tool).expect("renamed over");
        assert_eq!(ProcFiles.sha256(path, &first, MAX_HASHED), None, "another file at its path");
        // Each judged as it is now is hashed.
        assert_eq!(real_digest(&tool).as_deref(), Some(ABC));
        std::fs::remove_dir_all(&dir).expect("removed");
    }

    /// Everything but the digest stood in for by [`Fake`], which here says
    /// a real file is root's alone down its path; the digest made by the
    /// real reader from that file.
    struct RealDigest<'a>(&'a Fake);

    impl Reader for RealDigest<'_> {
        fn exe(&self, pid: u32) -> Option<String> {
            Reader::exe(&self.0, pid)
        }
        fn image(&self, pid: u32) -> Option<Meta> {
            Reader::image(&self.0, pid)
        }
        fn lstat(&self, path: &str) -> Option<Meta> {
            Reader::lstat(&self.0, path)
        }
        fn thread_statuses(&self, pid: u32) -> Option<Vec<String>> {
            Reader::thread_statuses(&self.0, pid)
        }
        fn status(&self, pid: u32) -> Option<String> {
            Reader::status(&self.0, pid)
        }
        fn environ(&self, pid: u32) -> Option<Vec<u8>> {
            Reader::environ(&self.0, pid)
        }
        fn maps(&self, pid: u32) -> Option<String> {
            Reader::maps(&self.0, pid)
        }
        fn mapped(&self, pid: u32, range: &str) -> Option<Meta> {
            Reader::mapped(&self.0, pid, range)
        }
        fn sha256(&self, path: &str, judged: &Meta, limit: u64) -> Option<[u8; 32]> {
            ProcFiles.sha256(path, judged, limit)
        }
        fn ptrace_scope(&self) -> Option<String> {
            Reader::ptrace_scope(&self.0)
        }
        fn user_ns(&self, pid: Option<u32>) -> Option<(u64, u64)> {
            Reader::user_ns(&self.0, pid)
        }
        fn core_pattern(&self) -> Option<String> {
            Reader::core_pattern(&self.0)
        }
        fn suid_dumpable(&self) -> Option<String> {
            Reader::suid_dumpable(&self.0)
        }
        fn dumpable(&self, pid: u32) -> Option<bool> {
            Reader::dumpable(&self.0, pid)
        }
        fn hard_core_limit(&self, pid: u32) -> Option<u64> {
            Reader::hard_core_limit(&self.0, pid)
        }
        fn start_ticks(&self, pid: u32) -> Option<u64> {
            Reader::start_ticks(&self.0, pid)
        }
        fn boot_ticks_now(&self) -> Option<u64> {
            Reader::boot_ticks_now(&self.0)
        }
        fn exe_nosuid(&self, pid: u32) -> Option<bool> {
            Reader::exe_nosuid(&self.0, pid)
        }
    }

    /// A real file's metadata, as the stand-in gives it: root's, writable
    /// by no one else.
    fn as_roots(m: Meta) -> Meta {
        Meta { uid: 0, mode: (m.mode & S_IFMT) | 0o755, ..m }
    }

    /// A credential's own tool bound by a real file with the digest
    /// recorded for it at install: checked at the start, which hashes it
    /// once and keeps the digest; its reads of its credential from a
    /// session let through with no hash again; refused once the file is
    /// changed in place, hashed again since its change time moved, and let
    /// through again once put back; refused under a tracer; and a copy of
    /// it elsewhere, and `cat`, refused throughout.
    #[test]
    fn a_tool_bound_by_a_recorded_digest_of_a_real_file() {
        use model::{AgentKind, AgentTag, Verdict};
        let dir = std::fs::canonicalize(scratch("real")).expect("its real path");
        let (tool, copy) = (dir.join("git"), dir.join("git-copy"));
        std::fs::write(&tool, b"abc").expect("the tool");
        std::fs::copy(&tool, &copy).expect("a copy");
        let (path, copy_path) = (tool.to_str().expect("UTF-8").to_owned(), copy.to_str().expect("UTF-8").to_owned());
        let fake = Fake::default();
        // The real folders above the tool, and the tool and its copy, said
        // to be root's alone; the tool runs as 300, the copy as 302.
        let restate = |fake: &Fake| {
            let now = as_roots(judged(&tool));
            fake.files.borrow_mut().insert(path.clone(), now);
            fake.images.borrow_mut().insert(300, now);
            now
        };
        for (i, _) in path.match_indices('/').skip(1) {
            fake.files.borrow_mut().insert(path[..i].to_owned(), root_dir());
        }
        let first = restate(&fake);
        fake.files.borrow_mut().insert(copy_path.clone(), as_roots(judged(&copy)));
        fake.exe.borrow_mut().insert(300, path.clone());
        fake.exe.borrow_mut().insert(302, copy_path.clone());
        fake.images.borrow_mut().insert(302, as_roots(judged(&copy)));
        let cs = [Consumer::parse(&format!("git:file:{path}:sha256:{ABC}")).unwrap()];
        let mut b = Binder::new(RealDigest(&fake), &cs);
        let hashed = |notes: &[String]| notes.iter().filter(|n| n.starts_with(&format!("hashed {path} "))).count();

        // At the start: the file as it is now, hashed once.
        assert_eq!(b.check_recorded(&cs), [format!("consumer git: {path} is root's alone and its SHA-256 is the one recorded")]);
        assert_eq!(hashed(&b.take_notes()), 1);
        // And as `guard status` is given it, with nothing hashed again.
        let state = |b: &mut Binder<RealDigest>| b.tool_states(&cs).into_iter().map(|(t, _)| (t.name, t.path, t.file)).collect::<Vec<_>>();
        assert_eq!(state(&mut b), [("git".to_owned(), path.clone(), "recorded".to_owned())]);
        assert_eq!(hashed(&b.take_notes()), 0);

        let agent = AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None };
        let creds = Some("/home/dev/.git-credentials".as_bytes());
        let answer = |b: &mut Binder<RealDigest>, pid| crate::decide::open_bound(Some(&agent), || false, creds, None, None, &[], &[], &[], &cs, |c| b.facts(pid, c));
        for _ in 0..2 {
            assert_eq!(answer(&mut b, 300).1.would, Verdict::Allow);
            assert_eq!(hashed(&b.take_notes()), 0, "kept, not hashed again");
        }
        assert_eq!(answer(&mut b, 302).1.would, Verdict::Deny, "a byte-identical copy root put elsewhere");
        assert_eq!(answer(&mut b, 301).1.would, Verdict::Deny, "cat");

        // Changed in place: the same inode, a new change time and size.
        std::fs::write(&tool, b"abd!").expect("changed in place");
        let changed = restate(&fake);
        assert_eq!((changed.dev, changed.ino), (first.dev, first.ino), "the same file");
        let (_, d, f) = answer(&mut b, 300);
        assert_eq!(d.would, Verdict::Deny);
        assert_eq!(f.expect("facts").faults(), "its digest is not the one recorded");
        assert_eq!(hashed(&b.take_notes()), 1, "hashed again");
        let lines = b.check_recorded(&cs);
        assert_eq!(
            lines,
            [format!(
                "consumer git: {path}'s SHA-256 is {}, not the one recorded ({ABC}), so it binds nothing until it is recorded again",
                // `printf 'abd!' | shasum -a 256`, macOS's shasum.
                "053071a2efb7961126b27dc2b11f7be1cad064fe75c023c3208bc7e4ee09c19d"
            )],
        );
        assert_eq!(state(&mut b), [("git".to_owned(), path.clone(), "differs".to_owned())]);

        // Put back in place: bound again, hashed once more. A kernel before
        // 6.13 stamps a change by its coarse clock, whose tick is some
        // milliseconds, and the test can put the file back within the tick
        // of its first write (seen on Linux 6.8.0-151, the two
        // times equal to the nanosecond); so it writes again until the
        // clock has moved.
        let mut back = first;
        for _ in 0..2000 {
            std::fs::write(&tool, b"abc").expect("put back");
            back = restate(&fake);
            if back.key() != first.key() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_ne!(back.key(), first.key(), "the file system's clock moved");
        assert_eq!(answer(&mut b, 300).1.would, Verdict::Allow);
        assert_eq!(hashed(&b.take_notes()), 1);

        // Under a tracer: no one's tool, digest or not.
        *fake.status.borrow_mut() = "Name:\tgit\nTracerPid:\t4242\n".into();
        assert_eq!(answer(&mut b, 300).1.would, Verdict::Deny);
        std::fs::remove_dir_all(&dir).expect("removed");
    }

    /// A process that was running before the daemon could vouch for its memory,
    /// from its start, binds nothing, whatever the scope is now: one started at
    /// or before that time, by clock ticks after boot, or whose start or the
    /// clock could not be read. Nothing past the start is read.
    #[test]
    fn a_tool_started_before_the_daemon_vouched_does_not_bind() {
        let fake = Fake::default();
        let cs = consumers();
        let mut b = Binder::new(&fake, &cs);
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()), "started after");
        for start in [Some(900), Some(1000), None] {
            fake.start.set(start);
            let reads = fake.reads.get();
            let f = b.facts(300, Credential::GitCredentials).unwrap();
            assert!(f.unvouched && f.view().traced, "{start:?}: {f:?}");
            assert!(f.faults().starts_with("it, or the program it runs, started before guardd-linux"), "{}", f.faults());
            assert_eq!(fake.reads.get(), reads, "{start:?}: nothing past the start is read");
        }
        fake.start.set(Some(1001));
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()));
        // A clock that could not be read at the start vouches for nothing.
        let fake = Fake::default();
        fake.boot_now.set(None);
        let mut b = Binder::new(&fake, &cs);
        assert!(b.facts(300, Credential::GitCredentials).unwrap().unvouched);
        // Nor does a scope below 2 at the start: nothing binds after, even
        // once raised, and that is said first.
        let fake = Fake::default();
        *fake.scope.borrow_mut() = Some("1\n".into());
        let mut b = Binder::new(&fake, &cs);
        *fake.scope.borrow_mut() = Some("2\n".into());
        assert!(b.facts(300, Credential::GitCredentials).unwrap().attachable);
    }

    /// A program the daemon did not see start, by its exec, binds nothing,
    /// however late its process started: a process forked after the daemon's
    /// start from one running before it is a copy of that one's memory.
    #[test]
    fn a_program_the_daemon_did_not_see_start_does_not_bind() {
        let fake = Fake::default();
        let cs = consumers();
        let mut b = Binder::new(&fake, &cs);
        assert_eq!(b.facts_seen(300, Credential::GitCredentials, true), Some(good()));
        let f = b.facts_seen(300, Credential::GitCredentials, false).unwrap();
        assert!(f.unvouched, "{f:?}");
        assert_eq!(b.facts_seen(301, Credential::GitCredentials, false), None, "no consumer: nothing read");
    }

    /// The consumers read again, as on SIGHUP: a tool left out binds nothing,
    /// one taken back binds again, its kept digest used with no hash made,
    /// and a scope seen below 2 still keeps every one unbound, since code
    /// changed while it was lower stays changed. A daemon started with no
    /// file consumer reads the scope once it is given one.
    #[test]
    fn consumers_read_again_take_their_place_and_keep_the_latch() {
        let fake = Fake::default();
        let cs = consumers();
        let mut b = Binder::new(&fake, &cs);
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()));
        assert_eq!(fake.hashes.get(), 1);
        b.reload(&cs[1..]);
        assert_eq!(b.facts(300, Credential::GitCredentials), None, "git is no longer a consumer");
        b.reload(&cs);
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()), "git is a consumer again");
        assert_eq!(fake.hashes.get(), 1, "its digest kept, not made again");
        // Seen below 2, then raised and read again: nothing binds.
        *fake.scope.borrow_mut() = Some("1\n".into());
        assert!(b.facts(300, Credential::GitCredentials).unwrap().attachable);
        *fake.scope.borrow_mut() = Some("2\n".into());
        b.reload(&cs);
        assert!(b.attachable(), "the latch outlives a reload");
        assert!(b.facts(300, Credential::GitCredentials).unwrap().attachable);
        // Started with no file consumer while the scope was 1: read at the
        // start all the same, so a reload that gives one binds nothing.
        let fake = Fake::default();
        *fake.scope.borrow_mut() = Some("1\n".into());
        let mut b = Binder::new(&fake, &cs[1..]);
        assert!(b.attachable(), "read at the start, whatever the consumers");
        *fake.scope.borrow_mut() = Some("2\n".into());
        b.reload(&cs);
        assert!(b.facts(300, Credential::GitCredentials).unwrap().attachable);
    }

    /// From what is read to the answer: `git` opens its credentials from a session,
    /// `cat` may not, and with no digest made, as for a program that could
    /// not be read whole, `git` is refused too.
    #[test]
    fn from_what_is_read_to_the_answer() {
        use model::{AgentKind, AgentTag, Verdict};
        let fake = Fake::default();
        let cs = consumers();
        let mut b = Binder::new(&fake, &cs);
        let agent = AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None };
        let key = Some("/home/dev/.git-credentials".as_bytes());
        let mut answer = |pid| crate::decide::open_bound(Some(&agent), || false, key, None, None, &[], &[], &[], &cs, |c| b.facts(pid, c)).1.would;
        assert_eq!(answer(300), Verdict::Allow);
        assert_eq!(answer(301), Verdict::Deny);
        fake.images.borrow_mut().insert(300, Meta { ctime: (3, 0), ..root_file(1710) });
        fake.digest.set(None);
        assert_eq!(answer(300), Verdict::Deny);
    }

    /// Guard's own credential helper for git, set-group-ID and root's, its
    /// group one no account holds, as the installer puts it.
    const HELPER: &str = "/opt/guard/bin/git-credential-guard";
    const HELPER_GROUP: u32 = 997;

    fn helper_file() -> Meta {
        Meta { mode: S_IFREG | 0o2755, gid: HELPER_GROUP, ..root_file(1720) }
    }

    /// The helper's process as a set-group-ID exec leaves it: its real
    /// group the developer's, its effective and saved groups the helper's.
    const HELPER_STATUS: &str = "Name:\tgit-credential-\nUid:\t1001\t1001\t1001\t1001\nGid:\t1001\t997\t997\t997\n\
                                 NoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\nTracerPid:\t0\n";

    /// A status with the groups `gids`, `NoNewPrivs` and `Seccomp` given.
    fn helper_status(gids: &str, nnp: &str, seccomp: &str) -> String {
        format!("Name:\tgit-credential-\nGid:\t{gids}\nNoNewPrivs:\t{nnp}\nSeccomp:\t{seccomp}\nTracerPid:\t0\n")
    }

    /// Ubuntu's Yama ptrace_scope of 1, with core dumps written to a file;
    /// the helper runs as pid 303 as a set-group-ID exec leaves it, not
    /// dumpable, so its `/proc/PID/status` is root's. Its `/proc/PID`
    /// folder is not: in the Ubuntu VM it was its effective user's and
    /// group's. `fs.suid_dumpable` is 0, as the installer sets it.
    fn helper_fake() -> Fake {
        let fake = Fake::default();
        *fake.scope.borrow_mut() = Some("1\n".into());
        for d in ["/opt", "/opt/guard", "/opt/guard/bin"] {
            fake.files.borrow_mut().insert(d.into(), root_dir());
        }
        fake.files.borrow_mut().insert(HELPER.into(), helper_file());
        fake.exe.borrow_mut().insert(303, HELPER.into());
        fake.images.borrow_mut().insert(303, helper_file());
        fake.pid_status.borrow_mut().insert(303, HELPER_STATUS.into());
        fake.dump.set(Some(false));
        *fake.suid.borrow_mut() = Some("0\n".into());
        fake
    }

    /// git itself and the helper, each a consumer of git's credentials by
    /// its file.
    fn helper_consumers() -> Vec<Consumer> {
        let hex: String = DIGEST.iter().map(|b| format!("{b:02x}")).collect();
        vec![
            Consumer::parse(&format!("git:file:{GIT}:sha256:{hex}")).unwrap(),
            Consumer::parse(&format!("git:file:{HELPER}:sha256:{hex}")).unwrap(),
        ]
    }

    fn helper_good() -> Facts {
        Facts { path: HELPER.into(), helper_group: Some(HELPER_GROUP), ..good() }
    }

    /// The binder as the daemon makes it when given `--git-helper HELPER`.
    fn helper_binder<'a>(fake: &'a Fake, cs: &[Consumer]) -> Binder<&'a Fake> {
        Binder::new(fake, cs).with_helper(Some(HELPER))
    }

    /// The answer to the agent's session for an open of git's credentials
    /// by the process `pid`.
    fn helper_answer(b: &mut Binder<&Fake>, cs: &[Consumer], pid: u32) -> model::Verdict {
        use model::{AgentKind, AgentTag};
        let agent = AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None };
        let key = Some("/home/dev/.git-credentials".as_bytes());
        crate::decide::open_bound(Some(&agent), || false, key, None, None, &[], &[], &[], cs, |c| b.facts(pid, c)).1.would
    }

    /// The fields of `/proc/PID/status` a set-group-ID helper is judged by
    /// (`proc_pid_status(5)`): the four groups, real, effective, saved and
    /// file system; `NoNewPrivs`; and the seccomp mode. A group is held as
    /// a helper's when every thread's effective and saved groups are that
    /// one and its real group is another.
    #[test]
    fn a_processs_groups_and_privileges_parse_from_its_status() {
        assert_eq!(gids(HELPER_STATUS), Some([1001, 997, 997, 997]));
        assert_eq!(gids("Gid:\t1001\t997\n"), None);
        assert_eq!(gids("Uid:\t1\t2\t3\t4\n"), None);
        assert_eq!(no_new_privs(HELPER_STATUS), Some(false));
        assert_eq!(no_new_privs("NoNewPrivs:\t1\n"), Some(true));
        assert_eq!((no_new_privs("NoNewPrivs:\t2\n"), no_new_privs("Name:\tgit\n")), (None, None));
        assert_eq!(seccomp_mode(HELPER_STATUS), Some(0));
        assert_eq!(seccomp_mode("Seccomp:\t2\nSeccomp_filters:\t1\n"), Some(2));
        assert_eq!(seccomp_mode("Seccomp_filters:\t0\n"), None);
        let s = |g: &str| format!("Gid:\t{g}\n");
        assert_eq!(held_group(&[HELPER_STATUS.to_owned()]), Some(997));
        assert_eq!(held_group(&[s("1001\t997\t997\t997"), s("1001\t997\t997\t1001")]), Some(997), "the file system group is not judged");
        for (what, not) in [
            ("the bit ignored, or no such bit", vec![s("1001\t1001\t1001\t1001")]),
            ("the group its real group too", vec![s("997\t997\t997\t997")]),
            ("its saved group another", vec![s("1001\t997\t1001\t997")]),
            ("its effective group another", vec![s("1001\t1001\t997\t1001")]),
            ("a thread that does not hold it", vec![s("1001\t997\t997\t997"), s("1001\t1001\t1001\t1001")]),
            ("a thread holding another", vec![s("1001\t997\t997\t997"), s("1001\t998\t998\t998")]),
            ("no groups", vec!["Name:\tgit\n".to_owned()]),
            ("no thread", vec![]),
        ] {
            assert_eq!(held_group(&not), None, "{what}");
        }
    }

    /// At Ubuntu's ptrace_scope of 1, which keeps git itself from binding, the
    /// helper binds while its process holds its group.
    #[test]
    fn a_set_group_id_helper_binds_at_ptrace_scope_1_while_its_process_holds_its_group() {
        use model::Verdict;
        let fake = helper_fake();
        let cs = helper_consumers();
        let mut b = helper_binder(&fake, &cs);
        assert!(b.attachable(), "the scope is 1");
        assert_eq!(b.facts(303, Credential::GitCredentials), Some(helper_good()));
        assert_eq!(helper_answer(&mut b, &cs, 303), Verdict::Allow, "the helper");
        let git = b.facts(300, Credential::GitCredentials).unwrap();
        assert!(git.attachable && git.helper_group.is_none(), "git itself: {git:?}");
        assert_eq!(helper_answer(&mut b, &cs, 300), Verdict::Deny, "git itself, at ptrace_scope 1");
        assert_eq!(helper_answer(&mut b, &cs, 301), Verdict::Deny, "cat");
    }

    /// A change made to the stand-in for one case.
    type Change = Box<dyn Fn(&Fake)>;

    /// Each fact the helper is judged by, failing alone, refuses it, and
    /// its fault is named for the log.
    #[test]
    fn a_set_group_id_helper_is_refused_whenever_its_group_may_not_keep_the_account_out() {
        use model::Verdict;
        let held = "1001\t997\t997\t997";
        let status = |s: String| move |f: &Fake| drop(f.pid_status.borrow_mut().insert(303, s.clone()));
        let file = |m: Meta| {
            move |f: &Fake| {
                f.files.borrow_mut().insert(HELPER.into(), m);
                f.images.borrow_mut().insert(303, m);
            }
        };
        let cases: Vec<(&str, Change, &str)> = vec![
            ("no_new_privs set, the group held all the same", Box::new(status(helper_status(held, "1", "0"))), "no_new_privs is set"),
            ("NoNewPrivs not given", Box::new(status(format!("Gid:\t{held}\nSeccomp:\t0\nTracerPid:\t0\n"))), "no_new_privs is set"),
            ("a seccomp filter", Box::new(status(helper_status(held, "0", "2"))), "a seccomp filter"),
            ("Seccomp not given", Box::new(status(format!("Gid:\t{held}\nNoNewPrivs:\t0\nTracerPid:\t0\n"))), "a seccomp filter"),
            ("dumpable: its /proc/PID/status its user's", Box::new(|f: &Fake| f.dump.set(Some(true))), "it is dumpable"),
            ("whether dumpable not known", Box::new(|f: &Fake| f.dump.set(None)), "it is dumpable"),
            ("on a nosuid mount", Box::new(|f: &Fake| f.nosuid.set(Some(true))), "its program is on a nosuid mount"),
            ("its mount unread", Box::new(|f: &Fake| f.nosuid.set(None)), "its program is on a nosuid mount"),
            ("its file not set-group-ID", Box::new(file(Meta { mode: S_IFREG | 0o755, ..helper_file() })), "its file is not set-group-ID"),
            ("set-group-ID to another group", Box::new(file(Meta { gid: 998, ..helper_file() })), "its file is not set-group-ID"),
            ("no execute bit for its group", Box::new(file(Meta { mode: S_IFREG | 0o2745, ..helper_file() })), "its file is not set-group-ID"),
            (
                "set-group-ID to root's group",
                Box::new(move |f: &Fake| {
                    file(Meta { gid: 0, ..helper_file() })(f);
                    status(helper_status("1001\t0\t0\t0", "0", "0"))(f);
                }),
                "its file is not set-group-ID",
            ),
            (
                "a tracer",
                Box::new(status(format!("Gid:\t{held}\nNoNewPrivs:\t0\nSeccomp:\t0\nTracerPid:\t4242\n"))),
                "it has a tracer",
            ),
            ("its digest not the one recorded", Box::new(|f: &Fake| f.digest.set(Some([0x11; 32]))), "its digest is not the one recorded"),
            ("fs.suid_dumpable 2, as apport's start sets it", Box::new(|f: &Fake| *f.suid.borrow_mut() = Some("2\n".into())), "fs.suid_dumpable is not 0"),
            ("fs.suid_dumpable unread", Box::new(|f: &Fake| *f.suid.borrow_mut() = None), "fs.suid_dumpable is not 0"),
            (
                "a loader variable naming the user's folder",
                Box::new(|f: &Fake| *f.environ.borrow_mut() = Some(b"LD_PRELOAD=/home/dev/lib/x.so\0".to_vec())),
                "a loader variable",
            ),
            // Not holding the group, it is judged as any other consumer,
            // which Yama's scope of 1 refuses.
            ("the bit ignored: no_new_privs set before its exec", Box::new(status(helper_status("1001\t1001\t1001\t1001", "1", "0"))), "Yama's ptrace_scope"),
            ("the group its real group too", Box::new(status(helper_status("997\t997\t997\t997", "0", "0"))), "Yama's ptrace_scope"),
            (
                "another thread not holding it",
                Box::new(|f: &Fake| f.threads.borrow_mut().push(helper_status("1001\t1001\t1001\t1001", "0", "0"))),
                "Yama's ptrace_scope",
            ),
        ];
        for (what, change, fault) in cases {
            let fake = helper_fake();
            let cs = helper_consumers();
            change(&fake);
            let mut b = helper_binder(&fake, &cs);
            let f = b.facts(303, Credential::GitCredentials).unwrap();
            assert!(f.view().traced || f.view().foreign_code || f.sha256 != Some(DIGEST), "{what}: {f:?}");
            assert!(f.faults().contains(fault), "{what}: {}", f.faults());
            assert_eq!(helper_answer(&mut b, &cs, 303), Verdict::Deny, "{what}");
        }
    }

    /// The helper is kept from the account by its credentials from its
    /// exec on, so neither Yama's scope nor the time from which the daemon
    /// saw it at 2 or 3 is asked of it: it binds with a scope of 0 seen at
    /// a decision, and in a process started before the daemon could vouch
    /// for any. It must still be a program the daemon saw start, in the
    /// daemon's own user namespace; and the scope seen below 2 still keeps
    /// every other consumer unbound.
    #[test]
    fn a_set_group_id_helper_needs_neither_the_scope_nor_a_vouched_start() {
        let fake = helper_fake();
        let cs = helper_consumers();
        let mut b = helper_binder(&fake, &cs);
        fake.start.set(Some(1));
        assert_eq!(b.facts(303, Credential::GitCredentials), Some(helper_good()), "started before the daemon");
        *fake.scope.borrow_mut() = Some("0\n".into());
        assert_eq!(b.facts(303, Credential::GitCredentials), Some(helper_good()), "a scope of 0");
        assert!(b.attachable() && b.facts(300, Credential::GitCredentials).unwrap().attachable, "git itself");
        let f = b.facts_seen(303, Credential::GitCredentials, false).unwrap();
        assert!(f.unvouched && f.view().traced, "a program the daemon did not see start: {f:?}");
        *fake.user_ns.borrow_mut() = Some((4, 4_026_532_425));
        let f = b.facts(303, Credential::GitCredentials).unwrap();
        assert!(f.other_user_ns && f.view().traced, "another user namespace: {f:?}");
        // A scope of 2 from the start changes nothing for it.
        let fake = helper_fake();
        *fake.scope.borrow_mut() = Some("2\n".into());
        let mut b = helper_binder(&fake, &cs);
        assert_eq!(b.facts(303, Credential::GitCredentials), Some(helper_good()));
    }

    /// No set-ID core dumps. With `fs.suid_dumpable` 0
    /// the kernel makes no dump of a process that is not dumpable, so the
    /// helper binds while dumps are piped to apport, Ubuntu's default, as
    /// well as while they go to a file; at 2, the value apport's start
    /// writes, it binds under neither, whatever apport would make of the
    /// dump.
    #[test]
    fn the_helper_binds_under_apport_only_while_fs_suid_dumpable_is_0() {
        use model::Verdict;
        let apport = "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E\n";
        let cs = helper_consumers();
        for (pattern, suid, want) in [
            (apport, "0\n", Verdict::Allow),
            ("core\n", "0\n", Verdict::Allow),
            (apport, "2\n", Verdict::Deny),
            ("core\n", "2\n", Verdict::Deny),
            ("/var/crash/core.%p\n", "2\n", Verdict::Deny),
        ] {
            let fake = helper_fake();
            *fake.pattern.borrow_mut() = Some(pattern.into());
            *fake.suid.borrow_mut() = Some(suid.into());
            let mut b = helper_binder(&fake, &cs);
            assert_eq!(helper_answer(&mut b, &cs, 303), want, "{pattern:?} with fs.suid_dumpable {suid:?}");
        }
    }

    /// The daemon's start-up check says which consumer is a set-group-ID
    /// helper, which binds whatever Yama's scope.
    #[test]
    fn the_start_says_which_consumer_is_a_set_group_id_helper() {
        let fake = helper_fake();
        let cs = helper_consumers();
        let mut b = helper_binder(&fake, &cs);
        assert_eq!(
            b.check_recorded(&cs),
            [
                format!("consumer git: {GIT} is root's alone and its SHA-256 is the one recorded"),
                format!(
                    "consumer git: {HELPER} is root's alone, set-group-ID to group {HELPER_GROUP}, and its SHA-256 is the one recorded: \
                     it binds whatever Yama's ptrace_scope, only while its process holds that group and fs.suid_dumpable is 0"
                ),
            ]
        );
    }

    /// Only the program guardd-linux was given as Guard's git helper
    /// (`--git-helper`), and only for git's credentials, which are all it
    /// reads, is judged as the helper. Any other consumer, set-group-ID itself
    /// or run holding a group a set-group-ID ancestor left it, as `bash -p`
    /// keeps one, is judged as every other consumer, and the log says why.
    #[test]
    fn only_the_helper_guardd_linux_was_given_is_judged_as_the_helper() {
        use model::Verdict;
        const OTHER: &str = "/opt/guard/bin/other-setgid-tool";
        let hex: String = DIGEST.iter().map(|b| format!("{b:02x}")).collect();
        let fake = helper_fake();
        fake.files.borrow_mut().insert(OTHER.into(), helper_file());
        fake.exe.borrow_mut().insert(304, OTHER.into());
        fake.images.borrow_mut().insert(304, helper_file());
        fake.pid_status.borrow_mut().insert(304, HELPER_STATUS.into());
        let mut cs = helper_consumers();
        cs.push(Consumer::parse(&format!("git:file:{OTHER}:sha256:{hex}")).unwrap());
        cs.push(Consumer::parse(&format!("aws:file:{HELPER}:sha256:{hex}")).unwrap());
        let ordinary = |b: &mut Binder<&Fake>, pid: u32, c: Credential, what: &str| {
            let f = b.facts(pid, c).unwrap();
            assert!(f.attachable && f.helper_group.is_none(), "{what}: {f:?}");
            let notes = b.take_notes().join("\n");
            assert!(
                notes.contains(&format!("holds group {HELPER_GROUP} as a set-group-ID program leaves it, but is not the helper guardd-linux was given")),
                "{what}: {notes}"
            );
        };
        for given in [None, Some(OTHER), Some("/usr/bin/git-credential-guard")] {
            let mut b = Binder::new(&fake, &cs).with_helper(given);
            ordinary(&mut b, 303, Credential::GitCredentials, &format!("the helper, {given:?} given"));
            assert_eq!(helper_answer(&mut b, &cs, 303), Verdict::Deny, "{given:?} given");
        }
        let mut b = helper_binder(&fake, &cs);
        assert_eq!(b.facts(303, Credential::GitCredentials), Some(helper_good()));
        assert_eq!(helper_answer(&mut b, &cs, 303), Verdict::Allow);
        ordinary(&mut b, 304, Credential::GitCredentials, "another set-group-ID consumer");
        assert_eq!(helper_answer(&mut b, &cs, 304), Verdict::Deny);
        ordinary(&mut b, 303, Credential::Aws, "the helper, recorded for another credential too");
        // At a scope of 2, git run holding a group binds as any consumer.
        let fake = Fake::default();
        fake.pid_status.borrow_mut().insert(300, HELPER_STATUS.replace("git-credential-", "git"));
        let cs = consumers();
        let mut b = Binder::new(&fake, &cs).with_helper(Some(HELPER));
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()), "git holding a group, at a scope of 2");
        assert!(b.take_notes().join("\n").contains("so it is judged as any other consumer"));
    }

    /// The helper is the account's first program that gains a group the session
    /// lacks, so what glibc's loader reads for a set-ID program before it drops
    /// the rest is the session's way into it, as CVE-2023-4911 was through
    /// `GLIBC_TUNABLES`. None is needed, so any of them refuses the helper:
    /// `GLIBC_TUNABLES`, a `MALLOC_` alias of a tunable, or a name of the
    /// loader's own, `LD_`. A consumer that is not the helper is judged as
    /// before: only a loader variable's files count.
    #[test]
    fn a_variable_glibcs_loader_reads_refuses_the_helper_alone() {
        use model::Verdict;
        for env in [
            &b"GLIBC_TUNABLES=glibc.malloc.check=3\0"[..],
            b"PATH=/usr/bin\0MALLOC_ARENA_MAX=1\0",
            b"MALLOC_CHECK_=3\0",
            b"LD_BIND_NOW=1\0",
            b"LD_DEBUG\0",
        ] {
            let fake = helper_fake();
            *fake.environ.borrow_mut() = Some(env.to_vec());
            let cs = helper_consumers();
            let mut b = helper_binder(&fake, &cs);
            let f = b.facts(303, Credential::GitCredentials).unwrap();
            assert!(f.faults().contains("a variable glibc's loader reads"), "{env:?}: {}", f.faults());
            assert_eq!(helper_answer(&mut b, &cs, 303), Verdict::Deny, "{env:?}");
        }
        for env in [&b"PATH=/usr/bin\0TMPDIR=/tmp\0LANG=C.UTF-8\0"[..], b"XLD_X=1\0MALLOC=1\0", b""] {
            let fake = helper_fake();
            *fake.environ.borrow_mut() = Some(env.to_vec());
            let cs = helper_consumers();
            let mut b = helper_binder(&fake, &cs);
            assert_eq!(b.facts(303, Credential::GitCredentials), Some(helper_good()), "{env:?}");
        }
        let fake = Fake::default();
        *fake.environ.borrow_mut() = Some(b"GLIBC_TUNABLES=glibc.malloc.check=3\0".to_vec());
        let mut b = Binder::new(&fake, &consumers());
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()), "git itself, at a scope of 2");
    }

    /// Below a scope of 2 a consumer that is not the helper is refused having
    /// read only its first thread's status, so a session process of many
    /// threads opening a credential in a loop costs the decision worker one
    /// read each time, not one for each thread. Every thread is read for the
    /// helper, and, at a scope of 2, for any consumer's tracer, once.
    #[test]
    fn below_scope_2_only_the_helpers_threads_are_read() {
        const OTHER: &str = "/opt/guard/bin/other-setgid-tool";
        let hex: String = DIGEST.iter().map(|b| format!("{b:02x}")).collect();
        let fake = helper_fake();
        fake.files.borrow_mut().insert(OTHER.into(), helper_file());
        fake.exe.borrow_mut().insert(304, OTHER.into());
        fake.images.borrow_mut().insert(304, helper_file());
        fake.pid_status.borrow_mut().insert(304, HELPER_STATUS.into());
        for _ in 0..3 {
            fake.threads.borrow_mut().push(HELPER_STATUS.into());
        }
        let mut cs = helper_consumers();
        cs.push(Consumer::parse(&format!("git:file:{OTHER}:sha256:{hex}")).unwrap());
        let mut b = helper_binder(&fake, &cs);
        assert!(b.facts(300, Credential::GitCredentials).unwrap().attachable, "git itself");
        assert!(b.facts(304, Credential::GitCredentials).unwrap().attachable, "another set-group-ID consumer");
        assert_eq!(fake.thread_reads.get(), 0, "no consumer but the helper has its threads read at a scope of 1");
        assert_eq!(b.facts(303, Credential::GitCredentials), Some(helper_good()), "the helper");
        assert_eq!(fake.thread_reads.get(), 1, "the helper's threads, read once");
        let fake = Fake::default();
        let mut b = Binder::new(&fake, &consumers());
        assert_eq!(b.facts(300, Credential::GitCredentials), Some(good()));
        assert_eq!(fake.thread_reads.get(), 1, "at a scope of 2, git's threads read once, for its tracer");
    }

    /// The start-up check names a set-group-ID consumer that is not the
    /// helper as one judged as any other, and says when `--git-helper`
    /// names no git consumer.
    #[test]
    fn the_start_says_when_a_set_group_id_consumer_is_not_the_helper() {
        let fake = helper_fake();
        let cs = helper_consumers();
        let mut b = Binder::new(&fake, &cs).with_helper(Some("/usr/bin/git-credential-guard"));
        assert_eq!(
            b.check_recorded(&cs),
            [
                format!("consumer git: {GIT} is root's alone and its SHA-256 is the one recorded"),
                format!(
                    "consumer git: {HELPER} is root's alone and its SHA-256 is the one recorded; it is set-group-ID to group \
                     {HELPER_GROUP}, but is not the helper guardd-linux was given (--git-helper), so it is judged as any other consumer"
                ),
                "--git-helper /usr/bin/git-credential-guard is no git consumer recorded, so no process is judged as Guard's git helper"
                    .to_owned(),
            ]
        );
    }

    /// The real reader: this test's own process is dumpable; its
    /// program's mount is read; and a process that does not exist has
    /// neither.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_real_reader_reads_whether_dumpable_and_its_programs_mount() {
        let me = std::process::id();
        assert_eq!(ProcFiles.dumpable(me), Some(true));
        assert!(ProcFiles.exe_nosuid(me).is_some());
        assert_eq!((ProcFiles.dumpable(u32::MAX), ProcFiles.exe_nosuid(u32::MAX)), (None, None));
        let own = gids(&std::fs::read_to_string("/proc/self/status").expect("status")).expect("its groups");
        assert!(own[0] == own[1] && own[1] == own[2], "{own:?}");
        assert_eq!(held_group(&ProcFiles.thread_statuses(me).expect("read")), None);
        assert_eq!(ProcFiles.status(me).and_then(|s| gids(&s)), Some(own), "the first thread's status alone");
        assert_eq!(ProcFiles.status(u32::MAX), None);
    }
}
