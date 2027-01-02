//! What `/proc` says about a process: its parent, its executable, the
//! environment and arguments it was started with, and the script it runs.
//!
//! An exec's own details reach `guardd-linux` only from here, read once the
//! connector reports the exec, so they are the process's as it is then: a
//! process that has already exec'd again, or ended, is read as it is now,
//! or not at all. `/proc/PID/environ` is read from the process's memory
//! where its environment was put at the exec (`proc_pid_environ(5)`;
//! `environ_read` in `fs/proc/base.c`): what `setenv` sets since is not in
//! it, since that copies, but a process that writes over those bytes in
//! place before the read is read as it made them.

use std::path::{Path, PathBuf};

use lineage::{MARKER_SEPARATOR, MARKER_VARIABLES};

use crate::calls::{Call, during};

/// The most of a process's environment or arguments read.
const MAX_READ: usize = 256 * 1024;

/// A process image as lineage needs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Image {
    pub ppid: u32,
    /// The executable, every link resolved; empty for a kernel thread.
    pub path: String,
    pub npm_lifecycle_event: Option<String>,
    /// The package marker variables set, joined as lineage joins them.
    pub build_env: Option<String>,
    /// Its environment's entries that name a package
    /// ([`lineage::PACKAGE_VARIABLES`]), each cut, for the decision log.
    pub package_env: Vec<Vec<u8>>,
    /// An interpreter's script, as a path from `/`.
    pub script: Option<String>,
    /// That script's real path.
    pub real_script: Option<String>,
    /// For Node.js, the first of its own options, before its script or in
    /// `NODE_OPTIONS`, that opens its inspector or loads other code into it
    /// ([`node_option`]).
    pub node_option: Option<String>,
    /// Its environment's entries that load code into it ([`environment`]),
    /// each `NAME=VALUE`, sorted and once each: below a content handler's
    /// mark, an exec whose entries are not all its marked process's own is
    /// held out of no session.
    pub loading: Vec<String>,
    /// Whether its environment could not be read whole: not read, or
    /// filling the read, so that what lies past it is unknown; such an exec
    /// is judged as one that loads code.
    pub environ_cut: bool,
    /// Its arguments, its own name first, for what a session's command does
    /// (`commands.rs`).
    pub args: Vec<String>,
    /// Whether its environment keeps a shell's history from being saved.
    pub history_off: bool,
    /// The folder it was in.
    pub cwd: Option<String>,
}

/// The variables that load code into a program from where they name, or
/// make it run code it is given: every one of the loader's, `LD_` and
/// glibc's `GCONV_PATH`; the toolkits' module paths and files, GTK's, GIO's,
/// GStreamer's, Qt's and QML's and GdkPixbuf's, which a desktop handler
/// loads; the graphics drivers' that name the libraries to load, EGL's
/// (libglvnd's `icd_enumeration.md`) and Vulkan's (the Vulkan loader's
/// documentation); OpenSSL's configuration and modules, whose providers
/// are libraries it loads; and those that make an Electron application, a
/// Java virtual machine or an embedded interpreter run code, Electron's
/// own, Java's agents (the JVM Tool Interface), Node.js's, Python's,
/// Perl's, Ruby's and Lua's C modules. Each by what its project documents, or,
/// where unverified, as recalled; a floor for the catalogue to raise per
/// handler.
pub const LOADS_CODE: [&str; 43] = [
    "GCONV_PATH",
    "GTK_MODULES",
    "GTK3_MODULES",
    "GTK_PATH",
    "GTK_EXE_PREFIX",
    "GTK_IM_MODULE_FILE",
    "GIO_EXTRA_MODULES",
    "GIO_MODULE_DIR",
    "GST_PLUGIN_PATH",
    "GST_PLUGIN_SYSTEM_PATH",
    "GST_PLUGIN_PATH_1_0",
    "GST_PLUGIN_SYSTEM_PATH_1_0",
    "QT_PLUGIN_PATH",
    "QT_QPA_PLATFORM_PLUGIN_PATH",
    "QML2_IMPORT_PATH",
    "QML_IMPORT_PATH",
    "GDK_PIXBUF_MODULE_FILE",
    "__EGL_VENDOR_LIBRARY_FILENAMES",
    "__EGL_VENDOR_LIBRARY_DIRS",
    "VK_ICD_FILENAMES",
    "VK_DRIVER_FILES",
    "VK_LAYER_PATH",
    "VK_ADD_LAYER_PATH",
    "LIBGL_DRIVERS_PATH",
    "LIBVA_DRIVERS_PATH",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
    "OPENSSL_ENGINES",
    "ELECTRON_RUN_AS_NODE",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PERL5LIB",
    "PERL5OPT",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "LUA_CPATH",
];

/// Whether an environment entry's name, its bytes before `=`, is one that
/// loads code: any `LD_` variable or one of [`LOADS_CODE`].
fn names_code(name: &[u8]) -> bool {
    name.starts_with(b"LD_") || LOADS_CODE.iter().any(|v| v.as_bytes() == name)
}

/// Whether an environment, its `NAME=VALUE` entries split at NUL, sets any
/// `LD_` variable or one of [`LOADS_CODE`].
#[cfg(test)]
pub fn loads_code(environ: &[u8]) -> bool {
    environ.split(|b| *b == 0).any(|entry| entry.contains(&b'=') && names_code(entry.split(|b| *b == b'=').next().unwrap_or(entry)))
}

/// An environment as `/proc/PID/environ` read it, `None` where it could not
/// be read: its entries that load code, each `NAME=VALUE`, sorted and once
/// each; and whether it was cut, not read, or filling the read so that
/// what lies past the limit is unknown.
pub fn environment(environ: Option<&[u8]>) -> (Vec<String>, bool) {
    let Some(environ) = environ else { return (Vec::new(), true) };
    let mut loading: Vec<String> = environ
        .split(|b| *b == 0)
        .filter(|entry| entry.contains(&b'=') && names_code(entry.split(|b| *b == b'=').next().unwrap_or(entry)))
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
        .collect();
    loading.sort();
    loading.dedup();
    (loading, environ.len() >= MAX_READ)
}

/// The fields of `/proc/PID/stat` after the command name, from the state
/// on. The name, in brackets, is any bytes the process gave itself, spaces,
/// brackets and bytes that are not UTF-8 among them, so it is skipped as
/// bytes, to the last closing bracket, and never decides whether the rest
/// can be read; the fields after it are ASCII.
fn stat_fields(stat: &[u8]) -> Option<Vec<&str>> {
    let close = stat.iter().rposition(|b| *b == b')')?;
    let after = std::str::from_utf8(&stat[close + 1..]).ok()?;
    Some(after.split_ascii_whitespace().collect())
}

/// What a hold reads of a process now: its start, whether it is stopped,
/// whether a tracer holds it, and whether it could not be read whole, which
/// the hold answers as it does a tracer, ending it, but says in its own
/// words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldState {
    pub start: u64,
    pub stopped: bool,
    pub traced: bool,
    pub unread: bool,
}

/// The tracer a `/proc/PID/status` names, its `TracerPid:`, where one is.
/// Read as bytes, as every field here is ([`status_field`]): the file holds
/// the thread's command name with bytes above 0x7f as the kernel copied
/// them (`proc_task_name`), so it is never read as UTF-8 whole.
pub fn tracer_of(status: &[u8]) -> Option<u32> {
    status_field(status, "TracerPid")?.parse().ok().filter(|p| *p != 0)
}

/// The state letter a `/proc/PID/status` gives, its `State:` line's first.
fn state_of(status: &[u8]) -> Option<u8> {
    status_field(status, "State")?.bytes().next()
}

/// A process as a hold reads it, from its own `stat` and each of its
/// threads' `status` (`/proc/PID/task/TID/status`), as bytes, None for a
/// thread listed whose `status` could not be read, every thread read
/// whatever the first one's state: a tracer attaches to one thread, and the
/// kernel gives `TracerPid` of that thread alone. Its start always its own;
/// traced where any live thread has a tracer or is in a tracer's stop, `t`;
/// stopped only where every live thread is stopped by a signal, `T`. It fails
/// closed: a thread that could not be read, or whose state cannot be found, is
/// live, running and unread, and a process whose own `stat` says it runs, none
/// of whose threads could be read, is held running and unread, so it is ended,
/// never passed over, and said as unread, not traced; None
/// only where no thread lives.
pub fn held_from(own: &[u8], threads: &[Option<Vec<u8>>]) -> Option<HeldState> {
    let start = parse_stat_any(own)?.start;
    // Each thread's state, whether it has a tracer, and whether it was read.
    let live: Vec<(u8, bool, bool)> = threads
        .iter()
        .map(|t| t.as_deref().and_then(|s| Some((state_of(s)?, tracer_of(s).is_some(), false))).unwrap_or((b'?', false, true)))
        .filter(|(s, _, _)| !matches!(s, b'Z' | b'X' | b'x'))
        .collect();
    if live.is_empty() {
        return parse_stat_alive(own).map(|_| HeldState { start, stopped: false, traced: false, unread: true });
    }
    let traced = live.iter().any(|(s, tracer, _)| *s == b't' || *tracer);
    let unread = live.iter().any(|(_, _, unread)| *unread);
    let stopped = live.iter().all(|(s, _, _)| *s == b'T');
    Some(HeldState { start, stopped, traced, unread })
}

/// Whether any of `threads` was read and lives.
fn any_read_live(threads: &[Option<Vec<u8>>]) -> bool {
    threads.iter().flatten().any(|s| state_of(s).is_some_and(|st| !matches!(st, b'Z' | b'X' | b'x')))
}

/// [`held_from`] for the process `pid`, read now: its `stat`, and each of
/// its threads' `status` as bytes, a thread that has ended since it was
/// listed passed over and one that could not be read otherwise kept as
/// unread; where its threads cannot be listed, its own `status` as its one
/// thread.
pub fn held_of(pid: u32) -> Option<HeldState> {
    held_at(Path::new("/proc"), pid, HELD_THREADS_MOST)
}

/// The most threads of one held process a sweep reads: past it the process
/// is held as traced, so ended, rather than its threads read each second on
/// the worker.
pub const HELD_THREADS_MOST: usize = 4096;

/// Whether the hold is to list the process `pid` under `proc`, and its
/// start: one whose first thread runs, read from its own `stat`; else, its
/// first thread ended, one [`held_at`] finds a live thread of, every thread
/// read up to [`HELD_THREADS_MOST`] and failing closed past it or where one
/// cannot be read, so no count of ended threads, kept as zombies by a tracer
/// ahead of a live one, leaves it out of its session's listing.
pub fn held_alive_at(proc: &Path, pid: u32) -> Option<u64> {
    let own = std::fs::read(proc.join(pid.to_string()).join("stat")).ok()?;
    match parse_stat_alive(&own) {
        Some(a) => Some(a.start),
        // Read until the first live thread, not every thread, so a listing
        // costs no more than it must; cut at the bound, or a thread unread,
        // it is kept.
        None => match scan_live_at(proc, pid, HELD_THREADS_MOST) {
            Scan::Live(_) | Scan::Cut => parse_stat_any(&own).map(|a| a.start),
            Scan::None => None,
        },
    }
}

/// [`held_alive_at`] for the kernel's `/proc`.
pub fn held_alive(pid: u32) -> Option<u64> {
    held_alive_at(Path::new("/proc"), pid)
}

/// A process's start, from its own `stat` alone, ended but not reaped too.
pub fn start_of(pid: u32) -> Option<u64> {
    parse_stat_any(&std::fs::read(format!("/proc/{pid}/stat")).ok()?).map(|a| a.start)
}

/// [`held_of`] under `proc`, a `/proc` of the kernel's or a test's own,
/// reading at most `most` threads.
pub fn held_at(proc: &Path, pid: u32, most: usize) -> Option<HeldState> {
    let dir = proc.join(pid.to_string());
    let own = std::fs::read(dir.join("stat")).ok()?;
    // A thread gone between the listing and its read is no thread.
    let read = |p: PathBuf| match std::fs::read(p) {
        Ok(b) => Some(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => None,
        Err(_) => Some(None),
    };
    let listed: Vec<PathBuf> = std::fs::read_dir(dir.join("task")).map(|d| d.flatten().take(most + 1).map(|e| e.path()).collect()).unwrap_or_default();
    if listed.len() > most {
        let start = parse_stat_any(&own)?.start;
        return Some(HeldState { start, stopped: false, traced: false, unread: true });
    }
    let mut threads: Vec<Option<Vec<u8>>> = listed.into_iter().filter_map(|p| read(p.join("status"))).collect();
    if threads.is_empty() {
        threads.extend(read(dir.join("status")));
    }
    let held = held_from(&own, &threads)?;
    // No thread read that lives, though its `stat` said it did: read that
    // again, since a process that ended of itself between the two reads is
    // gone, not unread; gone only where a fresh scan of its threads finds none
    // live either, so a first thread that ended between the reads, its others
    // unread, is still held.
    if held.unread && parse_stat_alive(&own).is_some() && !any_read_live(&threads) && parse_stat_alive(&std::fs::read(dir.join("stat")).ok()?).is_none() && scan_live_at(proc, pid, most) == Scan::None {
        return None;
    }
    Some(held)
}

/// The parent's pid in `/proc/PID/stat`: the field after the state.
pub fn parse_stat_ppid(stat: &[u8]) -> Option<u32> {
    stat_fields(stat)?.get(1)?.parse().ok()
}

/// A process that is running, not ended: its parent, and when it started,
/// in clock ticks after boot, which no later process with its pid shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alive {
    pub ppid: u32,
    pub start: u64,
}

/// What `/proc/PID/stat` says of a process still running: none for one
/// that has ended and waits to be reaped (state `Z`) or is dead (`X`). The
/// fields after the command name are counted from its state, the third, so
/// the start time, the 22nd, is the 20th of them.
pub fn parse_stat_alive(stat: &[u8]) -> Option<Alive> {
    let fields = stat_fields(stat)?;
    if matches!(*fields.first()?, "Z" | "X" | "x") {
        return None;
    }
    Some(Alive { ppid: fields.get(1)?.parse().ok()?, start: fields.get(19)?.parse().ok()? })
}

/// What `/proc/PID/stat` says of a process whose first thread has ended
/// while others run on, its state then a zombie's: its parent and start,
/// which are the process's.
pub fn parse_stat_any(stat: &[u8]) -> Option<Alive> {
    let fields = stat_fields(stat)?;
    Some(Alive { ppid: fields.get(1)?.parse().ok()?, start: fields.get(19)?.parse().ok()? })
}

/// The folder a process's image is read through: its own, or, once its
/// first thread has ended while others run on, a running thread's, since
/// `exe`, `environ`, `cmdline` and `cwd` of an ended thread can no longer
/// be read, and every thread shares the process's memory.
pub(crate) fn image_base(pid: u32) -> String {
    let base = format!("/proc/{pid}");
    if std::fs::read(format!("{base}/stat")).ok().is_some_and(|s| first_thread_ended(&s)) {
        for tid in task_ids(pid).into_iter().filter(|t| *t != pid) {
            let at = format!("{base}/task/{tid}");
            if std::fs::read(format!("{at}/stat")).ok().is_some_and(|s| !first_thread_ended(&s)) {
                return at;
            }
        }
    }
    base
}

/// Whether `/proc/PID/stat` says the process's first thread has ended, a
/// zombie or dead task, while other threads of it may still run. Its
/// `/proc/PID/cgroup` is that thread's, and a cgroup version 1 hierarchy
/// shows an exiting task in its root (`proc_cgroup_show` in
/// `kernel/cgroup/cgroup.c`).
pub fn first_thread_ended(stat: &[u8]) -> bool {
    stat_fields(stat).and_then(|f| f.first().copied()).is_some_and(|s| matches!(s, "Z" | "X" | "x"))
}

/// What a scan of a first-ended process's threads found: a live thread, by
/// its number; no live thread in a listing it read whole; or a listing cut
/// at its bound before a live thread was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scan {
    Live(u32),
    None,
    Cut,
}

/// The threads of the process `pid` under `proc`, other than its first,
/// read in turn up to `most` for one whose `stat` is not a zombie's; a thread
/// whose `stat` cannot be read, but that has not ended, is taken as live,
/// failing closed.
pub fn scan_live_at(proc: &Path, pid: u32, most: usize) -> Scan {
    let task = proc.join(pid.to_string()).join("task");
    let Ok(dir) = std::fs::read_dir(&task) else { return Scan::None };
    for (n, tid) in dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok()).filter(|t| *t != pid).enumerate() {
        if n >= most {
            return Scan::Cut;
        }
        let live = match std::fs::read(task.join(tid.to_string()).join("stat")) {
            Ok(s) => !first_thread_ended(&s),
            Err(e) => !(e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)),
        };
        if live {
            return Scan::Live(tid);
        }
    }
    Scan::None
}

/// Whether the process `pid` under `proc`, its first thread ended, runs on
/// in another, reading at most `most` threads: a scan cut at its bound
/// before a live thread was found is read as running, never as ended, so
/// no count of zombie threads ahead of a live one makes lineage drop the
/// process; and a bound of 64 keeps each check, which lineage's reap pass makes
/// every tenth of a second, as cheap as it was.
pub fn runs_on_at(proc: &Path, pid: u32, most: usize) -> bool {
    matches!(scan_live_at(proc, pid, most), Scan::Live(_) | Scan::Cut)
}

/// The most threads lineage's liveness check reads of a first-ended process.
pub const RUNS_ON_MOST: usize = 64;

/// The threads of the process `pid`, from `/proc/PID/task`, at most
/// [`RUNS_ON_MOST`], for the folder an image is read through.
pub(crate) fn task_ids(pid: u32) -> Vec<u32> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).take(RUNS_ON_MOST).collect()
}

/// The nice value in `/proc/PID/stat`, its 19th field.
pub fn parse_stat_nice(stat: &[u8]) -> Option<i32> {
    stat_fields(stat)?.get(16)?.parse().ok()
}

/// A `/proc/PID/status` (or a thread's) as text, for the parsers that take
/// text: read as bytes and any that are not UTF-8 made U+FFFD, since the
/// kernel copies a command name's bytes above 0x7f into it as they are, so
/// a process so named is still read, every field the kernel writes being
/// ASCII.
pub fn read_status(path: impl AsRef<Path>) -> Option<String> {
    read_lossy(path)
}

/// The mount table, `/proc/self/mountinfo`, as text, for the parsers that
/// take text.
pub fn read_mountinfo() -> Option<String> {
    read_lossy("/proc/self/mountinfo")
}

/// A file of the kernel's as text, its bytes that are not UTF-8 made
/// U+FFFD, since a name the kernel writes into it (a command name, a mount
/// point) may hold any bytes, and the fields Guard reads are ASCII or are
/// compared whole, so one name so made spoils only itself.
pub fn read_lossy(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// One field of `/proc/PID/status`, its value trimmed: `Uid`, `NoNewPrivs`,
/// `Seccomp`, `Umask` (`proc_pid_status(5)`).
pub fn status_field<'a>(status: &'a [u8], name: &str) -> Option<&'a str> {
    let line = status.split(|b| *b == b'\n').find_map(|l| l.strip_prefix(name.as_bytes())?.strip_prefix(b":"))?;
    std::str::from_utf8(line).ok().map(str::trim)
}

/// A thread's state and its turns on a processor, from its `status`: how often
/// it gave its processor up to sleep, and how often it was put off it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turns {
    pub state: char,
    pub slept: u64,
    pub preempted: u64,
}

pub fn turns(status: &[u8]) -> Option<Turns> {
    let n = |name| status_field(status, name)?.parse().ok();
    Some(Turns { state: status_field(status, "State")?.chars().next()?, slept: n("voluntary_ctxt_switches")?, preempted: n("nonvoluntary_ctxt_switches")? })
}

/// The turns of the thread `tid` of the process `pid`; none once it is gone.
pub fn turns_of(pid: u32, tid: u32) -> Option<Turns> {
    turns(&std::fs::read(format!("/proc/{pid}/task/{tid}/status")).ok()?)
}

/// SIGUSR1's number on x86, Arm and most architectures (`signal(7)`).
const SIGUSR1: u32 = 10;

/// Whether the process catches SIGUSR1, from `SigCgt` in
/// `/proc/PID/status`, the mask of signals it catches, in hexadecimal
/// (`proc_pid_status(5)`), the bit for a signal being its number less one.
/// Node.js catches it to open its inspector, unless started with
/// `--disable-sigusr1`. None if it cannot be read.
pub fn sigusr1_caught(status: &[u8]) -> Option<bool> {
    let mask = u64::from_str_radix(status_field(status, "SigCgt")?.trim(), 16).ok()?;
    Some(mask & (1 << (SIGUSR1 - 1)) != 0)
}

/// Whether the process ignores SIGHUP, from `SigIgn` in `/proc/PID/status`,
/// whose first bit it is; an exec keeps what is ignored (`signal(7)`).
pub fn sighup_ignored(status: &[u8]) -> bool {
    status_field(status, "SigIgn").and_then(|m| u64::from_str_radix(m.trim(), 16).ok()).is_some_and(|mask| mask & 1 != 0)
}

/// The real user in `/proc/PID/status`, the first number of `Uid`.
pub fn parse_status_uid(status: &[u8]) -> Option<u32> {
    status_field(status, "Uid")?.split_ascii_whitespace().next()?.parse().ok()
}

/// The real and effective users in `/proc/PID/status`, the first two
/// numbers of `Uid`.
pub fn parse_status_users(status: &[u8]) -> Option<(u32, u32)> {
    let mut it = status_field(status, "Uid")?.split_ascii_whitespace();
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// `/proc/PID/loginuid` when it was never set (`AUDIT_UID_UNSET`).
pub const LOGINUID_UNSET: u32 = u32::MAX;

/// A process's real and effective users, and its login user ID where it
/// can be read ([`Reader::users`]).
pub type RunsAs = ((u32, u32), Option<u32>);

/// Who a process runs as, for the remote kind (`lineage::Account`), from
/// its real and effective users and its login user ID, as `pam_loginuid`
/// sets it in sshd's session on Ubuntu: a login's account where the real
/// and the effective are both
/// that account, never one alone, since sshd's monitor changes its
/// effective user to the account's, and back, while it stays root, and where
/// its login user ID is that account too, which `pam_loginuid` set in the
/// monitor before its fork for the login. Any other account is a helper's:
/// sshd's own, `privsep`, which its pre-authentication child takes, or one a
/// helper runs as before any login, as an `AuthorizedKeysCommand`, its login
/// user ID unset. Root both: in a login as root where its login user ID is
/// root's, else in no login. None where the two differ, or the login user ID is
/// not read. The account an exec runs as is read when its event is applied,
/// after the exec, so a process ended by then reads as None, which lineage
/// takes as a root, and a number given to another process since is read as that
/// one: both are rare, and the first fails closed.
pub fn account_of(users: (u32, u32), loginuid: Option<u32>, privsep: Option<u32>) -> Option<lineage::Account> {
    use lineage::Account;
    match users {
        (r, e) if r != e => None,
        (0, _) => match loginuid? {
            0 => Some(Account::RootLogin),
            _ => Some(Account::Root),
        },
        (r, _) if Some(r) == privsep => Some(Account::Helper),
        (r, _) => match loginuid? {
            l if l == r => Some(Account::User(r)),
            _ => Some(Account::Helper),
        },
    }
}

/// The process's pid in each PID namespace it is in, from `NSpid` in
/// `/proc/PID/status`: the namespace of `/proc`'s mount first, its own last.
/// The command name in `status` is escaped, but it is read as bytes all the
/// same.
pub fn parse_nspid(status: &[u8]) -> Option<Vec<u32>> {
    let line = status.split(|b| *b == b'\n').find_map(|l| l.strip_prefix(b"NSpid:"))?;
    let pids: Option<Vec<u32>> = std::str::from_utf8(line).ok()?.split_ascii_whitespace().map(|p| p.parse().ok()).collect();
    pids.filter(|p| !p.is_empty())
}

/// The most PID namespaces the kernel nests (`pid_namespaces(7)`), and one.
const MAX_NS_DEPTH: usize = 33;

/// The environment's two things lineage reads: `npm_lifecycle_event`'s
/// value, and which package marker variables are set.
pub fn parse_environ(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let mut lifecycle = None;
    let mut markers = Vec::new();
    for entry in bytes.split(|b| *b == 0) {
        let Some(eq) = entry.iter().position(|b| *b == b'=') else {
            continue;
        };
        let (name, value) = (&entry[..eq], &entry[eq + 1..]);
        if name == b"npm_lifecycle_event" {
            lifecycle = Some(String::from_utf8_lossy(value).into_owned());
        } else if let Some(m) = MARKER_VARIABLES.iter().find(|m| m.as_bytes() == name) {
            markers.push(*m);
        }
    }
    // In lineage's order, whatever the environment's.
    let set: Vec<&str> = MARKER_VARIABLES.iter().copied().filter(|m| markers.contains(m)).collect();
    (lifecycle, (!set.is_empty()).then(|| set.join(MARKER_SEPARATOR)))
}

/// An environment's entries that name a package, each no longer than any
/// that is kept whole.
pub fn package_env(environ: &[u8]) -> Vec<Vec<u8>> {
    let names_one = |e: &&[u8]| lineage::PACKAGE_VARIABLES.iter().any(|n| e.strip_prefix(n.as_bytes()).is_some_and(|rest| rest.first() == Some(&b'=')));
    environ.split(|b| *b == 0).filter(names_one).take(lineage::PACKAGE_VARIABLES.len()).map(|e| e[..e.len().min(256)].to_vec()).collect()
}

/// The first of a process's arguments, of which no more than this is read: the
/// process may hold a great many, and a kernel thread's name is short.
fn first_word(cmdline: impl std::io::Read) -> Option<String> {
    use std::io::Read;
    let mut out = Vec::new();
    cmdline.take(128).read_to_end(&mut out).ok()?;
    let word = out.split(|b| *b == 0).next().filter(|w| w.len() < 128)?;
    Some(String::from_utf8_lossy(word).into_owned())
}

/// A process's arguments from `/proc/PID/cmdline`, argv[0] first.
pub fn parse_cmdline(bytes: &[u8]) -> Vec<String> {
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// Whether `args`, as [`parse_cmdline`] gives them, are all there were: what
/// is read of them is at most [`MAX_READ`].
pub fn arguments_whole(args: &[String]) -> bool {
    args.iter().map(|a| a.len() + 1).sum::<usize>() < MAX_READ
}

/// The script an interpreter runs and its real path, from its executable,
/// arguments and working folder, as lineage reads them on macOS.
pub fn script_of(path: &str, args: &[String], cwd: Option<&str>) -> (Option<String>, Option<String>) {
    if !lineage::is_interpreter(path) {
        return (None, None);
    }
    let Some(script) = lineage::script_argument(path, args).and_then(|a| lineage::script_path(a, cwd)) else {
        return (None, None);
    };
    let real = lineage::real_path(&script);
    (Some(script), real)
}

/// The program interpreter a 64-bit little-endian ELF file names, its
/// `PT_INTERP` (`elf(5)`): Some(None) for a program with none, linked
/// statically, and None for bytes that are not such a file or are cut short.
pub fn elf_interpreter(bytes: &[u8]) -> Option<Option<String>> {
    /// `PT_INTERP`, from `elf(5)`.
    const PT_INTERP: u32 = 3;
    let u16_at = |at: usize| Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    let u64_at = |at: usize| Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
    // The magic number, 64-bit, little-endian.
    if bytes.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let phoff = usize::try_from(u64_at(32)?).ok()?;
    let (phentsize, phnum) = (usize::from(u16_at(54)?), usize::from(u16_at(56)?));
    if phentsize < 56 {
        return None;
    }
    for n in 0..phnum {
        let ph = phoff.checked_add(n.checked_mul(phentsize)?)?;
        // The whole header must be there, whatever its type.
        bytes.get(ph..ph.checked_add(56)?)?;
        if u32_at(ph)? != PT_INTERP {
            continue;
        }
        let at = usize::try_from(u64_at(ph + 8)?).ok()?;
        let len = usize::try_from(u64_at(ph + 32)?).ok()?;
        let name = bytes.get(at..at.checked_add(len)?)?;
        let name = name.strip_suffix(&[0]).unwrap_or(name);
        return Some(Some(std::str::from_utf8(name).ok()?.to_owned()));
    }
    Some(None)
}

/// The most of a dynamic section read.
const MAX_DYNAMIC: usize = 64 * 1024;

/// Whether a 64-bit little-endian ELF file's dynamic section names a run
/// path, `DT_RPATH` or `DT_RUNPATH` (`elf(5)`), where the loader looks for
/// libraries before its cache (`ld.so(8)`): Some(false) for none, or for no
/// dynamic section, and None when that cannot be told. `head` is the file's
/// start, with its program headers; `read_at` reads what lies past it.
pub fn elf_run_path(head: &[u8], read_at: impl Fn(u64, usize) -> Option<Vec<u8>>) -> Option<bool> {
    /// From `elf(5)`.
    const PT_DYNAMIC: u32 = 2;
    const DT_NULL: u64 = 0;
    const DT_RPATH: u64 = 15;
    const DT_RUNPATH: u64 = 29;
    let u16_at = |at: usize| Some(u16::from_le_bytes(head.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(head.get(at..at + 4)?.try_into().ok()?));
    let u64_at = |at: usize| Some(u64::from_le_bytes(head.get(at..at + 8)?.try_into().ok()?));
    if head.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let phoff = usize::try_from(u64_at(32)?).ok()?;
    let (phentsize, phnum) = (usize::from(u16_at(54)?), usize::from(u16_at(56)?));
    if phentsize < 56 {
        return None;
    }
    for n in 0..phnum {
        let ph = phoff.checked_add(n.checked_mul(phentsize)?)?;
        head.get(ph..ph.checked_add(56)?)?;
        if u32_at(ph)? != PT_DYNAMIC {
            continue;
        }
        let at = u64_at(ph + 8)?;
        let len = usize::try_from(u64_at(ph + 32)?).ok()?.min(MAX_DYNAMIC);
        let start = usize::try_from(at).ok()?;
        let section = match head.get(start..start.checked_add(len)?) {
            Some(s) => s.to_vec(),
            None => read_at(at, len)?,
        };
        for entry in section.as_chunks::<16>().0 {
            match u64::from_le_bytes(entry[..8].try_into().ok()?) {
                DT_NULL => return Some(false),
                DT_RPATH | DT_RUNPATH => return Some(true),
                _ => {}
            }
        }
        // Cut short, or past what is read: not known.
        return None;
    }
    Some(false)
}

/// What decides whether a program's own code can run before it opens a file
/// on a marked file system: whether it starts in a program interpreter that
/// is root's alone down its path, the system's loader, which opens its cache
/// or a library before any of the program's code runs; whether its
/// environment sets a loader variable, which can have the loader find every
/// library elsewhere; whether the program names a run path of its own,
/// searched before the cache, perhaps on a file system that is not marked; and
/// whether the program's file is root's alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Start {
    pub system_loader: bool,
    pub loader_variables: bool,
    pub run_path: bool,
    pub roots_alone: bool,
}

/// Node.js's options that open its inspector or load other code into the
/// process, by name, beside every `--inspect` and `--debug` option (from
/// `node --help`, as lineage's list of its options is): `-r`, `--require`,
/// `--import`, the loaders, a configuration file, an environment file, and
/// code given on the command line.
const NODE_CODE_OPTIONS: [&str; 14] = [
    "-r",
    "--require",
    "--import",
    "--loader",
    "--experimental-loader",
    "--experimental-config-file",
    "--experimental-default-config-file",
    "--env-file",
    "--env-file-if-exists",
    "-e",
    "--eval",
    "-p",
    "--print",
    "--interactive",
];

fn opens_or_loads(option: &str) -> bool {
    let name = option.split('=').next().unwrap_or(option);
    name.starts_with("--inspect") || name.starts_with("--debug") || NODE_CODE_OPTIONS.contains(&name) || name == "-i"
}

/// For a Node.js process, by its executable `path`, the first of its own
/// options in `args`, those before its script, that opens its inspector or
/// loads other code into it, else the first such in `node_options`, its
/// `NODE_OPTIONS`, named so; None for any other program, and for a node
/// with none. With no script found, every argument is Node.js's.
pub fn node_option(path: &str, args: &[String], node_options: Option<&str>) -> Option<String> {
    if path.rsplit('/').next() != Some("node") {
        return None;
    }
    let script = lineage::script_argument(path, args);
    let end = script.and_then(|s| args.iter().position(|a| std::ptr::eq(a.as_str(), s))).unwrap_or(args.len());
    if let Some(o) = args.iter().take(end).skip(1).find(|a| opens_or_loads(a)) {
        return Some(o.clone());
    }
    node_options.and_then(|n| n.split_whitespace().find(|o| opens_or_loads(o))).map(|o| format!("NODE_OPTIONS {o}"))
}

/// The value of the variable `name` in an environment's bytes.
pub fn env_value(environ: &[u8], name: &str) -> Option<String> {
    environ
        .split(|b| *b == 0)
        .find_map(|e| e.strip_prefix(name.as_bytes())?.strip_prefix(b"=").map(|v| String::from_utf8_lossy(v).into_owned()))
}

fn read_capped(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    std::fs::File::open(path).ok()?.take(MAX_READ as u64).read_to_end(&mut out).ok()?;
    Some(out)
}

/// What `/proc` holds for every process: read from `/proc` on Linux, and
/// stood in for in tests.
pub trait Reader {
    /// Every process's pid now.
    fn pids(&self) -> Vec<u32>;
    /// Its parent's pid, if it is still there.
    fn ppid(&self, pid: u32) -> Option<u32>;
    /// Its image, if it is still there.
    fn image(&self, pid: u32) -> Option<Image>;
    /// The program it runs now, its image's path alone, if it can be read.
    fn exe(&self, pid: u32) -> Option<String> {
        self.image(pid).map(|i| i.path).filter(|p| !p.is_empty())
    }
    /// Its parent and start, if it is running and has not ended.
    fn alive(&self, pid: u32) -> Option<Alive>;
    /// The PID namespaces it is in, by inode: its own first, then each
    /// parent, up to and with the reader's own. None if it cannot be read.
    /// A process's own PID namespace never changes, so neither does this.
    fn pid_namespaces(&self, pid: u32) -> Option<Vec<u64>>;
    /// Whether it is the first process of its own PID namespace, pid 1
    /// there.
    fn first_in_namespace(&self, pid: u32) -> Option<bool>;
    /// Its `/proc/PID/cgroup`: the cgroup it is in, in each hierarchy.
    fn cgroup(&self, pid: u32) -> Option<Vec<u8>>;
    /// The cgroup file of its thread `tid`, `/proc/PID/task/TID/cgroup`:
    /// for the thread whose open waits for an answer, which cannot be
    /// ending meanwhile, so the file says where the process is even while
    /// its first thread ends.
    fn thread_cgroup(&self, pid: u32, tid: u32) -> Option<Vec<u8>>;
    /// How its program starts ([`Start`]), as it runs now.
    fn start(&self, pid: u32) -> Option<Start>;
    /// Its cgroup in Guard's hierarchy as the hierarchy itself lists its
    /// threads, `/` for none, when `/proc/PID/cgroup` cannot say: None if
    /// that cannot be read either.
    fn find_member(&self, _pid: u32) -> Option<String> {
        None
    }
    /// Whether its first thread has ended while another of its threads
    /// runs on, so that thread's exit is not the process's end.
    fn runs_on(&self, _pid: u32) -> bool {
        false
    }
    /// Its real and effective users and its login user ID, for the remote
    /// kind ([`account_of`]); None where they cannot be read.
    fn users(&self, _pid: u32) -> Option<RunsAs> {
        None
    }
    /// Its program's file, by the device and inode the kernel keeps for it
    /// (`outside::ident`), for the exposed kind's own code; None where it
    /// cannot be read.
    fn exe_ident(&self, _pid: u32) -> Option<lineage::FileId> {
        None
    }
    /// The file at `path`, every link followed, by the same numbers, for the
    /// files the exposed kind never marks: PID 1's and sshd's.
    fn path_ident(&self, _path: &str) -> Option<lineage::FileId> {
        None
    }
    /// The file at `path` by the same numbers, where a content handler's
    /// image may be that file now: its own real path, a program and no
    /// script, root's alone down every folder and a package's
    /// (`content::verify`); None otherwise.
    fn packaged_ident(&self, _path: &str) -> Option<lineage::FileId> {
        None
    }
    /// The pipe its descriptor `fd` is an end of, by inode; None for any other
    /// file.
    fn pipe(&self, _pid: u32, _fd: u32) -> Option<u64> {
        None
    }
    /// The type and mode of the file at `path`, no link followed on the way to
    /// it; None where it cannot be read so.
    fn mode(&self, _path: &str) -> Option<u32> {
        None
    }
    /// Whether it ignores SIGHUP, as `nohup` leaves the program it runs.
    fn ignores_hangup(&self, _pid: u32) -> bool {
        false
    }
    /// What it is by `image`, the program it starts
    /// ([`crate::traces::standing`]).
    fn standing(&self, _pid: u32, _image: &Image) -> crate::traces::Standing {
        crate::traces::Standing::Other
    }
    /// The name it goes by now, its first argument, which it can write over.
    fn shown_as(&self, pid: u32) -> Option<String> {
        self.image(pid)?.args.into_iter().next()
    }
    /// The first of its arguments, enough to hold the script it was given.
    fn first_args(&self, pid: u32) -> Vec<String> {
        self.image(pid).map(|i| i.args).unwrap_or_default()
    }
}

/// The inode in what the kernel's link for a pipe says, `pipe:[N]`.
pub fn parse_pipe(link: &str) -> Option<u64> {
    link.strip_prefix("pipe:[")?.strip_suffix(']')?.parse().ok()
}

/// Whether a path, every link resolved, and every folder above it are
/// root's and writable by no one else.
pub(crate) fn roots_alone_down(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(real) = std::fs::canonicalize(path) else {
        return false;
    };
    let mut at = Some(real.as_path());
    while let Some(p) = at {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 => {}
            _ => return false,
        }
        at = p.parent();
    }
    true
}

/// This process's own PID namespace, by inode, read once.
#[cfg(target_os = "linux")]
fn own_pid_namespace() -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    static OWN: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *OWN.get_or_init(|| std::fs::metadata("/proc/self/ns/pid").ok().map(|m| m.ino()))
}

/// The real `/proc`.
pub struct Proc;

impl Reader for Proc {
    fn standing(&self, pid: u32, image: &Image) -> crate::traces::Standing {
        crate::traces::standing(pid, image)
    }

    fn pids(&self) -> Vec<u32> {
        let Ok(dir) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect()
    }

    fn ppid(&self, pid: u32) -> Option<u32> {
        parse_stat_ppid(&std::fs::read(format!("/proc/{pid}/stat")).ok()?)
    }

    /// A process whose first thread has ended while others run on is
    /// alive, by that thread's parent and start.
    fn alive(&self, pid: u32) -> Option<Alive> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        parse_stat_alive(&stat).or_else(|| self.runs_on(pid).then(|| parse_stat_any(&stat)).flatten())
    }

    fn runs_on(&self, pid: u32) -> bool {
        runs_on_at(Path::new("/proc"), pid, RUNS_ON_MOST)
    }

    /// From the process's own namespace up, each parent asked of the kernel
    /// with `NS_GET_PARENT` (`ioctl_ns(2)`), to this process's own.
    #[cfg(target_os = "linux")]
    fn pid_namespaces(&self, pid: u32) -> Option<Vec<u64>> {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::fs::MetadataExt;
        /// `_IO(0xb7, 0x2)`, from the kernel's `linux/nsfs.h`.
        const NS_GET_PARENT: libc::Ioctl = 0xb702;
        let own = own_pid_namespace()?;
        let mut ns = std::fs::File::open(format!("/proc/{pid}/ns/pid")).ok()?;
        let mut chain = Vec::new();
        for _ in 0..MAX_NS_DEPTH {
            let ino = ns.metadata().ok()?.ino();
            chain.push(ino);
            if ino == own {
                break;
            }
            // SAFETY: asks for the parent of the namespace `ns` names; gives
            // a new descriptor, which is then owned here, or -1.
            let parent = unsafe { libc::ioctl(ns.as_raw_fd(), NS_GET_PARENT) };
            if parent < 0 {
                break;
            }
            // SAFETY: a descriptor the call just made, owned by nothing else.
            ns = unsafe { std::fs::File::from_raw_fd(parent) };
        }
        Some(chain)
    }

    #[cfg(not(target_os = "linux"))]
    fn pid_namespaces(&self, _: u32) -> Option<Vec<u64>> {
        None
    }

    fn first_in_namespace(&self, pid: u32) -> Option<bool> {
        Some(parse_nspid(&std::fs::read(format!("/proc/{pid}/status")).ok()?)?.last() == Some(&1))
    }

    /// The first thread's file, or, once that thread has ended while others
    /// run, a running thread's, since every thread of a process is in its
    /// cgroups and only root may move one alone.
    fn cgroup(&self, pid: u32) -> Option<Vec<u8>> {
        let base = format!("/proc/{pid}");
        if std::fs::read(format!("{base}/stat")).ok().is_some_and(|s| first_thread_ended(&s)) {
            for tid in task_ids(pid).into_iter().filter(|t| *t != pid) {
                if let Some(b) = during(Call::CgroupRead, || read_capped(Path::new(&format!("{base}/task/{tid}/cgroup")))) {
                    return Some(b);
                }
            }
        }
        during(Call::CgroupRead, || read_capped(Path::new(&format!("{base}/cgroup"))))
    }

    fn thread_cgroup(&self, pid: u32, tid: u32) -> Option<Vec<u8>> {
        during(Call::CgroupRead, || read_capped(Path::new(&format!("/proc/{pid}/task/{tid}/cgroup"))))
    }

    fn find_member(&self, pid: u32) -> Option<String> {
        crate::membership::find_member(&task_ids(pid))
    }

    fn users(&self, pid: u32) -> Option<RunsAs> {
        let base = image_base(pid);
        let users = parse_status_users(&std::fs::read(format!("{base}/status")).ok()?)?;
        let loginuid = std::fs::read_to_string(format!("/proc/{pid}/loginuid")).ok().and_then(|l| l.trim().parse().ok());
        Some((users, loginuid))
    }

    fn exe(&self, pid: u32) -> Option<String> {
        std::fs::read_link(format!("{}/exe", image_base(pid))).ok()?.into_os_string().into_string().ok()
    }

    /// Through `/proc/PID/exe`, opened with `O_PATH`, which asks nothing of
    /// the program's own file system, and the kernel's own numbers for it:
    /// its superblock's device as the mount table gives it, and its inode
    /// (`outside::ident`), as Guard's BPF programs read them.
    #[cfg(target_os = "linux")]
    fn exe_ident(&self, pid: u32) -> Option<lineage::FileId> {
        let found = crate::outside::ident::exe_of(&format!("{}/exe", image_base(pid)))?;
        Some((u64::from(found.dev), found.ino))
    }

    #[cfg(target_os = "linux")]
    fn path_ident(&self, path: &str) -> Option<lineage::FileId> {
        let found = crate::outside::ident::exe_of(path)?;
        Some((u64::from(found.dev), found.ino))
    }

    fn packaged_ident(&self, path: &str) -> Option<lineage::FileId> {
        let paths = [path.to_owned()];
        crate::content::verify(path, &crate::content::Real::for_paths(&paths)).ok().map(|(file, _)| file)
    }

    /// Its program read through `/proc/PID/exe`, the very file it runs, and
    /// its environment as its program was started with it.
    fn start(&self, pid: u32) -> Option<Start> {
        use std::io::Read;
        use std::os::unix::fs::{FileExt, OpenOptionsExt};
        let base = image_base(pid);
        let exe = std::fs::read_link(format!("{base}/exe")).ok()?;
        // Not waiting for the holder of a lease on it.
        let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(format!("{base}/exe")).ok()?;
        let mut head = Vec::new();
        (&file).take(MAX_READ as u64).read_to_end(&mut head).ok()?;
        let system_loader = elf_interpreter(&head)?.is_some_and(|i| roots_alone_down(Path::new(&i)));
        // A run path that cannot be read counts as one.
        let run_path = elf_run_path(&head, |at, len| {
            let mut b = vec![0; len];
            let n = file.read_at(&mut b, at).ok()?;
            b.truncate(n);
            Some(b)
        })
        .unwrap_or(true);
        let env = read_capped(Path::new(&format!("{base}/environ")))?;
        let loader_variables = crate::binding::loader_places(&env).is_none_or(|p| !p.is_empty());
        Some(Start { system_loader, loader_variables, run_path, roots_alone: roots_alone_down(&exe) })
    }

    fn pipe(&self, pid: u32, fd: u32) -> Option<u64> {
        parse_pipe(std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok()?.to_str()?)
    }

    #[cfg(target_os = "linux")]
    fn mode(&self, path: &str) -> Option<u32> {
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::MetadataExt;
        let path = std::ffi::CString::new(path).ok()?;
        // SAFETY: a zeroed open_how is valid; its fields are set below.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
        // SAFETY: a NUL-terminated path and an open_how of the size given.
        let fd = unsafe { libc::syscall(libc::SYS_openat2, libc::AT_FDCWD, path.as_ptr(), &how, size_of::<libc::open_how>()) };
        // SAFETY: a descriptor just made, owned from here.
        let file = (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd as i32) })?;
        file.metadata().ok().map(|m| m.mode())
    }

    fn ignores_hangup(&self, pid: u32) -> bool {
        read_capped(Path::new(&format!("/proc/{pid}/status"))).is_some_and(|s| sighup_ignored(&s))
    }

    fn shown_as(&self, pid: u32) -> Option<String> {
        during(Call::Arguments, || first_word(std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?))
    }

    fn first_args(&self, pid: u32) -> Vec<String> {
        use std::io::Read;
        let mut out = Vec::new();
        let read = during(Call::Arguments, || std::fs::File::open(format!("/proc/{pid}/cmdline")).and_then(|f| f.take(8 * 1024).read_to_end(&mut out)));
        read.map(|_| parse_cmdline(&out)).unwrap_or_default()
    }

    fn image(&self, pid: u32) -> Option<Image> {
        let ppid = self.ppid(pid)?;
        let base = image_base(pid);
        // A kernel thread has no executable; nor can a process that ended
        // be read, which leaves it unmatched; one whose first thread alone
        // has ended is read through another.
        let path = std::fs::read_link(format!("{base}/exe"))
            .ok()
            .and_then(|p| p.into_os_string().into_string().ok())
            .unwrap_or_default();
        let environ = read_capped(Path::new(&format!("{base}/environ")));
        let (npm_lifecycle_event, build_env) = environ.as_deref().map(parse_environ).unwrap_or_default();
        let package_env = environ.as_deref().map(package_env).unwrap_or_default();
        let args = read_capped(Path::new(&format!("{base}/cmdline"))).map(|c| parse_cmdline(&c)).unwrap_or_default();
        let cwd = std::fs::read_link(format!("{base}/cwd")).ok().and_then(|p| p.into_os_string().into_string().ok());
        let (script, real_script) = script_of(&path, &args, cwd.as_deref());
        let node_options = environ.as_deref().and_then(|e| env_value(e, "NODE_OPTIONS"));
        let node_option = node_option(&path, &args, node_options.as_deref());
        // The variables that load code set (`environment`), with no folder
        // read, so a session that names many costs nothing more; an
        // environment not read whole is said cut.
        let (loading, environ_cut) = environment(environ.as_deref());
        let history_off = environ.as_deref().is_some_and(policy::commands::history_off);
        Some(Image { ppid, path, npm_lifecycle_event, build_env, package_env, script, real_script, node_option, loading, environ_cut, args, history_off, cwd })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A thread's turns, from its `status` as Linux writes it.
    #[test]
    fn a_threads_turns_are_read_from_its_status() {
        let text = "Name:\tState: Z\nUmask:\t0022\nState:\tR (running)\nTgid:\t9\nvoluntary_ctxt_switches:\t212\nnonvoluntary_ctxt_switches:\t4\n";
        assert_eq!(turns(text.as_bytes()), Some(Turns { state: 'R', slept: 212, preempted: 4 }));
        assert_eq!(turns(b"State:\tS (sleeping)\nvoluntary_ctxt_switches:\t1\n"), None);
        assert_eq!(turns_of(u32::MAX, u32::MAX), None);
    }

    /// The folder a program was in is read, without which no relative path a
    /// fetch saves to is known. Only Linux can run what reads it.
    #[test]
    fn an_image_is_read_with_its_folder() {
        let source = include_str!("procfs.rs").split("mod tests").next().unwrap();
        assert!(source.contains("let cwd = std::fs::read_link(format!(\"{base}/cwd\"))"));
        assert!(source.contains("args, history_off, cwd })"));
    }

    #[test]
    fn a_pipe_and_an_ignored_hangup_are_read_as_the_kernel_writes_them() {
        assert_eq!(parse_pipe("pipe:[48213]"), Some(48213));
        for not in ["socket:[48213]", "pipe:[]", "pipe:[4", "/tmp/pipe:[4]", "pipe:[-1]", ""] {
            assert_eq!(parse_pipe(not), None, "{not}");
        }
        assert!(sighup_ignored(b"Name:\tx\nSigIgn:\t0000000000000001\nSigCgt:\t0000000000000000\n"));
        assert!(!sighup_ignored(b"SigIgn:\t0000000000001000\nSigCgt:\t0000000000000001\n"), "caught, and SIGPIPE ignored");
        assert!(!sighup_ignored(b"Name:\tx\n"));
    }

    /// Every `LD_` variable and each of [`LOADS_CODE`] loads code; a name that
    /// only begins alike, a value that names one, and an entry with no value do
    /// not.
    #[test]
    fn the_variables_that_load_code_are_every_loaders_and_the_toolkits() {
        for set in [&b"HOME=/h\0LD_PRELOAD=/x.so\0"[..], b"LD_AUDIT=a", b"LD_LIBRARY_PATH=/usr/lib", b"LD_ANYTHING=1", b"GTK_MODULES=x", b"ELECTRON_RUN_AS_NODE=1", b"GCONV_PATH=/t"] {
            assert!(loads_code(set), "{}", String::from_utf8_lossy(set));
        }
        for unset in [&b"HOME=/h\0PATH=/usr/bin"[..], b"LDAP_URI=ldap://x", b"XLD_PRELOAD=/x", b"NOTE=LD_PRELOAD=/x", b"LD_PRELOAD", b""] {
            assert!(!loads_code(unset), "{}", String::from_utf8_lossy(unset));
        }
        // The toolkits' other module files and paths, the graphics drivers',
        // OpenSSL's, Java's agents' and Lua's and Python's others.
        for name in [
            "GTK_IM_MODULE_FILE",
            "GST_PLUGIN_SYSTEM_PATH_1_0",
            "QML2_IMPORT_PATH",
            "__EGL_VENDOR_LIBRARY_FILENAMES",
            "__EGL_VENDOR_LIBRARY_DIRS",
            "VK_ICD_FILENAMES",
            "VK_DRIVER_FILES",
            "VK_LAYER_PATH",
            "VK_ADD_LAYER_PATH",
            "OPENSSL_CONF",
            "OPENSSL_MODULES",
            "JAVA_TOOL_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "PYTHONHOME",
            "PERLLIB",
            "LUA_CPATH",
        ] {
            assert!(loads_code(format!("{name}=/x").as_bytes()), "{name}");
        }
    }

    /// An environment's code-loading entries, each `NAME=VALUE`, sorted and
    /// once each, so an exec's can be told from its marked handler's own; and
    /// an environment cut at the read's limit, or not read, counts as cut,
    /// whatever its first part holds.
    #[test]
    fn an_environments_code_loading_entries_and_a_cut_read() {
        assert_eq!(environment(Some(&b"HOME=/h\0NODE_OPTIONS=--x\0LD_PRELOAD=/x.so\0NODE_OPTIONS=--x\0"[..])), (vec!["LD_PRELOAD=/x.so".to_owned(), "NODE_OPTIONS=--x".to_owned()], false));
        assert_eq!(environment(Some(&b"HOME=/h"[..])), (Vec::new(), false));
        assert_eq!(environment(None), (Vec::new(), true), "not read: cut");
        let mut padded = vec![b'A'; MAX_READ];
        padded[0..2].copy_from_slice(b"X=");
        assert!(environment(Some(&padded)).1, "a read that fills the limit: cut");
        assert!(!environment(Some(&padded[..MAX_READ - 1])).1, "one byte short: whole");
    }

    /// A process whose first thread has ended while others run on is a zombie
    /// by that thread's `stat`, which still gives the process's parent and
    /// start.
    #[test]
    fn a_process_whose_first_thread_ended_still_gives_its_parent_and_start() {
        let stat = b"4242 (node) Z 4000 4242 4000 0 -1 4227076 0 0 0 0 0 0 0 0 20 0 2 0 777123 0 0";
        assert!(first_thread_ended(stat));
        assert_eq!(parse_stat_alive(stat), None, "ended, by its state alone");
        assert_eq!(parse_stat_any(stat), Some(Alive { ppid: 4000, start: 777123 }));
    }

    /// A process whose first thread has ended, its own `stat` a zombie's, is
    /// still a running process while another thread runs: its start from its
    /// own `stat`, stopped as its live threads are; a process none of whose
    /// threads lives is ended.
    #[test]
    fn a_process_with_its_first_thread_ended_is_judged_by_its_live_threads() {
        let leader = b"4242 (node) Z 4000 4242 4000 0 -1 4227076 0 0 0 0 0 0 0 0 20 0 2 0 777123 0 0".to_vec();
        let status = |state: &str| Some(format!("Name:\tnode\nState:\t{state}\nTracerPid:\t0\n").into_bytes());
        let (zombie, running, stopped, dead) = (status("Z (zombie)"), status("S (sleeping)"), status("T (stopped)"), status("Z (zombie)"));
        let read = |threads: &[Option<Vec<u8>>]| held_from(&leader, threads).map(|h| (h.start, h.stopped));
        assert_eq!(read(&[zombie.clone(), running.clone()]), Some((777123, false)), "runs on in a thread");
        assert_eq!(read(&[zombie.clone(), stopped.clone()]), Some((777123, true)));
        assert_eq!(read(&[zombie.clone(), dead]), None, "no thread lives: ended");
        assert_eq!(read(&[]), None);
        let whole = b"4242 (node) T 4000 4242 4000 0 -1 4227076 0 0 0 0 0 0 0 0 20 0 2 0 777123 0 0".to_vec();
        assert_eq!(held_from(&whole, &[stopped]).map(|h| (h.start, h.stopped)), Some((777123, true)), "a leader that runs is read by its thread");
    }

    /// A tracer attached to any thread is seen, whatever state the first thread
    /// is in and whether it has ended; a thread in a tracer's stop, `t`, is
    /// traced; the process is stopped only where every live thread is.
    #[test]
    fn a_tracer_of_any_thread_is_seen_whatever_the_first_threads_state() {
        let status = |state: &str, tracer: u32| Some(format!("Name:\tnode\nState:\t{state}\nTgid:\t4242\nTracerPid:\t{tracer}\nUid:\t1000\n").into_bytes());
        let stopped_leader = b"4242 (node) T 4000 4242 4000 0 -1 4227076 0 0 0 0 0 0 0 0 20 0 2 0 777123 0 0".to_vec();
        let dead_leader = b"4242 (node) Z 4000 4242 4000 0 -1 4227076 0 0 0 0 0 0 0 0 20 0 2 0 777123 0 0".to_vec();
        let running_leader = b"4242 (node) S 4000 4242 4000 0 -1 4227076 0 0 0 0 0 0 0 0 20 0 2 0 777123 0 0".to_vec();
        // The trip's stop group-stops the first thread; a tracer on the
        // second lets it run on.
        assert_eq!(
            held_from(&stopped_leader, &[status("T (stopped)", 0), status("S (sleeping)", 4711)]),
            Some(HeldState { start: 777123, stopped: false, traced: true, unread: false }),
            "a tracer on the second thread"
        );
        assert_eq!(held_from(&stopped_leader, &[status("T (stopped)", 0), status("t (tracing stop)", 0)]).map(|h| h.traced), Some(true), "a thread in a tracer's stop");
        assert_eq!(
            held_from(&dead_leader, &[status("Z (zombie)", 0), status("R (running)", 4711)]),
            Some(HeldState { start: 777123, stopped: false, traced: true, unread: false }),
            "the first thread ended, a tracer on another"
        );
        assert_eq!(
            held_from(&stopped_leader, &[status("T (stopped)", 0), status("T (stopped)", 0)]),
            Some(HeldState { start: 777123, stopped: true, traced: false, unread: false }),
            "every thread stopped, none traced"
        );
        assert_eq!(held_from(&running_leader, &[status("S (sleeping)", 0), status("T (stopped)", 0)]).map(|h| h.stopped), Some(false), "stopped only where every live thread is");
        assert_eq!(held_from(&dead_leader, &[status("Z (zombie)", 0), status("X (dead)", 4711)]), None, "no thread lives: ended");
        assert_eq!(held_from(&running_leader, &[]).map(|h| (h.stopped, h.traced, h.unread)), Some((false, false, true)), "no thread read, its stat alive: held as unread, so ended");
        assert_eq!(held_from(&running_leader, &[None]).map(|h| (h.stopped, h.traced, h.unread)), Some((false, false, true)), "a thread that could not be read");
    }

    /// The kernel writes a thread's command name into its `status` with bytes
    /// above 0x7f as they are, so a process named so is still read: stopped
    /// where its thread is, traced where a thread so named has a tracer; and
    /// one whose threads cannot be read at all, while its `stat` says it lives,
    /// is held as traced, so it is ended, never passed over.
    #[test]
    fn a_process_named_outside_utf8_is_still_read_and_one_unread_is_ended() {
        let root = std::env::temp_dir().join(format!("guard-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let stat = |state: &str| format!("4242 (n\u{fffd}) {state} 4000 4242 4000 0 -1 4227076 0 0 0 0 0 0 0 0 20 0 2 0 777123 0 0").into_bytes();
        let status = |state: &str, tracer: u32| [&b"Name:\tn\xff\xfe\n"[..], format!("State:\t{state}\nTgid:\t4242\nTracerPid:\t{tracer}\n").as_bytes()].concat();
        let make = |pid: u32, own: Vec<u8>, threads: &[(u32, Vec<u8>)]| {
            let dir = root.join(pid.to_string());
            std::fs::create_dir_all(dir.join("task")).unwrap();
            std::fs::write(dir.join("stat"), own).unwrap();
            for (tid, s) in threads {
                std::fs::create_dir_all(dir.join("task").join(tid.to_string())).unwrap();
                std::fs::write(dir.join("task").join(tid.to_string()).join("status"), s).unwrap();
            }
        };
        // One thread, so named, stopped.
        make(4242, stat("T"), &[(4242, status("T (stopped)", 0))]);
        assert_eq!(held_at(&root, 4242, HELD_THREADS_MOST), Some(HeldState { start: 777123, stopped: true, traced: false, unread: false }), "read, and stopped");
        // A tracer on a second thread so named.
        make(4243, stat("T"), &[(4243, status("T (stopped)", 0)), (4244, status("S (sleeping)", 4711))]);
        assert_eq!(held_at(&root, 4243, HELD_THREADS_MOST).map(|h| (h.stopped, h.traced)), Some((false, true)), "its tracer seen");
        // Alive by its stat, no thread readable: held as traced, so ended.
        make(4245, stat("S"), &[]);
        assert_eq!(held_at(&root, 4245, HELD_THREADS_MOST).map(|h| (h.stopped, h.traced, h.unread)), Some((false, false, true)), "failing closed");
        // Ended: a zombie's stat and no thread.
        make(4246, stat("Z"), &[]);
        assert_eq!(held_at(&root, 4246, HELD_THREADS_MOST), None, "ended");
        // Past the threads a sweep reads, held as traced, so ended, its threads
        // unread.
        make(4247, stat("T"), &[(4247, status("T (stopped)", 0)), (4248, status("T (stopped)", 0))]);
        assert_eq!(held_at(&root, 4247, 2).map(|h| (h.stopped, h.traced)), Some((true, false)), "two threads within a bound of two");
        assert_eq!(held_at(&root, 4247, 1).map(|h| (h.stopped, h.traced, h.unread)), Some((false, false, true)), "past a bound of one");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A process whose first thread has ended, with 63 ended threads kept as
    /// zombies by a tracer ahead of a live one, is still listed by the hold, so
    /// it is stopped and ended with its session; one none of whose threads
    /// lives is not.
    #[test]
    fn a_live_thread_behind_63_zombie_threads_keeps_its_process_listed() {
        let root = std::env::temp_dir().join(format!("guard-hidden-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let stat = |tid: u32, state: &str| format!("{tid} (hide) {state} 4000 5000 4000 0 -1 4227076 0 0 0 0 0 0 0 0 20 0 2 0 777123 0 0").into_bytes();
        let status = |state: &str| format!("Name:\thide\nState:\t{state}\nTracerPid:\t0\n").into_bytes();
        let make = |pid: u32, live: Option<u32>| {
            let dir = root.join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("stat"), stat(pid, "Z")).unwrap();
            for tid in pid..pid + 64 {
                let t = dir.join("task").join(tid.to_string());
                std::fs::create_dir_all(&t).unwrap();
                std::fs::write(t.join("stat"), stat(tid, "Z")).unwrap();
                std::fs::write(t.join("status"), status("Z (zombie)")).unwrap();
            }
            if let Some(tid) = live {
                let t = dir.join("task").join(tid.to_string());
                std::fs::create_dir_all(&t).unwrap();
                std::fs::write(t.join("stat"), stat(tid, "S")).unwrap();
                std::fs::write(t.join("status"), status("S (sleeping)")).unwrap();
            }
        };
        make(5000, Some(5064));
        make(6000, None);
        assert_eq!(held_alive_at(&root, 5000), Some(777123), "a live 65th thread");
        assert_eq!(held_alive_at(&root, 6000), None, "no thread lives");
        // Lineage's own scan, cut at its bound before a live thread is found,
        // reads the process as running, never as ended; read whole and finding
        // none, as ended.
        assert!(runs_on_at(&root, 5000, 4096), "found within the bound");
        assert!(runs_on_at(&root, 5000, 10), "cut at a bound of ten: running, not ended");
        assert!(!runs_on_at(&root, 6000, 4096), "read whole, none lives");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A mount table with a mount point that is not UTF-8, which the kernel
    /// writes as it is, is still read, and every other mount in it with it, so
    /// the BPF layer still finds its file system and loads.
    #[test]
    fn a_mount_table_with_a_point_outside_utf8_is_read_whole() {
        let path = std::env::temp_dir().join(format!("guard-mountinfo-{}", std::process::id()));
        std::fs::write(
            &path,
            b"30 25 0:27 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:7 - bpf bpf rw,mode=700\n31 25 0:28 / /mnt/n\xff\xfe rw,relatime shared:8 - tmpfs tmpfs rw\n",
        )
        .unwrap();
        let read = read_lossy(&path);
        let _ = std::fs::remove_file(&path);
        let text = read.expect("read");
        assert!(crate::outside::load::bpffs_mounted(&text), "the BPF file system found");
        assert!(text.contains("/mnt/n"), "the other mount kept");
    }

    /// Every other read of a `status` as text reads a process named outside
    /// UTF-8 too, its fields intact, so the thread group of an opener so named
    /// is found and its open is judged on the worker, where the tripwire counts
    /// it, not on the late path.
    #[test]
    fn a_status_named_outside_utf8_is_read_as_text_with_its_fields() {
        let path = std::env::temp_dir().join(format!("guard-status-{}", std::process::id()));
        std::fs::write(&path, b"Name:\tn\xff\xfe\nState:\tS (sleeping)\nTgid:\t4242\nUid:\t1000\t1001\t1000\t1000\nNoNewPrivs:\t1\n").unwrap();
        let read = read_status(&path);
        let _ = std::fs::remove_file(&path);
        let text = read.expect("read");
        assert_eq!(crate::selfprotect::parse_tgid(&text), Some(4242));
        assert!(crate::selfprotect::no_new_privs(&text));
        assert_eq!(crate::binding::effective_uid(&text), Some(1001));
    }

    #[test]
    fn the_parent_is_read_after_the_command_name_whatever_it_holds() {
        assert_eq!(parse_stat_ppid(b"4242 (bash) S 4000 4242 4000 34816"), Some(4000));
        assert_eq!(parse_stat_ppid(b"77 (a) b (c)) R 12 77 77 0"), Some(12));
        assert_eq!(parse_stat_ppid(b"1 (systemd) S 0 1 1 0"), Some(0));
        assert_eq!(parse_stat_ppid(b"garbage"), None);
        assert_eq!(parse_stat_ppid(b"5 (x) S"), None);
    }

    /// The remote kind's reading of who a process runs as: an account only
    /// where the real and the effective users are both it, never the
    /// monitor's effective user alone nor its real user alone, nor
    /// sshd's own account; root in a login as root by its login user ID,
    /// else root in no login; nothing where the login user ID is not read.
    #[test]
    fn who_a_process_runs_as_is_an_account_only_where_both_users_are_it() {
        use lineage::Account;
        let status = b"Name:\tsshd\nUid:\t1003\t1003\t1003\t1003\nGid:\t1003\t1003\t1003\t1003\n";
        assert_eq!(parse_status_users(status), Some((1003, 1003)));
        assert_eq!(parse_status_users(b"Uid:\t0\t1003\t0\t1003\n"), Some((0, 1003)));
        assert_eq!(parse_status_users(b"Uid:\t0\n"), None);
        let sshd = Some(104);
        assert_eq!(account_of((1003, 1003), Some(1003), sshd), Some(Account::User(1003)), "the login's account, its login user ID");
        // An account whose login user ID is not its own is a helper's, an
        // AuthorizedKeysCommand's before any login among them, never a login's
        // root.
        assert_eq!(account_of((65534, 65534), Some(LOGINUID_UNSET), sshd), Some(Account::Helper), "a helper before any login");
        assert_eq!(account_of((1003, 1003), Some(LOGINUID_UNSET), sshd), Some(Account::Helper), "no login user ID set");
        assert_eq!(account_of((1003, 1003), Some(1004), sshd), Some(Account::Helper), "another account's login");
        assert_eq!(account_of((1003, 1003), None, sshd), None, "its login user ID not read");
        assert_eq!(account_of((0, 1003), Some(1003), sshd), None, "the monitor's effective user alone");
        assert_eq!(account_of((1003, 0), Some(1003), sshd), None, "its real user alone");
        assert_eq!(account_of((104, 104), Some(LOGINUID_UNSET), sshd), Some(Account::Helper), "sshd's own account");
        assert_eq!(account_of((104, 104), Some(104), sshd), Some(Account::Helper), "sshd's own account, whatever its login user ID");
        assert_eq!(account_of((0, 0), Some(0), sshd), Some(Account::RootLogin));
        assert_eq!(account_of((0, 0), Some(1003), sshd), Some(Account::Root), "PAM's work for another's login");
        assert_eq!(account_of((0, 0), Some(LOGINUID_UNSET), sshd), Some(Account::Root), "before any login");
        assert_eq!(account_of((0, 0), None, sshd), None);
    }

    /// The fields the account socket reads of its peer: the nice value from
    /// `stat`, whatever the name holds, and from `status` the real user,
    /// no_new_privs, seccomp's mode and the umask, each by its whole name.
    #[test]
    fn the_peers_fields_are_read_by_their_names() {
        let stat = b"4242 (a) (b) S 4000 4242 4000 34816 4242 4194560 100 0 0 0 1 2 0 0 25 5 1 0 777 0 0";
        assert_eq!(parse_stat_nice(stat), Some(5));
        assert_eq!(parse_stat_nice(b"5 (x) S 1"), None);
        let status = b"Name:\tbash\nUmask:\t0022\nUid:\t1001\t1001\t1001\t1001\nGid:\t118\t118\t118\t118\nNoNewPrivs:\t0\nSeccomp:\t2\nSeccomp_filters:\t1\n";
        assert_eq!(parse_status_uid(status), Some(1001));
        assert_eq!(status_field(status, "Umask"), Some("0022"));
        assert_eq!(status_field(status, "NoNewPrivs"), Some("0"));
        assert_eq!(status_field(status, "Seccomp"), Some("2"), "not Seccomp_filters");
        assert_eq!(status_field(status, "Missing"), None);
    }

    /// A process may set its own command name to any bytes, and the kernel
    /// writes it into `stat` as it is; the fields after it still read, so a
    /// name never decides whether a process can be read.
    #[test]
    fn nspid_gives_the_pid_in_each_namespace_outermost_first() {
        let status = b"Name:\tguard\\xffsession\nTgid:\t4242\nNSpid:\t4242\t1\nNSpgid:\t4242\t1\n";
        assert_eq!(parse_nspid(status), Some(vec![4242, 1]));
        assert_eq!(parse_nspid(b"NSpid:\t77\n"), Some(vec![77]));
        assert_eq!(parse_nspid(b"Name:\tx\n"), None);
        assert_eq!(parse_nspid(b"NSpid:\t\n"), None);
        assert_eq!(parse_nspid(b"NSpid:\t5\tx\n"), None);
    }

    #[test]
    fn a_command_name_that_is_not_utf8_does_not_hide_the_process() {
        let stat = b"4242 (a\xff) (x\n) S 4000 4242 4000 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1234 56 18446744073709551615";
        assert_eq!(parse_stat_ppid(stat), Some(4000));
        assert_eq!(parse_stat_alive(stat), Some(Alive { ppid: 4000, start: 987654 }));
        assert_eq!(parse_stat_ppid(b"5 (\xff\xfe) S 77 5"), Some(77));
    }

    /// A process whose first thread is a zombie or dead is seen so, whatever
    /// its name holds; a running or sleeping one is not.
    #[test]
    fn a_first_thread_that_has_ended_is_seen_from_stat() {
        let stat = "4242 (a) Z) S 4000 4242 4000 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1234 56 0";
        assert!(!first_thread_ended(stat.as_bytes()), "sleeping, a bracket in its name");
        assert!(first_thread_ended(stat.replace(") S ", ") Z ").as_bytes()));
        assert!(first_thread_ended(stat.replace(") S ", ") X ").as_bytes()));
        assert!(!first_thread_ended(stat.replace(") S ", ") R ").as_bytes()));
        assert!(!first_thread_ended(b"garbage"));
    }

    #[test]
    fn a_running_process_gives_its_parent_and_start_and_an_ended_one_nothing() {
        let stat = "4242 (guard session) S 4000 4242 4000 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1234 56 18446744073709551615";
        assert_eq!(parse_stat_alive(stat.as_bytes()), Some(Alive { ppid: 4000, start: 987654 }));
        assert_eq!(parse_stat_alive(stat.replace(") S ", ") Z ").as_bytes()), None);
        assert_eq!(parse_stat_alive(stat.replace(") S ", ") X ").as_bytes()), None);
        assert_eq!(parse_stat_alive(b"5 (x) S 1"), None);
        assert_eq!(parse_stat_alive(b"garbage"), None);
    }

    #[test]
    fn the_environment_gives_the_lifecycle_event_and_the_markers_in_lineages_order() {
        let env = b"HOME=/home/dev\0npm_lifecycle_event=postinstall\0UV_INTERNAL__BUILD_DIR=/tmp/b\0PIP_REQ_TRACKER=/tmp/t\0PATH=/usr/bin\0";
        let (event, markers) = parse_environ(env);
        assert_eq!(event.as_deref(), Some("postinstall"));
        let want: Vec<&str> =
            MARKER_VARIABLES.iter().copied().filter(|m| *m == "PIP_REQ_TRACKER" || *m == "UV_INTERNAL__BUILD_DIR").collect();
        assert_eq!(markers, Some(want.join(MARKER_SEPARATOR)));
        assert_eq!(parse_environ(b"HOME=/home/dev\0PATH=/usr/bin\0"), (None, None));
        let long = [b"A=1\0npm_package_name=left-pad\0npm_package_names=x\0CARGO_PKG_VERSION=".to_vec(), vec![b'9'; 5000]].concat();
        let kept = package_env(&long);
        assert_eq!((kept.len(), kept[0].as_slice(), kept[1].len()), (2, &b"npm_package_name=left-pad"[..], 256));
        // A name that only starts as a marker's, and an entry with no `=`.
        assert_eq!(parse_environ(b"PIP_REQ_TRACKERX=1\0junk\0"), (None, None));
        assert_eq!(parse_environ(b"DENO_INTERNAL_IS_LIFECYCLE_SCRIPT=1").1.as_deref(), Some("DENO_INTERNAL_IS_LIFECYCLE_SCRIPT"));
    }

    /// A 64-bit little-endian ELF header with one program header, `PT_INTERP`
    /// naming `interp` if given, else a `PT_LOAD`.
    fn elf(interp: Option<&str>) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 56];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64;
        match interp {
            Some(i) => {
                b[ph..ph + 4].copy_from_slice(&3u32.to_le_bytes());
                let at = b.len() as u64;
                b[ph + 8..ph + 16].copy_from_slice(&at.to_le_bytes());
                b[ph + 32..ph + 40].copy_from_slice(&((i.len() + 1) as u64).to_le_bytes());
                b.extend_from_slice(i.as_bytes());
                b.push(0);
            }
            None => b[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()),
        }
        b
    }

    /// A dynamically linked program names its interpreter; one linked
    /// statically names none; anything else, a script's text, a 32-bit or
    /// big-endian file, or one cut short, is read as neither.
    #[test]
    fn an_elf_files_interpreter_is_read_from_its_program_headers() {
        let ld = "/lib/ld-linux-aarch64.so.1";
        assert_eq!(elf_interpreter(&elf(Some(ld))), Some(Some(ld.to_owned())));
        assert_eq!(elf_interpreter(&elf(None)), Some(None));
        assert_eq!(elf_interpreter(b"#!/bin/sh\necho\n"), None);
        let mut thirty_two = elf(Some(ld));
        thirty_two[4] = 1;
        assert_eq!(elf_interpreter(&thirty_two), None);
        let mut big = elf(Some(ld));
        big[5] = 2;
        assert_eq!(elf_interpreter(&big), None);
        let whole = elf(Some(ld));
        assert_eq!(elf_interpreter(&whole[..whole.len() - 5]), None, "the name cut short");
        assert_eq!(elf_interpreter(&whole[..100]), None, "the program headers cut short");
    }

    /// The same header with a `PT_DYNAMIC` program header instead, whose
    /// section, placed at `at`, holds `tags`, each with a value of 0.
    fn elf_dynamic(tags: &[u64], at: usize) -> Vec<u8> {
        let mut b = elf(None);
        let ph = 64;
        b[ph..ph + 4].copy_from_slice(&2u32.to_le_bytes());
        b[ph + 8..ph + 16].copy_from_slice(&(at as u64).to_le_bytes());
        b[ph + 32..ph + 40].copy_from_slice(&((tags.len() * 16) as u64).to_le_bytes());
        b.resize(at, 0);
        for t in tags {
            b.extend_from_slice(&t.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes());
        }
        b
    }

    /// A program whose dynamic section names a run path, `DT_RPATH` or
    /// `DT_RUNPATH`, has its loader look there before its
    /// cache; one with none, or with no dynamic section, does not; a section
    /// past the first bytes read is read where it lies; and one that cannot
    /// be read is neither.
    #[test]
    fn a_run_path_is_read_from_the_dynamic_section() {
        let whole = |b: &[u8]| {
            let b = b.to_vec();
            move |at: u64, len: usize| b.get(at as usize..).map(|r| r[..len.min(r.len())].to_vec())
        };
        let none = elf_dynamic(&[1, 5, 0], 200);
        assert_eq!(elf_run_path(&none, whole(&none)), Some(false));
        for tag in [15, 29] {
            let with = elf_dynamic(&[1, tag, 0], 200);
            assert_eq!(elf_run_path(&with, whole(&with)), Some(true), "{tag}");
            assert_eq!(elf_run_path(&with[..150], whole(&with)), Some(true), "read where it lies: {tag}");
            assert_eq!(elf_run_path(&with[..150], |_, _| None), None, "cannot be read: {tag}");
        }
        assert_eq!(elf_run_path(&elf(Some("/lib/ld-linux-aarch64.so.1")), |_, _| None), Some(false), "no dynamic section");
        let unended = elf_dynamic(&[1, 5], 200);
        assert_eq!(elf_run_path(&unended, whole(&unended)), None, "no end to the section");
        assert_eq!(elf_run_path(b"#!/bin/sh\n", |_, _| None), None);
    }

    #[test]
    fn arguments_split_on_nul_and_an_interpreters_script_is_found() {
        assert_eq!(parse_cmdline(b"node\0/opt/g/bundle/gemini.js\0--yolo\0"), vec!["node", "/opt/g/bundle/gemini.js", "--yolo"]);
        assert_eq!(parse_cmdline(b""), Vec::<String>::new());
        assert_eq!(first_word(&b"[kworker/0:1]\0-x\0"[..]).as_deref(), Some("[kworker/0:1]"));
        assert_eq!((first_word(&[b'a'; 1 << 20][..]), first_word(&b""[..]).as_deref()), (None, Some("")));
        let args = parse_cmdline(b"node\0bundle/gemini.js\0");
        let (script, _) = script_of("/usr/bin/node", &args, Some("/home/dev/g"));
        assert_eq!(script.as_deref(), Some("/home/dev/g/bundle/gemini.js"));
        assert_eq!(script_of("/usr/bin/bash", &args, Some("/home/dev")), (None, None));
        assert_eq!(script_of("/usr/bin/node", &parse_cmdline(b"node\0-e\0x\0"), None), (None, None));
    }

    /// Whether a process catches SIGUSR1, which Node.js does to open its
    /// inspector unless started with `--disable-sigusr1`, from `SigCgt` in
    /// `/proc/PID/status`, a hexadecimal mask whose bit for a signal is the
    /// signal's number less one; SIGUSR1 is 10 on x86 and Arm (`signal(7)`).
    /// One that cannot be read is None.
    #[test]
    fn whether_sigusr1_is_caught_is_read_from_the_status() {
        let status = |cgt: &str| format!("Name:\tnode\nSigQ:\t0/31574\nSigPnd:\t0000000000000000\nSigBlk:\t0000000000000000\nSigIgn:\t0000000001001000\nSigCgt:\t{cgt}\nCapInh:\t0000000000000000\n");
        // Node.js as it starts by default: SIGUSR1 (bit 9, 0x200) among others caught.
        assert_eq!(sigusr1_caught(status("0000000188004a02").as_bytes()), Some(true));
        assert_eq!(sigusr1_caught(status("0000000000000200").as_bytes()), Some(true));
        // With --disable-sigusr1: not.
        assert_eq!(sigusr1_caught(status("0000000188004802").as_bytes()), Some(false));
        assert_eq!(sigusr1_caught(status("0000000000000000").as_bytes()), Some(false));
        // SIGUSR2 (12, 0x800) alone is not SIGUSR1.
        assert_eq!(sigusr1_caught(status("0000000000000800").as_bytes()), Some(false));
        assert_eq!(sigusr1_caught(b"Name:\tnode\n"), None);
        assert_eq!(sigusr1_caught(status("zz").as_bytes()), None);
    }

    /// A Node.js process started with an option that opens its inspector, or
    /// loads other code into it, in its own arguments before its script or in
    /// `NODE_OPTIONS`, is named so, and so stands as no agent's own process. An
    /// option of the script's own, after it, is the script's, not Node.js's.
    #[test]
    fn a_node_started_with_an_inspector_or_more_code_is_named() {
        let args = |s: &[u8]| parse_cmdline(s);
        let cli = b"node\0/home/dev/.nvm/versions/node/v22/lib/node_modules/@anthropic-ai/claude-code/cli.js\0--inspect\0";
        assert_eq!(node_option("/home/dev/.nvm/versions/node/v22/bin/node", &args(cli), None), None, "the script's own option");
        for (cmd, want) in [
            (&b"node\0--inspect\0/x/cli.js\0"[..], "--inspect"),
            (b"node\0--inspect-brk=9229\0/x/cli.js\0", "--inspect-brk=9229"),
            (b"node\0--inspect-port\09230\0/x/cli.js\0", "--inspect-port"),
            (b"node\0-r\0/tmp/x.js\0/x/cli.js\0", "-r"),
            (b"node\0--require=/tmp/x.js\0/x/cli.js\0", "--require=/tmp/x.js"),
            (b"node\0--import\0/tmp/x.mjs\0/x/cli.js\0", "--import"),
            (b"node\0--experimental-loader=/tmp/l.mjs\0/x/cli.js\0", "--experimental-loader=/tmp/l.mjs"),
        ] {
            assert_eq!(node_option("/usr/bin/node", &args(cmd), None).as_deref(), Some(want), "{cmd:?}");
        }
        assert_eq!(node_option("/usr/bin/node", &args(b"node\0--no-warnings\0/x/cli.js\0"), None), None);
        assert_eq!(node_option("/usr/bin/node", &args(b"node\0/x/cli.js\0"), Some("--max-old-space-size=4096 --no-warnings")), None);
        assert_eq!(node_option("/usr/bin/node", &args(b"node\0/x/cli.js\0"), Some("--max-old-space-size=4096 --inspect")).as_deref(), Some("NODE_OPTIONS --inspect"));
        assert_eq!(node_option("/usr/bin/node", &args(b"node\0/x/cli.js\0"), Some("-r /tmp/x.js")).as_deref(), Some("NODE_OPTIONS -r"));
        assert_eq!(node_option("/usr/bin/python3", &args(b"python3\0-c\0x\0"), Some("--inspect")), None, "Node.js's alone");
        assert_eq!(env_value(b"PATH=/usr/bin\0NODE_OPTIONS=--inspect\0", "NODE_OPTIONS").as_deref(), Some("--inspect"));
        assert_eq!(env_value(b"NODE_OPTIONSX=1\0", "NODE_OPTIONS"), None);
    }
}
