//! Whether an open is for writing. fanotify's permission event says only
//! that a file is being opened, not how (`fanotify(7)`), and its descriptor
//! is opened with the group's own flags. The thread that opens waits in its
//! system call for the answer, so the call and its arguments are in the
//! registers it entered the kernel with, which `/proc/PID/task/TID/syscall`
//! shows for a task blocked in a system call: the call's number, its six
//! arguments, the stack pointer and the program counter
//! (`proc_pid_syscall(5)`; `proc_pid_syscall` in `fs/proc/base.c` and
//! `collect_syscall` in `lib/syscall.c`, Linux 6.8). No other thread can
//! change those registers while it waits.
//!
//! `guardd-linux` asks for `FAN_REPORT_TID`, so the event names the thread
//! that opened (`fanotify_alloc_event` in `fs/notify/fanotify/fanotify.c`),
//! and that thread alone is read ([`opener_threads`]): another thread's open
//! for writing of another file at the same moment no longer makes a read
//! count as a write. Where that thread is gone, or none is named, every
//! thread of the process is read, and the strictest answer taken: an open is
//! for reading only if some thread is in an open or a program's start whose
//! flags read only, and no thread is in an open that writes, or in one whose
//! access cannot be told. Either way it fails closed on each way the opener
//! could hide:
//!
//! - an io_uring worker, which opens on the process's behalf in no system
//!   call of its own: it is made with zeroed registers on arm64, and with
//!   its maker's but the stack pointer and program counter zeroed on
//!   x86_64 (`copy_thread` in `arch/arm64/kernel/process.c` and
//!   `arch/x86/kernel/process.c`, Linux 6.8), so a thread with both zero
//!   counts as an open that cannot be told;
//! - `openat2`, whose flags are in memory another thread can change, not in
//!   a register;
//! - on x86_64, a 32-bit system call made by a 64-bit process, whose number
//!   is the 32-bit table's: `open`, `creat`, `openat` and
//!   `open_by_handle_at` there are 5, 8, 295 and 342, which in the 64-bit
//!   table are `fstat`, `lseek`, `preadv` and no call, so a thread in any of
//!   them counts as an open that cannot be told; and x32's calls, marked by
//!   bit 30;
//! - a thread that cannot be read, as at Yama's `ptrace_scope` 3, which
//!   refuses even root the attach check the file asks for
//!   (`yama_ptrace_access_check` in `security/yama/yama_lsm.c`).
//!
//! What it costs: another thread's open for writing of another file, at the
//! same moment, makes a read count as a write.
//!
//! It also reads who the opener is, for the records of an open decided
//! ([`Facts`]): its program by `readlink` of the waiting thread's own `exe`
//! link, and its users from one read of that thread's `status`, each before
//! the answer, since once answered the opener may end at once
//! ([`answer_and_note`]). That thread cannot leave while its open waits.
//! `exe`, `status` and `loginuid` are a thread's entries as they are a
//! process's (`tid_base_stuff` in `fs/proc/base.c`, Linux 6.8).

use std::time::Duration;

use model::{AgentTag, Target};

use crate::account::Jobs;
use crate::control::Sessions;
use crate::feed::Users;

/// The machine's system call table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    Aarch64,
    X86_64,
    /// Any other, whose numbers are not known here: no open can be told.
    Other,
}

impl Arch {
    pub const HOST: Arch = if cfg!(target_arch = "aarch64") {
        Arch::Aarch64
    } else if cfg!(target_arch = "x86_64") {
        Arch::X86_64
    } else {
        Arch::Other
    };
}

/// One thread, as its `syscall` file shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Thread {
    /// Running, so not waiting in an open.
    Running,
    /// Blocked outside any system call: `-1`.
    Outside { sp: u64, pc: u64 },
    /// Blocked in the system call `nr`.
    In { nr: i64, args: [u64; 6], sp: u64, pc: u64 },
    /// The file could not be read but the thread is there, or what it said
    /// could not be parsed.
    Unreadable,
}

/// How a process's open was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// For reading only, or to start a program.
    Read,
    /// For writing: write-only, read-write, truncating, or `creat`.
    Write,
    /// It cannot be told, so it is taken as a write.
    Unknown,
}

impl Access {
    /// Whether the open is decided as a write.
    pub fn writes(self) -> bool {
        self != Access::Read
    }

    pub fn describe(self) -> &'static str {
        match self {
            Access::Read => "an open for reading",
            Access::Write => "an open for writing",
            Access::Unknown => "an open whose access could not be told, so taken as for writing",
        }
    }
}

/// A `syscall` file's text.
pub fn parse(text: &str) -> Thread {
    let text = text.trim();
    if text == "running" {
        return Thread::Running;
    }
    let mut fields = text.split_ascii_whitespace();
    let Some(nr) = fields.next().and_then(|n| n.parse::<i64>().ok()) else {
        return Thread::Unreadable;
    };
    let hex = |s: &str| s.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok());
    let rest: Option<Vec<u64>> = fields.map(hex).collect();
    match (nr, rest.as_deref()) {
        (n, Some([sp, pc])) if n < 0 => Thread::Outside { sp: *sp, pc: *pc },
        (n, Some([a, b, c, d, e, f, sp, pc])) if n >= 0 => Thread::In { nr: n, args: [*a, *b, *c, *d, *e, *f], sp: *sp, pc: *pc },
        _ => Thread::Unreadable,
    }
}

const O_ACCMODE: u64 = 0o3;
const O_TRUNC: u64 = 0o1000;

/// What a system call is, for this question.
enum Call {
    /// An open whose flags are argument `n`.
    Open(usize),
    /// `creat`, which always writes.
    Creat,
    /// A program's start, whose opens read.
    Exec,
    /// An open whose access cannot be told from its registers.
    Hidden,
    /// Anything else.
    Other,
}

/// Calls a thread waits in that only block and open no file, by arm64's
/// table: `close`, `futex` and `futex_waitv`, `epoll_pwait` and
/// `epoll_pwait2`, `read`, `write` and their vector and positional forms,
/// `pselect6`, `ppoll`, `nanosleep`, `clock_nanosleep`, `wait4`, `waitid`,
/// `rt_sigtimedwait`, `rt_sigsuspend`, `accept`, `accept4`, `connect`,
/// `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `recvmmsg`, `sched_yield`,
/// `io_getevents`, `msgrcv`, `semtimedop`, `flock`, `fcntl`, `ioctl`,
/// `fsync`, `fdatasync`, `getrandom` and `preadv`.
const AARCH64_BLOCKING: [i64; 38] = [
    57, 98, 449, 22, 441, 63, 64, 65, 66, 67, 68, 72, 73, 101, 115, 260, 95, 137, 133, 202, 242, 203, 206, 207, 211, 212, 243, 124, 4, 188,
    192, 32, 25, 29, 82, 83, 278, 69,
];

/// The same by x86_64's table, with `poll`, `select`, `epoll_wait` and
/// `pause`, and without `preadv`, whose number is the 32-bit table's
/// `openat`.
const X86_64_BLOCKING: [i64; 41] = [
    3, 202, 449, 232, 281, 441, 0, 1, 19, 20, 17, 18, 7, 23, 270, 271, 34, 35, 230, 61, 247, 128, 130, 43, 288, 42, 44, 45, 46, 47, 299, 24,
    208, 70, 220, 73, 72, 16, 74, 75, 318,
];

/// A call: an open, a program's start, one that only blocks, or any other,
/// which could open a file inline, as `io_uring_enter` (426 in both tables)
/// does for a cached path, and so is an open that cannot be told. Until each
/// event names its thread (`FAN_REPORT_TID`, built on `linux-selfprotect`),
/// every thread is judged, so this costs a read that has a sibling in such a
/// call.
fn call(arch: Arch, nr: i64) -> Call {
    match (arch, nr) {
        (Arch::Aarch64, 56 | 265) => Call::Open(2),
        (Arch::Aarch64, 221 | 281) => Call::Exec,
        (Arch::Aarch64, n) if AARCH64_BLOCKING.contains(&n) => Call::Other,
        (Arch::X86_64, 2) => Call::Open(1),
        (Arch::X86_64, 257 | 304) => Call::Open(2),
        (Arch::X86_64, 85) => Call::Creat,
        (Arch::X86_64, 59 | 322) => Call::Exec,
        (Arch::X86_64, n) if X86_64_BLOCKING.contains(&n) => Call::Other,
        _ => Call::Hidden,
    }
}

/// The strictest access any of a process's threads shows (the module's
/// comment).
pub fn classify(arch: Arch, threads: &[Thread]) -> Access {
    let (mut read, mut hidden) = (false, false);
    for t in threads {
        let (nr, args) = match *t {
            Thread::Running => continue,
            // A worker made in the kernel, in a call or out of one.
            Thread::In { sp: 0, pc: 0, .. } | Thread::Outside { sp: 0, pc: 0 } => {
                hidden = true;
                continue;
            }
            Thread::Outside { .. } => continue,
            Thread::Unreadable => {
                hidden = true;
                continue;
            }
            Thread::In { nr, args, .. } => (nr, args),
        };
        match call(arch, nr) {
            Call::Open(n) => {
                let flags = args[n] & 0xffff_ffff;
                if flags & O_ACCMODE != 0 || flags & O_TRUNC != 0 {
                    return Access::Write;
                }
                read = true;
            }
            Call::Creat => return Access::Write,
            Call::Exec => read = true,
            Call::Hidden => hidden = true,
            Call::Other => {}
        }
    }
    if read && !hidden { Access::Read } else { Access::Unknown }
}

/// Whether an open one of a process's threads shows empties the file it opens.
/// One that cannot be told does not.
pub fn empties(arch: Arch, threads: &[Thread]) -> bool {
    threads.iter().any(|t| match *t {
        Thread::In { nr, args, .. } => match call(arch, nr) {
            Call::Open(n) => args[n] & O_TRUNC != 0,
            Call::Creat => true,
            _ => false,
        },
        _ => false,
    })
}

/// Why [`classify`] cannot tell an open's access, for the log; None where
/// it can. The first is a matter of time, and the opener may bring it about
/// by giving its thread no turn; each of the others is so by its nature.
pub fn untold(arch: Arch, threads: &[Thread]) -> Option<&'static str> {
    if classify(arch, threads) != Access::Unknown {
        return None;
    }
    let mut running = false;
    for t in threads {
        match *t {
            Thread::Running => running = true,
            Thread::In { sp: 0, pc: 0, .. } | Thread::Outside { sp: 0, pc: 0 } => return Some("a worker of the kernel's made it, as one makes io_uring's"),
            Thread::Unreadable => return Some("what its thread was doing could not be read"),
            Thread::In { nr, .. } if matches!(call(arch, nr), Call::Hidden) => {
                return Some(if arch == Arch::Other { "its program's calls go by a table not known here" } else { "its call does not show how it opens, as openat2 does not" });
            }
            Thread::In { .. } | Thread::Outside { .. } => {}
        }
    }
    Some(if running { NEVER_WAITING } else { "no thread was seen in it" })
}

/// Why an open whose access could not be told was not, with what the thread's
/// turns on a processor were, `before` as it was put aside and `now`: one woken
/// again and again goes to sleep many times between, and one given no
/// processor never does.
pub fn untold_words(why: &str, before: Option<crate::procfs::Turns>, now: Option<crate::procfs::Turns>) -> String {
    match (before, now) {
        _ if !why.starts_with(NOT_SEEN) => why.to_owned(),
        (_, None) => format!("{why} (its state could not be read)"),
        (None, Some(n)) => format!("{why} (its state now {})", n.state),
        (Some(b), Some(n)) => format!(
            "{why} (its state now {}; since it was put aside it slept {} times and was put off its processor {})",
            n.state,
            n.slept.saturating_sub(b.slept),
            n.preempted.saturating_sub(b.preempted)
        ),
    }
}

/// How both of the next two begin.
const NOT_SEEN: &str = "its thread was n";
const NEVER_WAITING: &str = "its thread was never seen waiting in it";
const NEVER_WAITING_CROWDED: &str = "its thread was not seen waiting in it, and too many other opens of its session's, or of every session's, were waiting to be read";

/// Whether an open reads the file it opens, for what scripts may read
/// (R-022), which refuses an open that reads, as macOS refuses one whose
/// flags hold FREAD, and lets a write-only one through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reads {
    /// Read-only or read-write, or a program's start.
    Yes,
    /// Write-only, or `creat`.
    No,
    /// It cannot be told, so it is taken as a read.
    Unknown,
}

impl Reads {
    /// Whether the open is decided as a read.
    pub fn reads(self) -> bool {
        self != Reads::No
    }
}

/// Whether an open reads, by the strictest any of a process's threads
/// shows, read as [`classify`] reads them: it reads if some thread is in an
/// open that reads, one whose access mode is not `O_WRONLY`, `3` among
/// them, or in a program's start; it is write-only if some thread is in an
/// open that is and none could hide, as [`classify`] counts hiding; else it
/// cannot be told.
pub fn classify_reads(arch: Arch, threads: &[Thread]) -> Reads {
    const O_WRONLY: u64 = 0o1;
    let (mut write_only, mut hidden) = (false, false);
    for t in threads {
        let (nr, args) = match *t {
            Thread::Running => continue,
            // A worker made in the kernel, in a call or out of one, or a
            // thread that cannot be read.
            Thread::In { sp: 0, pc: 0, .. } | Thread::Outside { sp: 0, pc: 0 } | Thread::Unreadable => {
                hidden = true;
                continue;
            }
            Thread::Outside { .. } => continue,
            Thread::In { nr, args, .. } => (nr, args),
        };
        match call(arch, nr) {
            Call::Open(n) => {
                if args[n] & 0xffff_ffff & O_ACCMODE != O_WRONLY {
                    return Reads::Yes;
                }
                write_only = true;
            }
            Call::Creat => write_only = true,
            Call::Exec => return Reads::Yes,
            Call::Hidden => hidden = true,
            Call::Other => {}
        }
    }
    if write_only && !hidden { Reads::No } else { Reads::Unknown }
}

/// The most threads of one process read for one open; past it none is,
/// and the open cannot be told.
pub const MAX_THREADS: usize = 256;

/// The threads `read` gives for a process of `count` threads, or past
/// [`MAX_THREADS`] one that cannot be read, so the open cannot be told.
pub fn threads_or_too_many(count: usize, mut read: impl FnMut() -> Thread) -> Vec<Thread> {
    if count > MAX_THREADS {
        return vec![Thread::Unreadable];
    }
    (0..count).map(|_| read()).collect()
}

/// `AT_PAGESZ`, which the start of every program puts in its auxiliary
/// vector, with the page size, never 0 (`create_elf_tables` in
/// `fs/binfmt_elf.c`, Linux 6.8).
const AT_PAGESZ: u64 = 6;

/// The table to read a process's calls with, from its auxiliary vector as
/// `/proc/PID/auxv` gives it: on arm64 a 32-bit program uses the compat
/// table, which is not known here, and so does a process whose vector
/// cannot be read or does not say. On x86_64 a 32-bit call is caught as a call
/// not known, whatever the program.
///
/// The kernel keeps the vector with the process, as pairs of the loader's
/// word: 64 bits for a 64-bit program, 32 through the compat loader, which
/// makes that word `Elf32_Addr` (`fs/compat_binfmt_elf.c`). The file gives
/// it as 64-bit words up to the pair whose key is 0 (`auxv_read` in
/// `fs/proc/base.c`). Read as 64-bit pairs, the vector the kernel makes for
/// a 64-bit program holds the page size, and the one it makes for a 32-bit
/// program never does, since each 64-bit word holds two of its 32-bit ones
/// and a key of 6 would need a page size of 0.
///
/// But the vector is the process's to replace: `PR_SET_MM_MAP` takes a new
/// one and asks no capability for it (`prctl_set_mm` and
/// `prctl_set_mm_map` in `kernel/sys.c`, Linux 6.8, on a kernel built with
/// `CONFIG_CHECKPOINT_RESTORE`), so a 32-bit process can have its calls
/// read by arm64's table. That wins it nothing: no 32-bit
/// ARM call that opens or runs a file has a number arm64's table reads as
/// an open or a program's start, so its opening thread's own call cannot be
/// told either way, whatever its registers hold, and the open counts as a
/// write. A test holds this to both tables (`ARM32_OPENS` in the tests).
pub fn arch_of_auxv(host: Arch, auxv: Option<&[u8]>) -> Arch {
    if host != Arch::Aarch64 {
        return host;
    }
    let word = |b: &[u8]| u64::from_ne_bytes(b.try_into().unwrap_or([0; 8]));
    let wide = auxv.is_some_and(|v| {
        v.as_chunks::<16>().0.iter().map(|p| (word(&p[..8]), word(&p[8..]))).take_while(|&(key, _)| key != 0).any(|(key, value)| key == AT_PAGESZ && value != 0)
    });
    if wide { Arch::Aarch64 } else { Arch::Other }
}

/// The table to read the calls of the process `pid` with, from the
/// auxiliary vector of its thread `tid` where one is named, which is its
/// process's (`tid_base_stuff` in `fs/proc/base.c`), and only on arm64.
/// Never from its program: an open of `/proc/PID/exe` opens the program's
/// own file on the marked file system, raising this daemon's own
/// permission event, which only the reader answers. `/proc` is never
/// marked. Its `auxv` asks leave to read the process (`auxv_open`, through
/// `proc_mem_open`), where its `syscall` asks leave to attach to it
/// (`lock_trace`), so a thread whose call can be read should have a vector
/// that can be too; unverified on a running kernel.
pub fn table_of(files: &impl Files, host: Arch, pid: u32, tid: Option<u32>) -> Arch {
    if host != Arch::Aarch64 {
        return host;
    }
    let path = match tid {
        Some(tid) => format!("/proc/{pid}/task/{tid}/auxv"),
        None => format!("/proc/{pid}/auxv"),
    };
    arch_of_auxv(host, files.bytes(&path).as_deref())
}

/// How long, in all, a thread read as running is read again before it is
/// taken as it reads: about a millisecond, yielding between reads.
pub const REREAD: Duration = Duration::from_millis(1);

/// How long the worker may read the one thread an event names again, in all,
/// where it is in no session. It waits in its open, so it reads as running
/// only until it has had a processor for a moment, which on a busy machine
/// takes longer than [`REREAD`]. The fail-closed path keeps to that.
pub const REREAD_NAMED: Duration = Duration::from_millis(20);

/// One read of the thread an event names.
pub struct Look {
    /// What it is in, None once it is gone.
    named: Option<Thread>,
    /// Its line, as `/proc` gave it.
    line: Option<String>,
    /// Told by Guard's program at the open and not by `/proc`.
    told: bool,
}

impl Look {
    /// An open made with `flags`, by Guard's own program at it
    /// (`outside/flags.rs`), as `/proc` would show an `openat` with them.
    pub fn told(flags: u64) -> Look {
        let nr = if Arch::HOST == Arch::X86_64 { 257 } else { 56 };
        let line = format!("{nr} 0x0 0x0 {flags:#x} 0x0 0x0 0x0 0x1 0x1");
        Look { named: Some(parse(&line)), line: Some(line), told: true }
    }

    /// The opener to judge by, where it was told: by the machine's own table,
    /// whatever its program's is.
    fn whole(&self) -> Option<(Arch, Vec<Thread>)> {
        self.named.filter(|_| self.told).map(|t| (Arch::HOST, vec![t]))
    }

    pub fn of(read: Result<String, Option<Thread>>) -> Look {
        match read {
            Ok(text) => Look { named: Some(parse(&text)), line: Some(text), told: false },
            Err(named) => Look { named, line: None, told: false },
        }
    }

    /// Whether its open writes one of Guard's own files, by its line alone.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn writes_guards(self, tid: u32) -> bool {
        line_writes_guards(tid, self.line)
    }

    /// Whether it has yet to be seen waiting in its open.
    pub fn running(&self) -> bool {
        self.named == Some(Thread::Running)
    }
}

/// The thread `tid` of the process `pid`, read once.
#[cfg(target_os = "linux")]
pub fn look(pid: u32, tid: u32) -> Look {
    Look::of(line(pid, tid))
}

/// The opener of the file `fd` is open on: as Guard's program at the open told
/// it, or as `/proc` has it now.
#[cfg(target_os = "linux")]
pub fn first(fd: i32, pid: u32, tid: u32) -> Look {
    crate::outside::flags::look(fd, tid).unwrap_or_else(|| look(pid, tid))
}

/// The worker's first look at an opener, or None where its open is put aside:
/// a session's, its thread running, and `room` for it (`aside.rs`). Without
/// room it is read again for [`REREAD`], as the fail-closed path reads it,
/// where `again` allows that ([`Share`]).
/// One outside every session is never put aside, but read again for
/// [`REREAD_NAMED`]: only a record of held files that cannot be read has its
/// open asked of at all.
pub fn first_look(
    mut look: impl FnMut() -> Look,
    session: bool,
    room: impl FnOnce() -> bool,
    again: impl FnOnce() -> bool,
    elapsed: impl FnMut() -> Duration,
    mut pause: impl FnMut(),
) -> Option<Look> {
    let first = look();
    if !first.running() {
        return Some(first);
    }
    if session && room() {
        return None;
    }
    if session && !again() {
        return Some(first);
    }
    pause();
    Some(reread_named(look, Look::running, if session { REREAD } else { REREAD_NAMED }, elapsed, pause))
}

/// An event's opener as the worker read it, for every rule that asks of its
/// open.
pub struct Seen {
    arch: Arch,
    threads: Vec<Thread>,
    /// The line of the thread the event names, as `/proc` gave it.
    line: Option<String>,
    /// Whether it had no place among those put aside, or lost it.
    crowded: bool,
}

impl Seen {
    /// The opener by `look`, the last at the thread `tid` of the process
    /// `pid`.
    #[cfg(target_os = "linux")]
    pub fn of(pid: u32, tid: u32, look: Look, crowded: bool) -> Seen {
        let (arch, threads) = look.whole().unwrap_or_else(|| calls_in(&ProcFs, Arch::HOST, pid, Some(tid), || opener_threads(look.named, || threads(pid, REREAD))));
        Seen { arch, threads, line: look.line, crowded }
    }
}

/// What the rules ask of an event's opener, read once, by `read`, when one
/// first asks. While the open is to be put aside, which `read` says by None,
/// every rule is answered as for a read, of which none counts, tells or keeps
/// anything, and what they decide is thrown away: the worker looks at
/// [`Asked::pending`] before it does anything with it.
pub struct Asked<F> {
    read: F,
    seen: std::cell::OnceCell<Option<Seen>>,
}

impl<F: Fn() -> Option<Seen>> Asked<F> {
    pub fn new(read: F) -> Asked<F> {
        Asked { read, seen: std::cell::OnceCell::new() }
    }

    fn seen(&self) -> Option<&Seen> {
        self.seen.get_or_init(&self.read).as_ref()
    }

    /// Whether a rule asked and the open is to be put aside.
    pub fn pending(&self) -> bool {
        matches!(self.seen.get(), Some(None))
    }

    pub fn access(&self) -> Access {
        self.seen().map_or(Access::Read, |s| classify(s.arch, &s.threads))
    }

    pub fn empties(&self) -> bool {
        self.seen().is_some_and(|s| empties(s.arch, &s.threads))
    }

    /// Whether the open reads the file it opens, for R-022, which refuses
    /// one that does.
    pub fn reads(&self) -> Reads {
        self.seen().map_or(Reads::No, |s| classify_reads(s.arch, &s.threads))
    }

    /// [`Asked::access`], and why it cannot be told where it cannot.
    pub fn access_and_why(&self) -> (Access, Option<&'static str>) {
        let why = self.seen().and_then(|s| untold(s.arch, &s.threads).map(|why| if s.crowded && why == NEVER_WAITING { NEVER_WAITING_CROWDED } else { why }));
        (self.access(), why)
    }

    /// Whether the open writes one of Guard's own files, by the line of the
    /// thread `tid` alone.
    pub fn writes_guards(&self, tid: u32) -> bool {
        self.seen().is_some_and(|s| line_writes_guards(tid, s.line.clone()))
    }
}

fn line_writes_guards(tid: u32, line: Option<String>) -> bool {
    crate::selfprotect::opener_writes(tid, &[(tid, line)], crate::selfprotect::HOST_CALLS.as_ref())
}

/// What a thread of the daemon's may spend on reading sessions' openers
/// again: half its time. Each sleep between two reads lasts until the daemon
/// has a processor again, several milliseconds on a busy machine and not
/// [`REREAD_PAUSE`], so 32 such opens each 200 ms could take all of its time,
/// and the later it then came to the next, the more of them it would find
/// with no time left to be put aside, and read again too.
#[derive(Default)]
pub struct Share {
    free: Option<std::time::Instant>,
}

impl Share {
    /// Whether an opener may be read again at `now`: as long has passed since
    /// the last was as that took.
    pub fn free(&self, now: std::time::Instant) -> bool {
        self.free.is_none_or(|t| now >= t)
    }

    pub fn spent(&mut self, from: std::time::Instant, took: Duration) {
        self.free = Some(from + took * 2);
    }

    /// The same for an answer of the fail-closed path's, which tells only how
    /// long it took: a shorter one read no opener again to the end.
    pub fn answered(&mut self, from: std::time::Instant, took: Duration) {
        if took >= REREAD {
            self.spent(from, took);
        }
    }
}

/// How often the named thread is read again whatever the clock says: the
/// daemon may itself have been off its processor for all of its time.
pub const REREADS: u32 = 3;

/// The daemon sleeps between those reads, since a yield gives a thread of a
/// lower priority than its own no turn.
pub const REREAD_PAUSE: Duration = Duration::from_micros(50);

/// [`reread_while`] for the thread an event names, `elapsed` since the first
/// read: for `within`, and [`REREADS`] times at least.
pub fn reread_named<T>(read: impl FnMut() -> T, running: impl Fn(&T) -> bool, within: Duration, mut elapsed: impl FnMut() -> Duration, pause: impl FnMut()) -> T {
    let mut again = 0;
    let more = || {
        again += 1;
        again <= REREADS || elapsed() < within
    };
    reread_while(read, running, more, pause)
}

/// [`reread_named`] for the fail-closed path, for [`REREAD`]; or one read
/// alone where the daemon is ending, `once`, with as many as are held or put
/// aside to answer before its groups go.
pub fn reread_late<T>(mut read: impl FnMut() -> T, running: impl Fn(&T) -> bool, once: bool, elapsed: impl FnMut() -> Duration, pause: impl FnMut()) -> T {
    if once { read() } else { reread_named(read, running, REREAD, elapsed, pause) }
}

/// What `read` gives, read again, `pause` between reads, while `running`
/// says it is a thread running and `more_time` allows. The opener waits in
/// its open for the answer, but each of the daemon's own events answered
/// wakes every waiter of the group a moment, so a read at that moment finds
/// the opener running.
pub fn reread_while<T>(mut read: impl FnMut() -> T, running: impl Fn(&T) -> bool, mut more_time: impl FnMut() -> bool, mut pause: impl FnMut()) -> T {
    let mut t = read();
    while running(&t) && more_time() {
        pause();
        t = read();
    }
    t
}

/// A thread of the all-threads fallback as it is taken, from `read`, None
/// once it is gone: one gone since its folder was listed is not the opener,
/// which waits for this answer, so it counts as nothing; one read as
/// running is read again while `more_time` allows ([`reread_while`]), and
/// one still running counts as one whose access cannot be told, failing
/// closed, since the opener may be the one caught running.
pub fn fallback_thread(mut read: impl FnMut() -> Option<Thread>, mut more_time: impl FnMut() -> bool, pause: impl FnMut()) -> Thread {
    let gone = std::cell::Cell::new(false);
    let t = reread_while(
        || {
            read().unwrap_or_else(|| {
                gone.set(true);
                Thread::Running
            })
        },
        |t| *t == Thread::Running,
        || !gone.get() && more_time(),
        pause,
    );
    match t {
        _ if gone.get() => Thread::Running,
        Thread::Running => Thread::Unreadable,
        t => t,
    }
}

/// Every thread of the process `pid`, read from `/proc`, which is never
/// marked, each as [`fallback_thread`] takes it, within `within` for them
/// all; none at all, as for a process gone, leaves nothing to read,
/// which [`classify`] takes as an open that cannot be told.
#[cfg(target_os = "linux")]
pub fn threads(pid: u32, within: Duration) -> Vec<Thread> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    let tids: Vec<u32> = dir.flatten().filter_map(|e| e.file_name().to_str().and_then(|t| t.parse::<u32>().ok())).take(MAX_THREADS + 1).collect();
    let mut each = tids.iter();
    let until = std::time::Instant::now() + within;
    threads_or_too_many(tids.len(), || {
        let tid = each.next().copied().unwrap_or(0);
        fallback_thread(|| thread(pid, tid), || std::time::Instant::now() < until, std::thread::yield_now)
    })
}

/// The threads to read for an open: the one fanotify names, `named`, alone,
/// read as it waits in its call; or, where it is gone or none is named,
/// every thread `all` gives, the strictest taken (the module's comment).
pub fn opener_threads(named: Option<Thread>, all: impl FnOnce() -> Vec<Thread>) -> Vec<Thread> {
    match named {
        Some(t) => vec![t],
        None => all(),
    }
}

/// `/proc`'s line of the call the thread `tid` of the process `pid` is in.
///
/// Its `syscall` is read only once `wchan` has said that it sleeps. A thread
/// put off its processor just as it was about to sleep is asleep by its state
/// and still queued to run, and the kernel then keeps the reader of `syscall`
/// a tick at a time until that thread has had a processor again
/// (`wait_task_inactive` in `kernel/sched/core.c`, Linux 6.8 and 7.0), which
/// a session that starves its own threads can put off for seconds, with every
/// other open waiting behind. `wchan` never waits, and gives 0 for a thread
/// that is queued (`get_wchan`). From Linux 6.12 one that sleeps may stay
/// queued a while too, and reads as running until it is not.
#[cfg(target_os = "linux")]
pub fn call_line(pid: u32, tid: u32) -> std::io::Result<String> {
    use crate::calls;
    let began = std::time::Instant::now();
    let read = |what| std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/{what}"));
    let line = calls::during(calls::Call::Opener, || line_asleep(|| read("wchan"), || read("syscall")));
    LONGEST_LOOK.fetch_max(u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX), std::sync::atomic::Ordering::Relaxed);
    line
}

/// [`call_line`] by its two files. A kernel built with no names for its
/// functions has no `wchan`, and there `syscall` alone is read.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn line_asleep(wchan: impl FnOnce() -> std::io::Result<String>, syscall: impl FnOnce() -> std::io::Result<String>) -> std::io::Result<String> {
    if wchan().is_ok_and(|w| w.trim_end() == "0") { Ok("running\n".to_owned()) } else { syscall() }
}

#[cfg(target_os = "linux")]
static LONGEST_LOOK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The longest one read of an opener's call has taken, in microseconds.
#[cfg(target_os = "linux")]
pub fn longest_look() -> u64 {
    LONGEST_LOOK.load(std::sync::atomic::Ordering::Relaxed)
}

/// What `/proc` says the thread `tid` of the process `pid` is in, or the
/// thread it is taken as where that cannot be read, none once it is gone.
#[cfg(target_os = "linux")]
fn line(pid: u32, tid: u32) -> Result<String, Option<Thread>> {
    call_line(pid, tid)
        .map_err(|e| (e.kind() != std::io::ErrorKind::NotFound && e.raw_os_error() != Some(libc::ESRCH)).then_some(Thread::Unreadable))
}

/// The thread `tid` of the process `pid` as it is now; None once it is gone.
#[cfg(target_os = "linux")]
fn thread(pid: u32, tid: u32) -> Option<Thread> {
    line(pid, tid).map_or_else(|t| t, |text| Some(parse(&text)))
}

/// The access of an open by the process `pid`, made by its thread `tid`
/// where fanotify names one, read by the table its program uses
/// ([`table_of`]), for the fail-closed path: as Guard's program told it of the
/// file `fd` is open on ([`first`]), else within [`REREAD`], or `once`
/// ([`reread_late`]), and by `/proc` alone, opening no file on a marked file
/// system, so that it may be asked on the watchdog's thread.
#[cfg(target_os = "linux")]
pub fn access_late(fd: i32, pid: u32, tid: Option<u32>, once: bool) -> Access {
    let (arch, seen) = opener_calls_late(fd, pid, tid, once);
    classify(arch, &seen)
}

/// Whether that open reads the file it opens, for R-022, from the same read
/// as [`access_late`].
#[cfg(target_os = "linux")]
pub fn reads_late(fd: i32, pid: u32, tid: Option<u32>, once: bool) -> Reads {
    let (arch, seen) = opener_calls_late(fd, pid, tid, once);
    classify_reads(arch, &seen)
}

/// The opener's threads, and the table to read their calls by.
#[cfg(target_os = "linux")]
fn opener_calls_late(fd: i32, pid: u32, tid: Option<u32>, once: bool) -> (Arch, Vec<Thread>) {
    if let Some(told) = tid.and_then(|tid| crate::outside::flags::look(fd, tid)).and_then(|l| l.whole()) {
        return told;
    }
    let named = |tid| {
        let began = std::time::Instant::now();
        reread_late(|| thread(pid, tid), |t| *t == Some(Thread::Running), once, || began.elapsed(), || std::thread::sleep(REREAD_PAUSE))
    };
    let within = if once { Duration::ZERO } else { REREAD };
    calls_in(&ProcFs, Arch::HOST, pid, tid, || opener_threads(tid.and_then(named), || threads(pid, within)))
}

/// The calls of the opener `pid`, as [`seen`] and [`access_late`] read them:
/// its threads from `threads`, read first, then the table to read their
/// calls by, from its waiting thread's auxiliary vector ([`table_of`]),
/// never from its program. So neither opens a file on a marked file system,
/// and the fail-closed path may ask either.
pub fn calls_in(files: &impl Files, host: Arch, pid: u32, tid: Option<u32>, threads: impl FnOnce() -> Vec<Thread>) -> (Arch, Vec<Thread>) {
    let seen = threads();
    (table_of(files, host, pid, tid), seen)
}

/// What an opener's facts are read from: `/proc`, or a stand-in in tests.
pub trait Files {
    /// Where a symbolic link points, read by `readlink` alone.
    fn link(&self, path: &str) -> Option<std::ffi::OsString>;
    /// A file's bytes.
    fn bytes(&self, path: &str) -> Option<Vec<u8>>;
}

/// `/proc` itself. A program is read by `readlink` alone, never opened: an
/// open of `/proc/PID/exe` raises this daemon's own permission event, which
/// only the reader answers, and whose answer wakes the opener.
pub struct ProcFs;

impl Files for ProcFs {
    fn link(&self, path: &str) -> Option<std::ffi::OsString> {
        std::fs::read_link(path).ok().map(std::path::PathBuf::into_os_string)
    }

    fn bytes(&self, path: &str) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }
}

/// What the records of a decided open keep of its opener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// Its program, never empty: a path that is not UTF-8 is kept with
    /// U+FFFD for each byte that is not, and one not read is
    /// [`crate::telling::UNKNOWN`] ([`program`]).
    pub exe: String,
    /// Its real user, which a CI job's record is kept by; None where it was
    /// not read, or could not be.
    pub uid: Option<u32>,
    /// Who it runs as, for its block, read for a refusal or a told block in a session:
    /// who logged in to start it, from `loginuid`, and its effective user,
    /// each `u32::MAX` where it could not be read, as a login not set is,
    /// which names no account, so only root is shown a block whose users
    /// could not be read.
    pub users: Option<Users>,
}

/// A program as a record names it, from where its `exe` link points: a
/// path that is not UTF-8 kept with U+FFFD for each byte that is not, and
/// [`crate::telling::UNKNOWN`] where the link could not be read.
pub fn program(link: Option<std::ffi::OsString>) -> String {
    match link {
        Some(p) if !p.is_empty() => p.to_string_lossy().into_owned(),
        _ => crate::telling::UNKNOWN.to_owned(),
    }
}

impl Facts {
    /// The facts of the process `pid`, read from its thread `tid`, which
    /// waits in its open: its program always, and where `who` asks, its
    /// users, from one read of the thread's `status` and its `loginuid`.
    pub fn read(files: &impl Files, pid: u32, tid: u32, who: bool) -> Facts {
        let task = format!("/proc/{pid}/task/{tid}");
        let exe = program(files.link(&format!("{task}/exe")));
        if !who {
            return Facts { exe, uid: None, users: None };
        }
        // Its `Uid` line holds the real user first and the effective second
        // (`proc_pid_status(5)`), read as bytes, since its `Name` may not be
        // UTF-8.
        let status = files.bytes(&format!("{task}/status"));
        let id = |n: usize| status.as_deref().and_then(|s| crate::procfs::status_field(s, "Uid")?.split_ascii_whitespace().nth(n)?.parse().ok());
        let auid = files.bytes(&format!("{task}/loginuid")).and_then(|b| std::str::from_utf8(&b).ok()?.trim().parse().ok());
        Facts { exe, uid: id(0), users: Some(Users { auid: auid.unwrap_or(u32::MAX), euid: id(1).unwrap_or(u32::MAX) }) }
    }

    /// [`Facts::read`] of an opener whose open was put aside, where `kept`,
    /// read of it then with its users, says what `/proc` no longer does, as of
    /// a process killed meanwhile. Of one `gone` nothing is read, since
    /// another may have its number.
    pub fn since(kept: &Facts, gone: bool, files: &impl Files, pid: u32, tid: u32, who: bool) -> Facts {
        let kept = Facts { exe: kept.exe.clone(), uid: kept.uid.filter(|_| who), users: kept.users.filter(|_| who) };
        if gone {
            return kept;
        }
        let now = Facts::read(files, pid, tid, who);
        Facts {
            exe: if now.exe == crate::telling::UNKNOWN { kept.exe } else { now.exe },
            uid: now.uid.or(kept.uid),
            users: now.users.filter(|u| u.euid != u32::MAX && u.auid != u32::MAX).or(kept.users),
        }
    }
}

/// A refusal to a process in a session, as its records keep it.
pub struct Refusal<'a> {
    pub tag: &'a AgentTag,
    pub rule: &'a str,
    /// What was refused ([`refused_path`]).
    pub path: &'a [u8],
}

/// What a refusal's records name as refused: the file opened, or the
/// program run.
pub fn refused_path(target: &Target) -> &[u8] {
    match target {
        Target::File { path, .. } => path.as_bytes(),
        Target::Process(p) => p.path.as_bytes(),
        _ => &[],
    }
}

/// The worker's last steps for an open it decided, in this order: the
/// opener's facts, as `read` reads them while it still waits, for an open
/// `recorded`, and its users too for a `refusal`, or for what is `told`, a refusal a foothold
/// switch let through or a rule's own notice, which is a block too
/// (`feed::told_block`, `feed::told_alone`); then `answer`, after which the opener may
/// end at once, as a refused `cat` does; then, if `answer` says the
/// worker's was the answer sent, the refusal noted in its session's record
/// and in each open record of a CI job of the opener's account, from those
/// facts. So nothing kept of a refusal waits on a read made after the
/// answer. Gives whether the worker's answer was sent and, if it was, the
/// facts, for the decision record and the block.
pub fn answer_and_note(
    read: impl FnOnce(bool) -> Facts,
    recorded: bool,
    refusal: Option<Refusal<'_>>,
    told: bool,
    answer: impl FnOnce() -> bool,
    sessions: &mut Sessions,
    jobs: &mut Jobs,
) -> (bool, Option<Facts>) {
    let facts = recorded.then(|| read(refusal.is_some() || told));
    if !answer() {
        return (false, None);
    }
    if let (Some(r), Some(f)) = (&refusal, &facts) {
        sessions.refused(r.tag, r.rule, &f.exe, r.path);
        if let Some(uid) = f.uid {
            jobs.refused(uid, r.rule, &f.exe, r.path);
        }
    }
    (true, facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    const O_RDONLY: u64 = 0;
    const O_WRONLY: u64 = 0o1;
    const O_RDWR: u64 = 0o2;
    const O_CREAT: u64 = 0o100;
    const O_APPEND: u64 = 0o2000;
    const O_CLOEXEC: u64 = 0o2000000;

    /// A thread in `openat(AT_FDCWD, path, flags, mode)`, as arm64 numbers it.
    fn openat(flags: u64) -> Thread {
        Thread::In { nr: 56, args: [0xffff_ff9c, 0xffff_c0de_0000, flags, 0o644, 0, 0], sp: 0xffff_d000_0000, pc: 0xffff_a000_1234 }
    }

    fn waiting(nr: i64) -> Thread {
        Thread::In { nr, args: [0; 6], sp: 0xffff_d000_0000, pc: 0xffff_a000_1234 }
    }

    /// An open whose access cannot be told says why, a thread never seen
    /// waiting apart from a call that shows nothing by its nature; one that
    /// can be told says nothing.
    #[test]
    fn why_an_opens_access_cannot_be_told_is_named() {
        let other = |nr| Thread::In { nr, args: [0; 6], sp: 1, pc: 1 };
        for (threads, says) in [
            (vec![Thread::Running], "never seen waiting"),
            (vec![Thread::Unreadable], "could not be read"),
            (vec![Thread::In { nr: 98, args: [0; 6], sp: 0, pc: 0 }], "io_uring"),
            (vec![other(437)], "openat2"),
            (vec![Thread::Running, other(437)], "openat2"),
            (vec![], "no thread"),
        ] {
            assert_eq!(classify(Arch::Aarch64, &threads), Access::Unknown);
            let why = untold(Arch::Aarch64, &threads).unwrap();
            assert!(why.contains(says), "{threads:?}: {why}");
        }
        assert!(untold(Arch::Other, &[other(5)]).unwrap().contains("a table not known"));
        for flags in [O_RDONLY, O_WRONLY] {
            assert_eq!(untold(Arch::Aarch64, &[openat(flags)]), None);
        }
    }

    #[test]
    fn a_syscall_file_parses() {
        assert_eq!(parse("running\n"), Thread::Running);
        assert_eq!(parse("-1 0x7ffd1000 0x4011aa\n"), Thread::Outside { sp: 0x7ffd_1000, pc: 0x40_11aa });
        assert_eq!(
            parse("56 0xffffff9c 0xaaaad0000 0x80241 0x1b6 0x0 0x0 0xffffd0000000 0xffffa0001234\n"),
            Thread::In { nr: 56, args: [0xffff_ff9c, 0xa_aaad_0000, 0x8_0241, 0x1b6, 0, 0], sp: 0xffff_d000_0000, pc: 0xffff_a000_1234 }
        );
        for odd in ["", "56", "x 0x1 0x2", "56 0x1 0x2", "56 1 2 3 4 5 6 7 8", "-1 0x1", "56 0x1 0x2 0x3 0x4 0x5 0x6 0x7 0x8 0x9"] {
            assert_eq!(parse(odd), Thread::Unreadable, "{odd:?}");
        }
    }

    #[test]
    fn an_open_reads_only_while_every_thread_says_so() {
        let a = Arch::Aarch64;
        assert_eq!(classify(a, &[openat(O_RDONLY | O_CLOEXEC)]), Access::Read);
        // O_CREAT on a file that is there reads it; one that was not is
        // created empty.
        assert_eq!(classify(a, &[openat(O_RDONLY | O_CREAT)]), Access::Read);
        for flags in [O_WRONLY, O_RDWR, O_RDONLY | O_TRUNC, O_WRONLY | O_CREAT | O_TRUNC, 0o3, O_RDWR | 0xffff_ffff_0000_0000] {
            assert_eq!(classify(a, &[openat(flags)]), Access::Write, "{flags:o}");
        }
        // Upper register bits are not flags.
        assert_eq!(classify(a, &[openat(0xffff_ffff_0000_0000)]), Access::Read);
        for (thread, emptied) in [(openat(O_WRONLY | O_CREAT | O_TRUNC), true), (openat(O_WRONLY | O_APPEND), false), (openat(O_RDWR), false), (waiting(98), false), (Thread::Running, false), (Thread::Unreadable, false)] {
            assert_eq!(empties(a, &[Thread::Running, thread]), emptied, "{thread:?}");
        }
        assert!(empties(Arch::X86_64, &[waiting(85)]), "creat");
        // A program's start reads.
        assert_eq!(classify(a, &[waiting(221)]), Access::Read);
        assert_eq!(classify(a, &[waiting(281)]), Access::Read);
        // Other threads, running or waiting elsewhere, change nothing.
        let others = [Thread::Running, waiting(98), Thread::Outside { sp: 1, pc: 2 }];
        assert_eq!(classify(a, &[others[0], openat(O_RDONLY), others[1], others[2]]), Access::Read);
        // But another thread's write, at the same moment, makes it a write.
        assert_eq!(classify(a, &[openat(O_RDONLY), openat(O_WRONLY)]), Access::Write);
        // open_by_handle_at's flags are its third argument too.
        let by_handle = |flags| Thread::In { nr: 265, args: [3, 0xffff_c0de_0000, flags, 0, 0, 0], sp: 1, pc: 2 };
        assert_eq!(classify(a, &[by_handle(O_RDONLY)]), Access::Read);
        assert_eq!(classify(a, &[by_handle(O_RDWR)]), Access::Write);
    }

    #[test]
    fn an_opener_that_could_hide_counts_as_a_write() {
        let a = Arch::Aarch64;
        // No thread in an open at all: the opener could not be found.
        assert_eq!(classify(a, &[]), Access::Unknown);
        assert_eq!(classify(a, &[Thread::Running, waiting(98)]), Access::Unknown);
        // An io_uring worker, beside a thread in a read: arm64 zeroes it.
        let worker = Thread::In { nr: 0, args: [0; 6], sp: 0, pc: 0 };
        assert_eq!(classify(a, &[openat(O_RDONLY), worker]), Access::Unknown);
        // x86_64 copies its maker's registers, an open's among them, with
        // the stack pointer and program counter zeroed.
        let copied = Thread::In { nr: 257, args: [0xffff_ff9c, 0x1000, O_RDONLY, 0, 0, 0], sp: 0, pc: 0 };
        assert_eq!(classify(Arch::X86_64, &[copied]), Access::Unknown);
        assert_eq!(classify(a, &[openat(O_RDONLY), Thread::Outside { sp: 0, pc: 0 }]), Access::Unknown);
        // openat2's flags are in memory.
        assert_eq!(classify(a, &[openat(O_RDONLY), waiting(437)]), Access::Unknown);
        // A thread that cannot be read.
        assert_eq!(classify(a, &[openat(O_RDONLY), Thread::Unreadable]), Access::Unknown);
        // A write is said as a write even beside one that cannot be told.
        assert_eq!(classify(a, &[openat(O_WRONLY), waiting(437)]), Access::Write);
        // A table not known here tells nothing.
        assert_eq!(classify(Arch::Other, &[openat(O_RDONLY)]), Access::Unknown);
    }

    #[test]
    fn x86_64_numbers_its_own_opens_and_hides_32_bit_ones() {
        let x = Arch::X86_64;
        let call = |nr, flags_at: usize, flags| {
            let mut args = [0u64; 6];
            args[flags_at] = flags;
            Thread::In { nr, args, sp: 0x7ffd_0000, pc: 0x40_1000 }
        };
        assert_eq!(classify(x, &[call(2, 1, O_RDONLY)]), Access::Read);
        assert_eq!(classify(x, &[call(2, 1, O_WRONLY)]), Access::Write);
        assert_eq!(classify(x, &[call(257, 2, O_RDONLY)]), Access::Read);
        assert_eq!(classify(x, &[call(257, 2, O_RDWR)]), Access::Write);
        assert_eq!(classify(x, &[call(304, 2, O_RDONLY)]), Access::Read);
        assert_eq!(classify(x, &[call(85, 1, 0o644)]), Access::Write);
        assert_eq!(classify(x, &[call(59, 0, 0)]), Access::Read);
        // arm64's openat number is another call on x86_64, and so on.
        assert_eq!(classify(x, &[openat(O_RDONLY)]), Access::Unknown);
        // A 32-bit open from a 64-bit process, beside a real read.
        for nr in [5, 8, 295, 342, 0x4000_0101] {
            assert_eq!(classify(x, &[call(257, 2, O_RDONLY), call(nr, 1, O_RDONLY)]), Access::Unknown, "{nr:#x}");
        }
    }

    /// An io_uring open made inline waits in `io_uring_enter`, and any call
    /// this table does not know could open too, so either beside a read-only
    /// open makes it unknown; a thread waiting in a call known only to block,
    /// as `futex` or `epoll_pwait`, changes nothing.
    #[test]
    fn a_thread_in_io_uring_enter_or_in_a_call_not_known_makes_it_unknown() {
        let a = Arch::Aarch64;
        assert_eq!(classify(a, &[openat(O_RDONLY), waiting(426)]), Access::Unknown, "io_uring_enter");
        let x86_read = Thread::In { nr: 257, args: [0, 0, O_RDONLY, 0, 0, 0], sp: 1, pc: 2 };
        assert_eq!(classify(Arch::X86_64, &[x86_read, waiting(426)]), Access::Unknown);
        assert_eq!(classify(a, &[openat(O_RDONLY), waiting(999)]), Access::Unknown, "a call not known");
        for nr in [57, 98, 22, 63, 73, 101, 115, 260, 137, 202, 207, 212] {
            assert_eq!(classify(a, &[openat(O_RDONLY), waiting(nr)]), Access::Read, "{nr}");
        }
        for nr in [202, 232, 0, 7, 35, 61] {
            assert_eq!(classify(Arch::X86_64, &[x86_read, waiting(nr)]), Access::Read, "{nr}");
        }
    }

    /// Past [`MAX_THREADS`] threads none is read, and the open cannot be told;
    /// a 32-bit program on arm64 uses the compat table, which this does not
    /// know.
    #[test]
    fn too_many_threads_or_a_32_bit_program_cannot_be_told() {
        assert_eq!(classify(Arch::Aarch64, &threads_or_too_many(MAX_THREADS + 1, || openat(O_RDONLY))), Access::Unknown);
        assert_eq!(classify(Arch::Aarch64, &threads_or_too_many(2, || openat(O_RDONLY))), Access::Read);
        // Its class from its auxiliary vector ([`arch_of_auxv`]).
        assert_eq!(arch_of_auxv(Arch::Aarch64, Some(&auxv(64, &VECTOR))), Arch::Aarch64);
        assert_eq!(arch_of_auxv(Arch::Aarch64, Some(&auxv(32, &VECTOR_32))), Arch::Other);
        assert_eq!(arch_of_auxv(Arch::Aarch64, Some(b"#!/bin/sh")), Arch::Other);
        assert_eq!(arch_of_auxv(Arch::Aarch64, None), Arch::Other);
        // On x86_64 a 32-bit call's number is caught as a call not known.
        assert_eq!(arch_of_auxv(Arch::X86_64, Some(&auxv(32, &VECTOR_32))), Arch::X86_64);
    }

    #[test]
    fn only_a_read_is_decided_as_one() {
        assert!(!Access::Read.writes());
        assert!(Access::Write.writes());
        assert!(Access::Unknown.writes());
    }

    /// What scripts may read (R-022) refuses an open that reads, as macOS
    /// refuses one whose flags hold FREAD, and lets a write-only one
    /// through: a read-only or read-write open reads, whatever else it
    /// asks, and so does a program's start; a write-only open and `creat`
    /// do not. An opener that could hide counts as one that reads, and so
    /// does any thread in an open that reads, where every thread is read.
    #[test]
    fn an_open_reads_unless_its_opens_are_write_only() {
        let a = Arch::Aarch64;
        for flags in [O_RDONLY, O_RDONLY | O_CLOEXEC, O_RDONLY | O_CREAT, O_RDONLY | O_TRUNC, O_RDWR, O_RDWR | O_CREAT | O_TRUNC, 0o3] {
            assert_eq!(classify_reads(a, &[openat(flags)]), Reads::Yes, "{flags:o}");
        }
        for flags in [O_WRONLY, O_WRONLY | O_CREAT | O_TRUNC, O_WRONLY | O_APPEND, O_WRONLY | 0xffff_ffff_0000_0000] {
            assert_eq!(classify_reads(a, &[openat(flags)]), Reads::No, "{flags:o}");
        }
        assert_eq!(classify_reads(a, &[waiting(221)]), Reads::Yes, "a program's start");
        let x = Arch::X86_64;
        let call = |nr, at: usize, flags| {
            let mut args = [0u64; 6];
            args[at] = flags;
            Thread::In { nr, args, sp: 1, pc: 2 }
        };
        assert_eq!(classify_reads(x, &[call(85, 1, 0o644)]), Reads::No, "creat");
        assert_eq!(classify_reads(x, &[call(2, 1, O_WRONLY)]), Reads::No);
        assert_eq!(classify_reads(x, &[call(257, 2, O_RDWR)]), Reads::Yes);
        // The strictest, where every thread is read; others waiting elsewhere
        // change nothing.
        assert_eq!(classify_reads(a, &[openat(O_WRONLY), openat(O_RDONLY)]), Reads::Yes);
        assert_eq!(classify_reads(a, &[Thread::Running, openat(O_WRONLY), waiting(98)]), Reads::No);
        // An opener that could hide: none in an open, an io_uring worker,
        // openat2, a thread that cannot be read, io_uring_enter, a table not
        // known.
        let worker = Thread::In { nr: 0, args: [0; 6], sp: 0, pc: 0 };
        for hidden in [
            vec![],
            vec![Thread::Running],
            vec![openat(O_WRONLY), worker],
            vec![openat(O_WRONLY), waiting(437)],
            vec![openat(O_WRONLY), Thread::Unreadable],
            vec![openat(O_WRONLY), waiting(426)],
        ] {
            assert_eq!(classify_reads(a, &hidden), Reads::Unknown, "{hidden:?}");
        }
        assert_eq!(classify_reads(Arch::Other, &[openat(O_WRONLY)]), Reads::Unknown);
        assert!(Reads::Yes.reads() && Reads::Unknown.reads() && !Reads::No.reads());
        // The thread fanotify names, alone.
        let all = || vec![openat(O_RDONLY)];
        assert_eq!(classify_reads(a, &opener_threads(Some(openat(O_WRONLY)), all)), Reads::No);
    }

    /// The thread fanotify names (`FAN_REPORT_TID`) is read alone, so
    /// another thread's open for writing of another file at the same moment
    /// no longer makes a read count as a write; where that thread is gone,
    /// every thread is read, the strictest taken, as before.
    #[test]
    fn the_named_thread_alone_is_read_or_every_thread_where_it_is_gone() {
        let a = Arch::Aarch64;
        let all = || vec![openat(O_RDONLY | O_CLOEXEC), openat(O_WRONLY | O_CREAT)];
        assert_eq!(classify(a, &opener_threads(Some(openat(O_RDONLY | O_CLOEXEC)), all)), Access::Read);
        assert_eq!(classify(a, &opener_threads(Some(openat(O_RDWR)), all)), Access::Write);
        // Gone, or none named: every thread.
        assert_eq!(opener_threads(None, all).len(), 2);
        assert_eq!(classify(a, &opener_threads(None, all)), Access::Write);
        // The named thread unreadable, or a kernel worker with no registers,
        // as an open made through io_uring is: not told, so taken as a write.
        assert_eq!(classify(a, &opener_threads(Some(Thread::Unreadable), all)), Access::Unknown);
        let worker = Thread::In { nr: 56, args: [0; 6], sp: 0, pc: 0 };
        assert_eq!(classify(a, &opener_threads(Some(worker), all)), Access::Unknown);
    }

    /// A thread read as running is read again, a pause between reads, while
    /// time allows: the daemon's own events, answered, wake every waiter of
    /// the opener's group a moment, so the first read can find the opener
    /// running though it waits in its open. Once it waits again its call is read.
    #[test]
    fn a_thread_read_as_running_is_read_again_until_it_waits_or_time_is_up() {
        let mut reads = vec![Thread::Running, Thread::Running, openat(O_RDONLY)].into_iter();
        let mut pauses = 0;
        let t = reread_while(|| reads.next().unwrap_or(Thread::Running), |t| *t == Thread::Running, || true, || pauses += 1);
        assert_eq!((t, pauses), (openat(O_RDONLY), 2));
        // Always running: read again only while time allows, then given as
        // running, which classify takes as no read, so not told.
        let (mut reads, mut checks) = (0, 0);
        let t = reread_while(
            || {
                reads += 1;
                Thread::Running
            },
            |t| *t == Thread::Running,
            || {
                checks += 1;
                checks <= 3
            },
            || {},
        );
        assert_eq!((t, reads), (Thread::Running, 4));
        assert_eq!(classify(Arch::Aarch64, &[t]), Access::Unknown);
        // Not running at the first read: read once.
        let mut reads = 0;
        let t = reread_while(
            || {
                reads += 1;
                openat(O_WRONLY)
            },
            |t| *t == Thread::Running,
            || true,
            || {},
        );
        assert_eq!((t, reads), (openat(O_WRONLY), 1));
    }

    /// The thread an event names waits in its open, so on a busy machine it
    /// is read until it has had its turn: a plain read of a start file was
    /// refused in a VM because its opener had none within a millisecond, or
    /// because the daemon itself had lost its own meanwhile. It is bounded
    /// all the same, and one never seen to wait still cannot be told.
    #[test]
    fn the_opener_is_read_until_it_has_had_its_turn() {
        let clock = std::cell::Cell::new(Duration::ZERO);
        let pass = |d: Duration| clock.set(clock.get() + d);
        // Its turn comes after `turn` of the daemon's sleeping; each read
        // costs the daemon `read`.
        let ask = |turn: Duration, read: Duration, within: Duration| {
            clock.set(Duration::ZERO);
            let slept = std::cell::Cell::new(Duration::ZERO);
            let mut reads = 0;
            let t = reread_named(
                || {
                    reads += 1;
                    pass(read);
                    if slept.get() >= turn { openat(O_RDONLY) } else { Thread::Running }
                },
                |t| *t == Thread::Running,
                within,
                || clock.get(),
                || {
                    slept.set(slept.get() + REREAD_PAUSE);
                    pass(REREAD_PAUSE);
                },
            );
            (classify(Arch::Aarch64, &[t]), reads)
        };
        let us = Duration::from_micros;
        assert_eq!(ask(us(5_000), us(20), REREAD_NAMED).0, Access::Read, "its turn after 5 ms");
        assert_eq!(ask(us(50), us(30_000), REREAD_NAMED), (Access::Read, 2), "the daemon held up for longer than its time");
        assert_eq!(ask(us(100), us(30_000), REREAD).0, Access::Read, "late too");
        let (told, reads) = ask(Duration::MAX, us(20), REREAD_NAMED);
        assert!(told == Access::Unknown && clock.get() < REREAD_NAMED + us(100) && reads > 200, "{told:?} {reads} {:?}", clock.get());
        assert_eq!(ask(Duration::MAX, us(30_000), REREAD), (Access::Unknown, 1 + REREADS));
    }

    /// A line of `/proc`'s for a thread in `openat` with `flags`.
    fn open_line(flags: u64) -> String {
        format!("{} 0xffffff9c 0xffffc0de {flags:#x} 0x0 0x0 0x0 0xffffd000 0xffffa000\n", crate::selfprotect::HOST_CALLS.unwrap().openat)
    }

    /// What [`first_look`] gives of a thread that has its turn after `turn`
    /// of the daemon's sleeping, whether it was asked for room, and how long
    /// the daemon slept.
    fn first(turn: Duration, session: bool, room: bool) -> (Option<bool>, bool, Duration) {
        let (slept, asked) = (std::cell::Cell::new(Duration::ZERO), std::cell::Cell::new(false));
        let look = first_look(
            || Look::of(Ok(if slept.get() >= turn { open_line(O_RDONLY) } else { "running\n".into() })),
            session,
            || {
                asked.set(true);
                room
            },
            || true,
            || slept.get(),
            || slept.set(slept.get() + REREAD_PAUSE),
        );
        (look.map(|l| l.running()), asked.get(), slept.get())
    }

    /// A session's open whose thread runs is put aside at once, the worker
    /// sleeping for none; without room it is read for the shorter time alone.
    /// One whose thread waits asks for no room.
    #[test]
    fn a_sessions_open_is_put_aside_at_its_first_look() {
        let ms = Duration::from_millis;
        assert_eq!(first(Duration::ZERO, true, true), (Some(false), false, Duration::ZERO));
        assert_eq!(first(ms(5), true, true), (None, true, Duration::ZERO));
        assert_eq!(first(ms(1) / 2, true, false), (Some(false), true, ms(1) / 2));
        let (running, _, slept) = first(ms(5), true, false);
        assert!(running == Some(true) && slept >= REREAD && slept < REREAD * 2, "{slept:?}");
    }

    /// One outside every session is never put aside, but read for the longer
    /// time.
    #[test]
    fn an_open_outside_every_session_is_never_put_aside() {
        let ms = Duration::from_millis;
        for room in [true, false] {
            assert_eq!(first(ms(15), false, room), (Some(false), false, ms(15)));
            let (running, asked, slept) = first(Duration::MAX, false, room);
            assert!(running == Some(true) && !asked && slept >= REREAD_NAMED && slept < REREAD_NAMED * 2, "{slept:?}");
        }
    }

    fn seen(line: Option<&str>, crowded: bool) -> Seen {
        let line = line.map(str::to_owned);
        Seen { arch: Arch::HOST, threads: vec![line.as_deref().map_or(Thread::Unreadable, parse)], line, crowded }
    }

    /// The opener is read when a rule first asks and never again. While its
    /// open is to be put aside each question is answered as for a read, which
    /// no rule acts on, and it is pending; asked nothing, it is not.
    #[test]
    fn an_opener_is_asked_of_once_and_pending_answers_as_a_read() {
        let reads = std::cell::Cell::new(0);
        let asked = Asked::new(|| {
            reads.set(reads.get() + 1);
            None
        });
        assert!(!asked.pending() && reads.get() == 0);
        assert_eq!((asked.access(), asked.reads(), asked.access_and_why(), asked.writes_guards(7)), (Access::Read, Reads::No, (Access::Read, None), false));
        assert!(asked.pending() && reads.get() == 1);
        let write = open_line(O_WRONLY);
        let asked = Asked::new(|| {
            reads.set(reads.get() + 1);
            Some(seen(Some(&write), false))
        });
        assert_eq!((asked.access(), asked.reads(), asked.access_and_why(), asked.writes_guards(7)), (Access::Write, Reads::No, (Access::Write, None), true));
        assert!(!asked.pending() && reads.get() == 2);
    }

    /// One judged with its thread still running cannot be told, whoever asks,
    /// and says whether the time or the places were short.
    #[test]
    fn an_opener_never_seen_waiting_is_judged_strictly() {
        for (crowded, why) in [(false, NEVER_WAITING), (true, NEVER_WAITING_CROWDED)] {
            let asked = Asked::new(|| Some(seen(Some("running\n"), crowded)));
            assert_eq!((asked.access_and_why(), asked.reads(), asked.writes_guards(7), asked.pending()), ((Access::Unknown, Some(why)), Reads::Unknown, true, false));
        }
        let hidden = Asked::new(|| Some(seen(None, true)));
        assert_eq!(hidden.access_and_why(), (Access::Unknown, Some("what its thread was doing could not be read")));
    }

    /// Guard's own files are judged by the named thread's own line from the
    /// same read, and strictly without one.
    #[test]
    fn an_open_of_guards_files_is_judged_by_the_same_read() {
        let writes = |line: Option<String>| Asked::new(|| Some(Seen { arch: Arch::HOST, threads: vec![openat(O_RDONLY)], line: line.clone(), crowded: false })).writes_guards(7);
        assert!(!writes(Some(open_line(O_RDONLY))));
        assert!(writes(Some(open_line(O_WRONLY))) && writes(Some("running\n".into())) && writes(None));
    }

    /// The fail-closed path, which others wait for, reads an opener for the
    /// shorter time alone, and both paths sleep between reads.
    #[test]
    fn the_fail_closed_path_reads_an_opener_briefly() {
        let me = squeeze(include_str!("opener.rs").split("#[cfg(test)]\nmod tests {").next().unwrap());
        for text in [
            "pub fn access_late(fd: i32, pid: u32, tid: Option<u32>, once: bool) -> Access { let (arch, seen) = opener_calls_late(fd, pid, tid, once);",
            "pub fn reads_late(fd: i32, pid: u32, tid: Option<u32>, once: bool) -> Reads { let (arch, seen) = opener_calls_late(fd, pid, tid, once);",
            "reread_late(|| thread(pid, tid), |t| *t == Some(Thread::Running), once, || began.elapsed(), || std::thread::sleep(REREAD_PAUSE))",
            "let within = if once { Duration::ZERO } else { REREAD };",
            "crate::outside::flags::look(fd, tid).unwrap_or_else(|| look(pid, tid))",
            "if let Some(told) = tid.and_then(|tid| crate::outside::flags::look(fd, tid)).and_then(|l| l.whole()) { return told; }",
            "let (arch, threads) = look.whole().unwrap_or_else(|| calls_in(",
        ] {
            assert_eq!(me.matches(text).count(), 1, "{text}");
        }
        let guards = squeeze(include_str!("selfprotect.rs"));
        assert_eq!(guards.matches("|l| l.as_deref().is_some_and(|l| l.trim_end() == \"running\"), once, || began.elapsed(),").count(), 1);
        assert_eq!(guards.matches("if let Some(told) = crate::outside::flags::look(fd, tid) { return told.writes_guards(tid); }").count(), 1);
        let daemon = include_str!("daemon.rs");
        let late = daemon.split("impl Responder for FailClosed {").nth(1).and_then(|r| r.split("\n}\n").next()).expect("the fail-closed path");
        assert_eq!(late.matches("exec || opener::access_late(w.fd, pid, Some(w.tid), self.once(w)).writes()").count(), 1);
        assert_eq!(squeeze(daemon).matches("fn once(&self, w: &Watch) -> bool { w.last || (w.brief && self.hierarchy.is_some() && self.in_session(").count(), 1);
        assert_eq!((late.matches("opener::access_late(w.fd, pid, Some(w.tid), self.once(w))").count(), late.matches("opener::reads_late(w.fd, pid, Some(w.tid), self.once(w))").count()), (2, 1));
        assert_eq!((late.matches("opener::access_late(").count(), late.matches("opener::reads_late(").count()), (2, 1));
        assert_eq!(daemon.matches("selfprotect::open_writes(w.fd, w.tid, self.once(w))").count(), 1);
        assert!(!daemon.contains("opener::access(") && !daemon.contains("opener::reads("));
    }

    /// An open that Guard's program told is judged by the flags the kernel
    /// opened it with, as `/proc` would have it, by every rule, whatever table
    /// its program's calls go by; it is never one to put aside.
    #[test]
    fn an_open_told_by_the_program_is_judged_by_its_flags() {
        for (flags, access, reads, guards) in [
            (0, Access::Read, Reads::Yes, false),
            (O_WRONLY, Access::Write, Reads::No, true),
            (2, Access::Write, Reads::Yes, true),
            (3, Access::Write, Reads::Yes, true),
            (O_TRUNC, Access::Write, Reads::Yes, true),
            (O_WRONLY | O_TRUNC, Access::Write, Reads::No, true),
            // As its own call is judged: making a file is a write among
            // Guard's own, and elsewhere is what its creation is judged as.
            (O_CREAT, Access::Read, Reads::Yes, true),
            (0o2000, Access::Read, Reads::Yes, true),
        ] {
            let l = Look::told(flags);
            assert!(!l.running());
            let (arch, threads) = l.whole().expect("told");
            assert_eq!((arch, classify(arch, &threads), classify_reads(arch, &threads), untold(arch, &threads)), (Arch::HOST, access, reads, None), "{flags:o}");
            assert_eq!(l.writes_guards(7), guards, "{flags:o}");
        }
        assert!(Look::of(Ok("56 0x0 0x0 0x0 0x0 0x0 0x0 0x1 0x1".into())).whole().is_none(), "what /proc says goes by its program's own table");
        let mut looks = 0;
        let seen = first_look(|| { looks += 1; Look::told(0) }, true, || panic!("no place is asked for"), || panic!("nor to read it again"), || REREAD, || {});
        assert!(seen.is_some() && looks == 1);
    }

    /// A thread that is not asleep has no call asked of it, since the kernel
    /// would keep the daemon until it is: it reads as running, to be looked at
    /// again. One asleep, one gone and one on a kernel with no `wchan` go by
    /// `syscall`, whose failures stay its own.
    #[test]
    fn only_a_sleeping_threads_call_is_read() {
        use std::io::{Error, ErrorKind};
        for awake in ["0", "0\n"] {
            let l = Look::of(Ok(line_asleep(|| Ok(awake.into()), || panic!("its call is not read")).unwrap()));
            assert!(l.running());
        }
        let call = "56 0x0 0x0 0x0 0x0 0x0 0x0 0x1 0x1\n";
        assert_eq!(line_asleep(|| Ok("fanotify_handle_event".into()), || Ok(call.into())).unwrap(), call);
        for e in [ErrorKind::NotFound, ErrorKind::PermissionDenied] {
            assert_eq!(line_asleep(|| Err(Error::from(e)), || Ok(call.into())).unwrap(), call);
            assert_eq!(line_asleep(|| Ok("do_wait".into()), || Err(Error::from(e))).unwrap_err().kind(), e);
        }
        // No other reader of the file, which would wait.
        for (name, text) in [("opener", include_str!("opener.rs")), ("selfprotect", include_str!("selfprotect.rs")), ("daemon", include_str!("daemon.rs")), ("procfs", include_str!("procfs.rs")), ("aside", include_str!("aside.rs"))] {
            let code: String = text.split("#[cfg(test)]\nmod tests {").next().unwrap().lines().filter(|l| !l.trim_start().starts_with("//")).collect();
            assert_eq!(code.matches("syscall\"").count(), usize::from(name == "opener"), "{name}");
        }
        assert_eq!(include_str!("selfprotect.rs").matches("|| crate::opener::call_line(tid, tid).ok(),").count(), 1);
    }

    /// The log tells a thread woken again and again from one that had no
    /// processor, and says nothing of either where that was not why.
    #[test]
    fn an_opener_never_seen_waiting_is_said_with_its_turns() {
        let t = |state, slept, preempted| Some(crate::procfs::Turns { state, slept, preempted });
        for why in [NEVER_WAITING, NEVER_WAITING_CROWDED] {
            assert_eq!(untold_words(why, t('S', 10, 1), t('R', 222, 5)), format!("{why} (its state now R; since it was put aside it slept 212 times and was put off its processor 4)"));
            assert_eq!(untold_words(why, None, t('R', 222, 5)), format!("{why} (its state now R)"));
            assert_eq!(untold_words(why, t('S', 10, 1), None), format!("{why} (its state could not be read)"));
        }
        for t0 in [Thread::Unreadable, Thread::Outside { sp: 0, pc: 0 }] {
            let why = untold(Arch::Aarch64, &[t0]).unwrap();
            assert_eq!(untold_words(why, t('S', 1, 1), t('R', 2, 2)), why);
        }
        let why = untold(Arch::Aarch64, &[]).unwrap();
        assert_eq!(untold_words(why, None, t('R', 2, 2)), why);
    }

    /// As the daemon ends an opener is read once and taken as it is, running
    /// or not; at any other time read again.
    #[test]
    fn a_last_answer_reads_the_opener_once() {
        for (once, reads) in [(true, 1), (false, 1 + REREADS)] {
            let (mut n, mut paused) = (0, 0);
            let seen = reread_late(|| { n += 1; Thread::Running }, |t| *t == Thread::Running, once, || REREAD, || paused += 1);
            assert_eq!((seen, n, paused), (Thread::Running, reads, reads - 1), "once {once}");
        }
    }

    /// After an opener read again no other is for as long again, whichever
    /// thread's share it is; an answer too short to have done so spends none.
    #[test]
    fn half_the_time_is_left_to_the_rest() {
        let (t, ms) = (std::time::Instant::now(), Duration::from_millis);
        let mut s = Share::default();
        assert!(s.free(t));
        s.answered(t, REREAD - Duration::from_nanos(1));
        assert!(s.free(t));
        s.answered(t, ms(1));
        assert!(!s.free(t + ms(2) - Duration::from_nanos(1)) && s.free(t + ms(2)));
        s.spent(t + ms(2), ms(7));
        assert!(!s.free(t + ms(15)) && s.free(t + ms(16)));
    }

    /// One killed while its open was put aside: its call cannot be told, so
    /// it counts as a write and as a read, and its records name the program
    /// and the users kept, and nothing of a process given its number since.
    /// While it lives `/proc` says, but what it no longer says by the answer
    /// is as kept.
    #[test]
    fn an_opener_killed_while_put_aside_is_judged_strictly_and_named() {
        let dead = Look::of(Err(None));
        assert!(!dead.running());
        assert_eq!(classify(Arch::HOST, &opener_threads(dead.named, Vec::new)), Access::Unknown);
        assert!(Access::Unknown.writes());
        assert_ne!(classify_reads(Arch::HOST, &[]), Reads::No);
        let ended = std::cell::Cell::new(false);
        let proc = StandIn { ended: &ended, exe: b"/usr/bin/other", asked: Default::default() };
        let users = |auid, euid| Some(Users { auid, euid });
        let kept = Facts { exe: "/usr/bin/cat".into(), uid: Some(7), users: users(8, 9) };
        assert_eq!(Facts::since(&kept, true, &proc, 4321, 4322, true), kept);
        assert!(proc.asked.borrow().is_empty(), "read of whoever has its number now");
        let now = Facts { exe: "/usr/bin/other".into(), uid: Some(1001), users: users(1000, 1002) };
        assert_eq!(Facts::since(&kept, false, &proc, 4321, 4322, true), now);
        assert_eq!(Facts::since(&kept, false, &proc, 4321, 4322, false), Facts { uid: None, users: None, ..now });
        ended.set(true);
        assert_eq!(Facts::since(&kept, false, &proc, 4321, 4322, true), kept, "killed since it was looked for");
        assert_eq!(Facts::since(&kept, true, &proc, 4321, 4322, false), Facts { uid: None, users: None, ..kept });
    }

    /// A refusal of an opener killed while its open was put aside is counted
    /// in its CI job's record, and its session's, by what was kept of it.
    #[test]
    fn a_killed_openers_refusal_is_counted_in_its_job() {
        let ended = std::cell::Cell::new(false);
        let proc = StandIn { ended: &ended, exe: b"/usr/bin/cat", asked: Default::default() };
        let kept = Facts::read(&proc, 4321, 4322, true);
        ended.set(true);
        let (mut sessions, mut jobs) = open_records();
        let tag = step();
        let refusal = Refusal { tag: &tag, rule: "R-026", path: b"/w/_temp/x.sh" };
        let (_, facts) = answer_and_note(|who| Facts::since(&kept, true, &proc, 4321, 4322, who), true, Some(refusal), false, || true, &mut sessions, &mut jobs);
        assert_eq!(facts.as_ref(), Some(&kept));
        assert_eq!(kept.users, Some(Users { auid: 1000, euid: 1002 }));
        assert_eq!(sessions.summary("4300.2", "enforce").unwrap().total, 1);
        let j = jobs.end(1001, "runner-1", "run 9 attempt 1 build", "enforce").unwrap();
        assert_eq!((j.total, j.shown[0].program.as_slice()), (1, &b"/usr/bin/cat"[..]));
    }

    fn squeeze(s: &str) -> String {
        s.lines().filter(|l| !l.trim_start().starts_with("//")).flat_map(str::split_whitespace).collect::<Vec<_>>().join(" ")
    }

    /// The worker's own steps for an open put aside, which only Linux builds:
    /// looked at between two messages, judged by what was read of it, put
    /// aside before anything decided for it is counted, told, kept or
    /// answered, and its descriptor closed where the watchdog answered it.
    #[test]
    fn the_worker_puts_an_open_aside_before_it_acts_on_it() {
        let daemon = squeeze(include_str!("daemon.rs"));
        for text in [
            "let ready = if aside_last || asides.borrow().is_empty() { None } else { steps.begin(\"a look at the opens put aside\"); let ready = asides.borrow_mut().next(steps.now(), opener::look); step_over!(); ready };",
            "aside_last = ready.is_some(); let asked = if ready.is_some() { None } else { turns.next(membership.drain.reached()) }; let idle = asides.borrow().wait(steps.now(), IDLE_DRAIN);",
            "(Some(r), _) => Ok(Msg::Event(r.put.key, r.put.tid, r.put.mask, r.put.read_ns)), (None, Some(asked)) => Ok(asked), (None, None) =>",
            "let taken = if ready.is_some() { watchdog.take_back(key) } else { watchdog.take(key) }; let Some(fd) = taken else { if let Some(r) = &ready { unsafe { libc::close(r.put.fd) }; }",
            "if !asides.borrow_mut().idle_drain(steps.now(), turns.left(behind, membership.drain.failed()), IDLE_DRAIN) { continue; } steps.begin(\"process events alone\"); behind = drain_once!(None)",
            "if ready.is_none() { if exec { counters.execs",
            "let Some(pid) = ready.as_ref().map_or(here, |r| Some(r.put.pid)) else {",
            "unreadable[usize::from(refuse)].add(); continue;",
            "let was = ready.as_ref().and_then(|r| r.gone(here, || procs.known(pid)).cloned()); let (tok, tag) = was.as_ref().map_or_else(|| procs.tag_thread(pid, tid), |w| (w.token, w.tag.clone()));",
            "let outer = tag.as_ref().map(policy::bulk::excluded_session); let turns = ready.as_ref().and_then(|r| r.put.turns); let (last_look, kept_facts) = ready.map(|r| ((r.look, r.moved), r.put.asker.facts)).unzip(); let last_look = std::cell::Cell::new(last_look);",
            "let (look, crowded) = match last_look.take() { Some(last) => last, None => { let began = Instant::now(); let due = if watchdog.ending() { began } else { key.0 }; asides.borrow_mut().first_look(outer, due, began, || opener::first(fd, pid, tid), || began.elapsed(), || std::thread::sleep(opener::REREAD_PAUSE))? } }; Some(opener::Seen::of(pid, tid, look, crowded))",
            "let read = |who| match &kept_facts { Some(f) => opener::Facts::since(f, was.is_some(), &opener::ProcFs, pid, tid, who), None => opener::Facts::read(&opener::ProcFs, pid, tid, who), }; let (ours, facts) = opener::answer_and_note(read, record.is_some()",
            "let parent = was.map_or_else(|| procs.parent_token(pid), |w| w.parent);",
            "let decision = 'decide: { if opener.pending() { break 'decide policy::Decision::ALLOW; } if let Some((d, path, held_at, why)) = held {",
            "if opener.pending() { break 'decide policy::Decision::ALLOW; } if p == Some(policy::CI_LOCATED)",
            "match (!opener.pending()).then(|| crate::disguise::open(",
            "} } }; if opener.pending() { if watchdog.put_aside(key) { let session = outer.unwrap_or_default().to_owned(); let facts = opener::Facts::read(&opener::ProcFs, pid, tid, true); let asker = crate::aside::Asker { token: tok, parent: procs.parent_token(pid), tag: tag.clone(), facts }; asides.borrow_mut().put(crate::aside::Put { key, fd, pid, tid, mask, read_ns, session, asker, turns: crate::procfs::turns_of(pid, tid) }, steps.now()); } else { unsafe { libc::close(fd) }; } step_over!(); continue; } if let (Some(s), Some(t), Some(n)) = (&own_ground, tag.as_ref(), notes.as_mut()) { n.folders.tell(t, s, decision); } if let Some((x, name)) = named.filter(|(x, _)| x.decision == decision) && crate::disguise::told_open(&x, &name) { log.info(crate::disguise::capped_line(&x.tag.session)); } let canary_decoy =",
            "if let Some(n) = asides.borrow_mut().untold.said(Instant::now()) { log.info(logging::not_told_line(n)); }",
            "let asides = std::cell::RefCell::new(crate::aside::Asides::new(config.deadline));",
            "for (refused, counted) in unreadable.iter_mut().enumerate() { if let Some(n) = counted.said(Instant::now()) { log.info(logging::unreadable_thread_line(n, refused == 1)); } }",
            "let counts = [unreadable[1].pending(), unreadable[0].pending(), asides.borrow().untold.pending()]; ending.say_last(move || { let lines = logging::last_lines(watchdog.unswept(), counts.each_ref().map(|n| n.swap(0, Ordering::Relaxed))); lines.iter().for_each(|l| log.info(l)); !lines.is_empty() });",
            "opener::Asked::new(",
            ".first_look(",
            "Err(mpsc::RecvTimeoutError::Disconnected) => { crate::watchdog::end_daemon( &ending, || log.info(\"nothing reads",
        ] {
            assert_eq!(daemon.matches(text).count(), 1, "{text}");
        }
    }

    /// In the all-threads fallback a thread gone since its folder was
    /// listed counts as nothing, not the opener, which waits for the
    /// answer; one still running once read again counts as one whose access
    /// cannot be told, failing closed, rather than being passed over: so a
    /// write by a thread caught running is never let through beside another
    /// thread's read.
    #[test]
    fn a_thread_still_running_in_the_fallback_cannot_be_told() {
        assert_eq!(fallback_thread(|| None, || true, || {}), Thread::Running);
        let (mut checks, mut reads) = (0, 0);
        let t = fallback_thread(
            || {
                reads += 1;
                Some(Thread::Running)
            },
            || {
                checks += 1;
                checks <= 2
            },
            || {},
        );
        assert_eq!(t, Thread::Unreadable);
        assert_eq!(reads, 3);
        let mut reads = vec![Some(Thread::Running), Some(openat(O_WRONLY | O_CREAT))].into_iter();
        assert_eq!(fallback_thread(|| reads.next().flatten(), || true, || {}), openat(O_WRONLY | O_CREAT));
        // Beside another thread's read, one still running makes it untold.
        let a = Arch::Aarch64;
        assert_eq!(classify(a, &[openat(O_RDONLY), fallback_thread(|| Some(Thread::Running), || false, || {})]), Access::Unknown);
        assert_eq!(classify(a, &[openat(O_RDONLY), fallback_thread(|| None, || true, || {})]), Access::Read);
    }

    /// A stand-in `/proc` with the process 4321, whose thread 4322 waits in
    /// its open, and whose every file is gone once `ended` is set, as a
    /// refused `cat`'s are once answered. It notes each path asked.
    struct StandIn<'a> {
        ended: &'a std::cell::Cell<bool>,
        exe: &'a [u8],
        asked: std::cell::RefCell<Vec<String>>,
    }

    impl Files for StandIn<'_> {
        fn link(&self, path: &str) -> Option<std::ffi::OsString> {
            use std::os::unix::ffi::OsStringExt;
            self.asked.borrow_mut().push(path.to_owned());
            let exe = matches!(path, "/proc/4321/exe" | "/proc/4321/task/4322/exe");
            (exe && !self.ended.get()).then(|| std::ffi::OsString::from_vec(self.exe.to_vec()))
        }

        fn bytes(&self, path: &str) -> Option<Vec<u8>> {
            self.asked.borrow_mut().push(path.to_owned());
            if self.ended.get() {
                return None;
            }
            match path {
                "/proc/4321/status" | "/proc/4321/task/4322/status" => Some(b"Name:\tcat\nTgid:\t4321\nPid:\t4322\nUid:\t1001\t1002\t1002\t1002\nGid:\t1001\t1001\t1001\t1001\n".to_vec()),
                "/proc/4321/loginuid" | "/proc/4321/task/4322/loginuid" => Some(b"1000".to_vec()),
                _ => None,
            }
        }
    }

    fn step() -> AgentTag {
        AgentTag { kind: model::AgentKind::CiStep, session: "4300.2".into(), root_token: crate::procs::token(4300, 2), outer: None }
    }

    /// The sessions and jobs a step of a self-hosted runner's job has open:
    /// the step's own session, and its job's record for the account 1001.
    fn open_records() -> (Sessions, Jobs) {
        let mut sessions = Sessions::default();
        sessions.add("4300.2", 4290, 77, crate::wire::Job::default(), Vec::new(), Vec::new(), false);
        let mut jobs = Jobs::default();
        assert!(jobs.start(1001, "runner-1", "run 9 attempt 1 build").is_ok());
        (sessions, jobs)
    }

    /// The fault a step's log showed under load: a refused `cat` ended as
    /// soon as it was answered, and its program and its account, read only
    /// after the answer, were gone, so the step's record named no program
    /// and the job's record dropped the refusal, which could let the
    /// completed hook say nothing was refused. Read while the opener still
    /// waits, both are kept, from the waiting thread's own entries.
    #[test]
    fn a_refused_openers_facts_are_read_before_its_answer_lets_it_end() {
        let ended = std::cell::Cell::new(false);
        let proc = StandIn { ended: &ended, exe: b"/usr/bin/cat", asked: Default::default() };
        let (mut sessions, mut jobs) = open_records();
        let tag = step();
        let refusal = Refusal { tag: &tag, rule: "R-026", path: b"/home/runner/work/_temp/x.sh" };
        let answer = || {
            ended.set(true);
            true
        };
        let (ours, facts) = answer_and_note(|who| Facts::read(&proc, 4321, 4322, who), true, Some(refusal), false, answer, &mut sessions, &mut jobs);
        assert!(ours && ended.get());
        let s = sessions.summary("4300.2", "enforce").unwrap();
        assert_eq!((s.total, s.shown[0].program.as_slice()), (1, &b"/usr/bin/cat"[..]), "the session's record names the program");
        let j = jobs.end(1001, "runner-1", "run 9 attempt 1 build", "enforce").unwrap();
        assert_eq!(j.total, 1, "the job's record counted the refusal");
        assert_eq!(j.shown[0].program, b"/usr/bin/cat");
        assert_eq!(facts, Some(Facts { exe: "/usr/bin/cat".into(), uid: Some(1001), users: Some(Users { auid: 1000, euid: 1002 }) }));
        // From the waiting thread's own entries, `status` read once.
        assert_eq!(*proc.asked.borrow(), ["/proc/4321/task/4322/exe", "/proc/4321/task/4322/status", "/proc/4321/task/4322/loginuid"]);
    }

    /// A program whose path is not UTF-8 is still named, each byte that is
    /// not shown as U+FFFD, and one that could not be read at all is named
    /// as a path that could not be is, never left empty; so is an empty link.
    #[test]
    fn a_program_not_utf8_or_not_read_is_still_named() {
        let ended = std::cell::Cell::new(false);
        let proc = StandIn { ended: &ended, exe: b"/opt/caf\xe9/cat", asked: Default::default() };
        assert_eq!(Facts::read(&proc, 4321, 4322, false).exe, "/opt/caf\u{fffd}/cat");
        ended.set(true);
        let gone = Facts::read(&proc, 4321, 4322, true);
        assert_eq!(gone, Facts { exe: crate::telling::UNKNOWN.into(), uid: None, users: Some(Users { auid: u32::MAX, euid: u32::MAX }) });
        assert_eq!(program(None), "(unknown)");
        assert_eq!(program(Some(std::ffi::OsString::new())), "(unknown)");
        assert_eq!(program(Some("/usr/bin/cat".into())), "/usr/bin/cat");
    }

    /// The program is read for every recorded open, a developer's own read
    /// of a credential among them, and the users for a refusal in a session
    /// alone; an open not recorded reads nothing. An open the watchdog has
    /// answered already is noted nowhere, as before.
    #[test]
    fn only_what_the_records_need_is_read_and_only_the_workers_answer_noted() {
        let ended = std::cell::Cell::new(false);
        let proc = StandIn { ended: &ended, exe: b"/usr/bin/cat", asked: Default::default() };
        let (mut sessions, mut jobs) = open_records();
        let (ours, facts) = answer_and_note(|who| Facts::read(&proc, 4321, 4322, who), false, None, false, || true, &mut sessions, &mut jobs);
        assert_eq!((ours, facts), (true, None));
        assert!(proc.asked.borrow().is_empty());
        let (ours, facts) = answer_and_note(|who| Facts::read(&proc, 4321, 4322, who), true, None, false, || true, &mut sessions, &mut jobs);
        assert_eq!((ours, facts), (true, Some(Facts { exe: "/usr/bin/cat".into(), uid: None, users: None })));
        assert_eq!(*proc.asked.borrow(), ["/proc/4321/task/4322/exe"]);
        let tag = step();
        let refusal = Refusal { tag: &tag, rule: "R-026", path: b"/w/_temp/y" };
        let (ours, facts) = answer_and_note(|who| Facts::read(&proc, 4321, 4322, who), true, Some(refusal), false, || false, &mut sessions, &mut jobs);
        assert_eq!((ours, facts), (false, None));
        assert_eq!(sessions.summary("4300.2", "enforce").unwrap().total, 0);
        assert_eq!(jobs.end(1001, "runner-1", "run 9 attempt 1 build", "enforce").unwrap().total, 0);
    }

    /// A refusal a foothold switch set to told lets through in a session of
    /// code from outside is a block too (`feed::block_of`), so its users are
    /// read, as a refusal's are, for the block; nothing is noted as refused.
    #[test]
    fn a_told_block_has_its_users_read_and_nothing_noted() {
        let ended = std::cell::Cell::new(false);
        let proc = StandIn { ended: &ended, exe: b"/usr/bin/cat", asked: Default::default() };
        let (mut sessions, mut jobs) = open_records();
        let (ours, facts) = answer_and_note(|who| Facts::read(&proc, 4321, 4322, who), true, None, true, || true, &mut sessions, &mut jobs);
        assert!(ours);
        assert!(facts.expect("facts").users.is_some(), "its users read, for the block");
        assert_eq!(sessions.summary("4300.2", "enforce").unwrap().total, 0, "nothing noted as refused");
    }

    /// An auxiliary vector as the kernel keeps it for a program, its pairs
    /// of `elf_addr_t` (`create_elf_tables` in `fs/binfmt_elf.c`, Linux
    /// 6.8): 64-bit words for a 64-bit program, 32-bit through the compat
    /// loader (`fs/compat_binfmt_elf.c`), then `AT_NULL` and zeroes, as
    /// `/proc/PID/auxv` gives it, read as 64-bit words up to that end
    /// (`auxv_read` in `fs/proc/base.c`).
    fn auxv(bits: u32, pairs: &[(u64, u64)]) -> Vec<u8> {
        let mut words: Vec<u8> = Vec::new();
        for &(k, v) in pairs.iter().chain([(0, 0)].iter()) {
            if bits == 64 {
                words.extend(k.to_ne_bytes());
                words.extend(v.to_ne_bytes());
            } else {
                words.extend(u32::try_from(k).unwrap().to_ne_bytes());
                words.extend(u32::try_from(v).unwrap().to_ne_bytes());
            }
        }
        // As read: whole 16-byte steps, up to the first whose first word
        // is 0, the rest of the kernel's array being zeroes.
        words.resize(words.len().div_ceil(16) * 16 + 16, 0);
        let end = words.as_chunks::<16>().0.iter().position(|c| c[..8] == [0; 8]).unwrap();
        words.truncate((end + 1) * 16);
        words
    }

    /// What a program's start gives it on arm64, in its order: the vDSO,
    /// then hardware capabilities, the page size, the clock's tick, the
    /// program headers and its entry.
    const VECTOR: [(u64, u64); 6] = [(33, 0xffff_a7f0_0000), (16, 0x8fff), (6, 4096), (17, 100), (3, 0xaaaa_c000_0040), (9, 0xaaaa_c000_1000)];
    /// The same for a 32-bit program, its addresses below 4 GiB.
    const VECTOR_32: [(u64, u64); 6] = [(16, 0x3f_b0d7), (6, 4096), (17, 100), (3, 0x1_0034), (9, 0x1_0500), (25, 0xffff_0fd0)];

    /// A stand-in `/proc` for the thread 4322 of the process 4321, whose
    /// auxiliary vector is `auxv`, noting each path asked.
    struct Vectors {
        auxv: Vec<u8>,
        asked: std::cell::RefCell<Vec<String>>,
    }

    impl Files for Vectors {
        fn link(&self, path: &str) -> Option<std::ffi::OsString> {
            self.asked.borrow_mut().push(path.to_owned());
            None
        }

        fn bytes(&self, path: &str) -> Option<Vec<u8>> {
            self.asked.borrow_mut().push(path.to_owned());
            matches!(path, "/proc/4321/task/4322/auxv" | "/proc/4321/auxv").then(|| self.auxv.clone())
        }
    }

    /// The table a process's calls are read with comes from its auxiliary
    /// vector, which the kernel keeps for it, and never from its program:
    /// an open of `/proc/PID/exe` opens the program's file on the marked
    /// file system, raising this daemon's own permission event, which only
    /// the reader answers, and so hung the machine from the fail-closed
    /// path (the polkit late case). The waiting thread's own vector is
    /// read, which is its process's.
    #[test]
    fn the_table_is_read_from_the_auxiliary_vector_never_the_program() {
        let proc = Vectors { auxv: auxv(64, &VECTOR), asked: Default::default() };
        assert_eq!(table_of(&proc, Arch::Aarch64, 4321, Some(4322)), Arch::Aarch64);
        assert_eq!(*proc.asked.borrow(), ["/proc/4321/task/4322/auxv"]);
        let proc = Vectors { auxv: auxv(32, &VECTOR_32), asked: Default::default() };
        assert_eq!(table_of(&proc, Arch::Aarch64, 4321, None), Arch::Other, "a 32-bit program uses the compat table");
        assert_eq!(*proc.asked.borrow(), ["/proc/4321/auxv"]);
        // On x86_64 nothing is read: a 32-bit call is caught by its number.
        let proc = Vectors { auxv: Vec::new(), asked: Default::default() };
        assert_eq!(table_of(&proc, Arch::X86_64, 4321, Some(4322)), Arch::X86_64);
        assert!(proc.asked.borrow().is_empty());
    }

    /// A vector is a 64-bit program's only if, read as 64-bit pairs, it
    /// holds the page size, which every program's start gives, never 0. A
    /// 32-bit vector read so never does: each 64-bit word holds two 32-bit
    /// ones, so a key of 6 would need a page size of 0. One that cannot be
    /// read, or holds no page size, uses a table not known here, so its
    /// opens cannot be told.
    #[test]
    fn a_vector_tells_a_64_bit_program_from_a_32_bit_one() {
        let a = Arch::Aarch64;
        assert_eq!(arch_of_auxv(a, Some(&auxv(64, &VECTOR))), Arch::Aarch64);
        assert_eq!(arch_of_auxv(a, Some(&auxv(64, &VECTOR[2..3]))), Arch::Aarch64, "the page size alone");
        assert_eq!(arch_of_auxv(a, Some(&auxv(32, &VECTOR_32))), Arch::Other);
        // Every 32-bit vector a page size could put in a 64-bit key's place.
        for at in 0..4 {
            let mut v = VECTOR_32.to_vec();
            v.insert(at, (6, 0x1000));
            assert_eq!(arch_of_auxv(a, Some(&auxv(32, &v))), Arch::Other, "{at}");
        }
        for odd in [Vec::new(), auxv(64, &[]), auxv(64, &[(6, 0)]), auxv(64, &VECTOR[..2]), auxv(64, &VECTOR)[..20].to_vec()] {
            assert_eq!(arch_of_auxv(a, Some(&odd)), Arch::Other, "{odd:?}");
        }
        assert_eq!(arch_of_auxv(a, None), Arch::Other);
        // After the end nothing counts.
        let mut after = auxv(64, &VECTOR[..1]);
        after.extend(auxv(64, &VECTOR[2..3]));
        assert_eq!(arch_of_auxv(a, Some(&after)), Arch::Other);
        assert_eq!(arch_of_auxv(Arch::X86_64, None), Arch::X86_64);
    }

    /// What scripts read (R-022) and the access of an open are read alike:
    /// the threads first, then the table, from the waiting thread's
    /// auxiliary vector and never from the program. The fail-closed path
    /// asks `reads` on the watchdog's thread, where an open of the program
    /// would wait for good on this daemon's own answer, which only the
    /// reader gives (the merge of R-022 with the deadlock fix).
    #[test]
    fn reads_and_access_take_the_table_from_the_vector_never_the_program() {
        let proc = Vectors { auxv: auxv(64, &VECTOR), asked: Default::default() };
        let (arch, seen) = calls_in(&proc, Arch::Aarch64, 4321, Some(4322), || {
            proc.asked.borrow_mut().push("the threads".to_owned());
            vec![openat(O_WRONLY | O_CLOEXEC)]
        });
        assert_eq!(*proc.asked.borrow(), ["the threads", "/proc/4321/task/4322/auxv"], "nothing but the threads and the vector is read");
        assert_eq!(classify_reads(arch, &seen), Reads::No, "a 64-bit program's write-only open does not read");
        let proc = Vectors { auxv: auxv(32, &VECTOR_32), asked: Default::default() };
        let (arch, seen) = calls_in(&proc, Arch::Aarch64, 4321, None, || vec![openat(O_WRONLY | O_CLOEXEC)]);
        assert_eq!(*proc.asked.borrow(), ["/proc/4321/auxv"]);
        assert_eq!(classify_reads(arch, &seen), Reads::Unknown, "a 32-bit program's open cannot be told, so it counts as a read");
        let proc = Vectors { auxv: Vec::new(), asked: Default::default() };
        assert_eq!(calls_in(&proc, Arch::X86_64, 4321, Some(4322), Vec::new).0, Arch::X86_64);
        assert!(proc.asked.borrow().is_empty(), "on x86_64 nothing is read");
    }

    /// On the late path, root's read of a PAM file is let through whenever its
    /// thread shows a read, its table read from its vector; a 32-bit program's
    /// is still refused.
    #[test]
    fn roots_pam_read_on_the_late_path_is_still_let_through() {
        let read = |vector: Vec<u8>| {
            let proc = Vectors { auxv: vector, asked: Default::default() };
            crate::decide::late_planting(Some(b"/etc/pam.d/sudo"), || classify(table_of(&proc, Arch::Aarch64, 4321, Some(4322)), &[openat(O_RDONLY | O_CLOEXEC)]), || false)
        };
        assert!(!read(auxv(64, &VECTOR)), "let through");
        assert!(read(auxv(32, &VECTOR_32)), "a 32-bit program's open cannot be told");
        assert!(read(Vec::new()), "nor one whose vector was not read");
    }

    /// 32-bit ARM's calls that open or run a file, or may, by its table
    /// (`arch/arm/tools/syscall.tbl`, Linux 6.8).
    const ARM32_OPENS: [(i64, &str); 15] = [
        (5, "open"),
        (8, "creat"),
        (11, "execve"),
        (21, "mount"),
        (51, "acct"),
        (86, "uselib"),
        (87, "swapon"),
        (131, "quotactl"),
        (322, "openat"),
        (371, "open_by_handle_at"),
        (387, "execveat"),
        (426, "io_uring_enter"),
        (428, "open_tree"),
        (430, "fsopen"),
        (437, "openat2"),
    ];

    /// The numbers arm64's table reads as an open or a program's start,
    /// with what 32-bit ARM's gives each: no call there, `fcntl64`,
    /// `clock_nanosleep` and `socket`, by the same table.
    const ARM64_OPENS_IN_ARM32: [(i64, &str); 4] = [(56, "(none)"), (221, "fcntl64"), (265, "clock_nanosleep"), (281, "socket")];

    /// A 32-bit process can replace its vector with one that reads as 64-bit,
    /// and its calls are then read by arm64's table. None of 32-bit ARM's calls
    /// that open or run a file has a number that table reads as an open or a
    /// start, so whatever its registers hold, read-only flags, write flags or
    /// anything, its opening thread's call cannot be told, and the open counts
    /// as a write. Both tables are held here: a number added to arm64's opens
    /// in `call` fails the second half, and one that met a 32-bit open fails
    /// the first.
    #[test]
    fn no_32_bit_arm_open_reads_as_an_open_by_arm64s_table() {
        for (nr, name) in ARM32_OPENS {
            for args in [[0; 6], [O_WRONLY; 6], [O_RDWR | O_TRUNC; 6], [u64::MAX; 6]] {
                let t = Thread::In { nr, args, sp: 0xff00_0000, pc: 0x1_0000 };
                assert_eq!(classify(Arch::Aarch64, &[t]), Access::Unknown, "{name} ({nr}) with {args:x?}");
            }
        }
        let read_as_open: Vec<i64> = (0..1024).filter(|&nr| classify(Arch::Aarch64, &[Thread::In { nr, args: [0; 6], sp: 1, pc: 2 }]) == Access::Read).collect();
        assert_eq!(read_as_open, ARM64_OPENS_IN_ARM32.map(|(nr, _)| nr), "arm64's opens and starts changed: check them against 32-bit ARM's table");
        for (nr, arm32) in ARM64_OPENS_IN_ARM32 {
            assert!(ARM32_OPENS.iter().all(|(o, _)| *o != nr), "{nr}, {arm32} in 32-bit ARM's table, is no open there");
        }
    }

    #[test]
    fn a_refusal_names_the_file_opened_or_the_program_run() {
        let file = Target::File { path: "/home/dev/.aws/credentials".into(), alias_of: None };
        assert_eq!(refused_path(&file), b"/home/dev/.aws/credentials");
        let run = Target::Process(model::ProcessInfo { pid: 9, token: crate::procs::token(9, 0), path: "/usr/bin/sudo".into(), signing_id: None, team_id: None, code: None });
        assert_eq!(refused_path(&run), b"/usr/bin/sudo");
        assert_eq!(refused_path(&Target::Socket { path: "/run/x.sock".into(), alias_of: None }), b"");
    }
}
