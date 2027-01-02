//! The processes already running when `guardd` starts, read from the
//! process table, so that a restart does not release a session in progress
//! (`lineage::Tracker::seed`). The table is read after the client has
//! subscribed: the tracker keeps every change an event makes until then and
//! makes them again over what is read here, so no event is lost and none is
//! overwritten.
//!
//! Each process is read as Endpoint Security would report its exec: its
//! audit token (`pid_token`), parent, executable, the code identity of the
//! image it runs, and the environment it was started with. The read has a
//! time budget ([`BUDGET`]), so that a stalled volume cannot keep every
//! running process unknown for long.

use std::ffi::{CStr, OsStr, c_char, c_int, c_uint, c_void};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::ptr;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use lineage::{Running, Seeded, Tracker};
use model::ProcessToken;

use super::{lock, pid_token};
use crate::record;

/// From <sys/proc_info.h>: the process has called exec since its fork.
const PROC_FLAG_EXEC: u32 = 0x4000;
/// How many times a process that changes while it is read is read again.
const ATTEMPTS: usize = 3;

/// How long the seed may spend reading the process table. Until it is done
/// every running process is unknown, judged as outside any session, so a
/// read held by a stalled volume must not stretch that window. Seeds in the
/// test VMs took 0.85 s to 3.9 s for 450 to 575 processes when every code
/// identity was read from its file on disk; now only an interpreter's
/// script, and an identity the kernel cannot give, are. Five seconds leaves
/// that room, and the changes kept meanwhile, hundreds in those runs, stay
/// far below `lineage::MAX_KEPT`. A process not read in time is left out,
/// as one that cannot be read is.
const BUDGET: Duration = Duration::from_secs(5);

/// Read the process table and seed the tracker with it, saying on standard
/// error what was done.
pub(super) fn seed(tracker: &Mutex<Tracker>) {
    model::stderr_line!("{}", seed_from(tracker, all_pids, BUDGET));
}

/// As [`seed`], with the listeners a listing found just before, marked as the
/// seed rebuilds the tree, so a listener's children already running are judged
/// as they would have been seen to start (`lineage::Tracker::seed_listening`).
pub(super) fn seed_listening(tracker: &Mutex<Tracker>, listeners: &[lineage::Listener]) {
    let line = seed_from_listing(tracker, all_pids, BUDGET, Some(listeners));
    model::stderr_line!("{line}; {} listener(s) beyond loopback marked from the listing before it", listeners.len());
}

/// Seed the tracker with the processes `list` names, read for at most
/// `budget`, and give the line that says what was done. A listing that
/// fails is tried once more. If that fails too, the tracker is seeded with
/// nothing, so that it stops keeping changes, and the line is a warning;
/// `guardd` carries on, as a restart would not mend it.
fn seed_from(tracker: &Mutex<Tracker>, list: impl FnMut() -> io::Result<Vec<libc::pid_t>>, budget: Duration) -> String {
    seed_from_listing(tracker, list, budget, None)
}

/// [`seed_from`], with a listing's listeners or none.
fn seed_from_listing(
    tracker: &Mutex<Tracker>,
    mut list: impl FnMut() -> io::Result<Vec<libc::pid_t>>,
    budget: Duration,
    listeners: Option<&[lineage::Listener]>,
) -> String {
    let started = Instant::now();
    let pids = match list().or_else(|_| list()) {
        Ok(pids) => pids,
        Err(e) => {
            lock(tracker).seed(&[]);
            return unlisted(&e);
        }
    };
    let table = read_table(pids, started + budget);
    let seeded = {
        let mut t = lock(tracker);
        t.note_orphans(table.orphans.iter().copied());
        match listeners {
            Some(l) => t.seed_listening(&table.running, model::AgentKind::Exposed, l),
            None => t.seed(&table.running),
        }
    };
    start_line(&seeded, &table, budget, started.elapsed())
}

/// The start-up line that says what the seed did.
fn start_line(seeded: &Seeded, table: &Table, budget: Duration, took: Duration) -> String {
    let meanwhile = match seeded.replayed {
        Some(n) => format!("{n} change(s) events made meanwhile were made again over them"),
        None => format!(
            "more than {} changes came meanwhile, so processes were added only where no event had recorded them",
            lineage::MAX_KEPT
        ),
    };
    format!(
        "guardd: {} processes already running added to the tree, {} of them in sessions, {} of them sessions' roots; \
         {} not read within the {budget:?} budget, so judged outside any session; \
         {} code identities read from their files, as the kernel could not give them; {meanwhile}; {} ms.",
        seeded.added,
        seeded.tagged,
        seeded.roots,
        table.skipped,
        table.from_disk,
        took.as_millis()
    )
}

/// The warning when the process table could not be listed, twice.
fn unlisted(e: &io::Error) -> String {
    format!(
        "guardd: WARNING, the running processes could not be listed ({e}), so the sessions already running could not \
         be rebuilt: until they end, their processes are judged as outside any session. Agents started from now on \
         are tracked."
    )
}

/// What was read of the process table within the budget.
#[derive(Debug, Default)]
struct Table {
    running: Vec<Running>,
    /// Processes not read before the budget ran out.
    skipped: usize,
    /// Processes whose code identity was read from the file on disk, as the
    /// kernel could not give it.
    from_disk: usize,
    /// Processes launchd is the parent of that are in another process's
    /// group ([`is_orphan`], `lineage::Tracker::note_orphans`).
    orphans: Vec<model::ProcessKey>,
}

impl Table {
    fn take(&mut self, outcome: Outcome) {
        if let Some((r, from_disk, orphan)) = outcome {
            self.from_disk += usize::from(from_disk);
            if orphan {
                self.orphans.push(r.token.key);
            }
            self.running.push(r);
        }
    }
}

/// Whether a process was left to launchd by a parent that ended. launchd
/// starts each program in its own group, 1, and the program then leads one
/// of its own; no process outside launchd's session can join group 1.
fn is_orphan(ppid: u32, pgid: u32, pid: u32) -> bool {
    ppid == 1 && pgid != pid && pgid != 1
}

/// One process as read: whole, with whether its code identity came from its
/// file and whether it is an orphan ([`Table::orphans`]); or None, if it was
/// gone, unreadable, or changing as it was read.
type Outcome = Option<(Running, bool, bool)>;

/// A signing identifier and a team ID, each if the code has one.
type Identity = (Option<String>, Option<String>);

/// A process as the kernel describes it, with what is left to read from the
/// disk: an interpreter's script, and a code identity the kernel did not
/// give.
struct Partial {
    running: Running,
    /// The interpreter's script argument as given, and, for a relative one,
    /// the working directory it names a file from.
    arg: Option<String>,
    cwd: Option<String>,
    /// Whether `running` holds the identity of the image it runs.
    identified: bool,
    /// Whether it is an orphan ([`Table::orphans`]).
    orphan: bool,
}

/// Read the processes `pids` names until `deadline`. The reads run on a
/// thread of their own, so that one held by a stalled volume holds only
/// that thread, which is left to finish or block alone.
fn read_table(pids: Vec<libc::pid_t>, deadline: Instant) -> Table {
    let total = pids.len();
    let pids: Arc<[libc::pid_t]> = pids.into();
    let mut table = Table::default();
    let mut answered = 0;
    let mut take = |o: Outcome| {
        answered += 1;
        table.take(o);
    };
    let (tx, rx) = mpsc::channel();
    let theirs = Arc::clone(&pids);
    let spawned = thread::Builder::new()
        .name("seed".to_owned())
        .spawn(move || read_all(&theirs, deadline, &mut |o| tx.send(o).is_ok()));
    if spawned.is_ok() {
        while let Ok(o) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            take(o);
        }
        // What was read as the budget ran out is kept.
        rx.try_iter().for_each(&mut take);
    } else {
        // With no thread to be had, read here, stopping between reads.
        read_all(&pids, deadline, &mut |o| {
            take(o);
            true
        });
    }
    table.skipped = total.saturating_sub(answered);
    table
}

/// Read each process, giving each to `send` as it is done, until `deadline`
/// or until `send` takes no more. What needs no disk comes first, for every
/// process: all the kernel holds, the code identity of the image it runs
/// among it, so a process that runs no interpreter's script and whose
/// identity the kernel gives, as for any executable with a team ID, is done
/// then. What needs the disk comes after: interpreters' scripts first, as
/// they may be script agents' roots, then the identities the kernel did not
/// give.
fn read_all(pids: &[libc::pid_t], deadline: Instant, send: &mut dyn FnMut(Outcome) -> bool) {
    let in_time = || Instant::now() < deadline;
    let mut args = vec![0u8; arg_max()];
    let mut later = Vec::new();
    for &pid in pids {
        if !in_time() {
            return;
        }
        let outcome = match read(pid, &mut args) {
            Some(p) if p.arg.is_some() || !p.identified => {
                later.push(p);
                continue;
            }
            Some(p) => Some((p.running, false, p.orphan)),
            None => None,
        };
        if !send(outcome) {
            return;
        }
    }
    later.sort_by_key(|p| p.arg.is_none());
    for p in later {
        let Some(outcome) = finish(p, &in_time) else {
            return;
        };
        if !send(outcome) {
            return;
        }
    }
}

/// Read what `p` needs from the disk; None if the budget runs out first.
fn finish(mut p: Partial, in_time: &dyn Fn() -> bool) -> Option<Outcome> {
    if let Some(arg) = &p.arg {
        if !in_time() {
            return None;
        }
        (p.running.script, p.running.real_script) = script(arg, p.cwd.as_deref());
    }
    if p.identified {
        return Some(Some((p.running, false, p.orphan)));
    }
    if !in_time() {
        return None;
    }
    let token = p.running.token;
    (p.running.signing_id, p.running.team_id) = file_identity(token);
    // The image may have changed while its file was read.
    let same = pid_token(token.key.pid as libc::pid_t).is_some_and(|now| same_image(&now, &token));
    Some(same.then_some((p.running, true, p.orphan)))
}

/// Whether two tokens name one image of one process: the same key.
fn same_image(a: &ProcessToken, b: &ProcessToken) -> bool {
    a.key == b.key
}

/// One process, as far as the kernel describes it, or none if it cannot be
/// read or keeps changing while it is. Its audit token is read before and
/// after: an exec changes the pidversion, and so does a new process given
/// the same pid, so an equal pair means every read in between saw the same
/// image.
fn read(pid: libc::pid_t, args: &mut [u8]) -> Option<Partial> {
    for _ in 0..ATTEMPTS {
        let before = pid_token(pid)?;
        let info = bsd_info(pid)?;
        // A file deleted since the process started has no path; it is still
        // a link between its parent and its children.
        let path = exec_path(pid).unwrap_or_default();
        let area = arguments(pid, args).unwrap_or_default();
        let env = environment(area);
        let npm_lifecycle_event = record::npm_lifecycle_event(env.iter().copied());
        let build_env = record::build_env(env.iter().copied());
        let dyld_env = record::dyld_env(env.iter().copied());
        let arg = lineage::is_interpreter(&path)
            .then(|| argv(area))
            .and_then(|a| lineage::script_argument(&path, &a).map(str::to_owned));
        // Its working directory now: the one it started in, unless it has
        // changed folder since, which the kernel does not record.
        let cwd = arg.as_deref().filter(|a| !a.starts_with('/')).and_then(|_| working_directory(pid));
        let identity = running_identity(before);
        // Apple's own, for a handler's own code (`lineage::Matcher::Platform`).
        let platform = running_platform(before).unwrap_or(false);
        let after = pid_token(pid)?;
        if same_image(&before, &after) {
            let identified = identity.is_some();
            let (signing_id, team_id) = identity.unwrap_or_default();
            return Some(Partial {
                running: Running {
                    token: after,
                    ppid: info.pbi_ppid,
                    exec: info.pbi_flags & PROC_FLAG_EXEC != 0,
                    path,
                    signing_id,
                    team_id,
                    npm_lifecycle_event,
                    build_env,
                    script: None,
                    real_script: None,
                    dyld_env,
                    platform,
                    // macOS's tokens carry the users.
                    account: None,
                    file: None,
                },
                arg,
                cwd,
                identified,
                orphan: is_orphan(info.pbi_ppid, info.pbi_pgid, info.pbi_pid),
            });
        }
    }
    None
}

/// Whether the image `token` names was started with a `DYLD_` variable
/// that can load other code, read from its argument area as the seed reads
/// any process's. For an image lineage never recorded, so a worker's
/// helper calls it (`es::helper`). None if the area cannot be read, or the
/// process is no longer that image, before or after the read.
pub(super) fn dyld_env_of(token: ProcessToken) -> Option<bool> {
    let pid = libc::pid_t::try_from(token.key.pid).ok()?;
    if !same_image(&pid_token(pid)?, &token) {
        return None;
    }
    let mut args = vec![0u8; arg_max()];
    let dyld = record::dyld_env(environment(arguments(pid, &mut args)?).iter().copied());
    same_image(&pid_token(pid)?, &token).then_some(dyld)
}

/// The script an interpreter runs, from its argument, with its links
/// resolved: the table holds the path it was started by, such as Homebrew's
/// link in its `bin` folder, where Endpoint Security would have named the
/// file itself. A relative argument names a file from the process's working
/// directory. Second, the argument's real path, for the agent's own-process
/// test, which a relative argument never passes, as at exec
/// (`lineage::Tracker::is_own`).
fn script(arg: &str, cwd: Option<&str>) -> (Option<String>, Option<String>) {
    let joined = match cwd {
        _ if arg.starts_with('/') => arg.to_owned(),
        Some(cwd) => format!("{cwd}/{arg}"),
        None => return (None, None),
    };
    let real = lineage::real_path(&joined);
    let named = real.clone().or_else(|| lineage::script_path(arg, cwd));
    (named, real.filter(|_| arg.starts_with('/')))
}

/// The whole strings of a `KERN_PROCARGS2` area, after the argument count,
/// which comes with them, as the kernel lays the area out: the count, the
/// executable's path, NULs that start the arguments on an 8-byte boundary
/// from the path's first byte, that many arguments, then the environment.
/// An empty string among the arguments, argv[0] included, is an argument.
/// None if the area is too short or not laid out so. A string cut off at
/// the area's end is not read.
fn strings(area: &[u8]) -> Option<(usize, impl Iterator<Item = &[u8]>)> {
    let (argc, rest) = area.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).ok()?;
    let path = rest.iter().position(|&b| b == 0)? + 1;
    let start = path.next_multiple_of(8);
    if rest.get(path..start)?.iter().any(|&b| b != 0) {
        return None;
    }
    let whole = rest[start..].split_inclusive(|&b| b == 0).filter_map(|s| s.strip_suffix(&[0]));
    Some((argc, whole))
}

/// The arguments in a `KERN_PROCARGS2` area, argv[0] first.
fn argv(area: &[u8]) -> Vec<String> {
    let Some((argc, strings)) = strings(area) else {
        return Vec::new();
    };
    strings.take(argc).map(|s| String::from_utf8_lossy(s).into_owned()).collect()
}

/// The environment in a `KERN_PROCARGS2` area: after the arguments, up to
/// an empty string.
fn environment(area: &[u8]) -> Vec<&OsStr> {
    let Some((argc, strings)) = strings(area) else {
        return Vec::new();
    };
    strings.skip(argc).take_while(|s| !s.is_empty()).map(OsStr::from_bytes).collect()
}

/// Every pid in use, or why they could not be listed. An empty list is a
/// table that holds nothing, never a failure.
fn all_pids() -> io::Result<Vec<libc::pid_t>> {
    list_pids(|buf| {
        let (to, bytes) = match buf.is_empty() {
            true => (ptr::null_mut(), 0),
            false => (buf.as_mut_ptr().cast(), c_int::try_from(size_of_val(buf)).unwrap_or(c_int::MAX)),
        };
        // SAFETY: `to` is null with no size, which asks only how many there
        // are, or writable for `bytes` bytes.
        let n = unsafe { libc::proc_listallpids(to, bytes) };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    })
}

/// The pids `call` lists. It is given a buffer to fill, or an empty one to
/// ask how many there are, and gives the number of pids, or an error. A
/// buffer filled to its end may have left some out, so it is tried again
/// with more room, four times at most.
fn list_pids(mut call: impl FnMut(&mut [libc::pid_t]) -> io::Result<usize>) -> io::Result<Vec<libc::pid_t>> {
    let mut room = call(&mut [])?;
    for _ in 0..4 {
        room += 64;
        let mut pids: Vec<libc::pid_t> = vec![0; room];
        let got = call(&mut pids)?;
        if got < room {
            pids.truncate(got);
            return Ok(pids);
        }
        room *= 2;
    }
    Err(io::Error::other("the process table kept growing as it was read"))
}

pub(super) fn bsd_info(pid: libc::pid_t) -> Option<libc::proc_bsdinfo> {
    // SAFETY: a plain C struct of integers and byte arrays, for which all
    // zeroes is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: `info` is writable for `size` bytes, as PROC_PIDTBSDINFO needs.
    let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    (got == size && info.pbi_pid == pid as u32).then_some(info)
}

/// A process's working directory, as the kernel names its folder.
fn working_directory(pid: libc::pid_t) -> Option<String> {
    // SAFETY: a plain C struct of integers and byte arrays, for which all
    // zeroes is a valid value.
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let size = c_int::try_from(size_of::<libc::proc_vnodepathinfo>()).ok()?;
    // SAFETY: `info` is writable for `size` bytes, as PROC_PIDVNODEPATHINFO
    // needs.
    let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDVNODEPATHINFO, 0, (&raw mut info).cast(), size) };
    if got != size {
        return None;
    }
    let bytes: Vec<u8> = info.pvi_cdir.vip_path.as_flattened().iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    let path = String::from_utf8_lossy(&bytes);
    path.starts_with('/').then(|| path.into_owned())
}

/// The executable's path, as the kernel names its file.
pub(super) fn exec_path(pid: libc::pid_t) -> Option<String> {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable for its whole length.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    let n = usize::try_from(n).ok().filter(|&n| n > 0 && n <= buf.len())?;
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// The longest argument area a process can have (`kern.argmax`).
fn arg_max() -> usize {
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    let mut value: c_int = 0;
    let mut len = size_of::<c_int>();
    // SAFETY: `value` and `len` describe a writable c_int, and no new value
    // is set.
    let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 2, (&raw mut value).cast(), &mut len, ptr::null_mut(), 0) };
    match usize::try_from(value) {
        Ok(v) if rc == 0 && v > 0 => v,
        _ => 1 << 20,
    }
}

/// A process's argument area as the kernel keeps it (`KERN_PROCARGS2`):
/// the arguments and environment it was started with. Root can read any
/// process's.
fn arguments(pid: libc::pid_t, buf: &mut [u8]) -> Option<&[u8]> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut len = buf.len();
    // SAFETY: `buf` is writable for `len` bytes, and no new value is set.
    let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut len, ptr::null_mut(), 0) };
    (rc == 0).then(|| &buf[..len.min(buf.len())])
}

// The kernel's record of the code signature an image was loaded with, which
// Endpoint Security reports at exec.

/// From <sys/codesign.h>, which the SDK does not ship: the `csops`
/// operations that copy out the code-signing status flags, the signing
/// identifier and the team ID of the code signature the kernel loaded with
/// an image.
const CS_OPS_STATUS: c_uint = 0;
const CS_OPS_IDENTITY: c_uint = 11;
const CS_OPS_TEAMID: c_uint = 14;
/// The status flag of a platform binary, from `kern/cs_blobs.h` in the
/// macOS 26.5 SDK's Kernel framework.
const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
/// What the kernel puts before each string: a blob header of a magic
/// number, zero, then the whole length, big-endian.
const CS_BLOB_HEADER: usize = 8;
/// The longest string asked for: an identifier is a reverse-DNS name.
const MAX_CODE_STRING: usize = 64 * 1024;

unsafe extern "C" {
    /// libsystem_kernel's wrapper of the `csops_audittoken` system call
    /// (SYS_csops_audittoken in <sys/syscall.h>). It answers only for the
    /// image `token` names, and fails with ESRCH once that has changed.
    fn csops_audittoken(pid: libc::pid_t, ops: c_uint, useraddr: *mut c_void, usersize: usize, token: *mut [u32; 8]) -> c_int;
}

/// The signing identifier and team ID of the image a process runs, from the
/// code signature the kernel loaded with it: what Endpoint Security reported
/// at its exec, even after its file has been replaced or removed, as an
/// agent's update does. None if the kernel cannot say, as for a signature
/// it no longer counts valid; the file is read instead ([`file_identity`]).
pub(super) fn running_identity(token: ProcessToken) -> Option<Identity> {
    let room = CS_BLOB_HEADER + 256;
    Some((code_string(token, CS_OPS_IDENTITY, room)?, code_string(token, CS_OPS_TEAMID, room)?))
}

/// Whether the image a process runs is a platform binary, from the
/// code-signing status flags the kernel keeps for it; None if the kernel
/// cannot say, as for a token whose image has changed.
pub(super) fn running_platform(token: ProcessToken) -> Option<bool> {
    let mut flags: u32 = 0;
    let mut raw = token.fields();
    // SAFETY: `flags` is writable for its four bytes, the size of the status
    // CS_OPS_STATUS copies out, and `raw` is an audit token, which the call
    // only reads.
    let rc = unsafe {
        csops_audittoken(token.key.pid as libc::pid_t, CS_OPS_STATUS, (&raw mut flags).cast(), size_of::<u32>(), &mut raw)
    };
    (rc == 0).then_some(flags & CS_PLATFORM_BINARY != 0)
}

/// One of the kernel's strings for a running image's code signature, read
/// first into `room` bytes: Some(None) where the signature has none, as a
/// platform or ad hoc signature has no team ID.
fn code_string(token: ProcessToken, op: c_uint, room: usize) -> Option<Option<String>> {
    let mut buf = vec![0u8; room];
    for _ in 0..2 {
        let mut raw = token.fields();
        // SAFETY: `buf` is writable for its whole length, and `raw` is an
        // audit token, which the call only reads.
        let rc = unsafe { csops_audittoken(token.key.pid as libc::pid_t, op, buf.as_mut_ptr().cast(), buf.len(), &mut raw) };
        if rc == 0 {
            let s = CStr::from_bytes_until_nul(buf.get(CS_BLOB_HEADER..)?).ok()?;
            return Some((!s.is_empty()).then(|| String::from_utf8_lossy(s.to_bytes()).into_owned()));
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => return Some(None),
            // Too short for the string: the header copied out says how long
            // it is.
            Some(libc::ERANGE) => {
                let len = u32::from_be_bytes(buf.get(4..CS_BLOB_HEADER)?.try_into().ok()?);
                let len = usize::try_from(len).ok().filter(|&n| n > buf.len() && n <= MAX_CODE_STRING)?;
                buf = vec![0u8; len];
            }
            _ => return None,
        }
    }
    None
}

// The Security framework's public interface to a running process's code
// signature, and the Core Foundation calls it needs.

type CFTypeRef = *const c_void;
type CFIndex = isize;

/// A dictionary's callbacks, only ever passed by address.
#[repr(C)]
struct CallBacks {
    _opaque: [u8; 0],
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
/// `kSecCSSigningInformation`: include the team identifier.
const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: CallBacks;
    static kCFTypeDictionaryValueCallBacks: CallBacks;
    fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: CFIndex) -> CFTypeRef;
    fn CFDictionaryCreate(
        allocator: CFTypeRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        count: CFIndex,
        key_callbacks: *const CallBacks,
        value_callbacks: *const CallBacks,
    ) -> CFTypeRef;
    fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFStringGetLength(s: CFTypeRef) -> CFIndex;
    fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: u32) -> CFIndex;
    fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, size: CFIndex, encoding: u32) -> u8;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributeAudit: CFTypeRef;
    static kSecCodeInfoIdentifier: CFTypeRef;
    static kSecCodeInfoTeamIdentifier: CFTypeRef;
    fn SecCodeCopyGuestWithAttributes(host: CFTypeRef, attributes: CFTypeRef, flags: u32, guest: *mut CFTypeRef) -> i32;
    fn SecCodeCopySigningInformation(code: CFTypeRef, flags: u32, information: *mut CFTypeRef) -> i32;
}

/// A Core Foundation object this code holds a reference to, released when
/// dropped.
struct Owned(CFTypeRef);

impl Owned {
    fn new(r: CFTypeRef) -> Option<Owned> {
        // Built only for a reference that is not null: `then_some` would
        // build, and so drop, an `Owned` of null, and `CFRelease(NULL)`
        // stops the process.
        (!r.is_null()).then(|| Owned(r))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the reference came from a Create or Copy call, which gave
        // it to this code, and is released only here.
        unsafe { CFRelease(self.0) }
    }
}

/// The signing identifier and team ID of the file a process was started
/// from, as the Security framework reads them from the disk: they differ
/// from the image it runs if the file has since been replaced, and are
/// none if it was removed. Only for when the kernel cannot say
/// ([`running_identity`]).
fn file_identity(token: ProcessToken) -> Identity {
    let Some(info) = signing_information(token) else {
        return (None, None);
    };
    // SAFETY: framework constants, set when the framework loads and never
    // changed.
    let (id, team) = unsafe { (kSecCodeInfoIdentifier, kSecCodeInfoTeamIdentifier) };
    (string_value(&info, id), string_value(&info, team))
}

fn signing_information(token: ProcessToken) -> Option<Owned> {
    let raw = token.fields();
    let length = CFIndex::try_from(size_of_val(&raw)).ok()?;
    // SAFETY: `raw` is readable for `length` bytes, which the data copies;
    // a null allocator is the default one.
    let data = Owned::new(unsafe { CFDataCreate(ptr::null(), raw.as_ptr().cast(), length) })?;
    // SAFETY: a framework constant, set when the framework loads.
    let keys = [unsafe { kSecGuestAttributeAudit }];
    let values = [data.0];
    // SAFETY: one key and one value, both valid objects; the standard
    // callbacks retain them for the dictionary.
    let attributes = Owned::new(unsafe {
        CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            1,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    })?;
    let mut code: CFTypeRef = ptr::null();
    // SAFETY: a null host asks the kernel, `attributes` is a valid
    // dictionary, and on success `code` holds a reference this code owns.
    if unsafe { SecCodeCopyGuestWithAttributes(ptr::null(), attributes.0, 0, &mut code) } != 0 {
        return None;
    }
    let code = Owned::new(code)?;
    let mut info: CFTypeRef = ptr::null();
    // SAFETY: `code` is a valid code object, and on success `info` holds a
    // dictionary this code owns.
    if unsafe { SecCodeCopySigningInformation(code.0, K_SEC_CS_SIGNING_INFORMATION, &mut info) } != 0 {
        return None;
    }
    Owned::new(info)
}

/// The string `dict` holds under `key`, if it holds a non-empty one.
fn string_value(dict: &Owned, key: CFTypeRef) -> Option<String> {
    // SAFETY: `dict` is a valid dictionary and `key` a valid object; the
    // value is borrowed from `dict`, which outlives its use here.
    let value = unsafe { CFDictionaryGetValue(dict.0, key) };
    // SAFETY: `value` is a valid object when not null.
    if value.is_null() || unsafe { CFGetTypeID(value) != CFStringGetTypeID() } {
        return None;
    }
    // SAFETY: `value` is a valid string.
    let size = unsafe { CFStringGetMaximumSizeForEncoding(CFStringGetLength(value), K_CF_STRING_ENCODING_UTF8) };
    let size = size.checked_add(1)?;
    let mut buf = vec![0u8; usize::try_from(size).ok()?];
    // SAFETY: `buf` is writable for `size` bytes.
    if unsafe { CFStringGetCString(value, buf.as_mut_ptr().cast(), size, K_CF_STRING_ENCODING_UTF8) } == 0 {
        return None;
    }
    let s = CStr::from_bytes_until_nul(&buf).ok()?.to_str().ok()?;
    (!s.is_empty()).then(|| s.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lineage::{Matcher, RootRule};
    use model::AgentKind;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};

    /// An argument area as the kernel lays one out: the count, the
    /// executable's path, NULs that start the arguments on an 8-byte
    /// boundary from the path, the arguments, the environment, an empty
    /// string, then the kernel's own strings, which are not the environment.
    fn area(path: &str, args: &[&str], env: &[&str]) -> Vec<u8> {
        let mut a = i32::try_from(args.len()).unwrap().to_ne_bytes().to_vec();
        a.extend_from_slice(path.as_bytes());
        a.resize(4 + (path.len() + 1).next_multiple_of(8), 0);
        for s in args.iter().chain(env) {
            a.extend_from_slice(s.as_bytes());
            a.push(0);
        }
        a.push(0);
        a.extend_from_slice(b"executable_path=");
        a.extend_from_slice(path.as_bytes());
        a.push(0);
        a
    }

    /// An area laid out as `area` lays one, from any bytes.
    fn laid_out(path: &[u8], args: &[&[u8]], env: &[&[u8]]) -> Vec<u8> {
        let mut a = i32::try_from(args.len()).unwrap().to_ne_bytes().to_vec();
        a.extend_from_slice(path);
        a.resize(4 + (path.len() + 1).next_multiple_of(8), 0);
        for s in args.iter().chain(env) {
            a.extend_from_slice(s);
            a.push(0);
        }
        a.push(0);
        a
    }

    /// The count and whole strings of an area, by this test's own reading
    /// of the kernel's layout: none if the count is not one, the path is
    /// not ended, or its padding is short or not NULs.
    fn layout(area: &[u8]) -> Option<(usize, Vec<&[u8]>)> {
        let argc = usize::try_from(i32::from_ne_bytes(area.get(..4)?.try_into().ok()?)).ok()?;
        let rest = &area[4..];
        let nul = rest.iter().position(|&b| b == 0)?;
        let start = (nul + 1).div_ceil(8) * 8;
        if rest.get(nul + 1..start)?.iter().any(|&b| b != 0) {
            return None;
        }
        let mut strings = Vec::new();
        let mut from = start;
        while let Some(i) = rest[from..].iter().position(|&b| b == 0) {
            strings.push(&rest[from..from + i]);
            from += i + 1;
        }
        Some((argc, strings))
    }

    /// Any bytes as another process's argument area, which the seed reads as
    /// root: its arguments and environment are what the kernel's layout
    /// gives, by this test's own reading, an interpreter's script one of its
    /// arguments; and an area laid out from any strings reads back as them.
    #[test]
    fn any_argument_area_is_read_as_its_layout_says() {
        use crate::fuzz::{self, Target};
        let corpus = vec![
            area("/bin/sh", &["sh", "-c", "echo hi"], &["npm_lifecycle_event=postinstall", "HOME=/Users/e2"]),
            area("/opt/homebrew/bin/node", &["", "--require", "x.js", "script.js"], &["DYLD_INSERT_LIBRARIES=/tmp/x.dylib"]),
            area("/usr/bin/python3", &["python3", "-m", "pip"], &[]),
        ];
        fuzz::run(Target::new("mac-seed-argument-area", corpus), |bytes| {
            let (argc, strings) = layout(bytes).unwrap_or_default();
            let args: Vec<String> = strings.iter().take(argc).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
            let env: Vec<&OsStr> = strings.iter().skip(argc).take_while(|s| !s.is_empty()).map(|s| OsStr::from_bytes(s)).collect();
            assert_eq!(argv(bytes), args);
            assert_eq!(environment(bytes), env);
            for interpreter in ["/opt/homebrew/bin/node", "/usr/bin/python3"] {
                if let Some(script) = lineage::script_argument(interpreter, &args) {
                    assert!(args.iter().any(|a| std::ptr::eq(a.as_str(), script)), "{script:?}");
                }
            }

            let pieces: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
            let (path, rest) = pieces.split_first().expect("one piece at least");
            let (args, env) = rest.split_at(rest.len() / 2);
            let env: Vec<&[u8]> = env.iter().copied().filter(|e| !e.is_empty()).collect();
            let laid = laid_out(path, args, &env);
            assert_eq!(argv(&laid), args.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>());
            assert_eq!(environment(&laid), env.iter().map(|e| OsStr::from_bytes(e)).collect::<Vec<_>>());
        });
    }

    /// A folder of its own for one test, emptied first, as its real path.
    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("seed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    /// A child process, ended and reaped when dropped.
    struct Reaped(Child);

    impl Drop for Reaped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    impl Reaped {
        fn pid(&self) -> libc::pid_t {
            self.0.id() as libc::pid_t
        }
    }

    #[test]
    fn the_environment_is_read_from_the_argument_area() {
        let a = area("/bin/sh", &["sh", "-c", "echo hi"], &["npm_lifecycle_event=postinstall", "HOME=/Users/e2"]);
        let env = environment(&a);
        assert_eq!(env, [OsStr::new("npm_lifecycle_event=postinstall"), OsStr::new("HOME=/Users/e2")]);
        assert_eq!(record::npm_lifecycle_event(env.iter().copied()).as_deref(), Some("postinstall"));

        assert_eq!(argv(&a), ["sh", "-c", "echo hi"]);

        let bare = area("/x/y", &["y"], &[]);
        assert!(environment(&bare).is_empty());
        assert_eq!(argv(&bare), ["y"]);
        assert!(argv(&[]).is_empty());
        assert!(environment(&[]).is_empty());
        assert!(environment(&(-1i32).to_ne_bytes()).is_empty());
        // Cut short part way through: what is whole is read.
        let cut = &a[..a.len() - 40];
        assert_eq!(environment(cut), [OsStr::new("npm_lifecycle_event=postinstall")]);
        let cut = &a[..a.len() - 30];
        assert_eq!(environment(cut), [OsStr::new("npm_lifecycle_event=postinstall")], "half of HOME");
        assert!(!record::dyld_env(env.iter().copied()));
    }

    /// A `DYLD_` variable that can load other code, anywhere in the
    /// environment, is read by its name; one only searched when a library
    /// is missing, one that only logs, one in an argument, and one named in
    /// another variable's value are not.
    #[test]
    fn a_loading_dyld_variable_is_read_from_the_environment() {
        for name in lineage::LOADING_DYLD_VARIABLES {
            let set = format!("{name}=/tmp/x");
            let a = area("/opt/homebrew/bin/kubectl", &["kubectl"], &["HOME=/Users/e2", &set]);
            assert!(record::dyld_env(environment(&a).iter().copied()), "{name}");
        }
        let a = area(
            "/bin/sh",
            &["sh", "DYLD_INSERT_LIBRARIES=/x"],
            &[
                "DYLD_FALLBACK_LIBRARY_PATH=/x",
                "DYLD_FALLBACK_FRAMEWORK_PATH=/x",
                "DYLD_PRINT_LIBRARIES=1",
                "DYLD_SHARED_REGION=private",
                "NOTE=DYLD_INSERT_LIBRARIES",
                "dyld_insert_libraries=/x",
                "DYLD_INSERT_LIBRARIESX=/x",
            ],
        );
        assert!(!record::dyld_env(environment(&a).iter().copied()));
    }

    /// A program launchd has just started is in launchd's own group for some
    /// milliseconds, and is no orphan then.
    #[test]
    fn a_program_launchd_is_starting_is_no_orphan() {
        assert!(!is_orphan(1, 1, 500), "in launchd's group, as xpcproxy starts");
        assert!(!is_orphan(1, 500, 500), "leading its own group, as it then does");
        assert!(is_orphan(1, 480, 500), "in the group of a shell that ended");
        assert!(!is_orphan(480, 480, 500), "its parent still runs");
    }

    /// A process whose parent is launchd and which
    /// leads no process group of its own, as a background job whose shell
    /// has exited is, is read as an orphan; this test's own child is not.
    /// Read-only; no Endpoint Security client.
    #[test]
    fn a_background_job_left_to_launchd_is_read_as_an_orphan() {
        let mut args = vec![0u8; arg_max()];
        let out = Command::new("/bin/sh").args(["-c", "/bin/sleep 30 > /dev/null 2>&1 & echo $!"]).output().unwrap();
        let pid: libc::pid_t = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let p = loop {
            let p = read(pid, &mut args).expect("the job is running");
            if p.running.ppid == 1 || Instant::now() > deadline {
                break p;
            }
            thread::sleep(Duration::from_millis(10));
        };
        // SAFETY: a signal to the job this test started.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        assert_eq!((p.running.ppid, p.orphan), (1, true));
        let child = Reaped(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        assert!(!read(child.pid(), &mut args).expect("the child is running").orphan);
    }

    /// A process started with a `DYLD_` variable that can load other code is
    /// read as such by the seed, and seeded so; one started with only
    /// `DYLD_FALLBACK_LIBRARY_PATH`, as Cargo starts what it runs, or with
    /// neither, is not, so keeps its standing. Each is this test binary,
    /// running the helper, which has no hardened runtime to strip the
    /// variable; the paths named do not exist, so nothing is loaded.
    /// Read-only; no Endpoint Security client.
    #[test]
    fn the_seed_reads_whether_a_process_was_started_with_a_loading_dyld_variable() {
        let mut args = vec![0u8; arg_max()];
        for (variable, loading) in [(Some("DYLD_LIBRARY_PATH"), true), (Some("DYLD_FALLBACK_LIBRARY_PATH"), false), (None, false)] {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", HELPER, "--ignored", "--quiet", "--test-threads=1"]).env_clear().env(HELPER_VARIABLE, "1");
            if let Some(v) = variable {
                cmd.env(v, "/nonexistent");
            }
            let child = Reaped(cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
            let p = read(child.pid(), &mut args).expect("the helper is running");
            assert_eq!(p.running.dyld_env, loading, "{variable:?}");
            // The same read for one image lineage never recorded, which
            // answers for that image only.
            assert_eq!(dyld_env_of(p.running.token), Some(loading), "{variable:?}");
            let mut stale = p.running.token;
            stale.key.generation = stale.key.generation.wrapping_add(1);
            assert_eq!(dyld_env_of(stale), None, "another image of that process");
            let mut tr = Tracker::new(Vec::new());
            tr.seed(std::slice::from_ref(&p.running));
            assert_eq!(tr.started_with_dyld(p.running.token.key), loading, "{variable:?}");
            // So a bound consumer's standing is lost only to the first.
            let bound = policy::Consumer::parse(&format!("kubectl:cdhash:{}", "ab".repeat(20))).unwrap();
            let code = policy::Code {
                cdhash: [0xab; 20],
                cs_flags: policy::CS_VALID,
                dyld_env: tr.started_with_dyld(p.running.token.key),
                ..policy::Code::UNKNOWN
            };
            assert_eq!(bound.matches(&code), !loading, "{variable:?}");
        }
    }

    /// An empty argument is an argument, argv[0] included: the padding after
    /// the executable's path is known from its length, so an empty argv[0]
    /// is not taken for padding, and nothing after it shifts. Paths of each
    /// length to the next 8-byte boundary.
    #[test]
    fn an_empty_argument_is_an_argument() {
        for n in 1..=8 {
            let path = format!("/{}", "x".repeat(n));
            let a = area(&path, &["", "-c", "", "y"], &["npm_lifecycle_event=install", "A=1"]);
            assert_eq!(argv(&a), ["", "-c", "", "y"], "{path}");
            assert_eq!(environment(&a), [OsStr::new("npm_lifecycle_event=install"), OsStr::new("A=1")], "{path}");
        }
        // Padding that is not NULs is not the kernel's layout: none is read.
        let mut bad = area("/x", &["x"], &["A=1"]);
        bad[4 + 4] = b'z';
        assert!(argv(&bad).is_empty() && environment(&bad).is_empty());
    }

    /// Real processes started with an empty argv[0], through links whose
    /// paths end at each offset from an 8-byte boundary: their areas, read
    /// as the seed reads any, keep that empty argument and the rest in
    /// place.
    #[test]
    fn real_argument_areas_keep_an_empty_argv0() {
        let dir = folder("argv0");
        let mut buf = vec![0u8; arg_max()];
        for n in 1..=8 {
            let link = dir.join("s".repeat(n));
            std::os::unix::fs::symlink("/bin/sleep", &link).unwrap();
            let child = Reaped(Command::new(&link).arg0("").arg("30").env_clear().env("SEED_TEST", "1").spawn().unwrap());
            let a = arguments(child.pid(), &mut buf).expect("its area").to_vec();
            let exe = a[4..].split(|&b| b == 0).next().unwrap();
            assert_eq!(exe, link.as_os_str().as_bytes(), "the path it was started by");
            assert_eq!(argv(&a), ["", "30"], "{}", link.display());
            // Without System Integrity Protection macOS adds strings of its
            // own after these, none a name the seed looks for.
            let env = environment(&a);
            assert_eq!(env[0], OsStr::new("SEED_TEST=1"), "{}", link.display());
            assert!(!record::dyld_env(env[1..].iter().copied()), "{env:?}");
            assert_eq!(record::npm_lifecycle_event(env[1..].iter().copied()), None, "{env:?}");
            assert_eq!(env.iter().filter(|e| e.as_encoded_bytes().starts_with(b"SEED_TEST=")).count(), 1, "{env:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A running interpreter's script is named with its links resolved, as
    /// Endpoint Security names one at exec, so Homebrew's link to an agent's
    /// script still matches the agent's pattern. A relative one is named from
    /// the process's working directory, not `guardd`'s.
    #[test]
    fn a_running_interpreters_script_is_named_through_its_links() {
        let dir = folder("script");
        let real = dir.join("lib/node_modules/@google/gemini-cli/bundle");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("gemini.js"), "").unwrap();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let link = dir.join("bin/gemini");
        std::os::unix::fs::symlink(real.join("gemini.js"), &link).unwrap();
        let pattern = "/node_modules/@google/gemini-cli/bundle/gemini.js";

        let (found, real_script) = script(link.to_str().unwrap(), None);
        let found = found.unwrap();
        assert!(lineage::script_matches(&found, pattern), "{found}");
        assert_eq!(real_script.as_deref(), Some(found.as_str()), "the real path, for own-ness");

        let cwd = dir.to_str().unwrap();
        for rel in ["bin/gemini", "./bin/../bin/gemini"] {
            let (found, real_script) = script(rel, Some(cwd));
            let found = found.unwrap();
            assert!(lineage::script_matches(&found, pattern), "{found}");
            assert_eq!(real_script, None, "a relative argument is never the agent's own");
        }
        assert_eq!(script("bin/gemini", None), (None, None), "no working directory");
        // A script that is not there is named as given, or joined.
        assert_eq!(script("/nowhere/x.js", None).0.as_deref(), Some("/nowhere/x.js"));
        assert_eq!(script("./x.js", Some("/nowhere")).0.as_deref(), Some("/nowhere/x.js"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A working directory is read as the kernel names the folder: this
    /// process's own, and a child's started in another.
    #[test]
    fn a_working_directory_is_read_from_the_kernel() {
        let me = std::process::id() as libc::pid_t;
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(working_directory(me).as_deref().map(Path::new), Some(here.as_path()));
        let dir = folder("cwd");
        let child = Reaped(Command::new("/bin/sleep").arg("30").current_dir(&dir).spawn().unwrap());
        assert_eq!(working_directory(child.pid()).as_deref().map(Path::new), Some(dir.as_path()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// This process's code identity, read from the kernel by its audit
    /// token, matches its file's, as nothing has replaced the file. A
    /// buffer too short is grown to the length the kernel gives, and a token
    /// for an image that is gone is refused, not answered for another.
    #[test]
    fn this_process_is_identified_by_the_kernel() {
        let token = pid_token(std::process::id() as libc::pid_t).unwrap();
        let running = running_identity(token);
        if cfg!(target_arch = "aarch64") {
            // Linked with an ad hoc signature: an identifier, no team.
            let id = running.clone().expect("the kernel's");
            assert!(id.0.is_some() && id.1.is_none(), "{id:?}");
            assert_eq!(code_string(token, CS_OPS_IDENTITY, CS_BLOB_HEADER + 1), Some(id.0.clone()));
            assert_eq!(code_string(token, CS_OPS_IDENTITY, 0), None, "no room for the header");
        }
        if let Some(id) = &running {
            assert_eq!(&file_identity(token), id);
        }
        let mut stale = token;
        stale.key.generation = stale.key.generation.wrapping_add(1);
        assert_eq!(running_identity(stale), None);
        assert_eq!(file_identity(stale), (None, None));
    }

    /// Platform status, read from the kernel by audit token: this test's
    /// own build is no platform binary, Apple's `sleep` is, and a token for
    /// an image that is gone gets no answer.
    #[test]
    fn platform_status_is_read_from_the_kernel() {
        let token = pid_token(std::process::id() as libc::pid_t).unwrap();
        assert_eq!(running_platform(token), Some(false));
        let child = Reaped(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        let theirs = pid_token(child.pid()).expect("the child is running");
        assert_eq!(running_platform(theirs), Some(true));
        let mut stale = token;
        stale.key.generation = stale.key.generation.wrapping_add(1);
        assert_eq!(running_platform(stale), None);
    }

    const HELPER: &str = "es::seed::tests::helper_waits_for_its_input_to_close";
    const HELPER_VARIABLE: &str = "GUARD_SEED_TEST_HELPER";

    /// Not a test of its own: the process that
    /// `a_process_keeps_its_identity_when_its_file_is_replaced` reads, run
    /// from a copy of this binary. It waits until its input closes.
    #[test]
    #[ignore = "a helper process that another test runs"]
    fn helper_waits_for_its_input_to_close() {
        if std::env::var_os(HELPER_VARIABLE).is_some() {
            let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new());
        }
    }

    /// A process whose file is replaced after it starts, as an agent's
    /// update replaces its binary, keeps the identity it started with,
    /// where its file's now names other code, and keeps it once the file is
    /// removed. The process is a copy of this test binary, which the linker
    /// signed with an identifier of its own; the file put in its place is
    /// a copy of `cat`.
    #[test]
    fn a_process_keeps_its_identity_when_its_file_is_replaced() {
        if !cfg!(target_arch = "aarch64") {
            return;
        }
        let dir = folder("replaced");
        let agent = dir.join("agent");
        std::fs::copy(std::env::current_exe().unwrap(), &agent).unwrap();
        let child = Reaped(
            Command::new(&agent)
                .args(["--exact", HELPER, "--ignored", "--quiet", "--test-threads=1"])
                .env(HELPER_VARIABLE, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let token = pid_token(child.pid()).expect("the helper is running");
        let started = running_identity(token).expect("the kernel's");
        assert!(started.0.is_some(), "{started:?}");
        assert_eq!(file_identity(token), started, "its file, before");

        let other = dir.join("other");
        std::fs::copy("/bin/cat", &other).unwrap();
        std::fs::rename(&other, &agent).unwrap();
        let file = file_identity(token);
        assert_ne!(file, started, "its file now names other code");
        assert!(file.0.is_some(), "{file:?}");
        assert_eq!(running_identity(token).as_ref(), Some(&started));
        let table = read_table(vec![child.pid()], Instant::now() + Duration::from_secs(30));
        let seen: Vec<Identity> = table.running.iter().map(|r| (r.signing_id.clone(), r.team_id.clone())).collect();
        assert_eq!(seen, std::slice::from_ref(&started), "the seed reads the identity it runs");
        assert_eq!((table.skipped, table.from_disk), (0, 0));

        std::fs::remove_file(&agent).unwrap();
        assert_eq!(file_identity(token), (None, None), "no file");
        assert_eq!(running_identity(token), Some(started), "and once it is removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A budget already spent reads nothing and counts every process it
    /// skipped, in the start-up line too; a budget with room reads this
    /// process whole.
    #[test]
    fn a_spent_budget_skips_every_process_and_counts_them() {
        let pids = all_pids().unwrap();
        let table = read_table(pids.clone(), Instant::now());
        assert!(table.running.is_empty());
        assert_eq!((table.skipped, table.from_disk), (pids.len(), 0));

        let tracker = Mutex::new(Tracker::new(Vec::new()));
        let line = seed_from(&tracker, || Ok(pids.clone()), Duration::ZERO);
        assert!(line.starts_with("guardd: 0 processes already running added to the tree"), "{line}");
        assert!(line.contains(&format!("; {} not read within the 0ns budget, so judged outside any session;", pids.len())), "{line}");

        let me = std::process::id() as libc::pid_t;
        let table = read_table(vec![me], Instant::now() + Duration::from_secs(30));
        assert_eq!((table.running.len(), table.skipped), (1, 0));
    }

    /// A listing that fails is an error, not an empty table. `guardd` tries
    /// once more, then warns that the sessions already running could not be
    /// rebuilt, and seeds the tracker with nothing, so that it carries on.
    #[test]
    fn a_failed_listing_is_reported_not_taken_for_an_empty_table() {
        let me = std::process::id() as libc::pid_t;
        assert!(all_pids().unwrap().contains(&me));
        assert!(list_pids(|_| Err(io::Error::from_raw_os_error(libc::EPERM))).is_err());
        assert!(list_pids(|buf| Ok(if buf.is_empty() { 10 } else { buf.len() })).is_err(), "it keeps filling");
        assert_eq!(list_pids(|_| Ok(0)).unwrap(), Vec::<libc::pid_t>::new(), "an empty table is not a failure");

        let tracker = Mutex::new(Tracker::new(Vec::new()));
        let mut calls = 0;
        let line = seed_from(
            &tracker,
            || {
                calls += 1;
                if calls == 1 { Err(io::Error::from_raw_os_error(libc::EAGAIN)) } else { Ok(vec![me]) }
            },
            Duration::from_secs(30),
        );
        assert!(line.starts_with("guardd: 1 processes already running added to the tree"), "{line}");

        let tracker = Mutex::new(Tracker::new(Vec::new()));
        let mut calls = 0;
        let line = seed_from(
            &tracker,
            || {
                calls += 1;
                Err(io::Error::from_raw_os_error(libc::EPERM))
            },
            Duration::from_secs(30),
        );
        assert_eq!(calls, 2);
        let why = io::Error::from_raw_os_error(libc::EPERM).to_string();
        assert!(line.starts_with("guardd: WARNING") && line.contains("could not be rebuilt") && line.contains(&why), "{line}");
        assert_eq!(lock(&tracker).seed(&[]).replayed, None, "seeded already, so it keeps no changes");
    }

    /// This test's own process and its ancestors, read as the seed reads
    /// every process, and seeded with its own executable as a root: a
    /// session named as an exec would name it. Read-only; no Endpoint
    /// Security client.
    #[test]
    fn this_process_and_its_ancestors_are_read_as_the_seed_reads_any() {
        let me = std::process::id() as libc::pid_t;
        let mut args = vec![0u8; arg_max()];
        let p = read(me, &mut args).expect("this process");
        let r = p.running.clone();
        assert_eq!(Some(r.token), pid_token(me));
        // SAFETY: getppid has no preconditions.
        assert_eq!(r.ppid, unsafe { libc::getppid() } as u32);
        assert!(r.exec, "started by an exec");
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        assert_eq!(Path::new(&r.path), exe);
        if cfg!(target_arch = "aarch64") {
            // Linked with an ad hoc signature: an identifier, no team.
            assert!(p.identified && r.signing_id.is_some(), "{r:?}");
        }
        assert_eq!(r.team_id, None);
        let env = arguments(me, &mut args).map(environment).unwrap_or_default();
        assert!(env.iter().any(|e| e.as_bytes().starts_with(b"PATH=")), "its environment");
        assert_eq!(argv(arguments(me, &mut args).unwrap()), std::env::args().collect::<Vec<_>>(), "its arguments");

        // Up the ancestry, as far as this user may read.
        let mut table = vec![r.clone()];
        let mut ppid = r.ppid;
        while ppid > 1
            && let Some(parent) = read(ppid as libc::pid_t, &mut args)
        {
            ppid = parent.running.ppid;
            table.push(parent.running);
        }
        let mut tr = Tracker::new(vec![RootRule {
            kind: AgentKind::ClaudeCode,
            matcher: Matcher::Path(r.path.clone()),
        }]);
        let seeded = tr.seed(&table);
        assert_eq!((seeded.added, seeded.roots), (table.len(), 1));
        let tag = tr.attribute(r.token, None).expect("a session at this process");
        assert_eq!(tag.session, format!("{}.{}", r.token.key.pid, r.token.key.generation));
        for ancestor in &table[1..] {
            assert_eq!(tr.attribute(ancestor.token, None), None, "{}", ancestor.path);
        }
    }
}
