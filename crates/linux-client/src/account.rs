//! guardd-linux's account socket: where an account that is not root, in no
//! session and in no sandbox, asks for a CI step's session made as root, as
//! itself, and where the runner's hooks open and end the job's record. The
//! wire format is `wire.rs`'s.
//!
//! What any account may ask is bounded here: who is answered
//! (`judge_status`, `judge_namespaces`, `judge_label`), what guard-session
//! is given (`session_args`, `env_pairs`), where the step runs
//! (`cgroup_procs`), how many run at once (`Slots`), and the job records
//! (`Jobs`). The system calls are in `serve`, Linux only.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::time::Duration;

use crate::session_args::{self, Parsed};
use crate::wire::{self, Shown, Summary};

/// The most steps the account socket runs at once, and for one account.
pub const MAX_RUNS: usize = 64;
pub const MAX_RUNS_PER_ACCOUNT: usize = 16;
/// The most connections being judged or read at once, and for one
/// account: a peer holds one of these, not a step's, until it is judged
/// and its request read, so refused peers cannot fill the steps' share.
pub const MAX_JUDGING: usize = 64;
pub const MAX_JUDGING_PER_ACCOUNT: usize = 4;
/// The most accounts with a job's record open.
pub const MAX_JOBS: usize = 1024;
/// How long a peer has to send its whole request.
pub const REQUEST_WAIT: Duration = Duration::from_secs(5);
/// The most bytes of a refused program or path a job's record keeps.
const SHOWN_FIELD: usize = 1024;

/// The accounts the account socket answers, those the service names with
/// `--account-allow`, by number, each with its
/// name for guardd-linux's lines. None answers no account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowed(Vec<(u32, String)>);

impl Allowed {
    /// Root's user is never answered, whatever names it.
    pub fn new(accounts: impl IntoIterator<Item = (u32, String)>) -> Allowed {
        let mut v: Vec<(u32, String)> = Vec::new();
        for (uid, name) in accounts {
            if uid != 0 && !v.iter().any(|(u, _)| *u == uid) {
                v.push((uid, name));
            }
        }
        Allowed(v)
    }

    pub fn answers(&self, uid: u32) -> bool {
        self.0.iter().any(|(u, _)| *u == uid)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `uid 1001 (runner), uid 1002 (build)`.
    pub fn describe(&self) -> String {
        self.0.iter().map(|(u, n)| format!("uid {u} ({n})")).collect::<Vec<_>>().join(", ")
    }
}

/// The account `uid` names in `/etc/passwd`'s text, if its name is a plain
/// word: for a line about an account no one named, read from the file
/// alone, never through a name service that could keep the socket waiting.
pub fn name_in_passwd(text: &str, uid: u32) -> Option<String> {
    let uid = uid.to_string();
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        let (name, _, u) = (f.next()?, f.next()?, f.next()?);
        let plain = !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-$".contains(&b));
        (u == uid && plain).then(|| name.to_owned())
    })
}

/// The name to give the account `uid` that logind calls `given`: `given`
/// while `/etc/passwd`'s text has it for `uid`, or has none for `uid`, else
/// the text's. logind keeps an account's name for some seconds after it is
/// deleted, and gives it to a new account with the same user ID.
pub fn name_now(text: &str, uid: u32, given: &str) -> String {
    let id = uid.to_string();
    let holds = text.lines().any(|l| {
        let mut f = l.split(':');
        f.next() == Some(given) && f.nth(1) == Some(id.as_str())
    });
    if holds { given.to_owned() } else { name_in_passwd(text, uid).unwrap_or_else(|| given.to_owned()) }
}

/// The reply to an account the service does not name, and guardd-linux's
/// line for it, naming the account.
pub fn not_named(uid: u32, name: Option<&str>) -> (Vec<u8>, String) {
    let who = match name {
        Some(n) => format!("uid {uid} ({n})"),
        None => format!("uid {uid}"),
    };
    (
        wire::error_reply(&format!("the account {who} is not one this service names with --account-allow")),
        format!("account: refused {who}, not an account this service names with --account-allow"),
    )
}

/// The namespaces a peer must share with guardd-linux, as `/proc/PID/ns`
/// names them.
pub const NAMESPACES: [&str; 8] = ["user", "mnt", "pid", "net", "ipc", "uts", "cgroup", "time"];

/// guard-session's arguments for a step: `--from-guardd` with the peer's
/// user and group, which only guardd-linux gives, then the request's own,
/// read with guard-session's parser and written again from what it read, so
/// no word of the request is passed on unread. A request that names an
/// account, asks for `--allow-missing`, or is no step, is refused.
pub fn session_args(uid: u32, gid: u32, args: &[Vec<u8>]) -> Result<Vec<OsString>, &'static str> {
    let words = args.iter().map(|a| OsString::from_vec(a.clone()));
    match session_args::parse(words) {
        Ok(Parsed::Run(o)) if o.user.is_some() || o.from_guardd.is_some() => Err("the request names an account; the step runs as the asking account alone"),
        Ok(Parsed::Run(o)) if o.allow_missing => Err("the request asks for --allow-missing, which a step made here never takes"),
        Ok(Parsed::Run(o)) => {
            let mut out: Vec<OsString> = vec!["--from-guardd".into(), format!("{uid}:{gid}").into()];
            out.extend(session_args::to_args(&o));
            Ok(out)
        }
        Ok(Parsed::Help | Parsed::Job(_)) => Err("the request is not a step"),
        Err(_) => Err("the request's arguments are not guard-session's"),
    }
}

/// Each `NAME=VALUE` as a pair, the name ending at the first `=` after its
/// first byte, as an environment is read.
pub fn env_pairs(env: &[Vec<u8>]) -> Vec<(OsString, OsString)> {
    env.iter()
        .filter_map(|v| {
            let eq = v.iter().skip(1).position(|b| *b == b'=')? + 1;
            Some((OsString::from_vec(v[..eq].to_vec()), OsString::from_vec(v[eq + 1..].to_vec())))
        })
        .collect()
}

/// Where the cgroup v2 hierarchy is mounted.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// A path below [`CGROUP_ROOT`], as from it: what is opened beneath the
/// hierarchy's root alone. None for one not below it.
pub fn below_root(path: &std::path::Path) -> Option<&std::path::Path> {
    path.strip_prefix(CGROUP_ROOT).ok().filter(|p| !p.as_os_str().is_empty())
}

/// The `cgroup.procs` of the peer's group on a cgroup v2 hierarchy alone,
/// from `/proc/PID/cgroup`, whose one line is then `0::/PATH`: where the
/// step's guard-session puts itself before it runs, so the step counts
/// against the peer's limits and ends with the peer's service. Each line of
/// a version 1 hierarchy of Guard's own, which has no controller and so
/// counts nothing (`membership.rs`), is passed by: the one in use, and any
/// earlier one the kernel has not yet ended. Only root can make one.
pub fn cgroup_procs(cgroup: &[u8]) -> Result<PathBuf, &'static str> {
    let not_v2 = "the asking process is not on a cgroup v2 hierarchy alone";
    let body = cgroup.strip_suffix(b"\n").ok_or(not_v2)?;
    let guards = |l: &&[u8]| {
        let mut f = l.splitn(3, |b| *b == b':');
        let (_, controllers) = (f.next(), f.next());
        controllers
            .and_then(|c| c.strip_prefix(b"name="))
            .and_then(|n| std::str::from_utf8(n).ok())
            .is_some_and(crate::membership::valid_name)
    };
    let rest: Vec<&[u8]> = body.split(|b| *b == b'\n').filter(|l| !guards(l)).collect();
    let [line] = rest.as_slice() else {
        return Err(not_v2);
    };
    let path = line.strip_prefix(b"0::").ok_or(not_v2)?;
    let rel = path.strip_prefix(b"/").ok_or("the asking process's cgroup is not a path")?;
    // An empty component first would make the rest absolute, and the push
    // below would put it in place of the hierarchy.
    if path.contains(&0) || (!rel.is_empty() && rel.split(|b| *b == b'/').any(|p| p.is_empty() || p == b"." || p == b"..")) {
        return Err("the asking process's cgroup is not a plain path");
    }
    if path.ends_with(b" (deleted)") {
        return Err("the asking process's cgroup has been removed");
    }
    let mut out = PathBuf::from(CGROUP_ROOT);
    if !rel.is_empty() {
        out.push(std::ffi::OsStr::from_bytes(rel));
    }
    out.push("cgroup.procs");
    Ok(out)
}

/// The signals the peer ignores, from `SigIgn` in its `/proc/PID/status`,
/// a mask in hexadecimal, bit 0 for signal 1.
pub fn ignored_signals(status: &[u8]) -> Option<u64> {
    u64::from_str_radix(crate::procfs::status_field(status, "SigIgn")?, 16).ok()
}

/// The peer's `/proc/PID/status`: no_new_privs not set and no seccomp
/// filter, since an account that is not root enters a Landlock domain or a
/// seccomp filter only with no_new_privs set; one that is in either is in a
/// sandbox this socket must not let it leave.
pub fn judge_status(status: &[u8]) -> Result<(), &'static str> {
    match crate::procfs::status_field(status, "NoNewPrivs") {
        Some("0") => {}
        Some(_) => return Err("the asking process has no_new_privs set, as a sandbox's processes have"),
        None => return Err("the asking process's no_new_privs could not be read"),
    }
    match crate::procfs::status_field(status, "Seccomp") {
        Some("0") => Ok(()),
        Some(_) => Err("the asking process is in a seccomp filter"),
        None => Err("the asking process's seccomp mode could not be read"),
    }
}

/// Whether the peer is in each of guardd-linux's own namespaces: by the
/// links `/proc/PID/ns` holds, given in `NAMESPACES`' order, each read or
/// not. One the kernel has not, read for neither, is passed by.
pub fn judge_namespaces(own: &[Option<OsString>], peer: &[Option<OsString>]) -> Result<(), String> {
    for (i, name) in NAMESPACES.iter().enumerate() {
        match (own.get(i).cloned().flatten(), peer.get(i).cloned().flatten()) {
            (None, None) => {}
            (Some(a), Some(b)) if a == b => {}
            _ => return Err(format!("the asking process is not in guardd-linux's own {name} namespace")),
        }
    }
    Ok(())
}

/// Whether the peer's security label, `/proc/PID/attr/current`, is
/// guardd-linux's own: a process an AppArmor or SELinux profile confines is
/// refused. Neither read, as on a kernel without such a module, is equal.
pub fn judge_label(own: Option<&[u8]>, peer: Option<&[u8]>) -> Result<(), &'static str> {
    if own == peer { Ok(()) } else { Err("the asking process runs under a security label that is not guardd-linux's own") }
}

/// Slots held at once, all and by account: the steps running through the
/// account socket, or the connections being judged.
#[derive(Debug)]
pub struct Slots {
    max: usize,
    max_each: usize,
    total: usize,
    by_uid: HashMap<u32, usize>,
}

impl Slots {
    pub fn new(max: usize, max_each: usize) -> Slots {
        Slots { max, max_each, total: 0, by_uid: HashMap::new() }
    }

    /// Take a slot for `uid`, if one is free.
    pub fn take(&mut self, uid: u32) -> bool {
        let n = self.by_uid.get(&uid).copied().unwrap_or(0);
        if self.total >= self.max || n >= self.max_each {
            return false;
        }
        self.total += 1;
        self.by_uid.insert(uid, n + 1);
        true
    }

    pub fn give(&mut self, uid: u32) {
        if let Some(n) = self.by_uid.get_mut(&uid) {
            *n -= 1;
            self.total -= 1;
            if *n == 0 {
                self.by_uid.remove(&uid);
            }
        }
    }
}

/// One job's record: what was refused to the account's processes while
/// it was open.
#[derive(Clone, Debug, Default)]
struct JobRecord {
    /// The job it is for: its run, attempt and name.
    job: String,
    total: u64,
    by_rule: BTreeMap<String, u64>,
    shown: Vec<Shown>,
    /// Ended or opened again during its job.
    reopened: bool,
}

/// How many ended jobs a runner's record remembers, to tell when one is
/// opened again during its job.
const ENDED_KEPT: usize = 16;

/// The job records, one for each runner of each account, keyed by the
/// account and the runner's name, each for one job. Each is in memory
/// alone, so a restart of guardd-linux loses it, and the job-completed hook
/// then finds none: the case in which the job may have run unguarded.
#[derive(Debug, Default)]
pub struct Jobs {
    records: HashMap<(u32, String), JobRecord>,
    /// The jobs whose records each runner has ended, the latest last.
    ended: HashMap<(u32, String), std::collections::VecDeque<String>>,
}

impl Jobs {
    /// Open the record of `job` on `runner` of `uid`. That job's record open
    /// already keeps what it holds and is marked reopened, and so is one
    /// opened again once ended: either happens only during the job, as the
    /// started hook runs once. Another job's record of the runner still open
    /// is an earlier job whose end was not seen: it is ended, its count
    /// given, and a new one opened.
    pub fn start(&mut self, uid: u32, runner: &str, job: &str) -> Result<wire::JobStarted, &'static str> {
        let key = (uid, runner.to_owned());
        if let Some(r) = self.records.get_mut(&key) {
            if r.job == job {
                r.reopened = true;
                return Ok(wire::JobStarted::Reopened);
            }
            let earlier = r.total;
            self.records.insert(key, JobRecord { job: job.to_owned(), ..JobRecord::default() });
            return Ok(wire::JobStarted::EndedEarlier(earlier));
        }
        if self.records.len() >= MAX_JOBS {
            return Err("too many runners have a job's record open");
        }
        let again = self.ended.get(&key).is_some_and(|e| e.iter().any(|j| j == job));
        self.records.insert(key, JobRecord { job: job.to_owned(), reopened: again, ..JobRecord::default() });
        Ok(if again { wire::JobStarted::Reopened } else { wire::JobStarted::Opened })
    }

    /// End the record of `job` on `runner` of `uid`, and give what it holds;
    /// none if that runner has no record of that job.
    pub fn end(&mut self, uid: u32, runner: &str, job: &str, mode: &str) -> Option<Summary> {
        let key = (uid, runner.to_owned());
        if self.records.get(&key).is_none_or(|r| r.job != job) {
            return None;
        }
        let r = self.records.remove(&key)?;
        if !self.ended.contains_key(&key) && self.ended.len() >= MAX_JOBS {
            self.ended.clear();
        }
        let ended = self.ended.entry(key).or_default();
        ended.push_back(job.to_owned());
        while ended.len() > ENDED_KEPT {
            ended.pop_front();
        }
        Some(Summary {
            mode: mode.to_owned(),
            total: r.total,
            by_rule: r.by_rule.into_iter().collect(),
            shown: r.shown,
            restarted: false,
            reopened: r.reopened,
        })
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Note a refusal to a process of `uid` in each of its runners' open
    /// records: which runner's job a process is in is not known, so an
    /// account that serves two runners has each told the other's too.
    pub fn refused(&mut self, uid: u32, rule: &str, program: &str, path: &[u8]) {
        for ((u, _), r) in self.records.iter_mut() {
            if *u != uid {
                continue;
            }
            r.total += 1;
            *r.by_rule.entry(rule.to_owned()).or_default() += 1;
            if r.shown.len() < wire::MAX_SHOWN {
                let cap = |b: &[u8]| b[..b.len().min(SHOWN_FIELD)].to_vec();
                r.shown.push(Shown { rule: rule.to_owned(), program: cap(program.as_bytes()), path: cap(path) });
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.records.len()
    }
}

#[cfg(target_os = "linux")]
pub use serve::{SessionProgram, serve};

/// The socket itself, and what root does for a step. Linux only.
#[cfg(target_os = "linux")]
mod serve {
    use std::ffi::{CString, OsString};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::time::Instant;

    use super::*;
    use crate::control::Msg;
    use crate::control::socket::{self, AccountAsked, Ask};
    use crate::wire::{AccountRequest, RUN_FDS};

    /// `KEYCTL_JOIN_SESSION_KEYRING`.
    const KEYCTL_JOIN_SESSION_KEYRING: libc::c_long = 1;
    /// What one connection may take while its request is read.
    const MAX_READ: usize = wire::MAX_ACCOUNT_REQUEST;

    /// guard-session, beside guardd-linux's own program, as found when the
    /// account socket is offered: root's, not writable by others, reached
    /// through folders only root may write. Only this is ever started.
    #[derive(Clone, Debug)]
    pub struct SessionProgram(PathBuf);

    impl SessionProgram {
        pub fn beside_this_program() -> io::Result<SessionProgram> {
            let own = std::fs::read_link("/proc/self/exe")?;
            let folder = own.parent().ok_or_else(|| io::Error::other("guardd-linux's program has no folder"))?;
            if own.file_name() != Some(std::ffi::OsStr::new("guardd-linux")) {
                return Err(io::Error::other("guardd-linux's program is not named guardd-linux, so guard-session would not know it as its starter"));
            }
            socket::chain_is_owners(folder, 0)?;
            let p = folder.join("guard-session");
            let m = std::fs::symlink_metadata(&p)?;
            if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                return Err(io::Error::other(format!("{} is not a file root's alone", p.display())));
            }
            Ok(SessionProgram(p))
        }
    }

    /// What the account socket's threads share.
    #[derive(Clone)]
    struct Shared {
        worker: mpsc::Sender<Msg>,
        program: SessionProgram,
        /// Connections being judged and read.
        judging: Arc<Mutex<Slots>>,
        /// Steps running.
        running: Arc<Mutex<Slots>>,
        log: Arc<dyn Fn(String) + Send + Sync>,
        /// The cgroup v2 hierarchy's root, opened once at start, below
        /// which alone a step's procs file is opened; or why it could not
        /// be, when no step is made.
        cgroup_root: Arc<Result<OwnedFd, String>>,
    }

    /// The cgroup v2 hierarchy's root, opened as a place to resolve from,
    /// and only if it is a cgroup v2 file system.
    fn open_cgroup_root() -> Result<OwnedFd, String> {
        let path = CString::new(CGROUP_ROOT).map_err(|e| e.to_string())?;
        // SAFETY: a NUL-terminated path; the descriptor is ours if made.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(format!("cannot open {CGROUP_ROOT}: {}", io::Error::last_os_error()));
        }
        // SAFETY: a descriptor just made, owned from here.
        let root = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: a zeroed statfs is valid; fstatfs fills it.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: a live descriptor and a writable statfs.
        if unsafe { libc::fstatfs(root.as_raw_fd(), &mut st) } != 0 {
            return Err(format!("cannot read {CGROUP_ROOT}'s file system: {}", io::Error::last_os_error()));
        }
        if st.f_type != libc::CGROUP2_SUPER_MAGIC {
            return Err(format!("{CGROUP_ROOT} is not a cgroup v2 hierarchy"));
        }
        Ok(root)
    }

    /// `path`, below `root`, opened for writing with no step out of it: no
    /// `..` above it, no other mount, no link of any kind followed.
    fn open_beneath(root: &OwnedFd, path: &Path) -> io::Result<OwnedFd> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // SAFETY: a zeroed open_how is valid; its fields are set below.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_WRONLY | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
        // SAFETY: a live directory descriptor, a NUL-terminated path and an
        // open_how of the size given; the descriptor is ours if made.
        let fd = unsafe { libc::syscall(libc::SYS_openat2, root.as_raw_fd(), path.as_ptr(), &how, size_of::<libc::open_how>()) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor just made, owned from here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    /// A slot held, given back when dropped.
    struct Held {
        slots: Arc<Mutex<Slots>>,
        uid: u32,
    }

    impl Held {
        fn take(slots: &Arc<Mutex<Slots>>, uid: u32) -> Option<Held> {
            slots.lock().unwrap_or_else(PoisonError::into_inner).take(uid).then(|| Held { slots: Arc::clone(slots), uid })
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            self.slots.lock().unwrap_or_else(PoisonError::into_inner).give(self.uid);
        }
    }

    /// Serve the account socket. The accept loop does nothing but accept,
    /// read the kernel's credentials and take a judging slot; any refusal
    /// there is written without waiting and closed, never drained, so no
    /// peer can hold the loop. Each connection is then judged and read on a
    /// thread of its own, and only a peer judged, with a whole request, takes a
    /// step's slot. An account the service does not name is refused there too,
    /// and named in a line at most once a minute, so that no account can fill
    /// the log by connecting.
    pub fn serve(listener: UnixListener, worker: mpsc::Sender<Msg>, program: SessionProgram, allowed: Allowed, log: impl Fn(String) + Send + Sync + 'static) {
        let cgroup_root = open_cgroup_root();
        if let Err(why) = &cgroup_root {
            log(format!("account: no step will be made: {why}"));
        }
        let shared = Shared {
            worker,
            program,
            judging: Arc::new(Mutex::new(Slots::new(MAX_JUDGING, MAX_JUDGING_PER_ACCOUNT))),
            running: Arc::new(Mutex::new(Slots::new(MAX_RUNS, MAX_RUNS_PER_ACCOUNT))),
            log: Arc::new(log),
            cgroup_root: Arc::new(cgroup_root),
        };
        let mut said: HashMap<u32, Instant> = HashMap::new();
        for s in listener.incoming() {
            let Ok(s) = s else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let Ok((_, uid, gid)) = socket::peer_full(&s) else { continue };
            if uid == 0 || gid == 0 {
                socket::refuse_now(s, &wire::error_reply("root's user or group asks at the control socket or through sudo, not here"));
                continue;
            }
            if !allowed.answers(uid) {
                let name = passwd_name(uid);
                let (reply, line) = not_named(uid, name.as_deref());
                socket::refuse_now(s, &reply);
                let now = Instant::now();
                if said.get(&uid).is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
                    if said.len() >= 1024 {
                        said.clear();
                    }
                    said.insert(uid, now);
                    (shared.log)(line);
                }
                continue;
            }
            let Some(judging) = Held::take(&shared.judging, uid) else {
                socket::refuse_now(s, &wire::error_reply("guardd-linux is busy: too many of this account's connections are being judged"));
                continue;
            };
            let thread_shared = shared.clone();
            let spawned = std::thread::Builder::new().name("account".into()).spawn(move || {
                if let Err(why) = one(s, uid, gid, judging, &thread_shared) {
                    (thread_shared.log)(format!("account: uid {uid}: {why}"));
                }
            });
            // A thread that could not start gave its slot back as it was
            // dropped, with the connection.
            drop(spawned);
        }
    }

    /// The name `/etc/passwd` gives `uid`, read from at most 1 MiB of it.
    fn passwd_name(uid: u32) -> Option<String> {
        let mut text = String::new();
        std::fs::File::open("/etc/passwd").ok()?.take(1 << 20).read_to_string(&mut text).ok()?;
        name_in_passwd(&text, uid)
    }

    /// Read a readlink, or none.
    fn link(p: impl AsRef<Path>) -> Option<OsString> {
        std::fs::read_link(p).ok().map(PathBuf::into_os_string)
    }

    /// The peer's pid, from its pidfd's `fdinfo`, and whether the pidfd's
    /// process still runs (`pidfd.rs`).
    fn pid_of(pidfd: &OwnedFd) -> Option<u32> {
        crate::pidfd::pid_of(pidfd.as_fd())
    }

    fn still_runs(pidfd: &OwnedFd) -> bool {
        crate::pidfd::still_runs(pidfd.as_fd())
    }

    /// Who the peer is, judged: its pid, or why it is not answered. Every
    /// check is made on the process its pidfd names, which must still run
    /// once they are done, so no other process given its number is judged.
    fn admit(s: &UnixStream, shared: &Shared) -> Result<(u32, OwnedFd), String> {
        let pidfd = crate::pidfd::peer_pidfd(s.as_fd()).map_err(|e| format!("the kernel gave no pidfd for the asking process: {e}"))?;
        let pid = pid_of(&pidfd).ok_or("the asking process has ended")?;
        let status = std::fs::read(format!("/proc/{pid}/status")).map_err(|e| format!("cannot read the asking process: {e}"))?;
        judge_status(&status)?;
        let own: Vec<Option<OsString>> = NAMESPACES.iter().map(|n| link(format!("/proc/self/ns/{n}"))).collect();
        let peer: Vec<Option<OsString>> = NAMESPACES.iter().map(|n| link(format!("/proc/{pid}/ns/{n}"))).collect();
        judge_namespaces(&own, &peer)?;
        let label = |p: String| std::fs::read(p).ok();
        judge_label(label("/proc/self/attr/current".into()).as_deref(), label(format!("/proc/{pid}/attr/current")).as_deref())?;
        // In no session, by lineage, as the worker knows it.
        ask_worker_for(shared, pid, 0, Ask::InNoSession)?;
        if !still_runs(&pidfd) {
            return Err("the asking process ended while it was judged".into());
        }
        Ok((pid, pidfd))
    }

    /// The worker's answer: `ok`, or for a job a reply to send; its error
    /// as why.
    fn ask_worker_for(shared: &Shared, pid: u32, uid: u32, ask: Ask) -> Result<Vec<u8>, String> {
        let (tx, rx) = mpsc::sync_channel(1);
        shared.worker.send(Msg::Account(AccountAsked { pid, uid, ask, reply: tx })).map_err(|_| "guardd-linux is stopping".to_owned())?;
        let reply = rx.recv_timeout(Duration::from_secs(5)).map_err(|_| "guardd-linux did not answer in time".to_owned())?;
        match reply.strip_prefix(b"error ") {
            Some(why) => Err(String::from_utf8_lossy(why.strip_suffix(b"\n").unwrap_or(why)).into_owned()),
            None => Ok(reply),
        }
    }

    /// Read the request: its first byte with any descriptors on it, then
    /// the rest, until its `go` line, within its cap and `REQUEST_WAIT`.
    /// Gives the request, its descriptors, and what came after it.
    fn read_request(s: &UnixStream) -> Result<(AccountRequest, Vec<OwnedFd>, Vec<u8>), String> {
        let deadline = Instant::now() + REQUEST_WAIT;
        let left = || deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or("the request did not come in time".to_owned());
        s.set_read_timeout(Some(left()?)).map_err(|e| e.to_string())?;
        let mut first = [0u8; 1];
        let r = crate::fdpass::recv_with_fds(s.as_fd(), &mut first, RUN_FDS).map_err(|e| format!("cannot read the request: {e}"))?;
        if r.len == 0 {
            return Err("the asking process sent nothing".into());
        }
        if r.truncated {
            return Err(format!("the request carried more than {RUN_FDS} descriptors"));
        }
        let mut got = first.to_vec();
        let mut buf = vec![0u8; 64 * 1024];
        // Each read's bytes are looked through once, with the three before
        // them for a go line split across reads.
        let mut seen = 0;
        let end = loop {
            if let Some(end) = wire::account_request_end_from(&got, seen) {
                break end;
            }
            seen = got.len();
            if got.len() > MAX_READ {
                return Err("the request is past its cap".into());
            }
            s.set_read_timeout(Some(left()?)).map_err(|e| e.to_string())?;
            match (&*s).read(&mut buf) {
                Ok(0) => return Err("the request ended before its go line".into()),
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("the request did not come whole: {e}")),
            }
        };
        let rest = got.split_off(end);
        let request = wire::parse_account_request(&got)?;
        Ok((request, r.fds, rest))
    }

    /// Write `reply`, then close cleanly, as the control socket does.
    fn finish(s: UnixStream, reply: &[u8]) {
        let _ = socket::finish(s, reply);
    }

    /// Serve one connection: the peer judged first, then its request read,
    /// so nothing a peer not answered sends is read.
    fn one(s: UnixStream, uid: u32, gid: u32, judging: Held, shared: &Shared) -> Result<(), String> {
        let (pid, pidfd) = match admit(&s, shared) {
            Ok(p) => p,
            Err(why) => {
                finish(s, &wire::error_reply(&why));
                return Err(format!("refused: {why}"));
            }
        };
        let (request, fds, rest) = match read_request(&s) {
            Ok(r) => r,
            Err(why) => {
                finish(s, &wire::error_reply(&why));
                return Err(format!("refused pid {pid}: {why}"));
            }
        };
        match request {
            AccountRequest::JobStart { .. } | AccountRequest::JobEnd { .. } => {
                if !fds.is_empty() {
                    finish(s, &wire::error_reply("a job's request carries no descriptor"));
                    return Err("refused: a job's request carried descriptors".into());
                }
                let ask = match request {
                    AccountRequest::JobStart { runner, job } => Ask::JobStart { runner, job },
                    AccountRequest::JobEnd { runner, job } => Ask::JobEnd { runner, job },
                    AccountRequest::Run { .. } => unreachable!("matched above"),
                };
                let reply = ask_worker_for(shared, pid, uid, ask).unwrap_or_else(|why| wire::error_reply(&why));
                finish(s, &reply);
                Ok(())
            }
            AccountRequest::Run { args, env } => {
                // Judged, with its whole request: only now a step's slot.
                let Some(_running) = Held::take(&shared.running, uid) else {
                    finish(s, &wire::error_reply("guardd-linux is busy: too many steps run through the account socket"));
                    return Err("refused: busy".into());
                };
                drop(judging);
                let ran = run(&s, uid, gid, pid, &pidfd, &args, &env, fds, rest, shared);
                if let Err(why) = &ran {
                    finish(s, &wire::error_reply(why));
                }
                ran
            }
        }
    }

    /// What of the peer the step's guard-session is given before it runs.
    struct Context {
        limits: Vec<(libc::__rlimit_resource_t, libc::rlimit)>,
        oom: Vec<u8>,
        nice: i32,
        umask: libc::mode_t,
        cpus: libc::cpu_set_t,
        /// The peer's cgroup's `cgroup.procs`, opened before the fork below
        /// the hierarchy's root alone.
        cgroup_procs: RawFd,
        /// The signals the peer ignores, `SigIgn` in its status: those an
        /// exec'd child of its would still ignore, all others default.
        ignored: u64,
        cwd: RawFd,
    }

    const RESOURCES: [libc::__rlimit_resource_t; 16] = [
        libc::RLIMIT_AS,
        libc::RLIMIT_CORE,
        libc::RLIMIT_CPU,
        libc::RLIMIT_DATA,
        libc::RLIMIT_FSIZE,
        libc::RLIMIT_LOCKS,
        libc::RLIMIT_MEMLOCK,
        libc::RLIMIT_MSGQUEUE,
        libc::RLIMIT_NICE,
        libc::RLIMIT_NOFILE,
        libc::RLIMIT_NPROC,
        libc::RLIMIT_RSS,
        libc::RLIMIT_RTPRIO,
        libc::RLIMIT_RTTIME,
        libc::RLIMIT_SIGPENDING,
        libc::RLIMIT_STACK,
    ];

    /// The peer's context, and the procs file it names, which must outlive
    /// the fork.
    fn context(pid: u32, cwd: RawFd, root: &OwnedFd) -> Result<(Context, OwnedFd), String> {
        let mut limits = Vec::new();
        for r in RESOURCES {
            // SAFETY: a zeroed rlimit is valid; prlimit fills it.
            let mut l: libc::rlimit = unsafe { std::mem::zeroed() };
            // SAFETY: reads the peer's limit into `l`.
            if unsafe { libc::prlimit(pid as libc::pid_t, r, std::ptr::null(), &mut l) } != 0 {
                return Err(format!("cannot read the asking process's resource limits: {}", io::Error::last_os_error()));
            }
            limits.push((r, l));
        }
        let read = |what: &str| std::fs::read(format!("/proc/{pid}/{what}")).map_err(|e| format!("cannot read the asking process's {what}: {e}"));
        let oom = read("oom_score_adj")?.trim_ascii().to_vec();
        if oom.is_empty() || !oom.iter().all(|b| b.is_ascii_digit() || *b == b'-') {
            return Err("the asking process's oom_score_adj is not a number".into());
        }
        let nice = crate::procfs::parse_stat_nice(&read("stat")?).ok_or("the asking process's nice value could not be read")?;
        let status = read("status")?;
        let umask = crate::procfs::status_field(&status, "Umask").and_then(|u| libc::mode_t::from_str_radix(u, 8).ok()).ok_or("the asking process's umask could not be read")?;
        // SAFETY: a zeroed cpu_set_t is an empty set; the call fills it.
        let mut cpus: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: reads the peer's processors into `cpus`.
        if unsafe { libc::sched_getaffinity(pid as libc::pid_t, size_of::<libc::cpu_set_t>(), &mut cpus) } != 0 {
            return Err(format!("cannot read the asking process's processors: {}", io::Error::last_os_error()));
        }
        let procs = cgroup_procs(&read("cgroup")?)?;
        let below = below_root(&procs).ok_or("the asking process's cgroup is not below the hierarchy")?;
        let procs = open_beneath(root, below).map_err(|e| format!("cannot open the asking process's cgroup below {CGROUP_ROOT}: {e}"))?;
        let ignored = ignored_signals(&status).ok_or("the asking process's ignored signals could not be read")?;
        Ok((Context { limits, oom, nice, umask, cpus, cgroup_procs: procs.as_raw_fd(), ignored, cwd }, procs))
    }

    /// In the child, before it runs guard-session: only system calls, no
    /// allocation, since guardd-linux has other threads. No groups, a
    /// session keyring of its own, the peer's limits, out-of-memory
    /// adjustment, nice value, umask, processors and ignored signals, the
    /// peer's cgroup, the working folder as descriptor 3, and no other
    /// descriptor past 2.
    fn prepare(c: &Context) -> io::Result<()> {
        let fail = || Err(io::Error::last_os_error());
        // SAFETY: each call changes only this child, from values made
        // before the fork.
        unsafe {
            // Each signal ignored as the peer ignores it, the rest default,
            // as an exec'd child of the peer would have them; guardd-linux's
            // own, such as an ignored SIGINT, are not passed on. The C
            // library refuses its own signals, which are passed by.
            for sig in 1..=64 {
                if sig == libc::SIGKILL || sig == libc::SIGSTOP {
                    continue;
                }
                let mut act: libc::sigaction = std::mem::zeroed();
                // Never SIGCHLD: ignored, it would keep root's guard-session
                // from waiting for anything.
                let ignored = sig != libc::SIGCHLD && c.ignored & (1u64 << (sig - 1)) != 0;
                act.sa_sigaction = if ignored { libc::SIG_IGN } else { libc::SIG_DFL };
                if libc::sigaction(sig, &act, std::ptr::null_mut()) != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
                    return fail();
                }
            }
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return fail();
            }
            if libc::syscall(libc::SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, std::ptr::null::<libc::c_char>()) < 0
                && io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
            {
                return fail();
            }
            for (r, l) in &c.limits {
                if libc::setrlimit(*r, l) != 0 {
                    return fail();
                }
            }
            if libc::setpriority(libc::PRIO_PROCESS, 0, c.nice) != 0 {
                return fail();
            }
            libc::umask(c.umask);
            if libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &c.cpus) != 0 {
                return fail();
            }
            let fd = libc::open(c"/proc/self/oom_score_adj".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return fail();
            }
            let n = libc::write(fd, c.oom.as_ptr().cast(), c.oom.len());
            libc::close(fd);
            if n != c.oom.len() as isize {
                return fail();
            }
            if libc::write(c.cgroup_procs, b"0".as_ptr().cast(), 1) != 1 {
                return fail();
            }
            if c.cwd == 3 {
                if libc::fcntl(3, libc::F_SETFD, 0) != 0 {
                    return fail();
                }
            } else if libc::dup2(c.cwd, 3) != 3 {
                return fail();
            }
            if libc::close_range(4, libc::c_uint::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0 {
                return fail();
            }
        }
        Ok(())
    }

    /// The status as guard-session would give it: its own, or 128 and the
    /// signal that ended it.
    fn code(st: std::process::ExitStatus) -> i32 {
        st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0))
    }

    /// Make the step: start guard-session as root for the peer, tell the
    /// peer, pass on its signals, end the step if the peer ends, and give
    /// back the status.
    #[allow(clippy::too_many_arguments)]
    fn run(
        s: &UnixStream,
        uid: u32,
        gid: u32,
        pid: u32,
        pidfd: &OwnedFd,
        args: &[Vec<u8>],
        env: &[Vec<u8>],
        fds: Vec<OwnedFd>,
        mut got: Vec<u8>,
        shared: &Shared,
    ) -> Result<(), String> {
        let argv = session_args(uid, gid, args)?;
        if fds.len() != RUN_FDS {
            return Err(format!("a step carries {RUN_FDS} descriptors, its standard input, output and error and its working folder"));
        }
        let mut fds = fds.into_iter();
        let (stdin, stdout, stderr, cwd) = (fds.next().unwrap(), fds.next().unwrap(), fds.next().unwrap(), fds.next().unwrap());
        if !std::fs::File::from(cwd.try_clone().map_err(|e| e.to_string())?).metadata().is_ok_and(|m| m.is_dir()) {
            return Err("the working folder passed is not a folder".into());
        }
        let root = shared.cgroup_root.as_ref().as_ref().map_err(|why| format!("no step is made: {why}"))?;
        let (ctx, procs) = context(pid, cwd.as_raw_fd(), root)?;
        let carriers = crate::carriers::encode(&env_pairs(env));
        let mut cmd = Command::new(&shared.program.0);
        cmd.args(&argv)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .envs(carriers)
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        // SAFETY: `prepare` makes only system calls, from values made
        // before the fork.
        unsafe { cmd.pre_exec(move || prepare(&ctx)) };
        if !still_runs(pidfd) {
            return Err("the asking process ended before its step started".into());
        }
        let mut child = cmd.spawn().map_err(|e| format!("cannot start guard-session for the step: {e}"))?;
        drop(cwd);
        drop(procs);
        drop(cmd);
        let step = child.id();
        (shared.log)(format!("account: made a CI job's step for uid {uid} gid {gid}, asked by pid {pid}: guard-session pid {step}"));
        // SAFETY: a pidfd for this thread's own child.
        let child_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, step as libc::pid_t, 0) };
        if child_fd < 0 {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("cannot watch the step: {}", io::Error::last_os_error()));
        }
        // SAFETY: a new descriptor this thread owns.
        let child_fd = unsafe { OwnedFd::from_raw_fd(child_fd as RawFd) };
        let ended = |why: &str| (shared.log)(format!("account: the step of uid {uid}, guard-session pid {step}, was ended: {why}"));
        if (&*s).write_all(wire::STARTED).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            ended("the asking process did not take the word that it started");
            return Ok(());
        }
        let _ = s.set_nonblocking(true);
        loop {
            // Each whole line the peer sent: a signal to pass on, or else
            // the step ends.
            while let Some(i) = got.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = got.drain(..=i).collect();
                match wire::parse_signal_line(&line[..line.len() - 1]) {
                    // SAFETY: signals this thread's own child, not yet reaped.
                    Some(sig) => unsafe {
                        libc::kill(step as libc::pid_t, sig);
                    },
                    None => {
                        let _ = child.kill();
                        let _ = child.wait();
                        ended("the asking process sent what is not a signal");
                        return Ok(());
                    }
                }
            }
            if got.len() > wire::MAX_PEER_LINE {
                let _ = child.kill();
                let _ = child.wait();
                ended("the asking process sent a line too long");
                return Ok(());
            }
            // The connection, the step's guard-session, and the process that
            // asked, whose end ends the step though it handed its
            // connection on.
            let mut p = [
                libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: child_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            // SAFETY: polls three descriptors this thread holds.
            unsafe { libc::poll(p.as_mut_ptr(), 3, -1) };
            if p[2].revents != 0 && p[1].revents == 0 {
                let _ = child.kill();
                let _ = child.wait();
                ended("the asking process ended or closed its connection");
                return Ok(());
            }
            if p[1].revents != 0 {
                let st = child.wait().map_err(|e| e.to_string())?;
                let c = code(st);
                (shared.log)(format!("account: the step of uid {uid}, guard-session pid {step}, ended with status {c}"));
                let _ = s.set_nonblocking(false);
                finish(s.try_clone().map_err(|e| e.to_string())?, &wire::status_reply(c));
                return Ok(());
            }
            if p[0].revents != 0 {
                let mut buf = [0u8; 64];
                match (&*s).read(&mut buf) {
                    Ok(0) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        ended("the asking process ended or closed its connection");
                        return Ok(());
                    }
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        ended("the asking process's connection failed");
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The account socket answers only the
    /// accounts the service names, never root, and none when none is named;
    /// one not named is refused, named in the reply and guardd-linux's line.
    #[test]
    fn only_the_accounts_the_service_names_are_answered() {
        let a = Allowed::new([(1001, "runner".to_owned()), (0, "root".to_owned()), (1001, "again".to_owned()), (1002, "build".to_owned())]);
        assert!(a.answers(1001) && a.answers(1002));
        assert!(!a.answers(0) && !a.answers(1003));
        assert_eq!(a.describe(), "uid 1001 (runner), uid 1002 (build)");
        let none = Allowed::default();
        assert!(none.is_empty() && !none.answers(1001));
        let (reply, line) = not_named(65534, Some("nobody"));
        assert_eq!(reply, b"error the account uid 65534 (nobody) is not one this service names with --account-allow\n");
        assert_eq!(line, "account: refused uid 65534 (nobody), not an account this service names with --account-allow");
        assert_eq!(not_named(4242, None).1, "account: refused uid 4242, not an account this service names with --account-allow");
        let passwd = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nodd name:x:4000:4000::/:/bin/sh\n";
        assert_eq!(name_in_passwd(passwd, 65534).as_deref(), Some("nobody"));
        assert_eq!(name_in_passwd(passwd, 4000), None, "a name that is not a plain word is not repeated");
        assert_eq!(name_in_passwd(passwd, 1), None);
        // logind's name for a deleted account whose user ID a new one has.
        let text = "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\nnew:x:1004:1004::/home/new:/bin/sh\n";
        assert_eq!(name_now(text, 1004, "deleted"), "new");
        assert_eq!(name_now(text, 1004, "new"), "new");
        assert_eq!(name_now(text, 0, "toor"), "toor", "one of two names for a user ID");
        assert_eq!(name_now(text, 5000, "from-a-directory"), "from-a-directory", "an account the file does not hold");
    }

    fn words(w: &[&str]) -> Vec<Vec<u8>> {
        w.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    /// guard-session's arguments begin with the peer's account, which only
    /// guardd-linux gives, and carry the request's own as read; a request
    /// that names an account or asks for --allow-missing is refused, and a
    /// command's words are never read as options.
    #[test]
    fn the_step_runs_as_the_asking_account_alone_with_every_measure() {
        let a = session_args(1001, 118, &words(&["--secret", "S", "--closed", "/w/_temp", "--", "bash", "--user", "root"])).unwrap();
        let shown: Vec<String> = a.iter().map(|w| w.to_string_lossy().into_owned()).collect();
        assert_eq!(shown, ["--from-guardd", "1001:118", "--secret", "S", "--closed", "/w/_temp", "--", "bash", "--user", "root"]);
        let plain = session_args(1001, 118, &words(&["bash", "--allow-missing"])).unwrap();
        assert_eq!(plain[2..], ["--", "bash", "--allow-missing"].map(OsString::from));
        for (bad, why) in [
            (&["--user", "root", "true"][..], "names an account"),
            (&["--user", "1002", "--", "true"], "names an account"),
            (&["--from-guardd", "0:0", "--", "true"], "names an account"),
            (&["--allow-missing", "--", "true"], "--allow-missing"),
            (&["--help"], "not a step"),
            (&["--job-completed"], "not a step"),
            (&["--seecret", "X", "true"], "not guard-session's"),
            (&["--from-guardd", "1:1", "--user", "x", "true"], "not guard-session's"),
        ] {
            let e = session_args(1001, 118, &words(bad)).unwrap_err();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }

    #[test]
    fn each_variable_is_split_at_its_first_equals() {
        let env = env_pairs(&[b"A=1".to_vec(), b"B=x=y".to_vec(), b"=C=1".to_vec(), b"EMPTY=".to_vec(), b"NOEQUALS".to_vec()]);
        let shown: Vec<(String, String)> = env.iter().map(|(k, v)| (k.to_string_lossy().into(), v.to_string_lossy().into())).collect();
        assert_eq!(shown, [("A", "1"), ("B", "x=y"), ("=C", "1"), ("EMPTY", "")].map(|(k, v)| (k.to_owned(), v.to_owned())));
    }

    /// The step's group is the peer's, on cgroup v2 alone, by a plain path.
    #[test]
    fn the_step_goes_into_the_peers_cgroup_v2_group() {
        assert_eq!(cgroup_procs(b"0::/system.slice/actions.runner.x.service\n"), Ok(PathBuf::from("/sys/fs/cgroup/system.slice/actions.runner.x.service/cgroup.procs")));
        assert_eq!(cgroup_procs(b"0::/\n"), Ok(PathBuf::from("/sys/fs/cgroup/cgroup.procs")));
        for bad in [&b"0::/a\n1:name=systemd:/a\n"[..], b"12:pids:/a\n", b"0::/a", b"0::a\n", b"0::/a/../b\n", b"0::/a/./b\n", b"0::/a\0b\n"] {
            assert!(cgroup_procs(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    /// An empty component is no plain path, which the kernel never writes:
    /// one first would make the procs file a path outside the hierarchy.
    #[test]
    fn a_cgroup_path_with_an_empty_component_is_refused() {
        for bad in [&b"0:://etc/x\n"[..], b"0::/a//b\n", b"0::/a/\n"] {
            assert!(cgroup_procs(bad).is_err(), "{:?} gave {:?}", String::from_utf8_lossy(bad), cgroup_procs(bad));
        }
    }

    /// A removed cgroup, which the kernel marks ` (deleted)`, is refused;
    /// a procs file is opened by its path below the hierarchy's root.
    #[test]
    fn a_removed_cgroup_is_refused_and_a_procs_file_is_named_below_the_root() {
        use std::path::Path;
        assert!(cgroup_procs(b"0::/user.slice/x.scope (deleted)\n").is_err());
        assert_eq!(below_root(&cgroup_procs(b"0::/system.slice/r.service\n").unwrap()), Some(Path::new("system.slice/r.service/cgroup.procs")));
        assert_eq!(below_root(&cgroup_procs(b"0::/\n").unwrap()), Some(Path::new("cgroup.procs")));
        assert_eq!(below_root(Path::new("/etc/x/cgroup.procs")), None);
    }

    /// Guard's own cgroup version 1 hierarchy, with no controller, puts a
    /// line in every process's `/proc/PID/cgroup` (`membership.rs`): it is
    /// passed by, before or after the unified hierarchy's, and so is each
    /// one an earlier hierarchy of Guard's left until the kernel ended it;
    /// a name not of Guard's form, or one with a controller, is still
    /// refused, and so is a file with no unified line.
    #[test]
    fn guards_own_hierarchy_line_is_passed_by() {
        let unit = PathBuf::from("/sys/fs/cgroup/system.slice/actions.runner.x.service/cgroup.procs");
        let guard = "1:name=guard-0123456789abcdef0123456789abcdef:/";
        let older = "2:name=guard-fedcba9876543210fedcba9876543210:/";
        let after = format!("{guard}\n0::/system.slice/actions.runner.x.service\n");
        let before = format!("0::/system.slice/actions.runner.x.service\n{guard}/claude_code.200.5\n");
        let two = format!("{older}\n{guard}\n0::/system.slice/actions.runner.x.service\n");
        assert_eq!(cgroup_procs(after.as_bytes()), Ok(unit.clone()));
        assert_eq!(cgroup_procs(before.as_bytes()), Ok(unit.clone()));
        assert_eq!(cgroup_procs(two.as_bytes()), Ok(unit), "one left by an earlier hierarchy too");
        let not_guards = "1:name=guard-x:/\n0::/a\n";
        let with_controller = "1:pids,name=guard-0123456789abcdef0123456789abcdef:/\n0::/a\n";
        for bad in [not_guards, with_controller, "1:name=guard-0123456789abcdef0123456789abcdef:/\n"] {
            assert!(cgroup_procs(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    /// A peer in a sandbox it made itself, with no_new_privs or a seccomp
    /// filter, is refused, and so is one whose status cannot be read.
    #[test]
    fn a_peer_with_no_new_privs_or_a_seccomp_filter_is_refused() {
        assert_eq!(judge_status(b"Name:\tbash\nNoNewPrivs:\t0\nSeccomp:\t0\n"), Ok(()));
        assert!(judge_status(b"NoNewPrivs:\t1\nSeccomp:\t0\n").unwrap_err().contains("no_new_privs"));
        assert!(judge_status(b"NoNewPrivs:\t0\nSeccomp:\t2\n").unwrap_err().contains("seccomp"));
        assert!(judge_status(b"NoNewPrivs:\t0\n").is_err());
        assert!(judge_status(b"").is_err());
    }

    /// The peer's ignored signals, which the step's guard-session takes
    /// instead of guardd-linux's own.
    #[test]
    fn the_peers_ignored_signals_are_read_from_its_status() {
        assert_eq!(ignored_signals(b"SigBlk:\t0000000000010000\nSigIgn:\t0000000000001002\nSigCgt:\t0\n"), Some(0x1002));
        assert_eq!(ignored_signals(b"SigIgn:\tzz\n"), None);
        assert_eq!(ignored_signals(b""), None);
    }

    /// A peer in any namespace that is not guardd-linux's is refused: a
    /// session's process, in a PID namespace of its own, among them.
    #[test]
    fn a_peer_in_another_namespace_is_refused() {
        let ns = |pid: &str| -> Vec<Option<OsString>> { NAMESPACES.iter().map(|n| Some(OsString::from(format!("{n}:[{pid}]")))).collect() };
        let own = ns("1");
        assert_eq!(judge_namespaces(&own, &own), Ok(()));
        let mut session = own.clone();
        session[2] = Some("pid:[4026532900]".into());
        assert!(judge_namespaces(&own, &session).unwrap_err().contains("pid namespace"));
        let mut unread = own.clone();
        unread[0] = None;
        assert!(judge_namespaces(&own, &unread).unwrap_err().contains("user namespace"));
        let mut no_time = own.clone();
        no_time[7] = None;
        assert_eq!(judge_namespaces(&no_time, &no_time), Ok(()), "a namespace the kernel has not");
    }

    #[test]
    fn a_peer_under_another_security_label_is_refused() {
        assert_eq!(judge_label(Some(b"unconfined\n"), Some(b"unconfined\n")), Ok(()));
        assert_eq!(judge_label(None, None), Ok(()));
        assert!(judge_label(Some(b"unconfined\n"), Some(b"snap.x (enforce)\n")).is_err());
        assert!(judge_label(Some(b"unconfined\n"), None).is_err());
    }

    /// At most MAX_RUNS steps at once, MAX_RUNS_PER_ACCOUNT for one account.
    #[test]
    fn the_steps_at_once_are_bounded_in_all_and_by_account() {
        let mut s = Slots::new(MAX_RUNS, MAX_RUNS_PER_ACCOUNT);
        for _ in 0..MAX_RUNS_PER_ACCOUNT {
            assert!(s.take(1001));
        }
        assert!(!s.take(1001), "one account's share is full");
        assert!(s.take(1002));
        s.give(1001);
        assert!(s.take(1001));
        let mut all = Slots::new(MAX_RUNS, MAX_RUNS_PER_ACCOUNT);
        for i in 0..MAX_RUNS as u32 {
            assert!(all.take(2000 + i));
        }
        assert!(!all.take(9999), "every slot is taken");
        all.give(2000);
        assert!(all.take(9999));
        all.give(424242);
        assert_eq!(all.total, MAX_RUNS, "giving a slot never taken changes nothing");
    }

    /// One record an account; a second start replaces it and says so; the
    /// end gives what was refused to that account's processes alone; a
    /// record is bounded.
    #[test]
    fn a_jobs_record_is_its_accounts_and_bounded() {
        use wire::JobStarted::*;
        let mut j = Jobs::default();
        assert!(j.is_empty());
        assert_eq!(j.start(1001, "r1", "7.1.build"), Ok(Opened));
        j.refused(1001, "R-026", "/usr/bin/cat", b"/w/_temp/x");
        j.refused(1002, "R-001", "/usr/bin/cat", b"/home/b/.ssh/id");
        for _ in 0..(wire::MAX_SHOWN + 4) {
            j.refused(1001, "R-001", &"p".repeat(5000), &[b'/'; 5000]);
        }
        assert_eq!(j.end(1001, "r1", "8.1.build", "enforce"), None, "another job's end");
        let s = j.end(1001, "r1", "7.1.build", "enforce").expect("a record");
        assert_eq!((s.total, s.shown.len(), s.reopened), (wire::MAX_SHOWN as u64 + 5, wire::MAX_SHOWN, false));
        assert_eq!(s.by_rule, [("R-001".to_owned(), wire::MAX_SHOWN as u64 + 4), ("R-026".to_owned(), 1)]);
        assert!(s.shown.iter().all(|r| r.path.len() <= SHOWN_FIELD && r.program.len() <= SHOWN_FIELD));
        assert_eq!(j.end(1001, "r1", "7.1.build", "enforce"), None, "ended once");
        for uid in 0..MAX_JOBS as u32 {
            let _ = j.start(5000 + uid, "r", "1.1.j");
        }
        assert_eq!(j.len(), MAX_JOBS);
        assert!(j.start(424242, "r", "1.1.j").is_err(), "past the cap");
    }

    /// Two runners of one account keep a record each; a record opened again
    /// during its job keeps what it holds and fails the job's end, and so does
    /// one ended and opened again; an earlier job's record left open is ended
    /// by the next job's start.
    #[test]
    fn a_record_is_a_runners_job_and_opening_it_again_is_told() {
        use wire::JobStarted::*;
        let mut j = Jobs::default();
        assert_eq!(j.start(1001, "r1", "100.1.build"), Ok(Opened));
        assert_eq!(j.start(1001, "r2", "200.1.build"), Ok(Opened), "a second runner of the account");
        assert!(j.end(1001, "r1", "100.1.build", "enforce").is_some());
        assert!(j.end(1001, "r2", "200.1.build", "enforce").is_some(), "each runner ends its own");
        assert_eq!(j.start(1001, "r1", "101.1.build"), Ok(Opened));
        j.refused(1001, "R-001", "/usr/bin/cat", b"/h/.aws/credentials");
        assert_eq!(j.start(1001, "r1", "101.1.build"), Ok(Reopened));
        let s = j.end(1001, "r1", "101.1.build", "enforce").unwrap();
        assert_eq!((s.total, s.reopened), (1, true), "what was refused before is kept");
        assert_eq!(j.start(1001, "r1", "102.1.build"), Ok(Opened));
        j.refused(1001, "R-001", "/usr/bin/cat", b"/h/.aws/credentials");
        assert!(j.end(1001, "r1", "102.1.build", "enforce").is_some());
        assert_eq!(j.start(1001, "r1", "102.1.build"), Ok(Reopened), "ended, then opened again during the job");
        assert!(j.end(1001, "r1", "102.1.build", "enforce").unwrap().reopened);
        assert_eq!(j.start(1001, "r1", "103.1.build"), Ok(Opened));
        j.refused(1001, "R-001", "/usr/bin/cat", b"/h/.aws/credentials");
        assert_eq!(j.start(1001, "r1", "104.1.build"), Ok(EndedEarlier(1)), "an earlier job's record left open");
        assert!(!j.end(1001, "r1", "104.1.build", "enforce").unwrap().reopened);
    }
}
