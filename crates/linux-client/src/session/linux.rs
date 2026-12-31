//! What only Linux can do: start again with the clean environment, the PID
//! and mount namespaces and their /proc, the groups, the capabilities, the
//! account, no_new_privs, the Landlock domain, a session of its own and the
//! command itself. Each measure is a function of its own; `run` applies
//! them in turn.
//!
//! Started as root, there are three processes. guard-session itself waits
//! outside the namespaces. Its child is the PID namespace's first process,
//! which first waits until guard-session has asked guardd-linux to open the
//! session at it (`guard.rs`), so that nothing it or its children do is
//! outside the session; then it mounts the namespace's own /proc, hides the
//! closed folders in a mount namespace of the session's own (`closed.rs`),
//! and waits as its init. Its child
//! drops its groups and the bounding set's capabilities, becomes the job's
//! account, empties its capability sets, takes no_new_privs and the domain,
//! starts a session of its own, leaves no inherited descriptor past 2 open
//! across the exec, and becomes the command. When the command ends, the first process exits with
//! its status, and the kernel then kills every process left in the
//! namespace (`pid_namespaces(7)`). If guard-session itself is killed, the
//! first process is too, so the session cannot outlive it either.
//!
//! Started as another account, guard-session first starts itself again as
//! root through `sudo -n`, if sudo allows that (`sudo.rs`); it is then a
//! child of sudo, and ends with it. Where sudo does not, there is no
//! namespace: guard-session starts the command as its own child and waits
//! for it. Either way guard-session passes the
//! signals that end a step on to the command (`signals.rs`), and ends the
//! session if the command has not ended within the grace period.

use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::account::{self, Account, Plan};
use crate::account_socket;
use crate::as_account;
use crate::args::Options;
use crate::artifacts;
use crate::closed::{self, Held, Kind, Missing};
use crate::cover;
use crate::command_files;
use crate::environment;
use crate::guard;
use crate::landlock::{self, Ruleset};
use crate::signals::{FORWARDED, GRACE, POLL, Step, Supervisor};
use crate::status::{self, CANNOT_RUN, NOT_FOUND, OWN_FAILURE};
use crate::sudo;
use crate::wire;

const GROUPS: &str = "no supplementary groups";
const NAMESPACE: &str = "a PID namespace of its own";
const PROC: &str = "its own /proc";
const LANDLOCK: &str = "a Landlock domain";
const HIDDEN: &str = "the closed folders hidden";
const GUARD: &str = "the session opened in guardd-linux";
const LOCATED: &str = "a file an environment variable located as a credential";

/// The process name guard-session gives itself, which a restart by
/// descriptor would otherwise lose.
const NAME: &[u8] = b"guard-session\0";

/// From the kernel's `linux/prctl.h`.
const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

/// `_LINUX_CAPABILITY_VERSION_3`, from the kernel's `linux/capability.h`,
/// whose sets are 64 bits in two halves.
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// `struct __user_cap_header_struct`.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

/// `struct __user_cap_data_struct`, one half of each set.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

type Env = [(OsString, OsString)];

/// What the command gets, once every check is done.
struct Confinement {
    /// Drop every supplementary group, which needs root.
    drop_groups: bool,
    /// Run as this account, which needs root.
    account: Option<Account>,
    /// The domain's rule set, made but not yet applied.
    ruleset: Option<OwnedFd>,
    /// The signal mask guard-session started with, which the command gets
    /// back: guard-session blocks the signals it waits for.
    signal_mask: libc::sigset_t,
    /// Whether guard-session's caller had SIGCHLD ignored, which the command
    /// gets back.
    chld_ignored: bool,
}

/// Tell, in one line, a measure that cannot be applied.
fn not_applied(measure: &str, why: &str) {
    model::stderr_line!("guard-session: not applied: {measure} ({why})");
}

/// One measure of hiding not applied (`hide_closed`), as `not_applied`
/// tells it, its measure and why, and whether no `--allow-missing` passes
/// it by.
type Gap = Missing<(String, String)>;

/// Say why the command is not run, in the form a caller can tell from the
/// command's own output, and give guard-session's own failure status.
fn not_run(why: impl std::fmt::Display) -> i32 {
    model::stderr_line!("{}", status::not_run(&why.to_string()));
    OWN_FAILURE
}

/// Whether the session needs mounts of its own.
fn hides(o: &Options) -> bool {
    !o.closed.is_empty() || !o.read_only.is_empty()
}

fn refuse() -> i32 {
    not_run("a measure could not be applied; --allow-missing runs the command without it")
}

pub fn run(o: Options) -> i32 {
    // The name, which a restart by descriptor leaves as the descriptor's
    // number; failing to set it changes no measure.
    // NAME is NUL-terminated and shorter than the kernel's 16 bytes.
    prctl(libc::PR_SET_NAME, NAME.as_ptr() as libc::c_ulong);
    // SAFETY: reads this process's effective user and group.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    // The process that started this one, before anything can change it.
    let parent = std::os::unix::process::parent_id();

    // Started by guardd-linux for an account without sudo: the account it
    // names is taken only from the guardd-linux beside this program, as
    // root, as SUDO_UID is taken only when sudo started it.
    let from_guardd = o.from_guardd.map(|(uid, gid)| Account { uid, gid });
    let by_guardd = from_guardd.is_some() && euid == 0 && started_by_guardd(parent);
    if from_guardd.is_some() && !by_guardd {
        return not_run("--from-guardd is guardd-linux's own: it is taken only as root, from the guardd-linux beside this guard-session");
    }
    // guardd-linux passes the step's working folder as descriptor 3, as
    // the step's process opened it.
    // The path the kernel gives the folder passed, which must be one
    // guard-session can name, and later one the job's account can search.
    let mut passed_folder = None;
    if by_guardd {
        match std::fs::read_link("/proc/self/fd/3") {
            Ok(p) if p.as_os_str().as_bytes().first() == Some(&b'/') && !p.as_os_str().as_bytes().ends_with(b" (deleted)") => passed_folder = Some(p),
            _ => return not_run("the step's working folder, as passed, has no path here, as one from another mount namespace has not"),
        }
        // SAFETY: changes this process's working folder to an open
        // descriptor's, then closes that descriptor.
        let entered = unsafe { libc::fchdir(3) } == 0;
        let e = io::Error::last_os_error();
        // SAFETY: closes descriptor 3, which guardd-linux gave for this alone.
        unsafe { libc::close(3) };
        if !entered {
            return not_run(format!("cannot enter the step's working folder: {e}"));
        }
    }

    // 1. The environment, first, so that none of guard-session's own
    // processes, the namespace's first process among them, holds a
    // variable the command loses. The carriers of an environment brought
    // through sudo are guard-session's own and kept apart.
    let (carriers, own) = sudo::split_carriers(std::env::vars_os());
    let own = environment::filter(own, &o.secrets, &o.keep);
    if !own.removed.is_empty() {
        let mut again = own.kept.clone();
        again.extend(carriers.iter().cloned());
        let e = start_again(&again);
        return not_run(format!("cannot start again without the removed variables: {e}"));
    }
    // SIGCHLD ignored makes the kernel reap children at once, so no wait of
    // guard-session's would find one: it is the default from here, and the
    // command gets it back as its caller had it.
    let chld_ignored = default_sigchld();
    // Started through sudo by guard-session's own restart, the command's
    // environment is the one carried, which sudo would otherwise have
    // changed, filtered again; otherwise it is this process's own.
    let carried = !carriers.is_empty();
    let by_sudo = !by_guardd && euid == 0 && sudo::started_by_sudo(carried, parent_program(parent).as_deref());
    let source = if by_sudo || by_guardd {
        match sudo::decode(&carriers) {
            Ok(e) => e,
            Err(why) => return not_run(format!("the environment carried to it: {why}")),
        }
    } else {
        if carried && euid == 0 {
            model::stderr_line!("guard-session: ignored the {}* variables, as sudo did not start it for its own restart", sudo::CARRIER);
        }
        own.kept
    };
    // Read from the process's own environment, before anything named with
    // --secret is removed from it: the file a location variable names is
    // the secret in a job, whatever its own name is scrubbed for.
    let located = environment::located(&source);
    let env = environment::filter(source, &o.secrets, &o.keep);

    // Its parent's end is the step's: the runner ends sudo, which the job's
    // account may signal, not guard-session, which is root's; and
    // guardd-linux ends its thread for the step when the step's process
    // ends.
    if by_sudo || by_guardd {
        let starter = if by_sudo { "sudo" } else { "guardd-linux" };
        if prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
            return not_run(format!("cannot tie itself to {starter}'s end: {}", io::Error::last_os_error()));
        }
        if std::os::unix::process::parent_id() != parent {
            return not_run(format!("{starter}, which started it, has already ended"));
        }
    }

    let mut missing: Vec<(&str, String)> = Vec::new();
    // A located variable's value could not be read as an absolute path at
    // all, so the file it would otherwise name is unprotected: a missing
    // measure, not silently left as it is.
    for name in &located.unusable {
        missing.push((LOCATED, format!("{name}'s own value is not an absolute path, so the file it names cannot be found")));
    }

    // 5. The job's account. SUDO_UID and SUDO_GID, which any environment
    // can hold, are read only when sudo started guard-session's own
    // restart, and set them; otherwise root needs --user. Unlike the
    // measures below, a wrong account is refused whatever --allow-missing
    // says.
    let named = match o.user.as_deref().map(account::lookup).transpose() {
        Ok(a) => a,
        Err(e) => return not_run(e),
    };
    let recorded = if by_sudo {
        account::from_sudo(std::env::var_os("SUDO_UID"), std::env::var_os("SUDO_GID"))
    } else if by_guardd {
        from_guardd
    } else {
        None
    };
    let account = match account::choose(Account { uid: euid, gid: egid }, named, recorded) {
        Plan::Drop(a) => Some(a),
        Plan::Stay => None,
        Plan::Refuse(why) => return not_run(format!("the job's account: {why}; --allow-missing does not change this")),
    };
    if let Some(folder) = &passed_folder {
        // Opening the folder's "." needs search on it and every folder above.
        let dot = folder.join(".");
        match as_account::open_as(account, &[(dot.as_path(), libc::O_PATH | libc::O_DIRECTORY)]) {
            Ok(r) if r.first().is_some_and(Result::is_ok) => {}
            _ => return not_run(format!("the job's account cannot search its working folder, {}", folder.display())),
        }
    }

    // Not root: where guardd-linux offers its account socket, ask it to make
    // the session as root; otherwise, or if it does not, start again as root
    // through sudo, if sudo allows that. Each returns only if it did not;
    // then why is said, and the measures that need root are missing below.
    // The socket is asked first so that an account without sudo, as a
    // self-hosted runner's should be, never asks sudo at each step.
    if euid != 0 {
        let socket = Path::new(wire::DEFAULT_ACCOUNT_SOCKET);
        let mut said = Vec::new();
        if std::fs::symlink_metadata(socket).is_ok() {
            match through_guardd(&o, &env.kept) {
                account_socket::Outcome::Ran(code) => return code,
                account_socket::Outcome::NotStarted(why) => said.push(format!("guardd-linux did not make the session: {why}")),
            }
        } else {
            said.push(format!("guardd-linux offers no account socket at {}", socket.display()));
        }
        let why = through_sudo(&env.kept, carried, chld_ignored);
        said.push(format!("cannot start itself as root through sudo: {why}"));
        for line in said {
            model::stderr_line!("guard-session: {line}");
        }
    }
    for name in &env.kept_secrets {
        model::stderr_line!("guard-session: kept {name}, as --keep asks; every process in the session can read it");
    }
    // --secret naming a located-credential variable is said,
    // not a silent no-op, even though the variable is never removed for
    // it (the file it names is the secret, not the variable).
    for name in &env.location_exempt {
        model::stderr_line!("guard-session: {name} is a located-credential variable, so --secret does not remove it; the file it names is refused instead (R-032)");
    }
    // Naming one of the job's own identifying variables in --secret is
    // said too, not a silent no-op: removing it would only move this
    // step's own entries into a different job partition than its own
    // job-started and job-completed hooks use (R-032).
    for name in &env.job_identity_exempt {
        model::stderr_line!("guard-session: {name} is read to tell this job's own entries apart from another's, so --secret does not remove it");
    }

    // 2. No supplementary groups. Dropping them needs root; a process that
    // holds none has nothing to drop.
    let drop_groups = euid == 0;
    if !drop_groups {
        let gid = egid;
        match supplementary_groups().map(|g| account::extra_groups(&g, gid)) {
            Ok(extra) if extra.is_empty() => {}
            Ok(extra) => missing.push((GROUPS, format!("not started as root, so it keeps {} supplementary groups", extra.len()))),
            Err(e) => missing.push((GROUPS, format!("cannot read its groups: {e}"))),
        }
    }

    // 4. The Landlock domain, if the kernel's ABI allows it.
    let landlock_ok = match landlock::judge_abi(landlock::abi()) {
        Ok(_) => true,
        Err(why) => {
            missing.push((LANDLOCK, why));
            false
        }
    };

    // 3. The namespaces need root, and so does hiding the closed folders,
    // and asking guardd-linux to open the session.
    if euid != 0 {
        missing.push((NAMESPACE, "not started as root, which making one needs".into()));
        if hides(&o) {
            missing.push((HIDDEN, "not started as root, which a mount namespace of the session's own needs".into()));
        }
        missing.push((GUARD, "not started as root, which asking guardd-linux needs".into()));
    }

    for (measure, why) in &missing {
        not_applied(measure, why);
    }
    if !missing.is_empty() && !o.allow_missing {
        return refuse();
    }

    let ruleset = if landlock_ok {
        // Each place the domain names, opened as the job's account.
        let set = Ruleset::for_session(&o.read);
        let asked: Vec<(&Path, libc::c_int)> = set.rules.iter().map(|r| (r.path.as_path(), libc::O_PATH)).collect();
        let made = as_account::open_as(account, &asked).and_then(|opened| {
            let mut each = opened.into_iter();
            landlock::create_with(&set, |_| each.next().unwrap_or(Err(libc::EIO)).map_err(io::Error::from_raw_os_error))
        });
        match made {
            Ok(fd) => Some(fd),
            Err(e) => return not_run(format!("cannot make the Landlock domain: {e}")),
        }
    } else {
        None
    };
    // From here on the signals that end a step wait to be taken, rather
    // than act, so none is lost while the session starts.
    let signal_mask = match block_signals() {
        Ok(mask) => mask,
        Err(e) => return not_run(format!("cannot block the signals it passes on: {e}")),
    };
    let c = Confinement { drop_groups, account, ruleset, signal_mask, chld_ignored };

    // The job's command files, private to the session (`command_files.rs`),
    // made last, so that no refusal above leaves them behind. As root they
    // are made in /tmp, a folder no account can replace, and given to the
    // job's account; without root, in its own temporary folder.
    let wanted = command_files::wanted(&env.kept);
    let area = if wanted.is_empty() {
        None
    } else {
        let (base, owner) = if euid == 0 { (PathBuf::from("/tmp"), account.map(|a| (a.uid, a.gid))) } else { (std::env::temp_dir(), None) };
        match command_files::make(&base, &wanted, owner) {
            Ok(a) => Some(a),
            Err(e) => return not_run(format!("cannot make the session's own command files: {e}")),
        }
    };
    let mut command_env = env.kept.clone();
    if let Some(a) = &area {
        command_files::rewrite(&mut command_env, a);
    }
    // guard-session's own PID namespace, to come back to: once the
    // session's first process has ended, no process can be made in the
    // session's namespace, where guard-session's next child would go.
    let own_pid_namespace = if euid == 0 { File::open("/proc/self/ns/pid").ok() } else { None };

    // The /proc this process sees now, kept open: the session's first
    // process mounts its own over it in the mount namespace it shares with
    // this one until it hides the closed folders, and the forwarder, back in
    // this PID namespace, reads real paths through this one (`artifacts.rs`).
    let host_proc = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC).open("/proc").ok()
    };
    let mut mode = None;
    let code = start(c, euid == 0, &o, &command_env, &located.files, &mut mode);
    let Some(area) = area else { return code };
    // Each artifact declaration is judged against the folders closed to
    // sessions, hidden or not: refused unless
    // guardd-linux said it is in observe mode.
    let closed: Vec<PathBuf> = o.closed.iter().chain(&o.observed).cloned().collect();
    let workspace = env.kept.iter().find(|(k, _)| k == "GITHUB_WORKSPACE").map(|(_, v)| v.as_os_str());
    let judge = artifacts::Judge::new(&closed, workspace, mode.as_deref() != Some("observe")).with_proc(host_proc.as_ref().map(AsRawFd::as_raw_fd));
    let forwarded = if euid != 0 {
        forward_here(&area, &judge)
    } else if let Some(ns) = &own_pid_namespace
        // SAFETY: moves where this process's next child goes, to the PID
        // namespace this process is in.
        && unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWPID) } != 0
    {
        let e = io::Error::last_os_error();
        model::stderr_line!("{}", status::failed(&format!("cannot come back to its own PID namespace to forward the command files: {e}")));
        false
    } else {
        forward_as(account, &area, &judge)
    };
    let out = status::with_forwarding(code, forwarded);
    if out != code {
        model::stderr_line!("{}", status::failed("the session's command files were not all forwarded"));
    }
    out
}

/// Start the session: in its namespaces if root, else beside this process.
/// `mode` gets guardd-linux's mode once the session is opened in it.
fn start(c: Confinement, root: bool, o: &Options, env: &Env, located: &[wire::LocatedFile], mode: &mut Option<String>) -> i32 {
    if root {
        match new_namespaces() {
            Ok(()) => return run_in_namespace(c, o, env, located, mode),
            Err(e) => {
                not_applied(NAMESPACE, &e.to_string());
                if hides(o) {
                    not_applied(HIDDEN, "no mount namespace of the session's own");
                }
                not_applied(GUARD, "no namespace's first process to open it at");
                if !o.allow_missing {
                    return refuse();
                }
            }
        }
    }
    run_beside(c, &o.command, env)
}

/// Forward the command files in this process, which is the job's account,
/// judging each artifact declaration with `judge`. Gives whether all was
/// forwarded.
fn forward_here(area: &command_files::Area, judge: &artifacts::Judge) -> bool {
    let judge = judge.clone().with_real_paths();
    let r = command_files::forward(area, command_files::LIMIT, &judge);
    for line in &r.lines {
        model::stderr_line!("{line}");
    }
    r.all_forwarded()
}

/// Forward the command files in a child that becomes the job's account
/// first, so that guard-session, root, never acts on a file the account
/// could have put a link or a pipe in place of. Gives whether all was
/// forwarded.
fn forward_as(account: Option<Account>, area: &command_files::Area, judge: &artifacts::Judge) -> bool {
    // SAFETY: guard-session is single-threaded, so the child may carry on
    // as it is.
    match unsafe { libc::fork() } {
        -1 => {
            model::stderr_line!("{}", status::failed(&format!("cannot start forwarding the command files: {}", io::Error::last_os_error())));
            false
        }
        0 => {
            let ready = match account {
                Some(a) => drop_groups().and_then(|()| become_account(a)),
                None => Ok(()),
            }
            .and_then(|()| no_capabilities())
            .and_then(|()| no_new_privs());
            let code = match ready {
                Ok(()) => i32::from(!forward_here(area, judge)),
                Err(e) => {
                    model::stderr_line!("{}", status::failed(&format!("cannot become the job's account to forward the command files: {e}")));
                    2
                }
            };
            // SAFETY: ends this child without the parent's exit handlers.
            unsafe { libc::_exit(code) }
        }
        pid => wait_for(pid) == 0,
    }
}

/// The signals guard-session waits for: those it passes on, and SIGCHLD,
/// which says a child has ended.
fn session_signals() -> libc::sigset_t {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: fills a sigset_t this function owns, then reads it.
    unsafe {
        libc::sigemptyset(set.as_mut_ptr());
        for s in FORWARDED.iter().chain(&[libc::SIGCHLD]) {
            libc::sigaddset(set.as_mut_ptr(), *s);
        }
        set.assume_init()
    }
}

/// Block the session's signals, so each waits to be taken by
/// `take_signal`. A blocked signal is never discarded, not even by a PID
/// namespace's first process, which the kernel otherwise sends only the
/// signals it has a handler for (`pid_namespaces(7)`). Gives the mask from
/// before.
fn block_signals() -> io::Result<libc::sigset_t> {
    let set = session_signals();
    let mut old = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: guard-session is single-threaded, so this is the process's
    // mask; it writes the old mask into `old`.
    if unsafe { libc::sigprocmask(libc::SIG_BLOCK, &set, old.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: sigprocmask filled it.
    Ok(unsafe { old.assume_init() })
}

/// Wait up to `wait` for one of the session's signals, and take it.
fn take_signal(set: &libc::sigset_t, wait: Duration) -> Option<libc::c_int> {
    let ts = libc::timespec { tv_sec: wait.as_secs() as libc::time_t, tv_nsec: wait.subsec_nanos() as _ };
    // SAFETY: reads the set and the time, and takes one pending signal of
    // the set, if any comes.
    let r = unsafe { libc::sigtimedwait(set, std::ptr::null_mut(), &ts) };
    (r > 0).then_some(r)
}

/// A signal that ends a step, waiting to be taken, if one is.
fn pending_end() -> Option<libc::c_int> {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: fills a sigset_t this function owns with the pending signals.
    if unsafe { libc::sigpending(set.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: sigpending filled it.
    let set = unsafe { set.assume_init() };
    // SAFETY: asks whether a signal is in a set this function owns.
    FORWARDED.iter().copied().find(|s| unsafe { libc::sigismember(&set, *s) } == 1)
}

/// `kill`, whose failure for a process already gone is no matter here.
fn signal(pid: libc::pid_t, sig: libc::c_int) {
    // SAFETY: sends a signal to a child of this process.
    unsafe { libc::kill(pid, sig) };
}

/// Wait for `child` to end and give its status, passing on each signal
/// that ends a step, and ending `child` with SIGKILL if it has not ended
/// `GRACE` after the first. `child` is the namespace's first process, whose
/// end ends every process in it, or the command itself; `what` says which,
/// for the messages.
fn supervise(child: libc::pid_t, what: &str) -> i32 {
    let set = session_signals();
    let mut s = Supervisor::new(GRACE);
    loop {
        let mut st = 0;
        // SAFETY: asks after a child of this process, without waiting.
        match unsafe { libc::waitpid(child, &mut st, libc::WNOHANG) } {
            p if p == child => return status::code(st),
            0 => {}
            _ => {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                model::stderr_line!("{}", status::failed(&format!("cannot wait for {what}: {e}")));
                return OWN_FAILURE;
            }
        }
        if s.on_tick(Instant::now()) == Some(Step::EndAll) {
            model::stderr_line!("guard-session: the command had not ended {} s after the signal, so {what} was ended", GRACE.as_secs());
            signal(child, libc::SIGKILL);
            continue;
        }
        let Some(sig) = take_signal(&set, s.wait(Instant::now())) else { continue };
        if let Some(Step::Pass { signal: sig, first }) = s.on_signal(sig, Instant::now()) {
            signal(child, sig);
            if first {
                model::stderr_line!(
                    "guard-session: passed {} on to the command; {what} ends in {} s if the command has not ended by then",
                    crate::signals::name(sig),
                    GRACE.as_secs()
                );
            }
        }
    }
}

/// Without a namespace: start the command as this process's child, and
/// wait for it as `supervise` does.
fn run_beside(c: Confinement, command: &[OsString], env: &Env) -> i32 {
    // SAFETY: guard-session is single-threaded, so the child may carry on
    // as it is.
    match unsafe { libc::fork() } {
        -1 => not_run(format!("cannot start the command: {}", io::Error::last_os_error())),
        0 => {
            let code = confine_and_exec(c, command, env);
            // SAFETY: ends this child without the parent's exit handlers.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop(c);
            supervise(pid, "the command")
        }
    }
}

/// Run guard-session again, with the same arguments, in the clean
/// environment. Returns only if it could not. It runs the very file this
/// process runs, by a descriptor opened through `/proc/self/exe`, not by a
/// path, which could name another file by now. `run` sets the process's
/// name again, since a run by descriptor names it by the descriptor.
fn start_again(env: &Env) -> io::Error {
    let program = match File::open("/proc/self/exe") {
        Ok(f) => f,
        Err(e) => return e,
    };
    let c_strings = |items: Vec<Vec<u8>>| items.into_iter().map(CString::new).collect::<Result<Vec<_>, _>>();
    let args = c_strings(std::env::args_os().map(|a| a.as_bytes().to_vec()).collect());
    let vars = c_strings(
        env.iter()
            .map(|(k, v)| {
                let mut pair = k.as_bytes().to_vec();
                pair.push(b'=');
                pair.extend_from_slice(v.as_bytes());
                pair
            })
            .collect(),
    );
    let (Ok(args), Ok(vars)) = (args, vars) else {
        return io::Error::other("an argument or variable holds a NUL");
    };
    let pointers = |items: &[CString]| items.iter().map(|c| c.as_ptr()).chain([std::ptr::null()]).collect::<Vec<_>>();
    let (argv, envp) = (pointers(&args), pointers(&vars));
    // SAFETY: both arrays end in a null pointer, and every string they
    // point to is NUL-terminated and lives until the call returns, which
    // it does only on failure.
    unsafe { libc::fexecve(program.as_raw_fd(), argv.as_ptr(), envp.as_ptr()) };
    io::Error::last_os_error()
}

/// The program a process runs, if it can be read.
fn parent_program(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// Start guard-session again as root through `sudo -n`, with the same
/// arguments and the command's environment carried whole (`sudo.rs`).
/// Returns only if sudo will not, or could not be run, saying why. sudo is
/// asked first with nothing to run but the usage, so that its refusal is
/// told here, as guard-session's own, rather than passed back as a status
/// the command might have given.
fn through_sudo(env: &Env, carried: bool, chld_ignored: bool) -> String {
    let nnp = prctl(libc::PR_GET_NO_NEW_PRIVS, 0) == 1;
    if let Some(why) = sudo::plainly_refused(carried, nnp, Path::new(sudo::SUDO).exists()) {
        return why;
    }
    let program = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return format!("cannot find its own program: {e}"),
    };
    let carriers = sudo::encode(env);
    let vars: Vec<&(OsString, OsString)> = env.iter().chain(&carriers).collect();
    let sudo_with = |args: &[OsString]| {
        let mut c = Command::new(sudo::SUDO);
        c.args(sudo::arguments(program.as_os_str(), &carriers, args)).env_clear().envs(vars.iter().map(|p| (&p.0, &p.1)));
        c
    };
    match sudo_with(&[OsString::from("--help")]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => return format!("sudo would not start it without a password ({})", sudo::first_line(&out.stderr)),
        Err(e) => return format!("cannot run sudo: {e}"),
    }
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // As the caller had it, for guard-session as root to give the command.
    if chld_ignored && let Err(e) = set_sigchld(libc::SIG_IGN) {
        return format!("cannot ignore SIGCHLD again for sudo: {e}");
    }
    let e = sudo_with(&args).exec();
    format!("cannot run sudo: {e}")
}

/// Whether guardd-linux started this process: its parent runs the program
/// `guardd-linux` in the folder that holds this one, which guardd-linux
/// checks is root's alone before it starts any.
fn started_by_guardd(parent: u32) -> bool {
    let Ok(own) = std::fs::read_link("/proc/self/exe") else { return false };
    let Some(folder) = own.parent() else { return false };
    parent_program(parent).is_some_and(|p| p == folder.join("guardd-linux"))
}

/// The signals that end a step, as a set.
fn forwarded_signals() -> libc::sigset_t {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: fills a sigset_t this function owns, then reads it.
    unsafe {
        libc::sigemptyset(set.as_mut_ptr());
        for s in FORWARDED {
            libc::sigaddset(set.as_mut_ptr(), s);
        }
        set.assume_init()
    }
}

/// Ask guardd-linux to make the step's session as root, at its account
/// socket, and stay the step's process until its status comes back,
/// passing on each signal that ends a step. Gives that status, or why the
/// step did not start, in which case nothing of it ran.
fn through_guardd(o: &Options, env: &Env) -> account_socket::Outcome {
    use account_socket::Outcome;
    let request = match account_socket::run_request(o, env) {
        Ok(r) => r,
        Err(why) => return Outcome::NotStarted(why),
    };
    let cwd = match account_socket::working_folder() {
        Ok(f) => f,
        Err(e) => return Outcome::NotStarted(format!("cannot open its working folder to pass on: {e}")),
    };
    // From here the signals that end a step wait to be taken, so none is
    // lost while the step starts; the mask before comes back if it does not.
    let before = match block_signals() {
        Ok(m) => m,
        Err(e) => return Outcome::NotStarted(format!("cannot block the signals it passes on: {e}")),
    };
    let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
    let fds = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd(), cwd.as_fd()];
    // guardd-linux, which is root, must answer there.
    let started = account_socket::start(Path::new(wire::DEFAULT_ACCOUNT_SOCKET), &request, &fds, Instant::now() + account_socket::START_WAIT, 0);
    drop(cwd);
    match started {
        Err(account_socket::NotStarted::Refused(why)) => {
            // SAFETY: sets this single-threaded process's mask back.
            unsafe { libc::sigprocmask(libc::SIG_SETMASK, &before, std::ptr::null_mut()) };
            Outcome::NotStarted(why)
        }
        // The whole request was sent: the step may have started, so it is
        // not run again another way.
        Err(account_socket::NotStarted::NoAnswer(why)) => {
            model::stderr_line!("{}", status::failed(&format!("guardd-linux took the step's request but gave no answer, so it may have started, and it is not run another way: {why}")));
            Outcome::Ran(OWN_FAILURE)
        }
        Ok((s, rest)) => {
            let set = forwarded_signals();
            match account_socket::follow(s, rest, || take_signal(&set, Duration::ZERO)) {
                Ok(code) => Outcome::Ran(code),
                Err(why) => {
                    model::stderr_line!("{}", status::failed(&why));
                    Outcome::Ran(OWN_FAILURE)
                }
            }
        }
    }
}

/// SIGCHLD's handling set to `how`, `SIG_DFL` or `SIG_IGN`.
fn set_sigchld(how: libc::sighandler_t) -> io::Result<()> {
    // SAFETY: a zeroed sigaction is valid; this sets one field of it.
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = how;
    // SAFETY: sets SIGCHLD's handling from a sigaction this function owns.
    if unsafe { libc::sigaction(libc::SIGCHLD, &act, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// SIGCHLD to its default; gives whether it was ignored.
fn default_sigchld() -> bool {
    // SAFETY: a zeroed sigaction is valid, for the old handling to go in.
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: a zeroed sigaction is valid; this sets one field of it.
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = libc::SIG_DFL;
    // SAFETY: sets SIGCHLD's handling and reads the old into `old`.
    unsafe { libc::sigaction(libc::SIGCHLD, &act, &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN }
}

/// `prctl` with one argument, the others 0.
fn prctl(option: libc::c_int, arg: libc::c_ulong) -> libc::c_int {
    let zero: libc::c_ulong = 0;
    // SAFETY: the options used here only set or read a flag of this
    // process.
    unsafe { libc::prctl(option, arg, zero, zero, zero) }
}

/// Measure 2, no_new_privs: from here on no exec gains a privilege, so
/// `sudo` and every other set-user-ID program give the command nothing. It
/// cannot be unset.
pub(crate) fn no_new_privs() -> io::Result<()> {
    if prctl(libc::PR_SET_NO_NEW_PRIVS, 1) != 0 {
        return Err(io::Error::last_os_error());
    }
    match prctl(libc::PR_GET_NO_NEW_PRIVS, 0) {
        1 => Ok(()),
        _ => Err(io::Error::other("no_new_privs did not hold")),
    }
}

/// This process's supplementary groups, as `getgroups` lists them.
fn supplementary_groups() -> io::Result<Vec<libc::gid_t>> {
    // SAFETY: with a count of 0 the call only counts.
    let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut groups = vec![0; n as usize];
    // SAFETY: writes at most `n` groups into a buffer that long.
    let m = unsafe { libc::getgroups(n, groups.as_mut_ptr()) };
    if m < 0 {
        return Err(io::Error::last_os_error());
    }
    groups.truncate(m as usize);
    Ok(groups)
}

/// Measure 2, no supplementary groups, so a group's files and sockets, the
/// `docker` group's among them, are closed to the command. Needs root.
fn drop_groups() -> io::Result<()> {
    // SAFETY: sets this process's supplementary groups to none.
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if !supplementary_groups()?.is_empty() {
        return Err(io::Error::other("groups remained"));
    }
    Ok(())
}

/// Drop every capability from the bounding set, so that no exec can ever
/// give one back. Needs CAP_SETPCAP, so root, before the account switch.
/// The kernel refuses a number past its last capability, which ends the
/// list.
fn drop_bounding_set() -> io::Result<()> {
    for cap in 0..64 {
        if prctl(PR_CAPBSET_DROP, cap) != 0 {
            let e = io::Error::last_os_error();
            if cap > 0 && e.raw_os_error() == Some(libc::EINVAL) {
                return Ok(());
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Empty the ambient, inheritable, permitted and effective capability
/// sets, and read them back empty. The account switch clears the permitted
/// and effective sets only when no inherited securebit says otherwise, and
/// a process not started as root keeps whatever ambient set it was given,
/// so neither is relied on. Ambient capabilities are always in both the
/// permitted and the inheritable set, so those two empty means it is empty.
fn no_capabilities() -> io::Result<()> {
    if prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL) != 0 {
        return Err(io::Error::last_os_error());
    }
    let none = [CapData::default(); 2];
    let mut header = CapHeader { version: CAPABILITY_VERSION_3, pid: 0 };
    // SAFETY: reads the header and two data structs, as version 3 takes.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header as *mut CapHeader, none.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut now = [CapData::default(); 2];
    let mut header = CapHeader { version: CAPABILITY_VERSION_3, pid: 0 };
    // SAFETY: writes two data structs, as version 3 gives.
    if unsafe { libc::syscall(libc::SYS_capget, &mut header as *mut CapHeader, now.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if now.iter().any(|d| d.effective | d.permitted | d.inheritable != 0) {
        return Err(io::Error::other("capabilities remained"));
    }
    Ok(())
}

/// Measure 5, the job's account: its group, then its user, so the group
/// change still has root's privilege. With every user ID changed from root,
/// the kernel clears the permitted and effective capabilities unless a
/// securebit says otherwise; `no_capabilities` makes sure of it after.
fn become_account(a: Account) -> io::Result<()> {
    // SAFETY: sets this process's group IDs.
    if unsafe { libc::setresgid(a.gid, a.gid, a.gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: sets this process's user IDs.
    if unsafe { libc::setresuid(a.uid, a.uid, a.uid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (mut r, mut e, mut s) = (0, 0, 0);
    // SAFETY: reads this process's user IDs into three integers.
    if unsafe { libc::getresuid(&mut r, &mut e, &mut s) } != 0 || [r, e, s] != [a.uid; 3] {
        return Err(io::Error::other("the user IDs did not all change"));
    }
    Ok(())
}

/// Measure 3, a PID namespace for the next child, and a mount namespace
/// for this process and its children, where the namespace's own /proc is
/// mounted. Needs root.
fn new_namespaces() -> io::Result<()> {
    // SAFETY: moves this process into a new mount namespace and its next
    // child into a new PID namespace.
    if unsafe { libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Measure 3, the namespace's own /proc, which shows only the processes in
/// it. Every mount is made private first, so the new /proc cannot reach the
/// mount namespace outside: if that fails, nothing is mounted.
fn own_proc() -> io::Result<()> {
    let mount = |source: &[u8], target: &[u8], kind: &[u8], flags: libc::c_ulong| {
        let p = |b: &[u8]| if b.is_empty() { std::ptr::null() } else { b.as_ptr().cast::<libc::c_char>() };
        // SAFETY: every string is NUL-terminated or null.
        if unsafe { libc::mount(p(source), p(target), p(kind), flags, std::ptr::null()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    mount(b"", b"/\0", b"", libc::MS_REC | libc::MS_PRIVATE)?;
    mount(b"proc\0", b"/proc\0", b"proc\0", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC)
}

/// `mount(2)` with paths and names, each given or not, and the target in
/// an error.
fn mount_at(source: Option<&OsStr>, target: &Path, kind: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> io::Result<()> {
    let c = |b: &[u8]| CString::new(b).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput));
    let at = c(target.as_os_str().as_bytes())?;
    let source = source.map(|s| c(s.as_bytes())).transpose()?;
    let kind = kind.map(|s| c(s.as_bytes())).transpose()?;
    let data = data.map(|s| c(s.as_bytes())).transpose()?;
    let p = |s: &Option<CString>| s.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
    // SAFETY: every string is NUL-terminated or null, and lives until the
    // call returns.
    if unsafe { libc::mount(p(&source), at.as_ptr(), p(&kind), flags, p(&data).cast()) } != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("{}: {e}", target.display())));
    }
    Ok(())
}

/// The path the kernel gives what `fd` has open.
fn opened_path(fd: &OwnedFd) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()
}

/// A file `--readable` names, as the job's account opened it at the path
/// given alone (`as_account.rs`), not followed through a link at its end:
/// kept if it is a regular file and the path the kernel gives what was
/// opened is that path. None if it is not there; why, if it is there but
/// not kept, the account's own refusal among it.
fn judge_readable(p: &Path, opened: Result<OwnedFd, i32>) -> Result<Option<File>, String> {
    let f = match opened {
        Ok(fd) => File::from(fd),
        Err(libc::ENOENT) => return Ok(None),
        Err(errno) => return Err(format!("the job's account could not open it: {}", io::Error::from_raw_os_error(errno))),
    };
    let regular = f.metadata().is_ok_and(|m| m.is_file());
    let opened_at = std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).ok();
    closed::judge(p, regular, opened_at.as_deref()).map(|()| Some(f)).map_err(str::to_owned)
}

/// Each file `--readable` names, opened as the job's account and judged.
fn open_readable(account: Option<Account>, readable: &[PathBuf]) -> io::Result<Vec<Result<Option<File>, String>>> {
    let asked: Vec<(&Path, libc::c_int)> = readable.iter().map(|p| (p.as_path(), libc::O_PATH | libc::O_NOFOLLOW)).collect();
    Ok(readable.iter().zip(as_account::open_as(account, &asked)?).map(|(p, r)| judge_readable(p, r)).collect())
}

/// The files `--readable` names that guardd-linux is to let the step's own
/// processes open: those the hiding keeps, judged as it judges them, so the
/// list sent is the list kept.
fn readable_kept(account: Option<Account>, readable: &[PathBuf]) -> Vec<PathBuf> {
    match open_readable(account, readable) {
        Ok(judged) => readable.iter().zip(judged).filter(|(_, j)| matches!(j, Ok(Some(_)))).map(|(p, _)| p.clone()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Whether what `fd` has open is on `/proc`, which no closed path may be:
/// below it a name may stand for another process's, or this one's, open
/// files.
fn on_proc(fd: &OwnedFd) -> bool {
    // SAFETY: a zeroed statfs is valid; fstatfs fills it.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: reads the file system of a descriptor this process holds.
    unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) == 0 && st.f_type == libc::PROC_SUPER_MAGIC }
}

/// Paths opened, each with the real path the kernel gives it.
type Opened = Vec<(PathBuf, OwnedFd)>;

/// Each closed path opened as the job's account, and each that could not be.
fn open_closed(closed_paths: &[PathBuf], account: Option<Account>) -> io::Result<(Opened, Vec<Gap>)> {
    let asked: Vec<(&Path, libc::c_int)> = closed_paths.iter().map(|p| (p.as_path(), libc::O_PATH)).collect();
    let mut opened = Opened::new();
    let mut gaps = Vec::new();
    for (p, r) in closed_paths.iter().zip(as_account::open_as(account, &asked)?) {
        let why = match r {
            Err(errno) => format!("the job's account could not open it: {}", io::Error::from_raw_os_error(errno)),
            Ok(fd) if on_proc(&fd) => "it is on /proc, which no closed path may be".to_owned(),
            Ok(fd) => match opened_path(&fd) {
                Some(real) => {
                    opened.push((real, fd));
                    continue;
                }
                None => "its real path could not be read".to_owned(),
            },
        };
        gaps.push(Missing { what: (closed::not_hidden(p, Kind::Path), why), fatal: false });
    }
    Ok((opened, gaps))
}

/// Whether only root may change what the folder `p` holds. A mode's group
/// bits are the most any access control list on it gives.
fn roots_alone(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// Hold each folder in its place (`closed::hold`), in turn, each opened as
/// the job's account through the mounts made before it.
fn hold_folders(held: &[Held], account: Option<Account>) -> Vec<Gap> {
    let one = |h: &Held| -> io::Result<OwnedFd> {
        let mut opened = as_account::open_as(account, &[(&h.path, libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)])?;
        let fd = opened.pop().unwrap_or(Err(libc::EIO)).map_err(io::Error::from_raw_os_error)?;
        if opened_path(&fd).as_deref() != Some(&h.path) {
            return Err(io::Error::other("it is reached through a symbolic link, or was moved"));
        }
        cover::hold_folder(&fd)
    };
    let mut gaps = Vec::new();
    let mut read_only = Vec::new();
    let mut gap = |h: &Held, e: io::Error| gaps.push(Missing { what: (closed::not_held(h), e.to_string()), fatal: false });
    for h in held {
        match one(h) {
            Ok(mount) if h.read_only => read_only.push((h, mount)),
            Ok(_) => {}
            Err(e) => gap(h, e),
        }
    }
    // Last, as a clone of a read-only mount is read-only too, and a folder
    // held below one stays writable.
    for (h, mount) in read_only {
        if let Err(e) = cover::read_only(&mount) {
            gap(h, e);
        }
    }
    gaps
}

/// Enter the working folder again by its path, opened as the job's account
/// (`as_account.rs`), if it is in one of the folders now mounted over.
fn enter_again(mounted: &[PathBuf], account: Option<Account>) -> io::Result<()> {
    let cwd = std::env::current_dir()?;
    if !closed::under_any(mounted, &cwd) {
        return Ok(());
    }
    let mut opened = as_account::open_as(account, &[(&cwd, libc::O_PATH | libc::O_DIRECTORY)])?;
    let fd = opened.pop().unwrap_or(Err(libc::EIO)).map_err(io::Error::from_raw_os_error)?;
    if opened_path(&fd).as_deref() != Some(&cwd) {
        return Err(io::Error::other("its path leads to another folder"));
    }
    // SAFETY: a descriptor this process holds.
    if unsafe { libc::fchdir(fd.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Hide the closed folders and files from the session (`closed.rs`), in a
/// mount namespace of its own, a copy of guard-session's, so that
/// guard-session and its forwarder, outside it, still reach the real files.
/// Each is opened as the job's account (`as_account.rs`), so one it cannot
/// reach, or one on `/proc`, is a measure missing. A folder is covered by
/// an empty file system with each file `--readable` names below it that
/// the account could open and `judge` allows, and no other, put back in it
/// read-only from the account's descriptor; a file is covered by an empty
/// read-only file. Every cover is made and put in place by descriptors
/// (`cover.rs`), with no folder made for it anywhere and no path the
/// account may change walked as root. Before that each folder above one that
/// the account could rename, and each `read_only` one, is held in its place
/// (`hold_folders`). A working folder in one of them is entered again
/// through the new mounts, since from one entered before them `..` leads to
/// what they hide. Needs root. Gives each measure missing: every
/// closed path is tried, whatever failed for one before it, and each that
/// is not hidden is named, by what it is, as the measure itself; a closed file
/// with more names than one is covered and still missing, since its other names
/// reach it; a stage left on `/tmp` is fatal and ends the trying. A failure
/// before any path is tried is "the closed folders hidden". A readable
/// file that is not there or not kept is passed by, and said unless not
/// there.
fn hide_closed(o: &Options, account: Option<Account>) -> Vec<Gap> {
    let (closed_paths, readable) = (&o.closed, &o.readable);
    let setup = |e: io::Error| vec![Missing { what: (HIDDEN.to_owned(), e.to_string()), fatal: false }];
    // SAFETY: moves this process, and what it starts, into a new mount
    // namespace.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return setup(io::Error::last_os_error());
    }
    // Nothing mounted from here may reach another namespace.
    if let Err(e) = mount_at(None, Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None) {
        return setup(e);
    }
    let named = |p: &Path, kind: Kind, why: String| Missing { what: (closed::not_hidden(p, kind), why), fatal: false };
    // Opened once to learn each real path, and again once the folders above
    // are held, so that each cover goes on the path as the session finds it.
    let first = match open_closed(closed_paths, account) {
        Ok((opened, _)) => opened.into_iter().map(|(real, _)| real).collect::<Vec<_>>(),
        Err(e) => return setup(e),
    };
    let plan = closed::plan(&first, readable);
    let held = closed::hold(&plan.cover, &o.read_only, &o.writable, roots_alone);
    let mut gaps = hold_folders(&held, account);
    let (opened, unopened) = match open_closed(closed_paths, account) {
        Ok(o) => o,
        Err(e) => {
            gaps.extend(setup(e));
            return gaps;
        }
    };
    gaps.extend(unopened);
    let real: Vec<PathBuf> = opened.iter().map(|(r, _)| r.clone()).collect();
    if let Some(moved) = real.iter().find(|r| !first.contains(r)) {
        gaps.push(named(moved, Kind::Path, "it was moved while it was being closed".to_owned()));
        return gaps;
    }
    let plan = closed::plan(&real, readable);
    let mut keep = Vec::new();
    let judged = match open_readable(account, &plan.readable) {
        Ok(j) => j,
        Err(e) => {
            gaps.extend(setup(e));
            return gaps;
        }
    };
    for (p, judged) in plan.readable.iter().zip(judged) {
        match judged {
            Ok(Some(f)) => keep.push((p, f)),
            Ok(None) => {}
            Err(why) => model::stderr_line!("{}", closed::not_kept(p, &why)),
        }
    }
    gaps.extend(closed::try_each(&plan.cover, |path| {
        let Some(fd) = opened.iter().find(|(r, _)| r == path).map(|(_, fd)| fd) else {
            return vec![named(path, Kind::Path, "it was not opened".to_owned())];
        };
        let meta = match fd.try_clone().and_then(|d| File::from(d).metadata()) {
            Ok(m) => m,
            Err(e) => return vec![named(path, Kind::Path, format!("what it is could not be read: {e}"))],
        };
        if meta.is_file() {
            let done = cover::cover_file(fd);
            let mut g = Vec::new();
            match done.cover {
                Ok(()) => {}
                Err(cover::Fault::NoStage(e)) => g.push(named(path, Kind::File, closed::no_stage(&e))),
                Err(cover::Fault::Refused { call, error }) => g.push(named(path, Kind::File, closed::kernel_refused(call, &error))),
            }
            if let Err(e) = done.stage {
                g.push(Missing { what: (closed::STAGE_LEFT.to_owned(), closed::stage_left(&e)), fatal: true });
            }
            if meta.nlink() > 1 {
                g.push(named(path, Kind::File, closed::more_names(meta.nlink())));
            }
            g
        } else if meta.is_dir() {
            let below: Vec<(&Path, &File)> = keep
                .iter()
                .filter_map(|(p, f)| p.strip_prefix(path).ok().map(|rel| (rel, f)))
                .collect();
            match cover::cover_folder(fd, &below) {
                Ok(()) => vec![],
                Err(e) => vec![named(path, Kind::Folder, e.to_string())],
            }
        } else {
            vec![named(path, Kind::Path, "it is neither a folder nor a file".to_owned())]
        }
    }));
    if gaps.iter().any(|g| g.fatal) {
        return gaps;
    }
    let mounted: Vec<PathBuf> = held.into_iter().map(|h| h.path).chain(plan.cover).collect();
    if let Err(e) = enter_again(&mounted, account) {
        gaps.extend(setup(io::Error::new(e.kind(), format!("the working folder could not be entered again: {e}"))));
    }
    gaps
}

/// A pipe, both ends close-on-exec.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: makes a pipe into two descriptors this process then owns.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors are new and this process's alone.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The byte that lets the first process go on.
const GO: u8 = b'g';

/// The runner and job this session's own process ran for
/// (`account_socket::this_job`), read from `env` as `start` and
/// `run_in_namespace` already have it, the command's own environment
/// once the ordinary rule and `--secret` have already filtered it.
/// `environment::filter` exempts every one of the four variables
/// `this_job` reads from both, by name and by pattern, the same way it
/// exempts a located-credential variable: none of the four is ever a
/// credential, so the exemption costs nothing a credential rule needs,
/// and it keeps this reading the same values `--job-started`/
/// `--job-completed` read from the process's own, wholly unfiltered
/// environment. Naming one of the four in `--secret` would otherwise
/// move a step's own entries into a different job partition from the
/// one those hooks use, which `Sessions::ever_located_for` and
/// `Sessions::end_job` both read and clear by the runner and job
/// strings alone, defeating the job-wide identity tracking the
/// partitions exist to provide; the exemption closes that. So a session
/// opened without ever running either hook, on a hosted runner or
/// through sudo with no runner hooks at all, still gets the real job
/// this process ran for wherever GitHub gives it, which is every real
/// job, hosted or self-hosted.
fn job_of(env: &Env) -> wire::Job {
    let (runner, job) = crate::account_socket::this_job(|n| env.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()));
    wire::Job { runner, job }
}

/// The rest, as the namespace's first process. Returns guard-session's own
/// exit status.
fn run_in_namespace(mut c: Confinement, o: &Options, env: &Env, located: &[wire::LocatedFile], mode_out: &mut Option<String>) -> i32 {
    // The first process watches `watch`: it reads end of file once
    // guard-session has ended. It waits on `gate` for guard-session's word
    // that the session is opened in guardd-linux, or may run without.
    let ((watch, held), (gate, open_gate)) = match pipe().and_then(|w| Ok((w, pipe()?))) {
        Ok(p) => p,
        Err(e) => return not_run(format!("cannot make a pipe: {e}")),
    };
    // SAFETY: guard-session is single-threaded, so the child may carry on
    // as it is.
    match unsafe { libc::fork() } {
        -1 => not_run(format!("cannot start the namespace's first process: {}", io::Error::last_os_error())),
        0 => {
            drop(held);
            drop(open_gate);
            let code = first_process(c, watch, gate, o, env);
            // SAFETY: ends this child without the parent's exit handlers.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop(watch);
            drop(gate);
            drop(c.ruleset.take());
            // The session in guardd-linux, opened at the first process while
            // it waits, so every process the step starts is in it. Each file
            // a configured variable in the session's own environment
            // located as a credential, resolved and read by its identity
            // before anything of the command runs, is refused to it too.
            let job = job_of(env);
            let session = match guard::open(Path::new(wire::DEFAULT_SOCKET), pid as u32, &job, &readable_kept(c.account, &o.readable), located, o.allow_agents) {
                Ok(opened) => Some(opened),
                Err(why) => {
                    not_applied(GUARD, &why);
                    if !o.allow_missing {
                        signal(pid, libc::SIGKILL);
                        wait_for(pid);
                        return refuse();
                    }
                    None
                }
            };
            // A step ended while the session was opened, its signal blocked
            // meanwhile, is not started.
            if let Some(sig) = pending_end() {
                signal(pid, libc::SIGKILL);
                wait_for(pid);
                if let Some((s, _)) = &session {
                    let _ = guard::end(Path::new(wire::DEFAULT_SOCKET), s);
                }
                model::stderr_line!("{}", status::not_run(&format!("{} came while the session was opened", crate::signals::name(sig))));
                return 128 + sig;
            }
            let mut gate = File::from(open_gate);
            if let Err(e) = io::Write::write_all(&mut gate, &[GO]) {
                signal(pid, libc::SIGKILL);
                wait_for(pid);
                return not_run(format!("cannot let the namespace's first process go on: {e}"));
            }
            drop(gate);
            let code = supervise(pid, "every process in the session");
            drop(held);
            let Some((session, mode)) = session else { return code };
            *mode_out = Some(mode.clone());
            let told = guard::ended(&mode, guard::end(Path::new(wire::DEFAULT_SOCKET), &session), o.on_block);
            // Each refusal as a workflow command, on standard output, where
            // the runner reads them, after an empty line so that the first
            // starts a line whatever the command printed last.
            // Let go if stdout cannot take them: `println!` would panic, and
            // the step's own code would be lost with them.
            if !told.out.is_empty() {
                use std::io::Write as _;
                let mut out = io::stdout().lock();
                let _ = writeln!(out);
                for line in &told.out {
                    let _ = writeln!(out, "{line}");
                }
            }
            for line in &told.err {
                model::stderr_line!("{line}");
            }
            status::with_forwarding(code, !told.failed)
        }
    }
}

/// PID 1 of the namespace: mount its /proc, hide the closed folders, start
/// the command as its child, pass on to it each signal guard-session passes
/// on, reap every process left to it, and exit with the command's status
/// once the command ends. The session's signals are blocked here, as in
/// guard-session.
fn first_process(c: Confinement, watch: OwnedFd, gate: OwnedFd, o: &Options, env: &Env) -> i32 {
    let allow_missing = o.allow_missing;
    // SIGKILL when guard-session, the parent, ends.
    if prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
        return not_run(format!("cannot tie the session to its own end: {}", io::Error::last_os_error()));
    }
    // guard-session may have ended before that took effect.
    let mut p = libc::pollfd { fd: watch.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: polls one descriptor, without waiting.
    if unsafe { libc::poll(&mut p, 1, 0) } != 0 {
        return OWN_FAILURE;
    }
    drop(watch);
    // Nothing more until guard-session says the session is opened in
    // guardd-linux, or that it may run without; end of file means it
    // refused, and has said why.
    let mut word = [0u8; 1];
    let mut gate = File::from(gate);
    loop {
        match io::Read::read(&mut gate, &mut word) {
            Ok(1) if word[0] == GO => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            _ => return OWN_FAILURE,
        }
    }
    drop(gate);
    if let Err(e) = own_proc() {
        not_applied(PROC, &e.to_string());
        if !allow_missing {
            return refuse();
        }
    }
    if hides(o) {
        let gaps = hide_closed(o, c.account);
        for g in &gaps {
            not_applied(&g.what.0, &g.what.1);
        }
        // A stage left on /tmp passes by no --allow-missing.
        if gaps.iter().any(|g| g.fatal) {
            return not_run("the session's /tmp could not be put back as it was");
        }
        if !gaps.is_empty() && !allow_missing {
            return refuse();
        }
    }
    // SAFETY: this process is single-threaded.
    match unsafe { libc::fork() } {
        -1 => not_run(format!("cannot start the command: {}", io::Error::last_os_error())),
        0 => {
            let code = confine_and_exec(c, &o.command, env);
            // SAFETY: ends this child without the parent's exit handlers.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop(c);
            reap_until(pid)
        }
    }
}

/// Reap every child, as a namespace's init must, until `command` ends,
/// passing on to `command` each signal that ends a step.
fn reap_until(command: libc::pid_t) -> i32 {
    let set = session_signals();
    loop {
        loop {
            let mut st = 0;
            // SAFETY: asks after any child of this process, without waiting.
            let pid = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
            if pid == command {
                return status::code(st);
            }
            if pid == 0 {
                break;
            }
            if pid < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    model::stderr_line!("{}", status::failed(&format!("the namespace's first process cannot wait for the command: {e}")));
                    return OWN_FAILURE;
                }
            }
        }
        if let Some(sig) = take_signal(&set, POLL)
            && FORWARDED.contains(&sig)
        {
            signal(command, sig);
        }
    }
}

/// Wait for one child and give its status.
fn wait_for(child: libc::pid_t) -> i32 {
    loop {
        let mut st = 0;
        // SAFETY: waits for this process's child.
        let pid = unsafe { libc::waitpid(child, &mut st, 0) };
        if pid == child {
            return status::code(st);
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return OWN_FAILURE;
        }
    }
}

/// The measures applied in this process, then the command. Returns only if
/// one failed or the command could not be run, having said which; every
/// failure here refuses, whatever `--allow-missing` says, since what was
/// planned is already only what can be applied.
fn confine_and_exec(c: Confinement, command: &[OsString], env: &Env) -> i32 {
    let fail = |what: &str, e: io::Error| not_run(format!("cannot {what}: {e}"));
    if c.drop_groups
        && let Err(e) = drop_groups()
    {
        return fail("drop the supplementary groups", e);
    }
    if let Some(a) = c.account {
        if let Err(e) = drop_bounding_set() {
            return fail("drop the capabilities from the bounding set", e);
        }
        if let Err(e) = become_account(a) {
            return fail("run as the job's account", e);
        }
    }
    if let Err(e) = no_capabilities() {
        return fail("give up every capability", e);
    }
    if let Err(e) = no_new_privs() {
        return fail("set no_new_privs", e);
    }
    if let Some(fd) = &c.ruleset
        && let Err(e) = landlock::restrict_self(fd)
    {
        return fail("enter the Landlock domain", e);
    }
    // A session of its own, with no controlling terminal, so the command
    // cannot act on the terminal of whoever started guard-session. This
    // process is a child, never a group leader, so setsid can succeed.
    // SAFETY: changes only this process's session and group.
    if unsafe { libc::setsid() } < 0 {
        return fail("start a session of its own", io::Error::last_os_error());
    }
    // No descriptor past 2 survives the exec: guard-session's own are
    // close-on-exec already, and whatever its caller left open is not the
    // command's to use, whatever the domain allows, since the domain checks
    // only new opens.
    // SAFETY: marks this process's descriptors from 3 up close-on-exec.
    if unsafe { libc::close_range(3, libc::c_uint::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) } != 0 {
        return fail("keep inherited descriptors from the command", io::Error::last_os_error());
    }
    let Some((program, args)) = command.split_first() else {
        return not_run("no command to run");
    };
    // The command gets the signal mask guard-session started with.
    // SAFETY: sets this single-threaded process's mask from a valid set.
    if c.chld_ignored
        && let Err(e) = set_sigchld(libc::SIG_IGN)
    {
        return fail("ignore SIGCHLD again for the command, as its caller did", e);
    }
    if unsafe { libc::sigprocmask(libc::SIG_SETMASK, &c.signal_mask, std::ptr::null_mut()) } != 0 {
        return fail("unblock the signals for the command", io::Error::last_os_error());
    }
    let e = Command::new(program).args(args).env_clear().envs(env.iter().map(|(k, v)| (k, v))).exec();
    model::stderr_line!("{}", status::not_run(&format!("cannot run {}: {e}", program.to_string_lossy())));
    if e.kind() == io::ErrorKind::NotFound { NOT_FOUND } else { CANNOT_RUN }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `f` in a child, since no_new_privs cannot be unset.
    fn in_child(f: impl FnOnce() -> i32) -> i32 {
        // SAFETY: the child makes only system calls, then ends by `_exit`.
        match unsafe { libc::fork() } {
            -1 => panic!("fork: {}", io::Error::last_os_error()),
            0 => {
                let code = f();
                // SAFETY: ends the child without the parent's exit handlers.
                unsafe { libc::_exit(code) }
            }
            pid => wait_for(pid),
        }
    }

    #[test]
    fn no_new_privs_is_set_and_reads_back() {
        // no_new_privs() reads the flag back itself.
        assert_eq!(in_child(|| if no_new_privs().is_ok() { 0 } else { 31 }), 0);
    }

    #[test]
    fn a_childs_status_is_reported_as_a_shell_reports_it() {
        assert_eq!(in_child(|| 37), 37);
        // SIGKILL, which no inherited setting can ignore or block.
        // SAFETY: the child signals only itself.
        assert_eq!(in_child(|| unsafe { libc::raise(libc::SIGKILL) }), 128 + libc::SIGKILL);
    }
}
