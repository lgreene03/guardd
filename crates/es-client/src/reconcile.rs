//! A background thread that only ever decides *when* to run `guard canaries
//! reconcile`, as a developer runs it: no privileged logic of its
//! own. A new `LaunchDaemon` would need a plist carried through every
//! upgrade and uninstall path the installer already has five other places
//! to keep in step, so this thread inside `guardd` itself, with no installer
//! change at all, is the narrower choice.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// Once a day: a default, as `policy::canary::MAX_CONTEXTUAL` is.
pub const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// How often the thread wakes to check whether it should stop, so
/// `finish` returns promptly even mid-wait or mid-attempt.
const POLL: Duration = Duration::from_secs(1);
/// However long `guard canaries reconcile` or anything it starts takes,
/// never more than this before it is killed outright: a child stopped,
/// hung, or whose own further child keeps its output pipe open must
/// never leave this thread, and so `finish`, waiting on it forever.
const CHILD_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Reconciler {
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

impl Reconciler {
    /// Stop the thread and wait for it.
    pub fn finish(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

/// `guard`'s own path: in Guard's own `bin` where `guardd` runs from a slot's
/// bundle, and beside `guardd`'s where it runs from anywhere else, as a build
/// does.
/// None if `guardd`'s own path has no folder, which a real install's always
/// does.
pub fn guard_path(guardd_exe: &Path) -> Option<PathBuf> {
    match control::slot::home_of(guardd_exe) {
        Some(home) => Some(home.join("bin").join("guard")),
        None => Some(guardd_exe.parent()?.join("guard")),
    }
}

/// Spawn the thread: sleeps in short, interruptible steps, and every
/// `interval` runs `guard_bin canaries reconcile`. A failure, of the
/// spawn itself or of this thread's own, is never fatal to `guardd`;
/// only starting the thread at all can fail, and even that is the
/// caller's to treat as it chooses, never as fatal as `guards::spawn`'s
/// own failure already is.
pub fn spawn(interval: Duration, guard_bin: PathBuf) -> std::io::Result<Reconciler> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = thread::Builder::new().name("guardd-reconcile".into()).spawn(move || run(interval, &guard_bin, &flag))?;
    Ok(Reconciler { stop, handle })
}

fn run(interval: Duration, guard_bin: &Path, stop: &AtomicBool) {
    while wait(interval, stop) {
        if let Err(e) = attempt(guard_bin, CHILD_TIMEOUT, stop) {
            model::stderr_line!("guardd: canaries reconcile: {e}");
        }
    }
}

/// Wait up to `interval` of wall-clock time, in `POLL`-sized steps; false
/// the moment `stop` is set, so the caller never acts after being asked
/// to finish. Wall-clock, not accumulated sleep: a sleeping machine's
/// `thread::sleep` does not advance while it sleeps, so `interval` would
/// otherwise mean that much awake time, not that much real time, and a
/// laptop asleep most of the day would reconcile days apart instead of
/// daily.
fn wait(interval: Duration, stop: &AtomicBool) -> bool {
    let Some(mut deadline) = SystemTime::now().checked_add(interval) else {
        return !stop.load(Ordering::Relaxed);
    };
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let (left, reset) = remaining(deadline, interval, SystemTime::now());
        deadline = reset;
        if left.is_zero() {
            return !stop.load(Ordering::Relaxed);
        }
        thread::sleep(POLL.min(left));
    }
}

/// How long still to wait for `deadline`, as seen from `now`, and what
/// `deadline` itself should be from here on: `interval` at most, even if
/// the clock between them suggests more (the clock moving backward, not
/// just forward, since `deadline` was set would otherwise mean waiting
/// out however far back it jumped), with the deadline reset to match;
/// zero once `deadline` has passed, `deadline` itself left as it was.
fn remaining(deadline: SystemTime, interval: Duration, now: SystemTime) -> (Duration, SystemTime) {
    match deadline.duration_since(now) {
        Ok(left) if left <= interval => (left, deadline),
        Ok(_) => (interval, now.checked_add(interval).unwrap_or(deadline)),
        Err(_) => (Duration::ZERO, deadline),
    }
}

/// Run `guard_bin canaries reconcile` once, as a child process: inherits
/// this process's own (root's) privilege, same as a developer or `cron`
/// running it by hand would reach the same code. Reads nothing, writes nothing,
/// decides nothing itself; the Err here is always why the spawn, the wait, or
/// the exit failed, never anything it finds wrong with a register or a plant,
/// which `reconcile` itself reports on its own, as a developer running it by
/// hand would see it, to wherever this process's own errors already go
/// (silencing it entirely would lose the reason for every failure; and
/// `reconcile`'s informational lines are its own stdout, not stderr, which
/// under a real install go to `/dev/null` regardless of what this process's
/// stdout is inherited from, so the child's own stdout is sent to a duplicate
/// of this process's own stderr instead, landing every line, failures and plain
/// removals alike, in the one place either would already be read). Never
/// through a pipe `Command`'s own `output()` would read to EOF: a child that
/// itself starts a further child inheriting that pipe would otherwise hold it
/// open long after `guard` itself has exited. Never past `timeout`, and
/// never past `stop` being set: a session that stops or holds the
/// child, or any further child it starts, must never leave this thread,
/// and so `finish`, waiting on it. Killed in its own process group,
/// never only the one process named here: `reconcile` re-executes
/// further stages at the developer's own uid, which would otherwise go on
/// planting or writing after `guard` itself was killed.
fn attempt(guard_bin: &Path, timeout: Duration, stop: &AtomicBool) -> Result<(), String> {
    let mut child = Command::new(guard_bin)
        .arg("canaries")
        .arg("reconcile")
        .stdin(Stdio::null())
        .stdout(stderr_stdio())
        .stderr(Stdio::inherit())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("could not run {}: {e}", guard_bin.display()))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(format!("{} exited {status}", guard_bin.display())),
            Ok(None) => {}
            Err(e) => return Err(format!("could not wait for {}: {e}", guard_bin.display())),
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if stop.load(Ordering::Relaxed) || left.is_zero() {
            kill_group(child.id());
            let _ = child.wait();
            return Err(format!("{} did not finish in time; killed", guard_bin.display()));
        }
        thread::sleep(POLL.min(left));
    }
}

/// A duplicate of this process's own stderr, as a fresh `Stdio` the
/// child's own stdout can be given directly (`Stdio` takes ownership of
/// whatever descriptor it wraps, and would otherwise close this
/// process's own stderr out from under it once the child exits). Falls
/// back to inheriting stdout as it is, `/dev/null` under a real install,
/// only if the duplicate itself could not be made.
fn stderr_stdio() -> Stdio {
    // SAFETY: fd 2 is this process's own already-open stderr; dup
    // either returns a fresh, valid, otherwise-unused descriptor this
    // call alone will own, or -1 on failure, handled below without
    // ever constructing a `Stdio` from an invalid one.
    let fd = unsafe { libc::dup(2) };
    if fd < 0 {
        return Stdio::inherit();
    }
    // SAFETY: fd is the valid, owned descriptor dup just returned,
    // given to Stdio to own and close; nothing else holds or uses it.
    unsafe { <Stdio as std::os::fd::FromRawFd>::from_raw_fd(fd) }
}

/// Every process in `pid`'s own group, not only `pid` itself, since
/// `reconcile` re-executes further stages of its own at the developer's
/// uid, which `process_group(0)` put in that same group when `pid` was
/// spawned.
fn kill_group(pid: u32) {
    // SAFETY: a negative pid asks the kernel to signal the whole group;
    // this group holds only the child this module itself spawned with
    // `process_group(0)`, and signalling an already-exited group is a
    // harmless, ignored error.
    unsafe {
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn wait_returns_promptly_once_stopped_even_mid_interval() {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(wait(Duration::from_secs(3600), &flag)));
        thread::sleep(Duration::from_millis(50));
        let started = std::time::Instant::now();
        stop.store(true, Ordering::Relaxed);
        assert!(!rx.recv_timeout(Duration::from_secs(2)).unwrap(), "stopped mid-wait returns false");
        assert!(started.elapsed() < Duration::from_secs(2), "returned promptly, not after the whole hour");
    }

    #[test]
    fn wait_returns_true_once_the_interval_passes_unstopped() {
        let stop = AtomicBool::new(false);
        assert!(wait(Duration::from_millis(50), &stop));
    }

    #[test]
    fn remaining_is_the_true_gap_when_not_past_one_interval() {
        let now = SystemTime::now();
        let interval = Duration::from_secs(100);
        let deadline = now + Duration::from_secs(40);
        assert_eq!(remaining(deadline, interval, now), (Duration::from_secs(40), deadline));
    }

    #[test]
    fn remaining_is_zero_once_the_deadline_has_passed() {
        let now = SystemTime::now();
        let deadline = now - Duration::from_secs(1);
        let (left, reset) = remaining(deadline, Duration::from_secs(100), now);
        assert_eq!(left, Duration::ZERO);
        assert_eq!(reset, deadline, "a passed deadline is left as it was, not reset");
    }

    #[test]
    fn remaining_caps_a_backward_clock_jumps_leftover_at_one_interval() {
        let now = SystemTime::now();
        let interval = Duration::from_secs(100);
        // The deadline was set from a now that has since jumped back by
        // months, so it reads as owing far more than its own interval.
        let deadline = now + Duration::from_secs(10_000_000);
        let (left, reset) = remaining(deadline, interval, now);
        assert_eq!(left, interval);
        assert!(reset >= now + interval && reset < now + interval + Duration::from_secs(5), "{reset:?}");
    }

    #[test]
    fn attempt_reports_a_clean_exit_and_a_failed_one_and_a_missing_binary() {
        let stop = AtomicBool::new(false);
        assert_eq!(attempt(Path::new("/usr/bin/true"), Duration::from_secs(5), &stop), Ok(()));
        assert!(attempt(Path::new("/usr/bin/false"), Duration::from_secs(5), &stop).is_err());
        assert!(attempt(Path::new("/no/such/guard-binary-at-all"), Duration::from_secs(5), &stop).is_err());
    }

    /// A throwaway executable at its own path, ignoring whatever
    /// `attempt`'s own fixed `canaries reconcile` arguments give it, so a
    /// test can stand in for `guard` with `body`'s own behaviour.
    fn script(name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("guardd-reconcile-test-{name}-{}", std::process::id()));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn attempt_kills_a_child_that_outlives_its_own_timeout() {
        let bin = script("slow", "sleep 5");
        let stop = AtomicBool::new(false);
        let started = std::time::Instant::now();
        let e = attempt(&bin, Duration::from_millis(200), &stop).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
        assert!(e.contains("killed"), "{e}");
    }

    #[test]
    fn attempt_stops_promptly_when_asked_even_mid_wait() {
        let bin = script("stoppable", "sleep 3600");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(attempt(&bin, Duration::from_secs(3600), &flag)));
        thread::sleep(Duration::from_millis(200));
        let started = std::time::Instant::now();
        stop.store(true, Ordering::Relaxed);
        let e = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
        assert!(e.contains("killed"), "{e}");
    }

    /// A further child inheriting the first's own stdout or stderr would keep
    /// `Command::output()`'s pipe open long after the immediate child exited,
    /// and `attempt` waiting on it. Neither an inherited descriptor nor a
    /// duplicated one is a pipe `attempt` itself reads from, so there is
    /// nothing here for a further child to hold open against it.
    ///
    /// What the test reads is whether the further child is still running when
    /// `attempt` returns, with a timeout far past anything a loaded host
    /// takes: an `attempt` that waited for it would find it gone, or end it
    /// with the timeout's kill, where one that returns when the child it
    /// started exits leaves it running. Nothing here is a wall-clock bound.
    #[test]
    fn attempt_never_blocks_on_a_further_child_holding_its_own_output_open() {
        let pid_file = std::env::temp_dir().join(format!("guardd-reconcile-test-grandchild-{}", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);
        let bin = script("grandchild", &format!("sleep 120 &\necho $! > '{}'\nexit 0", pid_file.display()));
        let stop = AtomicBool::new(false);
        let out = attempt(&bin, Duration::from_secs(30), &stop);
        let grandchild: libc::pid_t = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        // A process killed a moment before is a zombie until its new parent
        // reaps it, which signal 0 still finds, so its state is read after a
        // pause that only a kill by `attempt` has anything to do with.
        thread::sleep(Duration::from_millis(500));
        let state = Command::new("ps").args(["-o", "stat=", "-p", &grandchild.to_string()]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned()).unwrap_or_default();
        // SAFETY: ends the sleep this test started, whose pid the script
        // wrote, and nothing else.
        unsafe { libc::kill(grandchild, libc::SIGKILL) };
        let _ = std::fs::remove_file(&pid_file);
        assert!(out.is_ok(), "{out:?}");
        assert!(!state.is_empty() && !state.starts_with('Z'), "attempt waited for the further child, or ended it: its state is {state:?}");
    }

    /// `reconcile` re-executes further stages of its own at the developer's
    /// uid, which a kill of `guard` alone, as `Child::kill` gives, never
    /// reaches; a background stage could then go on planting or writing after
    /// `guard` itself was killed. Killing the whole process group reaches it
    /// too.
    #[test]
    fn attempts_own_timeout_kills_a_backgrounded_stage_too_not_only_guard_itself() {
        // At a 200 ms timeout this would pass even where only the one child is
        // killed, since starting `/bin/sh` and forking the backgrounded stage
        // can itself take close to that long, so the kill would reap a process
        // that had not yet forked the stage either way. A full second's own
        // margin before the stage's own mark would be written, and the kill
        // timeout well inside it, makes this actually discriminate.
        let mark = std::env::temp_dir().join(format!("guardd-reconcile-test-mark-{}", std::process::id()));
        let _ = std::fs::remove_file(&mark);
        let bin = script("backgrounded-stage", &format!("(sleep 3; touch '{}') &\nsleep 10", mark.display()));
        let stop = AtomicBool::new(false);
        let e = attempt(&bin, Duration::from_millis(800), &stop).unwrap_err();
        assert!(e.contains("killed"), "{e}");
        thread::sleep(Duration::from_millis(3500));
        assert!(!mark.exists(), "the backgrounded stage planted after guard itself was killed");
        let _ = std::fs::remove_file(&mark);
    }

    #[test]
    fn guard_path_sits_beside_guardds_own() {
        assert_eq!(guard_path(Path::new("/Library/Application Support/Guard/bin/guardd")), Some(PathBuf::from("/Library/Application Support/Guard/bin/guard")));
        assert_eq!(guard_path(Path::new("guardd")), Some(PathBuf::from("guard")));
    }

    /// A daemon run from a slot's bundle starts the installed `guard`, in
    /// Guard's own `bin`, not one looked for beside it; a folder that only
    /// looks like a slot's is not one.
    #[test]
    fn guard_path_from_a_slot_is_the_installed_guard() {
        for slot in ["a", "b"] {
            let exe = format!("/Library/Application Support/Guard/slots/{slot}/guardd.app/Contents/MacOS/guardd");
            assert_eq!(guard_path(Path::new(&exe)), Some(PathBuf::from("/Library/Application Support/Guard/bin/guard")), "{exe}");
        }
        for exe in ["/Library/Application Support/Guard/slots/c/guardd.app/Contents/MacOS/guardd", "/Library/Application Support/Guard/slots/a/guardd", "/x/other/a/guardd.app/Contents/MacOS/guardd", "/x/a/guardd"] {
            let beside = Path::new(exe).parent().unwrap().join("guard");
            assert_eq!(guard_path(Path::new(exe)), Some(beside), "{exe}");
        }
    }

    #[test]
    fn finish_stops_the_thread_promptly() {
        let r = spawn(Duration::from_secs(3600), PathBuf::from("/usr/bin/true")).unwrap();
        let started = std::time::Instant::now();
        r.finish();
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    }
}
