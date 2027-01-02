//! The developer's guards, scoped exceptions and a pause, as each system's
//! `guardd` applies them: read from the guards file (`control::guardfile`) and
//! re-read when it changes. Whoever can write the file can let an agent
//! through, so it is used only while root alone can have written it
//! (`control::trust`). When it is missing, too large, malformed or refused,
//! no guard applies, which is the strict side. Whatever the file says, a
//! guard never uncovers a Tier 0 file or a script's read
//! (`policy::grant::decide_open_guarded`). An exception the file holds for
//! such a file, an SSH key above all, is also held back from the guards in
//! force, named once in `guardd`'s log and shown as no longer in force
//! ([`hold_back`]); the file itself is left as it is, for the developer.

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime};

use crate::guardfile::{self, Entry, Grantee as FileGrantee, MAX_BYTES};
use crate::protocol::{Caller, ExceptionView, GuardsSource, GuardsView};
use crate::trust;
use policy::grant::{Exception, FileKey, Grantee, Pause};
use policy::{Identity, Platform, Protected};

mod changes;
pub use changes::{Change, Changes, take};

/// How often the file is checked for a change.
pub const POLL: Duration = Duration::from_secs(1);

/// The guards in force, and where they came from. `guardd`'s open handler
/// reads it under a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardState {
    pub exceptions: Vec<Exception>,
    pub pause: Option<Pause>,
    /// The network layer's host exceptions in force in this boot (R-023).
    pub hosts: Vec<policy::net::HostException>,
    /// The file as read, for `guard status`; empty when no guard applies.
    pub file: guardfile::GuardsFile,
    pub source: GuardsSource,
    /// Why the file was refused, or what is in force, in words.
    pub note: String,
    /// The file's owner by `stat`, who alone besides root is shown an
    /// exception that does not name the user who granted it.
    pub owner: Option<u32>,
    /// The exceptions in the file held back from those in force
    /// ([`hold_back`]).
    pub unapplied: Vec<Unapplied>,
}

/// An exception the guards file holds that is never applied, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unapplied {
    pub device: u64,
    pub inode: u64,
    pub reason: &'static str,
}

impl Default for GuardState {
    fn default() -> Self {
        GuardState {
            exceptions: Vec::new(),
            pause: None,
            hosts: Vec::new(),
            file: guardfile::GuardsFile::default(),
            source: GuardsSource::None,
            note: "no guards file is configured".to_owned(),
            owner: None,
            unapplied: Vec::new(),
        }
    }
}

impl GuardState {
    /// The exceptions in force for `file` that were granted for one of the
    /// names in `at`: for a system whose file systems use a removed file's
    /// inode number again, as Linux's do, where the number alone could carry
    /// an exception on to another file. One that keeps no path names none,
    /// and nor does a session's that does not say what the session's name is
    /// unique within ([`linux_life`]).
    pub fn exceptions_at(&self, file: FileKey, at: &[&str]) -> Vec<Exception> {
        self.exceptions
            .iter()
            .filter(|x| x.file() == file)
            .filter(|x| {
                self.file.exceptions.iter().any(|e| {
                    (e.device, e.inode) == (file.device, file.inode)
                        && (e.session.is_none() || e.boot.is_some())
                        && unix(e.expires_unix) == Some(x.expires())
                        && e.grantee().and_then(grantee).as_ref() == Ok(x.grantee())
                        && e.path.as_deref().is_some_and(|p| at.contains(&p))
                })
            })
            .cloned()
            .collect()
    }
}

/// The time `secs` after the epoch, or none past what a clock holds.
fn unix(secs: u64) -> Option<SystemTime> {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

fn grantee(g: FileGrantee) -> Result<Grantee, String> {
    Ok(match g {
        FileGrantee::Platform(p) => Grantee::Tool(Identity::Platform(p)),
        FileGrantee::Team { team, id } => Grantee::Tool(Identity::Team { team, id }),
        FileGrantee::CdHash(h) => {
            Grantee::Tool(Identity::CdHash(policy::parse_cdhash(&h).ok_or("a cdhash is 40 hex digits")?))
        }
        FileGrantee::Session(s) => Grantee::Session(s),
    })
}

/// The boot this computer is in, as macOS's `kern.bootsessionuuid` or
/// Linux's `boot_id` names it; `guard allow` records the same value in a
/// session exception.
pub fn current_boot() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: the name is NUL-terminated, `buf` and `len` describe a
        // writable buffer, and no new value is set.
        let rc = unsafe {
            libc::sysctlbyname(c"kern.bootsessionuuid".as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0)
        };
        if rc != 0 {
            return None;
        }
        let s = std::ffi::CStr::from_bytes_until_nul(&buf[..len.min(buf.len())]).ok()?.to_str().ok()?;
        (!s.is_empty()).then(|| s.to_owned())
    }
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_owned())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    None
}

/// What a session's name is unique within on Linux: this boot and this run
/// of `guardd-linux`, whose count of programs started, the second half of a
/// session's name, begins again at each start. A session exception recorded
/// with it ends when `guardd-linux` restarts, so no later session of the
/// same name inherits it.
pub fn linux_life(boot: &str, run: &str, pid: u32, started_unix: u64) -> String {
    format!("{boot}/{run}/{pid}/{started_unix}")
}

/// Parse a guards file's text into the guards it puts in force in this
/// boot.
pub fn parse(text: &str) -> Result<GuardState, String> {
    parse_in(text, current_boot().as_deref())
}

/// Parse a guards file's text into the guards it puts in force in the boot
/// `boot`. An exception granted in another boot is left out, as if it had
/// expired, so a session that reuses an earlier session's name after a
/// reboot never inherits its exception.
pub fn parse_in(text: &str, boot: Option<&str>) -> Result<GuardState, String> {
    let mut f = guardfile::parse(text)?;
    let before = f.exceptions.len();
    f.exceptions.retain(|e| e.holds_in(boot));
    let other_boots = before - f.exceptions.len();
    let mut exceptions = Vec::with_capacity(f.exceptions.len());
    let no_time = |what: String| format!("{what}: its end is past what a clock holds");
    for (i, e) in f.exceptions.iter().enumerate() {
        let who = e.grantee().and_then(grantee).map_err(|m| format!("exception {i}: {m}"))?;
        exceptions.push(Exception::restore(
            FileKey {
                device: e.device,
                inode: e.inode,
            },
            who,
            unix(e.expires_unix).ok_or_else(|| no_time(format!("exception {i}")))?,
        ));
    }
    let pause = match f.pause_until_unix {
        Some(t) => Some(Pause::until(unix(t).ok_or_else(|| no_time("the pause".into()))?)),
        None => None,
    };
    let before = f.hosts.len();
    f.hosts.retain(|h| h.holds_in(boot));
    let other_boots = other_boots + (before - f.hosts.len());
    let mut hosts = Vec::with_capacity(f.hosts.len());
    for (i, h) in f.hosts.iter().enumerate() {
        let who = h.grantee().map_err(|m| format!("host exception {i}: {m}"))?;
        let ends = unix(h.expires_unix).ok_or_else(|| no_time(format!("host exception {i}")))?;
        hosts.push(policy::net::HostException::restore(&h.host, who, ends));
    }
    let mut note = describe(exceptions.len(), pause);
    if !hosts.is_empty() {
        note.push_str(&format!(", {} host exception(s)", hosts.len()));
    }
    if other_boots > 0 {
        note.push_str(&format!("; {other_boots} exception(s) granted {} left out", if boot.is_some_and(|b| b.contains('/')) { "before guardd last started" } else { "in another boot" }));
    }
    Ok(GuardState {
        exceptions,
        pause,
        hosts,
        file: f,
        source: GuardsSource::Loaded,
        note,
        owner: None,
        unapplied: Vec::new(),
    })
}

/// Hold back from the guards in force every exception that can never apply:
/// one for a file no exception uncovers, an SSH key above all
/// (`policy::grant::never_applied`), known by its inode as `guardd` noted it
/// (`known`) or else by the path it was granted for. The file as read is
/// kept, never rewritten, since only the developer changes it; [`view`]
/// shows each as no longer in force, and the decision would refuse it
/// anyway (`policy::grant::decide_open_guarded`).
pub fn hold_back(state: &mut GuardState, platform: Platform, known: &dyn Fn(u64, u64) -> Option<Protected>) {
    let unapplied: Vec<Unapplied> = state
        .file
        .exceptions
        .iter()
        .filter_map(|e| {
            let p = known(e.device, e.inode).or_else(|| e.path.as_deref().and_then(|p| policy::protected_on(platform, p)))?;
            let reason = policy::grant::never_applied(p)?;
            Some(Unapplied {
                device: e.device,
                inode: e.inode,
                reason,
            })
        })
        .collect();
    if unapplied.is_empty() {
        return;
    }
    let before = state.exceptions.len();
    state.exceptions.retain(|x| {
        !unapplied.iter().any(|u| {
            x.file()
                == FileKey {
                    device: u.device,
                    inode: u.inode,
                }
        })
    });
    state.note = state.note.replacen(&describe(before, state.pause), &describe(state.exceptions.len(), state.pause), 1);
    state.note.push_str(&held_back(unapplied.len()));
    state.unapplied = unapplied;
}

/// What the note adds for `n` exceptions held back.
fn held_back(n: usize) -> String {
    format!("; {n} exception(s) not applied, for an SSH key or another file no exception uncovers")
}

/// A line for `guardd`'s log for each exception held back that `named` does
/// not hold yet: once in a run, however often the file is read again.
pub fn unapplied_lines(state: &GuardState, named: &mut HashSet<(u64, u64, u64)>) -> Vec<String> {
    state
        .file
        .exceptions
        .iter()
        .filter_map(|e| {
            let u = state.unapplied.iter().find(|u| (u.device, u.inode) == (e.device, e.inode))?;
            named.insert((e.device, e.inode, e.expires_unix)).then(|| {
                let file = match &e.path {
                    Some(p) => p.clone(),
                    None => format!("inode {} on device {}", e.inode, e.device),
                };
                let who = e.grantee().map(|g| g.describe()).unwrap_or_default();
                format!(
                    "the exception for {file} ({who}) is not applied: {}; the guards file keeps it until it ends or is revoked",
                    u.reason
                )
            })
        })
        .collect()
}

/// Read and check the guards file at `path` (`trust::read_trusted`).
pub fn load(path: &Path) -> Result<GuardState, String> {
    load_in(path, current_boot().as_deref())
}

fn load_in(path: &Path, boot: Option<&str>) -> Result<GuardState, String> {
    use std::os::unix::fs::MetadataExt;
    let mut state = parse_in(&trust::read_trusted(path, MAX_BYTES)?, boot)?;
    state.owner = std::fs::metadata(path).ok().map(|m| m.uid());
    Ok(state)
}

/// Whether `caller` may see the exception `e`. A process in an agent session
/// sees only its own session's; root, every one; any other user, those it
/// granted, or for an exception that names no user, those in a file it owns.
fn shown_to(e: &Entry, owner: Option<u32>, caller: &Caller) -> bool {
    match &caller.session {
        Some(s) => e.session.as_deref() == Some(s.as_str()),
        None => caller.uid == 0 || e.uid.or(owner) == Some(caller.uid),
    }
}

fn describe(exceptions: usize, pause: Option<Pause>) -> String {
    let pause = match pause.map(|p| p.ends()) {
        Some(t) => format!("pause until {}", model::rfc3339_utc(t)),
        None => "no pause".to_owned(),
    };
    format!("guards in force: {exceptions} exceptions, {pause}")
}

/// The guards as `guard status` shows them to `caller`: what the file holds,
/// with whatever has already ended left out, and only the exceptions the
/// caller may see (`shown_to`). The pause holds for every account's agent
/// sessions, so every caller is shown it.
pub fn view(state: &GuardState, path: Option<&Path>, now: SystemTime, caller: &Caller) -> GuardsView {
    let now_unix = now.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let all = caller.uid == 0 && caller.session.is_none();
    let exceptions: Vec<ExceptionView> = state
        .file
        .exceptions
        .iter()
        .filter(|e| e.expires_unix > now_unix && shown_to(e, state.owner, caller))
        .map(|e| ExceptionView {
            device: e.device,
            inode: e.inode,
            path: e.path.clone(),
            grantee: e.grantee().map(|g| g.describe()).unwrap_or_default(),
            expires_unix: e.expires_unix,
            not_in_force: state
                .unapplied
                .iter()
                .find(|u| (u.device, u.inode) == (e.device, e.inode))
                .map(|u| u.reason.to_owned()),
        })
        .collect();
    // The note counts every exception, so another caller is given its own.
    let held = exceptions.iter().filter(|e| e.not_in_force.is_some()).count();
    let note = match state.source {
        GuardsSource::Loaded if !all && held > 0 => describe(exceptions.len() - held, state.pause) + &held_back(held),
        GuardsSource::Loaded if !all => describe(exceptions.len(), state.pause),
        _ => state.note.clone(),
    };
    // Exceptions that name no account are shown to root alone; a user is
    // told only how many, so that one granted before an upgrade is not
    // silently missing from its own view.
    let unattributed = match &caller.session {
        None if caller.uid != 0 => state
            .file
            .exceptions
            .iter()
            .filter(|e| e.expires_unix > now_unix && e.uid.is_none() && !shown_to(e, state.owner, caller))
            .count(),
        _ => 0,
    };
    // A host exception is shown as a file's is: to root, to the user who
    // granted it, and to a session only its own.
    let hosts = state
        .file
        .hosts
        .iter()
        .filter(|h| h.expires_unix > now_unix)
        .filter(|h| match &caller.session {
            Some(s) => h.session.as_deref() == Some(s.as_str()),
            None => caller.uid == 0 || h.uid.or(state.owner) == Some(caller.uid),
        })
        .map(|h| crate::protocol::HostExceptionView { host: h.host.clone(), grantee: h.describe(), expires_unix: h.expires_unix })
        .collect();
    GuardsView {
        file: path.map(|p| p.display().to_string()),
        source: state.source,
        note,
        exceptions,
        pause_until_unix: state.file.pause_until_unix.filter(|t| *t > now_unix),
        unattributed: u32::try_from(unattributed).ok().filter(|n| *n > 0),
        hosts,
    }
}

/// The thread that keeps `state` in step with the guards file.
pub struct Reloader {
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
    changes: Changes,
}

impl Reloader {
    /// What came into force and stopped being in force, for the decision log:
    /// the caller takes them as they come ([`take`]).
    pub fn changes(&self) -> Changes {
        Arc::clone(&self.changes)
    }

    /// Stop the thread and wait for it.
    pub fn finish(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

/// What a load gave: the guards, or none and why.
fn loaded(path: &Path, boot: Option<&str>) -> GuardState {
    match load_in(path, boot) {
        Ok(g) => g,
        Err(e) => {
            // Not `exists()`, which follows a link: a dangling link is
            // refused, not missing.
            let missing = std::fs::symlink_metadata(path).is_err_and(|m| m.kind() == std::io::ErrorKind::NotFound);
            GuardState {
                source: if missing { GuardsSource::Missing } else { GuardsSource::Refused },
                note: if missing {
                    format!("no guards file at {} yet, so no guard applies", path.display())
                } else {
                    format!("guards file {} refused, so no guard applies: {e}", path.display())
                },
                ..GuardState::default()
            }
        }
    }
}

/// Why no guard applies when reading the file failed for a fault of
/// guardd's own.
pub const READ_FAULT: &str = "Guard could not read the guards file, for a fault of guardd's own, so no guard applies until the file changes";
/// Why no guard applies once the thread that reads the file has ended.
pub const THREAD_ENDED: &str = "Guard no longer reads the guards file, as the thread that reads it has ended, so no guard applies until guardd restarts";

/// The guards when the file cannot be read for a fault of guardd's own: no
/// exception, no pause and no resume, as if a pause had ended, and why.
pub fn strict(note: &str) -> GuardState {
    GuardState { source: GuardsSource::Unread, note: note.to_owned(), ..GuardState::default() }
}

/// One reload's guards from what was read: what can never apply held back
/// (`known` the protection `guardd` noted for a volume and inode), and the
/// log's lines for it, each exception held back named once in `named`.
pub fn settle(mut next: GuardState, platform: Platform, known: &dyn Fn(u64, u64) -> Option<Protected>, named: &mut HashSet<(u64, u64, u64)>) -> (GuardState, Vec<String>) {
    hold_back(&mut next, platform, known);
    let mut lines = vec![next.note.clone()];
    lines.extend(unapplied_lines(&next, named));
    (next, lines)
}

/// Load the guards file now, then re-read it whenever it or its folders
/// change, until `finish`. A refused or missing file leaves no guards. Each
/// load holds back what can never apply ([`settle`]), and leaves out what
/// was granted in another boot than `boot` ([`current_boot`], or on Linux
/// [`linux_life`]).
pub fn spawn(
    path: PathBuf,
    platform: Platform,
    boot: Option<String>,
    state: Arc<Mutex<GuardState>>,
    known: impl Fn(u64, u64) -> Option<Protected> + Send + 'static,
) -> std::io::Result<Reloader> {
    let mut named = HashSet::new();
    spawn_with(path, state, POLL, move |p| settle(loaded(p, boot.as_deref()), platform, &known, &mut named))
}

/// [`spawn`], each reload `read`'s, looked for every `poll`. A reload that
/// panics puts [`strict`] in force, said once for that file, which is not
/// read again until it changes; and so does the thread's end, however it
/// comes, unless it was asked to stop.
fn spawn_with(
    path: PathBuf,
    state: Arc<Mutex<GuardState>>,
    poll: Duration,
    mut read: impl FnMut(&Path) -> (GuardState, Vec<String>) + Send + 'static,
) -> std::io::Result<Reloader> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let changes = Changes::default();
    let told = Arc::clone(&changes);
    let handle = thread::Builder::new().name("guards".into()).spawn(move || {
        let _end = OnEnd { state: Arc::clone(&state), stop: Arc::clone(&flag) };
        let mut last: Option<Option<Vec<u64>>> = None;
        let mut watch = changes::Watch::default();
        while !flag.load(Ordering::Relaxed) {
            // A change to the file or to any folder above it triggers a
            // reload, which checks again who could have written it.
            let now = trust::fingerprint(&path);
            if last.as_ref() != Some(&now) {
                let (next, lines) = catch_unwind(AssertUnwindSafe(|| read(&path))).unwrap_or_else(|_| (strict(READ_FAULT), vec![READ_FAULT.to_owned()]));
                *state.lock().unwrap_or_else(PoisonError::into_inner) = next;
                last = Some(now);
                // A log that cannot be written is let go: `eprintln!` would
                // panic outside the catch above, and its own end's line with
                // it, aborting guardd.
                for line in lines {
                    model::stderr_line!("guardd: {line}");
                }
                watch.read(&state.lock().unwrap_or_else(PoisonError::into_inner));
            }
            told.lock().unwrap_or_else(PoisonError::into_inner).extend(watch.step(SystemTime::now()));
            // Sleep in short steps, so finish() returns promptly.
            let step = poll.min(Duration::from_millis(100));
            let mut slept = Duration::ZERO;
            while slept < poll && !flag.load(Ordering::Relaxed) {
                thread::sleep(step);
                slept += step;
            }
        }
    })?;
    Ok(Reloader { stop, handle, changes })
}

/// Puts [`strict`] in force as the reading thread ends, by a panic or
/// otherwise, unless it was asked to stop.
struct OnEnd {
    state: Arc<Mutex<GuardState>>,
    stop: Arc<AtomicBool>,
}

impl Drop for OnEnd {
    fn drop(&mut self) {
        if !self.stop.load(Ordering::Relaxed) {
            *self.state.lock().unwrap_or_else(PoisonError::into_inner) = strict(THREAD_ENDED);
            model::stderr_line!("guardd: {THREAD_ENDED}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A time the tests know a clock holds.
    fn unix(secs: u64) -> SystemTime {
        super::unix(secs).expect("a time a clock holds")
    }

    #[test]
    fn an_empty_guards_file_means_no_guards() {
        let g = parse(r#"{"version": 1}"#).unwrap();
        assert!(g.exceptions.is_empty() && g.pause.is_none());
        assert_eq!(g.source, GuardsSource::Loaded);
    }

    #[test]
    fn each_grantee_form_becomes_the_policy_grantee() {
        let g = parse(
            r#"{"version": 1, "pause_until_unix": 2000000000, "exceptions": [
                {"device": 1, "inode": 2, "expires_unix": 2000000000, "platform": "com.apple.cat"},
                {"device": 1, "inode": 2, "expires_unix": 2000000000, "team": "VEKTX9H2N7", "id": "gh"},
                {"device": 1, "inode": 2, "expires_unix": 2000000000, "cdhash": "0123456789abcdef0123456789abcdef01234567"},
                {"device": 1, "inode": 2, "expires_unix": 2000000000, "session": "123.4", "path": "/Users/e2/.aws/credentials"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(g.exceptions.len(), 4);
        assert_eq!(g.pause.map(|p| p.ends()), Some(unix(2_000_000_000)));
        assert_eq!(g.exceptions[0].file(), FileKey { device: 1, inode: 2 });
        assert_eq!(
            g.exceptions[1].grantee(),
            &Grantee::Tool(Identity::Team {
                team: "VEKTX9H2N7".into(),
                id: "gh".into()
            })
        );
        assert_eq!(g.exceptions[3].grantee(), &Grantee::Session("123.4".into()));
    }

    /// A session exception granted in another boot is not in force, nor
    /// shown, since its session's name may now be another session's; one
    /// from this boot is, and so is one an older build wrote with no boot,
    /// until it expires. A tool exception is not tied to a boot.
    #[test]
    fn a_session_exception_from_another_boot_is_left_out() {
        let text = r#"{"version": 1, "exceptions": [
            {"device": 1, "inode": 2, "expires_unix": 2000000000, "session": "123.4", "boot": "A"},
            {"device": 1, "inode": 3, "expires_unix": 2000000000, "session": "123.4", "boot": "B"},
            {"device": 1, "inode": 4, "expires_unix": 2000000000, "session": "123.4"},
            {"device": 1, "inode": 5, "expires_unix": 2000000000, "platform": "com.apple.cat"}
        ]}"#;
        let inodes = |g: &GuardState| g.exceptions.iter().map(|e| e.file().inode).collect::<Vec<_>>();
        let a = parse_in(text, Some("A")).unwrap();
        assert_eq!(inodes(&a), [2, 4, 5]);
        assert_eq!(view(&a, None, unix(0), &root()).exceptions.len(), 3, "status shows only what is in force");
        assert!(a.note.contains("1 exception(s) granted in another boot left out"), "{}", a.note);
        assert_eq!(inodes(&parse_in(text, Some("B")).unwrap()), [3, 4, 5]);
        // A boot that cannot be named matches none that names one.
        assert_eq!(inodes(&parse_in(text, None).unwrap()), [4, 5]);
        // This Mac's own boot can be named.
        if cfg!(target_os = "macos") {
            assert!(current_boot().is_some_and(|b| !b.is_empty()));
        }
    }

    /// The network layer's host exceptions (R-023): each in force as its
    /// policy grantee, one for a session only in the boot it was granted
    /// in; shown to root and to its grantor, and to a session only its own.
    #[test]
    fn host_exceptions_are_in_force_in_their_boot_and_shown_as_file_exceptions_are() {
        let text = r#"{"version": 1, "hosts": [
            {"host": "docs.example.com", "expires_unix": 2000000000, "session": "700.3", "boot": "A", "uid": 501},
            {"host": "docs.example.com", "expires_unix": 2000000000, "session": "700.3", "boot": "B", "uid": 501},
            {"host": "pkg.example.org", "expires_unix": 2000000000, "kind": "codex", "uid": 502}
        ]}"#;
        let a = parse_in(text, Some("A")).unwrap();
        let hosts: Vec<_> = a.hosts.iter().map(|h| (h.host().to_owned(), h.grantee().clone())).collect();
        assert_eq!(
            hosts,
            vec![
                ("docs.example.com".to_owned(), policy::net::HostGrantee::Session("700.3".into())),
                ("pkg.example.org".to_owned(), policy::net::HostGrantee::Kind(model::AgentKind::Codex)),
            ]
        );
        assert!(a.note.contains("2 host exception(s)") && a.note.contains("1 exception(s) granted in another boot"), "{}", a.note);
        let shown = |c: &Caller| view(&a, None, unix(0), c).hosts.iter().map(|h| h.host.clone()).collect::<Vec<_>>();
        assert_eq!(shown(&root()), ["docs.example.com", "pkg.example.org"]);
        assert_eq!(shown(&Caller { uid: 501, session: None, kind: None }), ["docs.example.com"]);
        assert_eq!(shown(&Caller { uid: 501, session: Some("700.3".into()), kind: Some(model::AgentKind::ClaudeCode) }), ["docs.example.com"]);
        assert!(shown(&Caller { uid: 501, session: Some("800.1".into()), kind: Some(model::AgentKind::ClaudeCode) }).is_empty());
        assert_eq!(view(&a, None, unix(0), &root()).hosts[1].grantee, "every Codex session");
        assert!(view(&a, None, unix(2_000_000_000), &root()).hosts.is_empty(), "ended");
        assert!(parse(r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 9, "kind": "install_script"}]}"#).is_err(), "never a script's");
    }

    #[test]
    fn a_malformed_file_is_refused() {
        assert!(parse("not json").is_err());
        assert!(parse(r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 9}]}"#).is_err());
    }

    /// The state once `until` holds of it, or at a deadline, as it is.
    fn wait(state: &Mutex<GuardState>, until: impl Fn(&GuardState) -> bool) -> GuardState {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let s = state.lock().unwrap().clone();
            if until(&s) || std::time::Instant::now() > deadline {
                return s;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn paused() -> GuardState {
        parse(r#"{"version": 1, "pause_until_unix": 2000000000}"#).unwrap()
    }

    /// A reload that panics leaves the strict state, not the last one: the
    /// pause in force before it is gone, said, and the same file is not
    /// read again until it changes. Stopping leaves the state as it is.
    #[test]
    fn a_reload_that_panics_leaves_the_strict_state_not_the_last() {
        let dir = std::env::temp_dir().join(format!("guardd-guards-panics-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guards.json");
        std::fs::write(&path, "a").unwrap();
        let state = Arc::new(Mutex::new(GuardState::default()));
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&reads);
        let r = spawn_with(path.clone(), Arc::clone(&state), Duration::from_millis(10), move |_| {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 { (paused(), Vec::new()) } else { panic!("a reload's fault") }
        })
        .unwrap();
        assert!(wait(&state, |s| s.pause.is_some()).pause.is_some(), "the pause in force first");
        // Replaced whole, as guard writes it: written in place, it can be
        // read cut short, and read again once whole.
        std::fs::write(path.with_extension("new"), "changed").unwrap();
        std::fs::rename(path.with_extension("new"), &path).unwrap();
        assert_eq!(wait(&state, |s| s.source == GuardsSource::Unread), strict(READ_FAULT));
        thread::sleep(Duration::from_millis(100));
        assert_eq!(reads.load(Ordering::SeqCst), 2, "the same file is not read again");
        r.finish();
        assert_eq!(*state.lock().unwrap(), strict(READ_FAULT));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the file gives and takes away is there to be taken for the
    /// decision log, once.
    #[test]
    fn a_reload_leaves_what_changed_to_be_recorded_once() {
        let dir = std::env::temp_dir().join(format!("guardd-guards-changes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guards.json");
        std::fs::write(&path, r#"{"version": 1}"#).unwrap();
        let state = Arc::new(Mutex::new(GuardState::default()));
        let r = spawn_with(path.clone(), Arc::clone(&state), Duration::from_millis(10), |p| (std::fs::read_to_string(p).map_err(|e| e.to_string()).and_then(|t| parse(&t)).unwrap_or_else(|e| strict(&e)), Vec::new())).unwrap();
        wait(&state, |s| s.source == GuardsSource::Loaded);
        std::fs::write(path.with_extension("new"), r#"{"version": 1, "pause_until_unix": 2000000000}"#).unwrap();
        std::fs::rename(path.with_extension("new"), &path).unwrap();
        wait(&state, |s| s.pause.is_some());
        thread::sleep(Duration::from_millis(50));
        let changes = r.changes();
        r.finish();
        let _ = std::fs::remove_dir_all(&dir);
        let got: Vec<_> = take(&changes).into_iter().map(|(_, c)| c).collect();
        assert!(
            matches!(&got[..], [model::Target::GuardChange { act: model::GuardAct::Given, guard: model::Guard::Pause, uid: None, .. }]),
            "{got:?}"
        );
        assert!(take(&changes).is_empty());
    }

    /// Run only as the child of the test below, its stderr gone: a reload
    /// whose lines cannot be written still puts its guards in force, and
    /// the thread's end, unasked, still the strict state. Exit 3 says so.
    #[test]
    #[ignore = "run only as a child whose stderr is gone"]
    fn with_stderr_gone_child() {
        if !crate::stderr_gone::in_child() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("guardd-guards-stderr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guards.json");
        std::fs::write(&path, "a").unwrap();
        let state = Arc::new(Mutex::new(GuardState::default()));
        let mut first = true;
        let r = spawn_with(path.clone(), Arc::clone(&state), Duration::from_millis(10), move |_| {
            let next = if std::mem::take(&mut first) { paused() } else { parse(r#"{"version": 1}"#).unwrap() };
            (next, vec!["a line no one reads".into()])
        })
        .unwrap();
        wait(&state, |s| s.pause.is_some());
        std::fs::write(path.with_extension("new"), "b").unwrap();
        std::fs::rename(path.with_extension("new"), &path).unwrap();
        let read = wait(&state, |s| s.source == GuardsSource::Loaded && s.pause.is_none());
        r.finish();
        let _ = std::fs::remove_dir_all(&dir);
        // Loaded, not the strict state a dead loop's end would leave.
        if read.source != GuardsSource::Loaded || read.pause.is_some() {
            std::process::exit(4);
        }
        drop(OnEnd { state: Arc::clone(&state), stop: Arc::new(AtomicBool::new(false)) });
        std::process::exit(if *state.lock().unwrap() == strict(THREAD_ENDED) { 3 } else { 5 });
    }

    /// A write to stderr that fails ends neither a reload nor guardd: the
    /// file read is put in force, and an unasked end leaves the strict
    /// state, with nothing to write the lines to.
    #[test]
    fn with_stderr_gone_a_reload_and_an_end_still_set_the_guards() {
        assert_eq!(crate::stderr_gone::run("guards::tests::with_stderr_gone_child"), Some(3));
    }

    /// The reading thread's end, unasked, puts the strict state in force,
    /// which status says; asked, it leaves the state as it is.
    #[test]
    fn the_reading_threads_end_unasked_leaves_the_strict_state() {
        let state = Arc::new(Mutex::new(paused()));
        let asked = Arc::new(AtomicBool::new(true));
        drop(OnEnd { state: Arc::clone(&state), stop: Arc::clone(&asked) });
        assert_eq!(*state.lock().unwrap(), paused());
        asked.store(false, Ordering::Relaxed);
        drop(OnEnd { state: Arc::clone(&state), stop: asked });
        assert_eq!(*state.lock().unwrap(), strict(THREAD_ENDED));
        let v = view(&state.lock().unwrap(), Some(Path::new("/g.json")), unix(0), &root());
        assert_eq!((v.source, v.note.as_str(), v.pause_until_unix), (GuardsSource::Unread, THREAD_ENDED, None));
    }

    /// A time no clock holds is none, whichever reader let it through.
    #[test]
    fn an_end_no_clock_holds_is_no_time() {
        assert_eq!(super::unix(1 << 63), None);
        assert_eq!(super::unix(u64::MAX), None);
        assert_eq!(super::unix(253_402_300_799).map(model::rfc3339_utc).as_deref(), Some("9999-12-31T23:59:59.000000Z"));
    }

    /// An end past what a clock holds refuses the file. Turned into a time
    /// unchecked, it ended the thread that reads the file, not guardd.
    #[test]
    fn an_end_past_what_a_clock_holds_is_refused_not_a_crash() {
        for t in ["9223372036854775808", "18446744073709551615"] {
            for text in [
                format!(r#"{{"version": 1, "pause_until_unix": {t}}}"#),
                format!(r#"{{"version": 1, "exceptions": [{{"device": 1, "inode": 2, "expires_unix": {t}, "platform": "a"}}]}}"#),
                format!(r#"{{"version": 1, "hosts": [{{"host": "a.example", "expires_unix": {t}, "kind": "claude_code"}}]}}"#),
            ] {
                assert!(parse_in(&text, None).is_err(), "{text}");
            }
        }
    }

    #[test]
    fn the_view_leaves_out_what_has_ended() {
        let g = parse(
            r#"{"version": 1, "pause_until_unix": 100, "exceptions": [
                {"device": 1, "inode": 2, "expires_unix": 100, "platform": "com.apple.cat"},
                {"device": 1, "inode": 3, "expires_unix": 300, "platform": "com.apple.cat", "path": "/Users/e2/.npmrc"}
            ]}"#,
        )
        .unwrap();
        let v = view(&g, Some(Path::new("/g.json")), unix(200), &root());
        assert_eq!(v.pause_until_unix, None);
        assert_eq!(v.exceptions.len(), 1);
        assert_eq!(v.exceptions[0].path.as_deref(), Some("/Users/e2/.npmrc"));
        assert_eq!(v.exceptions[0].grantee, "the Apple program com.apple.cat");
    }

    fn root() -> Caller {
        Caller { uid: 0, session: None, kind: None }
    }

    /// An exception already granted for an SSH key, ssh's or any program's,
    /// is never applied: it leaves the guards in force, is named once in a
    /// run with its reason, and is shown as no longer in force, whether
    /// guardd knows its file as a key by its inode or by the path it was
    /// granted for. The file as read is kept, not rewritten, and an
    /// exception for another credential stays in force.
    #[test]
    fn an_exception_for_an_ssh_key_is_left_unapplied_and_shown_so() {
        let mut g = parse(
            r#"{"version": 1, "exceptions": [
                {"device": 1, "inode": 2, "expires_unix": 2000000000, "platform": "com.apple.ssh", "path": "/Users/e2/.ssh/id_ed25519"},
                {"device": 1, "inode": 3, "expires_unix": 2000000000, "cdhash": "0123456789abcdef0123456789abcdef01234567"},
                {"device": 1, "inode": 4, "expires_unix": 2000000000, "platform": "com.apple.cat", "path": "/Users/e2/.aws/credentials"}
            ]}"#,
        )
        .unwrap();
        let read = g.file.clone();
        let known = |dev: u64, ino: u64| ((dev, ino) == (1, 3)).then_some(policy::SSH);
        hold_back(&mut g, Platform::MacOs, &known);
        assert_eq!(g.exceptions.iter().map(|e| e.file().inode).collect::<Vec<_>>(), [4]);
        assert_eq!(g.file, read, "the file as read is kept");
        assert!(g.note.starts_with("guards in force: 1 exceptions"), "{}", g.note);
        assert!(g.note.contains("2 exception(s) not applied"), "{}", g.note);
        let v = view(&g, None, unix(0), &root());
        let shown: Vec<(u64, Option<&str>)> = v.exceptions.iter().map(|e| (e.inode, e.not_in_force.as_deref())).collect();
        let kept = Some(policy::grant::SSH_KEYS_KEPT);
        assert_eq!(shown, [(2, kept), (3, kept), (4, None)]);
        // Named once in a run, however often the file is read again.
        let mut named = std::collections::HashSet::new();
        let lines = unapplied_lines(&g, &mut named);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("the exception for /Users/e2/.ssh/id_ed25519 (the Apple program com.apple.ssh) is not applied: SSH keys"), "{}", lines[0]);
        assert!(lines[1].starts_with("the exception for inode 3 on device 1"), "{}", lines[1]);
        assert!(unapplied_lines(&g, &mut named).is_empty());
    }

    /// An exception granted by an older build names no account, so in a
    /// root-owned file only root sees it; a user is told how many there are,
    /// and nothing else about them.
    #[test]
    fn a_user_is_told_how_many_exceptions_only_root_sees() {
        let mut g = parse(
            r#"{"version": 1, "exceptions": [
                {"device": 1, "inode": 2, "expires_unix": 2000000000, "platform": "com.apple.cat"},
                {"device": 1, "inode": 3, "expires_unix": 100, "platform": "com.apple.cat"},
                {"device": 1, "inode": 4, "expires_unix": 2000000000, "platform": "com.apple.cat", "uid": 502}
            ]}"#,
        )
        .unwrap();
        g.owner = Some(0);
        let user = view(&g, None, unix(200), &Caller { uid: 501, session: None, kind: None });
        assert!(user.exceptions.is_empty());
        assert_eq!(user.unattributed, Some(1));
        assert_eq!(view(&g, None, unix(200), &root()).unattributed, None);
        let session = Caller { uid: 501, session: Some("700.3".into()), kind: Some(model::AgentKind::ClaudeCode) };
        assert_eq!(view(&g, None, unix(200), &session).unattributed, None);
        g.owner = Some(501);
        let owner = view(&g, None, unix(200), &Caller { uid: 501, session: None, kind: None });
        assert_eq!(owner.exceptions.len(), 1);
        assert_eq!(owner.unattributed, None);
    }

    /// Root sees every exception; a user, those it granted, and those that
    /// name no user only in a file it owns; an agent session, only its own
    /// session's, whatever its user. The pause is shown to all, and the note
    /// never counts what the caller is not shown.
    #[test]
    fn each_caller_sees_only_the_exceptions_it_concerns() {
        let mut g = parse(
            r#"{"version": 1, "pause_until_unix": 2000000000, "exceptions": [
                {"device": 1, "inode": 2, "expires_unix": 2000000000, "platform": "com.apple.cat", "uid": 501},
                {"device": 1, "inode": 3, "expires_unix": 2000000000, "session": "700.3", "uid": 501},
                {"device": 1, "inode": 4, "expires_unix": 2000000000, "platform": "com.apple.cat", "uid": 502},
                {"device": 1, "inode": 5, "expires_unix": 2000000000, "platform": "com.apple.cat"}
            ]}"#,
        )
        .unwrap();
        g.owner = Some(0);
        let seen_in = |g: &GuardState, caller: &Caller| {
            let v = view(g, None, unix(100), caller);
            assert_eq!(v.pause_until_unix, Some(2_000_000_000), "{caller:?}");
            (v.exceptions.iter().map(|e| e.inode).collect::<Vec<_>>(), v.note)
        };
        let seen = |caller: &Caller| seen_in(&g, caller);
        let user = |uid| Caller { uid, session: None, kind: None };
        let (all, note) = seen(&root());
        assert_eq!(all, [2, 3, 4, 5]);
        assert!(note.contains("4 exceptions"), "{note}");
        let (mine, note) = seen(&user(501));
        assert_eq!(mine, [2, 3]);
        assert!(note.contains("2 exceptions") && !note.contains('4'), "{note}");
        assert_eq!(seen(&user(502)).0, [4]);
        assert_eq!(seen(&user(503)).0, Vec::<u64>::new());
        let session = Caller { uid: 501, session: Some("700.3".into()), kind: Some(model::AgentKind::ClaudeCode) };
        assert_eq!(seen(&session).0, [3]);
        let other = Caller { session: Some("800.1".into()), ..session.clone() };
        assert_eq!(seen(&other).0, Vec::<u64>::new());
        // Root inside a session is still the session.
        assert_eq!(seen(&Caller { uid: 0, ..session }).0, [3]);
        // An exception naming no user is shown to the file's owner too.
        let owned = GuardState { owner: Some(501), ..g.clone() };
        assert_eq!(seen_in(&owned, &user(501)).0, [2, 3, 5]);
    }

    #[test]
    fn a_guards_file_the_developer_can_write_is_refused_when_loaded() {
        use std::fs;
        use std::os::unix::fs::MetadataExt;
        // Written by this test, so owned by whoever runs it, never root here;
        // a guards file in a temporary folder is refused on ownership alone.
        let dir = std::env::temp_dir().join(format!("guards-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guards.json");
        fs::write(&path, r#"{"version": 1}"#).unwrap();
        let written_by_root = fs::metadata(&path).unwrap().uid() == 0;
        let result = load(&path);
        let state = loaded(&path, None);
        let _ = fs::remove_dir_all(&dir);
        if !written_by_root {
            assert!(result.is_err(), "a file this user owns must not be trusted: {result:?}");
            assert_eq!(state.source, GuardsSource::Refused);
            assert!(state.exceptions.is_empty());
        }
        assert_eq!(loaded(&dir.join("gone.json"), None).source, GuardsSource::Missing);
    }

    #[test]
    fn a_link_to_nowhere_is_refused_not_missing() {
        let dir = std::env::temp_dir().join(format!("guards-link-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("guards.json");
        std::os::unix::fs::symlink(dir.join("nowhere.json"), &link).unwrap();
        let state = loaded(&link, None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(state.source, GuardsSource::Refused);
    }

    /// `guard allow` records the boot a session exception is granted in,
    /// so it must be able to name it, the same each time.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn this_boot_is_named_and_stays_the_same() {
        let boot = current_boot().expect("this boot's name");
        assert!(!boot.is_empty());
        assert_eq!(current_boot(), Some(boot));
    }

    /// On Linux a session's name is unique only within one run of the
    /// daemon, so an exception for one ends with that run.
    #[test]
    fn an_exception_for_a_linux_session_ends_when_the_daemon_restarts() {
        let life = linux_life("b", "linux-1", 77, 1_790_000_000);
        let text = format!(r#"{{"version": 1, "exceptions": [{{"device": 1, "inode": 2, "expires_unix": 2000000000, "session": "900.1", "boot": "{life}", "path": "/home/dev/.aws/credentials"}}]}}"#);
        assert_eq!(parse_in(&text, Some(&life)).unwrap().exceptions.len(), 1);
        for other in [linux_life("c", "linux-1", 77, 1_790_000_000), linux_life("b", "linux-2", 77, 1_790_000_000), linux_life("b", "linux-1", 78, 1_790_000_000), linux_life("b", "linux-1", 77, 1_790_000_001)] {
            let g = parse_in(&text, Some(&other)).unwrap();
            assert!(g.exceptions.is_empty() && g.note.contains("granted before guardd last started left out"), "{}", g.note);
        }
        assert!(parse_in(&text, None).unwrap().exceptions.is_empty());
    }

    /// An exception is found by its file's number and a name it was granted
    /// for together, never by either alone; one that keeps no path, or a
    /// session's that names no boot, is never found this way.
    #[test]
    fn an_exception_is_found_by_its_number_and_its_name_together() {
        let entry = |inode: u64, rest: &str| format!(r#"{{"device": 1, "inode": {inode}, "expires_unix": 2000000000, "session": "900.1"{rest}}}"#);
        let text = format!(
            r#"{{"version": 1, "exceptions": [{}, {}, {}]}}"#,
            entry(2, r#", "boot": "b", "path": "/home/dev/.aws/credentials""#),
            entry(3, r#", "boot": "b""#),
            entry(4, r#", "path": "/home/dev/.kube/config""#)
        );
        let g = parse_in(&text, Some("b")).unwrap();
        assert_eq!(g.exceptions.len(), 3);
        let at = |inode, names: &[&str]| g.exceptions_at(FileKey { device: 1, inode }, names).len();
        assert_eq!(at(2, &["/home/dev/other", "/home/dev/.aws/credentials"]), 1);
        assert_eq!(at(2, &["/home/dev/.kube/config"]), 0, "another file given the number");
        assert_eq!(at(2, &[]), 0);
        assert_eq!(at(9, &["/home/dev/.aws/credentials"]), 0, "another file at the name");
        assert_eq!(at(3, &["/home/dev/.aws/credentials"]), 0, "no path kept");
        assert_eq!(at(4, &["/home/dev/.kube/config"]), 0, "no boot kept");
    }
}
