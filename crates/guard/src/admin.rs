//! Changing the guards: run as root, after the developer authenticates.
//!
//! `guard allow`, `revoke`, `pause` and `resume` say what they will do, then
//! run the installed `guard` again through `sudo -k`, which asks for the
//! password every time. The first stage may be any `guard` on the PATH; the
//! root stage is always the installed copy, checked as `guardd` checks its
//! own files, and decides everything again for itself. As root it refuses to
//! change anything from inside an agent session, then rewrites the guards
//! file under a lock and waits until `guardd` has it in force.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use control::guardfile::{self, GuardsFile};
use control::protocol::{CallError, GuardsView, Op, Reply, Request, Status};
use control::{paths, trust};

/// How long to wait for `guardd` to put a change in force. It re-reads the
/// guards file every second.
pub const IN_FORCE: Duration = Duration::from_secs(6);
/// Every call to `guardd` gives up after this.
pub const CALL: Duration = Duration::from_secs(3);

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// `guardd`'s status, as the caller, or why there is none.
pub fn ask() -> Result<Status, CallError> {
    status_in(crate::channel::call(&Request::new(Op::Status), CALL)?)
}

fn status_in(reply: Reply) -> Result<Status, CallError> {
    match reply {
        Reply::Status(s) => Ok(s),
        other => Err(CallError::Unreadable(format!("guardd answered status with {other:?}"))),
    }
}

/// [`ask`], with why there is none in words.
pub fn status() -> Result<Status, String> {
    ask().map_err(|e| e.to_string())
}

/// The status of the daemon in `slot` alone, from its own control service:
/// what a handover judges a shadow by, never another daemon's answer for it.
pub fn status_at(slot: model::Slot) -> Result<Status, String> {
    match crate::channel::call_slot(slot, &Request::new(Op::Status), CALL).map_err(|e| e.to_string())? {
        Reply::Status(s) => Ok(s),
        Reply::Error { error } => Err(error),
        other => Err(format!("guardd in slot {slot} answered status with {other:?}")),
    }
}

/// The installed program at `path`, checked as `guardd` checks its own files.
pub fn installed(path: &str) -> Result<&Path, String> {
    let path = Path::new(path);
    let (real, folders) = trust::real_folders(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let m = fs::symlink_metadata(&real).map_err(|e| format!("{}: {e}", real.display()))?;
    if !m.is_file() {
        return Err(format!("{} is not a regular file", real.display()));
    }
    trust::trusted(trust::Owner { uid: m.uid(), mode: m.mode() }, &folders)
        .map_err(|e| format!("{} cannot be trusted to run as root: {e}", real.display()))?;
    Ok(path)
}

/// Run the installed `guard` again as root with `args`, asking for the
/// developer's password, or on macOS possibly Touch ID. Returns only if
/// it could not start.
pub fn as_root(args: &[String]) -> String {
    let guard = match installed(paths::GUARD) {
        Ok(g) => g,
        Err(e) => return e,
    };
    if let Err(e) = crate::phrase::lead() {
        return e;
    }
    eprintln!("Guard asks for your password, and on macOS may use Touch ID instead, every time it changes what is enforced.");
    let err = Command::new("/usr/bin/sudo").arg("-k").arg("--").arg(guard).args(args).exec();
    format!("cannot run sudo: {err}")
}

/// As root: refuse to change anything from inside an agent session. A
/// session that could reach root could still change the file by hand; this
/// stops an agent talking the developer's `sudo` into it through `guard`.
pub fn refuse_in_session(st: &Status) -> Result<(), String> {
    refused_in(st.caller.session.as_deref(), st.caller.kind)
}

/// [`refuse_in_session`] for a caller in `session`, of `kind`, if in one.
fn refused_in(session: Option<&str>, kind: Option<model::AgentKind>) -> Result<(), String> {
    match (session, kind) {
        // A remote login may be someone with a stolen key: changes are made
        // at the computer itself.
        (Some(s), Some(model::AgentKind::Remote)) => Err(format!(
            "Guard does not change its guards from inside a session an SSH login started (session {s}). Run this at the computer itself."
        )),
        (Some(s), Some(kind @ (model::AgentKind::Content | model::AgentKind::Exposed))) => Err(format!(
            "Guard does not change its guards from inside a session {} started (session {s}). Run this from your own terminal.",
            kind.describe()
        )),
        (Some(s), Some(kind)) => Err(format!(
            "Guard does not change its guards from inside an agent session ({} session {s}). Run this from your own terminal.",
            kind.describe()
        )),
        (Some(s), None) if s == control::protocol::UNPLACED => {
            Err("guardd cannot yet tell whether this command runs inside an agent session, so it changes nothing; run it again in a moment.".into())
        }
        (Some(s), None) if s == control::protocol::UNPROVEN => Err(
            "guardd cannot show that this command runs outside every agent session, since it was started below a process left running before guardd restarted, so it changes nothing; run it from a new terminal."
                .into(),
        ),
        (Some(s), None) => Err(format!("Guard does not change its guards from inside agent session {s}.")),
        _ => Ok(()),
    }
}

/// An exclusive hold on the guards file, released when dropped.
pub struct GuardsLock {
    _file: fs::File,
}

/// Hold the lock file `name` in `dir`, waiting for any other holder.
pub(crate) fn lock_in(dir: &Path, name: &str) -> Result<GuardsLock, String> {
    let path = dir.join(name);
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| format!("cannot open the lock {}: {e}", path.display()))?;
    // SAFETY: flock is called on a descriptor `f` owns and keeps open.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!("cannot lock {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    Ok(GuardsLock { _file: f })
}

/// Hold the guards file for one read, change and write, so two changes at
/// once cannot lose one another's work. The lock file sits in the guards
/// file's own root-owned folder.
pub fn lock_guards() -> Result<GuardsLock, String> {
    lock_in(Path::new(paths::GUARDS).parent().ok_or("the guards file has no folder")?, ".guards.lock")
}

/// Hold the broker store for one read, change and write, exactly as
/// [`lock_guards`] holds the guards file, so two `guard broker add`/
/// `remove` calls at once cannot lose one another's work (two interleaved `add`
/// calls would otherwise leave a store with only the second entry, both having
/// printed "Done"). A lock of its own, not `lock_guards`'s: the two files are
/// unrelated, so a `guard broker add` and a `guard allow` happening at once
/// have nothing to wait on each other for.
///
/// The folder to lock is given rather than always read from
/// `paths::BROKER_STORE` itself: a host test cannot write a lock file
/// into that real, root-owned folder, so without this a concurrency
/// test could only ever prove some OTHER, hand-rolled lock call works,
/// not the one `guard broker add`/`remove` actually take (a test that called
/// [`lock_in`] directly, with its own lock file name, would stay green with
/// `add_cmd`'s lock deleted, or with `remove_cmd`'s moved to after its own
/// read). Kept `pub(crate)` rather than public: only `guard`'s own broker
/// module needs it, over the real store's folder in production
/// (`guard::broker::add_locked`/ `remove_locked`) and a scratch one in a host
/// test.
pub(crate) fn lock_broker_store_at(dir: &Path) -> Result<GuardsLock, String> {
    lock_in(dir, ".broker-store.lock")
}

/// Read the guards file as it is, or none if there is none yet. A file
/// that is there but cannot be trusted is an error, never overwritten
/// silently.
pub fn read_guards() -> Result<GuardsFile, String> {
    read_guards_at(Path::new(paths::GUARDS))
}

fn read_guards_at(path: &Path) -> Result<GuardsFile, String> {
    // Not `exists()`, which says no of a dangling link and of a file it
    // could not look at, and the next write would replace either.
    if fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(GuardsFile::default());
    }
    let text = trust::read_trusted(path, guardfile::MAX_BYTES)
        .map_err(|e| format!("the guards file {} cannot be trusted: {e}. {}", path.display(), way_out(path)))?;
    guards_in(path, &text)
}

fn guards_in(path: &Path, text: &str) -> Result<GuardsFile, String> {
    guardfile::parse(text).map_err(|e| format!("the guards file {} is not valid: {e}. {}", path.display(), way_out(path)))
}

/// What to do about a guards file that is refused, as one a later version of
/// Guard wrote is after going back to an earlier one. The name it is moved to
/// is one not taken, so that no copy moved aside before is lost.
fn way_out(path: &Path) -> String {
    let p = path.display();
    let taken = |to: &String| !fs::symlink_metadata(to).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    let aside = std::iter::once(format!("{p}.refused")).chain((2..).map(|n| format!("{p}.refused-{n}"))).take(100).find(|to| !taken(to));
    // A folder this account cannot look in, or one filled with them.
    let aside = aside.unwrap_or_else(|| format!("{p}.refused-{}", crate::time::now_unix()));
    format!(
        "Until it is replaced, nothing in it applies and none of your exceptions can change. To begin again with none, move it aside in your own terminal, then run your command again: sudo mv '{p}' '{aside}'"
    )
}

/// Write the guards file in one step.
pub fn write_guards(f: &GuardsFile) -> Result<(), String> {
    write_at(Path::new(paths::GUARDS), f)
}

/// Mode 600: which tool or session each developer let through is theirs and
/// root's to know, so other accounts learn of their own through `guard
/// status` alone.
const GUARDS_MODE: u32 = 0o600;

fn write_at(path: &Path, f: &GuardsFile) -> Result<(), String> {
    let dir = path.parent().ok_or("the guards file has no folder")?;
    let tmp = dir.join(format!(".guards.json.{}", std::process::id()));
    trust::replace(path, &tmp, f.to_json().as_bytes(), GUARDS_MODE).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// The developer granting an exception, by the audit user ID: who logged in,
/// which `sudo` and macOS's administrator prompt both leave as it was. None
/// when no user is named, as for a process started before any login.
/// getauid(2) is macOS's C library's alone; Linux gives the same as the
/// process's `loginuid`, which `sudo` leaves as it was too.
pub fn granting_uid() -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            /// getauid(2), from the C library.
            fn getauid(auid: *mut u32) -> libc::c_int;
        }
        /// `AU_DEFAUDITID`: no audit user is set.
        const UNSET: u32 = u32::MAX;
        let mut auid: u32 = UNSET;
        // SAFETY: `auid` is a writable au_id_t (a u32), as getauid requires.
        let rc = unsafe { getauid(&mut auid) };
        (rc == 0 && auid != UNSET).then_some(auid)
    }
    #[cfg(target_os = "linux")]
    {
        let id = fs::read_to_string("/proc/self/loginuid").ok()?.trim().parse().ok()?;
        (id != u32::MAX).then_some(id)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    None
}

/// Wait until `guardd` reports guards for which `done` holds.
pub fn wait_in_force(done: impl Fn(&GuardsView) -> bool) -> Result<GuardsView, String> {
    let start = Instant::now();
    loop {
        let st = status()?;
        if done(&st.guards) {
            return Ok(st.guards);
        }
        if start.elapsed() > IN_FORCE {
            return Err(format!(
                "the guards file was written, but guardd has not put it in force after {} s: {}",
                IN_FORCE.as_secs(),
                st.guards.note
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_lock_is_held_by_one_change_at_a_time() {
        let dir = std::env::temp_dir().join(format!("guard-admin-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let try_lock = || {
            let f = fs::OpenOptions::new().read(true).open(dir.join(".guards.lock")).unwrap();
            // SAFETY: flock on a descriptor `f` owns.
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
        };
        let held = lock_in(&dir, ".guards.lock").unwrap();
        assert!(!try_lock(), "a second change waits");
        drop(held);
        // A child another test is starting shares the lock until its exec
        // closes the copy, so it is waited for rather than expected at once.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !try_lock() {
            assert!(Instant::now() < deadline, "free once the first is done");
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// The guards file is written readable by its owner alone, over a file
    /// that was readable by all, and holds what was written.
    #[test]
    fn the_guards_file_is_written_for_its_owner_alone() {
        let dir = std::env::temp_dir().join(format!("guard-admin-write-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guards.json");
        fs::write(&path, "{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let f = GuardsFile { pause_until_unix: Some(2_000_000_000), ..GuardsFile::default() };
        write_at(&path, &f).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(guardfile::parse(&fs::read_to_string(&path).unwrap()).unwrap(), f);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Only a file that is not there is none: a dangling link, or one behind
    /// a folder that cannot be searched, is an error, never written over.
    #[test]
    fn a_guards_file_that_cannot_be_seen_is_not_taken_for_none() {
        let dir = std::env::temp_dir().join(format!("guard-admin-unseen-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("shut")).unwrap();
        assert_eq!(read_guards_at(&dir.join("guards.json")), Ok(GuardsFile::default()));
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("link")).unwrap();
        assert!(read_guards_at(&dir.join("link")).is_err_and(|e| e.contains("cannot be trusted")), "a dangling link");
        fs::set_permissions(dir.join("shut"), fs::Permissions::from_mode(0o000)).unwrap();
        let shut = read_guards_at(&dir.join("shut/guards.json"));
        fs::set_permissions(dir.join("shut"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(shut.is_err(), "a folder that cannot be searched");
        // Each copy moved aside keeps its name.
        let refused = dir.join("link");
        let told = |to: &str| way_out(&refused).ends_with(&format!(" '{}{to}'", refused.display()));
        assert!(told(".refused"));
        fs::write(dir.join("link.refused"), "").unwrap();
        assert!(told(".refused-2"));
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("link.refused-2")).unwrap();
        assert!(told(".refused-3"), "a dangling link is a name taken too");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file a later version wrote says what is wrong and how to go on, with
    /// its path as one word of the command whatever spaces it has.
    #[test]
    fn a_refused_guards_file_says_the_way_out() {
        let path = Path::new("/Library/Application Support/Guard/guards.json");
        let said = guards_in(path, r#"{"version": 1, "from_a_later_version": 1}"#).unwrap_err();
        assert!(said.contains("is not valid: ") && said.contains("from_a_later_version"), "{said}");
        assert!(said.ends_with("sudo mv '/Library/Application Support/Guard/guards.json' '/Library/Application Support/Guard/guards.json.refused'"), "{said}");
        assert!(read_guards_at(Path::new("/dev/null")).is_err_and(|e| e.contains("cannot be trusted") && e.contains("sudo mv ")));
    }

    /// Nothing is changed from inside a session: an agent's says so as it
    /// always has, and a remote login's says to change it at the computer.
    #[test]
    fn no_change_is_made_from_inside_a_session_a_remote_login_included() {
        assert_eq!(refused_in(None, None), Ok(()));
        assert_eq!(
            refused_in(Some("200.2"), Some(model::AgentKind::ClaudeCode)),
            Err("Guard does not change its guards from inside an agent session (Claude Code session 200.2). Run this from your own terminal.".into())
        );
        let remote = refused_in(Some("2370.5237"), Some(model::AgentKind::Remote)).unwrap_err();
        assert!(remote.contains("SSH login") && remote.contains("2370.5237") && remote.contains("at the computer itself"), "{remote}");
        let content = refused_in(Some("704.2"), Some(model::AgentKind::Content)).unwrap_err();
        assert!(content.contains("a content handler started") && content.contains("704.2"), "{content}");
        let exposed = refused_in(Some("901.2"), Some(model::AgentKind::Exposed)).unwrap_err();
        assert!(exposed.contains("a listener beyond loopback started") && exposed.contains("901.2"), "{exposed}");
        // One guardd cannot yet place changes nothing either, and is told why.
        let unplaced = refused_in(Some(control::protocol::UNPLACED), None).unwrap_err();
        assert!(unplaced.contains("cannot yet tell") && unplaced.contains("again"), "{unplaced}");
        // One it cannot show is outside, nor will while it runs, is told so,
        // and never to wait.
        let unproven = refused_in(Some(control::protocol::UNPROVEN), None).unwrap_err();
        assert!(unproven.contains("left running before guardd restarted") && unproven.contains("new terminal"), "{unproven}");
        assert!(!unproven.contains("moment"), "{unproven}");
    }

    /// This test's own audit user, if one is set, is a real user ID.
    #[test]
    fn the_granting_user_is_the_audit_user() {
        if let Some(uid) = granting_uid() {
            assert_ne!(uid, u32::MAX);
        }
    }
}
