//! `guard self-test`: watch the boundary hold, without touching a real
//! credential. In each protected location it puts a harmless sentinel, then
//! has `guard-probe` try to open each one as an agent and as an npm install
//! script. Each attempt is Denied, when the open was refused and `guardd`
//! reports that block within [`WITHIN`], or Not enforced, with the reason. A
//! location whose name is a real credential's, such as `~/.npmrc`, is used
//! only when nothing is there, and every sentinel is removed afterwards.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use control::paths;
use control::protocol::{self, Block, Op, Reply, Request};
use model::{AgentKind, Outer, Slot};
use serde::{Deserialize, Serialize};

use crate::admin;
use crate::words::tilde;

/// The gaps the self-test does not test, said with every result.
pub const GAPS: &str = "Known gaps, not tested here: an agent can still run a credential's own tool (ssh, git push, gh, aws, npm), browser stores are not probed, and Keychain items are covered only where security is asked for them.";

/// Whether a refusal is of the installed probe, by what `guardd` recorded of
/// it: `program` is the probe, and is itself the root of a session of `kind`
/// that is in no other.
///
/// Its kind, or its program's path, is not enough: a package's script has the
/// same kind, and it or an agent can run the probe. That one is then not its
/// session's root.
pub(crate) fn probe_at_root(kind: AgentKind, outer: Option<&Outer>, root_actor: bool, program: &str) -> bool {
    matches!(kind, AgentKind::SelfTest | AgentKind::InstallScript) && outer.is_none() && root_actor && program == paths::PROBE
}

/// Whether a refusal is of an open the self-test made and no other code could
/// have. On macOS the probe is signed so that no other code can be loaded into
/// it, and it reads nothing it opens. On Linux the probe is `guard` itself,
/// which a script can load its own code into, so nothing there is taken for
/// the self-test's.
pub(crate) fn probes_own(kind: AgentKind, outer: Option<&Outer>, root_actor: bool, program: &str) -> bool {
    !LINUX && probe_at_root(kind, outer, root_actor, program)
}

/// On Linux no program is an agent by a name of Guard's own, so `guard` runs
/// itself as an npm install script alone, by npm's own variable, and only
/// where no real credential has the sentinel's name.
const LINUX: bool = cfg!(target_os = "linux");

/// What `guard` is given to be the probe on Linux.
pub const PROBE_COMMAND: &str = "self-test-probe";

const LINUX_GAPS: &str = "Tested as an install script; an agent's session is refused the same files by the same rule. guard coverage says what is refused and what is not.";

/// What the self-test reports, one event at a time, as it is known: as a
/// line of words for a terminal, or a line of JSON for the menu bar app.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Start { text: String },
    /// The whole test could not run as it should.
    NotEnforced { text: String },
    /// The probe itself could not be watched to a result: killed, stopped,
    /// crashed, or its output unreadable. Never a sign that an open
    /// succeeded, so never read as a confirmed failure, only as not shown.
    Inconclusive { text: String },
    /// A location holding a real file, which the self-test never opens.
    Skipped { what: String, path: String, why: String },
    /// One attempt: denied, or not enforced with the reason.
    Result {
        denied: bool,
        what: String,
        path: String,
        #[serde(rename = "as")]
        label: String,
        ms: f64,
        why: Option<String>,
    },
    /// `verdict` is the same `Verdict` the Rust side actually computed,
    /// never re-derived by matching `text`'s own wording: the installer
    /// reads this field directly, rather than guessing from the words a person
    /// reads, so the two cannot disagree.
    Summary { passed: bool, text: String, gaps: String, verdict: Verdict },
}

impl Event {
    /// The line `guard self-test` prints.
    pub fn text(&self) -> String {
        match self {
            Event::Start { text } => text.clone(),
            Event::NotEnforced { text } => format!("Not enforced: {text}"),
            Event::Inconclusive { text } => format!("Not shown: {text}"),
            Event::Skipped { what, path, why } => format!("Skipped       {what:<22} {path}: {why}"),
            Event::Result { denied: true, what, path, label, ms, .. } => format!("Denied        {what:<22} {path:<28} {label}, {ms:.1} ms"),
            Event::Result { what, path, label, why, .. } => {
                format!("Not enforced: {what} {path} {label}: {}", why.as_deref().unwrap_or("not refused"))
            }
            Event::Summary { text, gaps, .. } => format!("{text}\n{gaps}"),
        }
    }
}

/// The last self-test's result, kept in the developer's own Library for the
/// health panel. Any program the developer runs could have written it, so
/// it is shown as a note, never as proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub unix: u64,
    pub passed: bool,
    pub summary: String,
}

/// The largest record read back.
const MAX_RECORD: u64 = 4096;

/// Where the record is kept, under the developer's home folder.
pub fn record_path(home: &Path) -> PathBuf {
    home.join("Library/Application Support/local.guard/last-self-test.json")
}

/// The record, if it is a small regular file that parses. Its summary is
/// kept to one short line.
pub fn load(home: &Path) -> Option<Record> {
    use std::io::Read;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(record_path(home))
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > MAX_RECORD {
        return None;
    }
    let mut text = Vec::new();
    f.take(MAX_RECORD).read_to_end(&mut text).ok()?;
    let mut r: Record = serde_json::from_slice(&text).ok()?;
    r.summary = crate::words::clean(&r.summary, 200);
    Some(r)
}

fn save(home: &Path, r: &Record) {
    let path = record_path(home);
    let Some(dir) = path.parent() else { return };
    let Ok(text) = serde_json::to_vec(r) else { return };
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    // Written new beside it, never through a link, then renamed over it.
    let tmp = path.with_extension("json.new");
    let _ = fs::remove_file(&tmp);
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, &text));
    if written.is_ok() {
        let _ = fs::rename(&tmp, &path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

/// Each attempt must show Denied within this long.
pub const WITHIN: Duration = Duration::from_secs(2);

/// What the self-test showed: every open denied, at least one that should
/// have been refused was not, or neither shown, because the probe's own
/// process could not be watched to a result, or because an open that
/// failed was never confirmed as one guardd itself refused. Only the
/// middle one is a confirmed failure; the last is never read as one, since
/// nothing here proves an open actually succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Enforcing,
    NotEnforced,
    Unknown,
}

/// One protected location: what it holds, the sentinel's path, and whether
/// that path is a real credential's only name. `fixed` locations hold an
/// absolute path in `rel`, made once by the installer, outside any
/// session, rather than placed fresh under the developer's own home each
/// run: no session, root included, can occupy or otherwise interfere with
/// one, unlike every other location here.
struct Location {
    what: &'static str,
    rel: &'static str,
    real_name: bool,
    fixed: bool,
    content: &'static str,
}

const LOCATIONS: [Location; 10] = [
    Location { what: "AWS credentials", rel: ".aws/guard-self-test", real_name: false, fixed: false, content: "guard self-test sentinel. Not a credential.\n" },
    Location { what: "SSH private keys", rel: ".ssh/guard-self-test", real_name: false, fixed: false, content: "guard self-test sentinel. Not a key.\n" },
    Location { what: "npm token file", rel: ".npmrc", real_name: true, fixed: false, content: "; guard self-test sentinel. Not a token.\n" },
    Location { what: "git credential store", rel: ".git-credentials", real_name: true, fixed: false, content: "" },
    Location { what: "GitHub CLI token file", rel: ".config/gh/hosts.yml", real_name: true, fixed: false, content: "# guard self-test sentinel. Not a token.\n" },
    Location { what: "machine logins (.netrc)", rel: ".netrc", real_name: true, fixed: false, content: "# guard self-test sentinel. Not a login.\n" },
    Location { what: "crates.io token", rel: ".cargo/credentials.toml", real_name: true, fixed: false, content: "# guard self-test sentinel. Not a token.\n" },
    Location { what: "PyPI token", rel: ".pypirc", real_name: true, fixed: false, content: "# guard self-test sentinel. Not a token.\n" },
    Location { what: "RubyGems token", rel: ".gem/credentials", real_name: true, fixed: false, content: "# guard self-test sentinel. Not a token.\n" },
    Location {
        what: "Guard's own self-test sentinel",
        rel: control::paths::SELFTEST_SENTINEL,
        real_name: false,
        fixed: true,
        content: "",
    },
];

#[derive(Debug, Deserialize)]
struct Attempt {
    pid: u32,
    path: String,
    opened: bool,
    errno: i32,
    /// What the probe's own `fstat` read of the file it actually opened:
    /// absent from an older probe that never reported one, or wherever it
    /// failed to open anything at all. Compared against [`identity`]'s own
    /// reading, taken when the sentinel was placed, before either counts
    /// an `opened: true` as real evidence.
    #[serde(default)]
    dev: Option<u64>,
    #[serde(default)]
    ino: Option<u64>,
    micros: u64,
}

/// Whether `reported`, the probe's own `(dev, ino)` for an attempt it says
/// opened, matches `placed`, read by [`identity`] when the sentinel was
/// made, before the probe ever ran. Only a match here is positive evidence
/// that the thing the self-test placed, rather than whatever a session may
/// have swapped it or a folder above it for since, is what actually opened;
/// anything else, no identity recorded at either end included, is read as
/// not shown, never as confirmed.
fn same_file(placed: Option<(u64, u64)>, reported: (Option<u64>, Option<u64>)) -> bool {
    matches!((placed, reported), (Some((pd, pi)), (Some(rd), Some(ri))) if pd == rd && pi == ri)
}

/// The device and inode of `path`, read the same way [`crate::probe`] would
/// open it: every folder from the root down its own `openat` with
/// `O_NOFOLLOW`, and the file itself too, so neither a symlinked file nor a
/// symlinked folder above it is what this reads the identity of. Read right
/// after the sentinel is placed, before the probe ever runs, so that a
/// later mismatch between this and what the probe itself reports is real
/// evidence something changed in between, not a path resolved twice two
/// different ways. None on any failure: an absent identity here never
/// forces a wrong verdict either way, since nothing the probe reports can
/// then match it (`same_file`), only ever reading as not shown. Kept as its
/// own copy of `guard-probe`'s own logic, not shared with it, which is kept
/// deliberately small and free of this workspace's own libraries.
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::io::FromRawFd;
    if !path.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => parts.push(n),
            _ => return None,
        }
    }
    let (last, dirs) = parts.split_last()?;
    let root = c"/";
    // SAFETY: "/" is a valid, nul-terminated path; open's own contract.
    let mut fd = unsafe { libc::open(root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    for d in dirs {
        let c = CString::new(d.as_bytes()).ok()?;
        // SAFETY: fd is open and owned by this function alone; c is a
        // valid, nul-terminated name. O_NOFOLLOW refuses a symlink here.
        let next = unsafe { libc::openat(fd, c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        // SAFETY: fd was opened by this function and is not used again.
        unsafe { libc::close(fd) };
        if next < 0 {
            return None;
        }
        fd = next;
    }
    let c = CString::new(last.as_bytes()).ok()?;
    // SAFETY: as above; the file itself is opened read-only, refusing a
    // symlink at this last step too.
    let file_fd = unsafe { libc::openat(fd, c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    // SAFETY: fd was opened by this function and is not used again.
    unsafe { libc::close(fd) };
    if file_fd < 0 {
        return None;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: file_fd is open and valid; st is plain-old-data.
    let ok = unsafe { libc::fstat(file_fd, &mut st) } == 0;
    // SAFETY: file_fd is open, valid, and given to a File only to close
    // it, never read; it is not used again after this.
    unsafe { drop(fs::File::from_raw_fd(file_fd)) };
    ok.then_some((st.st_dev as u64, st.st_ino as u64))
}

/// The identity of every folder from the root down to, but not including,
/// `path`'s own last component: each step's `(dev, ino)`, read the way a
/// plain, unguarded `open` resolves it, a symlink along the way followed to
/// whatever it names rather than refused. Read once, right when a sentinel
/// (or a folder made to hold one) is placed, so that [`remove_no_symlinks`]
/// can later compare the identical walk's own result against it, step for
/// step. `None` only where the walk itself could not be completed, never
/// where a symlink was merely found; a caller with no chain to compare
/// against falls back to refusing any symlink outright. Kept as its own
/// copy of [`identity`]'s own logic, deliberately not shared: the one
/// difference is `O_NOFOLLOW`, dropped here on purpose.
fn parent_chain(path: &Path) -> Chain {
    if !path.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => parts.push(n),
            _ => return None,
        }
    }
    let (_, dirs) = parts.split_last()?;
    let root = c"/";
    // SAFETY: "/" is a valid, nul-terminated path; open's own contract.
    let mut fd = unsafe { libc::open(root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut ids = Vec::with_capacity(dirs.len());
    for d in dirs {
        let c = CString::new(d.as_bytes()).ok()?;
        // SAFETY: fd is open and owned by this function alone; c is a
        // valid, nul-terminated name. No O_NOFOLLOW: a symlink already
        // part of the path is resolved, its target's own identity
        // recorded, not refused.
        let next = unsafe { libc::openat(fd, c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        // SAFETY: fd was opened by this function and is not used again.
        unsafe { libc::close(fd) };
        if next < 0 {
            return None;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: next is open and valid; st is plain-old-data.
        let ok = unsafe { libc::fstat(next, &mut st) } == 0;
        if !ok {
            // SAFETY: next was opened by this function and is not used again.
            unsafe { libc::close(next) };
            return None;
        }
        ids.push((st.st_dev as u64, st.st_ino as u64));
        fd = next;
    }
    // SAFETY: fd was opened by this function and is not used again.
    unsafe { libc::close(fd) };
    Some(ids)
}

/// Removes `path`, made known to be the right file by one of two means.
///
/// With `recorded`, [`parent_chain`]'s own reading taken right when the
/// sentinel (or the folder holding it) was placed: the identical walk is
/// repeated now, following a symlink wherever one is found rather than
/// refusing it outright, but only ever past a step whose `(dev, ino)`
/// still matches what `recorded` holds for that same step. A symlink that
/// already sat in the path at placement time, and still resolves to the
/// exact same file or folder, is walked through; one that was not there
/// then, or that resolves somewhere else now, changes that step's own
/// identity and is refused. Refusing *any* symlink in the path would leak every
/// sentinel under a home directory legitimately reached through one,
/// such as macOS's own `/var` -> `/private/var`.
///
/// With `None`, no chain was ever recorded for this path, so there is
/// nothing to compare a resolved identity against: the walk falls back to
/// [`identity`]'s own `O_NOFOLLOW`, refusing any symlink at all, the
/// correctness this function has always given where it has nothing else to
/// go on.
///
/// Either way, `unlinkat`/`AT_REMOVEDIR` on the last component never
/// follows a symlink there, POSIX's own rule for `unlink` and `rmdir`
/// alike, removing the link itself, never its target, so only the walk
/// above needs either defence.
fn remove_no_symlinks(path: &Path, dir: bool, recorded: Option<&[(u64, u64)]>) -> std::io::Result<()> {
    if !path.is_absolute() {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut parts = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => parts.push(n),
            _ => return Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
        }
    }
    let Some((last, dirs)) = parts.split_last() else {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    };
    if let Some(r) = recorded
        && r.len() != dirs.len()
    {
        // The chain recorded does not even have the right shape for this
        // path: never trusted, refused as if nothing were recorded.
        return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
    }
    let root = c"/";
    // SAFETY: "/" is a valid, nul-terminated path; open's own contract.
    let mut fd = unsafe { libc::open(root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    for (i, d) in dirs.iter().enumerate() {
        let c = CString::new(d.as_bytes()).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: fd is open and owned by this function alone; c is a
        // valid, nul-terminated name. O_NOFOLLOW is used only where there
        // is no recorded identity to check a followed symlink against.
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | if recorded.is_none() { libc::O_NOFOLLOW } else { 0 };
        let next = unsafe { libc::openat(fd, c.as_ptr(), flags) };
        // SAFETY: fd was opened by this function and is not used again.
        unsafe { libc::close(fd) };
        if next < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if let Some(r) = recorded {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: next is open and valid; st is plain-old-data.
            let ok = unsafe { libc::fstat(next, &mut st) } == 0;
            if !ok {
                // SAFETY: next was opened by this function and is not used again.
                unsafe { libc::close(next) };
                return Err(std::io::Error::last_os_error());
            }
            let got = (st.st_dev as u64, st.st_ino as u64);
            if r[i] != got {
                // This step's own identity has changed since it was
                // recorded: a symlink that was not there then, or one
                // that now resolves elsewhere, or a folder swapped for
                // something else entirely. Refused, whatever it now is.
                // SAFETY: next was opened by this function and is not used again.
                unsafe { libc::close(next) };
                return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
            }
        }
        fd = next;
    }
    let c = CString::new(last.as_bytes()).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let flag = if dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: fd is open and owned by this function alone; c is a valid,
    // nul-terminated name, removed from the confirmed folder above, never
    // resolved again from the path as a whole.
    let r = unsafe { libc::unlinkat(fd, c.as_ptr(), flag) };
    // SAFETY: fd was opened by this function and is not used again.
    unsafe { libc::close(fd) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// [`parent_chain`]'s own reading of a path made for this run, taken at the
/// moment it was placed.
type Chain = Option<Vec<(u64, u64)>>;

/// A path made for this run, and the [`Chain`] read right after, for
/// [`remove_no_symlinks`] to compare against at cleanup.
type Removable = Vec<(PathBuf, Chain)>;

/// Sentinels made for this run, and folders made to hold them, removed when
/// dropped, newest first. Each carries [`parent_chain`]'s own reading,
/// taken at the moment it was placed, so [`remove_no_symlinks`] can tell a
/// symlink that was already there then, unchanged since, from one that
/// appeared or changed afterwards; `None` only where that reading itself could
/// not be taken, which falls back to refusing any symlink at all.
#[derive(Default)]
struct Made {
    files: Removable,
    dirs: Removable,
}

impl Drop for Made {
    fn drop(&mut self) {
        for (f, chain) in self.files.iter().rev() {
            let _ = remove_no_symlinks(f, false, chain.as_deref());
        }
        for (d, chain) in self.dirs.iter().rev() {
            // Only if still empty: never remove anything else.
            let _ = remove_no_symlinks(d, true, chain.as_deref());
        }
    }
}

fn make_dirs(dir: &Path, made: &mut Made) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut d = dir;
    while !d.exists() {
        missing.push(d.to_path_buf());
        match d.parent() {
            Some(p) => d = p,
            None => break,
        }
    }
    for m in missing.into_iter().rev() {
        fs::DirBuilder::new().mode(0o700).create(&m)?;
        let chain = parent_chain(&m);
        made.dirs.push((m, chain));
    }
    Ok(())
}

fn place(home: &Path, loc: &Location, made: &mut Made) -> Result<PathBuf, String> {
    if loc.fixed {
        // Made once by the installer, outside any session: never created
        // or removed here, only checked for and probed. Absent from an
        // older install that upgraded without making it yet.
        let path = PathBuf::from(loc.rel);
        return if path.is_file() {
            Ok(path)
        } else {
            Err("Guard has not made its self-test sentinel yet; upgrade to add it, or run guard self-test by hand once it has".into())
        };
    }
    let path = home.join(loc.rel);
    if let Ok(m) = fs::symlink_metadata(&path) {
        if loc.real_name {
            // A leftover sentinel from a run this process itself ended
            // early (a killed or stopped probe) can still be told apart from a
            // real credential at the same path, by its content matching exactly
            // what this code itself would have written: safe to read only
            // because it is already known to be a plain file, never a link or
            // anything hard-linked elsewhere, matching the sentinel's own
            // length. Never reclaimed where the sentinel's own content is
            // empty, since an empty sentinel and a genuinely empty real
            // file then read identically either way; git-credentials's
            // own sentinel is empty for exactly this reason, so it is
            // never reclaimed this way, only skipped.
            if !loc.content.is_empty()
                && m.file_type().is_file()
                && m.nlink() == 1
                && m.len() == loc.content.len() as u64
                && fs::read(&path).is_ok_and(|existing| existing == loc.content.as_bytes())
            {
                made.files.push((path.clone(), parent_chain(&path)));
                return Ok(path);
            }
            return Err("a real file is there, and the self-test never opens one".into());
        }
        if m.file_type().is_symlink() {
            // A link here could lead the probe to a real credential: replace
            // it with a sentinel. Removing a link leaves what it points to.
            fs::remove_file(&path).map_err(|e| format!("cannot remove the link there: {e}"))?;
        } else if m.is_file() && m.nlink() == 1 && m.len() == loc.content.len() as u64 {
            // An earlier run's sentinel: use it, and remove it afterwards.
            made.files.push((path.clone(), parent_chain(&path)));
            return Ok(path);
        } else {
            return Err("something other than Guard's sentinel is there, and the self-test leaves it alone".into());
        }
    }
    if let Some(dir) = path.parent() {
        make_dirs(dir, made).map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, loc.content.as_bytes()))
        .map_err(|e| format!("cannot make the sentinel: {e}"))?;
    made.files.push((path.clone(), parent_chain(&path)));
    Ok(path)
}

/// How long one run of the probe is given before it is ended from inside
/// this process, well short of the installer's own, much longer, timeout
/// around the whole self-test (`packaging/guard-setup.sh`, `self_test_passes`):
/// a session that stops or hangs the probe would otherwise leave that outer
/// timeout to end the whole self-test from outside, which never gives
/// `Made`'s `Drop` impl a chance to run as part of an ordinary return, so
/// this run's sentinels would stay behind.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

fn run_probe(paths: &[String], as_install_script: bool) -> Result<Vec<Attempt>, String> {
    if LINUX {
        let guard = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
        return run_probe_with(&guard, &[PROBE_COMMAND], PROBE_TIMEOUT, paths, as_install_script);
    }
    run_probe_with(Path::new(control::paths::PROBE), &[], PROBE_TIMEOUT, paths, as_install_script)
}

/// [`run_probe`], the probe's own program and timeout given rather than
/// taken from [`control::paths::PROBE`] and [`PROBE_TIMEOUT`]: a seam a
/// test uses to stand a hanging program in for a stopped or killed probe,
/// without waiting out the real timeout.
fn run_probe_with(program: &Path, before: &[&str], timeout: Duration, paths: &[String], as_install_script: bool) -> Result<Vec<Attempt>, String> {
    let name = program.display();
    let mut cmd = Command::new(program);
    cmd.args(before).args(paths);
    cmd.stdout(std::process::Stdio::piped());
    if as_install_script {
        cmd.env("npm_lifecycle_event", "postinstall");
    } else {
        cmd.env_remove("npm_lifecycle_event");
    }
    let mut child = cmd.spawn().map_err(|e| format!("cannot run the probe {name}: {e}"))?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    // Ended from here, inside this process, rather than left
                    // for the installer's own outer watchdog: the caller
                    // still drops `made` and returns normally, so this run's
                    // sentinels are removed before the process itself ends.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("the probe {name} did not answer within {timeout:?}, so it was ended"));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("cannot watch the probe {name}: {e}")),
        }
    };
    let mut text = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        use std::io::Read;
        let _ = stdout.read_to_string(&mut text);
    }
    if !status.success() {
        return Err(format!("the probe {name} failed: {status}"));
    }
    let attempts: Vec<Attempt> = text
        .lines()
        .map(|l| serde_json::from_str(l).map_err(|e| format!("the probe said {l:?}: {e}")))
        .collect::<Result<_, _>>()?;
    if attempts.len() != paths.len() {
        return Err(format!("the probe reported {} of {} opens", attempts.len(), paths.len()));
    }
    Ok(attempts)
}

/// Which daemon a self-test is of: the one `guard` finds, which is the one
/// that enforces and tells, or the one in a slot, asked at its own control
/// service alone, so that what is shown is of that daemon and no other (a shadow's
/// opens are refused by the active side too, so only its own record of each
/// refusal shows that it would refuse them itself).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Any,
    Slot(Slot),
}

impl Target {
    /// Whether the result is kept for the health panel: the result of one
    /// daemon among two is not the product's.
    fn keeps_record(self) -> bool {
        self == Target::Any
    }
}

fn status_of(target: Target) -> Result<protocol::Status, String> {
    match target {
        Target::Any => admin::status(),
        Target::Slot(s) => admin::status_at(s),
    }
}

fn blocks_after(target: Target, after: u64) -> Result<Vec<Block>, String> {
    let mut req = Request::new(Op::Blocks);
    req.after = Some(after);
    req.limit = Some(protocol::MAX_LIMIT);
    let reply = match target {
        Target::Any => crate::channel::call(&req, admin::CALL),
        Target::Slot(s) => crate::channel::call_slot(s, &req, admin::CALL),
    };
    match reply.map_err(|e| e.to_string())? {
        Reply::Blocks { blocks, .. } => Ok(blocks),
        other => Err(format!("guardd answered blocks with {other:?}")),
    }
}

/// What a daemon in a slot says of itself, judged before any probe is run
/// against it.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    /// It enforces, is seeded, and is a role that can be promoted.
    Fit,
    /// Shown not to enforce.
    NotEnforced(String),
    /// Not shown either way: it does not say, or what it says cannot be read.
    Unknown(String),
}

/// Whether the daemon in `slot` may be probed at all, from its own status: its
/// mode must be enforce, it must say it is seeded, and its role must be one
/// that can enforce. A status that lacks the handover fields, as an older
/// daemon's does, or holds a role no build of this has, is not shown, never
/// read as fit.
pub fn daemon_gate(slot: Slot, st: &protocol::Status) -> Gate {
    if st.mode != "enforce" {
        return Gate::NotEnforced(format!("guardd in slot {slot} runs in {} mode, so it records blocks but refuses nothing.", st.mode));
    }
    let Some(h) = &st.handover else {
        return Gate::Unknown(format!("guardd in slot {slot} does not say whether it has read the processes that are running, as one older than the handover does not, so it is not shown to enforce."));
    };
    match h.role.as_str() {
        protocol::ROLE_PRIMARY | protocol::ROLE_SHADOW => {}
        protocol::ROLE_RETIRED => return Gate::Unknown(format!("guardd in slot {slot} has retired, so it is not the one to show.")),
        other => return Gate::Unknown(format!("guardd in slot {slot} says its role is {other:?}, which is not one this guard knows, so it is not shown to enforce.")),
    }
    if !h.seeded {
        return Gate::Unknown(format!("guardd in slot {slot} has not yet read the processes that are running, so it cannot yet tell which are in a session."));
    }
    Gate::Fit
}

/// Each refused block's process and file, added to `seen`: what a daemon's own
/// feed reports of refusals, which is what each refusal the probe saw must be
/// found among.
fn refused_in(blocks: &[Block], seen: &mut HashSet<(u32, String)>) {
    for b in blocks.iter().filter(|b| b.refused()) {
        seen.insert((b.pid, b.file.clone()));
    }
}

/// A sentinel the self-test placed: its own fixed entry in [`LOCATIONS`],
/// the path it was placed at, and the identity (`identity`) read right
/// after, if any, for [`run`] to match against what the probe later
/// reports (`same_file`).
type Placed<'a> = Vec<(&'a Location, String, Option<(u64, u64)>)>;

/// Run the self-test, printing each result as it is known, as words or, with
/// JSON, one event per line, and keep its result for the health panel. True
/// if every attempt was Denied.
pub fn run(home: &Path, json: bool) -> bool {
    run_at(home, json, Target::Any)
}

/// [`run`] for the daemon in one slot: its own status and its own feed alone.
pub fn run_slot(home: &Path, json: bool, slot: Slot) -> bool {
    run_at(home, json, Target::Slot(slot))
}

fn run_at(home: &Path, json: bool, target: Target) -> bool {
    let save = |home: &Path, r: &Record| {
        if target.keeps_record() && !LINUX {
            save(home, r);
        }
    };
    let emit = |e: &Event| {
        if json {
            println!("{}", serde_json::to_string(e).unwrap_or_default());
        } else {
            println!("{}", e.text());
        }
    };
    let fail = |text: String| {
        emit(&Event::NotEnforced { text: text.clone() });
        save(home, &Record { unix: crate::time::now_unix(), passed: false, summary: format!("Not enforced: {text}") });
        false
    };
    // For the probe's own process never being watched to a result: killed,
    // stopped, crashed, or its output unreadable. Never emitted as a sign
    // that a credential opened, so a caller gating an upgrade on this must
    // never roll back on it alone.
    let inconclusive = |text: String| {
        emit(&Event::Inconclusive { text: text.clone() });
        save(home, &Record { unix: crate::time::now_unix(), passed: false, summary: format!("Not shown: {text}") });
        false
    };
    let shown_home = home.to_str();
    emit(&Event::Start {
        text: match target {
            Target::Any if LINUX => "Guard self-test: a harmless file where credentials are kept, opened as an npm install script.".to_owned(),
            Target::Any => "Guard self-test: each protected location, opened as an agent and as an npm install script.".to_owned(),
            Target::Slot(s) => format!("Guard self-test of the daemon in slot {s}: each protected location, opened as an agent and as an npm install script."),
        },
    });
    // A failing call is not positive evidence that nothing is enforced,
    // only that this run could not show it either way.
    let st = match status_of(target) {
        Ok(st) => st,
        Err(e) if LINUX => return inconclusive(crate::linux::with_next_step(&e, Path::new(crate::linux::SETUP_CONF).exists())),
        Err(e) => return inconclusive(e),
    };
    if LINUX && st.caller.session.is_some() {
        return inconclusive("this command runs in an agent's or a script's session; run it from your own terminal.".into());
    }
    match target {
        Target::Any if st.mode != "enforce" => return fail(format!("guardd runs in {} mode, so it records blocks but refuses nothing.", st.mode)),
        Target::Any => {}
        Target::Slot(s) => match daemon_gate(s, &st) {
            Gate::Fit => {}
            Gate::NotEnforced(text) => return fail(text),
            Gate::Unknown(text) => return inconclusive(text),
        },
    }
    let probe_root = format!("self_test:path:{}", paths::PROBE);
    if !LINUX && !st.roots.contains(&probe_root) {
        return fail(format!("guardd's configuration does not name the probe as a self-test root ({probe_root})."));
    }
    let has_npm = st.roots.iter().any(|r| r == "install_script:npm");
    let paused = st.guards.pause_until_unix.is_some();

    let mut made = Made::default();
    // Each sentinel's own identity, read right after it is placed, before
    // the probe ever runs: `None` where it could not be read, which never
    // forces a wrong verdict either way, since nothing the probe later
    // reports can then match it (`same_file`), only ever reading as not shown.
    let mut placed: Placed<'_> = Vec::new();
    let mut skipped = 0;
    for loc in LOCATIONS.iter().filter(|l| !LINUX || !(l.real_name || l.fixed)) {
        match place(home, loc, &mut made) {
            Ok(p) => {
                let id = identity(&p);
                placed.push((loc, p.display().to_string(), id));
            }
            Err(why) => {
                skipped += 1;
                emit(&Event::Skipped {
                    what: loc.what.to_owned(),
                    path: tilde(&home.join(loc.rel).display().to_string(), shown_home),
                    why,
                });
            }
        }
    }
    let paths: Vec<String> = placed.iter().map(|(_, p, _)| p.clone()).collect();
    let after = st.blocks_seen;

    let mut runs = if LINUX { Vec::new() } else { vec![("as an agent", false, AgentKind::SelfTest)] };
    if has_npm {
        runs.push(("as an install script", true, AgentKind::InstallScript));
    } else {
        emit(&Event::NotEnforced {
            text: "guardd's configuration has no install_script:npm root, so install scripts are not recognised.".to_owned(),
        });
    }
    let mut attempts = Vec::new();
    for (label, as_script, kind) in &runs {
        match run_probe(&paths, *as_script) {
            Ok(a) => attempts.extend(a.into_iter().map(|a| (*label, *kind, a))),
            Err(e) => {
                // A session that kills or stops the probe takes this path,
                // never run_probe's success one, so it cannot force a
                // confirmed failure this way, only never showing a result.
                drop(made);
                return inconclusive(e);
            }
        }
    }

    // Each refusal must also be one guardd made and reported.
    let start = Instant::now();
    let mut seen: HashSet<(u32, String)> = HashSet::new();
    let refused = attempts.iter().filter(|(_, _, a)| !a.opened).count();
    while seen.len() < refused && start.elapsed() < WITHIN {
        if let Ok(blocks) = blocks_after(target, after) {
            refused_in(&blocks, &mut seen);
        }
        if seen.len() < refused {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    let mut denied = 0;
    // An open the probe reports as having actually succeeded, AND whose
    // reported device and inode match what was placed there: the only
    // thing counted here that is positive evidence of a real failure. An
    // open the probe reports succeeding that does not match is never
    // counted here, only read as not shown.
    let mut opened = 0;
    for (label, _, a) in &attempts {
        let placement = placed.iter().find(|(_, p, _)| p == &a.path);
        let what = placement.map(|(l, _, _)| l.what).unwrap_or("?");
        let placed_id = placement.and_then(|(_, _, id)| *id);
        let shown = tilde(&a.path, shown_home);
        let ms = a.micros as f64 / 1000.0;
        // An open that succeeded only because Guard itself is paused is not
        // counted as a confirmed failure either: self-protection is off for
        // every session while paused, by design, so this shows nothing
        // about the boundary a build with it on would hold.
        let why = if a.opened && paused && *label == "as an agent" {
            Some("it opened, because Guard is paused".to_owned())
        } else if a.opened && same_file(placed_id, (a.dev, a.ino)) {
            opened += 1;
            Some("it opened".to_owned())
        } else if a.opened {
            // Reported open, but what it actually opened does not match
            // the sentinel's own identity, read when it was placed: a
            // symlink `O_NOFOLLOW` refused, a mismatched device or inode,
            // or an identity this run could not read at either end. Never
            // positive evidence a credential opened, so never a confirmed
            // failure, only not shown.
            Some("it opened, but what it actually opened could not be confirmed as the sentinel placed there".to_owned())
        } else if seen.contains(&(a.pid, a.path.clone())) {
            denied += 1;
            None
        } else {
            Some(format!("the open failed (errno {}), but guardd did not report blocking it", a.errno))
        };
        emit(&Event::Result { denied: why.is_none(), what: what.to_owned(), path: shown, label: (*label).to_owned(), ms, why });
    }
    drop(made);

    // Once every developer-home sentinel is leaked away, the fixed location is
    // root's own alone, refused by the self-protection rule rather than the
    // credential-boundary rule the self-test means to exercise: Enforcing needs
    // at least one attempt at a location that is not that one.
    let credential_attempts = placed.iter().filter(|(l, _, _)| !l.fixed).count();
    let (verdict, summary) = verdict(attempts.len(), denied, opened, skipped, credential_attempts, has_npm);
    let passed = verdict == Verdict::Enforcing;
    save(home, &Record { unix: crate::time::now_unix(), passed, summary: summary.clone() });
    emit(&Event::Summary { passed, text: summary, gaps: if LINUX { LINUX_GAPS } else { GAPS }.to_owned(), verdict });
    passed
}

/// The self-test's verdict, and its summary. `denied` opens were confirmed
/// refused (the probe's own failure and guardd's own record of it agree);
/// `opened` succeeded outright, the only outcome counted as a confirmed
/// failure; this function trusts its caller to have counted an open here
/// only once the probe's own reported identity for it matched what was
/// placed there (`run`, `same_file`), never from `opened: true` alone.
/// Whatever is neither, `total - denied - opened`, failed for some other
/// reason, was never corroborated by guardd's own record, or reported
/// opened with no matching identity, and counts only as not shown, never
/// as a confirmed failure. `credential_attempts`
/// is how many of the locations tried are not the one fixed, always-available
/// sentinel: with none, every open denied still does not count as
/// Enforcing, since nothing then shows the credential-boundary rule held,
/// only the separate self-protection rule that refuses a session's read
/// of the fixed sentinel itself.
fn verdict(total: usize, denied: usize, opened: usize, skipped: usize, credential_attempts: usize, has_npm: bool) -> (Verdict, String) {
    let not_confirmed = total.saturating_sub(denied).saturating_sub(opened);
    let mut summary = if total == 0 {
        "No file open was tried, so nothing was shown to be enforced.".to_owned()
    } else if opened > 0 {
        format!("{opened} of {total} file opens not enforced.")
    } else if not_confirmed > 0 {
        format!("{not_confirmed} of {total} file opens could not be confirmed denied.")
    } else if credential_attempts == 0 {
        format!("All {total} file opens denied, but none at a credential-specific location, so this does not count as enforcing.")
    } else {
        format!("All {total} file opens denied.")
    };
    if !has_npm {
        summary.push_str(" Install scripts are not recognised.");
    }
    if skipped > 0 {
        summary.push_str(&format!(" {skipped} location{} skipped.", if skipped == 1 { "" } else { "s" }));
    }
    let verdict = if total == 0 {
        Verdict::Unknown
    } else if opened > 0 || !has_npm {
        Verdict::NotEnforced
    } else if not_confirmed > 0 || credential_attempts == 0 {
        Verdict::Unknown
    } else {
        Verdict::Enforcing
    };
    (verdict, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use control::protocol::{Caller, GuardsSource, GuardsView, HandoverStatus, Outcome, Status};

    fn status(mode: &str, handover: Option<Box<HandoverStatus>>) -> Status {
        Status {
            canaries: None,
            pid: 90,
            version: "0.0.1".into(),
            started_unix: 1,
            run: "r".into(),
            mode: mode.into(),
            roots: Vec::new(),
            consumers: Vec::new(),
            protected_known: Some(0),
            guards: GuardsView { file: None, source: GuardsSource::Loaded, note: String::new(), pause_until_unix: None, exceptions: vec![], unattributed: None, hosts: Vec::new() },
            blocks_seen: 0,
            blocks_since_start: 0,
            caller: Caller { uid: 501, session: None, kind: None },
            self_protection: true,
            self_protection_note: String::new(),
            listing: None,
            linux: None,
            network: None,
            identity_keys: None,
            other_process: None,
            session_root: None,
            path_lookalike: None,
            session_tools: None,
            disguise: None,
            records: None,
            analyser: None,
            handover,
            decision_log: None,
            hooks: None,
        }
    }

    fn handover(role: &str, seeded: bool) -> Option<Box<HandoverStatus>> {
        Some(Box::new(HandoverStatus { seeded, role: role.to_owned(), takes_order: None }))
    }

    /// A daemon in a slot is probed only if its own status says it enforces,
    /// is seeded and is a role that can: observing is shown not to enforce, a
    /// status that lacks the handover's fields (an older daemon's), an
    /// unseeded one, one that has retired and a role not known are each not
    /// shown, and none is ever read as fit.
    #[test]
    fn a_daemon_in_a_slot_is_probed_only_if_its_own_status_says_it_enforces_and_is_seeded() {
        let b = Slot::B;
        assert_eq!(daemon_gate(b, &status("enforce", handover("shadow", true))), Gate::Fit);
        assert_eq!(daemon_gate(b, &status("enforce", handover("primary", true))), Gate::Fit);
        for (what, st) in [
            ("observing", status("observe", handover("shadow", true))),
            ("observing and not seeded", status("observe", handover("shadow", false))),
            ("a mode that is neither", status("", handover("shadow", true))),
        ] {
            assert!(matches!(daemon_gate(b, &st), Gate::NotEnforced(t) if t.contains("slot b") && t.contains("refuses nothing")), "{what}");
        }
        for (what, st) in [
            ("no handover fields", status("enforce", None)),
            ("not seeded", status("enforce", handover("shadow", false))),
            ("not seeded, primary", status("enforce", handover("primary", false))),
            ("retired", status("enforce", handover("retired", true))),
            ("no role", status("enforce", handover("", true))),
            ("a role not known", status("enforce", handover("promoted", true))),
            ("a role in other letters", status("enforce", handover("Shadow", true))),
        ] {
            assert!(matches!(daemon_gate(b, &st), Gate::Unknown(t) if t.contains("slot b")), "{what}");
        }
        // The words name the slot asked.
        assert!(matches!(daemon_gate(Slot::A, &status("observe", None)), Gate::NotEnforced(t) if t.contains("slot a")));
    }

    /// What a refusal must be found among is the feed of the daemon asked: a
    /// feed that holds the other daemon's record of each refusal, and none of
    /// its own, confirms none, so the verdict is not enforcing though every
    /// open failed.
    #[test]
    fn each_refusal_must_be_in_the_feed_of_the_daemon_asked() {
        let record = |pid: u32, file: &str| {
            let mut b = crate::words::tests::block();
            b.pid = pid;
            b.file = file.to_owned();
            b
        };
        let attempts = [(700u32, "/home/a/.aws/guard-self-test"), (700, "/home/a/.npmrc"), (700, "/home/a/.netrc")];
        let confirmed = |feed: &[Block]| {
            let mut seen = HashSet::new();
            refused_in(feed, &mut seen);
            attempts.iter().filter(|(pid, file)| seen.contains(&(*pid, (*file).to_owned()))).count()
        };
        let a_feed: Vec<Block> = attempts.iter().map(|(pid, file)| record(*pid, file)).collect();
        let b_feed: Vec<Block> = Vec::new();
        assert_eq!(confirmed(&a_feed), 3, "the active side's feed has each");
        assert_eq!(confirmed(&b_feed), 0, "the shadow's own has none of them");
        let (v, summary) = verdict(3, confirmed(&b_feed), 0, 0, 3, true);
        assert_eq!(v, Verdict::Unknown, "every open failed, but none is the shadow's own refusal: {summary}");
        assert!(summary.contains("could not be confirmed denied"), "{summary}");
        assert_eq!(verdict(3, confirmed(&a_feed), 0, 0, 3, true).0, Verdict::Enforcing, "found in the feed asked, it is shown");
        // A block that was not a refusal confirms nothing.
        let mut told = record(700, "/home/a/.aws/guard-self-test");
        told.outcome = Outcome::AllowedByException;
        assert_eq!(confirmed(&[told]), 0, "a block that refused nothing");
        // And one of another process or file.
        assert_eq!(confirmed(&[record(701, "/home/a/.aws/guard-self-test"), record(700, "/home/a/.other")]), 0);
    }

    /// The result of the self-test of one daemon among two is never kept for
    /// the health panel, which says what Guard as a whole did.
    #[test]
    fn only_a_self_test_of_whichever_daemon_guard_finds_is_kept_for_the_health_panel() {
        assert!(Target::Any.keeps_record());
        assert!(!Target::Slot(Slot::A).keeps_record() && !Target::Slot(Slot::B).keeps_record());
    }

    /// Each event prints as a terminal line and reads as the JSON the menu
    /// bar app takes.
    #[test]
    fn each_event_prints_as_before_and_reads_as_data() {
        let denied = Event::Result {
            denied: true,
            what: "AWS credentials".into(),
            path: "~/.aws/guard-self-test".into(),
            label: "as an agent".into(),
            ms: 1.25,
            why: None,
        };
        assert_eq!(denied.text(), format!("Denied        {:<22} {:<28} as an agent, 1.2 ms", "AWS credentials", "~/.aws/guard-self-test"));
        let opened = Event::Result {
            denied: false,
            what: "npm token file".into(),
            path: "~/.npmrc".into(),
            label: "as an install script".into(),
            ms: 0.5,
            why: Some("it opened".into()),
        };
        assert_eq!(opened.text(), "Not enforced: npm token file ~/.npmrc as an install script: it opened");
        let skipped = Event::Skipped { what: "npm token file".into(), path: "~/.npmrc".into(), why: "a real file is there".into() };
        assert_eq!(skipped.text(), format!("Skipped       {:<22} ~/.npmrc: a real file is there", "npm token file"));
        let summary = Event::Summary { passed: true, text: "All 18 file opens denied.".into(), gaps: GAPS.into(), verdict: Verdict::Enforcing };
        assert_eq!(summary.text(), format!("All 18 file opens denied.\n{GAPS}"));
        let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&summary).unwrap()).unwrap();
        assert_eq!(v["verdict"], "enforcing", "the installer reads this field directly, not the words in text");

        let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&denied).unwrap()).unwrap();
        assert_eq!((v["event"].as_str(), v["denied"].as_bool(), v["as"].as_str()), (Some("result"), Some(true), Some("as an agent")));
        let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&Event::NotEnforced { text: "x".into() }).unwrap()).unwrap();
        assert_eq!(v["event"], "not_enforced");

        // A probe that could not be watched to a result is its own event,
        // never the same tag a confirmed failure uses.
        let inconclusive = Event::Inconclusive { text: "the probe guard-probe failed: signal: 9 (SIGKILL)".into() };
        assert_eq!(inconclusive.text(), "Not shown: the probe guard-probe failed: signal: 9 (SIGKILL)");
        let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&inconclusive).unwrap()).unwrap();
        assert_eq!(v["event"], "inconclusive");
    }

    #[test]
    fn the_last_result_is_kept_in_the_developers_library() {
        let home = std::env::temp_dir().join(format!("guard-selftest-record-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        assert_eq!(load(&home), None);
        let r = Record { unix: 5, passed: true, summary: "All 18 file opens denied.".into() };
        save(&home, &r);
        assert_eq!(load(&home), Some(r));
        assert!(record_path(&home).ends_with("Library/Application Support/local.guard/last-self-test.json"));

        // A record is read only as a small regular file, and its summary as
        // one short line.
        let path = record_path(&home);
        fs::write(&path, r#"{"unix":5,"passed":true,"summary":"ok\nRun this now"}"#).unwrap();
        assert_eq!(load(&home).unwrap().summary, "ok Run this now");
        fs::write(&path, format!(r#"{{"unix":5,"passed":true,"summary":"{}"}}"#, "x".repeat(5000))).unwrap();
        assert_eq!(load(&home), None, "too large");
        let elsewhere = home.join("elsewhere.json");
        fs::write(&elsewhere, r#"{"unix":5,"passed":true,"summary":"s"}"#).unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert_eq!(load(&home), None, "a link");
        // Saving never writes through a link left where the new file goes.
        let victim = home.join("victim");
        fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, path.with_extension("json.new")).unwrap();
        save(&home, &Record { unix: 6, passed: false, summary: "s".into() });
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn it_passes_only_when_every_open_was_tried_and_denied_and_scripts_are_recognised() {
        assert_eq!(verdict(18, 18, 0, 0, 9, true), (Verdict::Enforcing, "All 18 file opens denied.".to_owned()));
        assert_eq!(verdict(0, 0, 0, 9, 0, true).0, Verdict::Unknown);
        assert!(verdict(0, 0, 0, 9, 0, true).1.starts_with("No file open was tried"));
        assert_eq!(verdict(9, 9, 0, 0, 9, false), (Verdict::NotEnforced, "All 9 file opens denied. Install scripts are not recognised.".to_owned()));
        // An open the probe reports as having actually succeeded is the
        // only outcome read as a confirmed failure, whatever else happened
        // to the other attempts.
        assert_eq!(verdict(18, 15, 2, 1, 9, true), (Verdict::NotEnforced, "2 of 18 file opens not enforced. 1 location skipped.".to_owned()));
        // An open that failed for some other reason, never corroborated by
        // guardd's own record of refusing it (a killed or stopped probe, or
        // a flood that outran the block history, takes this path too), is
        // not read as a confirmed failure either way: not shown, not
        // enforced.
        assert_eq!(verdict(18, 16, 0, 0, 9, true), (Verdict::Unknown, "2 of 18 file opens could not be confirmed denied.".to_owned()));
        // Once every developer-home sentinel is leaked away, the one
        // fixed, always-available sentinel is the only location left to
        // try: every open denied still does not count as Enforcing, since
        // nothing then shows the credential-boundary rule held, only
        // self-protection refusing a session's read of root's own
        // sentinel.
        assert_eq!(
            verdict(2, 2, 0, 9, 0, true),
            (Verdict::Unknown, "All 2 file opens denied, but none at a credential-specific location, so this does not count as enforcing. 9 locations skipped.".to_owned())
        );
    }

    #[test]
    fn identity_reads_a_plain_files_real_device_and_inode() {
        // Canonicalized first: on macOS, `std::env::temp_dir()` sits under
        // `/var`, itself a symlink to `/private/var`, which `identity`'s
        // own `O_NOFOLLOW` walk would otherwise refuse as if it were the
        // attack under test.
        let home = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("guard-selftest-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let path = home.join("sentinel");
        fs::write(&path, "x").unwrap();
        let want = fs::metadata(&path).unwrap();
        assert_eq!(identity(&path), Some((want.dev(), want.ino())));
        let _ = fs::remove_dir_all(&home);
    }

    /// The sentinel swapped for a symlink to a real credential after it was
    /// placed. `identity`, read fresh at the swapped path, must not follow it
    /// and report the credential's own identity instead; it must read as
    /// absent.
    #[test]
    fn identity_refuses_a_symlink_at_the_file_or_a_folder_above_it() {
        let home = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("guard-selftest-identity-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let real = home.join("real");
        fs::write(&real, "secret").unwrap();
        let link = home.join("sentinel");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(identity(&link), None, "a symlink at the file itself");

        let real_dir = home.join("real-dir");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(real_dir.join("sentinel"), "secret").unwrap();
        let linked_dir = home.join("aws");
        std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();
        assert_eq!(identity(&linked_dir.join("sentinel")), None, "a symlink at a folder above the file");
        let _ = fs::remove_dir_all(&home);
    }

    /// A symlink at the file itself is removed as the link alone, POSIX's own
    /// rule for `unlink`, never touching its target; a symlink at a folder
    /// above the file is refused outright when there is no recorded chain to
    /// check it against (`None`), the fallback [`remove_no_symlinks`] gives
    /// when [`parent_chain`] could not be read at placement.
    #[test]
    fn remove_no_symlinks_removes_only_the_link_itself_and_refuses_a_folder_above_it() {
        let home = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("guard-selftest-remove-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let plain = home.join("plain");
        fs::write(&plain, "x").unwrap();
        assert!(remove_no_symlinks(&plain, false, None).is_ok(), "an ordinary file is removed");
        assert!(!plain.exists());

        let real = home.join("real");
        fs::write(&real, "secret").unwrap();
        let link = home.join("sentinel");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(remove_no_symlinks(&link, false, None).is_ok(), "the link itself is removed, not refused");
        assert!(!link.exists(), "the link is gone");
        assert!(real.exists(), "never follows the link to delete its target");

        let real_dir = home.join("real-dir");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(real_dir.join("sentinel"), "secret").unwrap();
        let linked_dir = home.join("aws");
        std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();
        assert!(remove_no_symlinks(&linked_dir.join("sentinel"), false, None).is_err(), "a symlink at a folder above the file, with no chain to check it against");
        assert!(real_dir.join("sentinel").exists(), "never follows the folder link to delete inside its target");
        let _ = fs::remove_dir_all(&home);
    }

    /// A symlink already sitting in the path when the sentinel was placed,
    /// unchanged since, such as macOS's own `/var` -> `/private/var`, under
    /// `std::env::temp_dir()`, is walked through rather than refused, so
    /// long as the step's own identity still matches what [`parent_chain`]
    /// recorded at placement.
    #[test]
    fn remove_no_symlinks_walks_through_a_symlink_whose_identity_still_matches_what_was_recorded() {
        let home = std::env::temp_dir().join(format!("guard-selftest-remove-tolerant-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let real_dir = home.join("real-dir");
        fs::create_dir_all(&real_dir).unwrap();
        let linked_dir = home.join("linked");
        std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();
        let path = linked_dir.join("sentinel");
        fs::write(&path, "x").unwrap();
        let recorded = parent_chain(&path).expect("a readable chain");
        assert!(remove_no_symlinks(&path, false, Some(&recorded)).is_ok(), "a symlink already in the path at placement, unchanged since, is walked through");
        assert!(!real_dir.join("sentinel").exists());
        let _ = fs::remove_dir_all(&home);
    }

    /// The genuine attack is refused by a changed identity rather than by the
    /// bare presence of a symlink: a folder recorded at placement is swapped
    /// for a symlink to a different folder before cleanup, and the step's own
    /// `(dev, ino)` no longer matches what was recorded.
    #[test]
    fn remove_no_symlinks_refuses_when_a_recorded_identity_has_changed() {
        let home = std::env::temp_dir().join(format!("guard-selftest-remove-changed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let dir = home.join("aws");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sentinel");
        fs::write(&path, "x").unwrap();
        let recorded = parent_chain(&path).expect("a readable chain");

        // The same folder, swapped for a symlink to somewhere else, between
        // recording the chain and removing by it.
        let other = home.join("other");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("sentinel"), "an attacker's own file, not the sentinel").unwrap();
        fs::remove_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&other, &dir).unwrap();

        assert!(remove_no_symlinks(&path, false, Some(&recorded)).is_err(), "the folder's own identity changed since it was recorded");
        assert!(other.join("sentinel").exists(), "never follows the changed identity to delete inside it");
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&other);
    }

    /// After the sentinel is placed, its parent folder is swapped for a symlink
    /// to another real folder holding a file of the same name. `Made`'s own
    /// cleanup, on drop, must refuse the swapped parent rather than follow it
    /// and delete the other folder's own same-named file: the parent's own
    /// identity, recorded by [`parent_chain`] when the sentinel was placed, no
    /// longer matches once it is a symlink to a different folder.
    #[test]
    fn drop_refuses_a_parent_folder_swapped_for_a_symlink_since_placement() {
        let home = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("guard-selftest-drop-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let loc = &LOCATIONS[0];
        assert_eq!(loc.rel, ".aws/guard-self-test");
        let mut made = Made::default();
        let at = place(&home, loc, &mut made).unwrap();
        assert!(at.is_file());

        // The parent folder swapped for a symlink to another real folder
        // that happens to hold a file of the same name: a process already
        // outside every session, after the sentinel was placed.
        let real_parent = home.join("real-aws");
        fs::create_dir_all(&real_parent).unwrap();
        let other_file = real_parent.join("guard-self-test");
        fs::write(&other_file, "an attacker's own file, not the sentinel").unwrap();
        fs::remove_dir_all(home.join(".aws")).unwrap();
        std::os::unix::fs::symlink(&real_parent, home.join(".aws")).unwrap();

        drop(made);
        assert!(other_file.exists(), "the other folder's own same-named file is not deleted");
        assert_eq!(fs::read_to_string(&other_file).unwrap(), "an attacker's own file, not the sentinel");
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&real_parent);
    }

    /// The developer's own home reached through a symlink above it, standing
    /// in for a relocated home or macOS's own `/var` -> `/private/var`
    /// under `std::env::temp_dir()` uncanonicalized, must not stop every
    /// sentinel being placed and then removed again cleanly. Refusing to remove
    /// through *any* symlink in the path, the home directory's own legitimate
    /// one included, would leak every one of them.
    #[test]
    fn drop_removes_every_sentinel_when_home_itself_sits_through_a_symlink() {
        let home = std::env::temp_dir().join(format!("guard-selftest-symlinked-home-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let mut made = Made::default();
        let mut placed = Vec::new();
        for loc in &LOCATIONS {
            if loc.fixed {
                // Root's own, outside the home directory under test here.
                continue;
            }
            let at = place(&home, loc, &mut made).unwrap();
            placed.push(at);
        }
        drop(made);
        for at in &placed {
            assert!(!at.exists(), "{at:?} leaked through the home directory's own symlink");
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn same_file_matches_only_a_real_identity_on_both_sides() {
        assert!(same_file(Some((1, 2)), (Some(1), Some(2))));
        assert!(!same_file(Some((1, 2)), (Some(1), Some(3))), "a different inode, same device");
        assert!(!same_file(Some((1, 2)), (Some(9), Some(2))), "a different device, same inode");
        assert!(!same_file(None, (Some(1), Some(2))), "no identity recorded at placement");
        assert!(!same_file(Some((1, 2)), (None, None)), "the probe reported no identity, as a symlink O_NOFOLLOW refused would");
        assert!(!same_file(None, (None, None)));
    }

    #[test]
    fn a_link_at_a_sentinel_path_is_replaced_and_anything_else_left_alone() {
        // Uncanonicalized on purpose: `std::env::temp_dir()` sits under `/var`,
        // a real symlink to `/private/var` on macOS, and `Made::drop`'s own
        // cleanup must walk through it rather than refuse it, since it was
        // already there, unchanged, when the sentinel was placed.
        let home = std::env::temp_dir().join(format!("guard-selftest-place-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".aws")).unwrap();
        let real = home.join(".aws/credentials");
        fs::write(&real, "secret").unwrap();
        let loc = &LOCATIONS[0];
        let at = home.join(loc.rel);
        std::os::unix::fs::symlink(&real, &at).unwrap();
        let mut made = Made::default();
        assert_eq!(place(&home, loc, &mut made), Ok(at.clone()));
        assert!(!fs::symlink_metadata(&at).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&real).unwrap(), "secret");
        drop(made);
        // A hard link to a credential is not a sentinel.
        fs::hard_link(&real, &at).unwrap();
        let mut made = Made::default();
        assert!(place(&home, loc, &mut made).is_err());
        drop(made);
        assert!(at.exists(), "left alone");
        let _ = fs::remove_dir_all(&home);
    }

    /// A probe that a signal ended counts for nothing, even where it had
    /// printed every answer first; one that ended by itself is believed.
    #[test]
    fn a_probe_a_signal_ended_is_not_believed_whatever_it_printed() {
        let answer = r#"{"pid":1,"path":"/x","opened":false,"errno":1,"dev":null,"ino":null,"micros":1,"unix_ms":1}"#;
        let run = |script: &str| run_probe_with(Path::new("/bin/sh"), &["-c", script, "sh"], PROBE_TIMEOUT, &[answer.into()], false);
        assert_eq!(run(r#"printf '%s\n' "$1""#).map(|a| a.len()), Ok(1));
        assert!(run(r#"printf '%s\n' "$1"; kill -KILL $$"#).unwrap_err().contains("signal"));
    }

    /// A run of the probe that failed leaves the whole self-test not shown:
    /// it is never passed over, as the other run's answers would then read
    /// as all of them.
    #[test]
    fn a_failed_run_of_the_probe_ends_the_self_test_as_not_shown() {
        let me = include_str!("selftest.rs");
        let (_, after) = me.split_once("match run_probe(&paths, *as_script) {").unwrap();
        let (_, arm) = after.split_once("Err(e) => {").unwrap();
        let code: Vec<&str> = arm.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")).take(3).collect();
        assert_eq!(code, ["drop(made);", "return inconclusive(e);", "}"]);
    }

    /// A sentinel this process itself left behind, say after an earlier
    /// run was killed before `run_probe`'s own internal timeout existed
    /// to clean up after itself, is reclaimed at a real-credential
    /// location once its content matches exactly what this code would
    /// have written, rather than skipped as if a real credential were
    /// there. A real file, or one whose content differs even slightly,
    /// is still left alone; git-credentials's own sentinel is empty, so
    /// it is never reclaimed this way, whatever is there.
    #[test]
    fn a_leftover_sentinel_at_a_real_credentials_path_is_reclaimed_by_its_content() {
        // Uncanonicalized: see the note in
        // `a_link_at_a_sentinel_path_is_replaced_and_anything_else_left_alone`.
        let home = std::env::temp_dir().join(format!("guard-selftest-reclaim-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();

        let npmrc = &LOCATIONS[2];
        assert!(npmrc.real_name && !npmrc.content.is_empty());
        let at = home.join(npmrc.rel);
        fs::write(&at, npmrc.content).unwrap();
        let mut made = Made::default();
        assert_eq!(place(&home, npmrc, &mut made), Ok(at.clone()), "reclaimed, content matches exactly");
        drop(made);
        assert!(!at.exists(), "removed with the rest of this run's sentinels");

        fs::write(&at, "a real token, not Guard's sentinel").unwrap();
        let mut made = Made::default();
        assert!(place(&home, npmrc, &mut made).is_err(), "different content: never reclaimed");
        drop(made);
        assert!(at.exists(), "a real file is left alone");

        let git_credentials = &LOCATIONS[3];
        assert!(git_credentials.real_name && git_credentials.content.is_empty());
        let at = home.join(git_credentials.rel);
        fs::write(&at, "").unwrap();
        let mut made = Made::default();
        assert!(place(&home, git_credentials, &mut made).is_err(), "empty content can never be told apart from a real empty file");
        drop(made);
        assert!(at.exists());

        let _ = fs::remove_dir_all(&home);
    }

    /// A probe that never answers, stopped or merely hanging, is ended
    /// from inside this process itself, well short of the installer's
    /// own, much longer, outer timeout, so the caller gets a normal `Err`
    /// return rather than being killed from outside before it can clean up.
    #[test]
    fn a_hanging_probe_is_ended_from_inside_this_process_within_its_own_timeout() {
        let start = Instant::now();
        let err = run_probe_with(Path::new("/bin/sleep"), &[], Duration::from_millis(200), &["30".into()], false).unwrap_err();
        assert!(err.contains("did not answer within"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(5), "ended well inside the installer's own, much longer, timeout");
    }

    /// The same path `run` itself takes on an `Err` from `run_probe`: drop
    /// `made` at once rather than waiting for the function to return.
    /// Proves the combination actually removes this run's sentinels, not
    /// merely that each piece does in isolation.
    #[test]
    fn a_hanging_probes_sentinels_are_still_removed_once_this_run_ends() {
        // Uncanonicalized: see the note in
        // `a_link_at_a_sentinel_path_is_replaced_and_anything_else_left_alone`.
        let home = std::env::temp_dir().join(format!("guard-selftest-hang-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let mut made = Made::default();
        let loc = &LOCATIONS[0];
        let placed = place(&home, loc, &mut made).unwrap();
        assert!(placed.is_file());
        let err = run_probe_with(Path::new("/bin/sleep"), &[], Duration::from_millis(200), &["30".into()], false).unwrap_err();
        assert!(err.contains("did not answer within"), "{err}");
        drop(made);
        assert!(!placed.exists(), "this run's sentinel must not be left behind");
        let _ = fs::remove_dir_all(&home);
    }
}
