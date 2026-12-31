//! The keys `IdentityFile` lines name outside `~/.ssh` (R-002), read on a
//! thread of their own from each real account's SSH configuration
//! (`policy::identity`) and added to the index, again every few seconds, so
//! a key the developer names or makes anew is followed; none is ever let
//! go. Each poll is bounded in time and work, a panic in it is caught, and
//! what went wrong is kept for `guard status`.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// How often the configurations are read again.
const POLL: Duration = Duration::from_secs(5);
/// How long one poll may read each account for, so that no account's
/// configuration takes another's time.
const ACCOUNT_TIME: Duration = Duration::from_secs(1);
/// A poll still running after this, a read stalled on a mount, is told.
const STALLED: Duration = Duration::from_secs(30);
/// The most of one configuration file read.
const MAX_TEXT: u64 = 1 << 20;
/// The lowest user ID of a person's account on macOS.
const FIRST_PERSON: u32 = 500;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A real account, as its record gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub home: String,
    pub user: String,
    pub uid: u32,
}

/// The account record of `uid`: its name and home.
fn record(uid: u32) -> Option<(String, String)> {
    let mut buf = vec![0 as libc::c_char; 1 << 14];
    // SAFETY: a passwd is plain data, and all zeroes is a valid one.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pw` and `found` are writable, and `buf` is writable for its
    // length, which the call is told.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    if rc != 0 || found.is_null() || pw.pw_name.is_null() || pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: on success both point at C strings in `buf`.
    let (name, home) = unsafe { (std::ffi::CStr::from_ptr(pw.pw_name), std::ffi::CStr::from_ptr(pw.pw_dir)) };
    Some((name.to_string_lossy().into_owned(), home.to_string_lossy().into_owned()))
}

/// Every real account's home, from the account records: each folder in `/Users` whose owner is a person, user ID 500 and
/// up, whose record names that folder as its home, with the record's name;
/// and root's. `/Users/Shared`, which root owns and whose record's home is
/// elsewhere, is none.
pub fn accounts() -> Vec<Account> {
    let mut out: Vec<Account> = fs::read_dir("/Users")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let path = e.path().to_str()?.to_owned();
            let uid = fs::metadata(&path).ok().filter(fs::Metadata::is_dir)?.uid();
            let (user, home) = record(uid)?;
            (uid >= FIRST_PERSON && home.eq_ignore_ascii_case(&path)).then_some(Account { home: path, user, uid })
        })
        .collect();
    if let Some((user, home)) = record(0) {
        out.push(Account { home, user, uid: 0 });
    }
    out
}

/// A configuration file's text: a regular file's, at most [`MAX_TEXT`],
/// looked at before it is opened, so a device or FIFO named there is never
/// opened, then opened without waiting and checked to be the file looked
/// at.
fn read_text(path: &str) -> Option<String> {
    let seen = fs::metadata(path).ok().filter(fs::Metadata::is_file)?;
    let mut file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path).ok()?;
    let m = file.metadata().ok()?;
    if !m.is_file() || (m.dev(), m.ino()) != (seen.dev(), seen.ino()) {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut file).take(MAX_TEXT).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// `path` with `.` and `..` taken as they read, links not followed.
fn plain(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

/// The real path of `path`, or of the nearest folder above it that is
/// there, with the rest below it as named.
fn real(path: &Path) -> Option<PathBuf> {
    let path = plain(path);
    let mut rest = Vec::new();
    let mut at = path.as_path();
    loop {
        if let Ok(r) = fs::canonicalize(at) {
            return Some(rest.iter().rev().fold(r, |p: PathBuf, n: &&std::ffi::OsStr| p.join(n)));
        }
        rest.push(at.file_name()?);
        at = at.parent()?;
    }
}

/// Whether the key at `path` is kept for the account whose home is `home`
/// and user ID `uid`: a regular file of the account's own, or one whose
/// real path lies in its home, by its file; a path whose real place lies in
/// its home where nothing is yet, by its path. Another
/// account's configuration so makes no file a key that is neither in its
/// home nor its own.
pub(crate) fn kept_key(path: &str, home: &str, uid: u32) -> Option<Option<(u64, u64)>> {
    let home = fs::canonicalize(home).ok()?;
    let in_home = |p: &Path| real(p).is_some_and(|r| r.starts_with(&home) && r != home);
    match fs::metadata(path) {
        Ok(m) if m.is_file() => (m.uid() == uid || in_home(Path::new(path))).then_some(Some((m.dev(), m.ino()))),
        Ok(_) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => in_home(Path::new(path)).then_some(None),
        Err(_) => None,
    }
}

/// The disk as one poll reads it, until its time is spent.
struct Disk<'a> {
    until: Instant,
    index: &'a Mutex<policy::Index>,
}

impl policy::identity::Disk for Disk<'_> {
    fn more(&mut self) -> bool {
        Instant::now() < self.until
    }
    fn known(&mut self, path: &str, file: Option<(u64, u64)>) -> bool {
        lock(self.index).identity_known(path, file)
    }
    fn read(&mut self, path: &str) -> Option<String> {
        read_text(path)
    }
    fn list(&mut self, dir: &str) -> Option<Vec<String>> {
        let names = fs::read_dir(dir).ok()?.flatten().take(policy::identity::MAX_LISTED + 1);
        Some(names.filter_map(|e| e.file_name().into_string().ok()).collect())
    }
    fn key(&mut self, path: &str, a: &policy::identity::Account<'_>) -> Option<Option<(u64, u64)>> {
        kept_key(path, a.home, a.uid)
    }
}

/// One account's part of a poll: what cut its reading short, if anything
/// did, and the keys left to its tools.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Said {
    uid: u32,
    home: String,
    note: Option<String>,
    tools: Vec<String>,
}

/// The most keys left to tools said for one account.
const TOOLS_SAID: usize = 16;

/// What the reader has done, for `guard status`.
#[derive(Debug, Default)]
pub struct State {
    /// When the last poll of every account ended.
    read: Option<SystemTime>,
    /// When the poll now running began.
    busy: Option<Instant>,
    /// Whether the last poll failed.
    failed: bool,
    /// Each account's part of the last poll.
    said: Vec<Said>,
}

impl State {
    /// As `guard status` shows it to the account `viewer`, with the index's
    /// counts: an account's notes, keys left to its tools and full share to
    /// that account and root alone.
    pub fn status(&self, index: &policy::Index, viewer: u32) -> control::protocol::IdentityKeysStatus {
        let theirs = |s: &&Said| viewer == 0 || s.uid == viewer;
        let (keys, files) = index.identity_counts();
        let mut notes: Vec<String> = Vec::new();
        if let Some(since) = self.busy.filter(|b| b.elapsed() > STALLED) {
            notes.push(format!("a reading has run for {} s, stalled", since.elapsed().as_secs()));
        }
        if self.failed {
            notes.push("the reading failed; the keys read before are kept".to_owned());
        }
        notes.extend(self.said.iter().filter(theirs).filter_map(|s| s.note.clone()));
        let theirs_home = |home: &str| viewer == 0 || self.said.iter().any(|s| s.uid == viewer && s.home.eq_ignore_ascii_case(home));
        for home in index.identity_full() {
            if theirs_home(&home) {
                notes.push(format!("no more keys can be held for {home}, so a key named there since may not be known"));
            }
        }
        for home in index.identity_open_full() {
            if theirs_home(&home) {
                notes.push(format!("no more keys named only in configuration outside ~/.ssh can be held for {home}"));
            }
        }
        for home in index.identity_absent_full() {
            if theirs_home(&home) {
                notes.push(format!("no more keys not made yet can be held for {home}, so one named there since is known only once it is made"));
            }
        }
        let tools = self.said.iter().filter(theirs).flat_map(|s| s.tools.iter().cloned()).collect();
        let read_unix = self.read.and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
        control::protocol::IdentityKeysStatus { keys, files, read_unix, note: notes.join("; "), tools }
    }

    /// The last poll's notes in one line, for the log when they change.
    fn notes(&self) -> String {
        let mut all: Vec<String> = self.said.iter().filter_map(|s| s.note.clone()).collect();
        if self.failed {
            all.push("the reading failed; the keys read before are kept".to_owned());
        }
        all.join("; ")
    }
}

/// One poll: every account's keys read and added to the index. Each
/// account's part, and how many keys or files were new.
fn poll(index: &Mutex<policy::Index>) -> (Vec<Said>, usize) {
    let mut listed = HashMap::new();
    let (mut said, mut new) = (Vec::new(), 0);
    for a in accounts() {
        let account = policy::identity::Account { home: &a.home, user: &a.user, uid: a.uid };
        let mut disk = Disk { until: Instant::now() + ACCOUNT_TIME, index };
        let r = policy::identity::read_keys(&account, &mut disk, &mut listed, policy::identity::BOUNDS);
        said.push(Said {
            uid: a.uid,
            home: a.home.clone(),
            note: r.cut.map(|cut| format!("{}'s reading stopped: {cut}", a.user)),
            tools: r.tools.iter().take(TOOLS_SAID).cloned().collect(),
        });
        // Each key's real path, read before the index is taken.
        let real_home = fs::canonicalize(&a.home).ok().and_then(|h| h.to_str().map(str::to_owned)).unwrap_or_else(|| a.home.clone());
        let reals: Vec<Option<String>> = r.keys.iter().map(|(p, _)| real(Path::new(p)).and_then(|r| r.to_str().map(str::to_owned))).collect();
        let mut ix = lock(index);
        for ((path, file), real) in r.keys.into_iter().zip(reals) {
            new += usize::from(ix.add_identity_key_from(&path, file, &a.home, r.open.contains(&path)));
            if let Some(real) = real {
                new += usize::from(ix.add_identity_real(&path, &real, &real_home));
            }
        }
    }
    (said, new)
}

/// The thread that adds the keys the configurations name to the index.
pub struct Reloader {
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

impl Reloader {
    /// Stop the thread, waiting for it a little, never for a read stalled
    /// on a mount.
    pub fn finish(self) {
        self.stop.store(true, Ordering::Relaxed);
        let until = Instant::now() + Duration::from_secs(2);
        while !self.handle.is_finished() && Instant::now() < until {
            thread::sleep(Duration::from_millis(50));
        }
        if self.handle.is_finished() {
            let _ = self.handle.join();
        }
    }
}

/// Read every account's keys now, then again every [`POLL`], until
/// `finish`, keeping what each poll did in `state`.
pub fn spawn(index: Arc<Mutex<policy::Index>>, state: Arc<Mutex<State>>) -> std::io::Result<Reloader> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = thread::Builder::new().name("identity-keys".into()).spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            lock(&state).busy = Some(Instant::now());
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| poll(&index)));
            let (said, failed) = match done {
                Ok((said, new)) => {
                    if new > 0 {
                        let (keys, ..) = lock(&index).identity_counts();
                        model::stderr_line!("guardd: {keys} keys named by IdentityFile lines are kept from sessions (R-002)");
                    }
                    (said, false)
                }
                Err(_) => (Vec::new(), true),
            };
            {
                let mut s = lock(&state);
                let before = s.notes();
                s.busy = None;
                s.read = Some(SystemTime::now());
                s.failed = failed;
                if !failed {
                    s.said = said;
                }
                let now = s.notes();
                if now != before && !now.is_empty() {
                    model::stderr_line!("guardd: keys named by IdentityFile lines: {now}");
                }
            }
            let mut slept = Duration::ZERO;
            while slept < POLL && !flag.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(100));
                slept += Duration::from_millis(100);
            }
        }
    })?;
    Ok(Reloader { stop, handle })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let base = std::env::temp_dir().join(format!("guardd-identity-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        Scratch(fs::canonicalize(&base).unwrap())
    }

    /// A home's own configuration names a key outside `~/.ssh`, one that
    /// is a folder, one not made yet, one in another's folder through a link
    /// and a public key: the regular file is kept by its file, the missing
    /// one in the home by its path, neither the folder nor the other's file
    /// nor the public key. A configuration that is a FIFO is never opened.
    #[test]
    fn a_homes_keys_are_its_own_regular_files_and_places_its_configuration_names() {
        let s = scratch("home");
        let home = s.0.join("home");
        let other = s.0.join("other");
        fs::create_dir_all(home.join(".ssh/config.d")).unwrap();
        fs::create_dir_all(home.join("keys/folder")).unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::write(home.join("keys/deploy"), "decoy, not a key\n").unwrap();
        fs::write(home.join("keys/deploy.pub"), "decoy\n").unwrap();
        fs::write(other.join("theirs"), "decoy\n").unwrap();
        std::os::unix::fs::symlink(&other, home.join("elsewhere")).unwrap();
        fs::write(
            home.join(".ssh/config"),
            "IdentityFile ~/keys/deploy # the work key\nIdentityFile ~/keys/folder\nIdentityFile ~/keys/new\nIdentityFile ~/keys/deploy.pub\nIdentityFile ~/elsewhere/theirs\nIdentityFile ~/../other/theirs\nInclude config.d/*\n",
        )
        .unwrap();
        let made = std::process::Command::new("mkfifo").arg(home.join(".ssh/config.d/fifo")).status().is_ok_and(|st| st.success());
        assert!(made, "a FIFO to read");
        let home_s = home.to_str().unwrap();
        // Another account's user ID, so only the home decides.
        let a = policy::identity::Account { home: home_s, user: "dev", uid: u32::MAX - 1 };
        let index = Mutex::new(policy::Index::default());
        let mut disk = Disk { until: Instant::now() + ACCOUNT_TIME, index: &index };
        let r = policy::identity::read_keys(&a, &mut disk, &mut HashMap::new(), policy::identity::BOUNDS);
        let deploy = fs::metadata(home.join("keys/deploy")).unwrap();
        assert_eq!(r.keys, [(format!("{home_s}/keys/deploy"), Some((deploy.dev(), deploy.ino()))), (format!("{home_s}/keys/new"), None)]);
        // The account's own file is kept wherever it is.
        let mine = fs::metadata(other.join("theirs")).unwrap();
        assert_eq!(kept_key(other.join("theirs").to_str().unwrap(), home_s, mine.uid()), Some(Some((mine.dev(), mine.ino()))));
    }

    /// No account in `/Users` is taken but by its record, so
    /// `/Users/Shared` is never one; root's home is.
    #[test]
    fn only_real_accounts_are_read() {
        let all = accounts();
        assert!(all.iter().all(|a| !a.home.eq_ignore_ascii_case("/Users/Shared")), "{all:?}");
        assert!(all.iter().any(|a| a.uid == 0 && a.home == "/var/root"), "{all:?}");
        assert!(all.iter().all(|a| a.uid == 0 || a.uid >= FIRST_PERSON));
    }

    /// A poll stalled past its time is told in the status, and
    /// a failure's note kept; the counts are the index's.
    #[test]
    fn the_status_tells_a_stall_a_failure_and_the_counts() {
        let mut ix = policy::Index::default();
        ix.add_identity_key("/Users/e2/keys/k", Some((1, 2)), "/Users/e2");
        let said = vec![Said { uid: 502, home: "/Users/e2".into(), note: Some("e2's reading stopped: x".into()), tools: vec!["/Users/e2/.lima/_config/user".into()] }];
        let st = State { read: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(7)), busy: Instant::now().checked_sub(STALLED * 2), failed: false, said };
        let got = st.status(&ix, 0);
        assert_eq!((got.keys, got.files, got.read_unix), (1, 1, 7));
        assert!(got.note.contains("stalled") && got.note.contains("e2's reading stopped"), "{}", got.note);
        assert_eq!(got.tools, ["/Users/e2/.lima/_config/user"]);
        assert_eq!(State::default().status(&ix, 0).note, "");
        // Another account sees none of e2's notes or keys, e2 its own.
        let other = st.status(&ix, 503);
        assert!(!other.note.contains("e2") && other.tools.is_empty(), "{}", other.note);
        let own = st.status(&ix, 502);
        assert!(own.note.contains("e2's reading stopped") && own.tools.len() == 1);
    }
}
