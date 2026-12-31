//! The keys `IdentityFile` lines name outside `~/.ssh` (R-002), read on a
//! thread of their own, off the start and the rescan, from each real
//! account's SSH configuration (`policy::identity`), and added to the index,
//! again every few seconds; none is ever let go, so a key renamed stays
//! known by its file and its identity. Each key's file
//! is marked, and the folder a key not made yet will be in, whatever the
//! daemon's marks, so a key on tmpfs is judged too. Each poll is
//! bounded in time and work, a panic in it is caught, and what went wrong is
//! kept for `guard status`.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// How often the configurations are read again.
pub const POLL: Duration = Duration::from_secs(5);
/// How long one poll may read each account for, so that no account's
/// configuration takes another's time.
const ACCOUNT_TIME: Duration = Duration::from_secs(1);
/// A poll still running after this, a read stalled on a mount, is told.
const STALLED: Duration = Duration::from_secs(30);
/// The most of one configuration file read.
const MAX_TEXT: u64 = 1 << 20;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A real account, as its line in `/etc/passwd` gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub home: String,
    pub user: String,
    pub uid: u32,
}

/// The accounts whose homes the daemon guards, from `/etc/passwd`'s text,
/// with each record's own name and user ID: root's `/root`,
/// and each `/home/NAME`, as `config::homes_in_passwd` takes them.
pub fn accounts_in_passwd(text: &str) -> Vec<Account> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let (user, uid, home) = (*f.first()?, f.get(2)?.parse().ok()?, *f.get(5)?);
            let real = home == "/root" || home.strip_prefix("/home/").is_some_and(|n| !n.is_empty() && !n.contains('/'));
            (real && !user.is_empty()).then(|| Account { home: home.to_owned(), user: user.to_owned(), uid })
        })
        .collect()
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
pub fn kept_key(path: &str, home: &str, uid: u32) -> Option<Option<(u64, u64)>> {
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

/// What the daemon does with each key new to the index: mark its file, the
/// file at the path checked to be the one found, by device and inode, or
/// for one not made yet the folder it will be in, true if marked; and keep
/// the file's identity as found.
pub struct Hooks {
    pub mark_file: Box<FileHook>,
    pub mark_folder: Box<dyn Fn(&str) -> bool + Send>,
    pub ident: Box<Ident>,
    pub say: Box<dyn Fn(String) + Send>,
}

/// Keeps the identity of the file at a path, by its device and inode.
pub type Ident = dyn Fn(&str, (u64, u64)) + Send;
/// Marks the file at a path, which must be the one with that device and
/// inode.
pub type FileHook = dyn Fn(&str, (u64, u64)) -> bool + Send;

/// The keys whose mark failed, by path, with their account's user ID and
/// the file each was, tried again at each poll until marked.
pub type Unmarked = HashMap<String, (u32, Option<(u64, u64)>)>;

/// Mark the key at `path`, the file `file` if it is one, else the folder it
/// will be in.
fn mark(hooks: &Hooks, path: &str, file: Option<(u64, u64)>) -> bool {
    match file {
        Some(id) => (hooks.mark_file)(path, id),
        None => nearest_folder(path).is_some_and(|f| (hooks.mark_folder)(&f)),
    }
}

/// The nearest folder above `path` that is there, where a key not made yet
/// will appear, or a folder on the way to it.
fn nearest_folder(path: &str) -> Option<String> {
    let mut at = Path::new(path).parent()?;
    while !at.is_dir() {
        at = at.parent()?;
    }
    at.to_str().map(str::to_owned)
}

/// One account's part of a poll: what cut its reading short or was not
/// marked, and the keys left to its tools.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Said {
    uid: u32,
    home: String,
    notes: Vec<String>,
    tools: Vec<String>,
}

/// The most keys left to tools said for one account.
const TOOLS_SAID: usize = 16;

/// One poll of `accounts`: every key read added to the index, each new
/// file or path marked and its identity kept, and each mark that failed
/// before, in `unmarked`, tried again. Each account's part, and how many
/// keys or files were new.
pub fn poll(accounts: &[Account], index: &Mutex<policy::Index>, hooks: &Hooks, unmarked: &mut Unmarked) -> (Vec<Said>, usize) {
    unmarked.retain(|path, (_, file)| !mark(hooks, path, *file));
    let mut listed = HashMap::new();
    let (mut said, mut new) = (Vec::new(), 0);
    for a in accounts {
        let account = policy::identity::Account { home: &a.home, user: &a.user, uid: a.uid };
        let mut disk = Disk { until: Instant::now() + ACCOUNT_TIME, index };
        let r = policy::identity::read_keys(&account, &mut disk, &mut listed, policy::identity::BOUNDS);
        let mut notes = Vec::new();
        if let Some(cut) = r.cut {
            notes.push(format!("{}'s reading stopped: {cut}", a.user));
        }
        let real_home = fs::canonicalize(&a.home).ok().and_then(|h| h.to_str().map(str::to_owned)).unwrap_or_else(|| a.home.clone());
        for (path, file) in r.keys {
            // Its real path too, read before the index is taken.
            let real = real(Path::new(&path)).and_then(|r| r.to_str().map(str::to_owned));
            let added = {
                let mut ix = lock(index);
                let added = ix.add_identity_key_from(&path, file, &a.home, r.open.contains(&path));
                real.is_some_and(|r| ix.add_identity_real(&path, &r, &real_home)) || added
            };
            if !added {
                continue;
            }
            new += 1;
            if let Some(id) = file {
                (hooks.ident)(&path, id);
            }
            if !mark(hooks, &path, file) {
                unmarked.insert(path, (a.uid, file));
            }
        }
        let left = unmarked.values().filter(|(uid, _)| *uid == a.uid).count();
        if left > 0 {
            notes.push(format!("{left} of {}'s keys could not be marked yet, so opens of them are judged only where the file system is", a.user));
        }
        said.push(Said { uid: a.uid, home: a.home.clone(), notes, tools: r.tools.iter().take(TOOLS_SAID).cloned().collect() });
    }
    (said, new)
}

/// What the reader has done, for `guard status`.
#[derive(Debug, Default)]
pub struct State {
    read: Option<SystemTime>,
    busy: Option<Instant>,
    failed: bool,
    said: Vec<Said>,
}

impl State {
    /// As `guard status` shows it to the account `viewer`, with the index's
    /// counts: an account's notes, keys left to its tools and full share to
    /// that account and root alone.
    pub fn status(&self, index: &policy::Index, viewer: u32) -> ::control::protocol::IdentityKeysStatus {
        let theirs = |s: &&Said| viewer == 0 || s.uid == viewer;
        let (keys, files) = index.identity_counts();
        let mut notes: Vec<String> = Vec::new();
        if let Some(since) = self.busy.filter(|b| b.elapsed() > STALLED) {
            notes.push(format!("a reading has run for {} s, stalled", since.elapsed().as_secs()));
        }
        if self.failed {
            notes.push("the reading failed; the keys read before are kept".to_owned());
        }
        notes.extend(self.said.iter().filter(theirs).flat_map(|s| s.notes.iter().cloned()));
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
        ::control::protocol::IdentityKeysStatus { keys, files, read_unix, note: notes.join("; "), tools }
    }

    /// The last poll's notes in one line, for the log when they change.
    fn notes(&self) -> String {
        let mut all: Vec<String> = self.said.iter().flat_map(|s| s.notes.iter().cloned()).collect();
        if self.failed {
            all.push("the reading failed; the keys read before are kept".to_owned());
        }
        all.join("; ")
    }
}

/// Read every account `/etc/passwd` names now, then again every [`POLL`],
/// for as long as the daemon runs, keeping what each poll did in `state`.
pub fn spawn(index: Arc<Mutex<policy::Index>>, state: Arc<Mutex<State>>, hooks: Hooks) -> std::io::Result<()> {
    std::thread::Builder::new().name("identity-keys".into()).spawn(move || {
        let mut unmarked = Unmarked::new();
        loop {
            lock(&state).busy = Some(Instant::now());
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let accounts = accounts_in_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
                poll(&accounts, &index, &hooks, &mut unmarked)
            }));
            let (said, failed) = match done {
                Ok((said, new)) => {
                    if new > 0 {
                        let (keys, ..) = lock(&index).identity_counts();
                        (hooks.say)(format!("{keys} keys named by IdentityFile lines are kept from sessions (R-002)"));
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
                    (hooks.say)(format!("keys named by IdentityFile lines: {now}"));
                }
            }
            std::thread::sleep(POLL);
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The daemon, which runs only on Linux, starts
    /// the reader with hooks that mark each key and keep its identity, and
    /// asks the keys by path at each open, read here from its source.
    #[test]
    fn the_daemon_starts_the_reader_and_asks_it_at_each_open() {
        let daemon = include_str!("daemon.rs");
        for call in [
            "crate::identity_keys::spawn(",
            "mark_checked(&group_f, path, Some(key), FAN_OPEN_PERM)",
            "mark_checked(&group_d, dir, None, FAN_OPEN_PERM | FAN_EVENT_ON_CHILD)",
            "group.mark_inode(&format!(\"/proc/self/fd/{}\", f.as_raw_fd()), mask)",
            "notes::ident_at_key(path, key)",
            ".or_else(|| identity_named(&index, name))",
            ".or_else(|| identity_named(&self.index, path.map(OsStrExt::as_bytes)))",
            // The late paths' session check fails towards a
            // session.
            "script_reads::late_in_session(at.as_deref()",
            "crate::membership::find_member(&crate::procfs::task_ids(pid))",
            "opener::access_late(fd, tid, Some(tid), false), || true)",
        ] {
            assert!(daemon.contains(call), "{call}");
        }
    }

    #[test]
    fn only_real_accounts_are_read_with_their_records_names() {
        let text = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\ndev:x:1000:1000::/home/dev:/bin/bash\nodd:x:1001:1001::/home/a/b:/bin/sh\nbad:x:nan:1::/home/bad:/bin/sh\n";
        assert_eq!(
            accounts_in_passwd(text),
            [Account { home: "/root".into(), user: "root".into(), uid: 0 }, Account { home: "/home/dev".into(), user: "dev".into(), uid: 1000 }]
        );
    }

    /// A poll adds a home's own key by its file and its identity, marks its
    /// file, and for a key not made yet marks the folder it will be in; a
    /// second poll adds and marks nothing new, and a key later dropped from
    /// the configuration stays known.
    #[test]
    fn a_poll_adds_marks_and_keeps_each_key() {
        let base = std::env::temp_dir().join(format!("guardd-linux-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let s = Scratch(base.clone());
        let home = s.0.join("home");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join("keys")).unwrap();
        fs::write(home.join("keys/deploy"), "decoy, not a key\n").unwrap();
        fs::create_dir_all(home.join("synced/keys")).unwrap();
        fs::write(home.join("synced/keys/linked"), "decoy\n").unwrap();
        std::os::unix::fs::symlink(home.join("synced/keys"), home.join("Linked")).unwrap();
        fs::write(home.join(".ssh/config"), "IdentityFile ~/keys/deploy # work\nIdentityFile ~/keys/new\nIdentityFile ~/Linked/linked\n").unwrap();
        let home_s = fs::canonicalize(&home).unwrap().to_str().unwrap().to_owned();
        let accounts = [Account { home: home_s.clone(), user: "dev".into(), uid: u32::MAX - 1 }];
        let (files, folders, idents) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let hooks = {
            let (f, d, i) = (Arc::clone(&files), Arc::clone(&folders), Arc::clone(&idents));
            Hooks {
                mark_file: Box::new(move |_, _| f.fetch_add(1, Ordering::Relaxed) < usize::MAX),
                mark_folder: Box::new(move |_| d.fetch_add(1, Ordering::Relaxed) < usize::MAX),
                ident: Box::new(move |_, _| {
                    i.fetch_add(1, Ordering::Relaxed);
                }),
                say: Box::new(|_| {}),
            }
        };
        let index = Mutex::new(policy::Index::default());
        let mut unmarked = Unmarked::new();
        let (said, new) = poll(&accounts, &index, &hooks, &mut unmarked);
        assert_eq!((said[0].notes.clone(), new), (Vec::<String>::new(), 3));
        assert_eq!((files.load(Ordering::Relaxed), folders.load(Ordering::Relaxed), idents.load(Ordering::Relaxed)), (2, 1, 2));
        // The key named through a link is held by its real
        // folders too.
        assert!(lock(&index).holds_identity_key(&format!("{home_s}/Linked")));
        assert!(lock(&index).holds_identity_key(&format!("{home_s}/synced/keys")) && lock(&index).holds_identity_key(&format!("{home_s}/synced")));
        assert!(lock(&index).identity_key(&format!("{home_s}/synced/keys/linked")));
        let deploy = fs::metadata(home.join("keys/deploy")).unwrap();
        assert!(lock(&index).lookup(deploy.dev(), deploy.ino()).is_some());
        assert!(lock(&index).identity_key(&format!("{home_s}/keys/new")));
        assert_eq!(poll(&accounts, &index, &hooks, &mut unmarked).1, 0, "nothing new");
        fs::write(home.join(".ssh/config"), "").unwrap();
        poll(&accounts, &index, &hooks, &mut unmarked);
        assert!(lock(&index).lookup(deploy.dev(), deploy.ino()).is_some(), "still known");
    }

    /// A key whose mark failed is tried again at each poll,
    /// and said in every poll's notes until it is marked.
    #[test]
    fn a_failed_mark_is_tried_again_and_said_until_it_holds() {
        let base = std::env::temp_dir().join(format!("guardd-linux-identity-retry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let s = Scratch(base.clone());
        let home = s.0.join("home");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join("keys")).unwrap();
        fs::write(home.join("keys/deploy"), "decoy\n").unwrap();
        fs::write(home.join(".ssh/config"), "IdentityFile ~/keys/deploy\n").unwrap();
        let home_s = fs::canonicalize(&home).unwrap().to_str().unwrap().to_owned();
        let accounts = [Account { home: home_s, user: "dev".into(), uid: u32::MAX - 1 }];
        let tries = Arc::new(AtomicUsize::new(0));
        let hooks = {
            let t = Arc::clone(&tries);
            Hooks {
                mark_file: Box::new(move |_, _| t.fetch_add(1, Ordering::Relaxed) >= 2),
                mark_folder: Box::new(|_| true),
                ident: Box::new(|_, _| {}),
                say: Box::new(|_| {}),
            }
        };
        let index = Mutex::new(policy::Index::default());
        let mut unmarked = Unmarked::new();
        for n in 0..2 {
            let (said, _) = poll(&accounts, &index, &hooks, &mut unmarked);
            assert!(said[0].notes.iter().any(|t| t.contains("could not be marked yet")), "poll {n}: {:?}", said[0].notes);
        }
        let (said, _) = poll(&accounts, &index, &hooks, &mut unmarked);
        assert!(said[0].notes.is_empty() && unmarked.is_empty(), "{:?}", said[0].notes);
        assert_eq!(tries.load(Ordering::Relaxed), 3);
    }
}
