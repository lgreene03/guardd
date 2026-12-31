//! Where a path lies, from the mount table alone, so that the start touches
//! no path that a share holds.
//!
//! A call on a file or folder of a share (a lookup, a mark, a walk) waits for
//! as long as the server does, and while the start waits, an open that a
//! mark already covers waits too. So the start places each path it was given
//! by file system type before it asks anything of it: a path on a share, or
//! reached through a link that leads to one, is never looked at there. It is
//! marked, walked and kept up by a thread of its own that may wait for ever,
//! after the start, and until that thread has answered, it is said not to be
//! marked (`Registry`). The calls on a mount that the daemon makes after the
//! start, such as the run marks of R-027, are made by `Attempts`, each on a
//! thread that is left behind when it does not answer in time.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::volumes::{self, Mount};

/// File system types a wait on which can last as long as a server's, or a
/// user-space daemon's, beyond those `volumes::SHARED_FS` names: a cluster's,
/// and every FUSE file system, `fuseblk`'s disks included, since a daemon
/// serves each. The kernel's control file system for FUSE holds no daemon.
const WAITS_ON_A_SERVER: [&str; 7] = ["gpfs", "orangefs", "ocfs2", "gfs2", "beegfs", "coda", "panfs"];

/// Whether a file system of this type can make a call on it wait for a
/// server: a share, or a FUSE file system.
pub fn waits_on_a_server(fstype: &str) -> bool {
    volumes::SHARED_FS.contains(&fstype) || WAITS_ON_A_SERVER.contains(&fstype) || fstype == "fuse" || fstype == "fuseblk" || fstype.starts_with("fuse.")
}

/// The mounts of one reading of the table.
#[derive(Debug, Default, Clone)]
pub struct Table {
    mounts: Vec<Mount>,
}

impl Table {
    /// The mounts the table's bytes give, as the follower reads them.
    pub fn from_bytes(bytes: &[u8]) -> Table {
        Table { mounts: volumes::parse_table(bytes).mounts }
    }

    /// The table of this process's mount namespace, read from `/proc`, which
    /// asks no file system but the kernel's own; empty where it cannot be
    /// read, so that nothing is taken for a share.
    pub fn read() -> Table {
        std::fs::read("/proc/self/mountinfo").map(|b| Table::from_bytes(&b)).unwrap_or_default()
    }

    /// The mount that holds `path`: the one with the longest mount point
    /// that is `path` or a folder above it, the later of two at one point,
    /// since that is the one a path reaches. By the text of `path` alone.
    pub fn holder(&self, path: &str) -> Option<&Mount> {
        let under = |point: &str| point == "/" || path == point || path.strip_prefix(point).is_some_and(|rest| rest.starts_with('/'));
        self.mounts.iter().filter(|m| under(&m.point)).fold(None::<&Mount>, |best, m| if best.is_none_or(|b| m.point.len() >= b.point.len()) { Some(m) } else { best })
    }

    /// Whether a call on `path` can wait for a server, by the type of the
    /// mount that holds it.
    pub fn on_share(&self, path: &str) -> bool {
        self.holder(path).is_some_and(|m| waits_on_a_server(&m.fstype))
    }

    /// The type of the file system that holds `path`, for what is said of it.
    pub fn type_of(&self, path: &str) -> String {
        self.holder(path).map_or_else(|| "unknown".to_owned(), |m| m.fstype.clone())
    }
}

/// What a path is, as a link-less look at it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    Link,
    Other,
}

/// The two calls that look at a path of a local file system.
pub trait Fs {
    /// What the path itself is, a link not followed.
    fn kind(&self, path: &str) -> io::Result<Kind>;
    /// Where the link at `path` leads, as it is written.
    fn read_link(&self, path: &str) -> io::Result<String>;
}

/// The real file system.
pub struct RealFs;

impl Fs for RealFs {
    fn kind(&self, path: &str) -> io::Result<Kind> {
        let m = std::fs::symlink_metadata(path)?;
        Ok(if m.file_type().is_symlink() {
            Kind::Link
        } else if m.is_dir() {
            Kind::Dir
        } else {
            Kind::Other
        })
    }

    fn read_link(&self, path: &str) -> io::Result<String> {
        std::fs::read_link(path)?.into_os_string().into_string().map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }
}

/// Where a path was found to lie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placed {
    /// On local file systems alone, at this real path, a folder or not.
    Local { real: String, dir: bool },
    /// On a share, or reached through a link that leads to one, as far as
    /// this path, which is the first on it, and the rest after: not looked
    /// at.
    Share(String),
    /// Not there, or not a path this can place.
    Gone,
}

/// Whether `path` is a folder on local file systems, placed by the table
/// before any of it is looked at: false for a path on a share.
pub fn is_local_dir(table: &Table, path: &str) -> bool {
    matches!(place(table, &RealFs, path), Placed::Local { dir: true, .. })
}

/// The most links followed in placing one path.
const LINKS_MAX: usize = 40;

fn parts(path: &str) -> VecDeque<String> {
    path.split('/').filter(|c| !c.is_empty()).map(str::to_owned).collect()
}

/// Place `path`, which must be absolute, going down it one name at a time and
/// following each link by hand: before any name is looked at, the path to it
/// is checked against the table, so that nothing on a share is, however it
/// is reached. A path that is not absolute, that is not there, that names a
/// file where a folder is needed, or that leads through more than
/// [`LINKS_MAX`] links, is [`Placed::Gone`].
pub fn place(table: &Table, fs: &dyn Fs, path: &str) -> Placed {
    if !path.starts_with('/') {
        return Placed::Gone;
    }
    let mut todo = parts(path);
    let mut cur = String::new();
    let mut links = 0;
    let mut last_dir = true;
    if table.on_share("/") {
        return Placed::Share("/".to_owned());
    }
    while let Some(c) = todo.pop_front() {
        if c == "." {
            continue;
        }
        if c == ".." {
            cur = cur.rsplit_once('/').map_or_else(String::new, |(up, _)| up.to_owned());
            last_dir = true;
            continue;
        }
        let next = format!("{cur}/{c}");
        if table.on_share(&next) {
            let rest: Vec<String> = todo.into_iter().collect();
            return Placed::Share(if rest.is_empty() { next } else { format!("{next}/{}", rest.join("/")) });
        }
        match fs.kind(&next) {
            Err(_) => return Placed::Gone,
            Ok(Kind::Link) => {
                links += 1;
                let Ok(target) = fs.read_link(&next) else { return Placed::Gone };
                if links > LINKS_MAX {
                    return Placed::Gone;
                }
                if target.starts_with('/') {
                    cur = String::new();
                }
                let mut again = parts(&target);
                again.extend(todo);
                todo = again;
            }
            Ok(Kind::Dir) => {
                cur = next;
                last_dir = true;
            }
            Ok(Kind::Other) => {
                if !todo.is_empty() {
                    return Placed::Gone;
                }
                cur = next;
                last_dir = false;
            }
        }
    }
    Placed::Local { real: if cur.is_empty() { "/".to_owned() } else { cur }, dir: last_dir }
}

/// What a walk may look at: nothing on a share, by its path or by a link
/// that leads there.
#[derive(Debug, Default, Clone)]
pub struct Guard {
    table: Table,
}

impl Guard {
    /// A guard of the table read now: made fresh for each walk, so that a
    /// share mounted since the last is not walked.
    pub fn read() -> Guard {
        Guard { table: Table::read() }
    }

    pub fn of(table: Table) -> Guard {
        Guard { table }
    }

    /// One that lets every path be looked at.
    pub fn none() -> Guard {
        Guard::default()
    }

    /// Whether `path` may be looked at: it is not on a share, by the mount
    /// that holds its text.
    pub fn allows(&self, path: &str) -> bool {
        !self.table.on_share(path)
    }

    /// Whether the link at `path`, which `allows`, leads to a share, so that
    /// following it would look at one. A link that leads nowhere does not.
    pub fn leads_to_share(&self, path: &str) -> bool {
        matches!(place(&self.table, &RealFs, path), Placed::Share(_))
    }
}

/// What came of one call made on a thread of its own.
#[derive(Debug)]
pub enum Outcome<T> {
    Done(T),
    /// No answer in time: the call is left to finish alone, and the key is
    /// held until it does.
    Waited,
    /// An earlier call with this key is still out.
    StillOut,
    /// As many calls are out as are allowed.
    NoRoom,
    /// The call ended without an answer.
    Died,
    /// The thread could not be made.
    NoThread(io::Error),
}

/// What an outcome that is not an answer says, as a line of the journal
/// names it, `within` being how long the call was waited for.
pub fn words<T>(o: &Outcome<T>, within: Duration) -> String {
    match o {
        Outcome::Done(_) => "answered".to_owned(),
        Outcome::Waited => format!("did not answer in {} s, and is not asked again until it does", within.as_secs().max(1)),
        Outcome::StillOut => "an earlier call on it has not answered, so it is not asked again until it does".to_owned(),
        Outcome::NoRoom => "no room for another call on a mount that does not answer, so it is asked at a later pass".to_owned(),
        Outcome::Died => "the call ended without an answer".to_owned(),
        Outcome::NoThread(e) => format!("a thread could not be made: {e}"),
    }
}

/// Calls on a mount that may wait for a server, each on a thread of its own
/// that is left behind when it does not answer in time: at most `cap` out at
/// once, and one for each key at a time, so that a mount that does not answer
/// is asked once, not at every pass.
pub struct Attempts {
    live: Arc<AtomicUsize>,
    out: Arc<Mutex<HashSet<String>>>,
    cap: usize,
}

/// Gives back a call's place, and its key, when its thread ends, however it
/// ends.
struct Place {
    live: Arc<AtomicUsize>,
    out: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.out.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.key);
        self.live.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Attempts {
    pub fn new(cap: usize) -> Attempts {
        Attempts { live: Arc::default(), out: Arc::default(), cap }
    }

    /// The calls out now, those left behind among them.
    #[cfg(test)]
    pub fn outstanding(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    /// Make `f` on a thread of its own, and wait for its answer no longer
    /// than `within`.
    pub fn call<T: Send + 'static>(&self, key: &str, within: Duration, f: impl FnOnce() -> T + Send + 'static) -> Outcome<T> {
        {
            let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
            if out.contains(key) {
                return Outcome::StillOut;
            }
            if self.live.fetch_add(1, Ordering::AcqRel) >= self.cap {
                self.live.fetch_sub(1, Ordering::AcqRel);
                return Outcome::NoRoom;
            }
            out.insert(key.to_owned());
        }
        let place = Place { live: Arc::clone(&self.live), out: Arc::clone(&self.out), key: key.to_owned() };
        let (tx, rx) = mpsc::channel();
        let made = std::thread::Builder::new().name("share-call".into()).spawn(move || {
            let gives_back = place;
            let answer = f();
            // Before the answer, so that whoever has it can ask again at once.
            drop(gives_back);
            let _ = tx.send(answer);
        });
        if let Err(e) = made {
            // The closure, and the place it held, went with the failed spawn.
            return Outcome::NoThread(e);
        }
        match rx.recv_timeout(within) {
            Ok(v) => Outcome::Done(v),
            Err(mpsc::RecvTimeoutError::Timeout) => Outcome::Waited,
            Err(mpsc::RecvTimeoutError::Disconnected) => Outcome::Died,
        }
    }
}

/// The passes of a scan that looks at paths by their text after the mount
/// table was read, which a home's owner can swap for a mount that does not
/// answer: each made by [`Attempts`], so that one that waits for ever holds
/// the thread that asked for no longer than `within`, and its key alone until
/// it ends, and said once when a key falls behind and once when it answers
/// again.
pub struct Passes {
    attempts: Attempts,
    behind: HashSet<String>,
}

impl Passes {
    pub fn new(cap: usize) -> Passes {
        Passes { attempts: Attempts::new(cap), behind: HashSet::new() }
    }

    /// Make `f` for `key` and wait for it no longer than `within`. Gives its
    /// answer, if it came, and a line to say: the first time the key was not
    /// answered, with why, and the first time it answered after that. A key
    /// whose last call is still out is not asked again, and says nothing more.
    pub fn run<T: Send + 'static>(&mut self, key: &str, within: Duration, f: impl FnOnce() -> T + Send + 'static) -> (Option<T>, Option<String>) {
        match self.attempts.call(key, within, f) {
            Outcome::Done(v) => (Some(v), self.behind.remove(key).then(|| format!("{key}: answers again"))),
            Outcome::StillOut => (None, None),
            other => (None, self.behind.insert(key.to_owned()).then(|| format!("{key}: {}", words(&other, within)))),
        }
    }

    /// The calls out now, those left behind among them.
    #[cfg(test)]
    pub fn outstanding(&self) -> usize {
        self.attempts.outstanding()
    }
}

/// How far a path on a share has come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Its thread has not answered yet.
    Pending,
    Marked,
    /// Its thread answered that it could not.
    Failed(String),
}

/// The paths the start left to a thread of their own, and how each stands.
#[derive(Debug, Default)]
pub struct Registry {
    items: Mutex<Vec<(String, String, Standing)>>,
}

impl Registry {
    fn set(&self, path: &str, fstype: &str, s: Standing) {
        let mut items = self.items.lock().unwrap_or_else(PoisonError::into_inner);
        match items.iter_mut().find(|i| i.0 == path) {
            Some(i) => i.2 = s,
            None => items.push((path.to_owned(), fstype.to_owned(), s)),
        }
    }

    /// One line for each path not marked, saying why not, for the status.
    pub fn lines(&self) -> Vec<String> {
        let items = self.items.lock().unwrap_or_else(PoisonError::into_inner);
        items
            .iter()
            .filter_map(|(path, fstype, s)| match s {
                Standing::Marked => None,
                Standing::Pending => Some(format!("{path}: not marked yet, since it is on a {fstype} file system, which has not answered")),
                Standing::Failed(why) => Some(format!("{path}: could not be marked, since {why}")),
            })
            .collect()
    }

    /// How many paths were left to threads, marked or not.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.items.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// What a thread of its own, for a path on a share, says of how it stands.
pub struct Reporter {
    registry: Arc<Registry>,
    path: String,
    fstype: String,
}

impl Reporter {
    pub fn marked(&self) {
        self.registry.set(&self.path, &self.fstype, Standing::Marked);
    }

    pub fn failed(&self, why: &str) {
        self.registry.set(&self.path, &self.fstype, Standing::Failed(why.to_owned()));
    }
}

/// Leave `path`, which lies on a `fstype` share, to a thread of its own,
/// which runs `steps` and may wait for ever: the path is pending until it
/// says otherwise, and this returns at once.
pub fn defer(registry: &Arc<Registry>, path: &str, fstype: &str, steps: impl FnOnce(&Reporter) + Send + 'static) -> io::Result<()> {
    registry.set(path, fstype, Standing::Pending);
    let reporter = Reporter { registry: Arc::clone(registry), path: path.to_owned(), fstype: fstype.to_owned() };
    match std::thread::Builder::new().name("share-mark".into()).spawn(move || steps(&reporter)) {
        Ok(_) => Ok(()),
        Err(e) => {
            registry.set(path, fstype, Standing::Failed(format!("a thread could not be made: {e}")));
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Condvar;
    use std::sync::atomic::AtomicBool;

    const TABLE: &str = "\
24 1 8:2 / / rw - ext4 /dev/sda2 rw
25 24 0:40 / /home rw - nfs4 nas:/home rw
26 24 0:41 / /mnt/win rw - cifs //w/s rw
27 24 0:42 / /mnt/ssh rw - fuse.sshfs d@b:/ rw
28 24 8:17 / /media/usb rw - vfat /dev/sdb1 rw
29 24 8:33 / /media/ntfs rw - fuseblk /dev/sdc1 rw
30 24 0:43 / /sys/fs/fuse/connections rw - fusectl none rw
31 25 0:44 / /home/dev/local rw - ext4 /dev/sdd1 rw
";

    fn table() -> Table {
        Table::from_bytes(TABLE.as_bytes())
    }

    /// A file system that is a map, which says what it was asked.
    struct Fake {
        entries: HashMap<String, Kind>,
        links: HashMap<String, String>,
        asked: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(dirs: &[&str], links: &[(&str, &str)], others: &[&str]) -> Fake {
            let mut entries: HashMap<String, Kind> = HashMap::new();
            for d in dirs {
                entries.insert((*d).to_owned(), Kind::Dir);
            }
            for o in others {
                entries.insert((*o).to_owned(), Kind::Other);
            }
            let mut l = HashMap::new();
            for (from, to) in links {
                entries.insert((*from).to_owned(), Kind::Link);
                l.insert((*from).to_owned(), (*to).to_owned());
            }
            Fake { entries, links: l, asked: Mutex::new(Vec::new()) }
        }
    }

    impl Fs for Fake {
        fn kind(&self, path: &str) -> io::Result<Kind> {
            self.asked.lock().expect("lock").push(path.to_owned());
            self.entries.get(path).copied().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }

        fn read_link(&self, path: &str) -> io::Result<String> {
            self.asked.lock().expect("lock").push(format!("readlink {path}"));
            self.links.get(path).cloned().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    /// Which file systems wait for a server: the shares, FUSE's, and `fuseblk`'s
    /// disks, and no other.
    #[test]
    fn the_types_that_wait_for_a_server_are_the_shares_and_fuse_and_no_other() {
        for t in ["nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs", "fuse.sshfs", "fuse.s3fs", "fuse", "fuseblk", "ceph", "gpfs", "ocfs2"] {
            assert!(waits_on_a_server(t), "{t}");
        }
        for t in ["ext4", "xfs", "btrfs", "vfat", "tmpfs", "proc", "fusectl", "overlay", "squashfs", "exfat", "ntfs3", ""] {
            assert!(!waits_on_a_server(t), "{t}");
        }
    }

    /// A path is held by the mount with the longest point, the later of two
    /// at one point, and is on a share by that mount's type alone.
    #[test]
    fn a_path_is_on_a_share_by_the_type_of_the_mount_that_holds_it() {
        let t = table();
        assert_eq!(t.holder("/home/dev/.ssh").map(|m| m.id), Some(25));
        assert_eq!(t.holder("/home/dev/local/x").map(|m| m.id), Some(31), "a local mount in a share's folder takes its folders back");
        assert_eq!(t.holder("/homeless").map(|m| m.id), Some(24), "a name that only begins as a mount point");
        assert!(t.on_share("/home/dev/.ssh") && t.on_share("/home") && t.on_share("/mnt/win/x") && t.on_share("/mnt/ssh") && t.on_share("/media/ntfs/a"));
        assert!(!t.on_share("/home/dev/local/x") && !t.on_share("/media/usb/a") && !t.on_share("/etc") && !t.on_share("/sys/fs/fuse/connections"));
        let hidden = Table::from_bytes(b"24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / /mnt/x rw - nfs4 n:/ rw\n26 24 8:3 / /mnt/x rw - ext4 /dev/b rw\n");
        assert!(!hidden.on_share("/mnt/x/a"), "the later mount hides the earlier");
        assert!(!Table::default().on_share("/home"), "no table: nothing is taken for a share");
        assert_eq!(t.type_of("/home/a"), "nfs4");
    }

    /// A path on local file systems is its real path, a link followed by
    /// hand, whether the last name is a folder or not, and what is missing is
    /// gone.
    #[test]
    fn a_local_path_is_placed_by_following_each_link_by_hand() {
        let fs = Fake::new(&["/etc", "/etc/sibling", "/data", "/data/real", "/var"], &[("/etc/link", "../data/real"), ("/etc/near", "sibling"), ("/var/abs", "/data"), ("/var/up", "..")], &["/etc/passwd"]);
        let t = table();
        assert_eq!(place(&t, &fs, "/etc"), Placed::Local { real: "/etc".into(), dir: true });
        assert_eq!(place(&t, &fs, "/etc/link"), Placed::Local { real: "/data/real".into(), dir: true });
        assert_eq!(place(&t, &fs, "/etc/near"), Placed::Local { real: "/etc/sibling".into(), dir: true }, "a link to a name beside it leads from its own folder");
        assert_eq!(place(&t, &fs, "/var/abs/real"), Placed::Local { real: "/data/real".into(), dir: true });
        assert_eq!(place(&t, &fs, "/var/up/etc"), Placed::Local { real: "/etc".into(), dir: true });
        assert_eq!(place(&t, &fs, "/etc/passwd"), Placed::Local { real: "/etc/passwd".into(), dir: false });
        assert_eq!(place(&t, &fs, "/etc/passwd/x"), Placed::Gone, "a file where a folder is needed");
        assert_eq!(place(&t, &fs, "/nope"), Placed::Gone);
        assert_eq!(place(&t, &fs, "relative/path"), Placed::Gone);
        assert_eq!(place(&t, &fs, "/"), Placed::Local { real: "/".into(), dir: true });
        assert_eq!(place(&t, &fs, "/etc/../data/./real"), Placed::Local { real: "/data/real".into(), dir: true });
        let looped = Fake::new(&[], &[("/a", "/b"), ("/b", "/a")], &[]);
        assert_eq!(place(&t, &looped, "/a"), Placed::Gone, "a loop of links ends");
    }

    /// A path on a share, or through a link to one, is never looked at: no
    /// call is made on it or on anything below it, however it is reached. The
    /// stand-in file system records every call, and the share's names are not
    /// among them.
    #[test]
    fn no_call_is_made_on_a_share_or_through_a_link_to_one() {
        let fs = Fake::new(&["/etc", "/data", "/mnt", "/var", "/media"], &[("/etc/nas", "/mnt/win/share"), ("/var/rel", "../mnt/ssh"), ("/data/home", "/home/dev")], &[]);
        let t = table();
        assert_eq!(place(&t, &fs, "/home/dev"), Placed::Share("/home/dev".into()));
        assert_eq!(place(&t, &fs, "/home"), Placed::Share("/home".into()), "the mount point itself");
        assert_eq!(place(&t, &fs, "/mnt/win/a/b"), Placed::Share("/mnt/win/a/b".into()));
        assert_eq!(place(&t, &fs, "/etc/nas/x"), Placed::Share("/mnt/win/share/x".into()), "through a link");
        assert_eq!(place(&t, &fs, "/var/rel/z"), Placed::Share("/mnt/ssh/z".into()), "through a relative link");
        assert_eq!(place(&t, &fs, "/data/home/.ssh"), Placed::Share("/home/dev/.ssh".into()), "a link in a local folder to a home on a share");
        assert_eq!(place(&t, &fs, "/media/ntfs/x"), Placed::Share("/media/ntfs/x".into()), "fuseblk's daemon may wait");
        let asked = fs.asked.lock().expect("lock").clone();
        for a in &asked {
            let p = a.trim_start_matches("readlink ");
            assert!(!t.on_share(p), "a call was made on {a}, which is on a share");
        }
        assert!(asked.contains(&"/etc/nas".to_owned()) && asked.contains(&"readlink /etc/nas".to_owned()), "the link itself, local, was read: {asked:?}");
    }

    /// A folder is local where the table puts it on local file systems, and
    /// not a file, not a path that is not there, and not a share's, nor one
    /// reached through a link to a share.
    #[test]
    fn only_a_folder_on_local_file_systems_is_local() {
        let dir = std::env::temp_dir().join(format!("guard-shares-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("home")).expect("a folder");
        let dir = std::fs::canonicalize(&dir).expect("a real path");
        std::fs::write(dir.join("file"), "x").expect("a file");
        let d = dir.to_string_lossy().into_owned();
        std::os::unix::fs::symlink(format!("{d}/nas/x"), dir.join("to-nas")).expect("a link");
        let t = Table::from_bytes(format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {d}/nas rw - nfs4 n:/ rw\n").as_bytes());
        assert!(is_local_dir(&t, &format!("{d}/home")), "a folder");
        assert!(!is_local_dir(&t, &format!("{d}/file")), "a file");
        assert!(!is_local_dir(&t, &format!("{d}/nowhere")), "not there");
        assert!(!is_local_dir(&t, &format!("{d}/nas")) && !is_local_dir(&t, &format!("{d}/nas/x")), "a share's");
        assert!(!is_local_dir(&t, &format!("{d}/to-nas")), "through a link to a share");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The start function's own text: from its first line to the first end of
    /// the worker's busy stretch.
    fn start_text() -> &'static str {
        include_str!("daemon.rs").split("pub fn run(config: Config) -> i32 {").nth(1).and_then(|r| r.split("\n    watchdog.end();").next()).expect("the start function")
    }

    /// What answers an open exists before the first mark that makes one
    /// wait: the watchdog that answers at once, the reader, the watchdog's own
    /// thread and the overseer that ends the daemon, in that order, and then
    /// the marks, then what is left to threads, then R-027's thread, then the
    /// volumes' follower. Read from the order of the start function's text.
    #[test]
    fn the_start_has_what_answers_an_open_before_its_first_mark() {
        let start = start_text();
        let at = |text: &str| {
            assert_eq!(start.matches(text).count(), 1, "{text}");
            start.find(text).expect("found")
        };
        let order = [
            at("Watchdog::starting(config.deadline)"),
            at(".name(\"reader\".into())"),
            at(".name(\"watchdog\".into())"),
            at(".name(\"overseer\".into())"),
            at("// The marks. From here every open they cover waits for an answer."),
            at("group.mark_filesystem(&p, mask)"),
            at("group.mark_inode(p, FAN_OPEN_PERM | FAN_EVENT_ON_CHILD)"),
            at("crate::shares::defer(&unmarked, &path, &fstype, steps)"),
            at(".name(\"mounts\".into())"),
            at("crate::volfollow::spawn("),
        ];
        assert!(order.windows(2).all(|w| w[0] < w[1]), "the start's order is not as it must be: {order:?}");
        // The first mark that makes an open wait is after the overseer, whatever
        // the marks: the notification group's marks make none wait.
        let overseer = order[3];
        for mark in ["group.mark_filesystem(", "group.mark_inode(", "mark_checked(", "mark_filesystem_fd("] {
            for (i, _) in start.match_indices(mark) {
                assert!(i > overseer || start[..i].rfind("\n").is_some_and(|nl| start[nl..i].contains("//")), "{mark} at {i} is before the overseer");
            }
        }
    }

    /// The start places each path by the table before it asks anything of
    /// it: no call that looks at a path, other than a fixed one of the
    /// machine's own, is made but through a place the table gave, and every
    /// mark, walk and scan of a path given to the start has the placing before
    /// it. The calls that can be made on a path of the start are counted, and
    /// each is shown to have its placing within a few lines before it, or to
    /// be one that is given only paths already placed.
    #[test]
    fn the_start_asks_no_path_of_a_share() {
        let start = start_text();
        for banned in [".is_dir()", "canonicalize(", "symlink_metadata(", "std::fs::metadata("] {
            assert!(!start.contains(banned), "the start has {banned}: a call that looks at a path");
        }
        let without_proc = start.replace("std::path::Path::new(\"/proc/self/loginuid\").exists()", "");
        assert!(!without_proc.contains(".exists()"), "the start has .exists()");
        let lines: Vec<&str> = start.lines().collect();
        let before = |i: usize| lines[i.saturating_sub(8)..=i].join("\n");
        let mut seen = 0;
        for (i, l) in lines.iter().enumerate() {
            if l.trim_start().starts_with("//") {
                continue;
            }
            if l.contains("group.mark_filesystem(&p, mask)") || l.contains("group.mark_inode(&p, FAN_OPEN_EXEC_PERM)") || l.contains("group.mark_inode(p, FAN_OPEN_PERM | FAN_EVENT_ON_CHILD)") {
                assert!(before(i).contains("crate::shares::place(&table"), "a mark with no placing before it: {l}");
                seen += 1;
            }
            if l.contains("notify.mark_filesystem(p)") {
                assert!(before(i).contains("is_local_dir(&table, p)"), "a notification mark with no placing before it: {l}");
                seen += 1;
            }
        }
        assert_eq!(seen, 4, "a mark of a path was added or removed: it needs its placing");
        // The walks of a home are given the table.
        assert_eq!(start.matches("scan_homes(&homes, &index, &idents, &group, config.marks, &crate::shares::Guard::of(table.clone()))").count(), 1);
        assert_eq!(start.matches("scan_homes(&one, &index, &idents, &group, marks, &crate::shares::Guard::read())").count(), 1, "the rescan reads the table afresh, for each home alone");
        assert_eq!(start.matches("scan_system(system_on, &index, &idents, &group, marks, &crate::shares::Guard::read(), &places)").count(), 1, "and for the system's folders");
        assert_eq!(start.matches("rescan_pass(&mut passes, ").count() + start.matches("rescan_pass(passes, ").count(), 4, "each kind of pass of the rescan is bounded by its own key");
        assert_eq!(start.matches("&walk_guard)").count(), 2, "the walks of the places and of the homes' files");
        assert_eq!(start.matches("crate::agent_walk::walk(&homes, &elsewhere, &table, ").count(), 1, "and that of the agents' programs");
        let programs = include_str!("agent_walk.rs").split("#[cfg(test)]").next().expect("its code");
        assert_eq!((programs.matches("walk_places(").count(), programs.matches(", known, &guard)").count()), (2, 2), "each with the table's guard");
        // The homes, the real homes and the closed paths are placed, not looked at.
        for placed in ["let (homes, shared_homes) = homes_placed(&config, &table)", "= reads_homes_placed(&config, &table)"] {
            assert_eq!(start.matches(placed).count(), 1, "{placed}");
        }
        assert!(start.contains("with_real_paths(&config.closed, |p| match crate::shares::place(&table"));
        // R-027's pass is the first turn of its own thread, never the start's.
        assert_eq!(start.matches("mark_suid_mounts(").count(), 1, "one call, in the thread");
        assert!(start.find("mark_suid_mounts(").expect("call") > start.find(".name(\"mounts\".into())").expect("thread"), "R-027's marks are made by the mounts thread alone");
        assert_eq!(start.matches("read_from_start(").count(), 1, "the table is read in that thread alone");
        let daemon = include_str!("daemon.rs");
        assert!(!daemon.lines().any(|l| l.contains("Path::new(") && l.contains(".is_dir()")), "daemon.rs looks at a path with is_dir");
        assert_eq!(daemon.matches("selfprotect::open_mount(").count(), 1, "the only open of a mount is the one `mark_device` makes");
        let device = daemon.split("fn mark_device(").nth(1).and_then(|r| r.split("\n}\n").next()).expect("mark_device");
        assert!(device.contains("selfprotect::open_mount("));
        let pass = daemon.split("fn mark_suid_mounts(").nth(1).and_then(|r| r.split("\n}\n").next()).expect("mark_suid_mounts");
        assert!(pass.contains("attempts.call(dev, SUID_MARK_WITHIN, move || mark_device(") && !pass.contains("open_mount(") && !pass.contains("mark_filesystem"), "each device is marked by a call that is left behind");
        // A home on a share is left to a thread: scanned there, never in the start.
        assert!(start.contains("home_later(&h, &idx, &ids, &g, marks, mask, &l, r)"));
        let outside = include_str!("outside/run.rs");
        assert!(!outside.contains("std::fs::canonicalize(p)"), "the BPF start looks at the closed paths with canonicalize");
    }

    /// A file system that never answers is never asked: placing the homes, the
    /// closed paths and the marks' paths of a start whose shares hang, among
    /// them through a link, ends at once, however many are on a share, and
    /// each is a share. The stand-in blocks for ever on any path on a share,
    /// so a call made on one fails this by hanging.
    #[test]
    fn placing_the_paths_of_a_start_whose_shares_hang_asks_none_of_them() {
        struct Hung(Table);
        impl Fs for Hung {
            fn kind(&self, path: &str) -> io::Result<Kind> {
                if self.0.on_share(path) {
                    std::thread::sleep(Duration::from_secs(3600));
                }
                Ok(if path.ends_with("link") { Kind::Link } else { Kind::Dir })
            }

            fn read_link(&self, path: &str) -> io::Result<String> {
                if self.0.on_share(path) {
                    std::thread::sleep(Duration::from_secs(3600));
                }
                Ok("/home/dev/.aws".to_owned())
            }
        }
        let t = table();
        let (tx, rx) = mpsc::channel();
        let t2 = t.clone();
        std::thread::spawn(move || {
            let fs = Hung(t2.clone());
            let placed: Vec<Placed> = ["/home/dev", "/home/dev/.ssh", "/mnt/win/data", "/mnt/ssh", "/etc/link", "/media/ntfs/x", "/home"].iter().map(|p| place(&t2, &fs, p)).collect();
            let _ = tx.send(placed);
        });
        let placed = rx.recv_timeout(Duration::from_secs(5)).expect("placing hung on a share");
        assert!(matches!(placed[0], Placed::Share(_)) && matches!(placed[1], Placed::Share(_)) && matches!(placed[2], Placed::Share(_)) && matches!(placed[3], Placed::Share(_)), "{placed:?}");
        assert_eq!(placed[4], Placed::Share("/home/dev/.aws".into()), "a local link that leads to a home on a share");
        assert!(matches!(placed[5], Placed::Share(_)) && matches!(placed[6], Placed::Share(_)));
    }

    /// Placing is quick: a start with a thousand paths, each through a link,
    /// places them all in well under a second, over a stand-in file system.
    #[test]
    fn placing_a_thousand_paths_takes_no_time_worth_the_name() {
        let fs = Fake::new(&["/etc", "/data", "/data/real", "/media"], &[("/etc/link", "../data/real")], &[]);
        let t = table();
        let began = std::time::Instant::now();
        for i in 0..1000 {
            let p = if i % 2 == 0 { "/etc/link".to_owned() } else { format!("/home/dev{i}") };
            assert!(matches!(place(&t, &fs, &p), Placed::Local { .. } | Placed::Share(_)));
        }
        let took = began.elapsed();
        eprintln!("placed 1000 paths in {took:?}");
        assert!(took < Duration::from_secs(1), "{took:?}");
    }

    /// What a walk may look at is by the table: a path on a share is not
    /// allowed, a link that leads to one is named, and none of it is looked
    /// at to say so.
    #[test]
    fn a_guard_allows_what_is_not_on_a_share_and_names_a_link_that_leads_to_one() {
        let dir = std::env::temp_dir().join(format!("guard-shares-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("local")).expect("a folder");
        let dir = std::fs::canonicalize(&dir).expect("a real path");
        let d = dir.to_string_lossy().into_owned();
        std::os::unix::fs::symlink(format!("{d}/share/x"), dir.join("to-share")).expect("a link");
        std::os::unix::fs::symlink(dir.join("local"), dir.join("to-local")).expect("a link");
        std::os::unix::fs::symlink(dir.join("nowhere"), dir.join("dangling")).expect("a link");
        let g = Guard::of(Table::from_bytes(format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {d}/share rw - nfs4 n:/ rw\n").as_bytes()));
        assert!(g.allows(&format!("{d}/local")) && !g.allows(&format!("{d}/share")) && !g.allows(&format!("{d}/share/deep/er")));
        assert!(g.leads_to_share(&format!("{d}/to-share")), "a link to a share");
        assert!(!g.leads_to_share(&format!("{d}/to-local")) && !g.leads_to_share(&format!("{d}/dangling")), "a link to a local folder, and one to nothing");
        assert!(Guard::none().allows("/home") && !Guard::none().leads_to_share("/nonexistent"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A call that does not answer is left behind: the caller gets its word in
    /// time, the key is held until the call ends, another key goes on, and the
    /// room it held is given back.
    #[test]
    fn a_call_that_does_not_answer_is_left_behind_and_asked_once() {
        let at = Attempts::new(2);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let g = Arc::clone(&gate);
        let began = std::time::Instant::now();
        let first = at.call("/mnt/nas", Duration::from_millis(60), move || {
            let (m, c) = &*g;
            let mut open = m.lock().expect("lock");
            while !*open {
                open = c.wait(open).expect("wait");
            }
            7
        });
        assert!(matches!(first, Outcome::Waited), "{first:?}");
        assert!(began.elapsed() < Duration::from_secs(2), "the caller waited for the share: {:?}", began.elapsed());
        assert_eq!(at.outstanding(), 1);
        assert!(matches!(at.call("/mnt/nas", Duration::from_millis(10), || 1), Outcome::StillOut), "the same mount is not asked again while one call is out");
        assert!(matches!(at.call("/mnt/other", Duration::from_millis(500), || 5), Outcome::Done(5)), "another mount goes on");
        let g2 = Arc::clone(&gate);
        let second = at.call("/mnt/b", Duration::from_millis(20), move || {
            let (m, c) = &*g2;
            let mut open = m.lock().expect("lock");
            while !*open {
                open = c.wait(open).expect("wait");
            }
        });
        assert!(matches!(second, Outcome::Waited));
        assert!(matches!(at.call("/mnt/c", Duration::from_millis(10), || 1), Outcome::NoRoom), "no more than the room");
        *gate.0.lock().expect("lock") = true;
        gate.1.notify_all();
        for _ in 0..200 {
            if at.outstanding() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(at.outstanding(), 0, "the room is given back when the calls end");
        assert!(matches!(at.call("/mnt/nas", Duration::from_millis(500), || 9), Outcome::Done(9)), "and the key is free again");
        assert!(matches!(at.call("/mnt/d", Duration::from_millis(500), || -> u8 { panic!("the call fails") }), Outcome::Died));
        for _ in 0..200 {
            if at.outstanding() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(at.outstanding(), 0, "a call that panicked gives its room back too");
    }

    /// A scan pass that waits for ever, on a path swapped for a mount that does
    /// not answer, holds the caller for the time it is given and its key
    /// alone: the others go on, it is said once and not asked again, and it is
    /// said once when it answers again.
    #[test]
    fn a_pass_that_does_not_answer_holds_its_key_alone_and_is_said_once() {
        let mut p = Passes::new(4);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let wait = |gate: &Arc<(Mutex<bool>, Condvar)>| {
            let g = Arc::clone(gate);
            move || {
                let (m, c) = &*g;
                let mut open = m.lock().expect("lock");
                while !*open {
                    open = c.wait(open).expect("wait");
                }
                3
            }
        };
        let within = Duration::from_millis(60);
        assert_eq!(p.run("/home/a", within, || 1), (Some(1), None), "a pass that answers says nothing");
        let began = std::time::Instant::now();
        let (answer, line) = p.run("/home/b", within, wait(&gate));
        assert!(answer.is_none() && began.elapsed() < Duration::from_secs(2), "the caller is held for the time it is given: {:?}", began.elapsed());
        assert_eq!(line.as_deref(), Some("/home/b: did not answer in 1 s, and is not asked again until it does"));
        assert_eq!(p.outstanding(), 1);
        assert_eq!(p.run("/home/b", within, || 9), (None, None), "not asked again, and nothing more said");
        assert_eq!(p.run("/home/b", within, || 9), (None, None));
        assert_eq!(p.outstanding(), 1, "no thread made for it again");
        assert_eq!(p.run("/home/a", within, || 2), (Some(2), None), "another key goes on");
        *gate.0.lock().expect("lock") = true;
        gate.1.notify_all();
        for _ in 0..200 {
            if p.outstanding() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(p.run("/home/b", Duration::from_millis(500), || 4), (Some(4), Some("/home/b: answers again".to_owned())), "said when it answers again");
        assert_eq!(p.run("/home/b", Duration::from_millis(500), || 5), (Some(5), None), "and once");
    }

    /// A path left to a thread is pending at once, however long the thread
    /// waits, says what it waits for, and is marked when the thread says so;
    /// one that failed says why; and the lines are none once all are marked.
    #[test]
    fn a_path_on_a_share_is_left_to_a_thread_and_said_until_it_is_marked() {
        let reg = Arc::new(Registry::default());
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let g = Arc::clone(&gate);
        let began = std::time::Instant::now();
        defer(&reg, "/home/dev", "nfs4", move |r| {
            let (m, c) = &*g;
            let mut open = m.lock().expect("lock");
            while !*open {
                open = c.wait(open).expect("wait");
            }
            drop(open);
            r.marked();
        })
        .expect("a thread");
        assert!(began.elapsed() < Duration::from_secs(1), "the start waited for the share");
        assert_eq!(reg.lines(), ["/home/dev: not marked yet, since it is on a nfs4 file system, which has not answered"]);
        defer(&reg, "/mnt/x", "cifs", |r| r.failed("Permission denied")).expect("a thread");
        for _ in 0..200 {
            if reg.lines().len() == 2 && reg.lines().iter().any(|l| l.contains("could not be marked")) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(reg.lines().contains(&"/mnt/x: could not be marked, since Permission denied".to_owned()), "{:?}", reg.lines());
        *gate.0.lock().expect("lock") = true;
        gate.1.notify_all();
        let done = AtomicBool::new(false);
        for _ in 0..200 {
            if reg.lines() == ["/mnt/x: could not be marked, since Permission denied"] {
                done.store(true, Ordering::Relaxed);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(done.load(Ordering::Relaxed), "{:?}", reg.lines());
        assert_eq!(reg.len(), 2);
    }
}
