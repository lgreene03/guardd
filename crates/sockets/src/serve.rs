//! A daemon's own Unix-domain socket, made safely before it is served:
//! bound in a slot's folder no one else can reach, given its final mode
//! there, then moved to its public path by one rename.

use std::ffi::{CString, OsStr};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// Who may connect to a socket once it is at its public path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Every local account, mode 0666: what each is shown depends on who
    /// it is.
    Anyone,
    /// The daemon's own account alone, mode 0600: root's, for a root daemon.
    Owner,
}

impl Reach {
    fn mode(self) -> u32 {
        match self {
            Reach::Anyone => 0o666,
            Reach::Owner => 0o600,
        }
    }
}

/// The folder beside a socket that holds each slot's own.
const SLOTS: &str = "slots";

/// The longest a daemon's `listen`s wait, in all, for others in their slots
/// to finish their moves: [`listen`] gives each this long, and a daemon
/// that listens on several sockets at its start gives them one deadline
/// ([`listen_until`]), so that a lock another holds delays it no more.
pub const SLOT_WAIT: Duration = Duration::from_secs(1);

/// Listen at `path`. The socket is bound in `slot`'s folder, `slots/SLOT`
/// beside `path`, which no one else can reach, given `reach`'s mode there,
/// and only then moved to `path` by one rename, over any socket there. So
/// while a `listen` replaces a socket, a client never finds `path` empty,
/// nor a socket there of any other mode: the old socket answers until the
/// rename, and its listener keeps the connections it has queued. That is
/// this function's alone: a daemon that removes its socket at its stop
/// leaves `path` empty until the next `listen`. Two daemons, each in a slot of its own, never
/// take each other's socket before it is moved, and two `listen`s in one
/// slot take turns by the slot's lock, `slots/SLOT.lock`. Once the socket
/// is moved it checks that `path` holds it and fails if not; a socket moved
/// over it after that check is not seen.
///
/// It gives the listener and the socket's volume and inode, read in its
/// slot before the move, by which a daemon knows its own socket at its stop
/// whatever another has since moved to `path`.
///
/// The socket's folder is made if it is not there. An existing one is used
/// only if it is this user's (root's, for the daemon) and no one else can
/// write it, a slot's folders only if no one else can reach them, and their
/// permissions are never changed. Anything at `path` but a socket is
/// refused.
pub fn listen(path: &Path, slot: &str, reach: Reach) -> io::Result<(UnixListener, (u64, u64))> {
    listen_until(path, slot, reach, Instant::now() + SLOT_WAIT)
}

/// [`listen`], waiting for another `listen` in the slot until `until` at
/// most.
pub fn listen_until(path: &Path, slot: &str, reach: Reach, until: Instant) -> io::Result<(UnixListener, (u64, u64))> {
    listen_then(path, slot, reach, until, |_| ())
}

/// A point in [`listen_then`] where something else may change the files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// A lock held past the deadline is replaced, before the name is
    /// checked: where another's rename may come.
    Replaced,
    /// The socket is bound in its slot, before its mode is given.
    Bound,
    /// The socket is moved to its path, before the path is checked: where
    /// another daemon's rename may come.
    Moved,
}

/// [`listen_until`], calling `step` at each [`Step`].
fn listen_then(path: &Path, slot: &str, reach: Reach, until: Instant, mut step: impl FnMut(Step)) -> io::Result<(UnixListener, (u64, u64))> {
    let dir = path.parent().ok_or_else(|| io::Error::other("the socket path has no folder"))?;
    let name = path.file_name().ok_or_else(|| io::Error::other("the socket path has no name"))?;
    if slot.is_empty() || !slot.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(io::Error::other(format!("{slot:?} is not a slot's name")));
    }
    folder(dir, 0o755)?;
    socket_or_nothing(path)?;
    let slots = dir.join(SLOTS);
    folder(&slots, 0o700)?;
    let _turn = hold(&slots.join(format!("{slot}.lock")), until, &mut step)?;
    let at = slots.join(slot);
    folder(&at, 0o700)?;
    let here = open_folder(&at)?;
    let at = at.join(name);
    // Left by a run of this slot that ended before its move.
    if socket_or_nothing(&at)? {
        fs::remove_file(&at)?;
    }
    let listener = UnixListener::bind(&at)?;
    let moved = socket_id(&at).and_then(|id| {
        step(Step::Bound);
        chmod_in(&here, name, reach.mode())?;
        // A link takes a mode as a socket does, so the slot must still hold
        // the socket just bound before anything is moved.
        if socket_id(&at).ok() != Some(id) {
            return Err(io::Error::other(format!("{} no longer holds the socket bound there", at.display())));
        }
        fs::rename(&at, path)?;
        step(Step::Moved);
        Ok(id)
    });
    let id = match moved {
        Ok(id) => id,
        Err(e) => {
            let _ = fs::remove_file(&at);
            return Err(e);
        }
    };
    // Another daemon's rename from a slot of its own may have come between.
    match fs::symlink_metadata(path) {
        Ok(m) if (m.dev(), m.ino()) == id => Ok((listener, id)),
        _ => Err(io::Error::other(format!("{} no longer holds the socket moved there", path.display()))),
    }
}

/// The path [`listen`] moves a socket bound at `bound` to, if `bound` is of
/// a slot's form, `DIR/slots/SLOT/NAME`: `DIR/NAME`. A listing names a
/// moved socket by the path it was bound at.
pub fn moved_to(bound: &str) -> Option<String> {
    let (rest, name) = bound.rsplit_once('/')?;
    let (rest, slot) = rest.rsplit_once('/')?;
    let dir = rest.strip_suffix(SLOTS)?.strip_suffix('/')?;
    let slot_named = !slot.is_empty() && slot.bytes().all(|b| b.is_ascii_alphanumeric());
    (slot_named && !name.is_empty()).then(|| format!("{dir}/{name}"))
}

/// The slot's lock file, locked for this `listen` alone until dropped, once
/// any other `listen` in the slot has finished, waiting until `until` at
/// most. Only the slots' own folder, root's alone for a daemon, holds it,
/// and no session may open anything there while self-protection runs
/// (R-008). Nothing refuses it while it does not: at every start of
/// `guardd`, until its clients subscribe, this start's own included, and
/// in an upgrade's gap. A lock still held at `until` is replaced by a fresh
/// one, once: only one run of a daemon starts in its slot, so the holder
/// can only be a descriptor kept from such a time, which then holds a lock
/// no `listen` uses. The fresh lock is held from the moment it exists, so
/// nothing can take it first. `step` is called at [`Step::Replaced`].
fn hold(lock: &Path, until: Instant, step: &mut impl FnMut(Step)) -> io::Result<fs::File> {
    let started = *STARTED.get_or_init(SystemTime::now);
    loop {
        let mut f = lock_file(lock)?;
        if !locked_by(&f, until)? {
            f = fresh_lock(lock)?;
            step(Step::Replaced);
        }
        // Another `listen` may have replaced the lock while this one waited.
        let mine = f.metadata().map(|m| (m.dev(), m.ino()))?;
        if fs::symlink_metadata(lock).is_ok_and(|m| (m.dev(), m.ino()) == mine) {
            sweep(lock, started);
            return Ok(f);
        }
        // A replacement comes only past `until`, so this ends the rounds
        // after one.
        if Instant::now() >= until {
            return Err(io::Error::other(format!("{} is held by another listen", lock.display())));
        }
    }
}

/// When this run first took a slot's lock. Names beside a lock older than
/// that are a run's that has ended, never this one's.
static STARTED: OnceLock<SystemTime> = OnceLock::new();

/// Remove, as far as it can, what a run that ended before `started` left
/// beside `lock` under its names, `LOCK.*`: a fresh lock it never moved
/// into place, or what it moved aside.
fn sweep(lock: &Path, started: SystemTime) {
    let (Some(dir), Some(name)) = (lock.parent(), lock.file_name()) else {
        return;
    };
    let mut prefix = name.to_owned();
    prefix.push(".");
    let Ok(names) = fs::read_dir(dir) else {
        return;
    };
    for e in names.flatten() {
        if !e.file_name().as_bytes().starts_with(prefix.as_bytes()) {
            continue;
        }
        let path = e.path();
        if let Ok(m) = fs::symlink_metadata(&path)
            && m.modified().is_ok_and(|t| t < started)
        {
            let _ = if m.is_dir() { fs::remove_dir_all(&path) } else { fs::remove_file(&path) };
        }
    }
}

/// Lock `f` for this descriptor alone, trying until `until`: false if
/// another holds it then.
fn locked_by(f: &fs::File, until: Instant) -> io::Result<bool> {
    loop {
        // SAFETY: flock on a descriptor `f` owns, for the length of the call.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::WouldBlock {
            return Err(e);
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// The lock at `lock`, opened: made there if nothing is, so that `listen`s
/// making it at once share it; the file there if it is a sound lock
/// ([`sound_lock`]); else a fresh one moved over whatever stands there. Only
/// a plain file is ever opened, so no node there can hold the open itself.
/// Two `listen`s that both meet a lock that is not sound may each move one
/// there and both go ahead, which only a lock planted by root can bring.
fn lock_file(lock: &Path) -> io::Result<fs::File> {
    // Another `listen` may lock a file this one has just made before its
    // O_EXLOCK does, which fails the open as if the lock were held: the lock
    // is there either way, to wait for.
    match new_lock(lock) {
        Err(e) if matches!(e.kind(), io::ErrorKind::AlreadyExists | io::ErrorKind::WouldBlock) => {}
        made => return made,
    }
    // An access control list could let another account open it whatever its
    // mode; one that cannot be read counts as one.
    if fs::symlink_metadata(lock).is_ok_and(|m| m.file_type().is_file())
        && let Ok(f) = open_lock(lock)
        && f.metadata().is_ok_and(|m| sound_lock(&m, euid()))
        && crate::has_acl(&f) == Ok(false)
    {
        return Ok(f);
    }
    fresh_lock(lock)
}

/// A lock made at `lock`, which must name nothing, held by this descriptor
/// from the moment it exists.
fn new_lock(lock: &Path) -> io::Result<fs::File> {
    let f = fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).custom_flags(LOCK_FLAGS | MADE_LOCKED).open(lock)?;
    // Elsewhere the lock is taken just after the open, which no other
    // `listen` can beat to a file only just made.
    if MADE_LOCKED == 0 && !locked_by(&f, Instant::now())? {
        return Err(io::Error::other(format!("{} was taken as it was made", lock.display())));
    }
    Ok(f)
}

/// macOS takes the lock in the open that makes the file.
#[cfg(target_os = "macos")]
const MADE_LOCKED: i32 = libc::O_EXLOCK;
#[cfg(not(target_os = "macos"))]
const MADE_LOCKED: i32 = 0;

/// The flags every lock is opened with: never through a link, never waiting
/// on the open, never taking a terminal, and closed at an exec.
const LOCK_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;

/// An existing lock, opened to read, which is all `flock` needs.
fn open_lock(lock: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new().read(true).custom_flags(LOCK_FLAGS).open(lock)
}

/// Whether a lock file is `me`'s alone: a plain file of `me`'s that gives
/// no one else any access, as one made 0600 does whatever the umask, with
/// no other name through which another could hold it, and no flag, such as
/// `uchg`, that would stop its replacement.
fn sound_lock(m: &fs::Metadata, me: u32) -> bool {
    m.file_type().is_file() && m.uid() == me && m.mode() & 0o077 == 0 && m.nlink() == 1 && flags(m) == 0
}

/// A file's flags, as `chflags` sets them.
#[cfg(target_os = "macos")]
fn flags(m: &fs::Metadata) -> u32 {
    std::os::macos::fs::MetadataExt::st_flags(m)
}

/// Elsewhere a file has none.
#[cfg(not(target_os = "macos"))]
fn flags(_: &fs::Metadata) -> u32 {
    0
}

/// A name of its own beside `lock`, `SLOT.lock.PID.N`.
fn beside(lock: &Path) -> PathBuf {
    static MADE: AtomicU64 = AtomicU64::new(0);
    let mut name = lock.as_os_str().to_owned();
    name.push(format!(".{}.{}", std::process::id(), MADE.fetch_add(1, Ordering::Relaxed)));
    PathBuf::from(name)
}

/// A fresh lock at `lock`, made at a name of its own beside it and moved
/// over whatever stands at `lock`. What cannot be replaced, a folder or a
/// file whose flags forbid it, is moved aside first, once.
fn fresh_lock(lock: &Path) -> io::Result<fs::File> {
    let temp = beside(lock);
    // Only a run of this process that ended before its move, under the same
    // pid, can have left the name.
    let f = match new_lock(&temp) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            fs::remove_file(&temp)?;
            new_lock(&temp)?
        }
        made => made?,
    };
    if let Err(e) = fs::rename(&temp, lock).or_else(|_| set_aside(lock).and_then(|()| fs::rename(&temp, lock))) {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    Ok(f)
}

/// Move whatever stands at `name` aside, to a name of its own beside it,
/// clearing any flags that forbid the move: root may clear even `schg` at
/// the securelevel macOS runs at.
fn set_aside(name: &Path) -> io::Result<()> {
    let aside = beside(name);
    match fs::rename(name, &aside) {
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            clear_flags(name)?;
            fs::rename(name, &aside)
        }
        moved => moved,
    }
}

/// Clear the flags of `path` itself, never through a link.
#[cfg(target_os = "macos")]
fn clear_flags(path: &Path) -> io::Result<()> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: a NUL-terminated path, for the length of the call.
    match unsafe { libc::lchflags(c.as_ptr(), 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Elsewhere there are none to clear.
#[cfg(not(target_os = "macos"))]
fn clear_flags(_: &Path) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::EPERM))
}

/// `dir` opened as a folder, never through a link at its end.
fn open_folder(dir: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(dir)
}

/// Give `name` in the folder `dir` `mode`, never through a link.
fn chmod_in(dir: &fs::File, name: &OsStr, mode: u32) -> io::Result<()> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: a folder's descriptor `dir` owns and a NUL-terminated name,
    // each for the length of the call.
    match unsafe { libc::fchmodat(dir.as_raw_fd(), name.as_ptr(), mode as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Make `dir` with `mode` if it is not there, or use it if it is this
/// user's and gives no one else what `mode` withholds.
fn folder(dir: &Path, mode: u32) -> io::Result<()> {
    match fs::DirBuilder::new().mode(mode).create(dir) {
        // The mode asked for is cut by the umask; set it in full.
        Ok(()) => open_folder(dir)?.set_permissions(fs::Permissions::from_mode(mode)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let m = fs::symlink_metadata(dir)?;
            own_folder(m.file_type().is_dir(), m.uid(), m.mode(), euid(), !mode & 0o077)
                .map_err(|why| io::Error::other(format!("{} {why}", dir.display())))
        }
        Err(e) => Err(e),
    }
}

/// The volume and inode of the socket at `path`; an error if anything else
/// is there, or nothing.
fn socket_id(path: &Path) -> io::Result<(u64, u64)> {
    let m = fs::symlink_metadata(path)?;
    if !m.file_type().is_socket() {
        return Err(io::Error::other(format!("{} is not a socket", path.display())));
    }
    Ok((m.dev(), m.ino()))
}

/// Whether a socket is at `path`: false if nothing is, an error if anything
/// else is.
fn socket_or_nothing(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => Ok(true),
        Ok(_) => Err(io::Error::other(format!("{} exists and is not a socket", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether an existing folder may hold the socket: a real folder, owned by
/// `me`, in whose mode no one else has any of the bits `others` names.
fn own_folder(is_dir: bool, uid: u32, mode: u32, me: u32, others: u32) -> Result<(), String> {
    if !is_dir {
        return Err("is not a folder".to_owned());
    }
    if uid != me || mode & others != 0 {
        let how = if others & 0o011 != 0 { "open to" } else { "writable by" };
        return Err(format!(
            "is owned by uid {uid} with mode {:o}; the socket's folder must be uid {me}'s and {how} no one else",
            mode & 0o7777
        ));
    }
    Ok(())
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, AtomicU8};
    use std::sync::{Arc, Barrier, mpsc};

    /// Each test's socket, named by the test so they can run at once.
    fn socket(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("gd-{}-{name}", std::process::id())).join("s.sock")
    }

    fn slot_of(path: &Path, slot: &str) -> PathBuf {
        path.parent().unwrap().join(SLOTS).join(slot)
    }

    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().mode() & 0o777
    }

    fn id_at(p: &Path) -> (u64, u64) {
        let m = fs::symlink_metadata(p).unwrap();
        (m.dev(), m.ino())
    }

    #[test]
    fn listen_refuses_to_replace_a_file_that_is_not_a_socket() {
        let path = socket("not-a-socket");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "x").unwrap();
        assert!(listen(&path, "a", Reach::Anyone).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "x");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// The socket is at its path with its reach's mode and the inode
    /// `listen` gave, and its slot's folders are the daemon's alone and left
    /// empty.
    #[test]
    fn each_reach_gives_its_mode_and_the_slot_is_left_empty() {
        for (name, reach, want) in [("anyone", Reach::Anyone, 0o666), ("owner", Reach::Owner, 0o600)] {
            let path = socket(name);
            let (l, id) = listen(&path, "a", reach).unwrap();
            let slot = slot_of(&path, "a");
            assert_eq!(id_at(&path), id, "{name}");
            assert_eq!(mode(&path), want, "{name}");
            assert_eq!((mode(slot.parent().unwrap()), mode(&slot)), (0o700, 0o700), "{name}");
            assert_eq!(fs::read_dir(&slot).unwrap().count(), 0, "{name}: moved out of its slot");
            UnixStream::connect(&path).unwrap();
            drop(l);
            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
    }

    /// A server that answers each connection with `tag` until `stop`.
    fn serve(l: UnixListener, tag: u8, stop: Arc<AtomicBool>) -> thread::JoinHandle<()> {
        l.set_nonblocking(true).unwrap();
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((mut s, _)) => {
                        s.set_nonblocking(false).unwrap();
                        let _ = s.write_all(&[tag]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_micros(50)),
                    Err(e) => panic!("{e}"),
                }
            }
        })
    }

    const MOVES: u8 = 20;

    /// A socket replaced again and again, alternating slots, while clients
    /// look at its path and connect to it in tight loops: each finds a
    /// working socket of the final mode every time, never none, never one
    /// refusing it, never one of another mode. Each socket answers until it
    /// is replaced, and no older one answers after a newer one has.
    #[test]
    fn a_client_finds_a_working_socket_of_its_final_mode_throughout_each_move() {
        for (name, reach) in [("move-owner", Reach::Owner), ("move-anyone", Reach::Anyone)] {
            let path = socket(name);
            let stop = Arc::new(AtomicBool::new(false));
            let done = Arc::new(AtomicBool::new(false));
            let latest = Arc::new(AtomicU8::new(u8::MAX));
            let mut servers = vec![serve(listen(&path, "a", reach).unwrap().0, 0, Arc::clone(&stop))];
            let looker = {
                let (path, done) = (path.clone(), Arc::clone(&done));
                thread::spawn(move || {
                    let (mut looks, mut faults) = (0u64, Vec::new());
                    while !done.load(Ordering::Relaxed) {
                        match fs::symlink_metadata(&path) {
                            Ok(m) if m.file_type().is_socket() && m.mode() & 0o777 == reach.mode() => {}
                            Ok(m) => faults.push(format!("a file of mode {:o}", m.mode())),
                            Err(e) => faults.push(e.to_string()),
                        }
                        looks += 1;
                    }
                    (looks, faults)
                })
            };
            let clients: Vec<_> = (0..2)
                .map(|_| {
                    let (path, done, latest) = (path.clone(), Arc::clone(&done), Arc::clone(&latest));
                    thread::spawn(move || {
                        let (mut seen, mut faults) = (Vec::new(), Vec::new());
                        while !done.load(Ordering::Relaxed) {
                            let mut tag = [0u8];
                            match UnixStream::connect(&path).and_then(|mut s| s.read_exact(&mut tag)) {
                                Ok(()) => {
                                    seen.push(tag[0]);
                                    latest.store(tag[0], Ordering::Relaxed);
                                }
                                Err(e) => faults.push(e.to_string()),
                            }
                        }
                        (seen, faults)
                    })
                })
                .collect();
            // Each move only once the clients are answered by the socket it
            // replaces, so that they are connecting while it moves.
            let answered = |tag: u8| {
                let until = Instant::now() + Duration::from_secs(20);
                while latest.load(Ordering::Relaxed) != tag {
                    assert!(Instant::now() < until, "{name}: socket {tag} never answered");
                    thread::sleep(Duration::from_micros(200));
                }
            };
            for tag in 1..=MOVES {
                answered(tag - 1);
                let slot = if tag % 2 == 1 { "b" } else { "a" };
                servers.push(serve(listen(&path, slot, reach).unwrap().0, tag, Arc::clone(&stop)));
            }
            answered(MOVES);
            done.store(true, Ordering::Relaxed);
            let (looks, faults) = looker.join().unwrap();
            assert!(faults.is_empty(), "{name}: at the path, {faults:?}");
            assert!(looks > u64::from(MOVES), "{name}: looked {looks} times");
            for c in clients {
                let (seen, faults) = c.join().unwrap();
                assert!(faults.is_empty(), "{name}: connecting, {faults:?}");
                assert!(seen.windows(2).all(|w| w[0] <= w[1]), "{name}: an older socket answered after a newer one");
            }
            stop.store(true, Ordering::Relaxed);
            for s in servers {
                s.join().unwrap();
            }
            for slot in ["a", "b"] {
                assert_eq!(fs::read_dir(slot_of(&path, slot)).unwrap().count(), 0, "{name}: slot {slot} left empty");
            }
            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
    }

    /// Two `listen`s of one name in one slot, started together again and
    /// again, take turns: each succeeds, the path holds the socket one of
    /// them gave and answers on its listener, and the slot is left empty.
    /// Neither removes the other's socket before its move, nor moves one
    /// with no listener to the path.
    #[test]
    fn two_listens_in_one_slot_take_turns() {
        let path = socket("one-slot");
        for trial in 0..200 {
            let start = Arc::new(Barrier::new(2));
            let both: Vec<_> = (0..2)
                .map(|_| {
                    let (path, start) = (path.clone(), Arc::clone(&start));
                    thread::spawn(move || {
                        start.wait();
                        listen(&path, "a", Reach::Anyone)
                    })
                })
                .collect();
            let listeners: Vec<(UnixListener, (u64, u64))> =
                both.into_iter().map(|t| t.join().unwrap().unwrap_or_else(|e| panic!("trial {trial}: {e}"))).collect();
            let _client = UnixStream::connect(&path).unwrap_or_else(|e| panic!("trial {trial}: {e}"));
            let queued: Vec<(u64, u64)> = listeners
                .iter()
                .filter(|(l, _)| {
                    l.set_nonblocking(true).unwrap();
                    l.accept().is_ok()
                })
                .map(|&(_, id)| id)
                .collect();
            assert_eq!(queued, [id_at(&path)], "trial {trial}: the path answers on the listener of the socket there");
            assert_eq!(fs::read_dir(slot_of(&path, "a")).unwrap().count(), 0, "trial {trial}: slot left empty");
        }
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// Another daemon's socket moved over the path from a slot of its own,
    /// just after this `listen`'s move, fails this `listen`: the path is
    /// checked against the inode read in the slot before the move, so the
    /// other's is never taken for its own. The other's stays at the path,
    /// answering, and this slot is left empty.
    #[test]
    fn a_socket_moved_over_this_one_before_its_check_fails_the_listen() {
        let path = socket("moved-over");
        let mut theirs = None;
        let ours = listen_then(&path, "a", Reach::Anyone, Instant::now() + SLOT_WAIT, |step| {
            if step == Step::Moved {
                theirs = Some(listen(&path, "b", Reach::Anyone).unwrap());
            }
        });
        let e = ours.map(|(_, id)| id).unwrap_err();
        assert!(e.to_string().contains("no longer holds"), "{e}");
        let (theirs, id) = theirs.unwrap();
        assert_eq!(id_at(&path), id);
        let _client = UnixStream::connect(&path).unwrap();
        theirs.set_nonblocking(true).unwrap();
        assert!(theirs.accept().is_ok(), "theirs answers");
        assert_eq!(fs::read_dir(slot_of(&path, "a")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A link put in the slot in place of the socket just bound, which takes
    /// the socket's mode on macOS, is never moved to the path: the listen
    /// fails, nothing is at the path, the slot is left empty and the link's
    /// target keeps its mode.
    #[test]
    fn a_link_in_place_of_the_bound_socket_is_never_moved() {
        let path = socket("swapped");
        let target = path.with_file_name("target");
        let at = slot_of(&path, "a").join("s.sock");
        let e = listen_then(&path, "a", Reach::Anyone, Instant::now() + SLOT_WAIT, |step| {
            if step == Step::Bound {
                fs::write(&target, "x").unwrap();
                fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
                fs::remove_file(&at).unwrap();
                std::os::unix::fs::symlink(&target, &at).unwrap();
            }
        })
        .map(|(_, id)| id)
        .unwrap_err();
        assert!(e.to_string().contains("no longer holds the socket bound there"), "{e}");
        assert!(fs::symlink_metadata(&path).is_err(), "nothing at the path");
        assert_eq!(fs::read_dir(slot_of(&path, "a")).unwrap().count(), 0);
        assert_eq!(mode(&target), 0o644);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A slot's lock is a file of its own beside the slot's folder: one held
    /// on it, even through a descriptor opened only to read, delays a
    /// `listen` in that slot until its deadline, and then a fresh lock goes
    /// in its place and the `listen` goes ahead; the held one is no longer
    /// the slot's, so the next `listen` waits for nothing. A lock on the
    /// slot's folder stops none, and another slot is free.
    #[test]
    fn a_held_slot_lock_delays_a_listen_until_its_deadline_then_is_replaced() {
        let path = socket("held");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let lock = path.parent().unwrap().join(SLOTS).join("a.lock");
        assert!(fs::symlink_metadata(&lock).unwrap().is_file());
        let folder = fs::File::open(slot_of(&path, "a")).unwrap();
        lock_shared(&folder);
        drop(listen_until(&path, "a", Reach::Anyone, Instant::now()).unwrap());
        let held = fs::File::open(&lock).unwrap();
        lock_shared(&held);
        let begun = Instant::now();
        let wait = Duration::from_millis(100);
        drop(listen_until(&path, "a", Reach::Anyone, begun + wait).unwrap());
        assert!((wait..SLOT_WAIT).contains(&begun.elapsed()), "{:?}", begun.elapsed());
        assert_ne!(id_at(&lock), held.metadata().map(|m| (m.dev(), m.ino())).unwrap(), "replaced");
        let begun = Instant::now();
        drop(listen_until(&path, "a", Reach::Anyone, begun + wait).unwrap());
        assert!(begun.elapsed() < wait, "{:?}", begun.elapsed());
        drop(listen_until(&path, "b", Reach::Anyone, Instant::now()).unwrap());
        drop(held);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A lock put in place of one held past the deadline is locked before it
    /// has its name, so a racer taking every lock it can open at the name
    /// never takes it first: each `listen` still goes ahead.
    #[test]
    fn a_racer_never_takes_the_lock_put_in_place_first() {
        let path = socket("racer");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let lock = path.parent().unwrap().join(SLOTS).join("a.lock");
        let stop = Arc::new(AtomicBool::new(false));
        let racer = {
            let (lock, stop) = (lock.clone(), Arc::clone(&stop));
            thread::spawn(move || {
                // One descriptor for each lock: a shared lock can be taken again
                // by its holder, which would only use up descriptors.
                let mut held: Vec<fs::File> = Vec::new();
                let id = |f: &fs::File| f.metadata().map(|m| (m.dev(), m.ino())).ok();
                while !stop.load(Ordering::Relaxed) {
                    let Ok(f) = open_lock(&lock) else { continue };
                    if held.last().is_some_and(|h| id(h) == id(&f)) {
                        continue;
                    }
                    // SAFETY: flock on a descriptor `f` owns, for the length of the call.
                    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
                        held.push(f);
                    }
                }
            })
        };
        for trial in 0..30 {
            let r = listen_until(&path, "a", Reach::Anyone, Instant::now() + Duration::from_millis(20));
            if let Err(e) = r {
                stop.store(true, Ordering::Relaxed);
                panic!("trial {trial}: {e}");
            }
        }
        stop.store(true, Ordering::Relaxed);
        racer.join().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// Take a shared lock on `f`. A child another test spawns holds a copy
    /// of every descriptor until its exec, a lock's among them, so this
    /// waits a little for one.
    fn lock_shared(f: &fs::File) {
        let until = Instant::now() + SLOT_WAIT;
        // SAFETY: flock on a descriptor `f` owns, for the length of the call.
        while unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            assert!(Instant::now() < until, "{}", io::Error::last_os_error());
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// A `listen` that took the lock it waited for, which another replaced
    /// meanwhile, never goes ahead on it: it waits on the lock now at the
    /// name.
    #[test]
    fn a_listen_whose_lock_was_replaced_waits_on_the_new_one() {
        let path = socket("replaced-under");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let lock = path.parent().unwrap().join(SLOTS).join("a.lock");
        let first = open_lock(&lock).unwrap();
        lock_shared(&first);
        let (tx, rx) = mpsc::channel();
        let waiter = {
            let lock = lock.clone();
            thread::spawn(move || {
                let held = hold(&lock, Instant::now() + 5 * SLOT_WAIT, &mut |_| ());
                tx.send(held.is_ok()).unwrap();
                held
            })
        };
        thread::sleep(Duration::from_millis(20));
        let second = hold(&lock, Instant::now() + Duration::from_millis(50), &mut |_| ()).unwrap();
        drop(first);
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "went ahead on the lock no longer at the name");
        drop(second);
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)), Ok(true));
        drop(waiter.join().unwrap());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A lock replaced past its deadline is the last round: should another,
    /// held, be put at the name before this `listen` checks it, the `listen`
    /// fails rather than replace again and again before Guard's clients
    /// subscribe.
    #[test]
    fn a_listen_replaces_its_lock_once_at_most() {
        let path = socket("once");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let lock = path.parent().unwrap().join(SLOTS).join("a.lock");
        let held = open_lock(&lock).unwrap();
        lock_shared(&held);
        let planted_at = lock.with_file_name("planted");
        let mut planted = None;
        let e = listen_then(&path, "a", Reach::Anyone, Instant::now() + Duration::from_millis(20), |step| {
            if step == Step::Replaced && planted.is_none() {
                planted = Some(new_lock(&planted_at).unwrap());
                fs::rename(&planted_at, &lock).unwrap();
            }
        })
        .map(|(_, id)| id)
        .unwrap_err();
        assert!(e.to_string().contains("held by another listen"), "{e}");
        assert!(planted.is_some());
        drop(held);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// What is at a lock's name is opened only if it is a plain file: a FIFO
    /// there is never opened, so a writer waiting on it for a reader is left
    /// waiting.
    #[test]
    fn a_fifo_at_the_lock_name_is_never_opened() {
        let path = socket("fifo-unopened");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let lock = path.parent().unwrap().join(SLOTS).join("a.lock");
        fs::remove_file(&lock).unwrap();
        fifo(&lock);
        let other = lock.with_file_name("other");
        fs::hard_link(&lock, &other).unwrap();
        let (tx, rx) = mpsc::channel();
        let o = other.clone();
        thread::spawn(move || {
            let _ = tx.send(fs::OpenOptions::new().write(true).open(&o).is_ok());
        });
        thread::sleep(Duration::from_millis(20));
        drop(listen_until(&path, "a", Reach::Anyone, Instant::now()).unwrap());
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "the FIFO was opened");
        let _reader = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&other).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)), Ok(true));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    fn fifo(p: &Path) {
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path, for the length of the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "{}", p.display());
    }

    /// A lock is opened never through a link, and never waiting on the open,
    /// which a FIFO with no writer would make it do; it is sound only as a
    /// plain file of the daemon's own, mode 0600, with one name.
    #[test]
    fn a_lock_is_opened_only_as_itself_and_never_waits() {
        let dir = socket("lock-open").parent().unwrap().to_path_buf();
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        fs::write(&file, "").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(open_lock(&file).is_ok());
        std::os::unix::fs::symlink(&file, dir.join("link")).unwrap();
        assert!(open_lock(&dir.join("link")).is_err(), "never through a link");
        let pipe = dir.join("fifo");
        fifo(&pipe);
        let (tx, rx) = mpsc::channel();
        let p = pipe.clone();
        thread::spawn(move || {
            let _ = tx.send(open_lock(&p).is_ok());
        });
        let opened = rx.recv_timeout(Duration::from_secs(2));
        if opened.is_err() {
            // A writer lets the waiting open go.
            let _ = fs::OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK).open(&pipe);
        }
        assert!(opened.is_ok(), "the open of a FIFO with no writer waited");
        let every = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
        assert_eq!(LOCK_FLAGS & every, every, "no terminal is ever taken either");
        let me = euid();
        let meta = |p: &Path| fs::symlink_metadata(p).unwrap();
        assert!(sound_lock(&meta(&file), me));
        assert!(!sound_lock(&meta(&file), me + 1), "another owner's");
        assert!(!sound_lock(&meta(&pipe), me), "a FIFO");
        assert!(!sound_lock(&meta(&dir.join("link")), me), "a link");
        fs::hard_link(&file, dir.join("second")).unwrap();
        assert!(!sound_lock(&meta(&file), me), "a second name");
        fs::remove_file(dir.join("second")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!sound_lock(&meta(&file), me), "mode 0644");
        #[cfg(target_os = "macos")]
        {
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            set_flags(&file, libc::UF_IMMUTABLE);
            assert!(!sound_lock(&meta(&file), me), "immutable");
            set_flags(&file, 0);
            assert!(sound_lock(&meta(&file), me));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Anything at a slot's lock name but a sound lock is replaced by a
    /// fresh one, at once: a FIFO, a second name through which a lock is
    /// held, a link, a file of another mode. None is waited on, and what a
    /// link led to is left as it was.
    #[test]
    fn a_lock_name_holding_anything_but_a_sound_lock_is_replaced_at_once() {
        let path = socket("planted");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let lock = path.parent().unwrap().join(SLOTS).join("a.lock");
        let elsewhere = path.with_file_name("elsewhere");
        let plants: [(&str, &dyn Fn()); 4] = [
            ("a FIFO", &|| fifo(&lock)),
            ("a second name, held", &|| {
                let _ = fs::remove_file(&elsewhere);
                let f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&lock).unwrap();
                fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
                fs::hard_link(&lock, &elsewhere).unwrap();
                // SAFETY: flock on a descriptor `f` owns; leaked, it stays held.
                assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) }, 0);
                std::mem::forget(f);
            }),
            ("a link", &|| {
                fs::write(&elsewhere, "x").unwrap();
                fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).unwrap();
                std::os::unix::fs::symlink(&elsewhere, &lock).unwrap();
            }),
            ("mode 0644", &|| {
                fs::write(&lock, "").unwrap();
                fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
            }),
        ];
        for (what, plant) in plants {
            fs::remove_file(&lock).unwrap();
            plant();
            let begun = Instant::now();
            drop(listen_until(&path, "a", Reach::Anyone, begun).unwrap_or_else(|e| panic!("{what}: {e}")));
            assert!(begun.elapsed() < SLOT_WAIT, "{what}: {:?}", begun.elapsed());
            assert!(sound_lock(&fs::symlink_metadata(&lock).unwrap(), euid()), "{what}: replaced");
        }
        assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "x", "a link's target is left as it was");
        assert_eq!(mode(&elsewhere), 0o600);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A lock given an access control list, which could let another account
    /// open it whatever its mode, is replaced at once by a fresh one with
    /// none.
    #[test]
    fn a_lock_with_an_access_control_list_is_replaced() {
        let path = socket("acl");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let lock = path.parent().unwrap().join(SLOTS).join("a.lock");
        let granted = std::process::Command::new("/bin/chmod").args(["+a", "everyone allow read"]).arg(&lock).status();
        if !granted.is_ok_and(|s| s.success()) {
            eprintln!("skipped: this host's chmod could not grant an access control list");
            let _ = fs::remove_dir_all(path.parent().unwrap());
            return;
        }
        let listed = id_at(&lock);
        assert_eq!(crate::has_acl(&fs::File::open(&lock).unwrap()), Ok(true));
        let begun = Instant::now();
        drop(listen_until(&path, "a", Reach::Anyone, begun).unwrap());
        assert!(begun.elapsed() < SLOT_WAIT, "{:?}", begun.elapsed());
        assert_ne!(id_at(&lock), listed, "replaced");
        assert_eq!(crate::has_acl(&fs::File::open(&lock).unwrap()), Ok(false));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// What a run that has ended left beside a slot's lock under its names,
    /// a fresh lock never moved and a folder moved aside, is removed when
    /// the lock is next taken; what this run made there is kept, and so is
    /// anything under another lock's names or another name.
    #[test]
    fn what_an_ended_run_left_beside_a_lock_is_removed() {
        let path = socket("sweep");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let slots = path.parent().unwrap().join(SLOTS);
        let long_ago = SystemTime::UNIX_EPOCH + Duration::from_secs(86_400);
        let aged = |p: &Path| fs::File::open(p).unwrap().set_modified(long_ago).unwrap();
        for name in ["a.lock.1.0", "b.lock.1.0", "a.lockx"] {
            fs::write(slots.join(name), "").unwrap();
            aged(&slots.join(name));
        }
        fs::create_dir(slots.join("a.lock.1.1")).unwrap();
        fs::write(slots.join("a.lock.1.1/x"), "").unwrap();
        aged(&slots.join("a.lock.1.1"));
        fs::write(slots.join("a.lock.2.0"), "").unwrap();
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        assert_eq!(named(&slots, "a.lock."), ["a.lock.2.0"], "made in this run");
        assert!(slots.join("b.lock.1.0").exists() && slots.join("a.lockx").exists());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// The names in `dir` that begin `prefix`, as text, in order.
    fn named(dir: &Path, prefix: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(prefix)).collect();
        names.sort();
        names
    }

    #[cfg(target_os = "macos")]
    fn set_flags(p: &Path, flags: u32) {
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path, for the length of the call.
        assert_eq!(unsafe { libc::lchflags(c.as_ptr(), flags) }, 0, "{}", p.display());
    }

    /// What no rename can replace at a slot's lock name is moved aside, its
    /// flags cleared where they forbid the move, and a fresh lock goes in:
    /// a folder with something in it, a folder made immutable, a lock made
    /// immutable, and one immutable and held, which the `listen` waits for
    /// until its deadline. Each `listen` goes ahead, and what was there is
    /// kept beside the lock, as it was but for its flags.
    #[cfg(target_os = "macos")]
    #[test]
    fn what_a_rename_cannot_replace_at_the_lock_name_is_moved_aside() {
        let path = socket("aside");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let slots = path.parent().unwrap().join(SLOTS);
        let lock = slots.join("a.lock");
        let wait = Duration::from_millis(50);
        let plants: [(&str, bool, &dyn Fn()); 4] = [
            ("a folder", false, &|| {
                fs::create_dir(&lock).unwrap();
                fs::write(lock.join("x"), "x").unwrap();
            }),
            ("an immutable folder", false, &|| {
                fs::create_dir(&lock).unwrap();
                set_flags(&lock, libc::UF_IMMUTABLE);
            }),
            ("an immutable lock", false, &|| {
                drop(new_lock(&lock).unwrap());
                set_flags(&lock, libc::UF_IMMUTABLE);
            }),
            ("an immutable lock, held", true, &|| {
                let f = new_lock(&lock).unwrap();
                set_flags(&lock, libc::UF_IMMUTABLE);
                // Leaked, it stays held.
                std::mem::forget(f);
            }),
        ];
        for (what, held, plant) in plants {
            fs::remove_file(&lock).unwrap();
            plant();
            let aside = named(&slots, "a.lock.");
            let begun = Instant::now();
            drop(listen_until(&path, "a", Reach::Anyone, begun + wait).unwrap_or_else(|e| panic!("{what}: {e}")));
            assert!(begun.elapsed() < if held { SLOT_WAIT } else { wait }, "{what}: {:?}", begun.elapsed());
            assert!(sound_lock(&fs::symlink_metadata(&lock).unwrap(), euid()), "{what}: replaced");
            let moved: Vec<String> = named(&slots, "a.lock.").into_iter().filter(|n| !aside.contains(n)).collect();
            assert_eq!(moved.len(), 1, "{what}: {moved:?}");
            let kept = fs::symlink_metadata(slots.join(&moved[0])).unwrap();
            assert_eq!((kept.is_dir(), flags(&kept)), (what.contains("folder"), 0), "{what}");
        }
        assert_eq!(fs::read_dir(&slots).unwrap().flatten().filter(|e| e.path().join("x").is_file()).count(), 1, "the folder kept with its file");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A socket a run of the slot left before its move is replaced; anything
    /// else there is refused and left as it is.
    #[test]
    fn a_socket_left_in_its_slot_is_replaced_and_anything_else_refused() {
        let path = socket("left");
        drop(listen(&path, "a", Reach::Anyone).unwrap());
        let at = slot_of(&path, "a").join("s.sock");
        drop(UnixListener::bind(&at).unwrap());
        let l = listen(&path, "a", Reach::Anyone).unwrap();
        assert!(fs::symlink_metadata(&at).is_err(), "moved");
        UnixStream::connect(&path).unwrap();
        drop(l);
        fs::write(&at, "x").unwrap();
        assert!(listen(&path, "a", Reach::Anyone).is_err());
        assert_eq!(fs::read_to_string(&at).unwrap(), "x");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A socket bound but not moved, here because its folder cannot be
    /// written, is removed from its slot, and nothing is left at the path.
    #[test]
    fn a_socket_that_cannot_be_moved_is_removed_from_its_slot() {
        if euid() == 0 {
            return; // Root may write any folder, so its move would not fail.
        }
        let path = socket("unmoved");
        let dir = path.parent().unwrap();
        let slot = slot_of(&path, "a");
        fs::create_dir_all(&slot).unwrap();
        fs::set_permissions(slot.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&slot, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).unwrap();
        let e = listen(&path, "a", Reach::Anyone).unwrap_err();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert_eq!(fs::read_dir(&slot).unwrap().count(), 0, "removed from its slot");
        assert!(fs::symlink_metadata(&path).is_err(), "nothing at the path");
        let _ = fs::remove_dir_all(dir);
    }

    /// A slot is named by letters and digits alone, so its folder is always
    /// a child of the slots' own; anything else is refused before anything
    /// is made.
    #[test]
    fn a_slot_is_named_by_letters_and_digits_alone() {
        let path = socket("slot-names");
        for bad in ["", "a/b", "..", ".", "a b", "a\0"] {
            assert!(listen(&path, bad, Reach::Anyone).is_err(), "{bad:?}");
        }
        assert!(!path.parent().unwrap().exists());
    }

    /// The kernel names a moved socket by the path it was bound at, in its
    /// slot, as lsof and Guard's own listings read it.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_moved_socket_is_named_by_its_slot_path() {
        let path = socket("named");
        let l = listen(&path, "a", Reach::Anyone).unwrap();
        let me = std::process::id() as i32;
        let at = slot_of(&path, "a").join("s.sock");
        assert_eq!(crate::listens_at(me, &at.to_string_lossy()), Some(true));
        assert_eq!(crate::listens_at(me, &path.to_string_lossy()), Some(false));
        drop(l);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A slot's path leads to the path its socket is moved to; any other
    /// does not.
    #[test]
    fn a_slot_path_leads_to_where_its_socket_is_moved() {
        let path = socket("moved-to");
        let at = slot_of(&path, "a").join("s.sock");
        assert_eq!(moved_to(&at.to_string_lossy()).as_deref(), Some(&*path.to_string_lossy()));
        assert_eq!(moved_to("/slots/b2/x.sock").as_deref(), Some("/x.sock"));
        for other in ["/var/run/guard/x.sock", "/var/run/guard/slots/x.sock", "/var/run/guard/myslots/a/x.sock", "/a/slots/a.b/x", "/a/slots//x", "/a/slots/a/", "slots/a/x"] {
            assert_eq!(moved_to(other), None, "{other}");
        }
    }

    /// A mode is given to the file named, never through a link to another,
    /// and a folder is opened only where no link stands.
    #[test]
    fn a_mode_is_never_given_through_a_link() {
        let dir = socket("links").parent().unwrap().to_path_buf();
        fs::create_dir_all(dir.join("sub")).unwrap();
        let target = dir.join("target");
        fs::write(&target, "x").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link")).unwrap();
        let r = chmod_in(&open_folder(&dir).unwrap(), OsStr::new("link"), 0o600);
        // macOS gives the link itself the mode; Linux refuses.
        assert_eq!(r.is_ok(), cfg!(target_os = "macos"), "{r:?}");
        assert_eq!(mode(&target), 0o644, "the link's target is left as it was");
        std::os::unix::fs::symlink(dir.join("sub"), dir.join("to-sub")).unwrap();
        assert!(open_folder(&dir.join("sub")).is_ok());
        assert!(open_folder(&dir.join("to-sub")).is_err(), "a link to a folder");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An existing folder is used only if it is this user's and no one else
    /// can write it, a slot's only if no one else can reach it, and its
    /// permissions are left as they are.
    #[test]
    fn listen_uses_an_existing_folder_only_if_no_one_else_can_write_it() {
        let me = euid();
        assert!(own_folder(true, me, 0o40755, me, 0o022).is_ok());
        assert!(own_folder(true, me, 0o40775, me, 0o022).is_err(), "group-writable");
        assert!(own_folder(true, 0, 0o41777, me + 1, 0o022).is_err(), "a shared temporary folder");
        assert!(own_folder(true, me + 1, 0o40755, me, 0o022).is_err(), "another user's");
        assert!(own_folder(false, me, 0o120755, me, 0o022).is_err(), "a link");
        assert!(own_folder(true, me, 0o40700, me, 0o077).is_ok());
        assert!(own_folder(true, me, 0o40750, me, 0o077).is_err(), "its group may enter");
        assert!(own_folder(true, me, 0o40701, me, 0o077).is_err(), "anyone may pass through");

        let path = socket("open-folder");
        let dir = path.parent().unwrap().to_path_buf();
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(listen(&path, "a", Reach::Anyone).is_err());
        assert_eq!(mode(&dir), 0o777, "left as it was");
        let _ = fs::remove_dir_all(&dir);

        let path = socket("open-slot");
        let slot = slot_of(&path, "a");
        fs::create_dir_all(&slot).unwrap();
        fs::set_permissions(slot.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&slot, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(listen(&path, "a", Reach::Anyone).is_err());
        assert_eq!(mode(&slot), 0o755, "left as it was");
        assert!(fs::symlink_metadata(&path).is_err(), "nothing at the path");
        let _ = fs::remove_dir_all(path.parent().unwrap());

        let link = socket("linked-folder");
        let target = std::env::temp_dir().join(format!("gd-{}-link-target", std::process::id()));
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, link.parent().unwrap()).unwrap();
        assert!(listen(&link, "a", Reach::Anyone).is_err());
        let _ = fs::remove_file(link.parent().unwrap());
        let _ = fs::remove_dir_all(&target);

        // A folder it makes is root's way: readable by all, written by it.
        let fresh = socket("fresh-folder");
        let l = listen(&fresh, "a", Reach::Anyone).unwrap();
        assert_eq!(mode(fresh.parent().unwrap()), 0o755);
        drop(l);
        let _ = fs::remove_dir_all(fresh.parent().unwrap());
    }
}
