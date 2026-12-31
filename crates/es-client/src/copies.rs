//! The mounted copies of files on this Mac (`policy::copies`), kept in step
//! with the mount table: read at start; a copy registered at its AUTH_MOUNT,
//! before the answer, so that no open on it comes first; confirmed with its
//! device at NOTIFY_MOUNT and forgotten at NOTIFY_UNMOUNT; and the table
//! read again (`getfsstat` with `MNT_NOWAIT`) when a mount may have been
//! missed, or a mount point moved: the kernel renames a point, or a folder
//! above it, with no mount event. Until a read settles either, a file on a
//! device the table does not hold, or on any copy's, is judged too as the
//! live path from each of the deepest four `Users`, `Library` or `private`
//! folders in its path; where its copy's point has moved or its device is
//! unseen, a session's read of one whose path holds more is refused, and on
//! a known copy too, unless the table is read again at that open, at most
//! every millisecond. Every read at an open also waits fifty times the last
//! read's cost, so the reads take at most a fiftieth of the worker.
//!
//! A narrowing: with no copy known and no message lost, the fast path
//! looks no device up, so an open on a volume whose AUTH_MOUNT and
//! NOTIFY_MOUNT were both unseen with no gap in the sequence numbers is not
//! judged as a copy's. Every process's mounts reach the main client but
//! those of the daemons Endpoint Security's default mute set keeps, none of
//! which mounts; that it drops no message without such a gap is
//! unverified.
//!
//! A pseudo filesystem, devfs or autofs, is never a copy, though
//! `policy::copies::classify` would anchor it: it holds no one's files, and
//! an open in `/dev` then never looks for a live path.
//!
//! The table also keeps, by device, each volume that is removable or shared
//! (`policy::volume::kind`), from its mount flags and type, and from the
//! disposition its NOTIFY_MOUNT gives, which a later read of the table keeps.
//! A flag of its own, apart from the copies', is set while one is mounted, so
//! that with none a session's event takes no lock ([`Copies::other`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use policy::copies::{self, Copy, Homes, Kind};
use policy::volume::{self, Disposition};

use super::lock;
use super::volumes::{self, Mount, Source};

/// Where the data volume and the system volume are mounted.
const DATA: &str = "/System/Volumes/Data";
const SYSTEM: &str = "/";

/// Filesystems that hold no one's files: devices, the folders autofs mounts
/// others on, and file descriptors.
const PSEUDO: [&str; 3] = ["devfs", "autofs", "fdesc"];

/// [`Copies::flags`]: a copy is in the table; a mount may have been missed,
/// so the table is to be read again; a rename may have moved a copy's
/// point, so it is to be read again soon. Until a read clears the last two,
/// every file on a copy is unsettled.
const ANY: u8 = 1;
const MISSED: u8 = 2;
const RENAMED: u8 = 4;
const UNSETTLED: u8 = MISSED | RENAMED;

/// How long a copy registered at its AUTH_MOUNT waits for its mount to be
/// seen before a read of the table that does not show it drops it.
const PENDING_FOR: Duration = Duration::from_secs(30);

/// The least time between two reads of the table for an open, and for an
/// open on a copy whose mount point has moved.
const READ_EVERY: Duration = Duration::from_millis(250);
const READ_SOON: Duration = Duration::from_millis(10);

/// The least time between two reads of the table for an unsettled file on a
/// known copy whose path holds more anchors than are judged.
const READ_DEEP: Duration = Duration::from_millis(1);

/// Every read of the table at an open also waits this many times the last
/// read's cost, so that such reads take at most a fiftieth of the worker
/// however many mounts there are.
const READ_SHARE: u32 = 50;

/// The most copies waiting for their mounts to be seen; past it the oldest
/// is dropped, which its NOTIFY_MOUNT, or a read of the table for an open
/// on its device, puts back.
const MOST_PENDING: usize = 64;

/// A volume that can be carried away or is somebody else's: what kind, and
/// where it is mounted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Other {
    pub kind: volume::Kind,
    pub point: String,
}

/// What a file is judged as besides its own path: the live paths it stands
/// for in a mounted copy, and whether, its copy's place not known, its path
/// held more anchors than are judged (`policy::copies::UNTOLD`).
#[derive(Debug, Default, PartialEq)]
pub(super) struct Seen {
    pub live: Vec<String>,
    pub untold: bool,
}

/// The mounted copies, and the live volumes they are told apart from.
pub(super) struct Copies {
    /// [`ANY`], [`MISSED`] and [`RENAMED`]: with none, an open needs no lock.
    flags: Arc<AtomicU8>,
    /// How many times a message was lost ([`Copies::missed`]).
    misses: AtomicU64,
    /// Whether a removable or shared volume is mounted: with none, nothing
    /// looks a device up.
    others: AtomicBool,
    /// How many times a lookup of [`Copies::other`] took the table's lock.
    #[cfg(test)]
    takes: std::sync::atomic::AtomicUsize,
    /// The accounts' homes, read off the worker ([`walk_homes`]) and taken
    /// in at the next read of the table.
    homes_in: Arc<Mutex<Option<Homes>>>,
    /// The data volume's and the system volume's devices, which are never a
    /// copy's, from the first read of the table, and as `stat` gives them.
    live: OnceLock<[Option<u64>; 2]>,
    stat: OnceLock<[Option<u64>; 2]>,
    /// A Mutex, not an RwLock: the main client's worker alone uses it, and
    /// looking a path up may read the mount table again and change it.
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    copies: copies::Copies,
    /// The data volume's `f_mntfromname`, which a snapshot of it names, and
    /// the data and system volumes' devices, by the table and by `stat`,
    /// never a copy's wherever mounted.
    data_from: String,
    live: [Option<u64>; 2],
    stat: [Option<u64>; 2],
    /// Each volume mounted, copy or not, by its device: its mount point.
    devices: HashMap<u64, String>,
    /// Each removable or shared volume, by its device.
    others: HashMap<u64, Other>,
    /// What a mount event said each volume is, by its device, where it gave
    /// a disposition.
    disposed: HashMap<u64, Disposition>,
    /// The copies registered at their mounts and not yet seen mounted,
    /// oldest first, with when.
    registered: Vec<(String, Kind, Instant)>,
    /// Whether the mount table was read, and when last for an open, and
    /// what that read cost the worker, which times [`READ_SHARE`], `share`,
    /// the next waits.
    read: bool,
    read_at: Option<Instant>,
    read_cost: Duration,
    share: u32,
    /// The accounts' homes directly under `/Users`.
    homes: Homes,
}

/// Where a thread off the worker hands the copies the accounts' homes.
pub(super) struct HomesIn {
    flags: Arc<AtomicU8>,
    inbox: Arc<Mutex<Option<Homes>>>,
}

impl HomesIn {
    /// The accounts' homes are `homes`: taken in, and every mount classed
    /// again by them, at the next read of the table, which this asks for.
    pub fn give(&self, homes: Homes) {
        *lock(&self.inbox) = Some(homes);
        self.flags.fetch_or(MISSED, Ordering::Relaxed);
    }
}

impl Copies {
    /// The copies in `table`, the mount table as read at start, where the
    /// accounts' homes are `homes`; with no table, those mounted from now
    /// on, and the table is read again at the first open that may need it.
    pub fn of(table: Option<&[(Mount, Source)]>, homes: Homes) -> Copies {
        let t = Table { share: READ_SHARE, ..Table::of(table, homes, [None, None], HashMap::new()) };
        let flags = if t.copies.is_empty() { 0 } else { ANY } | if t.read { 0 } else { MISSED };
        let others = AtomicBool::new(!t.others.is_empty());
        let live = OnceLock::new();
        if t.read {
            let _ = live.set(t.live);
        }
        let (flags, homes_in) = (Arc::new(AtomicU8::new(flags)), Arc::new(Mutex::new(None)));
        Copies {
            flags,
            misses: AtomicU64::new(0),
            others,
            #[cfg(test)]
            takes: std::sync::atomic::AtomicUsize::new(0),
            homes_in,
            live,
            stat: OnceLock::new(),
            table: Mutex::new(t),
        }
    }

    /// [`of`](Self::of) with no account's home, and reads timed by the
    /// constants alone, not by their measured cost.
    #[cfg(test)]
    pub fn from_table(table: Option<&[(Mount, Source)]>) -> Copies {
        let c = Copies::of(table, Homes::default());
        lock(&c.table).share = 0;
        c
    }

    /// Where a thread off the worker hands in the accounts' homes.
    pub fn homes_in(&self) -> HomesIn {
        HomesIn { flags: Arc::clone(&self.flags), inbox: Arc::clone(&self.homes_in) }
    }

    /// The data and system volumes' devices as `stat` gives them, beside
    /// those a read of the mount table gives: no file reports the system
    /// volume's own `f_fsid`.
    pub fn learn_live(&self, live: [Option<u64>; 2]) {
        if self.stat.set(live).is_ok() {
            lock(&self.table).stat = live;
        }
    }

    /// A volume about to be mounted at `point` from `source` (AUTH_MOUNT,
    /// allowed): if it is a copy, one found by its mount point until its
    /// mount is seen.
    pub fn register(&self, point: &str, source: &Source, now: Instant) {
        let mut t = lock(&self.table);
        let Some(kind) = kind(point, source, &t.data_from, &t.homes) else {
            return;
        };
        t.registered.retain(|(p, ..)| !same(p, point));
        if t.registered.len() >= MOST_PENDING {
            let (oldest, ..) = t.registered.remove(0);
            t.copies.forget(&oldest);
        }
        t.copies.insert(Copy { point: point.to_owned(), dev: None, kind });
        t.registered.push((point.to_owned(), kind, now));
        self.note(&t);
    }

    /// A volume mounted (NOTIFY_MOUNT) with no disposition given.
    #[cfg(test)]
    pub fn mounted(&self, m: &Mount, s: &Source) {
        self.mounted_as(m, s, None);
    }

    /// A volume mounted, with what the event said it is where it gave a
    /// disposition, which a later read of the table keeps.
    pub fn mounted_as(&self, m: &Mount, s: &Source, disposition: Option<Disposition>) {
        let mut t = lock(&self.table);
        if let Some(d) = disposition {
            t.disposed.insert(m.dev, d);
        }
        t.mounted(m, s);
        self.note(&t);
    }

    /// A volume unmounted (NOTIFY_UNMOUNT): its device alone, so any mounted
    /// below it at the same point stays.
    pub fn unmounted(&self, m: &Mount) {
        let mut t = lock(&self.table);
        t.devices.remove(&m.dev);
        t.copies.remove(m.dev);
        t.others.remove(&m.dev);
        t.disposed.remove(&m.dev);
        self.note(&t);
    }

    /// The removable or shared volume the file whose `st_dev` is `dev` is on,
    /// if it is on one. With none mounted no lock is taken.
    pub fn other(&self, dev: u64) -> Option<Other> {
        if !self.others.load(Ordering::Relaxed) {
            return None;
        }
        #[cfg(test)]
        self.takes.fetch_add(1, Ordering::Relaxed);
        lock(&self.table).others.get(&dev).cloned()
    }

    /// The removable or shared volume that holds the folder or file at `path`,
    /// if the deepest volume of any kind whose mount point is it or lies above
    /// it is one: a disk image or any other volume mounted inside one holds
    /// what is in it, and the volume around it does not. With none judged
    /// mounted no lock is taken.
    pub fn volume_of(&self, path: &str) -> Option<Other> {
        if !self.others.load(Ordering::Relaxed) {
            return None;
        }
        let t = lock(&self.table);
        let holds = |point: &str| policy::same_path(point, path) || policy::is_within(point, path);
        let deepest = t.devices.values().filter(|p| holds(p)).map(String::len).max()?;
        let mut there = t.devices.iter().filter(|(_, p)| p.len() == deepest && holds(p)).map(|(dev, _)| t.others.get(dev));
        // Several at the deepest point: one that is not judged is what is seen.
        let first = there.next()??;
        there.all(|o| o.is_some()).then(|| first.clone())
    }

    /// The main client lost a message, which may have been a mount's: the
    /// table is read again at the next open off the live volumes. Called in
    /// the client's handler, so it takes no lock.
    pub fn missed(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        self.flags.fetch_or(MISSED, Ordering::Relaxed);
    }

    /// How many times a message was lost.
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// How many removable or shared volumes are mounted; None if the mount
    /// table was not read.
    pub fn count_others(&self) -> Option<usize> {
        let t = lock(&self.table);
        t.read.then(|| t.others.len())
    }

    /// How many copies are mounted; None if the mount table was not read.
    pub fn count(&self) -> Option<usize> {
        let t = lock(&self.table);
        t.read.then(|| t.copies.len())
    }

    /// A folder renamed from `from` to `to`, as the main client's worker sees
    /// it asked: if either is a copy's mount point or a folder above one, or
    /// the rename crosses a point, which only a stale point allows, the
    /// kernel moves a point with no mount event, so the table is read again
    /// soon.
    pub fn renamed(&self, from: &str, to: &str) {
        if self.flags.load(Ordering::Relaxed) & ANY == 0 {
            return;
        }
        let t = lock(&self.table);
        let crosses = match (t.copies.point_of(from), t.copies.point_of(to)) {
            (Some(a), Some(b)) => !same(a, b),
            (None, None) => false,
            _ => true,
        };
        if crosses || t.copies.holds_point(from) || t.copies.holds_point(to) {
            self.flags.fetch_or(RENAMED, Ordering::Relaxed);
        }
    }

    /// The live paths that `path`, a file on the device `dev`, stands for, if
    /// it lies in a mounted copy. With no copy known and no mount missed, or
    /// on the data or the system volume, no lock is taken.
    pub fn live(&self, dev: u64, path: &str) -> Seen {
        match self.wanted(dev) {
            Some(flags) => self.looked_up(dev, path, flags, Instant::now(), volumes::read),
            None => Seen::default(),
        }
    }

    /// The flags, unless an open on `dev` needs no lookup: with none set, or
    /// on the data or the system volume.
    fn wanted(&self, dev: u64) -> Option<u8> {
        let flags = self.flags.load(Ordering::Relaxed);
        let live = |l: &OnceLock<[Option<u64>; 2]>| l.get().is_some_and(|l| l.contains(&Some(dev)));
        (flags != 0 && !live(&self.live) && !live(&self.stat)).then_some(flags)
    }

    /// [`live`](Self::live) at `now`, with `read` reading the mount table.
    #[cfg(test)]
    pub fn seen_at(&self, dev: u64, path: &str, now: Instant, read: impl FnOnce() -> Option<Vec<(Mount, Source)>>) -> Seen {
        match self.wanted(dev) {
            Some(flags) => self.looked_up(dev, path, flags, now, read),
            None => Seen::default(),
        }
    }

    /// The live paths of [`seen_at`](Self::seen_at).
    #[cfg(test)]
    pub fn live_at(&self, dev: u64, path: &str, now: Instant, read: impl FnOnce() -> Option<Vec<(Mount, Source)>>) -> Vec<String> {
        self.seen_at(dev, path, now, read).live
    }

    /// [`live`](Self::live) past the flags, at `now`, with `read` reading
    /// the mount table: read again, at most every [`READ_EVERY`], once a
    /// mount may have been missed, for a device the table does not hold, or
    /// once a registered copy has waited [`PENDING_FOR`]; and at once, at
    /// most every [`READ_SOON`], once a rename may have moved a point, for a
    /// known copy's device with `path` not below its mount point, or for a
    /// known copy's device after a lost message. Until a read settles them,
    /// a file on a device the table does not hold, on a copy's away from its
    /// point, or on any copy's while the table is unsettled, is also judged
    /// from the deepest four anchors in its path (`policy::copies::strict`).
    fn looked_up(&self, dev: u64, path: &str, flags: u8, now: Instant, read: impl FnOnce() -> Option<Vec<(Mount, Source)>>) -> Seen {
        let mut t = lock(&self.table);
        let mut read = Some(read);
        // A read at this open that moves a copy's point may show renames
        // made after this open's path was resolved, so the open is judged
        // strictly, not by the new point alone.
        let mut moved = false;
        if t.due(dev, flags, t.copies.moved(dev, path), t.copies.knows(dev), now)
            && let Some(read) = read.take()
        {
            moved = self.read_into(&mut t, now, read);
        }
        let (seen, deep) = self.seen_in(&t, dev, path, moved);
        // A path whose start the deepest four may miss: read the table now,
        // unless one was read within READ_DEEP, and judge it by that.
        if deep
            && t.since(READ_DEEP, now)
            && let Some(read) = read.take()
        {
            let moved = self.read_into(&mut t, now, read);
            return self.seen_in(&t, dev, path, moved).0;
        }
        seen
    }

    /// Read the mount table into `t` at `now`; whether it moved any copy's
    /// mount point.
    fn read_into(&self, t: &mut Table, now: Instant, read: impl FnOnce() -> Option<Vec<(Mount, Source)>>) -> bool {
        let started = Instant::now();
        t.read_at = Some(now);
        // Before the read, so that a loss or rename noted meanwhile is kept.
        self.flags.fetch_and(!UNSETTLED, Ordering::Relaxed);
        if let Some(homes) = lock(&self.homes_in).take() {
            t.homes = homes;
        }
        let moved = match read() {
            Some(table) => {
                let moved = t.reconcile(&table, now);
                let _ = self.live.set(t.live);
                moved
            }
            None => {
                self.missed();
                false
            }
        };
        self.note(t);
        t.read_cost = started.elapsed();
        moved
    }

    /// What the file at `path` on `dev` is seen as in `t`, and whether it is
    /// an unsettled hit on a known copy below its point whose path holds
    /// more anchors than are judged, which a read can settle. Untold where
    /// its point has moved or its device is unseen, or for such a hit; a hit
    /// is unsettled too where `moved`, a read at this open moving a point.
    fn seen_in(&self, t: &Table, dev: u64, path: &str, moved: bool) -> (Seen, bool) {
        let mapped = t.copies.live(dev, path);
        let unsettled = (moved || self.flags.load(Ordering::Relaxed) & UNSETTLED != 0) && (mapped.is_some() || t.copies.knows(dev));
        let mut seen = Seen { live: mapped.into_iter().collect(), untold: false };
        let placeless = t.copies.moved(dev, path) || !t.devices.contains_key(&dev);
        let mut deep = false;
        if unsettled || placeless {
            let (strict, more) = copies::strict(path);
            for s in strict {
                if !seen.live.contains(&s) {
                    seen.live.push(s);
                }
            }
            seen.untold = more;
            deep = more && !placeless;
        }
        (seen, deep)
    }

    /// [`ANY`] set while `t` holds a copy, and [`Copies::other`]'s flag while
    /// it holds a removable or shared volume.
    fn note(&self, t: &Table) {
        match t.copies.is_empty() {
            true => self.flags.fetch_and(!ANY, Ordering::Relaxed),
            false => self.flags.fetch_or(ANY, Ordering::Relaxed),
        };
        self.others.store(!t.others.is_empty(), Ordering::Relaxed);
    }
}

impl Table {
    /// The table of the mounts in `table`, if it was read, the accounts'
    /// homes being `homes` and the live volumes' devices by `stat`, `stat`.
    fn of(table: Option<&[(Mount, Source)]>, homes: Homes, stat: [Option<u64>; 2], disposed: HashMap<u64, Disposition>) -> Table {
        let at = |point: &str| table.into_iter().flatten().find(|(m, _)| m.point == point);
        let data_from = at(DATA).map(|(_, s)| s.from.clone()).unwrap_or_default();
        let live = [at(DATA), at(SYSTEM)].map(|m| m.map(|(m, _)| m.dev));
        let mut t = Table { data_from, live, stat, read: table.is_some(), homes, disposed, ..Table::default() };
        for (m, s) in table.into_iter().flatten() {
            t.mounted(m, s);
        }
        t
    }

    /// The volume `m`, mounted from `s`, by its device: a copy or not,
    /// beside any mounted at its point before, confirming one registered
    /// there.
    fn mounted(&mut self, m: &Mount, s: &Source) {
        self.devices.insert(m.dev, m.point.clone());
        // Whether it is local is the mount's own word, as the flags gave it.
        let local = libc::MNT_LOCAL as u32;
        let flags = if m.local { s.flags | local } else { s.flags & !local };
        let class = volume::kind(flags, &s.fstype, self.disposed.get(&m.dev).copied());
        match class.judged() {
            true => self.others.insert(m.dev, Other { kind: class, point: m.point.clone() }),
            false => self.others.remove(&m.dev),
        };
        self.registered.retain(|(p, ..)| !same(p, &m.point));
        let live = self.live.contains(&Some(m.dev)) || self.stat.contains(&Some(m.dev));
        match kind(&m.point, s, &self.data_from, &self.homes).filter(|_| !live) {
            Some(kind) => self.copies.insert(Copy { point: m.point.clone(), dev: Some(m.dev), kind }),
            None => {
                self.copies.forget(&m.point);
                self.copies.remove(m.dev);
            }
        }
    }

    /// Whether an open on `dev` reads the table again ([`Copies::looked_up`]).
    /// `hit` says `dev` is a known copy's.
    fn due(&self, dev: u64, flags: u8, moved: bool, hit: bool, now: Instant) -> bool {
        let waited = self.registered.first().is_some_and(|(.., at)| now.saturating_duration_since(*at) >= PENDING_FOR);
        let soon = moved || flags & RENAMED != 0 || (flags & MISSED != 0 && hit);
        (soon && self.since(READ_SOON, now)) || ((flags & MISSED != 0 || waited || !self.devices.contains_key(&dev)) && self.since(READ_EVERY, now))
    }

    /// Whether `least`, and `share` times the last read's cost, have passed
    /// since the last read of the table at an open.
    fn since(&self, least: Duration, now: Instant) -> bool {
        let least = least.max(self.read_cost.saturating_mul(self.share));
        self.read_at.is_none_or(|at| now.saturating_duration_since(at) >= least)
    }

    /// The table as `table`, just read, has it, with each registered copy
    /// it does not yet show kept while it has waited less than
    /// [`PENDING_FOR`]. Whether a copy's device it still holds is now
    /// mounted at another point.
    fn reconcile(&mut self, table: &[(Mount, Source)], now: Instant) -> bool {
        let mut fresh = Table::of(Some(table), std::mem::take(&mut self.homes), self.stat, std::mem::take(&mut self.disposed));
        fresh.disposed.retain(|dev, _| fresh.devices.contains_key(dev));
        for (point, kind, at) in std::mem::take(&mut self.registered) {
            if now.saturating_duration_since(at) < PENDING_FOR && !fresh.devices.values().any(|p| same(p, &point)) {
                fresh.copies.insert(Copy { point: point.clone(), dev: None, kind });
                fresh.registered.push((point, kind, at));
            }
        }
        let moved = fresh.devices.iter().any(|(dev, point)| {
            self.copies.knows(*dev) && self.devices.get(dev).is_some_and(|was| !same(was, point))
        });
        (fresh.read_at, fresh.share) = (self.read_at, self.share);
        *self = fresh;
        moved
    }
}

/// The data and system volumes' devices, by `stat`, as a file's `st_dev`
/// gives them: on a Mac the system volume's files give the data
/// volume's, not the system volume's own `f_fsid`.
pub(super) fn stat_live() -> [Option<u64>; 2] {
    use std::os::unix::fs::MetadataExt;
    [DATA, SYSTEM].map(|p| std::fs::metadata(p).ok().map(|m| m.dev()))
}

/// The most accounts one walk of the user database takes, and the longest
/// it runs.
const MOST_ACCOUNTS: usize = 10_000;
const WALK_FOR: Duration = Duration::from_secs(2);

/// The accounts' homes directly under `/Users`, from the user database, and
/// whether the walk stopped at [`MOST_ACCOUNTS`] or [`WALK_FOR`]. It asks
/// the directory service, which may wait on a server, so it runs on a
/// thread of its own ([`walk_homes`]), never on the start or a worker.
pub(super) fn account_homes() -> (Homes, bool) {
    let started = Instant::now();
    let mut entries = std::iter::from_fn(|| {
        // SAFETY: only this thread walks the database, and each entry's
        // folder is copied out before the next call.
        unsafe {
            let pw = libc::getpwent();
            if pw.is_null() {
                return None;
            }
            Some(match (*pw).pw_dir.is_null() {
                true => String::new(),
                false => std::ffi::CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned(),
            })
        }
    });
    // SAFETY: as above.
    unsafe { libc::setpwent() };
    let walked = bounded(&mut entries, &|| started.elapsed() >= WALK_FOR);
    // SAFETY: as above.
    unsafe { libc::endpwent() };
    walked
}

/// The homes among at most [`MOST_ACCOUNTS`] of `entries`, taken until
/// `late` says the time is up, and whether the walk was cut short.
fn bounded(entries: &mut dyn Iterator<Item = String>, late: &dyn Fn() -> bool) -> (Homes, bool) {
    let mut dirs = Vec::new();
    for dir in entries {
        dirs.push(dir);
        if dirs.len() >= MOST_ACCOUNTS || late() {
            return (Homes::of(dirs), true);
        }
    }
    (Homes::of(dirs), false)
}

/// How often the user database is walked again, so that an account added
/// after start is taken in.
const HOMES_EVERY: Duration = Duration::from_secs(60);

/// Walk the user database for the accounts' homes on a thread of its own,
/// at once and then every [`HOMES_EVERY`], and hand them to the copies
/// whenever they change, so that neither the start nor a worker waits on a
/// directory server that does not answer.
pub(super) fn walk_homes(to: HomesIn) {
    let walker = thread::Builder::new().name("guardd-homes".into()).spawn(move || {
        let mut given = None;
        let mut said = false;
        loop {
            let (homes, cut) = account_homes();
            if cut && !said {
                said = true;
                model::stderr_line!("guardd: the walk of the accounts stopped at {MOST_ACCOUNTS} accounts or {WALK_FOR:?}; a volume at a home it did not reach is judged as a copy");
            }
            hand_in(homes, &mut given, &to);
            thread::sleep(HOMES_EVERY);
        }
    });
    if let Err(e) = walker {
        model::stderr_line!("guardd: cannot start the accounts' walk: {e}; every volume at a home is judged as a copy");
    }
}

/// Hand `homes`, as a walk found them, to `to`, unless they are `given`,
/// the homes last handed in.
fn hand_in(homes: Homes, given: &mut Option<Homes>, to: &HomesIn) {
    if given.as_ref() != Some(&homes) {
        to.give(homes.clone());
        *given = Some(homes);
    }
}

/// How a volume mounted at `point` from `source` is a copy, given the data
/// volume's source `data_from` and the accounts' homes; None for one that is
/// no copy.
fn kind(point: &str, source: &Source, data_from: &str, homes: &Homes) -> Option<Kind> {
    if PSEUDO.iter().any(|p| source.fstype.eq_ignore_ascii_case(p)) {
        return None;
    }
    copies::classify(point, &source.judged(), data_from, homes)
}

/// Whether two mount points are the same, as `policy::copies` tells them.
fn same(a: &str, b: &str) -> bool {
    a.trim_end_matches('/').eq_ignore_ascii_case(b.trim_end_matches('/'))
}

/// Mounts as the tests build them, here for the layers that use the table.
#[cfg(test)]
pub(super) mod tests_support {
    use super::{Mount, Source};

    /// The mount flags of the development host's external SSD, removable and
    /// local, and of one of its internal Data volumes, local alone, as
    /// `getfsstat` gave them on macOS 26.5.2.
    pub const EXTERNAL: u32 = 0x04a0_9218;
    pub const INTERNAL: u32 = 0x0490_9080;

    pub fn mount_at(point: &str, dev: u64, local: bool) -> Mount {
        Mount { point: point.into(), dev, local }
    }

    pub fn source(fstype: &str, flags: u32) -> Source {
        Source { from: "/dev/disk9s1".into(), fstype: fstype.into(), flags }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// `MNT_SNAPSHOT` and `MNT_ROOTFS`, from macOS's `sys/mount.h`.
    const MNT_SNAPSHOT: u32 = 0x4000_0000;
    const MNT_ROOTFS: u32 = 0x4000;

    /// The VM's snapshot of the data volume, mounted with `mount_apfs -s`:
    /// its source, flags and device.
    const SNAP: (&str, u32, u64) = ("com.apple.TimeMachine.2026-12-17-000102.local@/dev/disk3s5", 0x4490_9001, 838_860_810);

    fn mount(point: &str, dev: u64, from: &str, fstype: &str, flags: u32) -> (Mount, Source) {
        (Mount { point: point.into(), dev, local: true }, Source { from: from.into(), fstype: fstype.into(), flags })
    }

    /// A mount table as macOS 27 lays one out, with a snapshot of the data
    /// volume mounted at `/private/tmp/snap` and a backup disk.
    fn table() -> Vec<(Mount, Source)> {
        vec![
            mount("/", 1, "/dev/disk3s1s1", "apfs", MNT_SNAPSHOT | MNT_ROOTFS),
            mount("/dev", 2, "devfs", "devfs", 0),
            mount("/System/Volumes/VM", 3, "/dev/disk3s6", "apfs", 0),
            mount("/System/Volumes/Data", 5, "/dev/disk3s5", "apfs", 0),
            mount("/System/Volumes/Data/home", 6, "map auto_home", "autofs", 0),
            mount("/Network/Servers", 7, "map -fstab", "autofs", 0),
            mount("/private/tmp/snap", SNAP.2, SNAP.0, "apfs", SNAP.1),
            mount("/Volumes/Backup", 9, "/dev/disk7s1", "apfs", 0),
        ]
    }

    const NONE: [&str; 0] = [];

    use super::tests_support::{mount_at, source, EXTERNAL, INTERNAL};

    /// A volume that can be carried away or is somebody else's is kept by its
    /// device, from its flags and type at start and from the disposition a
    /// mount event gives; a disk image, a pseudo file system and the Mac's own
    /// volumes are not; what an event said a volume is survives a read of the
    /// table, and one unmounted, or gone from the table, is forgotten.
    #[test]
    fn a_removable_or_shared_volume_is_kept_by_its_device() {
        let start = vec![
            (mount_at("/", 1, true), source("apfs", INTERNAL)),
            (mount_at("/dev", 2, true), source("devfs", 0)),
            (mount_at("/System/Volumes/Data/home", 6, false), source("autofs", 0)),
            (mount_at("/Volumes/My Disk", 10, true), source("apfs", EXTERNAL)),
            (mount_at("/Volumes/team", 11, false), source("smbfs", 0)),
        ];
        let c = Copies::from_table(Some(&start));
        assert_eq!(c.other(10), Some(Other { kind: volume::Kind::Removable, point: "/Volumes/My Disk".into() }));
        assert_eq!(c.other(11), Some(Other { kind: volume::Kind::Shared, point: "/Volumes/team".into() }));
        for dev in [1, 2, 6, 99] {
            assert_eq!(c.other(dev), None, "{dev}");
        }
        // A disk image, whose flags look removable, and a stick whose flags do
        // not: the event's word decides.
        c.mounted_as(&mount_at("/Volumes/Img", 20, true), &source("apfs", EXTERNAL), Some(Disposition::Virtual));
        c.mounted_as(&mount_at("/Volumes/Stick", 21, true), &source("exfat", 0x1000), Some(Disposition::External));
        c.mounted_as(&mount_at("/Volumes/Plain", 22, true), &source("apfs", EXTERNAL), None);
        assert_eq!(c.other(20), None, "an image");
        assert_eq!(c.other(21).map(|o| o.kind), Some(volume::Kind::Removable));
        assert_eq!(c.other(22).map(|o| o.kind), Some(volume::Kind::Removable), "by its flags where no event said");
        // A read of the table settles the same, with the image still an image.
        let mut later = start.clone();
        later.push((mount_at("/Volumes/Img", 20, true), source("apfs", EXTERNAL)));
        later.push((mount_at("/Volumes/Stick", 21, true), source("exfat", 0x1000)));
        c.missed();
        let _ = c.live_at(77, "/x", Instant::now(), || Some(later));
        assert_eq!(c.other(20), None, "an image, after the read");
        assert_eq!(c.other(21).map(|o| o.kind), Some(volume::Kind::Removable), "after the read");
        assert_eq!(c.other(22), None, "gone from the table");
        assert_eq!(c.other(10).map(|o| o.point), Some("/Volumes/My Disk".into()));
        assert_eq!(c.other(1), None);
        // Unmounted, forgotten, and mounted again as an image.
        c.unmounted(&mount_at("/Volumes/Stick", 21, true));
        assert_eq!(c.other(21), None);
        c.mounted_as(&mount_at("/Volumes/Stick", 21, true), &source("exfat", 0x1000), Some(Disposition::Virtual));
        assert_eq!(c.other(21), None, "the earlier word is not kept");
    }

    /// The volume that holds a path is the deepest volume of any kind whose
    /// mount point is above it, if that is a removable or shared one; none for a
    /// path on any other, and none for one inside a volume that is not judged
    /// mounted inside one that is.
    #[test]
    fn the_volume_that_holds_a_path_is_the_deepest_one_above_it() {
        let start = vec![
            (mount_at("/", 1, true), source("apfs", INTERNAL)),
            (mount_at("/Volumes/My Disk", 10, true), source("apfs", EXTERNAL)),
            (mount_at("/Volumes/My Disk/nested", 12, true), source("apfs", EXTERNAL)),
            (mount_at("/Volumes/team", 11, false), source("smbfs", 0)),
        ];
        let c = Copies::from_table(Some(&start));
        let point = |p: &str| c.volume_of(p).map(|o| o.point);
        assert_eq!(point("/Volumes/My Disk/work/app"), Some("/Volumes/My Disk".into()));
        assert_eq!(point("/volumes/MY DISK"), Some("/Volumes/My Disk".into()), "the point itself, in any case");
        assert_eq!(point("/Volumes/My Disk/nested/x"), Some("/Volumes/My Disk/nested".into()), "the deepest");
        assert_eq!(point("/Volumes/team/a/../b"), Some("/Volumes/team".into()));
        for p in ["/Users/e2/work", "/Volumes/My Disk2/x", "/Volumes", "/", "relative/x", ""] {
            assert_eq!(point(p), None, "{p}");
        }
        let none = Copies::from_table(Some(&[(mount_at("/", 1, true), source("apfs", INTERNAL))]));
        assert_eq!(none.volume_of("/Volumes/My Disk/x"), None);
        assert_eq!(none.takes.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    /// A volume that is not judged, an internal one or a disk image, mounted
    /// inside a removable or shared one, is the deepest volume for what is in it,
    /// and the one around it is not what holds it.
    #[test]
    fn a_volume_mounted_inside_a_judged_one_holds_what_is_in_it() {
        let start = vec![
            (mount_at("/", 1, true), source("apfs", INTERNAL)),
            (mount_at("/Volumes/My Disk", 10, true), source("apfs", EXTERNAL)),
            (mount_at("/Volumes/My Disk/image", 12, true), source("apfs", INTERNAL)),
            (mount_at("/Volumes/team", 11, false), source("smbfs", 0)),
            (mount_at("/Volumes/team/inner", 13, true), source("apfs", INTERNAL)),
        ];
        let c = Copies::from_table(Some(&start));
        let point = |p: &str| c.volume_of(p).map(|o| o.point);
        assert_eq!(point("/Volumes/My Disk/work"), Some("/Volumes/My Disk".into()));
        assert_eq!(point("/Volumes/My Disk/image/work"), None, "the image holds it, and the disk around the image does not");
        assert_eq!(point("/Volumes/My Disk/image"), None, "the point itself");
        assert_eq!(point("/Volumes/team/x"), Some("/Volumes/team".into()));
        assert_eq!(point("/Volumes/team/inner/x"), None);
        // A disk mounted over another's point is the one seen, if it is not judged.
        let over = vec![
            (mount_at("/", 1, true), source("apfs", INTERNAL)),
            (mount_at("/Volumes/My Disk", 10, true), source("apfs", EXTERNAL)),
            (mount_at("/Volumes/My Disk", 14, true), source("apfs", INTERNAL)),
        ];
        for _ in 0..32 {
            // The table is a hash map, whose order differs from one to the next.
            assert_eq!(Copies::from_table(Some(&over)).volume_of("/Volumes/My Disk/x"), None);
        }
    }

    /// What an event said a volume is is forgotten with the volume, though
    /// no unmount was seen: a device number that comes back on a read of the
    /// table is judged by its flags, not by the word of what had that number.
    #[test]
    fn a_disposition_is_forgotten_with_its_volume_when_a_read_finds_it_gone() {
        let c = Copies::from_table(Some(&[(mount_at("/", 1, true), source("apfs", INTERNAL))]));
        c.mounted_as(&mount_at("/Volumes/Img", 20, true), &source("apfs", EXTERNAL), Some(Disposition::Virtual));
        assert_eq!(c.other(20), None, "an image");
        // A read finds it gone, the unmount having been missed, then a disk
        // of its number mounted with no event seen.
        let t0 = Instant::now();
        c.missed();
        let _ = c.live_at(77, "/x", t0 + 10 * READ_EVERY, || Some(vec![(mount_at("/", 1, true), source("apfs", INTERNAL))]));
        assert_eq!(c.other(20), None, "gone from the table");
        c.missed();
        let _ = c.live_at(77, "/x", t0 + 20 * READ_EVERY, || {
            Some(vec![(mount_at("/", 1, true), source("apfs", INTERNAL)), (mount_at("/Volumes/Real", 20, true), source("apfs", EXTERNAL))])
        });
        assert_eq!(c.other(20).map(|o| o.kind), Some(volume::Kind::Removable), "judged by its flags");
    }

    /// With no removable or shared volume mounted a lookup takes no lock, on
    /// ten thousand opens; with one it takes the lock each time, so the count
    /// measures it; and once it is unmounted none again.
    #[test]
    fn with_no_removable_or_shared_volume_mounted_a_lookup_takes_no_lock() {
        use std::sync::atomic::Ordering::Relaxed;
        let c = Copies::from_table(Some(&[(mount_at("/", 1, true), source("apfs", INTERNAL))]));
        for _ in 0..10_000 {
            assert_eq!(c.other(1), None);
        }
        assert_eq!(c.takes.load(Relaxed), 0, "no lock with none mounted");
        c.mounted_as(&mount_at("/Volumes/My Disk", 10, true), &source("apfs", EXTERNAL), Some(Disposition::External));
        for _ in 0..10_000 {
            assert!(c.other(10).is_some());
        }
        assert_eq!(c.takes.load(Relaxed), 10_000, "the lock, each time, with one");
        c.unmounted(&mount_at("/Volumes/My Disk", 10, true));
        for _ in 0..10_000 {
            assert_eq!(c.other(10), None);
        }
        assert_eq!(c.takes.load(Relaxed), 10_000, "no lock once it is gone");
        // The copies' own flag is not this one: with copies known and no
        // removable or shared volume, a lookup still takes no lock.
        let copies = Copies::from_table(Some(&table()));
        assert_eq!(copies.count(), Some(2));
        for _ in 0..100 {
            assert_eq!(copies.other(3), None);
        }
        assert_eq!(copies.takes.load(Relaxed), 0, "a copy is no removable volume");
    }

    /// What `c`'s table maps the file `path` on `dev` to, past the fast path.
    fn mapped(c: &Copies, dev: u64, path: &str) -> Option<String> {
        lock(&c.table).copies.live(dev, path)
    }

    const CREDENTIALS: &str = "/Users/e2/.aws/credentials";

    /// At start, the snapshot and the backup disk are copies, the one exact
    /// and the other anchored; `/`, the data volume, the volumes under
    /// `/System/Volumes`, devfs and every autofs mount are not.
    #[test]
    fn the_copies_at_start_are_the_snapshot_and_the_backup_disk() {
        let c = Copies::from_table(Some(&table()));
        assert_eq!(c.count(), Some(2));
        assert_eq!(c.live.get(), Some(&[Some(5), Some(1)]));
        assert_eq!(c.flags.load(Ordering::Relaxed), ANY);
        assert_eq!(mapped(&c, SNAP.2, "/private/tmp/snap/Applications/X.app").as_deref(), Some("/System/Volumes/Data/Applications/X.app"));
        assert_eq!(c.live(SNAP.2, &format!("/private/tmp/snap{CREDENTIALS}")).live, [format!("/System/Volumes/Data{CREDENTIALS}")]);
        assert_eq!(c.live(9, &format!("/Volumes/Backup/old{CREDENTIALS}")).live, [format!("/System/Volumes/Data{CREDENTIALS}")]);
        for (dev, path) in [(1, CREDENTIALS), (5, CREDENTIALS), (2, "/dev/null"), (2, "/dev/Users/x"), (7, "/Network/Servers/h/Users/e2/.netrc"), (6, "/System/Volumes/Data/home/e2/Users/x")] {
            assert_eq!(c.live(dev, path), Seen::default(), "{path} on {dev}");
            assert_eq!(mapped(&c, dev, path), None, "{path} on {dev}");
        }
        for (m, s) in table() {
            let copy = kind(&m.point, &s, "/dev/disk3s5", &Homes::default());
            assert_eq!(copy.is_some(), ["/private/tmp/snap", "/Volumes/Backup"].contains(&m.point.as_str()), "{}", m.point);
        }
        assert_eq!(kind("/private/tmp/snap", &table()[6].1, "/dev/disk3s5", &Homes::default()), Some(Kind::Exact));
        assert_eq!(kind("/private/tmp/dev", &Source { from: "devfs".into(), fstype: "DEVFS".into(), flags: 0 }, "/dev/disk3s5", &Homes::default()), None);
    }

    /// A copy mounted is found by its device, and one unmounted is
    /// forgotten; with none left, the fast path holds again.
    #[test]
    fn a_copy_mounted_then_unmounted() {
        let c = Copies::from_table(Some(&live_volumes()));
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(0), 0));
        let (m, s) = mount("/Volumes/Image", 40, "/dev/disk9s1", "hfs", 0);
        c.mounted(&m, &s);
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(1), ANY));
        assert_eq!(c.live(40, "/Volumes/Image/x/Users/e2/.netrc").live, ["/System/Volumes/Data/Users/e2/.netrc"]);
        c.unmounted(&m);
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(0), 0));
        assert_eq!(mapped(&c, 40, "/Volumes/Image/x/Users/e2/.netrc"), None);
        let (dev, _) = mount("/dev", 2, "devfs", "devfs", 0);
        c.mounted(&dev, &Source { from: "devfs".into(), fstype: "devfs".into(), flags: 0 });
        assert_eq!(c.count(), Some(0), "devfs is no copy");
    }

    /// A registration over a confirmed copy's point outlives the copy below
    /// it: an unmount forgets its own device alone, and the registered copy
    /// is still found by its point.
    #[test]
    fn a_registration_outlives_an_unmount_at_its_point() {
        let c = Copies::from_table(Some(&table()));
        let image = Source { from: "/dev/disk9s1".into(), fstype: "apfs".into(), flags: 0 };
        c.register("/private/tmp/snap", &image, Instant::now());
        c.unmounted(&Mount { point: "/private/tmp/snap".into(), dev: SNAP.2, local: true });
        assert_eq!(c.count(), Some(2));
        assert_eq!(mapped(&c, 99, "/private/tmp/snap/Users/e2/.netrc").as_deref(), Some("/System/Volumes/Data/Users/e2/.netrc"));
    }

    /// A snapshot of the data volume is an exact copy wherever it is
    /// mounted, under `/System/Volumes` too; the live volumes are no copies,
    /// told by their devices wherever they are mounted.
    #[test]
    fn the_live_volumes_are_told_by_device_and_a_data_snapshot_anywhere_is_a_copy() {
        let c = Copies::from_table(Some(&live_volumes()));
        let (m, s) = mount("/System/Volumes/Update/mnt1", 60, SNAP.0, "apfs", SNAP.1);
        c.mounted(&m, &s);
        assert_eq!(c.count(), Some(1));
        assert_eq!(mapped(&c, 60, &format!("/System/Volumes/Update/mnt1{CREDENTIALS}")), Some(format!("/System/Volumes/Data{CREDENTIALS}")));
        let (again, s) = mount("/Volumes/Data again", 5, "/dev/disk3s5", "apfs", 0);
        c.mounted(&again, &s);
        assert_eq!(c.count(), Some(1), "the data volume, by its device");
        assert_eq!(mapped(&c, 5, "/Volumes/Data again/Users/e2/.netrc"), None);
    }

    /// Mounts stack: a volume mounted over a copy's point keeps the copy
    /// below it, which an open made from inside it still reaches on its own
    /// device; so does a registration there, a volume there that is no copy,
    /// and a read of the table that shows both. Each unmount forgets its own
    /// device alone.
    #[test]
    fn a_volume_mounted_over_a_copy_keeps_the_copy_below() {
        let c = Copies::from_table(Some(&table()));
        let app = "/private/tmp/snap/Applications/X.app";
        let (img, s) = mount("/private/tmp/snap", 41, "/dev/disk9s1", "apfs", 0);
        c.register("/private/tmp/snap", &s, Instant::now());
        assert_eq!(mapped(&c, SNAP.2, app).as_deref(), Some("/System/Volumes/Data/Applications/X.app"), "registered over it");
        c.mounted(&img, &s);
        assert_eq!(c.count(), Some(3));
        assert_eq!(mapped(&c, SNAP.2, app).as_deref(), Some("/System/Volumes/Data/Applications/X.app"), "the snapshot below");
        assert_eq!(mapped(&c, 41, app), None, "anchored, and no anchor");
        assert_eq!(mapped(&c, 41, "/private/tmp/snap/Users/e2/.netrc").as_deref(), Some("/System/Volumes/Data/Users/e2/.netrc"));
        let (pseudo, s) = mount("/private/tmp/snap", 42, "fdesc", "fdesc", 0);
        c.mounted(&pseudo, &s);
        assert_eq!(c.count(), Some(3), "no copy, over both");
        let mut stacked = table();
        stacked.push((img.clone(), Source { from: "/dev/disk9s1".into(), fstype: "apfs".into(), flags: 0 }));
        c.missed();
        assert_eq!(c.live_at(2, "/dev/null", Instant::now(), || Some(stacked.clone())), NONE);
        assert_eq!(c.count(), Some(3), "read with both stacked");
        c.unmounted(&img);
        assert_eq!(c.count(), Some(2));
        assert_eq!(mapped(&c, SNAP.2, app).as_deref(), Some("/System/Volumes/Data/Applications/X.app"));
        assert_eq!(mapped(&c, 41, "/private/tmp/snap/Users/e2/.netrc"), None);
        c.unmounted(&Mount { point: "/private/tmp/snap".into(), dev: SNAP.2, local: true });
        assert_eq!((c.count(), mapped(&c, SNAP.2, app)), (Some(1), None));
    }

    /// With the mount table unread, no copy is known at start and none of
    /// the live volumes' devices; a copy mounted later is known, a snapshot
    /// of the data volume anchored, as its source cannot then be told; and
    /// an open reads the table again until it can be read, and from then on
    /// knows the live volumes' devices.
    #[test]
    fn with_the_table_unread_copies_are_known_as_mounted_and_once_it_is_read() {
        let c = Copies::from_table(None);
        assert_eq!((c.count(), c.live.get(), c.flags.load(Ordering::Relaxed)), (None, None, MISSED));
        let (m, s) = mount("/private/tmp/snap", SNAP.2, SNAP.0, "apfs", SNAP.1);
        c.mounted(&m, &s);
        assert_eq!(c.flags.load(Ordering::Relaxed), ANY | MISSED);
        let (t0, reads) = (Instant::now(), Cell::new(0));
        let unreadable = || {
            reads.set(reads.get() + 1);
            None
        };
        let file = format!("/private/tmp/snap{CREDENTIALS}");
        let unsettled = [format!("/System/Volumes/Data{CREDENTIALS}"), format!("/System/Volumes/Data{file}")];
        assert_eq!(c.live_at(SNAP.2, &file, t0, unreadable), unsettled, "mapped, and judged strictly while unread");
        assert_eq!(c.live_at(SNAP.2, "/private/tmp/snap/Applications/X.app", t0 + READ_EVERY, unreadable), ["/System/Volumes/Data/private/tmp/snap/Applications/X.app"]);
        assert_eq!((reads.get(), c.count(), c.flags.load(Ordering::Relaxed)), (2, None, ANY | MISSED));
        let app = c.live_at(SNAP.2, "/private/tmp/snap/Applications/X.app", t0 + 2 * READ_EVERY, || Some(table()));
        assert_eq!(app, ["/System/Volumes/Data/Applications/X.app"]);
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(2), ANY));
        assert_eq!((c.wanted(5), c.wanted(1), c.wanted(SNAP.2)), (None, None, Some(ANY)), "the live volumes learnt at the first read");
    }

    /// With the mount table unread, the live volumes' devices learnt by
    /// `stat` keep every open on them off the lookup, so a repository's
    /// fixture shaped like a home is judged by its own path alone. On this
    /// Mac, `stat` gives the data volume's device as the table holds it, and
    /// every file of the system volume reports it too.
    #[test]
    fn the_live_volumes_are_learnt_by_stat_when_the_table_is_unread() {
        let c = Copies::from_table(None);
        c.learn_live([Some(5), Some(1)]);
        for path in ["/Users/e2/work/repo/test/fixtures/Users/alice/.ssh/id_rsa", "/Users/e2/work/repo/private/var/db/guard/broker-key"] {
            assert_eq!(c.seen_at(5, path, Instant::now(), never), Seen::default(), "{path}");
        }
        assert_eq!(c.wanted(1), None);
        let read = super::super::volumes::read().expect("the mount table");
        let live = stat_live();
        assert_eq!(live[0], Table::of(Some(&read), Homes::default(), [None, None], HashMap::new()).live[0], "the data volume's");
        for path in ["/", "/bin/sh", "/System/Library", "/Users", "/private/var"] {
            let dev = std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(path).unwrap());
            assert!(live.contains(&Some(dev)), "{path} on {dev}: {live:?}");
        }
    }

    /// The devices `stat` gives the live volumes are learnt beside those a
    /// read table gave, since no file reports the system volume's own
    /// `f_fsid`: neither is looked up, nor taken for a copy when mounted,
    /// and a later read keeps them.
    #[test]
    fn the_live_volumes_stat_gives_are_learnt_when_the_table_was_read() {
        let c = Copies::from_table(Some(&table()));
        c.learn_live([Some(77), Some(78)]);
        assert_eq!((c.wanted(5), c.wanted(1), c.wanted(77), c.wanted(78)), (None, None, None, None));
        c.mounted(&Mount { point: "/Volumes/Again".into(), dev: 77, local: true }, &Source { from: "/dev/disk3s5".into(), fstype: "apfs".into(), flags: 0 });
        assert_eq!(mapped(&c, 77, "/Volumes/Again/Users/e2/.netrc"), None);
        c.missed();
        let _ = c.live_at(9, "/Volumes/Backup/x", Instant::now(), || Some(table()));
        assert_eq!(c.wanted(78), None, "kept through a read");
    }

    /// This Mac's user database, only read: the home of the account these
    /// tests run as is an account's home, and `/Users/Shared` is none.
    #[test]
    fn the_accounts_homes_are_read_from_the_user_database() {
        let (homes, cut) = account_homes();
        let home = std::env::var("HOME").expect("a home");
        assert!(!cut && homes.holds(&home), "{home} in {homes:?}");
        assert!(!homes.holds("/Users/Shared"), "{homes:?}");
    }

    /// A walk of the user database takes at most [`MOST_ACCOUNTS`] entries,
    /// and stops once its time is up, saying so either way.
    #[test]
    fn a_walk_of_the_accounts_is_bounded() {
        let many = (0..MOST_ACCOUNTS + 5).map(|n| format!("/Users/u{n}"));
        let (homes, cut) = bounded(&mut many.into_iter(), &|| false);
        assert!(cut);
        assert_eq!(homes.len(), MOST_ACCOUNTS);
        let (homes, cut) = bounded(&mut ["/Users/a", "/Users/b"].map(String::from).into_iter(), &|| true);
        assert!(cut && homes.len() == 1);
        let (homes, cut) = bounded(&mut ["/Users/a", "/var/empty", "/var/empty"].map(String::from).into_iter(), &|| false);
        assert!(!cut && homes.len() == 1);
    }

    /// A read of the table knows the devices `stat` gave as live before it
    /// classes the mounts, so it makes no copy of a volume on one.
    #[test]
    fn a_read_of_the_table_makes_no_copy_on_a_device_stat_gave_as_live() {
        let c = Copies::from_table(Some(&live_volumes()));
        c.learn_live([Some(40), None]);
        let mut read = live_volumes();
        read.push(mount("/Volumes/Other", 40, "/dev/disk9s1", "apfs", 0));
        c.missed();
        assert_eq!(c.live_at(2, "/dev/null", Instant::now(), || Some(read.clone())), NONE);
        let t = lock(&c.table);
        assert!(t.read_at.is_some() && t.devices.contains_key(&40) && !t.copies.knows(40));
    }

    /// Each walk, a minute apart, hands its homes in only when they differ
    /// from those last handed in: the first walk's always, then an
    /// unchanged walk's never, and a changed one's again.
    #[test]
    fn a_walk_hands_in_the_first_homes_and_each_change_only() {
        assert_eq!(HOMES_EVERY, Duration::from_secs(60));
        let c = Copies::from_table(Some(&table()));
        let inbox = || lock(&c.homes_in).take();
        let mut given = None;
        let e2 = Homes::of(["/Users/e2"]);
        for (walked, want) in [
            (Homes::default(), Some(Homes::default())),
            (Homes::default(), None),
            (e2.clone(), Some(e2.clone())),
            (e2.clone(), None),
            (Homes::of(["/Users/e2", "/Users/u"]), Some(Homes::of(["/Users/e2", "/Users/u"]))),
        ] {
            c.flags.fetch_and(!MISSED, Ordering::Relaxed);
            hand_in(walked, &mut given, &c.homes_in());
            let asked = c.flags.load(Ordering::Relaxed) & MISSED != 0;
            assert_eq!((asked, inbox()), (want.is_some(), want));
        }
    }

    /// Homes handed in off the worker are taken in at the next read of the
    /// table, which they ask for, and class an account's home volume live.
    #[test]
    fn homes_handed_in_class_a_home_volume_at_the_next_read() {
        let mut with_home = live_volumes();
        with_home.push(mount("/Users/e2", 30, "/dev/disk9s2", "apfs", 0));
        let c = Copies::from_table(Some(&with_home));
        let fixture = "/Users/e2/work/test/fixtures/Users/alice/.ssh/id_rsa";
        assert!(mapped(&c, 30, fixture).is_some(), "a copy, no home known");
        c.homes_in().give(Homes::of(["/Users/e2"]));
        assert_eq!(c.flags.load(Ordering::Relaxed) & MISSED, MISSED);
        assert_eq!(c.live_at(2, "/dev/null", Instant::now(), || Some(with_home.clone())), NONE);
        assert_eq!((mapped(&c, 30, fixture), c.live_at(30, fixture, Instant::now(), never)), (None, Vec::new()));
    }

    /// The table with no copy in it.
    fn live_volumes() -> Vec<(Mount, Source)> {
        table().into_iter().filter(|(m, _)| !["/private/tmp/snap", "/Volumes/Backup"].contains(&m.point.as_str())).collect()
    }

    fn never() -> Option<Vec<(Mount, Source)>> {
        panic!("the mount table was read")
    }

    /// A copy registered at its AUTH_MOUNT is found by its mount point at
    /// once, and kept while the table does not yet show it; its NOTIFY_MOUNT
    /// confirms it with its device, after which it is found by that alone.
    #[test]
    fn a_copy_registered_at_its_mount_is_pending_until_its_mount_is_seen() {
        let base = live_volumes();
        let c = Copies::from_table(Some(&base));
        let t0 = Instant::now();
        c.register("/private/tmp/snap", &table()[6].1, t0);
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(1), ANY));
        let file = format!("/private/tmp/snap{CREDENTIALS}");
        let want = [format!("/System/Volumes/Data{CREDENTIALS}")];
        let reads = Cell::new(0);
        let not_yet = || {
            reads.set(reads.get() + 1);
            Some(base.clone())
        };
        let unseen = [want[0].clone(), format!("/System/Volumes/Data{file}")];
        assert_eq!(c.live_at(SNAP.2, &file, t0, not_yet), unseen, "by its point, and strictly while its device is unseen");
        assert_eq!((reads.get(), c.count()), (1, Some(1)), "its device unseen, the table read, and the copy kept");
        let (m, s) = mount("/private/tmp/snap", SNAP.2, SNAP.0, "apfs", SNAP.1);
        c.mounted(&m, &s);
        assert_eq!(c.live_at(SNAP.2, &file, t0 + 2 * PENDING_FOR, never), want, "confirmed: nothing to read");
        let mut mounted = base.clone();
        mounted.push(table()[6].clone());
        let strict = [format!("/System/Volumes/Data{file}"), format!("/System/Volumes/Data{CREDENTIALS}")];
        assert_eq!(c.live_at(77, &file, t0 + 2 * PENDING_FOR, || Some(mounted.clone())), strict, "no copy's, by its device, but a device unseen");
        assert_eq!(c.count(), Some(1));
        c.unmounted(&m);
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(0), 0));
    }

    /// A read that shows a registered copy mounted confirms it by its device
    /// and keeps no registration for it.
    #[test]
    fn a_read_showing_a_registered_copy_confirms_it() {
        let base = live_volumes();
        let c = Copies::from_table(Some(&base));
        let t0 = Instant::now();
        c.register("/private/tmp/snap", &table()[6].1, t0);
        let mut mounted = base.clone();
        mounted.push(table()[6].clone());
        c.missed();
        assert_eq!(c.live_at(2, "/dev/null", t0, || Some(mounted.clone())), NONE);
        assert_eq!(c.count(), Some(1));
        assert!(lock(&c.table).registered.is_empty());
        assert_eq!(mapped(&c, 77, "/private/tmp/snap/Users/e2/.netrc"), None, "by its device alone");
        assert_eq!(mapped(&c, SNAP.2, "/private/tmp/snap/Users/e2/.netrc").as_deref(), Some("/System/Volumes/Data/Users/e2/.netrc"));
    }

    /// A copy registered but never seen mounted, as when its mount failed or
    /// was refused late, is dropped once it has waited [`PENDING_FOR`] and
    /// the table does not show it. A volume that is no copy is never
    /// registered, and at most [`MOST_PENDING`] are, the oldest dropped.
    #[test]
    fn a_copy_never_seen_mounted_is_dropped_after_a_while() {
        let base = live_volumes();
        let c = Copies::from_table(Some(&base));
        let t0 = Instant::now();
        let image = Source { from: "/dev/disk9s1".into(), fstype: "apfs".into(), flags: 0 };
        c.register("/Volumes/Never", &image, t0);
        assert_eq!(c.live_at(2, "/dev/null", t0 + PENDING_FOR / 2, never), NONE);
        assert_eq!(c.live_at(50, "/Volumes/Never/Users/e2/.netrc", t0 + PENDING_FOR / 2, || Some(base.clone())), ["/System/Volumes/Data/Users/e2/.netrc"]);
        assert_eq!(c.count(), Some(1), "young, so kept");
        assert_eq!(c.live_at(2, "/dev/null", t0 + PENDING_FOR, || Some(base.clone())), NONE);
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(0), 0), "waited, absent, dropped");
        for (point, source) in [("/System/Volumes/VM", table()[2].1.clone()), ("/private/tmp/dev", table()[1].1.clone()), ("/", table()[0].1.clone())] {
            c.register(point, &source, t0);
            assert_eq!(c.count(), Some(0), "{point}");
        }
        for n in 0..MOST_PENDING + 5 {
            c.register(&format!("/Volumes/Image{n}"), &image, t0);
        }
        assert_eq!(c.count(), Some(MOST_PENDING));
        assert_eq!(mapped(&c, 51, "/Volumes/Image0/Users/e2/.netrc"), None, "the oldest dropped");
        assert!(mapped(&c, 51, &format!("/Volumes/Image{}/Users/e2/.netrc", MOST_PENDING + 4)).is_some());
    }

    /// A mount whose events were all missed is found when the table is read
    /// again: once a loss is noted, at the next open off the live volumes,
    /// or, while a copy is known, at an open on a device the table does not
    /// hold, judged meanwhile by every live path it could stand for; at most
    /// every [`READ_EVERY`]. A read forgets a copy whose unmount was missed.
    #[test]
    fn a_reconcile_finds_a_mount_whose_events_were_missed() {
        let base = live_volumes();
        let mut now_mounted = base.clone();
        now_mounted.push(table()[6].clone());
        let c = Copies::from_table(Some(&base));
        let t0 = Instant::now();
        let file = format!("/private/tmp/snap{CREDENTIALS}");
        assert_eq!(c.live_at(SNAP.2, &file, t0, never), NONE, "none known, none missed: nothing read");
        c.missed();
        assert_eq!(c.flags.load(Ordering::Relaxed), MISSED);
        assert_eq!(c.live_at(5, CREDENTIALS, t0, never), NONE, "an open on the data volume reads nothing");
        assert_eq!(c.live_at(SNAP.2, &file, t0, || Some(now_mounted.clone())), [format!("/System/Volumes/Data{CREDENTIALS}")]);
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(1), ANY));
        now_mounted.push(mount("/Volumes/Image", 40, "/dev/disk9s1", "hfs", 0));
        let netrc = "/Volumes/Image/x/Users/e2/.netrc";
        assert_eq!(c.live_at(40, netrc, t0 + READ_EVERY / 2, never), ["/System/Volumes/Data/Users/e2/.netrc"], "read too lately, so judged strictly");
        assert_eq!(c.live_at(40, netrc, t0 + READ_EVERY, || Some(now_mounted.clone())), ["/System/Volumes/Data/Users/e2/.netrc"]);
        assert_eq!(c.count(), Some(2));
        c.missed();
        assert_eq!(c.live_at(2, "/dev/null", t0 + 2 * READ_EVERY, || Some(base.clone())), NONE);
        assert_eq!((c.count(), c.flags.load(Ordering::Relaxed)), (Some(0), 0));
    }

    /// The kernel renames a copy's mount point, or a folder above it, with
    /// no mount event. An open on the copy's device at a path not below its
    /// point reads the table at once, at most every [`READ_SOON`], and maps
    /// from the point it shows, the open whose read moved it still strictly;
    /// until a read settles it, the file is judged by every live path it
    /// could stand for. The worker's sight of such a rename has the table
    /// read again too.
    #[test]
    fn a_copy_whose_mount_point_was_renamed_is_read_again_and_judged_strictly_meanwhile() {
        let mut was = live_volumes();
        was.push(mount("/Users/e2/mnt/snap", SNAP.2, SNAP.0, "apfs", SNAP.1));
        let mut now = live_volumes();
        now.push(mount("/Users/e2/moved/snap", SNAP.2, SNAP.0, "apfs", SNAP.1));
        let c = Copies::from_table(Some(&was));
        let t0 = Instant::now();
        let file = format!("/Users/e2/moved/snap{CREDENTIALS}");
        let strict = [format!("/System/Volumes/Data{file}"), format!("/System/Volumes/Data{CREDENTIALS}")];
        assert_eq!(c.live_at(SNAP.2, &file, t0, || Some(was.clone())), strict, "read, but not yet moved in the table");
        assert_eq!(c.live_at(SNAP.2, &file, t0 + READ_SOON / 2, never), strict, "read too lately");
        let mapped = format!("/System/Volumes/Data{CREDENTIALS}");
        assert_eq!(c.live_at(SNAP.2, &file, t0 + READ_SOON, || Some(now.clone())), [mapped.clone(), strict[0].clone()], "its read moved the point");
        assert_eq!(c.live_at(SNAP.2, &file, t0 + READ_SOON, never), [mapped]);
        assert_eq!(c.live_at(SNAP.2, "/Users/e2/moved/snap/Applications/X.app", t0 + READ_SOON, never), ["/System/Volumes/Data/Applications/X.app"]);
        for (from, to, renamed) in [
            ("/Users/e2/moved", "/Users/e2/back", true),
            ("/Users/e2/moved/snap", "/Users/e2/s", true),
            ("/Users/e2/x", "/Users", true),
            ("/Users/e2/moved/snap/a", "/Users/e2/b", true),
            ("/Users/e2/b", "/Users/e2/moved/snap/a", true),
            ("/Users/e2/mo", "/Users/e2/x", false),
            ("/Users/e2/moved/snap/a", "/Users/e2/moved/snap/b", false),
        ] {
            c.flags.fetch_and(!UNSETTLED, Ordering::Relaxed);
            c.renamed(from, to);
            assert_eq!(c.flags.load(Ordering::Relaxed) & UNSETTLED, if renamed { RENAMED } else { 0 }, "{from} to {to}");
        }
        let none = Copies::from_table(Some(&live_volumes()));
        none.renamed("/Users", "/Users2");
        assert_eq!(none.flags.load(Ordering::Relaxed), 0, "no copy known");
    }

    /// A file on a device the table does not hold, whose path a session has
    /// filled with anchors, is judged from the deepest few alone and said
    /// to be untold; a settled copy's file never is.
    #[test]
    fn a_path_full_of_anchors_where_no_copy_is_settled_is_untold() {
        let c = Copies::from_table(Some(&table()));
        let deep = format!("/Volumes/x{}/.aws/credentials", "/Users".repeat(165));
        let seen = c.seen_at(77, &deep, Instant::now(), || Some(table()));
        assert!(seen.untold);
        assert_eq!(seen.live.len(), copies::MOST_ANCHORS);
        assert!(!c.seen_at(9, "/Volumes/Backup/Users/e2/.netrc", Instant::now(), never).untold);
    }

    /// Late renames: both renames of the chain answered from the worker's
    /// fail-closed path, which handles neither but tells the copies a message
    /// went unapplied. A file below the stale point is then judged from its
    /// anchors too until a read settles the table, for an exact copy and an
    /// anchored one with a `Library` folder put in.
    #[test]
    fn renames_answered_late_leave_the_table_unsettled() {
        for (dev, from, flags, put) in [(SNAP.2, SNAP.0, SNAP.1, "x"), (40, "/dev/disk9s1", 0, "Library")] {
            let at = |point: &str| {
                let mut t = live_volumes();
                t.push(mount(point, dev, from, "apfs", flags));
                t
            };
            let c = Copies::from_table(Some(&at("/Users/e2/d/m")));
            let t0 = Instant::now();
            let want = format!("/System/Volumes/Data{CREDENTIALS}");
            c.missed();
            assert_eq!(c.live_at(2, "/dev/null", t0, || Some(at("/Users/e2/d/m"))), NONE);
            c.missed();
            c.missed();
            let file = format!("/Users/e2/d/m/{put}/m{CREDENTIALS}");
            let seen = c.live_at(dev, &file, t0 + READ_SOON / 2, never);
            assert!(seen.contains(&want), "{put}: {seen:?}");
            moved_by_read(&c, dev, &file, t0 + READ_EVERY, at(&format!("/Users/e2/d/m/{put}/m")), &want);
        }
    }

    /// `c` reads `table` at an open of `file` on `dev` at `now`, which moves
    /// a copy's point: that open is judged strictly, its mapping `want`
    /// among more, and the next by `want` alone.
    fn moved_by_read(c: &Copies, dev: u64, file: &str, now: Instant, table: Vec<(Mount, Source)>, want: &str) {
        let seen = c.live_at(dev, file, now, || Some(table));
        assert!(seen.len() > 1 && seen.iter().any(|s| s == want), "{file}: {seen:?}");
        assert_eq!(c.live_at(dev, file, now, never), [want], "{file}");
    }

    /// With 500 mounts a read costs far more, and a session that renames above
    /// its copy's point before each deep open would have the table read every
    /// millisecond. Over a second of such opens 100 us apart, the reads but the
    /// last take at most a fiftieth of it, and each open no read settles is
    /// untold.
    #[test]
    fn reads_at_opens_take_at_most_a_fiftieth_of_the_worker_with_many_mounts() {
        let many = || -> Vec<(Mount, Source)> {
            let mut t = live_volumes();
            t.extend((0..500u64).map(|n| mount(&format!("/Volumes/v{n}"), 1_000 + n, &format!("/dev/disk{}s1", 10 + n), "apfs", 0)));
            t
        };
        let c = Copies::of(Some(&many()), Homes::default());
        assert_eq!(lock(&c.table).share, READ_SHARE);
        let deep = "/Volumes/v7/Users/e2/a/Library/b/private/c/Users/d/Library/e/id_work";
        let (t0, span, step) = (Instant::now(), Duration::from_secs(1), Duration::from_micros(100));
        let mut costs = Vec::new();
        let mut at = Duration::ZERO;
        while at < span {
            c.renamed("/Volumes", "/Volumes2");
            let read = Cell::new(None);
            let seen = c.seen_at(1_007, deep, t0 + at, || {
                let started = Instant::now();
                let table = many();
                read.set(Some(started.elapsed()));
                Some(table)
            });
            match read.get() {
                Some(cost) => {
                    costs.push(cost);
                    assert!(!seen.untold, "{at:?}: {seen:?}");
                }
                None => assert!(seen.untold, "{at:?}: {seen:?}"),
            }
            at += step;
        }
        let before_last: Duration = costs.iter().rev().skip(1).sum();
        assert!(costs.len() >= 2 && before_last <= span / READ_SHARE, "{} reads, {before_last:?}", costs.len());
    }

    /// A read waits at least [`READ_SHARE`] times the last read's cost: a
    /// deep open 1 ms after a read that cost 100 us is untold unread, and
    /// one 5 ms after it is read.
    #[test]
    fn a_read_at_an_open_waits_fifty_times_the_last_reads_cost() {
        let c = Copies::of(Some(&table()), Homes::default());
        let t0 = Instant::now();
        let deep = "/Volumes/Backup/Users/e2/a/Library/b/private/c/Users/d/Library/e/id_work";
        c.missed();
        assert_eq!(c.live_at(2, "/dev/null", t0, || Some(table())), NONE);
        lock(&c.table).read_cost = Duration::from_micros(100);
        c.renamed("/Volumes", "/Volumes2");
        assert!(c.seen_at(9, deep, t0 + READ_DEEP, never).untold);
        let reads = Cell::new(0);
        let seen = c.seen_at(9, deep, t0 + Duration::from_millis(5), || {
            reads.set(reads.get() + 1);
            Some(table())
        });
        assert_eq!((reads.get(), seen.untold), (1, false));
    }

    /// After a lost message, an open on a known copy reads the table soon,
    /// at most every [`READ_SOON`], not [`READ_EVERY`], so a project on an
    /// external disk is judged strictly only briefly. A path below its
    /// copy's own point that holds more than four anchors, as a web app's
    /// folders can, has the table read at once, at most every
    /// [`READ_DEEP`], and is judged settled; within that it is untold.
    #[test]
    fn after_a_loss_a_known_copy_settles_soon_and_a_deep_path_below_its_point_is_read() {
        let c = Copies::from_table(Some(&table()));
        let t0 = Instant::now();
        c.missed();
        assert_eq!(c.live_at(2, "/dev/null", t0, || Some(table())), NONE);
        c.missed();
        let deep = "/Volumes/Backup/Users/e2/src/app/views/users/private/library/users/show.html";
        let within = c.seen_at(9, deep, t0 + READ_DEEP / 2, never);
        assert!(within.untold && within.live.len() > 1, "{within:?}");
        let reads = Cell::new(0);
        let seen = c.seen_at(9, deep, t0 + READ_DEEP, || {
            reads.set(reads.get() + 1);
            Some(table())
        });
        assert_eq!((reads.get(), seen), (1, Seen { live: vec![format!("/System/Volumes/Data{}", &deep["/Volumes/Backup".len()..])], untold: false }));
        c.missed();
        let fixture = "/Volumes/Backup/Users/e2/work/repo/test/fixtures/Users/alice/.ssh/id_rsa";
        reads.set(0);
        let settled = c.live_at(9, fixture, t0 + READ_DEEP + READ_SOON, || {
            reads.set(reads.get() + 1);
            Some(table())
        });
        assert_eq!((reads.get(), settled), (1, vec!["/System/Volumes/Data/Users/e2/work/repo/test/fixtures/Users/alice/.ssh/id_rsa".to_owned()]));
    }

    /// A chain of renames: a copy's point moved and read, moved again, a
    /// folder made where it was, and the copy moved below that folder, so
    /// its files lie below the stale recorded point. Each of those renames
    /// leaves every file on a copy unsettled, judged by its mapping and by
    /// every anchor in its path until a read, made soon. An exact copy, and
    /// an anchored one with a `Library` folder put in.
    #[test]
    fn a_copy_moved_below_its_old_point_is_judged_strictly_until_read() {
        for (dev, from, flags, put) in [(SNAP.2, SNAP.0, SNAP.1, "x"), (40, "/dev/disk9s1", 0, "Library")] {
            let at = |point: &str| {
                let mut t = live_volumes();
                t.push(mount(point, dev, from, "apfs", flags));
                t
            };
            let c = Copies::from_table(Some(&at("/Users/e2/d/m")));
            let t0 = Instant::now();
            let want = format!("/System/Volumes/Data{CREDENTIALS}");
            c.renamed("/Users/e2/d", "/Users/e2/d2");
            moved_by_read(&c, dev, &format!("/Users/e2/d2/m{CREDENTIALS}"), t0, at("/Users/e2/d2/m"), &want);
            c.renamed("/Users/e2/d2", "/Users/e2/tmpd");
            c.renamed("/Users/e2/tmpd", &format!("/Users/e2/d2/m/{put}"));
            let file = format!("/Users/e2/d2/m/{put}/m{CREDENTIALS}");
            let seen = c.live_at(dev, &file, t0 + READ_SOON / 2, never);
            assert!(seen.contains(&want), "{put}: {seen:?}");
            moved_by_read(&c, dev, &file, t0 + READ_SOON, at(&format!("/Users/e2/d2/m/{put}/m")), &want);
            // A read made between the second rename's question and its doing
            // still shows the old point; the last rename crosses it.
            let c = Copies::from_table(Some(&at("/Users/e2/d2/m")));
            c.renamed("/Users/e2/d2", "/Users/e2/tmpd");
            assert_eq!(c.live_at(2, "/dev/null", t0, || Some(at("/Users/e2/d2/m"))), NONE);
            c.renamed("/Users/e2/tmpd", &format!("/Users/e2/d2/m/{put}"));
            let seen = c.live_at(dev, &file, t0 + READ_SOON / 2, never);
            assert!(seen.contains(&want), "{put}, across the stale point: {seen:?}");
        }
    }

    /// This Mac's own mount table, only read: `/` and the data volume are
    /// not copies, and nothing on their devices maps; and the devices of
    /// files on them, and in `/dev`, are ones the table holds, so an open of
    /// one never reads it again.
    #[test]
    fn this_macs_system_and_data_volumes_are_not_copies() {
        use std::os::unix::fs::MetadataExt;
        let table = super::super::volumes::read().expect("the mount table");
        let data_from = table.iter().find(|(m, _)| m.point == DATA).map(|(_, s)| s.from.clone()).expect("a data volume");
        let c = Copies::from_table(Some(&table));
        for point in [SYSTEM, DATA] {
            let (m, s) = table.iter().find(|(m, _)| m.point == point).expect(point);
            assert_eq!(kind(&m.point, s, &data_from, &Homes::default()), None, "{point}");
            assert!(c.live.get().is_some_and(|l| l.contains(&Some(m.dev))), "{point}");
            for path in [CREDENTIALS.to_owned(), format!("{DATA}{CREDENTIALS}"), format!("{point}/x")] {
                assert_eq!(mapped(&c, m.dev, &path), None, "{path} on {point}");
            }
        }
        for path in [std::path::PathBuf::from("/"), "/dev/null".into(), "/System/Volumes/Data".into(), "/usr/bin/true".into(), std::env::temp_dir()] {
            let dev = std::fs::metadata(&path).unwrap().dev();
            assert!(lock(&c.table).devices.contains_key(&dev), "{} on {dev:#x}", path.display());
        }
    }
}
