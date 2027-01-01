//! The thread that follows the mount table and reads the uses of the volumes
//! it marks (R-036), apart from the worker that answers permission events:
//! a call that asks a share a question, to open its mount point, `statx` it or
//! mark it, waits for as long as the share's server does not answer, and no
//! open waits on that.
//!
//! The follower reads the mount table, works out the volumes (`volumes.rs`)
//! and marks each new one by a worker thread of its own for each attempt,
//! which it can leave behind: an attempt not answered in [`ANSWER_WITHIN`] is
//! said and its volume left as it is, not asked again until the attempt
//! returns. At most [`WORKERS_MAX`] attempts are outstanding at once, no more
//! than [`NET_MAX`] of them for shares and FUSE mounts, and of those no more
//! than [`FUSE_MAX`] for FUSE mounts, so that a session's servers that never
//! answer cannot take the room a removable disk or an NFS or CIFS share needs.
//! An attempt opens the mount's point, as its bytes, with `O_PATH`, checks on
//! the descriptor that it is the mount the table named, by its ID and, where
//! the kernel gives one, its unique ID, and by its device, or for a file
//! system whose subvolumes each report a device of their own, by the type and
//! the identifier `fstatfs` gives, and marks through the descriptor: a path
//! that now leads elsewhere marks nothing, and is asked again after a wait. A
//! volume the kernel will not mark, or that answers access denied four
//! times, is said once for its mount and not asked again for it; one that
//! failed for another reason is asked again after a wait that doubles. A mark
//! stands as long as its file system, which the kernel drops with it, so
//! each time the table has changed, a mount that stands is asked again, on the
//! descriptor alone, for its unique ID, and one that is another mount under
//! the ID it had is marked afresh.
//! The reader reads the uses from a group of its own, a bounded number at a
//! time, forwards the first of each process, volume and act in a few seconds,
//! and drops and counts what the worker's inbox has no room for. What it
//! publishes is a snapshot the worker reads and a status; it holds no lineage
//! and decides nothing.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::notes::Note;
use crate::volumes::{Act, Candidate, Config, Marked, Mount, Shared, Snapshot, Table, Volume, acts_of, mask_of};

/// How long an attempt is waited for before it is said not to have answered
/// and left to finish alone.
pub const ANSWER_WITHIN: Duration = Duration::from_secs(2);

/// The most attempts outstanding at once, those left behind among them; past
/// it no new volume is marked.
pub const WORKERS_MAX: usize = 8;

/// Of those, the most that shares and FUSE mounts may hold: the rest are for
/// a disk, which no session can make hang.
pub const NET_MAX: usize = 4;

/// Of those, the most that FUSE mounts may hold: a session can make a FUSE
/// mount that never answers, and the rest are for NFS, CIFS and the other
/// network types.
pub const FUSE_MAX: usize = 2;

/// The most shares watched by a group of their own at once.
pub const SHARES_MAX: usize = 16;

/// How often such a share's thread looks whether it is still mounted.
const SHARE_TICK: Duration = Duration::from_secs(10);

/// How many answers of access denied end the asking: root squash on an NFS
/// root, or a FUSE mount without `allow_other`, will not change by waiting.
pub const DENIED_TRIES: u32 = 4;

/// How long after a failure that may pass a volume is asked again, doubled at
/// each failure up to [`RETRY_MAX`].
pub const RETRY_BASE: Duration = Duration::from_secs(30);
pub const RETRY_MAX: Duration = Duration::from_secs(600);

/// How long a tick waits in all for the answers of the attempts it made, so
/// that a volume that answers at once is marked in the same tick.
const FAST: Duration = Duration::from_millis(40);

/// The most often the mount table is read and worked out, and how often when
/// nothing says it changed: wake-ups come together into one pass in this.
pub const TICK: Duration = Duration::from_millis(250);

/// The most events one pass of the reader reads, so that a busy volume
/// costs the reader this much and no more; what is left waits in the kernel's
/// queue, itself bounded, whose overflow is counted.
pub const READ_MAX: usize = 2048;

/// The uses the worker has room for; past it a use is dropped and counted.
pub const INBOX: usize = 1024;

/// How long a process's use of a volume is not forwarded again, and the most
/// such uses remembered.
pub const SEEN_TTL: Duration = Duration::from_secs(5);
pub const SEEN_MAX: usize = 4096;

/// The most lines the follower says in a minute, past which they are left out
/// and the count said once the minute is over.
pub const LINES_PER_MINUTE: u32 = 30;

/// The most of the mount table read: a table past it is cut there, at its
/// last whole line, and said so.
pub const TABLE_MAX: u64 = 32 * 1024 * 1024;

/// `FAN_Q_OVERFLOW`: the kernel's queue for the group was full and dropped
/// events.
const Q_OVERFLOW: u64 = 0x4000;

/// What an attempt is to mark and what must still be true of it: the mount
/// point's bytes, what the table gave of the mount, and what the mark that
/// stands saw of it where there is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub point: Vec<u8>,
    pub mount_id: u64,
    pub dev: (u32, u32),
    pub fstype: String,
    /// The kernel's unique ID of the mount, as the mark that stands saw it.
    pub unique: Option<u64>,
    /// The file system's identifier, as that mark saw it.
    pub fsid: Option<[u8; 8]>,
}

/// Which mount a descriptor is: the kernel's ID for it and its device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub mount_id: u64,
    pub dev: (u32, u32),
}

/// What was seen of an open point, on its descriptor alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub id: Identity,
    /// The kernel's unique ID for the mount, which is never given to another
    /// (`STATX_MNT_ID_UNIQUE`, from Linux 6.8); none where the kernel has none.
    pub unique: Option<u64>,
    /// The file system's identifier, as a notification carries it.
    pub fsid: [u8; 8],
    /// The file system's type, as `fstatfs` says it.
    pub magic: u64,
}

/// The superblock magic of btrfs, whose subvolumes each report a device of
/// their own to `statx`, where the table gives the superblock's.
pub const BTRFS_MAGIC: u64 = 0x9123_683e;

/// Whether the type's file systems report a device per subvolume, which is
/// then no identity of the mount.
fn anonymous_devices(fstype: &str) -> bool {
    fstype == "btrfs"
}

/// A point whose descriptor is not the mount the table named: where it leads
/// now, or that the mount was made again under its ID.
#[derive(Debug)]
pub struct Replaced {
    pub why: String,
    /// The mount is the one the ID named, mounted again since: its mark, kept
    /// by the kernel with the old file system, is gone.
    pub remounted: bool,
}

impl std::fmt::Display for Replaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Replaced {}

/// Whether what was seen is the mount the target names: the mount ID, then
/// the unique ID where both sides have one, then the device, or for a type
/// whose devices say nothing, its magic and the identifier of the mark that
/// stands.
pub fn agrees(t: &Target, seen: &Seen) -> Result<(), Replaced> {
    let leads = |id: &Identity| format!("its point now leads to mount {} (device {}:{}), not mount {} (device {}:{})", id.mount_id, id.dev.0, id.dev.1, t.mount_id, t.dev.0, t.dev.1);
    if seen.id.mount_id != t.mount_id {
        return Err(Replaced { why: leads(&seen.id), remounted: false });
    }
    if let (Some(want), Some(got)) = (t.unique, seen.unique)
        && want != got
    {
        return Err(Replaced { why: format!("its mount was made again under the same ID (unique ID {got}, not {want})"), remounted: true });
    }
    if anonymous_devices(&t.fstype) {
        if seen.magic != BTRFS_MAGIC {
            return Err(Replaced { why: "its point now leads to a file system that is not btrfs".to_owned(), remounted: false });
        }
        if t.fsid.is_some_and(|f| f != seen.fsid) {
            return Err(Replaced { why: "its file system is not the one that was marked".to_owned(), remounted: true });
        }
    } else if seen.id.dev != t.dev {
        return Err(Replaced { why: leads(&seen.id), remounted: false });
    }
    Ok(())
}

/// The three steps of an attempt, each of which can wait on a server: open
/// the point, say what it is, mark it.
pub trait Steps: Send + Sync + 'static {
    /// What an open point is: a descriptor.
    type Held: Send;
    /// Open `point` as a folder, following no link, naming nothing else.
    fn open(&self, point: &[u8]) -> io::Result<Self::Held>;
    /// What the open point is, by the descriptor alone.
    fn identity(&self, held: &Self::Held) -> io::Result<Seen>;
    /// Mark the file system the open point is on, through the descriptor.
    fn mark(&self, held: &Self::Held) -> io::Result<()>;
}

/// An attempt, whole.
pub trait Layer: Send + Sync + 'static {
    /// Check the point, and mark through the descriptor checked.
    fn mark(&self, target: &Target) -> io::Result<Seen>;
    /// Check the point alone, as `mark` does, and mark nothing.
    fn check(&self, target: &Target) -> io::Result<Seen>;
}

/// The attempt that never marks what it did not open as the mount the table
/// named: it opens, checks, and marks through the descriptor it checked.
pub struct Checked<S>(pub S);

impl<S: Steps> Layer for Checked<S> {
    fn mark(&self, t: &Target) -> io::Result<Seen> {
        let held = self.0.open(&t.point)?;
        let seen = self.0.identity(&held)?;
        agrees(t, &seen).map_err(io::Error::other)?;
        self.0.mark(&held)?;
        Ok(seen)
    }

    fn check(&self, t: &Target) -> io::Result<Seen> {
        let held = self.0.open(&t.point)?;
        let seen = self.0.identity(&held)?;
        agrees(t, &seen).map_err(io::Error::other)?;
        Ok(seen)
    }
}

fn replaced(e: &io::Error) -> Option<&Replaced> {
    e.get_ref().and_then(|i| i.downcast_ref::<Replaced>())
}

/// What the follower says of a tick, for the journal.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Lines {
    pub info: Vec<String>,
    pub warn: Vec<String>,
}

enum State {
    /// Known, and no attempt made yet, for want of room if `why` says so.
    Waiting { why: Option<&'static str> },
    /// An attempt made, its answer not in; `stuck` once it passed its time.
    Marking { started: Instant, answer: Receiver<io::Result<Seen>>, stuck: bool },
    /// Marked, with what the mark saw of the mount: its file system's
    /// identifier and, where the kernel gives one, its unique ID.
    Marked { fsid: [u8; 8], unique: Option<u64> },
    /// The kernel will not mark it, or access to it is denied: not asked
    /// again for this mount.
    Unsupported(String),
    /// Failed, to be asked again after the wait that the slot's `tries` sets.
    Retry { why: String, at: Instant },
}

/// A question to a mark that stands, on the descriptor alone: is it the mount
/// it was?
struct Check {
    answer: Receiver<io::Result<Seen>>,
}

struct Slot {
    vol: Volume,
    state: State,
    check: Option<Check>,
    said_stuck: bool,
    said_room: bool,
    /// How many attempts for this mount failed, which may pass.
    tries: u32,
    /// How many of them were answered access denied.
    denied: u32,
    /// Whose room it holds.
    kind: Kind,
}

/// Whose room an attempt holds: a disk's, which no session can make hang, a
/// network share's, or a FUSE mount's, which a session can make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Disk,
    Net,
    Fuse,
}

/// The kind of a file system by its type: FUSE's, which is any `fuse` or
/// `fuse.NAME`; a network type's; any other, `fuseblk`'s disks among them,
/// a disk's.
pub fn kind_of(fstype: &str) -> Kind {
    if fstype == "fuse" || fstype.starts_with("fuse.") {
        Kind::Fuse
    } else if crate::volumes::SHARED_FS.contains(&fstype) {
        Kind::Net
    } else {
        Kind::Disk
    }
}

/// Whether an error says the kernel will never mark this file system: a file
/// system with no file handles, or none that fanotify takes.
fn never(e: &io::Error) -> bool {
    e.raw_os_error().is_some_and(|c| [libc::ENODEV, libc::EOPNOTSUPP, libc::ENOTSUP, libc::EXDEV, libc::EINVAL, libc::ENOSYS].contains(&c))
}

/// A mount point as a line says it: whatever it holds, a newline among it,
/// made visible.
fn shown(point: &str) -> String {
    crate::telling::visible(point.as_bytes())
}

/// Whether an error is access denied, which root squash on an NFS root and a
/// FUSE mount without `allow_other` answer.
fn denied(e: &io::Error) -> bool {
    e.raw_os_error().is_some_and(|c| c == libc::EACCES || c == libc::EPERM)
}

const ROOM_ALL: &str = "eight attempts on volumes are outstanding and have not returned";
const ROOM_NET: &str = "four attempts on shares and FUSE mounts are outstanding and have not returned";
const ROOM_FUSE: &str = "two attempts on FUSE mounts are outstanding and have not returned";

/// The attempts outstanding, in all, for shares and FUSE mounts, and for FUSE
/// mounts.
#[derive(Default)]
struct Live {
    all: AtomicUsize,
    net: AtomicUsize,
    fuse: AtomicUsize,
}

/// Counts an attempt outstanding, taking it back when its thread ends,
/// however it ends.
struct Outstanding {
    live: Arc<Live>,
    kind: Kind,
}

impl Drop for Outstanding {
    fn drop(&mut self) {
        self.live.all.fetch_sub(1, Ordering::AcqRel);
        if self.kind != Kind::Disk {
            self.live.net.fetch_sub(1, Ordering::AcqRel);
        }
        if self.kind == Kind::Fuse {
            self.live.fuse.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// How an attempt's thread is made: by the system, or in a test by what fails.
pub type Spawner = Arc<dyn Fn(Box<dyn FnOnce() + Send>) -> io::Result<()> + Send + Sync>;

fn system_spawner() -> Spawner {
    Arc::new(|job| std::thread::Builder::new().name("volume-mark".into()).spawn(job).map(|_| ()))
}

enum Start {
    Started(Receiver<io::Result<Seen>>),
    NoRoom(&'static str),
    NoThread(io::Error),
}

/// What an attempt does: marks, or only checks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Job {
    Mark,
    Check,
}

/// Start the attempt for `target` on a thread of its own, if the attempts
/// outstanding allow.
fn start(live: &Arc<Live>, spawn: &Spawner, layer: &Arc<dyn Layer>, target: Target, kind: Kind, job: Job) -> Start {
    if live.all.fetch_add(1, Ordering::AcqRel) >= WORKERS_MAX {
        live.all.fetch_sub(1, Ordering::AcqRel);
        return Start::NoRoom(ROOM_ALL);
    }
    if kind != Kind::Disk && live.net.fetch_add(1, Ordering::AcqRel) >= NET_MAX {
        live.net.fetch_sub(1, Ordering::AcqRel);
        live.all.fetch_sub(1, Ordering::AcqRel);
        return Start::NoRoom(ROOM_NET);
    }
    if kind == Kind::Fuse && live.fuse.fetch_add(1, Ordering::AcqRel) >= FUSE_MAX {
        live.fuse.fetch_sub(1, Ordering::AcqRel);
        live.net.fetch_sub(1, Ordering::AcqRel);
        live.all.fetch_sub(1, Ordering::AcqRel);
        return Start::NoRoom(ROOM_FUSE);
    }
    let guard = Outstanding { live: Arc::clone(live), kind };
    let (tx, answer) = mpsc::channel();
    let layer = Arc::clone(layer);
    let work: Box<dyn FnOnce() + Send> = Box::new(move || {
        let _taken_back = guard;
        let _ = tx.send(if job == Job::Mark { layer.mark(&target) } else { layer.check(&target) });
    });
    // A thread that could not be made took its guard with the job.
    match spawn(work) {
        Ok(()) => Start::Started(answer),
        Err(e) => Start::NoThread(e),
    }
}

/// How often a count is said again, at most.
const NAG_EVERY: Duration = Duration::from_secs(60);

/// Says a count at most once a minute, with the count, and again only when
/// it has changed; a minute with none, and it is said afresh.
#[derive(Default)]
struct Nag {
    last: Option<(Instant, usize)>,
}

impl Nag {
    fn due(&mut self, now: Instant, count: usize) -> bool {
        if count == 0 {
            self.last = None;
            return false;
        }
        match self.last {
            Some((at, said)) if said == count || now.saturating_duration_since(at) < NAG_EVERY => false,
            _ => {
                self.last = Some((now, count));
                true
            }
        }
    }
}

/// Says each line of the follower, at most [`LINES_PER_MINUTE`] in a minute,
/// the rest left out and counted, the count said when the minute is over.
#[derive(Default)]
pub struct Limiter {
    since: Option<Instant>,
    said: u32,
    left_out: u32,
}

impl Limiter {
    /// `lines` as far as the minute allows; where the last minute left lines
    /// out, a line first that says how many.
    pub fn pass(&mut self, now: Instant, lines: Lines) -> Lines {
        let mut out = Lines::default();
        if self.since.is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(60)) {
            if self.left_out > 0 {
                out.warn.push(format!("volumes: {} line(s) of the thread that follows them were left out in the last minute, which is the most it says (R-036)", self.left_out));
            }
            *self = Limiter::default();
        }
        for (warn, line) in lines.warn.into_iter().map(|l| (true, l)).chain(lines.info.into_iter().map(|l| (false, l))) {
            self.since.get_or_insert(now);
            if self.said < LINES_PER_MINUTE {
                self.said += 1;
                if warn { out.warn.push(line) } else { out.info.push(line) }
            } else {
                self.left_out += 1;
            }
        }
        out
    }
}

/// How long until the next pass over the mount table is due, none where it is
/// due: the wake-ups that come between passes are taken as one.
pub fn due_in(last: Option<Instant>, now: Instant) -> Option<Duration> {
    let waited = now.saturating_duration_since(last?);
    (waited < TICK).then(|| TICK - waited)
}

/// The volumes marked, and the attempts that mark them.
pub struct Follower {
    config: Config,
    slots: Vec<Slot>,
    live: Arc<Live>,
    spawn: Spawner,
    snapshot: Arc<Shared>,
    dropped: Arc<AtomicU64>,
    nag_skipped: Nag,
    nag_cut: Nag,
    /// Where the table was cut, as the last reading says.
    cut: Option<String>,
}

impl Follower {
    pub fn new(config: Config, snapshot: Arc<Shared>, dropped: Arc<AtomicU64>) -> Follower {
        Follower { config, slots: Vec::new(), live: Arc::default(), spawn: system_spawner(), snapshot, dropped, nag_skipped: Nag::default(), nag_cut: Nag::default(), cut: None }
    }

    /// The same, its threads made by `spawn`.
    #[cfg(test)]
    pub fn with_spawner(mut self, spawn: Spawner) -> Follower {
        self.spawn = spawn;
        self
    }

    /// The attempts outstanding, those left behind among them.
    #[cfg(test)]
    pub fn outstanding(&self) -> usize {
        self.live.all.load(Ordering::Acquire)
    }

    /// Bring the marks to what the mount table now says: a volume gone, or
    /// that another mount has taken the ID of, is forgotten; a new one is
    /// marked by an attempt of its own, through the mount's point as the
    /// table now gives it; an attempt that has answered is taken in, and one
    /// that has not is waited for no longer than a moment. `vols` are the
    /// volumes the table gives; the snapshot the worker reads is replaced.
    #[cfg(test)]
    pub fn tick(&mut self, now: Instant, vols: &[Volume], table: &Table, layer: &Arc<dyn Layer>) -> Lines {
        self.tick_after(now, vols, table, layer, false)
    }

    /// [`Follower::tick`], told whether the kernel said the mount table
    /// changed since the last: then each mark that stands is asked, on its
    /// descriptor alone, whether its mount is the one that was marked.
    pub fn tick_after(&mut self, now: Instant, vols: &[Volume], table: &Table, layer: &Arc<dyn Layer>, changed: bool) -> Lines {
        let mut out = Lines::default();
        if self.nag_skipped.due(now, table.skipped) {
            out.warn.push(format!("volumes: {} line(s) of the mount table could not be read whole and were passed over, and the rest of it is used (R-036)", table.skipped));
        }
        self.cut = table.cut_words();
        if let Some(at) = &self.cut
            && self.nag_cut.due(now, table.mounts.len().max(1))
        {
            out.warn.push(format!(
                "volumes: the mount table was cut at {at} with {} mounts read, so a volume mounted after the cut is NOT seen, and one already marked stays marked until the table is read whole (R-036)",
                table.mounts.len()
            ));
        } else if self.cut.is_none() {
            self.nag_cut.due(now, 0);
        }
        let by_id: HashMap<u64, &Mount> = table.mounts.iter().map(|m| (m.id, m)).collect();
        let vol_of: HashMap<(u32, u32), &Volume> = vols.iter().map(|v| (v.key(), v)).collect();
        // What is gone, or is another mount under the ID, is forgotten, its
        // attempt, if any, left to end alone; unless the table was cut, when
        // a mount it does not show may be where it was not read.
        for s in std::mem::take(&mut self.slots) {
            let id = s.vol.mount.id;
            let same = by_id.get(&id).is_some_and(|m| m.same_as(&s.vol.mount)) && vol_of.get(&s.vol.key()).is_some_and(|v| v.ids.contains(&id));
            if same {
                let mut s = s;
                if let Some(m) = by_id.get(&id) {
                    s.vol.mount.point.clone_from(&m.point);
                }
                self.slots.push(s);
            } else if table.is_cut() && !by_id.contains_key(&id) {
                self.slots.push(s);
            } else if matches!(s.state, State::Marked { .. }) {
                out.info.push(format!("volumes: {} is no longer mounted, so it is forgotten (R-036)", shown(&s.vol.mount.point)));
            }
        }
        let have: HashSet<(u32, u32)> = self.slots.iter().map(|s| s.vol.key()).collect();
        for v in vols {
            if !have.contains(&v.key()) {
                let kind = kind_of(&v.mount.fstype);
                self.slots.push(Slot { vol: v.clone(), state: State::Waiting { why: None }, check: None, said_stuck: false, said_room: false, tries: 0, denied: 0, kind });
            }
        }
        // A failure that may pass is asked again after its wait.
        for s in &mut self.slots {
            let due = match &s.state {
                State::Retry { at, .. } => now.saturating_duration_since(*at) >= RETRY_BASE.saturating_mul(1u32 << s.tries.saturating_sub(1).min(16)).min(RETRY_MAX),
                _ => false,
            };
            if due {
                s.state = State::Waiting { why: None };
            }
        }
        // What the questions to the marks that stand have answered: a mount
        // made again under its ID has lost its mark, and is marked afresh.
        for s in &mut self.slots {
            let Some(c) = &s.check else { continue };
            match c.answer.try_recv() {
                Ok(Err(e)) if replaced(&e).is_some_and(|r| r.remounted) => Self::forget_mark(s, &mut out),
                Ok(_) | Err(TryRecvError::Disconnected) => s.check = None,
                Err(TryRecvError::Empty) => {}
            }
        }
        // Each volume not asked yet is, so far as the attempts outstanding
        // allow, through the point its mount has now.
        let mut started = Vec::new();
        for (i, s) in self.slots.iter_mut().enumerate() {
            if !matches!(s.state, State::Waiting { .. }) {
                continue;
            }
            let Some(m) = by_id.get(&s.vol.mount.id) else { continue };
            let target = Target { point: m.raw.clone(), mount_id: m.id, dev: (m.major, m.minor), fstype: m.fstype.clone(), unique: None, fsid: None };
            match start(&self.live, &self.spawn, layer, target, s.kind, Job::Mark) {
                Start::Started(answer) => {
                    s.state = State::Marking { started: now, answer, stuck: false };
                    started.push(i);
                }
                Start::NoRoom(why) => {
                    s.state = State::Waiting { why: Some(why) };
                    if !s.said_room {
                        s.said_room = true;
                        out.warn.push(format!("volumes: {} is not marked yet, since {why}, so a session's use of it is NOT told until one returns (R-036)", shown(&s.vol.mount.point)));
                    }
                }
                Start::NoThread(e) => Self::settle(s, Err(io::Error::other(format!("a thread could not be made: {e}"))), now, &mut out),
            }
        }
        // The kernel said the table changed: each mount that stands, and was
        // marked where the kernel gives a unique ID, is asked whether it is
        // the mount that was marked. A mount made again under the ID it had,
        // between two readings that show the same table, is found so.
        if changed {
            for s in &mut self.slots {
                let State::Marked { fsid, unique: Some(unique) } = s.state else { continue };
                let Some(m) = by_id.get(&s.vol.mount.id) else { continue };
                if s.check.is_some() {
                    continue;
                }
                let target = Target { point: m.raw.clone(), mount_id: m.id, dev: (m.major, m.minor), fstype: m.fstype.clone(), unique: Some(unique), fsid: Some(fsid) };
                if let Start::Started(answer) = start(&self.live, &self.spawn, layer, target, s.kind, Job::Check) {
                    s.check = Some(Check { answer });
                }
            }
        }
        // The answers of the attempts just made, for as long as the tick's
        // allowance lasts, so that a volume that answers at once is marked
        // in this tick.
        let allowance = Instant::now() + FAST;
        loop {
            let mut waiting = false;
            for &i in &started {
                waiting |= Self::poll(&mut self.slots[i], now, &mut out);
            }
            if !waiting || Instant::now() >= allowance {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // Every attempt out, taken in if it has answered and said if it is
        // past its time.
        for s in &mut self.slots {
            Self::poll(s, now, &mut out);
        }
        self.snapshot.set(Snapshot { marked: self.marked(), mounts: table.mounts.clone() });
        out
    }

    /// A mark that is gone with the file system it was made on: the volume is
    /// marked afresh, from nothing.
    fn forget_mark(s: &mut Slot, out: &mut Lines) {
        out.info.push(format!("volumes: {} was mounted again under the same ID, so its mark is gone and it is marked again (R-036)", shown(&s.vol.mount.point)));
        s.state = State::Waiting { why: None };
        s.check = None;
        s.tries = 0;
        s.denied = 0;
        s.said_room = false;
        s.said_stuck = false;
    }

    /// An attempt's answer taken in if it is there, or the attempt said not
    /// to have answered once it is past its time; whether it is still out.
    fn poll(s: &mut Slot, now: Instant, out: &mut Lines) -> bool {
        let State::Marking { started, answer, stuck } = &mut s.state else { return false };
        match answer.try_recv() {
            Ok(r) => {
                Self::settle(s, r, now, out);
                false
            }
            Err(TryRecvError::Disconnected) => {
                Self::settle(s, Err(io::Error::other("the attempt ended without an answer")), now, out);
                false
            }
            Err(TryRecvError::Empty) => {
                if !*stuck && now.saturating_duration_since(*started) >= ANSWER_WITHIN {
                    *stuck = true;
                    if !s.said_stuck {
                        s.said_stuck = true;
                        out.warn.push(format!(
                            "volumes: {} did not answer in {} s, so it is not marked, and not asked again until it does (R-036)",
                            shown(&s.vol.mount.point),
                            ANSWER_WITHIN.as_secs()
                        ));
                    }
                }
                true
            }
        }
    }

    /// An attempt's answer taken in: the volume marked, or why not, said once.
    fn settle(s: &mut Slot, answer: io::Result<Seen>, now: Instant, out: &mut Lines) {
        let point = shown(&s.vol.mount.point);
        match answer {
            Ok(seen) => {
                s.state = State::Marked { fsid: seen.fsid, unique: seen.unique };
                out.info.push(format!("volumes: {point} marked, so a session's use of it is told (R-036)"));
            }
            Err(e) if never(&e) => {
                out.warn.push(format!("volumes: {point} cannot be marked ({e}), so a session's use of it is NOT told (R-036); not asked again for this mount"));
                s.state = State::Unsupported(e.to_string());
            }
            Err(e) if denied(&e) && s.denied + 1 >= DENIED_TRIES => {
                let why = format!("access denied ({e}) {DENIED_TRIES} times, as root squash on an NFS root or a FUSE mount without allow_other answers");
                out.warn.push(format!("volumes: {point} cannot be marked: {why}, so a session's use of it is NOT told (R-036); not asked again for this mount"));
                s.state = State::Unsupported(why);
            }
            Err(e) => {
                if denied(&e) {
                    s.denied += 1;
                }
                if s.tries == 0 {
                    if let Some(r) = replaced(&e) {
                        out.warn.push(format!("volumes: {point}: {r}, so it is not marked under that name and a session's use of it is NOT told (R-036); asked again after a wait"));
                    } else {
                        out.warn.push(format!("volumes: {point} could not be marked ({e}), so a session's use of it is NOT told (R-036); asked again after a wait"));
                    }
                }
                s.tries += 1;
                s.state = State::Retry { why: e.to_string(), at: now };
            }
        }
    }

    /// The volumes marked.
    pub fn marked(&self) -> Vec<Marked> {
        self.slots
            .iter()
            .filter_map(|s| match s.state {
                State::Marked { fsid, .. } => Some(Marked { key: s.vol.key(), mount_id: s.vol.mount.id, point: s.vol.mount.point.clone(), class: s.vol.class, fsid }),
                _ => None,
            })
            .collect()
    }

    /// What the status says: the setting, whether the group that sees a use
    /// is held, the volumes marked and each that is not, with why.
    pub fn status(&self, watched: bool) -> control::protocol::LinuxVolumes {
        let most = control::protocol::VOLUMES_SHOWN;
        let points: Vec<String> = self.slots.iter().filter(|s| matches!(s.state, State::Marked { .. })).map(|s| shown(&s.vol.mount.point)).collect();
        let listed = |pick: &dyn Fn(&Slot) -> Option<String>| -> Vec<String> { self.slots.iter().filter_map(pick).take(most).collect() };
        control::protocol::LinuxVolumes {
            setting: self.config.setting.name().to_owned(),
            watched,
            marked_more: u32::try_from(points.len().saturating_sub(most)).unwrap_or(u32::MAX),
            marked: points.into_iter().take(most).collect(),
            failed: listed(&|s| match &s.state {
                State::Retry { why, .. } => Some(format!("{}: {why}", shown(&s.vol.mount.point))),
                State::Waiting { why: Some(why) } => Some(format!("{}: not marked yet, since {why}", shown(&s.vol.mount.point))),
                State::Waiting { why: None } => Some(format!("{}: waiting for an attempt on a volume to return", shown(&s.vol.mount.point))),
                _ => None,
            }),
            unsupported: listed(&|s| match &s.state {
                State::Unsupported(why) => Some(format!("{}: {why}", shown(&s.vol.mount.point))),
                _ => None,
            }),
            stuck: listed(&|s| match &s.state {
                State::Marking { stuck: true, .. } => Some(shown(&s.vol.mount.point)),
                _ => None,
            }),
            dropped: self.dropped.load(Ordering::Relaxed),
            cut: self.cut.clone().unwrap_or_default(),
        }
    }
}

/// Where notifications of uses come from.
pub trait Source {
    fn read(&self, buf: &mut [u8]) -> io::Result<Vec<Note>>;
}

/// What a file system is known by: the identifier it gives, or where it
/// gives none, as NFS does not, its device.
pub fn known_by(fsid: [u8; 8], dev: (u32, u32)) -> [u8; 8] {
    if fsid != [0; 8] {
        return fsid;
    }
    let mut out = [0; 8];
    out[..4].copy_from_slice(&dev.0.to_ne_bytes());
    out[4..].copy_from_slice(&dev.1.to_ne_bytes());
    out
}

/// Whether a share the volumes' group could not mark is given a group of its
/// own: one the kernel marks in no group that reports by handle, and not a
/// FUSE mount, since a session can make one whose server never answers.
pub fn own_group(e: &io::Error, magic: u64) -> bool {
    const FUSE: u64 = 0x6573_5546;
    magic != FUSE && e.raw_os_error().is_some_and(|c| [libc::ENODEV, libc::EOPNOTSUPP].contains(&c))
}

/// What a pass of the reader did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pass {
    pub read: usize,
    pub forwarded: usize,
    pub skipped: usize,
    pub dropped: usize,
}

/// Reads the uses the group reports, a bounded number at a time, and
/// forwards the first of each process, volume and act in [`SEEN_TTL`].
pub struct Reader {
    tx: SyncSender<Candidate>,
    dropped: Arc<AtomicU64>,
    buf: Vec<u8>,
    seen: HashMap<(i32, [u8; 8], Act), Instant>,
}

impl Reader {
    pub fn new(tx: SyncSender<Candidate>, dropped: Arc<AtomicU64>) -> Reader {
        Reader { tx, dropped, buf: vec![0u8; 64 * 1024], seen: HashMap::new() }
    }

    fn first_seen(&mut self, key: (i32, [u8; 8], Act), now: Instant) -> bool {
        if self.seen.len() >= SEEN_MAX {
            self.seen.retain(|_, t| now.saturating_duration_since(*t) < SEEN_TTL);
            if self.seen.len() >= SEEN_MAX {
                self.seen.clear();
            }
        }
        match self.seen.get(&key) {
            Some(t) if now.saturating_duration_since(*t) < SEEN_TTL => false,
            _ => {
                self.seen.insert(key, now);
                true
            }
        }
    }

    /// One pass: at most [`READ_MAX`] events (and the rest of the read that
    /// reached it) taken off `src`. `start_of` gives a process's start, read
    /// only for a use that is to be forwarded.
    pub fn pass(&mut self, src: &dyn Source, now: Instant, start_of: &dyn Fn(u32) -> Option<u64>, own_pid: i32) -> io::Result<Pass> {
        let mut p = Pass::default();
        while p.read < READ_MAX {
            let batch = src.read(&mut self.buf)?;
            if batch.is_empty() {
                break;
            }
            for note in batch {
                p.read += 1;
                if note.mask & Q_OVERFLOW != 0 {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    p.dropped += 1;
                    continue;
                }
                let Some(fsid) = note.dir.as_ref().or(note.child.as_ref()).map(|f| f.fsid) else { continue };
                if note.pid == own_pid || note.pid <= 0 {
                    continue;
                }
                let fresh: Vec<Act> = acts_of(note.mask).into_iter().filter(|a| self.first_seen((note.pid, fsid, *a), now)).collect();
                if fresh.is_empty() {
                    p.skipped += 1;
                    continue;
                }
                let c = Candidate { pid: note.pid as u32, start: start_of(note.pid as u32), fsid, mask: mask_of(&fresh) };
                if self.tx.try_send(c).is_ok() {
                    p.forwarded += 1;
                } else {
                    // Not remembered, so the next use of it is tried again.
                    for a in fresh {
                        self.seen.remove(&(note.pid, fsid, a));
                    }
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    p.dropped += 1;
                }
            }
        }
        Ok(p)
    }
}

#[cfg(target_os = "linux")]
mod run {
    use std::ffi::CString;
    use std::io::Seek;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::{Mutex, PoisonError};

    use super::*;
    use crate::logging::Log;
    use crate::notes::{ShareGroup, VolumeGroup};

    /// The attempt's three steps, on the volumes' group, and what a share's
    /// own group needs.
    struct Marker {
        group: Arc<VolumeGroup>,
        inbox: SyncSender<Candidate>,
        dropped: Arc<AtomicU64>,
        shares: Mutex<Vec<([u8; 8], Arc<ShareGroup>)>>,
    }

    impl Marker {
        /// Watch the share the folder `held` is on by a group and a thread of
        /// its own, which end when it is unmounted. One watched already, by
        /// another mount of it, is left as it is.
        fn watch_share(&self, held: &OwnedFd, seen: &Seen) -> io::Result<()> {
            let mut shares = self.shares.lock().unwrap_or_else(PoisonError::into_inner);
            shares.retain(|(_, g)| g.stands());
            if shares.iter().any(|(fsid, _)| *fsid == seen.fsid) {
                return Ok(());
            }
            if shares.len() >= SHARES_MAX {
                return Err(io::Error::other(format!("{SHARES_MAX} shares are watched already")));
            }
            let group = Arc::new(ShareGroup::new(held.as_raw_fd(), seen.fsid)?);
            let mut reader = Reader::new(self.inbox.clone(), Arc::clone(&self.dropped));
            let own = std::process::id() as i32;
            let watched = Arc::clone(&group);
            std::thread::Builder::new().name("share".into()).spawn(move || {
                while watched.stands() {
                    watched.wait(SHARE_TICK);
                    if let Ok(pass) = reader.pass(&*watched, Instant::now(), &crate::procfs::start_of, own) {
                        continue_after(&pass);
                    }
                }
            })?;
            shares.push((seen.fsid, group));
            Ok(())
        }
    }

    impl Source for ShareGroup {
        fn read(&self, buf: &mut [u8]) -> io::Result<Vec<Note>> {
            ShareGroup::read(self, buf)
        }
    }

    impl Steps for Marker {
        type Held = OwnedFd;

        fn open(&self, point: &[u8]) -> io::Result<OwnedFd> {
            let path = CString::new(point).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            // SAFETY: opens a NUL-terminated path, returning a descriptor or -1.
            let raw = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a descriptor this process now owns alone.
            Ok(unsafe { OwnedFd::from_raw_fd(raw) })
        }

        fn identity(&self, held: &OwnedFd) -> io::Result<Seen> {
            // SAFETY: statx fills the zeroed struct, which lives across the call.
            let mut stx: libc::statx = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::statx(held.as_raw_fd(), c"".as_ptr(), libc::AT_EMPTY_PATH, libc::STATX_MNT_ID, &mut stx) };
            if r != 0 {
                return Err(io::Error::last_os_error());
            }
            if stx.stx_mask & libc::STATX_MNT_ID == 0 {
                return Err(io::Error::other("the kernel gave no mount ID"));
            }
            let id = Identity { mount_id: stx.stx_mnt_id, dev: (stx.stx_dev_major, stx.stx_dev_minor) };
            // The unique ID (`STATX_MNT_ID_UNIQUE`, from Linux 6.8), asked for
            // alone, since it comes in the same field; a kernel without it
            // leaves its bit out of the answer.
            const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
            // SAFETY: as above.
            let mut uniq: libc::statx = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::statx(held.as_raw_fd(), c"".as_ptr(), libc::AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &mut uniq) };
            let unique = (r == 0 && uniq.stx_mask & STATX_MNT_ID_UNIQUE != 0).then_some(uniq.stx_mnt_id);
            // SAFETY: fstatfs into a zeroed struct this function owns.
            let st = unsafe {
                let mut st: libc::statfs = std::mem::zeroed();
                if libc::fstatfs(held.as_raw_fd(), &mut st) != 0 {
                    return Err(io::Error::last_os_error());
                }
                st
            };
            // SAFETY: `f_fsid` is two ints, eight bytes, read as they lie.
            let fsid = unsafe { std::ptr::read_unaligned((&st.f_fsid as *const libc::fsid_t).cast::<[u8; 8]>()) };
            let fsid = known_by(fsid, id.dev);
            Ok(Seen { id, unique, fsid, magic: st.f_type as u64 })
        }

        fn mark(&self, held: &OwnedFd) -> io::Result<()> {
            let Err(e) = self.group.mark_fd(held.as_raw_fd()) else { return Ok(()) };
            let seen = self.identity(held)?;
            if own_group(&e, seen.magic) { self.watch_share(held, &seen) } else { Err(e) }
        }
    }

    impl Source for VolumeGroup {
        fn read(&self, buf: &mut [u8]) -> io::Result<Vec<Note>> {
            VolumeGroup::read(self, buf)
        }
    }

    /// What the thread is given.
    pub struct Setup {
        pub config: Config,
        pub group: Arc<VolumeGroup>,
        pub snapshot: Arc<Shared>,
        pub status: Arc<Mutex<Option<control::protocol::LinuxVolumes>>>,
        pub inbox: SyncSender<Candidate>,
        pub dropped: Arc<AtomicU64>,
        pub log: Log,
    }

    /// Start the thread that follows the mount table and reads the uses,
    /// and return at once.
    pub fn spawn(setup: Setup) -> io::Result<()> {
        std::thread::Builder::new().name("volumes".into()).spawn(move || {
            let (status, log) = (Arc::clone(&setup.status), setup.log.clone());
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| follow(setup)));
            let why = match ended {
                Ok(Ok(())) => return,
                Ok(Err(e)) => e.to_string(),
                Err(_) => "it stopped on a fault".to_owned(),
            };
            log.warning(format!("volumes: the thread that follows the mount table and reads the uses has ended ({why}), so a session's use of a volume is NOT told from here (R-036)"));
            let mut st = status.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(s) = st.as_mut() {
                s.watched = false;
            }
        })?;
        Ok(())
    }

    /// The mount table, read from the start of the file the poll watches
    /// (which is what makes the next change poll again), at most
    /// [`TABLE_MAX`] bytes of it, whatever they are, and said where it was
    /// cut.
    fn read_table(f: &mut std::fs::File) -> Option<Table> {
        f.seek(std::io::SeekFrom::Start(0)).ok()?;
        crate::volumes::read_table_from(f, TABLE_MAX).ok()
    }

    fn follow(s: Setup) -> io::Result<()> {
        let group = s.group;
        let layer: Arc<dyn Layer> = Arc::new(Checked(Marker { group: Arc::clone(&group), inbox: s.inbox.clone(), dropped: Arc::clone(&s.dropped), shares: Mutex::default() }));
        let mut follower = Follower::new(s.config.clone(), Arc::clone(&s.snapshot), Arc::clone(&s.dropped));
        let mut reader = Reader::new(s.inbox, Arc::clone(&s.dropped));
        let mut table = std::fs::File::open("/proc/self/mountinfo").ok();
        let own = std::process::id() as i32;
        let read = |p: &str| std::fs::read_to_string(p).ok();
        let removable = |major: u32, minor: u32| match crate::volumes::removable_of(&read, major, minor) {
            Some(true) => Some(true),
            said => {
                let device = std::fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")).ok();
                if device.is_some_and(|d| crate::volumes::on_usb(&d.to_string_lossy())) { Some(true) } else { said }
            }
        };
        let mut limiter = Limiter::default();
        let mut last: Option<Instant> = None;
        let mut said_start = false;
        // The kernel said the table changed, since the last pass that read it.
        let mut pending = false;
        loop {
            let now = Instant::now();
            let wait = last.map_or(0, |t| TICK.saturating_sub(now.saturating_duration_since(t)).as_millis() as i32);
            let mut fds = [libc::pollfd { fd: group.raw_fd(), events: libc::POLLIN, revents: 0 }, libc::pollfd { fd: table.as_ref().map_or(-1, AsRawFd::as_raw_fd), events: libc::POLLPRI, revents: 0 }];
            // SAFETY: waits on two descriptors this thread holds or ignores.
            unsafe { libc::poll(fds.as_mut_ptr(), 2, wait) };
            let changed = fds[1].revents != 0;
            pending |= changed;
            let pass = match reader.pass(&*group, Instant::now(), &crate::procfs::start_of, own) {
                Ok(p) => p,
                // The group closed under it: the daemon is ending.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            };
            let now = Instant::now();
            // A change comes together with the others in a quarter of a
            // second: the table is read and worked out once in that.
            if let Some(wait) = due_in(last, now) {
                if changed {
                    std::thread::sleep(wait);
                } else {
                    continue_after(&pass);
                    continue;
                }
            }
            let now = Instant::now();
            last = Some(now);
            let read_now = match table.as_mut() {
                Some(t) => read_table(t),
                None => std::fs::File::open("/proc/self/mountinfo").ok().and_then(|mut f| read_table(&mut f)),
            };
            if let Some(t) = read_now {
                let recheck = std::mem::take(&mut pending);
                let vols = crate::volumes::classify_mounts(&t.mounts, &s.config, &removable);
                if !said_start {
                    said_start = true;
                    s.log.info(crate::volumes::start_line(s.config.setting, &vols));
                }
                let said = limiter.pass(now, follower.tick_after(now, &vols, &t, &layer, recheck));
                for l in said.info {
                    s.log.info(l);
                }
                for l in said.warn {
                    s.log.warning(l);
                }
                *s.status.lock().unwrap_or_else(PoisonError::into_inner) = Some(follower.status(true));
            }
            continue_after(&pass);
        }
    }

    /// A pause after a pass that read all it may, so that a flood of uses
    /// costs the thread a part of its time and no more.
    fn continue_after(pass: &Pass) {
        if pass.read >= READ_MAX {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(target_os = "linux")]
pub use run::{Setup, spawn};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volumes::{Setting, classify_mounts, parse_table};
    use std::sync::{Condvar, Mutex, atomic::AtomicBool};

    /// A mount table with a USB disk, an NFS share, an SMB share and an
    /// sshfs mount, as `mountinfo` writes it.
    const TABLE: &str = "\
24 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
28 24 8:17 / /media/dev/usb rw,nosuid,nodev,relatime shared:21 - vfat /dev/sdb1 rw
29 24 0:40 / /mnt/nas rw,relatime shared:22 - nfs4 nas:/export rw
30 24 0:41 / /mnt/win rw,relatime shared:23 - cifs //win/share rw
31 24 0:42 / /mnt/ssh rw,nosuid,nodev,relatime shared:24 - fuse.sshfs dev@box:/srv rw
";

    fn removable(major: u32, minor: u32) -> Option<bool> {
        let sysfs = |p: &str| match p {
            "/sys/dev/block/8:2/../removable" => Some("0\n".to_owned()),
            "/sys/dev/block/8:17/../removable" => Some("1\n".to_owned()),
            _ => None,
        };
        crate::volumes::removable_of(&sysfs, major, minor)
    }

    fn vols_of(bytes: &[u8], config: &Config) -> (Vec<Volume>, Table) {
        let t = parse_table(bytes);
        (classify_mounts(&t.mounts, config, &removable), t)
    }

    fn vols(table: &str) -> (Vec<Volume>, Table) {
        vols_of(table.as_bytes(), &Config::default())
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum Stage {
        Open,
        Identity,
        Mark,
    }

    /// What a step of an attempt does in a test: answers, is refused with an
    /// error number, or waits until it is let go.
    #[derive(Clone, Copy)]
    enum Does {
        Ok,
        Fail(i32),
        Hang,
    }

    struct Gate {
        open: Mutex<bool>,
        cond: Condvar,
    }

    /// The machine the attempts ask: where each point leads, what each step
    /// does, and what it was asked and from which thread.
    /// Where a point leads: what a descriptor opened there sees.
    type Leads = Seen;

    /// What is done once, for the point named, after its mount is asked.
    type Swap = (Vec<u8>, Box<dyn Fn(&World) + Send>);

    struct World {
        leads: Mutex<HashMap<Vec<u8>, Leads>>,
        script: Mutex<HashMap<(Vec<u8>, Stage), Does>>,
        asked: Mutex<Vec<(Stage, Vec<u8>)>>,
        threads: Mutex<Vec<std::thread::ThreadId>>,
        marked: Mutex<Vec<[u8; 8]>>,
        /// What is done, once, when the mount opened at a point has been asked
        /// which it is: where a test swaps what the point leads to.
        after_identity: Mutex<Option<Swap>>,
        gate: Gate,
    }

    impl World {
        /// Every point of the table leads to its own mount.
        fn of(table: &Table) -> Arc<World> {
            let w = World { leads: Mutex::new(HashMap::new()), script: Mutex::new(HashMap::new()), asked: Mutex::new(Vec::new()), threads: Mutex::new(Vec::new()), marked: Mutex::new(Vec::new()), after_identity: Mutex::new(None), gate: Gate { open: Mutex::new(false), cond: Condvar::new() } };
            for m in &table.mounts {
                let magic = if m.fstype == "btrfs" { BTRFS_MAGIC } else { 0 };
                w.leads.lock().expect("lock").insert(m.raw.clone(), Seen { id: Identity { mount_id: m.id, dev: (m.major, m.minor) }, unique: None, fsid: [m.id as u8; 8], magic });
            }
            Arc::new(w)
        }

        fn does(&self, point: &str, stage: Stage, d: Does) {
            self.script.lock().expect("lock").insert((point.as_bytes().to_vec(), stage), d);
        }

        fn leads_to(&self, point: &str, id: Identity, fsid: u8) {
            self.leads.lock().expect("lock").insert(point.as_bytes().to_vec(), Seen { id, unique: None, fsid: [fsid; 8], magic: 0 });
        }

        /// What the point's mount shows of itself, changed.
        fn leads_seen(&self, point: &str, change: impl FnOnce(&mut Seen)) {
            let mut leads = self.leads.lock().expect("lock");
            change(leads.get_mut(point.as_bytes()).expect("a point that leads somewhere"));
        }

        fn gone(&self, point: &str) {
            self.leads.lock().expect("lock").remove(point.as_bytes());
        }

        fn asked_of(&self, point: &str, stage: Stage) -> usize {
            self.asked.lock().expect("lock").iter().filter(|(s, p)| *s == stage && p == point.as_bytes()).count()
        }

        fn release(&self) {
            *self.gate.open.lock().expect("lock") = true;
            self.gate.cond.notify_all();
        }

        fn step(&self, stage: Stage, point: &[u8]) -> io::Result<()> {
            self.asked.lock().expect("lock").push((stage, point.to_vec()));
            self.threads.lock().expect("lock").push(std::thread::current().id());
            let does = self.script.lock().expect("lock").get(&(point.to_vec(), stage)).copied().unwrap_or(Does::Ok);
            match does {
                Does::Ok => Ok(()),
                Does::Fail(e) => Err(io::Error::from_raw_os_error(e)),
                Does::Hang => {
                    let mut open = self.gate.open.lock().expect("lock");
                    while !*open {
                        open = self.gate.cond.wait(open).expect("wait");
                    }
                    Ok(())
                }
            }
        }
    }

    struct Fake(Arc<World>);

    /// An open point, as a descriptor holds it: the mount it was when it was
    /// opened, whatever the point leads to afterwards.
    struct Held {
        point: Vec<u8>,
        seen: Seen,
    }

    impl Steps for Fake {
        type Held = Held;

        fn open(&self, point: &[u8]) -> io::Result<Held> {
            self.0.step(Stage::Open, point)?;
            let leads = self.0.leads.lock().expect("lock").get(point).copied();
            let seen = leads.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
            Ok(Held { point: point.to_vec(), seen })
        }

        fn identity(&self, held: &Held) -> io::Result<Seen> {
            self.0.step(Stage::Identity, &held.point)?;
            let mut hook = self.0.after_identity.lock().expect("lock");
            let swap = if hook.as_ref().is_some_and(|(point, _)| *point == held.point) { hook.take() } else { None };
            drop(hook);
            if let Some((_, swap)) = swap {
                swap(&self.0);
            }
            Ok(held.seen)
        }

        fn mark(&self, held: &Held) -> io::Result<()> {
            self.0.step(Stage::Mark, &held.point)?;
            self.0.marked.lock().expect("lock").push(held.seen.fsid);
            Ok(())
        }
    }

    fn follower() -> (Follower, Arc<Shared>, Arc<AtomicU64>) {
        let (snap, dropped) = (Arc::new(Shared::default()), Arc::new(AtomicU64::new(0)));
        (Follower::new(Config::default(), Arc::clone(&snap), Arc::clone(&dropped)), snap, dropped)
    }

    fn layer(w: &Arc<World>) -> Arc<dyn Layer> {
        Arc::new(Checked(Fake(Arc::clone(w))))
    }

    /// Ticks until `until` holds, a little real time passing between ticks,
    /// for the attempts that answer on threads of their own.
    fn settle(f: &mut Follower, mut now: Instant, v: &[Volume], t: &Table, l: &Arc<dyn Layer>, until: impl Fn(&Follower) -> bool) -> Lines {
        let mut all = Lines::default();
        for _ in 0..200 {
            let said = f.tick(now, v, t, l);
            all.info.extend(said.info);
            all.warn.extend(said.warn);
            if until(f) {
                return all;
            }
            std::thread::sleep(Duration::from_millis(5));
            now += Duration::from_millis(5);
        }
        panic!("not settled: {:?}", f.status(true));
    }

    /// Whether every attempt has ended, within a second: an attempt's thread
    /// ends a moment after it has answered.
    fn ended(f: &Follower) -> bool {
        for _ in 0..200 {
            if f.outstanding() == 0 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// A share whose server does not answer holds up no tick, at whichever of
    /// the three steps it waits: the tick that meets it returns in a moment,
    /// the volumes that answer are marked, the share is said once not to have
    /// answered and is not asked again while its attempt is out, and it is
    /// marked when the attempt returns at last.
    #[test]
    fn a_share_that_does_not_answer_holds_up_no_tick_at_any_step_and_is_asked_once() {
        for stage in [Stage::Open, Stage::Identity, Stage::Mark] {
            let (mut f, snap, _) = follower();
            let (v, t) = vols(TABLE);
            let w = World::of(&t);
            w.does("/mnt/nas", stage, Does::Hang);
            let l = layer(&w);
            let t0 = Instant::now();
            let began = Instant::now();
            let said = f.tick(t0, &v, &t, &l);
            assert!(began.elapsed() < Duration::from_secs(1), "{stage:?}: the tick waited on the share: {:?}", began.elapsed());
            assert!(said.warn.is_empty(), "{stage:?}: not yet past its time: {said:?}");
            let said = settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() >= 3);
            assert_eq!(f.marked().iter().map(|m| m.point.as_str()).collect::<Vec<_>>(), ["/media/dev/usb", "/mnt/win", "/mnt/ssh"], "{stage:?}: {said:?}");
            assert!(snap.get().by_fsid(&[28; 8]).is_some(), "and the worker's snapshot has them");
            let late = t0 + Duration::from_secs(3);
            let began = Instant::now();
            let said = f.tick(late, &v, &t, &l);
            assert!(began.elapsed() < Duration::from_secs(1));
            assert_eq!(said.warn.len(), 1, "{stage:?}: {said:?}");
            assert!(said.warn[0].contains("/mnt/nas did not answer in 2 s") && said.warn[0].contains("not asked again until it does"), "{said:?}");
            assert!(f.tick(late + Duration::from_secs(60), &v, &t, &l).warn.is_empty(), "said once");
            assert_eq!(w.asked_of("/mnt/nas", Stage::Open), 1, "{stage:?}: no second attempt while one is out");
            assert_eq!(f.outstanding(), 1);
            let st = f.status(true);
            assert_eq!(st.stuck, ["/mnt/nas"]);
            assert!(!st.marked.contains(&"/mnt/nas".to_owned()));
            w.release();
            let said = settle(&mut f, late + Duration::from_secs(61), &v, &t, &l, |f| f.marked().len() == 4);
            assert!(said.info.iter().any(|l| l.contains("/mnt/nas marked")), "{stage:?}: {said:?}");
            assert_eq!(f.status(true).stuck.len(), 0);
            assert!(ended(&f), "the attempt that returned is no longer outstanding");
        }
    }

    /// Every step of every attempt is made on a thread of its own, never on
    /// the one that ticks.
    #[test]
    fn no_step_of_an_attempt_is_made_on_the_ticking_thread() {
        let (mut f, _, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        let l = layer(&w);
        settle(&mut f, Instant::now(), &v, &t, &l, |f| f.marked().len() == 4);
        let here = std::thread::current().id();
        let on = w.threads.lock().expect("lock");
        assert_eq!(on.len(), 12, "three steps for each of four volumes");
        assert!(on.iter().all(|t| *t != here), "a step was made on the ticking thread");
        let unique: std::collections::HashSet<_> = on.iter().collect();
        assert_eq!(unique.len(), 4, "each attempt on a thread of its own");
    }

    /// A table of `n` removable disks of a file system a disk has, named by
    /// `--volume` so that they are judged, none a share or a FUSE mount.
    fn disks(n: usize) -> (Vec<Volume>, Table, Config) {
        let text: String = (0..n).map(|i| format!("{} 24 8:{} / /mnt/d{i} rw - ext4 /dev/sdx{i} rw\n", 100 + i, 100 + i)).collect();
        let config = Config { listed: (0..n).map(|i| format!("/mnt/d{i}")).collect(), ..Config::default() };
        let (v, t) = vols_of(text.as_bytes(), &config);
        (v, t, config)
    }

    /// The attempts outstanding are capped, each volume past it said once for
    /// its own mount with why, and marked once an attempt returns.
    #[test]
    fn the_attempts_outstanding_are_capped_and_each_volume_refused_room_says_why_once() {
        let (v, t, config) = disks(WORKERS_MAX + 3);
        let (snap, dropped) = (Arc::new(Shared::default()), Arc::new(AtomicU64::new(0)));
        let mut f = Follower::new(config, snap, dropped);
        let w = World::of(&t);
        for i in 0..WORKERS_MAX + 3 {
            w.does(&format!("/mnt/d{i}"), Stage::Mark, Does::Hang);
        }
        let l = layer(&w);
        let t0 = Instant::now();
        let began = Instant::now();
        let said = f.tick(t0, &v, &t, &l);
        assert!(began.elapsed() < Duration::from_secs(1));
        assert_eq!(f.outstanding(), WORKERS_MAX, "no more attempts than the cap");
        assert_eq!(said.warn.len(), 3, "each of the three refused is said once: {said:?}");
        assert!(said.warn.iter().all(|w| w.contains("eight attempts on volumes are outstanding")), "{said:?}");
        assert!(f.tick(t0 + Duration::from_secs(1), &v, &t, &l).warn.iter().all(|w| w.contains("did not answer")), "the refusal is not said again");
        let failed = f.status(true).failed;
        assert_eq!(failed.len(), 3, "and shown, with why");
        assert!(failed[0].contains("not marked yet, since eight attempts on volumes are outstanding"), "{failed:?}");
        // Each asks on a thread of its own, which may not have run yet.
        let asked = || (0..WORKERS_MAX + 3).map(|i| w.asked_of(&format!("/mnt/d{i}"), Stage::Open)).sum::<usize>();
        let until = Instant::now() + Duration::from_secs(30);
        while asked() < WORKERS_MAX && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(asked(), WORKERS_MAX);
        w.release();
        settle(&mut f, t0 + Duration::from_secs(5), &v, &t, &l, |f| f.marked().len() == WORKERS_MAX + 3);
        assert!(ended(&f));
    }

    /// Of the attempts, shares and FUSE mounts may hold only a part, and FUSE
    /// mounts a part of that: a session's FUSE servers that never answer
    /// cannot take the room a disk needs, nor the room of an NFS or CIFS share,
    /// which are marked while they hang.
    #[test]
    fn fuse_mounts_that_hang_take_the_room_of_neither_a_disk_nor_a_network_share() {
        let hung: String = (0..FUSE_MAX + 3).map(|i| format!("{} 24 0:{} / /mnt/f{i} rw - fuse.sshfs s{i}:/ rw\n", 200 + i, 60 + i)).collect();
        let text = format!("24 1 8:2 / / rw - ext4 /dev/sda2 rw\n{hung}28 24 8:17 / /media/dev/usb rw - vfat /dev/sdb1 rw\n29 24 0:40 / /mnt/nas rw - nfs4 nas:/export rw\n30 24 0:41 / /mnt/win rw - cifs //win/share rw\n");
        let (v, t) = vols(&text);
        let (mut f, _, _) = follower();
        let w = World::of(&t);
        for i in 0..FUSE_MAX + 3 {
            w.does(&format!("/mnt/f{i}"), Stage::Mark, Does::Hang);
        }
        let l = layer(&w);
        let t0 = Instant::now();
        let said = settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 3);
        let marked: Vec<String> = f.marked().into_iter().map(|m| m.point).collect();
        assert!(marked.contains(&"/media/dev/usb".to_owned()) && marked.contains(&"/mnt/nas".to_owned()) && marked.contains(&"/mnt/win".to_owned()), "the disk and the shares are marked while the FUSE servers hang: {marked:?}");
        assert_eq!(f.outstanding(), FUSE_MAX, "the FUSE mounts hold no more than their part");
        let refused: Vec<&String> = said.warn.iter().filter(|w| w.contains("two attempts on FUSE mounts are outstanding")).collect();
        assert_eq!(refused.len(), 3, "the three past it are each said once: {said:?}");
        let st = f.status(true);
        assert_eq!(st.failed.iter().filter(|l| l.contains("two attempts on FUSE mounts")).count(), 3, "{st:?}");
        w.release();
        settle(&mut f, t0 + Duration::from_secs(5), &v, &t, &l, |f| f.marked().len() == FUSE_MAX + 6);
        assert!(ended(&f));
    }

    /// Where the network shares hang too, the two places that FUSE mounts cannot
    /// take are the shares', and each is marked as soon as it answers, not
    /// refused for room.
    #[test]
    fn the_places_fuse_cannot_take_are_held_by_network_shares_that_hang() {
        let hung: String = (0..FUSE_MAX + 3).map(|i| format!("{} 24 0:{} / /mnt/f{i} rw - fuse.sshfs s{i}:/ rw\n", 200 + i, 60 + i)).collect();
        let text = format!("24 1 8:2 / / rw - ext4 /dev/sda2 rw\n{hung}29 24 0:40 / /mnt/nas rw - nfs4 nas:/export rw\n30 24 0:41 / /mnt/win rw - cifs //win/share rw\n");
        let (v, t) = vols(&text);
        let (mut f, _, _) = follower();
        let w = World::of(&t);
        for i in 0..FUSE_MAX + 3 {
            w.does(&format!("/mnt/f{i}"), Stage::Mark, Does::Hang);
        }
        w.does("/mnt/nas", Stage::Mark, Does::Hang);
        w.does("/mnt/win", Stage::Mark, Does::Hang);
        let l = layer(&w);
        let t0 = Instant::now();
        for i in 0..40 {
            f.tick(t0 + Duration::from_millis(5 * i), &v, &t, &l);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(f.outstanding(), NET_MAX, "the four places are held");
        assert!(w.asked_of("/mnt/nas", Stage::Mark) == 1 && w.asked_of("/mnt/win", Stage::Mark) == 1, "each share was asked, and not refused for room");
        assert!(f.status(true).failed.iter().all(|l| l.contains("/mnt/f")), "only FUSE mounts wait for room: {:?}", f.status(true));
        w.release();
        settle(&mut f, t0 + Duration::from_secs(5), &v, &t, &l, |f| f.marked().len() == FUSE_MAX + 5);
        assert!(ended(&f));
    }

    /// Network shares that hang hold no more than their part either, and a disk is
    /// marked past them.
    #[test]
    fn network_shares_that_hang_hold_no_more_than_their_part_and_a_disk_is_marked() {
        let hung: String = (0..NET_MAX + 2).map(|i| format!("{} 24 0:{} / /mnt/n{i} rw - nfs4 s{i}:/ rw\n", 200 + i, 60 + i)).collect();
        let text = format!("24 1 8:2 / / rw - ext4 /dev/sda2 rw\n{hung}28 24 8:17 / /media/dev/usb rw - vfat /dev/sdb1 rw\n");
        let (v, t) = vols(&text);
        let (mut f, _, _) = follower();
        let w = World::of(&t);
        for i in 0..NET_MAX + 2 {
            w.does(&format!("/mnt/n{i}"), Stage::Mark, Does::Hang);
        }
        let l = layer(&w);
        let t0 = Instant::now();
        let said = settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 1);
        assert_eq!(f.marked()[0].point, "/media/dev/usb");
        assert_eq!(f.outstanding(), NET_MAX, "the servers hold no more than their part");
        assert_eq!(said.warn.iter().filter(|w| w.contains("four attempts on shares and FUSE mounts are outstanding")).count(), 2, "{said:?}");
        w.release();
        settle(&mut f, t0 + Duration::from_secs(5), &v, &t, &l, |f| f.marked().len() == NET_MAX + 3);
        assert!(ended(&f));
    }

    /// The value that tells a btrfs file system, as the kernel's own list has it.
    #[test]
    fn btrfs_is_told_by_the_magic_the_kernel_gives_it() {
        assert_eq!(BTRFS_MAGIC, 0x9123_683e);
        assert!(anonymous_devices("btrfs") && !anonymous_devices("ext4") && !anonymous_devices("xfs") && !anonymous_devices("nfs4"));
    }

    /// What holds a FUSE mount's room, a network share's or a disk's: FUSE's by
    /// its type alone, `fuseblk`'s disks among the disks.
    #[test]
    fn a_fuse_mount_a_share_and_a_disk_are_told_apart_by_type() {
        for (t, k) in [("fuse.sshfs", Kind::Fuse), ("fuse.rclone", Kind::Fuse), ("fuse", Kind::Fuse), ("nfs4", Kind::Net), ("cifs", Kind::Net), ("9p", Kind::Net), ("virtiofs", Kind::Net), ("fuseblk", Kind::Disk), ("vfat", Kind::Disk), ("ext4", Kind::Disk), ("exfat", Kind::Disk)] {
            assert_eq!(kind_of(t), k, "{t}");
        }
    }

    /// A mount that is gone from the table is forgotten at once, its attempt
    /// left to end alone and the room it held given back as the attempt ends.
    #[test]
    fn a_stuck_slot_whose_mount_is_gone_is_forgotten_at_once() {
        let (mut f, _, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        w.does("/mnt/nas", Stage::Open, Does::Hang);
        let l = layer(&w);
        let t0 = Instant::now();
        settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 3);
        f.tick(t0 + Duration::from_secs(3), &v, &t, &l);
        assert_eq!(f.status(true).stuck, ["/mnt/nas"]);
        let (v2, t2) = vols(&TABLE.replace("29 24 0:40 / /mnt/nas rw,relatime shared:22 - nfs4 nas:/export rw\n", ""));
        f.tick(t0 + Duration::from_secs(4), &v2, &t2, &l);
        let st = f.status(true);
        assert!(st.stuck.is_empty() && st.failed.is_empty(), "{st:?}");
        w.release();
        assert!(ended(&f), "the abandoned attempt ends and gives back its room");
    }

    /// A volume the kernel will not mark is said once for its mount and
    /// asked once; a new mount of it is asked once more.
    #[test]
    fn a_volume_the_kernel_will_not_mark_is_asked_and_said_once_for_each_mount() {
        let (mut f, _, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        w.does("/mnt/ssh", Stage::Mark, Does::Fail(libc::EOPNOTSUPP));
        let l = layer(&w);
        let t0 = Instant::now();
        let mut said = settle(&mut f, t0, &v, &t, &l, |f| f.status(true).unsupported.len() == 1);
        for i in 1..=20 {
            said.warn.extend(f.tick(t0 + Duration::from_millis(250 * i), &v, &t, &l).warn);
        }
        assert_eq!(said.warn.iter().filter(|w| w.contains("/mnt/ssh cannot be marked")).count(), 1, "said once: {said:?}");
        assert!(said.warn[0].contains("not asked again for this mount"));
        assert_eq!(w.asked_of("/mnt/ssh", Stage::Mark), 1, "asked once, not at every reading");
        let st = f.status(true);
        assert_eq!(st.unsupported.len(), 1);
        assert!(st.unsupported[0].starts_with("/mnt/ssh: "), "{st:?}");
        assert!(st.failed.is_empty() && st.stuck.is_empty());
        let again = TABLE.replace("31 24 0:42", "77 24 0:42");
        let (v2, t2) = vols(&again);
        let w2 = World::of(&t2);
        w2.does("/mnt/ssh", Stage::Mark, Does::Fail(libc::EOPNOTSUPP));
        let l2 = layer(&w2);
        settle(&mut f, t0 + Duration::from_secs(10), &v2, &t2, &l2, |_| w2.asked_of("/mnt/ssh", Stage::Mark) == 1);
        for e in [libc::ENODEV, libc::EXDEV, libc::EINVAL, libc::ENOSYS, libc::ENOTSUP] {
            assert!(never(&io::Error::from_raw_os_error(e)), "{e}");
        }
        assert!(!never(&io::Error::from_raw_os_error(libc::EIO)) && !never(&io::Error::other("x")));
    }

    /// A failure that may pass is asked again after a wait that doubles to a
    /// bound, said once, shown while it lasts, and gone from the status when
    /// the volume is marked.
    #[test]
    fn a_failure_that_may_pass_is_asked_again_after_a_wait_that_doubles() {
        let (mut f, _, _) = follower();
        let (v, t) = vols("29 24 0:40 / /mnt/nas rw - nfs4 nas:/export rw\n");
        let w = World::of(&t);
        w.does("/mnt/nas", Stage::Mark, Does::Fail(libc::EIO));
        let l = layer(&w);
        let t0 = Instant::now();
        let mut said = settle(&mut f, t0, &v, &t, &l, |f| f.status(true).failed.len() == 1);
        assert_eq!(w.asked_of("/mnt/nas", Stage::Mark), 1);
        let ask = |f: &mut Follower, secs: u64, said: &mut Lines| {
            said.warn.extend(f.tick(t0 + Duration::from_secs(secs), &v, &t, &l).warn);
            std::thread::sleep(Duration::from_millis(100));
            said.warn.extend(f.tick(t0 + Duration::from_secs(secs), &v, &t, &l).warn);
        };
        ask(&mut f, 10, &mut said);
        assert_eq!(w.asked_of("/mnt/nas", Stage::Mark), 1, "not before the wait");
        ask(&mut f, 31, &mut said);
        assert_eq!(w.asked_of("/mnt/nas", Stage::Mark), 2, "after it");
        ask(&mut f, 31 + 40, &mut said);
        assert_eq!(w.asked_of("/mnt/nas", Stage::Mark), 2, "the second wait is twice the first");
        ask(&mut f, 31 + 61, &mut said);
        assert_eq!(w.asked_of("/mnt/nas", Stage::Mark), 3);
        assert_eq!(said.warn.iter().filter(|w| w.contains("could not be marked")).count(), 1, "said once: {said:?}");
        assert!(f.status(true).failed[0].starts_with("/mnt/nas: "));
        w.does("/mnt/nas", Stage::Mark, Does::Ok);
        ask(&mut f, 31 + 61 + 130, &mut said);
        assert_eq!(f.status(true).failed.len(), 0, "marked at last, and no longer failing");
        assert_eq!(f.marked().len(), 1);
    }

    /// The marks follow the mount table: a mount made is marked once, one
    /// seen again is not marked again, one removed is forgotten, made again it
    /// is marked again, the same device mounted anew within a reading is
    /// marked again for its new file system, and the mark of a mount that goes
    /// while another of the device stays is made again through the other.
    #[test]
    fn the_marks_follow_the_mount_table() {
        let (mut f, snap, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        let l = layer(&w);
        let t0 = Instant::now();
        let (none, tn) = vols("24 1 8:2 / / rw - ext4 /dev/sda2 rw\n");
        assert_eq!(f.tick(t0, &none, &tn, &l), Lines::default(), "nothing mounted, nothing marked");
        let said = settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 4);
        assert_eq!(said.info.iter().filter(|l| l.contains(" marked, so a session's use")).count(), 4);
        assert_eq!(snap.get().marked.len(), 4);
        assert_eq!(snap.get().mounts.len(), 5, "the table is the worker's too");
        assert_eq!(w.asked_of("/media/dev/usb", Stage::Mark), 1);
        f.tick(t0 + Duration::from_secs(1), &v, &t, &l);
        assert_eq!(w.asked_of("/media/dev/usb", Stage::Mark), 1, "seen again: not marked again");
        let (without, m2) = vols(&TABLE.replace("28 24 8:17 / /media/dev/usb rw,nosuid,nodev,relatime shared:21 - vfat /dev/sdb1 rw\n", ""));
        let said = f.tick(t0 + Duration::from_secs(2), &without, &m2, &l);
        assert_eq!(said.info, ["volumes: /media/dev/usb is no longer mounted, so it is forgotten (R-036)"]);
        assert_eq!(snap.get().marked.len(), 3);
        settle(&mut f, t0 + Duration::from_secs(3), &v, &t, &l, |f| f.marked().len() == 4);
        assert_eq!(w.asked_of("/media/dev/usb", Stage::Mark), 2, "made again: marked again");
        // The same device mounted anew, a new mount ID.
        let renewed = TABLE.replace("28 24 8:17", "99 24 8:17");
        let (v3, t3) = vols(&renewed);
        let w3 = World::of(&t3);
        let l3 = layer(&w3);
        settle(&mut f, t0 + Duration::from_secs(4), &v3, &t3, &l3, |f| f.marked().iter().any(|m| m.mount_id == 99));
        assert_eq!(f.marked().iter().find(|m| m.point == "/media/dev/usb").map(|m| m.mount_id), Some(99), "marked again for its new file system");
        // The mount it was marked through goes, a bind mount of the device stays.
        let only_bind = renewed.replace("99 24 8:17 / /media/dev/usb rw,nosuid,nodev,relatime shared:21", "33 24 8:17 /photos /home/dev/photos rw,nosuid,nodev,relatime shared:21");
        let (v4, t4) = vols(&only_bind);
        let w4 = World::of(&t4);
        let l4 = layer(&w4);
        settle(&mut f, t0 + Duration::from_secs(5), &v4, &t4, &l4, |f| f.marked().iter().any(|m| m.point == "/home/dev/photos"));
        assert_eq!(f.marked().iter().find(|m| m.key == (8, 17)).map(|m| m.point.as_str()), Some("/home/dev/photos"), "marked again through the mount that stays");
    }

    /// A mount ID given again to another mount does not keep the old mount's
    /// mark: the slot is the mount's ID, device, part, type and source, and a
    /// change in any is a new volume, built from nothing.
    #[test]
    fn a_mount_id_given_to_another_mount_is_a_new_volume_from_nothing() {
        let (mut f, _, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        let l = layer(&w);
        let t0 = Instant::now();
        settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 4);
        for (what, text) in [
            ("another source", TABLE.replace("nas:/export", "other:/export")),
            ("another type", TABLE.replace("nfs4 nas:/export", "nfs nas:/export")),
            ("another part", TABLE.replace("29 24 0:40 / /mnt/nas", "29 24 0:40 /sub /mnt/nas")),
            ("another device", TABLE.replace("29 24 0:40 / /mnt/nas", "29 24 0:45 / /mnt/nas")),
        ] {
            let (v2, t2) = vols(&text);
            let w2 = World::of(&t2);
            let l2 = layer(&w2);
            let said = f.tick(t0 + Duration::from_secs(1), &v2, &t2, &l2);
            assert!(said.info.iter().any(|l| l.contains("/mnt/nas is no longer mounted, so it is forgotten")), "{what}: the old slot is forgotten: {said:?}");
            settle(&mut f, t0 + Duration::from_secs(1), &v2, &t2, &l2, |f| f.marked().iter().any(|m| m.point == "/mnt/nas"));
            assert_eq!(w2.asked_of("/mnt/nas", Stage::Mark), 1, "{what}: and asked again, from nothing");
            let (v, t) = vols(TABLE);
            let w = World::of(&t);
            settle(&mut f, t0 + Duration::from_secs(2), &v, &t, &layer(&w), |f| f.marked().len() == 4);
        }
    }

    /// A point that leads to another mount than the table named is never
    /// marked under that name: nothing is marked, it is said once, shown as
    /// not marked yet, and asked again after the wait, so that the volume is
    /// marked once what covered its point has gone; and a table that names the
    /// mount that is there marks that one.
    #[test]
    fn a_point_that_now_leads_to_another_mount_is_never_marked_under_the_old_name_and_is_asked_again() {
        let (mut f, snap, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        // Another file system is mounted over the share's point before the attempt.
        w.leads_to("/mnt/nas", Identity { mount_id: 500, dev: (0, 99) }, 99);
        let l = layer(&w);
        let t0 = Instant::now();
        let mut said = settle(&mut f, t0, &v, &t, &l, |f| f.status(true).failed.len() == 1);
        for i in 1..=20 {
            said.warn.extend(f.tick(t0 + Duration::from_secs(i), &v, &t, &l).warn);
        }
        assert_eq!(w.marked.lock().expect("lock").iter().filter(|f| **f == [99; 8]).count(), 0, "the other file system is not marked");
        assert!(snap.get().by_fsid(&[99; 8]).is_none());
        assert_eq!(said.warn.iter().filter(|w| w.contains("/mnt/nas: its point now leads to mount 500 (device 0:99), not mount 29 (device 0:40)")).count(), 1, "said once: {said:?}");
        assert_eq!(w.asked_of("/mnt/nas", Stage::Open), 1, "and not asked again before the wait");
        assert!(f.status(true).failed[0].starts_with("/mnt/nas: its point now leads to mount 500"), "{:?}", f.status(true));
        assert!(f.status(true).unsupported.is_empty(), "it is no latch: {:?}", f.status(true));
        // What covered the point goes: the next asking marks the mount.
        w.leads_to("/mnt/nas", Identity { mount_id: 29, dev: (0, 40) }, 29);
        f.tick(t0 + Duration::from_secs(31), &v, &t, &l);
        settle(&mut f, t0 + Duration::from_secs(31), &v, &t, &l, |f| f.marked().iter().any(|m| m.point == "/mnt/nas"));
        assert_eq!(w.asked_of("/mnt/nas", Stage::Open), 2, "asked again after the wait");
        assert!(f.status(true).failed.is_empty());
        // A table that names the mount that was there marks it, once.
        let (v2, t2) = vols(&TABLE.replace("29 24 0:40 / /mnt/nas rw,relatime shared:22 - nfs4 nas:/export rw", "500 24 0:99 / /mnt/nas rw,relatime shared:22 - nfs4 nas:/export rw"));
        let w2 = World::of(&t2);
        let l2 = layer(&w2);
        settle(&mut f, t0 + Duration::from_secs(40), &v2, &t2, &l2, |f| f.marked().iter().any(|m| m.mount_id == 500));
        assert_eq!(w2.asked_of("/mnt/nas", Stage::Mark), 1);
    }

    /// What an attempt marks is the mount it opened and checked, whatever the
    /// point leads to after: another file system mounted over the share's
    /// point between the check and the mark is not marked in its place.
    #[test]
    fn a_point_replaced_between_the_check_and_the_mark_marks_what_was_checked() {
        let (mut f, snap, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        *w.after_identity.lock().expect("lock") = Some((b"/mnt/nas".to_vec(), Box::new(|w: &World| w.leads_to("/mnt/nas", Identity { mount_id: 500, dev: (0, 99) }, 99))));
        let l = layer(&w);
        settle(&mut f, Instant::now(), &v, &t, &l, |f| f.marked().len() == 4);
        assert!(w.marked.lock().expect("lock").iter().all(|f| *f != [99; 8]), "the file system mounted over the point is not marked");
        assert!(snap.get().by_fsid(&[29; 8]).is_some_and(|m| m.point == "/mnt/nas"), "the mount that was checked is");
        assert!(snap.get().by_fsid(&[99; 8]).is_none());
    }

    /// A point that leads to a mount of the same ID but another device is
    /// not the mount the table named either: both are compared.
    #[test]
    fn a_point_that_leads_to_the_same_mount_id_on_another_device_is_not_marked() {
        let (mut f, _, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        w.leads_to("/mnt/win", Identity { mount_id: 30, dev: (0, 77) }, 77);
        // And the mount ID alone refuses a point that leads to another mount of the same device.
        w.leads_seen("/mnt/ssh", |s| s.id.mount_id = 600);
        let l = layer(&w);
        let said = settle(&mut f, Instant::now(), &v, &t, &l, |f| f.status(true).failed.len() == 2);
        assert!(said.warn.iter().any(|w| w.contains("/mnt/win: its point now leads to mount 30 (device 0:77), not mount 30 (device 0:41)")), "{said:?}");
        assert!(w.marked.lock().expect("lock").iter().all(|f| *f != [77; 8]));
        assert!(f.marked().iter().all(|m| m.point != "/mnt/win"));
        assert!(f.status(true).failed.iter().any(|l| l.starts_with("/mnt/ssh: its point now leads to mount 600 (device 0:42), not mount 31 (device 0:42)")), "{:?}", f.status(true));
        assert!(f.marked().iter().all(|m| m.point != "/mnt/ssh"));
    }

    /// A line of the mount table that cannot be read whole is said once, with
    /// how many, and the follower goes on with the rest.
    #[test]
    fn a_line_of_the_table_that_cannot_be_read_is_said_once_and_the_rest_are_marked() {
        let mut bytes = TABLE.as_bytes().to_vec();
        bytes.extend_from_slice(b"\xff\xfe\nnot a mount line\n");
        let (v, t) = vols_of(&bytes, &Config::default());
        assert_eq!(t.skipped, 2);
        let (mut f, _, _) = follower();
        let w = World::of(&t);
        let l = layer(&w);
        let t0 = Instant::now();
        let first = f.tick(t0, &v, &t, &l);
        assert_eq!(first.warn.iter().filter(|w| w.contains("2 line(s) of the mount table could not be read whole")).count(), 1, "{first:?}");
        let again = f.tick(t0 + Duration::from_secs(1), &v, &t, &l);
        assert!(again.warn.iter().all(|w| !w.contains("could not be read whole")), "said once: {again:?}");
        settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 4);
    }

    /// A table cut where the line bound or the byte bound cut it is said, with
    /// where and how many mounts were read, at most once a minute and again
    /// when the count has changed; the status says where it was cut, a volume
    /// marked that the cut table does not show stays marked, and a table read
    /// whole says nothing of the kind and forgets what is gone.
    #[test]
    fn a_table_that_was_cut_is_said_at_most_once_a_minute_and_forgets_no_mark() {
        let (v, t) = vols(TABLE);
        let (mut f, _, _) = follower();
        let w = World::of(&t);
        let l = layer(&w);
        let t0 = Instant::now();
        settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 4);
        let cut = |n: usize| Table { mounts: t.mounts[..n].to_vec(), cut_bytes: Some(32 * 1024 * 1024), ..Table::default() };
        // The volumes of a cut table are those of the mounts it shows.
        let vols_of_first = |n: usize| classify_mounts(&t.mounts[..n], &Config::default(), &removable);
        let first = f.tick(t0 + Duration::from_secs(1), &vols_of_first(2), &cut(2), &l);
        assert_eq!(first.warn.iter().filter(|w| w.contains("was cut at 32 MiB with 2 mounts read, so a volume mounted after the cut is NOT seen")).count(), 1, "{first:?}");
        assert_eq!(f.status(true).cut, "32 MiB");
        assert_eq!(f.marked().len(), 4, "what was marked stays marked, though the cut table does not show it");
        assert!(first.info.iter().all(|l| !l.contains("forgotten")), "{first:?}");
        let again = f.tick(t0 + Duration::from_secs(5), &vols_of_first(2), &cut(2), &l);
        assert!(again.warn.iter().all(|w| !w.contains("was cut")), "the same count within a minute: {again:?}");
        let later = f.tick(t0 + Duration::from_secs(70), &vols_of_first(2), &cut(2), &l);
        assert!(later.warn.iter().all(|w| !w.contains("was cut")), "the same count again is not said again: {later:?}");
        let changed = f.tick(t0 + Duration::from_secs(80), &vols_of_first(3), &cut(3), &l);
        assert_eq!(changed.warn.iter().filter(|w| w.contains("was cut at 32 MiB with 3 mounts read")).count(), 1, "a new count, a minute on: {changed:?}");
        let by_lines = Table { mounts: t.mounts[..2].to_vec(), truncated: true, ..Table::default() };
        let lines = f.tick(t0 + Duration::from_secs(200), &vols_of_first(2), &by_lines, &l);
        assert!(lines.warn.iter().any(|w| w.contains("was cut at 100000 lines")), "{lines:?}");
        assert_eq!(f.status(true).cut, "100000 lines");
        // Read whole, it says nothing, the cut is gone from the status, and a mount that is not there is forgotten.
        let (v2, t2) = vols(&TABLE.replace("29 24 0:40 / /mnt/nas rw,relatime shared:22 - nfs4 nas:/export rw\n", ""));
        let whole = f.tick(t0 + Duration::from_secs(210), &v2, &t2, &l);
        assert!(whole.warn.iter().all(|w| !w.contains("was cut")), "{whole:?}");
        assert_eq!(f.status(true).cut, "");
        assert!(whole.info.iter().any(|l| l.contains("/mnt/nas is no longer mounted")), "{whole:?}");
        // A cut again, a minute on, is said afresh, though the count is the same as last said.
        let afresh = f.tick(t0 + Duration::from_secs(215), &v2, &Table { cut_bytes: Some(32 << 20), ..t2.clone() }, &l);
        assert!(afresh.warn.iter().any(|w| w.contains("was cut at 32 MiB")), "{afresh:?}");
    }

    /// A file system whose subvolumes each report a device of their own is
    /// identified by its type and its identifier, not by the device the table
    /// gives; any other is refused where the device differs.
    #[test]
    fn a_btrfs_mount_is_known_by_its_type_and_identifier_and_any_other_by_its_device() {
        let text = "24 1 8:2 / / rw - ext4 /dev/sda2 rw\n40 24 0:60 / /mnt/b rw - btrfs /dev/sdc1 rw\n41 24 0:61 / /mnt/n rw - nfs4 nas:/e rw\n";
        let (v, t) = vols_of(text.as_bytes(), &Config { listed: vec!["/mnt/b".into()], ..Config::default() });
        assert_eq!(v.len(), 2, "the btrfs mount is listed, so it is a volume");
        let (mut f, _, _) = follower();
        let w = World::of(&t);
        // statx gives the subvolume's own device, which is none the table gives.
        w.leads_seen("/mnt/b", |s| s.id.dev = (0, 77));
        // An ext4-shaped mount whose device differs is not the mount.
        w.leads_seen("/mnt/n", |s| s.id.dev = (0, 99));
        let l = layer(&w);
        let t0 = Instant::now();
        settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 1 && f.status(true).failed.len() == 1);
        assert_eq!(f.marked()[0].point, "/mnt/b", "marked, whatever device statx gave");
        assert!(f.status(true).failed[0].starts_with("/mnt/n: its point now leads to mount 41 (device 0:99), not mount 41 (device 0:61)"), "{:?}", f.status(true));
        // A point that leads to another btrfs mount is not this one, by its mount ID alone.
        let (mut h, _, _) = follower();
        let w3 = World::of(&t);
        w3.leads_seen("/mnt/b", |s| s.id.mount_id = 500);
        let l3 = layer(&w3);
        settle(&mut h, t0, &v, &t, &l3, |h| h.status(true).failed.iter().any(|l| l.contains("/mnt/b: its point now leads to mount 500")));
        assert!(h.marked().iter().all(|m| m.point != "/mnt/b"));
        // A point that leads to a file system that is not btrfs is not marked as one.
        let (mut g, _, _) = follower();
        let w2 = World::of(&t);
        w2.leads_seen("/mnt/b", |s| s.magic = 0xef53);
        let l2 = layer(&w2);
        settle(&mut g, t0, &v, &t, &l2, |g| g.status(true).failed.iter().any(|l| l.contains("/mnt/b: its point now leads to a file system that is not btrfs")));
        assert!(g.marked().iter().all(|m| m.point != "/mnt/b"));
    }

    /// The same device mounted again under the same mount ID, between two
    /// readings of a table that is the same, is found by the kernel's unique ID
    /// when the kernel gives one, once the kernel says the table changed, and
    /// marked afresh; a table that did not change asks nothing, and a kernel
    /// with no unique ID keeps what it had.
    #[test]
    fn a_mount_made_again_under_the_same_id_is_marked_afresh_where_the_kernel_gives_a_unique_id() {
        let (v, t) = vols(TABLE);
        let (mut f, snap, _) = follower();
        let w = World::of(&t);
        for p in ["/media/dev/usb", "/mnt/nas", "/mnt/win", "/mnt/ssh"] {
            w.leads_seen(p, |s| s.unique = Some(1000 + s.id.mount_id));
        }
        let l = layer(&w);
        let t0 = Instant::now();
        settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 4);
        assert_eq!(w.asked_of("/media/dev/usb", Stage::Mark), 1);
        // The disk is unmounted and mounted again under the same ID, inside one reading: the table is the same, the unique ID is not, and the old file system's mark is gone.
        w.leads_seen("/media/dev/usb", |s| {
            s.unique = Some(2000);
            s.fsid = [77; 8];
        });
        let quiet = f.tick(t0 + Duration::from_secs(1), &v, &t, &l);
        std::thread::sleep(Duration::from_millis(150));
        let quiet2 = f.tick(t0 + Duration::from_secs(1), &v, &t, &l);
        assert!(quiet.info.is_empty() && quiet2.info.is_empty() && f.marked().iter().any(|m| m.fsid == [28; 8]), "a table the kernel did not say changed asks nothing: {quiet:?}");
        assert_eq!(w.asked_of("/media/dev/usb", Stage::Identity), 1, "no question while the table has not changed");
        f.tick_after(t0 + Duration::from_secs(2), &v, &t, &l, true);
        let said = settle(&mut f, t0 + Duration::from_secs(2), &v, &t, &l, |f| f.marked().iter().any(|m| m.fsid == [77; 8]));
        assert!(said.info.iter().any(|l| l.contains("/media/dev/usb was mounted again under the same ID, so its mark is gone and it is marked again")), "{said:?}");
        assert_eq!(w.asked_of("/media/dev/usb", Stage::Mark), 2, "marked again");
        assert!(snap.get().by_fsid(&[77; 8]).is_some() && snap.get().by_fsid(&[28; 8]).is_none(), "the worker's snapshot has the new file system and not the old");
        // The mounts that stand are asked nothing more than their unique ID: no mark of theirs is made again.
        assert_eq!(w.asked_of("/mnt/nas", Stage::Mark), 1);
        // A cover over a point, which is another mount, is no remount: the mark stands.
        w.leads_to("/mnt/nas", Identity { mount_id: 500, dev: (0, 99) }, 99);
        f.tick_after(t0 + Duration::from_secs(4), &v, &t, &l, true);
        std::thread::sleep(Duration::from_millis(100));
        let covered = f.tick(t0 + Duration::from_secs(5), &v, &t, &l);
        assert!(covered.info.iter().all(|l| !l.contains("mounted again")) && f.marked().iter().any(|m| m.point == "/mnt/nas"), "{covered:?}");
        // A kernel with no unique ID is asked nothing: what it had stands.
        let (mut g, _, _) = follower();
        let w2 = World::of(&t);
        let l2 = layer(&w2);
        settle(&mut g, t0, &v, &t, &l2, |g| g.marked().len() == 4);
        w2.leads_seen("/media/dev/usb", |s| s.fsid = [78; 8]);
        g.tick_after(t0 + Duration::from_secs(2), &v, &t, &l2, true);
        std::thread::sleep(Duration::from_millis(100));
        g.tick(t0 + Duration::from_secs(3), &v, &t, &l2);
        assert_eq!(w2.asked_of("/media/dev/usb", Stage::Identity), 1, "no question where the kernel gave none");
    }

    /// A btrfs mount's identifier is held too: the same mount ID with another
    /// superblock is another file system, found on the descriptor alone.
    #[test]
    fn a_btrfs_mount_whose_identifier_changed_is_marked_afresh() {
        let text = "24 1 8:2 / / rw - ext4 /dev/sda2 rw\n40 24 0:60 / /mnt/b rw - btrfs /dev/sdc1 rw\n";
        let (v, t) = vols_of(text.as_bytes(), &Config { listed: vec!["/mnt/b".into()], ..Config::default() });
        let (mut f, _, _) = follower();
        let w = World::of(&t);
        w.leads_seen("/mnt/b", |s| s.unique = Some(5000));
        let l = layer(&w);
        let t0 = Instant::now();
        settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 1);
        // Mounted again, its unique ID given to none else: the check says so by the identifier alone, whatever the unique ID says.
        w.leads_seen("/mnt/b", |s| {
            s.unique = Some(5000);
            s.fsid = [9; 8];
        });
        f.tick_after(t0 + Duration::from_secs(1), &v, &t, &l, true);
        let said = settle(&mut f, t0 + Duration::from_secs(1), &v, &t, &l, |f| f.marked().iter().any(|m| m.fsid == [9; 8]));
        assert!(said.info.iter().any(|l| l.contains("mounted again under the same ID")), "{said:?}");
    }

    /// Access denied does not pass by waiting, as root squash on an NFS root
    /// and a FUSE mount without allow_other answer it: it is asked a few times,
    /// then said once, shown as access denied, and not asked again.
    #[test]
    fn access_denied_is_asked_a_few_times_then_said_once_and_not_asked_again() {
        let (v, t) = vols("29 24 0:40 / /mnt/nas rw - nfs4 nas:/export rw\n");
        let (mut f, _, _) = follower();
        let w = World::of(&t);
        w.does("/mnt/nas", Stage::Mark, Does::Fail(libc::EACCES));
        let l = layer(&w);
        let t0 = Instant::now();
        let mut said = settle(&mut f, t0, &v, &t, &l, |f| f.status(true).failed.len() == 1);
        let mut at = 0;
        for _ in 0..20 {
            at += 700;
            said.warn.extend(f.tick(t0 + Duration::from_secs(at), &v, &t, &l).warn);
            std::thread::sleep(Duration::from_millis(30));
            said.warn.extend(f.tick(t0 + Duration::from_secs(at), &v, &t, &l).warn);
        }
        assert_eq!(w.asked_of("/mnt/nas", Stage::Mark), DENIED_TRIES as usize, "asked {DENIED_TRIES} times and no more");
        let st = f.status(true);
        assert!(st.failed.is_empty() && st.unsupported.len() == 1 && st.unsupported[0].starts_with("/mnt/nas: access denied (Permission denied") && st.unsupported[0].contains("root squash"), "{st:?}");
        assert_eq!(said.warn.iter().filter(|w| w.contains("access denied")).count(), 1, "said once: {said:?}");
        // Not permitted is access denied too.
        let (mut h, _, _) = follower();
        let w3 = World::of(&t);
        w3.does("/mnt/nas", Stage::Mark, Does::Fail(libc::EPERM));
        let l3 = layer(&w3);
        settle(&mut h, t0, &v, &t, &l3, |h| h.status(true).failed.len() == 1);
        for i in 1..=12 {
            h.tick(t0 + Duration::from_secs(i * 700), &v, &t, &l3);
            std::thread::sleep(Duration::from_millis(30));
            h.tick(t0 + Duration::from_secs(i * 700), &v, &t, &l3);
        }
        assert_eq!(w3.asked_of("/mnt/nas", Stage::Mark), DENIED_TRIES as usize, "EPERM as EACCES");
        // Another failure is not counted as one: it is asked for ever.
        let (mut g, _, _) = follower();
        let w2 = World::of(&t);
        w2.does("/mnt/nas", Stage::Mark, Does::Fail(libc::EIO));
        let l2 = layer(&w2);
        settle(&mut g, t0, &v, &t, &l2, |g| g.status(true).failed.len() == 1);
        for i in 1..=10 {
            g.tick(t0 + Duration::from_secs(i * 700), &v, &t, &l2);
            std::thread::sleep(Duration::from_millis(30));
            g.tick(t0 + Duration::from_secs(i * 700), &v, &t, &l2);
        }
        assert!(w2.asked_of("/mnt/nas", Stage::Mark) > DENIED_TRIES as usize && g.status(true).unsupported.is_empty());
    }

    /// Two mounts stacked at one point: the lower, whose point now leads to
    /// the one on top, is not marked as itself, and the one on top is.
    #[test]
    fn of_two_mounts_stacked_at_one_point_the_lower_is_not_marked_as_the_upper() {
        let text = "24 1 8:2 / / rw - ext4 /dev/sda2 rw\n28 24 8:17 / /mnt/x rw - vfat /dev/sdb1 rw\n29 24 0:40 / /mnt/x rw - nfs4 nas:/export rw\n";
        let (v, t) = vols(text);
        let (mut f, snap, _) = follower();
        let w = World::of(&t);
        // The table lists both at the one point, so the point leads to the later.
        w.leads_to("/mnt/x", Identity { mount_id: 29, dev: (0, 40) }, 29);
        let l = layer(&w);
        let t0 = Instant::now();
        settle(&mut f, t0, &v, &t, &l, |f| f.marked().len() == 1 && f.status(true).failed.len() == 1);
        assert_eq!(f.marked()[0].mount_id, 29, "the one on top is marked");
        assert!(f.status(true).failed[0].contains("not mount 28"), "{:?}", f.status(true));
        assert_eq!(snap.get().marked.len(), 1, "the disk below is not given the share's identifier");
    }

    /// A path that no longer exists is not marked, is retried after the wait
    /// as the table then names it, and the point asked is the one the table
    /// has then.
    #[test]
    fn a_path_that_no_longer_exists_is_asked_again_by_the_point_the_table_has_then() {
        let (mut f, _, _) = follower();
        let (v, t) = vols("29 24 0:40 / /mnt/nas rw - nfs4 nas:/export rw\n");
        let w = World::of(&t);
        w.gone("/mnt/nas");
        let l = layer(&w);
        let t0 = Instant::now();
        settle(&mut f, t0, &v, &t, &l, |f| f.status(true).failed.len() == 1);
        assert!(f.marked().is_empty());
        // The folder above it was renamed: the table names the mount at its new point.
        let (v2, t2) = vols("29 24 0:40 / /renamed/nas rw - nfs4 nas:/export rw\n");
        let w2 = World::of(&t2);
        let l2 = layer(&w2);
        f.tick(t0 + Duration::from_secs(31), &v2, &t2, &l2);
        settle(&mut f, t0 + Duration::from_secs(31), &v2, &t2, &l2, |f| f.marked().len() == 1);
        assert_eq!(w2.asked_of("/renamed/nas", Stage::Open), 1, "asked by the point it has now");
        assert_eq!(w2.asked_of("/mnt/nas", Stage::Open), 0, "and never by the old one");
        assert_eq!(f.marked()[0].point, "/renamed/nas");
    }

    /// A mount point whose bytes are not UTF-8 is opened by its bytes, named
    /// lossily in words, and loses no other mount.
    #[test]
    fn a_mount_point_that_is_not_utf8_is_opened_by_its_bytes_and_hides_no_other_mount() {
        let mut bytes = TABLE.as_bytes().to_vec();
        bytes.extend_from_slice(b"40 24 0:50 / /mnt/caf\xe9\\040x rw - nfs4 nas:/odd rw\n");
        let (v, t) = vols_of(&bytes, &Config::default());
        assert_eq!(t.skipped, 0);
        assert_eq!(t.mounts.len(), 6);
        let odd = t.mounts.iter().find(|m| m.id == 40).expect("the odd mount");
        assert_eq!(odd.raw, b"/mnt/caf\xe9 x");
        assert_eq!(odd.point, "/mnt/caf\u{FFFD} x");
        let (mut f, snap, _) = follower();
        let w = World::of(&t);
        let l = layer(&w);
        settle(&mut f, Instant::now(), &v, &t, &l, |f| f.marked().len() == 5);
        assert!(w.asked.lock().expect("lock").iter().any(|(s, p)| *s == Stage::Open && p == b"/mnt/caf\xe9 x"), "opened by its own bytes");
        assert!(f.marked().iter().any(|m| m.point == "/mnt/caf\u{FFFD} x"));
        assert!(snap.get().marked.iter().all(|m| !m.point.contains('\n')));
    }

    /// A thread that cannot be made is no outstanding attempt and no cap: the
    /// volume is said not to be marked for that, asked again after the wait,
    /// and marked when a thread can be made.
    #[test]
    fn a_thread_that_cannot_be_made_is_not_an_outstanding_attempt() {
        let (f, _, _) = follower();
        let refuse = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&refuse);
        let mut f = f.with_spawner(Arc::new(move |job| {
            if r.load(Ordering::Relaxed) {
                drop(job);
                return Err(io::Error::from_raw_os_error(libc::EAGAIN));
            }
            std::thread::spawn(job);
            Ok(())
        }));
        let (v, t) = vols("29 24 0:40 / /mnt/nas rw - nfs4 nas:/export rw\n");
        let w = World::of(&t);
        let l = layer(&w);
        let t0 = Instant::now();
        let said = f.tick(t0, &v, &t, &l);
        assert_eq!(f.outstanding(), 0, "nothing is outstanding");
        assert_eq!(said.warn.len(), 1);
        assert!(said.warn[0].contains("could not be marked") && said.warn[0].contains("a thread could not be made"), "{said:?}");
        assert!(!said.warn[0].contains("outstanding"), "it is no cap: {said:?}");
        refuse.store(false, Ordering::Relaxed);
        settle(&mut f, t0 + Duration::from_secs(31), &v, &t, &l, |f| f.marked().len() == 1);
    }

    /// A mount point with a newline or another control character in it is
    /// said, and shown in the status, made visible, never as it is.
    #[test]
    fn a_mount_point_is_made_visible_in_every_line_and_the_status() {
        let (mut f, _, _) = follower();
        let table = "29 24 0:40 / /mnt/a\\012forged:\\040line rw - nfs4 nas:/e rw\n30 24 0:41 / /mnt/b\\012x rw - nfs4 nas:/f rw\n";
        let (v, t) = vols(table);
        assert_eq!(v[0].mount.point, "/mnt/a\nforged: line", "the table's escape is undone");
        let w = World::of(&t);
        w.does("/mnt/a\nforged: line", Stage::Mark, Does::Fail(libc::EOPNOTSUPP));
        let l = layer(&w);
        let said = settle(&mut f, Instant::now(), &v, &t, &l, |f| f.marked().len() == 1 && f.status(true).unsupported.len() == 1);
        for line in said.info.iter().chain(&said.warn).chain(&f.status(true).unsupported).chain(&f.status(true).marked) {
            assert!(!line.contains('\n') && !line.contains('\u{0}'), "{line:?}");
        }
        assert!(said.warn.iter().any(|w| w.contains("/mnt/a\\u{A}forged: line")), "{said:?}");
        assert!(f.status(true).marked[0].contains("\\u{A}"), "{:?}", f.status(true));
    }

    /// What is said of a volume that is gone is forgotten with it: a mount
    /// that failed and is unmounted leaves nothing to be said, or shown.
    #[test]
    fn a_volume_that_goes_leaves_nothing_said_or_shown() {
        let (mut f, _, _) = follower();
        let (v, t) = vols(TABLE);
        let w = World::of(&t);
        w.does("/mnt/ssh", Stage::Mark, Does::Fail(libc::EOPNOTSUPP));
        w.does("/mnt/nas", Stage::Mark, Does::Fail(libc::EIO));
        let l = layer(&w);
        settle(&mut f, Instant::now(), &v, &t, &l, |f| f.status(true).unsupported.len() == 1 && f.status(true).failed.len() == 1);
        let (none, tn) = vols("24 1 8:2 / / rw - ext4 /dev/sda2 rw\n");
        let said = f.tick(Instant::now() + Duration::from_secs(1), &none, &tn, &l);
        let st = f.status(true);
        assert!(st.unsupported.is_empty() && st.failed.is_empty() && st.marked.is_empty() && st.stuck.is_empty(), "{st:?}");
        assert!(said.info.iter().all(|l| l.contains("/media/dev/usb") || l.contains("/mnt/win")), "only the marked are said to go: {said:?}");
    }

    /// The status names the volumes marked up to the limit, counts the rest
    /// and the drops.
    #[test]
    fn the_status_names_the_volumes_marked_and_counts_the_rest_and_the_drops() {
        let n = control::protocol::VOLUMES_SHOWN + 3;
        let (v, t, config) = disks(n);
        let (snap, dropped) = (Arc::new(Shared::default()), Arc::new(AtomicU64::new(0)));
        let mut f = Follower::new(config, snap, Arc::clone(&dropped));
        let w = World::of(&t);
        let l = layer(&w);
        let t0 = Instant::now();
        let mut at = t0;
        for _ in 0..400 {
            f.tick(at, &v, &t, &l);
            if f.marked().len() == n {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
            at += Duration::from_millis(5);
        }
        dropped.store(7, Ordering::Relaxed);
        let st = f.status(true);
        assert_eq!((st.setting.as_str(), st.watched, st.marked.len(), st.marked_more, st.dropped), ("told", true, control::protocol::VOLUMES_SHOWN, 3, 7));
        let off = Follower::new(Config { setting: Setting::Off, ..Config::default() }, Arc::new(Shared::default()), Arc::new(AtomicU64::new(0))).status(false);
        assert_eq!((off.setting.as_str(), off.watched, off.marked.len()), ("off", false, 0));
    }

    /// The lines of the follower are limited: the first of a minute up to the
    /// limit, the rest left out and counted, the count said once the minute
    /// is over, and a minute that left none out says none.
    #[test]
    fn the_follower_says_at_most_so_many_lines_a_minute_and_then_how_many_it_left_out() {
        let mut lim = Limiter::default();
        let t0 = Instant::now();
        let many = || Lines { info: (0..40).map(|i| format!("info {i}")).collect(), warn: (0..60).map(|i| format!("warn {i}")).collect() };
        let sent = many();
        let total = sent.info.len() + sent.warn.len();
        let said = lim.pass(t0, sent);
        assert_eq!(said.info.len() + said.warn.len(), LINES_PER_MINUTE as usize, "no more than the limit");
        assert!(!said.warn.is_empty() && said.warn[0] == "warn 0", "warnings go first, as they matter most");
        let more = lim.pass(t0 + Duration::from_secs(30), Lines { info: vec!["x".into()], warn: vec![] });
        assert_eq!((more.info.len(), more.warn.len()), (0, 0), "still the same minute");
        let next = lim.pass(t0 + Duration::from_secs(61), Lines { info: vec!["after".into()], warn: vec![] });
        assert_eq!(next.warn.len(), 1, "{next:?}");
        assert!(next.warn[0].contains(&format!("{} line(s) of the thread that follows them were left out", total - LINES_PER_MINUTE as usize + 1)), "{next:?}");
        assert_eq!(next.info, ["after"], "and the new minute's own");
        let quiet = lim.pass(t0 + Duration::from_secs(130), Lines { info: vec!["again".into()], warn: vec![] });
        assert_eq!((quiet.info.len(), quiet.warn.len()), (1, 0), "a minute that left none out says none");
    }

    /// Wake-ups that come between two passes are coalesced: a pass is due a
    /// quarter of a second after the last, and not before.
    #[test]
    fn a_pass_over_the_mount_table_is_due_a_quarter_of_a_second_after_the_last() {
        let t0 = Instant::now();
        assert_eq!(due_in(None, t0), None, "the first is due at once");
        assert_eq!(due_in(Some(t0), t0), Some(TICK));
        assert_eq!(due_in(Some(t0), t0 + Duration::from_millis(100)), Some(TICK - Duration::from_millis(100)));
        assert_eq!(due_in(Some(t0), t0 + TICK), None);
        assert_eq!(due_in(Some(t0), t0 + Duration::from_secs(5)), None);
        // The loop sleeps for the rest when a change came between, and the
        // source says so.
        let src = include_str!("volfollow.rs").split("#[cfg(test)]\nmod tests").next().unwrap_or("");
        assert!(src.contains("if let Some(wait) = due_in(last, now) {\n                if changed {\n                    std::thread::sleep(wait);"), "a change that comes too soon waits for the rest of the quarter second");
        assert!(src.contains("if pass.read >= READ_MAX {\n            std::thread::sleep(Duration::from_millis(10));"), "a full read is followed by a pause");
    }

    /// A source of notifications that has `n` waiting, made as needed.
    struct Queue {
        waiting: Mutex<std::collections::VecDeque<Note>>,
        reads: AtomicUsize,
        fail: AtomicBool,
    }

    impl Queue {
        fn of(notes: Vec<Note>) -> Queue {
            Queue { waiting: Mutex::new(notes.into()), reads: AtomicUsize::new(0), fail: AtomicBool::new(false) }
        }
    }

    impl Source for Queue {
        fn read(&self, _: &mut [u8]) -> io::Result<Vec<Note>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if self.fail.load(Ordering::Relaxed) {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let mut q = self.waiting.lock().expect("lock");
            let n = q.len().min(100);
            Ok(q.drain(..n).collect())
        }
    }

    fn note(pid: i32, fsid: u8, mask: u64) -> Note {
        Note { mask, pid, dir: None, name: None, child: Some(crate::notes::Fid { fsid: [fsid; 8], kind: 1, handle: vec![1, 2, 3, 4] }) }
    }

    fn reader(room: usize) -> (Reader, Receiver<Candidate>, Arc<AtomicU64>) {
        let (tx, rx) = mpsc::sync_channel(room);
        let dropped = Arc::new(AtomicU64::new(0));
        (Reader::new(tx, Arc::clone(&dropped)), rx, dropped)
    }

    const NOW_START: fn(u32) -> Option<u64> = |p| Some(u64::from(p) * 10);
    /// The reader's own process, which no test's writer is.
    const OWN: i32 = 99_999;

    /// A flood of uses is read a bounded number at a time, forwarded once
    /// for each process, volume and act, and what the worker has no room for
    /// is dropped and counted: it costs the reader its bound and the worker
    /// its inbox, whatever the volume does.
    #[test]
    fn a_flood_of_uses_is_read_to_a_bound_forwarded_once_for_each_and_the_rest_counted() {
        use crate::notes::{FAN_MODIFY, FAN_OPEN};
        let (mut r, rx, _) = reader(INBOX);
        let q = Queue::of((0..100_000).map(|_| note(500, 7, FAN_MODIFY)).collect());
        let t0 = Instant::now();
        let p = r.pass(&q, t0, &NOW_START, OWN).expect("a pass");
        assert!(p.read >= READ_MAX && p.read < READ_MAX + 100, "read {}: no more than the bound and the read that reached it", p.read);
        assert_eq!((p.forwarded, p.skipped), (1, p.read - 1));
        assert_eq!(q.waiting.lock().expect("lock").len(), 100_000 - p.read, "the rest waits where it is");
        let c = rx.try_recv().expect("one candidate");
        assert_eq!((c.pid, c.start, c.fsid, c.mask), (500, Some(5000), [7; 8], FAN_MODIFY), "the start read once, at the forwarding");
        assert!(rx.try_recv().is_err());
        let q = Queue::of(vec![note(500, 7, FAN_MODIFY | FAN_OPEN), note(500, 7, FAN_MODIFY)]);
        r.pass(&q, t0 + Duration::from_secs(1), &NOW_START, OWN).expect("a pass");
        assert_eq!(rx.try_recv().map(|c| c.mask), Ok(FAN_OPEN), "only the act not forwarded before");
        let q = Queue::of(vec![note(500, 7, FAN_MODIFY)]);
        r.pass(&q, t0 + SEEN_TTL + Duration::from_secs(1), &NOW_START, OWN).expect("a pass");
        assert!(rx.try_recv().is_ok(), "told again to the worker after the time, which tells nothing twice");
        let (mut r, rx, dropped2) = reader(8);
        let q = Queue::of((1..=50).map(|p| note(p, 7, FAN_MODIFY)).collect());
        let p = r.pass(&q, t0, &NOW_START, OWN).expect("a pass");
        assert_eq!((p.forwarded, p.dropped, dropped2.load(Ordering::Relaxed)), (8, 42, 42));
        assert_eq!(rx.try_iter().count(), 8);
        let q = Queue::of(vec![note(50, 7, FAN_MODIFY)]);
        let p = r.pass(&q, t0 + Duration::from_millis(10), &NOW_START, OWN).expect("a pass");
        assert_eq!(p.forwarded, 1, "not remembered as forwarded");
    }

    /// The reader's own process and what names no process or no file system
    /// are passed over; the kernel's overflow is counted, not read as a use.
    #[test]
    fn the_readers_own_events_and_an_overflow_are_not_uses() {
        use crate::notes::FAN_MODIFY;
        let (mut r, rx, dropped) = reader(INBOX);
        let nofid = Note { mask: FAN_MODIFY, pid: 40, dir: None, name: None, child: None };
        let overflow = Note { mask: 0x4000, pid: 0, dir: None, name: None, child: None };
        let q = Queue::of(vec![note(1234, 7, FAN_MODIFY), nofid, note(0, 7, FAN_MODIFY), note(-1, 7, FAN_MODIFY), overflow, note(77, 7, crate::notes::FAN_CREATE)]);
        let p = r.pass(&q, Instant::now(), &NOW_START, 1234).expect("a pass");
        assert_eq!((p.forwarded, p.dropped), (0, 1), "{p:?}");
        assert_eq!(dropped.load(Ordering::Relaxed), 1, "the overflow counted as a drop");
        assert!(rx.try_recv().is_err());
        let q = Queue::of(Vec::new());
        q.fail.store(true, Ordering::Relaxed);
        assert_eq!(r.pass(&q, Instant::now(), &NOW_START, OWN).expect_err("ended").kind(), io::ErrorKind::UnexpectedEof);
    }

    /// NFS gives no identifier, so two shares are told apart by device.
    #[test]
    fn a_file_system_that_gives_no_identifier_is_known_by_its_device() {
        assert_eq!(known_by([7; 8], (0, 52)), [7; 8]);
        assert_ne!(known_by([0; 8], (0, 52)), known_by([0; 8], (0, 53)));
        assert_ne!(known_by([0; 8], (0, 52)), [0; 8]);
    }

    #[test]
    fn a_share_the_kernel_marks_by_no_handle_has_a_group_of_its_own_and_a_fuse_mount_none() {
        const NFS: u64 = 0x6969;
        for e in [libc::ENODEV, libc::EOPNOTSUPP] {
            assert!(own_group(&io::Error::from_raw_os_error(e), NFS));
            assert!(!own_group(&io::Error::from_raw_os_error(e), 0x6573_5546), "a FUSE mount");
        }
        for e in [libc::EACCES, libc::EPERM, libc::EINVAL, libc::EXDEV] {
            assert!(!own_group(&io::Error::from_raw_os_error(e), NFS));
        }
    }

    /// The reader holds no more than its bound of what it has seen.
    #[test]
    fn what_the_reader_has_seen_is_bounded() {
        let (mut r, _rx, _) = reader(INBOX);
        let t0 = Instant::now();
        for pid in 0..(SEEN_MAX + 10) as i32 {
            r.first_seen((pid + 10, [1; 8], Act::Write), t0);
        }
        assert!(r.seen.len() <= SEEN_MAX, "{}", r.seen.len());
    }

    /// R-013's group is no volume's: the notes group's marks never ask for a
    /// use of a volume, and the volumes' group has none of the notes group's
    /// calls, so a flood of uses of a volume reaches only the reader and the
    /// kernel's bounded queue of the group of its own.
    #[test]
    fn a_flood_of_uses_of_a_volume_cannot_reach_r013s_group() {
        let notes = include_str!("notes.rs");
        let body = |name: &str| notes.split(name).nth(1).unwrap_or("").split("\n        pub fn ").next().unwrap_or("").to_owned();
        let filesystem = body("pub fn mark_filesystem(");
        assert!(!filesystem.contains("VOLUME_MASK") && !filesystem.contains("FAN_MODIFY") && !filesystem.contains("FAN_OPEN"), "R-013's group is marked for no use of a volume");
        assert_eq!(notes.matches("VOLUME_MASK, fd, c\".\".as_ptr()").count(), 1, "one mark for a use of a volume, and it is the volumes' group's, through a descriptor");
        let group = notes.split("pub struct VolumeGroup").nth(1).unwrap_or("");
        assert!(group.contains("FAN_CLASS_NOTIF") && group.contains("FAN_REPORT_FID"), "a notification group of its own");
        let init = group.split("pub fn new()").nth(1).unwrap_or("").split("pub fn ").next().unwrap_or("");
        assert!(!init.contains("FAN_UNLIMITED_QUEUE"), "its queue is the kernel's bounded one");
        assert!(!notes.contains("mark_volume") && !notes.contains("unmark_volume"), "the notes group has no calls for a volume");
        let r013 = crate::notes::FAN_MOVED_TO | crate::notes::FAN_CREATE | crate::notes::FAN_MOVED_FROM | crate::notes::FAN_ONDIR;
        assert_eq!(r013 & crate::notes::VOLUME_MASK, 0);
        let daemon = include_str!("daemon.rs");
        assert!(!daemon.contains("VolumeGroup::read") && !daemon.contains("volume_group.read"), "the worker never reads the volumes' group");
    }

    /// The attempt opens a point as a folder that is not followed, by its
    /// bytes, and marks through the descriptor it checked: no step names a
    /// path again, and the mark is the one whose descriptor was opened. No
    /// host build compiles the steps, so their source is held.
    #[test]
    fn the_steps_open_a_point_without_following_it_and_mark_through_the_descriptor() {
        let src = include_str!("volfollow.rs").split("#[cfg(test)]\nmod tests").next().unwrap_or("");
        assert!(src.contains("libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC"), "opened as a folder, not followed");
        assert!(src.contains("libc::STATX_MNT_ID, &mut stx"), "the mount's ID is asked of the descriptor");
        assert!(src.contains("self.group.mark_fd(held.as_raw_fd())"), "marked through the descriptor");
        assert!(src.contains("libc::fstatfs(held.as_raw_fd(), &mut st)") && src.contains("STATX_MNT_ID_UNIQUE, &mut uniq"), "what the descriptor is, by the descriptor alone");
        assert!(src.contains("follower.tick_after(now, &vols, &t, &layer, recheck)"), "a change of the table is passed on, to ask the marks that stand");
        assert!(src.contains("crate::volumes::read_table_from(f, TABLE_MAX)"), "the table is read to its bound, and said where it was cut");
        assert!(src.contains("Ok(Seen { id, unique, fsid, magic: st.f_type as u64 })"), "what the descriptor is, whole");
        assert!(src.contains("if stx.stx_mask & libc::STATX_MNT_ID == 0 {\n                return Err(io::Error::other(\"the kernel gave no mount ID\"));"), "a kernel that gave no mount ID is no answer");
        assert!(src.contains("dev: (stx.stx_dev_major, stx.stx_dev_minor)") && !src.contains("stx_rdev"), "the device is the one the file system is on, not a device node's");
        assert!(src.contains("(r == 0 && uniq.stx_mask & STATX_MNT_ID_UNIQUE != 0).then_some(uniq.stx_mnt_id)"), "a unique ID only where the kernel says it gave one");
        assert!(src.contains("let mut pending = false;") && src.contains("pending |= changed;") && src.contains("std::mem::take(&mut pending)"), "a change is kept until a pass has read the table");
        assert_eq!(src.matches("libc::open(").count(), 1, "one open, of the point's bytes");
        assert!(!src.contains("fsid_of(") && !src.contains("mark(&self, path") && !src.contains("libc::statfs(c"), "no step names a path but the first");
    }
}
