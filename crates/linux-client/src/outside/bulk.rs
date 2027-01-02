//! R-014, bulk changes, on Linux: the one count a session's removals,
//! renames, truncations and hard links by path make in Guard's BPF
//! programs (`progs.rs`), and its opens for writing make in the daemon,
//! which answers each open before it happens. Both change the same
//! words, a slot of the counters map for each outermost session, which the
//! daemon maps into its own memory, so that the 51st change within the
//! window is refused whichever of them makes it: one shared count keeps a
//! session from doubling its effective limit by mixing the two paths. The
//! rule's words and limits are macOS's, `policy::bulk`'s.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use policy::bulk::Count;

/// R-014's rule, by its number.
pub const R_BULK: u32 = 14;

/// The counters map: a slot for each outermost session, as many as macOS
/// counts at once (`policy::bulk::SESSIONS`), the last of them shared.
pub const SLOTS: usize = policy::bulk::SESSIONS;
/// The slot every session is counted in that has none of its own: one the
/// sessions map does not hold, and an outermost session made while every
/// other slot is held by a session still running, until one is given back;
/// counted together, the strict way. Its owner word names no cgroup.
pub const SHARED_SLOT: u32 = (SLOTS - 1) as u32;
pub const SHARED_OWNER: u64 = u64::MAX;
/// The start an entry carries where every file counts, whatever its birth:
/// later than any birth the programs read.
pub const EVERY_FILE: u64 = i64::MAX as u64;
/// How long after the keeper first tries to settle an outermost session it
/// is counted every change, said loudly, if lineage has not named it by its
/// cgroup's path by then.
pub const PENDING_NS: u64 = 10_000_000_000;
/// A slot's words: the session it is given to, by its cgroup's identifier;
/// the end of its cool-down, on the monotonic clock in nanoseconds; and a
/// bucket for each of the last eleven seconds, its second in the high 32
/// bits and its count in the low.
pub const OWNER: usize = 0;
pub const UNTIL: usize = 1;
pub const BUCKET0: usize = 2;
pub const BUCKETS: usize = 11;
pub const SLOT_WORDS: usize = BUCKET0 + BUCKETS;
pub const SLOT_SIZE: usize = 8 * SLOT_WORDS;
/// How many times a change tries its bucket's compare and exchange before
/// it is refused uncounted, the safe way round: each miss is another
/// change of the same session's in the same instant.
pub const TRIES: usize = 3;

const SECOND_NS: u64 = 1_000_000_000;

/// The cool-down, in nanoseconds.
pub fn cool_ns() -> u64 {
    u64::try_from(policy::bulk::COOL_DOWN.as_nanos()).unwrap_or(u64::MAX)
}

/// A slot's words, however they are held: the counters map mapped into the
/// daemon's memory, which the programs change too, or a test's.
pub trait Words {
    fn load(&self, i: usize) -> u64;
    /// Where word `i` holds `old`, `new` put there, at once; gives what it
    /// held.
    fn cas(&self, i: usize, old: u64, new: u64) -> u64;
    fn store(&self, i: usize, v: u64);
    /// `v` added to word `i`, at once.
    fn add(&self, i: usize, v: u64);
}

impl Words for [AtomicU64] {
    fn load(&self, i: usize) -> u64 {
        self[i].load(Ordering::Acquire)
    }

    fn cas(&self, i: usize, old: u64, new: u64) -> u64 {
        match self[i].compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(v) | Err(v) => v,
        }
    }

    fn store(&self, i: usize, v: u64) {
        self[i].store(v, Ordering::Release);
    }

    fn add(&self, i: usize, v: u64) {
        self[i].fetch_add(v, Ordering::AcqRel);
    }
}

/// A change that could not be counted: its bucket was turned over to a new
/// second by another change at each of [`TRIES`], which the count refuses,
/// the safe way round, with a reason of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Busy;

/// Why a change that could not be counted is refused ([`Busy`]).
pub const BUSY_REASON: &str = "the change could not be counted, as other changes kept turning its count over, so it is refused the safe way round";

/// R-014's decision for a count: the policy's, or a change that could not
/// be counted refused with its own reason.
pub fn decision(count: Result<Count, Busy>) -> policy::Decision {
    match count {
        Ok(c) => policy::bulk::decide(c),
        Err(Busy) => policy::Decision { would: model::Verdict::Deny, rule: Some(policy::bulk::RULE), reason: BUSY_REASON },
    }
}

/// Whether the slot whose owner word is `held` counts the session `owner`:
/// its own, or the shared slot.
pub fn counts_for(held: u64, owner: u64) -> bool {
    held == owner || held == SHARED_OWNER
}

/// One change of the session whose cgroup is identified `owner` counted in
/// its slot `w` at `now_ns`, as the programs count one (`progs.rs`), step
/// for step: refused while the slot cools down; else added to its second's
/// bucket, at once where the bucket is this second's already, and by
/// compare and exchange only to turn an older second's over; the buckets of
/// the last eleven seconds summed; past the limit the cool-down set, once, and
/// the change refused. A slot given to another session since counts nothing
/// for this one; the shared slot counts every session in it.
pub fn count<W: Words + ?Sized>(w: &W, owner: u64, now_ns: u64) -> Result<Count, Busy> {
    if !counts_for(w.load(OWNER), owner) {
        return Ok(Count::Under);
    }
    if w.load(UNTIL) > now_ns {
        return Ok(Count::Cooling);
    }
    let sec = now_ns / SECOND_NS;
    let b = BUCKET0 + (sec % BUCKETS as u64) as usize;
    let added = (0..TRIES).any(|_| {
        let old = w.load(b);
        if old >> 32 == sec {
            w.add(b, 1);
            return true;
        }
        w.cas(b, old, (sec << 32) | 1) == old
    });
    if !added {
        return Err(Busy);
    }
    let sum: u64 = (0..BUCKETS)
        .map(|i| w.load(BUCKET0 + i))
        .filter(|v| v >> 32 <= sec && sec - (v >> 32) < BUCKETS as u64)
        .map(|v| v & 0xffff_ffff)
        .sum();
    if sum <= policy::bulk::LIMIT as u64 {
        return Ok(Count::Under);
    }
    let until = w.load(UNTIL);
    if until > now_ns {
        return Ok(Count::Cooling);
    }
    Ok(if w.cas(UNTIL, until, now_ns + cool_ns()) == until { Count::Tripped } else { Count::Cooling })
}

/// The slot `w` given to the session `owner`, its count afresh: the
/// buckets and the cool-down cleared before the owner is written, so a
/// program that finds the new owner finds no old count.
pub fn claim<W: Words + ?Sized>(w: &W, owner: u64) {
    w.store(OWNER, 0);
    w.store(UNTIL, 0);
    for i in 0..BUCKETS {
        w.store(BUCKET0 + i, 0);
    }
    w.store(OWNER, owner);
}

/// What the log says when R-014's programs are not loaded, with why after
/// it; `guard status` and `guard coverage` say it from the status.
pub const NOT_COUNTED: &str = "A SESSION'S REMOVALS, RENAMES, TRUNCATIONS AND HARD LINKS OF YOUR FILES ARE NOT COUNTED: Guard's BPF programs for bulk \
     changes are not loaded, so a session can remove, rename, truncate or link by path any number of your files outside its project; its \
     opens for writing are still counted by guardd-linux (R-014)";

/// What the log says when they are, and how a file from before a session
/// is told.
pub const COUNTED: &str = "a session's removals, renames, truncations and hard links by path of your files outside its project counted by \
     Guard's BPF programs (bulkrm, bulkmv, bulktrunc, bulkln), with its opens for writing, which guardd-linux counts, and refused past 50 \
     within ten seconds for five minutes (R-014)";

/// Said after [`COUNTED`]: whether a file's birth is read in the kernel.
pub const BIRTH_READ: &str = "a file's birth is read on ext4, so a session's own new files there do not count";
pub const BIRTH_UNREAD: &str = "NO FILE'S BIRTH IS READ IN THE KERNEL, as this kernel's BTF lacks ext4's types, so every file a session removes, \
     renames or truncates outside its project counts, its own new ones too, as macOS counts a file whose birth is not reported";

/// The sessions map's entry's R-014 flags (`reads::SESSION_READS` is the
/// first): the session is counted, its project or its want of one known;
/// and every change outside the area's exclusions counts, its project
/// forgotten to make room or its kind having none, as on macOS.
pub const SESSION_COUNTED: u32 = 1 << 1;
pub const SESSION_EVERY: u32 = 1 << 2;
/// Where its slot and its start, as wall-clock time in nanoseconds, lie in
/// the entry (`reads::SESSION_SIZE`).
pub const ENTRY_SLOT: usize = 4;
pub const ENTRY_START: usize = 16;
/// Where the outermost session's making lies in the entry, as the
/// monotonic clock's nanoseconds at its cgroup's making, which a moved
/// mark's own time is compared with.
pub const ENTRY_MADE: usize = 24;

/// The entry `e` with its session's making at `made_ns`.
pub fn with_made(e: [u8; super::reads::SESSION_SIZE], made_ns: u64) -> [u8; super::reads::SESSION_SIZE] {
    let mut e = e;
    e[ENTRY_MADE..ENTRY_MADE + 8].copy_from_slice(&made_ns.to_le_bytes());
    e
}

/// The entry `e`, R-022's part as written now, with R-014's part as the
/// entry it replaces, `old`, holds: whether it is counted and every change
/// counts, its slot, its start and its making; so that a start, which writes
/// every entry afresh while the last run's programs still judge by them,
/// never leaves a counted session uncounted for a moment.
pub fn keep_count(e: [u8; super::reads::SESSION_SIZE], old: &[u8; super::reads::SESSION_SIZE]) -> [u8; super::reads::SESSION_SIZE] {
    let mut e = e;
    let mine = SESSION_COUNTED | SESSION_EVERY;
    let flags = (u32::from_le_bytes([e[0], e[1], e[2], e[3]]) & !mine) | (u32::from_le_bytes([old[0], old[1], old[2], old[3]]) & mine);
    e[..4].copy_from_slice(&flags.to_le_bytes());
    e[ENTRY_SLOT..ENTRY_SLOT + 4].copy_from_slice(&old[ENTRY_SLOT..ENTRY_SLOT + 4]);
    // R-014's start and making alone: the profile index and the layout's
    // version after them are the fresh entry's.
    e[ENTRY_START..ENTRY_MADE + 8].copy_from_slice(&old[ENTRY_START..ENTRY_MADE + 8]);
    e
}

/// The sessions map's entry `e`, for an outermost session given the slot
/// `slot`, counted from its start `start_ns` where its project is known,
/// with no project left out where `every`.
pub fn with_count(e: [u8; super::reads::SESSION_SIZE], slot: u32, counted: Option<(u64, bool)>) -> [u8; super::reads::SESSION_SIZE] {
    let mut e = e;
    e[ENTRY_SLOT..ENTRY_SLOT + 4].copy_from_slice(&slot.to_le_bytes());
    let mut flags = u32::from_le_bytes([e[0], e[1], e[2], e[3]]) & !(SESSION_COUNTED | SESSION_EVERY);
    if let Some((start, every)) = counted {
        flags |= SESSION_COUNTED | if every { SESSION_EVERY } else { 0 };
        e[ENTRY_START..ENTRY_START + 8].copy_from_slice(&start.to_le_bytes());
    }
    e[..4].copy_from_slice(&flags.to_le_bytes());
    e
}

/// The projects map's key: the outermost session's cgroup, and the project
/// folder's device and inode as the programs read them; its value a mark.
pub const PROJECT_KEY: usize = 24;
pub const PROJECTS_MAX: usize = 16_384;

pub fn project_key(outer: u64, dev: u32, ino: u64) -> [u8; PROJECT_KEY] {
    let mut k = [0; PROJECT_KEY];
    k[..8].copy_from_slice(&outer.to_le_bytes());
    k[8..12].copy_from_slice(&dev.to_le_bytes());
    k[16..].copy_from_slice(&ino.to_le_bytes());
    k
}

/// The moved map: a folder a session renamed, by its device and inode, with
/// the outermost session that renamed it, the folder's generation, so that
/// an inode given its number since is not taken for it, and the mark's time
/// on the monotonic clock.
pub const MOVED_VALUE: usize = 24;
pub const MOVED_BY: usize = 0;
pub const MOVED_GEN: usize = 8;
pub const MOVED_AT: usize = 16;

/// A moved mark's value: who made it, the folder's generation, and when.
pub fn moved_mark(v: &[u8]) -> Option<(u64, u32, u64)> {
    Some((
        u64::from_le_bytes(v.get(MOVED_BY..MOVED_BY + 8)?.try_into().ok()?),
        u32::from_le_bytes(v.get(MOVED_GEN..MOVED_GEN + 4)?.try_into().ok()?),
        u64::from_le_bytes(v.get(MOVED_AT..MOVED_AT + 8)?.try_into().ok()?),
    ))
}

/// Whether a moved mark made by the outermost session `by` at `at` counts
/// against the outermost session `outer`, made at `made`, inside that
/// session's project: where it moved the folder itself, or the folder was
/// moved after the session began, so that a session's project is never
/// stripped of a folder by its own count, and a folder moved into a
/// session's project while it runs still counts; but a session that began
/// after the move, whose project then held the folder, has it as its
/// project's. Outside the project a mark counts for every session.
pub fn mark_applies(by: u64, at: u64, outer: u64, made: u64) -> bool {
    by == outer || at > made
}
pub const MOVED_MAX: usize = ::control::protocol::MOVED_ROOM as usize;
/// The builds map: a build folder the daemon has judged, by its device and
/// inode, with whether a project marker is beside it and its generation;
/// least recently used forgotten, and asked again.
pub const BUILDS_VALUE: usize = 8;
pub const BUILDS_MAX: usize = 16_384;
pub const MARKER: u32 = 1;
pub const NO_MARKER: u32 = 2;

/// The generated names' key: the name's length, four bytes of nothing, and
/// its first sixteen bytes, ASCII capitals folded; and how many the map
/// holds at most.
pub const GEN_KEY: usize = 24;
pub const GEN_NAME: usize = 16;
pub const GEN_MAX: usize = 32;

/// The generated names map's entries, from `policy::bulk::GENERATED`.
pub fn generated() -> Vec<[u8; GEN_KEY]> {
    policy::bulk::GENERATED
        .iter()
        .filter(|n| n.len() <= GEN_NAME)
        .map(|n| {
            let mut k = [0u8; GEN_KEY];
            k[..4].copy_from_slice(&(n.len() as u32).to_le_bytes());
            k[8..8 + n.len()].copy_from_slice(n.as_bytes());
            k
        })
        .collect()
}

/// The build folders' names, exactly as `policy::bulk::BUILD_OUTPUTS`
/// writes them, each as the programs read it: its first eight bytes, the
/// rest 0, and its length.
pub fn build_names() -> Vec<(u64, u32)> {
    policy::bulk::BUILD_OUTPUTS
        .iter()
        .filter(|n| n.len() <= 8)
        .map(|n| {
            let mut w = [0u8; 8];
            w[..n.len()].copy_from_slice(n.as_bytes());
            (u64::from_le_bytes(w), n.len() as u32)
        })
        .collect()
}

/// How many folders up from a file the daemon's walk goes, the programs'
/// bound.
const WALK: usize = super::progs::WALK;

/// A path's components as spelt, its bytes as they are, with `.`, `..`
/// and empty ones resolved; none for a relative path.
fn spelt(path: &[u8]) -> Option<Vec<&[u8]>> {
    if path.first() != Some(&b'/') {
        return None;
    }
    let mut out: Vec<&[u8]> = Vec::new();
    for c in path.split(|b| *b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    Some(out)
}

/// Whether `folded`, a path's components folded, is a home on Linux, as
/// `policy::bulk::in_area_on` reads one: `/home/NAME` or `/root`.
fn is_home(folded: &[String]) -> bool {
    matches!(folded, [h, _] if h == "home") || matches!(folded, [r] if r == "root")
}

/// The wall clock's time of an event at `at` on the monotonic clock, by both
/// clocks as they read now; now for one whose time is not known, 0.
pub fn started_at(at: u64, monotonic: u64, now: SystemTime) -> SystemTime {
    let since = if at == 0 { 0 } else { monotonic.saturating_sub(at) };
    now.checked_sub(Duration::from_nanos(since)).unwrap_or(now)
}

/// Whether a session's open for writing of the file at `path` counts, as
/// the daemon judges it before answering, the path's bytes as they are, so
/// that a name not valid UTF-8 is judged too: the session counted, `project`
/// its outermost session's; the file there before the session started, by its
/// birth `born`, a file whose birth is not reported counting, as macOS counts
/// one; and, from the file's folder up, at most [`WALK`] folders, past them
/// counted, the safe way round, as the programs count, the first of these that
/// a folder is decides: the project, which does not count; a folder a session
/// renamed, `moved` saying whether its mark reaches inside the project
/// (`mark_applies`), which counts, wherever it now is and whatever it is
/// named, the mark deciding before the name, as the programs decide, and
/// inside the project only where its mark reaches; a dependency or cache
/// folder, which does not; a build folder the builds map holds judged with a
/// project marker beside it, `judged`, which does not, one not judged
/// counting, as the programs count it; and past them the counted area, a home
/// outside its hidden top-level folders (`policy::bulk::in_area_on`).
pub fn open_counts(path: &[u8], project: policy::persist::Project<'_>, born: Option<SystemTime>, moved: &dyn Fn(&[u8]) -> Option<bool>, judged: &dyn Fn(&[u8]) -> bool) -> bool {
    use policy::persist::Project;
    let (project, started) = match project {
        Project::Known { project, started } => (Some(project), started),
        Project::Evicted { started } | Project::None { started } => (None, started),
        Project::Wide { .. } | Project::Unknown => return false,
    };
    if born.is_some_and(|b| !policy::bulk::predates(b, started)) {
        return false;
    }
    let Some(parts) = spelt(path) else { return false };
    let folders = &parts[..parts.len().saturating_sub(1)];
    let folded: Vec<String> = folders.iter().map(|f| model::name::fold(&String::from_utf8_lossy(f))).collect();
    for (n, i) in (0..folders.len()).rev().enumerate() {
        if n >= WALK {
            return true;
        }
        if is_home(&folded[..=i]) {
            break;
        }
        let at: Vec<u8> = folders[..=i].iter().flat_map(|f| std::iter::once(b'/').chain(f.iter().copied())).collect();
        let at_text = String::from_utf8_lossy(&at);
        if project.is_some_and(|p| policy::same_path(p, &at_text)) {
            return false;
        }
        if let Some(reaches) = moved(&at) {
            if reaches || !project.is_some_and(|p| policy::is_within(p, &at_text)) {
                return true;
            }
            continue;
        }
        if policy::bulk::GENERATED.contains(&folded[i].as_str()) {
            return false;
        }
        if policy::bulk::BUILD_OUTPUTS.iter().any(|b| b.as_bytes() == folders[i]) && judged(&at) {
            return false;
        }
    }
    let text = String::from_utf8_lossy(path);
    policy::bulk::in_area_on(policy::Platform::Linux, &text) && !project.is_some_and(|p| policy::is_within(p, &text))
}

/// Where the daemon counts a session's open for writing: in the slot of its
/// outermost session's cgroup, where Guard's BPF maps are there and the
/// session has one; else in the daemon's own count, as a CI step's
/// commands and the scripts inside one, which no cgroup holds, and every
/// session where the maps are not there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountIn {
    Slot(u64),
    Alone,
}

pub fn count_in(maps: bool, cgroup: Option<u64>) -> CountIn {
    match (maps, cgroup) {
        (true, Some(id)) => CountIn::Slot(id),
        (true, None) | (false, _) => CountIn::Alone,
    }
}

/// What the keeper changes in the programs' maps, the daemon's alone but
/// the counters, which the programs change too.
pub trait Maps {
    fn put_session(&mut self, id: u64, e: &[u8; super::reads::SESSION_SIZE]) -> Result<(), String>;
    /// The sessions map's entry for the cgroup `id`, as a run before left it.
    fn session(&self, id: u64) -> Option<[u8; super::reads::SESSION_SIZE]>;
    fn put_project(&mut self, key: &[u8; PROJECT_KEY]) -> Result<(), String>;
    fn drop_project(&mut self, key: &[u8; PROJECT_KEY]);
    /// Every key of the projects map, as a run before left it, read once at
    /// the start.
    fn projects(&self) -> Vec<[u8; PROJECT_KEY]>;
    /// The slot `slot`'s words, as the programs change them.
    fn slot(&self, slot: u32) -> &[AtomicU64];
}

/// The moved map, as its sweep sees it, on a thread of its own.
pub trait Moved {
    /// Each moved folder's key and the generation it was marked for.
    fn moved(&self) -> Vec<([u8; 16], u32)>;
    fn drop_moved(&mut self, key: &[u8; 16]);
    /// The mount table, read once for a sweep.
    fn mounts(&self) -> String;
    /// Whether the folder of `key` and `generation` is gone, by the mount
    /// table `mounts`: none where it cannot be told, as on a file system
    /// whose handles are not ext4's.
    fn folder_gone(&self, key: &[u8; 16], generation: u32, mounts: &str) -> Option<bool>;
}

/// One look at the moved folders, [`MOVED_CHECK`] of them in turn from
/// after `cursor`, the mount table read once: one whose folder is gone
/// taken away. Gives how many the map holds, for the status. A mark stays
/// while its folder is there, whatever became of the session that moved it.
pub fn sweep_moved(m: &mut dyn Moved, cursor: &mut Option<[u8; 16]>) -> usize {
    let mut all = m.moved();
    all.sort();
    let at = cursor.map_or(0, |c| all.partition_point(|(k, _)| *k <= c));
    let turn: Vec<([u8; 16], u32)> = all[at..].iter().chain(all[..at].iter()).take(MOVED_CHECK).copied().collect();
    let mut gone = 0;
    let mounts = m.mounts();
    for (key, generation) in &turn {
        if m.folder_gone(key, *generation, &mounts) == Some(true) {
            m.drop_moved(key);
            gone += 1;
        }
    }
    *cursor = turn.last().map(|(k, _)| *k);
    all.len() - gone
}

/// What the daemon knows of an outermost session once lineage has seen it
/// start: its start, as wall-clock time in nanoseconds, whether every
/// change counts, and its project folder's device and inode as the
/// programs read them, if it has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settled {
    pub start_ns: u64,
    pub every: bool,
    pub project: Option<(u32, u64)>,
}

/// How often the moved folders are looked at, on a thread of their own, and
/// how many at each look.
pub const MOVED_SWEEP: std::time::Duration = std::time::Duration::from_secs(60);
pub const MOVED_CHECK: usize = 512;

/// What the log says of an outermost session lineage has not named by its
/// cgroup's path within [`PENDING_NS`].
pub const PENDING_LONG: &str = "A SESSION'S PROJECT COULD NOT BE SETTLED: lineage has not named the session by its cgroup's path, so its \
     removals, renames, truncations, hard links and opens for writing of your files are counted as if every change were outside its \
     project, every file from before any start (R-014)";

/// The daemon's side of R-014's maps: a slot for each outermost session,
/// given as each is made from those given back by sessions that have
/// ended, never taken from a session still running; past them the shared
/// slot, until one is given back, which the session waiting longest is
/// then given, its count afresh, as macOS starts a forgotten session's
/// count afresh. Each session's entry in the sessions map, counted once its
/// project is settled, or after [`PENDING_NS`] every change; its project in
/// the projects map; and the moved folders kept for as long as their folders
/// are there. At a restart each running session keeps its slot as the pinned
/// counters map holds it, and its start.
pub struct Keeper<M: Maps> {
    pub maps: M,
    /// Each outermost session's own slot, by its cgroup's identifier.
    slots: std::collections::HashMap<u64, u32>,
    /// The slots given back, the first given back given first; and the
    /// sessions counted in the shared slot, the first made first.
    free: std::collections::VecDeque<u32>,
    waiting: std::collections::VecDeque<u64>,
    /// Each session's cgroup, by its identifier: its path and the outer
    /// one's identifier.
    entries: std::collections::HashMap<u64, (String, Option<u64>)>,
    /// The outermost sessions whose project is not settled yet, with when
    /// the keeper first tried.
    pending: std::collections::BTreeMap<u64, Option<u64>>,
    /// Each counted session's start and whether every change counts.
    counted: std::collections::HashMap<u64, (u64, bool)>,
    projects: std::collections::HashMap<u64, [u8; PROJECT_KEY]>,
    /// Each running session's start and whether every change counts, as
    /// a run before left it counted, and each slot a run before left held,
    /// by its session.
    kept_counted: std::collections::HashMap<u64, (u64, bool)>,
    kept_slot: std::collections::HashMap<u64, u32>,
    filled: bool,
    /// Each outermost session's making, on the monotonic clock, kept at a
    /// restart; and the clock.
    made_at: std::collections::HashMap<u64, u64>,
    kept_made: std::collections::HashMap<u64, u64>,
    kept_project: std::collections::HashMap<u64, [u8; PROJECT_KEY]>,
    /// Each session's last hour, for the telling of a slow change.
    hours: super::slowly::Hours,
    clock: fn() -> u64,
}

/// The monotonic clock, `CLOCK_MONOTONIC`, in nanoseconds, as the programs'
/// `bpf_ktime_get_ns` reads it.
pub fn monotonic_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: fills a timespec this function owns.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    u64::try_from(t.tv_sec).unwrap_or(0).saturating_mul(1_000_000_000).saturating_add(u64::try_from(t.tv_nsec).unwrap_or(0))
}

impl<M: Maps> Keeper<M> {
    /// The keeper of `maps`, the shared slot claimed as shared where a run
    /// before has not left it so.
    pub fn new(maps: M) -> Keeper<M> {
        Keeper::with_clock(maps, monotonic_ns)
    }

    /// [`Keeper::new`], its making times read from `clock`.
    pub fn with_clock(maps: M, clock: fn() -> u64) -> Keeper<M> {
        if maps.slot(SHARED_SLOT)[OWNER].load(Ordering::Acquire) != SHARED_OWNER {
            claim(maps.slot(SHARED_SLOT), SHARED_OWNER);
        }
        Keeper {
            maps,
            slots: Default::default(),
            free: (0..SHARED_SLOT).collect(),
            waiting: Default::default(),
            entries: Default::default(),
            pending: Default::default(),
            counted: Default::default(),
            projects: Default::default(),
            kept_counted: Default::default(),
            kept_slot: Default::default(),
            filled: false,
            made_at: Default::default(),
            kept_made: Default::default(),
            kept_project: Default::default(),
            hours: Default::default(),
            clock,
        }
    }

    /// What a run before left of the sessions running now, read before
    /// anything else writes their entries: each counted one's start and
    /// whether every change counts, from its sessions map entry, so that it
    /// is counted from the fill on, with no window before it is settled
    /// again. Called again by [`Keeper::fill`], which takes nothing from an
    /// entry already rewritten.
    pub fn remember(&mut self, cgroups: &[(String, u64, Option<u64>)]) {
        for (_, id, outer) in cgroups {
            if outer.is_some() || self.kept_counted.contains_key(id) {
                continue;
            }
            // An entry of another layout's bits are another meaning's.
            if let Some(e) = self.maps.session(*id).filter(super::reads::this_layout) {
                let flags = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
                let made = u64::from_le_bytes(e[ENTRY_MADE..ENTRY_MADE + 8].try_into().unwrap_or([0; 8]));
                if made != 0 {
                    self.kept_made.insert(*id, made);
                }
                if flags & SESSION_COUNTED != 0 {
                    let start = u64::from_le_bytes(e[ENTRY_START..ENTRY_START + 8].try_into().unwrap_or([0; 8]));
                    self.kept_counted.insert(*id, (start, flags & SESSION_EVERY != 0));
                }
            }
        }
    }

    /// The cgroup at `path`, identified `id`, inside the one identified
    /// `outer`, is made, its entry in the sessions map written: an
    /// outermost one is given a slot, its count afresh, or the shared slot
    /// where none is free; and its entry rewritten with the slot, not
    /// counted until its project is settled.
    pub fn made(&mut self, path: &str, id: u64, outer: Option<u64>) -> Result<(), String> {
        self.entries.insert(id, (path.to_owned(), outer));
        if outer.is_some() {
            return Ok(());
        }
        if !self.made_at.contains_key(&id) {
            let made = self.kept_made.remove(&id).unwrap_or_else(self.clock);
            self.made_at.insert(id, made);
        }
        if !self.slots.contains_key(&id) && !self.waiting.contains(&id) {
            if let Some(s) = self.kept_slot.remove(&id) {
                // Kept from a run before, its count and cool-down with it.
                self.free.retain(|f| *f != s);
                self.slots.insert(id, s);
            } else if let Some(s) = self.free.pop_front() {
                self.slots.insert(id, s);
                claim(self.maps.slot(s), id);
            } else {
                self.waiting.push_back(id);
            }
        }
        match self.kept_counted.remove(&id) {
            // Counted as the run before left it, its project with it: not
            // settled again, so its project is not read again as its root
            // runs now.
            Some(counted) => {
                self.counted.insert(id, counted);
                if let Some(key) = self.kept_project.remove(&id) {
                    self.projects.insert(id, key);
                }
            }
            None => {
                self.pending.entry(id).or_insert(None);
            }
        }
        self.put(id)
    }

    /// The entry of the outermost session `id` written: its slot, and its
    /// count where it is settled.
    fn put(&mut self, id: u64) -> Result<(), String> {
        let Some((path, _)) = self.entries.get(&id) else { return Ok(()) };
        let e = with_count(super::reads::session_entry(path, None), self.slot_of(id).unwrap_or(SHARED_SLOT), self.counted.get(&id).copied());
        let e = with_made(e, self.made_at.get(&id).copied().unwrap_or(0));
        self.maps.put_session(id, &e)
    }

    /// When the outermost session `id` was made, on the monotonic clock.
    pub fn made_at(&self, id: u64) -> Option<u64> {
        self.made_at.get(&id).copied()
    }

    /// The slot the outermost session `id` is counted in: its own, or the
    /// shared one.
    pub fn slot_of(&self, id: u64) -> Option<u32> {
        self.slots.get(&id).copied().or_else(|| self.waiting.contains(&id).then_some(SHARED_SLOT))
    }

    /// The cgroups there at the start, each as [`Keeper::made`] takes one,
    /// each running session keeping the slot the pinned counters map shows
    /// it held; gives what could not be put, the first of them.
    pub fn fill(&mut self, cgroups: &[(String, u64, Option<u64>)]) -> Vec<String> {
        self.remember(cgroups);
        if !self.filled {
            self.filled = true;
            let running: std::collections::HashSet<u64> = cgroups.iter().filter(|(_, _, o)| o.is_none()).map(|(_, id, _)| *id).collect();
            for s in 0..SHARED_SLOT {
                let owner = self.maps.slot(s)[OWNER].load(Ordering::Acquire);
                if running.contains(&owner) {
                    self.kept_slot.insert(owner, s);
                }
            }
            // Out of the free list before any session is given one, so
            // that none is given a slot a kept session holds, whatever the
            // order the cgroups come in.
            let kept: std::collections::HashSet<u32> = self.kept_slot.values().copied().collect();
            self.free.retain(|f| !kept.contains(f));
            for key in self.maps.projects() {
                let id = u64::from_le_bytes(key[..8].try_into().unwrap_or([0; 8]));
                if running.contains(&id) {
                    self.kept_project.insert(id, key);
                }
            }
        }
        let mut errors: Vec<String> = cgroups.iter().filter_map(|(path, id, outer)| self.made(path, *id, *outer).err()).collect();
        errors.truncate(1);
        errors
    }

    /// The cgroup identified `id` is removed: its project taken away; its
    /// own slot given to the session waiting longest in the shared slot,
    /// its count afresh, or else kept free, its words as they are until it
    /// is given.
    pub fn gone(&mut self, id: u64) {
        self.hours.gone(id);
        self.entries.remove(&id);
        self.pending.remove(&id);
        self.counted.remove(&id);
        self.kept_counted.remove(&id);
        self.made_at.remove(&id);
        if let Some(key) = self.projects.remove(&id) {
            self.maps.drop_project(&key);
        }
        self.waiting.retain(|w| *w != id);
        let Some(s) = self.slots.remove(&id) else { return };
        match self.waiting.pop_front() {
            Some(next) => {
                self.slots.insert(next, s);
                claim(self.maps.slot(s), next);
                // The shared slot's cool-down carried with it, so that a
                // hand-back frees no session that has tripped.
                let until = self.maps.slot(SHARED_SLOT)[UNTIL].load(Ordering::Acquire);
                if until > (self.clock)() {
                    self.maps.slot(s)[UNTIL].store(until, Ordering::Release);
                }
                let _ = self.put(next);
            }
            None => self.free.push_back(s),
        }
    }

    /// Each outermost session not settled yet, settled where `settle` knows
    /// it by its cgroup's path, `Some(None)` for one not counted, as one
    /// whose project will not be known: its project put in the projects
    /// map, and its entry rewritten counted, from its start as a run before
    /// kept it where one did; a project the map cannot take counts every
    /// change instead, and is said. One still not known [`PENDING_NS`] after
    /// the first try at `now_ns`, when `settle` is told that it is asked for
    /// the last time, is counted every change, every file, and said. Gives
    /// what is to be said.
    pub fn settle(&mut self, now_ns: u64, settle: &mut dyn FnMut(&str, bool) -> Option<Option<Settled>>) -> Vec<String> {
        let mut said = Vec::new();
        let ids: Vec<u64> = self.pending.keys().copied().collect();
        for id in ids {
            let Some((path, _)) = self.entries.get(&id).cloned() else {
                self.pending.remove(&id);
                continue;
            };
            let first = *self.pending.entry(id).or_insert(None).get_or_insert(now_ns);
            let last = now_ns.saturating_sub(first) >= PENDING_NS;
            let settled = match settle(&path, last) {
                Some(s) => s,
                None if last => {
                    said.push(format!("{PENDING_LONG}: {path}"));
                    Some(Settled { start_ns: EVERY_FILE, every: true, project: None })
                }
                None => continue,
            };
            self.pending.remove(&id);
            let Some(s) = settled else {
                continue;
            };
            let mut every = s.every || s.project.is_none();
            if let (false, Some((dev, ino))) = (every, s.project) {
                let key = project_key(id, dev, ino);
                match self.maps.put_project(&key) {
                    Ok(()) => {
                        self.projects.insert(id, key);
                    }
                    Err(e) => {
                        every = true;
                        said.push(format!("{PROJECTS_FULL}: {e}"));
                    }
                }
            }
            self.counted.insert(id, (s.start_ns, every));
            if let Err(e) = self.put(id) {
                said.push(format!("{}: {e}", super::reads::SESSIONS_FULL));
            }
        }
        said
    }

    /// The outermost session whose count the session of cgroup `id` is
    /// counted in, by its own entry.
    #[cfg(test)]
    pub fn outer_of(&self, id: u64) -> Option<u64> {
        self.entries.get(&id).map(|(_, o)| o.unwrap_or(id))
    }

    /// The outermost sessions to be told of at `now_ns` for the files they
    /// changed within the hour, each by its cgroup's path. Those that share
    /// the last slot are counted together there, so none of them is.
    pub fn slowly(&mut self, now_ns: u64) -> Vec<String> {
        if !self.hours.due(now_ns) {
            return Vec::new();
        }
        let mut told = Vec::new();
        for (id, s) in &self.slots {
            if self.hours.read(*id, self.maps.slot(*s), now_ns)
                && let Some((path, _)) = self.entries.get(id)
            {
                told.push(path.clone());
            }
        }
        told
    }

    /// The open for writing just counted by [`Keeper::count`] was of the
    /// file at `path`.
    pub fn opened(&mut self, outer: u64, path: &[u8], now_ns: u64) {
        if self.slots.contains_key(&outer) {
            self.hours.opened(outer, path, now_ns);
        }
    }

    /// One change of the outermost session `outer` counted at `now_ns`, the
    /// daemon's, in the slot the programs count in.
    pub fn count(&self, outer: u64, now_ns: u64) -> Result<Count, Busy> {
        self.slot_of(outer).map_or(Ok(Count::Under), |s| count(self.maps.slot(s), outer, now_ns))
    }
}

/// The builds map's key and value for a build folder the daemon judged:
/// its device and inode; whether a project marker is beside it, and its
/// generation.
pub fn build_entry(dev: u32, ino: u64, generation: u32, marker: bool) -> ([u8; 16], [u8; BUILDS_VALUE]) {
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&dev.to_le_bytes());
    key[8..].copy_from_slice(&ino.to_le_bytes());
    let mut value = [0u8; BUILDS_VALUE];
    value[..4].copy_from_slice(&(if marker { MARKER } else { NO_MARKER }).to_le_bytes());
    value[4..].copy_from_slice(&generation.to_le_bytes());
    (key, value)
}

/// The mount point of a mount of the file system whose superblock's device
/// is `dev`, `MKDEV`, from `/proc/self/mountinfo`'s text: its fifth field,
/// octal escapes undone, with the file system's type, the field after the
/// separator (`proc_pid_mountinfo(5)`).
pub fn mount_of(mountinfo: &str, dev: u32) -> Option<(String, String)> {
    mountinfo.lines().find_map(|l| {
        let f: Vec<&str> = l.split(' ').collect();
        let (major, minor) = f.get(2)?.split_once(':')?;
        let (major, minor): (u32, u32) = (major.parse().ok()?, minor.parse().ok()?);
        let kind = f.iter().position(|x| *x == "-").and_then(|i| f.get(i + 1))?;
        ((major << 20) | (minor & 0x000f_ffff) == dev).then(|| Some((unescape(f.get(4)?)?, (*kind).to_owned()))).flatten()
    })
}

/// How many of a folder's entries are read for a project marker, at most:
/// past them none is taken to be there, the safe way round, so that a
/// folder a session fills cannot hold the daemon.
pub const MARKER_LIST: usize = 4096;

/// Whether `names`, a folder's entries, hold a project marker among the
/// first [`MARKER_LIST`].
pub fn marker_among<I: Iterator<Item = Option<String>>>(names: I) -> bool {
    names.take(MARKER_LIST).flatten().any(|n| policy::bulk::is_marker(&n))
}

/// A mount point as `/proc/self/mountinfo` writes it, each `\NNN` the byte
/// it stands for.
fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push(u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 4]).ok()?, 8).ok()?);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The generation a file handle holds, from its type and its bytes, as
/// `name_to_handle_at(2)` gives them: `FILEID_INO32_GEN` and
/// `FILEID_INO32_GEN_PARENT`, ext4's, hold the inode's number and then its
/// generation (`include/linux/exportfs.h`); none for any other type, whose
/// file systems the daemon cannot compare a generation on.
pub fn ino32_generation(handle_type: i32, bytes: &[u8]) -> Option<u32> {
    match handle_type {
        // FILEID_INO32_GEN, and FILEID_INO32_GEN_PARENT with its parent's after.
        1 | 2 => Some(u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?)),
        _ => None,
    }
}

/// Whether a kept generation is the one read now: where none could be read,
/// as on a file system whose handles hold none the daemon reads, taken as
/// the same.
pub fn same_generation(kept: u32, read: Option<u32>) -> bool {
    read.is_none_or(|g| g == kept)
}

/// A folder's handle as ext4 makes one for a folder, `FILEID_INO32_GEN`:
/// its inode's number and generation (`include/linux/exportfs.h`,
/// `fs/ext4/super.c`'s `ext4_fh_to_dentry`, Linux 6.8 and 7.0), after
/// `struct file_handle`'s length and type; none for a number past 32 bits.
pub fn ino32_handle(ino: u64, generation: u32) -> Option<[u8; 16]> {
    let ino = u32::try_from(ino).ok()?;
    let mut h = [0u8; 16];
    h[..4].copy_from_slice(&8u32.to_le_bytes());
    h[4..8].copy_from_slice(&1i32.to_le_bytes());
    h[8..12].copy_from_slice(&ino.to_le_bytes());
    h[12..].copy_from_slice(&generation.to_le_bytes());
    Some(h)
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use std::time::{Duration, SystemTime};

    use super::{BUILDS_VALUE, GEN_KEY, Keeper, MOVED_MAX, MOVED_VALUE, Maps, Moved, PROJECT_KEY, PROJECTS_MAX, SLOT_SIZE, SLOT_WORDS, SLOTS, generated};
    use crate::outside::reads::{SESSION_SIZE, SessionsMap};
    use crate::outside::sys::Sys;

    /// R-014's maps, the daemon's descriptors of them, and the counters
    /// mapped into its memory, which the programs change too; and the mount
    /// table, read once and again only where a mount is not in it.
    pub struct LinuxMaps {
        sys: Arc<Sys>,
        sessions: OwnedFd,
        projects: OwnedFd,
        moved: OwnedFd,
        builds: OwnedFd,
        counters: *mut libc::c_void,
        len: usize,
        table: RefCell<Option<crate::outside::ident::Table>>,
    }

    impl LinuxMaps {
        /// The maps from `maps`, by name, the counters mapped shared, as a
        /// map made with `BPF_F_MMAPABLE` lets them be (`array_map_mmap`).
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>) -> Result<LinuxMaps, String> {
            let dup = |n: &str| crate::outside::load::dup(&maps[n]).map_err(|e| format!("the {n} map's descriptor: {e}"));
            // SAFETY: asks the size of a page.
            let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096).max(4096);
            let len = (SLOTS * SLOT_SIZE).div_ceil(page) * page;
            // SAFETY: maps the counters map's values, shared with the
            // kernel, for this struct's life; unmapped in its drop.
            let counters = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, maps["counters"].as_raw_fd(), 0) };
            if counters == libc::MAP_FAILED {
                return Err(format!("cannot map the counters map: {}", std::io::Error::last_os_error()));
            }
            Ok(LinuxMaps { sessions: dup("sessions")?, projects: dup("projects")?, moved: dup("moved")?, builds: dup("builds")?, sys, counters, len, table: RefCell::new(None) })
        }

        /// Whether any folder is in the moved map, by one look.
        pub fn any_moved(&self) -> bool {
            self.sys.keys(self.moved.as_fd(), 16, 1).is_ok_and(|k| !k.is_empty())
        }

        /// The identity the kernel holds for the folder at `path`, with its
        /// generation where its handle gives one, by the mount table kept,
        /// read again once where it lacks the mount.
        fn ident_of(&self, path: &[u8]) -> Option<(crate::outside::ident::Found, Option<u32>)> {
            let mut table = self.table.borrow_mut();
            if let Some(f) = table.as_ref().and_then(|t| t.of_path_gen(path, true)) {
                return Some(f);
            }
            let fresh = crate::outside::ident::Table::read();
            let found = fresh.of_path_gen(path, true);
            *table = Some(fresh);
            found
        }

        /// The mark of the folder at `path`, where a session moved it, by the
        /// identity the kernel holds for it and its generation where its
        /// handle gives one, as the programs compare it: who moved it and
        /// when.
        pub fn moved_mark(&self, path: &[u8]) -> Option<(u64, u64)> {
            let (found, generation) = self.ident_of(path)?;
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&found.id.dev.to_le_bytes());
            key[8..].copy_from_slice(&found.id.ino.to_le_bytes());
            let v = self.sys.lookup(self.moved.as_fd(), &key, MOVED_VALUE).ok()??;
            let (by, kept, at) = super::moved_mark(&v)?;
            super::same_generation(kept, generation).then_some((by, at))
        }

        /// The builds map's judgement of the build folder at `path`, by its
        /// device and inode and its generation where its handle gives one:
        /// whether a project marker is beside it, none where it is not judged.
        pub fn build_judged(&self, path: &[u8]) -> Option<bool> {
            let (found, generation) = self.ident_of(path)?;
            let (key, _) = super::build_entry(found.id.dev, found.id.ino, 0, false);
            let v = self.sys.lookup(self.builds.as_fd(), &key, BUILDS_VALUE).ok()??;
            let kept = u32::from_le_bytes(v.get(4..8)?.try_into().ok()?);
            if !super::same_generation(kept, generation) {
                return None;
            }
            Some(u32::from_le_bytes(v.get(..4)?.try_into().ok()?) == super::MARKER)
        }
    }

    /// The moved map, for its sweep on a thread of its own.
    pub struct LinuxMoved {
        pub sys: Arc<Sys>,
        pub moved: OwnedFd,
    }

    impl Moved for LinuxMoved {
        fn moved(&self) -> Vec<([u8; 16], u32)> {
            let keys = self.sys.keys(self.moved.as_fd(), 16, MOVED_MAX).unwrap_or_default();
            keys.into_iter()
                .filter_map(|k| {
                    let v = self.sys.lookup(self.moved.as_fd(), &k, MOVED_VALUE).ok()??;
                    Some((<[u8; 16]>::try_from(k.as_slice()).ok()?, super::moved_mark(&v)?.1))
                })
                .collect()
        }

        fn drop_moved(&mut self, key: &[u8; 16]) {
            let _ = self.sys.delete(self.moved.as_fd(), key);
        }

        fn mounts(&self) -> String {
            crate::procfs::read_mountinfo().unwrap_or_default()
        }

        fn folder_gone(&self, key: &[u8; 16], generation: u32, mounts: &str) -> Option<bool> {
            let dev = u32::from_le_bytes(key[..4].try_into().ok()?);
            let ino = u64::from_le_bytes(key[8..].try_into().ok()?);
            handle_gone(dev, ino, generation, mounts)
        }
    }


    impl Drop for LinuxMaps {
        fn drop(&mut self) {
            // SAFETY: the mapping this struct made.
            unsafe { libc::munmap(self.counters, self.len) };
        }
    }

    impl Maps for LinuxMaps {
        fn put_session(&mut self, id: u64, e: &[u8; SESSION_SIZE]) -> Result<(), String> {
            self.sys.update(self.sessions.as_fd(), &id.to_le_bytes(), e).map_err(|e| e.to_string())
        }

        fn session(&self, id: u64) -> Option<[u8; SESSION_SIZE]> {
            self.sys.lookup(self.sessions.as_fd(), &id.to_le_bytes(), SESSION_SIZE).ok()??.try_into().ok()
        }

        fn put_project(&mut self, key: &[u8; PROJECT_KEY]) -> Result<(), String> {
            self.sys.update(self.projects.as_fd(), key, &1u32.to_le_bytes()).map_err(|e| e.to_string())
        }

        fn drop_project(&mut self, key: &[u8; PROJECT_KEY]) {
            let _ = self.sys.delete(self.projects.as_fd(), key);
        }

        fn projects(&self) -> Vec<[u8; PROJECT_KEY]> {
            let keys = self.sys.keys(self.projects.as_fd(), PROJECT_KEY, PROJECTS_MAX).unwrap_or_default();
            keys.into_iter().filter_map(|k| k.try_into().ok()).collect()
        }

        fn slot(&self, slot: u32) -> &[AtomicU64] {
            let at = (slot as usize).min(SLOTS - 1) * SLOT_WORDS;
            // SAFETY: the counters map's values, mapped for this struct's
            // life, eight-byte words from a page's start, `SLOTS` slots of
            // `SLOT_WORDS` each; the programs change them only atomically or
            // as whole words.
            unsafe { std::slice::from_raw_parts(self.counters.cast::<AtomicU64>().add(at), SLOT_WORDS) }
        }
    }

    /// The generated folders' names put in their map, at the start, before
    /// the programs attach; gives how many.
    pub fn fill_generated(sys: &Sys, fd: std::os::fd::BorrowedFd<'_>) -> Result<usize, String> {
        let names = generated();
        for k in &names {
            let k: &[u8; GEN_KEY] = k;
            sys.update(fd, k, &1u32.to_le_bytes()).map_err(|e| format!("R-014's generated folders' names could not be put in place: {e}"))?;
        }
        Ok(names.len())
    }

    /// A file's birth, by its descriptor, where its file system reports one
    /// (`statx(2)`, `STATX_BTIME`).
    pub fn born(fd: i32) -> Option<SystemTime> {
        // SAFETY: fills a statx buffer for a descriptor this process holds.
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::statx(fd, c"".as_ptr(), libc::AT_EMPTY_PATH, libc::STATX_BTIME, &mut stx) };
        if r != 0 || stx.stx_mask & libc::STATX_BTIME == 0 {
            return None;
        }
        let t = stx.stx_btime;
        Some(SystemTime::UNIX_EPOCH + Duration::new(u64::try_from(t.tv_sec).ok()?, t.tv_nsec))
    }

    /// The folder of `ino` and `generation` on the ext4 file system `dev`,
    /// opened by its handle, `FILEID_INO32_GEN`, on a mount of that file
    /// system with `flags` (`open_by_handle_at(2)`, which needs root's
    /// `CAP_DAC_READ_SEARCH`): the error number where the kernel gives one,
    /// none where no ext4 mount of it is there.
    fn by_handle(dev: u32, ino: u64, generation: u32, flags: i32, mounts: &str) -> Option<Result<OwnedFd, i32>> {
        let handle = super::ino32_handle(ino, generation)?;
        let (point, kind) = super::mount_of(mounts, dev)?;
        if kind != "ext4" {
            return None;
        }
        let mount = std::fs::File::open(point).ok()?;
        // SAFETY: opens a folder by a handle this function made, sixteen
        // bytes as `struct file_handle` with eight of its own.
        let raw = unsafe { libc::syscall(libc::SYS_open_by_handle_at, mount.as_raw_fd(), handle.as_ptr(), flags | libc::O_CLOEXEC) };
        if raw < 0 {
            return Some(Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
        }
        // SAFETY: the descriptor the kernel has just given.
        Some(Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) }))
    }

    /// Whether the folder of `ino` and `generation` on the file system `dev`
    /// is gone, by its handle: the kernel's `ESTALE` for an inode freed, or
    /// one whose number another now has; none where it cannot be told, as
    /// on a file system other than ext4.
    pub fn handle_gone(dev: u32, ino: u64, generation: u32, mounts: &str) -> Option<bool> {
        match by_handle(dev, ino, generation, libc::O_PATH, mounts)? {
            Ok(_) => Some(false),
            Err(e) if e == libc::ESTALE => Some(true),
            Err(_) => None,
        }
    }

    /// Whether a project marker is beside a build folder, by its parent's
    /// handle on the ext4 file system `dev`: the parent opened by its
    /// handle, and its first [`MARKER_LIST`] entries read; none where it
    /// cannot be opened.
    ///
    /// [`MARKER_LIST`]: super::MARKER_LIST
    pub fn marker_beside(dev: u32, parent_ino: u64, parent_generation: u32) -> Option<bool> {
        let mounts = crate::procfs::read_mountinfo()?;
        let dir = by_handle(dev, parent_ino, parent_generation, libc::O_RDONLY | libc::O_DIRECTORY, &mounts)?.ok()?;
        let entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).ok()?;
        Some(super::marker_among(entries.map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))))
    }

    /// The sessions map's sink, R-022's entries and R-014's slots together:
    /// each cgroup's entry written, then an outermost one given its slot,
    /// where R-014's keeper is there.
    pub struct Sink {
        pub reads: SessionsMap,
        pub keeper: Option<Rc<RefCell<Keeper<LinuxMaps>>>>,
    }

    impl crate::membership::SessionsSink for Sink {
        fn made(&mut self, path: &str, id: u64, outer: Option<u64>) -> Result<(), String> {
            // Both, whatever the first says: the keeper knows the cgroup
            // even where the map would not take its entry.
            let reads = self.reads.made(path, id, outer);
            let bulk = self.keeper.as_ref().map_or(Ok(()), |k| k.borrow_mut().made(path, id, outer));
            reads.and(bulk.map_err(|e| format!("{}: {e}", crate::outside::reads::SESSIONS_FULL)))
        }

        fn gone(&mut self, id: u64) {
            self.reads.gone(id);
            if let Some(k) = &self.keeper {
                k.borrow_mut().gone(id);
            }
        }
    }

    /// A build folder an open for writing met, judged by its path, off the
    /// worker: its identity as the kernel holds it, its generation where
    /// its file system gives one (`FS_IOC_GETVERSION`), 0 where not, and
    /// whether a project marker is among its parent's first
    /// [`MARKER_LIST`] entries; none where it cannot be opened.
    ///
    /// [`MARKER_LIST`]: super::MARKER_LIST
    pub fn judge_path(path: &[u8]) -> Option<(u32, u64, u32, bool)> {
        let c = std::ffi::CString::new(path).ok()?;
        // SAFETY: opens a path given as a C string; the descriptor is owned below.
        let raw = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if raw < 0 {
            return None;
        }
        // SAFETY: the descriptor the kernel has just given.
        let dir = unsafe { OwnedFd::from_raw_fd(raw) };
        let found = crate::outside::ident::Table::read().of_fd(&dir)?;
        let mut g: libc::c_int = 0;
        // SAFETY: asks the folder's generation into an int this function owns,
        // as ext4 writes it (`ext4_ioctl`).
        let generation = if unsafe { libc::ioctl(dir.as_raw_fd(), libc::FS_IOC_GETVERSION, &mut g) } == 0 { g as u32 } else { 0 };
        // SAFETY: opens the folder's parent, by name relative to it.
        let up = unsafe { libc::openat(dir.as_raw_fd(), c"..".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if up < 0 {
            return Some((found.id.dev, found.id.ino, generation, false));
        }
        // SAFETY: the descriptor the kernel has just given.
        let up = unsafe { OwnedFd::from_raw_fd(up) };
        let marker = std::fs::read_dir(format!("/proc/self/fd/{}", up.as_raw_fd())).is_ok_and(|es| super::marker_among(es.map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))));
        Some((found.id.dev, found.id.ino, generation, marker))
    }
}

/// The folder a session's root runs in, read from `/proc`, which is never
/// marked: its own `cwd`; where that cannot be read, as once its first
/// thread has ended, a running thread's. None where none can be read or the
/// folder's name is not valid UTF-8, which the daemon counts as a session
/// whose every change counts, never as one started in a home, which is not
/// refused.
pub fn root_cwd(root: u32, read_link: &dyn Fn(&str) -> Option<std::path::PathBuf>, threads: &dyn Fn(&str) -> Vec<String>) -> Option<String> {
    let cwd = read_link(&format!("/proc/{root}/cwd")).or_else(|| threads(&format!("/proc/{root}/task")).iter().find_map(|t| read_link(&format!("/proc/{root}/task/{t}/cwd"))))?;
    cwd.into_os_string().into_string().ok()
}

/// What the log says when the projects map cannot take a session's
/// project, with why after it.
pub const PROJECTS_FULL: &str = "THE PROJECTS MAP IS FULL OR REFUSED AN ENTRY: a session whose project Guard's BPF programs cannot hold is counted as if \
     every change were outside its project, as macOS counts one whose project was forgotten (R-014)";

#[cfg(test)]
mod tests {
    use super::*;
    use policy::bulk::LIMIT;
    use policy::persist::Project;
    use std::time::Duration;

    /// The keeper's maps, in memory.
    #[derive(Default)]
    struct Fake {
        sessions: std::collections::HashMap<u64, [u8; crate::outside::reads::SESSION_SIZE]>,
        projects: std::collections::BTreeSet<[u8; PROJECT_KEY]>,
        projects_full: bool,
        words: Vec<AtomicU64>,
        /// How many times the projects map was listed.
        listed: std::cell::Cell<u32>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake { words: (0..SLOTS * SLOT_WORDS).map(|_| AtomicU64::new(0)).collect(), ..Fake::default() }
        }
    }

    impl Maps for Fake {
        fn put_session(&mut self, id: u64, e: &[u8; crate::outside::reads::SESSION_SIZE]) -> Result<(), String> {
            self.sessions.insert(id, *e);
            Ok(())
        }
        fn session(&self, id: u64) -> Option<[u8; crate::outside::reads::SESSION_SIZE]> {
            self.sessions.get(&id).copied()
        }
        fn put_project(&mut self, key: &[u8; PROJECT_KEY]) -> Result<(), String> {
            if self.projects_full {
                return Err("no room".into());
            }
            self.projects.insert(*key);
            Ok(())
        }
        fn drop_project(&mut self, key: &[u8; PROJECT_KEY]) {
            self.projects.remove(key);
        }
        fn projects(&self) -> Vec<[u8; PROJECT_KEY]> {
            self.listed.set(self.listed.get() + 1);
            self.projects.iter().copied().collect()
        }
        fn slot(&self, slot: u32) -> &[AtomicU64] {
            &self.words[slot as usize * SLOT_WORDS..(slot as usize + 1) * SLOT_WORDS]
        }
    }

    /// The moved map, in memory, and how many times its sweep read the
    /// mount table.
    #[derive(Default)]
    struct FakeMoved {
        moved: Vec<([u8; 16], u32)>,
        gone: Vec<[u8; 16]>,
        mounts_read: std::cell::Cell<u32>,
    }

    impl Moved for FakeMoved {
        fn moved(&self) -> Vec<([u8; 16], u32)> {
            self.moved.clone()
        }
        fn drop_moved(&mut self, key: &[u8; 16]) {
            self.moved.retain(|(k, _)| k != key);
        }
        fn mounts(&self) -> String {
            self.mounts_read.set(self.mounts_read.get() + 1);
            String::new()
        }
        fn folder_gone(&self, key: &[u8; 16], _: u32, _: &str) -> Option<bool> {
            Some(self.gone.contains(key))
        }
    }

    fn entry(k: &Keeper<Fake>, id: u64) -> (u32, u32, u64) {
        let e = k.maps.sessions[&id];
        (u32::from_le_bytes(e[..4].try_into().unwrap()), u32::from_le_bytes(e[ENTRY_SLOT..ENTRY_SLOT + 4].try_into().unwrap()), u64::from_le_bytes(e[ENTRY_START..ENTRY_START + 8].try_into().unwrap()))
    }

    /// An outermost session is given a slot as its cgroup is made, its
    /// count afresh, and counted once its project is settled; its project
    /// goes into the projects map, and out again with the session.
    #[test]
    fn an_outermost_session_is_given_a_slot_and_counted_once_settled() {
        let mut k = Keeper::new(Fake::new());
        k.maps.slot(0)[OWNER].store(0x77, Ordering::Relaxed);
        k.maps.slot(0)[BUCKET0].store((5 << 32) | 9, Ordering::Relaxed);
        k.made("/claude_code.4242.500", 0x51, None).unwrap();
        let (flags, slot, _) = entry(&k, 0x51);
        assert_eq!(k.maps.slot(slot)[OWNER].load(Ordering::Relaxed), 0x51, "the slot claimed");
        assert!(k.maps.slot(slot)[BUCKET0..].iter().all(|b| b.load(Ordering::Relaxed) == 0), "its count afresh");
        assert_eq!(flags & SESSION_COUNTED, 0, "not counted until settled");
        // A script's session inside it: no slot of its own, counted in its
        // outer's.
        k.made("/claude_code.4242.500/install_script.4300.600", 0x52, Some(0x51)).unwrap();
        assert_eq!((k.outer_of(0x52), k.outer_of(0x51), k.outer_of(0x99)), (Some(0x51), Some(0x51), None));
        let mut asked = Vec::new();
        let said = k.settle(0, &mut |path: &str, _| {
            asked.push(path.to_owned());
            Some(Some(Settled { start_ns: 1_700_000_000_000_000_000, every: false, project: Some((0x0080_0001, 13)) }))
        });
        assert!(said.is_empty());
        assert_eq!(asked, ["/claude_code.4242.500"], "the outermost alone");
        let (flags, s2, start) = entry(&k, 0x51);
        assert_eq!((flags & (SESSION_COUNTED | SESSION_EVERY), s2, start), (SESSION_COUNTED, slot, 1_700_000_000_000_000_000));
        assert!(k.maps.projects.contains(&project_key(0x51, 0x0080_0001, 13)));
        let mut again = 0;
        k.settle(0, &mut |_, _| {
            again += 1;
            None
        });
        assert_eq!(again, 0, "settled once");
        // Counted, the daemon's own count in the slot.
        for _ in 0..LIMIT {
            assert_eq!(k.count(0x51, 9_000_000_000_000), Ok(Count::Under));
        }
        assert_eq!(k.count(0x51, 9_000_000_000_000), Ok(Count::Tripped));
        assert_eq!(k.count(0x99, 9_000_000_000_000), Ok(Count::Under), "a session with no slot counts nothing");
        k.gone(0x52);
        k.gone(0x51);
        assert!(k.maps.projects.is_empty(), "its project taken away");
        assert_eq!(k.count(0x51, 9_000_000_000_000), Ok(Count::Under), "gone: no slot");
    }

    /// A session not settled yet is asked again at each settling until it
    /// is; a project the map cannot take counts every change, said.
    #[test]
    fn a_session_is_settled_when_its_project_is_known() {
        let mut k = Keeper::new(Fake::new());
        k.made("/codex.300.9", 0x60, None).unwrap();
        assert!(k.settle(0, &mut |_, _| None).is_empty());
        assert_eq!(entry(&k, 0x60).0 & SESSION_COUNTED, 0);
        k.maps.projects_full = true;
        let said = k.settle(0, &mut |_, _| Some(Some(Settled { start_ns: 5, every: false, project: Some((1, 2)) })));
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(entry(&k, 0x60).0 & (SESSION_COUNTED | SESSION_EVERY), SESSION_COUNTED | SESSION_EVERY, "counted as if every change were outside its project");
        k.made("/install_script.400.1", 0x61, None).unwrap();
        k.settle(0, &mut |_, _| Some(Some(Settled { start_ns: 5, every: true, project: None })));
        assert_eq!(entry(&k, 0x61).0 & (SESSION_COUNTED | SESSION_EVERY), SESSION_COUNTED | SESSION_EVERY, "no project");
        // A session whose project will not be known, as one started in a
        // home: settled, not counted, as macOS counts none, and not asked
        // again.
        k.made("/claude_code.500.1", 0x62, None).unwrap();
        k.settle(0, &mut |p, _| (p == "/claude_code.500.1").then_some(None));
        assert_eq!(entry(&k, 0x62).0 & SESSION_COUNTED, 0);
        let mut asked = 0;
        k.settle(0, &mut |_, _| {
            asked += 1;
            None
        });
        assert_eq!(asked, 0, "settled, not counted");
    }

    /// The daemon finds a mount of a build folder's file system by its
    /// superblock's device, as the kernel encodes it and mountinfo writes
    /// it, a mount point's escapes undone; and makes the folder's parent's
    /// handle as ext4 makes a folder's, none for an inode past 32 bits.
    #[test]
    fn a_parents_handle_and_a_mount_of_its_file_system() {
        let text = "29 1 0:31 / / rw,relatime shared:1 - btrfs /dev/vda2 rw\n\
                    36 29 259:3 / /home/a\\040b rw,relatime shared:2 - ext4 /dev/vda1 rw\n\
                    37 29 259:3 /x /srv rw shared:3 - ext4 /dev/vda1 rw\n";
        assert_eq!(mount_of(text, (259 << 20) | 3), Some(("/home/a b".into(), "ext4".into())), "the first mount of it, its space unescaped");
        assert_eq!(mount_of(text, 31), Some(("/".into(), "btrfs".into())));
        assert_eq!(mount_of(text, 99), None);
        assert_eq!(unescape("\\134x\\0").as_deref(), Some("\\x\\0"), "a backslash; a short escape left as written");
        let h = ino32_handle(0x1234, 0xdead_beef).expect("a 32-bit inode");
        assert_eq!(&h[..4], &8u32.to_le_bytes(), "eight bytes of handle");
        assert_eq!(&h[4..8], &1i32.to_le_bytes(), "FILEID_INO32_GEN");
        assert_eq!((&h[8..12], &h[12..]), (&0x1234u32.to_le_bytes()[..], &0xdead_beefu32.to_le_bytes()[..]));
        assert_eq!(ino32_handle(1 << 32, 1), None);
    }

    /// A build folder judged is put in the builds map for the programs by
    /// its device and inode, with its judgement and generation; the judgement
    /// counts nothing itself, the programs having counted the change. A
    /// folder's entries are read for a marker only so far.
    #[test]
    fn a_build_folders_judgement_is_its_entry_and_its_listing_is_bounded() {
        let (key, value) = build_entry(0x0080_0001, 18, 7, true);
        assert_eq!((&key[..4], &key[4..8], &key[8..]), (&0x0080_0001u32.to_le_bytes()[..], &[0u8; 4][..], &18u64.to_le_bytes()[..]));
        assert_eq!((&value[..4], &value[4..]), (&MARKER.to_le_bytes()[..], &7u32.to_le_bytes()[..]));
        assert_eq!(&build_entry(1, 2, 3, false).1[..4], &NO_MARKER.to_le_bytes()[..]);
        let names = |marker_at: usize, n: usize| (0..n).map(move |i| Some(if i == marker_at { "Cargo.toml".to_owned() } else { format!("f{i}") }));
        assert!(marker_among(names(10, 20)));
        assert!(marker_among(names(MARKER_LIST - 1, MARKER_LIST + 5)), "the last read");
        assert!(!marker_among(names(MARKER_LIST, MARKER_LIST + 5)), "past the bound: none, the safe way round");
        assert!(!marker_among([None, Some("x.txt".to_owned())].into_iter()), "a name not valid UTF-8 is no marker");
    }

    /// The daemon judges a session's open for writing by R-014's own words
    /// on Linux: as `policy::bulk::counts_on` judges it wherever no folder
    /// was moved, the project left out, dependency and cache folders and
    /// build folders beside a marker passed over.
    #[test]
    fn an_open_for_writing_counts_as_macos_counts_one() {
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let before = Some(started - Duration::from_secs(1));
        let project = Project::Known { project: "/home/dev/proj", started };
        let markers = ["/home/dev/other", "/root/old"];
        let marker = |dir: &str| markers.contains(&dir);
        // The daemon reads the builds map's judgement of the build folder
        // itself, the judge having looked beside it.
        let judged = |b: &[u8]| String::from_utf8_lossy(b).rsplit_once('/').is_some_and(|(parent, _)| markers.contains(&parent));
        let no_mark = |_: &[u8]| -> Option<bool> { None };
        for (path, counts) in [
            ("/home/dev/Documents/report.odt", true),
            ("/home/dev/notes.txt", true),
            ("/root/notes", true),
            ("/home/dev/Library/x", true),
            ("/home/dev/proj/src/main.rs", false),
            // The project's own folder is not inside itself, as macOS has it.
            ("/home/dev/proj", true),
            ("/home/dev/.cache/x", false),
            ("/home/dev/.config/app/x", false),
            ("/home/dev/other/node_modules/left-pad/index.js", false),
            ("/home/dev/other/NODE_MODULES/x", false),
            ("/home/dev/other/target/debug/x", false),
            ("/home/dev/nomarker/target/debug/x", true),
            ("/root/old/build/x", false),
            ("/home/dev/other/Target/x", true),
            ("/home/dev/a/.venv/lib/x", false),
            ("/tmp/x", false),
            ("/var/lib/x", false),
            ("/home/dev", false),
        ] {
            assert_eq!(open_counts(path.as_bytes(), project, before, &no_mark, &judged), counts, "{path}");
            assert_eq!(policy::bulk::counts_on(policy::Platform::Linux, path, &["/home/dev/proj"], &marker), counts, "{path}: policy's own");
        }
    }

    /// A folder a session renamed, wherever it now is, holds files that
    /// count, the nearest deciding folder first: a dependency folder inside
    /// it does not count, and neither does the project inside it; and the
    /// moved folder decides before a project above it.
    #[test]
    fn a_moved_folders_files_count_wherever_it_is() {
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let before = Some(started - Duration::from_secs(1));
        let moved_at = ["/tmp/docs", "/home/dev/proj/docs", "/tmp/node_modules", "/home/dev/Documents/target"];
        let moved = |dir: &[u8]| moved_at.iter().any(|m| m.as_bytes() == dir).then_some(true);
        let none = |_: &[u8]| false;
        let every = |_: &[u8]| true;
        let project = Project::Known { project: "/home/dev/proj", started };
        let counts = |path: &str, project, judged: &dyn Fn(&[u8]) -> bool| open_counts(path.as_bytes(), project, before, &moved, judged);
        assert!(counts("/tmp/docs/a.txt", project, &none), "moved to /tmp");
        assert!(counts("/tmp/docs/sub/a.txt", project, &none));
        assert!(!counts("/tmp/docs/node_modules/x", project, &none), "a dependency folder inside it, nearer");
        assert!(counts("/home/dev/proj/docs/a.txt", project, &none), "moved into the project: the moved folder is nearer");
        assert!(!counts("/home/dev/proj/src/a.txt", project, &none), "the project's own");
        let inside = Project::Known { project: "/tmp/docs/p", started };
        assert!(!counts("/tmp/docs/p/a.txt", inside, &none), "a project inside a moved folder is nearer");
        assert!(!counts("/tmp/other/a.txt", project, &none));
        // The mark decides before the name: a moved folder named as a
        // dependency folder, or as a build folder judged beside a marker.
        assert!(counts("/tmp/node_modules/a.txt", project, &none), "moved, named node_modules");
        assert!(counts("/home/dev/Documents/target/a.txt", project, &every), "moved, named target, judged beside a marker");
    }

    /// A session's root's folder is read through a running thread where its
    /// first thread has ended, and is none where nothing can be read or its
    /// name is not valid UTF-8.
    #[test]
    fn a_roots_folder_is_read_through_a_running_thread() {
        use std::path::PathBuf;
        let links = |gone_leader: bool| {
            move |p: &str| -> Option<PathBuf> {
                match p {
                    "/proc/42/cwd" if !gone_leader => Some(PathBuf::from("/home/dev/proj")),
                    "/proc/42/task/43/cwd" => Some(PathBuf::from("/home/dev/proj")),
                    _ => None,
                }
            }
        };
        let threads = |p: &str| if p == "/proc/42/task" { vec!["42".to_owned(), "43".to_owned()] } else { Vec::new() };
        assert_eq!(root_cwd(42, &links(false), &threads).as_deref(), Some("/home/dev/proj"));
        assert_eq!(root_cwd(42, &links(true), &threads).as_deref(), Some("/home/dev/proj"), "its first thread ended");
        assert_eq!(root_cwd(42, &|_| None, &threads), None, "nothing readable");
        let odd = |p: &str| -> Option<PathBuf> {
            use std::os::unix::ffi::OsStrExt;
            (p == "/proc/42/cwd").then(|| PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/dev/\xff")))
        };
        assert_eq!(root_cwd(42, &odd, &threads), None, "not valid UTF-8");
    }

    /// A path whose bytes are not valid UTF-8 is judged as any other, the
    /// policy's words reading it with each invalid byte replaced, so a name
    /// that will not decode never means uncounted.
    #[test]
    fn a_path_not_valid_utf8_is_judged_too() {
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let before = Some(started - Duration::from_secs(1));
        let project = Project::Known { project: "/home/dev/proj", started };
        let none = |_: &[u8]| false;
        let no_mark = |_: &[u8]| -> Option<bool> { None };
        assert!(open_counts(b"/home/dev/Documents/\xff\xfe/a.txt", project, before, &no_mark, &none), "in the area");
        assert!(open_counts(b"/home/dev/\xffdocs/a.txt", project, before, &no_mark, &none));
        assert!(!open_counts(b"/home/dev/proj/\xff/a.txt", project, before, &no_mark, &none), "the project's");
        let moved = |dir: &[u8]| (dir == b"/tmp/\xffx").then_some(true);
        assert!(open_counts(b"/tmp/\xffx/a.txt", project, before, &moved, &none), "a moved folder by its own bytes");
    }

    /// A session started when its program did, however long the daemon took to
    /// read of it, so what it made meanwhile is its own.
    #[test]
    fn a_session_started_at_its_exec_and_not_when_it_was_read() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        assert_eq!(started_at(7_000_000_000, 9_000_000_000, now), now - Duration::from_secs(2));
        for unknown in [0, 9_000_000_000, 9_000_000_001] {
            assert_eq!(started_at(unknown, 9_000_000_000, now), now, "{unknown}");
        }
    }

    /// Only a file from before the session counts, one whose birth is not
    /// reported counting; a session whose project is not known counts
    /// nothing, and one whose project was forgotten or that has none counts
    /// in what would have been its project too.
    #[test]
    fn only_the_developers_files_from_before_the_session_count() {
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let none = |_: &[u8]| false;
        let no_mark = |_: &[u8]| -> Option<bool> { None };
        let project = Project::Known { project: "/home/dev/proj", started };
        let doc = b"/home/dev/Documents/a.txt";
        assert!(open_counts(doc, project, Some(started - Duration::from_secs(1)), &no_mark, &none));
        assert!(!open_counts(doc, project, Some(started), &no_mark, &none), "made as the session started");
        assert!(!open_counts(doc, project, Some(started + Duration::from_secs(1)), &no_mark, &none), "the session's own");
        assert!(open_counts(doc, project, None, &no_mark, &none), "no birth reported: counted");
        assert!(!open_counts(doc, Project::Unknown, None, &no_mark, &none), "a session whose project is not known");
        assert!(!open_counts(doc, Project::Wide { started: SystemTime::now() }, None, &no_mark, &none), "one told of alone (wide.rs)");
        for p in [Project::Evicted { started }, Project::None { started }] {
            assert!(open_counts(b"/home/dev/proj/src/main.rs", p, None, &no_mark, &none), "{p:?}");
        }
    }

    /// The tables the programs read: the generated names, each within the
    /// sixteen bytes the programs read, in lower case so that their ASCII
    /// fold is the policy's, and the build folders' names exactly.
    #[test]
    fn the_programs_tables_are_the_policys() {
        let g = generated();
        assert_eq!(g.len(), policy::bulk::GENERATED.len());
        assert!(g.len() <= GEN_MAX);
        for (name, key) in policy::bulk::GENERATED.iter().zip(&g) {
            assert!(name.len() <= GEN_NAME && name.bytes().all(|b| !b.is_ascii_uppercase() && b.is_ascii()), "{name}");
            assert_eq!(u32::from_le_bytes(key[..4].try_into().unwrap()) as usize, name.len(), "{name}");
            assert_eq!(&key[8..8 + name.len()], name.as_bytes());
            assert!(key[8 + name.len()..].iter().all(|b| *b == 0) && key[4..8] == [0; 4]);
        }
        let b = build_names();
        assert_eq!(b.len(), policy::bulk::BUILD_OUTPUTS.len());
        for (name, (word, len)) in policy::bulk::BUILD_OUTPUTS.iter().zip(&b) {
            let mut w = [0u8; 8];
            w[..name.len()].copy_from_slice(name.as_bytes());
            assert_eq!((*word, *len as usize), (u64::from_le_bytes(w), name.len()), "{name}");
        }
        let k = project_key(0x1122, 0x0080_0001, 0x33);
        assert_eq!((&k[..8], &k[8..12], &k[12..16], &k[16..]), (&0x1122u64.to_le_bytes()[..], &0x0080_0001u32.to_le_bytes()[..], &[0u8; 4][..], &0x33u64.to_le_bytes()[..]));
    }

    /// The log's words: one sentence each a search of the journal finds,
    /// with no curly quote and no dash, and the limit's numbers the
    /// policy's.
    #[test]
    fn the_words_are_plain_and_the_policys() {
        for line in [NOT_COUNTED, COUNTED, BIRTH_READ, BIRTH_UNREAD] {
            assert!(!line.contains("  ") && !line.contains('\u{2019}') && !line.contains('\u{2014}') && !line.contains('\u{2013}'), "{line}");
        }
        assert!(COUNTED.contains(&format!("past {}", policy::bulk::LIMIT)));
        assert_eq!((policy::bulk::WINDOW, policy::bulk::COOL_DOWN), (Duration::from_secs(10), Duration::from_secs(300)), "the words say ten seconds and five minutes");
        assert!(NOT_COUNTED.starts_with("A SESSION'S REMOVALS") && NOT_COUNTED.contains("(R-014"));
        assert!(PENDING_LONG.contains("(R-014") && !PENDING_LONG.contains("  ") && !PENDING_LONG.contains('\u{2019}'));
    }

    /// The sessions map's entry for an outermost session: its slot, and
    /// where it is counted, its start and whether every change counts;
    /// R-022's flag and the outer session as they were.
    #[test]
    fn a_sessions_entry_carries_its_slot_and_its_count() {
        let base = crate::outside::reads::session_entry("/claude_code.4242.500", None);
        let e = with_count(base, 9, None);
        assert_eq!(u32::from_le_bytes(e[ENTRY_SLOT..ENTRY_SLOT + 4].try_into().unwrap()), 9);
        assert_eq!(u32::from_le_bytes(e[..4].try_into().unwrap()) & (SESSION_COUNTED | SESSION_EVERY), 0, "not counted until its project is known");
        let e = with_count(base, 9, Some((1_700_000_000_000_000_000, false)));
        let flags = u32::from_le_bytes(e[..4].try_into().unwrap());
        assert_eq!(flags & (SESSION_COUNTED | SESSION_EVERY), SESSION_COUNTED);
        assert_eq!(flags & crate::outside::reads::SESSION_READS, u32::from_le_bytes(base[..4].try_into().unwrap()) & crate::outside::reads::SESSION_READS);
        assert_eq!(u64::from_le_bytes(e[ENTRY_START..ENTRY_START + 8].try_into().unwrap()), 1_700_000_000_000_000_000);
        assert_eq!(&e[8..16], &base[8..16], "the outer session as it was");
        let e = with_count(base, 9, Some((5, true)));
        assert_eq!(u32::from_le_bytes(e[..4].try_into().unwrap()) & (SESSION_COUNTED | SESSION_EVERY), SESSION_COUNTED | SESSION_EVERY);
    }

    fn slot() -> Vec<AtomicU64> {
        (0..SLOT_WORDS).map(|_| AtomicU64::new(0)).collect()
    }

    const S: u64 = SECOND_NS;

    /// macOS's limits, as `policy::bulk` holds them: fifty changes in the
    /// window let through, the 51st refused and the cool-down begun, every
    /// change then refused for five minutes, and a fresh count after it.
    #[test]
    fn the_51st_change_is_refused_and_the_cool_down_follows() {
        let w = slot();
        claim(&w[..], 7);
        let t0 = 1_000 * S;
        for i in 0..LIMIT as u64 {
            assert_eq!(count(&w[..], 7, t0 + i * 1_000_000), Ok(Count::Under), "change {}", i + 1);
        }
        assert_eq!(count(&w[..], 7, t0 + S / 2), Ok(Count::Tripped), "the 51st");
        assert_eq!(count(&w[..], 7, t0 + S), Ok(Count::Cooling));
        assert_eq!(count(&w[..], 7, t0 + S / 2 + cool_ns() - 1), Ok(Count::Cooling), "until the end of five minutes");
        assert_eq!(count(&w[..], 7, t0 + S / 2 + cool_ns()), Ok(Count::Under), "then a fresh count, the old buckets long past");
    }

    /// The window: eleven whole seconds, so never looser than macOS's ten,
    /// and at most a second stricter.
    #[test]
    fn the_window_is_eleven_whole_seconds() {
        let w = slot();
        claim(&w[..], 7);
        let t0 = 2_000 * S;
        for _ in 0..LIMIT {
            assert_eq!(count(&w[..], 7, t0), Ok(Count::Under));
        }
        // Ten seconds on, the first fifty still in the window: refused, as
        // macOS's ten-second window would refuse it too.
        assert_eq!(count(&w[..], 7, t0 + 10 * S - 1), Ok(Count::Tripped));
        let w = slot();
        claim(&w[..], 7);
        for _ in 0..LIMIT {
            assert_eq!(count(&w[..], 7, t0 + S - 1), Ok(Count::Under));
        }
        // Eleven seconds on, the first second's bucket is past.
        assert_eq!(count(&w[..], 7, t0 + 12 * S - 1), Ok(Count::Under));
        let mut policy = policy::bulk::Counter::default();
        let base = std::time::Instant::now();
        for _ in 0..LIMIT {
            assert_eq!(policy.count("s", base), Count::Under);
        }
        assert_eq!(policy.count("s", base + Duration::from_secs(10)), Count::Under, "macOS's window, ten seconds, has let the first go");
    }

    /// Each change counted once, whatever second it falls in, and a bucket
    /// of an older second taken for the new one.
    #[test]
    fn a_bucket_of_an_older_second_is_taken_afresh() {
        let w = slot();
        claim(&w[..], 7);
        let t0 = 3_000 * S;
        for i in 0..25 {
            assert_eq!(count(&w[..], 7, t0 + i * S / 25), Ok(Count::Under));
        }
        // Eleven seconds later the same bucket is this second's, holding one.
        assert_eq!(count(&w[..], 7, t0 + 11 * S), Ok(Count::Under));
        let b = w[BUCKET0 + ((t0 + 11 * S) / S % BUCKETS as u64) as usize].load(Ordering::Relaxed);
        assert_eq!((b >> 32, b & 0xffff_ffff), ((t0 + 11 * S) / S, 1));
    }

    /// A slot given to another session since counts nothing for the old
    /// one, and the new one's count begins afresh.
    #[test]
    fn a_slot_given_to_another_session_counts_only_for_it() {
        let w = slot();
        claim(&w[..], 7);
        let t0 = 4_000 * S;
        for _ in 0..LIMIT {
            let _ = count(&w[..], 7, t0);
        }
        claim(&w[..], 8);
        assert_eq!(w[OWNER].load(Ordering::Relaxed), 8);
        for _ in 0..LIMIT {
            assert_eq!(count(&w[..], 7, t0), Ok(Count::Under), "the old session's slot is another's");
        }
        for _ in 0..LIMIT {
            assert_eq!(count(&w[..], 8, t0), Ok(Count::Under), "the new session's count afresh");
        }
        assert_eq!(count(&w[..], 8, t0), Ok(Count::Tripped));
    }

    /// The cool-down is set once: of two changes past the limit, one trips
    /// it and the other finds it set.
    #[test]
    fn the_cool_down_is_set_once() {
        let w = slot();
        claim(&w[..], 7);
        let t0 = 5_000 * S;
        for _ in 0..LIMIT {
            let _ = count(&w[..], 7, t0);
        }
        // Another change found the cool-down unset and set it meanwhile.
        w[UNTIL].store(t0 + cool_ns(), Ordering::Relaxed);
        assert_eq!(count(&w[..], 7, t0 + 1), Ok(Count::Cooling));
    }

    /// A slot's words whose every compare and exchange is lost, as if
    /// another change were always first.
    struct Lost<'a>(&'a [AtomicU64]);

    impl Words for Lost<'_> {
        fn load(&self, i: usize) -> u64 {
            self.0.load(i)
        }
        fn cas(&self, i: usize, _: u64, _: u64) -> u64 {
            !self.0.load(i)
        }
        fn store(&self, i: usize, v: u64) {
            self.0.store(i, v);
        }
        fn add(&self, i: usize, v: u64) {
            self.0.add(i, v);
        }
    }

    /// A change is added to its second's bucket at once, whatever another
    /// change does there meanwhile, so it is never refused for losing a
    /// race below the limit; only a bucket of an older second is turned
    /// over by compare and exchange, and one that loses each of its tries
    /// there is refused with a reason of its own.
    #[test]
    fn a_bucket_of_this_second_is_added_to_whatever_else_changes_it() {
        let w = slot();
        claim(&w[..], 7);
        let t0 = 6_000 * S;
        assert_eq!(count(&w[..], 7, t0), Ok(Count::Under), "the bucket turned over to this second");
        let b = BUCKET0 + (t0 / S % BUCKETS as u64) as usize;
        assert_eq!(count(&Lost(&w[..]), 7, t0), Ok(Count::Under), "this second's bucket: added to, no exchange to lose");
        assert_eq!(w[b].load(Ordering::Relaxed) & 0xffff_ffff, 2);
        assert_eq!(count(&Lost(&w[..]), 7, t0 + S), Err(Busy), "an older second's bucket, every exchange lost");
    }

    /// The shared slot counts every session in it, together: its owner word
    /// names no cgroup, and any session's change counts there.
    #[test]
    fn the_shared_slot_counts_every_session_in_it() {
        let w = slot();
        claim(&w[..], SHARED_OWNER);
        let t0 = 7_000 * S;
        for i in 0..LIMIT as u64 {
            assert_eq!(count(&w[..], 100 + i % 2, t0), Ok(Count::Under));
        }
        assert_eq!(count(&w[..], 102, t0), Ok(Count::Tripped), "the 51st of the sessions in it together");
    }

    fn settled_every(_: &str, _: bool) -> Option<Option<Settled>> {
        Some(Some(Settled { start_ns: 5, every: true, project: None }))
    }

    #[test]
    fn a_session_that_changes_many_files_slowly_is_named_once() {
        let mut k = Keeper::new(Fake::new());
        k.made("/claude_code.1.1", 0x51, None).unwrap();
        k.settle(0, &mut settled_every);
        let mut named = Vec::new();
        for s in 90_000..90_120 {
            let _ = k.count(0x51, s * S);
            k.opened(0x51, format!("/home/dev/d/{s}").as_bytes(), s * S);
            named.extend(k.slowly(s * S));
        }
        assert_eq!(named, ["/claude_code.1.1"]);
    }

    /// A slot is given back only by a session that has ended: however many
    /// sessions are made and end after it, a running session keeps its
    /// slot and its count.
    #[test]
    fn a_running_session_keeps_its_slot_however_many_are_made_after_it() {
        let mut k = Keeper::new(Fake::new());
        k.made("/claude_code.1.1", 1000, None).unwrap();
        k.settle(0, &mut settled_every);
        let first = entry(&k, 1000).1;
        for i in 1..=SLOTS as u64 {
            k.made(&format!("/install_script.{i}.1"), 1000 + i, None).unwrap();
            k.gone(1000 + i);
        }
        assert_eq!(entry(&k, 1000).1, first, "its own slot still");
        let t = 9_000_000_000_000;
        for _ in 0..LIMIT {
            assert_eq!(k.count(1000, t), Ok(Count::Under));
        }
        assert_eq!(k.count(1000, t), Ok(Count::Tripped), "still counted");
    }

    /// Past every slot held by a session still running, the next session
    /// is counted in the shared slot, never left uncounted and never taking
    /// a running session's; the first slot given back is given to it, its
    /// count afresh, as macOS starts a forgotten session's count afresh.
    #[test]
    fn past_every_slot_held_a_session_is_counted_in_the_shared_one_until_one_is_given_back() {
        // A clock long past the shared slot's cool-down, so the slot given
        // back carries none and the count starts afresh; with the machine's
        // own clock the test would pass or fail by how long the machine had
        // been up, since a cool-down still running is carried with the slot
        // (a_slot_given_back_carries_the_shared_cool_down).
        fn long_after() -> u64 {
            u64::MAX / 2
        }
        let mut k = Keeper::with_clock(Fake::new(), long_after);
        for i in 0..u64::from(SHARED_SLOT) {
            k.made(&format!("/claude_code.{i}.1"), 1000 + i, None).unwrap();
        }
        k.made("/claude_code.99999.1", 99_999, None).unwrap();
        k.settle(0, &mut settled_every);
        assert_eq!(entry(&k, 99_999).1, SHARED_SLOT, "the shared slot");
        assert_eq!(k.maps.slot(SHARED_SLOT)[OWNER].load(Ordering::Relaxed), SHARED_OWNER, "which names no session");
        assert_eq!(entry(&k, 1000).1, 0, "the first keeps its own");
        let t = 9_000_000_000_000;
        for _ in 0..LIMIT {
            assert_eq!(k.count(99_999, t), Ok(Count::Under));
        }
        assert_eq!(k.count(99_999, t), Ok(Count::Tripped), "counted in the shared slot");
        k.gone(1000);
        let (flags, slot, _) = entry(&k, 99_999);
        assert_eq!(slot, 0, "given the slot given back");
        assert_eq!(flags & SESSION_COUNTED, SESSION_COUNTED, "still counted");
        assert_eq!(k.maps.slot(0)[OWNER].load(Ordering::Relaxed), 99_999);
        assert_eq!(k.count(99_999, t), Ok(Count::Under), "its count afresh");
    }

    /// A moved folder's mark is kept after the session that moved it ends,
    /// so its files keep counting for whichever session changes them, and
    /// goes only once its folder is gone.
    #[test]
    fn a_moved_folders_mark_outlives_its_session_and_goes_with_its_folder() {
        let mut m = FakeMoved { moved: vec![([1; 16], 5), ([2; 16], 6)], ..FakeMoved::default() };
        let mut cursor = None;
        assert_eq!(sweep_moved(&mut m, &mut cursor), 2, "kept, whatever became of the session that moved it");
        m.gone.push([2; 16]);
        assert_eq!(sweep_moved(&mut m, &mut cursor), 1);
        assert_eq!(m.moved, vec![([1; 16], 5)], "its folder gone: taken away");
        // At most MOVED_CHECK each look, in turn.
        m.moved = (0..MOVED_CHECK as u32 + 10).map(|i| ([i as u8, (i >> 8) as u8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], i)).collect();
        m.gone = m.moved.iter().map(|(key, _)| *key).collect();
        sweep_moved(&mut m, &mut cursor);
        assert_eq!(m.moved.len(), 10, "the first look took {MOVED_CHECK}");
        sweep_moved(&mut m, &mut cursor);
        assert!(m.moved.is_empty(), "the next, the rest");
    }

    /// A sweep reads the mount table once, however many marks it looks at.
    #[test]
    fn a_sweep_reads_the_mount_table_once() {
        let mut m = FakeMoved { moved: (0..40u8).map(|i| ([i; 16], u32::from(i))).collect(), ..FakeMoved::default() };
        sweep_moved(&mut m, &mut None);
        assert_eq!(m.mounts_read.get(), 1);
    }

    /// A restart of the daemon keeps each running session's slot as the
    /// pinned counters map holds it, its count and its cool-down with it,
    /// and its start as the sessions map's entry holds it.
    #[test]
    fn a_restart_keeps_each_running_sessions_count_and_start() {
        let mut k = Keeper::new(Fake::new());
        k.made("/claude_code.1.1", 0x51, None).unwrap();
        k.settle(0, &mut |_, _| Some(Some(Settled { start_ns: 1_700_000_000_000_000_000, every: false, project: Some((0x0080_0001, 13)) })));
        let t = 9_000_000_000_000;
        for _ in 0..=LIMIT {
            let _ = k.count(0x51, t);
        }
        assert_eq!(k.count(0x51, t), Ok(Count::Cooling));
        let mut again = Keeper::new(k.maps);
        assert!(again.fill(&[("/claude_code.1.1".into(), 0x51, None)]).is_empty());
        // Counted from the fill, with no window before it is settled again.
        let (flags, _, start) = entry(&again, 0x51);
        assert_eq!(flags & (SESSION_COUNTED | SESSION_EVERY), SESSION_COUNTED, "counted at once, as the run before left it");
        assert_eq!(start, 1_700_000_000_000_000_000, "its start as the run before had it");
        assert_eq!(again.count(0x51, t + 1), Ok(Count::Cooling), "still cooling after the restart");
        let mut asked = 0;
        again.settle(0, &mut |_, _| {
            asked += 1;
            None
        });
        assert_eq!(asked, 0, "settled already: its project not read again");
        again.gone(0x51);
        assert!(again.maps.projects.is_empty(), "its project, kept from the run before, taken away with it");
    }

    /// An outermost session whose project lineage cannot settle within
    /// [`PENDING_NS`] of the first settling is counted, every change, and
    /// said loudly, rather than left uncounted for its life.
    #[test]
    fn a_session_long_pending_is_counted_every_change_and_said() {
        let mut k = Keeper::new(Fake::new());
        k.made("/claude_code.1.1", 0x51, None).unwrap();
        assert!(k.settle(1_000, &mut |_, _| None).is_empty());
        assert_eq!(entry(&k, 0x51).0 & SESSION_COUNTED, 0, "not yet");
        // Asked for the last time, and told so, the caller may know enough.
        k.made("/claude_code.1.2", 0x52, None).unwrap();
        let mut asked = Vec::new();
        assert!(k.settle(PENDING_NS, &mut |p, last| { asked.push((p.to_owned(), last)); None }).is_empty());
        let mut known = |p: &str, last| {
            asked.push((p.to_owned(), last));
            (last && p == "/claude_code.1.2").then_some(Some(Settled { start_ns: 5, every: false, project: Some((1, 2)) }))
        };
        let said = [k.settle(1_000 + PENDING_NS, &mut known), k.settle(2 * PENDING_NS, &mut known)].concat();
        asked.sort();
        assert_eq!(asked, [("/claude_code.1.1", false), ("/claude_code.1.1", true), ("/claude_code.1.2", false), ("/claude_code.1.2", false), ("/claude_code.1.2", true)].map(|(p, l)| (p.to_owned(), l)));
        assert_eq!(entry(&k, 0x52).0 & (SESSION_COUNTED | SESSION_EVERY), SESSION_COUNTED);
        assert_eq!(said.len(), 1, "{said:?}");
        let (flags, _, start) = entry(&k, 0x51);
        assert_eq!(flags & (SESSION_COUNTED | SESSION_EVERY), SESSION_COUNTED | SESSION_EVERY, "every change");
        assert_eq!(start, EVERY_FILE, "every file, its birth whatever it is");
    }

    /// A moved mark inside a session's project counts against that session
    /// only where it made the mark or the mark came after the session began;
    /// for a session begun after the move, whose project then held the
    /// folder, the folder is its project's. Outside the project a mark
    /// counts for every session.
    #[test]
    fn a_mark_counts_inside_a_project_only_against_its_maker_or_a_session_begun_before_it() {
        assert!(mark_applies(0x51, 500, 0x51, 900), "the session that moved it");
        assert!(mark_applies(0x60, 900, 0x51, 500), "moved after the session began");
        assert!(!mark_applies(0x60, 500, 0x51, 900), "moved before the session began: its project's");
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let before = Some(started - Duration::from_secs(1));
        let project = Project::Known { project: "/home/dev/repo", started };
        let none = |_: &[u8]| false;
        let earlier = |dir: &[u8]| (dir == b"/home/dev/repo/lib" || dir == b"/tmp/docs").then_some(false);
        assert!(!open_counts(b"/home/dev/repo/lib/a.rs", project, before, &earlier, &none), "a later session's project: not counted");
        assert!(open_counts(b"/tmp/docs/a.txt", project, before, &earlier, &none), "outside the project: counted");
        let own = |dir: &[u8]| (dir == b"/home/dev/repo/lib").then_some(true);
        assert!(open_counts(b"/home/dev/repo/lib/a.rs", project, before, &own, &none), "its own mark, or one after it began: counted");
    }

    /// The daemon's walk goes at most [`WALK`] folders up from a file, as the
    /// programs' does, past them counted, the safe way round, so that a deep
    /// path costs a fixed number of looks.
    #[test]
    fn the_open_walk_is_bounded_as_the_programs_walk_is() {
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let before = Some(started - Duration::from_secs(1));
        let project = Project::Known { project: "/home/dev/proj", started };
        let looks = std::cell::Cell::new(0u32);
        let moved = |_: &[u8]| {
            looks.set(looks.get() + 1);
            None
        };
        let none = |_: &[u8]| false;
        let deep: Vec<u8> = (0..2000).flat_map(|_| b"/d".iter().copied()).chain(b"/f".iter().copied()).collect();
        assert!(open_counts(&deep, project, before, &moved, &none), "past the walk's bound: counted, as the programs count it");
        assert_eq!(looks.get(), crate::outside::progs::WALK as u32, "{} looks", looks.get());
    }

    /// The start writes R-022's part of each entry afresh, but keeps R-014's
    /// part of the entry it replaces, so a counted session stays counted
    /// throughout.
    #[test]
    fn rewriting_an_entry_keeps_its_count() {
        let base = crate::outside::reads::session_entry("/claude_code.4242.500", None);
        let old = with_made(with_count(base, 9, Some((1_700_000_000_000_000_000, true))), 77);
        let fresh = crate::outside::reads::session_entry("/claude_code.4242.500", None);
        let e = keep_count(fresh, &old);
        assert_eq!(e, old, "R-014's flags, slot, start and making kept");
        let not_counted = with_count(base, 3, None);
        assert_eq!(keep_count(fresh, &not_counted)[ENTRY_SLOT..ENTRY_SLOT + 4], 3u32.to_le_bytes(), "its slot, counted or not");
    }

    /// A session an older daemon made, whose entry says nothing of modules, is
    /// judged for them once the start has written its entry afresh, its count
    /// kept; and an agent's is not, whatever its old entry says.
    #[test]
    fn a_session_from_before_r047_is_judged_once_its_entry_is_rewritten() {
        use crate::outside::reads::{SESSION_MODULES, keep_index, session_entry, this_layout};
        let word = |e: &[u8]| u32::from_le_bytes(e[..4].try_into().unwrap());
        for (path, judged) in [("/remote.100.1", true), ("/exposed.900.5", true), ("/content.900.5", true), ("/install_script.300.9", true), ("/claude_code.200.5", false)] {
            let fresh = session_entry(path, None);
            let mut old = with_count(fresh, 9, Some((1_700_000_000_000_000_000, true)));
            let other = if judged { word(&old) & !SESSION_MODULES } else { word(&old) | SESSION_MODULES };
            old[..4].copy_from_slice(&other.to_le_bytes());
            assert!(this_layout(&old), "an older daemon's entry is of this layout");
            let e = keep_index(keep_count(fresh, &old), &old);
            assert_eq!(word(&e) & SESSION_MODULES != 0, judged, "{path}");
            assert_eq!((word(&e) & SESSION_COUNTED, &e[ENTRY_SLOT..ENTRY_SLOT + 4]), (SESSION_COUNTED, &9u32.to_le_bytes()[..]), "{path}");
        }
    }

    /// At a start a session that held no slot is never given one a kept
    /// session holds, whatever the order the cgroups come in; the projects
    /// map is listed once.
    #[test]
    fn a_start_gives_no_kept_slot_to_another_session() {
        let mut k = Keeper::new(Fake::new());
        for (path, id) in [("/claude_code.1.1", 0x51u64), ("/claude_code.2.1", 0x52)] {
            k.made(path, id, None).unwrap();
        }
        k.settle(0, &mut |_, _| Some(Some(Settled { start_ns: 5, every: true, project: None })));
        let t = 9_000_000_000_000;
        for _ in 0..=LIMIT {
            let _ = k.count(0x51, t);
        }
        let first = entry(&k, 0x51).1;
        let mut again = Keeper::new(k.maps);
        // A session that held no slot, listed before the kept ones.
        let cgroups = [("/claude_code.3.1".to_owned(), 0x53u64, None), ("/claude_code.1.1".into(), 0x51, None), ("/claude_code.2.1".into(), 0x52, None)];
        assert!(again.fill(&cgroups).is_empty());
        let slots = [entry(&again, 0x53).1, entry(&again, 0x51).1, entry(&again, 0x52).1];
        assert!(slots[0] != slots[1] && slots[0] != slots[2] && slots[1] != slots[2], "{slots:?}");
        assert_eq!(slots[1], first, "the kept one its own");
        assert_eq!(again.count(0x51, t + 1), Ok(Count::Cooling), "its cool-down kept");
        assert_eq!(again.maps.listed.get(), 1, "the projects map listed once");
    }

    /// A session waiting in the shared slot that is given a slot of its own
    /// keeps the shared slot's cool-down, so a hand-back never frees a
    /// session that has tripped.
    #[test]
    fn a_slot_given_back_carries_the_shared_cool_down() {
        fn later() -> u64 {
            9_000_000_000_000
        }
        let mut k = Keeper::with_clock(Fake::new(), later);
        for i in 0..u64::from(SHARED_SLOT) {
            k.made(&format!("/claude_code.{i}.1"), 1000 + i, None).unwrap();
        }
        k.made("/claude_code.99999.1", 99_999, None).unwrap();
        k.settle(0, &mut |_, _| Some(Some(Settled { start_ns: 5, every: true, project: None })));
        let t = later();
        for _ in 0..=LIMIT {
            let _ = k.count(99_999, t);
        }
        assert_eq!(k.count(99_999, t), Ok(Count::Cooling));
        k.gone(1000);
        assert_eq!(entry(&k, 99_999).1, 0);
        assert_eq!(k.count(99_999, t + 1), Ok(Count::Cooling), "still cooling in its own slot");
    }

    /// Where Guard's BPF maps are there, an open for writing of a session no
    /// cgroup holds, as a CI step's command or a script inside one, is
    /// counted in the daemon's own count, not let through.
    #[test]
    fn an_open_of_a_session_with_no_cgroup_is_counted_by_the_daemon() {
        assert_eq!(count_in(true, Some(0x51)), CountIn::Slot(0x51));
        assert_eq!(count_in(true, None), CountIn::Alone);
        assert_eq!(count_in(false, Some(0x51)), CountIn::Alone);
    }

    /// A handle's generation, where ext4's handle holds one; none for any
    /// other kind, whose file systems the daemon cannot compare on; and a
    /// mark or a judgement of another generation's is not taken for the
    /// folder.
    #[test]
    fn a_handles_generation_is_read_and_compared() {
        let mut h = [0u8; 8];
        h[..4].copy_from_slice(&0x1234u32.to_le_bytes());
        h[4..].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert_eq!(ino32_generation(1, &h), Some(0xdead_beef), "FILEID_INO32_GEN");
        let mut hp = [0u8; 16];
        hp[..8].copy_from_slice(&h);
        assert_eq!(ino32_generation(2, &hp), Some(0xdead_beef), "FILEID_INO32_GEN_PARENT");
        assert_eq!(ino32_generation(0x4d, &hp), None, "another kind");
        assert_eq!(ino32_generation(1, &h[..4]), None, "too short");
        assert!(same_generation(7, Some(7)) && !same_generation(7, Some(8)) && same_generation(7, None));
        let mut v = [0u8; MOVED_VALUE];
        v[MOVED_BY..MOVED_BY + 8].copy_from_slice(&0x51u64.to_le_bytes());
        v[MOVED_GEN..MOVED_GEN + 4].copy_from_slice(&9u32.to_le_bytes());
        v[MOVED_AT..MOVED_AT + 8].copy_from_slice(&123u64.to_le_bytes());
        assert_eq!(moved_mark(&v), Some((0x51, 9, 123)));
    }

    /// Each outermost session's making is written in its entry, from the
    /// clock as its cgroup is made, and kept at a restart.
    #[test]
    fn a_sessions_making_is_in_its_entry_and_kept_at_a_restart() {
        fn early() -> u64 {
            1_000
        }
        fn late() -> u64 {
            9_000
        }
        let mut k = Keeper::with_clock(Fake::new(), early);
        k.made("/claude_code.1.1", 0x51, None).unwrap();
        k.settle(0, &mut |_, _| Some(Some(Settled { start_ns: 5, every: true, project: None })));
        let made = |k: &Keeper<Fake>| u64::from_le_bytes(k.maps.sessions[&0x51][ENTRY_MADE..ENTRY_MADE + 8].try_into().unwrap());
        assert_eq!((made(&k), k.made_at(0x51)), (1_000, Some(1_000)));
        let mut again = Keeper::with_clock(k.maps, late);
        assert!(again.fill(&[("/claude_code.1.1".into(), 0x51, None)]).is_empty());
        assert_eq!(made(&again), 1_000, "kept from the run before");
    }
}
