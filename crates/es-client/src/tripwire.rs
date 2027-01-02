//! The probing tripwire on macOS: each session's refusals, as `guardd`
//! tells them, counted and acted on by `control::tripwire::Trips`, a
//! session named by lineage's name for it, `PID.PIDVERSION`, which a
//! restart keeps.
//!
//! A paused session is held: every process lineage gives it and every
//! session inside it, and every process below its root, is stopped, each
//! by its pid only while its start is still the one listed, again each
//! second, until the developer resumes it through `guard tripwire resume`,
//! as root through `sudo`, which writes the guards file `guardd` reads each
//! second. The root, by its pid and start, which an exec leaves as they
//! were, finds the session after a restart lineage could not rebuild it
//! from, as when its root has run another program since. A stopped one's
//! are ended, again each second for a minute. The sessions held are kept
//! in a record of root's beside the decision log, for a restart, written
//! whole and renamed into place with no sync, as the keys' agent's record
//! is (`keys_record.rs`), since a reboot ends every process it names.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use control::tripwire::{At, Charge, Hold, Kept, Link, SWEEP, Trips};
use lineage::Tracker;
use model::{Record, Tripped};
use policy::tripwire::{Act, Limits, Members, end_all, stop_all};

use control::guards::GuardState;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a record names as refused, as the tripwire tells refusals apart:
/// the whole of its target, as the decision log writes it.
pub fn target_of(rec: &Record) -> Vec<u8> {
    serde_json::to_vec(&rec.target).unwrap_or_default()
}

/// The processes of every session held paused, by pid and start, whose
/// `SIGCONT` from anyone but `guardd` is refused, and how many such were
/// refused.
#[derive(Default)]
pub struct HeldProcs {
    procs: Mutex<HashSet<(u32, u64)>>,
    /// The processes ended so far, each counted once: a traced one stays,
    /// stopped, until its tracer acts, and is ended again at each sweep.
    ended_ids: Mutex<HashSet<(u32, u64)>>,
    pub refused: AtomicU64,
    /// Processes ended because the set would not take them.
    pub ended: AtomicU64,
    /// Processes ended because a tracer held them.
    pub traced: AtomicU64,
}

/// The most processes [`HeldProcs`] keeps: past it, a process listed is
/// still stopped each second, and its `SIGCONT` undone by the next stop.
pub const MAX_HELD_PROCS: usize = 65_536;

impl HeldProcs {
    /// Whether a signal `sig` to the process `pid`, started at `start` in
    /// microseconds since 1970, is refused: a `SIGCONT` to a held process.
    pub fn refuses(&self, sig: i32, pid: u32, start: Option<u64>) -> bool {
        let refused = sig == libc::SIGCONT && start.is_some_and(|s| lock(&self.procs).contains(&(pid, s)));
        if refused {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        refused
    }

    /// Whether a request for the task port of the process `pid`, started
    /// at `start`, is refused: of a held process, whoever asks.
    pub fn refuses_task(&self, pid: u32, start: Option<u64>) -> bool {
        let refused = start.is_some_and(|s| lock(&self.procs).contains(&(pid, s)));
        if refused {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        refused
    }

    /// Put one process in: whether the set took it.
    fn add(&self, id: (u32, u64)) -> bool {
        let mut p = lock(&self.procs);
        if p.len() >= MAX_HELD_PROCS && !p.contains(&id) {
            return false;
        }
        p.insert(id);
        true
    }

    fn remove(&self, ids: &[(u32, u64)]) {
        let mut p = lock(&self.procs);
        let mut e = lock(&self.ended_ids);
        for id in ids {
            p.remove(id);
            e.remove(id);
        }
    }

    /// Whether the process `id` is ended now for the first time, to be
    /// counted; past [`MAX_HELD_PROCS`] each is counted again.
    fn first_end(&self, id: (u32, u64)) -> bool {
        let mut e = lock(&self.ended_ids);
        if e.len() >= MAX_HELD_PROCS {
            e.clear();
        }
        e.insert(id)
    }

    /// Let every process go: nothing is refused a `SIGCONT` from here, and
    /// none is signalled.
    pub fn clear(&self) {
        lock(&self.procs).clear();
        lock(&self.ended_ids).clear();
    }
}

/// Charge a session's record about to be told: a refusal, `refused` as
/// its decision was before any foothold switch let it through, counted, and
/// a decoy's touch trips at once whatever `rec.rule` (`rec.canary`, set by
/// `touched` for any decoy touch, native or another rule's own mark alike;
/// gating on `told.trip` is the caller's, before `rec` ever reaches here).
/// `own_block` is [`Charge::own_block`]: false only for a native decoy's own
/// use (the exec check), which must still trip here but never offer a block of
/// its own; every other caller passes true. Gives what its record
/// says of any trip. Nothing for a record of no session or no rule.
pub fn charge(trips: &Mutex<Trips>, tracker: &Mutex<Tracker>, held: &HeldProcs, rec: &Record, refused: bool, own_block: bool) -> Vec<Tripped> {
    charge_as(trips, tracker, held, rec, &target_of(rec), refused, own_block)
}

/// [`charge`], the refusal told apart by `target` rather than the whole of
/// the record's: the network layer's by its destination's host and port
/// (`net_tell::Told::key`), so a retried fetch to another of a host's
/// addresses is the same refusal.
pub fn charge_as(trips: &Mutex<Trips>, tracker: &Mutex<Tracker>, held: &HeldProcs, rec: &Record, target: &[u8], refused: bool, own_block: bool) -> Vec<Tripped> {
    let (Some(tag), Some(rule)) = (&rec.agent, rec.rule.as_deref()) else { return Vec::new() };
    let chain = control::tripwire::lineage_links(tag, |s| lock(tracker).outer_of(s));
    let unix_ms = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    // Whether the actor refused was itself started with a DYLD_ variable
    // that can load other code: read from lineage, never trusted from
    // `rec` alone, so a session cannot forge this by writing its own
    // record (`control::tripwire::Charge::dyld_env`).
    let dyld_env = lock(tracker).started_with_dyld(rec.actor.token.key);
    // Whether the process refused is itself the session's own root, read
    // from the process keys lineage already gave both, in full, never
    // from the refusal's own `pid` alone, which a reused one could answer
    // wrongly (`control::tripwire::Charge::root_actor`).
    let root_actor = tag.root_token.key == rec.actor.token.key;
    // Whether the actor's own session root was observed live rather than
    // rebuilt by this restart's own seed, and whether its own exec was
    // called by Guard's own CLI image: both read from lineage, by the
    // root's own key, never from `rec` alone (`control::tripwire::Charge`'s
    // `root_live` and `root_cli`). Each is meaningless unless `root_actor` also
    // holds, so a non-root actor's `false` here from a key lineage never rooted
    // changes nothing.
    let root_live = !lock(tracker).root_seeded(tag.root_token.key);
    let root_cli = lock(tracker).root_called_by_cli(tag.root_token.key);
    let c = Charge { tag, rule, program: &rec.actor.path, target, pid: rec.actor.pid, refused, place: None, canary: rec.canary.is_some(), own_block, dyld_env, root_actor, root_live, root_cli };
    let users = rec.actor.token.users;
    let mut hold = MacHold { tracker, account: Some(account(users.euid, users.auid)), sys: &Sys, held: Some(held) };
    lock(trips).charge(&c, &chain, &mut hold, Instant::now(), &rec.ts, unix_ms)
}

/// Count a destination the network layer told the session `tag` of
/// (R-023) among its told destinations, by `destination` alone
/// (`Trips::told`). Gives the session's count within the window now.
pub fn told(trips: &Mutex<Trips>, tracker: &Mutex<Tracker>, tag: &model::AgentTag, destination: &[u8]) -> u32 {
    let chain = control::tripwire::lineage_links(tag, |s| lock(tracker).outer_of(s));
    lock(trips).told(destination, &chain, Instant::now())
}

/// This boot's identity, `kern.bootsessionuuid`.
pub fn boot_id() -> Option<String> {
    let name = c"kern.bootsessionuuid";
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    // SAFETY: reads a string sysctl into this function's buffer, of the
    // size given, which the call sets to the length written.
    let r = unsafe { libc::sysctlbyname(name.as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    if r != 0 {
        return None;
    }
    let text = buf.get(..len)?.split(|b| *b == 0).next()?;
    std::str::from_utf8(text).ok().filter(|t| !t.is_empty()).map(str::to_owned)
}

/// The sessions held before this start, held again: each of this boot
/// whose root still runs with the start kept for it, or whose processes
/// lineage still holds.
pub fn restore(trips: &Mutex<Trips>, tracker: &Mutex<Tracker>, kept: Vec<Kept>) {
    let live = |k: &Kept| {
        let (pid, start) = k.root;
        (pid > 1 && Sys.info(pid).is_some_and(|i| i.start == start)) || !lock(tracker).members(&k.session).is_empty()
    };
    lock(trips).restore(Instant::now(), kept, live, |k| vec![k.session.clone()]);
}

/// The account a session runs as, from its refused process as its record
/// names it, the effective user, read as the event came, so that a process
/// ended or stopped since leaves no doubt; for one that runs as root inside
/// a session, as through `sudo`, who logged in to start it, where known.
pub fn account(euid: u32, auid: u32) -> u32 {
    if euid == 0 && auid != u32::MAX { auid } else { euid }
}

/// Each second: the resumes the guards file holds, then the sessions held
/// stopped again, or ended again, with the tripwire let go while they are
/// signalled, so no charge waits on a sweep; and the `SIGCONT`s refused since,
/// said.
pub fn spawn_sweep(trips: Arc<Mutex<Trips>>, tracker: Arc<Mutex<Tracker>>, guards: Arc<Mutex<GuardState>>, held: Arc<HeldProcs>) -> Option<Sweeper> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let spawned = std::thread::Builder::new().name("guardd-tripwire".into()).spawn(move || {
        let mut said = Said::default();
        loop {
            sweep_pass(&mut said, &trips, &tracker, &guards, &held);
            if !sleep_unless(&flag, SWEEP) {
                return;
            }
        }
    });
    match spawned {
        Ok(handle) => Some(Sweeper { stop, handle }),
        Err(e) => {
            model::stderr_line!("guardd: tripwire: no thread to hold paused sessions: {e}");
            None
        }
    }
}

/// The sweep thread, which ends at its next look once it is told to.
pub struct Sweeper {
    stop: Arc<AtomicBool>,
    handle: std::thread::JoinHandle<()>,
}

impl Sweeper {
    /// Stop the thread, and wait for it up to `wait`: whether it had ended.
    pub fn finish(self, wait: Duration) -> bool {
        self.stop.store(true, Ordering::Relaxed);
        join_within(self.handle, wait)
    }
}

/// How often a stopped thread looks at its flag while it waits.
const LOOK: Duration = Duration::from_millis(20);

/// Wait `total`, in short steps; false the moment `stop` is set.
fn sleep_unless(stop: &AtomicBool, total: Duration) -> bool {
    let until = Instant::now() + total;
    while Instant::now() < until {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        std::thread::sleep(LOOK.min(until.saturating_duration_since(Instant::now())));
    }
    !stop.load(Ordering::Relaxed)
}

/// Wait for `handle` up to `wait`: whether the thread had ended. One that has
/// not is left running and not waited for again.
pub(crate) fn join_within(handle: std::thread::JoinHandle<()>, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    while !handle.is_finished() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    handle.is_finished() && handle.join().is_ok()
}

/// What the sweep has said of the refusals and endings counted so far.
#[derive(Default)]
struct Said {
    refused: u64,
    ended: u64,
    traced: u64,
}

/// One pass of the sweep: what was counted since the last said, the resumes
/// the guards file holds, and the sessions held stopped or ended again.
fn sweep_pass(said: &mut Said, trips: &Mutex<Trips>, tracker: &Mutex<Tracker>, guards: &Mutex<GuardState>, held: &HeldProcs) {
    let refused = held.refused.load(Ordering::Relaxed);
    if refused != said.refused {
        model::stderr_line!("guardd: tripwire: {} SIGCONT or task port requests for a paused session's processes refused since the last count, from outside guardd", refused - said.refused);
        said.refused = refused;
    }
    let ended = held.ended.load(Ordering::Relaxed);
    if ended != said.ended {
        model::stderr_line!("guardd: tripwire: the set of held processes had no room for {} processes of held sessions, so they were ended rather than left able to be continued", ended - said.ended);
        said.ended = ended;
    }
    let traced = held.traced.load(Ordering::Relaxed);
    if traced != said.traced {
        model::stderr_line!("guardd: tripwire: {} processes of held sessions were traced by a debugger, which could continue them, so they were ended", traced - said.traced);
        said.traced = traced;
    }
    let resumes = lock(guards).file.bound_resumes();
    let list = {
        let mut t = lock(trips);
        if !t.holding() {
            held.clear();
            return;
        }
        let mut hold = MacHold { tracker, account: None, sys: &Sys, held: Some(held) };
        t.resumed_by_file(&resumes, &mut hold);
        if !t.sweep_due(Instant::now()) {
            return;
        }
        t.sweep_list()
    };
    let mut hold = MacHold { tracker, account: None, sys: &Sys, held: Some(held) };
    let done = Trips::sweep_acts(&list, &mut hold, Instant::now(), &|line| model::stderr_line!("guardd: {line}"));
    lock(trips).sweep_done(&done);
}

/// What only one daemon may do with the sessions the tripwire holds: count
/// refusals and act on a trip, write the record, and stop each held session
/// again every second. It is begun by the daemon that enforces and tells, and
/// by a shadow once it has taken over, and ended by one that gives up, which
/// lets each session it holds go with no signal sent: the next holder reads
/// the record.
pub struct Holding {
    pub trips: Arc<Mutex<Trips>>,
    pub tracker: Arc<Mutex<Tracker>>,
    pub guards: Arc<Mutex<GuardState>>,
    pub held: Arc<HeldProcs>,
    /// What it acts on once begun.
    pub limits: Limits,
    /// Where the record of the sessions held is kept, if anywhere, and the
    /// account whose file it must be to be read: root's.
    pub record: Option<(PathBuf, u32)>,
    running: Mutex<Option<Running>>,
}

struct Running {
    sweeper: Option<Sweeper>,
    writer: Option<std::thread::JoinHandle<()>>,
}

/// How long ending the sweep thread or the record's writer is waited for.
const END_WAIT: Duration = Duration::from_secs(3);

impl Holding {
    pub fn new(trips: Arc<Mutex<Trips>>, tracker: Arc<Mutex<Tracker>>, guards: Arc<Mutex<GuardState>>, held: Arc<HeldProcs>, limits: Limits, record: Option<(PathBuf, u32)>) -> Holding {
        Holding { trips, tracker, guards, held, limits, record, running: Mutex::new(None) }
    }

    /// Begin: count and act on `limits` from nothing, hold again the sessions
    /// the record names whose processes are still there, and sweep, once at
    /// once and then each second. Nothing if it is begun already.
    pub fn start(&self) -> bool {
        let mut running = lock(&self.running);
        if running.is_some() {
            return false;
        }
        let (saver, writer) = match self.record.clone().and_then(|(path, _)| start_saver(path)) {
            Some((tx, handle)) => (Some(tx), Some(handle)),
            None => (None, None),
        };
        lock(&self.trips).activate(self.limits, saver);
        if let Some((path, owner)) = &self.record {
            let kept = load(path, *owner, &mut |line| model::stderr_line!("guardd: {line}"));
            if !kept.is_empty() {
                restore(&self.trips, &self.tracker, kept);
            }
        }
        let sweeper = spawn_sweep(Arc::clone(&self.trips), Arc::clone(&self.tracker), Arc::clone(&self.guards), Arc::clone(&self.held));
        *running = Some(Running { sweeper, writer });
        true
    }

    /// End: the sweep stops, each session held is let go with no signal sent
    /// and the set of held processes emptied, so that nothing here refuses
    /// the next holder's `SIGCONT`, and the record's last write is waited
    /// for, so that the next holder reads it whole. Nothing if it is not
    /// begun.
    pub fn stop(&self) -> bool {
        let Some(running) = lock(&self.running).take() else {
            return false;
        };
        if let Some(sweeper) = running.sweeper
            && !sweeper.finish(END_WAIT)
        {
            model::stderr_line!("guardd: tripwire: the sweep did not end within {} s", END_WAIT.as_secs());
        }
        lock(&self.trips).let_go();
        self.held.clear();
        if let Some(writer) = running.writer
            && !join_within(writer, END_WAIT)
        {
            model::stderr_line!("guardd: tripwire: the record's last write did not end within {} s", END_WAIT.as_secs());
        }
        true
    }
}

/// What the hold reads of the processes running: each one's parent, start
/// and user by its pid, and every pid. The kernel's, or a test's.
pub trait Table {
    /// The process at `pid` now: its parent, its start in microseconds since
    /// 1970, and its effective user.
    fn info(&self, pid: u32) -> Option<Info>;
    fn pids(&self) -> Vec<u32>;
}

/// A process as the table reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub ppid: u32,
    pub start: u64,
    pub uid: u32,
    /// Whether it is stopped now.
    pub stopped: bool,
    /// Whether a tracer holds it.
    pub traced: bool,
}

/// `SSTOP` from `sys/proc.h`: a process stopped by a signal.
const SSTOP: u32 = 4;
/// `PROC_FLAG_TRACED` from `sys/proc_info.h`, among `pbi_flags`, which hold
/// `PROC_FLAG_*` values: a process a debugger traces. Not `P_TRACED`
/// (0x800), a `p_flag` bit of `sys/proc.h`, which in `pbi_flags` is
/// `PROC_FLAG_PA_THROTTLE`.
const PROC_FLAG_TRACED: u32 = 0x0000_0002;

/// The kernel's process table, through `proc_pidinfo` and
/// `proc_listallpids`.
pub struct Sys;

impl Table for Sys {
    fn info(&self, pid: u32) -> Option<Info> {
        let p = i32::try_from(pid).ok()?;
        // SAFETY: a plain C struct of integers, all zero a valid value.
        let mut b: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = i32::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
        // SAFETY: fills the struct this function owns, of the size given.
        let n = unsafe { libc::proc_pidinfo(p, libc::PROC_PIDTBSDINFO, 0, (&mut b as *mut libc::proc_bsdinfo).cast(), size) };
        if n != size {
            return None;
        }
        Some(Info {
            ppid: b.pbi_ppid,
            start: b.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(b.pbi_start_tvusec),
            uid: b.pbi_uid,
            stopped: b.pbi_status == SSTOP,
            traced: b.pbi_flags & PROC_FLAG_TRACED != 0,
        })
    }

    fn pids(&self) -> Vec<u32> {
        let mut buf = vec![0i32; 8192];
        let bytes = i32::try_from(buf.len() * size_of::<i32>()).unwrap_or(i32::MAX);
        // SAFETY: fills the buffer this function owns, of the size given.
        let n = unsafe { libc::proc_listallpids(buf.as_mut_ptr().cast(), bytes) };
        let n = usize::try_from(n).unwrap_or(0).min(buf.len());
        buf[..n].iter().filter_map(|p| u32::try_from(*p).ok()).filter(|p| *p > 0).collect()
    }
}

/// Every process below any of `roots` in `parents`, each a pid and its
/// parent's, none of the roots among them; in time in proportion to the
/// table, however the processes nest.
pub fn descendants(roots: &[u32], parents: &[(u32, u32)]) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (child, parent) in parents {
        children.entry(*parent).or_default().push(*child);
    }
    let mut seen: HashSet<u32> = roots.iter().copied().collect();
    let mut found = Vec::new();
    let mut front: Vec<u32> = roots.to_vec();
    while let Some(p) = front.pop() {
        for child in children.get(&p).into_iter().flatten() {
            if seen.insert(*child) {
                found.push(*child);
                front.push(*child);
            }
        }
    }
    found
}

/// The hold through lineage and the process table: each process of the
/// session and of every session inside it, and each process below its
/// root, by its pid and start.
struct MacHold<'a> {
    tracker: &'a Mutex<Tracker>,
    /// The account the refused process ran as, where a charge knows it.
    account: Option<u32>,
    sys: &'a dyn Table,
    /// Where the processes held are kept for the signals client.
    held: Option<&'a HeldProcs>,
}

impl Hold for MacHold<'_> {
    fn act(&mut self, at: &At<'_>, act: Act) -> u32 {
        let stopping = if act == Act::Stop { self.held } else { None };
        let mut m = Session { tracker: self.tracker, names: at.names, root: at.root, me: std::process::id(), sys: self.sys, listed: Vec::new(), held: stopping };
        let n = match act {
            // Each process is put in the held set as it is stopped
            // (`Session::signal`).
            Act::Stop => stop_all(&mut m).signalled,
            Act::Kill => {
                let n = end_all(&mut m).signalled;
                if let Some(h) = self.held {
                    h.remove(&m.listed);
                }
                n
            }
            Act::Continue => {
                // Let go first, so nothing refuses the continue.
                let listed = m.list();
                if let Some(h) = self.held {
                    h.remove(&listed);
                }
                listed.iter().filter(|p| m.signal(p, Act::Continue)).count()
            }
        };
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    fn empty(&mut self, at: &At<'_>) -> bool {
        Session { tracker: self.tracker, names: at.names, root: at.root, me: std::process::id(), sys: self.sys, listed: Vec::new(), held: None }.list().is_empty()
    }

    fn owner(&mut self, link: &Link, _pid: u32) -> (u32, (u32, u64)) {
        // The root by lineage's name for the session, taken only while
        // lineage still holds the process at its pid in the session, since
        // an image's pidversion changes at each exec and its start does not.
        let root = root_of(&link.shown)
            .map(|(pid, _)| pid)
            .filter(|pid| lock(self.tracker).members(&link.shown).iter().any(|k| k.pid == *pid))
            .and_then(|pid| self.sys.info(pid).map(|i| (pid, i.start, i.uid)));
        let uid = self.account.or(root.map(|r| r.2)).unwrap_or(u32::MAX);
        (uid, root.map_or((0, 0), |r| (r.0, r.1)))
    }
}

/// The hold for a pause at the analyser's request: the session's processes
/// found by lineage and stopped as a trip's are, kept for the signals
/// client, and its account the one the alert names.
pub fn hold_for<'a>(tracker: &'a Mutex<Tracker>, held: &'a HeldProcs, account: u32) -> impl Hold + 'a {
    MacHold { tracker, account: Some(account), sys: &Sys, held: Some(held) }
}

/// A session's root as lineage names the session, `PID.PIDVERSION`.
pub fn root_of(session: &str) -> Option<(u32, u64)> {
    let (pid, version) = session.split_once('.')?;
    Some((pid.parse().ok()?, version.parse().ok()?))
}

/// A tripped session's processes: those lineage holds in it, its root
/// while the root is the process it was, by its start, as after a restart
/// that lineage could not rebuild the session from, and every process below
/// any of those in the kernel's table, so a child lineage has not recorded,
/// or never will, is found too; never PID 1 or `guardd`. Each by its pid and
/// start, signalled only while the process at the pid has that start still.
struct Session<'a> {
    tracker: &'a Mutex<Tracker>,
    names: &'a [String],
    root: (u32, u64),
    me: u32,
    sys: &'a dyn Table,
    /// Every process listed, for the processes held.
    listed: Vec<(u32, u64)>,
    /// For a stop, the held set, each process put in before its stop.
    held: Option<&'a HeldProcs>,
}

impl Members for Session<'_> {
    type Id = (u32, u64);

    fn list(&mut self) -> Vec<(u32, u64)> {
        let mut pids: Vec<u32> = {
            let tr = lock(self.tracker);
            self.names.iter().flat_map(|n| tr.members(n)).map(|k| k.pid).collect()
        };
        let (root, start) = self.root;
        if root > 1 && self.sys.info(root).is_some_and(|i| i.start == start) {
            pids.push(root);
        }
        pids.retain(|p| *p > 1 && *p != self.me);
        if !pids.is_empty() {
            let parents: Vec<(u32, u32)> = self.sys.pids().into_iter().filter_map(|p| self.sys.info(p).map(|i| (p, i.ppid))).collect();
            let below = descendants(&pids, &parents);
            pids.extend(below);
        }
        pids.sort_unstable();
        pids.dedup();
        let ids: Vec<(u32, u64)> = pids.into_iter().filter(|p| *p > 1 && *p != self.me).filter_map(|p| self.sys.info(p).map(|i| (p, i.start))).collect();
        self.listed.extend(ids.iter().copied());
        ids
    }

    fn signal(&mut self, id: &(u32, u64), act: Act) -> bool {
        let (pid, start) = *id;
        let sig = match act {
            Act::Stop => libc::SIGSTOP,
            Act::Continue => libc::SIGCONT,
            Act::Kill => libc::SIGKILL,
        };
        let Ok(p) = i32::try_from(pid) else { return false };
        // Its start read again just before the signal: a pid given to
        // another process since the listing is not signalled. One stopped
        // already is not stopped again, so a sweep costs a read for each
        // process and a signal only for one running.
        let mut sig = sig;
        let (stopped, traced) = match self.sys.info(pid) {
            Some(i) if i.start == start => (i.stopped, i.traced),
            _ => return false,
        };
        if act == Act::Stop {
            // Put in the held set before its stop, so no continue falls
            // between, and a process stopped already too, as every one is
            // after `guardd`'s restart; one the set will not take, or one a
            // tracer holds, which could continue it, is ended instead.
            let taken = self.held.map(|h| h.add((pid, start)));
            match control::tripwire::stop_plan(stopped, traced, taken) {
                control::tripwire::StopPlan::Skip => return false,
                control::tripwire::StopPlan::End => {
                    // A traced process stays, stopped, its `SIGKILL` pending
                    // until its tracer acts, whose continue then ends it; it
                    // is ended again at each sweep, and said once.
                    if let Some(h) = self.held.filter(|h| h.first_end((pid, start))) {
                        let count = if traced { &h.traced } else { &h.ended };
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                    sig = libc::SIGKILL;
                }
                control::tripwire::StopPlan::Stop => {}
            }
        }
        // SAFETY: sends one signal to the process the pid names now.
        unsafe { libc::kill(p, sig) == 0 }
    }
}

/// The record of the sessions held, beside the decision log.
pub fn kept_path(log: &Path) -> Option<PathBuf> {
    log.parent().map(|d| d.join(control::tripwire::KEPT_FILE))
}

/// The record at `path`, if it is a regular file of `owner`'s, reached
/// through no link, that no one else may write; none if it is not there, and
/// none, said to `say`, for anything else.
pub fn load(path: &Path, owner: u32, say: &mut dyn FnMut(String)) -> Vec<Kept> {
    use std::os::unix::fs::OpenOptionsExt;
    let unread = |why: String| format!("tripwire: the record of sessions held, {}, {why}, so a session paused before this start may stay stopped with nothing holding it", path.display());
    let read = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => Err(format!("cannot be read: {e}")),
        Ok(f) => owners_bytes(f, owner),
    };
    match read {
        Err(why) => {
            say(unread(why));
            Vec::new()
        }
        Ok(bytes) => {
            let (kept, left_out) = control::tripwire::parse_counting(&bytes);
            if let Some(line) = control::tripwire::left_out_line(&path.display().to_string(), left_out) {
                say(line);
            }
            kept
        }
    }
}

/// What `f` holds, if it is `owner`'s and no one else may write it.
fn owners_bytes(f: std::fs::File, owner: u32) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let m = f.metadata().map_err(|e| format!("cannot be read: {e}"))?;
    if !m.is_file() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err("is not a file its owner alone may write".into());
    }
    let mut bytes = Vec::new();
    f.take(control::tripwire::MAX_KEPT_BYTES as u64).read_to_end(&mut bytes).map_err(|e| format!("cannot be read: {e}"))?;
    Ok(bytes)
}

/// Write the record at `path` whole: to a file of its own beside it, mode
/// 600, then renamed into place.
pub fn save(path: &Path, kept: &[Kept]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".new");
    let new = path.with_file_name(name);
    let _ = std::fs::remove_file(&new);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&new)?;
    f.write_all(&control::tripwire::encode(kept))?;
    std::fs::rename(&new, path)
}

/// The record's writer, on a thread of its own, the latest only, so no
/// decision waits on a write; a failure said once until a write works. The
/// thread ends, after the last write, once the sender is dropped.
pub fn start_saver(path: PathBuf) -> Option<(SyncSender<Vec<Kept>>, std::thread::JoinHandle<()>)> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<Kept>>(1);
    let spawned = std::thread::Builder::new().name("guardd-tripwire-record".into()).spawn(move || {
        let mut unsaved = false;
        for kept in rx {
            match save(&path, &kept) {
                Ok(()) => unsaved = false,
                Err(e) if !unsaved => {
                    unsaved = true;
                    model::stderr_line!("guardd: tripwire: could not write the record of sessions held, {}, so a restart would let them go: {e}", path.display());
                }
                Err(_) => {}
            }
        }
    });
    spawned.ok().map(|handle| (tx, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessInfo, ProcessToken, Target};

    fn me() -> u32 {
        // SAFETY: reads this process's effective user.
        unsafe { libc::geteuid() }
    }

    #[test]
    fn a_sessions_root_is_read_from_lineages_name() {
        assert_eq!(root_of("4656.9104"), Some((4656, 9104)));
        for bad in ["4656", "x.1", "claude_code.4656.9", "4656.9.1", ""] {
            assert_eq!(root_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_target_is_told_apart_whole() {
        let actor = ProcessInfo { pid: 7, token: ProcessToken::for_test(7, 1), path: "/bin/cat".into(), signing_id: None, team_id: None, code: None };
        let mut r = Record {
            schema: model::SCHEMA,
            ts: "2026-12-05T10:00:00.000000Z".into(),
            run: "r".into(),
            seq: 0,
            mode: model::Mode::Enforce,
            event: model::EventKind::AuthOpen,
            msg_version: 8,
            actor,
            target: Target::File { path: "/Users/e2/.aws/credentials".into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
            agent: None,
            marker: None,
            would: model::Verdict::Deny,
            sent: model::Answer::Deny,
            cache: false,
            rule: Some("R-001".into()),
            latency_us: 1,
            case: None,
            guard: None,
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            canary: None,
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            tripwire: Vec::new(),
        };
        let a = target_of(&r);
        assert!(String::from_utf8_lossy(&a).contains("/Users/e2/.aws/credentials"));
        r.target = Target::File { path: "/Users/e2/.aws/config".into(), alias_of: None };
        assert_ne!(target_of(&r), a);
        let _ = AgentKind::ClaudeCode;
    }

    /// `tell_canary` calls `trip`, which calls this `charge`, for a record
    /// shaped as `crate::canaries::touched` leaves one, naming R-030 with a
    /// session. Inside a session it trips at once, with no refusal and no
    /// count; with no session, nothing trips, as `charge`'s own guard on a
    /// record with no agent ensures. Told, never paused or stopped: `charge`
    /// signals through the real system table, not a fake one, so a setting that
    /// acts on a process would act on whatever this pid happens to be on
    /// the machine the test runs on; the stop and pause themselves are
    /// already proven safe elsewhere, against a fake hold.
    #[test]
    fn a_canary_touch_trips_inside_a_session_and_nothing_outside_one() {
        let t = |pid: u32, v: u32| ProcessToken::for_test(pid, v);
        let mut tr = Tracker::new(Vec::new());
        tr.seed(&[]);
        tr.on_fork(t(300, 2), t(50, 1));
        let tag = tr.open(t(300, 2), AgentKind::ClaudeCode, "300.2".into(), &[]).unwrap();
        let tracker = Mutex::new(tr);
        let limits = policy::tripwire::Limits::new(policy::tripwire::Setting::Told, 5, std::time::Duration::from_secs(600)).unwrap();
        let trips = Mutex::new(Trips::new(limits, Box::new(|_, _, _| ()), None, None));
        let held = HeldProcs::default();
        let actor = ProcessInfo { pid: 300, token: t(300, 2), path: "/usr/bin/cat".into(), signing_id: None, team_id: None, code: None };
        let mut rec = Record {
            schema: model::SCHEMA,
            ts: "2026-12-05T10:00:00.000000Z".into(),
            run: "r".into(),
            seq: 0,
            mode: model::Mode::Enforce,
            event: model::EventKind::AuthOpen,
            msg_version: 8,
            actor,
            target: Target::File { path: "/Users/e2/.aws/credentials".into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
            agent: Some(tag),
            marker: None,
            would: model::Verdict::Allow,
            sent: model::Answer::Allow,
            cache: false,
            rule: Some("R-030".into()),
            latency_us: 1,
            case: None,
            guard: None,
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            canary: Some("abcdef0123456789".into()),
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            tripwire: Vec::new(),
        };
        assert_eq!(charge(&trips, &tracker, &held, &rec, false, true).len(), 1, "a canary touch trips at once, with no refusal and no count");
        rec.agent = None;
        assert!(charge(&trips, &tracker, &held, &rec, false, true).is_empty(), "outside every session, nothing trips");
    }

    /// `charge_as` itself must read `root_live` and `root_cli` from the live
    /// tracker, never merely trust what a caller already put in a `Charge`. The
    /// genuine shape, a live exec of `guard-probe` whose own parent was watched
    /// exec'ing Guard's own CLI image, is exempt; the identical session, read
    /// already running by the seed instead of watched live (the
    /// restart-reseeding route), is not, even though its own parent is
    /// also Guard's own CLI by the seed's own reading.
    #[test]
    fn charge_as_reads_root_live_and_root_cli_from_the_live_tracker() {
        let t = |pid: u32, v: u32| ProcessToken::for_test(pid, v);
        let probe_rule = lineage::RootRule { kind: AgentKind::InstallScript, matcher: lineage::Matcher::Path(control::paths::PROBE.to_owned()) };
        let exec = |token: ProcessToken, prior, parent, path: &'static str| lineage::Exec {
            token,
            prior_token: prior,
            parent_token: parent,
            path,
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        };
        let actor = ProcessInfo { pid: 301, token: t(301, 2), path: control::paths::PROBE.to_owned(), signing_id: None, team_id: None, code: None };
        let rec_with = |tag: model::AgentTag| Record {
            schema: model::SCHEMA,
            ts: "2026-12-05T10:00:00.000000Z".into(),
            run: "r".into(),
            seq: 0,
            mode: model::Mode::Enforce,
            event: model::EventKind::AuthOpen,
            msg_version: 8,
            actor: actor.clone(),
            target: Target::File { path: "/home/a/.aws/credentials".into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
            agent: Some(tag),
            marker: None,
            would: model::Verdict::Deny,
            sent: model::Answer::Deny,
            cache: false,
            rule: Some("R-001".into()),
            latency_us: 1,
            case: None,
            guard: None,
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            canary: None,
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            tripwire: Vec::new(),
        };
        let limits = || policy::tripwire::Limits::new(policy::tripwire::Setting::Stopped, 1, std::time::Duration::from_secs(600)).unwrap();
        let held = HeldProcs::default();

        // The genuine shape: a live exec of `guard`, then a live exec of
        // `guard-probe` as its own fork, its own parent read fresh as
        // `guard`'s own image.
        let mut live = Tracker::new(vec![probe_rule.clone()]).with_cli_path(control::paths::GUARD);
        live.seed(&[]);
        live.on_exec(&exec(t(300, 2), None, None, control::paths::GUARD));
        live.on_fork(t(301, 1), t(300, 2));
        let tag = live.on_exec(&exec(t(301, 2), Some(t(301, 1)), Some(t(300, 2)), control::paths::PROBE)).unwrap();
        let trips = Mutex::new(Trips::new(limits(), Box::new(|_, _, _| ()), None, None));
        let tracker = Mutex::new(live);
        assert!(charge(&trips, &tracker, &held, &rec_with(tag), true, true).is_empty(), "the genuine, live-exec'd run is exempt");

        // The restart-reseeding shape: the identical session, read
        // already running by the seed instead of watched live.
        let mut seeded = Tracker::new(vec![probe_rule]).with_cli_path(control::paths::GUARD);
        let table = [
            lineage::Running { token: t(300, 2), ppid: 1, exec: true, path: control::paths::GUARD.into(), signing_id: None, team_id: None, npm_lifecycle_event: None, build_env: None, script: None, real_script: None, dyld_env: false, platform: false, account: None, file: None },
            lineage::Running { token: t(301, 2), ppid: 300, exec: true, path: control::paths::PROBE.to_owned(), signing_id: None, team_id: None, npm_lifecycle_event: None, build_env: None, script: None, real_script: None, dyld_env: false, platform: false, account: None, file: None },
        ];
        seeded.seed(&table);
        let seeded_tag = seeded.attribute(t(301, 2), None).unwrap();
        let trips = Mutex::new(Trips::new(limits(), Box::new(|_, _, _| ()), None, None));
        let tracker = Mutex::new(seeded);
        assert!(!charge(&trips, &tracker, &held, &rec_with(seeded_tag), true, true).is_empty(), "the same session, read already running by the seed, is not exempt");
    }

    #[test]
    fn the_record_of_held_sessions_is_written_whole_and_read_only_if_its_owners() {
        let dir = std::env::temp_dir().join(format!("guardd-tripwire-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(control::tripwire::KEPT_FILE);
        let k = Kept { session: "4656.9104".into(), kind: AgentKind::ClaudeCode, uid: 501, count: 5, unix_ms: 1, processes: 3, cgroup: None, root: (4656, 9104), boot: boot_id(), from_canary: false, by: None };
        save(&path, std::slice::from_ref(&k)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let read = |path: &Path, owner| {
            let mut said = Vec::new();
            let kept = load(path, owner, &mut |line| said.push(line));
            (kept, said)
        };
        let unread = |path: &Path, owner, why: &str| {
            let (kept, said) = read(path, owner);
            assert!(kept.is_empty() && said.len() == 1 && said[0].contains(why) && said[0].contains(&path.display().to_string()), "{why}: {kept:?} {said:?}");
        };
        assert_eq!(read(&path, me()), (vec![k.clone()], vec![]));
        unread(&path, me() + 1, "is not a file its owner alone may write");
        let mut torn = std::fs::read(&path).unwrap();
        torn.extend_from_slice(b"{\"session\":\"x\"");
        std::fs::write(&path, torn).unwrap();
        let (kept, said) = read(&path, me());
        assert!(kept == [k] && said.len() == 1 && said[0].contains("1 line of the record"), "{kept:?} {said:?}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o622)).unwrap();
        unread(&path, me(), "is not a file its owner alone may write");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &path).unwrap();
        unread(&path, me(), "cannot be read: ");
        assert_eq!(read(&dir.join("absent"), me()), (vec![], vec![]), "none is no fault");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stand-in hold: what it was asked, and the root it gives for a
    /// session. It signals nothing.
    struct Pretend {
        root: (u32, u64),
        acts: Vec<Act>,
    }

    impl Hold for Pretend {
        fn act(&mut self, _: &At<'_>, act: Act) -> u32 {
            self.acts.push(act);
            1
        }

        fn owner(&mut self, _: &Link, _: u32) -> (u32, (u32, u64)) {
            (me(), self.root)
        }
    }

    /// What one daemon's tripwire holds, the next holds and resumes, and the
    /// first neither resumes nor refuses a `SIGCONT` for: the record is the
    /// hand-over, read whole once the first daemon's last write is done, and
    /// no session is signalled by anything but a resume asked for.
    #[test]
    fn what_one_daemon_holds_the_next_holds_and_resumes_and_the_first_resumes_nothing() {
        let dir = std::env::temp_dir().join(format!("guardd-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join(control::tripwire::KEPT_FILE);
        let limits = Limits::new(policy::tripwire::Setting::Paused, 1, Duration::from_secs(600)).unwrap();
        let inert = || Arc::new(Mutex::new(Trips::new(Limits { setting: policy::tripwire::Setting::Off, ..limits }, Box::new(|_, _, _| ()), None, None)));
        let begin = |trips: &Arc<Mutex<Trips>>, held: &Arc<HeldProcs>| {
            Holding::new(Arc::clone(trips), Arc::new(Mutex::new(Tracker::new(Vec::new()))), Arc::new(Mutex::new(GuardState::default())), Arc::clone(held), limits, Some((record.clone(), me())))
        };
        let (ta, tb) = (inert(), inert());
        let (ha, hb) = (Arc::new(HeldProcs::default()), Arc::new(HeldProcs::default()));
        let (a, b) = (begin(&ta, &ha), begin(&tb, &hb));
        // The session's root is a process of its own, which the daemons that hold
        // it really stop, and which is ended with the test.
        struct Reaper(std::process::Child);
        impl Drop for Reaper {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let child = Reaper(std::process::Command::new("/bin/sleep").arg("120").spawn().expect("a process to hold"));
        let pid = child.0.id();
        let root = (pid, Sys.info(pid).expect("the process").start);
        let stopped = || Sys.info(pid).is_some_and(|i| i.stopped);
        let until = |what: &str, f: &dyn Fn() -> bool| {
            let end = Instant::now() + Duration::from_secs(5);
            while !f() {
                assert!(Instant::now() < end, "never: {what}");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let tag = model::AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: ProcessToken::for_test(200, 3), outer: None };
        let link = vec![Link { key: "/claude_code.200.900".into(), shown: "200.3".into(), kind: AgentKind::ClaudeCode, outer: None, cgroup: None }];
        let charge = Charge { tag: &tag, rule: "R-001", program: "/usr/bin/cat", target: b"/home/a/.aws/credentials", pid: 4700, refused: true, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
        let refuse = |trips: &Arc<Mutex<Trips>>, hold: &mut Pretend| lock(trips).charge(&charge, &link, hold, Instant::now(), "t", 1);
        let mut shadow_hold = Pretend { root, acts: Vec::new() };
        assert!(refuse(&tb, &mut shadow_hold).is_empty(), "a daemon that has not begun counts and trips nothing");
        assert!(!lock(&tb).holding() && shadow_hold.acts.is_empty(), "and holds nothing");
        // The one that enforces holds a session, and stops its process each second.
        assert!(a.start() && !a.start(), "begun once");
        let mut a_hold = Pretend { root, acts: Vec::new() };
        assert_eq!(refuse(&ta, &mut a_hold).len(), 1);
        assert!(lock(&ta).holding());
        assert_eq!(a_hold.acts, vec![Act::Stop]);
        until("the first daemon's sweep stops the session's process", &stopped);
        until("and its signals client refuses a continue of it", &|| ha.refuses(libc::SIGCONT, pid, Some(root.1)));
        // It gives up: the sweep ends, the session is let go and signalled
        // nothing, the process is no longer refused a continue, and the record
        // is whole.
        assert!(a.stop() && !a.stop(), "ended once");
        assert!(!lock(&ta).holding());
        assert!(!ha.refuses(libc::SIGCONT, pid, Some(root.1)), "it refuses the next holder's continue no more");
        assert!(stopped(), "the session was not resumed by giving up");
        assert_eq!(a_hold.acts, vec![Act::Stop], "nothing was asked of the hold by giving up");
        let kept = load(&record, me(), &mut |line| panic!("{line}"));
        assert_eq!(kept.iter().map(|k| (k.session.as_str(), k.root, k.unix_ms)).collect::<Vec<_>>(), vec![("/claude_code.200.900", root, 1)], "the record names the session");
        // The next one begins and holds it again, paused, from the record, and
        // refuses a continue of its process.
        assert!(b.start());
        assert!(lock(&tb).holding(), "held again");
        until("the next daemon's sweep holds the process", &|| hb.refuses(libc::SIGCONT, pid, Some(root.1)));
        assert!(stopped(), "and it was never resumed by the handover");
        // The first daemon is made to write the record, as any change to what it
        // held would, and does not.
        let lapsed = Kept { session: "9.9".into(), kind: AgentKind::ClaudeCode, uid: 1, count: 1, unix_ms: 9, processes: 0, cgroup: None, root: (9, 9), boot: None, from_canary: false, by: None };
        lock(&ta).restore(Instant::now(), vec![lapsed], |_| false, |k| vec![k.session.clone()]);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(load(&record, me(), &mut |line| panic!("{line}")).len(), 1, "and the first daemon writes the record no more");
        // A resume reaches the daemon that holds the session.
        let mut a_ask = Pretend { root, acts: Vec::new() };
        let ask = control::tripwire::TripAsk { uid: 0, session: None, resume: Some("/claude_code.200.900".into()), hold: None };
        assert!(matches!(lock(&ta).answer(&ask, |_| None, &mut a_ask), control::protocol::Reply::Error { .. }), "the daemon that gave it up has nothing to resume");
        assert!(lock(&ta).resumed_by_file(&[("/claude_code.200.900".to_owned(), 1)], &mut a_ask).is_empty());
        assert!(a_ask.acts.is_empty(), "and signals nothing");
        let mut b_hold = Pretend { root, acts: Vec::new() };
        let resumed = lock(&tb).resumed_by_file(&[("/claude_code.200.900".to_owned(), 1)], &mut b_hold);
        assert_eq!(resumed, vec!["/claude_code.200.900".to_owned()]);
        assert_eq!(b_hold.acts, vec![Act::Continue], "the one that holds it continues it");
        assert!(b.stop());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The sweep ends at once when told, though it waits a second between
    /// passes, and a daemon that ends the tripwire waits for it.
    #[test]
    fn the_sweep_ends_when_told_and_does_not_wait_out_its_second() {
        let tracker = Arc::new(Mutex::new(Tracker::new(Vec::new())));
        let trips = Arc::new(Mutex::new(Trips::new(Limits::default(), Box::new(|_, _, _| ()), None, None)));
        let sweeper = spawn_sweep(trips, tracker, Arc::new(Mutex::new(GuardState::default())), Arc::new(HeldProcs::default())).expect("a thread");
        std::thread::sleep(Duration::from_millis(100));
        let began = Instant::now();
        assert!(sweeper.finish(Duration::from_secs(3)), "it ended");
        assert!(began.elapsed() < Duration::from_millis(900), "within a look, not a sweep's second: {:?}", began.elapsed());
    }

    #[test]
    fn a_sessions_members_are_lineages_never_pid_1_or_guardd_and_signalled_only_as_listed() {
        let t = |pid: u32, v: u32| ProcessToken::for_test(pid, v);
        let mut tr = Tracker::new(Vec::new());
        tr.seed(&[]);
        tr.on_fork(t(300, 2), t(50, 1));
        let tag = tr.open(t(300, 2), AgentKind::CiStep, "300.2".into(), &[]).unwrap();
        tr.on_fork(t(301, 1), t(300, 2));
        tr.on_fork(t(1, 1), t(300, 2));
        tr.on_fork(t(99, 1), t(300, 2));
        tr.on_fork(t(400, 1), t(50, 1));
        let tracker = Mutex::new(tr);
        let names = vec![tag.session.clone()];
        let table = Fake::of(&[(300, 50), (301, 300), (1, 0), (99, 300), (400, 50)]);
        let mut s = session(&tracker, &names, (0, 0), &table);
        assert_eq!(s.list(), vec![(300, 3000), (301, 3010)], "the session's own, never PID 1 or guardd, nothing beside it");
        let mut moved = table.clone();
        moved.starts.insert(301, 1);
        let mut s = session(&tracker, &names, (0, 0), &moved);
        assert!(!s.signal(&(301, 3010), Act::Stop), "a pid given to another process since is not signalled");
        let none = vec!["999.9".to_owned()];
        assert!(session(&tracker, &none, (0, 0), &table).list().is_empty());
    }

    fn session<'a>(tracker: &'a Mutex<Tracker>, names: &'a [String], root: (u32, u64), sys: &'a dyn Table) -> Session<'a> {
        Session { tracker, names, root, me: 99, sys, listed: Vec::new(), held: None }
    }

    /// A child of a session's process that lineage has not recorded, its fork
    /// not yet handled or never sent, is listed from the kernel's table, and so
    /// is every process below it.
    #[test]
    fn a_child_lineage_has_not_recorded_is_found_in_the_kernels_table() {
        let t = |pid: u32, v: u32| ProcessToken::for_test(pid, v);
        let mut tr = Tracker::new(Vec::new());
        tr.seed(&[]);
        tr.on_fork(t(300, 2), t(50, 1));
        let tag = tr.open(t(300, 2), AgentKind::CiStep, "300.2".into(), &[]).unwrap();
        let tracker = Mutex::new(tr);
        let names = vec![tag.session.clone()];
        // 310 and 311 forked after the last fork lineage handled; 400 is
        // beside the session.
        let table = Fake::of(&[(300, 50), (310, 300), (311, 310), (400, 50)]);
        assert_eq!(session(&tracker, &names, (0, 0), &table).list(), vec![(300, 3000), (310, 3100), (311, 3110)]);
    }

    /// A process already stopped is not stopped again, so a sweep signals only
    /// what runs.
    #[test]
    fn a_process_stopped_already_is_not_stopped_again() {
        let tracker = Mutex::new(Tracker::new(Vec::new()));
        let names = vec!["700.5".to_owned()];
        let mut table = Fake::of(&[(700, 60), (701, 700)]);
        table.stopped.insert(701);
        let mut s = session(&tracker, &names, (700, 7000), &table);
        assert!(!s.signal(&(701, 7010), Act::Stop), "stopped already, so no signal is sent");
    }

    /// After `guardd`'s restart every held process is stopped already, and a
    /// stop that passed over such a process before putting it in the held set
    /// would leave the set empty, and a `SIGCONT` from outside let through. A
    /// process stopped already is put in the held set all the same, and only
    /// its signal is spared.
    #[test]
    fn a_process_stopped_already_is_still_held_against_a_sigcont() {
        let tracker = Mutex::new(Tracker::new(Vec::new()));
        let names = vec!["700.5".to_owned()];
        let mut table = Fake::of(&[(700, 60), (701, 700)]);
        table.stopped.insert(701);
        let held = HeldProcs::default();
        let mut s = Session { held: Some(&held), ..session(&tracker, &names, (700, 7000), &table) };
        assert!(!s.signal(&(701, 7010), Act::Stop), "no signal sent");
        assert!(held.refuses(libc::SIGCONT, 701, Some(7010)), "but held: a SIGCONT is refused");
        let mut moved = table.clone();
        moved.starts.insert(701, 1);
        let mut s = Session { held: Some(&held), ..session(&tracker, &names, (700, 7000), &moved) };
        assert!(!s.signal(&(702, 7020), Act::Stop), "a pid not in the table is not held");
        assert!(!held.refuses(libc::SIGCONT, 702, Some(7020)));
    }

    /// A held process's `SIGCONT` is refused, by its pid and start, and nothing
    /// else; a stop holds what it listed, and a continue lets it go first.
    #[test]
    fn a_held_processs_sigcont_is_refused_and_nothing_else() {
        let held = HeldProcs::default();
        assert!(held.add((701, 7010)));
        assert!(held.refuses(libc::SIGCONT, 701, Some(7010)));
        assert!(!held.refuses(libc::SIGCONT, 701, Some(1)), "another process given the pid");
        assert!(!held.refuses(libc::SIGTERM, 701, Some(7010)), "only a continue");
        assert!(!held.refuses(libc::SIGCONT, 702, Some(7020)));
        assert!(!held.refuses(libc::SIGCONT, 701, None), "no start known");
        assert_eq!(held.refused.load(Ordering::Relaxed), 1);
        // Its task port too, by which a debugger would continue it.
        assert!(held.refuses_task(701, Some(7010)));
        assert!(!held.refuses_task(701, Some(1)) && !held.refuses_task(702, Some(7020)));
        assert_eq!(held.refused.load(Ordering::Relaxed), 2);
        held.remove(&[(701, 7010)]);
        assert!(!held.refuses(libc::SIGCONT, 701, Some(7010)));
        // A full set takes no more, which the hold answers by ending the
        // process rather than leaving it.
        for i in 0..(MAX_HELD_PROCS as u32) {
            assert!(held.add((i, 1)));
        }
        assert!(!held.add((MAX_HELD_PROCS as u32 + 1, 1)), "full");
        assert!(held.add((0, 1)), "one it has already");
        assert_eq!(lock(&held.procs).len(), MAX_HELD_PROCS);
        held.clear();
        assert!(lock(&held.procs).is_empty());
    }

    /// A traced held process is ended at each sweep, and said once. The kernel
    /// leaves a `SIGKILL` to a traced process in its stop pending until its
    /// tracer acts, and the tracer's continue then ends it, so it stays listed,
    /// stopped, until then. Its pid is past any pid the kernel gives, so the
    /// signal reaches no process.
    #[test]
    fn a_traced_held_process_is_ended_at_each_sweep_and_counted_once() {
        let tracker = Mutex::new(Tracker::new(Vec::new()));
        let names = vec!["4000000.5".to_owned()];
        let mut table = Fake::of(&[(4_000_000, 60), (4_000_001, 4_000_000)]);
        table.traced.insert(4_000_001);
        table.stopped.insert(4_000_001);
        let held = HeldProcs::default();
        for _ in 0..3 {
            let mut s = Session { held: Some(&held), ..session(&tracker, &names, (4_000_000, 40_000_000), &table) };
            s.signal(&(4_000_001, 40_000_010), Act::Stop);
        }
        assert_eq!(held.traced.load(Ordering::Relaxed), 1, "said once");
        assert!(held.refuses(libc::SIGCONT, 4_000_001, Some(40_000_010)), "and held meanwhile");
    }

    /// A paused session swept 5,000 times keeps every process held and ends
    /// none: the held set counts each once, however often it is put in.
    #[test]
    fn a_paused_session_swept_many_times_ends_nothing() {
        let tracker = Mutex::new(Tracker::new(Vec::new()));
        let names = vec!["4000000.5".to_owned()];
        let mut table = Fake::of(&[(4_000_000, 60), (4_000_001, 4_000_000), (4_000_002, 4_000_000)]);
        table.stopped.extend([4_000_000, 4_000_001, 4_000_002]);
        let held = HeldProcs::default();
        for _ in 0..5_000 {
            let mut s = Session { held: Some(&held), ..session(&tracker, &names, (4_000_000, 40_000_000), &table) };
            for id in [(4_000_000, 40_000_000), (4_000_001, 40_000_010), (4_000_002, 40_000_020)] {
                assert!(!s.signal(&id, Act::Stop), "stopped already: no signal, and none ended");
            }
        }
        assert_eq!((held.ended.load(Ordering::Relaxed), held.traced.load(Ordering::Relaxed)), (0, 0));
        assert_eq!(lock(&held.procs).len(), 3);
    }

    #[test]
    fn this_boots_identity_is_read() {
        let b = boot_id().expect("kern.bootsessionuuid");
        assert!(b.len() >= 32, "{b}");
        assert_eq!(boot_id(), Some(b));
    }

    /// A stand-in process table: each pid's parent, and its start, ten
    /// times its pid unless set.
    #[derive(Clone, Default)]
    struct Fake {
        parents: std::collections::BTreeMap<u32, u32>,
        starts: std::collections::BTreeMap<u32, u64>,
        stopped: HashSet<u32>,
        traced: HashSet<u32>,
    }

    impl Fake {
        fn of(rows: &[(u32, u32)]) -> Fake {
            Fake { parents: rows.iter().copied().collect(), ..Fake::default() }
        }
    }

    impl Table for Fake {
        fn info(&self, pid: u32) -> Option<Info> {
            let ppid = *self.parents.get(&pid)?;
            Some(Info { ppid, start: self.starts.get(&pid).copied().unwrap_or(u64::from(pid) * 10), uid: 501, stopped: self.stopped.contains(&pid), traced: self.traced.contains(&pid) })
        }
        fn pids(&self) -> Vec<u32> {
            self.parents.keys().copied().collect()
        }
    }

    #[test]
    fn a_roots_descendants_are_every_process_below_it_and_no_other() {
        let rows = [(10, 1), (11, 10), (12, 11), (13, 10), (20, 1), (21, 20), (14, 13)];
        let mut d = descendants(&[10], &rows);
        d.sort_unstable();
        assert_eq!(d, vec![11, 12, 13, 14]);
        assert!(descendants(&[20], &rows).contains(&21) && !descendants(&[20], &rows).contains(&11));
        assert!(descendants(&[99], &rows).is_empty());
        let mut both = descendants(&[11, 20], &rows);
        both.sort_unstable();
        assert_eq!(both, vec![12, 21], "below each root, none of them");
        // A loop in a table read while processes come and go ends.
        assert_eq!(descendants(&[30], &[(30, 31), (31, 30)]), vec![31]);
    }

    /// After a restart lineage could not rebuild the session from, its
    /// root, by pid and start, still finds it: the root and every process
    /// below it, never a process beside it, and none once the pid is
    /// another process's.
    #[test]
    fn a_session_lineage_lost_is_found_below_its_root() {
        let tracker = Mutex::new(Tracker::new(Vec::new()));
        let names = vec!["700.5".to_owned()];
        let table = Fake::of(&[(700, 60), (701, 700), (702, 701), (800, 60), (99, 700)]);
        let mut s = session(&tracker, &names, (700, 7000), &table);
        assert_eq!(s.list(), vec![(700, 7000), (701, 7010), (702, 7020)]);
        let mut reused = table.clone();
        reused.starts.insert(700, 1);
        assert!(session(&tracker, &names, (700, 7000), &reused).list().is_empty());
    }

    /// The owner: the account the record named, else the root's; the root
    /// by its pid and start while lineage holds it in the session, an exec
    /// since or not, and none once lineage does not.
    #[test]
    fn the_owner_is_the_records_account_and_the_root_by_its_start() {
        let t = |pid: u32, v: u32| ProcessToken::for_test(pid, v);
        let mut tr = Tracker::new(Vec::new());
        tr.seed(&[]);
        tr.on_fork(t(300, 2), t(50, 1));
        let tag = tr.open(t(300, 2), AgentKind::CiStep, "300.2".into(), &[]).unwrap();
        let tracker = Mutex::new(tr);
        let table = Fake::of(&[(300, 50)]);
        let link = Link { key: tag.session.clone(), shown: tag.session.clone(), kind: AgentKind::CiStep, outer: None, cgroup: None };
        let mut hold = MacHold { tracker: &tracker, account: Some(502), sys: &table, held: None };
        assert_eq!(hold.owner(&link, 301), (502, (300, 3000)));
        let mut hold = MacHold { tracker: &tracker, account: None, sys: &table, held: None };
        assert_eq!(hold.owner(&link, 301), (501, (300, 3000)), "the root's own user");
        let gone = Link { shown: "400.1".into(), ..link };
        assert_eq!(hold.owner(&gone, 401), (u32::MAX, (0, 0)), "no root lineage holds, no account named: root alone sees it");
    }

    #[test]
    fn the_account_is_the_refused_processs_and_its_login_users_when_root() {
        assert_eq!(account(501, 501), 501);
        assert_eq!(account(502, 501), 502, "the account it runs as");
        assert_eq!(account(0, 501), 501, "root inside a session, as through sudo: who logged in to start it");
        assert_eq!(account(0, u32::MAX), 0, "no login known");
    }

    #[test]
    fn the_kernels_table_reads_this_process() {
        let me = std::process::id();
        let i = Sys.info(me).expect("this process");
        // SAFETY: reads this process's parent and user.
        let (ppid, uid) = unsafe { (libc::getppid(), libc::geteuid()) };
        assert_eq!((i.ppid, i.uid), (u32::try_from(ppid).unwrap(), uid));
        assert!(!i.stopped && !i.traced, "running, and traced by no debugger");
        assert!(i.start > 1_700_000_000_000_000, "microseconds since 1970");
        assert!(Sys.pids().contains(&me));
        assert_eq!(Sys.info(me).map(|j| j.start), Some(i.start), "the same start each time");
    }

    /// A child that stops itself, traced by this process or not, and what
    /// the kernel's table reads of it while it is stopped.
    fn stopped_child(traced: bool) -> Info {
        // SAFETY: the child calls only `ptrace`, `kill`, `getpid` and
        // `_exit`, each safe after a fork of a threaded process.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // SAFETY: as above, in the child alone.
            unsafe {
                if traced {
                    libc::ptrace(libc::PT_TRACE_ME, 0, std::ptr::null_mut(), 0);
                }
                libc::kill(libc::getpid(), libc::SIGSTOP);
                libc::_exit(0);
            }
        }
        let mut status = 0;
        // SAFETY: waits for the child this test made to stop.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) };
        let info = Sys.info(u32::try_from(pid).unwrap());
        // SAFETY: ends and reaps the child this test made: a traced one by
        // its tracer, this process, since the kernel leaves a `SIGKILL` to a
        // traced process in its stop pending until its tracer acts.
        unsafe {
            if traced {
                libc::ptrace(libc::PT_KILL, pid, std::ptr::null_mut(), 0);
            } else {
                libc::kill(pid, libc::SIGKILL);
            }
            libc::waitpid(pid, &mut status, 0);
        }
        assert_eq!(waited, pid, "the child stopped");
        info.expect("the child")
    }

    #[test]
    fn a_process_a_debugger_traces_is_read_as_traced_and_one_no_debugger_traces_is_not() {
        // `pbi_flags` holds `PROC_FLAG_*` values, where traced is 2; a test of
        // `P_TRACED` (0x800) never sees it.
        let traced = stopped_child(true);
        assert!(traced.traced, "a child traced by its parent: {traced:?}");
        let plain = stopped_child(false);
        assert!(plain.stopped, "a child stopped by its own signal: {plain:?}");
        assert!(!plain.traced, "a child no debugger traces: {plain:?}");
    }
}
