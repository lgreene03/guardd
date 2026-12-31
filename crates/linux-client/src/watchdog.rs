//! Every permission event is answered within a fixed time, however long its
//! decision takes. fanotify has no deadline of its own: an open waits for
//! its answer for as long as the listener lives, and when the listener's
//! descriptor closes every event still waiting is allowed
//! (`fanotify_release` in the kernel's `fs/notify/fanotify/fanotify_user.c`).
//! So a decision that hangs would hold up every open on a marked file
//! system, and a daemon that gives up would let them all through. This
//! keeps the answer's time in Guard's hands, as `guardd`'s watchdog does
//! on macOS (`crates/es-client/src/watchdog.rs`).
//!
//! The reader arms a watch here for every event it reads, then hands the
//! event to the worker. A watch still here at its due time is answered by
//! the watchdog's thread from the fail-closed path. One lock decides who
//! answers: the worker answers only a watch it can still remove, and the
//! watchdog answers while it holds the lock, so no event is answered twice
//! and the worker never closes an event's descriptor while the watchdog
//! uses it. The worker takes a watch before deciding it; the watchdog
//! closes the descriptor of a watch the worker never took, and leaves the
//! rest for the worker to close. The reader never takes that lock: it arms
//! under a lock of its own, held only to add a watch or to take them all,
//! so it reads on and answers this daemon's own events whatever the
//! watchdog is doing. An answer that raised one of those events while the
//! reader waited for the lock would hang every open on the machine.
//!
//! The thread also sees how long the worker has been on one event. Past
//! half the deadline every waiting event, and each new one, is answered at
//! once. The worker tells it of each piece of work done, a process event
//! applied, a process moved or read ([`Watchdog::got_on`]). Past [`STUCK`]
//! with nothing done the daemon exits, and systemd starts it again; so it
//! does past [`MOST`] on one event whatever is done, so that no session can
//! hold the worker for ever by giving it work, and once the watchdog's own
//! thread has been on one answer, or waited for its lock, for [`STUCK`]. An
//! overseer on a thread of its own sees all three, by counters alone, so no
//! stall of the watchdog's can keep the daemon from its exit.
//!
//! One kind of event is held rather than answered at its due time: an open
//! the fail-closed path would refuse only because it is below a path closed
//! to sessions (R-026, [`Responder::hold`]). There it is refused whoever
//! asks, so a worker slower than the deadline would otherwise refuse the
//! runner its own step's script and command files, and guard-session's
//! forwarder its writes, failing a job for no clear cause. Such an event
//! waits for the worker, which knows who asks, until [`HOLD`] after its
//! read, and only then is it refused. Once the worker is stuck nothing is
//! held, and each event held is answered before the daemon exits, since an
//! exit would let it through.
//!
//! An open the worker puts aside until its thread waits in it (`aside.rs`) is
//! held too, by the worker ([`Watchdog::put_aside`]): answered at its due time
//! as any other, and with those held once the worker is stuck or the daemon
//! ends, due or not, since the worker has judged it to be a session's and has
//! yet to say what it is.
//!
//! While the daemon starts, no worker runs yet, and every open the
//! fail-closed path would refuse whoever asks is held likewise
//! ([`Responder::hold_at_start`]), so the developer is not refused at each
//! restart. A daemon that ends with events held, by a signal or a panic too,
//! answers them first ([`Ending::answer_first`]); one killed outright cannot,
//! and lets them through with every other.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use crate::calls::{self, Call, Calls, during};
use crate::step::Part;

/// How long the worker may be on one event with no piece of work done
/// before the daemon exits, so that systemd starts it again and its lineage
/// is read afresh. By then every event behind it has been answered from the
/// fail-closed path, so the boundary held; the exit bounds how long that
/// lasts.
pub const STUCK: Duration = Duration::from_secs(30);

/// How long the worker may be on one event in all, however much it gets
/// done. Every step but one is bounded far below it (`step.rs`): a read of
/// every process from `/proc`, at the start or after the connector dropped
/// events, takes as long as there are processes. And how long lineage may
/// stand still with no move into a cgroup made either, however many opens
/// the worker answers meanwhile.
pub const MOST: Duration = Duration::from_secs(120);

/// How long lineage may stand still though moves are made: nothing more is
/// read of the connector until a drain's are, and after a loss there is one
/// for each process of each session, thousands at tens of milliseconds each on
/// a starved machine, which the next start would have to make as well. Bounded
/// all the same, since how many there are is a session's to choose.
pub const MOST_MOVING: Duration = Duration::from_secs(300);

/// How long after its read an event [`Responder::hold`] keeps may wait for
/// the worker before the fail-closed path answers it: well below
/// [`STUCK`], so that it is answered before the daemon exits.
pub const HOLD: Duration = Duration::from_secs(10);

/// How often the thread looks again when nothing falls due sooner.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// How long, once the worker is stuck, the first pass of the watchdog's
/// thread begun since is given, from its start, to answer every event held
/// before the daemon exits all the same.
pub const GRACE: Duration = Duration::from_secs(2);

/// What has been on one step for the stuck limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stall {
    /// The worker, on one event with nothing done.
    Worker,
    /// The worker, on one event for [`MOST`], getting on all the while.
    Endless,
    /// Lineage, applied no further and no move made for [`MOST`], whatever
    /// else the worker did.
    Lineage,
    /// Lineage, applied no further for [`MOST_MOVING`], though moves were made.
    Moving,
    /// The watchdog's own thread, on one answer or waiting for its lock.
    Watchdog,
}

/// What the overseer sees at a look ([`Watchdog::look`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// Nothing to do yet.
    Wait,
    /// End the daemon.
    End(Stall),
    /// What was stuck went on before the end, so the daemon goes on.
    WentOn(Stall),
    /// What was stuck went on, but the second has passed its own limit.
    Turned(Stall, Stall),
}

/// The worker's stall as the overseer first saw it.
#[derive(Clone, Copy, Debug)]
struct Seen {
    /// The passes of the watchdog's thread begun by then.
    begun: u64,
    /// Which limit it had passed, and its mark: the last piece of work it
    /// did for one, the event it was on for the other.
    stall: (Stall, u64),
    /// When a look first found a pass begun since.
    pass_after: Option<Instant>,
}

impl Stall {
    pub fn describe(self) -> &'static str {
        match self {
            Stall::Worker | Stall::Endless => "the worker has been on one event",
            Stall::Lineage | Stall::Moving => "process lineage has been applied no further",
            Stall::Watchdog => "the watchdog has been on one answer",
        }
    }

    /// The limit it passed.
    pub fn limit(self) -> Duration {
        match self {
            Stall::Endless | Stall::Lineage => MOST,
            Stall::Moving => MOST_MOVING,
            Stall::Worker | Stall::Watchdog => STUCK,
        }
    }
}

/// One event waiting for its answer.
#[derive(Clone, Copy, Debug)]
pub struct Watch {
    /// The event's descriptor for the opened file.
    pub fd: i32,
    /// The thread that asked (`FAN_REPORT_TID`); its process names a late
    /// refusal's line (`Log::late`).
    pub tid: u32,
    pub mask: u64,
    pub read_at: Instant,
    /// The worker has it, and will close its descriptor.
    taken: bool,
    /// It is answered as the daemon ends, with others behind it, so its
    /// opener is read once and never again.
    pub last: bool,
    /// The watchdog's thread has spent its share on reading openers again
    /// ([`crate::opener::Share`]), so a session's is read once.
    pub brief: bool,
}

impl Watch {
    pub fn new(fd: i32, tid: u32, mask: u64, read_at: Instant) -> Watch {
        Watch { fd, tid, mask, read_at, taken: false, last: false, brief: false }
    }
}

/// A watch's place: its due time, then the order it was armed.
pub type Key = (Instant, u64);

/// The fail-closed path's acts, on the watchdog's thread.
pub trait Responder: Sync {
    /// Whether an event past its due time may wait for the worker until
    /// [`HOLD`] after its read, rather than be answered now: one the
    /// fail-closed path would refuse only for a closed path. None by default.
    fn hold(&self, _w: &Watch) -> bool {
        false
    }
    /// Whether an event read while the daemon starts waits likewise: one the
    /// fail-closed path would refuse whoever asks. The start ends within a
    /// second or so and the worker then knows who asks, so the developer is
    /// not refused their own file at each restart. None by default.
    fn hold_at_start(&self, _w: &Watch) -> bool {
        false
    }
    /// Answer the event from what it says alone; true for a refusal.
    fn late(&self, w: &Watch) -> bool;
    /// Close the descriptor of an event the worker never took.
    fn release(&self, fd: i32);
    /// Say that an event waited past its deadline, the first time one did,
    /// on this thread, so in a way that never waits (`Log::first_late`).
    fn first_late(&self);
}

/// What the overseer does, on its thread ([`Watchdog::oversee`]).
pub trait Oversees {
    /// At each look.
    fn each(&mut self) {}
    /// Before the end, with the watchdog answering still.
    fn before(&mut self, _stall: Stall) {}
    /// End the daemon.
    fn end(&mut self, stall: Stall);
    /// What was stuck went on before the end came.
    fn went_on(&mut self, stall: Stall);
    /// `from` went on, but the daemon is stuck still, on `to`.
    fn turned(&mut self, _from: Stall, _to: Stall) {}
}

/// `m`'s lock, if it is free now, a thread that panicked with it or not.
pub fn free<T>(m: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match m.try_lock() {
        Ok(g) => Some(g),
        Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

struct Inner {
    by_due: BTreeMap<Key, Watch>,
    /// Watches past their due time, waiting for the worker until [`HOLD`]
    /// after their read; few, and only while the worker is slow.
    held: Vec<(Key, Watch)>,
    /// Those of both that the worker has put aside.
    aside: BTreeSet<Key>,
    /// The one the watchdog's thread is answering, taken out of the others.
    answering: Option<Key>,
}

impl Inner {
    fn waits(&self, key: Key) -> bool {
        self.by_due.contains_key(&key) || self.held.iter().any(|(k, _)| *k == key)
    }

    fn take(&mut self, key: Key) -> Option<i32> {
        let w = match self.by_due.get_mut(&key) {
            Some(w) => w,
            None => self.held.iter_mut().find_map(|(k, w)| (*k == key).then_some(w))?,
        };
        w.taken = true;
        Some(w.fd)
    }

    /// The next to answer before an exit: one held, or put aside.
    fn kept(&self) -> Option<Key> {
        self.held.last().map(|(k, _)| *k).or_else(|| self.aside.first().copied())
    }

    fn remove(&mut self, key: Key) -> Option<Watch> {
        self.aside.remove(&key);
        self.by_due.remove(&key).or_else(|| {
            let n = self.held.iter().position(|(k, _)| *k == key)?;
            Some(self.held.swap_remove(n).1)
        })
    }
}

/// Watches the reader has armed and no one has yet put in [`Inner`]. Its
/// lock is held only to add one, or to take them all, and never while an
/// event is decided, so the reader never waits for the watchdog's answers:
/// an answer may raise this daemon's own event, which only the reader
/// answers.
struct Armed {
    new: Vec<(Key, Watch)>,
    /// How many were ever armed, which numbers each key.
    count: u64,
    /// `count` when the watchdog's thread last took them in.
    seen: u64,
}

pub struct Watchdog {
    /// Held for a moment by each thread, and never while an event is judged:
    /// a watchdog that answered a flood under it kept the worker from its
    /// turn for as long as the flood lasted.
    inner: Mutex<Inner>,
    /// Told as each of the watchdog's answers is done, with `inner`.
    answer_done: Condvar,
    armed: Mutex<Armed>,
    /// The watchdog's thread waits on it, with the `armed` lock.
    wake: Condvar,
    /// The worker is past half the deadline, so each new event is answered
    /// at once.
    overdue: AtomicBool,
    /// When the worker took the event it is on, in nanoseconds after
    /// `origin`, plus one; 0 while it waits.
    busy: AtomicU64,
    /// When the worker last did a piece of work, as `busy`; older than it
    /// until the event's first.
    got_on: AtomicU64,
    /// The part of its work the worker is on ([`crate::step::Part`]), and the
    /// pieces done for the event, for the words of the exit.
    part: AtomicU8,
    pieces: AtomicU64,
    /// The calls the kernel can keep the worker in, and this one's thread.
    pub worker_calls: Arc<Calls>,
    own_calls: Arc<Calls>,
    /// Every piece of work the worker did since the start.
    pub work: AtomicU64,
    /// How far lineage is applied, on the connector's clock, and when it was
    /// last applied further, as `busy`; 0 until the worker's loop begins.
    applied: AtomicU64,
    moved: AtomicU64,
    /// When a move into a cgroup was last made, as `busy`.
    placed: AtomicU64,
    /// Events armed and not answered yet, by the worker or here.
    pub waiting: AtomicU64,
    /// When the watchdog's thread began the step it is on, as `busy`: an
    /// answer, a hold's question, or the wait for its lock; 0 between its
    /// passes.
    answering: AtomicU64,
    /// The passes the watchdog's thread has begun, and the latest of them
    /// to have answered every event held with the worker stuck.
    begun: AtomicU64,
    cleared: AtomicU64,
    origin: Instant,
    pub deadline: Duration,
    /// How long the worker, or the watchdog's thread, may be on one step
    /// before the daemon exits: [`STUCK`], but in tests.
    stuck_after: Duration,
    /// And the worker on one event in all: [`MOST`], but in tests.
    most: Duration,
    /// The daemon is starting: its worker's loop has not begun.
    starting: AtomicBool,
    /// The watchdog's time for reading openers again. Its lock is taken only
    /// for a moment.
    reread: Mutex<crate::opener::Share>,
    /// The daemon is ending, so nothing more is held.
    ending: AtomicBool,
    /// Those the end's sweep has yet to answer, once it knows them.
    unswept: AtomicU64,
    stop: AtomicBool,
    /// Events the watchdog answered, and of those, refusals.
    pub answered: AtomicU64,
    pub refused: AtomicU64,
    /// Of those answered, how many before their own deadline, for the worker
    /// being overdue or stuck, or the daemon ending; and the longest any had
    /// waited since its read, in microseconds.
    pub answered_early: AtomicU64,
    pub longest_wait: AtomicU64,
}

impl Watchdog {
    pub fn new(deadline: Duration) -> Watchdog {
        Watchdog {
            inner: Mutex::new(Inner { by_due: BTreeMap::new(), held: Vec::new(), aside: BTreeSet::new(), answering: None }),
            answer_done: Condvar::new(),
            armed: Mutex::new(Armed { new: Vec::new(), count: 0, seen: 0 }),
            wake: Condvar::new(),
            overdue: AtomicBool::new(false),
            busy: AtomicU64::new(0),
            got_on: AtomicU64::new(0),
            part: AtomicU8::new(0),
            pieces: AtomicU64::new(0),
            worker_calls: Arc::default(),
            own_calls: Arc::default(),
            work: AtomicU64::new(0),
            applied: AtomicU64::new(0),
            moved: AtomicU64::new(0),
            placed: AtomicU64::new(0),
            waiting: AtomicU64::new(0),
            answering: AtomicU64::new(0),
            begun: AtomicU64::new(0),
            cleared: AtomicU64::new(0),
            origin: Instant::now(),
            deadline,
            stuck_after: STUCK,
            most: MOST,
            starting: AtomicBool::new(false),
            reread: Mutex::default(),
            ending: AtomicBool::new(false),
            unswept: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            answered: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            answered_early: AtomicU64::new(0),
            longest_wait: AtomicU64::new(0),
        }
    }

    /// One made once the marks are placed, whose worker is busy from now
    /// with the daemon's start, the seed and the rebuild among it, until it
    /// calls [`Watchdog::end`] as its loop begins. So every event read meanwhile is answered at
    /// once once the start has taken half the deadline, but one [`Responder::hold_at_start`] keeps,
    /// which waits for the worker until [`HOLD`] after its read, and a start stalled for [`STUCK`]
    /// ends the daemon, as a stuck event does, rather than leaving every open to wait for
    /// its deadline for as long as the stall lasts.
    pub fn starting(deadline: Duration) -> Watchdog {
        let d = Watchdog::new(deadline);
        d.starting.store(true, Ordering::Release);
        d.begin(Instant::now());
        d
    }

    /// One whose stuck limit is `stuck`, for tests that cannot wait
    /// [`STUCK`].
    #[cfg(test)]
    fn with_stuck(deadline: Duration, stuck: Duration) -> Watchdog {
        Watchdog { stuck_after: stuck, ..Watchdog::new(deadline) }
    }

    /// `at` as `busy` and `answering` keep it: nanoseconds after `origin`,
    /// plus one.
    fn mark(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.origin).as_nanos()).unwrap_or(u64::MAX - 1) + 1
    }

    fn marked(&self, mark: &AtomicU64) -> Option<Instant> {
        match mark.load(Ordering::Acquire) {
            0 => None,
            n => Some(self.origin + Duration::from_nanos(n - 1)),
        }
    }

    /// The watches and who answers each. Whoever holds it may take the
    /// `armed` lock too, never the other way round.
    fn inner(&self) -> MutexGuard<'_, Inner> {
        let mut i = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        self.take_in(&mut i, false);
        i
    }

    fn armed(&self) -> MutexGuard<'_, Armed> {
        self.armed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put every watch armed since in its place, the `armed` lock held for
    /// the swap alone; `watchdog` for the watchdog's own thread. How many were
    /// armed by then.
    fn take_in(&self, i: &mut Inner, watchdog: bool) -> u64 {
        let (new, count) = {
            let mut a = self.armed();
            if watchdog {
                a.seen = a.count;
            }
            (std::mem::take(&mut a.new), a.count)
        };
        i.by_due.extend(new);
        count
    }

    /// How long the worker may be on one event before the rest are answered
    /// at once: half the deadline.
    pub fn overdue_after(&self) -> Duration {
        self.deadline / 2
    }

    /// The reader has read this event: watch it. Only the `armed` lock is
    /// taken, never the lock the watchdog answers under.
    pub fn arm(&self, w: Watch) -> Key {
        let mut a = self.armed();
        a.count += 1;
        let key = (w.read_at + self.deadline, a.count);
        a.new.push((key, w));
        self.waiting.fetch_add(1, Ordering::Relaxed);
        if self.overdue.load(Ordering::Acquire) {
            self.wake.notify_one();
        }
        key
    }

    /// The worker takes the event to decide it: its descriptor, which the
    /// worker must close, or None if the watchdog answered it already and
    /// closed it.
    pub fn take(&self, key: Key) -> Option<i32> {
        self.inner().take(key)
    }

    /// The worker puts aside an event it took, for its thread to wait in it:
    /// whether it still waits for an answer. If not, that answer is done, and
    /// the descriptor is the worker's to close.
    pub fn put_aside(&self, key: Key) -> bool {
        let mut i = self.answered(key);
        let waits = i.waits(key);
        if waits {
            i.aside.insert(key);
        }
        waits
    }

    /// The worker takes back one it put aside, to decide it: its descriptor,
    /// or None if the watchdog has answered it. Unlike after
    /// [`Watchdog::take`], that answer is done then, and the descriptor is the
    /// worker's to close.
    pub fn take_back(&self, key: Key) -> Option<i32> {
        let mut i = self.answered(key);
        i.aside.remove(&key);
        i.take(key)
    }

    /// The watches, once an answer of the watchdog's to `key` that is under
    /// way is done, since it reads the event's descriptor.
    fn answered(&self, key: Key) -> MutexGuard<'_, Inner> {
        during(Call::Watchdog, || {
            let mut i = self.inner();
            while i.answering == Some(key) {
                i = self.answer_done.wait(i).unwrap_or_else(PoisonError::into_inner);
            }
            i
        })
    }

    /// Whether the event still waits for the worker's answer: the watchdog
    /// has not answered it, held or not.
    pub fn still_waiting(&self, key: Key) -> bool {
        self.inner().waits(key)
    }

    /// The worker's answer, sent by `send` unless the watchdog has answered
    /// already; whether the worker's was the answer. Waits for an answer of
    /// the watchdog's to this event that is under way, since the worker
    /// closes its descriptor next.
    pub fn finish(&self, key: Key, send: impl FnOnce()) -> bool {
        let mut i = self.answered(key);
        if i.remove(key).is_some() {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            send();
            true
        } else {
            false
        }
    }

    /// How many opens the end's sweep ([`Watchdog::answer_held`]) was to
    /// answer and has not, read with no lock; until it has begun, and has the
    /// lock, all that wait, since any may be one of them.
    pub fn unswept(&self) -> u64 {
        if self.ending() { self.unswept.load(Ordering::Acquire) } else { self.waiting.load(Ordering::Relaxed) }
    }

    /// Whether the daemon is ending, when nothing more is to be put aside.
    pub fn ending(&self) -> bool {
        self.ending.load(Ordering::Acquire)
    }

    /// The worker took an event at `at`.
    pub fn begin(&self, at: Instant) {
        self.pieces.store(0, Ordering::Relaxed);
        self.busy.store(self.mark(at), Ordering::Release);
    }

    /// The worker did a piece of its event's work at `at`, so it is not
    /// stuck: one that ends, whatever a session does, never a wait.
    pub fn got_on(&self, at: Instant) {
        self.pieces.fetch_add(1, Ordering::Relaxed);
        self.work.fetch_add(1, Ordering::Relaxed);
        self.got_on.store(self.mark(at), Ordering::Release);
    }

    /// Lineage is applied up to `to`, on the connector's clock, at `at`.
    pub fn lineage_at(&self, to: u64, at: Instant) {
        if self.applied.fetch_max(to, Ordering::AcqRel) < to {
            self.moved.store(self.mark(at), Ordering::Release);
        }
    }

    /// A process was moved into its session's cgroup at `at`, which lineage
    /// waits for.
    pub fn placed(&self, at: Instant) {
        self.placed.store(self.mark(at), Ordering::Release);
    }

    /// How far lineage is behind `now`, on the connector's clock; nothing
    /// before the worker's loop begins.
    pub fn lineage_behind(&self, now: u64) -> Duration {
        match self.applied.load(Ordering::Acquire) {
            0 => Duration::ZERO,
            to => Duration::from_nanos(now.saturating_sub(to)),
        }
    }

    /// The worker turns to `part` of its work.
    pub fn doing(&self, part: Part) {
        self.part.store(part as u8, Ordering::Relaxed);
    }

    /// A stall in the log's words: how long, and for the worker what it is on
    /// and how much of it is done, since a step that ends the daemon has no
    /// line of its own ([`crate::step::Steps`]); and the call either thread is
    /// in, with where the kernel has it asleep.
    pub fn said(&self, stall: Stall) -> String {
        let for_s = format!("{} for {} s", stall.describe(), stall.limit().as_secs());
        let (part, pieces) = (Part::of(self.part.load(Ordering::Relaxed)).words(), self.pieces.load(Ordering::Relaxed));
        let what = match stall {
            Stall::Worker => format!("{for_s} with nothing done (on {part}, after {pieces} pieces of work)"),
            Stall::Endless => format!("{for_s}, though it gets on (on {part}, after {pieces} pieces of work)"),
            Stall::Lineage => format!("{for_s}, though the worker gets on (on {part}, {} opens waiting)", self.waiting.load(Ordering::Relaxed)),
            Stall::Moving => format!("{for_s}, though processes are moved into their sessions' cgroups (on {part}, {} opens waiting)", self.waiting.load(Ordering::Relaxed)),
            Stall::Watchdog => for_s,
        };
        let now = Instant::now();
        format!("{what}{}{}", self.worker_calls.now_in("the worker", now), self.own_calls.now_in("the watchdog's thread", now))
    }

    /// The worker is done with its event.
    pub fn end(&self) {
        self.starting.store(false, Ordering::Release);
        self.busy.store(0, Ordering::Release);
    }

    pub fn busy_since(&self) -> Option<Instant> {
        self.marked(&self.busy)
    }

    /// Whether the worker has been on one event past `limit` at `now`.
    fn past(&self, now: Instant, limit: Duration) -> bool {
        self.busy_since().is_some_and(|b| now.saturating_duration_since(b) >= limit)
    }

    /// Which limit the worker has passed at `now`, if any, with the mark that
    /// says it is still the same stall.
    fn stalled(&self, now: Instant) -> Option<(Stall, u64)> {
        let since = |mark: u64| now.saturating_duration_since(self.origin + Duration::from_nanos(mark - 1));
        let busy = self.busy.load(Ordering::Acquire);
        let last = busy.max(self.got_on.load(Ordering::Acquire));
        let moved = self.moved.load(Ordering::Acquire);
        let placed = moved.max(self.placed.load(Ordering::Acquire));
        if busy != 0 && since(last) >= self.stuck_after {
            Some((Stall::Worker, last))
        } else if busy != 0 && since(busy) >= self.most {
            Some((Stall::Endless, busy))
        } else if moved != 0 && since(placed) >= self.most {
            Some((Stall::Lineage, placed))
        } else if moved != 0 && since(moved) >= MOST_MOVING {
            Some((Stall::Moving, moved))
        } else {
            None
        }
    }

    pub fn stuck(&self, now: Instant) -> bool {
        self.stalled(now).is_some()
    }

    /// The overseer's look at `now`, `seen` keeping what it saw before. The
    /// watchdog's own thread on one step for the stuck limit ends the
    /// daemon at once, since that thread answers nothing more. The worker
    /// past one of its limits ends the daemon once a pass of the watchdog's
    /// thread begun since the first such look has answered every event
    /// held, which a pass does first while the worker is stuck, since the
    /// exit would let a held one through; or once [`GRACE`] has passed from
    /// that pass's start without. A pass on at that look may have begun before
    /// it, while the worker was not yet stuck, so it does not count. At that
    /// moment the worker is read again: if it has done a piece of work since,
    /// or is no longer on the event it was on, it went on, and the daemon does
    /// too, watched afresh; unless it has passed another of the limits, which
    /// is then looked at in turn.
    fn look(&self, now: Instant, seen: &mut Option<Seen>) -> Look {
        if self.marked(&self.answering).is_some_and(|b| now.saturating_duration_since(b) >= self.stuck_after) {
            return Look::End(Stall::Watchdog);
        }
        let begun = self.begun.load(Ordering::SeqCst);
        let stalled = self.stalled(now);
        let Some(s) = seen else {
            *seen = stalled.map(|stall| Seen { begun, stall, pass_after: None });
            return Look::Wait;
        };
        let stall = s.stall.0;
        match stalled {
            Some(on) if on == s.stall => {}
            Some(other) if other.0 != stall => {
                *seen = Some(Seen { begun, stall: other, pass_after: None });
                return Look::Turned(stall, other.0);
            }
            _ => {
                *seen = None;
                return Look::WentOn(stall);
            }
        }
        if s.pass_after.is_none() && begun > s.begun {
            s.pass_after = Some(now);
        }
        let cleared = self.cleared.load(Ordering::SeqCst) > s.begun;
        if !cleared && s.pass_after.is_none_or(|at| now < at + GRACE) {
            return Look::Wait;
        }
        *seen = None;
        Look::End(stall)
    }

    /// Look over the worker, lineage and the watchdog's own thread until
    /// [`Watchdog::stop`], on a thread of its own, and end the daemon once one
    /// has passed its limit ([`Watchdog::look`]). What is done before the end
    /// may take a while, so the worker is read once more after it: one that
    /// went on keeps the daemon, unless it is past another limit by then,
    /// which ends it with what was done. Only counters are read here, never a lock, so
    /// no stall of the watchdog's, in an answer or for its lock, can hold this
    /// up: it still ends in the daemon's exit, and systemd starts it again.
    pub fn oversee(&self, mut o: impl Oversees) {
        let mut seen = None;
        while !self.stop.load(Ordering::Acquire) {
            std::thread::sleep(LOOK_EVERY.min(self.stuck_after / 4));
            o.each();
            match self.look(Instant::now(), &mut seen) {
                Look::Wait => {}
                Look::End(stall) => {
                    let was = self.stalled(Instant::now());
                    o.before(stall);
                    let ends = match self.stalled(Instant::now()) {
                        _ if stall == Stall::Watchdog => stall,
                        Some((other, _)) if other != stall => {
                            o.turned(stall, other);
                            other
                        }
                        on if on.is_some() && on == was => stall,
                        _ => {
                            o.went_on(stall);
                            continue;
                        }
                    };
                    o.end(ends);
                    return;
                }
                Look::WentOn(stall) => o.went_on(stall),
                Look::Turned(from, to) => o.turned(from, to),
            }
        }
    }

    /// The watchdog's thread begins a step now: its pass, a hold's
    /// question, or an answer.
    fn step(&self) {
        self.answering.store(self.mark(Instant::now()), Ordering::Release);
    }

    /// Answer every watch due by `now`, or every one while the worker is
    /// overdue, from the fail-closed path, but hold those the responder
    /// holds; answer each held until [`HOLD`] after its read, or every one,
    /// and every one put aside, once the worker is stuck, and then before any
    /// other, since an exit may follow. Then say when the next falls due. Each
    /// step is marked for the overseer ([`Watchdog::oversee`]), and the
    /// pass counted as it begins. Once the daemon is ending it takes no more,
    /// asked each time the lock is taken again: what waits is the end's to
    /// answer ([`Watchdog::answer_held`]), and one thread answers at a time.
    pub fn answer_due(&self, now: Instant, r: &impl Responder) -> Option<Instant> {
        let pass = self.begun.fetch_add(1, Ordering::SeqCst) + 1;
        let late = self.past(now, self.overdue_after());
        let stuck = self.stuck(now);
        self.overdue.store(late, Ordering::Release);
        self.step();
        let mut i = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let ending = || self.ending.load(Ordering::Acquire);
        // What is armed from here on is the next pass's, so that each ends.
        let upto = self.take_in(&mut i, true);
        let mut first = false;
        if stuck {
            while !ending()
                && let Some(key) = i.kept()
            {
                let Some(w) = i.remove(key) else { continue };
                (i, first) = self.answer(i, r, key, w, first);
            }
            self.cleared.store(pass, Ordering::SeqCst);
        }
        // The worker is read again for each, since what it can still answer
        // in time is its own to answer.
        while !ending()
            && let Some((&key, &w)) = i.by_due.first_key_value()
            && key.1 <= upto
            && (key.0 <= now || (late && self.past(now, self.overdue_after())))
        {
            if !stuck {
                drop(i);
                self.step();
                let hold = self.within_share(w, |w| r.hold(w) || (self.starting.load(Ordering::Acquire) && r.hold_at_start(w)));
                self.step();
                i = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if ending() {
                    break;
                }
                // Answered by the worker meanwhile, or taken by it.
                let Some(w) = i.remove(key) else { continue };
                if hold {
                    i.held.push((key, w));
                } else {
                    (i, first) = self.answer(i, r, key, w, first);
                }
            } else {
                i.remove(key);
                (i, first) = self.answer(i, r, key, w, first);
            }
        }
        while !ending()
            && let Some(n) = i.held.iter().position(|(_, w)| stuck || now >= w.read_at + HOLD)
        {
            let (key, w) = i.held.swap_remove(n);
            (i, first) = self.answer(i, r, key, w, first);
        }
        let held = i.held.iter().map(|(_, w)| w.read_at + HOLD).min();
        let next = i.by_due.first_key_value().map(|((due, _), _)| *due).into_iter().chain(held).min();
        drop(i);
        // Said with no lock held, in a way that never waits; still a step
        // of this thread's, which the overseer sees.
        if first {
            self.step();
            r.first_late();
        }
        self.answering.store(0, Ordering::Release);
        next
    }

    /// The daemon is about to let its groups go, which lets every open still
    /// waiting through: answer each held, each put aside, each past its due
    /// time, and during the start each that would be held, from the
    /// fail-closed path. One not due yet may be the developer's own, whom that
    /// path would refuse their own login, and is let go. Each opener is read
    /// once ([`Watch::last`]). The one the watchdog's thread is on is waited
    /// for, and it takes no other. Gives up at `until`, as where the lock is
    /// not free or that answer not done, the thread at it being the one that
    /// panicked.
    pub fn answer_held(&self, r: &impl Responder, until: Instant) {
        self.unswept.store(self.waiting.load(Ordering::Relaxed), Ordering::Release);
        self.ending.store(true, Ordering::Release);
        let mut i = loop {
            // Let go before the sleep: the watchdog needs it to say that its
            // answer is done.
            if let Some(g) = free(&self.inner).filter(|g| g.answering.is_none()) {
                break g;
            }
            if Instant::now() >= until {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        self.take_in(&mut i, false);
        let now = Instant::now();
        let starting = self.starting.load(Ordering::Acquire);
        let held = |w: &Watch| {
            let w = Watch { last: true, ..*w };
            r.hold(&w) || r.hold_at_start(&w)
        };
        let due = i.by_due.iter().filter(|(k, w)| k.0 <= now || (starting && held(w))).map(|(k, _)| *k);
        let mut all: VecDeque<Key> = i.held.iter().map(|(k, _)| *k).chain(i.aside.iter().copied()).chain(due).collect();
        // Those put aside before those due, since each is known to be a
        // session's and time may run out; and any put aside meanwhile.
        loop {
            self.unswept.store(all.len() as u64, Ordering::Release);
            let Some(key) = all.pop_front().or_else(|| i.aside.first().copied()) else { return };
            if Instant::now() >= until {
                let more = i.aside.iter().filter(|k| **k != key && !all.contains(k)).count();
                let left = usize::from(i.waits(key)) + all.iter().filter(|k| i.waits(**k)).count() + more;
                self.unswept.store(left as u64, Ordering::Release);
                return;
            }
            if let Some(w) = i.remove(key) {
                (i, _) = self.answer(i, r, key, Watch { last: true, ..w }, false);
            }
        }
    }

    /// Ask `ask` of a watch, told whether openers may be read again for it, and
    /// count what it took.
    fn within_share(&self, mut w: Watch, ask: impl FnOnce(&Watch) -> bool) -> bool {
        let share = || self.reread.lock().unwrap_or_else(PoisonError::into_inner);
        let began = Instant::now();
        w.brief = !share().free(began);
        let said = ask(&w);
        if !w.brief {
            share().answered(began, began.elapsed());
        }
        said
    }

    /// Answer one watch from the fail-closed path, taken out of the others by
    /// the caller, whose lock `i` is let go meanwhile and taken again: the
    /// worker is told it no longer waits, and closes its descriptor only once
    /// this is done ([`Watchdog::finish`]). With `first`, whether any was the
    /// first ever answered, which is said once the lock is let go.
    fn answer<'a>(&'a self, mut i: MutexGuard<'a, Inner>, r: &impl Responder, key: Key, w: Watch, first: bool) -> (MutexGuard<'a, Inner>, bool) {
        i.answering = Some(key);
        drop(i);
        self.step();
        let waited = w.read_at.elapsed();
        self.answered_early.fetch_add(u64::from(waited < self.deadline), Ordering::Relaxed);
        self.longest_wait.fetch_max(u64::try_from(waited.as_micros()).unwrap_or(u64::MAX), Ordering::Relaxed);
        let refused = self.within_share(w, |w| r.late(w));
        if !w.taken {
            r.release(w.fd);
        }
        if refused {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        let first = first | (self.answered.fetch_add(1, Ordering::Relaxed) == 0);
        self.step();
        let mut i = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        i.answering = None;
        self.answer_done.notify_all();
        (i, first)
    }

    /// Answer what falls due until [`Watchdog::stop`] or the daemon's end. Whether the worker,
    /// or this thread itself, has been on one step too long is for
    /// [`Watchdog::oversee`] to see, on a thread of its own.
    pub fn run(&self, r: &impl Responder) {
        calls::keep(&self.own_calls);
        let look = LOOK_EVERY.min(self.deadline / 4);
        while !self.stop.load(Ordering::Acquire) && !self.ending.load(Ordering::Acquire) {
            let now = Instant::now();
            let next = self.answer_due(now, r);
            // Under the `armed` lock, which `arm` wakes this under, so no
            // wake is lost: behind a worker overdue, anything armed since
            // is answered at once.
            let a = self.armed();
            let until = match next {
                _ if self.overdue.load(Ordering::Acquire) && a.count != a.seen => now,
                Some(due) => due.min(now + look),
                None => now + look,
            };
            let wait = until.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                let _ = self.wake.wait_timeout(a, wait).unwrap_or_else(PoisonError::into_inner);
            }
        }
    }

    /// The daemon's watchdog runs as long as it does; tests stop theirs.
    #[cfg(test)]
    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        let a = self.armed();
        self.wake.notify_all();
        drop(a);
    }

    /// Watches not yet answered, held ones included.
    #[cfg(test)]
    fn waiting(&self) -> usize {
        let i = self.inner();
        i.by_due.len() + i.held.len()
    }
}

/// The most processes whose late answers are kept by pid; past it, a late
/// answer counts for every process.
const LATE_KEPT: usize = 4096;

/// When the fail-closed path last answered an event of each process, on the
/// clock the process events connector's events carry, so that a session's
/// root counts as having run before its move only if an event of its own was
/// answered late, not one of any process on the machine.
#[derive(Debug, Default)]
pub struct LateAnswers {
    by_pid: Mutex<std::collections::HashMap<u32, u64>>,
    /// A late answer not kept by pid, the table full: it counts for all.
    overflow: AtomicU64,
}

impl LateAnswers {
    /// An event of the process `pid` answered late at `at`.
    pub fn note(&self, pid: u32, at: u64) {
        let mut m = self.by_pid.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= LATE_KEPT && !m.contains_key(&pid) {
            self.overflow.fetch_max(at, Ordering::AcqRel);
            return;
        }
        let e = m.entry(pid).or_insert(0);
        *e = (*e).max(at);
    }

    /// When an event of the process `pid` was last answered late, or one not
    /// kept by pid; 0 for never.
    pub fn last_for(&self, pid: u32) -> u64 {
        let own = self.by_pid.lock().unwrap_or_else(PoisonError::into_inner).get(&pid).copied().unwrap_or(0);
        own.max(self.overflow.load(Ordering::Acquire))
    }

    /// Forget what was answered before `before`.
    pub fn prune(&self, before: u64) {
        self.by_pid.lock().unwrap_or_else(PoisonError::into_inner).retain(|_, at| *at >= before);
        if self.overflow.load(Ordering::Acquire) < before {
            self.overflow.store(0, Ordering::Release);
        }
    }
}

/// The most fanotify groups [`Ending`] keeps.
const GROUPS: usize = 4;

/// The daemon's fanotify groups, let go before it ends.
pub struct Ending {
    groups: [AtomicI32; GROUPS],
    /// `/dev/null`, opened before any mark, to take each group's place.
    null: i32,
    /// What answers the events held, once there is a watchdog.
    answer: std::sync::OnceLock<Box<dyn Fn(Instant) + Send + Sync>>,
    /// What logs, once, what was left unsaid, and whether there was any.
    last_words: Mutex<Option<Box<dyn FnOnce() -> bool + Send>>>,
}

/// How long the events held are given to be answered before the groups are
/// let go all the same.
const LAST_ANSWERS: Duration = Duration::from_millis(100);

/// How long the log is given to be written, where there is something left to
/// say then ([`Ending::say_last`]).
const LAST_WORDS: Duration = Duration::from_millis(100);

impl Default for Ending {
    fn default() -> Ending {
        Ending::new()
    }
}

impl Ending {
    pub fn new() -> Ending {
        // SAFETY: a system call that returns a new descriptor or -1.
        let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        Ending { groups: std::array::from_fn(|_| AtomicI32::new(-1)), null, answer: std::sync::OnceLock::new(), last_words: Mutex::new(None) }
    }

    /// Have `answer`, given when it must be done by, run before the groups
    /// are let go ([`Watchdog::answer_held`]).
    pub fn answer_first(&self, answer: impl Fn(Instant) + Send + Sync + 'static) {
        let _ = self.answer.set(Box::new(answer));
    }

    /// Have `say` run after the last answers: it waits for nothing, and gives
    /// whether it logged anything ([`Watchdog::unswept`]).
    pub fn say_last(&self, say: impl FnOnce() -> bool + Send + 'static) {
        *self.last_words.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(say));
    }

    /// Say what is left to say, once, and give the time the log needs for it:
    /// none where nothing was said.
    fn last_words(&self) -> Duration {
        let last = free(&self.last_words).and_then(|mut l| l.take());
        if last.is_some_and(|last| last()) { LAST_WORDS } else { Duration::ZERO }
    }

    /// Answer the events held, on a thread of its own, waited for no longer
    /// than [`LAST_ANSWERS`]: the fail-closed path takes locks that a thread
    /// which panicked may hold for ever.
    fn answer_held(self: &std::sync::Arc<Ending>) {
        if self.answer.get().is_none() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let ending = std::sync::Arc::clone(self);
        let run = move || {
            if let Some(answer) = ending.answer.get() {
                answer(Instant::now() + LAST_ANSWERS);
            }
            let _ = tx.send(());
        };
        if std::thread::Builder::new().name("last-answers".into()).spawn(run).is_ok() {
            let _ = rx.recv_timeout(LAST_ANSWERS);
        }
    }

    /// Keep the group whose descriptor is `fd`; false if there is no room.
    pub fn keep(&self, fd: i32) -> bool {
        self.groups.iter().any(|g| g.compare_exchange(-1, fd, Ordering::AcqRel, Ordering::Acquire).is_ok())
    }

    /// Their descriptors, for a child to close before its program is loaded:
    /// while it holds one, the group outlives the daemon, and the child's own
    /// exec, and every open on the machine, would wait on it for ever.
    pub fn kept(&self) -> [i32; GROUPS] {
        std::array::from_fn(|n| self.groups[n].load(Ordering::Acquire))
    }

    /// Let every group kept go, each once.
    pub fn release(&self) {
        for g in &self.groups {
            let fd = g.swap(-1, Ordering::AcqRel);
            if fd < 0 {
                continue;
            }
            // SAFETY: this process's own descriptors: the group's is given
            // `/dev/null` in its place, or closed where that is not open.
            unsafe {
                if self.null < 0 || libc::dup2(self.null, fd) < 0 {
                    libc::close(fd);
                }
            }
        }
    }
}

/// End the daemon: every event held answered, then every group let go, then
/// `say` why, then `exit`.
/// The kernel answers every open still waiting once a group's file is
/// released (`fanotify_release`), and an exit alone releases it only when
/// the descriptor table the daemon's threads share goes, after the last
/// thread has ended (`do_exit`); a thread in an uninterruptible wait, as one
/// in a FUSE request its server never answers (`request_wait_answer`),
/// never ends, so the group, its marks and every open waiting on them would
/// outlive the exit, nobody reading. Its descriptor gone, the group's file
/// is released as soon as no call on it is under way. What remains: a
/// thread inside a call on the group holds its file until that call
/// returns; the reader waits in its read, which the exit's kill ends, and an
/// answer's write does not wait.
pub fn end_daemon(ending: &std::sync::Arc<Ending>, say: impl FnOnce(), exit: impl FnOnce()) {
    ending.answer_held();
    // For the log to be written, which a signal's end leaves no time for
    // later, with the worker still answering what it can.
    std::thread::sleep(ending.last_words());
    ending.release();
    say();
    exit();
}

/// End the daemon on a panic on any of its threads, as on a stall. A panic ends
/// only its own thread: a dead reader would leave every open on the machine
/// waiting while the rest look idle, and a dead overseer would take the stuck
/// exit away. So the hook, on the panicking thread, lets every group go, `say`s
/// what panicked and where, and calls `exit`, never writing to standard error
/// itself.
pub fn end_on_panic(ending: std::sync::Arc<Ending>, say: impl Fn(String) + Send + Sync + 'static, exit: impl Fn() + Send + Sync + 'static) {
    std::panic::set_hook(Box::new(move |info| {
        let text = format!("a thread {info}");
        if ends_the_daemon(&text) {
            end_daemon(&ending, || say(text), &exit);
        }
    }));
}

std::thread_local! {
    /// Whether this thread runs a part of the daemon it can do without, in
    /// [`contained`], and what panicked there last.
    static CONTAINED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CONTAINED_PANIC: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// What the panic hook does with a panic told as `text`: on a thread in
/// [`contained`], keeps the words for it and ends nothing, so the panic
/// unwinds to it; anywhere else, ends the daemon.
pub fn ends_the_daemon(text: &str) -> bool {
    if CONTAINED.get() {
        CONTAINED_PANIC.with(|p| *p.borrow_mut() = Some(text.to_owned()));
        false
    } else {
        true
    }
}

/// Run `f`, a part of the daemon it can do without, Guard's BPF layer, so
/// that a panic in it ends `f` alone, given as what panicked, and never the
/// daemon, whose fanotify groups go on refusing. The caller says it loudly and
/// goes on without that part.
pub fn contained<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    CONTAINED_PANIC.with(|p| p.borrow_mut().take());
    let before = CONTAINED.replace(true);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    CONTAINED.set(before);
    r.map_err(|_| CONTAINED_PANIC.with(|p| p.borrow_mut().take()).unwrap_or_else(|| "a thread panicked".to_owned()))
}

/// What the daemon's one signal thread does with a signal, which it waits
/// for from the start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnSignal {
    /// SIGTERM or SIGINT: the word withdrawn, every group let go, and the
    /// end the signal would have made, whether the start is over or not.
    Stop,
    /// SIGHUP once the worker runs: the consumers read again.
    Reload,
    /// SIGHUP before it does: kept, and asked once it runs.
    ReloadLater,
    Ignore,
}

/// [`OnSignal`] for `sig`, the worker running or not.
pub fn on_signal(sig: libc::c_int, worker_runs: bool) -> OnSignal {
    match sig {
        libc::SIGTERM | libc::SIGINT => OnSignal::Stop,
        libc::SIGHUP if worker_runs => OnSignal::Reload,
        libc::SIGHUP => OnSignal::ReloadLater,
        _ => OnSignal::Ignore,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// A panic in a part the daemon can do without, as its BPF layer's start,
    /// ends that part alone, its words given back, and the hook ends the daemon
    /// for no panic inside it; outside it, every panic still ends the daemon.
    /// The hook is not installed here, since it is the test process's own: its
    /// decision is asked as it would be, then the part panics. A stop ends the
    /// daemon whether its start is over or not, and a reload asked before the
    /// worker runs is kept for it.
    #[test]
    fn a_stop_ends_the_daemon_during_its_start_and_a_reload_waits_for_the_worker() {
        for runs in [false, true] {
            assert_eq!(on_signal(libc::SIGTERM, runs), OnSignal::Stop, "runs {runs}");
            assert_eq!(on_signal(libc::SIGINT, runs), OnSignal::Stop, "runs {runs}");
        }
        assert_eq!(on_signal(libc::SIGHUP, false), OnSignal::ReloadLater);
        assert_eq!(on_signal(libc::SIGHUP, true), OnSignal::Reload);
        assert_eq!(on_signal(libc::SIGUSR1, true), OnSignal::Ignore);
    }

    #[test]
    fn a_panic_in_a_part_the_daemon_can_do_without_ends_that_part_alone() {
        assert!(ends_the_daemon("a thread panicked at x"), "outside: the daemon ends");
        let r: Result<u32, String> = contained(|| {
            assert!(!ends_the_daemon("a thread panicked at sys.rs:157: BPF_MAP_TYPE_ARRAY"), "inside: it does not");
            panic!("the BPF layer's start");
        });
        assert_eq!(r, Err("a thread panicked at sys.rs:157: BPF_MAP_TYPE_ARRAY".to_owned()));
        assert!(ends_the_daemon("a thread panicked at y"), "after it, outside again");
        assert_eq!(contained(|| 7), Ok(7));
        let nested = contained(|| {
            let inner = contained(|| -> u32 { panic!("inner") });
            assert!(!ends_the_daemon("still inside the outer"));
            inner.is_err()
        });
        assert_eq!(nested, Ok(true), "a nested part restores the outer's mark");
    }

    /// Refuses the events of thread 1, holds and then refuses those of
    /// thread 3, as the daemon an open below a closed path, and keeps what
    /// it closed.
    #[derive(Default)]
    struct Fake {
        late: AtomicUsize,
        released: Mutex<Vec<i32>>,
    }

    impl Responder for Fake {
        fn hold(&self, w: &Watch) -> bool {
            w.tid == 3
        }
        fn hold_at_start(&self, w: &Watch) -> bool {
            w.tid == 1
        }
        fn late(&self, w: &Watch) -> bool {
            self.late.fetch_add(1, Ordering::Relaxed);
            matches!(w.tid, 1 | 3)
        }
        fn release(&self, fd: i32) {
            self.released.lock().unwrap().push(fd);
        }
        fn first_late(&self) {}
    }

    /// Late answers are kept by the process they were for: another
    /// process's says nothing of this one, the latest of its own counts, a
    /// table full makes any late answer count for every process, and old
    /// ones are forgotten.
    #[test]
    fn late_answers_are_kept_by_process() {
        let l = LateAnswers::default();
        assert_eq!(l.last_for(7), 0);
        l.note(7, 100);
        l.note(7, 50);
        l.note(8, 200);
        assert_eq!((l.last_for(7), l.last_for(8), l.last_for(9)), (100, 200, 0));
        l.prune(150);
        assert_eq!((l.last_for(7), l.last_for(8)), (0, 200));
        for pid in 0..LATE_KEPT as u32 + 10 {
            l.note(10_000 + pid, 300);
        }
        assert_eq!(l.last_for(9), 300, "the table full: it counts for all");
        l.prune(400);
        assert_eq!(l.last_for(9), 0, "and is forgotten too");
    }

    #[test]
    fn the_worker_answers_in_time_and_the_watchdog_after_the_deadline() {
        let d = Watchdog::new(Duration::from_millis(100));
        let r = Fake::default();
        let t0 = Instant::now();
        let a = d.arm(Watch::new(10, 1, 0, t0));
        let b = d.arm(Watch::new(11, 2, 0, t0));
        // The worker takes and answers a in time.
        assert_eq!(d.take(a), Some(10));
        let mut sent = false;
        assert!(d.finish(a, || sent = true));
        assert!(sent);
        // Nothing is due yet.
        assert_eq!(d.answer_due(t0 + Duration::from_millis(50), &r), Some(b.0));
        // b passes its deadline untaken: the watchdog answers and closes it.
        assert_eq!(d.answer_due(t0 + Duration::from_millis(100), &r), None);
        assert_eq!(r.late.load(Ordering::Relaxed), 1);
        assert_eq!(*r.released.lock().unwrap(), vec![11]);
        assert_eq!(d.refused.load(Ordering::Relaxed), 0, "pid 2 was let through");
        // The worker reaches b too late: no second answer, no descriptor.
        assert_eq!(d.take(b), None);
        assert!(!d.finish(b, || panic!("answered twice")));
        assert_eq!(d.answered.load(Ordering::Relaxed), 1);
    }

    /// Processes that each open their next file as soon as the last is
    /// answered, as a script's start does, each late answer taking a while:
    /// what the fail-closed path and the worker do of a flood.
    struct Busy {
        dog: Arc<Watchdog>,
        /// What the reader hands the worker.
        queue: std::sync::mpsc::Sender<(Key, u32)>,
        /// Between an answer's start and its end.
        during: Box<dyn Fn() + Send + Sync>,
    }

    impl Busy {
        fn open(&self, tid: u32) {
            let key = self.dog.arm(Watch::new(-1, tid, 0, Instant::now()));
            let _ = self.queue.send((key, tid));
        }
    }

    impl Responder for Busy {
        fn late(&self, w: &Watch) -> bool {
            (self.during)();
            self.open(w.tid);
            false
        }
        fn release(&self, _fd: i32) {}
        fn first_late(&self) {}
    }

    /// The worker asks for an event while the watchdog is on an answer: it
    /// is told at once, not once every event that is due has been answered.
    #[test]
    fn the_worker_waits_for_none_of_the_watchdogs_answers() {
        let dog = Arc::new(Watchdog::new(Duration::from_millis(1)));
        let (queue, asked) = std::sync::mpsc::channel();
        let (on, answering) = std::sync::mpsc::channel::<()>();
        let (told, went) = std::sync::mpsc::sync_channel::<bool>(4);
        let went = Mutex::new(went);
        let on = Mutex::new(Some(on));
        // The first answer waits for the worker to have asked and been told.
        let waited = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&waited);
        let r = Busy {
            dog: Arc::clone(&dog),
            queue,
            during: Box::new(move || {
                if let Some(on) = on.lock().unwrap().take() {
                    on.send(()).unwrap();
                    *kept.lock().unwrap() = Some(went.lock().unwrap().recv_timeout(Duration::from_secs(20)));
                }
            }),
        };
        for tid in 1..=3 {
            r.open(tid);
        }
        std::thread::sleep(Duration::from_millis(5));
        std::thread::scope(|s| {
            s.spawn(|| dog.answer_due(Instant::now(), &r));
            answering.recv().unwrap();
            let last = asked.iter().nth(2).unwrap().0;
            let took = dog.take(last);
            let waits = dog.still_waiting(last);
            let _ = told.send(took.is_some() && waits);
        });
        assert_eq!(*waited.lock().unwrap(), Some(Ok(true)), "the worker was told while the watchdog was on its first answer");
    }

    /// Whether an event may be held is asked with no lock held too, since it
    /// reads `/proc`: the worker is told meanwhile what still waits.
    #[test]
    fn the_worker_waits_for_no_question_of_a_hold() {
        struct Asks(Arc<Watchdog>, Mutex<Vec<bool>>);
        impl Responder for Asks {
            fn hold(&self, _w: &Watch) -> bool {
                let (dog, (told, went)) = (Arc::clone(&self.0), std::sync::mpsc::channel());
                std::thread::spawn(move || told.send(dog.still_waiting((Instant::now(), 0))));
                self.1.lock().unwrap().push(went.recv_timeout(Duration::from_secs(20)).is_ok());
                false
            }
            fn late(&self, _w: &Watch) -> bool {
                false
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        let dog = Arc::new(Watchdog::new(Duration::ZERO));
        let r = Asks(Arc::clone(&dog), Mutex::default());
        dog.arm(Watch::new(-1, 1, 0, Instant::now()));
        dog.answer_due(Instant::now(), &r);
        assert_eq!(*r.1.lock().unwrap(), [true]);
        assert_eq!(dog.answered.load(Ordering::Relaxed), 1);
    }

    /// A pass behind an overdue worker answers what was armed as it began,
    /// though each answer brings another event and the worker asks for one
    /// meanwhile, which puts it among those that wait; the rest is the next
    /// pass's, begun with its step told and the ending looked at again. On a
    /// thread of its own, since an answer given under the lock would wait for
    /// the worker for ever.
    #[test]
    fn a_pass_ends_though_each_answer_brings_an_event() {
        let (tx, passes) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let dog = Arc::new(Watchdog::new(Duration::from_secs(600)));
            let (queue, _asked) = std::sync::mpsc::channel();
            let (worker, answers) = (Arc::clone(&dog), AtomicU64::new(0));
            let r = Busy {
                dog: Arc::clone(&dog),
                queue,
                during: Box::new(move || {
                    assert!(answers.fetch_add(1, Ordering::Relaxed) < 100, "a pass without end");
                    worker.take((Instant::now(), u64::MAX));
                }),
            };
            let began = Instant::now();
            dog.begin(began);
            for tid in 1..=5 {
                r.open(tid);
            }
            let now = began + dog.overdue_after();
            for _ in 0..3 {
                dog.answer_due(now, &r);
                tx.send((dog.answered.load(Ordering::Relaxed), dog.waiting())).unwrap();
            }
        });
        for pass in 1..=3 {
            assert_eq!(passes.recv_timeout(Duration::from_secs(60)), Ok((5 * pass, 5)), "pass {pass}, which ends and holds no lock at an answer");
        }
    }

    /// While the watchdog answers an event the worker has, the worker's own
    /// answer, after which it closes the event's descriptor, waits for that
    /// one to be done and is not sent; so does the end's last sweep, for as
    /// long as it is given, since the groups are let go after it. A pass
    /// takes only what was armed as it began, so that it ends though each
    /// answer brings another event.
    #[test]
    fn an_answer_under_way_is_waited_for() {
        let dog = Arc::new(Watchdog::new(Duration::ZERO));
        let (queue, asked) = std::sync::mpsc::channel();
        let (on, answering) = std::sync::mpsc::channel::<()>();
        let (go, may_end) = std::sync::mpsc::channel::<()>();
        let (on, may_end) = (Mutex::new(on), Mutex::new(may_end));
        let done = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&done);
        let r = Busy {
            dog: Arc::clone(&dog),
            queue,
            during: Box::new(move || {
                on.lock().unwrap().send(()).unwrap();
                may_end.lock().unwrap().recv().unwrap();
                ended.store(true, Ordering::Release);
            }),
        };
        r.open(1);
        let key = asked.recv().unwrap().0;
        assert!(dog.take(key).is_some());
        std::thread::scope(|s| {
            s.spawn(|| dog.answer_due(Instant::now(), &r));
            answering.recv().unwrap();
            assert!(!dog.still_waiting(key));
            // The end's sweep gives up in its time, and takes nothing.
            dog.answer_held(&r, Instant::now() + Duration::from_millis(5));
            let sweep = s.spawn(|| {
                dog.answer_held(&r, Instant::now() + Duration::from_secs(600));
                done.load(Ordering::Acquire)
            });
            let worker = s.spawn(|| (dog.finish(key, || panic!("answered twice")), done.load(Ordering::Acquire)));
            std::thread::sleep(Duration::from_millis(50));
            go.send(()).unwrap();
            // For the event the answer brought, which the sweep finds due.
            go.send(()).unwrap();
            assert_eq!(worker.join().unwrap(), (false, true));
            assert!(sweep.join().unwrap(), "swept while an answer was under way");
        });
        assert_eq!((dog.answered.load(Ordering::Relaxed), dog.waiting(), dog.waiting.load(Ordering::Relaxed)), (2, 1, 1), "the event the last brought came after the sweep began");
    }

    /// While the end's sweep waits for the watchdog's answer it holds no lock
    /// as it sleeps, or the watchdog could not say that its answer is done, and
    /// the sweep would give up with an event held, which the end lets through.
    #[test]
    fn the_ends_sweep_waits_with_the_lock_free() {
        let dog = Arc::new(Watchdog::new(Duration::ZERO));
        let (queue, _asked) = std::sync::mpsc::channel();
        let (on, answering) = std::sync::mpsc::channel::<()>();
        let (go, may_end) = std::sync::mpsc::channel::<()>();
        let (on, may_end) = (Mutex::new(on), Mutex::new(may_end));
        let r = Busy {
            dog: Arc::clone(&dog),
            queue,
            during: Box::new(move || {
                let _ = on.lock().unwrap().send(());
                let _ = may_end.lock().unwrap().recv();
            }),
        };
        let held = (Instant::now(), u64::MAX);
        dog.inner().held.push((held, Watch::new(-1, 2, 0, Instant::now())));
        dog.waiting.fetch_add(1, Ordering::Relaxed);
        r.open(1);
        std::thread::scope(|s| {
            s.spawn(|| dog.answer_due(Instant::now(), &r));
            answering.recv().unwrap();
            let sweep = s.spawn(|| dog.answer_held(&r, Instant::now() + Duration::from_secs(600)));
            while !dog.ending.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            let looks = 200;
            let found = (0..looks)
                .filter(|_| {
                    std::thread::sleep(Duration::from_micros(500));
                    free(&dog.inner).is_some()
                })
                .count();
            drop(go);
            sweep.join().unwrap();
            assert!(found > looks / 2, "its lock free at {found} looks of {looks}");
        });
        assert!(!dog.still_waiting(held), "the one held is answered");
    }

    /// The end's sweep answers what is held and what is past its due time by
    /// then, but nothing else, though its worker is overdue: it may be the
    /// developer's own. And it stops at its limit.
    #[test]
    fn the_ends_sweep_answers_what_is_due_within_its_limit() {
        let long = Duration::from_secs(600);
        let r = Fake::default();
        let t0 = Instant::now();
        let d = Watchdog::new(long);
        let kept = d.arm(Watch::new(50, 3, 0, t0));
        d.inner().held.push(((t0, u64::MAX), Watch::new(51, 3, 0, t0)));
        d.inner().by_due.insert((t0, 0), Watch::new(52, 2, 0, t0));
        d.answer_held(&r, Instant::now() + long);
        assert_eq!(*r.released.lock().unwrap(), [51, 52], "what is held first");
        assert!(d.still_waiting(kept));
        let d = Watchdog::new(long);
        let behind = d.arm(Watch::new(53, 2, 0, t0));
        d.begin(t0);
        // Its worker overdue at once, and its event due in ten minutes still.
        let d = Watchdog { deadline: Duration::ZERO, ..d };
        d.answer_held(&r, Instant::now() + long);
        assert!(d.still_waiting(behind) && r.released.lock().unwrap().len() == 2);

        struct Slow(AtomicUsize);
        impl Responder for Slow {
            fn late(&self, _w: &Watch) -> bool {
                self.0.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(30));
                true
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        let (d, slow) = (Watchdog::new(Duration::ZERO), Slow(AtomicUsize::new(0)));
        for fd in 60..70 {
            d.arm(Watch::new(fd, 2, 0, t0));
        }
        d.answer_held(&slow, Instant::now() + Duration::from_millis(20));
        assert!(slow.0.load(Ordering::Relaxed) <= 1, "each takes longer than its limit");
    }

    /// Once the daemon is ending the watchdog's thread takes no more, wherever
    /// its pass is, so that one thread answers at a time, which an event's
    /// worker can wait for; and the sweep misses nothing.
    #[test]
    fn a_pass_stops_once_the_daemon_is_ending() {
        /// Ends the daemon from the pass's first question or answer, and waits
        /// until the sweep is on its first, or for the pass's own to end.
        struct Ends {
            dog: Arc<Watchdog>,
            at_hold: bool,
            ends: AtomicBool,
            sweeping: AtomicBool,
            pass: std::thread::ThreadId,
            by_pass: AtomicUsize,
            all: AtomicUsize,
            go: AtomicBool,
        }
        impl Ends {
            fn end(&self) {
                self.ends.store(true, Ordering::Release);
                let on = || if self.at_hold { self.sweeping.load(Ordering::Acquire) } else { self.dog.ending.load(Ordering::Acquire) };
                while !on() {
                    std::thread::yield_now();
                }
            }
        }
        impl Responder for Ends {
            fn hold(&self, _w: &Watch) -> bool {
                if self.at_hold && !self.ends.load(Ordering::Acquire) {
                    self.end();
                }
                false
            }
            fn late(&self, _w: &Watch) -> bool {
                self.all.fetch_add(1, Ordering::AcqRel);
                if std::thread::current().id() == self.pass {
                    self.by_pass.fetch_add(1, Ordering::AcqRel);
                    if !self.ends.load(Ordering::Acquire) {
                        self.end();
                    }
                } else {
                    self.sweeping.store(true, Ordering::Release);
                    while !self.go.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                }
                true
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        let long = Duration::from_secs(600);
        let cases = [
            ("asking of a hold", true, false, false),
            ("on one due", false, false, false),
            ("on one due, the worker stuck", false, false, true),
            ("on one held too long", false, true, false),
            ("on one held, the worker stuck", false, true, true),
        ];
        for (what, at_hold, held, stuck) in cases {
            let now = Instant::now();
            let dog = Arc::new(Watchdog::with_stuck(Duration::ZERO, if stuck { Duration::ZERO } else { long }));
            for fd in 1..=3 {
                // Beside a question, one held, which the sweep is on first.
                if held || (at_hold && fd == 1) {
                    dog.inner().held.push(((now, u64::MAX - fd), Watch::new(-1, 2, 0, now)));
                    dog.waiting.fetch_add(1, Ordering::Relaxed);
                } else {
                    dog.arm(Watch::new(-1, 2, 0, now));
                }
            }
            if stuck {
                dog.begin(now);
            }
            let at = if held && !stuck { now + HOLD } else { Instant::now() };
            let r = Ends {
                dog: Arc::clone(&dog),
                at_hold,
                ends: AtomicBool::new(false),
                sweeping: AtomicBool::new(false),
                pass: std::thread::current().id(),
                by_pass: AtomicUsize::new(0),
                all: AtomicUsize::new(0),
                go: AtomicBool::new(false),
            };
            std::thread::scope(|s| {
                s.spawn(|| {
                    while !r.ends.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    dog.answer_held(&r, Instant::now() + long);
                });
                dog.answer_due(at, &r);
                let by_pass = r.by_pass.load(Ordering::Acquire);
                let told = !at_hold || dog.inner().answering.is_some();
                r.go.store(true, Ordering::Release);
                assert_eq!((by_pass, told), (usize::from(!at_hold), true), "{what}: one answers, and its event is told of");
            });
            assert_eq!((r.all.load(Ordering::Acquire), dog.waiting(), dog.waiting.load(Ordering::Relaxed)), (3, 0, 0), "{what}: each answered once");
        }
    }

    /// The watchdog's thread is done once the daemon is ending.
    #[test]
    fn the_watchdogs_thread_ends_with_the_daemon() {
        let d = Watchdog::new(Duration::from_millis(20));
        let r = Fake::default();
        std::thread::scope(|s| {
            let dog = s.spawn(|| d.run(&r));
            d.answer_held(&r, Instant::now() + Duration::from_secs(600));
            let began = Instant::now();
            while !dog.is_finished() && began.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let ended = dog.is_finished();
            d.stop();
            assert!(ended);
        });
    }

    /// A lock is had where it is free, though a thread panicked with it, and
    /// is never waited for.
    #[test]
    fn a_lock_that_is_not_free_is_not_waited_for() {
        let m = Arc::new(Mutex::new(7));
        let g = m.lock().unwrap();
        let ((tx, rx), other) = (std::sync::mpsc::channel(), Arc::clone(&m));
        std::thread::spawn(move || tx.send(free(&other).is_none()));
        assert_eq!(rx.recv_timeout(Duration::from_secs(60)), Ok(true));
        drop(g);
        assert_eq!(free(&m).as_deref(), Some(&7));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = m.lock().unwrap();
            std::panic::resume_unwind(Box::new(()));
        }));
        assert!(m.is_poisoned() && free(&m).is_some());
    }

    /// The standstill of a flood of scripts: the worker is a little slow
    /// once, so every open is answered late, each answer brings the next
    /// open, and the watchdog is never done. The worker still gets its turns.
    #[test]
    fn a_flood_of_opens_never_keeps_the_worker_from_its_turn() {
        let dog = Arc::new(Watchdog::new(Duration::from_millis(20)));
        let (queue, asked) = std::sync::mpsc::channel::<(Key, u32)>();
        let r = Busy { dog: Arc::clone(&dog), queue, during: Box::new(|| std::thread::sleep(Duration::from_millis(1))) };
        for tid in 1..=200 {
            r.open(tid);
        }
        let turns = AtomicUsize::new(0);
        const ANSWERS: u64 = 3000;
        const TURNS: usize = 1000;
        std::thread::scope(|s| {
            s.spawn(|| dog.run(&r));
            std::thread::sleep(Duration::from_millis(40));
            while dog.answered.load(Ordering::Relaxed) < ANSWERS && turns.load(Ordering::Relaxed) < TURNS {
                let Ok((key, tid)) = asked.recv_timeout(Duration::from_millis(50)) else { continue };
                dog.begin(Instant::now());
                if dog.take(key).is_some() && dog.still_waiting(key) && dog.finish(key, || ()) {
                    r.open(tid);
                }
                dog.end();
                turns.fetch_add(1, Ordering::Relaxed);
            }
            dog.stop();
        });
        let turns = turns.load(Ordering::Relaxed);
        let answers = dog.answered.load(Ordering::Relaxed);
        assert!(answers > 0 && turns >= TURNS, "{turns} turns of the worker's in {answers} of the watchdog's answers");
    }

    /// The worker can ask whether the event it is on still waits for its
    /// answer: not once the watchdog has answered it, and a held one still
    /// does until its hold.
    #[test]
    fn the_worker_can_ask_whether_its_event_still_waits() {
        let d = Watchdog::new(Duration::from_millis(100));
        let r = Fake::default();
        let t0 = Instant::now();
        let a = d.arm(Watch::new(70, 2, 0, t0));
        let held = d.arm(Watch::new(71, 3, 0, t0));
        d.take(a);
        assert!(d.still_waiting(a) && d.still_waiting(held));
        d.answer_due(t0 + Duration::from_millis(100), &r);
        assert!(!d.still_waiting(a), "answered by the watchdog");
        assert!(d.still_waiting(held), "held for the worker");
        assert!(d.finish(held, || ()));
        assert!(!d.still_waiting(held), "answered by the worker");
    }

    #[test]
    fn a_taken_event_answered_late_is_left_for_the_worker_to_close() {
        let d = Watchdog::new(Duration::from_millis(100));
        let r = Fake::default();
        let t0 = Instant::now();
        let a = d.arm(Watch::new(20, 1, 0, t0));
        assert_eq!(d.take(a), Some(20));
        d.answer_due(t0 + Duration::from_millis(150), &r);
        assert!(r.released.lock().unwrap().is_empty(), "the worker still holds it");
        assert_eq!(d.refused.load(Ordering::Relaxed), 1);
        assert!(!d.finish(a, || panic!("answered twice")));
    }

    /// An open the worker took and put aside is taken again with the same
    /// descriptor, and answered once; its deadline still stands meanwhile,
    /// and once the watchdog has answered it there is nothing to take, the
    /// descriptor left to the worker.
    #[test]
    fn an_open_put_aside_is_taken_again_or_answered_at_its_deadline() {
        let d = Watchdog::new(Duration::from_millis(100));
        let r = Fake::default();
        let t0 = Instant::now();
        let a = d.arm(Watch::new(20, 1, 0, t0));
        let b = d.arm(Watch::new(21, 1, 0, t0));
        for k in [a, b] {
            d.begin(t0);
            assert!(d.take(k).is_some() && d.put_aside(k));
            d.end();
        }
        d.answer_due(t0 + Duration::from_millis(99), &r);
        assert_eq!((d.take_back(a), d.still_waiting(a)), (Some(20), true));
        let mut sent = 0;
        assert!(d.finish(a, || sent += 1) && !d.finish(a, || sent += 1) && sent == 1);
        d.answer_due(t0 + Duration::from_millis(100), &r);
        assert_eq!((d.refused.load(Ordering::Relaxed), d.put_aside(b), d.take_back(b)), (1, false, None));
        assert!(r.released.lock().unwrap().is_empty(), "the worker's to close");
    }

    /// One put aside is the worker's to answer, so an exit would let it
    /// through: it is answered with those held once the worker is stuck, and
    /// as the daemon ends, though it is not due. One taken back is not, nor
    /// one never put aside.
    #[test]
    fn an_open_put_aside_is_answered_before_an_exit() {
        for ends in [false, true] {
            let d = Watchdog::new(Duration::from_secs(600));
            let r = Fake::default();
            let t0 = Instant::now();
            d.lineage_at(1, t0);
            let [aside, back, never] = [40, 41, 42].map(|fd| d.arm(Watch::new(fd, 1, 0, t0)));
            for k in [aside, back] {
                assert!(d.take(k).is_some() && d.put_aside(k));
            }
            assert_eq!(d.take_back(back), Some(41));
            d.answer_due(t0 + Duration::from_secs(1), &r);
            assert_eq!(d.waiting(), 3, "none is due, and nothing is stuck");
            if ends {
                d.answer_held(&r, Instant::now() + Duration::from_secs(60));
                assert!(d.ending());
            } else {
                d.answer_due(t0 + MOST, &r);
            }
            assert_eq!([aside, back, never].map(|k| d.still_waiting(k)), [false, true, true], "ends: {ends}");
            assert_eq!((d.refused.load(Ordering::Relaxed), d.waiting.load(Ordering::Relaxed), d.take_back(aside)), (1, 2, None));
            assert!(r.released.lock().unwrap().is_empty(), "the worker's to close");
        }
    }

    /// The end's sweep answers one put aside before any that is only due,
    /// since its time may run out.
    #[test]
    fn the_ends_sweep_answers_those_put_aside_before_those_due() {
        #[derive(Default)]
        struct Order(Mutex<Vec<u32>>);
        impl Responder for Order {
            fn late(&self, w: &Watch) -> bool {
                self.0.lock().unwrap().push(w.tid);
                true
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        let d = Watchdog::new(Duration::from_millis(1));
        let now = Instant::now();
        d.arm(Watch::new(-1, 1, 0, now));
        let aside = d.arm(Watch::new(-1, 2, 0, now + Duration::from_secs(600)));
        assert!(d.take(aside).is_some() && d.put_aside(aside));
        std::thread::sleep(Duration::from_millis(5));
        let r = Order::default();
        d.answer_held(&r, Instant::now() + Duration::from_secs(60));
        assert_eq!(*r.0.lock().unwrap(), [2, 1]);
    }

    /// One the worker puts aside while the end's sweep answers another is
    /// answered by that sweep too.
    #[test]
    fn an_open_put_aside_during_the_ends_sweep_is_answered() {
        let dog = Arc::new(Watchdog::new(Duration::from_secs(600)));
        let (queue, asked) = std::sync::mpsc::channel();
        let (worker, second) = (Arc::clone(&dog), Arc::new(Mutex::new(None::<Key>)));
        let puts = Arc::clone(&second);
        let r = Busy {
            dog: Arc::clone(&dog),
            queue,
            during: Box::new(move || {
                if let Some(k) = puts.lock().unwrap().take() {
                    assert!(worker.put_aside(k));
                }
            }),
        };
        for tid in 1..=2 {
            r.open(tid);
        }
        let [a, b] = [asked.recv().unwrap().0, asked.recv().unwrap().0];
        assert!(dog.take(a).is_some() && dog.take(b).is_some() && dog.put_aside(a));
        *second.lock().unwrap() = Some(b);
        dog.answer_held(&r, Instant::now() + Duration::from_secs(60));
        assert_eq!((dog.still_waiting(a), dog.still_waiting(b), dog.answered.load(Ordering::Relaxed)), (false, false, 2));
    }

    /// The watchdog reads an event's descriptor as it answers it, with its
    /// lock let go: the worker, which closes that of one put aside, is told
    /// that it was answered only once the answer is done.
    #[test]
    fn one_put_aside_is_the_workers_to_close_only_once_it_is_answered() {
        for back in [false, true] {
            let dog = Arc::new(Watchdog::new(Duration::ZERO));
            let (queue, asked) = std::sync::mpsc::channel();
            let (on, answering) = std::sync::mpsc::channel::<()>();
            let (go, may_end) = std::sync::mpsc::channel::<()>();
            let (on, may_end) = (Mutex::new(on), Mutex::new(may_end));
            let done = Arc::new(AtomicBool::new(false));
            let ended = Arc::clone(&done);
            let r = Busy {
                dog: Arc::clone(&dog),
                queue,
                during: Box::new(move || {
                    on.lock().unwrap().send(()).unwrap();
                    may_end.lock().unwrap().recv().unwrap();
                    ended.store(true, Ordering::Release);
                }),
            };
            r.open(1);
            let key = asked.recv().unwrap().0;
            assert!(dog.take(key).is_some() && dog.put_aside(key));
            std::thread::scope(|s| {
                s.spawn(|| dog.answer_due(Instant::now(), &r));
                answering.recv().unwrap();
                let worker = s.spawn(|| {
                    let answered = if back { dog.take_back(key).is_none() } else { !dog.put_aside(key) };
                    (answered, done.load(Ordering::Acquire))
                });
                std::thread::sleep(Duration::from_millis(50));
                go.send(()).unwrap();
                assert_eq!(worker.join().unwrap(), (true, true), "told while the answer was under way");
            });
        }
    }

    #[test]
    fn behind_a_worker_overdue_every_event_is_answered_at_once() {
        let d = Watchdog::new(Duration::from_millis(1_000));
        let r = Fake::default();
        let t0 = Instant::now();
        let held = d.arm(Watch::new(30, 2, 0, t0));
        d.take(held);
        d.begin(t0);
        let behind: Vec<Key> = (0..3).map(|n| d.arm(Watch::new(31 + n, 2, 0, t0))).collect();
        // Not yet half the deadline: nothing is answered.
        d.answer_due(t0 + Duration::from_millis(400), &r);
        assert_eq!(d.waiting(), 4);
        // Past it: all four, the held one too, long before their due time.
        d.answer_due(t0 + Duration::from_millis(500), &r);
        assert_eq!(d.waiting(), 0);
        assert_eq!(*r.released.lock().unwrap(), vec![31, 32, 33]);
        for k in behind {
            assert_eq!(d.take(k), None);
        }
        assert!(!d.stuck(t0 + Duration::from_secs(29)));
        assert!(d.stuck(t0 + STUCK));
        d.end();
        assert!(!d.stuck(t0 + STUCK));
    }

    /// An open the fail-closed path would refuse only for a closed path is
    /// not answered at its deadline: the worker may still take and answer
    /// it until the hold; one it never reaches is refused then.
    #[test]
    fn an_open_refused_only_for_a_closed_path_waits_for_the_worker_until_the_hold() {
        let d = Watchdog::new(Duration::from_millis(100));
        let r = Fake::default();
        let t0 = Instant::now();
        let a = d.arm(Watch::new(50, 3, 0, t0));
        let b = d.arm(Watch::new(51, 3, 0, t0));
        let c = d.arm(Watch::new(52, 2, 0, t0));
        // Past the deadline: c is answered, a and b are held.
        assert_eq!(d.answer_due(t0 + Duration::from_millis(100), &r), Some(t0 + HOLD));
        assert_eq!((r.late.load(Ordering::Relaxed), d.waiting()), (1, 2));
        assert_eq!(d.take(c), None);
        // The worker reaches a within the hold, and its answer is the one sent.
        assert_eq!(d.take(a), Some(50));
        let mut sent = false;
        assert!(d.finish(a, || sent = true));
        assert!(sent);
        // b, never taken, is refused at the hold and its descriptor closed.
        assert_eq!(d.answer_due(t0 + HOLD - Duration::from_millis(1), &r), Some(t0 + HOLD));
        assert_eq!(d.waiting(), 1);
        assert_eq!(d.answer_due(t0 + HOLD, &r), None);
        assert_eq!((r.late.load(Ordering::Relaxed), d.refused.load(Ordering::Relaxed)), (2, 1));
        assert_eq!(*r.released.lock().unwrap(), vec![52, 51]);
        assert_eq!(d.take(b), None);
        assert!(!d.finish(b, || panic!("answered twice")));
    }

    /// Behind a worker overdue, such an open still waits for the hold;
    /// once the worker is stuck, it is answered at once, before the exit.
    #[test]
    fn a_held_open_waits_behind_an_overdue_worker_but_not_a_stuck_one() {
        let d = Watchdog::new(Duration::from_millis(1_000));
        let r = Fake::default();
        let t0 = Instant::now();
        let busy = d.arm(Watch::new(60, 2, 0, t0));
        d.take(busy);
        d.begin(t0);
        d.arm(Watch::new(61, 3, 0, t0));
        d.arm(Watch::new(62, 2, 0, t0));
        d.answer_due(t0 + Duration::from_millis(500), &r);
        assert_eq!(d.waiting(), 1, "only the closed path's open waits");
        let later = d.arm(Watch::new(63, 3, 0, t0 + Duration::from_secs(25)));
        assert_eq!(d.answer_due(t0 + Duration::from_secs(26), &r), Some(t0 + Duration::from_secs(25) + HOLD));
        assert_eq!(d.waiting(), 1, "61 refused at its hold; 63 held");
        assert_eq!(d.answer_due(t0 + STUCK, &r), None);
        assert_eq!(d.waiting(), 0);
        assert_eq!(d.take(later), None);
        assert_eq!(d.refused.load(Ordering::Relaxed), 2, "61 and 63");
    }

    /// One fanotify event as the reader reads it: the daemon's own, or
    /// another process's.
    #[derive(Clone, Copy, Debug)]
    enum Ev {
        Own,
        Other(i32),
    }

    /// The fail-closed path whose answer needs the reader, as a late open's
    /// did when its access was read through `/proc/PID/exe`: another
    /// process's open reaches the reader first, then the daemon's own open,
    /// which only the reader answers. The kernel would wait for ever; this
    /// waits two seconds, then says it gave up.
    struct NeedsReader {
        queue: Mutex<std::sync::mpsc::Sender<Ev>>,
        own_answered: Mutex<std::sync::mpsc::Receiver<()>>,
        gave_up: AtomicBool,
    }

    impl Responder for NeedsReader {
        fn late(&self, _w: &Watch) -> bool {
            let q = self.queue.lock().unwrap();
            q.send(Ev::Other(99)).unwrap();
            q.send(Ev::Own).unwrap();
            drop(q);
            if self.own_answered.lock().unwrap().recv_timeout(Duration::from_secs(2)).is_err() {
                self.gave_up.store(true, Ordering::Release);
            }
            false
        }
        fn release(&self, _fd: i32) {}
        fn first_late(&self) {}
    }

    /// The hang of `selfprotect`'s polkit late case: the watchdog answered a late open while it held its lock,
    /// the answer raised the daemon's own event, and the reader, which alone
    /// answers that, waited for the same lock to arm the event before it.
    /// The reader never waits on the watchdog's answering, so the daemon's
    /// own events are answered whatever the watchdog is doing.
    #[test]
    fn a_late_answer_that_needs_the_reader_never_waits_for_it() {
        let d = Arc::new(Watchdog::new(Duration::from_millis(100)));
        let (qtx, qrx) = std::sync::mpsc::channel::<Ev>();
        let (own_tx, own_rx) = std::sync::mpsc::channel::<()>();
        let r = Arc::new(NeedsReader { queue: Mutex::new(qtx), own_answered: Mutex::new(own_rx), gave_up: AtomicBool::new(false) });
        // The reader, as the daemon's: its own event answered at once, any
        // other armed.
        let armed = Arc::new(AtomicBool::new(false));
        let reader = {
            let (d, armed) = (Arc::clone(&d), Arc::clone(&armed));
            std::thread::spawn(move || {
                for ev in qrx {
                    match ev {
                        Ev::Own => {
                            let _ = own_tx.send(());
                        }
                        Ev::Other(fd) => {
                            d.arm(Watch::new(fd, 2, 0, Instant::now()));
                            armed.store(true, Ordering::Release);
                        }
                    }
                }
            })
        };
        // One late open, already due.
        d.arm(Watch::new(10, 1, 0, Instant::now() - Duration::from_secs(1)));
        let dog = {
            let (d, r) = (Arc::clone(&d), Arc::clone(&r));
            std::thread::spawn(move || d.run(&*r))
        };
        let start = Instant::now();
        while !r.gave_up.load(Ordering::Acquire) && !armed.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(50));
        let (gave_up, was_armed) = (r.gave_up.load(Ordering::Acquire), armed.load(Ordering::Acquire));
        d.stop();
        dog.join().unwrap();
        drop(r);
        reader.join().unwrap();
        assert!(!gave_up, "the watchdog, answering, waited for the reader, which waited for the watchdog's lock (armed: {was_armed})");
        assert!(was_armed, "the reader armed the event behind it");
    }

    /// Once the worker has been on one event for the stuck limit, the
    /// overseer ends the daemon only after a pass of the watchdog's thread
    /// begun since its first stuck look has answered every event held,
    /// since the exit would let a held one through. Failing that, the grace
    /// from the start of the first pass begun since ends it all the same.
    #[test]
    fn a_stuck_worker_has_every_held_event_answered_before_the_end() {
        let d = Watchdog::with_stuck(Duration::from_millis(100), Duration::from_secs(1));
        let r = Fake::default();
        let t0 = Instant::now();
        d.begin(t0);
        let held = d.arm(Watch::new(90, 3, 0, t0));
        d.answer_due(t0 + Duration::from_millis(60), &r);
        assert_eq!(d.waiting(), 1, "held behind an overdue worker");
        let mut seen = None;
        assert_eq!(d.look(t0 + Duration::from_millis(999), &mut seen), Look::Wait, "not yet stuck");
        assert_eq!(d.look(t0 + Duration::from_secs(1), &mut seen), Look::Wait, "stuck: what is held is answered first");
        assert_eq!(d.waiting(), 1);
        d.answer_due(t0 + Duration::from_secs(1), &r);
        assert_eq!(d.look(t0 + Duration::from_millis(1_010), &mut seen), Look::End(Stall::Worker));
        assert_eq!((d.waiting(), d.take(held), d.refused.load(Ordering::Relaxed)), (0, None, 1));
        // A pass begun since whose clock still read the worker as not stuck
        // answered nothing held: the grace, from when a look first found
        // that pass, ends the daemon all the same, the held one left to it.
        d.arm(Watch::new(91, 3, 0, t0 + Duration::from_millis(1_500)));
        d.end();
        d.begin(t0 + Duration::from_secs(2));
        d.answer_due(t0 + Duration::from_millis(2_100), &r);
        let mut seen = None;
        assert_eq!(d.look(t0 + Duration::from_secs(3), &mut seen), Look::Wait);
        d.answer_due(t0 + Duration::from_millis(2_999), &r);
        assert_eq!(d.look(t0 + Duration::from_millis(3_100), &mut seen), Look::Wait, "its grace begins");
        assert_eq!(d.waiting(), 1);
        assert_eq!(d.look(t0 + Duration::from_millis(3_100) + GRACE, &mut seen), Look::End(Stall::Worker));
    }

    /// Does what the overseer does from `from` on: looks every tenth of a
    /// second, two passes of the watchdog's thread between, until it would end
    /// the daemon or `to`.
    fn overseen(d: &Watchdog, from: Instant, to: Duration, mut meanwhile: impl FnMut(Instant)) -> Option<(Stall, Duration)> {
        let (r, mut seen, mut at) = (Fake::default(), None, from);
        while at < from + to {
            meanwhile(at);
            d.answer_due(at, &r);
            d.answer_due(at, &r);
            if let Look::End(stall) = d.look(at, &mut seen) {
                return Some((stall, at - from));
            }
            at += Duration::from_millis(100);
        }
        None
    }

    /// A worker on one event that gets on, a process event applied now and
    /// then, is not stuck, however long past the limit; it is once it has got
    /// nothing done for as long; and one that gets on for ever, as a session
    /// could have it do, is ended at the bound for one event in all.
    #[test]
    fn a_worker_that_gets_on_is_not_stuck_but_not_for_ever() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let d = Watchdog::new(Duration::from_millis(100));
        d.begin(t0);
        assert_eq!(overseen(&d, t0, s(100), |_| ()).map(|(stall, at)| (stall, at.as_secs())), Some((Stall::Worker, 30)), "nothing done");
        let d = Watchdog::new(Duration::from_millis(100));
        d.begin(t0);
        let ended = overseen(&d, t0, s(100), |at| {
            if at < t0 + s(50) {
                d.got_on(at);
            }
        });
        assert_eq!(ended.map(|(stall, at)| (stall, at.as_secs())), Some((Stall::Worker, 80)), "thirty seconds from the last piece of work");
        let d = Watchdog::new(Duration::from_millis(100));
        d.begin(t0);
        assert_eq!(overseen(&d, t0, s(300), |at| d.got_on(at)).map(|(stall, at)| (stall, at.as_secs())), Some((Stall::Endless, 120)), "however much it does");
        // One event after another, each soon done: never.
        let d = Watchdog::new(Duration::from_millis(100));
        assert_eq!(overseen(&d, t0, s(300), |at| { d.end(); d.begin(at) }), None);
        // What was done for the last event counts for nothing in this one.
        d.begin(t0 + s(400));
        d.got_on(t0 + s(401));
        d.end();
        d.begin(t0 + s(500));
        assert!(!d.stuck(t0 + s(529)) && d.stuck(t0 + s(530)));
    }

    /// The exit's line says how long the limit was, what the worker was on,
    /// and how much of it was done, which nothing else can say of a step that
    /// never ends.
    #[test]
    fn a_stall_is_said_with_what_the_worker_was_on() {
        let d = Watchdog::new(Duration::from_millis(100));
        let t0 = Instant::now();
        d.begin(t0);
        d.doing(Part::Moves);
        d.got_on(t0);
        d.got_on(t0);
        assert_eq!(d.said(Stall::Worker), "the worker has been on one event for 30 s with nothing done (on moves into sessions' cgroups, after 2 pieces of work)");
        assert_eq!(d.said(Stall::Endless), "the worker has been on one event for 120 s, though it gets on (on moves into sessions' cgroups, after 2 pieces of work)");
        assert_eq!(d.said(Stall::Watchdog), "the watchdog has been on one answer for 30 s");
        d.begin(t0);
        assert!(d.said(Stall::Worker).contains("after 0 pieces"), "counted for each event");
    }

    /// A stall is said with the call the worker is in and the one the
    /// watchdog's own thread is in, each kept on its own thread.
    #[test]
    fn a_stall_is_said_with_the_calls_both_threads_are_in() {
        struct Asks<'a>(&'a Watchdog, Mutex<Option<String>>);
        impl Responder for Asks<'_> {
            fn late(&self, _w: &Watch) -> bool {
                during(Call::Opener, || *self.1.lock().unwrap() = Some(self.0.said(Stall::Watchdog)));
                self.0.stop();
                true
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        let d = Watchdog::new(Duration::from_millis(1));
        calls::keep(&d.worker_calls);
        let said = during(Call::CgroupWrite, || d.said(Stall::Worker));
        assert!(said.contains("; the worker is in its writes to cgroups for ") && !said.contains("the watchdog's thread"), "{said}");
        d.arm(Watch::new(3, 1, 0, Instant::now()));
        let r = Asks(&d, Mutex::default());
        std::thread::scope(|s| {
            s.spawn(|| d.run(&r));
        });
        let said = r.1.lock().unwrap().take().expect("it answered");
        assert!(said.contains("; the watchdog's thread is in its looks at an opener's thread for ") && !said.contains("the worker is in its"), "{said}");
    }

    /// The watchdog's own thread on one step for the stuck limit, in an
    /// answer or waiting for its lock, ends the daemon too, at once.
    #[test]
    fn the_watchdog_on_one_step_too_long_ends_it() {
        let d = Watchdog::with_stuck(Duration::from_millis(100), Duration::from_secs(1));
        let t0 = Instant::now();
        let mut seen = None;
        d.answering.store(d.mark(t0), Ordering::Release);
        assert_eq!(d.look(t0 + Duration::from_millis(999), &mut seen), Look::Wait);
        assert_eq!(d.look(t0 + Duration::from_secs(1), &mut seen), Look::End(Stall::Watchdog));
    }

    /// Lineage applied no further for two minutes ends the daemon, though the
    /// worker answers opens all the while, or waits outside every step; and it
    /// is behind by what the connector's clock has gone on since.
    #[test]
    fn lineage_that_stands_still_ends_the_daemon_whatever_the_worker_answers() {
        let d = Watchdog::new(Duration::from_secs(1));
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert!(!d.stuck(at(500)) && d.lineage_behind(500) == Duration::ZERO, "before the loop begins");
        d.lineage_at(1_000, at(10));
        for s in 11..130 {
            d.begin(at(s));
            d.got_on(at(s));
            assert!(!d.stuck(at(s)), "{s}");
            d.end();
        }
        assert_eq!(d.stalled(at(130)).map(|s| s.0), Some(Stall::Lineage));
        assert!(d.said(Stall::Lineage).starts_with("process lineage has been applied no further for 120 s, though the worker gets on (on "));
        d.lineage_at(1_000, at(130));
        assert!(d.stuck(at(130)), "said again, it has not gone on");
        d.lineage_at(1_001, at(130));
        assert!(!d.stuck(at(249)) && d.stuck(at(250)));
        assert_eq!(d.lineage_behind(5_001_001), Duration::from_millis(5));
    }

    /// A move into a cgroup is progress for lineage, which waits for it, but
    /// not for ever: how many there are is a session's to choose.
    #[test]
    fn moves_keep_lineage_from_being_ended_but_not_for_ever() {
        let d = Watchdog::new(Duration::from_secs(1));
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let stall = |s: u64| d.stalled(at(s)).map(|s| s.0);
        d.lineage_at(1_000, at(10));
        d.placed(at(100));
        assert_eq!((stall(219), stall(220)), (None, Some(Stall::Lineage)), "120 s from the last move");
        for s in 101..310 {
            d.placed(at(s));
            assert_eq!(stall(s), None, "{s}");
        }
        d.placed(at(310));
        assert_eq!(stall(310), Some(Stall::Moving));
        assert!(d.said(Stall::Moving).starts_with("process lineage has been applied no further for 300 s, though processes are moved into"));
        d.lineage_at(1_001, at(310));
        assert_eq!(stall(311), None);
    }

    /// A stall that turns into another is told as that, not as having gone on,
    /// and is looked at in its own turn; one that got on and stalled again went
    /// on.
    #[test]
    fn a_stall_that_turns_into_another_is_said_as_it_is() {
        let r = Fake::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let d = Watchdog::new(Duration::from_secs(1));
        d.lineage_at(1_000, at(0));
        d.begin(at(95));
        let mut seen = None;
        assert_eq!(d.look(at(125), &mut seen), Look::Wait);
        d.got_on(at(126));
        assert_eq!(d.look(at(126), &mut seen), Look::Turned(Stall::Worker, Stall::Lineage));
        assert_eq!(d.look(at(127), &mut seen), Look::Wait);
        d.answer_due(at(127), &r);
        d.answer_due(at(127), &r);
        assert_eq!(d.look(at(128), &mut seen), Look::End(Stall::Lineage));
        let d = Watchdog::new(Duration::from_secs(1));
        d.begin(at(1));
        assert_eq!(d.look(at(31), &mut seen), Look::Wait);
        d.got_on(at(32));
        d.answer_due(at(62), &r);
        d.answer_due(at(62), &r);
        assert!(d.stuck(at(62)));
        assert_eq!(d.look(at(62), &mut seen), Look::WentOn(Stall::Worker));
    }

    /// The same while the end is made ready: the daemon ends for what it is
    /// stuck on by then, with what was made ready, and nothing is told as
    /// having gone on.
    #[test]
    fn a_stall_that_turns_while_the_end_is_made_ready_ends_the_daemon_once() {
        struct Turns<'a>(&'a Watchdog, Vec<String>);
        impl Oversees for &mut Turns<'_> {
            fn before(&mut self, _: Stall) {
                self.1.push("before".into());
                self.0.lineage_at(1, Instant::now());
                std::thread::sleep(self.0.most * 2);
                self.0.end();
            }
            fn end(&mut self, on: Stall) {
                self.1.push(format!("end {on:?}"));
            }
            fn went_on(&mut self, _: Stall) {
                self.1.push("went on".into());
                self.0.stop();
            }
            fn turned(&mut self, _: Stall, to: Stall) {
                self.1.push(format!("turned {to:?}"));
            }
        }
        let d = Watchdog { most: Duration::from_millis(100), ..Watchdog::with_stuck(Duration::from_millis(100), Duration::from_millis(40)) };
        let r = Fake::default();
        d.begin(Instant::now());
        let mut o = Turns(&d, Vec::new());
        std::thread::scope(|s| {
            s.spawn(|| {
                d.oversee(&mut o);
                d.stop();
            });
            d.run(&r);
        });
        assert_eq!(o.1, ["before", "turned Lineage", "end Lineage"]);
    }

    /// The worker is read once more after what comes before the end, which can
    /// take a while: one that went on meanwhile keeps the daemon.
    #[test]
    fn a_worker_that_goes_on_while_the_end_is_made_ready_keeps_the_daemon() {
        struct Slow<'a>(&'a Watchdog, bool, Vec<&'static str>);
        impl Oversees for &mut Slow<'_> {
            fn before(&mut self, _: Stall) {
                self.2.push("before");
                if self.1 {
                    self.0.end();
                }
            }
            fn end(&mut self, _: Stall) {
                self.2.push("end");
            }
            fn went_on(&mut self, _: Stall) {
                self.2.push("went on");
                self.0.stop();
            }
        }
        for (goes_on, want) in [(true, ["before", "went on"]), (false, ["before", "end"])] {
            let d = Watchdog::with_stuck(Duration::from_millis(100), Duration::from_millis(40));
            let r = Fake::default();
            d.begin(Instant::now());
            let mut o = Slow(&d, goes_on, Vec::new());
            std::thread::scope(|s| {
                s.spawn(|| {
                    d.oversee(&mut o);
                    d.stop();
                });
                d.run(&r);
            });
            assert_eq!(o.2, want);
        }
    }

    /// The worker stuck, an event held, the overseer's first stuck look, then
    /// the worker takes its next event and two passes end. At the moment it
    /// would end the daemon the overseer reads the live state again: the worker
    /// went on, so it does not, and says so; the event still waits for the
    /// worker, which the exit would have let through; and it watches afresh.
    #[test]
    fn a_worker_that_went_on_before_the_end_keeps_the_daemon() {
        let d = Watchdog::with_stuck(Duration::from_millis(100), Duration::from_secs(1));
        let r = Fake::default();
        let t0 = Instant::now();
        d.begin(t0);
        d.arm(Watch::new(90, 3, 0, t0));
        d.answer_due(t0 + Duration::from_millis(60), &r);
        let mut seen = None;
        assert_eq!(d.look(t0 + Duration::from_secs(1), &mut seen), Look::Wait, "stuck");
        d.end();
        d.begin(t0 + Duration::from_millis(1_010));
        d.answer_due(t0 + Duration::from_millis(1_020), &r);
        d.answer_due(t0 + Duration::from_millis(1_030), &r);
        assert_eq!(d.look(t0 + Duration::from_millis(1_030), &mut seen), Look::WentOn(Stall::Worker));
        assert_eq!(d.waiting(), 1, "still held for the worker");
        assert_eq!(d.look(t0 + Duration::from_millis(1_040), &mut seen), Look::Wait, "watched afresh");
        // Stuck on that next event in its turn, it ends the daemon then.
        assert_eq!(d.look(t0 + Duration::from_millis(2_010), &mut seen), Look::Wait);
        d.answer_due(t0 + Duration::from_millis(2_020), &r);
        d.answer_due(t0 + Duration::from_millis(2_030), &r);
        assert_eq!(d.look(t0 + Duration::from_millis(2_030), &mut seen), Look::End(Stall::Worker));
    }

    /// From the marks to the worker's loop, the seed and the
    /// rebuild among it, the start counts as the worker's. So an event read
    /// then is answered at once once the start has taken half the deadline,
    /// and a start stalled for the stuck limit ends the daemon, as a stuck
    /// event does; once the loop begins, the start is over.
    #[test]
    fn the_start_counts_as_the_workers() {
        let r = Fake::default();
        let t0 = Instant::now();
        let d = Watchdog { stuck_after: Duration::from_secs(1), ..Watchdog::starting(Duration::from_millis(100)) };
        assert!(d.busy_since().is_some(), "the start is the worker's");
        let k = d.arm(Watch::new(95, 2, 0, t0));
        d.answer_due(t0 + Duration::from_millis(60), &r);
        assert_eq!(d.take(k), None, "answered at once, past half the deadline, during the start");
        let mut seen = None;
        assert_eq!(d.look(t0 + Duration::from_millis(1_100), &mut seen), Look::Wait);
        d.answer_due(t0 + Duration::from_millis(1_110), &r);
        d.answer_due(t0 + Duration::from_millis(1_120), &r);
        assert_eq!(d.look(t0 + Duration::from_millis(1_120), &mut seen), Look::End(Stall::Worker), "a start stalled for the limit");
        d.end();
        assert!(!d.stuck(t0 + Duration::from_secs(60)), "the loop begun, the start is over");
    }

    /// An event refused whoever asks waits for the worker while the daemon
    /// starts, and is refused once [`HOLD`] has passed or the start is stuck;
    /// one let through is answered at once; and once the start is over the
    /// first kind is refused at its deadline again.
    #[test]
    fn a_start_holds_what_it_would_refuse_for_the_worker() {
        let d = Watchdog::starting(Duration::from_millis(100));
        let r = Fake::default();
        let t0 = Instant::now();
        let (refused, let_through) = (d.arm(Watch::new(96, 1, 0, t0)), d.arm(Watch::new(97, 2, 0, t0)));
        d.answer_due(t0 + Duration::from_millis(500), &r);
        assert_eq!((d.take(let_through), d.take(refused)), (None, Some(96)), "the one let through answered, the other the worker's");
        assert_eq!((d.answered.load(Ordering::Relaxed), d.refused.load(Ordering::Relaxed)), (1, 0));
        assert!(d.finish(refused, || ()), "whose answer it is");
        let late = d.arm(Watch::new(98, 1, 0, t0));
        d.answer_due(t0 + HOLD - Duration::from_millis(1), &r);
        assert!(d.still_waiting(late));
        d.answer_due(t0 + HOLD, &r);
        assert!(!d.still_waiting(late), "answered once the hold has passed");
        assert_eq!(d.refused.load(Ordering::Relaxed), 1, "with a refusal");

        let d = Watchdog { stuck_after: Duration::from_secs(1), ..Watchdog::starting(Duration::from_millis(100)) };
        let k = d.arm(Watch::new(99, 1, 0, t0));
        d.answer_due(t0 + Duration::from_millis(500), &r);
        assert!(d.still_waiting(k));
        d.answer_due(Instant::now() + Duration::from_secs(1), &r);
        assert!(!d.still_waiting(k), "answered before a stuck start's exit could let it through");
        assert_eq!(d.refused.load(Ordering::Relaxed), 1);

        let d = Watchdog::starting(Duration::from_millis(100));
        d.end();
        let k = d.arm(Watch::new(100, 1, 0, t0));
        d.answer_due(t0 + Duration::from_millis(101), &r);
        assert!(!d.still_waiting(k), "the start over, answered at its deadline");
        assert_eq!(d.refused.load(Ordering::Relaxed), 1);
    }

    /// A daemon that ends while it starts refuses what it held, and what it
    /// had yet to hold, before its groups are let go; with the lock never
    /// free, or an answer that never ends, it ends all the same.
    #[test]
    fn an_end_during_the_start_refuses_what_waits_before_the_groups_go() {
        let d = Arc::new(Watchdog::starting(Duration::from_millis(100)));
        let r = Arc::new(Fake::default());
        let t0 = Instant::now();
        d.arm(Watch::new(96, 1, 0, t0));
        d.answer_due(t0 + Duration::from_millis(500), &*r);
        assert_eq!(d.waiting(), 1, "held");
        d.arm(Watch::new(97, 1, 0, t0));
        d.arm(Watch::new(98, 2, 0, t0));
        let ending = Arc::new(Ending::new());
        {
            let (d, r) = (Arc::clone(&d), Arc::clone(&r));
            ending.answer_first(move |until| d.answer_held(&*r, until));
        }
        let refused = std::cell::Cell::new(0);
        end_daemon(&ending, || refused.set(d.refused.load(Ordering::Relaxed)), || ());
        assert_eq!((refused.get(), d.waiting()), (2, 1), "the one it would let through left to the groups' end");
        let later = d.arm(Watch::new(99, 1, 0, t0));
        d.answer_due(t0 + Duration::from_millis(500), &*r);
        assert!(d.still_waiting(later) && d.inner().held.is_empty(), "the groups gone, nothing more is held or answered");

        let locked = d.inner();
        let began = Instant::now();
        end_daemon(&ending, || (), || ());
        assert!(began.elapsed() < Duration::from_secs(2));
        drop(locked);

        let stalls = Arc::new(Ending::new());
        stalls.answer_first(|_| std::thread::sleep(Duration::from_secs(5)));
        let began = Instant::now();
        end_daemon(&stalls, || (), || ());
        assert!(began.elapsed() < Duration::from_secs(2));
    }

    /// Keeps each it answered, by descriptor, and whether as one of the last,
    /// taking `pause` over it.
    #[derive(Default)]
    struct AtTheEnd {
        fake: Fake,
        answered: Mutex<Vec<(i32, bool)>>,
        pause: Duration,
    }

    impl Responder for AtTheEnd {
        fn late(&self, w: &Watch) -> bool {
            self.answered.lock().unwrap().push((w.fd, w.last));
            std::thread::sleep(self.pause);
            self.fake.late(w)
        }
        fn release(&self, fd: i32) {
            self.fake.release(fd);
        }
        fn first_late(&self) {}
    }

    /// As many as are ever put aside at once are all answered as the daemon
    /// ends, those a rule refuses refused, each with one read of its opener,
    /// before its groups are let go.
    #[test]
    fn a_daemon_that_ends_answers_as_many_as_are_ever_put_aside() {
        let d = Arc::new(Watchdog::new(Duration::from_secs(600)));
        let r = Arc::new(AtTheEnd::default());
        let t0 = Instant::now();
        for n in 0..crate::aside::MOST {
            let k = d.arm(Watch::new(100 + i32::try_from(n).unwrap(), if n % 3 == 0 { 2 } else { 1 }, 0, t0));
            assert!(d.take(k).is_some() && d.put_aside(k));
        }
        let ending = Arc::new(Ending::new());
        {
            let (d, r) = (Arc::clone(&d), Arc::clone(&r));
            ending.answer_first(move |until| d.answer_held(&*r, until));
        }
        let seen = std::cell::Cell::new((0, 0));
        end_daemon(&ending, || seen.set((d.waiting(), d.refused.load(Ordering::Relaxed))), || ());
        assert_eq!(seen.get(), (0, crate::aside::MOST as u64 * 2 / 3));
        assert_eq!(d.answered.load(Ordering::Relaxed), crate::aside::MOST as u64);
        assert!(r.answered.lock().unwrap().iter().all(|(_, last)| *last));
        assert!(r.fake.released.lock().unwrap().is_empty(), "the worker's to close");
        assert_eq!(d.unswept(), 0);
    }

    /// A daemon that ends answers every open the worker put aside, as a
    /// refusal where a rule refuses it, each with one read of its opener,
    /// before its groups are let go; the worker, going on meanwhile, finds
    /// it answered and alone closes its descriptor. One not put aside,
    /// taken or not, may be the developer's own, and is let go.
    #[test]
    fn a_daemon_that_ends_answers_the_opens_put_aside_before_the_groups_go() {
        let d = Arc::new(Watchdog::new(Duration::from_secs(600)));
        let r = Arc::new(AtTheEnd::default());
        let t0 = Instant::now();
        let keys: Vec<Key> = [(40, 1), (41, 2), (42, 1), (43, 1)].iter().map(|(fd, tid)| d.arm(Watch::new(*fd, *tid, 0, t0))).collect();
        for k in &keys[..3] {
            assert!(d.take(*k).is_some());
        }
        assert!(d.put_aside(keys[0]) && d.put_aside(keys[1]));
        d.inner().by_due.insert((t0, 0), Watch::new(39, 2, 0, t0));
        assert_eq!(d.answer_due(t0, &*r), Some(t0 + d.deadline), "one due, and no more yet");
        let ending = Arc::new(Ending::new());
        {
            let (d, r) = (Arc::clone(&d), Arc::clone(&r));
            ending.answer_first(move |until| d.answer_held(&*r, until));
        }
        let refused = std::cell::Cell::new(0);
        end_daemon(&ending, || refused.set(d.refused.load(Ordering::Relaxed)), || ());
        assert_eq!((refused.get(), &*r.answered.lock().unwrap()), (1, &vec![(39, false), (40, true), (41, true)]), "the last alone are read once");
        assert_eq!(d.waiting(), 2);
        assert_eq!(*r.fake.released.lock().unwrap(), [39], "the others are the worker's to close");
        assert_eq!((d.take_back(keys[0]), d.finish(keys[1], || panic!("answered twice"))), (None, false));
        d.answer_due(t0 + d.deadline, &*r);
        assert_eq!((d.waiting(), r.answered.lock().unwrap().len()), (2, 3), "the watchdog's thread takes no more");
    }

    /// The last answers stop when their time is over, however many wait.
    #[test]
    fn the_last_answers_keep_to_their_time() {
        let d = Watchdog::new(Duration::from_secs(600));
        let r = AtTheEnd { pause: Duration::from_millis(10), ..AtTheEnd::default() };
        let t0 = Instant::now();
        for n in 0..crate::aside::MOST {
            let k = d.arm(Watch::new(i32::try_from(n).unwrap(), 1, 0, t0));
            assert!(d.take(k).is_some() && d.put_aside(k));
        }
        d.answer_held(&r, Instant::now() + Duration::from_millis(50));
        let n = r.answered.lock().unwrap().len();
        assert!((1..=5).contains(&n), "{n}");
        assert_eq!((d.waiting(), d.unswept()), (crate::aside::MOST - n, (crate::aside::MOST - n) as u64));
        d.answer_held(&r, Instant::now());
        assert_eq!(r.answered.lock().unwrap().len(), n, "no time left");
    }

    /// How many the end left waiting is known without the lock: all that
    /// wait, before its sweep begins and where it never has the lock; those
    /// put aside meanwhile too, where its time is over; and none of what it
    /// was not to answer.
    #[test]
    fn what_the_end_left_unanswered_is_counted() {
        let t0 = Instant::now();
        let d = Arc::new(Watchdog::new(Duration::from_secs(600)));
        let [a, b, c, _] = [1, 2, 3, 4].map(|fd| d.arm(Watch::new(fd, 1, 0, t0)));
        assert_eq!(d.unswept(), 4);
        {
            let _taken = d.inner();
            d.answer_held(&Fake::default(), Instant::now());
            assert_eq!(d.unswept(), 4, "the lock not free");
        }
        assert!([a, b, c].iter().all(|k| d.take(*k).is_some()) && d.put_aside(a));
        /// Puts two more aside as it answers the first, past the time left.
        struct Late(Arc<Watchdog>, [Key; 2]);
        impl Responder for Late {
            fn late(&self, _w: &Watch) -> bool {
                assert_eq!(self.0.unswept(), 1);
                assert!(self.1.iter().all(|k| self.0.put_aside(*k)));
                std::thread::sleep(Duration::from_millis(300));
                true
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        d.answer_held(&Late(Arc::clone(&d), [b, c]), Instant::now() + Duration::from_millis(200));
        assert_eq!((d.unswept(), d.waiting()), (2, 3));
        d.answer_held(&Fake::default(), Instant::now() + Duration::from_secs(60));
        assert_eq!((d.unswept(), d.waiting()), (0, 1), "the one not due is let go, and not counted");
    }

    /// The end's last words are said once, by the first to end the daemon,
    /// after the last answers, with the log's moment before the groups go only
    /// where there were any.
    #[test]
    fn the_last_words_are_said_once_before_the_groups_go() {
        for any in [true, false] {
            let ending = Arc::new(Ending::new());
            let order = Arc::new(Mutex::new(Vec::new()));
            let (first, second) = (Arc::clone(&order), Arc::clone(&order));
            // SAFETY: a new descriptor of this test's, given to the ending.
            let fd = unsafe { libc::dup(0) };
            assert!(ending.keep(fd));
            ending.answer_first(move |_| first.lock().unwrap().push("answers"));
            let holds = Arc::downgrade(&ending);
            ending.say_last(move || {
                second.lock().unwrap().push(if holds.upgrade().is_some_and(|e| e.kept()[0] == fd) { "words" } else { "words, too late" });
                any
            });
            let began = Instant::now();
            end_daemon(&ending, || order.lock().unwrap().push("why"), || order.lock().unwrap().push("exit"));
            assert!(!any || began.elapsed() >= LAST_WORDS);
            end_daemon(&ending, || (), || ());
            assert_eq!(*order.lock().unwrap(), ["answers", "words", "why", "exit", "answers"]);
            // SAFETY: this test's own descriptor, closed once.
            unsafe { libc::close(fd) };
            let ending = Ending::new();
            ending.say_last(move || any);
            assert_eq!([ending.last_words(), ending.last_words()], [if any { LAST_WORDS } else { Duration::ZERO }, Duration::ZERO]);
        }
    }

    /// As many as are ever put aside, answered at the end with the late
    /// path's own rules, each reading what it reads: the event's name, its
    /// process, its opener's call and table, once, and who asks where a rule
    /// turns on it. The reads are files on disk here, which cost more than
    /// `/proc`'s; the time is printed, not held, since a busy host has none.
    #[test]
    fn the_last_answers_read_little_for_each() {
        struct Rules {
            at: std::path::PathBuf,
            homes: crate::script_reads::Homes,
            reads: AtomicUsize,
            null: std::fs::File,
            late: LateAnswers,
        }
        impl Rules {
            fn read(&self, name: &str) -> String {
                self.reads.fetch_add(1, Ordering::Relaxed);
                std::fs::read_to_string(self.at.join(name)).unwrap()
            }
            fn threads(&self, once: bool) -> [crate::opener::Thread; 1] {
                let began = Instant::now();
                let read = || crate::opener::parse(&self.read("syscall"));
                let t = crate::opener::reread_late(read, |t| *t == crate::opener::Thread::Running, once, || began.elapsed(), || std::thread::sleep(crate::opener::REREAD_PAUSE));
                self.read("auxv");
                [t]
            }
            fn placed(&self) -> bool {
                !self.read("cgroup").is_empty() && !self.read("stat").is_empty()
            }
        }
        impl Responder for Rules {
            fn late(&self, w: &Watch) -> bool {
                use std::os::unix::ffi::OsStrExt;
                use crate::opener::{Arch, classify, classify_reads};
                self.reads.fetch_add(1, Ordering::Relaxed);
                let path = std::fs::read_link(self.at.join(w.fd.to_string())).unwrap();
                let path = Some(path.as_os_str().as_bytes());
                self.read("status");
                let deny = crate::decide::late_open(path, Some((1, 2)), None, &[], &[]).refused(policy::footholds::Setting::Refused, || !self.placed())
                    || crate::decide::late_planting(path, || classify(Arch::Aarch64, &self.threads(w.last)), || self.placed())
                    || (crate::decide::late_secret_in(&self.homes, path, || false, || classify_reads(Arch::Aarch64, &self.threads(w.last))) && self.placed());
                self.late.note(w.tid, 1);
                std::io::Write::write_all(&mut &self.null, &[0; 8]).unwrap();
                deny
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        let at = std::env::temp_dir().join(format!("guard-last-answers-{}", std::process::id()));
        std::fs::create_dir_all(&at).unwrap();
        // Its thread has not had a processor yet, the dearest to answer.
        let files = [("syscall", "running\n"), ("status", "Tgid:\t7\n"), ("cgroup", "0::/x\n"), ("stat", "7 (cat) S"), ("auxv", "")];
        for (name, text) in files {
            std::fs::write(at.join(name), text).unwrap();
        }
        let opened = ["/home/dev/.aws/credentials", "/home/dev/.bashrc", "/home/dev/.bash_history", "/home/dev/src/a.rs"];
        let d = Watchdog::new(Duration::from_secs(600));
        let t0 = Instant::now();
        for n in 0..crate::aside::MOST {
            std::os::unix::fs::symlink(opened[n % opened.len()], at.join(n.to_string())).unwrap();
            let k = d.arm(Watch::new(i32::try_from(n).unwrap(), 7, 0, t0));
            assert!(d.take(k).is_some() && d.put_aside(k));
        }
        let r = Rules {
            homes: crate::script_reads::Homes::new([("/home/dev".to_owned(), "/home/dev".to_owned())]),
            reads: AtomicUsize::new(0),
            null: std::fs::File::options().write(true).open("/dev/null").unwrap(),
            late: LateAnswers::default(),
            at,
        };
        let began = Instant::now();
        d.answer_held(&r, Instant::now() + Duration::from_secs(600));
        let took = began.elapsed();
        for name in files.iter().map(|(n, _)| (*n).to_owned()).chain((0..crate::aside::MOST).map(|n| n.to_string())) {
            std::fs::remove_file(r.at.join(name)).unwrap();
        }
        std::fs::remove_dir(&r.at).unwrap();
        let reads = r.reads.load(Ordering::Relaxed);
        println!("{} last answers, {reads} reads, in {took:?}", crate::aside::MOST);
        assert_eq!((d.waiting(), d.refused.load(Ordering::Relaxed)), (0, crate::aside::MOST as u64 * 3 / 4));
        assert!(reads <= 6 * crate::aside::MOST, "{reads}");
    }

    /// Reads each opener again for 5 ms, but one it is to read once.
    #[derive(Default)]
    struct Rereads {
        again: AtomicUsize,
    }

    impl Responder for Rereads {
        fn late(&self, w: &Watch) -> bool {
            if !w.brief {
                self.again.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(5));
            }
            true
        }
        fn release(&self, _fd: i32) {}
        fn first_late(&self) {}
    }

    /// Asked whether each is held, the watchdog reads few openers again too,
    /// and what that took counts against its answers.
    #[test]
    fn whether_an_open_is_held_is_asked_within_the_same_share() {
        struct Holds(Rereads);
        impl Responder for Holds {
            fn hold(&self, w: &Watch) -> bool {
                self.0.late(w)
            }
            fn late(&self, w: &Watch) -> bool {
                self.0.late(w)
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        let d = Watchdog::new(Duration::from_millis(100));
        let r = Holds(Rereads::default());
        let t0 = Instant::now();
        for n in 0..200 {
            d.arm(Watch::new(n, 1, 0, t0));
        }
        d.answer_due(t0 + d.deadline, &r);
        assert_eq!((d.waiting(), d.answered.load(Ordering::Relaxed)), (200, 0), "all held");
        let again = r.0.again.load(Ordering::Relaxed);
        assert!((1..100).contains(&again), "{again}");
        assert!(!d.reread.lock().unwrap().free(t0 + Duration::from_millis(9)), "its answers wait their turn too");
    }

    /// The counts tell a late answer given before the open's own time, for the
    /// worker's sake, from one given for its time being over.
    #[test]
    fn an_answer_before_its_own_time_is_counted_apart() {
        let d = Watchdog::new(Duration::from_secs(60));
        let now = Instant::now();
        d.arm(Watch::new(3, 1, 0, now - Duration::from_secs(61)));
        d.answer_due(now, &Rereads::default());
        let counts = || (d.answered.load(Ordering::Relaxed), d.answered_early.load(Ordering::Relaxed), d.longest_wait.load(Ordering::Relaxed) / 1_000_000);
        assert_eq!(counts(), (1, 0, 61));
        d.arm(Watch::new(4, 1, 0, now));
        d.begin(now);
        d.answer_due(now + Duration::from_secs(31), &Rereads::default());
        assert_eq!(counts(), (2, 1, 61));
    }

    /// Asked as the daemon ends, whether one the start would hold is, reads
    /// its opener once.
    #[test]
    fn the_end_asks_what_is_held_with_one_look() {
        struct Ending(AtomicUsize);
        impl Responder for Ending {
            fn hold(&self, w: &Watch) -> bool {
                assert!(w.last);
                self.0.fetch_add(1, Ordering::Relaxed);
                true
            }
            fn late(&self, w: &Watch) -> bool {
                assert!(w.last);
                true
            }
            fn release(&self, _fd: i32) {}
            fn first_late(&self) {}
        }
        let d = Watchdog::starting(Duration::from_secs(5));
        let r = Ending(AtomicUsize::new(0));
        d.arm(Watch::new(3, 1, 0, Instant::now()));
        d.answer_held(&r, Instant::now() + Duration::from_secs(5));
        assert_eq!((r.0.load(Ordering::Relaxed), d.answered.load(Ordering::Relaxed)), (1, 1));
    }

    /// A session whose opens are all past their deadline, their threads still
    /// running, holds the watchdog's one thread, and so the late opens behind
    /// them, the developer's among them, for a few of them alone and not for
    /// each.
    #[test]
    fn a_pass_over_many_late_opens_reads_few_openers_again() {
        let d = Watchdog::new(Duration::from_millis(100));
        let r = Rereads::default();
        let t0 = Instant::now();
        for n in 0..200 {
            d.arm(Watch::new(n, 1, 0, t0));
        }
        d.answer_due(t0 + d.deadline, &r);
        assert_eq!((d.waiting(), d.refused.load(Ordering::Relaxed)), (0, 200));
        let again = r.again.load(Ordering::Relaxed);
        assert!((1..100).contains(&again), "{again}");
        std::thread::sleep(Duration::from_millis(5) + t0.elapsed());
        d.arm(Watch::new(200, 1, 0, t0));
        d.answer_due(t0 + d.deadline, &r);
        assert_eq!(r.again.load(Ordering::Relaxed), again + 1, "as long again has passed");
    }

    /// Holds the events of thread 3, as [`Fake`], and keeps the order it
    /// answered in, by descriptor.
    #[derive(Default)]
    struct InOrder {
        answered: Mutex<Vec<i32>>,
    }

    impl Responder for InOrder {
        fn hold(&self, w: &Watch) -> bool {
            w.tid == 3
        }
        fn late(&self, w: &Watch) -> bool {
            self.answered.lock().unwrap().push(w.fd);
            true
        }
        fn release(&self, _fd: i32) {}
        fn first_late(&self) {}
    }

    /// Once the worker is stuck, a pass answers every event
    /// held before any due one, so a long pass cut short by the exit has
    /// answered them, and the grace before the exit counts from the start
    /// of the first pass begun after the stuck look, not from the look.
    #[test]
    fn in_the_grace_before_an_exit_the_held_events_are_answered_first() {
        let d = Watchdog::with_stuck(Duration::from_millis(100), Duration::from_secs(1));
        let r = InOrder::default();
        let t0 = Instant::now();
        d.begin(t0);
        d.arm(Watch::new(61, 3, 0, t0));
        d.answer_due(t0 + Duration::from_millis(60), &r);
        assert!(r.answered.lock().unwrap().is_empty(), "held");
        d.arm(Watch::new(62, 2, 0, t0 + Duration::from_millis(500)));
        d.arm(Watch::new(63, 2, 0, t0 + Duration::from_millis(500)));
        let mut seen = None;
        assert_eq!(d.look(t0 + Duration::from_secs(1), &mut seen), Look::Wait, "stuck");
        // No pass begun since the look, however long: the grace has not begun.
        assert_eq!(d.look(t0 + Duration::from_secs(1) + GRACE * 2, &mut seen), Look::Wait, "no pass begun since the look");
        assert_eq!(d.waiting(), 3);
        d.answer_due(t0 + Duration::from_secs(4), &r);
        assert_eq!(*r.answered.lock().unwrap(), [61, 62, 63], "the held one first");
        assert_eq!(d.look(t0 + Duration::from_secs(4), &mut seen), Look::End(Stall::Worker));
    }

    /// The worker idle again after the first stuck look, with nothing held, is
    /// no reason to end the daemon.
    #[test]
    fn a_worker_idle_again_before_the_end_keeps_the_daemon() {
        let d = Watchdog::with_stuck(Duration::from_millis(100), Duration::from_secs(1));
        let r = Fake::default();
        let t0 = Instant::now();
        d.begin(t0);
        let mut seen = None;
        assert_eq!(d.look(t0 + Duration::from_secs(1), &mut seen), Look::Wait);
        d.end();
        d.answer_due(t0 + Duration::from_millis(1_010), &r);
        d.answer_due(t0 + Duration::from_millis(1_020), &r);
        assert_eq!(d.look(t0 + Duration::from_millis(1_020), &mut seen), Look::WentOn(Stall::Worker));
        assert_eq!(d.look(t0 + Duration::from_secs(3) + GRACE, &mut seen), Look::Wait, "nothing is stuck now");
    }

    /// Notes, each time the first late answer is said, whether the
    /// watchdog's lock was free then.
    #[derive(Default)]
    struct Says {
        dog: std::sync::OnceLock<Arc<Watchdog>>,
        free: Mutex<Vec<bool>>,
    }

    impl Responder for Says {
        fn late(&self, _w: &Watch) -> bool {
            false
        }
        fn release(&self, _fd: i32) {}
        fn first_late(&self) {
            let free = self.dog.get().unwrap().inner.try_lock().is_ok();
            self.free.lock().unwrap().push(free);
        }
    }

    /// The first late answer is said on standard error, a write that can
    /// wait, so it is said with the watchdog's lock let go, since the
    /// worker waits on that lock; and said once.
    #[test]
    fn the_first_late_answer_is_said_with_no_lock_held() {
        let d = Arc::new(Watchdog::new(Duration::from_millis(100)));
        let r = Says::default();
        let _ = r.dog.set(Arc::clone(&d));
        let t0 = Instant::now();
        d.arm(Watch::new(10, 2, 0, t0));
        d.arm(Watch::new(11, 2, 0, t0 + Duration::from_millis(50)));
        d.answer_due(t0 + Duration::from_millis(100), &r);
        d.answer_due(t0 + Duration::from_millis(150), &r);
        assert_eq!(d.answered.load(Ordering::Relaxed), 2);
        assert_eq!(*r.free.lock().unwrap(), [true], "said once, the lock free");
    }

    /// Refuses every event, its answer waiting for `go`, as a fail-closed
    /// path that stalls would.
    struct Stalls {
        go: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl Responder for Stalls {
        fn late(&self, _w: &Watch) -> bool {
            let _ = self.go.lock().unwrap().recv_timeout(Duration::from_secs(10));
            true
        }
        fn release(&self, _fd: i32) {}
        fn first_late(&self) {}
    }

    /// Any stall of the watchdog's own thread still ends in the daemon's
    /// exit and restart, not a hang: the check runs on a thread of its own,
    /// which the stall cannot hold.
    #[test]
    fn a_stalled_watchdog_still_ends_in_the_daemons_exit() {
        let d = Arc::new(Watchdog::with_stuck(Duration::from_millis(40), Duration::from_millis(300)));
        let (go, rx) = std::sync::mpsc::channel();
        let r = Arc::new(Stalls { go: Mutex::new(rx) });
        d.arm(Watch::new(80, 1, 0, Instant::now() - Duration::from_secs(1)));
        let ended = Arc::new(Mutex::new(None));
        let start = Instant::now();
        let dog = {
            let (d, r) = (Arc::clone(&d), Arc::clone(&r));
            std::thread::spawn(move || d.run(&*r))
        };
        let overseer = {
            let (d, ended) = (Arc::clone(&d), Arc::clone(&ended));
            std::thread::spawn(move || {
                struct Ends(Arc<Mutex<Option<(Stall, Duration)>>>, Instant);
                impl Oversees for Ends {
                    fn end(&mut self, stall: Stall) {
                        *self.0.lock().unwrap() = Some((stall, self.1.elapsed()));
                    }
                    fn went_on(&mut self, stall: Stall) {
                        panic!("{stall:?} went on");
                    }
                }
                d.oversee(Ends(ended, start));
            })
        };
        while ended.lock().unwrap().is_none() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let seen = ended.lock().unwrap().take();
        d.stop();
        let _ = go.send(());
        dog.join().unwrap();
        overseer.join().unwrap();
        let (stall, after) = seen.expect("the overseer ended it");
        assert_eq!(stall, Stall::Watchdog);
        assert!(after >= Duration::from_millis(300), "{after:?}");
    }

    /// The daemon's end lets its groups go before it exits,
    /// so a thread stuck for good, as one in an unanswered FUSE request,
    /// cannot keep a group's file, and with it every waiting open, alive. A
    /// pipe's writing end stands in for a group: once it is let go, its
    /// reading end reads the end, though the process goes on and a thread of
    /// it is stuck. Its number stays taken, by `/dev/null`, and each is let
    /// go once.
    #[test]
    fn the_end_lets_every_group_go_whatever_a_thread_is_stuck_in() {
        let mut fds = [0i32; 2];
        // SAFETY: a pipe into an array of two this test owns.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (r, w) = (fds[0], fds[1]);
        // SAFETY: the reading end this test made.
        unsafe { libc::fcntl(r, libc::F_SETFL, libc::O_NONBLOCK) };
        let ending = Arc::new(Ending::new());
        assert!(ending.keep(w));
        let (hold, stuck) = std::sync::mpsc::channel::<()>();
        let stalled = std::thread::spawn(move || {
            let _ = stuck.recv();
        });
        let (said, exited) = (std::cell::Cell::new(false), std::cell::Cell::new(false));
        end_daemon(&ending, || said.set(true), || exited.set(true));
        assert!(said.get() && exited.get());
        let mut b = [0u8; 1];
        // SAFETY: reads at most one byte into a buffer this test owns.
        let n = unsafe { libc::read(r, b.as_mut_ptr().cast(), 1) };
        assert_eq!(n, 0, "the group is let go before the exit, a thread stuck or not");
        // SAFETY: the number is still open, as /dev/null.
        assert!(unsafe { libc::fcntl(w, libc::F_GETFD) } >= 0, "its number is not free for another file");
        ending.release();
        drop(hold);
        stalled.join().unwrap();
        // SAFETY: this test's own descriptors, each closed once.
        unsafe {
            libc::close(r);
            libc::close(w);
        }
    }

    /// Run alone, in a process of its own, by the test below: it sets the
    /// daemon's panic hook, then panics on a thread of its own.
    #[test]
    #[ignore = "run by a_panic_on_any_thread_ends_the_daemon in a process of its own"]
    fn panic_helper() {
        end_on_panic(Arc::new(Ending::new()), |line| println!("said: {line}"), || std::process::exit(3));
        let _ = std::thread::spawn(|| panic!("a stand-in fault")).join();
        std::thread::sleep(Duration::from_secs(2));
        println!("went on");
    }

    /// A panic on any of the daemon's threads ends the whole
    /// daemon, so that systemd starts it again, rather than leaving a dead
    /// reader, with every open on the machine waiting, or a dead overseer.
    /// The hook lets the groups go first (`end_daemon`) and says what
    /// panicked. Shown in a process of its own, since a hook is the
    /// process's: there the panicking thread's end is the process's.
    #[test]
    fn a_panic_on_any_thread_ends_the_daemon() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "watchdog::tests::panic_helper", "--ignored", "--nocapture", "--test-threads=1"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(3), "{text}");
        assert!(text.contains("said: a thread panicked at ") && text.contains("a stand-in fault"), "{text}");
        assert!(!text.contains("went on"), "{text}");
    }

    #[test]
    fn the_thread_answers_what_falls_due_and_stops() {
        let d = Arc::new(Watchdog::new(Duration::from_millis(40)));
        let r = Arc::new(Fake::default());
        let k = d.arm(Watch::new(40, 1, 0, Instant::now()));
        let (d2, r2) = (Arc::clone(&d), Arc::clone(&r));
        let t = std::thread::spawn(move || d2.run(&*r2));
        let start = Instant::now();
        while d.waiting() > 0 && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(d.take(k), None);
        assert_eq!(d.refused.load(Ordering::Relaxed), 1);
        d.stop();
        t.join().unwrap();
    }
}
