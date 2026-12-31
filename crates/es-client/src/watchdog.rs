//! Every AUTH message is answered before its deadline, however long its
//! decision takes. macOS ends an Endpoint Security client that misses a
//! deadline, after which nothing is refused until `guardd` starts again, so a
//! decision that blocks must not take the client with it.
//!
//! Each client's handler arms its lane here with every AUTH message as it
//! arrives, with a [`Ticket`], and hands the message to the client's worker
//! (`worker`), which decides messages one at a time in the order they came.
//! A watch still armed at its due time ([`answer_by`]) is answered by the
//! lane's thread from the fail-closed path, and the ticket makes sure each
//! message is answered once: whichever of the two claims it first answers,
//! and the other sends nothing. The worker withdraws a watch only once its
//! ticket is claimed, so a message no one has answered stays here.
//!
//! The lane's thread also sees how long the worker has been on one message.
//! Past [`OVERDUE`] every message waiting in the lane, and each new one, is
//! answered at once, so one decision that hangs holds up nothing behind it;
//! past [`STUCK`] `guardd` exits, and launchd starts it again.
//!
//! Each lane has a thread of its own ([`Watchdog::run`]), so an answer that
//! waits, as the main client's may for the index of protected files, never
//! holds up another lane's.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The share of the time left before a message's deadline, from when the
/// handler takes it, that its decision may use: one half. The shortest
/// deadline windows measured were 3.5 s, so a decision has at least 1.75 s,
/// about a thousand times what one takes, and the watchdog as long again to
/// answer in its place.
pub const SHARE_NUMERATOR: u32 = 1;
pub const SHARE_DENOMINATOR: u32 = 2;

/// When a message whose deadline cannot be read must be answered by: a
/// second after the handler took it, under half the shortest window.
pub const NO_DEADLINE: Duration = Duration::from_secs(1);

/// How long the worker may be on one message before every message waiting
/// behind it is answered at once. Longer than any decision takes while it
/// makes progress: a folder scan stops after a second (`es::SCAN_TIME`), and
/// the rest take microseconds. Shorter than the earliest answer at a due time,
/// 1.75 s for the shortest windows, so once a decision hangs nothing waits for
/// it. Without this, a message behind a hung decision would wait half its
/// window, mostly 7.5 s of 15 s, and a shell running one program after another
/// would crawl.
pub const OVERDUE: Duration = Duration::from_millis(1_500);

/// How long the worker may be on one message before `guardd` exits, so
/// launchd starts it again and the start-up seed rebuilds its sessions:
/// three times the longest hold the test hook allows (10 s, `--e9-slow-open`),
/// and twice the longest deadline window measured under normal load (15.5 s).
/// By then every message behind it has been answered from the fail-closed path,
/// so the boundary has held; the exit bounds how long that lasts, and how far
/// the queue grows.
pub const STUCK: Duration = Duration::from_secs(30);

/// How often a lane's thread looks again when nothing falls due sooner, so
/// it sees the worker pass [`OVERDUE`] within this much.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// When the watchdog answers a message the handler took at `entry`, if the
/// worker has not.
pub fn answer_by(entry: Instant, deadline: Option<Instant>) -> Instant {
    match deadline {
        Some(d) => entry + d.saturating_duration_since(entry) * SHARE_NUMERATOR / SHARE_DENOMINATOR,
        None => entry + NO_DEADLINE,
    }
}

/// Whether a worker on one message since `busy_since` is overdue at `now`.
pub fn overdue(busy_since: Option<Instant>, now: Instant) -> bool {
    busy_since.is_some_and(|b| now.saturating_duration_since(b) >= OVERDUE)
}

/// Whether a worker on one message since `busy_since` is stuck for good at
/// `now`, so `guardd` must exit.
pub fn stuck(busy_since: Option<Instant>, now: Instant) -> bool {
    busy_since.is_some_and(|b| now.saturating_duration_since(b) >= STUCK)
}

/// One message's single answer.
#[derive(Debug, Default)]
pub struct Ticket(AtomicU8);

const FREE: u8 = 0;
const CLAIMED: u8 = 1;
const ALLOWED: u8 = 2;
const REFUSED: u8 = 3;

impl Ticket {
    /// True for the first caller only, who alone may answer.
    pub fn claim(&self) -> bool {
        self.0.compare_exchange(FREE, CLAIMED, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Whether someone has claimed it, without claiming it.
    pub fn claimed(&self) -> bool {
        self.0.load(Ordering::Acquire) != FREE
    }

    /// Keep what the watchdog, having claimed it, answered.
    pub(crate) fn answered(&self, refused: bool) {
        self.0.store(if refused { REFUSED } else { ALLOWED }, Ordering::Release);
    }

    /// Whether the watchdog's answer was a refusal, once it has given one.
    pub fn refused(&self) -> Option<bool> {
        match self.0.load(Ordering::Acquire) {
            ALLOWED => Some(false),
            REFUSED => Some(true),
            _ => None,
        }
    }
}

/// A message waiting for its answer, and when the watchdog answers it.
pub struct Watch<M> {
    pub ticket: Arc<Ticket>,
    pub due: Instant,
    pub item: M,
}

/// A watch's place in its lane: its due time, then the order it was armed.
pub type Key = (Instant, u64);

/// The time, so tests can stand in for it.
pub trait Clock: Sync {
    fn now(&self) -> Instant;
}

/// The real clock.
pub struct Monotonic;

impl Clock for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Answers a message from the fail-closed path. Called on the watchdog's
/// thread, only for a message whose ticket it has claimed; returns whether
/// the answer was a refusal.
pub trait Responder<M>: Sync {
    fn answer(&self, item: &M) -> bool;
}

struct Watches<M> {
    by_due: BTreeMap<Key, Watch<M>>,
    armed: u64,
    /// The lane's thread last found the worker overdue, so each new watch
    /// is to be answered at once.
    overdue: bool,
    /// When the lane's thread, waiting, wakes by itself.
    wakes_at: Option<Instant>,
}

/// One client's watches, and its worker's progress.
struct Lane<M> {
    watches: Mutex<Watches<M>>,
    wake: Condvar,
    /// When the worker took the message it is on, in nanoseconds after the
    /// watchdog's `origin`, plus one; 0 while it waits for one.
    busy: AtomicU64,
}

impl<M> Lane<M> {
    fn watches(&self) -> MutexGuard<'_, Watches<M>> {
        self.watches.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct Watchdog<M> {
    lanes: Vec<Lane<M>>,
    /// What the workers' times are counted from. A time before it, which
    /// only a test's clock could give, counts as it.
    origin: Instant,
    stop: AtomicBool,
    /// Messages the watchdog answered, and of those, refusals.
    pub answered: AtomicU64,
    pub refused: AtomicU64,
}

impl<M> Watchdog<M> {
    pub fn new(lanes: usize) -> Watchdog<M> {
        Watchdog {
            lanes: (0..lanes)
                .map(|_| Lane {
                    watches: Mutex::new(Watches { by_due: BTreeMap::new(), armed: 0, overdue: false, wakes_at: None }),
                    wake: Condvar::new(),
                    busy: AtomicU64::new(0),
                })
                .collect(),
            origin: Instant::now(),
            stop: AtomicBool::new(false),
            answered: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }

    /// A handler on `lane` has taken this message: watch it.
    pub fn arm(&self, lane: usize, watch: Watch<M>) -> Key {
        let Some(l) = self.lanes.get(lane) else {
            return (watch.due, 0);
        };
        let mut w = l.watches();
        w.armed += 1;
        let key = (watch.due, w.armed);
        // Only a watch due before the lane's thread wakes by itself, or any
        // while the worker is overdue, needs to wake it: most fall due long
        // after, so most messages cost no wake-up.
        let wake = w.overdue || w.wakes_at.is_some_and(|t| watch.due < t);
        w.by_due.insert(key, watch);
        drop(w);
        if wake {
            l.wake.notify_one();
        }
        key
    }

    /// The watch armed as `key` on `lane` is answered: forget it.
    pub fn withdraw(&self, lane: usize, key: Key) {
        let done = self.lanes.get(lane).and_then(|l| l.watches().by_due.remove(&key));
        // Released outside the lock: for a message, releasing it may call
        // into Endpoint Security.
        drop(done);
    }

    /// The worker on `lane` took a message at `at`.
    pub fn begin(&self, lane: usize, at: Instant) {
        if let Some(l) = self.lanes.get(lane) {
            let nanos = u64::try_from(at.saturating_duration_since(self.origin).as_nanos()).unwrap_or(u64::MAX - 1);
            l.busy.store(nanos + 1, Ordering::Release);
        }
    }

    /// The worker on `lane` is done with its message.
    pub fn end(&self, lane: usize) {
        if let Some(l) = self.lanes.get(lane) {
            l.busy.store(0, Ordering::Release);
        }
    }

    /// When the worker on `lane` took the message it is on, if it is on one.
    pub fn busy_since(&self, lane: usize) -> Option<Instant> {
        match self.lanes.get(lane)?.busy.load(Ordering::Acquire) {
            0 => None,
            n => Some(self.origin + Duration::from_nanos(n - 1)),
        }
    }

    /// Answer every watch on `lane` due by `now`, or, while its worker is
    /// overdue, every watch, unless its worker has answered it; then say
    /// when to look again.
    pub fn answer_due(&self, lane: usize, now: Instant, responder: &impl Responder<M>) -> Option<Instant> {
        let l = self.lanes.get(lane)?;
        loop {
            // Asked each time: a worker that has caught up answers the rest.
            let late = overdue(self.busy_since(lane), now);
            let taken = {
                let mut w = l.watches();
                w.overdue = late;
                match w.by_due.first_key_value() {
                    Some(((due, _), _)) if late || *due <= now => w.by_due.pop_first().map(|(_, watch)| watch),
                    _ => None,
                }
            };
            let Some(watch) = taken else {
                break;
            };
            if watch.ticket.claim() {
                let refused = responder.answer(&watch.item);
                watch.ticket.answered(refused);
                if self.answered.fetch_add(1, Ordering::Relaxed) == 0 {
                    model::stderr_line!("guardd: a decision ran past its share of a deadline; the watchdog answered it from the fail-closed path");
                }
                if refused {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                }
            }
            if self.stop.load(Ordering::Acquire) {
                break;
            }
        }
        l.watches().by_due.first_key_value().map(|((due, _), _)| *due)
    }

    /// Answer what falls due on `lane` until [`Watchdog::stop`], then
    /// whatever no one has answered. Each lane has a thread running this, so
    /// one lane's answer, however long it waits, never delays another's.
    pub fn run(&self, lane: usize, clock: &impl Clock, responder: &impl Responder<M>) {
        let Some(l) = self.lanes.get(lane) else {
            return;
        };
        while !self.stop.load(Ordering::Acquire) {
            self.answer_due(lane, clock.now(), responder);
            let mut w = l.watches();
            if self.stop.load(Ordering::Acquire) {
                break;
            }
            // Armed meanwhile, due already, or to be answered at once: look
            // again now.
            let now = clock.now();
            let soonest = match w.by_due.first_key_value() {
                Some(_) if w.overdue => now,
                Some(((due, _), _)) => (*due).min(now + LOOK_EVERY),
                None => now + LOOK_EVERY,
            };
            let wait = soonest.saturating_duration_since(now);
            if wait.is_zero() {
                continue;
            }
            w.wakes_at = Some(soonest);
            let (mut w, _) = l.wake.wait_timeout(w, wait).unwrap_or_else(PoisonError::into_inner);
            w.wakes_at = None;
        }
        // The workers have stopped (`es::stop_threads`): a message still
        // here is one no one else will answer.
        loop {
            let taken = l.watches().by_due.pop_first();
            let Some((_, watch)) = taken else {
                break;
            };
            if watch.ticket.claim() {
                let refused = responder.answer(&watch.item);
                watch.ticket.answered(refused);
                if refused {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                }
                self.answered.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Stop [`Watchdog::run`] on every lane, once each has answered what it
    /// still holds.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        for l in &self.lanes {
            // Under the lock, so a thread about to wait sees the flag first.
            let w = l.watches();
            l.wake.notify_all();
            drop(w);
        }
    }

    /// Release every message still held, once no thread runs any lane.
    pub fn release(&self) {
        for l in &self.lanes {
            let held = std::mem::take(&mut l.watches().by_due);
            drop(held);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use std::thread;

    /// A clock the test moves by hand.
    struct Fake(StdMutex<Instant>);

    impl Fake {
        fn at(t: Instant) -> Fake {
            Fake(StdMutex::new(t))
        }
        fn advance(&self, d: Duration) {
            *self.0.lock().unwrap() += d;
        }
    }

    impl Clock for Fake {
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
    }

    /// Records each message it answered, refusing those marked so.
    #[derive(Default)]
    struct Answers(StdMutex<Vec<&'static str>>);

    impl Responder<(&'static str, bool)> for Answers {
        fn answer(&self, item: &(&'static str, bool)) -> bool {
            self.0.lock().unwrap().push(item.0);
            item.1
        }
    }

    #[test]
    fn a_message_is_answered_by_half_the_time_left_before_its_deadline() {
        let t0 = Instant::now();
        assert_eq!(answer_by(t0, Some(t0 + Duration::from_millis(3_500))), t0 + Duration::from_millis(1_750));
        assert_eq!(answer_by(t0, Some(t0)), t0, "nothing left");
        assert_eq!(answer_by(t0, None), t0 + NO_DEADLINE);
    }

    /// What is still held when the watchdog stops is answered then, and each
    /// answer kept with its ticket.
    #[test]
    fn an_answer_given_as_the_watchdog_stops_is_kept_with_its_ticket() {
        let dog: Watchdog<(&'static str, bool)> = Watchdog::new(1);
        let clock = Fake::at(Instant::now());
        let answers = Answers::default();
        let arm = |name, refuse| {
            let ticket = Arc::new(Ticket::default());
            dog.arm(0, Watch { ticket: Arc::clone(&ticket), due: clock.now() + Duration::from_secs(3), item: (name, refuse) });
            ticket
        };
        let (one, two, taken) = (arm("one", true), arm("two", false), arm("taken", true));
        assert!(taken.claim());
        dog.stop();
        dog.run(0, &clock, &answers);
        assert_eq!(*answers.0.lock().unwrap(), ["one", "two"]);
        assert_eq!((one.refused(), two.refused(), taken.refused()), (Some(true), Some(false), None));
    }

    /// With a fake clock: a decision that answers in time leaves the
    /// watchdog nothing to do; one that does not is answered at its time,
    /// once, and the decision's own answer, later, finds it taken.
    #[test]
    fn the_watchdog_answers_only_what_its_worker_has_not_and_only_once() {
        let dog: Watchdog<(&'static str, bool)> = Watchdog::new(2);
        let clock = Fake::at(Instant::now());
        let answers = Answers::default();
        let arm = |lane, name, refuse, after: u64| {
            let ticket = Arc::new(Ticket::default());
            let key = dog.arm(lane, Watch { ticket: Arc::clone(&ticket), due: clock.now() + Duration::from_millis(after), item: (name, refuse) });
            (ticket, key)
        };

        // In time: the worker claims, answers and withdraws.
        let (fast, key) = arm(0, "fast", false, 1_750);
        assert!(fast.claim(), "the worker answers first");
        dog.withdraw(0, key);
        clock.advance(Duration::from_secs(2));
        assert_eq!(dog.answer_due(0, clock.now(), &answers), None);
        assert!(answers.0.lock().unwrap().is_empty());

        // Too slow, on both clients at once: each is answered at its time.
        let (slow, slow_key) = arm(0, "slow", true, 1_750);
        let (other, _) = arm(1, "other", false, 3_000);
        clock.advance(Duration::from_millis(1_000));
        assert_eq!(dog.answer_due(0, clock.now(), &answers), Some(clock.now() + Duration::from_millis(750)));
        assert_eq!(dog.answer_due(1, clock.now(), &answers), Some(clock.now() + Duration::from_millis(2_000)));
        assert!(answers.0.lock().unwrap().is_empty(), "not due yet");
        clock.advance(Duration::from_millis(750));
        assert_eq!(dog.answer_due(0, clock.now(), &answers), None);
        assert_eq!(*answers.0.lock().unwrap(), ["slow"]);
        assert_eq!(dog.answer_due(1, clock.now(), &answers), Some(clock.now() + Duration::from_millis(1_250)));
        assert!(!slow.claim(), "the decision's own answer, later, is never sent");
        assert_eq!(fast.refused(), None, "the worker's own answer is not the watchdog's");
        assert_eq!((slow.refused(), other.refused()), (Some(true), None), "the watchdog's is kept, once given");
        dog.withdraw(0, slow_key);
        clock.advance(Duration::from_secs(5));
        dog.answer_due(1, clock.now(), &answers);
        assert_eq!(*answers.0.lock().unwrap(), ["slow", "other"]);
        assert!(!other.claim());
        assert_eq!(other.refused(), Some(false));
        assert_eq!((dog.answered.load(Ordering::Relaxed), dog.refused.load(Ordering::Relaxed)), (2, 1));
        // Nothing is answered twice.
        clock.advance(Duration::from_secs(5));
        for lane in [0, 1] {
            assert_eq!(dog.answer_due(lane, clock.now(), &answers), None);
        }
        assert_eq!(answers.0.lock().unwrap().len(), 2);
    }

    /// A lane holds every message waiting, and answers them in the order
    /// they fall due, whatever order they came in.
    #[test]
    fn a_lane_holds_every_message_and_answers_each_at_its_time() {
        let dog: Watchdog<(&'static str, bool)> = Watchdog::new(1);
        let t = Instant::now();
        for (name, after) in [("third", 3_000), ("first", 1_000), ("second", 2_000), ("also first", 1_000)] {
            dog.arm(0, Watch { ticket: Arc::new(Ticket::default()), due: t + Duration::from_millis(after), item: (name, false) });
        }
        let answers = Answers::default();
        assert_eq!(dog.answer_due(0, t + Duration::from_millis(1_500), &answers), Some(t + Duration::from_millis(2_000)));
        assert_eq!(*answers.0.lock().unwrap(), ["first", "also first"]);
        dog.answer_due(0, t + Duration::from_millis(3_000), &answers);
        assert_eq!(*answers.0.lock().unwrap(), ["first", "also first", "second", "third"]);
    }

    /// The thresholds on the worker's time on one message, as pure
    /// functions: overdue, so everything waiting is answered at once; stuck,
    /// so guardd exits. An idle worker is neither.
    #[test]
    fn a_worker_on_one_message_too_long_is_overdue_then_stuck() {
        let t = Instant::now();
        assert!(!overdue(None, t + STUCK * 2));
        assert!(!stuck(None, t + STUCK * 2));
        assert!(!overdue(Some(t), t + OVERDUE - Duration::from_millis(1)));
        assert!(overdue(Some(t), t + OVERDUE));
        assert!(!stuck(Some(t), t + STUCK - Duration::from_millis(1)));
        assert!(stuck(Some(t), t + STUCK));
        assert!(stuck(Some(t), t + STUCK + Duration::from_secs(60)));
        // A clock that reads earlier than the worker's start is no time on it.
        assert!(!stuck(Some(t + STUCK), t));
        // The worker's start, as the watchdog keeps it, to the nanosecond.
        let dog: Watchdog<(&'static str, bool)> = Watchdog::new(1);
        let at = Instant::now() + Duration::from_nanos(1_234);
        dog.begin(0, at);
        assert_eq!(dog.busy_since(0), Some(at));
        dog.end(0);
        assert_eq!(dog.busy_since(0), None);
    }

    /// With a fake clock: the worker is stuck on its first message while
    /// 100 more AUTH messages arrive, 20 ms apart, half with the shortest
    /// window and half with the usual one. Each is answered by its own due
    /// time: once the worker is overdue, every one waiting at once, and each
    /// later one as it comes. None is answered twice, and the worker,
    /// unstuck, answers none of them.
    #[test]
    fn a_stuck_worker_has_every_message_behind_it_answered_by_its_due_time_and_none_twice() {
        let dog: Watchdog<(&'static str, bool)> = Watchdog::new(1);
        let clock = Fake::at(Instant::now());
        let names: Vec<&'static str> = (0..=100).map(|n| &*format!("m{n}").leak()).collect();
        let answered: StdMutex<Vec<(&'static str, Instant)>> = StdMutex::new(Vec::new());
        struct At<'a>(&'a Fake, &'a StdMutex<Vec<(&'static str, Instant)>>);
        impl Responder<(&'static str, bool)> for At<'_> {
            fn answer(&self, item: &(&'static str, bool)) -> bool {
                self.1.lock().unwrap().push((item.0, self.0.now()));
                false
            }
        }
        let responder = At(&clock, &answered);
        let t0 = clock.now();
        let mut armed = Vec::new();
        for (n, name) in names.iter().copied().enumerate() {
            let entry = t0 + Duration::from_millis(20 * n as u64);
            while clock.now() < entry {
                clock.advance(Duration::from_millis(1));
                dog.answer_due(0, clock.now(), &responder);
            }
            let window = if n % 2 == 0 { 3_500 } else { 15_000 };
            let due = answer_by(entry, Some(entry + Duration::from_millis(window)));
            let ticket = Arc::new(Ticket::default());
            let key = dog.arm(0, Watch { ticket: Arc::clone(&ticket), due, item: (name, false) });
            if n == 0 {
                // The worker takes the first message, and hangs on it.
                dog.begin(0, entry);
            }
            armed.push((name, due, ticket, key));
            dog.answer_due(0, clock.now(), &responder);
        }
        // Time passes, the worker still on its first message.
        for _ in 0..10_000 {
            clock.advance(Duration::from_millis(1));
            dog.answer_due(0, clock.now(), &responder);
        }
        let answered = answered.lock().unwrap().clone();
        assert_eq!(answered.len(), names.len(), "every message answered");
        for (name, due, _, _) in &armed {
            let at: Vec<Instant> = answered.iter().filter(|a| a.0 == *name).map(|a| a.1).collect();
            assert_eq!(at.len(), 1, "{name} answered once");
            assert!(at[0] <= *due, "{name} answered by its due time");
        }
        // The first is answered once the worker is overdue, before its own
        // due time; one that came later is answered as it arrives.
        assert_eq!(answered[0], ("m0", t0 + OVERDUE));
        let late = answered.iter().find(|a| a.0 == "m100").unwrap();
        assert_eq!(late.1, t0 + Duration::from_millis(2_000));
        // Unstuck, the worker goes through them in order: each was answered,
        // so it sends nothing, and withdraws each.
        dog.end(0);
        for (_, _, ticket, key) in &armed {
            assert!(!ticket.claim(), "the worker's answer is never sent");
            dog.withdraw(0, *key);
        }
        assert_eq!(dog.answer_due(0, clock.now(), &responder), None);
        assert_eq!(dog.answered.load(Ordering::Relaxed), 101);
    }

    /// Answers the main lane's message only once released, as the main
    /// client's answer may wait for the index; any other at once.
    #[derive(Default)]
    struct Held {
        release: std::sync::atomic::AtomicBool,
        answered: StdMutex<Vec<&'static str>>,
    }

    impl Responder<(&'static str, bool)> for Held {
        fn answer(&self, item: &(&'static str, bool)) -> bool {
            let start = Instant::now();
            while item.0 == "held" && !self.release.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(20) {
                thread::sleep(Duration::from_millis(1));
            }
            self.answered.lock().unwrap().push(item.0);
            item.1
        }
    }

    /// With the fake clock standing still, the main lane's answer is
    /// held, and the self-protection lane's message, falling due meanwhile,
    /// is answered without waiting for it.
    #[test]
    fn a_held_answer_on_one_lane_never_delays_another_lanes() {
        let dog: Watchdog<(&'static str, bool)> = Watchdog::new(2);
        let clock = Fake::at(Instant::now());
        let held = Held::default();
        thread::scope(|s| {
            for lane in [0, 1] {
                let (dog, clock, held) = (&dog, &clock, &held);
                s.spawn(move || dog.run(lane, clock, held));
            }
            let main = Arc::new(Ticket::default());
            dog.arm(0, Watch { ticket: Arc::clone(&main), due: clock.now(), item: ("held", true) });
            // The main lane's answer has begun, and waits.
            let start = Instant::now();
            while !main.claimed() && start.elapsed() < Duration::from_secs(10) {
                thread::sleep(Duration::from_millis(1));
            }
            let other = Arc::new(Ticket::default());
            dog.arm(1, Watch { ticket: Arc::clone(&other), due: clock.now(), item: ("self-protection", false) });
            let start = Instant::now();
            while !held.answered.lock().unwrap().contains(&"self-protection") && start.elapsed() < Duration::from_secs(10) {
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(*held.answered.lock().unwrap(), ["self-protection"], "answered while the main lane's answer is held");
            held.release.store(true, Ordering::Release);
            let start = Instant::now();
            while held.answered.lock().unwrap().len() < 2 && start.elapsed() < Duration::from_secs(10) {
                thread::sleep(Duration::from_millis(1));
            }
            dog.stop();
        });
        assert_eq!(*held.answered.lock().unwrap(), ["self-protection", "held"]);
        assert_eq!((dog.answered.load(Ordering::Relaxed), dog.refused.load(Ordering::Relaxed)), (2, 1));
    }

    /// Ends the worker's message at the first answer, as a worker that
    /// catches up while the watchdog is answering does.
    struct CatchesUp<'a>(&'a Watchdog<(&'static str, bool)>, Answers);

    impl Responder<(&'static str, bool)> for CatchesUp<'_> {
        fn answer(&self, item: &(&'static str, bool)) -> bool {
            self.0.end(0);
            self.1.answer(item)
        }
    }

    /// Once an overdue worker catches up, the messages not yet due are its own
    /// to answer; and what is answered at the stop counts its refusals.
    #[test]
    fn a_worker_that_catches_up_keeps_the_messages_not_yet_due() {
        let dog: Watchdog<(&'static str, bool)> = Watchdog::new(1);
        let start = Instant::now();
        let clock = Fake::at(start + Duration::from_secs(3_600));
        let later = clock.now() + Duration::from_secs(3_600);
        for name in ["first", "second", "third"] {
            dog.arm(0, Watch { ticket: Arc::new(Ticket::default()), due: later, item: (name, true) });
        }
        dog.begin(0, start);
        let answers = CatchesUp(&dog, Answers::default());
        assert_eq!(dog.answer_due(0, clock.now(), &answers), Some(later));
        assert_eq!(*answers.1.0.lock().unwrap(), ["first"]);
        dog.stop.store(true, Ordering::Release);
        dog.run(0, &clock, &answers);
        assert_eq!(*answers.1.0.lock().unwrap(), ["first", "second", "third"]);
        assert_eq!((dog.answered.load(Ordering::Relaxed), dog.refused.load(Ordering::Relaxed)), (3, 3));
    }

    /// Answers each main-lane message slowly, a millisecond each, and counts.
    #[derive(Default)]
    struct Slow(StdMutex<Vec<(&'static str, Instant)>>);

    impl Responder<(&'static str, bool)> for Slow {
        fn answer(&self, item: &(&'static str, bool)) -> bool {
            if item.0 == "main" {
                thread::sleep(Duration::from_millis(1));
            }
            self.0.lock().unwrap().push((item.0, Instant::now()));
            false
        }
    }

    /// On their threads with the real clock: the main client's lane has a
    /// backlog of 2,000 messages all due, each answered slowly, and a
    /// self-protection message falling due meanwhile is answered at its
    /// time, not after the backlog.
    #[test]
    fn the_self_protection_lane_is_never_delayed_by_the_main_lanes_backlog() {
        let dog: Watchdog<(&'static str, bool)> = Watchdog::new(2);
        let slow = Slow::default();
        let mut due = Instant::now();
        thread::scope(|s| {
            for lane in [0, 1] {
                let (dog, slow) = (&dog, &slow);
                s.spawn(move || dog.run(lane, &Monotonic, slow));
            }
            let t0 = Instant::now();
            for _ in 0..2_000 {
                dog.arm(0, Watch { ticket: Arc::new(Ticket::default()), due: t0, item: ("main", false) });
            }
            due = t0 + Duration::from_millis(50);
            dog.arm(1, Watch { ticket: Arc::new(Ticket::default()), due, item: ("self-protection", false) });
            let start = Instant::now();
            while slow.0.lock().unwrap().len() < 2_001 && start.elapsed() < Duration::from_secs(30) {
                thread::sleep(Duration::from_millis(5));
            }
            dog.stop();
        });
        let answered = slow.0.into_inner().unwrap();
        assert_eq!(answered.len(), 2_001);
        let (at, (_, when)) = answered.iter().enumerate().find(|(_, a)| a.0 == "self-protection").unwrap();
        assert!(at < 1_000, "answered before the main lane's backlog was through ({at})");
        assert!(when.saturating_duration_since(due) < Duration::from_millis(500), "answered {:?} after its due time", when.saturating_duration_since(due));
    }

    /// On its thread with the real clock: a decision held past its share is
    /// answered by the watchdog in time, and its own late answer is not
    /// sent; a quick one is never answered twice; and once stopped, the
    /// watchdog answers what no one has before it returns.
    #[test]
    fn on_its_thread_the_watchdog_answers_a_held_decision_in_time() {
        let dog: Arc<Watchdog<(&'static str, bool)>> = Arc::new(Watchdog::new(1));
        let answers = Arc::new(Answers::default());
        let runner = {
            let (dog, answers) = (Arc::clone(&dog), Arc::clone(&answers));
            thread::spawn(move || dog.run(0, &Monotonic, &*answers))
        };
        let window = Duration::from_millis(400);
        let decide = |name: &'static str, takes: Duration| {
            let entry = Instant::now();
            let ticket = Arc::new(Ticket::default());
            let key = dog.arm(0, Watch { ticket: Arc::clone(&ticket), due: answer_by(entry, Some(entry + window)), item: (name, true) });
            thread::sleep(takes);
            let sent_by_worker = ticket.claim();
            dog.withdraw(0, key);
            (sent_by_worker, entry.elapsed())
        };
        let (by_worker, _) = decide("quick", Duration::from_millis(10));
        assert!(by_worker);
        let (by_worker, _) = decide("held", Duration::from_millis(600));
        assert!(!by_worker, "the watchdog answered first");
        // Left for the watchdog, not yet due, when it stops.
        dog.arm(0, Watch { ticket: Arc::new(Ticket::default()), due: Instant::now() + Duration::from_secs(60), item: ("left", false) });
        dog.stop();
        runner.join().unwrap();
        assert_eq!(*answers.0.lock().unwrap(), ["held", "left"]);
    }
}
