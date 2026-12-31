//! The worker's steps, each bounded by time as well as by count.
//!
//! One thread decides every open, so what it does between two of them is cut
//! into steps, each watched by the watchdog. A drain of the process events
//! connector stops at [`DRAIN_FOR`] as it does at its count of datagrams, and
//! so do the moves into sessions' cgroups it asks for ([`Moves`]), each of
//! which can wait on the kernel for tens of milliseconds on a starved
//! machine. What is left goes on in the next step.
//!
//! Until a drain's moves are all made nothing more is read of the connector,
//! and the drain says that it has reached no time; and one that only finished
//! an earlier read says that more waits, since it read nothing of what came
//! after ([`Drain`]). So an open waits for the worker, and past its deadline is
//! answered by the fail-closed path; Guard's BPF programs go on judging every
//! process stamped since the last word as a script's; and a request waits its
//! turn ([`Turns`]) until lineage has reached the moment it was made.
//!
//! What a step took is kept by part ([`Spent`]) and by the calls the kernel
//! can keep it in ([`crate::calls`]), and said for a slow one, at most once
//! every [`SAY_EVERY`] ([`Slow`]). How far lineage is behind is said
//! too, by another thread, since the worker may be what stands still
//! ([`Behind`]).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::calls::Made;
use crate::outside::keep::applied_to;
use crate::procfs::Reader;
use crate::procs::{Join, Procs};
use crate::watchdog::{Key, Watchdog};

/// How long one drain may read and apply process events, or make moves,
/// before it leaves the rest for the next step: a tenth of the default
/// deadline, so that opens and requests are answered between two. One event or
/// one move is always made, so a step may pass it by what that one takes.
pub const DRAIN_FOR: Duration = Duration::from_millis(100);

/// How many rounds of moves one drain makes: a move can settle a session's
/// window, which asks for more (`procs.rs`, `Window`).
pub const MOVE_ROUNDS: usize = 4;

/// How often at most a slow step is said; those between are counted.
pub const SAY_EVERY: Duration = Duration::from_secs(10);

/// What a step's time goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Part {
    /// Deciding, answering and recording: all that is not named below.
    Rest = 0,
    /// Reading process events and applying them, each reading `/proc`.
    Events = 1,
    /// Moving processes into their sessions' cgroups.
    Moves = 2,
    /// Reading every process from `/proc` again, after a loss.
    Reread = 3,
    /// Reading and judging the notifications of renames and links.
    Notes = 4,
}

const PARTS: usize = 5;

impl Part {
    const ALL: [Part; PARTS] = [Part::Events, Part::Moves, Part::Reread, Part::Notes, Part::Rest];

    pub fn of(n: u8) -> Part {
        Part::ALL.into_iter().find(|p| *p as u8 == n).unwrap_or(Part::Rest)
    }

    /// What the log calls it.
    pub fn words(self) -> &'static str {
        match self {
            Part::Rest => "deciding and the rest",
            Part::Events => "process events",
            Part::Moves => "moves into sessions' cgroups",
            Part::Reread => "reading /proc again",
            Part::Notes => "notes of renames",
        }
    }
}

/// A step's time and pieces of work, by part.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Spent {
    time: [Duration; PARTS],
    pieces: [u64; PARTS],
}

impl Spent {
    pub fn of(&self, p: Part) -> (Duration, u64) {
        (self.time[p as usize], self.pieces[p as usize])
    }

    fn describe(&self) -> String {
        let parts: Vec<String> = Part::ALL
            .iter()
            .map(|p| {
                let (time, n) = self.of(*p);
                let n = if *p == Part::Rest { String::new() } else { format!(" ({n})") };
                format!("{} {} ms{n}", p.words(), time.as_millis())
            })
            .collect();
        parts.join(", ")
    }
}

/// When a slow step was last said, and those since.
#[derive(Debug, Default)]
struct Slow {
    said: Option<Instant>,
    unsaid: u64,
    longest: Duration,
}

impl Slow {
    /// The line for a step that took `total`, if one may be said at `now`.
    fn line(&mut self, what: &str, total: Duration, spent: &Spent, calls: &Made, now: Instant) -> Option<String> {
        if self.said.is_some_and(|at| now.saturating_duration_since(at) < SAY_EVERY) {
            self.unsaid += 1;
            self.longest = self.longest.max(total);
            return None;
        }
        self.said = Some(now);
        let before = match std::mem::take(&mut self.unsaid) {
            0 => String::new(),
            n => format!("; {n} more since the last such line, the longest {} ms", self.longest.as_millis()),
        };
        self.longest = Duration::ZERO;
        Some(format!("a slow step of the worker's: {} ms on {what}: {}{}{before}", total.as_millis(), spent.describe(), calls.describe()))
    }
}

/// The worker's steps, on the watchdog's clock and in the log's words. The
/// clock is passed in.
pub struct Steps {
    dog: Arc<Watchdog>,
    now: Box<dyn Fn() -> Instant>,
    what: &'static str,
    began: Instant,
    /// When the part it is on began.
    mark: Instant,
    part: Part,
    spent: Spent,
    slow: Slow,
}

impl Steps {
    pub fn new(dog: Arc<Watchdog>, now: impl Fn() -> Instant + 'static) -> Steps {
        let at = now();
        Steps { dog, now: Box::new(now), what: "", began: at, mark: at, part: Part::Rest, spent: Spent::default(), slow: Slow::default() }
    }

    pub fn now(&self) -> Instant {
        (self.now)()
    }

    /// A step begins, on `what`; when it did.
    pub fn begin(&mut self, what: &'static str) -> Instant {
        let at = self.now();
        self.dog.begin(at);
        self.dog.doing(Part::Rest);
        self.dog.worker_calls.take();
        (self.what, self.began, self.mark, self.part, self.spent) = (what, at, at, Part::Rest, Spent::default());
        at
    }

    /// The step turns to `part`; the one it was on, to turn back to.
    pub fn on(&mut self, part: Part) -> Part {
        let at = self.now();
        self.spent.time[self.part as usize] += at.saturating_duration_since(self.mark);
        self.mark = at;
        self.dog.doing(part);
        std::mem::replace(&mut self.part, part)
    }

    /// A piece of the part it is on is done, which the watchdog counts as
    /// getting on; whether `until` is still to come.
    pub fn did_one(&mut self, until: Instant) -> bool {
        let at = self.now();
        self.spent.pieces[self.part as usize] += 1;
        self.dog.got_on(at);
        at < until
    }

    /// The same, while `key`'s open waits for its answer: what it rests on is
    /// read for as long as it does, and no longer.
    pub fn did_one_for(&mut self, key: Key) -> bool {
        let at = self.now();
        self.did_one(at);
        self.dog.still_waiting(key)
    }

    /// The same, for a move into a cgroup, which lineage waits for.
    fn did_a_move(&mut self, until: Instant) {
        self.dog.placed(self.now());
        self.did_one(until);
    }

    /// Lineage is applied up to `to`, on the connector's clock.
    fn reached(&mut self, to: u64) {
        self.dog.lineage_at(to, self.now());
    }

    /// The step is over; the line to log, if it was slow: if it lasted until
    /// the watchdog answered every open for the worker, in time or not.
    pub fn end(&mut self) -> Option<String> {
        self.on(Part::Rest);
        self.dog.end();
        let total = self.mark.saturating_duration_since(self.began);
        let calls = self.dog.worker_calls.take();
        if total < self.dog.overdue_after() {
            return None;
        }
        self.slow.line(self.what, total, &self.spent, &calls, self.mark)
    }

    #[cfg(test)]
    pub fn spent(&self) -> Spent {
        self.spent
    }
}

/// The moves a drain asks for, made within its time. Those left go on in the
/// next step, before lineage is asked for more, since a session's path is
/// worked out from its outer session's, which may wait here still.
#[derive(Default)]
pub struct Moves {
    left: VecDeque<Join>,
    rounds: usize,
}

impl Moves {
    /// Make moves with `make` while `more_time` says so after each; true once
    /// every one the drain asked for is made.
    pub fn go_on<R: Reader>(&mut self, procs: &mut Procs<R>, mut make: impl FnMut(&mut Procs<R>, Join), mut more_time: impl FnMut() -> bool) -> bool {
        loop {
            while let Some(j) = self.left.pop_front() {
                make(procs, j);
                if !more_time() {
                    return false;
                }
            }
            if self.rounds < MOVE_ROUNDS {
                self.rounds += 1;
                self.left = procs.take_joins().into();
            }
            if self.left.is_empty() {
                self.rounds = 0;
                return true;
            }
        }
    }
}

/// What one read of the connector gave, on the clock its events carry.
#[derive(Clone, Copy, Debug, Default)]
pub struct Took {
    /// When the read began.
    pub read_start: u64,
    /// The latest time an event it read carried, 0 for none.
    pub last: u64,
    /// More may be waiting: it stopped at its count, or its time was out.
    pub more: bool,
    /// The kernel dropped events since the read before.
    pub lost: bool,
    /// It failed, so it proves nothing past its last event.
    pub failed: bool,
}

/// What a drain is made of: the daemon's connector, lineage and cgroups.
pub trait Work {
    /// What a read keeps to be applied, and told once it is.
    type Got;
    /// Read the process events waiting, and apply or keep each, while
    /// `more_time`, asked after each, says so.
    fn read(&mut self, more_time: &mut dyn FnMut() -> bool) -> (Took, Self::Got);
    /// Apply one event kept; false where none is left.
    fn apply_one(&mut self, got: &mut Self::Got) -> bool;
    /// The step ends with some of the events kept applied, the rest left.
    fn in_part(&mut self);
    /// Every event read is applied.
    fn settle(&mut self, took: &Took, got: &mut Self::Got);
    /// Events were lost: read every process from `/proc` again, `each` called
    /// for each; when that began.
    fn reread(&mut self, each: &mut dyn FnMut()) -> u64;
    /// Make the moves lineage asks for, `each` called as each write to a
    /// cgroup returns, while `more_time`, asked after each move, says so;
    /// whether every one is made.
    fn moves(&mut self, each: &mut dyn FnMut(), more_time: &mut dyn FnMut() -> bool) -> bool;
    /// Lineage is applied, its moves made, up to `to`.
    fn reached(&mut self, took: &Took, got: &Self::Got, to: u64);
}

/// A read whose events are not all applied, or its moves not all made.
struct Left<G> {
    took: Took,
    got: G,
    applied: bool,
    reread: Option<u64>,
}

/// What one drain did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Went {
    /// All it read is applied, and every move made; else it left some for the
    /// next.
    pub done: bool,
    /// More may be waiting.
    pub more: bool,
    /// The latest time an event it applied carried; 0 for none, or where it
    /// is not done.
    pub last: u64,
}

impl Went {
    const LEFT: Went = Went { done: false, more: true, last: 0 };
}

/// The drains of the connector, one after another, each going on with what
/// the last left.
pub struct Drain<G> {
    left: Option<Left<G>>,
    reached: u64,
    failed: bool,
}

impl<G> Default for Drain<G> {
    fn default() -> Drain<G> {
        Drain { left: None, reached: 0, failed: false }
    }
}

impl<G> Drain<G> {
    /// The time, on the connector's clock, up to which lineage is applied and
    /// its moves made. Moved only by a drain that left nothing.
    pub fn reached(&self) -> u64 {
        self.reached
    }

    /// Whether the last read failed, so that reading again at once would
    /// likely fail too.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// One drain, in the time a step gives it ([`DRAIN_FOR`]).
    pub fn go_on(&mut self, work: &mut impl Work<Got = G>, steps: &mut Steps) -> Went {
        let was = steps.on(Part::Events);
        let done = self.within(work, steps);
        steps.on(was);
        done
    }

    fn within(&mut self, work: &mut impl Work<Got = G>, steps: &mut Steps) -> Went {
        let until = steps.now() + DRAIN_FOR;
        // Nothing is read below where there was something left, so what came
        // since that read waits.
        let resumed = self.left.is_some();
        self.failed = false;
        let mut d = self.left.take().unwrap_or_else(|| {
            let (took, got) = work.read(&mut || steps.did_one(until));
            Left { took, got, applied: false, reread: None }
        });
        if !d.applied {
            while work.apply_one(&mut d.got) {
                if !steps.did_one(until) {
                    work.in_part();
                    self.left = Some(d);
                    return Went::LEFT;
                }
            }
            work.settle(&d.took, &mut d.got);
            if d.took.lost {
                // As long as there are processes, so not in parts.
                steps.on(Part::Reread);
                d.reread = Some(work.reread(&mut || {
                    let now = steps.now();
                    steps.did_one(now);
                }));
            }
            d.applied = true;
        }
        // Before any open is decided: a root is moved before the first open it
        // makes after its exec is answered, so before its own code runs.
        steps.on(Part::Moves);
        let moved = {
            let steps = std::cell::RefCell::new(&mut *steps);
            work.moves(
                &mut || {
                    steps.borrow_mut().did_a_move(until);
                },
                &mut || steps.borrow().now() < until,
            )
        };
        if !moved {
            self.left = Some(d);
            return Went::LEFT;
        }
        self.reached = applied_to(self.reached, d.took.read_start, d.took.last, d.took.more || d.took.failed, d.reread);
        steps.reached(self.reached);
        work.reached(&d.took, &d.got, self.reached);
        self.failed = d.took.failed;
        Went { done: true, more: d.took.more || resumed, last: d.took.last }
    }
}

/// How far behind lineage may be before it is said, and how often after.
pub const BEHIND: Duration = Duration::from_secs(5);

/// The line for lineage that is behind, whatever the worker is on, looked at
/// by the watchdog's overseer.
#[derive(Debug, Default)]
pub struct Behind {
    /// Since when, the furthest it was, and when last said, with the work
    /// done by then.
    was: Option<(Instant, Duration, Instant, u64)>,
}

impl Behind {
    /// Lineage is `lag` behind at `now`, `waiting` opens wait for an answer,
    /// and the worker has done `work` pieces of work since the start;
    /// `programs` for whether Guard's BPF programs judge by lineage. The line
    /// to log, if one is due.
    pub fn look(&mut self, now: Instant, lag: Duration, waiting: u64, work: u64, programs: bool) -> Option<String> {
        if lag < BEHIND {
            let (since, most, ..) = self.was.take()?;
            return Some(format!(
                "process lineage has caught up, after {} s of being behind, by {} s at most",
                (now.saturating_duration_since(since) + BEHIND).as_secs(),
                most.as_secs()
            ));
        }
        let (since, most, said, done) = self.was.unwrap_or((now, lag, now, work));
        let due = self.was.is_none() || now.saturating_duration_since(said) >= SAY_EVERY;
        self.was = Some((since, most.max(lag), if due { now } else { said }, if due { work } else { done }));
        due.then(|| {
            let done = if now == since { String::new() } else { format!(", {} pieces of work done since the last such line", work.saturating_sub(done)) };
            let judged = if programs { "what started since is judged as a script's by Guard's BPF programs, and an open from it" } else { "an open from what started since" };
            format!(
                "PROCESS LINEAGE IS {} S BEHIND: {judged} is answered late, \
                 from the fail-closed path, so a program of yours just started may be refused; {waiting} opens wait for an answer{done}",
                lag.as_secs()
            )
        })
    }
}

/// Whose turn is next: a request lineage has reached, in every other turn, so
/// that neither the requests nor the opens wait for the other, or what comes
/// next.
pub struct Turns<T> {
    parked: Parked<T>,
    answered_one: bool,
}

impl<T> Default for Turns<T> {
    fn default() -> Turns<T> {
        Turns { parked: Parked::default(), answered_one: false }
    }
}

impl<T> Turns<T> {
    /// The request whose turn it is, lineage applied to `reached`.
    pub fn next(&mut self, reached: u64) -> Option<T> {
        let ready = if self.answered_one { None } else { self.parked.ready(reached) };
        self.answered_one = ready.is_some();
        ready
    }

    /// How long to wait for what comes next: not at all while anything is
    /// left to do, `behind` what the last drain left, else `idle`; and that
    /// too after a read that `failed`, which a request may wait on for ever.
    pub fn wait(&self, behind: bool, failed: bool, idle: Duration) -> Duration {
        if self.left(behind, failed) { Duration::ZERO } else { idle }
    }

    /// Whether anything is left to do that a drain now would bring on.
    pub fn left(&self, behind: bool, failed: bool) -> bool {
        !failed && (behind || !self.parked.is_empty())
    }

    /// `asked` came, at `at`: kept until lineage reaches it, if it `waits`
    /// for that, else given back.
    pub fn came(&mut self, at: u64, asked: T, waits: bool) -> Option<T> {
        if !waits {
            return Some(asked);
        }
        self.parked.put(at, asked);
        None
    }
}

/// Requests that wait until lineage is applied as far as the moment each was
/// made, in the order they came, so that a step is never spent bringing it
/// there for one.
struct Parked<T> {
    waiting: VecDeque<(u64, T)>,
}

impl<T> Default for Parked<T> {
    fn default() -> Parked<T> {
        Parked { waiting: VecDeque::new() }
    }
}

impl<T> Parked<T> {
    /// Keep `request`, made at `at` on the connector's clock.
    fn put(&mut self, at: u64, request: T) {
        self.waiting.push_back((at, request));
    }

    /// The first request, if lineage has reached its moment.
    fn ready(&mut self, reached: u64) -> Option<T> {
        if self.waiting.front().is_none_or(|(at, _)| *at > reached) {
            return None;
        }
        self.waiting.pop_front().map(|(_, r)| r)
    }

    fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }
}

/// The records of what the BPF programs refused, taken from their queue a
/// batch at a time: one waits for lineage, and none is taken meanwhile,
/// since the counts taken with a batch rest on every record before it
/// having been told.
pub struct OneBatch<T> {
    held: Option<(T, bool)>,
    again: bool,
}

impl<T> Default for OneBatch<T> {
    fn default() -> OneBatch<T> {
        OneBatch { held: None, again: false }
    }
}

impl<T> OneBatch<T> {
    /// A wake: a batch taken by `take`, with whether more wait, unless one
    /// is held; whether one was.
    pub fn wake(&mut self, take: impl FnOnce() -> (T, bool)) -> bool {
        if self.held.is_some() {
            self.again = true;
            return false;
        }
        self.held = Some(take());
        true
    }

    /// The batch held, its turn come, and whether another wake is owed.
    pub fn due(&mut self) -> Option<(T, bool)> {
        let again = std::mem::take(&mut self.again);
        self.held.take().map(|(batch, more)| (batch, more || again))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::rc::Rc;

    use lineage::{Matcher, RootRule};
    use model::AgentKind;

    use super::*;
    use crate::connector::tests::{exec_at, fork_at};
    use crate::connector::{MAX_DATAGRAMS, Read, drain_until, drain_with};
    use crate::procfs::{Alive, Image, Start};
    use crate::watchdog::Watch;

    const MS: Duration = Duration::from_millis(1);
    const NAME: &str = "guard-0123456789abcdef0123456789abcdef";
    const AGENT: &str = "/opt/stand-in/agent-sh";

    /// A clock that goes on only as the work it is told of does.
    #[derive(Clone)]
    struct Clock(Rc<Cell<Instant>>, Instant);

    impl Clock {
        fn new() -> Clock {
            let t0 = Instant::now();
            Clock(Rc::new(Cell::new(t0)), t0)
        }
        fn pass(&self, d: Duration) {
            self.0.set(self.0.get() + d);
        }
        fn now(&self) -> Instant {
            self.0.get()
        }
        /// The connector's.
        fn ns(&self) -> u64 {
            (self.0.get() - self.1).as_nanos() as u64 + 1
        }
        fn steps(&self, dog: &Arc<Watchdog>) -> Steps {
            let at = self.0.clone();
            Steps::new(Arc::clone(dog), move || at.get())
        }
    }

    /// `/proc`, each read of a process taking `read`.
    struct Slow {
        clock: Clock,
        read: Duration,
        images: RefCell<HashMap<u32, Image>>,
        cgroups: RefCell<HashMap<u32, String>>,
    }

    impl Slow {
        fn new(clock: &Clock, read: Duration) -> Slow {
            Slow { clock: clock.clone(), read, images: RefCell::default(), cgroups: RefCell::default() }
        }
        fn set(&self, pid: u32, ppid: u32, path: &str, script: bool) {
            let event = script.then(|| "postinstall".to_owned());
            self.images.borrow_mut().insert(pid, Image { ppid, path: path.into(), npm_lifecycle_event: event, ..Image::default() });
        }
        fn at(&self, pid: u32) -> String {
            self.cgroups.borrow().get(&pid).cloned().unwrap_or_else(|| "/".into())
        }
    }

    impl Reader for &Slow {
        fn pids(&self) -> Vec<u32> {
            let mut p: Vec<u32> = self.images.borrow().keys().copied().collect();
            p.sort_unstable();
            p
        }
        fn ppid(&self, pid: u32) -> Option<u32> {
            self.images.borrow().get(&pid).map(|i| i.ppid)
        }
        fn image(&self, pid: u32) -> Option<Image> {
            self.clock.pass(self.read);
            self.images.borrow().get(&pid).cloned()
        }
        fn alive(&self, pid: u32) -> Option<Alive> {
            self.ppid(pid).map(|ppid| Alive { ppid, start: u64::from(pid) })
        }
        fn pid_namespaces(&self, _pid: u32) -> Option<Vec<u64>> {
            Some(vec![1])
        }
        fn first_in_namespace(&self, _pid: u32) -> Option<bool> {
            Some(false)
        }
        fn cgroup(&self, pid: u32) -> Option<Vec<u8>> {
            Some(format!("5:name={NAME}:{}\n", self.at(pid)).into_bytes())
        }
        fn thread_cgroup(&self, pid: u32, _tid: u32) -> Option<Vec<u8>> {
            self.cgroup(pid)
        }
        fn start(&self, _pid: u32) -> Option<Start> {
            Some(Start { system_loader: true, loader_variables: false, run_path: false, roots_alone: true })
        }
    }

    /// An agent at 200, in its session's cgroup.
    fn agent(slow: &Slow) -> Procs<&Slow> {
        slow.set(1, 0, "/usr/lib/systemd/systemd", false);
        slow.set(100, 1, "/usr/bin/bash", false);
        slow.set(200, 100, AGENT, false);
        let rules = vec![
            RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::Path(AGENT.into()) },
            RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript },
        ];
        let mut p = Procs::new(slow, rules);
        p.use_marks(NAME.into(), true);
        let running = p.scan();
        p.finish_seed(&running);
        for j in p.take_joins() {
            slow.cgroups.borrow_mut().insert(j.pid, j.path.clone());
            p.joined(&j, 1, 0);
        }
        assert_ne!(slow.at(200), "/");
        p
    }

    fn dog() -> Arc<Watchdog> {
        Arc::new(Watchdog::new(Duration::from_secs(1)))
    }

    /// A step's time is kept by the part it went on, with how many pieces of
    /// each were done; a part turned back to goes on where it was.
    #[test]
    fn a_steps_time_is_split_by_what_took_it() {
        let clock = Clock::new();
        let mut s = clock.steps(&dog());
        s.begin("an open");
        clock.pass(3 * MS);
        let was = s.on(Part::Events);
        let until = s.now() + 10 * MS;
        clock.pass(9 * MS);
        assert!(s.did_one(until), "time left");
        clock.pass(MS);
        assert!(!s.did_one(until), "its time out");
        s.on(Part::Moves);
        clock.pass(40 * MS);
        s.did_one(until);
        s.on(was);
        clock.pass(2 * MS);
        assert_eq!(s.end(), None, "not slow");
        let got = s.spent();
        assert_eq!((got.of(Part::Rest), got.of(Part::Events), got.of(Part::Moves)), ((5 * MS, 0), (10 * MS, 2), (40 * MS, 1)));
        s.begin("an open");
        s.end();
        assert_eq!(s.spent(), Spent::default(), "each step's its own");
    }

    /// Each piece done is told to the watchdog, so that a step of many is not
    /// taken for one that hangs, and which part it is on, for the exit's line.
    #[test]
    fn a_step_tells_the_watchdog_that_it_gets_on() {
        let clock = Clock::new();
        let dog = dog();
        let mut s = clock.steps(&dog);
        s.begin("an open");
        s.on(Part::Reread);
        for _ in 0..60 {
            clock.pass(Duration::from_secs(1));
            s.did_one(clock.now());
        }
        assert!(!dog.stuck(clock.now()), "a minute, a piece a second");
        assert!(dog.said(crate::watchdog::Stall::Worker).ends_with("(on reading /proc again, after 60 pieces of work)"));
        clock.pass(Duration::from_secs(30));
        assert!(dog.stuck(clock.now()));
        s.end();
        assert!(!dog.stuck(clock.now()));
    }

    /// A step of half the deadline is said at once, with its split; those within ten
    /// seconds of the last said are counted, and said with the next.
    #[test]
    fn a_slow_step_is_said_with_its_split_and_not_too_often() {
        let clock = Clock::new();
        let mut s = clock.steps(&dog());
        let mut slow = |ms: u32| {
            s.begin("an open");
            s.on(Part::Moves);
            clock.pass(ms * MS);
            s.did_one(clock.now());
            s.end()
        };
        assert_eq!(slow(499), None);
        let first = slow(500).expect("said");
        assert_eq!(
            first,
            "a slow step of the worker's: 500 ms on an open: process events 0 ms (0), moves into sessions' cgroups 500 ms (1), \
             reading /proc again 0 ms (0), notes of renames 0 ms (0), deciding and the rest 0 ms"
        );
        assert_eq!((slow(2_000), slow(3_000), slow(1_000)), (None, None, None), "within ten seconds");
        let next = slow(4_000).expect("ten seconds since the last");
        assert!(next.starts_with("a slow step of the worker's: 4000 ms") && next.ends_with("; 3 more since the last such line, the longest 3000 ms"), "{next}");
        for _ in 0..9 {
            assert_eq!(slow(1_000), None);
        }
        assert!(slow(1_000).is_some_and(|l| l.ends_with("; 9 more since the last such line, the longest 1000 ms")), "counted afresh");
        let mut s = clock.steps(&Arc::new(Watchdog::new(Duration::from_secs(4))));
        for (ms, said) in [(1_999, false), (2_000, true)] {
            s.begin("an open");
            clock.pass(ms * MS);
            assert_eq!(s.end().is_some(), said, "by the daemon's own deadline");
        }
    }

    /// A slow step says which calls the kernel can wait in it made, its own
    /// and none of a step's before.
    #[test]
    fn a_slow_step_says_the_calls_it_made() {
        use crate::calls::{Call, during};
        let (clock, dog) = (Clock::new(), dog());
        crate::calls::keep(&dog.worker_calls);
        let mut s = clock.steps(&dog);
        s.begin("an open");
        during(Call::CgroupRead, || {});
        assert_eq!(s.end(), None);
        during(Call::Arguments, || {});
        s.begin("an open");
        during(Call::Opener, || {});
        during(Call::Opener, || {});
        clock.pass(1_000 * MS);
        let line = s.end().expect("said");
        let calls = line.split_once("deciding and the rest 1000 ms").expect("after its parts").1;
        assert!(calls.starts_with("; in it, looks at an opener's thread ") && calls.contains(" (2, the longest ") && calls.matches(" (").count() == 1, "{line}");
    }

    /// Moves whose time is out are gone on with where they stopped, one at
    /// least each time, and lineage is asked for no more until they are made.
    #[test]
    fn moves_out_of_time_go_on_where_they_stopped() {
        let clock = Clock::new();
        let slow = Slow::new(&clock, Duration::ZERO);
        let mut p = agent(&slow);
        for pid in 300..305 {
            slow.set(pid, 200, "/bin/sh", true);
            p.apply_at(crate::connector::ProcEvent::Fork { parent: 200, child: pid }, 10);
            p.apply_at(crate::connector::ProcEvent::Exec { pid }, 11);
        }
        let mut m = Moves::default();
        let mut made = Vec::new();
        for _ in 0..5 {
            let before = made.len();
            let done = m.go_on(
                &mut p,
                |p, j| {
                    made.push(j.pid);
                    slow.cgroups.borrow_mut().insert(j.pid, j.path.clone());
                    p.joined(&j, 20, 0);
                },
                || false,
            );
            assert!(!done && made.len() == before + 1);
        }
        assert!(m.go_on(&mut p, |_, j| panic!("moved again: {}", j.pid), || false), "every one made");
        made.sort_unstable();
        assert_eq!(made, [300, 301, 302, 303, 304]);
    }

    /// Requests are answered in order, each once lineage has reached the
    /// moment it was made, one in every other turn; what does not wait for
    /// lineage is given back; and the worker waits for nothing while it has
    /// work.
    #[test]
    fn a_request_waits_until_lineage_reaches_it() {
        let mut t = Turns::default();
        assert_eq!((t.wait(false, false, 50 * MS), t.wait(true, false, 50 * MS)), (50 * MS, Duration::ZERO));
        assert_eq!(t.came(5, "an open", false), Some("an open"));
        assert_eq!(t.came(10, "first", true), None);
        assert_eq!(t.came(20, "second", true), None);
        assert_eq!(t.wait(false, false, 50 * MS), Duration::ZERO);
        assert_eq!((t.wait(false, true, 50 * MS), t.wait(true, true, 50 * MS)), (50 * MS, 50 * MS), "a read that fails is not made again at once");
        // What has the worker back at once is done then, or it would turn for
        // nothing while opens are put aside.
        assert_eq!([(false, false), (true, false), (false, true), (true, true)].map(|(b, f)| t.left(b, f)), [true, true, false, false]);
        assert_eq!((t.next(0), t.next(9)), (None, None));
        assert_eq!(t.next(25), Some("first"));
        assert_eq!(t.next(25), None, "what comes next has its turn");
        assert_eq!((t.next(25), t.next(25)), (Some("second"), None));
        assert_eq!(t.wait(false, false, 50 * MS), 50 * MS);
    }

    /// One batch waits at a time; a wake that comes meanwhile is owed.
    #[test]
    fn one_batch_of_records_waits_at_a_time() {
        let mut b = OneBatch::default();
        assert!(b.due().is_none());
        assert!(b.wake(|| (1, false)));
        assert_eq!(b.due(), Some((1, false)));
        assert!(b.wake(|| (2, false)));
        assert!(!b.wake(|| -> (i32, bool) { panic!("a second batch taken") }));
        assert_eq!(b.due(), Some((2, true)), "the wake that found one waiting");
        assert!(b.wake(|| (3, true)));
        assert_eq!(b.due(), Some((3, true)), "more in the queue");
    }

    /// The worker's work on a starved machine, for the drain the daemon runs:
    /// a connector with events of its own, `/proc` slow to read, and moves
    /// slower still.
    struct Flood<'a> {
        clock: Clock,
        slow: &'a Slow,
        procs: Procs<&'a Slow>,
        moves: Moves,
        waiting: VecDeque<Vec<u8>>,
        /// Whether a read keeps its events to be applied one by one, as with
        /// the exposed switch on.
        keeps: bool,
        /// The next read finds events lost, and one that fails.
        loses: bool,
        fails: bool,
        /// How long each move takes.
        a_move: Duration,
        /// The lineage map's word.
        word: u64,
        /// Events applied one by one, and how many of them the fail-closed
        /// path was told of.
        applied: usize,
        told: usize,
    }

    impl<'a> Flood<'a> {
        fn new(clock: &Clock, slow: &'a Slow) -> Flood<'a> {
            let procs = agent(slow);
            Flood { clock: clock.clone(), slow, procs, moves: Moves::default(), waiting: VecDeque::new(), keeps: false, loses: false, fails: false, a_move: 40 * MS, word: 0, applied: 0, told: 0 }
        }

        /// A script of the agent's starts at `ts`, and is told of.
        fn script(&mut self, pid: u32, ts: u64) {
            self.slow.set(pid, 200, "/bin/sh", true);
            self.waiting.push_back(fork_at(200, pid, ts));
            self.waiting.push_back(exec_at(pid, ts + 1));
        }
    }

    impl Work for Flood<'_> {
        type Got = VecDeque<(crate::connector::ProcEvent, u64)>;

        fn read(&mut self, more_time: &mut dyn FnMut() -> bool) -> (Took, Self::Got) {
            let read_start = self.clock.ns();
            let (waiting, procs) = (&mut self.waiting, &mut self.procs);
            let read = |buf: &mut [u8]| match waiting.pop_front() {
                Some(d) => {
                    buf[..d.len()].copy_from_slice(&d);
                    Read::Data(d.len())
                }
                None => Read::Empty,
            };
            let mut kept = VecDeque::new();
            let d = if self.keeps {
                drain_with(read, |ev, ts| kept.push_back((ev, ts)), MAX_DATAGRAMS, false, || true)
            } else {
                drain_with(read, |ev, ts| procs.apply_drained(ev, ts), MAX_DATAGRAMS, false, more_time)
            };
            let (lost, failed) = (std::mem::take(&mut self.loses), std::mem::take(&mut self.fails));
            (Took { read_start, last: d.last, more: d.more, lost, failed }, kept)
        }

        fn apply_one(&mut self, got: &mut Self::Got) -> bool {
            let one = got.pop_front().map(|(ev, ts)| self.procs.apply_drained(ev, ts)).is_some();
            self.applied += usize::from(one);
            one
        }

        fn in_part(&mut self) {
            self.told = self.applied;
        }

        fn settle(&mut self, _took: &Took, got: &mut Self::Got) {
            assert!(got.is_empty());
        }

        fn reread(&mut self, each: &mut dyn FnMut()) -> u64 {
            let at = self.clock.ns();
            self.procs.rebuild_telling(each);
            at
        }

        fn moves(&mut self, each: &mut dyn FnMut(), more_time: &mut dyn FnMut() -> bool) -> bool {
            self.told = self.applied;
            let (clock, slow, a_move) = (&self.clock, self.slow, self.a_move);
            self.moves.go_on(
                &mut self.procs,
                |p, j| {
                    clock.pass(a_move);
                    each();
                    slow.cgroups.borrow_mut().insert(j.pid, j.path.clone());
                    p.joined(&j, clock.ns(), 0);
                },
                more_time,
            )
        }

        fn reached(&mut self, _took: &Took, _got: &Self::Got, to: u64) {
            self.word = to;
        }
    }

    /// A thousand and thirty scripts, on a machine where a read of `/proc`
    /// takes 10 ms and a move 40: no step outlasts its bound by more than one
    /// piece, the watchdog never finds the worker stuck, the word the BPF
    /// programs judge by never says that a process is applied that is not
    /// placed, and lineage has gained on all of it once the work is done,
    /// whether a read applies its events or keeps them.
    #[test]
    fn a_flood_of_scripts_never_holds_the_worker_in_one_step() {
        const SCRIPTS: u32 = 1_030;
        for keeps in [false, true] {
            let clock = Clock::new();
            let slow = Slow::new(&clock, 10 * MS);
            let mut f = Flood { keeps, ..Flood::new(&clock, &slow) };
            let dog = dog();
            let mut steps = clock.steps(&dog);
            let mut drain = Drain::default();
            let t = clock.ns();
            for n in 0..SCRIPTS {
                f.script(1_000 + n, t + u64::from(n) * 10);
            }
            let read_ns = t + u64::from(SCRIPTS) * 10;
            let began = clock.now();
            for round in 0.. {
                assert!(round < 10_000, "it ends");
                let step = steps.begin("process events alone");
                let Went { more, last, .. } = drain.go_on(&mut f, &mut steps);
                assert!(!dog.stuck(clock.now()));
                steps.end();
                assert!(clock.now() - step <= DRAIN_FOR + 60 * MS, "{:?}", clock.now() - step);
                assert_eq!((f.word, f.told), (drain.reached(), f.applied));
                for n in 0..SCRIPTS {
                    assert!(t + u64::from(n) * 10 + 1 >= f.word || slow.at(1_000 + n) != "/", "pid {}, not placed, is said to be applied", 1_000 + n);
                }
                if !more || last >= read_ns {
                    break;
                }
            }
            assert!(drain.reached() >= read_ns);
            assert!((1_000..1_000 + SCRIPTS).all(|pid| slow.at(pid) != "/" && f.procs.tag(pid).1.is_some_and(|t| t.kind == AgentKind::InstallScript)), "each placed in its own session");
            // 60 ms or so for each, and nothing done twice.
            assert!(clock.now() - began < Duration::from_secs(80), "{:?}", clock.now() - began);
        }
    }

    /// An open that waits is decided only once lineage has reached it, or not
    /// at all by the worker: past its deadline the watchdog has answered it.
    /// So too where its process was told of while an earlier read was left
    /// unfinished, or its script was a process known already as the agent's.
    #[test]
    fn an_open_behind_a_flood_is_never_decided_on_lineage_that_is_behind() {
        let clock = Clock::new();
        let slow = Slow::new(&clock, 10 * MS);
        let mut f = Flood::new(&clock, &slow);
        let dog = dog();
        let mut steps = clock.steps(&dog);
        let mut drain = Drain::default();
        let t = clock.ns();
        // Known already, as the agent's own child.
        slow.set(900, 200, "/bin/sh", false);
        f.waiting.push_back(fork_at(200, 900, t));
        while drain.go_on(&mut f, &mut steps).more {}
        assert!(f.procs.tag(900).1.is_some_and(|t| t.kind == AgentKind::ClaudeCode));
        for pid in 1_000..1_003u32 {
            f.script(pid, t + u64::from(pid));
        }
        // All read, some of its moves left.
        steps.begin("process events alone");
        assert_eq!(drain.go_on(&mut f, &mut steps), Went::LEFT);
        steps.end();
        assert!(drain.left.as_ref().is_some_and(|l| l.applied && !l.took.more), "the end of what waited was read");
        // Its exec comes only now, then its open.
        let asked = clock.ns();
        slow.set(900, 200, "/bin/sh", true);
        f.waiting.push_back(exec_at(900, asked));
        steps.begin("an open");
        assert!(!drain_until(
            || {
                let went = drain.go_on(&mut f, &mut steps);
                (went.more, went.last)
            },
            || true,
            asked
        ));
        steps.end();
        assert!(f.procs.tag(900).1.is_some_and(|t| t.kind == AgentKind::InstallScript), "decided as the agent's own, its exec not read");
        assert!(drain.reached() >= asked);

        // Behind a hundred more, each second of its wait.
        let t = clock.ns();
        for pid in 1_100..1_200u32 {
            f.script(pid, t + u64::from(pid));
        }
        let (asker, asked) = (1_199, t + 1_200);
        let (mut decided, mut late) = (0, 0);
        while slow.at(asker) == "/" {
            let began = steps.begin("an open");
            let mut reached = false;
            drain_until(
                || {
                    let Went { more, last, .. } = drain.go_on(&mut f, &mut steps);
                    reached = !more || last >= asked;
                    (more, last)
                },
                || clock.now() - began < Duration::from_secs(1),
                asked,
            );
            steps.end();
            assert!(clock.now() - began < Duration::from_millis(1_200), "no longer than the open waits, and one drain");
            if reached {
                assert_ne!(slow.at(asker), "/", "decided before its process was placed");
                decided += 1;
            } else {
                late += 1;
            }
        }
        assert!(decided == 1 && late > 1, "{decided} decided, {late} answered by the watchdog");
    }

    /// A move of a credential's folder refused to a script behind a flood is
    /// told once lineage has placed the script, in its own session and not the
    /// agent's, and once, however often the worker is woken meanwhile.
    #[test]
    fn a_refused_move_behind_a_flood_is_told_once_in_its_own_session() {
        use crate::outside::record::{Event, Kind, Target, Verdict};
        let clock = Clock::new();
        let slow = Slow::new(&clock, 10 * MS);
        let mut f = Flood { keeps: true, ..Flood::new(&clock, &slow) };
        let mut steps = clock.steps(&dog());
        let mut drain = Drain::default();
        let t = clock.ns();
        for pid in 1_000..1_100u32 {
            f.script(pid, t + u64::from(pid));
        }
        let (asker, asked) = (1_099, t + 1_200);
        let queue = crate::outside::queue::Queue::new(16);
        let target = Target::Place { dev: 0x19, ino: 31, over: false, folder: true, vacant: false, up: 0, source: b".aws".to_vec(), destination: b"x".to_vec() };
        let e = Event { place: None, kind: Kind::ReadsMove, rule: 6, verdict: Verdict::Refused, pid: asker, tid: asker, level: 1, peer: 0, cgid: 0x51, cookie: 0, program: None, window: false, start: 0, target };
        assert!(queue.push(e.clone()));
        let (mut turns, mut batch) = (Turns::default(), OneBatch::default());
        let mut told = Vec::new();
        for round in 0..1_000 {
            steps.begin("process events alone");
            let more = drain.go_on(&mut f, &mut steps).more;
            steps.end();
            let ready = turns.next(drain.reached()).or_else(|| {
                if round >= 3 {
                    return None;
                }
                let msg = crate::control::Msg::Outside;
                let waits = msg.waits_for_lineage();
                if batch.wake(|| queue.take(16)) { turns.came(asked, msg, waits) } else { None }
            });
            if ready.is_some() {
                let (events, _) = batch.due().expect("the batch it was parked with");
                told.extend(events.into_iter().map(|e| (f.procs.tag(e.pid).1.map(|t| t.kind), slow.at(e.pid) != "/", e)));
            }
            if !more && round >= 3 && !turns.left(more, false) {
                break;
            }
        }
        assert_eq!(told, [(Some(AgentKind::InstallScript), true, e)]);
        assert!(queue.take(16).0.is_empty() && batch.due().is_none());
    }

    /// One put aside is judged again only once what a flood left meanwhile is
    /// done, as an open just read is; one whose time is over by then has the
    /// watchdog's answer, and is not judged.
    #[test]
    fn an_open_put_aside_is_never_judged_on_lineage_that_is_behind() {
        struct Refuses;
        impl crate::watchdog::Responder for Refuses {
            fn late(&self, _w: &crate::watchdog::Watch) -> bool {
                true
            }
            fn release(&self, fd: i32) {
                panic!("the worker's to close: {fd}");
            }
            fn first_late(&self) {}
        }
        for (a_move, in_time) in [(40 * MS, true), (400 * MS, false)] {
            let clock = Clock::new();
            let slow = Slow::new(&clock, 10 * MS);
            let mut f = Flood { a_move, ..Flood::new(&clock, &slow) };
            let dog = dog();
            let mut steps = clock.steps(&dog);
            let mut drain = Drain::default();
            steps.begin("an open");
            let read_ns = clock.ns();
            let key = dog.arm(crate::watchdog::Watch::new(7, 1, 0, clock.now()));
            assert!(!drain.go_on(&mut f, &mut steps).more && dog.take(key).is_some() && dog.put_aside(key));
            steps.end();
            for n in 0..3u32 {
                f.script(1_000 + n, read_ns + u64::from(n));
            }
            // The flood's first drain leaves some of its moves.
            steps.begin("process events alone");
            assert_eq!(drain.go_on(&mut f, &mut steps), Went::LEFT);
            steps.end();
            steps.begin("an open");
            assert_eq!(dog.take_back(key), Some(7));
            drain_until(
                || {
                    let went = drain.go_on(&mut f, &mut steps);
                    dog.answer_due(clock.now(), &Refuses);
                    (went.more, went.last)
                },
                || dog.still_waiting(key),
                read_ns,
            );
            steps.end();
            if in_time {
                assert!(dog.still_waiting(key) && drain.left.is_none(), "judged with a drain left unfinished");
                assert!((0..3).all(|n| slow.at(1_000 + n) != "/"), "or a process not placed");
            } else {
                assert_eq!((dog.take_back(key), dog.refused.load(std::sync::atomic::Ordering::Relaxed)), (None, 1));
            }
        }
    }

    /// A drain left with events still to apply has reached no time, whatever
    /// those it applied carried, and says that it is left; one that finishes
    /// says that it is done, though the last event it carried was none.
    #[test]
    fn a_drain_says_whether_it_is_left_or_done() {
        let clock = Clock::new();
        let slow = Slow::new(&clock, 10 * MS);
        let mut f = Flood { keeps: true, ..Flood::new(&clock, &slow) };
        let dog = dog();
        let mut steps = clock.steps(&dog);
        let mut drain = Drain::default();
        for pid in 1_000..1_020u32 {
            f.script(pid, u64::from(pid));
        }
        assert_eq!(drain.go_on(&mut f, &mut steps), Went::LEFT);
        assert!(drain.left.as_ref().is_some_and(|l| !l.applied));
        assert!(f.applied > 0 && f.told == f.applied, "what is applied is told of");
        assert_eq!((drain.reached(), f.word, dog.lineage_behind(clock.ns())), (0, 0, Duration::ZERO));
        while !drain.go_on(&mut f, &mut steps).done {}
        while drain.go_on(&mut f, &mut steps).more {}
        // A loss, and no event with it.
        for pid in 2_000..2_010 {
            slow.set(pid, 200, "/bin/sh", true);
        }
        f.loses = true;
        assert_eq!(drain.go_on(&mut f, &mut steps), Went::LEFT);
        let mut went = Went::LEFT;
        while !went.done {
            went = drain.go_on(&mut f, &mut steps);
        }
        assert_eq!(went, Went { done: true, more: true, last: 0 });
        assert_ne!(slow.at(2_009), "/");
    }

    /// After a loss each process of each session is moved again, before
    /// lineage goes on: thousands of slow moves take longer than lineage may
    /// stand still, but they are made, so the daemon is not ended for them.
    #[test]
    fn thousands_of_moves_after_a_loss_do_not_end_the_daemon() {
        const PROCESSES: u32 = 3_500;
        let clock = Clock::new();
        let slow = Slow::new(&clock, MS);
        let mut f = Flood::new(&clock, &slow);
        let dog = dog();
        let mut steps = clock.steps(&dog);
        let mut drain = Drain::default();
        steps.begin("process events alone");
        while drain.go_on(&mut f, &mut steps).more {}
        steps.end();
        let (reached, began) = (drain.reached(), clock.now());
        for pid in 1_000..1_000 + PROCESSES {
            slow.set(pid, 200, "/bin/sh", true);
        }
        f.loses = true;
        loop {
            steps.begin("process events alone");
            let went = drain.go_on(&mut f, &mut steps);
            assert!(!dog.stuck(clock.now()), "after {:?}", clock.now() - began);
            steps.end();
            if went.done {
                break;
            }
            assert_eq!(drain.reached(), reached);
        }
        assert!(clock.now() - began > crate::watchdog::MOST, "{:?}", clock.now() - began);
        assert!((1_000..1_000 + PROCESSES).all(|pid| slow.at(pid) != "/"));
    }

    /// How far lineage has reached: not past the last event where the read
    /// failed, to its reading of `/proc` again where events were lost, that
    /// reading told to the watchdog process by process, and to a read's start
    /// where it found the end.
    #[test]
    fn lineage_reaches_what_its_read_proves() {
        let clock = Clock::new();
        let slow = Slow::new(&clock, Duration::ZERO);
        let mut f = Flood::new(&clock, &slow);
        let dog = dog();
        let mut steps = clock.steps(&dog);
        let mut drain = Drain::default();
        clock.pass(Duration::from_secs(10));
        f.script(1_000, 50);
        f.fails = true;
        assert_eq!(drain.go_on(&mut f, &mut steps), Went { done: true, more: false, last: 51 });
        assert!(drain.failed(), "nor is one made again at once");
        assert_eq!(drain.reached(), 51, "a read that failed proves nothing later");
        assert_eq!(drain.go_on(&mut f, &mut steps), Went { done: true, more: false, last: 0 });
        assert!(!drain.failed());
        assert_eq!(dog.lineage_behind(drain.reached() + 5), Duration::from_nanos(5), "the watchdog is told");
        assert_eq!(drain.reached(), clock.ns());
        // Each of the four processes takes 11 s to read.
        let slow = Slow { read: Duration::from_secs(11), ..slow };
        let mut f = Flood { loses: true, fails: true, ..Flood::new(&clock, &slow) };
        clock.pass(MS);
        steps.begin("process events alone");
        let (before, from) = (clock.now(), clock.ns());
        drain.go_on(&mut f, &mut steps);
        assert!(clock.now() - before > crate::watchdog::STUCK, "{:?}", clock.now() - before);
        assert!(!dog.stuck(clock.now()), "it got on all the while");
        let (time, pieces) = steps.spent().of(Part::Reread);
        assert!(time > crate::watchdog::STUCK && pieces >= 4, "{time:?} {pieces}");
        assert_eq!(drain.reached(), from, "all from before /proc was read, and nothing that came meanwhile");
    }

    /// A drain left for later is gone on with whoever asks, and says that more
    /// waits even as it finishes, so that the worker comes back at once to
    /// read what came meanwhile; a request made then waits for that.
    #[test]
    fn a_drain_that_finishes_an_earlier_read_says_more_waits() {
        let clock = Clock::new();
        let slow = Slow::new(&clock, 10 * MS);
        let mut f = Flood::new(&clock, &slow);
        let mut steps = clock.steps(&dog());
        let mut drain = Drain::default();
        for pid in 1_000..1_003u32 {
            f.script(pid, u64::from(pid));
        }
        let before = drain.reached();
        steps.begin("process events alone");
        assert_eq!(drain.go_on(&mut f, &mut steps), Went::LEFT);
        assert!(drain.left.as_ref().is_some_and(|l| l.applied && !l.took.more), "the end of what waited was read");
        let made = (1_000..1_003).filter(|p| slow.at(*p) != "/").count() as u64;
        assert!(made > 0 && steps.spent().of(Part::Moves).1 >= made, "each move is told to the watchdog");
        assert_eq!(drain.reached(), before, "not moved by a drain that left something");
        let asked = clock.ns();
        let mut turns = Turns::default();
        assert_eq!(turns.came(asked, "who is 1004", true), None);
        f.script(1_004, asked);
        while slow.at(1_002) == "/" {
            assert!(drain.go_on(&mut f, &mut steps).more);
            assert_eq!(turns.next(drain.reached()), None);
            assert_eq!(turns.wait(false, false, 50 * MS), Duration::ZERO);
        }
        while drain.go_on(&mut f, &mut steps).more {}
        assert_ne!(slow.at(1_004), "/");
        assert_eq!(turns.next(drain.reached()), Some("who is 1004"));
    }

    /// Lineage that is behind is said within five seconds, then every ten,
    /// by how much and with what was done meanwhile, and once it has caught
    /// up.
    #[test]
    fn lineage_behind_is_said_by_how_much_and_when_it_has_caught_up() {
        let t0 = Instant::now();
        let mut b = Behind::default();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let lag = Duration::from_secs;
        assert_eq!(b.look(at(4), lag(4), 9, 0, true), None);
        let first = b.look(at(5), lag(5), 300, 100, true).expect("said");
        assert!(first.starts_with("PROCESS LINEAGE IS 5 S BEHIND: ") && first.ends_with("; 300 opens wait for an answer"), "{first}");
        for s in 6..15 {
            assert_eq!(b.look(at(s), lag(s), 300, 100, true), None);
        }
        let next = b.look(at(15), lag(15), 400, 100, true).expect("ten seconds on");
        assert!(next.starts_with("PROCESS LINEAGE IS 15 S BEHIND: ") && next.ends_with("; 400 opens wait for an answer, 0 pieces of work done since the last such line"), "{next}");
        assert_eq!(b.look(at(20), lag(12), 0, 150, true), None);
        assert_eq!(b.look(at(21), lag(0), 0, 160, true).as_deref(), Some("process lineage has caught up, after 21 s of being behind, by 15 s at most"));
        assert_eq!(b.look(at(22), lag(0), 0, 160, true), None);
        let afresh = b.look(at(40), lag(5), 0, 160, true).expect("said afresh");
        assert!(afresh.contains(" is judged as a script's by Guard's BPF programs, "), "{afresh}");
        let without = Behind::default().look(at(40), lag(5), 0, 160, false).expect("said");
        assert!(without.contains(" BEHIND: an open from what started since is answered late, ") && !without.contains("BPF"), "{without}");
    }

    /// The notes an open rests on are read while it waits, however long the
    /// time a drain has, and no further.
    #[test]
    fn an_opens_notes_are_read_for_as_long_as_it_waits() {
        let clock = Clock::new();
        let dog = dog();
        let mut s = clock.steps(&dog);
        s.begin("an open");
        let key = dog.arm(Watch::new(9, 3, 0, clock.now()));
        clock.pass(Duration::from_secs(5));
        assert!(s.did_one_for(key));
        dog.finish(key, || ());
        assert!(!s.did_one_for(key), "answered");
    }

    /// The worker, which no host build compiles, held by its text: nothing
    /// but an open is drained for to a time, every step is begun and ended
    /// through [`Steps`], and what it does in turn is what the parts tested
    /// here say.
    #[test]
    fn the_worker_keeps_to_its_bounds() {
        let daemon = include_str!("daemon.rs");
        assert_eq!(daemon.matches("drain_until(").count(), 1, "an open's alone");
        assert!(daemon.contains("behind = drain_until(|| drain_once!(Some(key)), || watchdog.still_waiting(key), read_ns) || notes_left(&notes);"));
        assert_eq!(daemon.matches("watchdog.begin(").count(), 0);
        assert_eq!(daemon.matches("watchdog.end();").count(), 1, "the start's");
        assert_eq!(daemon.matches(".go_on(&mut Working {").count(), 1, "one way to drain");
        // What a drain leaves is kept, and nothing that rests on it follows.
        // But that a loss is told of at once.
        assert!(daemon.contains("steps);\n    membership.drain = going;\n    if !done {\n        // "));
        assert!(daemon.contains(" membership.missed) {\n            n.folders.lost();\n        }\n        return (more, last);\n    }\n    no_cores("));
        assert!(daemon.contains("|| match open {\n            Some(key) => steps.did_one_for(key),\n            None => steps.did_one(until),\n        });"));
        let work = daemon.split("impl crate::step::Work for Working<'_> {").nth(1).and_then(|r| r.split("\n}\n").next()).expect("the drain's work");
        let of = |name: &str| work.split(&format!("    fn {name}(")).nth(1).and_then(|r| r.split("\n    }\n").next()).unwrap_or_else(|| panic!("{name}"));
        assert!(of("in_part").contains("windows_kept.store(self.procs.windows_kept(), Ordering::Release);"));
        assert!(of("moves").contains("{\n        events_applied(self.procs, self.counters, self.log);\n        self.membership.reconcile("));
        assert!(daemon.split("\nfn events_applied(").nth(1).and_then(|r| r.split("\n}\n").next()).expect("it").contains("windows_kept.store(procs.windows_kept(), Ordering::Release);"));
        // How far lineage is, for the fail-closed path and the BPF programs,
        // once the moves are made and from nowhere else.
        assert!(of("reached").contains("got.from.filter(|_| !took.more && !took.lost && !took.failed) {\n            self.counters.lineage_to.store(from, Ordering::Release);"));
        assert!(of("reached").ends_with("\n        self.membership.say_lineage(to, self.counters, self.log);"));
        assert_eq!((daemon.matches("lineage_to.store(").count(), daemon.matches(".say_lineage(").count()), (1, 1));
        assert!(daemon.contains("let asked = if ready.is_some() { None } else { turns.next(membership.drain.reached()) };"));
        assert!(daemon.contains("rx.recv_timeout(turns.wait(behind, membership.drain.failed(), idle))"));
        assert!(daemon.contains("let waits = asked.waits_for_lineage();\n                    match turns.came(monotonic_ns(), asked, waits) {"));
        // What connections sent waits for lineage with the batch it came with,
        // so that who sent it is known.
        let one_line = daemon.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(one_line.contains("outside_batch.wake(|| { let (events, more) = t.queue.take(crate::outside::queue::BATCH); ((events, t.queue.take_sent()), more) });"));
        assert_eq!(daemon.matches(".take_sent()").count(), 1);
        // The watchdog's lock is asked for inside a step.
        let begun = daemon.find("steps.begin(\"an open\");").expect("begun");
        let (taken, back) = (daemon.find("watchdog.take(key)").expect("taken"), daemon.find("watchdog.take_back(key)").expect("taken back"));
        assert!(begun < taken.min(back) && taken.max(back) < daemon.find("behind = drain_until(").expect("lineage"), "one put aside waits for lineage as any other");
        // Alone, on a change of account and for an open answered already.
        assert_eq!(daemon.matches("behind = drain_once!(None).0 || notes_left(&notes);").count(), 4);
        // The start's moves, which are not cut into steps, are told of.
        assert!(daemon.contains("membership.reconcile(&mut procs, &log, &mut got_on, &mut || true);"));
        assert!(daemon.contains("connector.drain(|ev, ts| {\n        procs.apply_drained(ev, ts);\n        got_on();\n    });"));
        // The overseer, which ends a daemon stuck anywhere, waits for no lock.
        let keep = include_str!("outside/keep.rs");
        let again = keep.split("    pub fn say_again(").nth(1).and_then(|r| r.split("\n    }\n").next()).expect("it");
        assert!(again.contains("crate::watchdog::free(&WRITING) else { return true };") && !again.contains(".lock()"));
    }
}
