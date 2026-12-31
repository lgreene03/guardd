//! Sessions' opens put aside until the thread that made each is seen waiting
//! in it. How an open is made is read from the opener's own system call
//! (`opener.rs`), which can be read only while the thread waits, and one
//! woken a moment by another open's answer reads as running until it has had
//! a processor. The worker goes on with other opens meanwhile, and looks at
//! each put aside again now and then, one read of `/proc` for each look.
//!
//! An open put aside is judged afresh from the start once its thread waits,
//! by what was read then: the thread stays in that open, its registers as
//! they are, until it is answered. It holds up nothing: a thread has one open
//! at a time, no rule rests on the order of two threads' opens, and nothing
//! was counted, told or kept of it before it was put aside
//! ([`crate::opener::Asked`]). The watchdog holds it meanwhile
//! (`Watchdog::put_aside`): it answers it at its due time as every open, and
//! before the daemon ends. Its descriptor stays the worker's to close. Judged
//! again, it goes the way of an open just read: process events up to its read
//! applied first, its session asked for afresh. One whose thread is killed
//! meanwhile is judged as made by who made it ([`Asker`]), its call as one
//! that cannot be told.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use model::{AgentTag, ProcessToken};

use crate::opener::{Facts, Look, Share};
use crate::watchdog::Key;

/// The most opens put aside for one session, a script's counted as its
/// agent's: more threads than a tool opens files with at once.
pub const MOST_SESSION: usize = 64;

/// The most for all sessions together. Where they are all taken a session
/// takes a place from the one that holds the most, so no few sessions leave
/// another without.
pub const MOST: usize = 192;

/// The most looks in one turn of the worker, which takes the next open
/// between two turns.
pub const LOOKS: usize = 8;

/// After how long a turn of looks makes no more.
const TURN: Duration = Duration::from_millis(10);

/// When an open put aside is first looked at again, and the longest between
/// two looks, each pause being twice the one before: [`MOST`] opens looked at
/// that seldom, at 5 microseconds a look, take 6 hundredths of the worker's
/// time.
const FIRST: Duration = Duration::from_micros(100);
const LONGEST: Duration = Duration::from_millis(16);

/// How often what is counted is said ([`Counted`]).
const SAY_EVERY: Duration = Duration::from_secs(60);

/// Who made an open put aside, kept for one whose thread is killed while it
/// waits: nothing can be read of it by then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asker {
    pub token: ProcessToken,
    pub parent: Option<ProcessToken>,
    pub tag: Option<AgentTag>,
    /// Its program and its users.
    pub facts: Facts,
}

/// An open put aside.
pub struct Put {
    pub key: Key,
    pub fd: i32,
    pub pid: u32,
    pub tid: u32,
    pub mask: u64,
    pub read_ns: u64,
    /// Its session, by [`policy::bulk::excluded_session`].
    pub session: String,
    pub asker: Asker,
    /// Its thread's turns on a processor by then, for the log.
    pub turns: Option<crate::procfs::Turns>,
}

/// One given back to be judged.
pub struct Ready {
    pub put: Put,
    pub look: Look,
    /// Its place was given to another session's.
    pub moved: bool,
    /// How long it was put aside.
    pub waited: Duration,
}

impl Ready {
    /// Who asked, where the thread that did is gone: `here` is the process
    /// its number names now, and `known` that process's token, if lineage
    /// has it. None while it is there, waiting.
    pub fn gone(&self, here: Option<u32>, known: impl FnOnce() -> Option<ProcessToken>) -> Option<&Asker> {
        let there = here == Some(self.put.pid) && known().is_some_and(|t| t.key == self.put.asker.token.key);
        (!there).then_some(&self.put.asker)
    }
}

struct Waiting {
    put: Put,
    /// When it is judged by what was last read, whatever that was.
    until: Instant,
    since: Instant,
    next: Instant,
    pause: Duration,
    moved: bool,
}

/// What is said at first at once, then with its count once a minute, and
/// what is left as the daemon ends ([`Counted::pending`]).
#[derive(Default)]
pub struct Counted {
    n: Arc<AtomicU64>,
    said: Option<Instant>,
}

impl Counted {
    pub fn add(&mut self) {
        self.n.fetch_add(1, Ordering::Relaxed);
    }

    /// How many since last said, where that is to be said at `now`.
    pub fn said(&mut self, now: Instant) -> Option<u64> {
        if self.n.load(Ordering::Relaxed) == 0 || self.said.is_some_and(|t| now.saturating_duration_since(t) < SAY_EVERY) {
            return None;
        }
        self.said = Some(now);
        Some(self.n.swap(0, Ordering::Relaxed))
    }

    /// The count not yet said, for the thread that ends the daemon.
    pub fn pending(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.n)
    }
}

pub struct Asides {
    waiting: Vec<Waiting>,
    /// The watchdog's deadline.
    deadline: Duration,
    /// The opens judged with their threads still running.
    pub untold: Counted,
    /// When the worker last caught up for want of anything else to do.
    drained: Option<Instant>,
    /// The worker's time for reading again those with no place.
    reread: Share,
}

impl Asides {
    pub fn new(deadline: Duration) -> Asides {
        Asides { waiting: Vec::new(), deadline, untold: Counted::default(), drained: None, reread: Share::default() }
    }

    /// When an open the watchdog answers at `due` is judged by what was last
    /// read: with a quarter of its time left, for the worker to come to it.
    fn until(&self, due: Instant) -> Instant {
        due.checked_sub(self.deadline / 4).unwrap_or(due)
    }

    /// The worker's first look at the opener of an open of `session`, None
    /// outside every session, that the watchdog answers at `due`
    /// ([`crate::opener::first_look`]): None where the open is to be put
    /// aside, else what was read, and whether it was for want of a place.
    pub fn first_look(
        &mut self,
        session: Option<&str>,
        due: Instant,
        now: Instant,
        look: impl FnMut() -> Look,
        mut elapsed: impl FnMut() -> Duration,
        pause: impl FnMut(),
    ) -> Option<(Look, bool)> {
        let room = || session.is_some_and(|s| self.room(s, now, due));
        let reread = std::cell::Cell::new(false);
        let again = || {
            reread.set(self.reread.free(now));
            reread.get()
        };
        let seen = crate::opener::first_look(look, session.is_some(), room, again, &mut elapsed, pause)?;
        if reread.get() {
            self.reread.spent(now, elapsed());
        }
        if session.is_some() && seen.running() {
            self.untold.add();
        }
        Some((seen, session.is_some() && now < self.until(due)))
    }

    /// Whether the worker, woken at `now` by no message, catches up with
    /// lineage: always where it is `behind` or woke for no open put aside,
    /// else no sooner than `idle` after it last did, since it wakes for
    /// those many times as often.
    pub fn idle_drain(&mut self, now: Instant, behind: bool, idle: Duration) -> bool {
        let due = behind || self.waiting.is_empty() || self.drained.is_none_or(|t| now.saturating_duration_since(t) >= idle);
        if due {
            self.drained = Some(now);
        }
        due
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// How many places each session holds.
    fn held(&self) -> HashMap<&str, usize> {
        let mut by = HashMap::new();
        for w in self.waiting.iter().filter(|w| !w.moved) {
            *by.entry(w.put.session.as_str()).or_insert(0) += 1;
        }
        by
    }

    /// The session to take a place from for `session`, where every place is
    /// taken: the one that holds the most, if it would still hold as many.
    fn gives_way(by: &HashMap<&str, usize>, session: &str) -> Option<String> {
        let own = by.get(session).copied().unwrap_or(0);
        by.iter().max_by_key(|(_, n)| **n).filter(|(_, n)| **n > own + 1).map(|(s, _)| (*s).to_owned())
    }

    /// Whether an open of `session` that the watchdog answers at `due` may be
    /// put aside at `now`.
    fn room(&self, session: &str, now: Instant, due: Instant) -> bool {
        if now >= self.until(due) {
            return false;
        }
        let by = self.held();
        by.get(session).copied().unwrap_or(0) < MOST_SESSION && (by.values().sum::<usize>() < MOST || Self::gives_way(&by, session).is_some())
    }

    /// Put an open aside, where [`Asides::first_look`] says so. The latest open
    /// of a session that gives way is given back at its next look.
    pub fn put(&mut self, put: Put, now: Instant) {
        let by = self.held();
        let from = if by.values().sum::<usize>() < MOST { None } else { Self::gives_way(&by, &put.session) };
        if let Some(w) = from.and_then(|s| self.waiting.iter_mut().filter(|w| !w.moved && w.put.session == s).max_by_key(|w| w.put.key.1)) {
            w.moved = true;
            w.next = now;
        }
        let until = self.until(put.key.0);
        let next = (now + FIRST).min(until);
        self.waiting.push(Waiting { put, until, since: now, next, pause: FIRST, moved: false });
    }

    /// The next open to judge at `now`: one whose thread `look` finds not
    /// running, or whose time or place is gone. At most [`LOOKS`] looks, at
    /// those due, the longest due first, and none more once they have taken
    /// [`TURN`]: the kernel may keep the worker in one for a fifth of a second,
    /// and past half the deadline the watchdog answers every open for it.
    pub fn next(&mut self, now: Instant, look: impl FnMut(u32, u32) -> Look) -> Option<Ready> {
        let began = Instant::now();
        self.next_by(now, look, || began.elapsed())
    }

    fn next_by(&mut self, now: Instant, mut look: impl FnMut(u32, u32) -> Look, mut elapsed: impl FnMut() -> Duration) -> Option<Ready> {
        for n in 0..LOOKS {
            if n > 0 && elapsed() >= TURN {
                break;
            }
            let (i, w) = self.waiting.iter_mut().enumerate().filter(|(_, w)| w.next <= now).min_by_key(|(_, w)| w.next)?;
            let seen = look(w.put.pid, w.put.tid);
            if !seen.running() || w.moved || now >= w.until {
                if seen.running() {
                    self.untold.add();
                }
                let w = self.waiting.swap_remove(i);
                return Some(Ready { put: w.put, look: seen, moved: w.moved, waited: now.saturating_duration_since(w.since) });
            }
            w.pause = (w.pause * 2).min(LONGEST);
            w.next = (now + w.pause).min(w.until);
        }
        None
    }

    /// How long the worker may wait for its next message at `now`: until a
    /// look is due, and never longer than `idle`.
    pub fn wait(&self, now: Instant, idle: Duration) -> Duration {
        self.waiting.iter().map(|w| w.next.saturating_duration_since(now)).min().map_or(idle, |d| d.min(idle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const DEADLINE: Duration = Duration::from_secs(1);

    fn running() -> Look {
        Look::of(Ok("running\n".into()))
    }

    fn in_its_open() -> Look {
        Look::of(Ok("56 0xffffff9c 0xffffc0de 0x0 0x0 0x0 0x0 0xffffd000 0xffffa000\n".into()))
    }

    fn asker(pid: u32, generation: u32) -> Asker {
        let token = ProcessToken { key: model::ProcessKey { pid, generation }, ..ProcessToken::default() };
        Asker { token, parent: None, tag: None, facts: Facts { exe: "/usr/bin/cat".to_owned(), uid: None, users: None } }
    }

    fn put_of(due: Instant, n: u64, tid: u32, session: &str) -> Put {
        Put { key: (due, n), fd: 3, pid: 1, tid, mask: 0, read_ns: 0, session: session.to_owned(), asker: asker(1, 5), turns: None }
    }

    /// The worker's list on a clock of its own.
    struct Bench {
        start: Instant,
        asides: Asides,
        made: u64,
    }

    impl Bench {
        fn new() -> Bench {
            Bench { start: Instant::now(), asides: Asides::new(DEADLINE), made: 0 }
        }

        /// An open of `session` made at `at`, put aside if there is room; its
        /// number, which is its thread's too.
        fn open(&mut self, session: &str, at: Duration) -> Option<u64> {
            let now = self.start + at;
            let due = now + DEADLINE;
            if !self.asides.room(session, now, due) {
                return None;
            }
            self.made += 1;
            let tid = u32::try_from(self.made).unwrap();
            self.asides.put(put_of(due, self.made, tid, session), now);
            Some(self.made)
        }

        fn fill(&mut self, sessions: &[&str], at: Duration) {
            for s in sessions {
                let _ = (0..2 * MOST).take_while(|_| self.open(s, at).is_some()).count();
            }
        }

        /// Every one given back at `at`, by `look`.
        fn back(&mut self, at: Duration, look: impl Fn(u32) -> Look) -> Vec<Ready> {
            let mut all = Vec::new();
            // Each turn looks at no more than `LOOKS`.
            for _ in 0..=self.asides.waiting.len() {
                all.extend(self.asides.next_by(self.start + at, |_, tid| look(tid), || Duration::ZERO));
            }
            all
        }

        fn places(&self, session: &str) -> usize {
            self.asides.held().get(session).copied().unwrap_or(0)
        }
    }

    /// An open is given back once its thread waits in it, with what was read
    /// then and not before; one never seen to wait, when its time is over and
    /// a quarter of the watchdog's is left.
    #[test]
    fn an_open_put_aside_comes_back_once_its_thread_waits_or_its_time_is_over() {
        let mut b = Bench::new();
        let (first, second) = (b.open("s", Duration::ZERO).unwrap(), b.open("s", Duration::ZERO).unwrap());
        assert!(b.back(Duration::from_micros(50), |_| in_its_open()).is_empty(), "no look is due yet");
        assert!(b.back(MS, |_| running()).is_empty());
        let back = b.back(20 * MS, |tid| if u64::from(tid) == second { in_its_open() } else { running() });
        assert_eq!(back.iter().map(|r| r.put.key.1).collect::<Vec<_>>(), [second]);
        assert!(!back[0].look.running() && !back[0].moved && back[0].waited == 20 * MS);
        assert!(b.back(749 * MS, |_| running()).is_empty());
        assert_eq!(b.asides.untold.said(b.start + 749 * MS), None);
        let back = b.back(750 * MS, |_| running());
        assert_eq!(back.iter().map(|r| r.put.key.1).collect::<Vec<_>>(), [first]);
        assert!(back[0].look.running() && !back[0].moved);
        assert!(b.asides.is_empty());
        assert_eq!(b.asides.untold.said(b.start + 750 * MS), Some(1));
        // One that came too late to be put aside is not.
        let now = b.start;
        assert!(b.asides.room("s", now + 749 * MS, now + DEADLINE) && !b.asides.room("s", now + 750 * MS, now + DEADLINE));
    }

    /// The worker waits no longer than until the next look, and its idle wait
    /// with none put aside; a look is due at an open's time too.
    #[test]
    fn the_worker_wakes_for_the_next_look() {
        let mut b = Bench::new();
        let idle = 50 * MS;
        assert_eq!(b.asides.wait(b.start, idle), idle);
        b.open("s", Duration::ZERO);
        assert_eq!(b.asides.wait(b.start, idle), FIRST);
        assert_eq!(b.asides.wait(b.start + MS, idle), Duration::ZERO, "one overdue");
        let mut at = Duration::ZERO;
        let mut looks = 0;
        while !b.asides.is_empty() && at < DEADLINE {
            let wait = b.asides.wait(b.start + at, idle);
            assert!(wait <= LONGEST && wait > Duration::ZERO);
            at += wait;
            b.asides.next_by(b.start + at, |_, _| {
                looks += 1;
                running()
            }, || Duration::ZERO);
        }
        assert_eq!(at, 750 * MS, "to the moment");
        assert!((45..60).contains(&looks), "{looks}");
    }

    /// Looks the kernel keeps the worker in end its turn: one alone where each
    /// takes a fifth of a second, so that no turn comes near half the
    /// deadline; and those not looked at come first in the next.
    #[test]
    fn slow_looks_end_a_turn() {
        for (each, most) in [(229 * MS, 1), (4 * MS, 3), (MS / 100, LOOKS)] {
            let mut b = Bench::new();
            let made: Vec<u32> = (0..2 * LOOKS).map(|_| b.open("s", Duration::ZERO).unwrap() as u32).collect();
            let mut seen = Vec::new();
            for turn in 1..=2 {
                let clock = std::cell::Cell::new(Duration::ZERO);
                let ready = b.asides.next_by(
                    b.start + MS,
                    |_, tid| {
                        clock.set(clock.get() + each);
                        seen.push(tid);
                        running()
                    },
                    || clock.get(),
                );
                assert!(ready.is_none());
                assert_eq!(seen.len(), turn * most, "{each:?}");
                assert!(clock.get() < DEADLINE / 4 && clock.get() <= TURN + each);
            }
            assert_eq!(seen, made[..2 * most], "{each:?}");
        }
    }

    /// The daemon's own turns are timed by a clock that runs.
    #[test]
    fn a_turn_is_timed_as_it_goes() {
        let mut b = Bench::new();
        for _ in 0..LOOKS {
            b.open("s", Duration::ZERO).unwrap();
        }
        let mut looks = 0;
        let ready = b.asides.next(b.start + MS, |_, _| {
            looks += 1;
            std::thread::sleep(TURN + MS);
            running()
        });
        assert!(ready.is_none() && looks == 1, "{looks}");
    }

    /// One session has no more than its bound, and three that fill the list
    /// leave a fourth its share, taken from the ones that hold the most, the
    /// latest of theirs first; and so on for every session that comes, until
    /// each holds as many.
    #[test]
    fn no_few_sessions_take_every_place() {
        let mut b = Bench::new();
        b.fill(&["a"], Duration::ZERO);
        assert_eq!(b.places("a"), MOST_SESSION);
        b.fill(&["b", "c"], Duration::ZERO);
        assert_eq!(b.asides.waiting.len(), MOST);
        let last = b.made;
        b.open("honest", Duration::ZERO).expect("a place given up");
        assert_eq!(b.places("honest"), 1);
        let moved: Vec<u64> = b.asides.waiting.iter().filter(|w| w.moved).map(|w| w.put.key.1).collect();
        assert_eq!(moved.len(), 1);
        assert!([MOST_SESSION as u64, 2 * MOST_SESSION as u64, last].contains(&moved[0]), "the latest of its session's: {moved:?}");
        b.fill(&["honest"], Duration::ZERO);
        assert!(b.places("honest") >= MOST / 4 - 1, "{}", b.places("honest"));
        assert!(b.open("a", Duration::ZERO).is_none(), "none taken back");
        // Those moved come back at once, whatever their threads do; the rest
        // stay.
        let back = b.back(Duration::ZERO, |_| running());
        assert_eq!(back.len(), b.places("honest"));
        assert!(back.iter().all(|r| r.moved && r.put.session != "honest"));
        let many: Vec<String> = (0..40).map(|i| format!("s{i}")).collect();
        b.fill(&many.iter().map(String::as_str).collect::<Vec<_>>(), Duration::ZERO);
        assert_eq!(b.asides.held().values().sum::<usize>(), MOST);
        assert!(many.iter().all(|s| (3..=6).contains(&b.places(s))), "{:?}", b.asides.held());
    }

    /// A list kept full by sessions whose threads never have a processor
    /// takes a bounded number of looks, few in any one turn, and an open of
    /// another session's beside them is told once its thread waits, a long
    /// way inside its time even as all of the flood's come to their end at
    /// once.
    #[test]
    fn a_flood_costs_a_bounded_number_of_looks_and_holds_up_no_other_session() {
        let mut b = Bench::new();
        let (mut looks, mut honest, mut told) = (0u64, None, 0);
        let step = Duration::from_micros(500);
        let mut at = Duration::ZERO;
        while at < 4 * DEADLINE {
            b.fill(&["a", "b", "c"], at);
            if honest.is_none() {
                honest = b.open("honest", at).map(|n| (n, at + 20 * MS));
            }
            let mut turn = 0;
            let ready = b.asides.next_by(b.start + at, |_, tid| {
                turn += 1;
                if honest.is_some_and(|(n, turn_at)| n == u64::from(tid) && at >= turn_at) { in_its_open() } else { running() }
            }, || Duration::ZERO);
            assert!(turn <= LOOKS);
            looks += turn as u64;
            if let Some(r) = ready
                && r.put.session == "honest"
            {
                assert!(!r.look.running() && r.waited < 150 * MS, "{:?}", r.waited);
                told += 1;
                honest = None;
            }
            assert!(b.asides.held().values().sum::<usize>() <= MOST);
            at += step;
        }
        assert!(told > 70, "{told}");
        assert!(looks / 4 < 14_000, "{} in a second", looks / 4);
    }

    /// The worker puts aside a session's open whose thread runs, up to each
    /// bound and until its time is over, and no other: past them it is read
    /// again, counted if its thread still runs, and said to be for want of a
    /// place only where its time was not over; one outside every session is
    /// read again whatever room there is, and never counted.
    #[test]
    fn the_first_look_puts_aside_only_within_the_bounds() {
        let look = |b: &mut Bench, session: Option<&str>, at: Duration, seen: fn() -> Look| {
            let (now, due) = (b.start + at, b.start + DEADLINE);
            let mut looks = 0;
            b.asides.reread = Share::default();
            let r = b.asides.first_look(session, due, now, || { looks += 1; seen() }, || DEADLINE, || ());
            (r.map(|(l, crowded)| (l.running(), crowded)), looks)
        };
        let mut b = Bench::new();
        let again = 2 + crate::opener::REREADS;
        assert_eq!(look(&mut b, Some("a"), Duration::ZERO, running), (None, 1));
        assert_eq!(look(&mut b, Some("a"), Duration::ZERO, in_its_open), (Some((false, true)), 1));
        assert_eq!(look(&mut b, Some("a"), 749 * MS, running), (None, 1));
        assert_eq!(b.asides.untold.said(b.start), None, "none of them counted");
        assert_eq!(look(&mut b, Some("a"), 750 * MS, running), (Some((true, false)), again), "too late");
        assert_eq!(look(&mut b, Some("a"), DEADLINE, running), (Some((true, false)), again), "due at once, as where the daemon ends");
        assert_eq!(b.asides.untold.said(b.start), Some(2));
        assert_eq!(look(&mut b, None, Duration::ZERO, running), (Some((true, false)), again), "outside");
        assert_eq!(b.asides.untold.pending().load(Ordering::Relaxed), 0);
        b.fill(&["a"], Duration::ZERO);
        assert_eq!(look(&mut b, Some("a"), Duration::ZERO, running), (Some((true, true)), again), "its own places taken");
        assert_eq!(b.asides.untold.pending().load(Ordering::Relaxed), 1);
        assert_eq!(look(&mut b, Some("b"), Duration::ZERO, running), (None, 1));
        let many: Vec<String> = (0..MOST).map(|i| format!("s{i}")).collect();
        b.fill(&many.iter().map(String::as_str).collect::<Vec<_>>(), Duration::ZERO);
        assert_eq!(b.asides.held().len(), MOST, "one each");
        assert_eq!(look(&mut b, Some("late"), Duration::ZERO, running), (Some((true, true)), again), "every place taken");
    }

    /// On a machine so busy that each of the worker's sleeps lasts 3 ms, the
    /// opens of a session with more running threads than places, or read too
    /// late to be put aside, take no more than half its time, so another's
    /// open behind 32 of them waits for two of them and not for all; one
    /// outside every session is read again whatever they took.
    #[test]
    fn opens_with_no_place_take_half_the_workers_time_at_most() {
        for late in [false, true] {
            let mut b = Bench::new();
            if !late {
                b.fill(&["a"], Duration::ZERO);
            }
            let clock = std::cell::Cell::new(Duration::ZERO);
            let one = |b: &mut Bench, session| {
                clock.set(clock.get() + MS / 5);
                let began = clock.get();
                let now = b.start + began;
                let due = if late { now + DEADLINE / 4 } else { now + DEADLINE };
                let seen = b.asides.first_look(session, due, now, running, || clock.get() - began, || clock.set(clock.get() + 3 * MS));
                assert!(seen.is_some_and(|(l, crowded)| l.running() && crowded == (session.is_some() && !late)));
                clock.get() - began
            };
            let first: Duration = (0..32).map(|_| one(&mut b, Some("a"))).sum();
            assert!(first > Duration::ZERO && clock.get() < 40 * MS, "late {late}: {:?}", clock.get());
            let spent: Duration = first + (0..1000).map(|_| one(&mut b, Some("a"))).sum::<Duration>();
            assert!(spent * 2 <= clock.get() + 20 * MS && spent * 3 > clock.get(), "late {late}: {spent:?} of {:?}", clock.get());
            assert!((0..3).all(|_| one(&mut b, None) >= 3 * MS));
        }
    }

    /// Woken for the opens put aside, the worker catches up with lineage no
    /// more often than when idle, though never less; behind, or with none put
    /// aside, at every wake.
    #[test]
    fn the_worker_catches_up_no_more_often_for_the_opens_put_aside() {
        let mut b = Bench::new();
        let idle = 50 * MS;
        for at in 0..3 {
            assert!(b.asides.idle_drain(b.start + at * MS, false, idle), "none put aside");
        }
        b.open("s", Duration::ZERO);
        let drains: Vec<u32> = (2..=200).filter(|at| b.asides.idle_drain(b.start + *at * MS, false, idle)).collect();
        assert_eq!(drains, [52, 102, 152]);
        assert!(b.asides.idle_drain(b.start + 201 * MS, true, idle), "behind");
        assert!(!b.asides.idle_drain(b.start + 250 * MS, false, idle));
        let mut first = Bench::new();
        first.open("s", Duration::ZERO);
        assert!(first.asides.idle_drain(first.start, false, idle));
    }

    /// An opener killed while its open was put aside is known by who it was
    /// then: its number names nothing, another process, or one that came
    /// after it under the same number.
    #[test]
    fn an_opener_killed_while_put_aside_is_known_by_who_it_was() {
        let now = Instant::now();
        let r = Ready { put: put_of(now, 1, 1, "s"), look: Look::of(Err(None)), moved: false, waited: MS };
        assert_eq!(r.gone(Some(1), || Some(asker(1, 5).token)), None);
        let was = Some(&r.put.asker);
        assert_eq!(r.gone(None, || panic!("nothing to ask of")), was);
        assert_eq!(r.gone(Some(2), || panic!("not its process")), was);
        assert_eq!(r.gone(Some(1), || Some(asker(1, 6).token)), was);
        assert_eq!(r.gone(Some(1), || None), was, "ended, and not yet reaped");
        assert!(!r.look.running());
    }

    /// The opens not told are said at once, then each minute, with their
    /// count.
    #[test]
    fn opens_not_told_are_said_once_a_minute() {
        let mut a = Counted::default();
        let now = Instant::now();
        assert_eq!(a.said(now), None);
        a.add();
        assert_eq!(a.said(now), Some(1));
        a.add();
        a.add();
        assert_eq!(a.said(now + SAY_EVERY - MS), None, "held");
        assert_eq!(a.said(now + SAY_EVERY), Some(2));
        assert_eq!(a.said(now + 10 * SAY_EVERY), None, "nothing since");
        a.add();
        assert_eq!((a.pending().swap(0, Ordering::Relaxed), a.said(now + 20 * SAY_EVERY)), (1, None), "said at the end");
        let line = crate::logging::not_told_line(3);
        assert!(line.starts_with("3 opens of sessions' ") && line.contains("more than 64 of one session's, or 192 of all"), "{line}");
    }
}
