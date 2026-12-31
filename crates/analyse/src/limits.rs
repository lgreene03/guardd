//! The analyser's fixed limits: background priority, a bounded queue, a cap
//! on calls an hour, each session's share of the queue and of the calls,
//! and backoff while the model is down. If the model is slow or fails, a
//! window is counted as not judged and nothing else happens.
//!
//! A session here is a family: an agent's session with the scripts started
//! inside it (`summary::Family`), since an agent can start scripts at will.
//! The shares stop one family spending what the others need, and the ranks
//! (`gate::rank`) stop cheap refusals spending what a sweep or a
//! credential-looking read needs. A family can still spend its own share
//! before the window it wants unseen.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::time::{Duration, Instant};

use crate::summary::Family;

/// After a failed call, no call for this long; each failure in a row
/// doubles it, up to `BACKOFF_MAX`.
pub const BACKOFF_MIN: Duration = Duration::from_secs(30);
pub const BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);

const HOUR: Duration = Duration::from_secs(3600);

/// One family may hold at most this share of the queue: one item in this
/// many, and at least one.
pub const QUEUE_SHARE: usize = 4;

/// One family may make at most this share of the hour's calls: one in this
/// many, and at least one.
pub const CALL_SHARE: u32 = 3;

struct Entry<T> {
    item: T,
    family: Family,
    rank: u8,
}

/// A queue of at most `cap` items, each with its family and rank. The
/// highest-ranked item comes out first, the oldest first within a rank.
/// One family may hold at most a `QUEUE_SHARE`th of the queue; past it, or
/// when the queue is full, the lowest-ranked, oldest item of the family
/// holding most is dropped, the new one included, and counted. So one
/// family's windows cannot push another's out.
pub struct Queue<T> {
    /// In the order they came.
    items: Vec<Entry<T>>,
    cap: usize,
    dropped: u64,
}

impl<T> Queue<T> {
    pub fn new(cap: usize) -> Queue<T> {
        Queue { items: Vec::new(), cap: cap.max(1), dropped: 0 }
    }

    /// The most one family may hold.
    pub fn share(&self) -> usize {
        (self.cap / QUEUE_SHARE).max(1)
    }

    /// The lowest-ranked, oldest of `family`'s items.
    fn weakest(&self, family: &Family) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (i, e) in self.items.iter().enumerate().filter(|(_, e)| &e.family == family) {
            if best.is_none_or(|b| e.rank < self.items[b].rank) {
                best = Some(i);
            }
        }
        best
    }

    /// Add an item. False if an item, perhaps this one, was dropped.
    pub fn push(&mut self, item: T, family: Family, rank: u8) -> bool {
        let held = self.items.iter().filter(|e| e.family == family).count();
        let crowded = if held >= self.share() {
            Some(family.clone())
        } else if self.items.len() >= self.cap {
            // The family holding most; of those, the one whose weakest item
            // came first.
            let mut counts: HashMap<&Family, usize> = HashMap::new();
            for e in &self.items {
                *counts.entry(&e.family).or_default() += 1;
            }
            let most = counts.values().copied().max().unwrap_or(0);
            self.items.iter().find(|e| counts[&e.family] == most).map(|e| e.family.clone())
        } else {
            None
        };
        let Some(crowded) = crowded else {
            self.items.push(Entry { item, family, rank });
            return true;
        };
        self.dropped += 1;
        match self.weakest(&crowded) {
            // The new item ranks below everything of its own family's held.
            Some(i) if crowded == family && rank < self.items[i].rank => {}
            Some(i) => {
                self.items.remove(i);
                self.items.push(Entry { item, family, rank });
            }
            None => self.items.push(Entry { item, family, rank }),
        }
        false
    }

    /// The highest-ranked item, the oldest of them.
    pub fn pop(&mut self) -> Option<T> {
        let mut best: Option<usize> = None;
        for (i, e) in self.items.iter().enumerate() {
            if best.is_none_or(|b| e.rank > self.items[b].rank) {
                best = Some(i);
            }
        }
        best.map(|i| self.items.remove(i).item)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// Why a call was not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The hour's calls are spent.
    HourlyLimit,
    /// This window's session has made its share of the hour's calls.
    SessionShare,
    /// The model failed recently.
    Backoff,
}

/// When the model may be called: at most `per_hour` calls in any hour; at
/// most a `CALL_SHARE`th of them by one family, of which a window of rank 0
/// may use only half, so refusals cannot spend the rest; and none while
/// backing off after a failure.
#[derive(Debug)]
pub struct Pace {
    per_hour: u32,
    calls: VecDeque<Instant>,
    /// Each family's calls in the last hour. No family is kept with none,
    /// so this holds at most `per_hour` families.
    families: HashMap<Family, VecDeque<Instant>>,
    backoff: Duration,
    until: Option<Instant>,
}

impl Pace {
    pub fn new(per_hour: u32) -> Pace {
        Pace { per_hour, calls: VecDeque::new(), families: HashMap::new(), backoff: Duration::ZERO, until: None }
    }

    /// The most calls one family may make in an hour.
    pub fn share(&self) -> usize {
        (self.per_hour / CALL_SHARE).max(1) as usize
    }

    /// Whether a call about a window of `family`, of `rank`, may start at
    /// `now`.
    pub fn check(&mut self, now: Instant, family: &Family, rank: u8) -> Result<(), Skip> {
        if self.until.is_some_and(|u| now < u) {
            return Err(Skip::Backoff);
        }
        let old = |t: &Instant| now.duration_since(*t) >= HOUR;
        while self.calls.front().is_some_and(old) {
            self.calls.pop_front();
        }
        self.families.retain(|_, calls| {
            while calls.front().is_some_and(old) {
                calls.pop_front();
            }
            !calls.is_empty()
        });
        if self.calls.len() >= self.per_hour as usize {
            return Err(Skip::HourlyLimit);
        }
        let share = self.share();
        let limit = if rank > 0 { share } else { (share / 2).max(1) };
        if self.families.get(family).map_or(0, VecDeque::len) >= limit {
            return Err(Skip::SessionShare);
        }
        Ok(())
    }

    /// A call about a window of `family` started at `now`.
    pub fn started(&mut self, now: Instant, family: &Family) {
        self.calls.push_back(now);
        self.families.entry(family.clone()).or_default().push_back(now);
    }

    /// The call failed at `now`: back off, longer each time in a row.
    pub fn failed(&mut self, now: Instant) {
        self.backoff = if self.backoff.is_zero() { BACKOFF_MIN } else { (self.backoff * 2).min(BACKOFF_MAX) };
        self.until = Some(now + self.backoff);
    }

    /// The call answered: the model is up.
    pub fn succeeded(&mut self) {
        self.backoff = Duration::ZERO;
        self.until = None;
    }
}

/// Put this process into the background state: lowest scheduling priority,
/// throttled disk I/O, and throttled network I/O on sockets it opens later.
/// `setpriority(PRIO_DARWIN_PROCESS, 0, PRIO_DARWIN_BG)`, as setpriority(2)
/// on macOS describes it.
#[cfg(target_os = "macos")]
pub fn background() -> io::Result<()> {
    set_priority(libc::PRIO_DARWIN_PROCESS, libc::PRIO_DARWIN_BG)
}

/// Elsewhere, the lowest scheduling priority.
#[cfg(not(target_os = "macos"))]
pub fn background() -> io::Result<()> {
    // SAFETY: setpriority reads only its integer arguments; `who` 0 is the
    // calling process.
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(target_os = "macos")]
fn set_priority(which: libc::c_int, prio: libc::c_int) -> io::Result<()> {
    // SAFETY: setpriority reads only its integer arguments; `who` 0 is the
    // calling process or thread.
    let rc = unsafe { libc::setpriority(which, 0, prio) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fam(s: &str) -> Family {
        ("run1".to_owned(), s.to_owned())
    }

    #[test]
    fn a_full_queue_drops_the_oldest_and_counts_it() {
        let mut q = Queue::new(8);
        // Four families, two each: the queue is full.
        for (i, f) in ["a", "a", "b", "b", "c", "c", "d", "d"].iter().enumerate() {
            assert!(q.push(i, fam(f), 0));
        }
        // A fifth family's item drops the oldest of the family holding most,
        // the first of those to have come.
        assert!(!q.push(8, fam("e"), 0));
        assert_eq!((q.len(), q.dropped()), (8, 1));
        assert_eq!((1..=8).map(|_| q.pop().unwrap()).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
    }

    /// One session's windows cannot push another's out: past its share,
    /// it drops its own.
    #[test]
    fn one_session_cannot_fill_the_queue() {
        let mut q = Queue::new(32);
        assert_eq!(q.share(), 8);
        assert!(q.push(1000, fam("victim"), 1));
        for i in 0..100 {
            q.push(i, fam("flood"), 0);
        }
        assert_eq!(q.len(), 9);
        assert_eq!(q.dropped(), 92);
        // The victim's window comes out first, then the flood's last eight.
        assert_eq!(q.pop(), Some(1000));
        assert_eq!((0..8).map(|_| q.pop().unwrap()).collect::<Vec<_>>(), (92..100).collect::<Vec<_>>());
    }

    /// Within a session, a sweep or a credential-looking read is kept
    /// over refusals, and judged before them.
    #[test]
    fn stronger_windows_are_kept_and_taken_first() {
        let mut q = Queue::new(4);
        assert_eq!(q.share(), 1);
        assert!(q.push("sweep", fam("s"), 1));
        // A refusal-only window cannot displace it: it is dropped itself.
        assert!(!q.push("refusal", fam("s"), 0));
        assert!(q.push("other refusal", fam("t"), 0));
        assert!(q.push("other sweep", fam("u"), 1));
        assert_eq!((q.pop(), q.pop(), q.pop(), q.pop()), (Some("sweep"), Some("other sweep"), Some("other refusal"), None));
    }

    #[test]
    fn at_most_so_many_calls_an_hour() {
        let t0 = Instant::now();
        let mut p = Pace::new(2);
        for i in 0..2 {
            let at = t0 + Duration::from_secs(i);
            assert_eq!(p.check(at, &fam(&i.to_string()), 1), Ok(()));
            p.started(at, &fam(&i.to_string()));
            p.succeeded();
        }
        assert_eq!(p.check(t0 + Duration::from_secs(10), &fam("9"), 1), Err(Skip::HourlyLimit));
        // An hour after the first call, one is free again.
        assert_eq!(p.check(t0 + HOUR, &fam("9"), 1), Ok(()));
    }

    /// One session makes at most a third of the hour's calls, and its
    /// refusal-only windows at most half of that, so cheap refusals spend
    /// neither the others' calls nor its own stronger windows'.
    #[test]
    fn one_session_has_a_share_of_the_calls_and_refusals_half_of_it() {
        let t0 = Instant::now();
        let mut p = Pace::new(30);
        assert_eq!(p.share(), 10);
        let mut asked = 0;
        for i in 0..20 {
            let at = t0 + Duration::from_secs(i);
            if p.check(at, &fam("x"), 0).is_ok() {
                p.started(at, &fam("x"));
                asked += 1;
            }
        }
        assert_eq!(asked, 5);
        assert_eq!(p.check(t0, &fam("x"), 0), Err(Skip::SessionShare));
        for i in 0..5 {
            assert_eq!(p.check(t0, &fam("x"), 1), Ok(()), "strong call {i}");
            p.started(t0, &fam("x"));
        }
        assert_eq!(p.check(t0, &fam("x"), 1), Err(Skip::SessionShare));
        // Another session still has its own.
        assert_eq!(p.check(t0, &fam("y"), 0), Ok(()));
        // After an hour the share is free again, and the spent family is
        // forgotten.
        assert_eq!(p.check(t0 + HOUR + Duration::from_secs(20), &fam("x"), 0), Ok(()));
        assert!(p.families.is_empty());
    }

    #[test]
    fn failures_back_off_longer_each_time_up_to_a_limit() {
        let t0 = Instant::now();
        let f = fam("x");
        let mut p = Pace::new(1000);
        p.started(t0, &f);
        p.failed(t0);
        assert_eq!(p.check(t0 + BACKOFF_MIN - Duration::from_secs(1), &f, 1), Err(Skip::Backoff));
        assert_eq!(p.check(t0 + BACKOFF_MIN, &f, 1), Ok(()));
        let t1 = t0 + BACKOFF_MIN;
        p.failed(t1);
        assert_eq!(p.check(t1 + BACKOFF_MIN, &f, 1), Err(Skip::Backoff));
        assert_eq!(p.check(t1 + BACKOFF_MIN * 2, &f, 1), Ok(()));
        for _ in 0..20 {
            p.failed(t1);
        }
        assert_eq!(p.check(t1 + BACKOFF_MAX - Duration::from_secs(1), &f, 1), Err(Skip::Backoff));
        assert_eq!(p.check(t1 + BACKOFF_MAX, &f, 1), Ok(()));
        p.succeeded();
        assert_eq!(p.check(t1, &f, 1), Ok(()));
    }

    /// The same call, on a thread of its own rather than the test process,
    /// so the other tests keep their priority. getpriority returns 1 for a
    /// thread in the background state (setpriority(2) on macOS).
    #[cfg(target_os = "macos")]
    #[test]
    fn a_thread_can_be_put_in_the_background() {
        let got = std::thread::spawn(|| {
            set_priority(libc::PRIO_DARWIN_THREAD, libc::PRIO_DARWIN_BG).unwrap();
            // SAFETY: getpriority reads only its integer arguments.
            unsafe { libc::getpriority(libc::PRIO_DARWIN_THREAD, 0) }
        })
        .join()
        .unwrap();
        assert_eq!(got, 1);
    }
}
