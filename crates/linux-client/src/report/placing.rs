//! The report socket's callers from their accept until the worker has said
//! whose each is. The accept loop never waits here: a caller waits in its
//! account's queue, so an account that asks for much, or whose callers are
//! slow to place, keeps no other's from its turn.
//!
//! A session's callers and the developer's own share an account's queue,
//! since which is which is what they wait to be told. So a full queue drops
//! first a caller whose process has been placed in a session before: a
//! session keeps the developer out only with a new process for each place in
//! the queue, all at once, and then `guard` asks again for as long as its
//! own time limit lasts (`control::protocol::CALLERS_WAITING`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use control::places::ARRIVING;

use super::lock;

/// Connections whose callers the worker is asked for at once, each on a
/// thread of its own: of every account, and of one [`ARRIVING`].
pub const PLACING: usize = 32;
/// Connections waiting for that, each a socket and a pidfd: of one account,
/// and of every account together.
pub const WAITING: usize = 64;
pub const WAITING_ALL: usize = 256;
/// Processes placed in a session that are remembered, before all are
/// forgotten.
const REMEMBERED: usize = 1024;

/// A process: its pid and its start.
pub type Process = (u32, u64);

struct Waiter<T> {
    /// Its number among every arrival.
    seq: u64,
    process: Option<Process>,
    caller: T,
}

struct State<T> {
    now: HashMap<u32, usize>,
    /// No queue is kept empty.
    waiting: HashMap<u32, VecDeque<Waiter<T>>>,
    arrived: u64,
    in_session: HashSet<Process>,
}

/// The callers waiting and being placed, by account.
pub struct Placing<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
}

/// One caller of an account being placed, until dropped.
pub struct Turn<T>(Arc<Placing<T>>, u32);

impl<T> Default for Placing<T> {
    fn default() -> Placing<T> {
        let state = State { now: HashMap::new(), waiting: HashMap::new(), arrived: 0, in_session: HashSet::new() };
        Placing { state: Mutex::new(state), changed: Condvar::new() }
    }
}

impl<T> Placing<T> {
    /// Let `caller` of `uid` wait. Where that is one too many, the caller to
    /// turn away for it, which can be this one.
    pub fn arrive(&self, uid: u32, process: Option<Process>, caller: T) -> Option<T> {
        let mut s = lock(&self.state);
        s.arrived += 1;
        let seq = s.arrived;
        s.waiting.entry(uid).or_default().push_back(Waiter { seq, process, caller });
        let dropped = s.drop_one_over(uid);
        drop(s);
        self.changed.notify_one();
        dropped
    }

    /// The next caller to place, waited for: of the accounts with a turn
    /// left, the one with the fewest being placed, and of those the one that
    /// has waited longest.
    pub fn next(self: &Arc<Self>) -> (T, Turn<T>) {
        let mut s = lock(&self.state);
        loop {
            if let Some((uid, caller)) = s.take_next() {
                return (caller, Turn(Arc::clone(self), uid));
            }
            s = self.changed.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl<T> Turn<T> {
    /// `process` has been placed in a session.
    pub fn in_session(&self, process: Process) {
        let mut s = lock(&self.0.state);
        if s.in_session.len() >= REMEMBERED {
            s.in_session.clear();
        }
        s.in_session.insert(process);
    }
}

impl<T> State<T> {
    /// After an arrival of `uid`: a caller of its account's where that has
    /// too many waiting, or of the account with most where all together do.
    fn drop_one_over(&mut self, uid: u32) -> Option<T> {
        let from = if self.waiting.get(&uid).is_some_and(|q| q.len() > WAITING) {
            uid
        } else if self.waiting.values().map(VecDeque::len).sum::<usize>() > WAITING_ALL {
            *self.waiting.iter().max_by_key(|(u, q)| (q.len(), **u == uid))?.0
        } else {
            return None;
        };
        let queue = self.waiting.get_mut(&from)?;
        let known = queue.iter().rposition(|w| w.process.is_some_and(|p| self.in_session.contains(&p)));
        let dropped = queue.remove(known.unwrap_or(queue.len().saturating_sub(1)));
        if queue.is_empty() {
            self.waiting.remove(&from);
        }
        dropped.map(|w| w.caller)
    }

    fn take_next(&mut self) -> Option<(u32, T)> {
        if self.now.values().sum::<usize>() >= PLACING {
            return None;
        }
        let being_placed = |uid: &u32| self.now.get(uid).copied().unwrap_or(0);
        let uid = *self
            .waiting
            .iter()
            .filter(|(uid, q)| !q.is_empty() && being_placed(uid) < ARRIVING)
            .min_by_key(|(uid, q)| (being_placed(uid), q.front().map(|w| w.seq)))?
            .0;
        let queue = self.waiting.get_mut(&uid)?;
        let caller = queue.pop_front()?.caller;
        if queue.is_empty() {
            self.waiting.remove(&uid);
        }
        *self.now.entry(uid).or_default() += 1;
        Some((uid, caller))
    }
}

impl<T> Drop for Turn<T> {
    fn drop(&mut self) {
        let mut s = lock(&self.0.state);
        if let Some(n) = s.now.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                s.now.remove(&self.1);
            }
        }
        drop(s);
        self.0.changed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiting<T>(p: &Placing<T>) -> usize {
        lock(&p.state).waiting.values().map(VecDeque::len).sum()
    }

    /// However many callers and accounts there are, only so many wait, and an
    /// account with few keeps them.
    #[test]
    fn those_waiting_are_bounded_for_one_account_and_for_all() {
        let p: Placing<(u32, usize)> = Placing::default();
        let mut turned = Vec::new();
        for i in 0..WAITING + 5 {
            turned.extend(p.arrive(1, None, (1, i)));
        }
        assert_eq!(turned, (WAITING..WAITING + 5).map(|i| (1, i)).collect::<Vec<_>>(), "the newest of the account's own");
        for uid in 2..20 {
            for i in 0..WAITING + 5 {
                p.arrive(uid, None, (uid, i));
            }
        }
        assert_eq!(waiting(&p), WAITING_ALL);
        let from = p.arrive(1000, None, (1000, 0)).expect("one is turned away").0;
        assert_ne!(from, 1000, "of an account with more waiting");
        assert_eq!(waiting(&p), WAITING_ALL);
    }

    /// An account whose one caller is turned away is left no empty queue,
    /// which would be chosen for every turn and hold up all the others.
    #[test]
    fn a_caller_turned_away_leaves_every_other_its_turn() {
        let p: Arc<Placing<u32>> = Arc::default();
        for uid in 0..WAITING_ALL as u32 {
            assert_eq!(p.arrive(uid, None, uid), None);
        }
        assert_eq!(p.arrive(5000, None, 5000), Some(5000), "of accounts with one each, the last to come");
        assert_eq!(lock(&p.state).waiting.len(), WAITING_ALL);
        let mut placed = HashSet::new();
        for _ in 0..WAITING_ALL {
            let (uid, caller) = lock(&p.state).take_next().expect("a caller waits and a turn is free");
            assert!(uid == caller && placed.insert(caller));
            drop(Turn(Arc::clone(&p), uid));
        }
        assert_eq!(waiting(&p), 0);
    }

    /// A process known to be in a session gives up its place to one that is
    /// not, and never takes one.
    #[test]
    fn a_full_queue_drops_first_what_is_known_to_be_a_sessions() {
        let p: Arc<Placing<u32>> = Arc::default();
        p.arrive(1, Some((7, 70)), 0);
        let turn = p.next().1;
        turn.in_session((7, 70));
        for i in 0..WAITING as u32 {
            assert_eq!(p.arrive(1, Some(if i % 2 == 0 { (7, 70) } else { (i, 1) }), i), None);
        }
        assert_eq!(p.arrive(1, Some((900, 1)), 900), Some(WAITING as u32 - 2), "the last of the session's");
        assert_eq!(p.arrive(1, Some((7, 70)), 901), Some(901), "one more of the session's");
        assert_eq!(p.arrive(1, Some((7, 71)), 902), Some(WAITING as u32 - 4), "another process given the same pid is not it");
        for i in 0..REMEMBERED as u32 * 2 {
            turn.in_session((i, 2));
        }
        assert!(lock(&p.state).in_session.len() <= REMEMBERED);
    }

    /// Turns go to the account with the fewest, then to whoever has waited
    /// longest, and one account's are never all there are.
    #[test]
    fn an_account_with_no_turn_goes_before_one_with_some() {
        let p: Arc<Placing<u32>> = Arc::default();
        for i in 0..ARRIVING as u32 + 1 {
            p.arrive(1, None, i);
        }
        let first = p.next();
        p.arrive(2, None, 100);
        let second = p.next();
        assert_eq!((first.0, second.0), (0, 100));
        let rest: Vec<_> = (1..ARRIVING).map(|_| p.next()).collect();
        assert_eq!(rest.iter().map(|r| r.0).collect::<Vec<_>>(), (1..ARRIVING as u32).collect::<Vec<_>>());
        assert_eq!(waiting(&p), 1, "past its cap one waits");
        assert!(lock(&p.state).take_next().is_none());
        drop(first);
        assert_eq!(p.next().0, ARRIVING as u32, "until a turn is given back");
    }
}
