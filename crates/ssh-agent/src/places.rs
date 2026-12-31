//! The proxy's places for connections, kept apart so that a session cannot
//! shut the developer out of their own agent.
//!
//! A connection just accepted waits for its first message in a place among
//! [`MAX_WAITING`], for [`crate::relay::FIRST_WAIT`] at most; while every
//! one is held, the next connection waits to be accepted, so the developer
//! waits rather than being closed. Once `guardd` has answered for its peer,
//! a connection passed on whole, which only a process in no session is, has
//! a place among [`MAX_WHOLE`], waiting for one a while if need be, in a queue
//! of [`MAX_QUEUED`] at most and no longer in its waiting place, which the
//! next connection has; a judged one, a session's or any while `guardd` does
//! not answer, has a place among [`MAX_JUDGED`], at most [`MAX_PER_PROCESS`]
//! for one process, and is answered with failure at once when there is none.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use model::ProcessKey;

use crate::relay::LOOK_EVERY;

/// Connections accepted whose first message has not come, or whose peer
/// `guardd` has not yet answered for.
pub const MAX_WAITING: usize = 64;

/// Connections passed on whole.
pub const MAX_WHOLE: usize = 64;

/// Connections waiting for a place among the whole; past it, one is given
/// none at once.
pub const MAX_QUEUED: usize = 64;

/// Connections judged.
pub const MAX_JUDGED: usize = 64;

/// The most judged places one process may hold.
pub const MAX_PER_PROCESS: usize = 4;

/// How many of each kind are held.
#[derive(Debug, Default)]
struct Counts {
    waiting: usize,
    whole: usize,
    queued: usize,
    judged: usize,
    by_process: HashMap<ProcessKey, usize>,
}

/// The places, counted.
#[derive(Debug, Default)]
pub struct Places {
    counts: Mutex<Counts>,
    freed: Condvar,
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Waiting,
    Whole,
    Judged(ProcessKey),
}

/// Why a connection to be passed on whole was given no place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unplaced {
    /// None came free in its time, or as many wait for one as may.
    Full,
    /// Its client closed its end while it waited.
    Gone,
}

/// A place held, given back when dropped.
pub struct Place {
    places: Arc<Places>,
    kind: Kind,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut c = self.places.lock();
        match self.kind {
            Kind::Waiting => c.waiting -= 1,
            Kind::Whole => c.whole -= 1,
            Kind::Judged(key) => {
                c.judged -= 1;
                if let Some(n) = c.by_process.get_mut(&key) {
                    *n -= 1;
                    if *n == 0 {
                        c.by_process.remove(&key);
                    }
                }
            }
        }
        drop(c);
        self.places.freed.notify_all();
    }
}

impl Places {
    fn lock(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Wait until `free` holds of the counts, then take a place of `kind`.
    fn wait_for(self: &Arc<Self>, kind: Kind, free: fn(&Counts) -> bool, take: fn(&mut Counts)) -> Place {
        let mut c = self.lock();
        while !free(&c) {
            c = self.freed.wait(c).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        take(&mut c);
        Place { places: Arc::clone(self), kind }
    }

    /// A place for a connection about to be accepted, waiting while every
    /// one is held.
    pub fn waiting(self: &Arc<Self>) -> Place {
        self.wait_for(Kind::Waiting, |c| c.waiting < MAX_WAITING, |c| c.waiting += 1)
    }

    /// A place for a connection passed on whole, waiting while every one is
    /// held: for `within` at most, only until its client is `gone`, and with
    /// no more than [`MAX_QUEUED`] waiting at once.
    pub fn whole(self: &Arc<Self>, within: Duration, gone: &dyn Fn() -> bool) -> Result<Place, Unplaced> {
        let until = Instant::now() + within;
        let mut c = self.lock();
        if c.whole >= MAX_WHOLE {
            if c.queued >= MAX_QUEUED {
                return Err(Unplaced::Full);
            }
            c.queued += 1;
            let mut given = Ok(());
            while c.whole >= MAX_WHOLE && given.is_ok() {
                let left = until.saturating_duration_since(Instant::now());
                if gone() {
                    given = Err(Unplaced::Gone);
                } else if left.is_zero() {
                    given = Err(Unplaced::Full);
                } else {
                    c = self.freed.wait_timeout(c, left.min(LOOK_EVERY)).unwrap_or_else(std::sync::PoisonError::into_inner).0;
                }
            }
            c.queued -= 1;
            given?;
        }
        c.whole += 1;
        Ok(Place { places: Arc::clone(self), kind: Kind::Whole })
    }

    /// A place for a connection of the process `key`'s that is judged; None
    /// while every one is held, or the process holds its share.
    pub fn judged(self: &Arc<Self>, key: ProcessKey) -> Option<Place> {
        let mut c = self.lock();
        let mine = c.by_process.get(&key).copied().unwrap_or(0);
        if c.judged >= MAX_JUDGED || mine >= MAX_PER_PROCESS {
            return None;
        }
        c.judged += 1;
        *c.by_process.entry(key).or_insert(0) += 1;
        Some(Place { places: Arc::clone(self), kind: Kind::Judged(key) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    fn key(pid: u32) -> ProcessKey {
        ProcessKey { pid, generation: 1 }
    }

    /// A process holds at most its share of the judged places, and no one
    /// has one once every one is held; one given back is another's.
    #[test]
    fn a_judged_place_is_refused_when_full_or_when_its_process_holds_its_share() {
        let p = Arc::new(Places::default());
        let mut mine: Vec<Place> = (0..MAX_PER_PROCESS).map(|_| p.judged(key(1)).expect("within its share")).collect();
        assert!(p.judged(key(1)).is_none(), "its share is held");
        let others: Vec<Place> = (0..MAX_JUDGED - MAX_PER_PROCESS).map(|i| p.judged(key(100 + i as u32)).expect("a place")).collect();
        assert!(p.judged(key(2)).is_none(), "every place is held");
        drop(mine.pop());
        assert!(p.judged(key(2)).is_some(), "the place given back");
        drop(others);
        assert!(p.judged(key(1)).is_some(), "its share again");
    }

    /// The whole have places of their own, which the judged do not take;
    /// past them, a connection to be passed on whole waits for one.
    #[test]
    fn the_whole_have_places_apart_and_wait_for_one() {
        let p = Arc::new(Places::default());
        let _judged: Vec<Place> = (0..MAX_JUDGED).map(|i| p.judged(key(i as u32)).expect("a place")).collect();
        let mut whole: Vec<Place> = (0..MAX_WHOLE).map(|_| p.whole(LONG, &|| false).unwrap()).collect();
        let p2 = Arc::clone(&p);
        let waiter = std::thread::spawn(move || {
            let _w = p2.whole(LONG, &|| false).expect("a place");
            Instant::now()
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waiter.is_finished(), "it waits");
        let freed = Instant::now();
        drop(whole.pop());
        assert!(waiter.join().unwrap() >= freed, "served once a place was given back");
        whole.push(p.whole(LONG, &|| false).unwrap());
        let began = Instant::now();
        assert_eq!(p.whole(Duration::from_millis(50), &|| false).err(), Some(Unplaced::Full), "for a time alone");
        assert_eq!(p.whole(LONG, &|| true).err(), Some(Unplaced::Gone), "and not for a client gone");
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    /// Only so many wait for a place among the whole at once; the next is
    /// given none at once, and one that stops waiting makes room for another.
    #[test]
    fn only_so_many_wait_for_a_place_among_the_whole() {
        let p = Arc::new(Places::default());
        let _whole: Vec<Place> = (0..MAX_WHOLE).map(|_| p.whole(LONG, &|| false).unwrap()).collect();
        let leave = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiters: Vec<_> = (0..MAX_QUEUED)
            .map(|_| {
                let (p, leave) = (Arc::clone(&p), Arc::clone(&leave));
                std::thread::spawn(move || p.whole(LONG, &|| leave.load(std::sync::atomic::Ordering::Relaxed)).err())
            })
            .collect();
        let end = Instant::now() + LONG;
        while p.lock().queued < MAX_QUEUED && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        let began = Instant::now();
        assert_eq!(p.whole(LONG, &|| false).err(), Some(Unplaced::Full));
        assert!(began.elapsed() < LONG / 2, "at once");
        leave.store(true, std::sync::atomic::Ordering::Relaxed);
        for w in waiters {
            assert_eq!(w.join().unwrap(), Some(Unplaced::Gone));
        }
        assert_eq!(p.lock().queued, 0);
    }

    /// A connection about to be accepted waits while every waiting place is
    /// held, and goes on once one is given back.
    #[test]
    fn a_connection_waits_to_be_accepted_while_every_waiting_place_is_held() {
        let p = Arc::new(Places::default());
        let mut held: Vec<Place> = (0..MAX_WAITING).map(|_| p.waiting()).collect();
        let p2 = Arc::clone(&p);
        let waiter = std::thread::spawn(move || {
            let _w = p2.waiting();
            Instant::now()
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waiter.is_finished(), "it waits");
        let freed = Instant::now();
        drop(held.pop());
        assert!(waiter.join().unwrap() >= freed);
        let _whole = p.whole(LONG, &|| false).unwrap();
        assert!(p.judged(key(7)).is_some(), "waiting places are apart from the others");
    }
}
