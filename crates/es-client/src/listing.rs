//! `guardd`'s listing of what listens to the network, for the control
//! socket's `exposure` request and the summary in `status`. It tells
//! only: nothing here touches a decision, and no Endpoint Security
//! worker ever waits on it.
//!
//! A listing is made only when asked for, on the asking client's own
//! thread, never at an interval: how often to list is the asker's to decide.
//! One listing runs at a time, and one made within [`FRESH`] is given again, so
//! a caller that asks in a loop costs at most one listing each [`FRESH`].

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use control::protocol::Listing;

/// How long a listing is given again rather than made anew.
pub const FRESH: Duration = Duration::from_secs(5);

/// What makes a listing: every account's sockets, with sessions, in
/// `guardd`; a stand-in in tests.
pub type Lister = Box<dyn Fn() -> Option<Listing> + Send + Sync>;

pub struct Inventory {
    lister: Lister,
    /// Held while a listing is made, so only one runs at a time.
    making: Mutex<()>,
    /// The last listing, and when it was made. Held only to read or set it,
    /// so `status` never waits on a listing.
    last: Mutex<Option<(Instant, Listing)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Inventory {
    pub fn new(lister: Lister) -> Inventory {
        Inventory { lister, making: Mutex::new(()), last: Mutex::new(None) }
    }

    /// A listing made within [`FRESH`], or one made now. None if the
    /// processes could not be listed at all.
    pub fn get(&self) -> Option<Listing> {
        let _making = lock(&self.making);
        if let Some((at, l)) = lock(&self.last).as_ref()
            && at.elapsed() < FRESH
        {
            return Some(l.clone());
        }
        let made = (self.lister)()?;
        *lock(&self.last) = Some((Instant::now(), made.clone()));
        Some(made)
    }

    /// The last listing made, however old, without making one.
    pub fn last(&self) -> Option<Listing> {
        lock(&self.last).as_ref().map(|(_, l)| l.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn listing(n: usize) -> Listing {
        Listing { listed_unix: n as u64, took_ms: 1, whose: "all".into(), whole: true, processes: n, listeners: vec![], hidden: 0, notes: Vec::new() }
    }

    #[test]
    fn a_listing_is_made_when_asked_and_given_again_while_fresh() {
        let made = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&made);
        let inv = Inventory::new(Box::new(move || Some(listing(counter.fetch_add(1, Ordering::SeqCst) + 1))));
        assert_eq!(inv.last(), None, "nothing is listed until asked");
        assert_eq!(inv.get().map(|l| l.processes), Some(1));
        assert_eq!(inv.get().map(|l| l.processes), Some(1), "given again while fresh");
        assert_eq!(made.load(Ordering::SeqCst), 1);
        assert_eq!(inv.last().map(|l| l.processes), Some(1));
        // Once stale, made anew.
        lock(&inv.last).as_mut().unwrap().0 -= FRESH;
        assert_eq!(inv.get().map(|l| l.processes), Some(2));
    }

    #[test]
    fn a_listing_that_fails_keeps_the_last_one() {
        let inv = Inventory::new(Box::new(|| None));
        assert_eq!(inv.get(), None);
        assert_eq!(inv.last(), None);
    }

    /// Callers at once share one listing.
    #[test]
    fn one_listing_runs_at_a_time() {
        let made = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&made);
        let inv = Arc::new(Inventory::new(Box::new(move || {
            std::thread::sleep(Duration::from_millis(50));
            Some(listing(counter.fetch_add(1, Ordering::SeqCst) + 1))
        })));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let inv = Arc::clone(&inv);
                std::thread::spawn(move || inv.get())
            })
            .collect();
        for t in threads {
            assert_eq!(t.join().unwrap().map(|l| l.processes), Some(1));
        }
        assert_eq!(made.load(Ordering::SeqCst), 1);
    }
}
