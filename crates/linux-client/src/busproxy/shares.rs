//! How many connections the proxy serves at once, in all and for each
//! process that connected, so that no one process holds the account's
//! whole share and denies every other session the bus. A connection's place is
//! given back when it ends. Built and tested on every system.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// The most connections served at once, and of one process's. Plans: a
/// session's programs hold a few each.
pub const MAX_CONNECTIONS: usize = 64;
pub const MAX_PER_PROCESS: usize = 8;

/// The connections served now, by the process that connected.
#[derive(Debug, Default)]
pub struct Shares {
    by_pid: Mutex<HashMap<u32, usize>>,
}

/// A connection's place, given back when dropped.
#[derive(Debug)]
pub struct Share {
    shares: Arc<Shares>,
    pid: u32,
}

/// Why no place was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    All,
    Process,
}

// ---- implementation ----

impl Shares {
    /// A place for a connection of `pid`'s, or why there is none.
    pub fn take(self: &Arc<Self>, pid: u32) -> Result<Share, Full> {
        let mut by = self.by_pid.lock().unwrap_or_else(PoisonError::into_inner);
        if by.values().sum::<usize>() >= MAX_CONNECTIONS {
            return Err(Full::All);
        }
        let mine = by.entry(pid).or_insert(0);
        if *mine >= MAX_PER_PROCESS {
            return Err(Full::Process);
        }
        *mine += 1;
        Ok(Share { shares: Arc::clone(self), pid })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut by = self.shares.by_pid.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = by.get_mut(&self.pid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                by.remove(&self.pid);
            }
        }
    }
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn so_many_connections_at_once_and_so_many_of_one_process() {
        let s = Arc::new(Shares::default());
        let one: Vec<Share> = (0..MAX_PER_PROCESS).map(|_| s.take(100).expect("a place")).collect();
        assert_eq!(s.take(100).unwrap_err(), Full::Process, "one process's share is full");
        let other = s.take(101).expect("another process still has its share");
        drop(other);
        drop(one);
        assert!(s.take(100).is_ok(), "given back when it ends");
        let held: Vec<Share> = (0..MAX_CONNECTIONS as u32).filter_map(|p| s.take(1000 + p).ok()).collect();
        assert_eq!(held.len(), MAX_CONNECTIONS);
        assert_eq!(s.take(5000).unwrap_err(), Full::All, "all served at once");
    }
}
