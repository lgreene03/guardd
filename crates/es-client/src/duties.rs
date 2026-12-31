//! What only one of the two daemons of a handover may do at a time: the block
//! history and its forwarder, the tripwire's holding of sessions and its
//! record, the canaries' reconcile thread, and the network service. Each runs
//! in the daemon that enforces and tells, and in no shadow: a shadow starts
//! none, one that takes over starts each, and one that gives up ends each, so
//! that at no time do two daemons write one file, number one run of blocks,
//! hold one session or serve one name.
//!
//! The duties themselves are the daemon's, given as closures; only the order
//! they begin and end in, and that each begins and ends once, are here, so
//! that they run, and are tested, on any host.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// One duty: how it begins and how it ends.
pub struct Duty {
    name: &'static str,
    start: Box<dyn Fn() -> bool + Send + Sync>,
    stop: Box<dyn Fn() + Send + Sync>,
    on: AtomicBool,
}

impl Duty {
    /// A duty that begins with `start`, which says whether it did, and ends
    /// with `stop`.
    pub fn new(name: &'static str, start: impl Fn() -> bool + Send + Sync + 'static, stop: impl Fn() + Send + Sync + 'static) -> Duty {
        Duty { name, start: Box::new(start), stop: Box::new(stop), on: AtomicBool::new(false) }
    }
}

/// The duties of a daemon, begun in the order given and ended in the reverse.
pub struct Duties {
    list: Vec<Duty>,
    /// Held while the duties begin or end, so that the one handover thread
    /// and the daemon's end never run one at once.
    turn: Mutex<()>,
}

impl Duties {
    pub fn new(list: Vec<Duty>) -> Duties {
        Duties { list, turn: Mutex::new(()) }
    }

    /// Begin each duty that is not begun, in order. One that does not begin
    /// is left off, and begins at the next call.
    pub fn start(&self) {
        let _turn = self.turn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for d in &self.list {
            if !d.on.load(Ordering::Acquire) && (d.start)() {
                d.on.store(true, Ordering::Release);
            }
        }
    }

    /// End each duty that is begun, in the reverse order.
    pub fn stop(&self) {
        let _turn = self.turn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for d in self.list.iter().rev() {
            if d.on.swap(false, Ordering::AcqRel) {
                (d.stop)();
            }
        }
    }

    /// The names of the duties begun, in order.
    pub fn running(&self) -> Vec<&'static str> {
        self.list.iter().filter(|d| d.on.load(Ordering::Acquire)).map(|d| d.name).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// Four duties that write what they do, in order, to one list.
    fn four(log: &Arc<Mutex<Vec<String>>>) -> Duties {
        let duty = |name: &'static str| {
            let (on, off) = (Arc::clone(log), Arc::clone(log));
            Duty::new(name, move || { on.lock().unwrap().push(format!("start {name}")); true }, move || off.lock().unwrap().push(format!("stop {name}")))
        };
        Duties::new(vec![duty("block history"), duty("tripwire"), duty("canaries reconcile"), duty("network service")])
    }

    fn said(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        log.lock().unwrap().clone()
    }

    /// A daemon that has begun nothing runs nothing, and ending it ends
    /// nothing: a shadow, until it takes over.
    #[test]
    fn a_shadow_that_never_takes_over_runs_no_duty_and_ends_none() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let d = four(&log);
        assert!(d.running().is_empty());
        d.stop();
        assert!(said(&log).is_empty(), "nothing was begun, so nothing is ended");
    }

    /// Each duty begins once, in order, however often it is asked, and ends
    /// once, in the reverse order.
    #[test]
    fn each_duty_begins_once_in_order_and_ends_once_in_the_reverse() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let d = four(&log);
        d.start();
        d.start();
        assert_eq!(d.running(), ["block history", "tripwire", "canaries reconcile", "network service"]);
        assert_eq!(said(&log), ["start block history", "start tripwire", "start canaries reconcile", "start network service"], "once each, in order");
        log.lock().unwrap().clear();
        d.stop();
        d.stop();
        assert!(d.running().is_empty());
        assert_eq!(said(&log), ["stop network service", "stop canaries reconcile", "stop tripwire", "stop block history"], "once each, the last begun the first ended");
    }

    /// A daemon that took over and gave up can take over again and run each
    /// duty once more; one that gave up never ran one in between.
    #[test]
    fn a_daemon_that_gave_up_runs_nothing_until_it_takes_over_again() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let d = four(&log);
        d.start();
        d.stop();
        assert!(d.running().is_empty(), "nothing runs once it has given up");
        d.start();
        assert_eq!(d.running().len(), 4);
        assert_eq!(said(&log).iter().filter(|l| l.starts_with("start")).count(), 8);
    }

    /// A duty that does not begin is left off, said by `running`, and begins at
    /// the next call; the others are not held back by it.
    #[test]
    fn a_duty_that_does_not_begin_is_left_off_and_holds_none_back() {
        let tries = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counted = Arc::clone(&tries);
        let log = Arc::new(Mutex::new(Vec::new()));
        let ended = Arc::clone(&log);
        let d = Duties::new(vec![
            Duty::new("first", || true, || ()),
            Duty::new("flaky", move || counted.fetch_add(1, Ordering::SeqCst) > 0, move || ended.lock().unwrap().push("stop flaky".to_owned())),
            Duty::new("last", || true, || ()),
        ]);
        d.start();
        assert_eq!(d.running(), ["first", "last"], "the one that did not begin is off");
        d.stop();
        assert!(said(&log).is_empty(), "and is not ended, since it never began");
        d.start();
        assert_eq!(d.running(), ["first", "flaky", "last"], "it begins at the next call");
    }
}
