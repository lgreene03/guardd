//! A few threads of their own for the filesystem calls the main client's
//! worker makes on paths a session can choose or influence: a folder's
//! count, a project marker, a script's real path, a socket's inode. A call
//! that a stalled volume holds, such as one on a share whose server a
//! session controls, then holds only its helper, never the worker. The
//! worker waits for the answer until a deadline; past it, or with every
//! helper still on an earlier call, it goes on at once without it, and the
//! check takes its strict form. A call it stopped waiting for is abandoned,
//! not waited for: its helper takes calls again once that call returns, if
//! it ever does.

use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant};

/// How many helpers the main client's worker has. One call a volume holds
/// leaves the other for the rest, so one stall from an unreliable mount the
/// volume table did not catch costs nothing; a session that stalls both
/// gets every check's strict form from then on, which only refuses more.
pub const HELPERS: usize = 2;

/// The longest the worker waits for one call. A metadata call on a local
/// volume takes microseconds, a millisecond or two cold, and the biggest
/// single call, a marker check's look at up to 256 names, about as long;
/// this is over a hundred times that. It is a sixth of the 1.5 s for which
/// the worker may be on one message before the watchdog answers the rest
/// (`watchdog::OVERDUE`), so a message's calls, held to [`MESSAGE_WAIT`]
/// together, leave half that limit for everything else.
pub const CALL_WAIT: Duration = Duration::from_millis(250);

/// The longest the worker waits for all of one message's calls together,
/// a folder's scan among them: half of `watchdog::OVERDUE`, so no message
/// can hold the worker to it through its calls.
pub const MESSAGE_WAIT: Duration = Duration::from_millis(750);

type Task = Box<dyn FnOnce() + Send>;

/// One helper thread, and whether it is on a call.
struct Lane {
    tx: Sender<Task>,
    busy: Arc<AtomicBool>,
}

/// Clears a helper's busy flag when dropped, so a call that panics frees
/// its helper too.
struct Free(Arc<AtomicBool>);

impl Drop for Free {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The helpers, and what they could not answer in time.
pub struct Helper {
    lanes: Vec<Lane>,
    /// Calls the worker stopped waiting for at their deadline.
    pub timed_out: AtomicU64,
    /// Calls not made at all, as every helper was still on an earlier one,
    /// or none could be started.
    pub turned_away: AtomicU64,
}

impl Helper {
    /// Start `n` helpers, named after `name`. One that cannot be started is
    /// left out and said in the error count; with none, every call is
    /// turned away, so every check takes its strict form.
    pub fn spawn(n: usize, name: &str) -> (Helper, Vec<io::Error>) {
        let mut lanes = Vec::with_capacity(n);
        let mut errors = Vec::new();
        for i in 0..n {
            let (tx, rx) = mpsc::channel::<Task>();
            let spawned = thread::Builder::new().name(format!("{name}-{i}")).spawn(move || {
                for task in rx {
                    let _ = panic::catch_unwind(AssertUnwindSafe(task));
                }
            });
            match spawned {
                // Not joined: a helper on a call a volume holds may never
                // return, and is left to finish or block alone.
                Ok(_) => lanes.push(Lane { tx, busy: Arc::new(AtomicBool::new(false)) }),
                Err(e) => errors.push(e),
            }
        }
        let helper = Helper {
            lanes,
            timed_out: AtomicU64::new(0),
            turned_away: AtomicU64::new(0),
        };
        (helper, errors)
    }

    /// Run `f` on a helper that is free, and wait for its answer until
    /// `until`. None if every helper is still on an earlier call, or the
    /// answer did not come by then, or `f` panicked: the caller then takes
    /// its check's strict form. Never waits past `until`, and never at all
    /// when no helper is free.
    pub fn call<R: Send + 'static>(&self, until: Instant, f: impl FnOnce() -> R + Send + 'static) -> Option<R> {
        let Some(lane) = self.lanes.iter().find(|l| l.busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()) else {
            self.turned_away.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let free = Free(Arc::clone(&lane.busy));
        if Instant::now() >= until {
            self.timed_out.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let (rtx, rrx) = mpsc::sync_channel(1);
        // The helper is freed before the answer is sent, so the worker's
        // next call, made as soon as this one answers, finds it free.
        let task: Task = Box::new(move || {
            let r = f();
            drop(free);
            let _ = rtx.send(r);
        });
        if let Err(mpsc::SendError(task)) = lane.tx.send(task) {
            // The helper is gone; dropping its task frees its flag, and the
            // flag stays clear for a helper that can no longer run anything,
            // so mark it busy for good.
            drop(task);
            lane.busy.store(true, Ordering::Release);
            self.turned_away.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        match rrx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(r) => Some(r),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.timed_out.fetch_add(1, Ordering::Relaxed);
                None
            }
            // `f` panicked: its helper is free again, and the check is
            // strict.
            Err(mpsc::RecvTimeoutError::Disconnected) => None,
        }
    }

    /// How many helpers there are.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lanes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::mpsc::Receiver;

    /// A call that blocks until the test closes `release`, as one on a
    /// stalled volume would.
    fn stall(release: Receiver<()>) -> impl FnOnce() -> u32 + Send + 'static {
        move || {
            let _ = release.recv();
            7
        }
    }

    #[test]
    fn a_call_that_answers_in_time_gives_its_answer() {
        let (h, errors) = Helper::spawn(HELPERS, "helper-test");
        assert!(errors.is_empty() && h.len() == HELPERS);
        for n in 0..100u32 {
            assert_eq!(h.call(Instant::now() + CALL_WAIT, move || n * 2), Some(n * 2), "{n}");
        }
        assert_eq!((h.timed_out.load(Ordering::Relaxed), h.turned_away.load(Ordering::Relaxed)), (0, 0));
    }

    /// A call that does not answer by its deadline is abandoned there,
    /// and the worker goes on at once; while every helper is still on a
    /// stalled call, the next is turned away without waiting at all; once
    /// the stalled calls return, the helpers answer again.
    #[test]
    fn a_stalled_call_is_abandoned_at_its_deadline_and_the_next_turned_away_at_once() {
        let (h, _) = Helper::spawn(HELPERS, "helper-test");
        let (first, first_waits) = mpsc::channel::<()>();
        let (second, second_waits) = mpsc::channel::<()>();

        let before = Instant::now();
        assert_eq!(h.call(Instant::now() + Duration::from_millis(50), stall(first_waits)), None);
        let waited = before.elapsed();
        assert!(waited >= Duration::from_millis(50) && waited < Duration::from_millis(200), "{waited:?}");
        // The other helper still answers.
        assert_eq!(h.call(Instant::now() + CALL_WAIT, || 1), Some(1));
        assert_eq!(h.call(Instant::now() + Duration::from_millis(20), stall(second_waits)), None);
        // Both are on stalled calls: turned away without waiting.
        let before = Instant::now();
        assert_eq!(h.call(Instant::now() + Duration::from_secs(30), || 2), None);
        assert!(before.elapsed() < Duration::from_millis(20), "{:?}", before.elapsed());
        assert_eq!((h.timed_out.load(Ordering::Relaxed), h.turned_away.load(Ordering::Relaxed)), (2, 1));
        // A deadline already past is never waited on either.
        let (h2, _) = Helper::spawn(1, "helper-test");
        assert_eq!(h2.call(Instant::now(), || 3), None);
        assert_eq!(h2.call(Instant::now() + CALL_WAIT, || 4), Some(4), "and the helper is still free");

        // The stalled calls return, as their channels close: the helpers
        // are free again.
        drop((first, second));
        let mut again = None;
        for _ in 0..200 {
            again = h.call(Instant::now() + CALL_WAIT, || 5);
            if again.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(again, Some(5));
    }

    /// A call that panics frees its helper, and its check is strict.
    #[test]
    fn a_call_that_panics_frees_its_helper() {
        let (h, _) = Helper::spawn(1, "helper-test");
        assert_eq!(h.call(Instant::now() + CALL_WAIT, || -> u32 { panic!("a test panic") }), None);
        assert_eq!(h.call(Instant::now() + CALL_WAIT, || 6), Some(6));
    }

    /// With no helper at all, every call is turned away.
    #[test]
    fn with_no_helper_every_call_is_turned_away() {
        let (h, _) = Helper::spawn(0, "helper-test");
        assert_eq!(h.call(Instant::now() + CALL_WAIT, || 1), None);
        assert_eq!(h.turned_away.load(Ordering::Relaxed), 1);
    }

    /// Calls from several threads at once each get their own answer or
    /// none, never another's.
    #[test]
    fn concurrent_calls_get_their_own_answers() {
        let h = Arc::new(Helper::spawn(HELPERS, "helper-test").0);
        let start = Arc::new(Barrier::new(4));
        let threads: Vec<_> = (0..4u32)
            .map(|t| {
                let (h, start) = (Arc::clone(&h), Arc::clone(&start));
                thread::spawn(move || {
                    start.wait();
                    for n in 0..200u32 {
                        let want = t * 1000 + n;
                        if let Some(got) = h.call(Instant::now() + CALL_WAIT, move || want) {
                            assert_eq!(got, want);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
    }
}
