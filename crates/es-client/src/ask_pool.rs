//! The pool of workers `guardd` answers the filter's asks on. An ask can wait
//! for the main client's worker to catch up, up to two seconds, and a serial
//! queue made every ask behind it wait too, so that four asks of a session
//! lagging the worker took the sum of their waits. A fixed number of threads
//! each take an ask from a bounded queue; past both, an ask is handed back
//! and left unanswered, never answered for the filter, whose own hold then
//! decides as it does when `guardd` is not there.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};

/// How many asks are answered at once.
pub const WORKERS: usize = 8;
/// How many more wait for a worker.
pub const QUEUE: usize = 64;

/// A bounded pool: [`Pool::submit`] queues a job for one of a fixed number of
/// threads, made once, or hands it back where there is no room. Dropping the
/// pool lets each thread go once the jobs queued are done.
pub struct Pool<J: Send + 'static> {
    tx: SyncSender<J>,
    started: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    alive: Arc<AtomicUsize>,
}

/// Counts a thread as alive for as long as it runs, whatever way it ends.
struct Alive(Arc<AtomicUsize>);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<J: Send + 'static> Pool<J> {
    /// `workers` threads running `run` on each job, with room for `queue`
    /// jobs more. A thread that cannot be made leaves one fewer.
    pub fn start(workers: usize, queue: usize, run: Arc<dyn Fn(J) + Send + Sync>) -> Pool<J> {
        let (tx, rx) = sync_channel(queue);
        let rx = Arc::new(Mutex::new(rx));
        let alive = Arc::new(AtomicUsize::new(0));
        let mut started = 0;
        for i in 0..workers {
            let (rx, run, counted) = (Arc::clone(&rx), Arc::clone(&run), Arc::clone(&alive));
            counted.fetch_add(1, Ordering::AcqRel);
            let spawned = std::thread::Builder::new().name(format!("guardd-network-{i}")).spawn(move || {
                let _alive = Alive(counted);
                work(&rx, &*run);
            });
            match spawned {
                Ok(_) => started += 1,
                Err(_) => {
                    alive.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
        Pool { tx, started, alive }
    }

    /// The job queued for a worker, or handed back where the queue is full,
    /// or there is no worker to take it.
    pub fn submit(&self, job: J) -> Result<(), J> {
        if self.started == 0 {
            return Err(job);
        }
        match self.tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => Err(job),
        }
    }

    /// How many threads were made.
    pub fn started(&self) -> usize {
        self.started
    }

    /// How many threads are running now.
    #[cfg(test)]
    pub fn alive(&self) -> usize {
        self.alive.load(Ordering::Acquire)
    }
}

/// One worker: jobs in the order they came, one at a time, until the pool is
/// dropped and the queue is empty. A job that panics ends that job alone.
fn work<J>(rx: &Mutex<Receiver<J>>, run: &(dyn Fn(J) + Send + Sync)) {
    loop {
        // The lock is held only to take a job, never while it runs.
        let job = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
        match job {
            Ok(job) => {
                let _ = catch_unwind(AssertUnwindSafe(|| run(job)));
            }
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    /// The pool's `run`, given one function for all its jobs.
    fn run_with(f: impl Fn(u32) + Send + Sync + 'static) -> Arc<dyn Fn(u32) + Send + Sync> {
        Arc::new(f)
    }

    fn settle(mut done: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// Jobs that each wait run together up to the number of workers, not one
    /// after another.
    #[test]
    fn jobs_run_at_once_up_to_the_workers() {
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (n, m) = (Arc::clone(&now), Arc::clone(&most));
        let pool = Pool::start(
            4,
            16,
            run_with(move |_| {
                let here = n.fetch_add(1, Ordering::AcqRel) + 1;
                m.fetch_max(here, Ordering::AcqRel);
                std::thread::sleep(Duration::from_millis(100));
                n.fetch_sub(1, Ordering::AcqRel);
            }),
        );
        let start = Instant::now();
        for i in 0..4 {
            assert!(pool.submit(i).is_ok());
        }
        assert!(settle(|| most.load(Ordering::Acquire) == 4 && now.load(Ordering::Acquire) == 0));
        assert!(start.elapsed() < Duration::from_millis(350), "four waits of 100 ms overlapped: {:?}", start.elapsed());
        assert_eq!(most.load(Ordering::Acquire), 4);
    }

    /// Past the workers and the queue a job is handed back, unrun and as it
    /// was, and no more threads are made for it.
    #[test]
    fn a_full_pool_hands_the_job_back_and_makes_no_thread() {
        let release = Arc::new(AtomicBool::new(false));
        let (entered, ran) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (r, e, d) = (Arc::clone(&release), Arc::clone(&entered), Arc::clone(&ran));
        let pool = Pool::start(
            2,
            3,
            run_with(move |_| {
                e.fetch_add(1, Ordering::AcqRel);
                while !r.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                d.fetch_add(1, Ordering::AcqRel);
            }),
        );
        assert_eq!((pool.started(), pool.alive()), (2, 2));
        for i in 0..2 {
            assert!(pool.submit(i).is_ok());
        }
        assert!(settle(|| entered.load(Ordering::Acquire) == 2), "both workers took a job");
        for i in 2..5 {
            assert!(pool.submit(i).is_ok(), "room for three to wait");
        }
        assert_eq!(pool.submit(77), Err(77), "no room: the job comes back as it went");
        assert_eq!(pool.alive(), 2, "no thread for a job that did not fit");
        release.store(true, Ordering::Release);
        assert!(settle(|| ran.load(Ordering::Acquire) == 5));
        assert_eq!(entered.load(Ordering::Acquire), 5, "the job handed back never ran");
    }

    /// A job that panics ends that job alone; the worker takes the next.
    #[test]
    fn a_panicking_job_does_not_end_its_worker() {
        let ran = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&ran);
        let pool = Pool::start(
            1,
            8,
            run_with(move |n| {
                if n == 0 {
                    panic!("a job's bug");
                }
                r.fetch_add(1, Ordering::AcqRel);
            }),
        );
        assert!(pool.submit(0).is_ok());
        assert!(pool.submit(1).is_ok());
        assert!(pool.submit(2).is_ok());
        assert!(settle(|| ran.load(Ordering::Acquire) == 2), "the jobs after the panic ran");
        assert_eq!(pool.alive(), 1);
    }

    /// Dropping the pool lets every thread go, once the jobs queued are done.
    #[test]
    fn dropping_the_pool_releases_its_threads() {
        let ran = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&ran);
        let pool = Pool::start(
            4,
            8,
            run_with(move |_| {
                std::thread::sleep(Duration::from_millis(20));
                r.fetch_add(1, Ordering::AcqRel);
            }),
        );
        let alive = Arc::clone(&pool.alive);
        for i in 0..6 {
            assert!(pool.submit(i).is_ok());
        }
        drop(pool);
        assert!(settle(|| alive.load(Ordering::Acquire) == 0), "every thread went: {}", alive.load(Ordering::Acquire));
        assert_eq!(ran.load(Ordering::Acquire), 6, "the jobs queued were done first");
    }

    /// A pool with no worker takes nothing, so a job is never queued for no
    /// one.
    #[test]
    fn a_pool_with_no_worker_takes_nothing() {
        let pool = Pool::start(0, 8, run_with(|_| {}));
        assert_eq!(pool.started(), 0);
        assert_eq!(pool.submit(1), Err(1));
    }

    /// Hostile input: ten thousand asks at once against the real size
    /// leave the thread count where it was, the queue within its room, and
    /// the work of submitting them fast.
    #[test]
    fn a_flood_of_ten_thousand_asks_is_bounded() {
        let ran = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&ran);
        let pool = Pool::start(
            WORKERS,
            QUEUE,
            run_with(move |_| {
                std::thread::sleep(Duration::from_millis(1));
                r.fetch_add(1, Ordering::AcqRel);
            }),
        );
        let start = Instant::now();
        let (mut taken, mut handed_back) = (0usize, 0usize);
        for i in 0..10_000 {
            match pool.submit(i) {
                Ok(()) => taken += 1,
                Err(_) => handed_back += 1,
            }
        }
        let submitting = start.elapsed();
        assert_eq!(taken + handed_back, 10_000);
        assert!(handed_back > 9_000, "almost all were handed back: {handed_back}");
        assert_eq!(pool.alive(), WORKERS, "no thread was made for an ask");
        assert!(submitting < Duration::from_millis(200), "ten thousand asks submitted in {submitting:?}");
        assert!(settle(|| ran.load(Ordering::Acquire) == taken), "what was taken was done: {} of {taken}", ran.load(Ordering::Acquire));
        eprintln!("ask pool: 10,000 asks submitted in {submitting:?}, {taken} taken, {handed_back} handed back");
    }
}
