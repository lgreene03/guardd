//! Each Endpoint Security client's messages, from its handler to its worker,
//! in the order they came. The handler retains a message, arms the watchdog
//! for it and queues it here, then returns: it decides nothing, looks nothing
//! up, takes no lock and touches no file, so Endpoint Security never holds a
//! message back behind one being decided. The worker, one thread for each
//! client, takes them in turn; the watchdog answers any it holds too long
//! (`watchdog`).

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

/// How many messages may wait for a worker before its handler answers new
/// AUTH messages itself, from the fail-closed path, and lets NOTIFY
/// messages go. Retained messages are Endpoint Security's resources, so the
/// queue is bounded. Realistic floods, as measured, reached about 48,000 opens
/// a second with a worst queueing delay of 0.49 s, so a backlog of at most
/// about 24,000, an estimate from rate times delay; this is twice that. A queue
/// this long means the worker is stuck or far behind.
pub const BOUND: usize = 50_000;

/// Why a queue would not take a message.
pub enum Turned<J> {
    /// It holds its bound already.
    Full(J),
    /// It is closed for shutdown (`Intake::close`), or its worker is gone.
    Closed(J),
}

impl<J> Turned<J> {
    pub fn into_inner(self) -> J {
        match self {
            Turned::Full(j) | Turned::Closed(j) => j,
        }
    }
}

/// A client's queue, from its handler's side.
pub struct Intake<J> {
    tx: Sender<Option<J>>,
    bound: usize,
    queued: AtomicUsize,
    closed: AtomicBool,
    /// Handlers between their look at `closed` and their send, which
    /// `close` waits out.
    inside: AtomicUsize,
}

impl<J> Intake<J> {
    /// A queue of at most `bound` messages, and its worker's end of it.
    pub fn new(bound: usize) -> (Intake<J>, Receiver<Option<J>>) {
        let (tx, rx) = mpsc::channel();
        let intake = Intake {
            tx,
            bound,
            queued: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            inside: AtomicUsize::new(0),
        };
        (intake, rx)
    }

    /// Queue a message for the worker, from its client's handler. Never
    /// waits: a queue that is full or closed hands the message back.
    pub fn offer(&self, job: J) -> Result<(), Turned<J>> {
        self.inside.fetch_add(1, Ordering::SeqCst);
        let r = if self.closed.load(Ordering::SeqCst) {
            Err(Turned::Closed(job))
        } else if self.queued.load(Ordering::Relaxed) >= self.bound {
            Err(Turned::Full(job))
        } else {
            self.queued.fetch_add(1, Ordering::Relaxed);
            match self.tx.send(Some(job)) {
                Ok(()) => Ok(()),
                Err(mpsc::SendError(job)) => {
                    self.queued.fetch_sub(1, Ordering::Relaxed);
                    job.map_or(Ok(()), |j| Err(Turned::Closed(j)))
                }
            }
        };
        self.inside.fetch_sub(1, Ordering::SeqCst);
        r
    }

    /// Take no more: every handler from now on is turned away, and the
    /// worker ends once through what is queued. Waits only for a handler
    /// already past its look at `closed`, which itself never waits.
    pub fn close(&self) {
        // Either a handler's look at `closed` comes after this store, and it
        // is turned away, or its count in `inside` comes before the load
        // below, and this waits for its send: so the end marker comes after
        // every message queued.
        self.closed.store(true, Ordering::SeqCst);
        while self.inside.load(Ordering::SeqCst) != 0 {
            thread::yield_now();
        }
        let _ = self.tx.send(None);
    }

    /// How many messages wait for the worker.
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    /// The worker: each message in turn, in the order queued, until the
    /// queue is closed. A panic in one is caught, as the endpoint-sec crate
    /// catches one in a handler, so the worker goes on to the next.
    pub fn work(&self, rx: Receiver<Option<J>>, mut each: impl FnMut(J)) {
        while let Ok(Some(job)) = rx.recv() {
            self.queued.fetch_sub(1, Ordering::Relaxed);
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| each(job)));
        }
    }
}

/// How much of a queue one kind of message may fill, so that a program that
/// makes that kind cheaply does not fill it for the rest.
pub struct Share {
    waiting: Arc<AtomicUsize>,
    most: usize,
    /// Those turned away.
    pub over: AtomicU64,
}

/// A message's place in a [`Share`], given up when its job is dropped.
pub struct Place(Arc<AtomicUsize>);

impl Share {
    pub fn new(most: usize) -> Share {
        Share { waiting: Arc::default(), most, over: AtomicU64::new(0) }
    }

    /// A place for one more message, or none while the share is full. Never
    /// waits.
    pub fn take(&self) -> Option<Place> {
        let place = Place(Arc::clone(&self.waiting));
        if self.waiting.fetch_add(1, Ordering::Relaxed) >= self.most {
            self.over.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watchdog::{self, Responder, Ticket, Watch, Watchdog};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    fn wait_for(what: &str, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// The queue's bound: past it a message is handed back as full, and
    /// taken again once the worker has taken one; once closed, every
    /// message is handed back, and the worker ends after what was queued.
    #[test]
    fn the_queue_is_bounded_and_closes_after_what_it_holds() {
        let (q, rx) = Intake::<u32>::new(3);
        let (gate, held) = mpsc::channel::<()>();
        let seen = Mutex::new(Vec::new());
        thread::scope(|s| {
            let (q, seen) = (&q, &seen);
            let worker = s.spawn(move || {
                q.work(rx, |n| {
                    if n == 0 {
                        let _ = held.recv();
                    }
                    seen.lock().unwrap().push(n);
                })
            });
            assert!(q.offer(0).is_ok());
            wait_for("the worker to take the first", || q.queued() == 0);
            for n in 1..=3 {
                assert!(q.offer(n).is_ok(), "{n}");
            }
            assert!(matches!(q.offer(4), Err(Turned::Full(4))));
            assert_eq!(q.queued(), 3);
            gate.send(()).unwrap();
            wait_for("the worker to drain", || q.queued() == 0);
            assert!(q.offer(5).is_ok());
            q.close();
            assert!(matches!(q.offer(6), Err(Turned::Closed(6))));
            worker.join().unwrap();
        });
        assert_eq!(*seen.lock().unwrap(), [0, 1, 2, 3, 5]);
        // Closed twice does no harm.
        q.close();
    }

    /// One kind of message fills its share of the queue and no more: past it one
    /// is turned away and counted, while the queue takes the rest, and a place
    /// is free again once its job is done with, a panic in it or not.
    #[test]
    fn one_kind_of_message_fills_no_more_than_its_share_of_the_queue() {
        let (q, rx) = Intake::<Option<Place>>::new(5);
        let share = Share::new(2);
        for _ in 0..2 {
            assert!(q.offer(Some(share.take().expect("room in its share"))).is_ok());
        }
        for _ in 0..1000 {
            assert!(share.take().is_none(), "its share is full");
        }
        assert_eq!((q.queued(), share.over.load(Ordering::Relaxed)), (2, 1000));
        for _ in 0..3 {
            assert!(q.offer(None).is_ok(), "the rest of the queue is the others'");
        }
        q.close();
        q.work(rx, |place| assert!(place.is_none(), "a panic with a place held"));
        let held: Vec<Place> = (0..2).filter_map(|_| share.take()).collect();
        assert_eq!(held.len(), 2, "every place is given back");
        assert!(share.take().is_none());
    }

    /// A panic on one message does not end the worker.
    #[test]
    fn a_panic_on_one_message_leaves_the_worker_running() {
        let (q, rx) = Intake::<u32>::new(10);
        for n in 0..3 {
            assert!(q.offer(n).is_ok());
        }
        q.close();
        let mut seen = Vec::new();
        q.work(rx, |n| {
            assert_ne!(n, 1, "a panic the worker must survive");
            seen.push(n);
        });
        assert_eq!(seen, [0, 2]);
    }

    /// One change to lineage, as a message carries it.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Change {
        /// A message that changes nothing, such as an open.
        Open,
        Fork { child: u32, parent: u32 },
        AuthExec { pid: u32, from: u32, to: u32, parent: u32 },
        Exec { pid: u32, from: u32, to: u32, parent: u32 },
        Exit { pid: u32, version: u32 },
    }

    struct Job {
        change: Change,
        watch: Option<(Arc<Ticket>, watchdog::Key)>,
    }

    #[derive(Default)]
    struct Answers(Mutex<Vec<Change>>);

    impl Responder<Change> for Answers {
        fn answer(&self, item: &Change) -> bool {
            self.0.lock().unwrap().push(*item);
            true
        }
    }

    fn token(pid: u32, version: u32) -> model::ProcessToken {
        model::ProcessToken::for_test(pid, version)
    }

    /// Process `pid`'s exec from image `from` to image `to`, its parent's
    /// image being the second.
    fn exec(pid: u32, from: u32, to: u32, parent: u32, path: &str) -> lineage::Exec<'_> {
        lineage::Exec {
            token: token(pid, to),
            prior_token: Some(token(pid, from)),
            parent_token: Some(token(parent, 2)),
            path,
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        }
    }

    /// The worker hangs on an open while an agent session's process
    /// forks, execs and exits. The watchdog answers every AUTH message in
    /// the meantime, once each. Unstuck, the worker answers none of them,
    /// and applies each change to lineage in the order it came: the
    /// grandchild is in the session only because its parent's fork and exec
    /// came before its parent's exit.
    #[test]
    fn once_unstuck_the_worker_applies_lineage_in_order_for_messages_the_watchdog_answered() {
        use lineage::{Matcher, RootRule, Tracker};
        let dog: Watchdog<Change> = Watchdog::new(1);
        let (q, rx) = Intake::<Job>::new(BOUND);
        let tracker = Mutex::new(Tracker::new(vec![RootRule { kind: model::AgentKind::ClaudeCode, matcher: Matcher::Path("/agent".into()) }]));
        // The agent, pid 10, started its session before any of this.
        assert!(tracker.lock().unwrap().on_exec(&exec(10, 1, 2, 1, "/agent")).is_some(), "a session root");
        let changes = [
            Change::Open,
            Change::Fork { child: 20, parent: 10 },
            Change::AuthExec { pid: 20, from: 1, to: 2, parent: 10 },
            Change::Exec { pid: 20, from: 1, to: 2, parent: 10 },
            Change::Fork { child: 30, parent: 20 },
            Change::AuthExec { pid: 30, from: 1, to: 2, parent: 20 },
            Change::Exec { pid: 30, from: 1, to: 2, parent: 20 },
            Change::Exit { pid: 20, version: 2 },
        ];
        let (gate, held) = mpsc::channel::<()>();
        let applied = Mutex::new(Vec::new());
        let sent_by_worker = Mutex::new(0);
        let answers = Answers::default();
        thread::scope(|s| {
            let (dog, q, tracker, applied, sent_by_worker) = (&dog, &q, &tracker, &applied, &sent_by_worker);
            let worker = s.spawn(move || {
                q.work(rx, |job: Job| {
                    dog.begin(0, Instant::now());
                    if job.change == Change::Open {
                        let _ = held.recv();
                    }
                    let mut tr = tracker.lock().unwrap();
                    match job.change {
                        Change::Open => {}
                        Change::Fork { child, parent } => {
                            tr.on_fork(token(child, 1), token(parent, 2));
                        }
                        Change::AuthExec { pid, from, to, parent } => {
                            tr.on_auth_exec(&exec(pid, from, to, parent, "/bin/sh"));
                        }
                        Change::Exec { pid, from, to, parent } => {
                            tr.on_exec(&exec(pid, from, to, parent, "/bin/sh"));
                        }
                        Change::Exit { pid, version } => {
                            tr.on_exit(token(pid, version).key);
                        }
                    }
                    drop(tr);
                    applied.lock().unwrap().push(job.change);
                    if let Some((ticket, key)) = job.watch {
                        if ticket.claim() {
                            *sent_by_worker.lock().unwrap() += 1;
                        }
                        if ticket.claimed() {
                            dog.withdraw(0, key);
                        }
                    }
                    dog.end(0);
                })
            });
            // The handler: each message armed if AUTH, then queued, in order.
            for change in changes {
                let auth = matches!(change, Change::Open | Change::AuthExec { .. });
                let watch = auth.then(|| {
                    let ticket = Arc::new(Ticket::default());
                    let now = Instant::now();
                    let key = dog.arm(0, Watch { ticket: Arc::clone(&ticket), due: watchdog::answer_by(now, Some(now + Duration::from_secs(15))), item: change });
                    (ticket, key)
                });
                assert!(q.offer(Job { change, watch }).is_ok());
            }
            wait_for("the worker to hang on the open", || dog.busy_since(0).is_some());
            // Overdue: every AUTH message waiting is answered at once.
            let later = dog.busy_since(0).unwrap() + watchdog::OVERDUE;
            assert_eq!(dog.answer_due(0, later, &answers), None);
            assert!(applied.lock().unwrap().is_empty(), "the worker has applied nothing yet");
            gate.send(()).unwrap();
            q.close();
            worker.join().unwrap();
        });
        assert_eq!(*applied.lock().unwrap(), changes, "applied in the order they came");
        let auth: Vec<Change> = changes.iter().copied().filter(|c| matches!(c, Change::Open | Change::AuthExec { .. })).collect();
        let mut answered = answers.0.into_inner().unwrap();
        answered.sort_by_key(|c| format!("{c:?}"));
        let mut want = auth.clone();
        want.sort_by_key(|c| format!("{c:?}"));
        assert_eq!(answered, want, "the watchdog answered each AUTH message once");
        assert_eq!(*sent_by_worker.lock().unwrap(), 0, "the worker answered none");
        let tr = tracker.lock().unwrap();
        let tag = tr.attribute(token(30, 2), None).expect("the grandchild is in the agent's session");
        assert_eq!(tag.session, "10.2");
        assert_eq!(tr.attribute(token(20, 2), None), None, "its parent has exited");
    }

    /// The hand-off's cost per message, measured: what the handler does
    /// (a ticket, the watch armed, the message queued) and what the worker
    /// adds around a decision (taking it, marking itself busy, withdrawing
    /// the watch). The message itself is a stand-in, so Endpoint Security's
    /// retain of it, and reading its deadline, are not counted. Run with
    /// `cargo test --release -p es-client hand_off -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn hand_off_cost_per_message() {
        const N: u32 = 200_000;
        let dog: Watchdog<u32> = Watchdog::new(1);
        let (q, rx) = Intake::<(u32, Arc<Ticket>, watchdog::Key)>::new(N as usize + 1);
        let (handler, total) = thread::scope(|s| {
            let (dog, q) = (&dog, &q);
            let worker = s.spawn(move || {
                q.work(rx, |(_, ticket, key)| {
                    dog.begin(0, Instant::now());
                    ticket.claim();
                    dog.withdraw(0, key);
                    dog.end(0);
                })
            });
            let start = Instant::now();
            let mut in_handler = Duration::ZERO;
            for n in 0..N {
                let entry = Instant::now();
                let ticket = Arc::new(Ticket::default());
                let due = watchdog::answer_by(entry, Some(entry + Duration::from_secs(15)));
                let key = dog.arm(0, Watch { ticket: Arc::clone(&ticket), due, item: n });
                assert!(q.offer((n, ticket, key)).is_ok());
                in_handler += entry.elapsed();
            }
            q.close();
            worker.join().unwrap();
            (in_handler, start.elapsed())
        });
        let per = |d: Duration| d.as_nanos() / u128::from(N);
        eprintln!(
            "hand-off: {} ns a message in the handler, {} ns a message through to the worker's end, over {N} messages",
            per(handler),
            per(total)
        );
        assert_eq!(dog.answered.load(Ordering::Relaxed), 0);
    }
}
