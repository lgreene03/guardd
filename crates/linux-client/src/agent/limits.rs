//! What the proxy holds for its peers, bounded: slots for each account, counted
//! once the peer is known, those being judged, those refused, a session's
//! `ssh`'s and those passed on whole each apart, so that a session, which has
//! the developer's account, cannot take the slots the developer needs; and a
//! throttle on its lines, so that a session connecting in a loop cannot push
//! its journal past journald's rate limit and hide refusals. Built and tested
//! on every system.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The most connections of one account being judged at once; the next waits
/// its turn, [`JUDGING_WAIT`] at most.
pub const JUDGING_PER_ACCOUNT: usize = 16;
/// The most refused connections of one account answered at once; past it one
/// is closed with no answer.
pub const REFUSED_PER_ACCOUNT: usize = 16;
/// The most connections of one account served at once: of its sessions'
/// `ssh`, and again of processes in no session.
pub const SERVED_PER_ACCOUNT: usize = 64;

/// The most requests of one account's sessions' `ssh` with the keys' agent at
/// once, the next waiting its turn. OpenSSH's agent answers one request at a
/// time, so more would wait there instead, where one left by its client still
/// becomes a prompt before the developer.
pub const ASKING_PER_ACCOUNT: usize = 1;

/// How long a connection waits to be judged while its account has as many as
/// it may: longer than judging one can take.
pub const JUDGING_WAIT: Duration = Duration::from_secs(30);

/// How often a wait looks whether what it waits for is still wanted.
pub const LOOK_EVERY: Duration = Duration::from_millis(500);

/// Descriptors for every slot of the two accounts served at once: a
/// connection has its own and its peer's pidfd while it is judged or refused,
/// and two more for asking; a session's has one to the agent besides and two
/// while its host key is read or told; one passed on whole has two in all.
const DESCRIPTORS: libc::rlim_t = (2 * (4 * JUDGING_PER_ACCOUNT + 2 * REFUSED_PER_ACCOUNT + 5 * SERVED_PER_ACCOUNT + 2 * SERVED_PER_ACCOUNT) + 64) as libc::rlim_t;

/// Have [`DESCRIPTORS`] at least, where the hard limit lets it: systemd
/// starts a service with 1024, which a full proxy is past.
pub fn raise_descriptors() {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `l` is a writable rlimit, then one within its hard limit.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < DESCRIPTORS {
            l.rlim_cur = DESCRIPTORS.min(l.rlim_max);
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

/// What a slot is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Between the accept and the answer.
    Judging,
    /// Answered with failures alone.
    Refused,
    /// A session's `ssh`'s, passed on a message at a time.
    Bound,
    /// Passed on whole, of a process in no session.
    Whole,
    /// A request of a session's `ssh` that the keys' agent has.
    Asking,
}

impl Kind {
    fn cap(self) -> usize {
        match self {
            Kind::Judging => JUDGING_PER_ACCOUNT,
            Kind::Refused => REFUSED_PER_ACCOUNT,
            Kind::Bound | Kind::Whole => SERVED_PER_ACCOUNT,
            Kind::Asking => ASKING_PER_ACCOUNT,
        }
    }
}

/// The slots held, by account and kind, and who waits for one, in the order
/// they came, so that one asking again and again does not keep another out.
#[derive(Debug, Default)]
pub struct Slots {
    held: HashMap<(u32, Kind), usize>,
    waiting: HashMap<(u32, Kind), VecDeque<u64>>,
    tickets: u64,
}

impl Slots {
    /// Take a slot of `kind` for the account `uid`, if one is free.
    pub fn take(&mut self, uid: u32, kind: Kind) -> bool {
        let n = self.held.entry((uid, kind)).or_default();
        if *n >= kind.cap() {
            return false;
        }
        *n += 1;
        true
    }

    pub fn give(&mut self, uid: u32, kind: Kind) {
        if let Some(n) = self.held.get_mut(&(uid, kind)) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.held.remove(&(uid, kind));
            }
        }
    }

    #[cfg(test)]
    pub fn held(&self, uid: u32, kind: Kind) -> usize {
        self.held.get(&(uid, kind)).copied().unwrap_or(0)
    }
}

/// The slots, shared by the connections' threads.
#[derive(Debug, Default)]
pub struct Places {
    slots: Mutex<Slots>,
    freed: Condvar,
}

/// A slot held, given back when dropped.
#[derive(Debug)]
pub struct Held {
    places: Arc<Places>,
    uid: u32,
    kind: Kind,
}

impl Places {
    /// A slot of `kind` for the account `uid`, if one is free.
    pub fn take(self: &Arc<Self>, uid: u32, kind: Kind) -> Option<Held> {
        self.wait(uid, kind, Duration::ZERO)
    }

    /// A slot of `kind` for the account `uid`, waited for `within` at most.
    pub fn wait(self: &Arc<Self>, uid: u32, kind: Kind, within: Duration) -> Option<Held> {
        self.wait_while(uid, kind, within, || true)
    }

    /// The same, given up once `still` is false: asked now and again, as the
    /// slot is had too, with the slots locked, so it is not to wait.
    pub fn wait_while(self: &Arc<Self>, uid: u32, kind: Kind, within: Duration, still: impl Fn() -> bool) -> Option<Held> {
        let (until, key) = (Instant::now() + within, (uid, kind));
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = slots.tickets;
        slots.tickets += 1;
        slots.waiting.entry(key).or_default().push_back(ticket);
        let had = loop {
            if !still() {
                break false;
            }
            if slots.waiting[&key].front() == Some(&ticket) && slots.take(uid, kind) {
                break true;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break false;
            }
            slots = self.freed.wait_timeout(slots, left.min(LOOK_EVERY)).unwrap_or_else(PoisonError::into_inner).0;
        };
        if let Some(w) = slots.waiting.get_mut(&key) {
            w.retain(|t| *t != ticket);
            if w.is_empty() {
                slots.waiting.remove(&key);
            }
        }
        drop(slots);
        self.freed.notify_all();
        had.then(|| Held { places: Arc::clone(self), uid, kind })
    }
}

impl Held {
    /// A slot of `kind` in place of this one, which is kept if none is free:
    /// a connection is never in no slot while it is served, or while what it
    /// was refused is written to a journal that may have stalled.
    pub fn change(self, kind: Kind) -> Result<Held, Held> {
        self.places.take(self.uid, kind).ok_or(self)
    }
}

/// One connection's turns with the keys' agent, among those of its account's
/// sessions.
#[derive(Debug)]
pub struct Turns {
    places: Arc<Places>,
    uid: u32,
    within: Duration,
    held: Option<Held>,
}

impl Turns {
    /// For the account `uid`, each turn waited for `within` at most.
    pub fn new(places: Arc<Places>, uid: u32, within: Duration) -> Turns {
        Turns { places, uid, within, held: None }
    }

    /// Wait for a turn, while `still` is true of its asker; false if none
    /// came.
    pub fn take(&mut self, still: impl Fn() -> bool) -> bool {
        if self.held.is_none() {
            self.held = self.places.wait_while(self.uid, Kind::Asking, self.within, still);
        }
        self.held.is_some()
    }

    pub fn give(&mut self) {
        self.held = None;
    }

    pub fn held(&self) -> bool {
        self.held.is_some()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.places.slots.lock().unwrap_or_else(PoisonError::into_inner).give(self.uid, self.kind);
        self.places.freed.notify_all();
    }
}

/// The most lines written in one second; past it lines are counted and the
/// count written once the second is over.
pub const LINES_PER_SECOND: u32 = 20;

/// The proxy's lines, throttled.
#[derive(Debug)]
pub struct Throttle {
    since: Instant,
    written: u32,
    dropped: u32,
}

impl Throttle {
    pub fn new(now: Instant) -> Throttle {
        Throttle { since: now, written: 0, dropped: 0 }
    }

    /// Whether a line may be written now, and how many were left out in the
    /// second before, to say first, once.
    pub fn allow(&mut self, now: Instant) -> (bool, Option<u32>) {
        let mut said = None;
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            if self.dropped > 0 {
                said = Some(self.dropped);
            }
            self.since = now;
            self.written = 0;
            self.dropped = 0;
        }
        if self.written < LINES_PER_SECOND {
            self.written += 1;
            (true, said)
        } else {
            self.dropped += 1;
            (false, said)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session's connections, `ssh`'s and refused ones, all it can hold,
    /// leave the developer of the same account a slot to be judged in and one
    /// to be passed on whole.
    #[test]
    fn a_sessions_connections_leave_the_developer_their_slots() {
        let places = Arc::new(Places::default());
        let mut held = Vec::new();
        for kind in [Kind::Bound, Kind::Refused] {
            while let Some(h) = places.take(1000, kind) {
                held.push(h);
            }
        }
        assert_eq!(held.len(), SERVED_PER_ACCOUNT + REFUSED_PER_ACCOUNT);
        let judging = places.take(1000, Kind::Judging).expect("judged");
        assert!(places.take(1000, Kind::Whole).is_some(), "passed on whole");
        drop(judging);
    }

    /// A slot changed for another is given back once the other is had, and
    /// kept while none is free.
    #[test]
    fn a_slot_is_kept_until_the_next_is_had() {
        let places = Arc::new(Places::default());
        let held = |kind| places.slots.lock().unwrap().held(1000, kind);
        let one = places.take(1000, Kind::Judging).unwrap().change(Kind::Refused).unwrap();
        assert_eq!((held(Kind::Judging), held(Kind::Refused)), (0, 1));
        let others: Vec<Held> = (1..REFUSED_PER_ACCOUNT).map(|_| places.take(1000, Kind::Refused).unwrap()).collect();
        let kept = places.take(1000, Kind::Judging).unwrap().change(Kind::Refused).unwrap_err();
        assert_eq!((held(Kind::Judging), held(Kind::Refused)), (1, REFUSED_PER_ACCOUNT));
        drop((one, others, kept));
        assert_eq!((held(Kind::Judging), held(Kind::Refused)), (0, 0));
    }

    /// Those that wait for a slot have it in the order they came, one that
    /// gives up letting the next by.
    #[test]
    fn a_slot_is_had_in_the_order_it_was_waited_for() {
        let places = Arc::new(Places::default());
        let first = places.take(1000, Kind::Asking).unwrap();
        let (had, order) = std::sync::mpsc::channel();
        let gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiting: Vec<_> = (0..12usize)
            .map(|n| {
                let (their, had, gone) = (Arc::clone(&places), had.clone(), Arc::clone(&gone));
                let t = std::thread::spawn(move || {
                    let still = || n != 5 || !gone.load(std::sync::atomic::Ordering::SeqCst);
                    if let Some(slot) = their.wait_while(1000, Kind::Asking, Duration::from_secs(20), still) {
                        had.send(n).unwrap();
                        drop(slot);
                    }
                });
                while places.slots.lock().unwrap().waiting.get(&(1000, Kind::Asking)).is_none_or(|w| w.len() <= n) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                t
            })
            .collect();
        assert!(places.take(1000, Kind::Asking).is_none(), "none goes before those that wait");
        gone.store(true, std::sync::atomic::Ordering::SeqCst);
        drop(first);
        for t in waiting {
            t.join().unwrap();
        }
        drop(had);
        assert_eq!(order.iter().collect::<Vec<_>>(), [0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11]);
        assert!(places.slots.lock().unwrap().waiting.is_empty() && places.take(1000, Kind::Asking).is_some());
    }

    /// More connections at once than are judged at once, as a fetch of many
    /// submodules makes: the next waits for one to be judged, and the wait
    /// ends though none is.
    #[test]
    fn a_connection_waits_its_turn_to_be_judged_and_the_wait_ends() {
        let places = Arc::new(Places::default());
        let mut held: Vec<Held> = (0..JUDGING_PER_ACCOUNT).map(|_| places.take(1000, Kind::Judging).unwrap()).collect();
        let began = Instant::now();
        assert!(places.wait(1000, Kind::Judging, Duration::from_millis(200)).is_none());
        assert!(began.elapsed() >= Duration::from_millis(200) && began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
        let first = held.pop();
        let freed = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(first);
        });
        let began = Instant::now();
        assert!(places.wait(1000, Kind::Judging, Duration::from_secs(60)).is_some());
        assert!(began.elapsed() < Duration::from_secs(30), "as one is given back, not at the wait's end");
        freed.join().unwrap();
        let serve = include_str!("serve.rs");
        assert_eq!(serve.matches("places.wait(uid, Kind::Judging, JUDGING_WAIT)").count(), 1, "the accept loop waits so");
        let (free, agent) = (serve.find("let held = match judging.change(relay::slot_for(&answer)) {"), serve.find("tell::connect_within("));
        assert!(free.is_some() && free < agent, "and one judged keeps no other waiting while the agent does");
    }

    /// The proxy's own code, which the host cannot run, keeps a connection in
    /// a slot for as long as it has it: a refused one, and what is written of
    /// it, and one passed on, whose slot is the one it was judged into.
    #[test]
    fn a_connection_is_in_a_slot_while_it_is_served() {
        let serve = include_str!("serve.rs");
        for pin in [
            "    let slot = held.change(Kind::Refused);\n    say(why);\n    if slot.is_ok() {\n        relay::refused(&mut Timed::overall(c, relay::REFUSED_WAIT));\n    }\n    drop(slot);\n}",
            "let held = match judging.change(relay::slot_for(&answer)) {\n        Ok(h) => h,",
            "        Answer::Refused { why } => refuse(c, held, why),",
            "                let _ = relay::whole(c, agent);\n            }\n            drop(held);\n",
        ] {
            assert_eq!(serve.matches(pin).count(), 1, "{pin}");
        }
        assert_eq!((serve.matches("drop(held)").count(), serve.matches("places.take(").count()), (1, 0), "no slot is given back sooner or taken beside it");
    }

    /// Run by the next test with low limits: exits with 3 once there is room
    /// for every slot, with 4 where there is as much as the hard limit lets.
    #[test]
    #[ignore = "run only as a child with few descriptors"]
    fn room_for_every_slot_child() {
        if std::env::var_os("GSA_TEST_DESCRIPTORS").is_none() {
            return;
        }
        raise_descriptors();
        let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `l` is a writable rlimit.
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) };
        std::process::exit(match l.rlim_cur {
            n if n >= DESCRIPTORS => 3,
            n if n == l.rlim_max => 4,
            _ => 5,
        });
    }

    /// The limit is raised to hold every slot, or as far as a hard limit
    /// lower than that lets it.
    #[test]
    fn the_proxy_has_descriptors_for_every_slot_the_hard_limit_lets_it() {
        for (limits, code) in [("ulimit -S -n 256", 3), ("ulimit -S -n 256; ulimit -H -n 700", 4)] {
            let status = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("{limits}; exec \"$0\" --ignored --exact limits::tests::room_for_every_slot_child --nocapture --test-threads=1")])
                .arg(std::env::current_exe().unwrap())
                .env("GSA_TEST_DESCRIPTORS", "1")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(code), "{limits}");
        }
        assert_eq!(include_str!("serve.rs").matches("    raise_descriptors();\n").count(), 1);
    }

    /// What the limit is raised to, counted by hand for one account: 16 being
    /// judged at 4 descriptors, 16 refused at 2, 64 of sessions' `ssh` at 5
    /// and 64 passed on whole at 2; and 64 for the proxy itself.
    #[test]
    fn the_descriptors_wanted_are_those_the_slots_hold() {
        assert_eq!(DESCRIPTORS, 2 * (64 + 32 + 320 + 128) + 64);
    }

    /// Each account has its own slots, judged apart from served: one
    /// account's connections take none of another's, nor those being judged
    /// any of its own served ones.
    #[test]
    fn each_account_has_its_own_slots_judged_apart_from_served() {
        let mut s = Slots::default();
        for _ in 0..JUDGING_PER_ACCOUNT {
            assert!(s.take(1000, Kind::Judging));
        }
        assert!(!s.take(1000, Kind::Judging), "the account's judging slots are full");
        assert!(s.take(0, Kind::Judging), "root's are its own");
        assert!(s.take(1000, Kind::Whole), "served slots are apart from judging ones");
        s.give(1000, Kind::Judging);
        assert!(s.take(1000, Kind::Judging), "one given back is free again");
        for _ in 1..SERVED_PER_ACCOUNT {
            assert!(s.take(1000, Kind::Whole));
        }
        assert!(!s.take(1000, Kind::Whole));
        assert_eq!(s.held(1000, Kind::Whole), SERVED_PER_ACCOUNT);
        s.give(4242, Kind::Whole);
        assert_eq!(s.held(4242, Kind::Whole), 0, "giving back what was never taken changes nothing");
    }

    /// So many lines a second, the rest counted and said once the second is
    /// over.
    #[test]
    fn lines_are_throttled_and_what_was_left_out_is_said() {
        let t0 = Instant::now();
        let mut t = Throttle::new(t0);
        for _ in 0..LINES_PER_SECOND {
            assert_eq!(t.allow(t0), (true, None));
        }
        assert_eq!(t.allow(t0), (false, None));
        assert_eq!(t.allow(t0 + Duration::from_millis(500)), (false, None));
        assert_eq!(t.allow(t0 + Duration::from_millis(1001)), (true, Some(2)));
        assert_eq!(t.allow(t0 + Duration::from_millis(2500)), (true, None), "none left out in the second before");
    }
}
