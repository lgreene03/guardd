//! The programs' records on their way from the ring buffer's thread to the
//! worker: a queue of their own, bounded, never the fanotify decisions'
//! channel. The worker is woken through that channel by one message at a
//! time, however many records wait, takes a batch, and wakes itself again
//! while more wait, so an open waits behind one batch at most. A record
//! that finds the queue full is dropped and counted: the kernel has made
//! its refusal already, so only its telling is lost, and the stats line
//! says how many.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use super::record::{Event, Kind};
use super::sent::{Sent, Waiting};

/// How many records may wait.
pub const CAPACITY: usize = 4096;
/// How many the worker tells for one wake.
pub const BATCH: usize = 64;
/// How many sessions and rules may have refusals not recorded waiting.
pub const UNRECORDED_MOST: usize = 4096;

struct Inner {
    events: VecDeque<Event>,
    /// Refusals the programs made past their record budget, by the
    /// budget's key, a cgroup or a process, the rule and the place, for the
    /// tripwire: each count, and how many records had been put in when it
    /// first came, which are told before it.
    unrecorded: BTreeMap<(u64, u64, u64), (u64, u64)>,
    /// What sessions' connections sent, added up by process and place.
    sent: Waiting,
    /// How many records have been put in, and taken, since the start.
    pushed: u64,
    taken: u64,
    /// Whether a wake is on its way to the worker, or the worker is taking.
    woken: bool,
    dropped: u64,
    /// Records dropped for a full queue: `dropped` less the questions the
    /// programs ask and the refusals past their limit.
    lost: u64,
    /// Refusals past the programs' limit ([`Queue::held_back`]).
    held_back: u64,
    /// Records the ring had no room for since this daemon started, None
    /// where that is not known.
    ring_full: Option<u64>,
}

/// What became of refusals not recorded offered to the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offered {
    /// Waiting, and the worker to be woken for them.
    Wake,
    /// Waiting, a wake on its way already.
    Waiting,
    /// Not taken: [`UNRECORDED_MOST`] places wait already. The reader
    /// offers them again at its next read, so none is lost.
    Full,
}

pub struct Queue {
    inner: Mutex<Inner>,
    cap: usize,
    kernel: AtomicU64,
}

impl Queue {
    pub fn new(cap: usize) -> Queue {
        Queue {
            inner: Mutex::new(Inner { events: VecDeque::new(), unrecorded: BTreeMap::new(), sent: Waiting::default(), pushed: 0, taken: 0, woken: false, dropped: 0, lost: 0, held_back: 0, ring_full: None }),
            cap,
            kernel: AtomicU64::new(0),
        }
    }

    /// Add `n` refusals not recorded for the budget's key `id`, `rule` and
    /// `place`, to those waiting for it, behind the records put in so far;
    /// past [`UNRECORDED_MOST`] places waiting, not taken.
    pub fn push_unrecorded(&self, id: u64, rule: u64, place: u64, n: u64) -> Offered {
        let mut q = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !q.unrecorded.contains_key(&(id, rule, place)) && q.unrecorded.len() >= UNRECORDED_MOST {
            return Offered::Full;
        }
        let pushed = q.pushed;
        let c = q.unrecorded.entry((id, rule, place)).or_insert((0, pushed));
        c.0 = c.0.saturating_add(n);
        q.held_back = q.held_back.saturating_add(n);
        if std::mem::replace(&mut q.woken, true) { Offered::Waiting } else { Offered::Wake }
    }

    /// Take each count of refusals not recorded waiting whose records put
    /// in before it have been taken, so its key's session is known from
    /// them, whatever has been put in since, so no flood of records starves
    /// it.
    pub fn take_unrecorded(&self) -> Vec<((u64, u64, u64), u64)> {
        let mut q = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let taken = q.taken;
        let due: Vec<(u64, u64, u64)> = q.unrecorded.iter().filter(|(_, (_, after))| *after <= taken).map(|(k, _)| *k).collect();
        due.into_iter().filter_map(|k| q.unrecorded.remove(&k).map(|(n, _)| (k, n))).collect()
    }

    /// Put a record in; whether the worker must be woken for it.
    pub fn push(&self, e: Event) -> bool {
        let mut q = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.events.len() >= self.cap {
            q.dropped += 1;
            // What a program asks of the daemon is no record.
            q.lost += u64::from(e.kind != Kind::BulkAsk);
            return false;
        }
        q.events.push_back(e);
        q.pushed += 1;
        !std::mem::replace(&mut q.woken, true)
    }

    /// Take up to `most` records, and whether more wait, for which the
    /// worker wakes itself again.
    pub fn take(&self, most: usize) -> (Vec<Event>, bool) {
        let mut q = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = most.min(q.events.len());
        let batch: Vec<Event> = q.events.drain(..n).collect();
        q.taken += n as u64;
        let more = !q.events.is_empty() || q.sent.len() > BATCH;
        q.woken = more;
        (batch, more)
    }

    /// What a session's connection sent, waiting for [`Queue::take_sent`].
    pub fn push_sent(&self, s: Sent) -> Offered {
        let mut q = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !q.sent.add(s) {
            return Offered::Full;
        }
        if std::mem::replace(&mut q.woken, true) { Offered::Waiting } else { Offered::Wake }
    }

    /// What waits, a [`BATCH`] of processes and places at most, taken after
    /// [`Queue::take`], which says whether more would wait.
    pub fn take_sent(&self) -> Vec<Sent> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).sent.take(BATCH)
    }

    /// How many records were not told: dropped for a full queue, and those
    /// the programs held back or the ring had no room for.
    pub fn dropped(&self) -> u64 {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).dropped + self.kernel.load(Ordering::Relaxed)
    }

    /// `n` more not told, as refusals past the budget given back that could
    /// not be kept.
    pub fn count_dropped(&self, n: u64) {
        if n > 0 {
            let mut q = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            q.dropped = q.dropped.saturating_add(n);
            q.held_back = q.held_back.saturating_add(n);
        }
    }

    /// How many of the programs' records were lost since the start: what the
    /// queue or the ring had no room for. None where the ring's count is not
    /// known.
    pub fn lost(&self) -> Option<u64> {
        let q = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        q.ring_full.map(|n| n.saturating_add(q.lost))
    }

    /// How many of the programs' refusals their own limit left no record of
    /// since the start, each counted as it is offered or given up. What was
    /// told past that limit is not among them, since the programs count it
    /// with what they ask of the daemon, which is no record.
    pub fn held_back(&self) -> u64 {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).held_back
    }

    /// How many records the ring had no room for since this daemon started
    /// ([`Rise::since`]).
    pub fn set_ring_full(&self, n: Option<u64>) {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).ring_full = n;
    }

    /// The programs' own count of records not written.
    pub fn set_kernel(&self, n: u64) {
        self.kernel.store(n, Ordering::Relaxed);
    }
}

/// What a count of the programs' has risen by since this daemon first read it:
/// the programs' own goes on from the daemons before it.
#[derive(Debug, Default)]
pub struct Rise {
    first: Option<u64>,
}

impl Rise {
    /// The rise to `now`, a read of the count; None, not known, where the read
    /// failed. A first read that failed is not taken as 0, or the next would
    /// count what the daemons before this one lost.
    pub fn since(&mut self, now: Option<u64>) -> Option<u64> {
        now.map(|n| n.saturating_sub(*self.first.get_or_insert(n)))
    }
}

/// Each key of the held map's count as last read, and how many reads since
/// it was last seen: a key one read misses, as the map changes under it, is
/// kept a few reads, so it is not charged whole when it is seen again.
pub type Last = std::collections::HashMap<[u8; 24], (u64, u8)>;

/// How many reads a key not seen is kept.
const MISSES: u8 = 4;

/// Counts a read gave that the queue had no room for, owed to the next
/// read by key, kept by the reader itself, so the held map, one LRU for every
/// session, evicting a key meanwhile loses none of them; bounded: past its own
/// [`OWED_SESSION_MOST`] places, a session's further places under a rule are
/// folded into one, [`OWED_FOLD`], charged as one more different refusal, so
/// one session's places never fold another's; past [`OWED_MOST`] keys in all,
/// a count is lost, and counted.
#[derive(Debug, Default)]
pub struct Owed {
    counts: std::collections::HashMap<(u64, u64, u64), u64>,
    /// How many places each session, by its budget key, has one by one.
    per_session: std::collections::HashMap<u64, usize>,
    lost: u64,
}

/// The most places one session is owed one by one: the held map's size, as
/// many as one read can give it.
pub const OWED_SESSION_MOST: usize = 4_096;
/// The most keys owed in all.
pub const OWED_MOST: usize = 32_768;
/// The place a session's places past [`OWED_MOST`] are folded into.
pub const OWED_FOLD: u64 = u64::MAX;

impl Owed {
    pub fn new() -> Owed {
        Owed::default()
    }

    /// Refusals owed that could not be kept since this was last asked.
    pub fn take_lost(&mut self) -> u64 {
        std::mem::take(&mut self.lost)
    }

    /// Every count owed, taken.
    pub fn take(&mut self) -> Vec<(u64, u64, u64, u64)> {
        self.per_session.clear();
        let mut out: Vec<(u64, u64, u64, u64)> = self.counts.drain().map(|((id, rule, place), n)| (id, rule, place, n)).collect();
        out.sort_unstable();
        out
    }
}

/// `n` refusals for the key `id`, `rule` and `place`, given back: owed to
/// the next read, within [`Owed`]'s bounds.
pub fn give_back(owed: &mut Owed, id: u64, rule: u64, place: u64, n: u64) {
    let own = owed.per_session.get(&id).copied().unwrap_or(0);
    let one_by_one = owed.counts.contains_key(&(id, rule, place)) || own < OWED_SESSION_MOST;
    let key = if one_by_one { (id, rule, place) } else { (id, rule, OWED_FOLD) };
    if !owed.counts.contains_key(&key) {
        if owed.counts.len() >= OWED_MOST {
            owed.lost = owed.lost.saturating_add(n);
            return;
        }
        if one_by_one {
            owed.per_session.insert(id, own + 1);
        }
    }
    let c = owed.counts.entry(key).or_insert(0);
    *c = c.saturating_add(n);
}

/// What a read offers: each key's rise from `last` to `now` ([`rises`]),
/// with every count owed, one entry for each key.
pub fn offer(last: &mut Last, owed: &mut Owed, now: &[([u8; 24], u64)]) -> Vec<(u64, u64, u64, u64)> {
    for (id, rule, place, n) in rises(last, now) {
        give_back(owed, id, rule, place, n);
    }
    owed.take()
}

/// Each key's rise from `last` to `now`, as `(id, rule, place, n)`, and `last`
/// brought to `now`: a key not seen before, or one counted from nothing
/// again after the map forgot it, rises by all its count; a key `now` does
/// not hold is kept for [`MISSES`] reads.
pub fn rises(last: &mut Last, now: &[([u8; 24], u64)]) -> Vec<(u64, u64, u64, u64)> {
    let mut out = Vec::new();
    let mut next: Last = std::collections::HashMap::with_capacity(now.len());
    for (key, n) in now {
        let was = last.get(key).map_or(0, |(c, _)| *c);
        let rise = if *n >= was { n - was } else { *n };
        if rise > 0 {
            let id = u64::from_le_bytes(key[..8].try_into().unwrap_or_default());
            let rule = u64::from_le_bytes(key[8..16].try_into().unwrap_or_default());
            let place = u64::from_le_bytes(key[16..].try_into().unwrap_or_default());
            out.push((id, rule, place, rise));
        }
        next.insert(*key, (*n, 0));
    }
    for (key, (n, missed)) in last.iter() {
        if !next.contains_key(key) && *missed < MISSES {
            next.insert(*key, (*n, missed + 1));
        }
    }
    *last = next;
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::outside::record::{Kind, Target, Verdict};

    fn key(id: u64, rule: u64) -> [u8; 24] {
        let mut k = [0u8; 24];
        k[..8].copy_from_slice(&id.to_le_bytes());
        k[8..16].copy_from_slice(&rule.to_le_bytes());
        k[16..].copy_from_slice(&0x5eu64.to_le_bytes());
        k
    }

    /// The held map read again gives each key's refusals since the last read;
    /// a key the map forgot and counts again from nothing gives all its count.
    #[test]
    fn each_keys_refusals_since_the_last_read_are_its_rise() {
        let mut last = HashMap::new();
        assert_eq!(rises(&mut last, &[(key(0x51, 17), 8)]), vec![(0x51, 17, 0x5e, 8)]);
        assert!(rises(&mut last, &[(key(0x51, 17), 8)]).is_empty(), "nothing since");
        let mut got = rises(&mut last, &[(key(0x51, 17), 11), (key((1 << 63) | 4242, 7), 2)]);
        got.sort_unstable();
        assert_eq!(got, vec![(0x51, 17, 0x5e, 3), ((1 << 63) | 4242, 7, 0x5e, 2)]);
        assert_eq!(rises(&mut last, &[(key(0x51, 17), 2)]), vec![(0x51, 17, 0x5e, 2)], "forgotten and counted again");
        // A key one read misses is not charged whole when it is seen again,
        // within a few reads.
        assert!(rises(&mut last, &[]).is_empty());
        assert!(rises(&mut last, &[(key(0x51, 17), 3)]) == vec![(0x51, 17, 0x5e, 1)], "only its rise");
        for _ in 0..=MISSES {
            assert!(rises(&mut last, &[]).is_empty());
        }
        assert!(last.is_empty(), "let go after a few reads");
    }

    /// A rise the queue had no room for, given back, is given again by the
    /// next read, with what came since.
    #[test]
    fn a_rise_given_back_is_given_again() {
        let (mut last, mut owed) = (HashMap::new(), Owed::new());
        assert_eq!(offer(&mut last, &mut owed, &[(key(0x51, 17), 8)]), vec![(0x51, 17, 0x5e, 8)]);
        give_back(&mut owed, 0x51, 17, 0x5e, 8);
        assert_eq!(offer(&mut last, &mut owed, &[(key(0x51, 17), 9)]), vec![(0x51, 17, 0x5e, 9)], "the eight given back and one since");
        assert!(offer(&mut last, &mut owed, &[(key(0x51, 17), 9)]).is_empty(), "nothing owed or since");
    }

    /// What sessions' connections sent waits apart from the records, so none of
    /// it takes a record's place; it wakes the worker once, and again while
    /// more than a batch of it waits.
    #[test]
    fn what_was_sent_waits_apart_and_wakes_the_worker() {
        use crate::outside::sent::{SIZE, WAITING, parse};
        let sent = |pid: u32| {
            let mut b = [0u8; SIZE];
            b[..4].copy_from_slice(&pid.to_le_bytes());
            parse(&b).unwrap()
        };
        let q = Queue::new(2);
        assert_eq!([q.push_sent(sent(0)), q.push_sent(sent(1)), q.push_sent(sent(1))], [Offered::Wake, Offered::Waiting, Offered::Waiting]);
        assert_eq!(q.take(BATCH), (Vec::new(), false));
        assert_eq!(q.take_sent().len(), 2);
        for n in 0..WAITING as u32 {
            assert_ne!(q.push_sent(sent(n)), Offered::Full);
        }
        assert_eq!((q.push_sent(sent(WAITING as u32)), q.dropped()), (Offered::Full, 0));
        let mut taken = 0;
        loop {
            let (_, more) = q.take(BATCH);
            let n = q.take_sent().len();
            assert!(n <= BATCH);
            taken += n;
            if !more {
                break;
            }
            assert_eq!(q.push_sent(sent(WAITING as u32 - 1)), Offered::Waiting, "a wake on its way already");
        }
        assert!(taken >= WAITING && q.take_sent().is_empty(), "{taken}");
        assert_eq!(q.push_sent(sent(0)), Offered::Wake);
    }

    /// The counts given back are bounded: past the bound a session's places
    /// under a rule are folded into one, which is charged as one more
    /// different refusal, so no count is lost while the queue stays full, and
    /// the daemon's memory does not grow with it.
    #[test]
    fn the_counts_given_back_are_bounded_and_none_is_lost() {
        let (mut last, mut owed) = (HashMap::new(), Owed::new());
        for place in 0..20_000u64 {
            give_back(&mut owed, 0x51, 17, place, 1);
        }
        let offered = offer(&mut last, &mut owed, &[]);
        assert_eq!(offered.len(), OWED_SESSION_MOST + 1, "its own share, and one place for the rest");
        assert_eq!(offered.iter().map(|(_, _, _, n)| n).sum::<u64>(), 20_000, "none lost");
        assert!(offered.contains(&(0x51, 17, OWED_FOLD, 20_000 - OWED_SESSION_MOST as u64)), "the rest folded into one place");
        // Past the bound in all, a session with no key yet is counted as lost,
        // never kept unbounded.
        for id in 0..(OWED_MOST as u64 / OWED_SESSION_MOST as u64) {
            for place in 0..OWED_SESSION_MOST as u64 {
                give_back(&mut owed, 0x1000 + id, 17, place, 1);
            }
        }
        give_back(&mut owed, 0x9999, 17, 1, 3);
        assert_eq!(owed.take_lost(), 3, "past the bound in all");
        assert_eq!(owed.take().len(), OWED_MOST);
    }

    /// The bound is each session's own, so one session's places never fold
    /// another's.
    #[test]
    fn one_sessions_places_never_fold_anothers() {
        let (mut last, mut owed) = (HashMap::new(), Owed::new());
        for place in 0..5_000u64 {
            give_back(&mut owed, 0x51, 17, place, 1);
        }
        for place in 0..10u64 {
            give_back(&mut owed, 0x52, 17, place, 1);
        }
        let offered = offer(&mut last, &mut owed, &[]);
        let of = |id: u64| offered.iter().filter(|(i, _, _, _)| *i == id).count();
        assert_eq!(of(0x51), 4_096 + 1, "its own share, then one place for the rest");
        assert!(offered.contains(&(0x51, 17, OWED_FOLD, 5_000 - 4_096)));
        assert_eq!(of(0x52), 10, "the other session's own places, each");
    }

    /// A count given back is offered again though the held map, one LRU for
    /// every session, has evicted its key since.
    #[test]
    fn a_count_given_back_is_offered_though_the_map_forgot_its_key() {
        let (mut last, mut owed) = (HashMap::new(), Owed::new());
        assert_eq!(offer(&mut last, &mut owed, &[(key(0x51, 17), 8)]), vec![(0x51, 17, 0x5e, 8)]);
        give_back(&mut owed, 0x51, 17, 0x5e, 8);
        assert_eq!(offer(&mut last, &mut owed, &[]), vec![(0x51, 17, 0x5e, 8)], "evicted, still owed");
    }

    fn event(pid: u32) -> Event {
        Event { place: None, kind: Kind::Stream, rule: 17, verdict: Verdict::Refused, pid, tid: pid, level: 1, peer: 0, cgid: 0x51, cookie: 0, program: None, window: false, start: 0, target: Target::Unix(b"/run/user/1000/systemd/private".to_vec()) }
    }

    /// One wake for any number of records waiting; a full queue drops and
    /// counts; the worker takes a batch and is told whether more wait; once
    /// it has taken the last, the next record wakes it again.
    #[test]
    fn the_worker_is_woken_once_and_a_full_queue_drops_and_counts() {
        let q = Queue::new(3);
        assert!(q.push(event(1)), "the first record wakes the worker");
        assert!(!q.push(event(2)), "a wake is on its way already");
        assert!(!q.push(event(3)));
        assert!(!q.push(event(4)), "full: dropped");
        assert!(!q.push(event(5)));
        assert_eq!(q.dropped(), 2);
        let (first, more) = q.take(2);
        assert_eq!(first.iter().map(|e| e.pid).collect::<Vec<_>>(), [1, 2]);
        assert!(more, "one still waits, so the worker wakes itself");
        assert!(!q.push(event(6)), "the worker is still taking: no second wake");
        let (rest, more) = q.take(2);
        assert_eq!(rest.iter().map(|e| e.pid).collect::<Vec<_>>(), [3, 6]);
        assert!(!more);
        let (none, more) = q.take(2);
        assert!(none.is_empty() && !more);
        assert!(q.push(event(7)), "taken to the last: the next record wakes it again");
        q.set_kernel(5);
        assert_eq!(q.dropped(), 2 + 5, "with those the programs held back or the ring had no room for");
    }

    /// What the programs' limit left out is counted once, when the queue takes
    /// it or it is given up, not when it is offered again; what the queue or
    /// the ring had no room for is counted apart from it, as lost; and never a
    /// question the programs ask, nor what they held back uncounted by kind.
    #[test]
    fn what_a_limit_left_out_is_counted_once_and_apart_from_what_was_lost() {
        let q = Queue::new(1);
        let both = || (q.lost(), q.held_back());
        q.push(event(1));
        q.push(event(2));
        assert_eq!(both(), (None, 0), "the ring's count not read yet");
        q.set_ring_full(Some(0));
        assert_eq!(both(), (Some(1), 0), "one waits, to be written, and one had no room");
        q.push(Event { kind: Kind::BulkAsk, ..event(3) });
        assert_eq!((q.lost(), q.dropped()), (Some(1), 2), "a question is no record");
        q.push_unrecorded(0x51, 17, 9, 8);
        q.push_unrecorded(0x51, 17, 9, 2);
        assert_eq!(both(), (Some(1), 10));
        for place in 1..UNRECORDED_MOST as u64 {
            q.push_unrecorded(0x52, 17, place, 1);
        }
        let held = q.held_back();
        assert_eq!(q.push_unrecorded(0x53, 17, 1, 5), Offered::Full);
        assert_eq!(q.held_back(), held, "offered again, and counted then");
        q.count_dropped(5);
        assert_eq!(both(), (Some(1), held + 5), "or given up");
        q.set_kernel(1_000);
        assert_eq!(both(), (Some(1), held + 5), "the programs' own count holds what is no record, and an earlier daemon's");
        q.set_ring_full(Some(3));
        assert_eq!(both(), (Some(1 + 3), held + 5));
        q.set_ring_full(None);
        assert_eq!(both(), (None, held + 5), "not known, never none");
    }

    /// An earlier daemon's losses are never counted as this one's, though the
    /// first read of the programs' count fails: until one works, how many were
    /// lost is not known.
    #[test]
    fn a_count_that_cannot_be_read_is_not_known_and_never_brings_in_an_earlier_daemons() {
        let mut rise = Rise::default();
        assert_eq!([Some(500), Some(500), Some(507)].map(|n| rise.since(n)), [Some(0), Some(0), Some(7)]);
        assert_eq!([None, Some(509)].map(|n| rise.since(n)), [None, Some(9)], "a later one that fails changes nothing after it");
        let mut rise = Rise::default();
        assert_eq!([None, None, Some(500), Some(503)].map(|n| rise.since(n)), [None, None, Some(0), Some(3)]);
    }

    /// Refusals not recorded wait by key and rule, added together, wake the
    /// worker as a record does, and are taken all at once.
    #[test]
    fn refusals_not_recorded_wait_added_together_by_key_and_rule() {
        let q = Queue::new(3);
        assert_eq!(q.push_unrecorded(0x51, 17, 9, 8), Offered::Wake, "wakes the worker");
        assert_eq!(q.push_unrecorded(0x51, 17, 9, 2), Offered::Waiting);
        assert_eq!(q.push_unrecorded(0x52, 17, 9, 1), Offered::Waiting);
        assert_eq!(q.take_unrecorded(), vec![((0x51, 17, 9), 10), ((0x52, 17, 9), 1)]);
        assert!(q.take_unrecorded().is_empty());
        let (none, more) = q.take(2);
        assert!(none.is_empty() && !more);
        assert_eq!(q.push_unrecorded(0x51, 17, 9, 1), Offered::Wake, "taken: the next wakes it again");
    }

    /// Past [`UNRECORDED_MOST`] places waiting a new one is not taken, and not
    /// counted as dropped, since the reader offers it again; one waiting
    /// already is added to.
    #[test]
    fn a_full_queue_of_places_takes_no_new_one_and_drops_none() {
        let q = Queue::new(3);
        for place in 0..UNRECORDED_MOST as u64 {
            assert_ne!(q.push_unrecorded(0x51, 17, place, 1), Offered::Full);
        }
        assert_eq!(q.push_unrecorded(0x51, 17, u64::MAX, 1), Offered::Full);
        assert_eq!(q.push_unrecorded(0x51, 17, 0, 1), Offered::Waiting, "one waiting already");
        assert_eq!(q.dropped(), 0);
        assert_eq!(q.take_unrecorded().len(), UNRECORDED_MOST);
    }

    /// A place waits only for the records put in before it, not for the queue
    /// to empty, so a sustained flood of records never starves it: the worker
    /// takes it at its first wake after those records are taken, whatever has
    /// come in since.
    #[test]
    fn a_place_waits_for_the_records_before_it_and_no_others() {
        let q = Queue::new(1000);
        for pid in 0..100 {
            q.push(event(pid));
        }
        q.push_unrecorded(0x51, 17, 9, 5);
        assert!(q.take_unrecorded().is_empty(), "its key's records may be among the hundred before it");
        let (_, more) = q.take(64);
        assert!(more);
        assert!(q.take_unrecorded().is_empty(), "thirty-six still before it");
        for pid in 100..200 {
            q.push(event(pid));
        }
        let (_, more) = q.take(64);
        assert!(more, "a flood goes on");
        assert_eq!(q.take_unrecorded(), vec![((0x51, 17, 9), 5)], "taken all the same, its records told");
    }
}
