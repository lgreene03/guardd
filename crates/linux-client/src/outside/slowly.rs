//! R-014's slow count on Linux: how many of the developer's files each
//! outermost session changed in the last hour, told at
//! `policy::bulk::SLOW_LIMIT` and never refused. It adds up the words the
//! programs and the daemon count each change in already (`bulk.rs`), read
//! before a bucket is turned over, so the programs do nothing more for it.
//! Those words hold no path: only an open for writing, which the daemon
//! answers itself, is known to be of a file changed before, and is taken
//! back out.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};

use policy::bulk::{SLOW_LIMIT, SLOW_WINDOW};

use super::bulk::{Words, BUCKET0, BUCKETS, OWNER};

const SECOND_NS: u64 = 1_000_000_000;
const MINUTES: u64 = SLOW_WINDOW.as_secs() / 60;
/// How often the words are read: well within the eleven seconds they keep.
pub const EVERY_NS: u64 = 2 * SECOND_NS;
/// The most files remembered for a session; past it an open counts as new.
const FILES_MAX: usize = 4 * SLOW_LIMIT;

#[derive(Debug, Default)]
struct Hour {
    /// Each minute's changes, by the minute.
    minutes: HashMap<u64, u64>,
    /// Each second's opens of a file opened before, taken back out of that
    /// second's changes when they are read.
    again: HashMap<u64, u64>,
    /// The seconds before this one are added already.
    from: u64,
    /// The files opened for writing, by hash, with the minute of the last.
    files: HashMap<u64, u64>,
    quiet_until: u64,
}

/// Each outermost session's hour, by its cgroup's identifier.
#[derive(Debug, Default)]
pub struct Hours {
    hours: HashMap<u64, Hour>,
    hasher: RandomState,
    last: u64,
}

impl Hours {
    /// Whether the words are to be read at `now_ns`, at most every
    /// [`EVERY_NS`].
    pub fn due(&mut self, now_ns: u64) -> bool {
        let due = self.last == 0 || now_ns.saturating_sub(self.last) >= EVERY_NS;
        if due {
            self.last = now_ns.max(1);
        }
        due
    }

    /// The whole seconds of the slot `w` of the session `owner` not added
    /// yet; whether the session is to be told of now. The second just past is
    /// left for the next read, as a change may still be adding to it.
    pub fn read<W: Words + ?Sized>(&mut self, owner: u64, w: &W, now_ns: u64) -> bool {
        if w.load(OWNER) != owner {
            return false;
        }
        let h = self.hours.entry(owner).or_default();
        let upto = (now_ns / SECOND_NS).saturating_sub(1);
        for v in (0..BUCKETS).map(|i| w.load(BUCKET0 + i)) {
            let (sec, n) = (v >> 32, v & 0xffff_ffff);
            if n > 0 && sec >= h.from && sec < upto {
                *h.minutes.entry(sec / 60).or_default() += n.saturating_sub(h.again.get(&sec).copied().unwrap_or(0));
            }
        }
        h.from = h.from.max(upto);
        h.again.retain(|sec, _| *sec >= upto);
        if now_ns < h.quiet_until {
            h.minutes.clear();
            return false;
        }
        let minute = now_ns / SECOND_NS / 60;
        h.minutes.retain(|m, _| m + MINUTES > minute);
        if h.minutes.values().sum::<u64>() < SLOW_LIMIT as u64 {
            return false;
        }
        *h = Hour { from: h.from, quiet_until: now_ns + MINUTES * 60 * SECOND_NS, ..Hour::default() };
        true
    }

    /// The session `owner` opened the file at `path` for writing, counted in
    /// its slot: one it opened so within the hour is not another file.
    pub fn opened(&mut self, owner: u64, path: &[u8], now_ns: u64) {
        let file = self.hasher.hash_one(path);
        let minute = now_ns / SECOND_NS / 60;
        let h = self.hours.entry(owner).or_default();
        if now_ns < h.quiet_until {
            return;
        }
        if h.files.get(&file).is_some_and(|m| m + MINUTES > minute) {
            *h.again.entry(now_ns / SECOND_NS).or_default() += 1;
        } else if h.files.len() >= FILES_MAX {
            h.files.retain(|_, m| *m + MINUTES > minute);
            if h.files.len() >= FILES_MAX {
                return;
            }
        }
        h.files.insert(file, minute);
    }

    pub fn gone(&mut self, owner: u64) {
        self.hours.remove(&owner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::bulk::{claim, count, SLOT_WORDS};
    use policy::bulk::Count;
    use std::sync::atomic::AtomicU64;

    const S: u64 = SECOND_NS;

    fn slot(owner: u64) -> [AtomicU64; SLOT_WORDS] {
        let w = std::array::from_fn(|_| AtomicU64::new(0));
        claim(&w[..], owner);
        w
    }

    /// Runs a session making `each` changes a second for `seconds`, read as
    /// the daemon reads it; the seconds at which it is told of.
    fn run(h: &mut Hours, w: &[AtomicU64], from: u64, seconds: u64, each: u64, path: Option<&dyn Fn(u64) -> String>) -> Vec<u64> {
        let mut told = Vec::new();
        for s in from..from + seconds {
            for i in 0..each {
                assert_eq!(count(w, 7, s * S), Ok(Count::Under));
                if let Some(p) = path {
                    h.opened(7, p((s - from) * each + i).as_bytes(), s * S);
                }
            }
            if h.due(s * S) && h.read(7, w, s * S) {
                told.push(s - from);
            }
        }
        told
    }

    #[test]
    fn a_session_below_the_limits_pace_is_told_of_once_an_hour() {
        let (mut h, w) = (Hours::default(), slot(7));
        let told = run(&mut h, &w, 90_000, 3_000, 4, None);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!((25..=28).contains(&told[0]), "the hundredth change is in second 24: {told:?}");
        assert_eq!(run(&mut h, &w, 93_000, 700, 4, None).len(), 1, "again once the hour is over");
    }

    #[test]
    fn no_change_is_lost_or_added_twice_between_reads() {
        let (mut h, w) = (Hours::default(), slot(7));
        assert!(run(&mut h, &w, 90_000, 99, 1, None).is_empty());
        assert!(!h.read(7, &w[..], 90_102 * S), "ninety-nine, however often read");
        assert!(!h.read(7, &w[..], 90_103 * S));
        assert_eq!(count(&w[..], 7, 90_103 * S), Ok(Count::Under));
        assert!(!h.read(7, &w[..], 90_104 * S), "its second may still be added to");
        assert!(h.read(7, &w[..], 90_105 * S), "the hundredth");
    }

    #[test]
    fn changes_of_an_earlier_hour_and_a_file_saved_again_do_not_count() {
        let (mut h, w) = (Hours::default(), slot(7));
        for hour in 0..5 {
            assert!(run(&mut h, &w, 90_000 + hour * 3_700, 90, 1, None).is_empty(), "{hour}");
        }
        let (mut h, w) = (Hours::default(), slot(7));
        assert!(run(&mut h, &w, 90_000, 1_000, 2, Some(&|_| "/home/dev/notes.md".into())).is_empty());
        let (mut h, w) = (Hours::default(), slot(7));
        assert_eq!(run(&mut h, &w, 90_000, 60, 2, Some(&|n| format!("/home/dev/d/{n}"))).len(), 1, "different files");
    }

    /// A daemon held up past the seconds the words keep loses those changes,
    /// and what it took back for them with them.
    #[test]
    fn a_daemon_held_up_does_not_count_below_what_it_reads() {
        let (mut h, w) = (Hours::default(), slot(7));
        for s in 90_000..90_300 {
            assert_eq!(count(&w[..], 7, s * S), Ok(Count::Under));
            h.opened(7, b"/home/dev/notes.md", s * S);
        }
        assert!(!h.read(7, &w[..], 90_300 * S));
        assert_eq!(run(&mut h, &w, 90_320, 60, 2, None).len(), 1, "the hundred after it");
    }

    #[test]
    fn a_slot_given_to_another_session_and_an_ended_one_count_nothing() {
        let (mut h, w) = (Hours::default(), slot(7));
        run(&mut h, &w, 90_000, 60, 1, None);
        claim(&w[..], 8);
        assert!(!h.read(7, &w[..], 90_070 * S));
        h.gone(7);
        claim(&w[..], 7);
        assert!(run(&mut h, &w, 90_100, 60, 1, None).is_empty(), "its count afresh");
    }
}
