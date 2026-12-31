//! The forks and execs the main client's handler has queued, by the process
//! each made, so that the late judge, and self-protection's worker, which can
//! run ahead of the main one, can place a caller whose own fork or exec the
//! main worker has not yet applied.
//!
//! Lineage records a child only when its worker applies the fork, and the
//! worker may be held. The handler publishes each fork and exec it queues
//! here, in a table indexed by process id and allocated once, with atomics
//! alone: nothing is decided, looked up or waited for, and no lock is taken.
//! The judge, holding lineage, reads the caller's own entry and asks lineage
//! what the process it names is recorded as.
//!
//! An entry is one slot of eight words under a sequence lock: the stamp is
//! odd while a writer is in the slot and even after it, and a reader that
//! sees an odd stamp, or two different ones round its read, has nothing. So a
//! torn, stale or missing entry is unknown, never a wrong answer, and unknown
//! is what the late judge says without this table.
//!
//! An entry names the process the new image came from (the forker, or the
//! image an exec replaced and its parent) and the anchors: the processes at
//! the end of the chain that were not themselves waiting in the queue when
//! the entry was published. A process that is waiting is stood for by its own
//! entry's anchors, so a chain of queued forks of any length is placed by a
//! constant number of reads, and no chain escapes by being long.

use std::sync::atomic::{AtomicU64, Ordering, fence};

use model::{AgentTag, ProcessKey};

/// The process ids the table indexes: those below this. XNU's highest process
/// id is 99,999 as recalled (unverified: it is not in the SDK's public
/// headers); a process at or above this is never published and is unknown.
pub(crate) const LEN: usize = 1 << 17;

/// The anchors an entry holds. A chain that would need more keeps the first
/// in the order the worker prefers them and leaves the rest unknown.
const ANCHORS: usize = 3;

/// A word that names no process.
const ABSENT: u64 = u64::MAX;

const STAMP: usize = 0;
const SEQ: usize = 1;
const SHAPE: usize = 2;
const FIRST: usize = 3;
const SECOND: usize = 4;
const FIRST_ANCHOR: usize = 5;
const WORDS: usize = 8;

/// The bytes the table holds: two arrays of one slot for each process id.
#[cfg(test)]
const BYTES: usize = 2 * LEN * size_of::<Slot>();

fn pack(k: ProcessKey) -> u64 {
    (u64::from(k.pid) << 32) | u64::from(k.generation)
}

fn unpack(w: u64) -> Option<ProcessKey> {
    (w != ABSENT).then_some(ProcessKey { pid: (w >> 32) as u32, generation: w as u32 })
}

/// One entry's slot, a cache line of its own.
#[repr(align(64))]
struct Slot([AtomicU64; WORDS]);

const _: () = assert!(size_of::<Slot>() == 64);

/// A writer inside a slot: its stamp odd until it closes.
struct Opened<'a> {
    slot: &'a Slot,
    was: u64,
}

/// A reader that has taken a slot's stamp, and must find it unchanged after
/// its words.
struct Looking<'a> {
    slot: &'a Slot,
    stamp: u64,
}

impl Slot {
    fn new() -> Slot {
        Slot([const { AtomicU64::new(0) }; WORDS])
    }

    /// Enter the slot to write it, unless another writer is in it. A writer
    /// that is turned away leaves the slot as it was, which readers take as
    /// the older entry or none: the handler never waits.
    fn open(&self) -> Option<Opened<'_>> {
        let was = self.0[STAMP].load(Ordering::Relaxed);
        if was & 1 == 1 {
            return None;
        }
        self.0[STAMP].compare_exchange(was, was.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed).ok()?;
        fence(Ordering::Release);
        Some(Opened { slot: self, was })
    }

    /// Begin a read: nothing where the slot was never written or a writer is
    /// in it now.
    fn look(&self) -> Option<Looking<'_>> {
        let stamp = self.0[STAMP].load(Ordering::Acquire);
        (stamp != 0 && stamp & 1 == 0).then_some(Looking { slot: self, stamp })
    }
}

impl Opened<'_> {
    fn put(&self, word: usize, value: u64) {
        self.slot.0[word].store(value, Ordering::Relaxed);
    }

    fn close(self) {
        self.slot.0[STAMP].store(self.was.wrapping_add(2), Ordering::Release);
    }
}

impl Looking<'_> {
    fn word(&self, word: usize) -> u64 {
        self.slot.0[word].load(Ordering::Relaxed)
    }

    /// Whether no writer has entered the slot since the stamp was taken, so
    /// that the words read are one entry's.
    fn held(self) -> bool {
        fence(Ordering::Acquire);
        self.slot.0[STAMP].load(Ordering::Relaxed) == self.stamp
    }
}

/// An entry as published. A fork's is `first`, its forker, and the anchors of
/// the forker; an exec's is `first`, the image it replaced, with the first
/// `split` anchors, and `second`, the parent it names, with the rest and
/// those of the first that `shared` marks, which are read for both.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Entry {
    /// The number of the main lane's message that made it.
    pub seq: u64,
    /// The new image's generation.
    pub generation: u32,
    pub first: ProcessKey,
    pub second: Option<ProcessKey>,
    pub anchors: [Option<ProcessKey>; ANCHORS],
    pub split: u8,
    /// The anchors before `split` that the parent's own list begins with, in
    /// its order, a bit for each. Another that is the parent's too is not read
    /// for it.
    pub shared: u8,
    /// Whether the tag the entry's process will have is the worker's choice of
    /// the tag inherited, which an exec makes: the anchors of a fork whose
    /// forker is an exec's image, and every exec's.
    pub via_exec: bool,
}

impl Entry {
    fn words(&self) -> [u64; WORDS - 1] {
        let mut w = [ABSENT; WORDS - 1];
        w[SEQ - 1] = self.seq;
        w[SHAPE - 1] = u64::from(self.generation) | u64::from(self.split) << 32 | u64::from(self.via_exec) << 40 | u64::from(self.shared) << 48;
        w[FIRST - 1] = pack(self.first);
        w[SECOND - 1] = self.second.map_or(ABSENT, pack);
        for (i, a) in self.anchors.iter().enumerate() {
            w[FIRST_ANCHOR - 1 + i] = a.map_or(ABSENT, pack);
        }
        w
    }

    /// The entry the words name, or none where `first` is not a process.
    fn of(look: &Looking<'_>) -> Option<Entry> {
        let shape = look.word(SHAPE);
        let mut anchors = [None; ANCHORS];
        for (i, a) in anchors.iter_mut().enumerate() {
            *a = unpack(look.word(FIRST_ANCHOR + i));
        }
        Some(Entry {
            seq: look.word(SEQ),
            generation: shape as u32,
            first: unpack(look.word(FIRST))?,
            second: unpack(look.word(SECOND)),
            anchors,
            split: ((shape >> 32) as u8).min(ANCHORS as u8),
            via_exec: shape >> 40 & 1 == 1,
            shared: (shape >> 48) as u8,
        })
    }

    fn side(&self, from: usize, to: usize) -> impl Iterator<Item = ProcessKey> + '_ {
        self.anchors[from.min(ANCHORS)..to.min(ANCHORS)].iter().flatten().copied()
    }

    /// The anchors of `second`, each with whether it is `first`'s too.
    fn parents(&self) -> impl Iterator<Item = (ProcessKey, bool)> + '_ {
        let split = usize::from(self.split);
        let both = self.side(0, split).enumerate().filter(|(i, _)| self.shared >> i & 1 == 1).map(|(_, k)| (k, true));
        both.chain(self.side(split, ANCHORS).map(|k| (k, false)))
    }
}

/// The processes that stand for one that is still queued: up to `ANCHORS`
/// keys in the order the worker prefers them, the first that lineage records
/// in a session placing it.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Terms {
    keys: [Option<ProcessKey>; ANCHORS],
    via_exec: bool,
}

impl Terms {
    fn of(key: ProcessKey) -> Terms {
        let mut t = Terms::default();
        t.push(key);
        t
    }

    fn len(&self) -> usize {
        self.keys.iter().flatten().count()
    }

    /// Add `key` at the end unless it is there or the list is full.
    fn push(&mut self, key: ProcessKey) {
        let at = self.len();
        if at < ANCHORS && !self.keys.contains(&Some(key)) {
            self.keys[at] = Some(key);
        }
    }

    fn extend(&mut self, other: Terms) {
        for k in other.keys.into_iter().flatten() {
            self.push(k);
        }
        self.via_exec |= other.via_exec;
    }
}

/// What the handler has to say of a fork or an exec it has queued, read from
/// its message alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Edge {
    /// `forker` made `child`.
    Fork { child: ProcessKey, forker: ProcessKey },
    /// `prior` became `image`, run by `parent`.
    Exec { image: ProcessKey, prior: ProcessKey, parent: Option<ProcessKey> },
}

/// The table: a fork's slot and an exec's, for each process id, each slot the
/// latest of its process id.
pub(crate) struct Edges {
    forks: Box<[Slot]>,
    execs: Box<[Slot]>,
}

/// The table and how many messages the worker has finished, as the judge
/// reads them.
#[derive(Clone, Copy)]
pub(crate) struct View<'a> {
    table: &'a Edges,
    floor: u64,
}

impl<'a> View<'a> {
    /// `table` as it stands with `floor` main-lane messages finished.
    pub(crate) fn new(table: &'a Edges, floor: u64) -> View<'a> {
        View { table, floor }
    }

    /// See [`Edges::place`].
    pub(crate) fn place(self, caller: ProcessKey, placed: impl Fn(ProcessKey) -> Option<Option<AgentTag>>) -> Option<AgentTag> {
        self.table.place(self.floor, caller, placed)
    }

    /// See [`Edges::comes_from`].
    pub(crate) fn comes_from(self, caller: ProcessKey, placed: impl Fn(ProcessKey) -> Option<Option<AgentTag>>) -> Option<AgentTag> {
        self.table.comes_from(self.floor, caller, placed)
    }
}

fn array(len: usize) -> Box<[Slot]> {
    (0..len).map(|_| Slot::new()).collect()
}

impl Edges {
    /// An empty table: the whole of its memory, made once.
    pub(crate) fn new() -> Edges {
        Edges { forks: array(LEN), execs: array(LEN) }
    }

    /// A table for the process ids below `len`, for tests that make many.
    #[cfg(test)]
    pub(crate) fn small(len: usize) -> Edges {
        Edges { forks: array(len), execs: array(len) }
    }

    /// Leave the fork slot of `pid` as a writer that never finished would, so
    /// that every read of it is torn.
    #[cfg(test)]
    pub(crate) fn tear_fork(&self, pid: u32) {
        let _ = Self::at(&self.forks, pid).and_then(Slot::open);
    }

    /// Publish `edge`, made by message number `seq`, while `floor` messages
    /// are finished. Never waits, allocates or fails: an edge that cannot be
    /// kept, a process id past the table or a slot another writer is in, is
    /// left out, and the process it is of is unknown.
    pub(crate) fn publish(&self, seq: u64, floor: u64, edge: Edge) {
        match edge {
            Edge::Fork { child, forker } => {
                let anchors = self.standing_for(forker, floor);
                self.put(&self.forks, child, Entry { seq, generation: child.generation, first: forker, second: None, anchors: anchors.keys, split: anchors.len() as u8, shared: 0, via_exec: anchors.via_exec });
            }
            Edge::Exec { image, prior, parent } => {
                // The notice of an exec the request already published adds nothing, and
                // would read the image it replaced where the first entry has since taken its slot.
                if Self::waiting(&self.execs, image, floor).is_some() {
                    return;
                }
                let before = self.standing_for(prior, floor);
                let (mut all, mut shared) = (before, 0);
                if let Some(p) = parent {
                    let its = self.standing_for(p, floor);
                    // Only those the parent's list begins with, in the same
                    // order, so that they are read before the rest of its own.
                    let mut from = 0;
                    for k in &its.keys[..its.len()] {
                        let Some(i) = before.keys.iter().skip(from).position(|b| b == k) else {
                            break;
                        };
                        shared |= 1 << (from + i);
                        from += i + 1;
                    }
                    all.extend(its);
                }
                self.put(&self.execs, image, Entry { seq, generation: image.generation, first: prior, second: parent, anchors: all.keys, split: before.len() as u8, shared, via_exec: true });
            }
        }
    }

    fn at(array: &[Slot], pid: u32) -> Option<&Slot> {
        array.get(usize::try_from(pid).ok()?)
    }

    fn put(&self, array: &[Slot], key: ProcessKey, entry: Entry) {
        let Some(open) = Self::at(array, key.pid).and_then(Slot::open) else {
            return;
        };
        for (i, w) in entry.words().into_iter().enumerate() {
            open.put(SEQ + i, w);
        }
        open.close();
    }

    /// The entry in `array` for the process `key` names, if it is whole, of
    /// that generation and still waiting: its message not among the `floor`
    /// the worker has finished.
    fn waiting(array: &[Slot], key: ProcessKey, floor: u64) -> Option<Entry> {
        let look = Self::at(array, key.pid)?.look()?;
        let entry = Entry::of(&look)?;
        look.held().then_some(entry).filter(|e| e.generation == key.generation && e.seq >= floor)
    }

    /// The caller's own entry, a fork's or an exec's, still waiting.
    fn entry_of(&self, key: ProcessKey, floor: u64) -> Option<(bool, Entry)> {
        Self::waiting(&self.forks, key, floor).map(|e| (true, e)).or_else(|| Self::waiting(&self.execs, key, floor).map(|e| (false, e)))
    }

    /// The processes that stand for `key` once it is not yet in lineage: its
    /// own entry's anchors if it waits, else itself.
    fn standing_for(&self, key: ProcessKey, floor: u64) -> Terms {
        match self.entry_of(key, floor) {
            Some((_, e)) => {
                let mut t = Terms { via_exec: e.via_exec, ..Terms::default() };
                for a in e.side(0, ANCHORS) {
                    t.push(a);
                }
                if t.len() == 0 { Terms::of(key) } else { t }
            }
            None => Terms::of(key),
        }
    }

    /// The session the process `caller` names will be placed in once the
    /// worker has applied the forks and execs queued before it, as far as the
    /// table shows it, or none. `placed` is lineage's own record of an image:
    /// not recorded, recorded in no session, or recorded in a session.
    ///
    /// A fork gives the child its forker's tag where the forker is recorded,
    /// as the worker's fork does; a forker not recorded yet is stood for by
    /// its anchors. An exec gives the new image the tag of the image it
    /// replaced if that is in a session, else its parent's, as the worker's
    /// exec does. Anchors are read in the worker's order: one recorded in a
    /// session gives it, one recorded in none leaves the way to the next, and
    /// one that is not recorded ends the reading, since what the worker made
    /// of it is not known and the next must not stand in for it. An anchor an
    /// exec's two sides share is passed over there for the parent, if it is
    /// not recorded. Only a session is ever the answer, so a caller the table cannot place is as it
    /// was without it. Where a root rule would start a session of its own
    /// inside the one inherited, the caller is placed in the one inherited,
    /// which the caller's own is within and which allows no less, except
    /// where sessions may start inside the inherited one's own, as an agent's
    /// inside a remote login's: there a session found through an exec is not
    /// given, since the session the worker starts and the ones started inside
    /// it are judged against each other.
    pub(crate) fn place(&self, floor: u64, caller: ProcessKey, placed: impl Fn(ProcessKey) -> Option<Option<AgentTag>>) -> Option<AgentTag> {
        self.read(floor, caller, placed, true, |tag, via_exec| (!(via_exec && tag.kind.profile().roots_start_sessions)).then_some(tag))
    }

    /// As [`Edges::place`], but the session found is always given, for a rule
    /// that refuses every session alike and so need not know which of two, the
    /// one inherited or one started inside it, the worker will put `caller` in.
    /// For the same reason one that is not recorded is passed over: whatever
    /// the worker made of it, `caller` is in some session if any anchor is.
    pub(crate) fn comes_from(&self, floor: u64, caller: ProcessKey, placed: impl Fn(ProcessKey) -> Option<Option<AgentTag>>) -> Option<AgentTag> {
        self.read(floor, caller, placed, false, |tag, _| Some(tag))
    }

    /// The session the entry of `caller` leads to, as `kept` gives it, told
    /// whether it was found through an exec. Where `stops`, a process that is
    /// not recorded ends the reading.
    fn read(&self, floor: u64, caller: ProcessKey, placed: impl Fn(ProcessKey) -> Option<Option<AgentTag>>, stops: bool, kept: impl Fn(AgentTag, bool) -> Option<AgentTag>) -> Option<AgentTag> {
        let (fork, e) = self.entry_of(caller, floor)?;
        let read = |anchors: &mut dyn Iterator<Item = (ProcessKey, bool)>| {
            let mut any = false;
            for (k, shared) in anchors {
                match placed(k) {
                    Some(Some(tag)) => return Read::Session(tag),
                    Some(None) => any = true,
                    None if stops && !shared => return Read::Unknown,
                    None => {}
                }
            }
            if any { Read::Outside } else { Read::Unknown }
        };
        let own = |from, to| e.side(from, to).map(|k| (k, false));
        let of = |key: Option<ProcessKey>, anchors: &mut dyn Iterator<Item = (ProcessKey, bool)>| match key {
            None => Read::Outside,
            Some(k) => match placed(k) {
                Some(Some(tag)) => Read::Session(tag),
                Some(None) => Read::Outside,
                None => read(anchors),
            },
        };
        if fork {
            return match placed(e.first) {
                Some(tag) => tag,
                None => match read(&mut own(0, ANCHORS)) {
                    Read::Session(tag) => kept(tag, e.via_exec),
                    _ => None,
                },
            };
        }
        let split = usize::from(e.split);
        match of(Some(e.first), &mut own(0, split)) {
            Read::Session(tag) => kept(tag, true),
            Read::Unknown if stops => None,
            Read::Unknown | Read::Outside => match of(e.second, &mut e.parents()) {
                Read::Session(tag) => kept(tag, true),
                _ => None,
            },
        }
    }
}

/// What reading some processes lineage has recorded made of one's tag.
enum Read {
    Session(AgentTag),
    /// None of them is in a session.
    Outside,
    /// One is not recorded, so what the worker made of it is not known.
    Unknown,
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    use model::{AgentKind, ProcessToken};

    use super::*;

    fn key(pid: u32, generation: u32) -> ProcessKey {
        ProcessKey { pid, generation }
    }

    fn tag(session: &str) -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: session.to_owned(), root_token: ProcessToken::for_test(1, 1), outer: None }
    }

    /// Lineage as a map: a process recorded in a session, outside, or not at all.
    struct Lineage(HashMap<ProcessKey, Option<AgentTag>>);

    impl Lineage {
        fn of(entries: &[(ProcessKey, Option<&str>)]) -> Lineage {
            Lineage(entries.iter().map(|(k, s)| (*k, s.map(tag))).collect())
        }

        fn with(entries: &[(ProcessKey, Option<AgentTag>)]) -> Lineage {
            Lineage(entries.iter().cloned().collect())
        }

        fn placed(&self) -> impl Fn(ProcessKey) -> Option<Option<AgentTag>> + '_ {
            |k| self.0.get(&k).cloned()
        }
    }

    fn fork(t: &Edges, seq: u64, floor: u64, child: ProcessKey, forker: ProcessKey) {
        t.publish(seq, floor, Edge::Fork { child, forker });
    }

    fn exec(t: &Edges, seq: u64, floor: u64, image: ProcessKey, prior: ProcessKey, parent: Option<ProcessKey>) {
        t.publish(seq, floor, Edge::Exec { image, prior, parent });
    }

    fn session_of(t: &Edges, floor: u64, caller: ProcessKey, lineage: &Lineage) -> Option<String> {
        t.place(floor, caller, lineage.placed()).map(|a| a.session)
    }

    /// An anchor the image an exec replaced and its parent share stands for the
    /// parent too, where lineage has since recorded the image replaced as
    /// outside: in a session, it gives it, and not recorded, it is passed over.
    #[test]
    fn an_anchor_both_sides_of_an_exec_share_is_read_for_the_parent() {
        let t = Edges::small(100);
        let (a, c) = (key(10, 1), key(11, 1));
        let (prior, mid, parent, image) = (key(20, 1), key(21, 1), key(21, 2), key(20, 2));
        fork(&t, 1, 0, prior, a);
        fork(&t, 2, 0, mid, a);
        exec(&t, 3, 0, parent, mid, Some(c));
        exec(&t, 4, 0, image, prior, Some(parent));
        let e = t.entry_of(image, 0).unwrap().1;
        assert_eq!((e.anchors, e.split, e.shared), ([Some(a), Some(c), None], 1, 1));
        assert_eq!(e.parents().collect::<Vec<_>>(), [(a, true), (c, false)]);
        assert_eq!(session_of(&t, 0, image, &Lineage::of(&[(prior, None), (c, Some("C"))])).as_deref(), Some("C"), "the shared anchor is not recorded");
        assert_eq!(session_of(&t, 0, image, &Lineage::of(&[(prior, None), (a, None), (c, Some("C"))])).as_deref(), Some("C"));
        assert_eq!(session_of(&t, 0, image, &Lineage::of(&[(prior, None), (a, Some("A")), (c, None)])).as_deref(), Some("A"));
    }

    /// A fork that was lost leaves the process it made unrecorded, and that
    /// process an anchor of both sides of its child's exec: the parent's own
    /// anchor, in a session, still places the caller.
    #[test]
    fn a_lost_fork_shared_by_both_sides_does_not_hide_the_parents_session() {
        let t = Edges::small(100);
        let (r, p, p2, c, c2) = (key(10, 1), key(20, 1), key(20, 2), key(21, 1), key(21, 2));
        fork(&t, 2, 0, c, p);
        exec(&t, 3, 0, p2, p, Some(r));
        exec(&t, 4, 0, c2, c, Some(p2));
        let lineage = Lineage::of(&[(r, Some("R")), (c, None)]);
        assert_eq!(session_of(&t, 3, c2, &lineage).as_deref(), Some("R"));
    }

    /// The parent's anchors are read in its own order: one that both sides
    /// share but that comes after one of the parent's own is left out.
    #[test]
    fn a_shared_anchor_is_marked_only_where_the_parents_list_begins_with_it() {
        let t = Edges::small(100);
        let (a, c) = (key(10, 1), key(11, 1));
        let (prior, mid, parent, image) = (key(20, 1), key(21, 1), key(21, 2), key(20, 2));
        fork(&t, 1, 0, prior, a);
        fork(&t, 2, 0, mid, c);
        exec(&t, 3, 0, parent, mid, Some(a));
        exec(&t, 4, 0, image, prior, Some(parent));
        let e = t.entry_of(image, 0).unwrap().1;
        assert_eq!((e.anchors, e.split, e.shared), ([Some(a), Some(c), None], 1, 0));
        assert_eq!(session_of(&t, 0, image, &Lineage::of(&[(prior, None), (a, Some("A")), (c, Some("C"))])).as_deref(), Some("C"));
    }

    /// Two that both sides share, in different orders: only the parent's first
    /// is marked, so the other is never read for it ahead of that one.
    #[test]
    fn shared_anchors_in_another_order_are_marked_only_as_far_as_the_orders_agree() {
        let t = Edges::small(100);
        let (a, b) = (key(10, 1), key(11, 1));
        let chain = |seq, pid, forker, parent| {
            fork(&t, seq, 0, key(pid, 1), forker);
            exec(&t, seq + 1, 0, key(pid, 2), key(pid, 1), Some(parent));
        };
        chain(1, 20, b, a);
        chain(3, 21, a, b);
        exec(&t, 5, 0, key(20, 3), key(20, 2), Some(key(21, 2)));
        let e = t.entry_of(key(20, 3), 0).unwrap().1;
        assert_eq!((e.anchors, e.split, e.shared), ([Some(b), Some(a), None], 2, 0b10));
        assert_eq!(e.parents().collect::<Vec<_>>(), [(a, true)]);
    }

    /// A process that is not recorded does not end the reading for a rule
    /// that refuses every session alike, on either side of an exec.
    #[test]
    fn a_reading_for_any_session_passes_over_what_is_not_recorded() {
        let t = Edges::small(100);
        let (gone, shell, s) = (key(10, 1), key(11, 1), key(12, 1));
        let (prior, image) = (key(20, 1), key(20, 2));
        fork(&t, 1, 0, prior, gone);
        exec(&t, 2, 0, image, prior, Some(s));
        let any = |l: &Lineage| t.comes_from(0, image, l.placed()).map(|a| a.session);
        let of = |l: &Lineage| session_of(&t, 0, image, l);
        let lineage = Lineage::of(&[(s, Some("S")), (shell, None)]);
        assert_eq!((any(&lineage).as_deref(), of(&lineage)), (Some("S"), None));
        assert_eq!(any(&Lineage::of(&[(s, None)])), None);
        assert_eq!(any(&Lineage::of(&[])), None);
    }

    /// A slot read while a writer is between its two stamps gives nothing, and
    /// is whole before the writer enters and after it leaves: the writer and
    /// the reader are run one step at a time.
    #[test]
    fn a_slot_read_while_a_writer_is_between_its_stamps_is_unknown() {
        let slot = Slot::new();
        assert!(slot.look().is_none(), "never written");
        let first = Entry { seq: 5, generation: 7, first: key(10, 1), second: None, anchors: [Some(key(10, 1)), None, None], split: 1, shared: 0, via_exec: false };
        let write = |entry: &Entry, between: &mut dyn FnMut(&Slot)| {
            let open = slot.open().expect("no writer in the slot");
            between(&slot);
            for (i, w) in entry.words().into_iter().enumerate() {
                open.put(SEQ + i, w);
                between(&slot);
            }
            open.close();
        };
        let read = |slot: &Slot| {
            let look = slot.look()?;
            let e = Entry::of(&look)?;
            look.held().then_some(e)
        };
        write(&first, &mut |s| assert!(read(s).is_none(), "a writer is in the slot: unknown"));
        assert_eq!(read(&slot), Some(first), "the writer has left: whole");
        let second = Entry { seq: 9, generation: 8, first: key(11, 2), second: Some(key(12, 3)), anchors: [Some(key(13, 4)), Some(key(14, 5)), None], split: 1, shared: 0, via_exec: false };
        write(&second, &mut |s| assert!(read(s).is_none(), "a writer is in the slot, with the old entry's words still in part"));
        assert_eq!(read(&slot), Some(second));
    }

    /// A reader that took the stamp before a writer came and went, then read
    /// words from before and after it, finds the stamp changed and has none.
    #[test]
    fn a_read_torn_by_a_write_that_finishes_among_its_words_is_unknown() {
        let slot = Slot::new();
        let old = Entry { seq: 1, generation: 1, first: key(20, 1), second: None, anchors: [Some(key(20, 1)), None, None], split: 1, shared: 0, via_exec: false };
        let new = Entry { seq: 2, generation: 2, first: key(21, 2), second: None, anchors: [Some(key(21, 2)), None, None], split: 1, shared: 0, via_exec: false };
        let put = |e: &Entry| {
            let open = slot.open().expect("free");
            for (i, w) in e.words().into_iter().enumerate() {
                open.put(SEQ + i, w);
            }
            open.close();
        };
        put(&old);
        let look = slot.look().expect("whole");
        let seq = look.word(SEQ);
        put(&new);
        let rest = Entry::of(&look).expect("words");
        assert_eq!((seq, rest.seq), (1, 2), "the words are of two entries");
        assert!(!look.held(), "the stamp changed since it was taken, so the read is unknown");
        // A read that no write overlapped is held.
        let look = slot.look().expect("whole");
        assert_eq!(Entry::of(&look), Some(new));
        assert!(look.held());
    }

    /// A second writer finding a writer in the slot is turned away at once and
    /// changes nothing, and a stamp is never taken for a write that did not
    /// happen.
    #[test]
    fn a_writer_finding_another_in_the_slot_leaves_it_alone() {
        let slot = Slot::new();
        let open = slot.open().expect("free");
        assert!(slot.open().is_none(), "one writer at a time");
        open.close();
        assert!(slot.look().is_some_and(|l| l.stamp == 2), "closed after one write");
        let again = slot.open().expect("free again");
        again.close();
        assert!(slot.look().is_some_and(|l| l.stamp == 4));
    }

    /// An entry is read only for the process of its own generation.
    #[test]
    fn an_entry_of_another_generation_is_unknown() {
        let t = Edges::new();
        let (child, forker) = (key(500, 3), key(400, 1));
        fork(&t, 10, 0, child, forker);
        let session = Lineage::of(&[(forker, Some("S")), (key(510, 8), None)]);
        assert_eq!(session_of(&t, 0, child, &session).as_deref(), Some("S"));
        assert_eq!(session_of(&t, 0, key(500, 4), &session), None, "the next image at the pid");
        assert_eq!(session_of(&t, 0, key(500, 2), &session), None, "an earlier image at the pid");
        let image = key(510, 9);
        exec(&t, 11, 0, image, key(510, 8), Some(forker));
        assert_eq!(session_of(&t, 0, image, &session).as_deref(), Some("S"));
        assert_eq!(session_of(&t, 0, key(510, 10), &session), None);
        assert_eq!(session_of(&t, 0, key(510, 8), &session), None, "the image the exec replaced is not the new one");
    }

    /// The last process id the table holds is published; the next is not, and
    /// is unknown to a read, and a process id far past it neither panics nor
    /// reads anything.
    #[test]
    fn a_process_id_at_the_length_is_never_published_and_the_one_before_it_is() {
        let t = Edges::new();
        let forker = key(300, 1);
        let session = Lineage::of(&[(forker, Some("S")), (key(1, 1), None)]);
        let last = key((LEN - 1) as u32, 5);
        let past = key(LEN as u32, 5);
        fork(&t, 3, 0, last, forker);
        fork(&t, 3, 0, past, forker);
        fork(&t, 3, 0, key(u32::MAX, 5), forker);
        assert_eq!(session_of(&t, 0, last, &session).as_deref(), Some("S"));
        assert_eq!(session_of(&t, 0, past, &session), None);
        assert_eq!(session_of(&t, 0, key(u32::MAX, 5), &session), None);
        exec(&t, 4, 0, key((LEN - 1) as u32, 6), key(1, 1), Some(forker));
        exec(&t, 4, 0, key(LEN as u32, 6), key(1, 1), Some(forker));
        assert_eq!(session_of(&t, 0, key((LEN - 1) as u32, 6), &session).as_deref(), Some("S"));
        assert_eq!(session_of(&t, 0, key(LEN as u32, 6), &session), None);
    }

    /// A later process with the same process id takes the slot, and the
    /// earlier one's edge is gone: a plain limit, never a wrong answer.
    #[test]
    fn a_later_process_with_the_same_pid_takes_the_slot() {
        let t = Edges::new();
        let (a, b) = (key(600, 1), key(600, 2));
        let session = Lineage::of(&[(key(1, 1), Some("one")), (key(2, 1), Some("two"))]);
        fork(&t, 5, 0, a, key(1, 1));
        assert_eq!(session_of(&t, 0, a, &session).as_deref(), Some("one"));
        fork(&t, 6, 0, b, key(2, 1));
        assert_eq!(session_of(&t, 0, b, &session).as_deref(), Some("two"));
        assert_eq!(session_of(&t, 0, a, &session), None, "the earlier process's edge is gone");
        // An exec at the pid is its own array: it does not take the fork's slot.
        exec(&t, 7, 0, key(600, 3), b, None);
        assert_eq!(session_of(&t, 0, b, &session).as_deref(), Some("two"));
    }

    /// An edge whose message the worker has finished is not read: lineage
    /// holds it, or never will, and the table says nothing of it.
    #[test]
    fn an_edge_below_the_floor_is_unknown() {
        let t = Edges::new();
        let (child, forker) = (key(700, 1), key(701, 1));
        let session = Lineage::of(&[(forker, Some("S")), (key(702, 1), None)]);
        fork(&t, 40, 0, child, forker);
        assert_eq!(session_of(&t, 40, child, &session).as_deref(), Some("S"), "the worker has finished 40 messages, not its own, number 40");
        assert_eq!(session_of(&t, 41, child, &session), None, "finished");
        assert_eq!(session_of(&t, 1_000, child, &session), None, "long finished");
        let image = key(702, 2);
        exec(&t, 50, 0, image, key(702, 1), Some(forker));
        assert_eq!(session_of(&t, 50, image, &session).as_deref(), Some("S"));
        assert_eq!(session_of(&t, 51, image, &session), None);
    }

    /// A forker the worker has applied is the anchor; one still waiting is
    /// stood for by its own anchors, so a chain of any length is read in a
    /// constant number of steps.
    #[test]
    fn the_anchor_is_the_forker_when_it_is_applied_and_its_anchors_when_it_is_not() {
        let t = Edges::new();
        let root = key(100, 1);
        let session = Lineage::of(&[(root, Some("S"))]);
        // 100 forks 101; 101 forks 102; 102 forks 103 ... each queued, none applied.
        let mut parent = root;
        for pid in 101..1_101u32 {
            let child = key(pid, 1);
            fork(&t, u64::from(pid), 0, child, parent);
            parent = child;
        }
        let looked = std::cell::Cell::new(0);
        let counting = |k: ProcessKey| {
            looked.set(looked.get() + 1);
            session.placed()(k)
        };
        let got = t.place(0, parent, counting).map(|a| a.session);
        assert_eq!(got.as_deref(), Some("S"), "a thousand queued forks deep");
        assert!(looked.get() <= 1 + ANCHORS, "{} looks of lineage for a chain a thousand deep", looked.get());
        // The entry's own anchor is the root, not the forker one link up.
        let (_, e) = t.entry_of(parent, 0).expect("waiting");
        assert_eq!((e.first, e.anchors[0]), (key(1_099, 1), Some(root)));
        // A forker the worker has applied (its message below the floor) is the anchor itself.
        let t = Edges::new();
        fork(&t, 5, 0, key(201, 1), root);
        fork(&t, 9, 6, key(202, 1), key(201, 1));
        let (_, e) = t.entry_of(key(202, 1), 6).expect("waiting");
        assert_eq!(e.anchors, [Some(key(201, 1)), None, None], "applied: the forker itself");
        fork(&t, 9, 5, key(203, 1), key(201, 1));
        let (_, e) = t.entry_of(key(203, 1), 5).expect("waiting");
        assert_eq!(e.anchors, [Some(root), None, None], "waiting: its anchor");
        // Lineage places the grandchild by the forker once that is recorded, and
        // by the root while it is not; recorded outside, it is outside.
        let both = Lineage::of(&[(root, Some("S")), (key(201, 1), Some("S2"))]);
        assert_eq!(session_of(&t, 5, key(203, 1), &both).as_deref(), Some("S2"), "the forker is recorded now: its own tag");
        let outside = Lineage::of(&[(root, Some("S")), (key(201, 1), None)]);
        assert_eq!(session_of(&t, 5, key(203, 1), &outside), None, "recorded outside: outside, whatever is above it");
        let unknown = Lineage::of(&[(root, Some("S"))]);
        assert_eq!(session_of(&t, 5, key(203, 1), &unknown).as_deref(), Some("S"));
        assert_eq!(session_of(&t, 5, key(203, 1), &Lineage::of(&[])), None, "nothing recorded");
    }

    /// An exec is placed by the image it replaced where that is in a session,
    /// and otherwise by its parent, as the worker places it; an image recorded
    /// outside passes to the parent, an image not recorded to its anchors.
    #[test]
    fn an_exec_is_placed_by_the_image_it_replaced_before_its_parent() {
        let t = Edges::new();
        let (prior, parent, image) = (key(800, 1), key(801, 1), key(800, 2));
        exec(&t, 20, 0, image, prior, Some(parent));
        let place = |l: &Lineage| session_of(&t, 0, image, l);
        assert_eq!(place(&Lineage::of(&[(prior, Some("P")), (parent, Some("Q"))])).as_deref(), Some("P"), "the prior first");
        assert_eq!(place(&Lineage::of(&[(prior, None), (parent, Some("Q"))])).as_deref(), Some("Q"), "the prior outside: the parent");
        assert_eq!(place(&Lineage::of(&[(parent, Some("Q"))])), None, "the prior not recorded: what the worker made of it is not known, and the parent does not stand in for it");
        assert_eq!(place(&Lineage::of(&[(prior, Some("P"))])).as_deref(), Some("P"));
        assert_eq!(place(&Lineage::of(&[(prior, None), (parent, None)])), None);
        assert_eq!(place(&Lineage::of(&[])), None);
        // An image recorded outside is not asked for its anchors: what the
        // worker recorded of it stands, and the parent is next.
        let t = Edges::new();
        let (root, queued) = (key(820, 1), key(821, 1));
        fork(&t, 30, 0, queued, root);
        exec(&t, 31, 0, key(821, 2), queued, Some(parent));
        let place = |l: &Lineage| session_of(&t, 0, key(821, 2), l);
        assert_eq!(place(&Lineage::of(&[(root, Some("R")), (parent, Some("Q"))])).as_deref(), Some("R"), "the prior not recorded: its anchor");
        assert_eq!(place(&Lineage::of(&[(root, Some("R")), (queued, None), (parent, Some("Q"))])).as_deref(), Some("Q"), "the prior recorded outside: the parent, not its anchor");
        assert_eq!(place(&Lineage::of(&[(root, Some("R")), (queued, Some("P")), (parent, Some("Q"))])).as_deref(), Some("P"), "the prior recorded in a session: its own");
        // No parent named.
        let lone = key(810, 2);
        exec(&t, 21, 0, lone, key(810, 1), None);
        assert_eq!(session_of(&t, 0, lone, &Lineage::of(&[(key(810, 1), Some("P"))])).as_deref(), Some("P"));
        assert_eq!(session_of(&t, 0, lone, &Lineage::of(&[])), None);
    }

    /// A process forked and then exec'd while both are queued is placed by the
    /// anchors of its fork, on both sides of the exec; a fork by an image
    /// whose exec is queued, by the anchors of that exec in the order the
    /// worker prefers them.
    #[test]
    fn a_chain_through_a_queued_exec_is_stood_for_by_its_anchors_in_the_workers_order() {
        let t = Edges::new();
        let (root, outside) = (key(100, 1), key(90, 1));
        // 100 forks 110 (queued); 110 execs to 110.2 (queued, parent 100); 110.2 forks 120 (queued).
        fork(&t, 10, 0, key(110, 1), root);
        exec(&t, 11, 0, key(110, 2), key(110, 1), Some(root));
        fork(&t, 12, 0, key(120, 1), key(110, 2));
        let s = Lineage::of(&[(root, Some("S"))]);
        assert_eq!(session_of(&t, 0, key(110, 2), &s).as_deref(), Some("S"), "the exec'd image");
        assert_eq!(session_of(&t, 0, key(120, 1), &s).as_deref(), Some("S"), "its child");
        // The exec's prior is a queued fork of a process outside, its parent a session's: the parent's session.
        let t = Edges::new();
        fork(&t, 10, 0, key(110, 1), outside);
        exec(&t, 11, 0, key(110, 2), key(110, 1), Some(root));
        fork(&t, 12, 0, key(120, 1), key(110, 2));
        let s = Lineage::of(&[(root, Some("S")), (outside, None)]);
        assert_eq!(session_of(&t, 0, key(110, 2), &s).as_deref(), Some("S"));
        assert_eq!(session_of(&t, 0, key(120, 1), &s).as_deref(), Some("S"), "its anchors are the outside forker, then the parent");
        let t2 = Edges::new();
        fork(&t2, 10, 0, key(110, 1), root);
        exec(&t2, 11, 0, key(110, 2), key(110, 1), Some(outside));
        let s2 = Lineage::of(&[(root, Some("S")), (outside, Some("O"))]);
        assert_eq!(session_of(&t2, 0, key(110, 2), &s2).as_deref(), Some("S"), "the prior's chain before the parent");
        // A forker waiting, then recorded: the anchors are not needed.
        let s3 = Lineage::of(&[(root, Some("S")), (key(110, 2), Some("R"))]);
        assert_eq!(session_of(&t, 0, key(120, 1), &s3).as_deref(), Some("R"));
    }

    /// A session that may start others inside it, a remote login's, is given
    /// where the worker places the caller by the fork alone, and not where it is
    /// found through an exec: there a root rule starts a session inside it of
    /// the worker's own, which the login and what is started in that one are
    /// judged against differently.
    #[test]
    fn a_session_that_may_start_others_is_not_given_through_an_exec() {
        let remote = |s: &str| AgentTag { kind: AgentKind::Remote, ..tag(s) };
        let t = Edges::new();
        let (login, queued, image, child) = (key(100, 1), key(110, 1), key(110, 2), key(112, 1));
        let l = Lineage::with(&[(login, Some(remote("L")))]);
        fork(&t, 10, 0, queued, login);
        fork(&t, 11, 0, key(111, 1), queued);
        assert_eq!(session_of(&t, 0, queued, &l).as_deref(), Some("L"), "a fork keeps the login's own");
        assert_eq!(session_of(&t, 0, key(111, 1), &l).as_deref(), Some("L"), "and so does a chain of forks");
        exec(&t, 12, 0, image, queued, Some(login));
        fork(&t, 13, 0, child, image);
        assert_eq!(session_of(&t, 0, image, &l), None, "an exec in the login may start a session inside it");
        assert_eq!(session_of(&t, 0, child, &l), None, "and so may the image's child, found through that exec");
        let now = Lineage::with(&[(login, Some(remote("L"))), (image, Some(AgentTag { kind: AgentKind::ClaudeCode, ..tag("N") }))]);
        assert_eq!(session_of(&t, 0, child, &now).as_deref(), Some("N"), "the image recorded: its own session stands");
        let other = Lineage::with(&[(login, Some(tag("C")))]);
        assert_eq!(session_of(&t, 0, image, &other).as_deref(), Some("C"), "a session that starts none inside it is given through an exec");
        assert_eq!(session_of(&t, 0, child, &other).as_deref(), Some("C"));
        // The flag is kept, and only the exec's and what follows it carry it.
        let (_, e) = t.entry_of(key(111, 1), 0).expect("waiting");
        assert!(!e.via_exec);
        let (_, e) = t.entry_of(child, 0).expect("waiting");
        assert!(e.via_exec);
    }

    /// An exec is asked about and then made, and both are published: the
    /// second does not replace the first while that waits, which knew the image
    /// the exec replaced where the second, finding its slot taken by the new
    /// image's entry, would not.
    #[test]
    fn an_exec_published_twice_keeps_the_first_entry_while_it_waits() {
        let t = Edges::new();
        let (x, root) = (key(40, 1), key(41, 1));
        fork(&t, 3, 0, key(400, 1), x);
        exec(&t, 4, 0, key(400, 2), key(400, 1), Some(root));
        let (_, first) = t.entry_of(key(400, 2), 0).expect("waiting");
        // The request for the next image, then the notice of it.
        exec(&t, 5, 0, key(400, 3), key(400, 2), Some(root));
        let (_, asked) = t.entry_of(key(400, 3), 0).expect("waiting");
        assert_eq!((asked.seq, asked.anchors[0]), (5, first.anchors[0]), "the request names what the image replaced stood for");
        exec(&t, 6, 0, key(400, 3), key(400, 2), Some(root));
        let (_, made) = t.entry_of(key(400, 3), 0).expect("waiting");
        assert_eq!(made, asked, "the notice does not replace it");
        // Once the first is finished the notice is published as any other edge.
        exec(&t, 7, 6, key(400, 3), key(400, 2), Some(root));
        let (_, again) = t.entry_of(key(400, 3), 6).expect("waiting");
        assert_eq!(again.seq, 7);
    }

    /// The anchors of an entry hold each process once, so that a process both
    /// sides name does not take the room of one only one side names.
    #[test]
    fn the_anchors_of_an_entry_hold_each_process_once() {
        let t = Edges::new();
        let (x, y, z) = (key(10, 1), key(11, 1), key(12, 1));
        exec(&t, 5, 0, key(300, 2), x, Some(y));
        exec(&t, 6, 0, key(301, 2), y, Some(z));
        exec(&t, 7, 0, key(302, 2), key(300, 2), Some(key(301, 2)));
        let (_, e) = t.entry_of(key(302, 2), 0).expect("waiting");
        assert_eq!((e.anchors, e.split), ([Some(x), Some(y), Some(z)], 2));
        assert_eq!(session_of(&t, 0, key(302, 2), &Lineage::of(&[(x, None), (y, None), (z, Some("Z"))])).as_deref(), Some("Z"), "the last of the three is still read");
        assert_eq!(session_of(&t, 0, key(302, 2), &Lineage::of(&[(z, Some("Z"))])), None, "one not recorded ends the reading");
        // A chain that needs more than the room keeps the first in the worker's order.
        exec(&t, 8, 0, key(303, 2), key(302, 2), Some(key(13, 1)));
        let (_, e) = t.entry_of(key(303, 2), 0).expect("waiting");
        assert_eq!(e.anchors, [Some(x), Some(y), Some(z)], "the fourth is left out, not put in the place of an earlier one");
        assert_eq!(session_of(&t, 0, key(303, 2), &Lineage::of(&[(x, None), (y, None), (z, None), (key(13, 1), Some("W"))])).as_deref(), Some("W"), "the parent itself is read, whatever room its anchors had");
        // The anchors of a parent that waits, and that the list had no room for, are unknown.
        exec(&t, 9, 0, key(14, 2), key(14, 1), Some(key(15, 1)));
        exec(&t, 10, 0, key(304, 2), key(302, 2), Some(key(14, 2)));
        assert_eq!(session_of(&t, 0, key(304, 2), &Lineage::of(&[(x, None), (y, None), (z, None), (key(15, 1), Some("V"))])), None, "the anchors of a waiting parent were left out");
    }

    /// The image an exec replaced is read through its own anchors and the
    /// parent through its own: an image recorded outside leaves the way to the
    /// parent, whose own record then stands and not the anchors of the image.
    #[test]
    fn each_side_of_an_exec_is_read_through_its_own_anchors() {
        let t = Edges::new();
        let (a, b, p, q) = (key(30, 1), key(31, 1), key(32, 1), key(33, 1));
        fork(&t, 5, 0, p, a);
        fork(&t, 6, 0, q, b);
        exec(&t, 7, 0, key(32, 2), p, Some(q));
        let (_, e) = t.entry_of(key(32, 2), 0).expect("waiting");
        assert_eq!((e.anchors, e.split), ([Some(a), Some(b), None], 1));
        let l = Lineage::with(&[(a, None), (b, Some(tag("B"))), (q, Some(tag("Q")))]);
        assert_eq!(session_of(&t, 0, key(32, 2), &l).as_deref(), Some("Q"), "the parent's own record, not the anchor of the image replaced");
        let l = Lineage::with(&[(a, Some(tag("A"))), (b, Some(tag("B"))), (q, Some(tag("Q")))]);
        assert_eq!(session_of(&t, 0, key(32, 2), &l).as_deref(), Some("A"), "the image replaced first");
        let l = Lineage::with(&[(a, None), (b, Some(tag("B")))]);
        assert_eq!(session_of(&t, 0, key(32, 2), &l).as_deref(), Some("B"), "the parent not recorded yet: its own anchor");
    }

    /// An entry whose first key names no process, as a slot torn in a way the
    /// stamp does not catch could, is no entry.
    #[test]
    fn an_entry_that_names_no_forker_is_no_entry() {
        let t = Edges::new();
        let slot = &t.forks[900];
        let open = slot.open().expect("free");
        for (i, w) in [1, 4, ABSENT, ABSENT, ABSENT, ABSENT, ABSENT].into_iter().enumerate() {
            open.put(SEQ + i, w);
        }
        open.close();
        // An entry with no anchors names no one to read, and the parent does not stand in for it.
        let slot = &t.execs[902];
        let open = slot.open().expect("free");
        for (i, w) in [1, 4, pack(key(5, 5)), pack(key(6, 6)), ABSENT, ABSENT, ABSENT].into_iter().enumerate() {
            open.put(SEQ + i, w);
        }
        open.close();
        assert_eq!(session_of(&t, 0, key(902, 4), &Lineage::of(&[(key(6, 6), Some("S"))])), None, "nothing is known of the image it replaced");
        let nobody = key(u32::MAX, u32::MAX);
        assert_eq!(session_of(&t, 0, key(900, 4), &Lineage::of(&[(nobody, Some("S"))])), None);
        let slot = &t.execs[901];
        let open = slot.open().expect("free");
        for (i, w) in [1, 4, pack(key(5, 5)), ABSENT, ABSENT, ABSENT, ABSENT].into_iter().enumerate() {
            open.put(SEQ + i, w);
        }
        open.close();
        assert_eq!(session_of(&t, 0, key(901, 4), &Lineage::of(&[(nobody, Some("S"))])), None, "a parent that is no process is none");
    }

    /// Writers and readers on real threads, on the same slots: a reader never
    /// has an entry whose words are of two writers. Each writer makes entries
    /// whose every word follows from one number.
    #[test]
    fn writers_and_readers_on_threads_never_give_a_mixed_entry() {
        let t = Arc::new(Edges::new());
        let stop = Arc::new(AtomicBool::new(false));
        fn entry(v: u64) -> Entry {
            let k = |n: u64| key(v as u32 ^ n as u32, (v >> 7) as u32 ^ n as u32);
            Entry { seq: v, generation: v as u32, first: k(1), second: Some(k(2)), anchors: [Some(k(3)), Some(k(4)), Some(k(5))], split: (v % 4) as u8, shared: (v % 8) as u8, via_exec: v.is_multiple_of(3) }
        }
        fn consistent(e: &Entry) -> bool {
            *e == entry(e.seq)
        }
        let writers: Vec<_> = (0..3u64)
            .map(|w| {
                let t = Arc::clone(&t);
                std::thread::spawn(move || {
                    let mut kept = 0u64;
                    for i in 0..60_000u64 {
                        let v = (w << 40) | i;
                        let Some(open) = t.forks[77].open() else { continue };
                        for (n, word) in entry(v).words().into_iter().enumerate() {
                            open.put(SEQ + n, word);
                        }
                        open.close();
                        kept += 1;
                    }
                    kept
                })
            })
            .collect();
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let (t, stop) = (Arc::clone(&t), Arc::clone(&stop));
                std::thread::spawn(move || {
                    let mut seen = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let Some(look) = t.forks[77].look() else { continue };
                        let Some(e) = Entry::of(&look) else { continue };
                        if look.held() {
                            assert!(consistent(&e), "a mixed entry: {e:?}");
                            seen += 1;
                        }
                    }
                    seen
                })
            })
            .collect();
        let kept: u64 = writers.into_iter().map(|h| h.join().expect("writer")).sum();
        stop.store(true, Ordering::Relaxed);
        let seen: u64 = readers.into_iter().map(|h| h.join().expect("reader")).sum();
        assert!(kept > 0, "no writer got into the slot");
        let _ = seen;
    }

    /// Publishers on real threads, all for the same process id, leave an entry
    /// that is one publisher's, never a mixture: its words all follow from its
    /// one generation.
    #[test]
    fn publishers_on_threads_for_one_process_id_leave_whole_entries() {
        let t = Arc::new(Edges::new());
        let stop = Arc::new(AtomicBool::new(false));
        let writers: Vec<_> = (0..3u32)
            .map(|w| {
                let t = Arc::clone(&t);
                std::thread::spawn(move || {
                    for i in 1..40_000u32 {
                        let g = w * 1_000_000 + i;
                        t.publish(u64::from(g), 0, Edge::Fork { child: key(77, g), forker: key(3_000 + g % 7, g) });
                        t.publish(u64::from(g), 0, Edge::Exec { image: key(78, g), prior: key(4_000 + g % 5, g), parent: Some(key(5_000 + g % 3, g)) });
                    }
                })
            })
            .collect();
        let readers: Vec<_> = (0..2)
            .map(|_| {
                let (t, stop) = (Arc::clone(&t), Arc::clone(&stop));
                std::thread::spawn(move || {
                    let mut seen = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        for (array, pid) in [(&t.forks, 77), (&t.execs, 78)] {
                            let Some(look) = array[pid].look() else { continue };
                            let Some(e) = Entry::of(&look) else { continue };
                            if look.held() {
                                assert!(e.seq == u64::from(e.generation) && e.first.generation == e.generation && e.anchors[0] == Some(e.first), "a mixed entry: {e:?}");
                                assert!(e.second.is_none_or(|p| p.generation == e.generation && e.anchors[1] == Some(p)), "a mixed entry: {e:?}");
                                seen += 1;
                            }
                        }
                    }
                    seen
                })
            })
            .collect();
        for w in writers {
            w.join().expect("publisher");
        }
        stop.store(true, Ordering::Relaxed);
        let seen: u64 = readers.into_iter().map(|h| h.join().expect("reader")).sum();
        assert!(seen > 0, "no read saw a whole entry");
    }

    /// A million edges published and a hundred thousand judged, from every
    /// shape, take under 200 ms in a release build and hold no memory but the
    /// table's: nothing in publishing or judging allocates.
    #[test]
    fn a_million_publishes_and_a_hundred_thousand_judgements_are_quick_and_allocate_nothing() {
        assert_eq!(BYTES, 16 * 1024 * 1024, "the table's whole memory");
        let (t, made) = crate::fuzz::counting::peak_during(Edges::new);
        assert!(crate::fuzz::counting::installed());
        assert!((BYTES..BYTES + 4096).contains(&made), "the table is its slots and nothing else: {made} bytes");
        let root = key(100, 1);
        let (_, held) = crate::fuzz::counting::peak_during(|| {
            let begun = Instant::now();
            for i in 0..1_000_000u32 {
                let pid = i % (LEN as u32 + 100);
                let child = key(pid, i);
                let parent = key(i.wrapping_mul(7919) % LEN as u32, i.wrapping_sub(1));
                match i % 3 {
                    0 => t.publish(u64::from(i), u64::from(i) / 2, Edge::Fork { child, forker: if i % 5 == 0 { root } else { parent } }),
                    1 => t.publish(u64::from(i), u64::from(i) / 2, Edge::Exec { image: child, prior: parent, parent: Some(root) }),
                    _ => t.publish(u64::from(i), 0, Edge::Fork { child, forker: parent }),
                }
            }
            let published = begun.elapsed();
            let begun = Instant::now();
            let lineage = |k: ProcessKey| k.pid.is_multiple_of(3).then_some(None);
            let mut placed = 0;
            for i in 0..100_000u32 {
                let pid = i.wrapping_mul(31) % (LEN as u32 + 100);
                placed += usize::from(t.place(u64::from(i), key(pid, 999_999 - i % 1_000), lineage).is_some());
            }
            let judged = begun.elapsed();
            assert_eq!(placed, 0, "an outside lineage places no one");
            let limit = if cfg!(debug_assertions) { Duration::from_secs(30) } else { Duration::from_millis(200) };
            assert!(published + judged < limit, "{published:?} to publish, {judged:?} to judge");
        });
        assert_eq!(held, 0, "publishing and judging held memory");
    }
}
