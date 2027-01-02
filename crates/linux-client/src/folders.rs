//! Whose each folder is, for R-013 (`policy::persist::Trees`), from the
//! notifications of folders made, moved and removed. They come after the
//! change, in its order, and every one made before an open is read before
//! that open is decided, or the daemon knows some are left
//! ([`Folders::settle`]'s `all_read`).

use std::collections::{HashMap, VecDeque};

use model::{AgentTag, ProcessKey, Verdict};
use policy::persist::{Own, Projects, Put, Settled, There, Told, Trees};
use policy::{Decision, Platform};

use crate::notes::{FAN_CREATE, FAN_DELETE, FAN_MOVED_FROM, FAN_MOVED_TO, Fid};
use crate::procs::Writer;

/// The most folders kept that have left one name and not reached the next.
const BETWEEN: usize = 64;

/// The most folders kept that a session gave a name, to tell an exchange from
/// two renames, and the most names kept that one left.
const ARRIVED: usize = 1024;
const VACATED: usize = 64;

/// The rule's decision of a write to a path, or of a folder put there.
pub type Judge<'a> = &'a dyn Fn(&str, bool) -> Decision;

/// What is known of a folder a session moved and of the name it moved it to,
/// before the move, for when the two prove to have been exchanged.
#[derive(Clone, Copy)]
struct Trade {
    /// Whether both were the session's own.
    both: bool,
    /// Whether something was let through in the folder, or may have been, and
    /// in what was at the name.
    wrote: bool,
    wrote_there: bool,
}

/// A folder a session gave a name.
struct Arrived {
    child: Fid,
    from: String,
    trade: Trade,
    stamp: u64,
}

/// Where a folder that left one name was, and, if it left it in an exchange,
/// the other name.
struct Left {
    at: String,
    traded: Option<(String, Trade)>,
}

/// The refusal of a folder a session moved, or the telling, and the folder, if it is not the
/// one the note names: the first of two exchanged, known as such only by the
/// second.
#[derive(Debug)]
pub struct Refused {
    pub decision: Decision,
    pub child: Option<Fid>,
}

/// The most notes kept for a later drain.
const MOST_KEPT: usize = 4_096;

/// Notes kept for a later drain, in the order they came: one whose writer
/// lineage may know once it has reached the time the note was read; and, from
/// the first such note of a folder on, each that is judged by whose the
/// folders are.
pub struct Kept<T> {
    notes: VecDeque<Waits<T>>,
    /// How many wait in their order.
    ordered: usize,
}

struct Waits<T> {
    /// Whether it is judged only after those before it.
    ordered: bool,
    /// When it was read, on the connector's clock.
    at: u64,
    note: T,
}

/// What comes of the first note kept.
#[derive(Debug, PartialEq, Eq)]
pub enum Turn<T> {
    Judge(T),
    /// Its writer may be known yet, and the others need not wait for it.
    Later,
    /// No other is judged before it, or there is none.
    Wait,
}

impl<T> Kept<T> {
    pub fn new() -> Kept<T> {
        Kept { notes: VecDeque::new(), ordered: 0 }
    }

    pub fn len(&self) -> usize {
        self.notes.len()
    }

    pub fn has_room(&self) -> bool {
        self.notes.len() < MOST_KEPT
    }

    /// Whether a folder's note is among them, or one that waited for it, so
    /// that whose the folders are is not known yet.
    pub fn holds_folders(&self) -> bool {
        self.ordered > 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.notes.iter().map(|w| &w.note)
    }

    /// Whether a note just read waits here in its order, and if so whether its
    /// writer is not known yet: a folder's whose is not; and, once one does,
    /// each other of a folder, and each of a session's that `rests` on whose
    /// the folders are.
    pub fn waits(&self, folder: bool, writer: impl FnOnce() -> Writer, rests: impl FnOnce() -> bool) -> Option<bool> {
        let held = self.holds_folders();
        if !held && !folder {
            return None;
        }
        let writer = writer();
        let unplaced = writer == Writer::Unknown;
        let waits = if folder { held || unplaced } else { matches!(writer, Writer::Session(_)) && rests() };
        waits.then_some(unplaced)
    }

    /// Keep one read at `at`, `ordered` if it waits as [`Kept::waits`] says.
    pub fn keep(&mut self, ordered: bool, at: u64, note: T) {
        self.ordered += usize::from(ordered);
        self.notes.push_back(Waits { ordered, at, note });
    }

    /// The first, but for one whose writer is `unplaced` and that was read
    /// after the time lineage has `reached`: its writer is known by then, or
    /// is what no one knows.
    pub fn next(&mut self, reached: u64, unplaced: impl FnOnce(&T) -> bool) -> Turn<T> {
        let Some(w) = self.notes.front() else { return Turn::Wait };
        if w.at <= reached || !unplaced(&w.note) {
            return self.take(0).map_or(Turn::Wait, Turn::Judge);
        }
        if w.ordered {
            return Turn::Wait;
        }
        self.notes.rotate_left(1);
        Turn::Later
    }

    /// The one to judge as it is where there is no room for one more: the
    /// first of those the others wait for, since a session can make many,
    /// or else the first.
    pub fn oldest(&mut self) -> Option<T> {
        self.take(self.notes.iter().position(|w| w.ordered).unwrap_or(0))
    }

    fn take(&mut self, n: usize) -> Option<T> {
        let w = self.notes.remove(n)?;
        self.ordered -= usize::from(w.ordered);
        Some(w.note)
    }
}

pub struct Folders {
    trees: Trees,
    told: Told,
    /// Whether every removal is reported. Where one may not be, a name may
    /// have been emptied of what was there before, so nothing is let through.
    removals: bool,
    /// Where each folder moved was, until the note of where it went.
    between: HashMap<Fid, Left>,
    /// The folder last given each name, the oldest first in `order`.
    arrived: HashMap<String, Arrived>,
    order: VecDeque<(String, u64)>,
    stamp: u64,
    /// Names whose folder a session moved away, where nothing was made since:
    /// what a write there finds came by a change not yet read.
    vacated: VecDeque<String>,
    unseen: u64,
}

impl Folders {
    pub fn new(removals: bool) -> Folders {
        Folders {
            trees: Trees::told_once_done(),
            told: Told::default(),
            removals,
            between: HashMap::new(),
            arrived: HashMap::new(),
            order: VecDeque::new(),
            stamp: 0,
            vacated: VecDeque::new(),
            unseen: 0,
        }
    }

    pub fn started(&mut self, tag: &AgentTag, by: Option<ProcessKey>) {
        self.trees.started(tag, by);
    }

    /// Whether a change by no session need not be looked at.
    pub fn is_idle(&self) -> bool {
        self.trees.is_idle()
    }

    /// Whether a session began the repository at `top` in a folder that was
    /// not its own.
    pub fn is_seeded(&self, top: &str) -> bool {
        self.trees.is_seeded(top)
    }

    /// Whether the session made the folder at `path`, or one it is in.
    pub fn made_by(&self, tag: &AgentTag, path: &str) -> bool {
        self.trees.made_by(tag, path)
    }

    /// What is the session's own, `own` as it was at the session's start: not
    /// the top of a repository a session began, whose note may be read only
    /// later; nor any top while `all_read` says a note may not have been.
    pub fn own(&self, own: Own, all_read: bool) -> Own {
        let top = own.top.filter(|top| all_read && !self.is_seeded(top));
        Own { top, ..own }
    }

    /// Whether what `projects` has for the top of the repository `session`
    /// started in stands: one a session began is forgotten, and any may be one
    /// while `all_read` says a note may not have been read.
    pub fn knows_top(&self, projects: &mut Projects, session: &str, all_read: bool) -> bool {
        match projects.own(session).top {
            Some(top) if self.is_seeded(&top) => {
                projects.forget_top(session);
                true
            }
            top => top.is_none() || all_read,
        }
    }

    /// Something was lost, or made by a process no one knows.
    pub fn lost(&mut self) {
        self.unseen += 1;
        self.trees.unseen(self.unseen, self.unseen);
    }

    /// A folder's note, at `path`: None if the folder it was in is gone,
    /// whose own removal says the rest. Gives the refusal of a folder a
    /// session moved, or a process no one knows, where what was written in it
    /// may not be written.
    ///
    /// An exchange is reported as a rename each way, the second folder leaving
    /// the name the first was just given.
    pub fn note(&mut self, mask: u64, child: Option<&Fid>, path: Option<&str>, writer: &Writer, project: Option<&str>, judge: Judge<'_>) -> Option<Refused> {
        let refused = self.change(mask, child, path, writer, project, judge);
        let several = (mask & (FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO)).count_ones() > 1;
        if let Some(path) = path.filter(|_| mask & (FAN_CREATE | FAN_MOVED_TO) != 0) {
            match writer {
                Writer::Unknown => self.trees.may_begin(None, path, project),
                Writer::Session(t) if several => self.trees.may_begin(Some(t), path, project),
                _ => {}
            }
        }
        refused
    }

    fn change(&mut self, mask: u64, child: Option<&Fid>, path: Option<&str>, writer: &Writer, project: Option<&str>, judge: Judge<'_>) -> Option<Refused> {
        let by = match writer {
            Writer::Session(t) => Some(t),
            Writer::NoSession => None,
            Writer::Unknown => {
                self.lost();
                None
            }
        };
        let from = child.filter(|_| mask & FAN_MOVED_TO != 0).and_then(|c| self.between.remove(c));
        let Some(path) = path else {
            if let Some(from) = from {
                self.trees.gone(by, &from.at, project);
            }
            return None;
        };
        let arrived = self.arrived.remove(path);
        if mask & (FAN_CREATE | FAN_MOVED_TO) != 0 {
            self.vacated.retain(|v| v != path);
        }
        match mask & (FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO) {
            FAN_CREATE => self.trees.made(by, path, project),
            FAN_DELETE => self.trees.removed(by, path, project),
            FAN_MOVED_FROM => match child {
                Some(c) if self.between.len() < BETWEEN => {
                    let first = arrived.filter(|a| a.child != *c);
                    let traded = first.as_ref().map(|a| (a.from.clone(), a.trade));
                    self.between.insert(c.clone(), Left { at: path.to_owned(), traded });
                    if let Some(a) = first.filter(|a| !a.trade.both) {
                        self.trees.traded(by, &a.from, path, project, false);
                        let put = Put { from: &a.from, to: path, there: There::Unknown };
                        let decision = by.filter(|_| a.trade.wrote).and_then(|t| self.trees.moves(Platform::Linux, put, t, project, judge))?;
                        return Some(Refused { decision, child: Some(a.child) });
                    }
                }
                _ => {
                    self.trees.gone(by, path, project);
                    self.lost();
                    self.between.clear();
                }
            },
            FAN_MOVED_TO => {
                let Some(from) = from else {
                    self.trees.mounted(path);
                    return None;
                };
                let Left { at: from, traded } = from;
                let put = Put { from: &from, to: path, there: There::Unknown };
                // The first of the two was judged when it was given its name,
                // or, over what was not the session's own, when that left it.
                if let Some((_, trade)) = traded.filter(|(other, _)| other == path) {
                    self.trees.traded(by, &from, path, project, trade.both);
                    let decision = by.filter(|_| trade.wrote_there).and_then(|t| self.trees.moves(Platform::Linux, put, t, project, judge))?;
                    return Some(Refused { decision, child: None });
                }
                let trade = Trade {
                    both: by.is_some_and(|t| self.trees.are_whole(t, &from, path)),
                    wrote: by.is_some_and(|t| self.trees.may_hold(Platform::Linux, t, &from)),
                    wrote_there: by.is_some_and(|t| self.trees.may_hold(Platform::Linux, t, path)),
                };
                let refused = match writer {
                    Writer::Session(t) => self.trees.moves(Platform::Linux, put, t, project, judge),
                    Writer::Unknown => self.trees.strays(Platform::Linux, put, judge),
                    Writer::NoSession => None,
                };
                self.trees.put(by, put, false, project);
                if let (Some(_), Some(c)) = (by, child) {
                    self.arrives(path, c, &from, trade);
                }
                return refused.map(|decision| Refused { decision, child: None });
            }
            // Several changes of one folder at one name, given as one note
            // that does not say which came last.
            merged => {
                if merged == FAN_CREATE | FAN_DELETE {
                    self.trees.made(by, path, project);
                }
                self.trees.gone(by, path, project);
                if merged & (FAN_MOVED_FROM | FAN_MOVED_TO) != 0 {
                    if let Some(from) = from {
                        self.trees.gone(by, &from.at, project);
                    }
                    self.trees.mounted(path);
                }
            }
        }
        None
    }

    /// A session's folder `child` was given the name `path`, from `from`.
    fn arrives(&mut self, path: &str, child: &Fid, from: &str, trade: Trade) {
        self.stamp += 1;
        self.arrived.insert(path.to_owned(), Arrived { child: child.clone(), from: from.to_owned(), trade, stamp: self.stamp });
        self.order.push_back((path.to_owned(), self.stamp));
        while self.order.len() > ARRIVED {
            let Some((old, stamp)) = self.order.pop_front() else { break };
            if self.arrived.get(&old).is_some_and(|a| a.stamp == stamp) {
                self.arrived.remove(&old);
            }
        }
        if self.vacated.len() >= VACATED {
            self.vacated.pop_front();
        }
        self.vacated.push_back(from.to_owned());
    }

    /// Guard moved the folder at `from` aside itself, to a name nothing had.
    pub fn moved_aside(&mut self, tag: &AgentTag, from: &str, to: &str, project: Option<&str>) {
        self.arrived.remove(from);
        self.trees.put(Some(tag), Put { from, to, there: There::Nothing }, false, project);
    }

    /// The refusal of a symbolic link a session put at `path`, which leads to
    /// the folder `to` if that is known.
    pub fn link(&mut self, path: &str, to: Option<&str>, tag: &AgentTag, project: Option<&str>) -> Option<Decision> {
        self.trees.link(Platform::Linux, path, to, tag, project)
    }

    /// R-013's decision `d`, let through where `path` is on the session's own
    /// ground, with the place it is to be told by, if it is: not told until
    /// [`Folders::tell`], since another rule may decide over this one.
    /// `all_read` says every note made before the change has been read.
    pub fn settle(&mut self, path: &str, folder: bool, tag: &AgentTag, project: Option<&str>, d: Decision, all_read: bool) -> Settled {
        let vacated = |v: &String| path.strip_prefix(v.as_str()).is_some_and(|rest| rest.starts_with('/'));
        if !self.removals || !all_read || !self.between.is_empty() || self.vacated.iter().any(vacated) {
            return Settled { decision: d, once: None };
        }
        let Settled { decision, once } = self.trees.settle(Platform::Linux, path, folder, tag, project, d);
        match once {
            Some(place) if self.told.seen(&tag.session, &place) => Settled { decision: Decision { would: Verdict::Allow, rule: None, reason: decision.reason }, once: None },
            once => Settled { decision, once },
        }
    }

    /// The session is told of `settled`, if `last`, the decision there came to
    /// be, is it.
    pub fn tell(&mut self, tag: &AgentTag, settled: &Settled, last: Decision) {
        if let Some(place) = settled.once.as_ref().filter(|_| settled.decision == last) {
            self.told.first(&tag.session, place);
        }
    }
}

#[cfg(test)]
#[path = "../../policy/src/persist/acts.rs"]
mod acts;

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Outer, ProcessToken};
    use policy::Code;
    use policy::persist::decide_put_on;

    const TOP: &str = "/tmp/pip-build-env-ab12/overlay";
    const SITE: &str = "/lib/python3.12/site-packages/distutils-precedence.pth";

    fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: ProcessToken::for_test(1, 1), outer: None }
    }

    fn script(session: &str) -> AgentTag {
        tag(AgentKind::BuildScript, session)
    }

    fn fid(n: u8) -> Fid {
        Fid { fsid: [1; 8], kind: 1, handle: vec![n] }
    }

    impl Folders {
        /// What a write came to that no other rule decided.
        fn decided(&mut self, path: &str, folder: bool, tag: &AgentTag, project: Option<&str>, d: Decision, all_read: bool) -> Decision {
            let s = self.settle(path, folder, tag, project, d, all_read);
            self.tell(tag, &s, s.decision);
            s.decision
        }
    }

    struct Run {
        folders: Folders,
        by: Writer,
    }

    impl Run {
        fn new(t: &AgentTag) -> Run {
            let mut folders = Folders::new(true);
            folders.started(t, None);
            Run { folders, by: Writer::Session(t.clone()) }
        }

        fn note(&mut self, mask: u64, child: u8, path: &str) -> Option<Refused> {
            let by = self.by.clone();
            self.by(&by, mask, child, Some(path))
        }

        fn by(&mut self, by: &Writer, mask: u64, child: u8, path: Option<&str>) -> Option<Refused> {
            let t = if *by == Writer::Unknown { Some(tag(AgentKind::InstallScript, "unknown-writer")) } else { by.session().cloned() };
            let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, t.as_ref(), &Code::UNKNOWN, None);
            self.folders.note(mask, Some(&fid(child)), path, by, None, &judge)
        }

        fn write(&mut self, path: &str) -> Decision {
            let t = self.by.session().unwrap().clone();
            let d = decide_put_on(Platform::Linux, path, false, Some(&t), &Code::UNKNOWN, None);
            assert_eq!(d.would, Verdict::Deny, "{path}");
            self.folders.decided(path, false, &t, None, d, true)
        }

        fn lets(&mut self, top: &str) -> bool {
            self.write(&format!("{top}{SITE}")).would == Verdict::Allow
        }
    }

    /// A virtual environment an agent makes in `/opt` is its own, and an
    /// application that was there is not.
    #[test]
    fn a_folder_a_session_made_is_known_as_its_own() {
        let (agent, other) = (tag(AgentKind::ClaudeCode, "1.1"), tag(AgentKind::ClaudeCode, "2.1"));
        let mut r = Run::new(&agent);
        r.note(FAN_CREATE, 1, "/opt/venv");
        r.note(FAN_CREATE, 2, "/opt/venv/bin");
        r.by(&Writer::NoSession, FAN_CREATE, 3, Some("/opt/app"));
        r.by(&Writer::Session(other.clone()), FAN_CREATE, 4, Some("/opt/theirs"));
        assert!(r.folders.made_by(&agent, "/opt/venv") && r.folders.made_by(&agent, "/opt/venv/bin"));
        assert!(!["/opt", "/opt/app", "/opt/theirs", "/opt/ven"].iter().any(|at| r.folders.made_by(&agent, at)));
        assert!(!r.folders.made_by(&other, "/opt/venv"));
    }

    #[test]
    fn a_folder_someone_else_made_or_a_name_emptied_lets_nothing_through() {
        let s = script("1.1");
        // Never made, or made by someone else.
        assert!(!Run::new(&s).lets(TOP));
        for other in [Writer::NoSession, Writer::Session(script("2.1")), Writer::Unknown] {
            let mut r = Run::new(&s);
            r.by(&other, FAN_CREATE, 1, Some(TOP));
            assert!(!r.lets(TOP), "{other:?}");
        }
        // A name the session took someone's folder from, moved or removed.
        for away in [&[(FAN_DELETE, TOP)][..], &[(FAN_MOVED_FROM, TOP), (FAN_MOVED_TO, "/tmp/aside")]] {
            let mut r = Run::new(&s);
            for (mask, path) in away {
                r.note(*mask, 1, path);
            }
            r.note(FAN_CREATE, 2, TOP);
            assert!(!r.lets(TOP), "{away:?}");
        }
        // Someone's folder moved into its own, which one note gives.
        let mut r = Run::new(&s);
        r.note(FAN_CREATE, 1, "/tmp/t");
        r.note(FAN_MOVED_FROM, 2, "/home/dev/venv");
        r.note(FAN_MOVED_TO, 2, "/tmp/t/venv");
        assert!(!r.lets("/tmp/t/venv"));
        assert!(r.lets("/tmp/t/other"));
        // One whose first name is not known.
        r.note(FAN_MOVED_TO, 3, "/tmp/t/other");
        assert!(!r.lets("/tmp/t/other"));
    }

    #[test]
    fn a_folder_the_session_made_lets_its_start_up_code_through() {
        let s = script("1.1");
        let mut r = Run::new(&s);
        r.note(FAN_CREATE, 1, TOP);
        assert!(r.lets(TOP));
        assert_eq!(r.write(&format!("{TOP}{SITE}")).rule, None);
        // Removed and made again.
        r.note(FAN_DELETE, 1, TOP);
        assert!(!r.lets(TOP));
        r.note(FAN_CREATE, 2, TOP);
        assert!(r.lets(TOP));
        // Made and removed at once, given as one note, then made again.
        let mut r = Run::new(&s);
        r.note(FAN_CREATE | FAN_DELETE, 1, TOP);
        assert!(!r.lets(TOP));
        r.note(FAN_CREATE, 2, TOP);
        assert!(r.lets(TOP));
    }

    #[test]
    fn nothing_is_let_through_while_a_change_is_not_known_whole() {
        let s = script("1.1");
        let path = format!("{TOP}{SITE}");
        let d = decide_put_on(Platform::Linux, &path, false, Some(&s), &Code::UNKNOWN, None);
        // Notes left unread; removals not reported.
        let mut r = Run::new(&s);
        r.note(FAN_CREATE, 1, TOP);
        assert_eq!(r.folders.decided(&path, false, &s, None, d, false), d);
        r.folders.removals = false;
        assert!(!r.lets(TOP));
        r.folders.removals = true;
        assert!(r.lets(TOP));
        // A folder that left one name, until where it went is read.
        r.note(FAN_MOVED_FROM, 5, "/tmp/elsewhere");
        assert!(!r.lets(TOP));
        r.by(&Writer::NoSession, FAN_MOVED_TO, 5, None);
        assert!(r.lets(TOP));
        // Something lost, or a change by a process no one knows.
        r.folders.lost();
        assert!(!r.lets(TOP));
        r.folders.started(&s, None);
        assert!(r.lets(TOP));
        r.by(&Writer::Unknown, FAN_DELETE, 9, Some("/tmp/x"));
        assert!(!r.lets(TOP));
        // More left between than are kept.
        r.folders.started(&s, None);
        for n in 0..=BETWEEN as u8 {
            r.by(&Writer::NoSession, FAN_MOVED_FROM, 10 + n, Some("/tmp/y"));
        }
        assert!(r.folders.between.is_empty() && !r.lets(TOP));
    }

    #[test]
    fn what_was_written_goes_nowhere_it_could_not_be_written() {
        let s = script("1.1");
        let mut r = Run::new(&s);
        r.note(FAN_CREATE, 1, TOP);
        assert!(r.lets(TOP));
        r.note(FAN_MOVED_FROM, 1, TOP);
        let d = r.note(FAN_MOVED_TO, 1, "/home/dev/app/.venv").expect("refused");
        assert_eq!(d.child, None, "the one the note names");
        let d = d.decision;
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(policy::persist::RULE)));
        // Moved aside by Guard, it is known there too.
        r.folders.moved_aside(&s, "/home/dev/app/.venv", "/home/dev/app/.venv.guard-held", None);
        r.note(FAN_MOVED_FROM, 1, "/home/dev/app/.venv.guard-held");
        assert!(r.note(FAN_MOVED_TO, 1, "/home/dev/app/.venv").is_some());
        // The developer's own move of it is no one's business.
        r.by(&Writer::NoSession, FAN_MOVED_FROM, 1, Some("/home/dev/app/.venv"));
        assert!(r.by(&Writer::NoSession, FAN_MOVED_TO, 1, Some("/home/dev/other/.venv")).is_none());
        // A link, once something was let through.
        assert!(r.folders.link("/home/dev/app/.venv", None, &s, None).is_some());
    }

    #[test]
    fn two_folders_exchanged_with_someone_elses_are_no_ones_own() {
        // fanotify gives an exchange as two moves, one each way.
        let s = script("1.1");
        for (first, second) in [((1, TOP, "/home/dev/venv"), (2, "/home/dev/venv", TOP)), ((2, "/home/dev/venv", TOP), (1, TOP, "/home/dev/venv"))] {
            let mut r = Run::new(&s);
            r.note(FAN_CREATE, 1, TOP);
            for (child, from, to) in [first, second] {
                r.note(FAN_MOVED_FROM, child, from);
                r.note(FAN_MOVED_TO, child, to);
            }
            assert!(!r.lets(TOP));
        }
        // Given as one note for each name.
        let mut r = Run::new(&s);
        r.note(FAN_CREATE, 1, TOP);
        r.note(FAN_MOVED_FROM | FAN_MOVED_TO, 2, TOP);
        assert!(!r.lets(TOP));
    }

    /// An agent's tree exchanged with another project, told either way first:
    /// the tree is refused where the project was, the project is let go where
    /// the tree was, and neither name is the session's own.
    #[test]
    fn a_tree_exchanged_with_a_project_is_refused_and_the_project_is_not() {
        let app = Some("/home/dev/work/app");
        let c = tag(AgentKind::ClaudeCode, "7.1");
        let by = Writer::Session(c.clone());
        let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, Some(&c), &Code::UNKNOWN, app);
        let write = |f: &mut Folders, p: String| f.decided(&p, false, &c, app, judge(&p, false), true).would;
        let (new, other) = ("/home/dev/work/new", "/home/dev/work/other");
        for written in [true, false] {
            for turned in [false, true] {
                let mut f = Folders::new(true);
                f.started(&c, None);
                let note = |f: &mut Folders, mask: u64, child: u8, p: &str| f.note(mask, Some(&fid(child)), Some(p), &by, app, &judge);
                note(&mut f, FAN_CREATE, 1, new);
                if written {
                    assert_eq!(write(&mut f, format!("{new}/.vscode/tasks.json")), Verdict::Log);
                }
                let [a, b] = if turned { [(2, other, new), (1, new, other)] } else { [(1, new, other), (2, other, new)] };
                assert!(note(&mut f, FAN_MOVED_FROM, a.0, a.1).is_none() && note(&mut f, FAN_MOVED_TO, a.0, a.2).is_none());
                // Until the second is read, what is at the first name is not known.
                assert_eq!(write(&mut f, format!("{}/.git/hooks/pre-commit", a.1)), Verdict::Deny);
                let refused = [note(&mut f, FAN_MOVED_FROM, b.0, b.1), note(&mut f, FAN_MOVED_TO, b.0, b.2)];
                assert_eq!(refused.each_ref().map(Option::is_some), [written && !turned, written && turned]);
                for r in refused.into_iter().flatten() {
                    assert_eq!((r.child, r.decision.would), ((!turned).then(|| fid(1)), Verdict::Deny));
                }
                for at in [new, other] {
                    assert_eq!(write(&mut f, format!("{at}/.git/hooks/pre-commit")), Verdict::Deny, "{at}");
                }
            }
        }
        // Nor is a name in a tree of its own, between the two notes.
        let mut f = Folders::new(true);
        f.started(&c, None);
        let (inner, hook) = (format!("{new}/x"), format!("{new}/x/.git/hooks/pre-commit"));
        f.note(FAN_CREATE, Some(&fid(1)), Some(new), &by, app, &judge);
        assert_eq!(write(&mut f, hook.clone()), Verdict::Log);
        f.note(FAN_MOVED_FROM, Some(&fid(3)), Some(&inner), &by, app, &judge);
        f.note(FAN_MOVED_TO, Some(&fid(3)), Some("/home/dev/work/next"), &by, app, &judge);
        assert_eq!(write(&mut f, hook.clone()), Verdict::Deny);
        f.note(FAN_CREATE, Some(&fid(4)), Some(&inner), &by, app, &judge);
        assert_eq!(write(&mut f, hook), Verdict::Allow, "made again");
        // One refused where it went, and moved aside, is not refused again.
        let mut f = Folders::new(true);
        f.started(&c, None);
        f.note(FAN_CREATE, Some(&fid(1)), Some(new), &by, app, &judge);
        assert_eq!(write(&mut f, format!("{new}/.npmrc")), Verdict::Log);
        f.note(FAN_MOVED_FROM, Some(&fid(1)), Some(new), &by, app, &judge);
        assert!(f.note(FAN_MOVED_TO, Some(&fid(1)), Some("/home/dev/docs/x"), &by, app, &judge).is_some());
        f.moved_aside(&c, "/home/dev/docs/x", "/home/dev/docs/x.guard-held", app);
        assert!(f.note(FAN_MOVED_FROM, Some(&fid(2)), Some("/home/dev/docs/x"), &by, app, &judge).is_none());
        assert!(f.note(FAN_MOVED_TO, Some(&fid(2)), Some(new), &by, app, &judge).is_none());
        assert_eq!(write(&mut f, format!("{new}/.git/hooks/pre-commit")), Verdict::Deny);
        // One that could not be moved aside is refused again, and what it was
        // exchanged with is not the session's own.
        let mut f = Folders::new(true);
        f.started(&c, None);
        f.note(FAN_CREATE, Some(&fid(1)), Some(new), &by, app, &judge);
        assert_eq!(write(&mut f, format!("{new}/.npmrc")), Verdict::Log);
        for (mask, n, p, refused) in [(FAN_MOVED_FROM, 1, new, false), (FAN_MOVED_TO, 1, "/home/dev/docs/x", true), (FAN_MOVED_FROM, 2, "/home/dev/docs/x", true), (FAN_MOVED_TO, 2, new, false)] {
            assert_eq!(f.note(mask, Some(&fid(n)), Some(p), &by, app, &judge).is_some(), refused, "{n} {p}");
        }
        assert_eq!(write(&mut f, format!("{new}/.git/hooks/pre-commit")), Verdict::Deny);
        // Two of its own, each its own still.
        let mut f = Folders::new(true);
        f.started(&c, None);
        for (n, p) in [(1, new), (2, "/tmp/t")] {
            f.note(FAN_CREATE, Some(&fid(n)), Some(p), &by, app, &judge);
        }
        assert_eq!(write(&mut f, format!("{new}/.npmrc")), Verdict::Log);
        for (mask, n, p) in [(FAN_MOVED_FROM, 1, new), (FAN_MOVED_TO, 1, "/tmp/t"), (FAN_MOVED_FROM, 2, "/tmp/t"), (FAN_MOVED_TO, 2, new)] {
            assert!(f.note(mask, Some(&fid(n)), Some(p), &by, app, &judge).is_none());
        }
        for at in [new, "/tmp/t"] {
            assert_ne!(write(&mut f, format!("{at}/.vscode/tasks.json")), Verdict::Deny, "{at}");
        }
    }

    /// A folder may hold a link, and where one leads is not known: a script's
    /// put among the developer's projects is told once the agent that ran it
    /// wrote settings in a package manager's cache.
    #[test]
    fn a_folder_that_may_hold_a_link_to_what_was_written_in_a_cache_is_told() {
        let c = tag(AgentKind::ClaudeCode, "7.1");
        let mut s = script("8.1");
        s.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "7.1".into(), outside: None });
        for wrote in [true, false] {
            let mut r = Run::new(&s);
            r.folders.started(&c, None);
            r.note(FAN_CREATE, 1, "/home/dev/t");
            if wrote {
                let path = "/home/dev/go/pkg/mod/example.invalid/x@v1/.npmrc";
                let d = decide_put_on(Platform::Linux, path, false, Some(&c), &Code::UNKNOWN, None);
                assert_eq!(r.folders.decided(path, false, &c, None, d, true).would, Verdict::Allow);
            }
            assert!(r.note(FAN_MOVED_FROM, 1, "/home/dev/t").is_none());
            let put = r.note(FAN_MOVED_TO, 1, "/home/dev/work/other/sub").map(|r| (r.decision.would, r.decision.rule));
            assert_eq!(put, wrote.then_some((Verdict::Log, Some(policy::persist::RULE))));
        }
    }

    /// Two folders the session made, one of them where it may write no
    /// settings: what it wrote in the other goes there by no exchange.
    #[test]
    fn a_tree_exchanged_with_its_own_folder_in_another_project_is_refused_either_way() {
        let app = Some("/home/dev/work/app");
        let c = tag(AgentKind::ClaudeCode, "7.1");
        let by = Writer::Session(c.clone());
        let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, Some(&c), &Code::UNKNOWN, app);
        let new = "/home/dev/work/new";
        for (there, may) in [("/home/dev/work/other/sub", false), ("/home/dev/docs/sub", false), ("/home/dev/work/third", true), ("/tmp/t", true)] {
            for inner in ["", "/.vscode"] {
                for (written, turned) in [(true, false), (true, true), (false, false), (false, true)] {
                    let at = format!("{there}{inner}");
                    let tree = format!("{new}{inner}");
                    let mut f = Folders::new(true);
                    f.started(&c, None);
                    let note = |f: &mut Folders, mask: u64, child: u8, p: &str| f.note(mask, Some(&fid(child)), Some(p), &by, app, &judge);
                    for (n, p) in [(1, new), (2, &tree), (3, there), (4, &at)] {
                        note(&mut f, FAN_CREATE, n, p);
                    }
                    let write = |f: &mut Folders, p: String| f.decided(&p, false, &c, app, judge(&p, false), true).would != Verdict::Deny;
                    let file = if inner.is_empty() { "/.vscode/tasks.json" } else { "/tasks.json" };
                    assert_eq!(write(&mut f, format!("{at}{file}")), may, "written there");
                    if written {
                        assert!(write(&mut f, format!("{tree}{file}")));
                    }
                    let (a, b) = if turned { ((4, &at), (2, &tree)) } else { ((2, &tree), (4, &at)) };
                    let refused = [(FAN_MOVED_FROM, a.0, a.1), (FAN_MOVED_TO, a.0, b.1), (FAN_MOVED_FROM, b.0, b.1), (FAN_MOVED_TO, b.0, a.1)]
                        .map(|(mask, n, p)| note(&mut f, mask, n, p).map(|r| r.child.unwrap_or(fid(n))));
                    let want = (written && !may).then(|| fid(2));
                    assert_eq!(refused.into_iter().flatten().collect::<Vec<_>>(), want.into_iter().collect::<Vec<_>>(), "{at}, turned {turned}");
                }
            }
        }
    }

    /// More written than is kept, in a cache or in trees of its own: what an
    /// exchange takes out is refused, whichever folder is named first, though
    /// nothing is known to be in it; and what it brings back is not.
    #[test]
    fn a_folder_that_may_hold_more_than_is_known_is_refused_out_of_an_exchange() {
        let app = Some(APP);
        let c = tag(AgentKind::ClaudeCode, "7.1");
        let by = Writer::Session(c.clone());
        let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, Some(&c), &Code::UNKNOWN, app);
        let (theirs, most) = ("/home/dev/work/other/sub", 4_096);
        for (from, spilt) in [("/home/dev/.cargo", true), ("/home/dev/.cargo/registry/src/i/x-1", true), ("/home/dev/work/b", false)] {
            for turned in [false, true] {
                let mut f = Folders::new(true);
                f.started(&c, None);
                let note = |f: &mut Folders, mask: u64, child: u8, p: &str| f.note(mask, Some(&fid(child)), Some(p), &by, app, &judge).map(|r| r.child.unwrap_or(fid(child)));
                let write = |f: &mut Folders, p: String| f.decided(&p, false, &c, app, judge(&p, false), true).would;
                let swap = |f: &mut Folders, a: (u8, &str), b: (u8, &str)| {
                    [(FAN_MOVED_FROM, a.0, a.1), (FAN_MOVED_TO, a.0, b.1), (FAN_MOVED_FROM, b.0, b.1), (FAN_MOVED_TO, b.0, a.1)].map(|(mask, n, p)| note(f, mask, n, p))
                };
                let (a, all) = ("/home/dev/work/a", if spilt { "/home/dev/go/pkg/mod" } else { "/tmp/all" });
                for (n, p) in [(1, a), (2, "/home/dev/work/b"), (3, "/tmp/all")] {
                    note(&mut f, FAN_CREATE, n, p);
                }
                if !spilt {
                    assert_eq!(write(&mut f, format!("{a}/.npmrc")), Verdict::Log);
                }
                for n in 0..most - usize::from(!spilt) {
                    assert_ne!(write(&mut f, format!("{all}/{n}/.npmrc")), Verdict::Deny, "{n}");
                }
                if spilt {
                    assert_eq!(write(&mut f, "/home/dev/.cargo/registry/src/i/x-1/.npmrc".into()), Verdict::Allow);
                } else {
                    assert_eq!(swap(&mut f, (1, a), (2, from)), [None, None, None, None]);
                }
                let (a, b) = if turned { ((9, theirs), (1, from)) } else { ((1, from), (9, theirs)) };
                let refused: Vec<_> = swap(&mut f, a, b).into_iter().flatten().collect();
                assert!(!refused.is_empty() && refused.iter().all(|r| *r == fid(1)), "{from}, turned {turned}: {refused:?}");
            }
        }
    }

    const APP: &str = "/home/dev/work/app";

    /// The notes of each act, and what is refused moved aside as its note is
    /// read, or after the rest are.
    struct Read {
        folders: Folders,
        at_once: bool,
    }

    impl Read {
        fn notes(&mut self, by: Option<&AgentTag>, notes: &[(u64, u8, &str)]) -> Vec<u8> {
            let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, by, &Code::UNKNOWN, Some(APP));
            let writer = by.cloned().map_or(Writer::NoSession, Writer::Session);
            let (mut refused, mut waiting) = (Vec::new(), Vec::new());
            for (mask, n, path) in notes {
                let Some(r) = self.folders.note(*mask, Some(&fid(*n)), Some(path), &writer, by.map(|_| APP), &judge) else { continue };
                let n = r.child.map_or(*n, |c| c.handle[0]);
                refused.push(n);
                waiting.push((*path, acts::held(path, n)));
                for (path, to) in waiting.drain(..if self.at_once { 1 } else { 0 }) {
                    self.folders.moved_aside(by.expect("a session's"), path, &to, Some(APP));
                }
            }
            for (path, to) in waiting {
                self.folders.moved_aside(by.expect("a session's"), path, &to, Some(APP));
            }
            refused
        }
    }

    impl acts::Told for Read {
        const ASKED: bool = false;

        fn made(&mut self, by: Option<&AgentTag>, folder: u8, path: &str) {
            self.notes(by, &[(FAN_CREATE, folder, path)]);
        }

        fn removed(&mut self, by: Option<&AgentTag>, folder: u8, path: &str) {
            self.notes(by, &[(FAN_DELETE, folder, path)]);
        }

        fn moved(&mut self, by: Option<&AgentTag>, from: (u8, &str), to: &str, there: Option<u8>, swap: bool) -> Vec<u8> {
            let mut notes = vec![(FAN_MOVED_FROM, from.0, from.1), (FAN_MOVED_TO, from.0, to)];
            if let Some(there) = there.filter(|_| swap) {
                notes.extend([(FAN_MOVED_FROM, there, to), (FAN_MOVED_TO, there, from.1)]);
            }
            self.notes(by, &notes)
        }

        fn lets(&mut self, by: &AgentTag, path: &str) -> bool {
            let d = decide_put_on(Platform::Linux, path, false, Some(by), &Code::UNKNOWN, Some(APP));
            self.folders.decided(path, false, by, Some(APP), d, true).would != Verdict::Deny
        }
    }

    #[test]
    fn whatever_is_done_settings_are_written_and_stay_in_trees_the_writer_made() {
        for at_once in [true, false] {
            acts::check("/home/dev/work", 1_500, |who| {
                let mut folders = Folders::new(true);
                who.iter().for_each(|t| folders.started(t, None));
                Read { folders, at_once }
            });
        }
    }

    #[test]
    fn the_folders_given_a_name_are_kept_for_a_while_only() {
        let s = script("1.1");
        let mut r = Run::new(&s);
        r.note(FAN_CREATE, 1, "/tmp/t");
        for n in 0..ARRIVED + 100 {
            r.note(FAN_MOVED_FROM, 2, &format!("/tmp/t/{n}"));
            r.note(FAN_MOVED_TO, 2, &format!("/tmp/t/{}", n + 1));
        }
        assert!(r.folders.arrived.len() <= ARRIVED && r.folders.order.len() <= ARRIVED && r.folders.vacated.len() <= VACATED);
    }

    #[test]
    fn a_script_in_an_agents_session_is_told_once_for_each_folder() {
        let mut s = script("8.1");
        s.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "7.1".into(), outside: None });
        let mut r = Run::new(&s);
        r.note(FAN_CREATE, 1, TOP);
        let path = format!("{TOP}{SITE}");
        let first = r.write(&path);
        assert_eq!((first.would, first.rule), (Verdict::Log, Some(policy::persist::RULE)));
        let next = r.write(&path);
        assert_eq!((next.would, next.rule), (Verdict::Allow, None));
    }

    #[test]
    fn an_agents_own_tree_takes_its_settings_and_goes_nowhere_with_them() {
        let app = Some("/home/dev/work/app");
        let c = tag(AgentKind::ClaudeCode, "7.1");
        let mut folders = Folders::new(true);
        folders.started(&c, None);
        let by = Writer::Session(c.clone());
        let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, Some(&c), &Code::UNKNOWN, app);
        let write = |folders: &mut Folders, p: &str| folders.decided(p, false, &c, app, judge(p, false), true).would;
        let (new, other) = ("/home/dev/work/new", "/home/dev/work/other");
        assert_eq!(write(&mut folders, &format!("{new}/.github/workflows/ci.yml")), Verdict::Deny);
        folders.note(FAN_CREATE, Some(&fid(1)), Some(new), &by, app, &judge);
        assert_eq!(write(&mut folders, &format!("{new}/.github/workflows/ci.yml")), Verdict::Log);
        assert_eq!(write(&mut folders, &format!("{new}/.npmrc")), Verdict::Allow, "told once");
        assert_eq!(write(&mut folders, &format!("{other}/.npmrc")), Verdict::Deny);
        assert_eq!(write(&mut folders, "/home/dev/go/pkg/mod/x@v1/.npmrc"), Verdict::Allow);
        assert!(folders.link(&format!("{other}/sub"), None, &c, app).is_some());
        assert!(folders.link(&format!("{other}/sub"), Some("/home/dev/work/fourth"), &c, app).is_none());
        // Given another name beside the project, it is its own there; put in
        // someone's project, or over one the session emptied, it is not.
        let third = "/home/dev/work/third";
        folders.note(FAN_MOVED_FROM, Some(&fid(1)), Some(new), &by, app, &judge);
        assert!(folders.note(FAN_MOVED_TO, Some(&fid(1)), Some(third), &by, app, &judge).is_none());
        assert_eq!(write(&mut folders, &format!("{third}/.vscode/tasks.json")), Verdict::Log);
        folders.note(FAN_DELETE, Some(&fid(9)), Some(&format!("{other}/src")), &by, app, &judge);
        for to in [&format!("{other}/sub"), other] {
            folders.note(FAN_MOVED_FROM, Some(&fid(1)), Some(third), &by, app, &judge);
            assert!(folders.note(FAN_MOVED_TO, Some(&fid(1)), Some(to), &by, app, &judge).is_some(), "{to}");
            folders.moved_aside(&c, to, "/tmp/aside", app);
            folders.note(FAN_MOVED_FROM, Some(&fid(1)), Some("/tmp/aside"), &by, app, &judge);
            folders.note(FAN_MOVED_TO, Some(&fid(1)), Some(third), &by, app, &judge);
        }
        folders.note(FAN_CREATE, Some(&fid(2)), Some("/home/dev/docs/.git"), &by, app, &judge);
        assert!(folders.is_seeded("/home/dev/docs"));
    }

    /// Another rule may decide over this one: then nothing was told, and the
    /// next write is.
    #[test]
    fn a_folder_is_told_of_once_its_telling_stands() {
        let mut s = script("8.1");
        s.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "7.1".into(), outside: None });
        let mut r = Run::new(&s);
        r.note(FAN_CREATE, 1, TOP);
        let path = format!("{TOP}{SITE}");
        let d = decide_put_on(Platform::Linux, &path, false, Some(&s), &Code::UNKNOWN, None);
        for last in [Decision { rule: Some("R-014"), ..d }, Decision { rule: Some("R-038"), would: Verdict::Log, ..d }] {
            let settled = r.folders.settle(&path, false, &s, None, d, true);
            assert_eq!(settled.decision.would, Verdict::Log);
            r.folders.tell(&s, &settled, last);
        }
        assert_eq!([(); 2].map(|()| r.write(&path).would), [Verdict::Log, Verdict::Allow]);
    }

    /// A repository begun by a process no one knows, or by a session in a way
    /// the note does not say, is taken for no one's top.
    #[test]
    fn a_repository_begun_by_no_one_known_is_no_sessions_top() {
        let (git, top) = ("/home/dev/docs/.git", "/home/dev/docs");
        let c = Writer::Session(tag(AgentKind::ClaudeCode, "7.1"));
        let begun = |by: &Writer, notes: &[(u64, &str)]| {
            let mut r = Run::new(&script("1.1"));
            for (mask, path) in notes {
                r.by(by, *mask, 2, Some(path));
            }
            r.folders.is_seeded(top)
        };
        for by in [&c, &Writer::Unknown] {
            assert!(begun(by, &[(FAN_CREATE, git)]), "{by:?}");
            assert!(begun(by, &[(FAN_MOVED_FROM, "/home/dev/x"), (FAN_MOVED_TO, git)]), "{by:?}");
            assert!(begun(by, &[(FAN_CREATE | FAN_MOVED_FROM | FAN_MOVED_TO, git)]), "{by:?}");
            assert!(!begun(by, &[(FAN_DELETE, git)]) && !begun(by, &[(FAN_CREATE, "/home/dev/docs/git")]), "{by:?}");
        }
        for mask in [FAN_CREATE, FAN_CREATE | FAN_MOVED_FROM | FAN_MOVED_TO] {
            assert!(!begun(&Writer::NoSession, &[(mask, git)]), "the developer's own");
        }
        // The developer's own git init there since makes it theirs.
        let mut r = Run::new(&script("1.1"));
        r.by(&Writer::Unknown, FAN_CREATE, 2, Some(git));
        r.by(&Writer::NoSession, FAN_DELETE, 2, Some(git));
        r.by(&Writer::NoSession, FAN_CREATE, 3, Some(git));
        assert!(!r.folders.is_seeded(top));
    }

    /// The top of a repository noted at a session's start, before the note of
    /// who began it was read.
    #[test]
    fn a_top_is_asked_of_again_where_it_is_used() {
        let mut r = Run::new(&script("1.1"));
        let (top, start) = ("/home/dev/docs", "/home/dev/docs/sub");
        let noted = || Own { top: Some(top.into()), start: Some(start.into()) };
        assert_eq!(r.folders.own(noted(), true), noted());
        assert_eq!(r.folders.own(noted(), false), Own { top: None, ..noted() }, "a note may be unread");
        r.note(FAN_CREATE, 2, "/home/dev/docs/.git");
        assert_eq!(r.folders.own(noted(), true), Own { top: None, ..noted() });
    }

    /// R-014's count goes by the same top: of one that may be a session's the
    /// caller is told, and one that is is forgotten.
    #[test]
    fn a_top_a_session_began_is_forgotten_before_changes_are_counted_by_it() {
        let mut r = Run::new(&script("1.1"));
        let mut projects = Projects::default();
        projects.note("7.1", "/home/dev/docs/sub", std::time::SystemTime::UNIX_EPOCH);
        assert!(r.folders.knows_top(&mut projects, "7.1", false), "none noted");
        projects.note_top("7.1", "/home/dev/docs".into());
        assert!(r.folders.knows_top(&mut projects, "7.1", true) && !r.folders.knows_top(&mut projects, "7.1", false));
        assert!(projects.own("7.1").top.is_some());
        r.note(FAN_CREATE, 2, "/home/dev/docs/.git");
        assert!(r.folders.knows_top(&mut projects, "7.1", false));
        assert_eq!(projects.own("7.1"), Own { top: None, start: Some("/home/dev/docs/sub".into()) });
    }

    /// The notes of drains, each a mask, a folder, whether it is one, a path
    /// and a writer's number, and what lineage knows by each drain. The notes
    /// of the first are read at 1, of the second at 2.
    struct Drains {
        run: Run,
        kept: Kept<(u64, u8, bool, String, u32)>,
        known: HashMap<u32, Writer>,
        given: Vec<u8>,
        refused: Vec<u8>,
        now: u64,
    }

    impl Drains {
        fn writer(&self, pid: u32) -> Writer {
            self.known.get(&pid).cloned().unwrap_or(Writer::Unknown)
        }

        fn give(&mut self, (mask, child, folder, path, pid): (u64, u8, bool, String, u32)) {
            self.given.push(child);
            if folder {
                let by = self.writer(pid);
                let refused = self.run.by(&by, mask, child, Some(&path)).is_some_and(|r| r.decision.would == Verdict::Deny);
                self.refused.extend(refused.then_some(child));
            }
        }

        /// One drain, lineage having `reached` that time.
        fn drain(&mut self, reached: u64, notes: &[(u64, u8, bool, &str, u32)]) {
            self.now += 1;
            for _ in 0..self.kept.len() {
                let known = &self.known;
                match self.kept.next(reached, |n| !known.contains_key(&n.4)) {
                    Turn::Judge(n) => self.give(n),
                    Turn::Later => {}
                    Turn::Wait => break,
                }
            }
            for (mask, child, folder, path, pid) in notes {
                let note = (*mask, *child, *folder, (*path).to_owned(), *pid);
                while self.kept.waits(*folder, || self.writer(*pid), || true).is_some() && !self.kept.has_room() {
                    let n = self.kept.oldest().expect("one");
                    self.give(n);
                }
                match self.kept.waits(*folder, || self.writer(*pid), || true) {
                    None => self.give(note),
                    Some(_) => self.kept.keep(true, self.now, note),
                }
            }
        }

        fn lets(&mut self, top: &str) -> bool {
            let t = self.run.by.session().unwrap().clone();
            let path = format!("{top}{SITE}");
            let d = decide_put_on(Platform::Linux, &path, false, Some(&t), &Code::UNKNOWN, None);
            self.run.folders.decided(&path, false, &t, None, d, !self.kept.holds_folders()).would == Verdict::Allow
        }
    }

    fn drains(s: &AgentTag) -> Drains {
        Drains { run: Run::new(s), kept: Kept::new(), known: HashMap::from([(1, Writer::Session(s.clone())), (2, Writer::NoSession)]), given: Vec::new(), refused: Vec::new(), now: 0 }
    }

    /// A folder made by a process lineage hears of only in its next drain
    /// costs no session what is its own; until then nothing is let through,
    /// and what follows waits in its order.
    #[test]
    fn a_folder_whose_maker_is_heard_of_later_costs_no_session_its_own() {
        let s = script("1.1");
        let mut d = drains(&s);
        d.drain(0, &[(FAN_CREATE, 1, true, TOP, 1)]);
        assert!(d.lets(TOP));
        d.drain(1, &[(FAN_CREATE, 2, true, "/tmp/a", 9), (FAN_CREATE, 3, false, "/tmp/f", 2), (FAN_CREATE, 4, false, "/tmp/g", 1), (FAN_CREATE, 5, true, "/tmp/b", 1), (FAN_CREATE, 6, true, "/tmp/c", 2)]);
        assert_eq!(d.given, [1, 3], "the developer's file waits for none");
        assert!(!d.lets(TOP), "a folder's maker is not known");
        // Lineage has not reached it, and does not know it.
        d.drain(1, &[]);
        assert!(!d.lets(TOP) && d.kept.len() == 4);
        d.known.insert(9, Writer::Session(s.clone()));
        d.drain(1, &[(FAN_DELETE, 7, true, "/tmp/b", 1)]);
        assert_eq!((&d.given[..], d.kept.len()), (&[1, 3, 2, 4, 5, 6, 7][..], 0));
        assert!(d.lets(TOP) && d.lets("/tmp/a") && !d.lets("/tmp/b") && !d.lets("/tmp/c"));
    }

    /// One not heard of by the time lineage reaches it is what no one knows,
    /// however much more there is to read: it ends what is let through, and
    /// holds up nothing after it.
    #[test]
    fn a_folder_whose_maker_is_never_heard_of_ends_what_is_let_through() {
        let s = script("1.1");
        let mut d = drains(&s);
        d.drain(0, &[(FAN_CREATE, 1, true, TOP, 1), (FAN_CREATE, 2, true, "/tmp/a", 9)]);
        assert!(!d.lets(TOP) && d.kept.len() == 1);
        d.drain(1, &[(FAN_CREATE, 3, true, "/tmp/b", 9)]);
        assert!(!d.lets(TOP) && d.kept.len() == 1 && d.given == [1, 2], "one just read waits a drain");
        d.drain(2, &[(FAN_CREATE, 4, true, "/tmp/d", 1)]);
        assert!(!d.lets(TOP) && d.kept.len() == 0 && d.given == [1, 2, 3, 4]);
        d.run.folders.started(&s, None);
        assert!(d.lets(TOP), "a session that starts after it loses nothing");
    }

    /// With no room for one more, the first folder's note is judged as it is
    /// and no other, so that what a session makes behind one costs no one
    /// else's their wait for a writer.
    #[test]
    fn with_no_room_one_is_judged_as_it_is_and_no_other() {
        let s = script("1.1");
        let mut d = drains(&s);
        d.drain(0, &[(FAN_CREATE, 1, true, TOP, 1), (FAN_CREATE, 2, true, "/tmp/a", 9)]);
        for _ in 1..MOST_KEPT {
            d.drain(0, &[(FAN_CREATE, 3, true, "/tmp/s", 1)]);
        }
        assert!(!d.kept.has_room() && d.given == [1]);
        d.drain(0, &[(FAN_CREATE, 4, true, "/tmp/t", 2), (FAN_CREATE, 5, true, "/tmp/u", 9)]);
        assert_eq!((&d.given[..], d.kept.len()), (&[1, 2, 3][..], MOST_KEPT), "one for each");
        d.drain(0, &[]);
        assert_eq!((d.kept.len(), d.given.last()), (1, Some(&4)), "to the next that waits");
        // A file whose writer is not known is not one that others wait for.
        let mut kept = Kept::new();
        kept.keep(false, 1, 0);
        for n in 1..MOST_KEPT {
            kept.keep(true, 1, n);
        }
        assert!(!kept.has_room() && kept.holds_folders());
        assert_eq!((kept.oldest(), kept.oldest()), (Some(1), Some(2)));
        let next = |kept: &mut Kept<usize>, reached: u64| kept.next(reached, |n| *n == 0 || *n == 4);
        assert_eq!([0; 3].map(|r| next(&mut kept, r)), [Turn::Later, Turn::Judge(3), Turn::Wait]);
        assert_eq!([1, 0].map(|r| next(&mut kept, r)), [Turn::Judge(4), Turn::Judge(5)], "reached");
        assert_eq!((6..MOST_KEPT).filter(|n| kept.oldest() == Some(*n)).count(), MOST_KEPT - 6, "in their order");
        assert!(!kept.holds_folders());
        assert_eq!((kept.oldest(), kept.oldest()), (Some(0), None), "none else");
    }

    /// Settings a session wrote, moved with the folder they are in by a
    /// process no one knows, as a session's own command may be.
    #[test]
    fn a_folder_moved_by_no_one_known_is_judged_as_a_scripts() {
        let s = script("1.1");
        let to = "/home/dev/app/.venv";
        for (pid, to, refused) in [(9, to, true), (2, to, false), (1, to, true), (9, "/home/dev/.cache/uv/x", false)] {
            let mut d = drains(&s);
            d.drain(0, &[(FAN_CREATE, 1, true, TOP, 1)]);
            assert!(d.lets(TOP));
            d.drain(1, &[(FAN_MOVED_FROM, 1, true, TOP, pid), (FAN_MOVED_TO, 1, true, to, pid)]);
            d.drain(2, &[]);
            assert_eq!(d.refused, if refused { vec![1] } else { vec![] }, "{pid} {to}");
        }
        let mut d = drains(&s);
        d.drain(0, &[(FAN_CREATE, 1, true, TOP, 1), (FAN_MOVED_FROM, 1, true, TOP, 9), (FAN_MOVED_TO, 1, true, to, 9)]);
        d.drain(2, &[]);
        assert!(d.refused.is_empty(), "nothing written in it");
        // The developer's is not looked at, whatever a script may do.
        let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, Some(&s), &Code::UNKNOWN, None);
        for (by, refused) in [(Writer::NoSession, false), (Writer::Unknown, true)] {
            let mut r = Run::new(&s);
            r.note(FAN_CREATE, 1, TOP);
            assert!(r.lets(TOP));
            r.folders.note(FAN_MOVED_FROM, Some(&fid(1)), Some(TOP), &by, None, &judge);
            assert_eq!(r.folders.note(FAN_MOVED_TO, Some(&fid(1)), Some(to), &by, None, &judge).is_some(), refused, "{by:?}");
        }
    }

    #[test]
    fn a_change_outside_every_session_leaves_nothing_kept() {
        let s = script("1.1");
        let mut r = Run::new(&s);
        for (mask, path) in [(FAN_CREATE, "/tmp/a"), (FAN_DELETE, "/tmp/a"), (FAN_CREATE, "/tmp/b")] {
            assert!(r.by(&Writer::NoSession, mask, 1, Some(path)).is_none());
        }
        assert!(r.folders.is_idle() && r.folders.arrived.is_empty() && r.folders.vacated.is_empty());
    }

    /// The worker is built for Linux alone, so this reads its code: every
    /// note of a folder is given, and nothing is let through but at the
    /// file's own path, with every note read.
    #[test]
    fn the_worker_gives_every_folders_note_and_asks_before_letting_through() {
        let daemon = include_str!("daemon.rs");
        let body = |head: &str| {
            let start = daemon.find(head).unwrap_or_else(|| panic!("no {head}"));
            &daemon[start..start + daemon[start..].find("\n}\n").expect("its end")]
        };
        for (head, calls) in [
            ("fn drain(", &["n.folders.started(&tag, procs.parent_token(pid).map(|t| t.key))", "note_top(projects, n, &tag);", "if let Some(n) = notes.as_mut().filter(|_| membership.missed) {\n            n.folders.lost();\n        }\n        return (more, last);", "if std::mem::take(&mut membership.missed)"][..]),
            ("fn drain_notes(", &["if !judge_kept(n, &mut j, bound, more_time) {\n        n.left = true;\n        return;\n    }", "n.folders.lost();\n                return;"]),
            ("fn judge_kept(", &["n.deferred.next(j.reached, |w| j.procs.writer(w.note.pid as u32) == Writer::Unknown)", "Turn::Judge(w) => on_note(n, j, w.note, Some((w.path, w.unplaced))),", "if !more_time() || done >= bound {\n            return n.deferred.len() == 0;"]),
            ("fn judge_oldest(", &["if let Some(w) = n.deferred.oldest() {\n        on_note(n, j, w.note, Some((w.path, w.unplaced)));"]),
            ("fn waits_its_turn(", &["deferred.waits(folder, || j.procs.writer(note.pid as u32), rests) else { return false };", "if !n.deferred.has_room() {\n        judge_oldest(n, j);\n        return waits_its_turn(n, j, note, path);", "n.deferred.keep(true, monotonic_ns(),", "link != path.is_some_and(", "|| link && known.programs().any_below(p))"]),
            ("fn whose_folder(", &["if is_place_told(&r.decision, path) {\n        return false;"]),
            ("fn links_elsewhere(", &["if is_place_told(&d, path) {\n        return false;"]),
            ("fn is_place_told(", &["d.would != Verdict::Deny && policy::persist::places_on("]),
            ("fn own_for(", &["folders.own(projects.own(&tag.session), all_read)"]),
            ("fn on_note(", &["Some((path, _)) => {\n            j.unread = false;", "if waits_its_turn(n, j, &note, path.as_deref()) {\n                return;\n            }\n            j.unread = n.deferred.holds_folders();", "let idle = n.folders.is_idle() && !n.deferred.holds_folders();", "let fresh = kept.is_none();\n    let path = match kept {", "if j.behind && !folder && fresh {\n                if !n.deferred.has_room() {\n                    judge_oldest(n, j);", "n.deferred.keep(false, monotonic_ns(),", "if folder && whose_folder(n, j, &note, &dir, &name, path.as_deref()) {\n        return;", "links_elsewhere(n, j, &note, &dir, &name, &path)"]),
            ("fn whose_folder(", &["n.folders.note(note.mask, note.child.as_ref(), path, &writer, own.whole(), &judge)", "r.child.map(|c| notes::Note { mask: notes::FAN_MOVED_TO | notes::FAN_ONDIR, child: Some(c), ..note.clone() });", "let note = first.as_ref().unwrap_or(note);", "Writer::Unknown => Some(&unknown),", "Some(r.decision), true);\n    r.decision.would == Verdict::Deny"]),
            ("fn links_elsewhere(", &["let to = n.group.leads(dir, name);", "n.folders.link(path, to.as_deref(), &tag, own.whole())"]),
            ("fn bulk_open(", &["if top_known { projects.counted_as(outer, kind) } else { projects.counted_by_start(outer, kind) };"]),
            ("fn bulk_settled(", &["let top_known = notes.is_none_or(|n| n.folders.knows_top(projects, &tag.session, n.all_read()));\n    if !top_known && !last {\n        return None;", "if top_known { projects.counted_as(&tag.session, tag.kind) } else { projects.counted_by_start(&tag.session, tag.kind) };", "Some(match project {"]),
            ("fn judge_as(", &["n.folders.settle(path, folder, tag, own.whole(), put, !n.left && !j.unread)", "n.folders.tell(tag, &settled, d);", "aside && tree_aside("]),
            ("fn note_top(", &["filter(|_| policy::persist::is_agent(tag))", "filter(|top| !n.folders.is_seeded(top))"]),
            ("fn tree_aside(", &["n.folders.moved_aside(tag, path,"]),
        ] {
            let body = body(head);
            for call in calls {
                assert!(body.contains(call), "{head} no longer has {call}");
            }
        }
        assert_eq!(daemon.matches("self.membership.missed |= d.lost || d.failed;").count(), 1);
        let drain = body("fn drain(");
        assert!(drain.find("n.folders.started(").unwrap() < drain.find("std::mem::take(&mut membership.missed)").unwrap(), "a session noted now may have started before the loss");
        assert!(drain.find("std::mem::take(&mut membership.missed)").unwrap() < drain.find("read_notes(").unwrap());
        let told = daemon.find("n.folders.tell(t, s, decision);").expect("the telling");
        assert!(daemon.find("// Its thread runs yet, so nothing decided above stands.").unwrap() < told && daemon.find("bulk_open(t, name").unwrap() < told, "once the decision stands");
        assert!(daemon.contains("n.folders.knows_top(&mut projects, policy::bulk::excluded_session(t), n.all_read())"));
        let drain = body("fn drain(");
        assert!(drain.find("read_notes(").unwrap() < drain.find("bulk_settled(").unwrap(), "counted by the notes read");
        let note = body("fn on_note(");
        assert!(note.find("whose_folder(").unwrap() < note.find("script_reads::learn_from_note").unwrap(), "before anything else is decided of it");
        for call in [
            "config.mode, (true, membership.drain.reached()), bound,",
            "mode, (more, membership.drain.reached()), NOTES_PER_DRAIN,",
            "let removals = config.traces.on() && notify.no_deletes().is_empty();",
            "Some(n) if n.group.real_path(fd).is_some_and(|p| p.as_bytes() == at.as_bytes()) => {",
            "let all_read = n.all_read();",
            "!self.left && !self.deferred.holds_folders()",
            "own_for(&mut projects, &mut procs, &n.folders, n.all_read(), t)",
            "decide::planting_settled(t, name, known.as_deref()",
        ] {
            assert_eq!(daemon.matches(call).count(), 1, "{call}");
        }
    }
}
