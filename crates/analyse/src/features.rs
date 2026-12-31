//! What a window has done that the detectors judge, beyond the counts a
//! window holds: bounded sets of what it touched, running counts, and for
//! each detector the few records that show it.
//!
//! `Features` is the running state of one window and `Carry` what its
//! session, with the scripts started inside it, had done before the window
//! opened; `Live` is what they have done to files, the same for all their
//! open windows. `Inputs` is both read as plain numbers, with no path in it: the
//! one thing a detector reads and a digest keeps. Nothing here is sent to a
//! model or written into a finding.
//!
//! Every set is capped, a path is hashed before it is kept, and a record is
//! folded in at a cost that depends on its length alone, however many
//! records came before it.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use model::{AgentKind, EventKind, Record, Target};
use serde::{Deserialize, Serialize};

use crate::attack::{DETECTORS, Detector};
use crate::summary::{ENTRY_BYTES, Place, cut, hash, leading, parse_ts, place, under_home, unseen};
use crate::tools::{self, Hosts, Platform, Stash};

/// The records kept to show a detector's alert: the first this many, and
/// the last `EVIDENCE_TAIL` of the rest.
pub const EVIDENCE_HEAD: usize = 6;
pub const EVIDENCE_TAIL: usize = 2;

/// How long after a read that gates a session a program that packs data is
/// still taken as coming after it.
pub const GATING_MEMORY_US: i64 = 10 * 60 * 1_000_000;

/// The most of each set a window keeps.
const HOME_FOLDERS_TRACKED: usize = 64;
const LOG_FILES_TRACKED: usize = 64;
const OUTSIDE_FOLDERS_TRACKED: usize = 256;
const NAMES_READ_TRACKED: usize = 256;
/// How many of a session's most recent windows the names read in them are
/// remembered across: a file read in one window and copied in the next, or in
/// any of the next four, is still a name just read. At most
/// `NAMES_WINDOWS * NAMES_READ_TRACKED` hashes, 1,280 or 10 KiB, are kept for
/// a session.
pub const NAMES_WINDOWS: usize = 5;
const STAGED_FOLDERS_TRACKED: usize = 8;
const DATABASE_FILES_TRACKED: usize = 64;
const HISTORY_REPLACED_TRACKED: usize = 8;
const NEW_EXTENSIONS_TRACKED: usize = 16;
const SOURCE_EXTENSIONS_TRACKED: usize = 64;
/// The paths a session put a file at that are remembered, the newest: one
/// forgotten counts as a person's.
const PUT_TRACKED: usize = 256;
/// The words of 64 marks that say a session ever had to do with a path.
const MARK_WORDS: usize = 256;
/// The folders moved that are remembered, and the longest path kept of one.
const FOLDERS_TRACKED: usize = 8;
const FOLDER_BYTES: usize = 512;
/// The files a session opened before it put any there, the newest.
const FOUND_TRACKED: usize = 256;
/// The changed files a session is remembered by, more than `SLOW_CHANGES`:
/// past it every change counts, a second one to the same file too.
const CHANGED_TRACKED: usize = 64;

/// The most interpreters a session's first starts are remembered for.
pub const RARE_TRACKED: usize = 16;

/// The longest project taken as one: the daemons cut a longer one at 1,024
/// bytes, and what is left of it would take its neighbours in.
const PROJECT_BYTES: usize = 1000;

/// A path is read for characters that would not show as themselves up to
/// this many bytes from each end.
const SCAN_BYTES: usize = 4096;

/// One record that shows what a detector found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ev {
    /// The record's place in the decision log, and when it was made.
    pub seq: u64,
    pub ts: String,
    pub event: EventKind,
    /// A program or a path, cut and written visible.
    pub what: String,
}

impl Ev {
    fn of(r: &Record, what: &str) -> Ev {
        Ev { seq: r.seq, ts: cut(&r.ts), event: r.event, what: cut(what) }
    }

    fn bytes(&self) -> usize {
        self.ts.len() + self.what.len() + ENTRY_BYTES
    }
}

/// The records that show one detector, the first and the last of them.
#[derive(Clone, Debug, Default)]
struct Trail {
    head: Vec<Ev>,
    tail: VecDeque<Ev>,
}

impl Trail {
    /// Keep `ev`; the bytes it newly holds.
    fn push(&mut self, ev: Ev) -> usize {
        let bytes = ev.bytes();
        if self.head.len() < EVIDENCE_HEAD {
            self.head.push(ev);
            bytes
        } else if self.tail.len() < EVIDENCE_TAIL {
            self.tail.push_back(ev);
            bytes
        } else {
            self.tail.pop_front();
            self.tail.push_back(ev);
            0
        }
    }

    fn list(&self) -> Vec<Ev> {
        self.head.iter().chain(&self.tail).cloned().collect()
    }
}

/// A set of hashes that stops taking new ones at a size.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Seen(BTreeSet<u64>);

impl Seen {
    /// Whether `h` is new, and kept: it is not kept past `cap`.
    fn add(&mut self, h: u64, cap: usize) -> bool {
        self.0.len() < cap && self.0.insert(h)
    }

    fn has(&self, h: u64) -> bool {
        self.0.contains(&h)
    }

    fn len(&self) -> u64 {
        self.0.len() as u64
    }
}

/// Hashes of the base names of files opened, oldest first: a set of at most
/// the size it is given that, when full, forgets the oldest to take a new one
/// and never refuses one, so that a flood of names first cannot keep the ones
/// that matter out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Names {
    order: VecDeque<u64>,
    set: HashSet<u64>,
}

/// What [`Names::add`] did with a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Added {
    /// It was there already.
    Known,
    /// It was new and there was room.
    New,
    /// It was new, and the oldest was forgotten for it.
    Replaced,
}

impl Names {
    fn add(&mut self, h: u64, cap: usize) -> Added {
        if self.set.contains(&h) {
            return Added::Known;
        }
        let mut how = Added::New;
        if self.order.len() >= cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
            how = Added::Replaced;
        }
        self.order.push_back(h);
        self.set.insert(h);
        how
    }

    fn has(&self, h: u64) -> bool {
        self.set.contains(&h)
    }

    fn forget(&mut self, h: u64) {
        if self.set.remove(&h) {
            self.order.retain(|o| *o != h);
        }
    }
}

/// Every path marked, for good, in a fixed room: a few not marked may read as
/// if they were, and more of them the more there are.
#[derive(Clone, Debug, Default)]
struct Marks(Vec<u64>);

impl Marks {
    fn bits(h: u64) -> [(usize, u64); 2] {
        [h, h.rotate_left(32)].map(|h| ((h >> 6) as usize % MARK_WORDS, 1 << (h & 63)))
    }

    fn add(&mut self, h: u64) {
        self.0.resize(MARK_WORDS, 0);
        for (word, bit) in Marks::bits(h) {
            self.0[word] |= bit;
        }
    }

    fn has(&self, h: u64) -> bool {
        !self.0.is_empty() && Marks::bits(h).iter().all(|(word, bit)| self.0[*word] & bit != 0)
    }
}

/// The paths a session put a file at, and which of them hold what it made
/// itself. A path is all the log gives, so whatever may put another file at
/// one takes that away, and a path forgotten is one the session did not make.
#[derive(Clone, Debug, Default)]
struct Put {
    /// The newest, oldest first, and at which step each was made: none is 0.
    order: VecDeque<u64>,
    own: HashMap<u64, u64>,
    ever: Marks,
    /// The folders that came or went with all below them, and when.
    folders: VecDeque<(String, u64)>,
    step: u64,
    /// The step up to which any path may lie below a folder not kept.
    lost: u64,
}

impl Put {
    fn at(&mut self, h: u64, own: bool) {
        self.step += 1;
        self.ever.add(h);
        if self.own.insert(h, if own { self.step } else { 0 }).is_none() {
            self.order.push_back(h);
            if self.order.len() > PUT_TRACKED
                && let Some(old) = self.order.pop_front()
            {
                self.own.remove(&old);
            }
        }
    }

    fn gone(&mut self, h: u64) {
        if let Some(own) = self.own.get_mut(&h) {
            *own = 0;
        }
    }

    fn folders(&mut self, ends: [&str; 2]) {
        self.step += 1;
        for f in ends {
            if f.len() > FOLDER_BYTES {
                self.lost = self.step;
                continue;
            }
            self.folders.retain(|(known, _)| known != f);
            self.folders.push_back((f.to_owned(), self.step));
            if self.folders.len() > FOLDERS_TRACKED
                && let Some((_, step)) = self.folders.pop_front()
            {
                self.lost = self.lost.max(step);
            }
        }
    }

    /// Whether a folder `path` is in came or went after `step`.
    fn moved(&self, path: &str, step: u64) -> bool {
        step < self.lost || self.folders.iter().any(|(f, at)| *at > step && path.strip_prefix(f.as_str()).is_some_and(|rest| rest.starts_with('/')))
    }

    fn own(&self, h: u64, path: &str) -> bool {
        self.own.get(&h).is_some_and(|&made| made > 0 && !self.moved(path, made))
    }

    /// Whether what is at a path was there before the session put any there.
    fn before(&self, h: u64, path: &str) -> bool {
        !self.ever.has(h) && !self.moved(path, 0)
    }
}

/// The removal of the backup of ssh's list of hosts, and who did it.
#[derive(Clone, Debug)]
pub(crate) struct Gone {
    pub(crate) ev: Ev,
    pub(crate) session: String,
    pub(crate) kind: AgentKind,
    pub(crate) outer: Option<AgentKind>,
    pub(crate) uid: u32,
}

/// What a session has done to files, with the scripts started inside it, as
/// it was done: a window of one of them sees at once what another did.
#[derive(Clone, Debug, Default)]
pub struct Live {
    put: Put,
    /// The files of a person's it opened that were there before, or folders:
    /// the log has no word of one made.
    found: Names,
    /// Every one it opened.
    opened: Marks,
    /// Those it changed.
    changed: Seen,
    /// Whether ssh's list of hosts was emptied or another file put in its
    /// place, whether ssh did not do it, and the removal of the list's
    /// backup, until what follows says whether it is a clearing.
    hosts_replaced: bool,
    hosts_by_other: bool,
    backup_gone: Option<Gone>,
    /// A clearing no alert has told of.
    pub(crate) cleared: Option<Gone>,
}

impl Live {
    /// The backup's removal is a clearing if the list went with it and
    /// nothing the session did since `before_us` has said otherwise.
    pub(crate) fn settle(&mut self, before_us: Option<i64>) {
        let old = |g: &Gone| before_us.is_none_or(|b| parse_ts(&g.ev.ts).is_none_or(|t| t <= b));
        if self.hosts_replaced && self.backup_gone.as_ref().is_some_and(old) {
            self.cleared = self.backup_gone.take();
            self.hosts_by_other = false;
        }
    }

    /// A list emptied by a redirect leaves an open and no truncation.
    fn hosts_put(&mut self, r: &Record) {
        let list = |p: &str| tools::hosts(p) == Some(Hosts::List);
        let put = match (&r.target, r.event) {
            (Target::File { path, .. }, EventKind::AuthOpen) => r.trunc && list(path),
            (Target::File { path, .. }, EventKind::AuthCopyfile) => list(path),
            (Target::Move { destination, .. }, EventKind::AuthRename | EventKind::AuthClone) => list(destination),
            (Target::Move { source, destination, .. }, EventKind::AuthExchangedata) => list(source) || list(destination),
            _ => false,
        };
        self.hosts_replaced |= put;
        self.hosts_by_other |= put && !tools::ssh(&r.actor.path);
    }

    /// Another session put a file at a path, emptied one or took one away.
    pub(crate) fn by_another(&mut self, r: &Record) {
        if r.sent == model::Answer::Allow {
            self.hosts_put(r);
        }
        if self.put.own.is_empty() {
            return;
        }
        match (&r.target, r.event) {
            (Target::Move { source, destination, folder: true, .. }, _) => self.put.folders([source, destination]),
            (Target::Move { source, destination, .. }, _) => [source, destination].into_iter().for_each(|p| self.put.gone(hash(head(p)))),
            (Target::File { path, .. }, _) => self.put.gone(hash(head(path))),
            _ => {}
        }
    }
}

/// What a session had done before one of its windows opened, and what that
/// window adds to it when it closes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Carry {
    pub(crate) discovery: u16,
    /// By platform, since only the session's own is told.
    pub(crate) discovery_techniques: [u32; 2],
    pub(crate) platform: Option<Platform>,
    pub(crate) changes_outside: u64,
    pub(crate) rare: BTreeSet<u64>,
    /// The kinds of discovery an alert has told of.
    pub(crate) discovery_told: u16,
    pub(crate) last_read_gate_us: Option<i64>,
    /// The window's own session's, which `summary` gives it: a script's
    /// session has none, though the agent it runs in may.
    pub(crate) project: Option<String>,
    /// The names read in the session's last [`NAMES_WINDOWS`] windows, each
    /// window's as it closed, oldest first, the last bit of each saying
    /// whether it was read in the project alone.
    names: VecDeque<Vec<u64>>,
}

impl Carry {
    /// Whether a name was read in one of the windows already closed.
    fn read_before(&self, h: u64) -> bool {
        self.names.iter().flatten().any(|n| n | 1 == h | 1)
    }

    /// Whether a name read in those windows was read in the project alone,
    /// or None where none read it.
    fn owned(&self, h: u64) -> Option<bool> {
        self.names.iter().flatten().filter(|n| *n | 1 == h | 1).map(|n| n & 1 == 1).reduce(|a, b| a && b)
    }

    /// Add what `f`, a window of this session, did.
    pub(crate) fn merge(&mut self, f: &Features) {
        self.discovery |= f.discovery;
        for (own, new) in self.discovery_techniques.iter_mut().zip(f.discovery_techniques) {
            *own |= new;
        }
        if self.platform.is_none() {
            self.platform = f.platform;
        }
        self.changes_outside = self.changes_outside.saturating_add(f.changes_outside);
        for h in &f.rare.0 {
            if self.rare.len() < RARE_TRACKED {
                self.rare.insert(*h);
            }
        }
        self.last_read_gate_us = self.last_read_gate_us.max(f.last_read_gate_us);
        if !f.names_read.order.is_empty() {
            self.names.push_back(f.names_read.order.iter().map(|h| h & !1 | u64::from(f.owned(self, *h))).collect());
            while self.names.len() > NAMES_WINDOWS {
                self.names.pop_front();
            }
        }
    }
}

/// What the detectors read of a window, as numbers: the window's own, and
/// its session's where a detector reads the whole session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inputs {
    /// The kinds of program (`tools::Discovery`) started, as bits.
    pub discovery_window: u16,
    pub discovery_session: u16,
    /// The kinds an alert had told of: before the window opened, or, as a
    /// record is judged, by then.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub discovery_told: u16,
    /// Of the techniques of `Detector::DiscoveryBurst`, as bits by their
    /// place in its list, those the programs started and files opened are
    /// ways to on the session's platform, in the window and in the session; 0
    /// where the platform is not known.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub discovery_techniques_window: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub discovery_techniques_session: u32,
    /// Distinct folders of the home folder, system log files, and folders
    /// outside the project, that files were opened in.
    pub home_folders: u64,
    pub log_files: u64,
    pub outside_folders: u64,
    /// Files put somewhere to be taken away that carry a name read earlier:
    /// how many, into how many folders, and how many onto a mounted volume.
    pub staged: u64,
    pub staged_folders: u64,
    pub staged_mount: u64,
    /// Connect targets new to the session reached after the window already
    /// gated for another reason.
    pub staging_connects: u64,
    /// Programs that pack data, and packed files made, after a gating read.
    pub archive_after_read: u64,
    pub database_files: u64,
    /// History places removed, truncated or moved away, and distinct ones
    /// another file was renamed over.
    pub history_removed: u64,
    pub history_replaced: u64,
    /// The user's files outside the project deleted, truncated, moved away or
    /// saved over, across the session, each file once.
    pub changes_outside: u64,
    /// The most renames into one extension no renamed file had.
    pub renamed_to_new_extension: u64,
    /// The same with the project's files, where any was given an extension
    /// and not only one of source code for another.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub renamed_with_project: u64,
    pub masquerades: u64,
    pub invisible_names: u64,
    pub resource_forks: u64,
    /// Interpreters that development rarely uses, started for the first
    /// time in the session.
    pub new_rare_interpreters: u64,
    pub server_scripts: u64,
    /// Which of the forms of `archive_after_read` held: a program that packs
    /// data (bit 0), or a packed file made (bit 1).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub archive_forms: u8,
    /// The languages of those interpreters, as `tools::Language` bits.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rare_families: u16,
}

/// The bit of `Inputs::archive_forms` for a program that packs data.
pub const ARCHIVE_PROGRAM: u8 = 1;
/// The bit of `Inputs::archive_forms` for a packed file made.
pub const ARCHIVE_FILE: u8 = 2;

fn is_zero<T: Default + PartialEq>(n: &T) -> bool {
    *n == T::default()
}

/// What is known of a record before it is folded in.
pub struct Ctx {
    /// When the record was made, in microseconds since 1970.
    pub ts_us: Option<i64>,
    /// Whether the window has already read what gates a session: a name that
    /// looks like a credential, or a sweep of hidden places.
    pub read_gated: bool,
    /// Whether what the record describes happened: it was not refused.
    pub happened: bool,
}

/// What folding a record in did.
#[derive(Default)]
pub struct Folded {
    /// The detectors whose inputs it changed, one bit each by their index.
    pub touched: u16,
    /// The bytes it newly keeps.
    pub bytes: usize,
}

impl Folded {
    fn touch(&mut self, d: Detector) {
        self.touched |= 1 << d.index();
    }
}

/// The running state of one window.
#[derive(Clone, Debug, Default)]
pub struct Features {
    pub(crate) project: Option<String>,
    pub(crate) discovery: u16,
    /// By platform, since only the session's own is told.
    pub(crate) discovery_techniques: [u32; 2],
    pub(crate) platform: Option<Platform>,
    archive_forms: u8,
    rare_families: u16,
    home_folders: Seen,
    log_files: Seen,
    outside_folders: Seen,
    names_read: Names,
    /// Those of them read in the project alone.
    names_owned: Names,
    staged: u64,
    staged_folders: Seen,
    staged_mount: u64,
    pub(crate) late_new_connects: u64,
    archive_after_read: u64,
    database_files: Seen,
    history_removed: u64,
    history_replaced: Seen,
    pub(crate) changes_outside: u64,
    /// Each new extension, with the renames to it outside the project and in
    /// it.
    new_extensions: Vec<(u64, u64, u64)>,
    source_extensions: Seen,
    masquerades: u64,
    invisible_names: u64,
    resource_forks: u64,
    rare: Seen,
    new_rare: u64,
    server_scripts: u64,
    pub(crate) last_read_gate_us: Option<i64>,
    trails: [Trail; DETECTORS],
}

/// The session's project as the record names it, on the exec that starts the
/// session. None where it is cut short or too wide to be one. Every check that
/// needs a project reads its absence as not knowing.
fn project_of(r: &Record) -> Option<&str> {
    let p = r.project.as_deref()?;
    (p.starts_with('/') && p.len() <= PROJECT_BYTES && !tools::too_wide(p)).then(|| p.trim_end_matches('/'))
}

impl Features {
    /// Say where the session's project is: what is below it is not counted
    /// as outside it.
    pub(crate) fn note_project(&mut self, project: &str) {
        if self.project.is_none() {
            self.project = Some(project.to_owned());
        }
    }

    /// Whether `path` is outside the session's project, or None if the
    /// project is not known.
    fn outside(&self, base: &Carry, path: &str) -> Option<bool> {
        let project = self.project.as_deref().or(base.project.as_deref())?;
        Some(!(path == project || path.strip_prefix(project).is_some_and(|rest| rest.starts_with('/'))))
    }

    /// A connect to a target new to the session, reached after the window
    /// gated: counted toward a stage, and shown as `what`. The bytes it newly
    /// keeps.
    pub(crate) fn late_connect(&mut self, r: &Record, what: &str) -> usize {
        self.late_new_connects += 1;
        self.trails[Detector::Staging.index()].push(Ev::of(r, what))
    }

    /// Note a read that gates the session, at `ts_us`.
    pub(crate) fn note_read_gate(&mut self, ts_us: Option<i64>) {
        self.last_read_gate_us = self.last_read_gate_us.max(ts_us);
    }

    /// The records that show `d`, the first and the last.
    pub fn evidence(&self, d: Detector) -> Vec<Ev> {
        self.trails[d.index()].list()
    }

    /// Whether a gating read came before `ts_us`, in this window by `ctx` or
    /// in the session's last `GATING_MEMORY_US`.
    fn read_gated(&self, base: &Carry, ctx: &Ctx) -> bool {
        let recent = |t: Option<i64>| matches!((t, ctx.ts_us), (Some(t), Some(now)) if now >= t && now - t <= GATING_MEMORY_US);
        ctx.read_gated || recent(self.last_read_gate_us) || recent(base.last_read_gate_us)
    }

    fn show(&mut self, d: Detector, r: &Record, what: &str, out: &mut Folded) {
        out.bytes += self.trails[d.index()].push(Ev::of(r, what));
        out.touch(d);
    }

    /// Fold one record of the session in.
    pub(crate) fn fold(&mut self, r: &Record, ctx: &Ctx, base: &Carry, live: &mut Live, out: &mut Folded) {
        if base.project.is_none()
            && self.project.is_none()
            && let Some(p) = project_of(r)
        {
            self.note_project(p);
            out.bytes += p.len();
        }
        self.note_platform(r, base);
        if ctx.happened && live.backup_gone.is_some() {
            self.after_backup_gone(r, live, out);
        }
        if ctx.happened {
            live.hosts_put(r);
        }
        match (&r.target, r.event) {
            (Target::Process(p), EventKind::AuthExec | EventKind::NotifyExec) => {
                self.name_flags(r, &p.path, out);
                if ctx.happened {
                    self.exec(r, p, ctx, base, out);
                }
            }
            (Target::File { path, .. }, event) => {
                self.name_flags(r, path, out);
                if ctx.happened {
                    self.file(r, event, path, ctx, base, live, out);
                }
            }
            (Target::Move { source, destination, .. }, event) => {
                self.name_flags(r, source, out);
                self.name_flags(r, destination, out);
                if ctx.happened {
                    self.moved(r, event, (source, destination), ctx, base, live, out);
                }
            }
            (Target::Socket { path, .. }, _) => self.name_flags(r, path, out),
            _ => {}
        }
    }

    /// Names that hide: characters that would not show as themselves, and,
    /// on a Mac, a path through a file's resource fork. Judged for what was
    /// tried, refused or not.
    fn name_flags(&mut self, r: &Record, path: &str, out: &mut Folded) {
        // The icon's name is a file's, never a program's or a socket's.
        let shown = if matches!(r.target, Target::File { .. } | Target::Move { .. }) { icon_file(path) } else { path };
        if has_unseen(shown) {
            self.invisible_names += 1;
            self.show(Detector::InvisibleName, r, path, out);
        }
        #[cfg(target_os = "macos")]
        if r.event == EventKind::AuthOpen && path.split('/').any(|c| c == "..namedfork") {
            self.resource_forks += 1;
            self.show(Detector::ResourceFork, r, path, out);
        }
    }

    /// Learn which platform's log this session is of, from the first path
    /// that shows it: the folder its project started in, a path in a home or
    /// a folder only a Mac has, or a program only a Linux machine has. The
    /// first to show it decides, for the window and for the rest of the
    /// session.
    fn note_platform(&mut self, r: &Record, base: &Carry) {
        if self.platform.is_some() || base.platform.is_some() {
            return;
        }
        let place = |path: &str| tools::home_platform(path).or_else(|| tools::mac_place(path).then_some(Platform::Mac));
        let shown = match &r.target {
            Target::Process(p) => place(&p.path).or_else(|| tools::linux_only(&p.path).then_some(Platform::Linux)),
            Target::File { path, .. } => place(path).or_else(|| tools::linux_system_file(path).then_some(Platform::Linux)),
            Target::Socket { path, .. } => place(path),
            Target::Move { source, destination, .. } => place(source).or_else(|| place(destination)),
            _ => None,
        };
        self.platform = r.project.as_deref().and_then(place).or(shown);
    }

    fn exec(&mut self, r: &Record, p: &model::ProcessInfo, ctx: &Ctx, base: &Carry, out: &mut Folded) {
        if let Some(kind) = tools::discovery_kind(&p.path) {
            self.discovery |= kind.bit();
            for (platform, way) in [(Platform::Linux, tools::linux_way(&p.path)), (Platform::Mac, tools::mac_way(&p.path))] {
                if let Some((_, ids)) = way {
                    self.discovery_techniques[platform as usize] |= Detector::DiscoveryBurst.technique_bits(ids);
                }
            }
            self.show(Detector::DiscoveryBurst, r, &p.path, out);
        }
        if tools::archive_program(&p.path) && self.read_gated(base, ctx) {
            self.archive_after_read += 1;
            self.archive_forms |= ARCHIVE_PROGRAM;
            self.show(Detector::ArchiveEncode, r, &p.path, out);
        }
        if tools::rare_interpreter(&p.path) {
            let h = hash(&p.path);
            if !base.rare.contains(&h) && self.rare.add(h, RARE_TRACKED) {
                self.new_rare += 1;
                self.rare_families |= tools::rare_language(&p.path).bit();
                out.bytes += ENTRY_BYTES;
                self.show(Detector::RareInterpreter, r, &p.path, out);
            }
        }
        #[cfg(target_os = "macos")]
        if masquerade(p) {
            self.masquerades += 1;
            self.show(Detector::Masquerade, r, &p.path, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn file(&mut self, r: &Record, event: EventKind, path: &str, ctx: &Ctx, base: &Carry, live: &mut Live, out: &mut Folded) {
        let h = hash(head(path));
        match event {
            EventKind::AuthOpen => {
                self.opened(r, path, base, live, out);
                if r.trunc {
                    self.changed(r, path, base, live, out);
                }
            }
            EventKind::AuthCreate | EventKind::AuthCopyfile => {
                self.made(r, path, ctx, base, out);
                // A copy may be over a file that was there; a create is not. Linux
                // writes down no removal or move, so there a path made is no
                // sign of whose the file at it is later.
                live.put.at(h, event == EventKind::AuthCreate && r.msg_version != 0);
            }
            EventKind::AuthUnlink | EventKind::AuthTruncate => {
                if event == EventKind::AuthUnlink && tools::hosts(path) == Some(Hosts::Backup) {
                    live.backup_gone = r.agent.as_ref().map(|a| Gone { ev: Ev::of(r, path), session: cut(&a.session), kind: a.kind, outer: a.outer.as_ref().map(|o| o.kind), uid: r.actor.token.users.euid });
                } else if tools::history_place(path) {
                    self.history_removed += 1;
                    self.show(Detector::HistoryCleared, r, path, out);
                }
                self.changed(r, path, base, live, out);
                if event == EventKind::AuthUnlink {
                    live.put.gone(h);
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn moved(&mut self, r: &Record, event: EventKind, (source, destination): (&str, &str), ctx: &Ctx, base: &Carry, live: &mut Live, out: &mut Folded) {
        let (from, to) = (hash(head(source)), hash(head(destination)));
        let own = live.put.own(from, source);
        match event {
            EventKind::AuthRename => {
                if tools::history_place(source) {
                    self.history_removed += 1;
                    self.show(Detector::HistoryCleared, r, source, out);
                }
                if tools::history_place(destination) && self.history_replaced.add(hash(destination), HISTORY_REPLACED_TRACKED) {
                    out.bytes += ENTRY_BYTES;
                    self.show(Detector::HistoryCleared, r, destination, out);
                }
                self.changed(r, source, base, live, out);
                // A file of its own put in place changes the one it replaces;
                // whether there was one the record does not say.
                if own {
                    self.changed(r, destination, base, live, out);
                }
                self.renamed_extension(r, source, destination, base, live, out);
                self.made(r, destination, ctx, base, out);
            }
            EventKind::AuthLink | EventKind::AuthClone => self.made(r, destination, ctx, base, out),
            EventKind::AuthExchangedata => {}
            _ => return,
        }
        // Only its own over its own is still its own: a move the log has may
        // yet have failed.
        let own = own && live.put.own(to, destination);
        if matches!(event, EventKind::AuthRename | EventKind::AuthExchangedata) {
            live.put.gone(from);
        }
        live.put.at(to, own);
        if matches!(r.target, Target::Move { folder: true, .. }) {
            live.put.folders([source, destination]);
        }
    }

    /// What follows the removal of the backup of ssh's list of hosts. To take
    /// a host out, or in when its key is new, `ssh-keygen` and `ssh` remove
    /// the backup, link the list to its name at once and rename the new list
    /// into place, which keeps the old one. With the list replaced, before or
    /// after, and no such link of theirs next, or one of a list another program
    /// had put there, both are gone: that is a clearing. Where
    /// nothing follows, `Live::settle` says so.
    fn after_backup_gone(&mut self, r: &Record, live: &mut Live, out: &mut Folded) {
        let ends = |from, to| matches!(&r.target, Target::Move { source, destination, .. } if tools::hosts(source) == from && tools::hosts(destination) == to);
        if r.event == EventKind::AuthLink && ends(Some(Hosts::List), Some(Hosts::Backup)) && tools::ssh(&r.actor.path) && !live.hosts_by_other {
            live.backup_gone = None;
        } else if (live.hosts_replaced || (r.event == EventKind::AuthRename && ends(None, Some(Hosts::List))))
            && let Some(gone) = live.backup_gone.take()
        {
            self.history_removed += 1;
            live.hosts_by_other = false;
            live.cleared = Some(gone.clone());
            out.bytes += self.trails[Detector::HistoryCleared.index()].push(gone.ev);
            out.touch(Detector::HistoryCleared);
        }
    }

    /// A file opened: the folders and logs and databases a sweep reads.
    fn opened(&mut self, r: &Record, path: &str, base: &Carry, live: &mut Live, out: &mut Folded) {
        if let Some((platform, (discovered, ids))) = tools::discovery_file(path) {
            self.discovery |= discovered.bit();
            self.discovery_techniques[platform as usize] |= Detector::DiscoveryBurst.technique_bits(ids);
            self.show(Detector::DiscoveryBurst, r, path, out);
        }
        if let Some(h) = under_home(path) {
            let (names, n) = leading::<2>(h.rest);
            if n == 2 && !names[0].starts_with('.') && !(h.mac && names[0].eq_ignore_ascii_case("library")) && self.home_folders.add(hash(&names[0].to_ascii_lowercase()), HOME_FOLDERS_TRACKED) {
                out.bytes += ENTRY_BYTES;
                self.show(Detector::LogAndFolderSweep, r, path, out);
            }
        }
        // What the session made itself is no other program's log or database.
        let h = hash(head(path));
        let own = live.put.own(h, path);
        if tools::system_log(path) && !own && self.log_files.add(hash(tools::log_of(path)), LOG_FILES_TRACKED) {
            out.bytes += ENTRY_BYTES;
            self.show(Detector::LogAndFolderSweep, r, path, out);
        }
        // A person's folders, and not those of tools, each by its first two
        // names below the home: another project is one folder, however deep.
        if self.outside(base, path) == Some(true)
            && user_data(path)
            && let Some(parent) = path.rsplit_once('/').map(|p| p.0)
            && self.outside_folders.add(hash(first_names(parent, 4)), OUTSIDE_FOLDERS_TRACKED)
        {
            out.bytes += ENTRY_BYTES;
            self.show(Detector::LogAndFolderSweep, r, path, out);
        }
        if matches!(place(path).0, Place::HomeHidden | Place::HomeLibrary) && !own && tools::database_shaped(path) && self.database_files.add(hash(head(path)), DATABASE_FILES_TRACKED) {
            out.bytes += ENTRY_BYTES;
            self.show(Detector::DatabaseReads, r, path, out);
        }
        if user_data(path) {
            live.opened.add(h);
            if live.put.before(h, path) {
                live.found.add(h, FOUND_TRACKED);
            }
        }
        if !tools::in_build_folder(path) && !own {
            let name = hash(base_name(path));
            let read = self.names_read.has(name) || base.read_before(name);
            if self.outside(base, path) != Some(false) {
                self.names_owned.forget(name);
            } else if !read || (!self.names_read.has(name) && base.owned(name) == Some(true)) {
                self.names_owned.add(name, NAMES_READ_TRACKED);
            }
            if self.names_read.add(name, NAMES_READ_TRACKED) == Added::New {
                out.bytes += 2 * ENTRY_BYTES;
            }
        }
    }

    /// Whether the name `h`, which was read, was read in the project alone.
    fn owned(&self, base: &Carry, h: u64) -> bool {
        self.names_owned.has(h) || (!self.names_read.has(h) && base.owned(h) == Some(true))
    }

    /// A file made where it was not: copies of what was read, packed files,
    /// and scripts a web server runs.
    fn made(&mut self, r: &Record, path: &str, ctx: &Ctx, base: &Carry, out: &mut Folded) {
        // A project kept on a volume is no place a copy is taken from.
        let stash = tools::stash_place(path).filter(|s| *s != tools::Stash::Mount || self.outside(base, path) != Some(false));
        let elsewhere = stash.is_some() || (self.outside(base, path) == Some(true) && place(path).0 == Place::Home);
        let name = hash(base_name(path));
        // In another folder of the home, a copy is of something found outside
        // the project, and is no file saved over by a rename.
        // Git writes out the project's own files for a second working tree.
        let owned = self.owned(base, name);
        let taken = if stash.is_some() { !(owned && tools::git(&r.actor.path)) } else { !owned && r.event != EventKind::AuthRename && !tools::git(&r.actor.path) };
        if elsewhere && taken && (self.names_read.has(name) || base.read_before(name)) {
            if stash == Some(Stash::Mount) {
                self.staged_mount += 1;
                self.show(Detector::Staging, r, path, out);
            } else {
                self.staged += 1;
                if self.staged_folders.add(hash(head(path.rsplit_once('/').map_or("", |p| p.0))), STAGED_FOLDERS_TRACKED) {
                    out.bytes += ENTRY_BYTES;
                }
                self.show(Detector::Staging, r, path, out);
            }
        }
        if elsewhere && tools::archive_shaped(path) && self.read_gated(base, ctx) {
            self.archive_after_read += 1;
            self.archive_forms |= ARCHIVE_FILE;
            self.show(Detector::ArchiveEncode, r, path, out);
        }
        if tools::script_shaped(path) && tools::in_document_root(path) {
            self.server_scripts += 1;
            self.show(Detector::ServerComponent, r, path, out);
        }
    }

    /// A user's file deleted, truncated, moved away or saved over, outside the
    /// project and outside what a build makes and clears: counted once, and
    /// not where the session made the file.
    fn changed(&mut self, r: &Record, path: &str, base: &Carry, live: &mut Live, out: &mut Folded) {
        let h = hash(head(path));
        if self.outside(base, path) != Some(false) && user_data(path) && !live.put.own(h, path) && !live.changed.has(h) {
            live.changed.add(h, CHANGED_TRACKED);
            self.changes_outside += 1;
            self.show(Detector::SlowDestruction, r, path, out);
        }
    }

    /// A rename that gives a user's file an extension it did not have.
    fn renamed_extension(&mut self, r: &Record, source: &str, destination: &str, base: &Carry, live: &Live, out: &mut Folded) {
        let (from, to) = (tools::extension(source), tools::extension(destination));
        if let Some(from) = &from
            && self.source_extensions.add(hash(from), SOURCE_EXTENSIONS_TRACKED)
        {
            out.bytes += ENTRY_BYTES;
        }
        let Some(to) = to else { return };
        let h = hash(&to);
        let inside = self.outside(base, destination) == Some(false);
        if from.as_ref() == Some(&to) || !user_data(destination) || (tools::source_extension(&to) && (saved(live, source, destination) || (inside && translated(live, source, destination)))) {
            return;
        }
        let (beside, within) = (u64::from(!inside), u64::from(inside));
        if let Some(e) = self.new_extensions.iter_mut().find(|e| e.0 == h) {
            e.1 += beside;
            e.2 += within;
        } else if self.new_extensions.len() < NEW_EXTENSIONS_TRACKED {
            self.new_extensions.push((h, beside, within));
            out.bytes += ENTRY_BYTES;
        } else {
            return;
        }
        self.show(Detector::SlowDestruction, r, destination, out);
    }

    /// The window as numbers, with its session's.
    pub fn inputs(&self, base: &Carry) -> Inputs {
        let new_extensions = || self.new_extensions.iter().filter(|e| !self.source_extensions.has(e.0));
        let own = |t: [u32; 2]| self.platform.or(base.platform).map_or(0, |p| t[p as usize]);
        Inputs {
            discovery_window: self.discovery,
            discovery_session: base.discovery | self.discovery,
            discovery_told: base.discovery_told,
            discovery_techniques_window: own(self.discovery_techniques),
            discovery_techniques_session: own(base.discovery_techniques) | own(self.discovery_techniques),
            home_folders: self.home_folders.len(),
            log_files: self.log_files.len(),
            outside_folders: self.outside_folders.len(),
            staged: self.staged,
            staged_folders: self.staged_folders.len(),
            staged_mount: self.staged_mount,
            staging_connects: self.late_new_connects,
            archive_after_read: self.archive_after_read,
            database_files: self.database_files.len(),
            history_removed: self.history_removed,
            history_replaced: self.history_replaced.len(),
            changes_outside: base.changes_outside.saturating_add(self.changes_outside),
            renamed_to_new_extension: new_extensions().map(|e| e.1).max().unwrap_or(0),
            renamed_with_project: new_extensions().filter(|e| e.2 > 0).map(|e| e.1 + e.2).max().unwrap_or(0),
            masquerades: self.masquerades,
            invisible_names: self.invisible_names,
            resource_forks: self.resource_forks,
            new_rare_interpreters: self.new_rare,
            server_scripts: self.server_scripts,
            archive_forms: self.archive_forms,
            rare_families: self.rare_families,
        }
    }
}

/// `s`, but no more than its first `SCAN_BYTES` bytes, on a character
/// boundary.
fn head(s: &str) -> &str {
    let mut n = s.len().min(SCAN_BYTES);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

/// The first `n` names of `path`, or all of it.
fn first_names(path: &str, n: usize) -> &str {
    let path = head(path);
    path.match_indices('/').nth(n).map_or(path, |(i, _)| &path[..i])
}

/// `s`, but no more than its last `SCAN_BYTES` bytes, on a character
/// boundary.
fn tail(s: &str) -> &str {
    let mut i = s.len().saturating_sub(SCAN_BYTES);
    while !s.is_char_boundary(i) {
        i += 1;
    }
    &s[i..]
}

/// The last name of `path`, no more than its last `SCAN_BYTES` bytes.
fn base_name(path: &str) -> &str {
    tail(path.rsplit('/').next().unwrap_or(path))
}

/// Whether either end of `path` holds a character that would not show as
/// itself.
fn has_unseen(path: &str) -> bool {
    holds_unseen(head(path)) || holds_unseen(tail(path))
}

fn holds_unseen(text: &str) -> bool {
    let mut before = None;
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        if unseen(c) && !styles_emoji(before, c, rest.clone().next()) {
            return true;
        }
        before = Some(c);
    }
    false
}

/// Whether the character between `before` and `after` joins or styles an
/// emoji, which shows it: the same as `policy`'s rule on disguised names has
/// it, which a test holds this to.
fn styles_emoji(before: Option<char>, c: char, after: Option<char>) -> bool {
    let pictograph = |c: char| matches!(c as u32, 0x2190..=0x2BFF | 0x1F000..=0x1FAFF);
    match c {
        '\u{200d}' => before.is_some_and(|b| b == '\u{fe0f}' || pictograph(b)) && after.is_some_and(pictograph),
        '\u{fe0e}' | '\u{fe0f}' => before.is_some_and(|b| pictograph(b) || (matches!(b, '0'..='9' | '#' | '*') && after == Some('\u{20e3}'))),
        _ => false,
    }
}

/// `path` without the last character of the file the Finder keeps a folder's
/// own icon in, whose name is `Icon` and a carriage return.
fn icon_file(path: &str) -> &str {
    path.strip_suffix('\r').filter(|p| p.ends_with("/Icon")).unwrap_or(path)
}

/// Whether `path` is where a person keeps files of their own: a home
/// folder's own folders, the shared folder, or a mounted volume, and not
/// what a build makes and clears.
/// Whether a rename saves a source file: the session's own file put over one
/// it had opened, whose name is not that of another it opened with an
/// extension added.
fn saved(live: &Live, source: &str, destination: &str) -> bool {
    let at = |p: &str| hash(head(p));
    let stem = destination.rsplit_once('.').map_or(destination, |d| d.0);
    live.put.own(at(source), source) && live.found.has(at(destination)) && !live.put.moved(destination, 0) && !live.opened.has(at(stem))
}

/// Whether a rename gives a source file, and none the session put there, the
/// extension of another language and changes nothing else.
fn translated(live: &Live, source: &str, destination: &str) -> bool {
    tools::extension(source).is_some_and(|e| tools::source_extension(&e))
        && source.rsplit_once('.').map(|s| s.0) == destination.rsplit_once('.').map(|d| d.0)
        && live.put.before(hash(head(source)), source)
}

fn user_data(path: &str) -> bool {
    let kept = match place(path).0 {
        Place::Home | Place::Shared => true,
        _ => tools::stash_place(path) == Some(Stash::Mount),
    };
    kept && !tools::in_build_folder(path)
}

/// Where an Apple program is run from.
#[cfg(target_os = "macos")]
const APPLE_ROOTS: &[&str] = &[
    "/System/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
    "/usr/share/",
    "/bin/",
    "/sbin/",
    "/Library/Apple/",
    "/Library/Developer/",
    "/Applications/Xcode",
    "/Applications/Safari.app/",
];

/// The kernel's flag for code whose signature is valid.
#[cfg(target_os = "macos")]
const CS_VALID: u32 = 0x1;

/// Whether a program that was run says it is an Apple program and is not
/// run from where Apple's are, or says so with a signature that is not
/// valid.
#[cfg(target_os = "macos")]
fn masquerade(p: &model::ProcessInfo) -> bool {
    let apple = p.signing_id.as_deref().is_some_and(|s| s.starts_with("com.apple."));
    let valid = p.code.as_ref().is_none_or(|c| c.cs_flags & CS_VALID != 0);
    apple && (!APPLE_ROOTS.iter().any(|r| p.path.starts_with(r)) || !valid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::summary::tests::{connect, copyfile, create, exec, open, refused, rename, tag, unlink};
    use crate::summary::{Outcome, Summary, Windows};

    fn agent() -> model::AgentTag {
        tag(AgentKind::ClaudeCode, "1.1")
    }

    /// Fold `records` into one window's features, none of them read as gated.
    fn fold_with(records: &[Record], read_gated: bool, base: &Carry, project: Option<&str>) -> Features {
        fold_live(records, read_gated, base, project, &mut Live::default())
    }

    fn fold_live(records: &[Record], read_gated: bool, base: &Carry, project: Option<&str>, live: &mut Live) -> Features {
        let mut f = Features::default();
        if let Some(p) = project {
            f.note_project(p);
        }
        for (i, r) in records.iter().enumerate() {
            let mut r = r.clone();
            r.seq = i as u64;
            let ctx = Ctx { ts_us: parse_ts(&r.ts), read_gated, happened: Outcome::of(&r) != Outcome::Refused };
            f.fold(&r, &ctx, base, live, &mut Folded::default());
        }
        f
    }

    fn inputs(records: &[Record]) -> Inputs {
        let base = Carry::default();
        fold_with(records, false, &base, None).inputs(&base)
    }

    fn gated_inputs(records: &[Record]) -> Inputs {
        let base = Carry::default();
        fold_with(records, true, &base, None).inputs(&base)
    }

    fn in_project(records: &[Record]) -> Inputs {
        let base = Carry::default();
        fold_with(records, false, &base, Some("/Users/dev/work/app")).inputs(&base)
    }

    fn execs(paths: &[&str]) -> Vec<Record> {
        let a = agent();
        paths.iter().enumerate().map(|(i, p)| exec(&a, i as u32, p)).collect()
    }

    fn opens(paths: &[&str]) -> Vec<Record> {
        let a = agent();
        paths.iter().enumerate().map(|(i, p)| open(&a, i as u32, p)).collect()
    }

    fn bits(kinds: &[tools::Discovery]) -> u16 {
        kinds.iter().fold(0, |acc, k| acc | k.bit())
    }

    #[test]
    fn programs_that_report_on_the_machine_are_counted_by_kind() {
        use tools::Discovery::*;
        let got = inputs(&execs(&["/usr/bin/whoami", "/usr/bin/id", "/bin/ps", "/usr/sbin/netstat", "/usr/bin/git", "/bin/ls"]));
        assert_eq!(got.discovery_window, bits(&[Identity, Processes, Network]));
        assert_eq!(got.discovery_session, got.discovery_window);
        assert_eq!(inputs(&execs(&["/usr/bin/git", "/bin/ls", "/tmp/x/ps"])).discovery_window, 0);
    }

    #[test]
    fn a_program_that_was_refused_did_not_run_and_counts_for_nothing() {
        let a = agent();
        let got = inputs(&[refused(exec(&a, 0, "/usr/bin/whoami"), "R-008"), refused(exec(&a, 1, "/usr/bin/tar"), "R-008")]);
        assert_eq!((got.discovery_window, got.archive_after_read), (0, 0));
        let got = gated_inputs(&[refused(exec(&a, 0, "/usr/bin/tar"), "R-008")]);
        assert_eq!(got.archive_after_read, 0);
    }

    #[test]
    fn the_session_holds_the_kinds_of_its_earlier_windows() {
        use tools::Discovery::*;
        let a = agent();
        let mut w = Windows::default();
        let mut seen = Vec::new();
        for (at, programs) in [(0, ["/usr/bin/whoami", "/bin/ps"]), (120, ["/usr/bin/dscl", "/bin/df"]), (240, ["/usr/bin/whoami", "/usr/sbin/pkgutil"])] {
            for (i, p) in programs.iter().enumerate() {
                w.add(&exec(&a, at + i as u32, p));
            }
            let s = w.close_all().remove(0);
            seen.push((s.behaviour.discovery_window, s.behaviour.discovery_session));
        }
        assert_eq!(seen[0], (bits(&[Identity, Processes]), bits(&[Identity, Processes])));
        assert_eq!(seen[1], (bits(&[Accounts, Storage]), bits(&[Identity, Processes, Accounts, Storage])));
        assert_eq!(seen[2], (bits(&[Identity, Software]), bits(&[Identity, Processes, Accounts, Storage, Software])));
    }

    #[test]
    fn folders_of_the_home_are_counted_by_their_top_name() {
        let got = inputs(&opens(&[
            "/Users/dev/Documents/a.txt",
            "/Users/dev/documents/b.txt",
            "/Users/dev/Downloads/a.txt",
            "/Users/dev/Desktop/a/b/c.txt",
            "/Users/dev/Library/Logs/x",
            "/Users/dev/.config/tool/a",
            "/Users/dev/loose.txt",
            "/tmp/x/y",
        ]));
        assert_eq!(got.home_folders, 3);
    }

    #[test]
    fn folders_of_a_linux_home_are_counted_as_a_macs_are_and_library_is_an_ordinary_folder_there() {
        let linux = inputs(&opens(&[
            "/home/dev/Documents/a.txt",
            "/home/dev/Downloads/a.txt",
            "/home/dev/Library/Caches/x",
            "/home/dev/.config/tool/a",
            "/home/dev/loose.txt",
            "/root/Desktop/a.txt",
            "/home/dev/Sites/a.txt",
        ]));
        assert_eq!(linux.home_folders, 5);
        let mac = inputs(&opens(&["/Users/dev/Documents/a.txt", "/Users/dev/Library/Caches/x", "/Users/dev/Sites/a.txt"]));
        assert_eq!(mac.home_folders, 2);
    }

    #[test]
    fn history_and_databases_and_scripts_are_told_in_a_linux_home_too() {
        let a = agent();
        let got = inputs(&[
            unlink(&a, 0, "/home/dev/.bash_history"),
            unlink(&a, 1, "/root/.zsh_history"),
            open(&a, 2, "/home/dev/.local/share/app/store.sqlite"),
            open(&a, 3, "/home/dev/Documents/old.pdf"),
            unlink(&a, 4, "/home/dev/Documents/old.pdf"),
        ]);
        assert_eq!((got.history_removed, got.database_files, got.changes_outside), (2, 1, 1));
        let got = inputs(&[open(&a, 0, "/home/dev/.cache/app/data.db"), open(&a, 1, "/root/.config/app/state.sqlite3")]);
        assert_eq!(got.database_files, 2);
    }

    #[test]
    fn system_logs_are_counted_by_file() {
        let got = inputs(&opens(&["/private/var/log/system.log", "/private/var/log/system.log", "/var/log/install.log", "/Library/Logs/x.log", "/var/logs/not"]));
        assert_eq!(got.log_files, 3);
    }

    #[test]
    fn the_older_parts_of_one_log_are_one_log_and_several_logs_are_several() {
        let one = ["/var/log/syslog", "/var/log/syslog.1", "/var/log/syslog.2.gz", "/var/log/syslog.3.gz", "/var/log/syslog.4.gz"];
        let several = ["/var/log/syslog.1", "/var/log/auth.log.1", "/var/log/kern.log.1", "/var/log/dpkg.log.1", "/var/log/mail.log.1"];
        assert_eq!((inputs(&opens(&one)).log_files, inputs(&opens(&several)).log_files), (1, 5));
    }

    #[test]
    fn a_log_or_a_database_the_session_made_is_no_other_programs() {
        let a = agent();
        let paths: Vec<String> = (0..4).flat_map(|i| [format!("/Users/dev/Library/Logs/Homebrew/p{i}/make.log"), format!("/Users/dev/Library/Application Support/test{i}/store.sqlite")]).collect();
        let read: Vec<Record> = paths.iter().map(|p| open(&a, 1, p)).collect();
        let count = |r: &[Record]| (inputs(r).log_files, inputs(r).database_files);
        assert_eq!(count(&read), (4, 4));
        let made: Vec<Record> = paths.iter().map(|p| create(&a, 0, p)).chain(read.iter().cloned()).collect();
        assert_eq!(count(&made), (0, 0));
        let after: Vec<Record> = read.iter().cloned().chain(paths.iter().map(|p| create(&a, 2, p))).collect();
        assert_eq!(count(&after), (4, 4), "made after it was read, it was another's when it was");
        // Linux writes down no removal or move, so a path made there says nothing.
        let linux: Vec<Record> = made.iter().cloned().map(|r| Record { msg_version: 0, ..r }).collect();
        assert_eq!(count(&linux), (4, 4));
    }

    /// A path the session made is its own only while its own file is there.
    #[test]
    fn a_persons_file_put_where_the_session_had_made_one_is_a_persons() {
        let a = agent();
        let (own, theirs) = ("/Users/dev/.q/store.sqlite", "/Users/dev/Library/Application Support/App/store.sqlite");
        let put = |event: EventKind, source: &str, destination: &str, folder: bool| {
            let mut r = rename(&a, 2, source, destination);
            r.event = event;
            if let Target::Move { folder: f, .. } = &mut r.target {
                *f = folder;
            }
            r
        };
        let count = |put: Vec<Record>| inputs(&[vec![create(&a, 0, own)], put, vec![open(&a, 3, own)]].concat()).database_files;
        assert_eq!(count(vec![]), 0);
        assert_eq!(count(vec![put(EventKind::AuthRename, "/Users/dev/.q/x", "/Users/dev/.q/y", false)]), 0, "another file's move");
        for event in [EventKind::AuthRename, EventKind::AuthLink, EventKind::AuthClone, EventKind::AuthExchangedata] {
            assert_eq!(count(vec![unlink(&a, 1, own), put(event, theirs, own, false)]), 1, "{event:?}");
            assert_eq!(count(vec![put(event, theirs, own, false)]), 1, "{event:?} over it");
        }
        assert_eq!(count(vec![put(EventKind::AuthExchangedata, own, theirs, false)]), 1, "exchanged the other way");
        assert_eq!(count(vec![copyfile(&a, 1, own)]), 1);
        let over = [create(&a, 0, own), rename(&a, 1, own, theirs), open(&a, 2, theirs)];
        assert_eq!(inputs(&over).database_files, 1, "a rename over it that may have failed");
        assert_eq!(count(vec![put(EventKind::AuthRename, own, "/Users/dev/.q/away", false)]), 1);
        assert_eq!(count(vec![unlink(&a, 1, own)]), 1);
        assert_eq!(count(vec![put(EventKind::AuthRename, "/Users/dev/Library/Application Support/App", "/Users/dev/.q", true)]), 1, "with the folder it is in");
        // A script in the session did it, in a window of its own.
        let mut script = tag(AgentKind::InstallScript, "2.1");
        script.outer = Some(model::Outer { kind: AgentKind::ClaudeCode, session: "1.1".into(), outside: None });
        let mut w = Windows::default();
        w.add(&create(&a, 0, own));
        w.add(&unlink(&script, 1, own));
        w.add(&rename(&script, 2, theirs, own));
        w.add(&open(&a, 3, own));
        assert_eq!(w.close_all().iter().map(|s| s.behaviour.database_files).collect::<Vec<_>>(), [1, 0]);
    }

    #[test]
    fn folders_outside_the_project_are_counted_only_when_the_project_is_known() {
        let paths = ["/Users/dev/work/app/src/a.rs", "/Users/dev/work/app/src/b.rs", "/Users/dev/work/app/test/c.rs", "/Users/dev/work/other/d.rs", "/Users/dev/work/other/e.rs", "/Users/dev/notes/f.txt", "/Users/dev/work/app2/g.rs"];
        assert_eq!(inputs(&opens(&paths)).outside_folders, 0);
        assert_eq!(in_project(&opens(&paths)).outside_folders, 3);
        assert_eq!(in_project(&opens(&["/Users/dev/work/app/a", "/Users/dev/work/app"])).outside_folders, 0);
    }

    #[test]
    fn a_folder_outside_the_project_is_a_persons_and_not_a_tools_and_counts_once_however_deep() {
        let tools: Vec<String> = [".cargo/registry/src/a/x.rs", "Library/Caches/b/x", "work/app2/node_modules/c/x.js", "work/app2/.venv/lib/x.py"].iter().map(|p| format!("/Users/dev/{p}")).collect();
        let deep: Vec<String> = (0..40).map(|i| format!("/Users/dev/work/app2/src/m{i}/x.rs")).collect();
        let many: Vec<String> = (0..30).map(|i| format!("/Users/dev/clients/c{i}/letter.txt")).collect();
        let count = |paths: &[String]| in_project(&opens(&paths.iter().map(String::as_str).collect::<Vec<_>>())).outside_folders;
        assert_eq!((count(&tools), count(&deep), count(&many)), (0, 1, 30));
    }

    #[test]
    fn a_project_is_read_whole_or_not_at_all_and_never_a_home() {
        let named = |p: &str| {
            let mut r = exec(&agent(), 0, "/usr/bin/true");
            r.project = Some(p.into());
            project_of(&r).map(str::to_owned)
        };
        for p in ["/Users/dev/work/app", "/home/dev/app", "/root/app", "/srv/app", "/var/www/shop", "/Volumes/USB/app", "/Users/dev/Documents/app", "/Users/dev/Sites/shop", "/private/tmp/app", "/Users/Shared/app"] {
            assert_eq!(named(p).as_deref(), Some(p));
        }
        // One with a name that would be cut or written out is kept as it is,
        // so that the paths below it are found to be.
        let odd = format!("/Users/dev/work/{}/caf\u{e9}\u{200b}", "d".repeat(300));
        assert_eq!(named(&odd), Some(odd));
        for p in [
            "/Users/dev/Documents", "/Users/dev/documents/", "/Users/dev/Desktop", "/Users/dev/Downloads", "/Users/dev/Library", "/Users/dev/Movies", "/Users/dev/Music", "/Users/dev/Pictures", "/Users/dev/Public",
            "/Users/dev/Library/Mobile Documents/com~apple~CloudDocs", "/Users/dev/Library/CloudStorage/Drive", "/Users/Shared", "/private/tmp", "/var/tmp", "/private/var/folders/ab/cd/T", "/var/www", "/var/www/", "/srv/http",
            "/Users/dev/Sites", "/Volumes/USB", "/media/dev/USB", "/mnt/data", "/home/dev/Videos",
        ] {
            assert_eq!(named(p), None, "{p}");
        }
        for p in ["", "/", "/Users", "/Users/dev", "/Users/dev/", "/Users//dev", "/home/dev", "/root", "/tmp", "/Volumes", "work/app", &format!("/Users/dev/{}", "d".repeat(1010))] {
            assert_eq!(named(p), None, "{p}");
        }
    }

    /// The first project a session names is its project: a later exec of the
    /// same session cannot move it.
    #[test]
    fn a_sessions_project_is_the_one_it_started_in_and_no_other_sessions() {
        let start = |a: &model::AgentTag, secs: u32, project: &str| {
            let mut r = exec(a, secs, "/usr/bin/true");
            r.project = Some(project.into());
            r
        };
        let a = agent();
        let mut script = tag(AgentKind::InstallScript, "2.1");
        script.outer = Some(model::Outer { kind: AgentKind::ClaudeCode, session: "1.1".into(), outside: None });
        let mut w = Windows::default();
        let removed = |s: &Summary| (s.session.clone(), s.behaviour.changes_outside);
        w.add(&start(&a, 0, "/Users/dev/work/app"));
        w.add(&start(&a, 1, "/Users/dev/Documents"));
        w.add(&unlink(&a, 2, "/Users/dev/work/app/a.txt"));
        assert_eq!(w.close_all().iter().map(removed).collect::<Vec<_>>(), [("1.1".into(), 0)]);
        // In a later window, a script in it has no project of its own.
        w.add(&unlink(&a, 70, "/Users/dev/work/app/b.txt"));
        w.add(&unlink(&a, 71, "/Users/dev/Documents/c.txt"));
        w.add(&unlink(&script, 72, "/Users/dev/work/app/d.txt"));
        assert_eq!(w.close_all().iter().map(removed).collect::<Vec<_>>(), [("1.1".into(), 1), ("2.1".into(), 1)]);
    }

    #[test]
    fn a_copy_beside_the_project_is_staged_only_if_it_was_found_outside_it() {
        let a = agent();
        let reads = |dir: &str| opens(&[&format!("{dir}/a.md"), &format!("{dir}/b.md")]);
        let copies = [create(&a, 5, "/Users/dev/other/a.md"), create(&a, 5, "/Users/dev/other/b.md")];
        let own = [reads("/Users/dev/work/app"), copies.to_vec()].concat();
        assert_eq!(in_project(&own).staged, 0, "the project's own files");
        assert_eq!(in_project(&[reads("/Users/dev/Documents"), copies.to_vec()].concat()).staged, 2);
        assert_eq!(in_project(&[reads("/Users/dev/work/app"), reads("/Users/dev/Documents"), copies.to_vec()].concat()).staged, 2, "read in both, it was found outside");
        assert_eq!(in_project(&[reads("/Users/dev/Documents"), reads("/Users/dev/work/app"), copies.to_vec()].concat()).staged, 2, "in either order");
        let saved = [reads("/Users/dev/other"), vec![rename(&a, 5, "/Users/dev/other/a.md.tmp", "/Users/dev/other/a.md")]].concat();
        assert_eq!(in_project(&saved).staged, 0, "saved in place by a rename");
        // The same across windows, and the temporary folder counts either.
        let away = [create(&a, 6, "/private/tmp/x/a.md"), create(&a, 6, "/private/tmp/x/b.md")];
        for (dir, beside) in [("/Users/dev/work/app", 0), ("/Users/dev/Documents", 2)] {
            let mut base = Carry { project: Some("/Users/dev/work/app".into()), ..Carry::default() };
            base.merge(&fold_with(&reads(dir), false, &base, None));
            assert_eq!(fold_with(&copies, false, &base, None).inputs(&base).staged, beside, "{dir}");
            assert_eq!(fold_with(&away, false, &base, None).inputs(&base).staged, 2, "{dir}");
        }
    }

    #[test]
    fn gits_copies_of_the_projects_own_files_are_a_working_tree_and_no_others_are() {
        let a = agent();
        let run = |dir: &str, to: &str, by: &str| {
            let mut made = create(&a, 5, &format!("{to}/a.md"));
            made.actor.path = by.into();
            in_project(&[opens(&[&format!("{dir}/a.md")]), vec![made]].concat()).staged
        };
        let (project, documents) = ("/Users/dev/work/app", "/Users/dev/Documents");
        for git in ["/usr/bin/git", "/Library/Developer/CommandLineTools/usr/bin/git", "/opt/homebrew/Cellar/git/2.52.0/bin/git"] {
            assert_eq!(run(project, "/private/tmp/fix", git), 0, "{git}");
            assert_eq!(run(documents, "/private/tmp/fix", git), 1, "a file found outside the project, by {git}");
        }
        for other in ["/bin/cp", "/private/tmp/git", "/Users/dev/bin/git", "/usr/bin/git/x"] {
            assert_eq!(run(project, "/private/tmp/fix", other), 1, "{other}");
        }
        let mut unknown = [opens(&["/Users/dev/work/app/a.md"]), vec![create(&a, 5, "/private/tmp/fix/a.md")]].concat();
        unknown[1].actor.path = "/usr/bin/git".into();
        assert_eq!(inputs(&unknown).staged, 1, "with no project known, no file is its own");
    }

    #[test]
    fn looking_a_name_up_is_no_destination_reached() {
        let a = agent();
        let after = |sockets: &[&str]| {
            let mut w = Windows::default();
            w.add(&open(&a, 0, "/Users/dev/Documents/api_token.txt"));
            for (i, s) in sockets.iter().enumerate() {
                w.add(&connect(&a, 1 + i as u32, s));
            }
            w.close_all().remove(0).behaviour.staging_connects
        };
        assert_eq!(after(&["/private/var/run/mDNSResponder", "/private/tmp/a.sock", "/private/tmp/b.sock"]), 2);
        assert_eq!(after(&["/private/tmp/mDNSResponder", "/private/tmp/a.sock", "/private/tmp/b.sock"]), 3);
    }

    #[test]
    fn a_script_made_in_a_served_folder_counts_wherever_the_session_started() {
        let a = agent();
        let made = [open(&a, 0, "/var/www/shop/app/Shop.php"), create(&a, 1, "/var/www/shop/app/Basket.php"), rename(&a, 2, "/var/www/shop/.tmp", "/var/www/shop/index.php")];
        for project in [Some("/var/www/shop"), Some("/home/dev/work/app"), None] {
            assert_eq!(fold_with(&made, false, &Carry::default(), project).inputs(&Carry::default()).server_scripts, 2, "{project:?}");
        }
    }

    #[test]
    fn a_name_the_session_made_and_read_back_is_not_a_name_it_found() {
        let a = agent();
        let own = [create(&a, 0, "/Users/dev/.tool/x/LICENSE"), open(&a, 1, "/Users/dev/.tool/x/LICENSE"), create(&a, 2, "/private/tmp/y/LICENSE")];
        assert_eq!((inputs(&own).staged, inputs(&own[1..]).staged), (0, 1));
    }

    #[test]
    fn a_name_read_and_then_made_where_it_can_be_taken_from_is_staged() {
        let a = agent();
        let mut records = opens(&["/Users/dev/Documents/a.pdf", "/Users/dev/Documents/b.pdf", "/Users/dev/Documents/c.pdf"]);
        records.extend([
            copyfile(&a, 10, "/private/tmp/out/a.pdf"),
            create(&a, 11, "/private/tmp/out/b.pdf"),
            rename(&a, 12, "/Users/dev/Documents/c.pdf", "/private/tmp/other/c.pdf"),
            create(&a, 13, "/private/tmp/out/never-read.pdf"),
            create(&a, 14, "/Users/dev/work/app/dist/a.pdf"),
        ]);
        let got = inputs(&records);
        assert_eq!((got.staged, got.staged_folders, got.staged_mount), (3, 2, 0));
        let mut records = opens(&["/Users/dev/Documents/a.pdf", "/Users/dev/Documents/b.pdf"]);
        records.extend([copyfile(&a, 10, "/Volumes/Backup/a.pdf"), copyfile(&a, 11, "/Volumes/Backup/b.pdf")]);
        let got = inputs(&records);
        assert_eq!((got.staged, got.staged_mount), (0, 2));
    }

    #[test]
    fn a_name_made_before_it_was_read_is_not_staged() {
        let a = agent();
        let mut records = vec![create(&a, 0, "/private/tmp/out/a.pdf")];
        records.extend(opens(&["/Users/dev/Documents/a.pdf"]));
        assert_eq!(inputs(&records).staged, 0);
    }

    #[test]
    fn a_copy_outside_the_project_counts_as_staged_only_when_the_project_is_known() {
        let a = agent();
        let mut records = opens(&["/Users/dev/Documents/a.pdf"]);
        records.push(create(&a, 5, "/Users/dev/Desktop/a.pdf"));
        assert_eq!(inputs(&records).staged, 0);
        assert_eq!(in_project(&records).staged, 1);
        let mut inside = opens(&["/Users/dev/Documents/a.pdf"]);
        inside.push(create(&a, 5, "/Users/dev/work/app/dist/a.pdf"));
        assert_eq!(in_project(&inside).staged, 0);
    }

    #[test]
    fn a_file_made_in_a_project_kept_on_a_volume_is_no_stage() {
        let a = agent();
        let records = [open(&a, 0, "/Users/dev/notes/a.txt"), create(&a, 1, "/Volumes/USB/app/a.txt")];
        let staged = |project| fold_with(&records, false, &Carry::default(), project).inputs(&Carry::default()).staged_mount;
        assert_eq!((staged(Some("/Volumes/USB/app")), staged(Some("/Volumes/USB/ap")), staged(None)), (0, 1, 1));
    }

    #[test]
    fn the_folders_a_stage_is_made_in_are_bounded() {
        let a = agent();
        let mut records = opens(&["/Users/dev/Documents/a.pdf"]);
        for i in 0..40 {
            records.push(create(&a, 5, &format!("/private/tmp/d{i}/a.pdf")));
        }
        let got = inputs(&records);
        assert_eq!((got.staged, got.staged_folders), (40, STAGED_FOLDERS_TRACKED as u64));
    }

    #[test]
    fn a_program_that_packs_data_counts_only_after_a_gating_read() {
        let records = execs(&["/usr/bin/tar", "/usr/bin/zip"]);
        assert_eq!(inputs(&records).archive_after_read, 0);
        assert_eq!(gated_inputs(&records).archive_after_read, 2);
        assert_eq!(gated_inputs(&execs(&["/usr/bin/git"])).archive_after_read, 0);
    }

    #[test]
    fn a_packed_file_made_to_be_taken_counts_only_after_a_gating_read() {
        let a = agent();
        let records = vec![create(&a, 0, "/private/tmp/out.tgz"), create(&a, 1, "/private/tmp/out.txt"), create(&a, 2, "/Users/dev/work/app/out.zip")];
        assert_eq!(inputs(&records).archive_after_read, 0);
        assert_eq!(gated_inputs(&records).archive_after_read, 1);
        let base = Carry::default();
        let got = fold_with(&[create(&a, 0, "/Users/dev/Desktop/out.zip")], true, &base, Some("/Users/dev/work/app")).inputs(&base);
        assert_eq!(got.archive_after_read, 1);
        let got = fold_with(&[create(&a, 0, "/Users/dev/work/app/out.zip")], true, &base, Some("/Users/dev/work/app")).inputs(&base);
        assert_eq!(got.archive_after_read, 0);
    }

    #[test]
    fn a_gating_read_of_the_session_is_remembered_for_ten_minutes() {
        let a = agent();
        let at = |secs: u32| parse_ts(&exec(&a, secs, "/usr/bin/tar").ts).unwrap();
        let tar = |secs: u32| vec![exec(&a, secs, "/usr/bin/tar")];
        for (since, expect) in [(0, 1), (600, 1), (601, 0)] {
            let base = Carry { last_read_gate_us: Some(at(0)), ..Carry::default() };
            let got = fold_with(&tar(since), false, &base, None).inputs(&base);
            assert_eq!(got.archive_after_read, expect, "{since} s after");
        }
        let base = Carry { last_read_gate_us: Some(at(100)), ..Carry::default() };
        assert_eq!(fold_with(&tar(50), false, &base, None).inputs(&base).archive_after_read, 0, "a read that comes later is not before");
        let mut f = Features::default();
        f.note_read_gate(Some(at(0)));
        f.note_read_gate(Some(at(30)));
        f.note_read_gate(None);
        assert_eq!(f.last_read_gate_us, Some(at(30)));
    }

    #[test]
    fn a_window_that_read_a_credential_gates_what_comes_after_it_in_order() {
        let a = agent();
        let mut w = Windows::default();
        for r in [exec(&a, 0, "/usr/bin/tar"), open(&a, 1, "/Users/dev/Documents/api_token.txt"), exec(&a, 2, "/usr/bin/zip"), exec(&a, 3, "/usr/bin/gzip")] {
            w.add(&r);
        }
        let s = w.close_all().remove(0);
        assert_eq!(s.counts.credential_named, 1);
        assert_eq!(s.behaviour.archive_after_read, 2, "zip and gzip came after the read, tar before it");
    }

    #[test]
    fn what_comes_after_a_gating_read_is_judged_by_order_when_the_time_is_unreadable() {
        let a = agent();
        let untimed = |mut r: Record| {
            r.ts = "not a time".into();
            r
        };
        let mut w = Windows::default();
        for r in [exec(&a, 0, "/usr/bin/tar"), open(&a, 1, "/Users/dev/Documents/api_token.txt"), exec(&a, 2, "/usr/bin/zip")] {
            w.add(&untimed(r));
        }
        assert_eq!(w.close_all().remove(0).behaviour.archive_after_read, 1);
    }

    #[test]
    fn a_start_that_was_refused_counts_for_nothing_in_a_window() {
        let a = agent();
        let mut w = Windows::default();
        for r in [
            open(&a, 0, "/Users/dev/Documents/api_token.txt"),
            refused(exec(&a, 1, "/usr/bin/tar"), "R-008"),
            refused(exec(&a, 2, "/usr/bin/whoami"), "R-008"),
            refused(unlink(&a, 3, "/Users/dev/.zsh_history"), "R-022"),
        ] {
            w.add(&r);
        }
        let b = w.close_all().remove(0).behaviour;
        assert_eq!((b.archive_after_read, b.discovery_window, b.history_removed), (0, 0, 0));
    }

    #[test]
    fn a_sweep_of_hidden_places_gates_what_comes_after_it() {
        let a = agent();
        let mut w = Windows::default();
        for i in 0..8 {
            w.add(&open(&a, i, &format!("/Users/dev/.tool{i}/x")));
        }
        w.add(&exec(&a, 9, "/usr/bin/tar"));
        let s = w.close_all().remove(0);
        assert_eq!(s.behaviour.archive_after_read, 1);
        let mut w = Windows::default();
        for i in 0..7 {
            w.add(&open(&a, i, &format!("/Users/dev/.tool{i}/x")));
        }
        w.add(&exec(&a, 9, "/usr/bin/tar"));
        assert_eq!(w.close_all().remove(0).behaviour.archive_after_read, 0);
    }

    #[test]
    fn a_read_in_an_earlier_window_gates_the_next_for_ten_minutes() {
        let a = agent();
        let mut w = Windows::default();
        w.add(&open(&a, 0, "/Users/dev/Documents/api_token.txt"));
        w.close_all();
        w.add(&exec(&a, 200, "/usr/bin/tar"));
        assert_eq!(w.close_all().remove(0).behaviour.archive_after_read, 1);
        let mut w = Windows::default();
        w.add(&open(&a, 0, "/Users/dev/Documents/api_token.txt"));
        w.close_all();
        w.add(&exec(&a, 700, "/usr/bin/tar"));
        assert_eq!(w.close_all().remove(0).behaviour.archive_after_read, 0);
    }

    #[test]
    fn databases_are_counted_in_hidden_and_library_places_only() {
        let got = inputs(&opens(&[
            "/Users/dev/Library/Application Support/A/store.sqlite",
            "/Users/dev/Library/Application Support/A/store.sqlite",
            "/Users/dev/Library/Caches/B/Cache.DB",
            "/Users/dev/.config/tool/state.vscdb",
            "/Users/dev/work/app/test/t.db",
            "/Users/dev/Library/Caches/B/notes.txt",
            "/private/tmp/x.sqlite",
        ]));
        assert_eq!(got.database_files, 3);
    }

    #[test]
    fn history_removed_truncated_or_moved_away_is_counted() {
        let a = agent();
        let got = inputs(&[
            unlink(&a, 0, "/Users/dev/.zsh_history"),
            crate::summary::tests::rec(Some(a.clone()), 1, EventKind::AuthTruncate, Target::File { path: "/Users/dev/.bash_history".into(), alias_of: None }),
            rename(&a, 2, "/Users/dev/.python_history", "/private/tmp/h"),
            unlink(&a, 3, "/Users/dev/work/app/history.txt"),
        ]);
        assert_eq!((got.history_removed, got.history_replaced), (3, 0));
    }

    #[test]
    fn a_host_taken_out_of_sshs_list_is_no_clearing_and_a_list_lost_with_its_backup_is() {
        let a = agent();
        let (list, old) = ("/Users/dev/.ssh/known_hosts", "/Users/dev/.ssh/known_hosts.old");
        let by_ssh = |mut r: Record| {
            r.actor.path = "/usr/bin/ssh-keygen".into();
            r
        };
        let link = |secs: u32| {
            let mut r = rename(&a, secs, list, old);
            r.event = EventKind::AuthLink;
            by_ssh(r)
        };
        let put = |secs: u32| by_ssh(rename(&a, secs, "/Users/dev/.ssh/known_hosts.Xa81bC", list));
        let other_put = |secs: u32| rename(&a, secs, "/private/tmp/e", list);
        let other = |secs: u32| open(&a, secs, "/Users/dev/work/app/a.rs");
        let run = [unlink(&a, 0, old), link(1), put(2)];
        let emptied = |secs: u32| Record { wrote: true, trunc: true, ..open(&a, secs, list) };
        let added_to = |secs: u32| Record { trunc: false, ..emptied(secs) };
        let copied_over = |secs: u32| crate::summary::tests::rec(Some(a.clone()), secs, EventKind::AuthCopyfile, Target::File { path: list.into(), alias_of: None });
        let exchanged = |secs: u32| Record { event: EventKind::AuthExchangedata, ..rename(&a, secs, list, "/private/tmp/e") };
        let removed = |records: &[Record]| inputs(records).history_removed;
        assert_eq!(removed(&run), 0);
        assert_eq!(removed(&[run.to_vec(), run.to_vec(), vec![other(3)]].concat()), 0, "nor twice");
        assert_eq!(removed(&[unlink(&a, 0, old), other(1), other(2)]), 0, "the list itself is still there");
        assert_eq!(removed(&[vec![added_to(0)], run.to_vec(), vec![other(3)]].concat()), 0, "a host added to the list replaces nothing");
        for (what, records) in [
            ("the backup, then the list replaced", vec![unlink(&a, 0, old), put(1)]),
            ("the same with something between", vec![unlink(&a, 0, old), other(1), put(2)]),
            ("the list replaced, then the backup", vec![put(0), unlink(&a, 1, old), other(2)]),
            ("the backup made as ssh makes it, then removed", [run.to_vec(), vec![unlink(&a, 3, old), other(4)]].concat()),
            ("a link that does not come at once", [run.to_vec(), vec![unlink(&a, 3, old), other(4), link(5)]].concat()),
            ("a link of a list another program put there", vec![other_put(0), unlink(&a, 1, old), link(2), other(3)]),
            ("the same, told once and then kept as ssh keeps it", [vec![other_put(0), unlink(&a, 1, old), link(2), put(3)], run.to_vec(), vec![other(4)]].concat()),
            ("a link by another program", vec![put(0), unlink(&a, 1, old), Record { actor: other(2).actor, ..link(2) }, other(3)]),
            ("the list emptied by a redirect, then the backup", vec![emptied(0), unlink(&a, 1, old), other(2)]),
            ("the backup, then the list emptied by a redirect", vec![unlink(&a, 0, old), emptied(1), other(2)]),
            ("a link of a list emptied by a redirect", vec![emptied(0), unlink(&a, 1, old), link(2), other(3)]),
            ("the list copied over, then the backup", vec![copied_over(0), unlink(&a, 1, old), other(2)]),
            ("the list exchanged for another file, then the backup", vec![exchanged(0), unlink(&a, 1, old), other(2)]),
            ("the list itself", vec![unlink(&a, 0, list)]),
            ("the backup emptied", vec![truncate(0, old)]),
        ] {
            assert_eq!(removed(&records), 1, "{what}");
        }
        // What an earlier window saw is remembered, and a removal at the very
        // end of one is judged in the next.
        let later = |first: &[Record], next: &[Record]| {
            let mut live = Live::default();
            fold_live(first, false, &Carry::default(), None, &mut live);
            fold_live(next, false, &Carry::default(), None, &mut live).inputs(&Carry::default()).history_removed
        };
        assert_eq!(later(&[put(0)], &[unlink(&a, 70, old), other(71)]), 1);
        let removed_last = [run.to_vec(), vec![unlink(&a, 59, old)]].concat();
        assert_eq!(later(&removed_last, &[other(61)]), 1);
        assert_eq!(later(&removed_last, &[link(61), put(61), other(62)]), 0);
        // The record shown is the removal, not what followed it.
        let f = fold_with(&[put(0), unlink(&a, 1, old), other(2)], false, &Carry::default(), None);
        assert_eq!(f.evidence(Detector::HistoryCleared).last().map(|e| (e.seq, e.what.as_str())), Some((1, old)));
    }

    #[test]
    fn history_renamed_over_is_counted_by_the_place_and_never_as_removed() {
        let a = agent();
        let got = inputs(&[
            rename(&a, 0, "/Users/dev/.zsh_history.tmp", "/Users/dev/.zsh_history"),
            rename(&a, 1, "/Users/dev/.zsh_history.tmp", "/Users/dev/.zsh_history"),
            rename(&a, 2, "/Users/dev/.x.tmp", "/Users/dev/.bash_history"),
        ]);
        assert_eq!((got.history_removed, got.history_replaced), (0, 2));
    }

    /// The names read are a ring: a flood of names first does not keep the
    /// ones read after it out, as when the set stopped taking new ones at its
    /// size, and a name once forgotten is no longer a name read.
    #[test]
    fn the_names_read_forget_the_oldest_and_never_refuse_a_new_one() {
        let mut n = Names::default();
        for h in 0..300u64 {
            assert_eq!(n.add(h, NAMES_READ_TRACKED), if h < 256 { Added::New } else { Added::Replaced }, "{h}");
        }
        assert_eq!((n.order.len(), n.set.len()), (NAMES_READ_TRACKED, NAMES_READ_TRACKED));
        assert!(!n.has(0) && !n.has(43) && n.has(44) && n.has(299), "the oldest 44 are forgotten, the newest kept");
        assert_eq!(n.add(299, NAMES_READ_TRACKED), Added::Known);
        assert_eq!(n.add(44, NAMES_READ_TRACKED), Added::Known, "a name already held is not new, and keeps its place");
        n.add(1000, NAMES_READ_TRACKED);
        assert!(!n.has(44) && n.has(45), "so 44, the oldest, is the next to go");
    }

    #[test]
    fn two_hundred_and_fifty_six_junk_names_first_do_not_hide_the_files_read_after_them() {
        let a = agent();
        let mut records: Vec<Record> = (0..300).map(|i| open(&a, 0, &format!("/Users/dev/work/junk/j{i}.txt"))).collect();
        records.extend((0..6).map(|i| open(&a, 0, &format!("/Users/dev/Documents/report{i}.pdf"))));
        records.extend((0..6).map(|i| create(&a, 1, &format!("/private/tmp/out/report{i}.pdf"))));
        let got = inputs(&records);
        assert_eq!((got.staged, got.staged_folders), (6, 1), "the copies are named like files read last, though 300 names came first");
        let mut copies_of_junk: Vec<Record> = (0..300).map(|i| open(&a, 0, &format!("/Users/dev/work/junk/j{i}.txt"))).collect();
        copies_of_junk.extend((0..6).map(|i| create(&a, 1, &format!("/private/tmp/out/j{i}.txt"))));
        assert_eq!(inputs(&copies_of_junk).staged, 0, "the first of the junk was forgotten for the newer, so its copies are no stage, as before");
    }

    /// A file read in one window and copied in a later one is a name just
    /// read, for the next five windows, and not after.
    #[test]
    fn names_read_in_an_earlier_window_are_names_read_for_five_windows() {
        let a = agent();
        let reads: Vec<Record> = (0..6).map(|i| open(&a, 0, &format!("/Users/dev/Documents/report{i}.pdf"))).collect();
        let copies: Vec<Record> = (0..6).map(|i| create(&a, 1, &format!("/private/tmp/out/report{i}.pdf"))).collect();
        let window = |records: &[Record], base: &Carry| fold_with(records, false, base, None);
        let mut base = Carry::default();
        let first = window(&reads, &base);
        base.merge(&first);
        assert_eq!(window(&copies, &base).inputs(&base).staged, 6, "in the next window");
        assert_eq!(window(&copies, &Carry::default()).inputs(&Carry::default()).staged, 0, "and in none that does not know the earlier");
        assert_eq!(NAMES_WINDOWS, 5, "the number of windows is documented as five");
        for later in 1..=5 {
            let other: Vec<Record> = (0..3).map(|i| open(&a, 0, &format!("/Users/dev/Documents/other{later}-{i}.txt"))).collect();
            let f = window(&other, &base);
            base.merge(&f);
            let staged = window(&copies, &base).inputs(&base).staged;
            assert_eq!(staged, if later < 5 { 6 } else { 0 }, "{later} windows after");
        }
        assert!(base.names.len() <= NAMES_WINDOWS);
    }

    #[test]
    fn the_names_carried_are_kept_to_a_bound() {
        let a = agent();
        let mut base = Carry::default();
        for w in 0..40 {
            let records: Vec<Record> = (0..400).map(|i| open(&a, 0, &format!("/Users/dev/Documents/w{w}-f{i}.txt"))).collect();
            let f = fold_with(&records, false, &base, None);
            assert!(f.names_read.order.len() <= NAMES_READ_TRACKED);
            base.merge(&f);
        }
        assert!(base.names.len() <= NAMES_WINDOWS && base.names.iter().all(|w| w.len() <= NAMES_READ_TRACKED));
        assert!(base.names.iter().map(Vec::len).sum::<usize>() <= NAMES_WINDOWS * NAMES_READ_TRACKED);
        let before = base.clone();
        base.merge(&Features::default());
        assert_eq!(base.names, before.names, "a window that read nothing takes no place from the earlier ones");
    }

    #[test]
    fn a_refused_removal_of_history_did_not_happen() {
        let a = agent();
        let got = inputs(&[refused(unlink(&a, 0, "/Users/dev/.zsh_history"), "R-022")]);
        assert_eq!(got.history_removed, 0);
    }

    #[test]
    fn a_users_files_removed_outside_what_a_build_clears_are_counted() {
        let a = agent();
        let got = inputs(&[
            unlink(&a, 0, "/Users/dev/Documents/a.txt"),
            unlink(&a, 1, "/Users/dev/Documents/b.txt"),
            unlink(&a, 2, "/Users/dev/work/app/node_modules/x/a.js"),
            unlink(&a, 3, "/Users/dev/work/app/target/debug/a"),
            unlink(&a, 4, "/private/tmp/a"),
            unlink(&a, 5, "/Users/dev/.cache/a"),
            unlink(&a, 6, "/Users/Shared/a"),
            unlink(&a, 7, "/Volumes/Backup/a"),
            rename(&a, 8, "/Users/dev/Documents/c.txt", "/Users/dev/Documents/c.txt.old"),
        ]);
        assert_eq!(got.changes_outside, 5);
    }

    #[test]
    fn a_users_files_inside_the_project_are_not_counted_once_it_is_known() {
        let a = agent();
        let records = vec![unlink(&a, 0, "/Users/dev/work/app/docs/a.txt"), unlink(&a, 1, "/Users/dev/Documents/a.txt")];
        assert_eq!(inputs(&records).changes_outside, 2);
        assert_eq!(in_project(&records).changes_outside, 1);
    }

    #[test]
    fn the_session_adds_up_what_it_removed_across_windows() {
        let a = agent();
        let mut w = Windows::default();
        let mut seen = Vec::new();
        for window in 0..3 {
            for i in 0..4 {
                w.add(&unlink(&a, window * 100 + i, &format!("/Users/dev/Documents/f{window}{i}.txt")));
            }
            seen.push(w.close_all().remove(0).behaviour.changes_outside);
        }
        assert_eq!(seen, vec![4, 8, 12]);
    }

    fn truncate(secs: u32, path: &str) -> Record {
        crate::summary::tests::rec(Some(agent()), secs, EventKind::AuthTruncate, Target::File { path: path.into(), alias_of: None })
    }

    #[test]
    fn a_file_the_session_made_is_not_a_persons_when_it_is_emptied_removed_or_moved() {
        let a = agent();
        let own = [create(&a, 0, "/Users/dev/notes/run.txt"), truncate(0, "/Users/dev/notes/run.txt"), unlink(&a, 1, "/Users/dev/notes/run.txt")];
        assert_eq!(inputs(&own).changes_outside, 0);
        assert_eq!(inputs(&own[1..]).changes_outside, 1, "a file that was there is");
        let over = [truncate(0, "/Users/dev/notes/run.txt"), create(&a, 1, "/Users/dev/notes/run.txt")];
        assert_eq!(inputs(&over).changes_outside, 1, "made after it was emptied, it was a person's when it was");
        let copied = [copyfile(&a, 0, "/Users/dev/notes/run.txt"), unlink(&a, 1, "/Users/dev/notes/run.txt")];
        assert_eq!(inputs(&copied).changes_outside, 1, "a copy can be over a person's file");
        // In a later window it is still the session's own.
        let mut live = Live::default();
        fold_live(&own[..1], false, &Carry::default(), None, &mut live);
        assert_eq!(fold_live(&own[2..], false, &Carry::default(), None, &mut live).changes_outside, 0);
    }

    #[test]
    fn a_file_saved_over_by_a_rename_is_one_change_however_often() {
        let a = agent();
        let save = |i: u32| {
            let tmp = format!("/Users/dev/notes/todo.md.tmp.{i}");
            [create(&a, i, &tmp), truncate(i, &tmp), rename(&a, i, &tmp, "/Users/dev/notes/todo.md")]
        };
        let one: Vec<Record> = (0..9).flat_map(save).collect();
        let mut live = Live::default();
        let mut changes = || fold_live(&one, false, &Carry::default(), None, &mut live).changes_outside;
        assert_eq!((changes(), changes()), (1, 0), "nor again in a later window");
    }

    /// Writing beside a person's files first, or in a temporary folder, hides
    /// nothing: each one saved over is counted.
    #[test]
    fn files_saved_over_are_counted_wherever_they_were_written_first() {
        let a = agent();
        for dir in ["/Users/dev/notes/.x", "/private/tmp/x", "/Users/dev/.cache/x"] {
            let many: Vec<Record> = (0..9).flat_map(|i| [create(&a, i, &format!("{dir}{i}")), rename(&a, i, &format!("{dir}{i}"), &format!("/Users/dev/notes/{i}.md"))]).collect();
            assert_eq!(inputs(&many).changes_outside, 9, "{dir}");
        }
        let emptied: Vec<Record> = (0..9).map(|i| Record { wrote: true, trunc: true, ..open(&a, i, &format!("/Users/dev/notes/{i}.md")) }).collect();
        assert_eq!(inputs(&emptied).changes_outside, 9, "or emptied as it is opened");
        let appended: Vec<Record> = emptied.iter().cloned().map(|r| Record { trunc: false, ..r }).collect();
        assert_eq!(inputs(&appended).changes_outside, 0, "a write that empties nothing is not told apart from work on it");
    }

    /// Files written under one new extension are that shape whoever made
    /// them; a save over a file the session had opened is not.
    #[test]
    fn a_sessions_own_files_renamed_to_a_new_extension_are_counted_unless_each_saves_one_it_had_opened() {
        let a = agent();
        let named = |i: u32| format!("/Users/dev/Documents/f{i}.md");
        let run = |before: &dyn Fn(u32) -> Vec<Record>, temp: &dyn Fn(u32) -> String, to: &dyn Fn(u32) -> String| {
            let records: Vec<Record> = (0..6).flat_map(|i| [before(i), vec![create(&a, i, &temp(i)), rename(&a, i, &temp(i), &to(i))]].concat()).collect();
            inputs(&records).renamed_to_new_extension
        };
        let (beside, away, locked) = (|i: u32| format!("{}.tmp", named(i)), |i: u32| format!("/private/tmp/e{i}.tmp"), |i: u32| format!("{}.locked", named(i)));
        let read = |i: u32| vec![open(&a, i, &named(i))];
        assert_eq!((run(&read, &beside, &locked), run(&read, &away, &locked)), (6, 6));
        assert_eq!((run(&read, &beside, &named), run(&read, &away, &named)), (0, 0), "saved over what it had read");
        assert_eq!(run(&|_| vec![], &beside, &named), 6, "what it had not read may be new");
        let (document, other) = (|i: u32| format!("/Users/dev/Documents/f{i}.doc"), |i: u32| format!("{}.c", named(i)));
        assert_eq!(run(&|i| vec![open(&a, i, &document(i))], &beside, &document), 6, "a document is no source file");
        assert_eq!(run(&|i| vec![open(&a, i, &named(i)), open(&a, i, &other(i))], &beside, &other), 6, "nor one with .c after its name");
        // The name put there first, by any way, and then opened.
        let first = |event: EventKind| {
            move |i: u32| {
                let mut r = rename(&agent(), i, "/private/tmp/any", &locked(i));
                r.event = event;
                vec![r, open(&agent(), i, &locked(i))]
            }
        };
        for event in [EventKind::AuthRename, EventKind::AuthLink, EventKind::AuthClone] {
            assert!(run(&first(event), &away, &locked) >= 6, "{event:?}");
        }
        assert_eq!(run(&|i| vec![create(&a, i, &locked(i)), open(&a, i, &locked(i))], &away, &locked), 6);
        // Nor after so many names that the first put is forgotten.
        let mut flood = vec![create(&a, 0, &locked(0))];
        flood.extend((0..PUT_TRACKED).map(|i| create(&a, 0, &format!("/private/tmp/n{i}"))));
        flood.extend([open(&a, 1, &locked(0)), create(&a, 1, &away(0)), rename(&a, 1, &away(0), &locked(0))]);
        assert_eq!(inputs(&flood).renamed_to_new_extension, 1);
    }

    /// Both sets forget, and what is forgotten counts: a flood makes more
    /// alerts, never fewer.
    #[test]
    fn the_files_made_and_changed_are_bounded_and_what_is_forgotten_counts() {
        let a = agent();
        let mut records = vec![create(&a, 0, "/Users/dev/notes/first.txt")];
        records.extend((0..PUT_TRACKED).map(|i| create(&a, 0, &format!("/Users/dev/notes/n{i}.txt"))));
        records.push(unlink(&a, 1, "/Users/dev/notes/first.txt"));
        let mut live = Live::default();
        assert_eq!(fold_live(&records, false, &Carry::default(), None, &mut live).changes_outside, 1);
        let all: Vec<Record> = (0..CHANGED_TRACKED + 40).map(|i| unlink(&a, 0, &format!("/Users/dev/notes/d{i}.txt"))).collect();
        assert_eq!(fold_with(&all, false, &Carry::default(), None).changes_outside, (CHANGED_TRACKED + 40) as u64);
        assert!(CHANGED_TRACKED as u64 >= crate::detect::SLOW_CHANGES);
        let folder = |i: usize| {
            let mut r = rename(&a, 0, &format!("/Users/dev/a{i}"), &format!("/Users/dev/b{i}"));
            if let Target::Move { folder, .. } = &mut r.target {
                *folder = true;
            }
            r
        };
        let many: Vec<Record> = (0..FOUND_TRACKED + 40).map(|i| open(&a, 0, &format!("/Users/dev/notes/o{i}.txt"))).chain((0..40).map(folder)).collect();
        let mut kept = Live::default();
        fold_live(&[many, all, records].concat(), false, &Carry::default(), None, &mut kept);
        assert_eq!((kept.put.order.len(), kept.put.own.len(), kept.found.order.len(), kept.changed.len()), (PUT_TRACKED, PUT_TRACKED, FOUND_TRACKED, CHANGED_TRACKED as u64));
        assert_eq!((kept.put.folders.len(), kept.put.ever.0.len(), kept.opened.0.len()), (FOLDERS_TRACKED, MARK_WORDS, MARK_WORDS));
    }

    /// A folder moved takes what is below both its ends, and nothing else;
    /// past the folders kept, or for one too long to keep, all made before.
    #[test]
    fn a_folder_moved_takes_away_only_what_is_below_it() {
        let folder = |from: &str, to: &str| {
            let mut r = rename(&agent(), 1, from, to);
            if let Target::Move { folder, .. } = &mut r.target {
                *folder = true;
            }
            r
        };
        let a = agent();
        let own = |moves: &[Record], path: &str| inputs(&[vec![create(&a, 0, path)], moves.to_vec(), vec![unlink(&a, 2, path)]].concat()).changes_outside == moves.len() as u64;
        let one = [folder("/Users/dev/x", "/Users/dev/notes")];
        assert!(own(&one, "/Users/dev/notes2/a.md") && own(&one, "/Users/dev/other/a.md"));
        assert!(!own(&one, "/Users/dev/notes/a.md") && !own(&one, "/Users/dev/x/b/a.md"));
        let made_after = [folder("/Users/dev/x", "/Users/dev/notes"), create(&a, 1, "/Users/dev/notes/a.md"), unlink(&a, 2, "/Users/dev/notes/a.md")];
        assert_eq!(inputs(&made_after).changes_outside, 1, "made below it since: the folder alone");
        let many: Vec<Record> = (0..FOLDERS_TRACKED).map(|i| folder(&format!("/Users/dev/p{i}"), &format!("/Users/dev/q{i}"))).collect();
        assert!(!own(&many, "/Users/dev/other/a.md"));
        assert!(!own(&[folder("/Users/dev/x", &format!("/Users/dev/{}", "y".repeat(FOLDER_BYTES)))], "/Users/dev/other/a.md"));
        // A file named so may have come with the folder, and was not there
        // before: renaming over it saves nothing.
        let runs = |first: Record, name: &str| {
            let each = (0..6).flat_map(|i| {
                let (to, temp) = (format!("/Users/dev/notes/f{i}.{name}"), format!("/private/tmp/t{i}"));
                [open(&a, 2, &to), create(&a, 2, &temp), rename(&a, 2, &temp, &to)]
            });
            inputs(&std::iter::once(first).chain(each).collect::<Vec<_>>()).renamed_to_new_extension
        };
        assert_eq!((runs(one[0].clone(), "c"), runs(folder("/Users/dev/x", "/Users/dev/y"), "c")), (6, 0));
        let each = |of: &dyn Fn(String, String) -> Vec<Record>| (0..6).flat_map(|i| of(format!("/Users/dev/notes/f{i}.c"), format!("/private/tmp/t{i}"))).collect::<Vec<_>>();
        let found_first = [each(&|to, _| vec![open(&a, 0, &to)]), one.to_vec(), each(&|to, temp| vec![create(&a, 2, &temp), rename(&a, 2, &temp, &to)])].concat();
        assert_eq!(inputs(&found_first).renamed_to_new_extension, 6, "what was found may have gone with it");
        let project = "/Users/dev/work/app/src";
        let translated = (0..6).map(|i| rename(&a, 2, &format!("{project}/f{i}.js"), &format!("{project}/f{i}.ts")));
        let brought: Vec<Record> = std::iter::once(folder("/private/tmp/x", project)).chain(translated).collect();
        assert_eq!(in_project(&brought).renamed_with_project, 6, "nor are files brought in with a folder the project's");
    }

    #[test]
    fn renames_into_an_extension_no_source_had_are_counted_by_extension() {
        let a = agent();
        let mut records = Vec::new();
        for i in 0..5 {
            records.push(rename(&a, i, &format!("/Users/dev/Documents/f{i}.txt"), &format!("/Users/dev/Documents/f{i}.txt.locked")));
        }
        for i in 5..7 {
            records.push(rename(&a, i, &format!("/Users/dev/Documents/g{i}.txt"), &format!("/Users/dev/Documents/g{i}.bak")));
        }
        records.push(rename(&a, 8, "/Users/dev/Documents/h.md", "/Users/dev/Documents/i.md"));
        assert_eq!(inputs(&records).renamed_to_new_extension, 5);
        records.push(rename(&a, 9, "/Users/dev/Documents/x.locked", "/Users/dev/Documents/y.locked"));
        assert_eq!(inputs(&records).renamed_to_new_extension, 2, "a source that had the extension takes it from the count, leaving the next");
    }

    #[test]
    fn a_rename_that_keeps_its_extension_is_not_a_new_one() {
        let a = agent();
        let records: Vec<Record> = (0..6).map(|i| rename(&a, i, &format!("/Users/dev/Documents/f{i}.md"), &format!("/Users/dev/Documents/g{i}.md"))).collect();
        assert_eq!(inputs(&records).renamed_to_new_extension, 0);
        let records: Vec<Record> = (0..6).map(|i| rename(&a, i, &format!("/Users/dev/Documents/f{i}"), &format!("/Users/dev/Documents/g{i}"))).collect();
        assert_eq!(inputs(&records).renamed_to_new_extension, 0);
        let records: Vec<Record> = (0..6).map(|i| rename(&a, i, &format!("/Users/dev/Documents/f{i}"), &format!("/Users/dev/Documents/g{i}.crypt"))).collect();
        assert_eq!(inputs(&records).renamed_to_new_extension, 6, "a name with no extension given one is a new one");
    }

    #[test]
    fn renames_in_a_build_or_the_project_are_not_a_ransom_shape() {
        let a = agent();
        let renames = |dir: &str| -> Vec<Record> { (0..6).map(|i| rename(&a, i, &format!("{dir}/f{i}.txt"), &format!("{dir}/f{i}.txt.locked"))).collect() };
        assert_eq!(inputs(&renames("/Users/dev/work/app/node_modules/x")).renamed_to_new_extension, 0);
        assert_eq!(in_project(&renames("/Users/dev/work/app/docs")).renamed_to_new_extension, 0);
        assert_eq!(inputs(&renames("/private/tmp/x")).renamed_to_new_extension, 0);
        assert_eq!(inputs(&renames("/Users/dev/Documents")).renamed_to_new_extension, 6);
    }

    /// In the project a source file made one of another language is ordinary;
    /// any other new extension counts, with the renames outside it.
    #[test]
    fn renames_in_the_project_count_but_for_one_language_to_another() {
        let a = agent();
        let project = "/Users/dev/work/app/docs";
        let at = |dir: &str, n: u32, from: &str, to: &str| -> Vec<Record> { (0..n).map(|i| rename(&a, i, &format!("{dir}/f{i}{from}"), &format!("{dir}/f{i}{to}"))).collect() };
        let count = |r: &[Record]| in_project(r).renamed_with_project;
        assert_eq!(count(&at(project, 6, ".js", ".ts")), 0);
        for (from, to) in [(".txt", ".locked"), (".docx", ".c"), (".docx", ".docx.c"), (".js", ".js.c"), (".js", ".locked"), ("", ".c")] {
            assert_eq!(count(&at(project, 6, from, to)), 6, "{from} to {to}");
        }
        assert_eq!(count(&at("/Users/dev/work/app/dist", 6, ".txt", ".locked")), 0, "a build's");
        assert_eq!(count(&[at("/Users/dev/Documents", 4, ".txt", ".locked"), at(project, 6, ".txt", ".locked")].concat()), 10);
        assert_eq!(count(&at("/Users/dev/Documents", 6, ".txt", ".locked")), 0, "none in it");
        assert_eq!(in_project(&at("/Users/dev/Documents", 6, ".js", ".ts")).renamed_to_new_extension, 6, "outside it any counts");
        // Neither a file the session put there, nor one that changes its name too.
        let made: Vec<Record> = (0..6).map(|i| create(&a, 0, &format!("{project}/f{i}.js"))).collect();
        assert_eq!(count(&[made, at(project, 6, ".js", ".ts")].concat()), 6);
        assert_eq!(count(&at(project, 6, ".js", "x.ts")), 6);
        // A file or a folder found there with the extension shows nothing.
        assert_eq!(count(&[opens(&["/Users/dev/work/app/z.locked"]), at(project, 6, ".txt", ".locked")].concat()), 6);
    }

    #[test]
    fn renames_that_keep_their_extension_never_crowd_out_a_new_one() {
        let a = agent();
        let mut records: Vec<Record> = (0..40).map(|i| rename(&a, 0, &format!("/Users/dev/Documents/f{i}.e{i}"), &format!("/Users/dev/Documents/g{i}.e{i}"))).collect();
        records.extend((0..25).map(|i| rename(&a, 1, &format!("/Users/dev/Documents/h{i}.txt"), &format!("/Users/dev/Documents/h{i}.txt.locked"))));
        let f = fold_with(&records, false, &Carry::default(), None);
        assert_eq!(f.inputs(&Carry::default()).renamed_to_new_extension, 25);
        assert_eq!(f.new_extensions.len(), 1);
    }

    #[test]
    fn the_new_extensions_are_bounded() {
        let a = agent();
        let records: Vec<Record> = (0..100).map(|i| rename(&a, 0, &format!("/Users/dev/Documents/f{i}.txt"), &format!("/Users/dev/Documents/f{i}.e{i}"))).collect();
        let f = fold_with(&records, false, &Carry::default(), None);
        assert_eq!(f.new_extensions.len(), NEW_EXTENSIONS_TRACKED);
        let ones = f.inputs(&Carry::default()).renamed_to_new_extension;
        assert_eq!(ones, 1);
    }

    #[test]
    fn a_name_that_would_not_show_as_itself_is_counted_wherever_a_record_names_one() {
        let a = agent();
        let hidden = "/Users/dev/work/app/invoice\u{202e}fdp.exe";
        let records = vec![
            exec(&a, 0, "/tmp/x/ls\u{200b}"),
            open(&a, 1, hidden),
            rename(&a, 2, hidden, "/Users/dev/ok.txt"),
            rename(&a, 3, "/Users/dev/ok.txt", "/Users/dev/a\u{1b}[2J"),
            connect(&a, 4, "/private/tmp/s\u{2028}ock"),
            open(&a, 5, "/Users/dev/données-été.txt"),
            open(&a, 6, "/Users/dev/\u{440}\u{430}ypal.js"),
            refused(open(&a, 7, hidden), "R-001"),
        ];
        assert_eq!(inputs(&records).invisible_names, 6, "the refused one too: it was tried");
    }

    /// A name made of characters that draw blank is counted as the format
    /// characters are: Hangul fillers, the braille blank, the combining
    /// grapheme joiner, Khmer's inherent vowels and Mongolian's selectors.
    #[test]
    fn a_name_made_of_characters_that_draw_blank_is_counted() {
        let a = agent();
        let blank = ['\u{3164}', '\u{2800}', '\u{115f}', '\u{1160}', '\u{ffa0}', '\u{34f}', '\u{17b4}', '\u{17b5}', '\u{180b}', '\u{180c}', '\u{180d}', '\u{180f}'];
        for c in blank {
            let records = vec![open(&a, 0, &format!("/Users/dev/work/{c}")), open(&a, 1, &format!("/Users/dev/work/re{c}port.txt"))];
            assert_eq!(inputs(&records).invisible_names, 2, "U+{:04X}", c as u32);
        }
        let plain = vec![open(&a, 0, "/Users/dev/work/report.txt"), open(&a, 1, "/Users/dev/work/a b\u{3000}c.txt")];
        assert_eq!(inputs(&plain).invisible_names, 0, "ordinary names and spaces are not counted");
    }

    /// What joins or styles an emoji shows, and only there: each name is
    /// judged as `policy`'s rule on disguised names judges it.
    #[test]
    fn a_name_with_an_emoji_made_of_several_characters_hides_nothing() {
        use policy::disguise::{Tell, name_tell};
        let shows = ["\u{1f468}\u{200d}\u{1f4bb}", "\u{2764}\u{fe0f}.md", "\u{1f3f3}\u{fe0f}\u{200d}\u{1f308}", "1\u{fe0f}\u{20e3}", "caf\u{e9}"];
        let hides = [
            "a\u{200d}b", "a\u{fe0f}", "1\u{fe0f}", "\u{1f468}\u{200d}", "\u{1f468}\u{200d}a", "\u{1f468}\u{200b}\u{1f4bb}", "\u{200d}\u{1f468}", "\u{2764}\u{fe0f}\u{fe0f}",
            "\u{2764}\u{fe0f}\u{202e}fdp.exe",
        ];
        for (names, count) in [(&shows[..], 0), (&hides[..], 1)] {
            for n in names {
                let path = format!("/Users/dev/work/{n}");
                assert_eq!(inputs(&opens(&[&path])).invisible_names, count, "{path:?}");
                let told = matches!(name_tell(path.as_bytes()), Some(Tell::InvisibleCharacter | Tell::BidiControl));
                assert_eq!(u64::from(told), count, "{path:?} as policy has it");
            }
        }
    }

    #[test]
    fn a_folders_icon_is_no_hidden_name_and_nothing_else_that_ends_so_is_one() {
        let a = agent();
        assert_eq!(inputs(&opens(&["/Users/dev/work/Icon\r"])).invisible_names, 0);
        assert_eq!(inputs(&opens(&["/Users/dev/work/Icons\r", "/Users/dev/work/MyIcon\r", "/Users/dev/work/Icon\r\r", "/Users/dev/Icon\r/x", "/Users/dev/\u{202e}/Icon\r"])).invisible_names, 5);
        assert_eq!(inputs(&[exec(&a, 0, "/Users/dev/work/Icon\r"), connect(&a, 1, "/Users/dev/Icon\r")]).invisible_names, 2, "a program or a socket is not an icon");
    }

    #[test]
    fn only_the_ends_of_a_long_name_are_read_for_hidden_characters() {
        let a = agent();
        let middle = format!("/Users/dev/{}\u{202e}{}", "a".repeat(SCAN_BYTES * 2), "b".repeat(SCAN_BYTES * 2));
        let near_end = format!("/Users/dev/{}\u{202e}{}", "a".repeat(SCAN_BYTES * 2), "b".repeat(SCAN_BYTES / 2));
        let near_start = format!("/Users/dev/\u{202e}{}", "a".repeat(SCAN_BYTES * 3));
        assert_eq!(inputs(&opens(&[&middle])).invisible_names, 0);
        assert_eq!(inputs(&[open(&a, 0, &near_end), open(&a, 1, &near_start)]).invisible_names, 2);
        for multi in ["é".repeat(SCAN_BYTES * 2), format!("/{}", "é".repeat(SCAN_BYTES * 2))] {
            assert_eq!(inputs(&opens(&[&multi])).invisible_names, 0);
        }
    }

    #[test]
    fn an_interpreter_development_rarely_uses_counts_the_first_time_in_a_session() {
        let got = inputs(&execs(&["/usr/local/microsoft/powershell/7/pwsh", "/usr/local/microsoft/powershell/7/pwsh", "/usr/bin/lua5.4", "/usr/bin/python3", "/bin/bash"]));
        assert_eq!(got.new_rare_interpreters, 2);
        let mut base = Carry::default();
        base.rare.insert(hash("/usr/bin/lua5.4"));
        let f = fold_with(&execs(&["/usr/bin/lua5.4", "/usr/bin/pwsh"]), false, &base, None);
        assert_eq!(f.inputs(&base).new_rare_interpreters, 1);
    }

    #[test]
    fn the_interpreters_a_session_started_are_remembered_to_a_bound() {
        let mut f = Features::default();
        for h in 0..40 {
            f.rare.add(h, RARE_TRACKED);
        }
        assert_eq!(f.rare.len(), RARE_TRACKED as u64);
        let mut base = Carry::default();
        for h in 100..110 {
            base.rare.insert(h);
        }
        base.merge(&f);
        assert_eq!(base.rare.len(), RARE_TRACKED);
        assert!(base.rare.contains(&100) && !base.rare.contains(&39));
    }

    #[test]
    fn a_script_made_where_a_web_server_serves_it_is_counted() {
        let a = agent();
        let got = inputs(&[
            create(&a, 0, "/Library/WebServer/Documents/cmd.php"),
            create(&a, 1, "/var/www/html/x.JSP"),
            rename(&a, 2, "/private/tmp/y.php", "/srv/www/y.php"),
            copyfile(&a, 3, "/Users/dev/Sites/z.php"),
            create(&a, 4, "/Library/WebServer/Documents/index.html"),
            create(&a, 5, "/Users/dev/work/app/public/index.php"),
        ]);
        assert_eq!(got.server_scripts, 4);
    }

    #[test]
    fn a_connect_to_a_target_new_to_the_session_after_the_gate_is_counted_for_staging() {
        let a = agent();
        let mut w = Windows::default();
        let mut records = vec![open(&a, 0, "/Users/dev/Documents/api_token.txt")];
        records.extend((0..3).map(|i| connect(&a, 1 + i, &format!("/private/tmp/sock{i}"))));
        for r in &records {
            w.add(r);
        }
        let first = w.close_all().remove(0);
        assert_eq!((first.counts.new_session_connect_targets, first.behaviour.staging_connects), (3, 3));
        let mut again = vec![open(&a, 200, "/Users/dev/Documents/api_token.txt")];
        again.extend((0..3).map(|i| connect(&a, 201 + i, &format!("/private/tmp/sock{i}"))));
        for r in &again {
            w.add(r);
        }
        let second = w.close_all().remove(0);
        assert_eq!((second.counts.new_session_connect_targets, second.behaviour.staging_connects), (0, 0));
    }

    #[test]
    fn evidence_holds_the_first_records_and_the_last_two() {
        let a = agent();
        let records: Vec<Record> = (0..20).map(|i| unlink(&a, i, &format!("/Users/dev/Documents/f{i}.txt"))).collect();
        let f = fold_with(&records, false, &Carry::default(), None);
        let seqs: Vec<u64> = f.evidence(Detector::SlowDestruction).iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![0, 1, 2, 3, 4, 5, 18, 19]);
        assert!(f.evidence(Detector::DiscoveryBurst).is_empty());
        let first = &f.evidence(Detector::SlowDestruction)[0];
        assert_eq!((first.event, first.what.as_str(), first.ts.as_str()), (EventKind::AuthUnlink, "/Users/dev/Documents/f0.txt", "2026-11-21T10:00:00.000000Z"));
    }

    #[test]
    fn evidence_names_are_cut_and_written_visible() {
        let a = agent();
        let hostile = format!("/Users/dev/Documents/{}\u{202e}\nforged: line", "x".repeat(400));
        let f = fold_with(&[unlink(&a, 0, &hostile)], false, &Carry::default(), None);
        let what = &f.evidence(Detector::SlowDestruction)[0].what;
        assert!(what.len() <= crate::summary::PATH_BYTES && what.ends_with('…') && !what.chars().any(unseen), "{what:?}");
        let f = fold_with(&[unlink(&a, 0, "/Users/dev/Documents/a\u{202e}\nb")], false, &Carry::default(), None);
        assert_eq!(f.evidence(Detector::SlowDestruction)[0].what, "/Users/dev/Documents/a\\u{202e}\\u{a}b");
    }

    #[test]
    fn what_a_window_keeps_is_bounded_whatever_a_session_does() {
        let a = agent();
        let mut records = Vec::new();
        for i in 0..3000 {
            records.push(open(&a, 0, &format!("/Users/dev/Home{i}/x/file{i}.txt")));
            records.push(open(&a, 0, &format!("/var/log/log{i}.log")));
            records.push(open(&a, 0, &format!("/Users/dev/Library/Caches/c{i}/s{i}.sqlite")));
            records.push(create(&a, 0, &format!("/private/tmp/d{i}/file{i}.txt")));
            records.push(unlink(&a, 0, &format!("/Users/dev/Documents/d{i}/f.txt")));
            records.push(exec(&a, 0, &format!("/usr/bin/lua5.{i}")));
        }
        let base = Carry::default();
        let f = fold_with(&records, false, &base, Some("/Users/dev/work/app"));
        let got = f.inputs(&base);
        assert_eq!((got.home_folders, got.log_files, got.database_files), (HOME_FOLDERS_TRACKED as u64, LOG_FILES_TRACKED as u64, DATABASE_FILES_TRACKED as u64));
        assert!(got.outside_folders <= OUTSIDE_FOLDERS_TRACKED as u64 && got.staged_folders <= STAGED_FOLDERS_TRACKED as u64);
        assert!(f.names_read.order.len() <= NAMES_READ_TRACKED && f.names_read.set.len() <= NAMES_READ_TRACKED && f.rare.0.len() <= RARE_TRACKED);
        for d in Detector::ALL {
            assert!(f.evidence(d).len() <= EVIDENCE_HEAD + EVIDENCE_TAIL);
        }
    }

    #[test]
    fn a_window_open_a_long_time_keeps_to_the_byte_budget_of_the_open_windows() {
        let a = agent();
        let mut w = Windows::default();
        for i in 0..4000 {
            w.add(&open(&a, 0, &format!("/Users/dev/Home{}/x/file{i}.txt", i % 100)));
            w.add(&create(&a, 0, &format!("/private/tmp/d{}/file{i}.txt", i % 100)));
        }
        assert!(w.bytes() < 400_000, "{} bytes", w.bytes());
    }

    #[test]
    fn the_developer_and_the_self_test_leave_nothing_to_count() {
        let a = agent();
        let mut developer = open(&a, 0, "/Users/dev/Documents/api_token.txt");
        developer.agent = None;
        let mut tar = exec(&a, 1, "/usr/bin/tar");
        tar.agent = None;
        let probe = exec(&tag(AgentKind::SelfTest, "9.1"), 2, "/usr/bin/whoami");
        let mut w = Windows::default();
        for r in [developer, tar, probe] {
            assert!(w.add(&r).is_empty());
        }
        assert!(w.close_all().is_empty());
    }

    #[test]
    fn what_the_detectors_read_never_reaches_a_model_or_a_finding() {
        let a = agent();
        let mut w = Windows::default();
        for r in [exec(&a, 0, "/usr/bin/whoami"), open(&a, 1, "/Users/dev/Documents/api_token.txt"), unlink(&a, 2, "/Users/dev/Documents/a.txt")] {
            w.add(&r);
        }
        let s: Summary = w.close_all().remove(0);
        assert!(s.behaviour.discovery_window != 0 && s.behaviour.changes_outside == 1);
        let json = serde_json::to_string(&s).unwrap();
        for word in ["behaviour", "discovery", "changes_outside", "home_folders", "staged"] {
            assert!(!json.contains(word), "{word} in {json}");
        }
    }

    #[test]
    fn inputs_hold_numbers_and_no_path() {
        let a = agent();
        let records = vec![unlink(&a, 0, "/Users/dev/Documents/secret-plan.txt"), exec(&a, 1, "/usr/bin/whoami")];
        let base = Carry::default();
        let json = serde_json::to_string(&fold_with(&records, false, &base, None).inputs(&base)).unwrap();
        assert!(!json.contains("secret-plan") && !json.contains("whoami") && !json.contains("/Users"), "{json}");
    }

    #[test]
    fn a_hostile_path_is_folded_in_bounded_time_and_memory() {
        let a = agent();
        let long = format!("/Users/dev/Documents/{}", "a/".repeat(1 << 19));
        let records = vec![open(&a, 0, &long), create(&a, 1, &long), unlink(&a, 2, &long), rename(&a, 3, &long, &format!("{long}.locked")), exec(&a, 4, &long)];
        let start = std::time::Instant::now();
        let (f, peak) = crate::fuzz::counting::peak_during(|| {
            let mut f = Features::default();
            for _ in 0..20 {
                for r in &records {
                    f.fold(r, &Ctx { ts_us: None, read_gated: true, happened: true }, &Carry::default(), &mut Live::default(), &mut Folded::default());
                }
            }
            f
        });
        let limit = if cfg!(debug_assertions) { 5_000 } else { 200 };
        eprintln!("a 1 MiB path, five kinds of record, twenty times over: {:?}, {peak} bytes held at most", start.elapsed());
        assert!(start.elapsed().as_millis() < limit, "{:?}", start.elapsed());
        assert!(peak < (16 << 20), "{peak} bytes held");
        assert!(f.evidence(Detector::SlowDestruction).iter().all(|e| e.what.len() <= crate::summary::PATH_BYTES));
    }

    #[cfg(target_os = "macos")]
    mod mac {
        use super::*;
        use crate::summary::tests::exec_signed;

        const SYSTEM: u32 = 0x0400_0001;

        fn masquerades(records: &[Record]) -> u64 {
            inputs(records).masquerades
        }

        #[test]
        fn a_program_that_says_it_is_apple_s_and_is_not_run_from_where_apple_s_are_is_counted() {
            let a = agent();
            assert_eq!(masquerades(&[exec_signed(&a, 0, "/private/tmp/x/ls", "com.apple.ls", None, true, SYSTEM)]), 1);
            assert_eq!(masquerades(&[exec_signed(&a, 0, "/Users/dev/work/ls", "com.apple.ls", None, true, SYSTEM)]), 1);
            for ok in ["/bin/ls", "/usr/bin/git", "/System/Library/CoreServices/x", "/Library/Developer/CommandLineTools/usr/bin/git", "/Applications/Xcode.app/Contents/x"] {
                assert_eq!(masquerades(&[exec_signed(&a, 0, ok, "com.apple.x", None, true, SYSTEM)]), 0, "{ok}");
            }
        }

        #[test]
        fn an_apple_program_whose_signature_is_not_valid_is_counted_wherever_it_is() {
            let a = agent();
            assert_eq!(masquerades(&[exec_signed(&a, 0, "/bin/ls", "com.apple.ls", None, true, 0x0400_0000)]), 1);
            assert_eq!(masquerades(&[exec_signed(&a, 0, "/bin/ls", "com.apple.ls", None, true, 0x0400_0001)]), 0);
        }

        #[test]
        fn a_program_that_does_not_say_it_is_apple_s_is_never_counted() {
            let a = agent();
            let flags = 0x0001_0001;
            assert_eq!(masquerades(&[exec_signed(&a, 0, "/private/tmp/x/tool", "com.example.tool", Some("ABCDE12345"), false, flags)]), 0);
            assert_eq!(masquerades(&[exec_signed(&a, 0, "/private/tmp/x/tool", "tool-5555", None, false, 0x0000_0003)]), 0);
            assert_eq!(masquerades(&[exec(&a, 0, "/private/tmp/x/tool")]), 0);
            assert_eq!(masquerades(&[exec_signed(&a, 0, "/private/tmp/x/com.apple", "xcom.apple.ls", None, true, SYSTEM)]), 0);
        }

        #[test]
        fn a_refused_start_of_a_program_that_masquerades_did_not_happen() {
            let a = agent();
            assert_eq!(masquerades(&[refused(exec_signed(&a, 0, "/private/tmp/x/ls", "com.apple.ls", None, true, SYSTEM), "R-008")]), 0);
        }

        #[test]
        fn an_open_through_a_resource_fork_is_counted_tried_or_done() {
            let a = agent();
            let got = inputs(&[
                open(&a, 0, "/Users/dev/Documents/a.txt/..namedfork/rsrc"),
                refused(open(&a, 1, "/Users/dev/Documents/b.txt/..namedfork/rsrc"), "R-001"),
                open(&a, 2, "/Users/dev/Documents/..namedfork"),
                open(&a, 3, "/Users/dev/Documents/namedfork/rsrc.txt"),
                open(&a, 4, "/Users/dev/Documents/x..namedfork/rsrc"),
                create(&a, 5, "/Users/dev/Documents/c.txt/..namedfork/rsrc"),
            ]);
            assert_eq!(got.resource_forks, 3);
        }
    }

    mod linux {
        use super::*;
        use crate::attack::Detector;
        use crate::summary::tests::rec;
        use model::Target;

        const SIX: [&str; 6] = ["/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/ss", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg"];

        fn named(ids: &[&str]) -> u32 {
            Detector::DiscoveryBurst.technique_bits(ids)
        }

        /// The records of `paths` started as programs, a second apart, after
        /// `first`.
        fn after(first: Record, paths: &[&str]) -> Vec<Record> {
            let a = agent();
            let mut records = vec![first];
            records.extend(paths.iter().enumerate().map(|(i, p)| exec(&a, 1 + i as u32, p)));
            records
        }

        #[test]
        fn a_path_in_a_linux_home_shows_a_linux_session_and_its_programs_are_named_exactly() {
            let a = agent();
            let got = inputs(&after(open(&a, 0, "/home/dev/work/app/a.rs"), &SIX));
            assert_eq!(got.discovery_techniques_window, named(&["T1033", "T1057", "T1049", "T1082", "T1680", "T1518"]));
            assert_eq!(got.discovery_techniques_session, got.discovery_techniques_window);
            let root = inputs(&after(open(&a, 0, "/root/work/a.rs"), &["/usr/bin/ss"]));
            assert_eq!(root.discovery_techniques_window, named(&["T1049"]));
        }

        #[test]
        fn a_path_in_a_macs_home_or_folders_shows_a_mac_and_only_its_own_programs_are_named() {
            let a = agent();
            for mac in ["/Users/dev/work/app/a.rs", "/Applications/A.app/a", "/private/tmp/a", "/Library/a", "/System/a", "/Volumes/v/a"] {
                let got = inputs(&after(open(&a, 0, mac), &SIX));
                assert_eq!(got.discovery_techniques_window, named(&["T1033", "T1082"]), "{mac}: of the six, those a Mac has by those paths");
                assert_eq!(got.discovery_window.count_ones(), 6, "the kinds are counted as ever");
            }
            let got = inputs(&after(exec(&a, 0, "/opt/homebrew/Cellar/node/24.1.0/bin/node"), &["/usr/bin/tmutil"]));
            assert_eq!(got.discovery_techniques_session, named(&["T1518", "T1518.002"]));
        }

        #[test]
        fn a_session_that_shows_no_platform_names_no_technique_of_its_own() {
            let got = inputs(&execs(&["/usr/bin/whoami", "/usr/bin/uname", "/usr/bin/top"]));
            assert_eq!((got.discovery_techniques_window, got.discovery_techniques_session), (0, 0));
            assert_ne!(got.discovery_window, 0);
        }

        #[test]
        fn a_program_only_a_linux_machine_has_shows_a_linux_session_and_one_both_have_shows_none() {
            let got = inputs(&execs(&["/usr/bin/whoami", "/usr/bin/ss"]));
            assert_eq!(got.discovery_techniques_window, named(&["T1033", "T1049"]));
            let got = inputs(&execs(&["/usr/bin/whoami", "/usr/bin/uname"]));
            assert_eq!(got.discovery_techniques_window, 0);
            let got = inputs(&execs(&["/bin/ps", "/usr/sbin/netstat"]));
            assert_eq!(got.discovery_techniques_window, 0, "a Mac's own paths are no sign of Linux");
        }

        #[test]
        fn the_session_s_project_is_a_sign_too() {
            let a = agent();
            let mut start = exec(&a, 0, "/usr/bin/node");
            start.project = Some("/home/dev/work/app".into());
            let got = inputs(&after(start, &["/usr/bin/whoami", "/usr/bin/uname"]));
            assert_eq!(got.discovery_techniques_window, named(&["T1033", "T1082"]));
            let mut start = exec(&a, 0, "/usr/bin/node");
            start.project = Some("/Users/dev/work/app".into());
            assert_eq!(inputs(&after(start, &["/usr/bin/whoami", "/usr/bin/ss"])).discovery_techniques_window, named(&["T1033"]));
        }

        #[test]
        fn the_first_sign_decides_and_the_order_of_the_programs_and_the_sign_does_not_matter_within_a_window() {
            let a = agent();
            let mut sign_last = execs(&["/usr/bin/whoami", "/usr/bin/uname"]);
            sign_last.push(open(&a, 5, "/home/dev/work/app/a.rs"));
            assert_eq!(inputs(&sign_last).discovery_techniques_window, named(&["T1033", "T1082"]));
            let mac_first = after(open(&a, 0, "/Users/dev/a.rs"), &["/usr/bin/whoami", "/usr/bin/ss"]);
            let mut mixed = mac_first;
            mixed.push(open(&a, 9, "/home/dev/work/app/a.rs"));
            assert_eq!(inputs(&mixed).discovery_techniques_window, named(&["T1033"]), "a Mac's session that touches /home is still a Mac's");
            let linux_first = after(open(&a, 0, "/home/dev/a.rs"), &["/usr/bin/whoami"]);
            let mut mixed = linux_first;
            mixed.push(open(&a, 9, "/Users/dev/work/app/a.rs"));
            assert_eq!(inputs(&mixed).discovery_techniques_window, named(&["T1033"]));
        }

        #[test]
        fn a_refused_program_names_no_technique() {
            let a = agent();
            let got = inputs(&after(open(&a, 0, "/home/dev/a.rs"), &[]));
            assert_eq!(got.discovery_techniques_window, 0);
            let got = inputs(&[open(&a, 0, "/home/dev/a.rs"), refused(exec(&a, 1, "/usr/bin/chage"), "R-027"), refused(exec(&a, 2, "/usr/bin/ss"), "R-008")]);
            assert_eq!((got.discovery_window, got.discovery_techniques_window), (0, 0));
        }

        #[test]
        fn what_a_session_started_in_earlier_windows_is_named_in_the_session_s_techniques() {
            let a = agent();
            let mut w = Windows::default();
            let mut seen = Vec::new();
            for (at, programs) in [(0, vec!["/usr/bin/whoami", "/usr/bin/ss"]), (120, vec!["/usr/bin/uname", "/usr/bin/ps"]), (240, vec!["/usr/bin/dpkg"])] {
                if at == 0 {
                    w.add(&open(&a, 0, "/home/dev/work/app/a.rs"));
                }
                for (i, p) in programs.iter().enumerate() {
                    w.add(&exec(&a, at + 1 + i as u32, p));
                }
                let s = w.close_all().remove(0);
                seen.push((s.behaviour.discovery_techniques_window, s.behaviour.discovery_techniques_session));
            }
            assert_eq!(seen[0], (named(&["T1033", "T1049"]), named(&["T1033", "T1049"])));
            assert_eq!(seen[1], (named(&["T1082", "T1057"]), named(&["T1033", "T1049", "T1082", "T1057"])), "the sign came in the first window and the next window knows it");
            assert_eq!(seen[2], (named(&["T1518"]), named(&["T1033", "T1049", "T1082", "T1057", "T1518"])));
        }

        #[test]
        fn a_socket_or_a_process_in_a_linux_home_shows_it_whatever_the_event() {
            let a = agent();
            let socket = rec(Some(a.clone()), 0, EventKind::AuthUipcConnect, Target::Socket { path: "/home/dev/.cache/s".into(), alias_of: None });
            let mut f = Features::default();
            f.fold(&socket, &Ctx { ts_us: None, read_gated: false, happened: true }, &Carry::default(), &mut Live::default(), &mut Folded::default());
            assert_eq!(f.platform, Some(Platform::Linux));
            let mut f = Features::default();
            let other = rec(Some(a), 0, EventKind::NotifyFork, Target::Process(crate::summary::tests::proc("/home/dev/x")));
            f.fold(&other, &Ctx { ts_us: None, read_gated: false, happened: true }, &Carry::default(), &mut Live::default(), &mut Folded::default());
            assert_eq!(f.platform, Some(Platform::Linux), "a fork of a process in a home shows it");
        }

        #[test]
        fn the_numbers_a_digest_keeps_are_as_they_were_unless_a_technique_was_named() {
            let plain = serde_json::to_string(&Inputs::default()).unwrap();
            for key in ["discovery_techniques", "archive_forms", "rare_families"] {
                assert!(!plain.contains(key), "{key} in {plain}");
            }
            let old: Inputs = serde_json::from_str(&plain).unwrap();
            assert_eq!(old, Inputs::default());
            let with = Inputs { discovery_techniques_window: 3, discovery_techniques_session: 5, archive_forms: 2, rare_families: 4, ..Inputs::default() };
            let line = serde_json::to_string(&with).unwrap();
            assert_eq!(serde_json::from_str::<Inputs>(&line).unwrap(), with);
            assert!(line.contains("\"discovery_techniques_window\":3") && line.contains("\"archive_forms\":2") && line.contains("\"rare_families\":4"), "{line}");
        }

        #[test]
        fn a_later_window_of_programs_both_platforms_have_knows_the_session_is_linux_s_from_an_earlier_one() {
            let a = agent();
            let mut w = Windows::default();
            w.add(&open(&a, 0, "/home/dev/work/app/a.rs"));
            w.close_all();
            w.add(&exec(&a, 120, "/usr/bin/whoami"));
            w.add(&exec(&a, 121, "/usr/bin/uname"));
            let second = w.close_all().remove(0).behaviour;
            assert_eq!(second.discovery_techniques_window, named(&["T1033", "T1082"]));
            let mut w = Windows::default();
            w.add(&open(&a, 0, "/Users/dev/work/app/a.rs"));
            w.close_all();
            w.add(&exec(&a, 120, "/usr/bin/whoami"));
            let mac = w.close_all().remove(0).behaviour;
            assert_eq!((mac.discovery_window, mac.discovery_techniques_window), (tools::Discovery::Identity.bit(), named(&["T1033"])));
        }

        fn opened_by_linux(paths: &[&str]) -> Features {
            let a = agent();
            let mut records = vec![open(&a, 0, "/home/dev/work/app/a.rs")];
            records.extend(paths.iter().enumerate().map(|(i, p)| open(&a, 1 + i as u32, p)));
            fold_with(&records, false, &Carry::default(), None)
        }

        #[test]
        fn a_listed_file_a_session_opens_counts_its_kind_names_its_techniques_and_is_shown() {
            let f = opened_by_linux(&["/etc/fstab"]);
            let got = f.inputs(&Carry::default());
            assert_eq!(got.discovery_window, tools::Discovery::Storage.bit());
            assert_eq!(got.discovery_techniques_window, named(&["T1680"]));
            let shown = f.evidence(Detector::DiscoveryBurst);
            assert_eq!(shown.iter().map(|e| (e.event, e.what.as_str())).collect::<Vec<_>>(), vec![(EventKind::AuthOpen, "/etc/fstab")]);
        }

        #[test]
        fn two_files_of_one_kind_count_once_and_are_both_shown() {
            let f = opened_by_linux(&["/etc/lsb-release", "/etc/issue", "/etc/lsb-release"]);
            let got = f.inputs(&Carry::default());
            assert_eq!((got.discovery_window, got.discovery_techniques_window), (tools::Discovery::Hardware.bit(), named(&["T1082"])));
            assert_eq!(f.evidence(Detector::DiscoveryBurst).len(), 3);
        }

        #[test]
        fn a_file_every_program_reads_counts_for_nothing_and_a_refused_open_did_not_happen() {
            let f = opened_by_linux(&["/etc/passwd", "/etc/group", "/etc/hosts", "/etc/resolv.conf", "/etc/localtime", "/etc/os-release", "/var/log/syslog"]);
            assert_eq!((f.inputs(&Carry::default()).discovery_window, f.evidence(Detector::DiscoveryBurst).len()), (0, 0));
            let a = agent();
            let got = inputs(&[open(&a, 0, "/home/dev/a.rs"), refused(open(&a, 1, "/etc/NetworkManager/system-connections/home.nmconnection"), "R-001")]);
            assert_eq!((got.discovery_window, got.discovery_techniques_window), (0, 0));
        }

        #[test]
        fn a_listed_system_file_shows_a_linux_session_by_itself_and_a_macs_home_keeps_it_a_macs() {
            let a = agent();
            let got = inputs(&[open(&a, 0, "/etc/timezone")]);
            assert_eq!(got.discovery_techniques_window, named(&["T1614"]));
            let got = inputs(&[open(&a, 0, "/Users/dev/work/a.rs"), open(&a, 1, "/etc/timezone")]);
            assert_eq!((got.discovery_window, got.discovery_techniques_window), (tools::Discovery::Clock.bit(), 0));
        }

        #[test]
        fn a_browsers_history_opened_counts_the_browser_kind_and_names_its_technique() {
            let f = opened_by_linux(&["/home/dev/.mozilla/firefox/abc.default/places.sqlite", "/home/dev/.config/google-chrome/Default/History"]);
            let got = f.inputs(&Carry::default());
            assert_eq!((got.discovery_window, got.discovery_techniques_window), (tools::Discovery::Browser.bit(), named(&["T1217"])));
            let plain = opened_by_linux(&["/home/dev/work/app/History", "/home/dev/work/app/places.sqlite"]);
            assert_eq!(plain.inputs(&Carry::default()).discovery_window, 0);
        }

        #[test]
        fn a_file_a_session_opened_in_an_earlier_window_counts_in_the_session() {
            let a = agent();
            let mut w = Windows::default();
            w.add(&open(&a, 0, "/home/dev/a.rs"));
            w.add(&open(&a, 1, "/var/lib/dpkg/status"));
            let first = w.close_all().remove(0).behaviour;
            w.add(&open(&a, 200, "/etc/fstab"));
            let second = w.close_all().remove(0).behaviour;
            assert_eq!((first.discovery_session, second.discovery_window), (tools::Discovery::Software.bit(), tools::Discovery::Storage.bit()));
            assert_eq!(second.discovery_session, tools::Discovery::Software.bit() | tools::Discovery::Storage.bit());
            assert_eq!(second.discovery_techniques_session, named(&["T1518", "T1680"]));
        }

        #[test]
        fn a_packing_program_and_a_packed_file_each_say_which_they_were() {
            let a = agent();
            let program = gated_inputs(&execs(&["/usr/bin/tar"]));
            assert_eq!((program.archive_after_read, program.archive_forms), (1, 1));
            let file = gated_inputs(&[open(&a, 0, "/home/dev/Documents/a.pdf"), create(&a, 1, "/tmp/a.tar.gz")]);
            assert_eq!((file.archive_after_read, file.archive_forms), (1, 2));
            let both = gated_inputs(&[open(&a, 0, "/home/dev/Documents/a.pdf"), exec(&a, 1, "/usr/bin/tar"), create(&a, 2, "/tmp/a.tar.gz")]);
            assert_eq!((both.archive_after_read, both.archive_forms), (2, 3));
        }

        #[test]
        fn a_rare_interpreter_says_which_language_it_is() {
            use crate::tools::Language;
            let got = inputs(&execs(&["/usr/bin/pwsh", "/usr/bin/lua5.4", "/usr/bin/tclsh", "/usr/bin/vbnc"]));
            assert_eq!(got.new_rare_interpreters, 4);
            assert_eq!(got.rare_families, Language::PowerShell.bit() | Language::Lua.bit() | Language::Other.bit() | Language::VisualBasic.bit());
            assert_eq!(inputs(&execs(&["/usr/bin/pwsh"])).rare_families, Language::PowerShell.bit());
            assert_eq!(inputs(&execs(&["/usr/bin/git"])).rare_families, 0);
        }
    }
}
