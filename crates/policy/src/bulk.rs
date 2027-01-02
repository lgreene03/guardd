//! Bulk changes, rule R-014. A session that deletes, renames away,
//! overwrites or truncates more than [`LIMIT`] of the developer's files
//! outside its project within [`WINDOW`] is stopped from any more such
//! changes for [`COOL_DOWN`], and the developer is told once, at the change
//! that tripped it.
//!
//! Only a change that destroys something the developer had counts: a file
//! that already existed when the session started, in a home folder or on
//! another volume (the counted area, [`in_area`]), outside the session's
//! project, and outside `~/Library` and the hidden folders at the top of a
//! home, where tools and agents keep caches, packages and state that
//! ordinary work churns. iCloud Drive and other cloud storage under
//! `~/Library` do count. A file in a dependency or cache folder
//! ([`GENERATED`]) never counts, wherever it is, nor one in a build folder
//! ([`BUILD_OUTPUTS`]) with a project marker beside it ([`is_marker`]), so a
//! build run outside the project's own folder is not stopped; nor does a
//! file the session made itself. Temporary folders are outside the home
//! folders, so never count.
//!
//! A rename over an existing file is a change to the file it replaces, and
//! an open for writing is a change whether or not it truncates. A folder
//! renamed out of the counted area is as many changes as it holds files
//! from before the session (`guardd` counts them, up to past the limit); a
//! rename inside the counted area changes no content and is one change. A
//! folder renamed to a generated folder's name, or to a build folder's or
//! into one, whatever is beside it, counts as the files it holds too
//! ([`renamed_to_skipped`]): its files would stop counting there, and a
//! session can put a marker beside a build folder after the rename.
//!
//! A script started inside an agent's session is counted with the agent's
//! session, so wrapping changes in scripts starts no fresh count, and only
//! the agent's project is left out of the count, not the script's own
//! working folder, which is wherever the agent ran it ([`excluded_session`]).
//! A script outside any agent session is counted outside its own project. A
//! session `guardd` did not see start is not counted; one whose project was
//! forgotten to make room is counted as if every change were outside its
//! project (`crate::persist::Projects`). No exception or pause uncovers this
//! rule.
//!
//! An agent started in a home folder or above has no project to tell its
//! work from the developer's, so it is told of and never refused ([`Wide`]):
//! past [`LIMIT`] within [`WINDOW`], and at [`SLOW_LIMIT`] different files
//! within [`SLOW_WINDOW`]. What it changes in a folder that was a project of
//! its own before the session started, by a marker in it, is left out, and so
//! is what it changes in `~/Downloads`. Which folders were is one judgement
//! for every way a file is counted ([`was_project_on`]), kept for the folder
//! and not its path. A script with no project but a home is refused, as a
//! session with none is.
//!
//! A session that keeps below that pace is told of, never refused
//! ([`Slow`]): once it has changed [`SLOW_LIMIT`] different files within
//! [`SLOW_WINDOW`]. Files are counted there, not changes, so a file saved
//! again and again is one.
//!
//! A session that renames many files of the developer's so that each has one
//! more ending, all the same one, as ransomware does to what it has encrypted,
//! is told of once and never refused ([`Renames`]). Different files are counted
//! there too, within the same hour and from before the session. Its own project
//! counts, which is left out of every count above, and no count above changes
//! by it.
//!
//! An `rm` of a whole home folder is refused before it starts, by its
//! arguments and whatever the count ([`home`]).

pub mod home;

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use model::{AgentTag, Verdict};

use crate::persist::Projects;
use crate::{Bounded, Credential, Decision, Platform, Protected, Tier, RULES};

pub const RULE: &str = "R-014";

pub const BULK: Protected = Protected {
    rule: RULE,
    what: "files outside the session's project",
    credential: Credential::Files,
    tier: Tier::Zero,
};

/// The most changes a session may make within [`WINDOW`]; the next one is
/// refused. A build, an install or a checkout stays inside its project, and
/// the agents' own bookkeeping inside their own folders, so ordinary work
/// makes few counted changes, far apart.
pub const LIMIT: usize = 50;
pub const WINDOW: Duration = Duration::from_secs(10);
/// How long a session that passed the limit is refused such changes.
pub const COOL_DOWN: Duration = Duration::from_secs(5 * 60);
/// How many different files a session may change within [`SLOW_WINDOW`]
/// before the developer is told. Ordinary work does sometimes change as many
/// in a second project, so it is told and never refused.
pub const SLOW_LIMIT: usize = 100;
pub const SLOW_WINDOW: Duration = Duration::from_secs(60 * 60);
/// How many sessions are counted at once; the least recently started is
/// forgotten first, which only starts its count afresh. Sessions are
/// counted by their outermost session, which nothing inside a session can
/// make more of.
pub const SESSIONS: usize = 4096;

/// Folders that package managers and tools fill and empty as they run, and
/// that hold nothing the developer wrote, in lower case. A file inside one,
/// at any depth, never counts.
pub const GENERATED: [&str; 12] = [
    "node_modules",
    ".build",
    "__pycache__",
    ".pytest_cache",
    ".gradle",
    "deriveddata",
    ".next",
    ".turbo",
    ".cache",
    "venv",
    ".venv",
    "incremental",
];

/// Build folders, named exactly as the tools write them. A file inside one
/// never counts when a project marker sits beside the folder; a folder the
/// developer named so, with no marker beside it, is the developer's.
pub const BUILD_OUTPUTS: [&str; 4] = ["target", "build", "dist", "out"];

/// The files that mark a folder as a project's, beside its build folder,
/// with any `*.xcodeproj` ([`is_marker`]).
pub const MARKERS: [&str; 10] = [
    "Cargo.toml",
    "package.json",
    "Makefile",
    "CMakeLists.txt",
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
    "go.mod",
    "pyproject.toml",
    "setup.py",
];

/// Whether a file name marks its folder as a project's, spelt exactly: the
/// scan of a folder renamed away reads markers so, which counts more, never
/// less.
pub fn is_marker(name: &str) -> bool {
    MARKERS.contains(&name) || name.ends_with(".xcodeproj")
}

/// Whether a file or folder put at `name` could be a project marker as a
/// volume that ignores case finds one: matched folded, as APFS folds names
/// `has_marker` looks each marker up by name, which on such a volume finds it
/// spelt in any case, so a marker's arrival is judged by this wider match.
pub fn marker_name(name: &str) -> bool {
    let folded = model::name::fold(name);
    MARKERS.iter().any(|m| model::name::fold(m) == folded) || folded.ends_with(".xcodeproj")
}

/// The project markers each session took away, by its count's key and the
/// marker's path folded as APFS folds names, for [`COOL_DOWN`]. A marker a
/// session puts back where it took one away, as a git checkout outside the
/// project does with a changed `Cargo.toml`, takes nothing out of the count,
/// since the folder held a marker before.
#[derive(Debug)]
pub struct Removed(Bounded<String, Instant>);

impl Default for Removed {
    fn default() -> Self {
        Removed(Bounded::new(SESSIONS))
    }
}

impl Removed {
    /// `session` took away the marker at `path` at `now`.
    pub fn took(&mut self, session: &str, path: &str, now: Instant) {
        self.0.insert(removed_key(session, path), now);
    }

    /// Whether `session` took away a marker at `path` within [`COOL_DOWN`]
    /// before `now`.
    pub fn puts_back(&self, session: &str, path: &str, now: Instant) -> bool {
        self.0.get(&removed_key(session, path)).is_some_and(|t| now.saturating_duration_since(*t) < COOL_DOWN)
    }
}

/// A taken marker's key: the session's, then its path folded.
fn removed_key(session: &str, path: &str) -> String {
    format!("{session}\0{}", model::name::fold(path))
}

/// Whether a folder named `name` is skipped when its files are counted:
/// a generated folder, or a build folder with a marker beside it
/// (`marker_beside`).
pub fn skipped_folder(name: &str, marker_beside: bool) -> bool {
    GENERATED.contains(&model::name::fold(name).as_str()) || (marker_beside && BUILD_OUTPUTS.contains(&name))
}

/// Whether a folder renamed from `from` to `to` is put below a name under
/// which its files would stop counting while still in the counted area: a
/// generated folder's, or a build folder's whatever is beside it, since a
/// session can put a marker there after the rename. Only the names the rename
/// puts above the files are judged, those of `to` below the folder both ends
/// share, `to`'s own among them, so a rename inside a build folder the files
/// were below already is not.
pub fn renamed_to_skipped(from: &str, to: &str) -> bool {
    let (Some(from), Some(to)) = (spelt(from), spelt(to)) else {
        return false;
    };
    let shared = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    // A new path takes the caller's spelling, and only the exact build
    // names are skipped where files are counted.
    to[shared..].iter().any(|f| GENERATED.contains(&model::name::fold(f).as_str()) || BUILD_OUTPUTS.contains(f))
}

/// Whether a folder an existing destination names `name` could hold files
/// that never count: a generated folder's name, or a build folder's
/// whatever is beside it, each in any case, folded as APFS folds names. On
/// a volume that ignores case an existing destination's spelling in the
/// event need not be the one the folder takes: a rename that changes only
/// the case of a name reaches the folder itself, by its spelling before
/// and one onto an existing folder spelt otherwise gives that folder's
/// spelling. A rename to a new path is judged exactly ([`renamed_to_skipped`]).
pub fn skipping_name(name: &str) -> bool {
    let folded = model::name::fold(name);
    GENERATED.contains(&folded.as_str()) || BUILD_OUTPUTS.contains(&folded.as_str())
}

/// Whether `path` lies in the counted area: a home folder outside its
/// `Library` (but for cloud storage) and its hidden top-level folders, or
/// another volume. The homes are the host's ([`in_area_on`]).
pub fn in_area(path: &str) -> bool {
    in_area_on(RULES, path)
}

/// [`in_area`] with the places of `platform`. On Linux the area is each
/// home, `/home/NAME` and root's `/root`, outside its hidden top-level
/// folders, as on macOS; `~/Library` is an ordinary folder there, so counts.
/// No other volume counts on Linux: where it mounts them has no source here
/// yet.
pub fn in_area_on(platform: Platform, path: &str) -> bool {
    let Some(parts) = crate::normalise(path) else {
        return false;
    };
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    if platform == Platform::Linux {
        return matches!(crate::below_home(platform, &all), Some([first, ..]) if !first.starts_with('.'));
    }
    match all.as_slice() {
        ["users", _, rest @ ..] => match rest {
            [] => false,
            ["library", "mobile documents" | "cloudstorage", _, ..] => true,
            ["library", ..] => false,
            [first, ..] => !first.starts_with('.'),
        },
        ["volumes", _, _, ..] => true,
        _ => false,
    }
}

/// A path's components as spelt, with `.`, `..` and empty ones resolved.
fn spelt(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') {
        return None;
    }
    let mut out: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    Some(out)
}

/// The session whose project is left out of `tag`'s count: its own, or for
/// a script started inside an agent's session, the agent's alone. A
/// command an agent runs with npm's marker set becomes such a script, in
/// whatever folder the agent chose, so the script's own folder is never
/// left out: the agent could pick one its deletions would not count in.
pub fn excluded_session(tag: &AgentTag) -> &str {
    tag.outer.as_ref().map_or(tag.session.as_str(), |o| o.session.as_str())
}

/// Whether a change to `path` counts, given the projects left out of the
/// count (the project of [`excluded_session`]'s session). `marker` says
/// whether a folder, by its path, holds a project marker; it is asked only
/// of the folders above a build folder, and only once everything else says
/// the change counts. The area is the host's ([`counts_on`]).
pub fn counts(path: &str, projects: &[&str], marker: &dyn Fn(&str) -> bool) -> bool {
    counts_on(RULES, path, projects, marker)
}

/// [`counts`] with the area of `platform` ([`in_area_on`]).
pub fn counts_on(platform: Platform, path: &str, projects: &[&str], marker: &dyn Fn(&str) -> bool) -> bool {
    let Some(parts) = spelt(path) else {
        return false;
    };
    let folders = &parts[..parts.len().saturating_sub(1)];
    if !in_area_on(platform, path)
        || folders.iter().any(|f| GENERATED.contains(&model::name::fold(f).as_str()))
        || projects.iter().any(|p| crate::is_within(p, path))
    {
        return false;
    }
    !folders
        .iter()
        .enumerate()
        .any(|(i, f)| BUILD_OUTPUTS.contains(f) && marker(&format!("/{}", folders[..i].join("/"))))
}

/// The folders and files that mark a folder as a version-controlled tree.
/// Beside a build folder they say nothing, so they are none of [`MARKERS`].
pub const REPOSITORIES: [&str; 4] = [".git", ".hg", ".svn", ".jj"];

/// Whether an entry named `name` marks the folder that holds it as a project
/// of its own, for a session with none ([`Wide`]), folded as [`marker_name`]
/// folds one.
pub fn marks_project(name: &str) -> bool {
    REPOSITORIES.contains(&model::name::fold(name).as_str()) || marker_name(name)
}

/// The folder at the top of a home that browsers save into, which an agent is
/// asked to tidy, folded.
const DOWNLOADS: &str = "downloads";

/// The folders a desktop makes at the top of a home, folded, which hold a
/// person's files whatever marker is in them.
const OF_A_HOME: [&str; 9] = ["desktop", "documents", DOWNLOADS, "movies", "music", "pictures", "public", "templates", "videos"];

/// How many folders above a file are looked at for a project of their own.
pub const FOLDERS: usize = 32;

/// Whether a change to `path` could count for a session started in a home
/// folder or above, before any folder is looked at: it would for one with no
/// project ([`counts_on`]), and it is not in `~/Downloads`.
pub fn counts_wide_on(platform: Platform, path: &str) -> bool {
    let downloaded = || {
        let parts = crate::normalise(path).unwrap_or_default();
        matches!(crate::below_home(platform, &parts), Some([first, _, ..]) if first == DOWNLOADS)
    };
    counts_on(platform, path, &[], &no_marker) && !downloaded()
}

/// The folders above `path`, nearest first, that could be a project
/// ([`may_be_project_on`]). At most [`FOLDERS`].
pub fn folders_on(platform: Platform, path: &str) -> Vec<String> {
    let parts = spelt(path).unwrap_or_default();
    (1..parts.len()).rev().map(|n| format!("/{}", parts[..n].join("/"))).filter(|f| may_be_project_on(platform, f)).take(FOLDERS).collect()
}

/// Whether `dir` is a home folder, one above a home, or a home's own
/// `Documents` or the like, by their English names: a session can write the
/// file that gives a Linux desktop's others.
pub fn holds_a_persons_files(platform: Platform, dir: &str) -> bool {
    let parts = crate::normalise(dir).unwrap_or_default();
    let of_a_home = matches!(crate::below_home(platform, &parts), Some([one]) if OF_A_HOME.contains(&one.as_str()));
    of_a_home || crate::persist::project_of_on(platform, dir).is_none()
}

/// Whether the folder `dir` could be a project of its own, as the folder a
/// session starts in could: never one that [`holds_a_persons_files`], whose
/// own `.git` or `Makefile` marks no project.
fn may_be_project_on(platform: Platform, dir: &str) -> bool {
    !holds_a_persons_files(platform, dir)
}

/// A folder by its volume and inode, which a rename does not change.
pub type FolderId = (u64, u64);

/// Whether one of a folder's entries marks it as a project of its own from
/// before a session started: `was` says whether an entry of that name was
/// there then, and `names` are those listed. Where they are not `whole`, each
/// marker with a name of its own is asked for by that name too.
pub fn marked(names: &[String], whole: bool, was: &dyn Fn(&str) -> bool) -> bool {
    names.iter().any(|n| marks_project(n) && was(n)) || (!whole && REPOSITORIES.iter().chain(&MARKERS).any(|m| was(m)))
}

/// Whether the folder at `dir` was a project of its own before `session`
/// started: as `verdicts` has it, or by a look, which is then recorded.
/// `at` reads which folder is there and whether it is older than the session,
/// which one that was a project must be; `marked` looks for a marker of that
/// age ([`marked`]). A folder replaced during the look is none.
pub fn was_project_on(platform: Platform, verdicts: &Mutex<Verdicts>, session: &str, dir: &str, at: &dyn Fn() -> Option<(FolderId, bool)>, marked: &dyn Fn() -> bool) -> bool {
    if !may_be_project_on(platform, dir) {
        return false;
    }
    // Before any verdict: a folder made since can have the inode of one that
    // was a project and is gone.
    let Some((id, true)) = at() else { return false };
    let known = |v: &Verdicts| v.known(session, id);
    if let Some(was) = known(&held(verdicts)) {
        return was;
    }
    let was = marked();
    if at().map(|(i, _)| i) != Some(id) {
        return false;
    }
    let mut v = held(verdicts);
    v.seen(session, id, was);
    known(&v) == Some(true)
}

/// The verdicts, whatever a thread that ended holding them left.
fn held(v: &Mutex<Verdicts>) -> std::sync::MutexGuard<'_, Verdicts> {
    v.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Never a marker: for a first look, which lets go only what never counts.
pub fn no_marker(_: &str) -> bool {
    false
}

/// Whether a file born at `born` was there before the session started at
/// `started`, so that changing it destroys something the developer had. A
/// file the session made itself is its own to remove.
pub fn predates(born: SystemTime, started: SystemTime) -> bool {
    born < started
}

/// One session's recent counted changes.
#[derive(Debug, Default)]
struct Window {
    times: VecDeque<Instant>,
    until: Option<Instant>,
}

/// What a counted change meets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    /// Within the limit: allowed.
    Under,
    /// Past the limit: refused, and the developer told.
    Tripped,
    /// Refused while the session cools down, told already.
    Cooling,
}

/// Each session's counted changes.
#[derive(Debug)]
pub struct Counter(Bounded<String, Window>);

impl Default for Counter {
    fn default() -> Self {
        Counter(Bounded::new(SESSIONS))
    }
}

impl Counter {
    /// Count one change by `session` at `now`.
    pub fn count(&mut self, session: &str, now: Instant) -> Count {
        self.count_many(session, 1, now)
    }

    /// Count `n` changes by `session` at `now`, as one folder renamed away
    /// is. None at all is under the limit, even while cooling down.
    pub fn count_many(&mut self, session: &str, n: usize, now: Instant) -> Count {
        if n == 0 {
            return Count::Under;
        }
        if self.0.get(session).is_none() {
            self.0.insert(session.to_owned(), Window::default());
        }
        let Some(w) = self.0.get_mut(session) else {
            return Count::Under;
        };
        if let Some(until) = w.until {
            if now < until {
                return Count::Cooling;
            }
            w.until = None;
        }
        while w.times.front().is_some_and(|t| now.saturating_duration_since(*t) >= WINDOW) {
            w.times.pop_front();
        }
        w.times.extend(std::iter::repeat_n(now, n.min(LIMIT + 1)));
        if w.times.len() > LIMIT {
            w.times.clear();
            w.until = Some(now + COOL_DOWN);
            return Count::Tripped;
        }
        Count::Under
    }
}

/// One session's files changed of late, by hash, and when last.
#[derive(Debug, Default)]
struct Files {
    at: HashMap<u64, Instant>,
    quiet: Option<Instant>,
}

/// Each session's different files changed, at any pace.
#[derive(Debug)]
pub struct Slow(Bounded<String, Files>, RandomState);

impl Default for Slow {
    fn default() -> Self {
        Slow(Bounded::new(SESSIONS), RandomState::new())
    }
}

impl Slow {
    /// Note `n` files changed by `session` at `path`, as many as a folder
    /// there holds, and whether that is to be told now: at [`SLOW_LIMIT`]
    /// within [`SLOW_WINDOW`], then not again for as long.
    pub fn changed(&mut self, session: &str, path: &str, n: usize, now: Instant) -> bool {
        if n == 0 {
            return false;
        }
        if self.0.get(session).is_none() {
            self.0.insert(session.to_owned(), Files::default());
        }
        let Some(f) = self.0.get_mut(session) else {
            return false;
        };
        if f.quiet.is_some_and(|until| now < until) {
            return false;
        }
        f.quiet = None;
        for i in 0..n.min(SLOW_LIMIT) {
            f.at.insert(self.1.hash_one((path, i)), now);
        }
        if f.at.len() < SLOW_LIMIT {
            return false;
        }
        f.at.retain(|_, t| now.saturating_duration_since(*t) < SLOW_WINDOW);
        if f.at.len() < SLOW_LIMIT {
            return false;
        }
        f.at = HashMap::new();
        f.quiet = Some(now + SLOW_WINDOW);
        true
    }
}

/// The event of a block that tells of a slow change and names no file.
pub const MANY: &str = "changes";

/// The decision for the change [`Slow`] tells of: let through.
pub const SLOWLY: Decision = Decision {
    would: Verdict::Log,
    rule: Some(RULE),
    reason: "many files outside the session's project changed within an hour",
};

/// What a record or a block of a refusal other than the one that passed the
/// limit says of it: refused while the session cools down, or not counted.
pub const COOLING: &str = "cooling";
pub const UNCOUNTED: &str = "uncounted";

/// Which of these a refusal of this rule was; None for the change that passed
/// the limit, and for any other decision.
pub fn refused_as(d: &Decision) -> Option<&'static str> {
    if d.rule != Some(RULE) || d.would != Verdict::Deny || d.reason == decide(Count::Tripped).reason {
        return None;
    }
    Some(if d.reason == decide(Count::Cooling).reason { COOLING } else { UNCOUNTED })
}

/// What the record of `d`, a decision of this rule's, says of it: which refusal
/// it was, or how what is told was counted.
pub fn said_of(d: &Decision) -> Option<&'static str> {
    if d.reason == home::REFUSED.reason {
        return Some(home::HOME);
    }
    refused_as(d).or_else(|| wide_reason(d))
}

/// The decisions that tell of an agent started in a home folder or above:
/// past [`LIMIT`] within [`WINDOW`], and at [`SLOW_LIMIT`] different files
/// within [`SLOW_WINDOW`]. Each reason is what the record keeps to say which
/// ([`wide_reason`]).
pub const WIDE_FAST: Decision = Decision {
    would: Verdict::Log,
    rule: Some(RULE),
    reason: "a session with no project, within seconds",
};
pub const WIDE_SLOW: Decision = Decision {
    would: Verdict::Log,
    rule: Some(RULE),
    reason: "a session with no project, within an hour",
};

/// What the record and the block of `d` say of it, where it is one of
/// [`WIDE_FAST`] and [`WIDE_SLOW`].
pub fn wide_reason(d: &Decision) -> Option<&'static str> {
    [WIDE_FAST, WIDE_SLOW].contains(d).then_some(d.reason)
}

/// How many folders are remembered as a project of their own or not, a
/// session's each; past that the least recently looked at is looked at again.
pub const FOLDERS_KEPT: usize = 8192;

/// How many folders one session is remembered to have brought a marker to;
/// past that none is a project for it.
pub const BROUGHT_KEPT: usize = 1024;

/// Which folders were projects of their own before each session started, for
/// the sessions with no project ([`Wide`]).
#[derive(Debug)]
pub struct Verdicts {
    looked: Bounded<(String, FolderId), bool>,
    brought: Bounded<String, Brought>,
}

/// The folders a session brought a marker to, which are no projects for it
/// whatever they hold.
#[derive(Debug, Default)]
struct Brought {
    folders: HashSet<FolderId>,
    /// One could not be told, so that any may be it.
    any: bool,
}

impl Default for Verdicts {
    fn default() -> Self {
        Verdicts { looked: Bounded::new(FOLDERS_KEPT), brought: Bounded::new(SESSIONS) }
    }
}

impl Verdicts {
    /// Whether the folder `id` was a project before `session` started, where
    /// that is known.
    pub fn known(&self, session: &str, id: FolderId) -> Option<bool> {
        match self.brought.get(session) {
            Some(b) if b.any || b.folders.contains(&id) => Some(false),
            _ => self.looked.get(&(session.to_owned(), id)).copied(),
        }
    }

    /// What a look at the folder `id` found for `session`.
    pub fn seen(&mut self, session: &str, id: FolderId, was: bool) {
        self.looked.insert((session.to_owned(), id), was);
    }

    /// `session` brings a marker to the folder `id`, which was no project, or
    /// to one that could not be told.
    pub fn brings(&mut self, session: &str, id: Option<FolderId>) {
        if self.brought.get(session).is_none() {
            self.brought.insert(session.to_owned(), Brought::default());
        }
        let Some(b) = self.brought.get_mut(session) else { return };
        match id {
            Some(id) if b.folders.len() < BROUGHT_KEPT || b.folders.contains(&id) => {
                b.folders.insert(id);
            }
            _ => b.any = true,
        }
    }
}

/// The changes of the sessions started in a home folder or above.
#[derive(Debug, Default)]
pub struct Wide {
    count: Counter,
    slow: Slow,
}

impl Wide {
    /// `n` files counted as changed by `session` at `path`: let through, and
    /// told once for [`COOL_DOWN`] past the limit, and once for
    /// [`SLOW_WINDOW`] at a slower pace. What it changes while the first is
    /// quiet is told of already, so it is not added to the second.
    pub fn changed(&mut self, session: &str, path: &str, n: usize, now: Instant) -> Decision {
        match self.count.count_many(session, n, now) {
            Count::Tripped => WIDE_FAST,
            Count::Under if self.slow.changed(session, path, n, now) => WIDE_SLOW,
            Count::Under | Count::Cooling => Decision::ALLOW,
        }
    }
}

/// How many different files a session gives one new ending within
/// [`SLOW_WINDOW`] before the developer is told, as many as the analyser's own
/// count of them (`RANSOM_RENAMES`).
pub const RENAMES: usize = 20;
/// How many endings are counted at once for a session; past that the one with
/// the fewest files makes room, so that no others hide one given to many.
pub const ENDINGS: usize = 8;

/// The endings ordinary work adds to a name it renames, in lower case: a copy
/// set aside; a file switched off; a template; a file kept as text or as an
/// example; and data a script has worked through. One it adds to a file it
/// makes, such as a packed log's, needs no place here.
const ADDED_BY_WORK: [&str; 29] = [
    "bak", "bk", "bkp", "backup", "copy", "old", "orig", "prev", "save", "tmp", //
    "disabled", "off", "skip", "unused", //
    "ejs", "erb", "hbs", "j2", "jinja", "template", "tmpl", "tpl", //
    "example", "md", "sample", "txt", //
    "done", "failed", "processed",
];

pub const RENAMED: Protected = Protected { what: "files given one new ending", ..BULK };

/// The decision for the rename [`Renames`] tells of: let through.
pub const ONE_ENDING: Decision = Decision { would: Verdict::Log, rule: Some(RULE), reason: "many files given the same new ending" };

/// A file name's ending in lower case, if it has one: letters and digits after
/// its last dot, not digits alone, which number a log or a version.
fn ending(name: &str) -> Option<String> {
    let (stem, e) = name.rsplit_once('.')?;
    let plain = !e.is_empty() && e.len() <= 16 && e.bytes().all(|b| b.is_ascii_alphanumeric()) && !e.bytes().all(|b| b.is_ascii_digit());
    (plain && !stem.is_empty()).then(|| e.to_ascii_lowercase())
}

/// The ending a rename of the file `from` to `to` adds, if it is one to count:
/// the old name, which had an ending already, with more after it, in the same
/// folder, in `project` or the counted area, and not where tools keep what they
/// make. An ending that replaces another is not counted, since moving a project
/// from one language to another does the same.
pub fn added_ending(platform: Platform, from: &str, to: &str, project: Option<&str>) -> Option<String> {
    let more = to.strip_prefix(from)?.strip_prefix('.')?;
    ending(from.rsplit('/').next()?)?;
    let added = ending(to.rsplit('/').next()?).filter(|e| !more.contains('/') && !ADDED_BY_WORK.contains(&e.as_str()))?;
    let parts = spelt(from)?;
    let inside = project.filter(|p| crate::is_within(p, from)).and_then(spelt).map(|p| p.len());
    let made = |(i, f): (usize, &&str)| {
        let folded = model::name::fold(f);
        GENERATED.contains(&folded.as_str()) || REPOSITORIES.contains(&folded.as_str()) || (i >= inside.unwrap_or(0) && BUILD_OUTPUTS.contains(f))
    };
    let kept = (inside.is_some() || in_area_on(platform, from)) && !parts.iter().enumerate().take(parts.len().saturating_sub(1)).any(made);
    kept.then_some(added)
}

/// [`added_ending`] for a rename `tag`'s session made, where the file, born at
/// `born`, was there before the session it is counted with started; one whose
/// birth is not known may be the developer's.
pub fn ending_given(platform: Platform, projects: &Projects, tag: &AgentTag, from: &str, to: &str, born: impl FnOnce() -> Option<SystemTime>) -> Option<String> {
    let (project, started) = projects.counted_with(tag)?;
    let ending = added_ending(platform, from, to, project)?;
    born().is_none_or(|b| predates(b, started)).then_some(ending)
}

/// Files a session gave one new ending, and the folder they are all below.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renamed {
    pub files: usize,
    pub ending: String,
    pub folder: String,
}

impl Renamed {
    /// What the record and the block of [`ONE_ENDING`] say of it.
    pub fn detail(&self) -> String {
        format!("{} files to .{} in {}", self.files, self.ending, self.folder)
    }

    /// [`Renamed::detail`] read back.
    pub fn read(detail: &str) -> Option<Renamed> {
        let (files, rest) = detail.split_once(" files to .")?;
        let (ending, folder) = rest.split_once(" in ")?;
        let plain = ending.bytes().all(|b| b.is_ascii_alphanumeric()) && folder.starts_with('/');
        plain.then_some(Renamed { files: files.parse().ok()?, ending: ending.to_owned(), folder: folder.to_owned() })
    }
}

/// The deepest folder both of two folders are in or are.
fn shared_folder(a: &str, b: &str) -> String {
    let same = a.split('/').zip(b.split('/')).take_while(|(x, y)| x == y).map(|(x, _)| x).collect::<Vec<_>>().join("/");
    if same.is_empty() { "/".to_owned() } else { same }
}

/// The files given one ending, by a hash of each one's name before, and when
/// last; and the folder they are all below.
#[derive(Debug)]
struct Ending {
    ending: String,
    folder: String,
    files: HashMap<u64, Instant>,
}

/// What one session gave new endings to, until it is told of.
#[derive(Debug, Default)]
struct Given {
    endings: Vec<Ending>,
    told: bool,
}

/// The files each session gave a new ending, by its outermost session.
#[derive(Debug)]
pub struct Renames(Bounded<String, Given>, RandomState);

impl Default for Renames {
    fn default() -> Self {
        Renames(Bounded::new(SESSIONS), RandomState::new())
    }
}

impl Renames {
    /// `session` gave the file `from` one more ending, `ending`
    /// ([`ending_given`]): what to tell, once in the session, at [`RENAMES`]
    /// different files within [`SLOW_WINDOW`].
    pub fn renamed(&mut self, session: &str, from: &str, ending: String, now: Instant) -> Option<Renamed> {
        if self.0.get(session).is_none() {
            self.0.insert(session.to_owned(), Given::default());
        }
        let given = self.0.get_mut(session).filter(|g| !g.told)?;
        let folder = from.rsplit_once('/').map_or("", |(f, _)| f);
        let at = match given.endings.iter().position(|e| e.ending == ending) {
            Some(at) => at,
            None => {
                if given.endings.len() >= ENDINGS
                    && let Some(fewest) = (0..given.endings.len()).min_by_key(|i| given.endings[*i].files.len())
                {
                    given.endings.swap_remove(fewest);
                }
                given.endings.push(Ending { files: HashMap::new(), ending, folder: folder.to_owned() });
                given.endings.len() - 1
            }
        };
        let e = &mut given.endings[at];
        e.files.insert(self.1.hash_one(from), now);
        e.folder = shared_folder(&e.folder, folder);
        if e.files.len() >= RENAMES {
            e.files.retain(|_, t| now.saturating_duration_since(*t) < SLOW_WINDOW);
        }
        if e.files.len() < RENAMES {
            return None;
        }
        given.told = true;
        let e = std::mem::take(&mut given.endings).into_iter().nth(at)?;
        Some(Renamed { files: e.files.len(), ending: e.ending, folder: e.folder })
    }
}

/// The decision for a counted change.
pub fn decide(count: Count) -> Decision {
    let reason = match count {
        Count::Under => return Decision::ALLOW,
        Count::Tripped => "files outside the session's project changed in bulk",
        Count::Cooling => "the session is stopped from changing files outside its project for a while",
    };
    Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A marker beside any folder `with` names, and nowhere else.
    fn markers_at<'a>(with: &'a [&'a str]) -> impl Fn(&str) -> bool + 'a {
        move |dir: &str| with.iter().any(|w| crate::same_path(w, dir))
    }

    /// What could count for a session started in a home: what counts for one
    /// with no project, but for what is in `~/Downloads`, on each platform.
    #[test]
    fn a_session_started_in_a_home_is_counted_as_one_with_no_project_but_in_downloads() {
        for (platform, home) in [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/dev"), (Platform::Linux, "/root")] {
            for (at, counted) in [
                ("Documents/a.txt", true),
                ("work/app/src/main.rs", true),
                ("a.txt", true),
                ("Downloads", true),
                ("Downloads2/a.zip", true),
                ("work/Downloads/a.zip", true),
                ("Downloads/a.zip", false),
                ("Downloads/old/2024/a.zip", false),
                ("downloads/a.zip", false),
                ("Documents/../Downloads/a.zip", false),
                (".cargo/registry/a", false),
                ("work/app/node_modules/a/b.js", false),
            ] {
                assert_eq!(counts_wide_on(platform, &format!("{home}/{at}")), counted, "{home}/{at}");
            }
        }
        assert!(counts_wide_on(Platform::MacOs, "/Volumes/Work/Downloads/a"), "another volume has no such folder");
        assert!(!counts_wide_on(Platform::MacOs, "/Users/e2/Library/Caches/a") && !counts_wide_on(Platform::MacOs, "/private/tmp/a"));
    }

    /// The folders looked at for a project of their own: those above the file,
    /// the nearest first, never a home or above, and so many at most.
    #[test]
    fn a_home_folder_is_never_a_project_of_its_own() {
        let of = |platform, path| folders_on(platform, path);
        assert_eq!(of(Platform::MacOs, "/Users/e2/work/app/src/a.rs"), ["/Users/e2/work/app/src", "/Users/e2/work/app", "/Users/e2/work"]);
        assert_eq!(of(Platform::Linux, "/home/dev/work/./a.rs"), ["/home/dev/work"]);
        assert_eq!(of(Platform::MacOs, "/Volumes/Work/a"), ["/Volumes/Work", "/Volumes"]);
        assert_eq!(of(Platform::MacOs, "/Users/e2/Documents/letters/a"), ["/Users/e2/Documents/letters"], "not what a home itself has");
        assert_eq!(of(Platform::MacOs, "/Volumes/Work/Documents/a").len(), 3);
        for (platform, path) in [(Platform::MacOs, "/Users/e2/a"), (Platform::Linux, "/home/dev/a"), (Platform::Linux, "/root/a"), (Platform::MacOs, "relative/a"), (Platform::MacOs, "/"), (Platform::MacOs, "/Users/e2/Documents/a"), (Platform::MacOs, "/Users/e2/desktop/a"), (Platform::Linux, "/home/dev/Videos/a")] {
            assert!(of(platform, path).is_empty(), "{path}");
        }
        let deep = of(Platform::MacOs, &format!("/Users/e2/work{}/a", "/d".repeat(400)));
        assert_eq!((deep.len(), deep[0].matches("/d").count()), (FOLDERS, 400), "the nearest");
        for (name, marks) in [(".git", true), (".hg", true), ("Cargo.toml", true), ("cargo.TOML", true), ("App.xcodeproj", true), (".GIT", true), (".Jj", true), ("src", false), (".gitignore", false), ("git", false)] {
            assert_eq!(marks_project(name), marks, "{name}");
        }
        assert!(!marker_name(".git"), "beside a build folder it still says nothing");
    }

    /// A marker is one listed or, where not every name was, one asked for by
    /// its own; one put there since marks nothing.
    #[test]
    fn a_folder_is_marked_by_an_entry_from_before() {
        let look = |listed: &[&str], whole: bool, old: &[&str]| marked(&listed.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>(), whole, &|n| old.contains(&n));
        for one in [".git", ".GIT", "Cargo.toml", "MAKEFILE", "App.xcodeproj"] {
            assert!(look(&["a", one], true, &["a", one]), "{one}");
            assert!(!look(&["a", one], true, &["a"]), "{one}: put there since");
        }
        assert!(!look(&["a", "src"], true, &["a", "src", ".git"]) && look(&["a"], false, &["a", ".git"]) && look(&[], false, &["Cargo.toml"]));
        assert!(!look(&["a"], false, &["a"]));
    }

    /// A verdict is a folder's, whatever it is named: looked for once, given
    /// again wherever the folder is moved, and never to another folder put at
    /// its path. One a session brought a marker to is none for it, whatever a
    /// look found or finds, nor is one younger than the session, one a home
    /// has, or one replaced during the look.
    #[test]
    fn a_verdict_is_a_folders_and_not_a_paths() {
        let v = Mutex::new(Verdicts::default());
        let looks = std::cell::Cell::new(0);
        let is = |session: &str, dir: &str, at: Option<(u64, bool)>, marked: bool| {
            was_project_on(Platform::MacOs, &v, session, dir, &|| at.map(|(i, old)| ((1, i), old)), &|| {
                looks.set(looks.get() + 1);
                marked
            })
        };
        let (app, docs, sub) = ("/Users/e2/work/app", "/Users/e2/Documents", "/Users/e2/Documents/letters");
        assert!(is("a", app, Some((7, true)), true) && is("a", app, Some((7, true)), false) && is("a", "/Users/e2/moved", Some((7, true)), false));
        assert_eq!(looks.get(), 1, "once, wherever it is");
        assert!(!is("a", app, Some((8, true)), false), "another folder at its path");
        assert!(is("b", app, Some((8, true)), true), "another session's own");
        held(&v).brings("a", Some((1, 9)));
        assert!(!is("a", sub, Some((9, true)), true) && !is("a", app, Some((9, true)), true), "one brought there");
        held(&v).seen("a", (1, 9), true);
        assert!(!is("a", sub, Some((9, true)), true) && is("b", sub, Some((9, true)), true));
        assert!(!is("a", sub, Some((10, false)), true), "made since the session started");
        assert!(!is("a", app, Some((7, false)), true), "with the inode of a project that is gone");
        assert!(!is("a", docs, Some((11, true)), true) && !is("a", "/Users/e2", Some((12, true)), true) && !is("a", sub, None, true));
        let seen = std::cell::Cell::new(20);
        let swapped = || Some(((1, seen.replace(seen.get() + 1)), true));
        assert!(!was_project_on(Platform::MacOs, &v, "a", app, &swapped, &|| true) && held(&v).known("a", (1, 20)).is_none(), "replaced during the look");
        // One that could not be told may be any.
        held(&v).brings("a", None);
        assert!(!is("a", app, Some((7, true)), true) && is("b", app, Some((8, true)), true));
        // Bounded: past it the first is looked at again, and a session that
        // brought markers to too many folders is excused none.
        for n in 0..FOLDERS_KEPT as u64 {
            held(&v).seen("c", (2, n), false);
        }
        assert_eq!(held(&v).looked.len(), FOLDERS_KEPT);
        assert_eq!(held(&v).known("b", (1, 8)), None);
        for n in 0..BROUGHT_KEPT as u64 {
            held(&v).brings("d", Some((2, n)));
        }
        held(&v).seen("d", (3, 1), true);
        held(&v).brings("d", Some((2, 0)));
        assert_eq!(held(&v).known("d", (3, 1)), Some(true));
        held(&v).brings("d", Some((2, BROUGHT_KEPT as u64)));
        assert_eq!(held(&v).known("d", (3, 1)), Some(false));
    }

    /// A thousand files at once are told of once and all let through; while
    /// that is quiet nothing is added to the slow count, and past it the next
    /// lot is told of again.
    #[test]
    fn a_thousand_files_changed_at_once_are_told_once_and_none_refused() {
        let t = Instant::now();
        let mut w = Wide::default();
        let run = |w: &mut Wide, session: &str, from: usize, n: usize, at: Instant, gap: Duration| -> Vec<(usize, Decision)> {
            (0..n).map(|i| (i + 1, w.changed(session, &format!("/Users/e2/Documents/f{}", from + i), 1, at + gap * i as u32))).filter(|(_, d)| d.rule.is_some()).collect()
        };
        let gap = Duration::from_millis(1);
        assert_eq!(run(&mut w, "a", 0, 1000, t, gap), [(LIMIT + 1, WIDE_FAST)]);
        assert_eq!(run(&mut w, "a", 1000, 1000, t + Duration::from_secs(60), gap), [], "within the five minutes");
        // The fifty before the first telling and these are a hundred in the hour.
        assert_eq!(run(&mut w, "a", 2000, 60, t + COOL_DOWN + WINDOW, gap), [(SLOW_LIMIT - LIMIT, WIDE_SLOW), (LIMIT + 1, WIDE_FAST)]);
        assert_eq!(run(&mut w, "b", 0, LIMIT, t, gap), [], "another session has its own count");
        // One a second is told of at the hundredth, once in an hour.
        assert_eq!(run(&mut w, "c", 0, 1000, t, Duration::from_secs(1)), [(SLOW_LIMIT, WIDE_SLOW)]);
        // The same file again and again is one, and a folder is what it holds.
        assert!((0..1000).all(|i| w.changed("d", "/Users/e2/Documents/one", 1, t + Duration::from_secs(i)) == Decision::ALLOW));
        assert_eq!(w.changed("e", "/Users/e2/Documents", LIMIT + 1, t), WIDE_FAST);
        assert_eq!(w.changed("f", "/Users/e2/Documents", 0, t), Decision::ALLOW);
        for (d, reason) in [(WIDE_FAST, Some("a session with no project, within seconds")), (WIDE_SLOW, Some("a session with no project, within an hour")), (SLOWLY, None), (decide(Count::Tripped), None), (Decision::ALLOW, None)] {
            assert_eq!(wide_reason(&d), reason);
            assert!(reason.is_none() || d.would == Verdict::Log, "never refused");
        }
    }

    fn counts(path: &str, projects: &[&str]) -> bool {
        super::counts(path, projects, &no_marker)
    }

    #[test]
    fn only_the_developers_own_files_outside_the_project_count() {
        let project = ["/Users/e2/work/app"];
        for p in [
            "/Users/e2/Documents/report.pages",
            "/Users/e2/work/other/src/main.rs",
            "/Users/e2/notes.txt",
            "/Users/e2/Library/Mobile Documents/com~apple~CloudDocs/x",
            "/Users/e2/Library/CloudStorage/Dropbox/x",
            "/Users/Shared/x",
            "/Volumes/Backup/photos/1.jpg",
            "/System/Volumes/Data/Users/e2/Desktop/x",
        ] {
            assert!(counts(p, &project), "{p}");
        }
        for p in [
            // Inside the project: builds, installs and git.
            "/Users/e2/work/app/target/debug/deps/x.o",
            "/Users/e2/work/app/node_modules/left-pad/index.js",
            "/Users/e2/work/app/.git/objects/ab/cdef",
            // Caches, toolchains, build folders and agents' state.
            "/Users/e2/Library/Caches/Homebrew/x",
            "/Users/e2/Library/Developer/Xcode/DerivedData/x",
            "/Users/e2/.npm/_cacache/tmp/x",
            "/Users/e2/.cargo/registry/src/x",
            "/Users/e2/.rustup/toolchains/x",
            "/Users/e2/.claude/projects/x.jsonl",
            "/Users/e2/.claude.json",
            "/Users/e2/.codex/sessions/x",
            // Temporary folders and the system.
            "/private/tmp/x",
            "/private/var/folders/zz/abc/T/x",
            "/opt/homebrew/Cellar/x",
            "/Users/e2",
            "/Volumes/Backup",
            "relative/x",
        ] {
            assert!(!counts(p, &project), "{p}");
        }
        // Inside any of the projects given.
        let both = ["/Users/e2/work/app/node_modules/pkg", "/Users/e2/work/app"];
        assert!(!counts("/Users/e2/work/app/dist/x", &both));
    }

    /// A script inside an agent's session leaves out the agent's project alone;
    /// one outside any agent session, its own.
    #[test]
    fn a_script_inside_an_agents_session_leaves_out_only_the_agents_project() {
        let standalone = AgentTag {
            kind: model::AgentKind::InstallScript,
            session: "300.2".into(),
            root_token: model::ProcessToken::for_test(300, 2),
            outer: None,
        };
        assert_eq!(excluded_session(&standalone), "300.2");
        let nested = AgentTag {
            outer: Some(model::Outer { kind: model::AgentKind::ClaudeCode, session: "200.2".into(), outside: None }),
            ..standalone.clone()
        };
        assert_eq!(excluded_session(&nested), "200.2");
    }

    /// A build run outside the project's own folder churns its own outputs,
    /// which never count: in a dependency or cache folder wherever it is, and
    /// in a build folder with a project marker beside it. The developer's
    /// files beside them still do.
    #[test]
    fn a_builds_own_outputs_never_count_wherever_it_runs() {
        let project = ["/Users/e2/work/app"];
        let marked = ["/Users/Shared/tokens/nested", "/Users/e2/elsewhere", "/Users/e2/other"];
        let marker = markers_at(&marked);
        for p in [
            "/Users/Shared/tokens/nested/target/debug/build/dep-1/out/x.rcgu.o",
            "/Users/e2/elsewhere/target/debug/incremental/x/s-1/dep-graph.bin",
            "/Users/e2/other/node_modules/pkg/index.js",
            "/Users/e2/other/build/b1",
            "/Users/e2/other/dist/app.js",
            "/Users/e2/other/out/x",
            "/Users/e2/other/.build/debug/x",
            "/Users/e2/other/src/__pycache__/m.cpython-313.pyc",
            "/Users/e2/other/.pytest_cache/v/x",
            "/Users/e2/other/.gradle/x",
            "/Users/e2/other/DerivedData/x",
            "/Users/e2/other/.next/x",
            "/Users/e2/other/.turbo/x",
            "/Users/e2/other/.cache/x",
            "/Users/e2/other/venv/lib/x.py",
            "/Users/e2/other/.venv/lib/x.py",
        ] {
            assert!(!super::counts(p, &project, &marker), "{p}");
        }
        // A file merely named like one of those folders is the developer's;
        // what is in a generated folder so named is not.
        assert!(counts("/Users/e2/Documents/build", &project));
        assert!(!counts("/Users/e2/Documents/node_modules/notes.txt", &project));
        assert!(counts("/Users/e2/Documents/report.txt", &project));
    }

    /// The developer's own Build, Out, Dist or Target folder counts:
    /// one spelt otherwise than the tools write them, and one with no project
    /// marker beside it.
    #[test]
    fn a_build_folder_needs_its_exact_name_and_a_marker_beside_it() {
        let project = ["/Users/e2/work/app"];
        let marker = markers_at(&["/Users/e2/other", "/Users/e2/Documents"]);
        for p in ["/Users/e2/Documents/Build/x.docx", "/Users/e2/Documents/Out/x", "/Users/e2/other/Dist/x", "/Users/e2/other/Target/x"] {
            assert!(super::counts(p, &project, &marker), "spelt otherwise: {p}");
        }
        for p in ["/Users/e2/Music/target/x.mp3", "/Users/e2/Desktop/build/x", "/Users/e2/Desktop/out/x", "/Users/e2/Desktop/dist/x"] {
            assert!(super::counts(p, &project, &marker), "no marker: {p}");
        }
        assert!(!super::counts("/Users/e2/other/target/x", &project, &marker));
        // Only the folder directly above the build folder is asked.
        let asked = std::cell::RefCell::new(Vec::new());
        let spy = |d: &str| {
            asked.borrow_mut().push(d.to_owned());
            false
        };
        assert!(super::counts("/Users/e2/a/build/b/out/x", &project, &spy));
        assert_eq!(*asked.borrow(), ["/Users/e2/a", "/Users/e2/a/build/b"]);
        // Nothing is asked of a change that never counts.
        asked.borrow_mut().clear();
        assert!(!super::counts("/private/tmp/build/x", &project, &spy));
        assert!(!super::counts("/Users/e2/work/app/build/x", &project, &spy));
        assert!(asked.borrow().is_empty());
        for name in ["Cargo.toml", "package.json", "Makefile", "go.mod", "App.xcodeproj"] {
            assert!(is_marker(name), "{name}");
        }
        assert!(!is_marker("README.md"));
        assert!(skipped_folder("node_modules", false) && skipped_folder("DerivedData", false));
        assert!(skipped_folder("target", true) && !skipped_folder("target", false) && !skipped_folder("Target", true));
        // A generated folder's name is folded as APFS folds it, as the
        // counted area's is, so either spelling names the same folder.
        assert!(skipped_folder("node_moduleſ", false) && skipped_folder(".pyteﬆ_cache", false));
        assert!(!counts("/Users/e2/Documents/node_moduleſ/notes.txt", &["/Users/e2/work/app"]));
        assert!(counts("/Users/e2/Documentſ/notes.txt", &["/Users/e2/work/app"]), "still in the counted area");
    }

    /// A folder renamed below a name under which its files would stop counting,
    /// now or once a marker is put beside a build folder, is told apart from a
    /// rename inside a build folder its files were below already, and from any
    /// other.
    #[test]
    fn a_rename_below_a_name_that_skips_its_files_is_told_apart() {
        for (from, to) in [
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/node_modules"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/Node_Modules"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/node_moduleſ"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/.venv"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/build"),
            ("/Users/e2/Documents/notes", "/Users/e2/Desktop/build/notes"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/x/__pycache__/notes"),
            ("/Users/e2/Desktop/build/a", "/Users/e2/Desktop/build/node_modules"),
            ("/Users/e2/a/build", "/Users/e2/b/build"),
            ("/Users/e2/Documents", "/Users/e2/target"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/./x/../dist"),
        ] {
            assert!(renamed_to_skipped(from, to), "{from} to {to}");
        }
        for (from, to) in [
            // A rename to a new path takes the caller's spelling, and only the
            // exact build names are skipped where files are counted, so Build,
            // DIST or OUT takes nothing out of the count. An existing
            // destination's spelling cannot be trusted, and is judged by
            // `skipping_name`, folded.
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/Build"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/DIST"),
            ("/Users/e2/Documents/notes", "/Users/e2/Desktop/OUT/notes"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/notes-old"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/builds"),
            ("/Users/e2/Documents/node_modules", "/Users/e2/Documents/notes"),
            ("/Users/e2/Desktop/build/a", "/Users/e2/Desktop/build/b"),
            ("/Users/e2/Desktop/build/a", "/Users/e2/Desktop/a"),
            ("/Users/e2/Documents/notes", "/Users/e2/Documents/notes"),
            ("relative/notes", "/Users/e2/Documents/node_modules"),
        ] {
            assert!(!renamed_to_skipped(from, to), "{from} to {to}");
        }
        // A name alone, as a rename that changes only its case gives
        // it, folded as APFS folds names.
        for name in ["build", "BUILD", "Target", "dIsT", "OUT", "node_modules", "Node_Modules", "node_moduleſ", ".VENV"] {
            assert!(skipping_name(name), "{name}");
        }
        for name in ["builds", "notes", "Outbox", "targets"] {
            assert!(!skipping_name(name), "{name}");
        }
    }

    /// A marker's arrival is judged by its name as a volume that ignores case
    /// finds it; the scan keeps the exact names.
    #[test]
    fn a_marker_is_known_at_its_arrival_in_any_case() {
        for name in ["Makefile", "makefile", "MAKEFILE", "Package.JSON", "package.jſon", "cargo.toml", "App.XCODEPROJ", "go.MOD"] {
            assert!(marker_name(name), "{name}");
        }
        for name in ["Makefile.bak", "notes.txt", "package.json~", "xcodeproj"] {
            assert!(!marker_name(name), "{name}");
        }
        assert!(is_marker("Makefile") && !is_marker("makefile"), "the scan's names stay exact");
    }

    /// A marker a session took away is put back free within the cool-down, by
    /// that session, at that folder and name, as APFS matches names; not by
    /// another session, at another name or folder, or after the cool-down.
    #[test]
    fn a_marker_a_session_took_away_is_put_back_free_for_a_while() {
        let mut r = Removed::default();
        let t0 = Instant::now();
        let at = "/Users/e2/other/Cargo.toml";
        r.took("1.1", at, t0);
        assert!(r.puts_back("1.1", at, t0 + Duration::from_secs(1)));
        assert!(r.puts_back("1.1", "/Users/e2/other/cargo.TOML", t0 + Duration::from_secs(1)), "as APFS matches names");
        assert!(!r.puts_back("2.2", at, t0), "another session's");
        assert!(!r.puts_back("1.1", "/Users/e2/other/package.json", t0), "another name");
        assert!(!r.puts_back("1.1", "/Users/e2/elsewhere/Cargo.toml", t0), "another folder");
        assert!(!r.puts_back("1.1", at, t0 + COOL_DOWN), "after the cool-down");
    }

    /// A folder renamed away counts as many changes as it holds, at
    /// once; none at all counts nothing.
    #[test]
    fn many_changes_at_once_trip_the_limit_together() {
        let mut c = Counter::default();
        let t0 = Instant::now();
        assert_eq!(c.count_many("1.1", 0, t0), Count::Under);
        assert_eq!(c.count_many("1.1", LIMIT, t0), Count::Under);
        assert_eq!(c.count_many("1.1", 1, t0), Count::Tripped);
        assert_eq!(c.count_many("1.1", 0, t0), Count::Under, "nothing changed");
        assert_eq!(c.count_many("1.1", 1, t0), Count::Cooling);
        assert_eq!(c.count_many("2.2", LIMIT + 1, t0), Count::Tripped, "one folder of more than the limit");
        assert_eq!(c.count_many("3.3", usize::MAX, t0), Count::Tripped);
    }

    /// Only files there before the session started count: deleting its own
    /// new files is the session's business; deleting the developer's in
    /// bulk still trips the limit.
    #[test]
    fn only_files_older_than_the_session_count_and_deleting_them_in_bulk_trips() {
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        assert!(predates(started - Duration::from_secs(1), started));
        assert!(!predates(started, started));
        assert!(!predates(started + Duration::from_secs(5), started));
        let mut c = Counter::default();
        let t0 = Instant::now();
        let mut last = Count::Under;
        for n in 0..=LIMIT {
            let born = started - Duration::from_secs(60);
            if counts(&format!("/Users/e2/Documents/f{n}"), &["/Users/e2/work/app"]) && predates(born, started) {
                last = c.count("1.1", t0);
            }
        }
        assert_eq!(last, Count::Tripped);
    }

    #[test]
    fn past_the_limit_within_the_window_a_session_is_stopped_for_a_cool_down() {
        let mut c = Counter::default();
        let t0 = Instant::now();
        for n in 0..LIMIT {
            assert_eq!(c.count("1.1", t0 + Duration::from_millis(n as u64)), Count::Under, "{n}");
        }
        let trip = t0 + Duration::from_millis(LIMIT as u64);
        assert_eq!(c.count("1.1", trip), Count::Tripped);
        assert_eq!(c.count("1.1", trip + Duration::from_secs(1)), Count::Cooling);
        assert_eq!(c.count("1.1", trip + COOL_DOWN - Duration::from_millis(1)), Count::Cooling);
        // Another session is counted on its own.
        assert_eq!(c.count("2.2", trip), Count::Under);
        // After the cool-down it counts afresh.
        assert_eq!(c.count("1.1", trip + COOL_DOWN), Count::Under);
        assert_eq!(decide(Count::Tripped).rule, Some(RULE));
        assert_eq!(decide(Count::Cooling).would, Verdict::Deny);
        let other = Decision { reason: "it could not be counted", ..decide(Count::Tripped) };
        assert_eq!([decide(Count::Tripped), decide(Count::Cooling), other, SLOWLY, Decision::ALLOW].map(|d| refused_as(&d)), [None, Some(COOLING), Some(UNCOUNTED), None, None]);
        assert_eq!(decide(Count::Under), Decision::ALLOW);
    }

    /// Changes spread over time never trip it, however many: a long task
    /// that tidies a file now and then is ordinary work.
    #[test]
    fn changes_spread_beyond_the_window_never_trip() {
        let mut c = Counter::default();
        let t0 = Instant::now();
        let gap = WINDOW / (LIMIT as u32);
        for n in 0..(10 * LIMIT as u32) {
            assert_eq!(c.count("1.1", t0 + gap * n + Duration::from_millis(1)), Count::Under, "{n}");
        }
        // The same count in a burst does.
        let later = t0 + gap * (10 * LIMIT as u32) + WINDOW;
        let burst: Vec<Count> = (0..=LIMIT).map(|_| c.count("1.1", later)).collect();
        assert_eq!(burst.last(), Some(&Count::Tripped));
    }

    /// A session below the limit's pace is told of at its hundredth
    /// different file within the hour, once an hour.
    #[test]
    fn a_slow_change_of_many_files_is_told_once_an_hour() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let file = |n: usize| format!("/Users/e2/Documents/{n}");
        let mut s = Slow::default();
        let mut fast = Counter::default();
        for n in 0..SLOW_LIMIT {
            let now = at(n as u64);
            assert_eq!(fast.count("1.1", now), Count::Under, "{n}");
            assert_eq!(s.changed("1.1", &file(n), 1, now), n + 1 == SLOW_LIMIT, "{n}");
        }
        for n in 0..2 * SLOW_LIMIT {
            assert!(!s.changed("1.1", &file(n), 1, at(200)), "{n}");
        }
        let later = at(SLOW_LIMIT as u64 - 1) + SLOW_WINDOW;
        let told = (0..SLOW_LIMIT).filter(|n| s.changed("1.1", &file(*n), 1, later)).count();
        assert_eq!(told, 1);
        assert_eq!((SLOWLY.would, SLOWLY.rule), (Verdict::Log, Some(RULE)));
    }

    #[test]
    fn a_file_saved_again_and_files_of_an_earlier_hour_are_not_many_files() {
        let t0 = Instant::now();
        let mut s = Slow::default();
        for n in 0..10 * SLOW_LIMIT {
            assert!(!s.changed("1.1", "/Users/e2/notes.md", 1, t0 + Duration::from_secs(n as u64)), "{n}");
        }
        let gap = SLOW_WINDOW / (SLOW_LIMIT as u32 - 1) + Duration::from_millis(1);
        for n in 0..10 * SLOW_LIMIT as u32 {
            assert!(!s.changed("2.2", &format!("/Users/e2/d/{n}"), 1, t0 + gap * n), "{n}");
        }
        // Another session is counted on its own, and nothing is no change.
        assert!(!s.changed("3.3", "/Users/e2/a", 0, t0));
        // A folder moved away is the files it holds.
        assert!(!s.changed("3.3", "/Users/e2/a", 50, t0));
        assert!(!s.changed("3.3", "/Users/e2/a", 50, t0), "the same folder");
        assert!(s.changed("3.3", "/Users/e2/b", 50, t0));
    }

    /// On Linux the counted area is each home outside its hidden top-level
    /// folders; `~/Library` is an ordinary folder there, and no other
    /// volume counts.
    #[test]
    fn linux_counts_the_homes_outside_their_hidden_folders() {
        let linux = |p| in_area_on(Platform::Linux, p);
        for p in [
            "/home/dev/Documents/report.odt",
            "/home/dev/work/other/src/main.rs",
            "/root/notes.txt",
            "/home/dev/Library/Caches/x",
            "/home/dev/Library/Mobile Documents/x",
        ] {
            assert!(linux(p), "{p}");
        }
        for p in [
            "/home/dev",
            "/home",
            "/root",
            "/home/dev/.cache/x",
            "/home/dev/.local/share/x",
            "/root/.config/x",
            "/Volumes/Backup/photos/1.jpg",
            "/Users/e2/Documents/x",
            "/tmp/x",
        ] {
            assert!(!linux(p), "{p}");
        }
        assert!(!in_area_on(Platform::MacOs, "/home/dev/Documents/x"));
        let project = ["/home/dev/work/app"];
        assert!(counts_on(Platform::Linux, "/home/dev/work/other/src/main.rs", &project, &no_marker));
        assert!(!counts_on(Platform::Linux, "/home/dev/work/app/src/main.rs", &project, &no_marker));
        assert!(!counts_on(Platform::Linux, "/home/dev/other/node_modules/x/index.js", &project, &no_marker));
        assert!(!counts_on(Platform::Linux, "/home/dev/other/target/debug/x", &project, &|_| true));
    }

    const APP: &str = "/Users/e2/work/app";

    /// What one session is told of `n` renames in the project, of files from
    /// before it, each of `from` to `to` with its number in place of `#`.
    fn told_of(n: usize, from: &str, to: &str) -> Vec<Renamed> {
        let mut r = Renames::default();
        (0..n)
            .filter_map(|i| {
                let at = |name: &str| format!("{APP}/{}", name.replace('#', &i.to_string()));
                let ending = added_ending(Platform::MacOs, &at(from), &at(to), Some(APP))?;
                r.renamed("1.1", &at(from), ending, Instant::now())
            })
            .collect()
    }

    #[test]
    fn many_files_given_one_new_ending_are_told_of_once_the_project_included() {
        let locked = |folder: &str, ending: &str| [Renamed { files: RENAMES, ending: ending.to_owned(), folder: folder.to_owned() }];
        assert_eq!(told_of(RENAMES - 1, "src/f#.rs", "src/f#.rs.locked"), []);
        assert_eq!(told_of(500, "src/f#.rs", "src/f#.rs.locked"), locked("/Users/e2/work/app/src", "locked"));
        assert_eq!(told_of(30, "d#/f.docx", "d#/f.docx.LOCKED"), locked(APP, "locked"), "the folder all are below");
        assert_eq!(told_of(30, "f#.docx", "f#.docx.id-#.crypt"), locked(APP, "crypt"), "by the last ending of several");
        assert_eq!((ONE_ENDING.would, ONE_ENDING.rule), (Verdict::Log, Some(RULE)), "never refused");
        assert_eq!(said_of(&ONE_ENDING), None);
    }

    /// Everyday work that renames as many files and is not told of.
    #[test]
    fn everyday_renames_of_many_files_are_not_told_of() {
        for (from, to) in [
            // One language or format to another: an ending replaced.
            ("src/f#.js", "src/f#.ts"),
            ("src/f#.jsx", "src/f#.tsx"),
            ("docs/f#.md", "docs/f#.mdx"),
            ("docs/f#.txt", "docs/f#.md"),
            ("img/f#.jpeg", "img/f#.jpg"),
            // A file with no ending given one.
            ("docs/note#", "docs/note#.md"),
            ("docs/v1.#", "docs/v1.#.md"),
            // Copies set aside, by an editor or by hand.
            ("src/f#.rs", "src/f#.rs.bak"),
            ("src/f#.rs", "src/f#.rs.bk"),
            ("src/f#.rs", "src/f#.rs.orig"),
            ("src/f#.rs", "src/f#.rs.old"),
            ("src/f#.rs", "src/f#.rs.tmp"),
            ("src/f#.rs", "src/f#.rs~"),
            ("src/f#.rs", "src/f#.rs.~1~"),
            ("src/f#.rs", "src/f#.rs.20270101.bak"),
            ("src/f#.rs", "src/f#.rs.prev"),
            // Logs turned over.
            ("log/f#.log", "log/f#.log.1"),
            // Tests switched off, files made templates or kept as text, and
            // data a script has worked through.
            ("test/f#.test.ts", "test/f#.test.ts.skip"),
            ("conf/f#.conf", "conf/f#.conf.off"),
            ("conf/f#.yaml", "conf/f#.yaml.j2"),
            ("conf/f#.yaml", "conf/f#.yaml.tpl"),
            ("web/f#.html", "web/f#.html.hbs"),
            ("web/f#.html", "web/f#.html.ejs"),
            ("src/f#.py", "src/f#.py.txt"),
            ("conf/f#.env", "conf/f#.env.example"),
            ("in/f#.csv", "in/f#.csv.done"),
            ("in/f#.csv", "in/f#.csv.processed"),
            // Written whole, then put in place by a package manager or a build.
            ("f#.json.tmp", "f#.json"),
            ("package-lock.json.#", "package-lock.json"),
            ("Cargo.lock.tmp#", "Cargo.lock"),
            (".git/objects/tmp_obj_#", ".git/objects/ab#"),
            // In folders tools fill, whatever the ending.
            (".git/f#.idx", ".git/f#.idx.keep"),
            ("node_modules/p/f#.js", "node_modules/p/f#.js.map"),
            ("web/Node_Modules/p/f#.js", "web/Node_Modules/p/f#.js.map"),
            ("target/debug/f#.rlib", "target/debug/f#.rlib.part"),
            ("build/f#.js", "build/f#.js.map"),
            (".cache/f#.bin", ".cache/f#.bin.part"),
            (".venv/lib/f#.py", ".venv/lib/f#.py.part"),
            // Into another folder, which is a move.
            ("f#.rs", "f#.rs.d/f.rs"),
            ("src/f#.rs", "done/f#.rs.locked"),
        ] {
            assert_eq!(told_of(100, from, to), [], "{from} to {to}");
        }
    }

    #[test]
    fn a_new_ending_counts_in_the_project_and_the_counted_area_alone() {
        let at = |platform, from: &str, project| added_ending(platform, from, &format!("{from}.locked"), project);
        for (platform, from, project, counted) in [
            (Platform::MacOs, "/Users/e2/Documents/a.docx", Some(APP), true),
            (Platform::MacOs, "/Users/e2/Documents/a.docx", None, true),
            (Platform::MacOs, "/Volumes/Work/a.docx", None, true),
            (Platform::MacOs, "/private/tmp/app/a.docx", Some("/private/tmp/app"), true),
            (Platform::MacOs, "/private/tmp/a.docx", Some(APP), false),
            (Platform::MacOs, "/Users/e2/.cargo/registry/a.rs", Some(APP), false),
            (Platform::MacOs, "/Users/e2/build/app/a.docx", Some("/Users/e2/build/app"), true),
            (Platform::MacOs, "/Users/e2/work/app/node_modules/p/a.js", Some("/Users/e2/work/app/node_modules/p"), false),
            (Platform::Linux, "/home/dev/work/app/a.docx", Some("/home/dev/work/app"), true),
            (Platform::Linux, "/srv/app/a.docx", Some("/srv/app"), true),
            (Platform::Linux, "/srv/app/a.docx", None, false),
        ] {
            assert_eq!(at(platform, from, project).is_some(), counted, "{from} {project:?}");
        }
    }

    #[test]
    fn different_files_within_the_hour_are_counted_and_each_session_has_its_own() {
        let mut r = Renames::default();
        let t0 = Instant::now();
        let minute = Duration::from_secs(60);
        let mut go = |s: &str, file: usize, e: &str, at: Instant| r.renamed(s, &format!("/Users/e2/a/f{file}.rs"), e.to_owned(), at).map(|t| (t.files, t.ending));
        let told = |e: &str| Some((RENAMES, e.to_owned()));
        // One file renamed and put back again and again is one file.
        for n in 0..10 * RENAMES {
            assert_eq!(go("1.1", 0, "dev", t0), None, "{n}");
        }
        for n in 1..RENAMES - 1 {
            assert_eq!(go("1.1", n, "dev", t0), None, "{n}");
        }
        assert_eq!(go("2.2", 99, "dev", t0), None, "another session's");
        assert_eq!(go("1.1", 99, "dev", t0), told("dev"));
        assert_eq!((0..100).find_map(|n| go("1.1", n, "other", t0)), None, "once in a session");
        // Those of more than an hour before are not counted with the rest.
        for n in 0..200 {
            assert_eq!(go("3.3", n, "dev", t0 + minute * 4 * n as u32), None, "{n}");
        }
        for n in 0..RENAMES - 1 {
            assert_eq!(go("4.4", n, "dev", t0), None, "{n}");
        }
        assert_eq!(go("4.4", 99, "dev", t0 + 59 * minute), told("dev"));
        // Bounded, and no crowd of other endings hides one given to many.
        let found: Vec<_> = (0..RENAMES).flat_map(|i| [go("5.5", 2 * i, "locked", t0), go("5.5", 2 * i + 1, "locked", t0), go("5.5", i, &format!("e{i}"), t0)]).flatten().collect();
        assert_eq!(found, [(RENAMES, "locked".to_owned())]);
        for i in 0..100 {
            go("6.6", i, &format!("e{i}"), t0);
        }
        assert_eq!(r.0.get("6.6").map(|g| g.endings.len()), Some(ENDINGS));
        assert_eq!(r.0.get("5.5").map(|g| (g.endings.len(), g.told)), Some((0, true)));
        assert!(r.0.get("3.3").is_some_and(|g| g.endings[0].files.len() < RENAMES));
    }

    /// What a session made itself, a packed log or an editor's own copy among
    /// it, is no file of the developer's to lose; nor is a session's counted
    /// whose start is not known.
    #[test]
    fn a_file_made_since_the_session_started_is_not_counted() {
        use model::AgentKind;
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let (before, since) = (started - Duration::from_secs(1), started + Duration::from_secs(1));
        let tag = |session: &str, outer: Option<&str>| AgentTag {
            kind: if outer.is_some() { AgentKind::InstallScript } else { AgentKind::ClaudeCode },
            session: session.into(),
            root_token: model::ProcessToken::for_test(700, 1),
            outer: outer.map(|s| model::Outer { kind: AgentKind::ClaudeCode, session: s.into(), outside: None }),
        };
        let mut p = Projects::default();
        p.note("1.1", APP, started);
        p.note("2.2", "/Users/e2", started);
        for (by, counted) in [(tag("1.1", None), true), (tag("9.9", Some("1.1")), true), (tag("2.2", None), true), (tag("3.3", None), false)] {
            for (name, ending) in [("f.docx", "locked"), ("f.log", "gz"), ("f.log", "zst"), ("f.rs", "swp")] {
                let from = format!("{APP}/{name}");
                let given = |born| ending_given(Platform::MacOs, &p, &by, &from, &format!("{from}.{ending}"), || born);
                let want = counted.then(|| ending.to_owned());
                assert_eq!((given(Some(before)), given(None), given(Some(since))), (want.clone(), want, None), "{} {name}.{ending}", by.session);
            }
        }
    }

    #[test]
    fn what_is_told_of_a_new_ending_is_read_back() {
        let r = Renamed { files: 20, ending: "locked".into(), folder: "/Users/e2/a in b/c".into() };
        assert_eq!(r.detail(), "20 files to .locked in /Users/e2/a in b/c");
        assert_eq!(Renamed::read(&r.detail()), Some(r));
        for other in ["rename to /Users/e2/20 files to .locked in /x", COOLING, UNCOUNTED, WIDE_FAST.reason, "20 files to .a b in /x", "20 files to .a in x"] {
            assert_eq!(Renamed::read(other), None, "{other}");
        }
        assert_eq!(shared_folder("/Users/e2/a", "/Users/e2/ab"), "/Users/e2");
        assert_eq!(shared_folder("/a", "/b"), "/");
    }

    #[test]
    fn sessions_are_bounded() {
        let mut c = Counter::default();
        let t0 = Instant::now();
        for _ in 0..LIMIT {
            c.count("first", t0);
        }
        for n in 0..SESSIONS {
            c.count(&format!("{n}.1"), t0);
        }
        // The first session was forgotten, so its count starts afresh.
        assert_eq!(c.count("first", t0), Count::Under);
        assert_eq!(c.0.len(), SESSIONS);
    }
}
