//! Whose ground a file R-013 refuses lies on. The rule knows a place by its
//! name, wherever it lies, so what a session writes in a folder it made
//! itself a moment before, as pip does for a build's own environment, looks
//! the same as a write into the developer's. This keeps the folders sessions
//! made, seen as each was made, and lets a refused write through where no
//! one's own work can be under it ([`Trees::settle`]).
//!
//! What it rests on is the making alone, which the kernel reports and no
//! session can feign: a folder is a session's own only if the session made
//! it where nothing was. Never a name, an owner or a date, each of which a
//! session can choose. A name the session emptied first, by moving or
//! removing a folder that was not its own, is never its own again
//! ([`Trees::gone`]), nor is what is moved into its folder from elsewhere
//! ([`Trees::put`]). What was let through is remembered, so that the folder
//! holding it is judged as each such file would be where it is moved or
//! cloned to ([`Trees::moves`]), and a link to it as well ([`Trees::link`]).
//!
//! macOS tells of a change when it is asked for, before it is done and even
//! where it then fails, so there a folder is taken to be at both its names
//! after a rename and at its own after a removal. Linux tells of it once done.
//!
//! Every table is bounded, for one session and in all, and one that is full
//! lets nothing more through to the session that filled it. A session whose start was not seen, as one
//! running before the daemon was, or that ran while a change went unseen
//! ([`Trees::unseen`]), may have emptied a name no one knows of, so nothing
//! is its own.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use model::{OriginClass, ProcessKey};

use super::*;
use crate::bulk;

/// The most folders one session made, names it emptied, files let through to
/// it, repositories it began in others' folders, or scripts it started, that
/// are kept, the scripts' own among them. Past it a further folder is not its
/// own; past the second, none is ([`Names`]); past the third, no further file
/// is let through; past the fourth, one is taken for a repository as any
/// other; past the last, its oldest script has nothing of its own.
pub const PER_SESSION: usize = 4_096;

/// The most of each kept for all sessions, the oldest forgotten: sixteen
/// sessions at the most each may have, so no one session's push out
/// another's.
pub const KEPT: usize = 16 * PER_SESSION;

/// The most processes kept whose scripts pay for each other.
const STARTERS: usize = 1_024;

/// A value for each path, the oldest forgotten past `cap`, whose entries
/// below a path are found without looking at the others.
#[derive(Debug)]
struct Paths<V> {
    at: BTreeMap<String, (V, u64)>,
    order: VecDeque<(String, u64)>,
    stamp: u64,
    cap: usize,
}

impl<V> Paths<V> {
    fn new(cap: usize) -> Paths<V> {
        Paths { at: BTreeMap::new(), order: VecDeque::new(), stamp: 0, cap }
    }

    /// Keep `v` at `key`, giving back what was there, and what was forgotten
    /// to make room.
    fn insert(&mut self, key: String, v: V) -> (Option<V>, Vec<(String, V)>) {
        let was = self.at.remove(&key).map(|(v, _)| v);
        let mut out = Vec::new();
        while self.at.len() >= self.cap {
            let Some((old, stamp)) = self.order.pop_front() else { break };
            if self.at.get(&old).is_some_and(|(_, s)| *s == stamp) {
                out.extend(self.at.remove(&old).map(|(v, _)| (old, v)));
            }
        }
        if self.order.len() >= 2 * self.cap {
            let at = &self.at;
            self.order.retain(|(k, stamp)| at.get(k).is_some_and(|(_, s)| s == stamp));
        }
        self.stamp += 1;
        self.order.push_back((key.clone(), self.stamp));
        self.at.insert(key, (v, self.stamp));
        (was, out)
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.at.get(key).map(|(v, _)| v)
    }

    /// What is kept at `key` or below it.
    fn under<'a>(&'a self, key: &'a str) -> impl Iterator<Item = (&'a String, &'a V)> {
        // `0` is the character after `/`.
        let below = self.at.range(format!("{key}/")..format!("{key}0"));
        self.at.get_key_value(key).into_iter().chain(below).map(|(k, (v, _))| (k, v))
    }

    fn remove_under(&mut self, key: &str) -> Vec<(String, V)> {
        let keys: Vec<String> = self.under(key).map(|(k, _)| k.clone()).collect();
        keys.into_iter().filter_map(|k| self.at.remove(&k).map(|(v, _)| (k, v))).collect()
    }
}

/// Names of folders, each kept for the sessions that gave it. Where there are
/// too many, the one session with too many pays: [`Names::add`] says which.
#[derive(Debug)]
struct Names {
    /// By the session counted for each: whether the name stands for all that
    /// is in it, to every session. It always does to its own.
    at: BTreeMap<String, BTreeMap<String, bool>>,
    each: HashMap<String, usize>,
    all: usize,
    kept: usize,
}

impl Names {
    fn new(kept: usize) -> Names {
        Names { at: BTreeMap::new(), each: HashMap::new(), all: 0, kept }
    }

    /// Whether `key` is kept, or is in one that stands for it to `owner`, or
    /// that is no nearer the top of the disk than the first `top` components.
    fn holds(&self, owner: &str, key: &str, top: impl FnOnce() -> usize) -> bool {
        if self.at.is_empty() {
            return false;
        }
        let ends = key.match_indices('/').map(|(n, _)| n).skip(1).chain([key.len()]);
        let mut nearest = 0;
        for (n, end) in ends.enumerate() {
            let Some(by) = self.at.get(&key[..end]) else { continue };
            if by.contains_key(owner) || by.values().any(|whole| *whole) {
                return true;
            }
            nearest = n + 1;
        }
        nearest > 0 && nearest >= top()
    }

    /// Those at `key` or below it.
    fn under<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a String> {
        let below = self.at.range(format!("{key}/")..format!("{key}0"));
        self.at.get_key_value(key).into_iter().chain(below).map(|(k, _)| k)
    }

    fn remove_under(&mut self, key: &str) {
        let keys: Vec<String> = self.under(key).cloned().collect();
        for (k, owner) in keys.iter().flat_map(|k| self.at[k].keys().map(move |o| (k.clone(), o.clone()))).collect::<Vec<_>>() {
            self.drop(&k, &owner);
        }
    }

    fn drop(&mut self, key: &str, owner: &str) {
        let Some(by) = self.at.get_mut(key) else { return };
        if by.remove(owner).is_none() {
            return;
        }
        if by.is_empty() {
            self.at.remove(key);
        }
        self.all -= 1;
        if let Some(n) = self.each.get_mut(owner) {
            *n -= 1;
            if *n == 0 {
                self.each.remove(owner);
            }
        }
    }

    fn count(&self, owner: &str) -> usize {
        self.each.get(owner).copied().unwrap_or_default()
    }

    /// Keep one more, giving the session some of whose names are forgotten
    /// for it: its own past its share, or the one with the most past what is
    /// kept for all.
    fn add(&mut self, owner: &str, key: String, whole: bool) -> Option<String> {
        let by = self.at.entry(key.clone()).or_default();
        if let Some(was) = by.get_mut(owner) {
            *was |= whole;
            return None;
        }
        by.insert(owner.to_owned(), whole);
        *self.each.entry(owner.to_owned()).or_default() += 1;
        self.all += 1;
        if self.count(owner) > PER_SESSION {
            self.thin(owner);
            // Not one at a time, since each time looks at all.
            if self.count(owner) > PER_SESSION - PER_SESSION / 16 {
                self.drop(&key, owner);
                return Some(owner.to_owned());
            }
        }
        if self.all <= self.kept {
            return None;
        }
        let (most, n) = self.each.iter().max_by_key(|(o, n)| (**n, *o)).map(|(o, n)| (o.clone(), *n))?;
        let last: Vec<String> = self.at.iter().rev().filter(|(_, by)| by.contains_key(&most)).map(|(k, _)| k.clone()).take(n.div_ceil(16)).collect();
        last.iter().for_each(|k| self.drop(k, &most));
        Some(most)
    }

    /// Forget those of `owner` that are in another of its own, which stands
    /// for them to it.
    fn thin(&mut self, owner: &str) {
        let mut keys: Vec<String> = self.at.iter().filter(|(_, by)| by.contains_key(owner)).map(|(k, _)| k.clone()).collect();
        // What is in a folder comes right after it.
        keys.sort_by_cached_key(|k| k.replace('/', "\0"));
        let mut above: Option<String> = None;
        for k in keys {
            if above.as_deref().is_some_and(|a| k.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))) {
                self.drop(&k, owner);
            } else {
                above = Some(k);
            }
        }
    }
}

/// A path as this compares it: its components as the rules fold them, and
/// as they are spelt, both without what macOS may put before them
/// (`/System/Volumes/Data`, `/.nofollow`). None for one that is not plain,
/// such as one through `..`.
struct Spelt {
    folded: Vec<String>,
    exact: Vec<String>,
}

impl Spelt {
    fn of(path: &str) -> Option<Spelt> {
        let folded = crate::normalise(path)?;
        let all: Vec<&str> = path.split('/').filter(|c| !matches!(*c, "" | ".")).collect();
        let exact: Vec<String> = all.get(all.len().checked_sub(folded.len())?..)?.iter().map(|c| (*c).to_owned()).collect();
        let pairs = exact.iter().zip(&folded).all(|(e, f)| model::name::fold(e) == *f);
        (pairs && !all.contains(&"..")).then_some(Spelt { folded, exact })
    }

    fn len(&self) -> usize {
        self.exact.len()
    }

    /// Its first `n` components as they are spelt.
    fn exact(&self, n: usize) -> String {
        joined(&self.exact[..n])
    }

    fn key(&self, n: usize) -> String {
        joined(&self.folded[..n])
    }

    fn refs(&self) -> Vec<&str> {
        self.folded.iter().map(String::as_str).collect()
    }
}

fn joined(parts: &[String]) -> String {
    parts.iter().fold(String::new(), |out, c| out + "/" + c)
}

/// The key of a name a session emptied: folded, and each component that is
/// not ASCII taken as any such name, since APFS finds one name by more than
/// one spelling of it.
fn emptied_key(folded: &[String]) -> String {
    folded.iter().fold(String::new(), |out, c| out + "/" + if c.is_ascii() { c } else { "\u{fffd}" })
}

/// How many components of `all` name the temporary folder it lies in.
fn temp_root(platform: Platform, all: &[&str]) -> Option<usize> {
    let (root, n) = match (platform, all) {
        (_, ["tmp", ..]) => (true, 1),
        (_, ["var", "tmp", ..]) => (true, 2),
        (Platform::Linux, ["dev", "shm", ..]) => (true, 2),
        (Platform::MacOs, ["private", "tmp", ..]) => (true, 2),
        (Platform::MacOs, ["private", "var", "tmp", ..]) => (true, 3),
        (Platform::MacOs, ["private", "var", "folders", _, _, "t", ..]) => (true, 6),
        _ => (false, 0),
    };
    (root && all.len() > n).then_some(n)
}

/// Whether `all` is a folder that is no one's to remove or make anew: the top
/// of the disk or a folder there, a home or the folder of homes, or a
/// temporary folder or one above it. One that a session asks to remove stays.
fn is_shared(all: &[&str]) -> bool {
    let homes = [Platform::MacOs, Platform::Linux].into_iter().any(|p| p.homes_folder(all) || crate::below_home(p, all).is_some_and(<[&str]>::is_empty));
    all.len() < 2 || homes || matches!(all, ["private" | "var" | "dev", "tmp" | "var" | "folders" | "shm"] | ["private", "var", "tmp" | "folders"]) || is_users_temp(all)
}

/// Whether `all` is macOS's temporary folder of one user, or a folder between
/// it and `/private/var/folders`.
fn is_users_temp(all: &[&str]) -> bool {
    matches!(all, ["private", "var", "folders", _] | ["private", "var", "folders", _, _] | ["private", "var", "folders", _, _, "t"])
}

/// The folders in a home that a package manager fills with what it fetched,
/// `*` standing for any one name. What a package holds of a project's
/// settings is no one's project's there.
const CACHES: [&[&str]; 18] = [
    &[".cargo", "registry", "src"],
    &[".cargo", "git", "checkouts"],
    &["go", "pkg", "mod"],
    &[".npm", "_cacache"],
    &[".npm", "_npx"],
    &[".bun", "install", "cache"],
    &[".yarn", "berry", "cache"],
    &[".cocoapods", "repos"],
    &[".cache", "uv"],
    &[".cache", "yarn"],
    &[".cache", "pnpm"],
    &[".cache", "deno"],
    &["library", "caches", "uv"],
    &["library", "caches", "yarn"],
    &["library", "caches", "pnpm"],
    &["library", "caches", "deno"],
    &["library", "caches", "org.swift.swiftpm"],
    &["library", "developer", "xcode", "deriveddata", "*", "sourcepackages", "checkouts"],
];

/// How many components of `all` name the package manager's cache it lies in.
fn cache(platform: Platform, all: &[&str]) -> Option<usize> {
    let rest = crate::below_home(platform, all)?;
    let of = CACHES.iter().find(|c| rest.len() > c.len() && c.iter().zip(rest).all(|(c, r)| *c == "*" || c == r))?;
    Some(all.len() - rest.len() + of.len())
}

/// Whether `all` is in a package manager's cache.
pub(super) fn in_a_cache(platform: Platform, all: &[&str]) -> bool {
    cache(platform, all).is_some()
}

/// Whether `all` is a package manager's cache, or is in one or above one.
fn about_caches(platform: Platform, all: &[&str]) -> bool {
    crate::below_home(platform, all).is_some_and(|rest| CACHES.iter().any(|c| c.iter().zip(rest).all(|(c, r)| *c == "*" || c == r)))
}

/// Whether a folder an agent's session makes right below the first `n`
/// components of `all` is a tree of its own, and not a part of something
/// that was there: the temporary folder, or Claude Code's own in it; a
/// package manager's cache; and the folder its `project` is in.
fn yard(platform: Platform, all: &[&str], n: usize, project: Option<&str>) -> bool {
    let temp = temp_root(platform, all);
    let beside = || project.and_then(Spelt::of).is_some_and(|p| p.len() > 1 && p.len() - 1 == n && p.refs()[..n] == all[..n]);
    temp == Some(n) || temp.is_some_and(|t| n > t && all[t].starts_with("claude-")) || cache(platform, all).is_some_and(|c| n >= c) || beside()
}

/// The folder `all` lies in that is a tree of its own ([`yard`]), by how many
/// components name it.
fn yarded(platform: Platform, all: &[&str], project: Option<&str>) -> Option<usize> {
    (1..all.len()).find(|&n| yard(platform, all, n, project)).map(|n| n + 1)
}

/// The names a project's settings lie under, or are, which end the path of
/// the folder they are the settings of.
const SETTINGS_NAMES: [&str; 24] = [
    ".git",
    ".github",
    ".vscode",
    ".npmrc",
    ".cargo",
    ".yarnrc.yml",
    ".mcp.json",
    ".claude",
    ".cursor",
    ".gemini",
    ".codex",
    ".kiro",
    ".agents",
    ".opencode",
    "claude.md",
    "claude.local.md",
    "agents.md",
    "agents.override.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".amazonq",
    ".cline",
    ".clinerules",
];

/// What a refused file or folder is, by whose ground decides it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A project's own settings, of the folder they lie in.
    Settings,
    /// Python's start-up code, of the whole environment.
    Python,
}

/// The kind of place at `path`, and how many of its components name the
/// folder it is the place of: the outermost, where one place lies in
/// another. None for a place of any other kind, which is no one session's
/// ground wherever it lies.
fn place(platform: Platform, path: &str, folder: bool, s: &Spelt) -> Option<(Kind, usize)> {
    let all = s.refs();
    let kind = |p: Planted| match p.what {
        PYTHON_START | PYTHON_START_FOLDER => Some(Kind::Python),
        _ if p.project_relative => Some(Kind::Settings),
        _ => None,
    };
    let mut kinds = planted_on(platform, path).into_iter().chain(holds_planted_on(platform, path).filter(|_| folder)).map(kind);
    let first = kinds.next()??;
    if kinds.any(|k| k != Some(first)) {
        return None;
    }
    let n = match first {
        // Below a cache's own folder, which may have such a name itself.
        Kind::Settings => {
            let from = cache(platform, &all).unwrap_or(0);
            from + all[from..].iter().position(|c| SETTINGS_NAMES.contains(c))?
        }
        Kind::Python => environment(&all)?,
    };
    (n > 0).then_some((first, n))
}

/// The folder whose settings the place at `path` is.
pub(super) fn settings_of(platform: Platform, path: &str, folder: bool) -> Option<String> {
    let s = Spelt::of(path)?;
    place(platform, path, folder, &s).filter(|(kind, _)| *kind == Kind::Settings).map(|(_, n)| s.exact(n))
}

/// How many components name the Python environment that `all`, start-up code
/// in it or the folder of it, is in: `X` of `X/lib/python3.13/site-packages`
/// and of `X/local/lib/python3.13/dist-packages`.
fn environment(all: &[&str]) -> Option<usize> {
    let packages = |i: usize| matches!(all.get(i), Some(&("site-packages" | "dist-packages")));
    let i = [all.len().checked_sub(2)?, all.len() - 1].into_iter().find(|&i| packages(i))?;
    let [above @ .., lib, python] = &all[..i] else { return None };
    if !matches!(*lib, "lib" | "lib64") || !python.starts_with("python") {
        return None;
    }
    Some(match above {
        [prefix @ .., "local"] => prefix.len(),
        _ => above.len(),
    })
}

/// A folder a session made where nothing was.
#[derive(Debug)]
struct Made {
    /// As it was spelt when it was made.
    at: String,
    /// The session whose process made it, and the one that is counted by
    /// ([`whose`]).
    session: String,
    owner: String,
}

/// A refused file let through, or with `folder` a folder or link, by its
/// path, and the session counted for it.
#[derive(Clone, Debug)]
struct Let {
    at: String,
    folder: bool,
    owner: String,
}

/// The session a folder is kept for: the agent's, for a script started in
/// its session.
fn whose(tag: &AgentTag) -> &str {
    bulk::excluded_session(tag)
}

/// Whether the session is an install or build script's, held as one.
fn is_script(tag: &AgentTag) -> bool {
    tag.kind.class() == OriginClass::Package
}

/// Whether the session is an agent's, held as one.
pub fn is_agent(tag: &AgentTag) -> bool {
    tag.kind.class() == OriginClass::Agent && !tag.profile().planting_refused
}

/// Whose ground a place is on.
struct Ground {
    kind: Kind,
    /// The folder its session made that holds it; none in a package
    /// manager's cache, which is told nothing of.
    top: Option<String>,
}

/// What a session has in each table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    made: usize,
    let_through: usize,
}

/// What a session has done, a bit for each.
type Marks = u8;
/// It linked a name elsewhere before anything was let through to it: nothing
/// is after that, since the link may lead there.
const LINKED: Marks = 1;
/// It put a link at a name it emptied: a cache's files are let through to it
/// no more, since the link may lead there.
const LINKED_BACK: Marks = 1 << 1;
/// Something was let through to it in a folder a session made.
const USED: Marks = 1 << 2;
/// Something was let through to it in a package manager's cache.
const CACHE_USED: Marks = 1 << 3;
/// More was let through to it than is kept: in package managers' caches, so
/// that it takes no folder out of one, or in its own folders, so that none is
/// its own and it takes none anywhere.
const SPILT: Marks = 1 << 4;
const LOST: Marks = 1 << 5;
/// It emptied more names than are kept, or linked to more folders: any name
/// may be one of them, so none is its own.
const FULL: Marks = 1 << 6;

/// A session whose start was seen: the process that started it, and how many
/// changes had gone unseen by then.
#[derive(Debug)]
struct Session {
    by: Option<ProcessKey>,
    /// Whether it is a script's.
    script: bool,
    unseen: u64,
    marks: Marks,
}

/// An agent's session and its scripts', or a script's of no agent's.
#[derive(Debug, Default)]
struct Owner {
    marks: Marks,
    /// What the scripts forgotten had done, and so any may have.
    rest: Marks,
    sessions: HashMap<String, Session>,
    order: VecDeque<String>,
    stamp: u64,
}

/// The sessions whose start was seen, by the one each is counted for, so that
/// however many scripts one starts, only its own are forgotten.
#[derive(Debug, Default)]
struct Sessions {
    owners: HashMap<String, Owner>,
    /// The owners, the least lately heard of first.
    order: BTreeMap<u64, String>,
    stamp: u64,
    kept: usize,
    /// What the owners forgotten had done, and so any not known may have.
    forgotten: Marks,
}

impl Sessions {
    fn owner(&mut self, owner: &str) -> &mut Owner {
        self.stamp += 1;
        let stamp = self.stamp;
        let kept = &mut self.kept;
        let o = self.owners.entry(owner.to_owned()).or_insert_with(|| {
            *kept += 1;
            Owner::default()
        });
        self.order.remove(&std::mem::replace(&mut o.stamp, stamp));
        self.order.insert(stamp, owner.to_owned());
        o
    }

    fn started(&mut self, owner: &str, session: &str, by: Option<ProcessKey>, script: bool, unseen: u64) {
        let o = self.owner(owner);
        let marks = o.sessions.get(session).map(|s| s.marks);
        let new = marks.is_none();
        if new {
            if o.order.len() >= PER_SESSION
                && let Some(old) = o.order.pop_front()
            {
                o.rest |= o.sessions.remove(&old).map_or(0, |s| s.marks);
            } else {
                self.kept += 1;
            }
        }
        let o = self.owner(owner);
        o.sessions.insert(session.to_owned(), Session { by, script, unseen, marks: marks.unwrap_or_default() });
        // The owner's own is not among those forgotten for its scripts.
        if new && session != owner {
            o.order.push_back(session.to_owned());
        }
        while self.kept > EVICTED && self.owners.len() > 1 {
            let Some((_, old)) = self.order.pop_first() else { break };
            let Some(o) = self.owners.remove(&old) else { continue };
            self.kept -= 1 + o.sessions.len();
            self.forgotten |= o.sessions.values().fold(o.marks | o.rest, |m, s| m | s.marks);
        }
    }

    fn mark(&mut self, owner: &str, session: &str, marks: Marks) {
        let o = self.owner(owner);
        match o.sessions.get_mut(session) {
            _ if owner == session => o.marks |= marks,
            Some(s) => s.marks |= marks,
            None => o.rest |= marks,
        }
    }

    fn marks(&self, owner: &str, session: &str) -> Marks {
        match self.owners.get(owner) {
            None => self.forgotten,
            Some(o) if owner == session => o.marks,
            Some(o) => o.sessions.get(session).map_or(0, |s| s.marks) | o.rest,
        }
    }

    fn get(&self, owner: &str, session: &str) -> Option<&Session> {
        self.owners.get(owner)?.sessions.get(session)
    }
}

/// A refused write, judged by whose ground it is on ([`Trees::settle`]):
/// the decision, and the place it is told by once in the session, if it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled {
    pub decision: Decision,
    pub once: Option<String>,
}

/// What a folder moved finds at the name it is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum There {
    Nothing,
    /// Something, so that the two may be exchanged by one call, which macOS
    /// reports as it does a rename.
    Something,
    /// It is not reported; an exchange is, as a rename each way.
    Unknown,
}

/// A folder moved, cloned or linked: where from, where to, and what was there.
#[derive(Clone, Copy, Debug)]
pub struct Put<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub there: There,
}

const OWN_PYTHON: &str = "Python start-up code in a temporary environment the script's own session made";
const OWN_TREE: &str = "a project's settings in a folder the agent's session made, beside its project or in a temporary folder";
const CACHED: &str = "a project's settings in a package manager's cache";
const OWN_SETTINGS: &str = "a project's settings in a temporary folder the script's own session made";
const PUT_ELSEWHERE: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(RULE),
    reason: "a folder the session made, with start-up or settings files it wrote in it, put where it did not make the folder",
};
const LINKED_ELSEWHERE: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(RULE),
    reason: "a link put outside the session's own folders, after it wrote start-up or settings files in a folder it made",
};
const LINKED_TO_CACHE: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(RULE),
    reason: "a link among your other projects to a package manager's cache, where the session wrote a project's settings",
};
const LINKED_UNSEEN: Decision = Decision {
    would: Verdict::Log,
    rule: Some(RULE),
    reason: "a link among your other projects, from a session that wrote a project's settings in a package manager's cache, where the link may lead",
};
const CACHED_LINKED: Decision = Decision {
    would: Verdict::Log,
    rule: Some(RULE),
    reason: "a project's settings in a package manager's cache, from a session that put a link among your other projects, which may lead there",
};

/// The folders sessions made, and what became of them.
#[derive(Debug)]
pub struct Trees {
    made: Paths<Made>,
    /// Names sessions emptied of folders not their own, and where folders not
    /// a session's own were put into its folders: nothing at or below one is
    /// anyone's own.
    emptied: Names,
    /// Folders not a session's own that a link it was let put in someone's
    /// project leads to: nor is one of these, whatever is put there later.
    led_to: Names,
    let_through: Paths<Let>,
    tally: HashMap<String, Tally>,
    /// The `.git` folders sessions made in folders that were not their own.
    seeded: Names,
    sessions: Sessions,
    /// What started the scripts of no agent's marked [`FULL`]: npm starts one
    /// for each package, which no script itself can.
    full: VecDeque<ProcessKey>,
    /// Of the folders in `made`, those that may be gone, by their session:
    /// the first given up when it has made as many as are kept.
    leaving: HashMap<String, BTreeSet<String>>,
    /// Whether a change is told of when it is asked for, and not once done.
    asked: bool,
    /// How many times a change may have gone unseen, by now and by the event
    /// being judged.
    unseen: (u64, u64),
}

impl Default for Trees {
    fn default() -> Self {
        Trees::with_room(KEPT)
    }
}

impl Trees {
    fn with_room(kept: usize) -> Trees {
        Trees {
            made: Paths::new(kept),
            emptied: Names::new(kept),
            led_to: Names::new(kept),
            let_through: Paths::new(kept),
            tally: HashMap::new(),
            seeded: Names::new(kept),
            sessions: Sessions::default(),
            full: VecDeque::new(),
            leaving: HashMap::new(),
            asked: true,
            unseen: (0, 0),
        }
    }

    /// Tables told of each change once it is done.
    pub fn told_once_done() -> Trees {
        Trees { asked: false, ..Trees::default() }
    }

    /// Whether nothing is kept that a change outside every session could
    /// alter, so that such a change need not be looked at.
    pub fn is_idle(&self) -> bool {
        self.made.at.is_empty() && self.seeded.at.is_empty()
    }

    fn count(&mut self, owner: &str, n: impl Fn(&mut Tally) -> &mut usize) {
        *n(self.tally.entry(owner.to_owned()).or_default()) += 1;
    }

    fn uncount(&mut self, owner: &str, n: impl Fn(&mut Tally) -> &mut usize) {
        if let Some(t) = self.tally.get_mut(owner) {
            let n = n(t);
            *n = n.saturating_sub(1);
            if *t == Tally::default() {
                self.tally.remove(owner);
            }
        }
    }

    fn tally(&self, owner: &str) -> Tally {
        self.tally.get(owner).copied().unwrap_or_default()
    }

    fn drop_made(&mut self, key: &str) {
        let gone = self.made.remove_under(key);
        self.forget_made(gone);
    }

    fn forget_made(&mut self, gone: Vec<(String, Made)>) {
        for (key, m) in gone {
            self.uncount(&m.owner, |t| &mut t.made);
            self.stays(&m.owner, &key);
        }
    }

    /// The folder at `key` is not one that may be gone.
    fn stays(&mut self, owner: &str, key: &str) {
        if let Some(l) = self.leaving.get_mut(owner) {
            l.remove(key);
            if l.is_empty() {
                self.leaving.remove(owner);
            }
        }
    }

    /// The folder made at `s`, if one was, may be gone.
    fn leaves(&mut self, s: &Spelt) {
        let key = s.key(s.len());
        if let Some(m) = self.made.get(&key) {
            self.leaving.entry(m.owner.clone()).or_default().insert(key);
        }
    }

    fn drop_let(&mut self, key: &str) {
        for (_, l) in self.let_through.remove_under(key) {
            self.uncount(&l.owner, |t| &mut t.let_through);
        }
    }

    fn has(&self, tag: &AgentTag, marks: Marks) -> bool {
        let owner = whose(tag);
        (self.sessions.marks(owner, owner) | self.sessions.marks(owner, &tag.session)) & marks != 0
    }

    /// Whether the path, or a folder above it, is a name a session emptied, or
    /// one a link leads to; or may be, to `by`, some of whose were forgotten.
    /// A folder asked to be removed, or that a link leads to, may be there
    /// still, so above the outermost folder a session made it says nothing of
    /// that one to other sessions: what was in it is known by its own name.
    fn is_emptied(&self, by: Option<&AgentTag>, folded: &[String]) -> bool {
        let key = emptied_key(folded);
        let owner = by.map_or("", whose);
        let top = || (1..=folded.len()).find(|&n| self.made.get(&joined(&folded[..n])).is_some()).unwrap_or(folded.len());
        self.emptied.holds(owner, &key, top) || self.led_to.holds(owner, &key, top) || by.is_some_and(|tag| self.is_full(tag))
    }

    /// Whether the session, or for a script of no agent's another the same
    /// process started, emptied names that were forgotten: any may be one.
    fn is_full(&self, tag: &AgentTag) -> bool {
        let starter = || self.sessions.get(&tag.session, &tag.session).filter(|s| s.script).and_then(|s| s.by);
        self.has(tag, FULL) || (!self.full.is_empty() && starter().is_some_and(|by| self.full.contains(&by)))
    }

    /// Some of the names `owner` emptied were forgotten.
    fn fills(&mut self, owner: &str) {
        self.sessions.mark(owner, owner, FULL);
        let Some(by) = self.sessions.get(owner, owner).filter(|s| s.script).and_then(|s| s.by) else { return };
        if !self.full.contains(&by) {
            if self.full.len() >= STARTERS {
                self.full.pop_front();
            }
            self.full.push_back(by);
        }
    }

    /// Whether a folder below the path, or it, is one.
    fn has_emptied(&self, s: &Spelt) -> bool {
        let key = emptied_key(&s.folded);
        [&self.emptied, &self.led_to].iter().any(|n| n.under(&key).next().is_some())
    }

    /// Keep the name `s`, which `owner` emptied: with `whole`, of a folder that
    /// may come back without what was in it, as one moved may.
    fn empty(&mut self, owner: &str, s: &Spelt, whole: bool) {
        if self.emptied.count(owner) >= PER_SESSION && self.sessions.marks(owner, owner) & FULL != 0 {
            return;
        }
        if let Some(full) = self.emptied.add(owner, emptied_key(&s.folded), whole) {
            self.fills(&full);
        }
    }

    /// The nearest folder a session made, at or above the first `n`
    /// components of `s`, and how many name it.
    fn nearest(&self, s: &Spelt, n: usize) -> Option<(&Made, usize)> {
        (1..=n).rev().find_map(|k| Some((self.made.get(&s.key(k))?, k))).filter(|(m, k)| m.at == s.exact(*k))
    }

    /// Whether the first `n` components of `s` name a folder the session
    /// made, or one in it: a script's own session, or any of an agent's.
    fn is_made_by(&self, tag: &AgentTag, s: &Spelt, n: usize) -> bool {
        !self.is_emptied(Some(tag), &s.folded[..n])
            && self.nearest(s, n).is_some_and(|(m, _)| if is_script(tag) { m.session == tag.session } else { m.owner == whose(tag) })
    }

    /// Whether the session made the folder at `path`, or one it is in.
    pub fn made_by(&self, tag: &AgentTag, path: &str) -> bool {
        Spelt::of(path).is_some_and(|s| self.is_own(tag, &s, s.len()))
    }

    /// The same, while what became of its folders is known.
    fn is_own(&self, tag: &AgentTag, s: &Spelt, n: usize) -> bool {
        !self.has(tag, LOST) && self.is_made_by(tag, s, n)
    }

    /// Whether `s` is a folder of the session's own with nothing of anyone
    /// else's in it, now or once.
    fn is_whole(&self, tag: &AgentTag, s: &Spelt) -> bool {
        self.is_own(tag, s, s.len()) && !self.has_emptied(s)
    }

    /// Whether one process started `tag`'s session and the one that made `m`.
    fn same_starter(&self, m: &Made, tag: &AgentTag) -> bool {
        let by = |owner: &str, session: &str| self.sessions.get(owner, session).and_then(|s| s.by);
        matches!((by(&m.owner, &m.session), by(whose(tag), &tag.session)), (Some(a), Some(b)) if a == b)
    }

    /// Whether every change the session made was seen.
    fn is_seen(&self, tag: &AgentTag) -> bool {
        self.sessions.get(whose(tag), &tag.session).is_some_and(|s| s.unseen == self.unseen.0)
    }

    /// The session `tag` starts, its first process started by `by`. One that
    /// the system's first process is the parent of has no starter known.
    pub fn started(&mut self, tag: &AgentTag, by: Option<ProcessKey>) {
        self.sessions.started(whose(tag), &tag.session, by.filter(|k| k.pid > 1), is_script(tag), self.unseen.1);
    }

    /// How many times a folder may have been moved or removed, or a link
    /// made, without this being told: by `now`, and by the event about to be
    /// judged, which may have waited.
    pub fn unseen(&mut self, now: u64, by_event: u64) {
        self.unseen = (now, by_event);
    }

    /// A volume mounted at `path`: what it holds is no session's.
    pub fn mounted(&mut self, path: &str) {
        self.made_outside(path);
    }

    /// Whether the repository whose top folder is `top` was begun by a
    /// session in a folder that was not its own, so that it says nothing of
    /// whose the folder is.
    pub fn is_seeded(&self, top: &str) -> bool {
        Spelt::of(top).is_some_and(|s| self.seeded.at.contains_key(&(s.key(s.len()) + "/.git")))
    }

    /// Remember a repository `tag`'s session begins with a folder at `s`,
    /// unless in one it made itself. One in its own project is asked of only
    /// by sessions that already have that project.
    fn seed(&mut self, tag: &AgentTag, s: &Spelt) {
        if s.len() > 0 && !self.is_own(tag, s, s.len() - 1) {
            self.seed_for(whose(tag), s);
        }
    }

    fn seed_for(&mut self, owner: &str, s: &Spelt) {
        let key = s.key(s.len());
        if key.ends_with("/.git") && self.seeded.count(owner) < PER_SESSION {
            self.seeded.add(owner, key, false);
        }
    }

    /// The same of a folder that is at `path` now by a change that does not
    /// say what was done there, by `tag`'s session, or by a process no one
    /// knows, which may be a session's.
    pub fn may_begin(&mut self, tag: Option<&AgentTag>, path: &str, project: Option<&str>) {
        let Some(s) = Spelt::of(path) else { return };
        match tag {
            Some(tag) if is_script(tag) || !project.is_some_and(|p| crate::is_within(p, path)) => self.seed(tag, &s),
            Some(_) => {}
            None => self.seed_for("", &s),
        }
    }

    /// A folder made at `path`, where nothing was, by a process in the
    /// session `by` or outside every session. `project` is the session's.
    pub fn made(&mut self, by: Option<&AgentTag>, path: &str, project: Option<&str>) {
        let Some(tag) = by else {
            return self.made_outside(path);
        };
        let Some(s) = Spelt::of(path) else { return };
        if is_script(tag) || !project.is_some_and(|p| crate::is_within(p, path)) {
            self.seed(tag, &s);
        }
        if is_shared(&s.refs()) || (!is_script(tag) && project.is_some_and(|p| crate::is_within(p, path))) {
            return;
        }
        let owner = whose(tag);
        let key = s.key(s.len());
        if !self.asked {
            self.drop_let(&key);
        }
        if let Some((m, k)) = self.nearest(&s, s.len()).filter(|(m, _)| m.session == tag.session) {
            if k == s.len() {
                let owner = m.owner.clone();
                self.stays(&owner, &key);
            }
            return;
        }
        self.drop_made(&key);
        if self.tally(owner).made >= PER_SESSION {
            let Some(old) = self.leaving.get(owner).and_then(|l| l.first().cloned()) else { return };
            self.drop_made(&old);
        }
        let made = Made { at: s.exact(s.len()), session: tag.session.clone(), owner: owner.to_owned() };
        let gone = self.made.insert(key, made).1;
        self.forget_made(gone);
        self.count(owner, |t| &mut t.made);
    }

    /// A folder put, outside every session, where a session had made one,
    /// whose folder is gone since, or in one.
    fn made_outside(&mut self, path: &str) {
        if self.is_idle() {
            return;
        }
        let Some(s) = Spelt::of(path) else { return };
        let key = s.key(s.len());
        self.drop_made(&key);
        self.drop_let(&key);
        self.seeded.remove_under(&key);
        self.not_own(None, &s);
    }

    /// What is at `s` was put there by someone else, or by a session (`by`)
    /// that did not make it: nothing in it is a session's own, though it lies
    /// in a folder a session made.
    fn not_own(&mut self, by: Option<&AgentTag>, s: &Spelt) {
        // The session whose folder it is in is counted for someone else's.
        if let Some(theirs) = self.nearest(s, s.len()).map(|(m, _)| m.owner.clone()) {
            self.empty(by.map_or(&theirs, whose), s, true);
        }
    }

    /// The folder at `path` removed, or asked to be. One can be only when
    /// nothing is in it, and all that is put at its name later is told of, so
    /// a session's own stays its own.
    pub fn removed(&mut self, by: Option<&AgentTag>, path: &str, project: Option<&str>) {
        if by.is_none() && self.is_idle() {
            return;
        }
        let Some(s) = Spelt::of(path) else { return };
        if is_shared(&s.refs()) {
            return;
        }
        let mine = |m: &Made| by.is_none_or(|tag| m.owner == whose(tag));
        if self.asked && !self.is_emptied(by, &s.folded) && self.nearest(&s, s.len()).is_some_and(|(m, _)| mine(m)) {
            return self.leaves(&s);
        }
        self.left(by, path, project, false);
    }

    /// The folder at `path` gone from there. A name emptied of a folder that
    /// was not the session's own is remembered, but for one in an agent's own
    /// `project`.
    pub fn gone(&mut self, by: Option<&AgentTag>, path: &str, project: Option<&str>) {
        self.left(by, path, project, true);
    }

    fn left(&mut self, by: Option<&AgentTag>, path: &str, project: Option<&str>, whole: bool) {
        if by.is_none() && self.is_idle() {
            return;
        }
        let Some(s) = Spelt::of(path) else { return };
        // A temporary folder of the user's own can be given another name.
        if is_shared(&s.refs()) && !is_users_temp(&s.refs()) {
            return;
        }
        let own = by.is_none_or(|tag| self.is_made_by(tag, &s, s.len()));
        let key = s.key(s.len());
        if own && self.asked {
            self.leaves(&s);
        } else if whole {
            self.drop_made(&key);
        } else {
            // It is removed only where nothing is in it: what is there still
            // says it was not.
            let gone = self.made.at.remove(&key).map(|(m, _)| (key.clone(), m));
            self.forget_made(gone.into_iter().collect());
        }
        if !self.asked {
            self.drop_let(&key);
        }
        let Some(tag) = by else { return };
        if !own && (is_script(tag) || !project.is_some_and(|p| crate::is_within(p, path))) {
            self.empty(whose(tag), &s, whole);
        }
    }

    /// A folder moved, or with `cloned` copied whole, as `put` says, by a
    /// process in the session `by` or outside every session.
    pub fn put(&mut self, by: Option<&AgentTag>, put: Put<'_>, cloned: bool, project: Option<&str>) {
        if by.is_none() && self.is_idle() {
            return;
        }
        let (Some(from), Some(to)) = (Spelt::of(put.from), Spelt::of(put.to)) else { return };
        if put.there == There::Something && !cloned {
            self.exchanged(by, put.from, put.to, project);
            for s in [&from, &to] {
                if let Some(tag) = by {
                    self.seed(tag, s);
                }
            }
            return;
        }
        let own = by.is_some_and(|tag| self.is_whole(tag, &from));
        let written = self.written(&from);
        if !cloned {
            self.gone(by, put.from, project);
        }
        self.drop_made(&to.key(to.len()));
        match (by, put.there) {
            // What was there may be at `from` now: what was written in either
            // is taken to be in both.
            (_, There::Unknown) => {
                let theirs = self.written(&to);
                self.keep_in(&from, written.iter().cloned().chain(theirs).collect());
            }
            _ if !self.asked => self.drop_let(&to.key(to.len())),
            _ => {}
        }
        match by {
            Some(tag) if own => self.made(Some(tag), put.to, project),
            _ => self.not_own(by, &to),
        }
        if let Some(tag) = by {
            self.seed(tag, &to);
        }
        self.keep_in(&to, written);
    }

    /// Whether `path` is a folder `tag`'s session made, or lies in one, with
    /// nothing of anyone else's put there since.
    pub fn made_by(&self, tag: &AgentTag, path: &str) -> bool {
        Spelt::of(path).is_some_and(|s| self.is_own(tag, &s, s.len()))
    }

    /// Whether both of these are folders of the session's own alone.
    pub fn are_whole(&self, tag: &AgentTag, a: &str, b: &str) -> bool {
        [a, b].iter().all(|p| Spelt::of(p).is_some_and(|s| self.is_whole(tag, &s)))
    }

    /// Two folders exchanged, or that may have been. Either name is a
    /// session's own afterwards only if both were.
    pub fn exchanged(&mut self, by: Option<&AgentTag>, a: &str, b: &str, project: Option<&str>) {
        let own = by.is_some_and(|tag| self.are_whole(tag, a, b));
        self.traded(by, a, b, project, own);
    }

    /// The same, where `own` says whether both were.
    pub fn traded(&mut self, by: Option<&AgentTag>, a: &str, b: &str, project: Option<&str>, own: bool) {
        if by.is_none() && self.is_idle() {
            return;
        }
        let (Some(at), Some(to)) = (Spelt::of(a), Spelt::of(b)) else { return };
        let written = [self.written(&at), self.written(&to)].concat();
        for (s, path) in [(&at, a), (&to, b)] {
            self.drop_made(&s.key(s.len()));
            match by {
                Some(tag) if own => self.made(Some(tag), path, project),
                Some(tag) if is_script(tag) || !project.is_some_and(|p| crate::is_within(p, path)) => self.empty(whose(tag), s, true),
                Some(_) => {}
                None => self.not_own(None, s),
            }
            self.keep_in(s, written.clone());
        }
    }

    /// Whether anything let through is kept in the folder at `path`, or may be
    /// there unknown: the session wrote more than is kept, and this is about a
    /// package manager's cache, or a folder of its own or that it emptied.
    pub fn may_hold(&self, platform: Platform, tag: &AgentTag, path: &str) -> bool {
        Spelt::of(path).is_none_or(|s| {
            self.let_through.under(&s.key(s.len())).next().is_some()
                || (self.has(tag, SPILT) && about_caches(platform, &s.refs()))
                || (self.has(tag, LOST) && (self.is_made_by(tag, &s, s.len()) || self.is_emptied(Some(tag), &s.folded)))
        })
    }

    /// What was let through in the folder `s`, each by the rest of its path,
    /// as the table's key has it too.
    fn written(&self, s: &Spelt) -> Vec<(String, Let)> {
        let key = s.key(s.len());
        self.let_through.under(&key).map(|(k, l)| (k[key.len()..].to_owned(), Let { at: l.at[put_len(s, l)..].to_owned(), ..l.clone() })).collect()
    }

    fn keep_in(&mut self, s: &Spelt, written: Vec<(String, Let)>) {
        let (key, exact) = (s.key(s.len()), s.exact(s.len()));
        for (rest, l) in written {
            self.keep(key.clone() + &rest, Let { at: exact.clone() + &l.at, ..l });
        }
    }

    /// Keep one more, or note that its session has more than are kept.
    fn keep(&mut self, key: String, l: Let) {
        let owner = l.owner.clone();
        let counted = self.let_through.get(&key).is_some_and(|was| was.owner == owner);
        if !counted && self.tally(&owner).let_through >= PER_SESSION {
            if self.sessions.marks(&owner, &owner) & LOST == 0 {
                self.sessions.mark(&owner, &owner, LOST | SPILT);
            }
            return;
        }
        let (was, gone) = self.let_through.insert(key, l);
        if let Some(l) = was {
            self.uncount(&l.owner, |t| &mut t.let_through);
        }
        for (_, l) in gone {
            self.uncount(&l.owner, |t| &mut t.let_through);
            self.sessions.mark(&l.owner, &l.owner, LOST | SPILT);
        }
        self.count(&owner, |t| &mut t.let_through);
    }

    /// The outermost folder an agent's session, or a script in it, made at or
    /// above the first `n` components of `s`, that is a tree of its own.
    fn tree(&self, platform: Platform, tag: &AgentTag, s: &Spelt, n: usize, project: Option<&str>) -> Option<usize> {
        let made = |k: usize| self.made.get(&s.key(k)).is_some_and(|m| m.owner == whose(tag) && m.at == s.exact(k));
        (1..=n).find(|&k| made(k) && yard(platform, &s.refs(), k - 1, project))
    }

    /// The ground the place at `path` is on that lets a write of it through.
    fn ground(&self, platform: Platform, path: &str, folder: bool, tag: &AgentTag, project: Option<&str>) -> Option<Ground> {
        let s = Spelt::of(path)?;
        let (kind, n) = place(platform, path, folder, &s)?;
        let agent = is_agent(tag);
        if !(agent || is_script(tag) && tag.profile().builds_in_project) {
            return None;
        }
        let known = !self.has(tag, LOST | LINKED) && self.is_seen(tag) && !self.is_emptied(Some(tag), &s.folded);
        if agent {
            if kind != Kind::Settings {
                return None;
            }
            // A package manager's cache first, whether or not the session made
            // the package's folder in it. Not a git hook, which runs where git
            // keeps a repository.
            if cache(platform, &s.refs()).is_some_and(|c| n > c) && s.folded[n] != ".git" && !self.has(tag, LINKED_BACK) {
                return Some(Ground { kind, top: None });
            }
            let k = self.tree(platform, tag, &s, n, project).filter(|_| known)?;
            return Some(Ground { kind, top: Some(s.exact(k)) });
        }
        if !known {
            return None;
        }
        // The folder is in a temporary one, not the temporary one itself.
        temp_root(platform, &s.refs()[..n])?;
        let (made, k) = self.nearest(&s, n)?;
        // pip runs git more than once for one checkout, each run a session.
        let own = made.session == tag.session || (kind == Kind::Settings && self.same_starter(made, tag));
        own.then(|| Ground { kind, top: Some(s.exact(k)) })
    }

    /// `d`, the rule's decision of a write to `path`, or with `folder` of a
    /// folder or link put there, or of its being moved away: let through if
    /// it is refused and lies on the session's own ground. `project` is the
    /// session's.
    ///
    /// An agent's own ground is of a project's settings alone: a folder its
    /// session made beside its project, in the temporary folder or in a
    /// package manager's cache, told once for each; and in such a cache,
    /// whatever made the folder, all but git's hooks, silently.
    ///
    /// A script's own ground is a folder in a temporary folder: of a
    /// project's settings, one its session made, or another session that the
    /// same process started; of Python's start-up code, a whole environment
    /// its own session made. Let through silently, or told once for each
    /// folder where the script runs in an agent's session.
    pub fn settle(&mut self, platform: Platform, path: &str, folder: bool, tag: &AgentTag, project: Option<&str>, d: Decision) -> Settled {
        let same = Settled { decision: d, once: None };
        if d.would != Verdict::Deny || d.rule != Some(RULE) {
            return same;
        }
        let Some(Ground { kind, top }) = self.ground(platform, path, folder, tag, project) else {
            return same;
        };
        let Some(s) = Spelt::of(path) else { return same };
        // A project's settings are kept by the folder they are all in, such
        // as `.github`, so that a repository takes a few.
        let n = match kind {
            Kind::Settings => place(platform, path, folder, &s).map_or(s.len(), |(_, n)| n + 1),
            Kind::Python => s.len(),
        };
        let owner = whose(tag).to_owned();
        if self.let_through.get(&s.key(n)).is_none() {
            if self.tally(&owner).let_through < PER_SESSION {
                self.keep(s.key(n), Let { at: s.exact(n), folder: folder || n < s.len(), owner: owner.clone() });
            } else if top.is_none() {
                self.sessions.mark(&owner, &owner, SPILT);
            } else {
                return same;
            }
        }
        let silent = |reason| Settled { decision: Decision { reason, ..NOT_PLANTED }, once: None };
        let used = if top.is_some() { USED } else { CACHE_USED };
        for session in [&owner, &tag.session] {
            self.sessions.mark(&owner, session, used);
        }
        let Some(top) = top else {
            if self.has(tag, LINKED) {
                return Settled { decision: CACHED_LINKED, once: Some("linked to a cache".to_owned()) };
            }
            return silent(CACHED);
        };
        let reason = match kind {
            _ if is_agent(tag) => OWN_TREE,
            Kind::Python => OWN_PYTHON,
            Kind::Settings => OWN_SETTINGS,
        };
        if is_script(tag) && tag.outer.is_none() {
            return silent(reason);
        }
        Settled { decision: Decision { would: Verdict::Log, rule: Some(RULE), reason }, once: Some(format!("own folder {top}")) }
    }

    /// The refusal of a folder moved or cloned as `put` says, where a file
    /// let through in it would be refused where it would then lie, or one in
    /// what it may be exchanged with would be. `judge` gives the rule's
    /// decision of a path, a folder or not. A folder may hold links, so a
    /// script's is judged as a link is too ([`Trees::link`]).
    pub fn moves(&mut self, platform: Platform, put: Put<'_>, tag: &AgentTag, project: Option<&str>, judge: &dyn Fn(&str, bool) -> Decision) -> Option<Decision> {
        let there = self.goes(platform, put, tag, project, judge);
        if put.there != There::Something || there.is_some_and(|d| d.would == Verdict::Deny) {
            return there;
        }
        // A refusal of what comes back stands over the telling of what goes.
        let back = self.goes(platform, Put { from: put.to, to: put.from, ..put }, tag, project, judge);
        back.filter(|d| d.would == Verdict::Deny).or(there).or(back)
    }

    /// The refusal of a folder moved by a process no one knows, which may be
    /// any session's, where a file let through in it would be refused, by
    /// `judge`, to a script. One moved to a package manager's cache is not.
    pub fn strays(&self, platform: Platform, put: Put<'_>, judge: &dyn Fn(&str, bool) -> Decision) -> Option<Decision> {
        let (from, to) = (Spelt::of(put.from)?, Spelt::of(put.to)?);
        if cache(platform, &to.refs()).is_some() {
            return None;
        }
        let top = to.exact(to.len());
        self.let_through.under(&from.key(from.len())).any(|(_, l)| judge(&(top.clone() + &l.at[put_len(&from, l)..]), l.folder).would == Verdict::Deny).then_some(PUT_ELSEWHERE)
    }

    fn goes(&mut self, platform: Platform, put: Put<'_>, tag: &AgentTag, project: Option<&str>, judge: &dyn Fn(&str, bool) -> Decision) -> Option<Decision> {
        let (from, to) = (Spelt::of(put.from)?, Spelt::of(put.to)?);
        let (from_refs, refs) = (from.refs(), to.refs());
        let room = if is_agent(tag) { yard(platform, &refs, to.len().saturating_sub(1), project) } else { temp_root(platform, &refs).is_some() };
        // A folder with others in it that were emptied was someone's, whether
        // it is still there is reported or not.
        let new = put.there != There::Something && !self.is_emptied(Some(tag), &to.folded) && !self.has_emptied(&to);
        // What was written in a cache was told to no one, so out of one it is
        // judged where it goes, moved with the cache itself or a folder above
        // it too.
        let leaves_cache = cache(platform, &refs).is_none() && about_caches(platform, &from_refs) && (cache(platform, &from_refs).is_some() || self.is_cached(platform, tag, put.from));
        let fresh = room && new && !leaves_cache && self.is_whole(tag, &from);
        // Settings are kept by their folder's name, so where the way to it has
        // no such name they are the moved folder's own, which needs no judging
        // of each: a tree may hold thousands.
        let plain = fresh && cache(platform, &refs).is_none() && !refs.iter().any(|c| SETTINGS_NAMES.contains(c));
        let from_key = from.key(from.len());
        let refused = self.let_through.under(&from_key).any(|(k, l)| {
            if plain && k.len() > from_key.len() && k.rsplit('/').next().is_some_and(|c| SETTINGS_NAMES.contains(&c)) {
                return false;
            }
            let at = to.exact(to.len()) + &l.at[put_len(&from, l)..];
            let own = || {
                let place = Spelt::of(&at).and_then(|s| place(platform, &at, true, &s));
                self.ground(platform, &at, true, tag, project).is_some() || (fresh && place.is_some_and(|(_, n)| n >= to.len()))
            };
            judge(&at, l.folder).would == Verdict::Deny && !own()
        });
        let spilt = self.has(tag, SPILT) && leaves_cache;
        // What was written in it may be unknown: it stays in its own tree, or
        // goes to a new name beside it.
        let lost = self.has(tag, LOST) && !(room && new) && yarded(platform, &from_refs, project).is_some_and(|n| refs.len() <= n || refs[..n] != from_refs[..n]);
        if refused || ((spilt || lost) && !project.is_some_and(|p| crate::is_within(p, put.to))) {
            return Some(PUT_ELSEWHERE);
        }
        // An agent's own folder alone, since it may put no link in another's
        // that this does not judge by itself.
        let holds_links = is_script(tag) || (self.is_made_by(tag, &from, from.len()) && !(room && !self.is_emptied(Some(tag), &to.folded)));
        if fresh || !holds_links { None } else { self.link(platform, put.to, None, tag, project) }
    }

    /// A symbolic link made at `at` by the session, or moved there, which
    /// leads to the folder `to` if that is known. Refused to a script outside
    /// its own folders and project once a file has been let through to it,
    /// and remembered before that, so that none is after. Where a person's
    /// projects are, or at a name a session emptied, so is an agent's, and
    /// its scripts' as its own: elsewhere an agent's installs make many. One
    /// that leads where nothing is let through is nothing to this.
    ///
    /// What a session writes in a package manager's cache it may write whoever
    /// made the folder, so there it is the link that is judged: refused if it
    /// is known to lead to what was written, and let through and told if where
    /// it leads is not known. A file written after the link is told instead
    /// ([`Trees::settle`]).
    pub fn link(&mut self, platform: Platform, at: &str, to: Option<&str>, tag: &AgentTag, project: Option<&str>) -> Option<Decision> {
        if !(is_script(tag) || is_agent(tag)) || project.is_some_and(|p| crate::is_within(p, at)) {
            return None;
        }
        let s = Spelt::of(at)?;
        if s.len() > 1 && self.is_made_by(tag, &s, s.len() - 1) {
            return None;
        }
        let owner = whose(tag);
        let emptied = self.is_emptied(Some(tag), &s.folded);
        let projects = emptied || among_projects(platform, &s.refs());
        if !(is_script(tag) || projects) {
            return None;
        }
        if let Some(to) = to.filter(|to| self.is_others(platform, tag, to, project)).and_then(Spelt::of) {
            if let Some(full) = self.led_to.add(owner, emptied_key(&to.folded), false) {
                self.fills(&full);
            }
            return None;
        }
        let held: Vec<&str> = [(is_script(tag), tag.session.as_str()), (projects, owner)].into_iter().filter_map(|(is, k)| is.then_some(k)).collect();
        let done = if emptied { USED | CACHE_USED } else { USED };
        if held.iter().any(|k| self.sessions.marks(owner, k) & done != 0) {
            return Some(LINKED_ELSEWHERE);
        }
        let cached = projects && held.iter().any(|k| self.sessions.marks(owner, k) & CACHE_USED != 0);
        if cached && to.is_some_and(|to| self.is_cached(platform, tag, to)) {
            return Some(LINKED_TO_CACHE);
        }
        for k in held {
            self.sessions.mark(owner, k, if emptied { LINKED | LINKED_BACK } else { LINKED });
        }
        (cached && to.is_none()).then_some(LINKED_UNSEEN)
    }

    /// Whether the folder at `path` holds what was let through in a package
    /// manager's cache, or may.
    fn is_cached(&self, platform: Platform, tag: &AgentTag, path: &str) -> bool {
        let Some(s) = Spelt::of(path) else { return true };
        let key = s.key(s.len());
        let lets = |k: &str| Spelt::of(k).is_some_and(|k| cache(platform, &k.refs()).is_some());
        self.let_through.under(&key).any(|(k, _)| lets(k)) || (self.has(tag, SPILT) && about_caches(platform, &s.refs()))
    }

    /// Whether nothing is let through to a session in the folder at `path`,
    /// which is there, now or later: a person's, that is in no temporary
    /// folder, cache, project of the session's or tree a session made, and
    /// holds none of these.
    fn is_others(&self, platform: Platform, tag: &AgentTag, path: &str, project: Option<&str>) -> bool {
        let Some(s) = Spelt::of(path) else { return false };
        let (all, key) = (s.refs(), s.key(s.len()));
        let caches = about_caches(platform, &all);
        let about = project.is_none_or(|p| crate::same_path(p, path) || crate::is_within(p, path) || crate::is_within(path, p));
        among_projects(platform, &all) && !caches && !about && !self.emptied.holds(whose(tag), &emptied_key(&s.folded), || all.len()) && self.nearest(&s, s.len()).is_none() && self.made.under(&key).next().is_none()
    }
}

/// Whether `all` is in a home where a person keeps projects: not in
/// `~/Library`, a hidden folder of the home's, or a folder a tool fills.
fn among_projects(platform: Platform, all: &[&str]) -> bool {
    crate::below_home(platform, all).is_some_and(|rest| {
        rest.first().is_some_and(|c| *c != "library" && !c.starts_with('.')) && !rest.iter().any(|c| bulk::GENERATED.contains(c))
    })
}

/// How many bytes of a kept path's spelling name the folder `from` it is in.
fn put_len(from: &Spelt, l: &Let) -> usize {
    l.at.match_indices('/').nth(from.len()).map_or(l.at.len(), |(at, _)| at)
}

#[cfg(test)]
#[path = "acts.rs"]
mod acts;

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Outer, ProcessToken};

    fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: ProcessToken::for_test(200, 2), outer: None }
    }

    /// A build script's session, as pip's own subprocess is.
    fn script(session: &str) -> AgentTag {
        tag(AgentKind::BuildScript, session)
    }

    fn agent(session: &str) -> AgentTag {
        tag(AgentKind::ClaudeCode, session)
    }

    fn within(outer: &AgentTag, t: AgentTag) -> AgentTag {
        AgentTag { outer: Some(Outer { kind: outer.kind, session: outer.session.clone(), outside: None }), ..t }
    }

    const BOTH: [Platform; 2] = [Platform::MacOs, Platform::Linux];
    /// The agent's own project.
    const APP: &str = "/Users/e2/work/app";
    const ENV: &str = "/tmp/pip-build-env-ab12/overlay";
    const PTH: &str = "/tmp/pip-build-env-ab12/overlay/lib/python3.13/site-packages/distutils-precedence.pth";

    /// Tables that saw each of these sessions start, none by one process.
    fn seen(tags: &[&AgentTag]) -> Trees {
        seen_in(Trees::default(), tags)
    }

    fn seen_in(mut trees: Trees, tags: &[&AgentTag]) -> Trees {
        for t in tags {
            trees.started(t, None);
        }
        trees
    }

    /// Whether a settings or start-up file is let through at `path`.
    fn lets(trees: &mut Trees, t: &AgentTag, path: &str) -> bool {
        write(trees, Platform::MacOs, t, path).decision.would != Verdict::Deny
    }

    /// The whole of a write's decision: the rule's, settled.
    fn write(trees: &mut Trees, platform: Platform, t: &AgentTag, path: &str) -> Settled {
        put_at(trees, platform, t, path, false)
    }

    fn put_at(trees: &mut Trees, platform: Platform, t: &AgentTag, path: &str, folder: bool) -> Settled {
        let d = decide_put_on(platform, path, folder, Some(t), &Code::UNKNOWN, is_agent(t).then_some(APP));
        trees.settle(platform, path, folder, t, Some(APP), d)
    }

    /// pip's checkout of a repository that brings its own instructions for
    /// agents, in a temporary folder the build made, goes on.
    #[test]
    fn a_builds_own_checkout_may_bring_instructions_for_agents() {
        let s = script("7.1");
        for platform in BOTH {
            let mut trees = seen(&[&s]);
            trees.made(Some(&s), "/tmp/pip-req-build-ab12", None);
            for path in ["/tmp/pip-req-build-ab12/AGENTS.md", "/tmp/pip-req-build-ab12/lib/CLAUDE.md"] {
                let d = decide_put_on(platform, path, false, Some(&s), &Code::UNKNOWN, None);
                assert_eq!(d.would, Verdict::Deny, "{platform:?} {path}: alone");
                assert_eq!(trees.settle(platform, path, false, &s, None, d).decision.would, Verdict::Allow, "{platform:?} {path}");
            }
        }
    }

    fn refused(trees: &mut Trees, t: &AgentTag, path: &str) {
        for platform in BOTH {
            let s = write(trees, platform, t, path);
            assert_eq!((s.decision.would, s.decision.rule), (Verdict::Deny, Some(RULE)), "{platform:?} {path}: {s:?}");
        }
    }

    fn silent(trees: &mut Trees, t: &AgentTag, path: &str) {
        for platform in BOTH {
            let s = write(trees, platform, t, path);
            assert_eq!((s.decision.would, s.decision.rule, s.once.as_deref()), (Verdict::Allow, None, None), "{platform:?} {path}: {s:?}");
        }
    }

    fn found(there: bool) -> There {
        if there { There::Something } else { There::Nothing }
    }

    fn moved(trees: &mut Trees, t: &AgentTag, from: &str, to: &str, there: bool) -> Option<Decision> {
        let put = Put { from, to, there: found(there) };
        let judge = |p: &str, folder: bool| decide_put_on(Platform::MacOs, p, folder, Some(t), &Code::UNKNOWN, None);
        trees.moves(Platform::MacOs, put, t, None, &judge)
    }

    /// A move let through, as the daemons carry it out.
    fn moves(trees: &mut Trees, t: &AgentTag, from: &str, to: &str) {
        assert_eq!(moved(trees, t, from, to, false), None, "{from} to {to}");
        trees.put(Some(t), Put { from, to, there: There::Nothing }, false, None);
    }

    #[test]
    fn a_script_writes_python_start_up_code_only_in_an_environment_it_made() {
        let s = script("1.1");
        let mut trees = seen(&[&s]);
        // An environment from before its session, wherever it is: the
        // developer's, the one its package is installed into, and one another
        // process keeps in a temporary folder.
        let before = [
            "/Users/e2/work/app/.venv/lib/python3.13/site-packages/x.pth",
            "/home/e2/work/app/.venv/lib/python3.13/site-packages/x.pth",
            "/opt/homebrew/lib/python3.13/site-packages/x.pth",
            "/usr/lib/python3/dist-packages/x.pth",
            "/tmp/venv/lib/python3.13/site-packages/x.pth",
            "/private/var/folders/ab/cd/T/venv/lib/python3.13/site-packages/x.pth",
            PTH,
        ];
        for p in before {
            refused(&mut trees, &s, p);
        }
        trees.made(Some(&s), ENV, None);
        silent(&mut trees, &s, PTH);
        silent(&mut trees, &s, "/tmp/pip-build-env-ab12/overlay/local/lib/python3.12/dist-packages/sitecustomize.py");
        for p in &before[..6] {
            refused(&mut trees, &s, p);
        }
        // Another session's, though the same process started both.
        let other = script("2.1");
        let pip = ProcessKey { pid: 9, generation: 1 };
        trees.started(&s, Some(pip));
        trees.started(&other, Some(pip));
        refused(&mut trees, &other, PTH);
        // Nor an agent's, for a script it starts.
        let (claude, inner) = (agent("7.1"), within(&agent("7.1"), script("8.1")));
        trees.started(&claude, None);
        trees.started(&inner, None);
        trees.made(Some(&claude), "/tmp/env", None);
        refused(&mut trees, &inner, "/tmp/env/lib/python3.13/site-packages/x.pth");
    }

    #[test]
    fn the_whole_environment_is_the_scripts_own_and_not_a_folder_it_added_to_one() {
        let s = script("1.1");
        let mut trees = seen(&[&s]);
        for made in ["/tmp/venv/lib", "/tmp/venv/lib64", "/tmp/venv/lib/python3.14", "/tmp/venv/lib/python3.13/site-packages", "/tmp/venv/local", "/tmp/VENV"] {
            trees.made(Some(&s), made, None);
        }
        for p in [
            "/tmp/venv/lib/python3.13/site-packages/x.pth",
            "/tmp/venv/lib64/python3.13/site-packages/x.pth",
            "/tmp/venv/lib/python3.14/site-packages/x.pth",
            "/tmp/venv/local/lib/python3.13/dist-packages/x.pth",
        ] {
            refused(&mut trees, &s, p);
        }
        // Nor anywhere but a temporary folder: a person's own site folder may
        // not have been there.
        for made in ["/Users/e2/.local", "/home/e2/.local", "/home/e2/.local/lib", "/Users/e2/new", "/home/e2/new"] {
            trees.made(Some(&s), made, None);
        }
        for p in ["/home/e2/.local/lib/python3.13/site-packages/x.pth", "/Users/e2/new/lib/python3.13/site-packages/x.pth", "/home/e2/new/lib/python3.13/site-packages/x.pth"] {
            refused(&mut trees, &s, p);
        }
        // Nor the temporary folder itself as an environment.
        trees.made(Some(&s), "/tmp", None);
        refused(&mut trees, &s, "/tmp/lib/python3.13/site-packages/x.pth");
        // Its own environment is, on macOS too, by the folder's real name.
        trees.made(Some(&s), "/private/var/folders/ab/cd/T/pip-build-env-x/overlay", None);
        let p = "/private/var/folders/ab/cd/T/pip-build-env-x/overlay/lib/python3.13/site-packages/x.pth";
        assert_eq!(write(&mut trees, Platform::MacOs, &s, p).decision.would, Verdict::Allow);
    }

    #[test]
    fn a_name_a_session_emptied_is_never_its_own() {
        let p = "/tmp/venv/lib/python3.13/site-packages/x.pth";
        let s = script("1.1");
        // Moved away, or removed, then made again.
        for away in [true, false] {
            let mut trees = seen(&[&s]);
            if away {
                moves(&mut trees, &s, "/tmp/venv", "/tmp/aside");
            } else {
                trees.gone(Some(&s), "/tmp/venv", None);
            }
            trees.made(Some(&s), "/tmp/venv", None);
            refused(&mut trees, &s, p);
            // By another session of the same agent's, or of any other.
            let other = script("2.1");
            trees.started(&other, None);
            trees.made(Some(&other), "/tmp/venv", None);
            refused(&mut trees, &other, p);
        }
        // A folder above it emptied, and one in it.
        for (gone, made) in [("/tmp/all", "/tmp/all/venv"), ("/tmp/all/venv/lib", "/tmp/all/venv")] {
            let mut trees = seen(&[&s]);
            trees.made(Some(&s), made, None);
            trees.gone(Some(&script("5.1")), gone, None);
            trees.made(Some(&s), made, None);
            refused(&mut trees, &s, "/tmp/all/venv/lib/python3.13/site-packages/x.pth");
        }
        // Spelt otherwise: in another case, or a name that is not ASCII.
        for (gone, made) in [("/tmp/Venv", "/tmp/venv"), ("/tmp/caf\u{e9}", "/tmp/cafe\u{301}")] {
            let mut trees = seen(&[&s]);
            trees.gone(Some(&s), gone, None);
            trees.made(Some(&s), made, None);
            refused(&mut trees, &s, &format!("{made}/lib/python3.13/site-packages/x.pth"));
        }
        // Its own, removed and made again, is its own.
        let mut trees = seen_in(Trees::told_once_done(), &[&s]);
        trees.made(Some(&s), "/tmp/venv", None);
        trees.removed(Some(&s), "/tmp/venv", None);
        refused(&mut trees, &s, p);
        trees.made(Some(&s), "/tmp/venv", None);
        silent(&mut trees, &s, p);
    }

    #[test]
    fn what_someone_else_put_in_its_folder_is_not_the_sessions() {
        let s = script("1.1");
        let p = "/tmp/t/venv/lib/python3.13/site-packages/x.pth";
        // Another's environment moved or cloned into it, by itself or not.
        for by in [Some(&s), None] {
            for cloned in [false, true] {
                let mut trees = seen(&[&s]);
                trees.made(Some(&s), "/tmp/t", None);
                trees.put(by, Put { from: "/Users/e2/venv", to: "/tmp/t/venv", there: There::Nothing }, cloned, None);
                refused(&mut trees, &s, p);
            }
        }
        // One made there outside every session, and the whole folder made
        // anew by someone else once the session's is gone.
        for made in ["/tmp/t/venv", "/tmp/t"] {
            let mut trees = seen(&[&s]);
            trees.made(Some(&s), "/tmp/t", None);
            silent(&mut trees, &s, p);
            trees.made(None, made, None);
            refused(&mut trees, &s, p);
        }
        // One moved from outside every session to where the session's was.
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), "/tmp/t", None);
        trees.put(None, Put { from: "/Users/e2/all", to: "/tmp/t", there: There::Something }, false, None);
        refused(&mut trees, &s, p);
    }

    #[test]
    fn an_environment_a_script_wrote_goes_nowhere_it_could_not_write() {
        let s = script("1.1");
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), ENV, None);
        silent(&mut trees, &s, PTH);
        // The whole, or any folder that holds the file, moved or cloned over
        // or into someone's environment.
        for (from, to) in [
            (ENV, "/Users/e2/venv"),
            ("/tmp/pip-build-env-ab12/overlay/lib", "/Users/e2/venv/lib"),
            ("/tmp/pip-build-env-ab12/overlay/lib", "/tmp/venv/lib"),
            ("/tmp/pip-build-env-ab12/overlay/lib/python3.13", "/Users/e2/venv/lib/python3.13"),
            ("/tmp/pip-build-env-ab12", "/Users/e2/new"),
            ("/TMP/PIP-build-env-ab12/overlay/lib", "/Users/e2/venv/lib"),
        ] {
            assert_eq!(moved(&mut trees, &s, from, to, false), Some(PUT_ELSEWHERE), "{from} to {to}");
        }
        assert_eq!(moved(&mut trees, &s, ENV, "/tmp/there", true), Some(PUT_ELSEWHERE), "over a folder that was there");
        // By another session, or the agent it runs in.
        assert_eq!(moved(&mut trees, &script("2.1"), ENV, "/Users/e2/venv", false), Some(PUT_ELSEWHERE));
        // A link to it, in the developer's folders or another's temporary one.
        for at in ["/Users/e2/venv", "/Users/e2/venv/lib", "/tmp/venv/lib"] {
            assert_eq!(trees.link(Platform::MacOs, at, None, &s, None), Some(LINKED_ELSEWHERE), "{at}");
        }
        assert_eq!(trees.link(Platform::MacOs, "/tmp/pip-build-env-ab12/overlay/lib64", None, &s, None), None, "in its own");
        // Moved within the temporary folder, it is followed.
        moves(&mut trees, &s, ENV, "/tmp/b");
        silent(&mut trees, &s, "/tmp/b/lib/python3.13/site-packages/y.pth");
        assert_eq!(moved(&mut trees, &s, "/tmp/b/lib", "/Users/e2/venv/lib", false), Some(PUT_ELSEWHERE));
        trees.put(Some(&s), Put { from: "/tmp/b", to: "/tmp/c", there: There::Nothing }, true, None);
        assert_eq!(moved(&mut trees, &s, "/tmp/c/lib", "/Users/e2/venv/lib", false), Some(PUT_ELSEWHERE));
    }

    #[test]
    fn a_link_put_elsewhere_first_ends_what_a_script_is_let() {
        let s = script("1.1");
        // Or a folder, which may hold one.
        for folder in [false, true] {
            let mut trees = seen(&[&s]);
            trees.made(Some(&s), ENV, None);
            if folder {
                assert_eq!(moved(&mut trees, &s, "/tmp/other", "/Users/e2/venv", false), None);
            } else {
                assert_eq!(trees.link(Platform::MacOs, "/Users/e2/venv", None, &s, None), None);
            }
            refused(&mut trees, &s, PTH);
        }
        // Not one in its own project, where installed code is its own.
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), ENV, None);
        assert_eq!(trees.link(Platform::MacOs, "/Users/e2/pkg/lib", None, &s, Some("/Users/e2/pkg")), None);
        silent(&mut trees, &s, PTH);
    }

    #[test]
    fn a_checkout_a_script_makes_in_a_temporary_folder_is_its_own() {
        let ci = "/tmp/pip-req-build-x/.github/workflows/ci.yml";
        let (s, next, other) = (script("1.1"), script("2.1"), script("3.1"));
        let mut trees = seen(&[&s]);
        refused(&mut trees, &s, ci);
        trees.made(Some(&s), "/tmp/pip-req-build-x", None);
        for p in [ci, "/tmp/pip-req-build-x/.vscode/settings.json", "/tmp/pip-req-build-x/.npmrc", "/tmp/pip-req-build-x/sub/.claude/settings.json"] {
            silent(&mut trees, &s, p);
        }
        // pip's next run of git in the same folder, but no other script.
        refused(&mut trees, &next, ci);
        let pip = ProcessKey { pid: 9, generation: 1 };
        trees.started(&s, Some(pip));
        trees.started(&next, Some(pip));
        trees.started(&other, Some(ProcessKey { pid: 9, generation: 2 }));
        silent(&mut trees, &next, ci);
        refused(&mut trees, &other, ci);
        // Elsewhere a script's folder is not taken for its own, nor one in a
        // project from before.
        trees.made(Some(&s), "/Users/e2/new", None);
        trees.made(Some(&s), "/home/e2/new", None);
        trees.made(Some(&s), "/tmp/clone/.github", None);
        for p in ["/Users/e2/new/.github/workflows/ci.yml", "/home/e2/new/.vscode/tasks.json", "/tmp/clone/.github/workflows/ci.yml", "/Users/e2/work/app/.git/hooks/pre-commit"] {
            refused(&mut trees, &s, p);
        }
        // Its checkout moved over a project, or into its place.
        assert_eq!(moved(&mut trees, &s, "/tmp/pip-req-build-x", "/Users/e2/work/app", false), Some(PUT_ELSEWHERE));
        // A place in a place is the outer one's.
        trees.made(Some(&s), "/tmp/o/.github/workflows/x", None);
        refused(&mut trees, &s, "/tmp/o/.github/workflows/x/.vscode/settings.json");
    }

    #[test]
    fn a_script_in_an_agents_session_is_told_once_for_each_folder() {
        let claude = agent("7.1");
        let s = within(&claude, script("8.1"));
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), ENV, None);
        let first = write(&mut trees, Platform::Linux, &s, PTH);
        assert_eq!((first.decision.would, first.decision.rule), (Verdict::Log, Some(RULE)));
        assert_eq!(first.once.as_deref(), Some("own folder /tmp/pip-build-env-ab12/overlay"));
        // The agent, which made none of it, may not carry it off either.
        assert_eq!(moved(&mut trees, &claude, ENV, "/Users/e2/work/app/.venv", false), None, "told as the agent's own write there would be");
        // What the agent removes was its own session's, so is no one else's.
        trees.gone(Some(&claude), ENV, None);
        trees.made(Some(&s), ENV, None);
        assert_eq!(write(&mut trees, Platform::Linux, &s, PTH).decision.would, Verdict::Log);
    }

    #[test]
    fn no_other_kind_of_session_and_no_other_kind_of_place_is_let_through() {
        let mut trees = Trees::default();
        for kind in [AgentKind::SelfTest, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            let t = tag(kind, "1.1");
            trees.started(&t, None);
            trees.made(Some(&t), "/tmp/t", None);
            for p in ["/tmp/t/lib/python3.13/site-packages/x.pth", "/tmp/t/.github/workflows/ci.yml"] {
                let d = decide_put_on(Platform::Linux, p, false, Some(&t), &Code::UNKNOWN, None);
                assert_eq!(trees.settle(Platform::Linux, p, false, &t, None, d), Settled { decision: d, once: None }, "{kind:?} {p}");
            }
        }
        let s = script("2.1");
        trees.started(&s, None);
        for home in ["/Users/e2", "/home/e2"] {
            trees.made(Some(&s), home, None);
        }
        for p in [
            "/Users/e2/.zshrc",
            "/home/e2/.zshrc",
            "/Users/e2/.claude/settings.json",
            "/home/e2/.config/systemd/user/x.service",
            "/Users/e2/.vscode/extensions/x/package.json",
            "/Users/e2/.local/bin/x",
            "/Users/e2/.cargo/registry/src/index/x-1.0.0/build.rs",
        ] {
            for platform in BOTH {
                let d = decide_put_on(platform, p, false, Some(&s), &Code::UNKNOWN, None);
                assert_eq!(trees.settle(platform, p, false, &s, None, d).decision, d, "{platform:?} {p}");
            }
        }
        // A decision that refuses nothing, or is another rule's, stands.
        for d in [NOT_PLANTED, Decision { would: Verdict::Deny, rule: Some("R-008"), reason: "" }] {
            trees.made(Some(&s), "/tmp/t2", None);
            assert_eq!(trees.settle(Platform::Linux, "/tmp/t2/.npmrc", false, &s, None, d).decision, d);
        }
    }

    #[test]
    fn every_table_is_bounded_and_a_full_one_lets_nothing_more_through() {
        let s = script("1.1");
        // Folders made.
        let mut trees = seen(&[&s]);
        for n in 0..PER_SESSION + 10 {
            trees.made(Some(&s), &format!("/tmp/{n}"), None);
        }
        assert_eq!(trees.made.at.len(), PER_SESSION);
        refused(&mut trees, &s, &format!("/tmp/{}/.npmrc", PER_SESSION + 5));
        silent(&mut trees, &s, "/tmp/1/.npmrc");
        // Files let through.
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), "/tmp/t", None);
        for n in 0..PER_SESSION {
            silent(&mut trees, &s, &format!("/tmp/t/{n}/.npmrc"));
        }
        refused(&mut trees, &s, "/tmp/t/more/.npmrc");
        silent(&mut trees, &s, "/tmp/t/7/.npmrc");
        // Names emptied: past the bound, nothing is its own.
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), "/tmp/t", None);
        trees.made(Some(&s), "/tmp/old/mine", None);
        silent(&mut trees, &s, "/tmp/old/mine/.npmrc");
        for n in 0..=PER_SESSION {
            trees.gone(Some(&s), &format!("/tmp/old/{n}"), None);
        }
        assert_eq!(trees.emptied.at.len(), PER_SESSION);
        refused(&mut trees, &s, "/tmp/old/mine/.npmrc");
        refused(&mut trees, &s, "/tmp/t/.npmrc");
        // One emptied above them stands for them all, where there is no room.
        let mut trees = seen(&[&s]);
        for n in 0..PER_SESSION {
            trees.gone(Some(&s), &format!("/tmp/old/{n}"), None);
        }
        trees.gone(Some(&s), "/tmp/old", None);
        assert_eq!((trees.emptied.at.len(), trees.emptied.each["1.1"], trees.emptied.all), (1, 1, 1));
        // In all.
        let mut trees = Trees::with_room(8);
        for n in 0..100 {
            let t = script(&format!("{n}.1"));
            trees.started(&t, None);
            trees.made(Some(&t), &format!("/tmp/{n}"), None);
            silent(&mut trees, &t, &format!("/tmp/{n}/.npmrc"));
            trees.gone(Some(&t), &format!("/tmp/x/{n}/y"), None);
        }
        assert_eq!((trees.made.at.len(), trees.let_through.at.len()), (8, 8));
        assert_eq!((trees.emptied.at.len(), trees.emptied.all), (8, 8));
        for n in 0..100 {
            assert!(trees.emptied.at.contains_key(&format!("/tmp/x/{n}/y")) != trees.has(&script(&format!("{n}.1")), FULL), "{n}");
        }
        assert!(trees.made.order.len() <= 16 && trees.tally.len() <= 8, "{} {}", trees.made.order.len(), trees.tally.len());
        refused(&mut trees, &script("1.1"), "/tmp/1/.npmrc");
    }

    /// One that empties more names than are kept costs itself what it may
    /// write, and no other session, wherever the names lie.
    #[test]
    fn a_session_that_empties_too_many_names_pays_for_it_alone() {
        let (x, y) = (agent("1.1"), agent("2.1"));
        let (own_script, pip) = (within(&x, script("1.2")), script("3.1"));
        let file = |top: &str| format!("{top}/.vscode/tasks.json");
        for near in ["/Users/e2/work", "/Users/e2", "/Users", "/private/tmp", ""] {
            let mut trees = seen(&[&x, &y, &own_script, &pip]);
            for (t, top) in [(&x, "/Users/e2/work/mine"), (&y, "/Users/e2/work/before")] {
                trees.made(Some(t), top, Some(APP));
            }
            for n in 0..PER_SESSION {
                trees.removed(Some(&x), &format!("{near}/f{n}{}", if near.len() < 7 { "/x" } else { "" }), Some(APP));
            }
            assert!(lets(&mut trees, &x, &file("/Users/e2/work/mine")), "{near}: as many as are kept");
            let last = "/Users/e2/work/last";
            trees.removed(Some(&x), last, Some(APP));
            for top in [last, "/Users/e2/work/new", "/private/tmp/new"] {
                trees.made(Some(&x), top, Some(APP));
                refused(&mut trees, &x, &file(top));
                trees.made(Some(&own_script), &format!("{top}s"), None);
                refused(&mut trees, &own_script, &file(&format!("{top}s")));
            }
            refused(&mut trees, &x, &file("/Users/e2/work/mine"));
            trees.made(Some(&y), "/Users/e2/work/after", Some(APP));
            trees.made(Some(&y), "/private/tmp/after", Some(APP));
            for top in ["/Users/e2/work/before", "/Users/e2/work/after", "/private/tmp/after"] {
                assert!(lets(&mut trees, &y, &file(top)), "{near}: {top}");
            }
            trees.made(Some(&pip), "/private/tmp/env", None);
            assert!(lets(&mut trees, &pip, "/private/tmp/env/lib/python3.13/site-packages/x.pth"), "{near}");
            // A link in a temporary folder is no one's to be asked about.
            assert_eq!(trees.link(Platform::MacOs, "/private/tmp/link", None, &y, Some(APP)), None, "{near}");
            // What was kept holds for every session still.
            let kept = format!("{near}/f7{}", if near.len() < 7 { "/x" } else { "" });
            trees.made(Some(&y), &kept, Some(APP));
            refused(&mut trees, &y, &file(&kept));
        }
    }

    /// The scripts one install starts are of one mind: what one has emptied
    /// too much of to be kept, the next might fill.
    #[test]
    fn the_scripts_of_one_install_pay_for_each_other() {
        let by = |pid| Some(ProcessToken::for_test(pid, 1).key);
        let (a, b, other, claude) = (script("1.1"), script("2.1"), script("3.1"), agent("4.1"));
        let mut trees = Trees::default();
        for (t, pid) in [(&a, 90), (&b, 90), (&other, 91), (&claude, 90)] {
            trees.started(t, by(pid));
        }
        for n in 0..=PER_SESSION {
            trees.gone(Some(&a), &format!("/tmp/f{n}"), None);
        }
        for (t, top, is) in [(&b, format!("/tmp/f{PER_SESSION}"), false), (&b, "/tmp/b".into(), false), (&other, "/tmp/o".into(), true)] {
            trees.made(Some(t), &top, None);
            assert_eq!(lets(&mut trees, t, &format!("{top}/lib/python3.13/site-packages/x.pth")), is, "{top}");
        }
        trees.made(Some(&claude), "/tmp/c", Some(APP));
        assert!(lets(&mut trees, &claude, "/tmp/c/.vscode/tasks.json"));
        // An agent's, and what else its shell started, are not of one.
        let mut trees = Trees::default();
        trees.started(&claude, by(90));
        trees.started(&b, by(90));
        for n in 0..=PER_SESSION {
            trees.gone(Some(&claude), &format!("/tmp/f{n}"), Some(APP));
        }
        trees.made(Some(&b), "/tmp/b", None);
        assert!(lets(&mut trees, &b, "/tmp/b/lib/python3.13/site-packages/x.pth"));
    }

    /// A removal of many folders and then of the one they were in is one, to
    /// the session that asked for it.
    #[test]
    fn a_large_folder_removed_costs_a_session_nothing() {
        let x = agent("1.1");
        let mut trees = seen(&[&x]);
        for top in 0..40 {
            for n in 0..PER_SESSION / 16 {
                trees.removed(Some(&x), &format!("/Users/e2/work/old/node_modules/{top}/{n}"), Some(APP));
            }
            for name in ["-near", ""] {
                trees.removed(Some(&x), &format!("/Users/e2/work/old/node_modules/{top}{name}"), Some(APP));
            }
        }
        assert!(trees.emptied.each["1.1"] <= PER_SESSION);
        trees.made(Some(&x), "/Users/e2/work/new", Some(APP));
        assert!(lets(&mut trees, &x, "/Users/e2/work/new/.vscode/tasks.json"));
        for p in ["/Users/e2/work/old/node_modules/0", "/Users/e2/work/old/node_modules/0/7", "/Users/e2/work/old/node_modules/39/7"] {
            assert!(trees.is_emptied(Some(&x), &Spelt::of(p).unwrap().folded), "{p}");
        }
    }

    /// A name kept for one session is kept though another emptied one above
    /// it, and what the developer puts in a session's folder is at its cost.
    #[test]
    fn whose_a_name_is_kept_for_does_not_depend_on_another_sessions() {
        let (a, b, c) = (agent("1.1"), agent("2.1"), agent("3.1"));
        let (outer, inner) = ("/tmp/claude-501/outer", "/tmp/claude-501/outer/theirs");
        for first in [&a, &b] {
            let mut trees = seen(&[&a, &b, &c]);
            let second = if first.session == a.session { &b } else { &a };
            trees.removed(Some(first), outer, Some(APP));
            trees.removed(Some(second), inner, Some(APP));
            trees.removed(Some(first), outer, Some(APP));
            trees.made(Some(&c), inner, Some(APP));
            assert!(!trees.is_own(&c, &Spelt::of(inner).unwrap(), 4));
            trees.made(Some(&c), "/tmp/claude-501/outer/new", Some(APP));
            assert!(trees.is_own(&c, &Spelt::of("/tmp/claude-501/outer/new").unwrap(), 4));
        }
        let mut trees = seen(&[&a, &b]);
        for (t, top) in [(&a, "/tmp/a"), (&b, "/tmp/b")] {
            trees.made(Some(t), top, Some(APP));
        }
        for n in 0..=PER_SESSION {
            assert!(lets(&mut trees, &a, "/tmp/a/.npmrc"), "{n}");
            trees.made(None, &format!("/tmp/a/{n}"), None);
        }
        refused(&mut trees, &a, "/tmp/a/.npmrc");
        assert!(lets(&mut trees, &b, "/tmp/b/.npmrc"));
        // So with the folders links lead to.
        let mut trees = seen(&[&a, &b]);
        for (t, top) in [(&a, "/home/e2/work/a"), (&b, "/home/e2/work/b")] {
            trees.made(Some(t), top, Some("/home/e2/work/app"));
        }
        for n in 0..=PER_SESSION {
            assert!(trees.is_own(&a, &Spelt::of("/home/e2/work/a").unwrap(), 4), "{n}");
            assert_eq!(trees.link(Platform::Linux, "/home/e2/work/other/sub", Some(&format!("/home/e2/lib/{n}")), &a, Some("/home/e2/work/app")), None);
        }
        assert!(!trees.is_own(&a, &Spelt::of("/home/e2/work/a").unwrap(), 4) && trees.is_own(&b, &Spelt::of("/home/e2/work/b").unwrap(), 4));
    }

    /// Many sessions together cost the one that emptied the most.
    #[test]
    fn names_past_what_is_kept_for_all_are_at_the_cost_of_the_one_with_most() {
        let (few, many, new) = (agent("1.1"), agent("2.1"), agent("3.1"));
        let mut trees = seen_in(Trees::with_room(64), &[&few, &many, &new]);
        for (t, top) in [(&few, "/tmp/few"), (&many, "/tmp/many")] {
            trees.made(Some(t), top, Some(APP));
        }
        for (t, n) in [(&few, 24), (&many, 40), (&new, 1)] {
            (0..n).for_each(|n| trees.gone(Some(t), &format!("/tmp/{}/{n}", t.session), Some(APP)));
        }
        assert!(trees.emptied.all <= 64 && trees.emptied.each["1.1"] == 24 && trees.emptied.each["3.1"] == 1);
        assert_eq!(trees.emptied.each["2.1"], 37);
        assert!(lets(&mut trees, &few, "/tmp/few/.npmrc"));
        refused(&mut trees, &many, "/tmp/many/.npmrc");
    }

    /// The folder projects are in, asked to be removed or linked to, is there
    /// still: other sessions' trees in it are theirs.
    #[test]
    fn a_folder_of_projects_asked_to_be_removed_or_linked_to_costs_no_other_session() {
        let (x, y) = (agent("1.1"), agent("2.1"));
        let (work, new, other) = ("/home/e2/work", "/home/e2/work/new", "/home/e2/work/other");
        let far = Some("/home/e2/src/far");
        for (linked, before) in [(false, true), (true, true), (true, false)] {
            let mut trees = seen(&[&x, &y]);
            if before {
                trees.made(Some(&y), new, Some("/home/e2/work/app"));
            }
            if linked {
                assert_eq!(trees.link(Platform::Linux, "/home/e2/src/else/sub", Some(work), &x, far), None);
                assert_eq!(trees.link(Platform::Linux, "/home/e2/src/else/sub", Some(other), &x, far), None);
            } else {
                trees.gone(Some(&x), other, far);
                trees.removed(Some(&x), work, far);
            }
            if !before {
                trees.made(Some(&y), new, Some("/home/e2/work/app"));
            }
            let lets = |trees: &mut Trees, t: &AgentTag, project: &str, top: &str| {
                let p = format!("{top}/.vscode/tasks.json");
                trees.settle(Platform::Linux, &p, false, t, Some(project), decide_put_on(Platform::Linux, &p, false, Some(t), &Code::UNKNOWN, Some(project))).decision.would != Verdict::Deny
            };
            assert!(lets(&mut trees, &y, "/home/e2/work/app", new), "{linked}");
            // A name in it that was emptied, or is led to, is no one's.
            trees.made(Some(&y), other, Some("/home/e2/work/app"));
            assert!(!lets(&mut trees, &y, "/home/e2/work/app", other), "{linked}");
            // Nor is anything in it that session's.
            let own = "/home/e2/work/xs";
            trees.made(Some(&x), own, Some("/home/e2/work/app"));
            assert!(!lets(&mut trees, &x, "/home/e2/work/app", own), "{linked}");
        }
        // One moved away may come back with a folder of someone's taken out, as
        // one exchanged twice may; and one removed that is made again is in
        // the place of someone's.
        for how in 0..4 {
            let mut trees = seen(&[&x, &y]);
            match how {
                0 => trees.gone(Some(&x), "/tmp/theirs", None),
                3 => {
                    trees.removed(Some(&x), "/tmp/theirs", None);
                    trees.gone(Some(&x), "/tmp/theirs", None);
                }
                1 => trees.exchanged(Some(&x), "/tmp/theirs", "/tmp/other", None),
                _ => {
                    trees.removed(Some(&x), "/tmp/theirs", None);
                    trees.made(Some(&x), "/tmp/theirs", None);
                }
            }
            trees.made(Some(&y), "/tmp/theirs/sub", None);
            assert!(!trees.is_own(&y, &Spelt::of("/tmp/theirs/sub").unwrap(), 3), "{how}");
        }
    }

    /// The folder a link in someone's project was let lead to, there or not
    /// yet, is never a session's tree after.
    #[test]
    fn a_folder_a_link_leads_to_does_not_become_a_sessions_own() {
        let c = agent("7.1");
        let (home, app) = ("/home/e2/work", Some("/home/e2/work/app"));
        let (at, third, new) = (format!("{home}/other/sub"), format!("{home}/third"), format!("{home}/new"));
        for (to, below) in [(third.clone(), ""), (format!("{third}/lib"), "/lib")] {
            for made in [false, true] {
                let mut trees = seen_in(Trees::told_once_done(), &[&c]);
                // Another link there is let be as the first was.
                for at in [&at, &format!("{home}/else/sub")] {
                    assert_eq!(trees.link(Platform::Linux, at, Some(&to), &c, app), None);
                }
                let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, Some(&c), &Code::UNKNOWN, app);
                let write = |trees: &mut Trees, p: String| trees.settle(Platform::Linux, &p, false, &c, app, judge(&p, false)).decision.would;
                let planted = format!("{below}/.vscode/tasks.json");
                if made {
                    trees.made(Some(&c), &third, app);
                } else {
                    // A tree written elsewhere, put over it while it is empty.
                    trees.made(Some(&c), &new, app);
                    let put = Put { from: &new, to: &third, there: There::Unknown };
                    assert_eq!(write(&mut trees, format!("{new}{planted}")), Verdict::Log);
                    assert_eq!(trees.moves(Platform::Linux, put, &c, app, &judge), Some(PUT_ELSEWHERE));
                    trees.put(Some(&c), put, false, app);
                }
                assert_eq!(write(&mut trees, format!("{third}{planted}")), Verdict::Deny, "{to}");
                assert_eq!(write(&mut trees, format!("{home}/fourth{planted}")), Verdict::Deny);
                trees.made(Some(&c), &format!("{home}/fourth"), app);
                assert_eq!(write(&mut trees, format!("{home}/fourth{planted}")), Verdict::Log);
            }
        }
    }

    #[test]
    fn a_change_outside_every_session_keeps_nothing() {
        let mut trees = Trees::default();
        trees.made(None, "/tmp/x", None);
        trees.gone(None, "/tmp/x", None);
        trees.put(None, Put { from: "/tmp/x", to: "/tmp/y", there: There::Nothing }, false, None);
        assert!(trees.is_idle() && trees.emptied.at.is_empty() && trees.tally.is_empty() && trees.let_through.at.is_empty());
        // In a session's folder, at most so many names; then the folder is no
        // one's.
        let s = script("1.1");
        trees.started(&s, None);
        trees.made(Some(&s), "/tmp/t", None);
        for n in 0..PER_SESSION {
            trees.made(None, &format!("/tmp/t/{n}"), None);
        }
        silent(&mut trees, &s, "/tmp/t/.npmrc");
        trees.made(None, "/tmp/t/more", None);
        refused(&mut trees, &s, "/tmp/t/.npmrc");
    }
    #[test]
    fn a_session_that_may_have_done_something_unseen_has_nothing_of_its_own() {
        let s = script("1.1");
        let mut trees = Trees::default();
        // Running before the daemon was.
        trees.made(Some(&s), ENV, None);
        refused(&mut trees, &s, PTH);
        trees.started(&s, None);
        silent(&mut trees, &s, PTH);
        // Then a change unseen; a session started since is seen whole.
        trees.unseen(1, 0);
        refused(&mut trees, &s, PTH);
        // Its start had waited since before that change.
        let waited = script("2.1");
        trees.started(&waited, None);
        trees.made(Some(&waited), "/tmp/w", None);
        refused(&mut trees, &waited, "/tmp/w/lib/python3.13/site-packages/x.pth");
        trees.unseen(1, 1);
        let next = script("3.1");
        trees.started(&next, None);
        trees.made(Some(&next), "/tmp/n", None);
        silent(&mut trees, &next, "/tmp/n/lib/python3.13/site-packages/x.pth");
    }

    #[test]
    fn what_a_mounted_volume_holds_is_no_sessions() {
        let s = script("1.1");
        for at in ["/tmp/pip-build-env-ab12", ENV, "/tmp/pip-build-env-ab12/overlay/lib"] {
            let mut trees = seen(&[&s]);
            trees.made(Some(&s), ENV, None);
            silent(&mut trees, &s, PTH);
            trees.mounted(at);
            refused(&mut trees, &s, PTH);
        }
    }

    #[test]
    fn two_folders_exchanged_are_its_own_only_where_both_were() {
        let s = script("1.1");
        let other = "/tmp/other";
        let theirs = "/tmp/other/lib/python3.13/site-packages/x.pth";
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), ENV, None);
        trees.made(Some(&s), other, None);
        silent(&mut trees, &s, PTH);
        trees.exchanged(Some(&s), ENV, other, None);
        silent(&mut trees, &s, PTH);
        silent(&mut trees, &s, theirs);
        // What was written goes with its folder.
        assert_eq!(trees.written(&Spelt::of(other).unwrap()).len(), 2);
        // With a folder that was there before, neither name is its own, by
        // whomever they are exchanged.
        for by in [Some(&s), None] {
            for (a, b) in [(ENV, other), (other, ENV)] {
                let mut trees = seen(&[&s]);
                trees.made(Some(&s), ENV, None);
                silent(&mut trees, &s, PTH);
                trees.exchanged(by, a, b, None);
                refused(&mut trees, &s, PTH);
                refused(&mut trees, &s, theirs);
            }
        }
    }

    #[test]
    fn a_folder_with_someone_elses_in_it_takes_none_of_it_along_as_its_own() {
        let s = script("1.1");
        let theirs = "/lib/python3.13/site-packages/x.pth";
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), "/tmp/p", None);
        // Someone's environment, put in it, and the whole then renamed.
        trees.put(Some(&s), Put { from: "/Users/e2/venv", to: "/tmp/p/venv", there: There::Nothing }, false, None);
        trees.put(Some(&s), Put { from: "/tmp/p", to: "/tmp/q", there: There::Nothing }, false, None);
        refused(&mut trees, &s, &format!("/tmp/q/venv{theirs}"));
        // Or exchanged with another of its own.
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), "/tmp/p", None);
        trees.made(Some(&s), "/tmp/q", None);
        trees.put(Some(&s), Put { from: "/Users/e2/venv", to: "/tmp/p/venv", there: There::Nothing }, false, None);
        trees.exchanged(Some(&s), "/tmp/p", "/tmp/q", None);
        refused(&mut trees, &s, &format!("/tmp/q/venv{theirs}"));
        refused(&mut trees, &s, &format!("/tmp/p/venv{theirs}"));
    }

    #[test]
    fn a_folder_given_a_places_name_is_judged_as_a_folder_where_it_goes() {
        // The start-up file is written under no place's name, then its
        // folder is given one, and the whole is put where it would run.
        let s = script("1.1");
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), "/tmp/t", None);
        let at = "/tmp/t/lib/python3.13/site-packages";
        for platform in BOTH {
            let d = decide_put_on(platform, at, true, Some(&s), &Code::UNKNOWN, None);
            assert_eq!(d.would, Verdict::Deny);
            assert_eq!(trees.settle(platform, at, true, &s, None, d).decision.would, Verdict::Allow);
        }
        for (from, to) in [("/tmp/t", "/Users/e2/venv"), ("/tmp/t/lib", "/Users/e2/venv/lib"), ("/tmp/t/lib/python3.13", "/Users/e2/venv/lib/python3.13")] {
            assert_eq!(moved(&mut trees, &s, from, to, false), Some(PUT_ELSEWHERE), "{from}");
        }
    }

    #[test]
    fn what_was_written_is_known_at_both_ends_of_what_may_have_been_an_exchange() {
        // fanotify gives an exchange as two renames, one each way.
        let s = script("1.1");
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), "/tmp/t", None);
        silent(&mut trees, &s, "/tmp/t/a/lib/python3.13/site-packages/x.pth");
        for (from, to) in [("/tmp/t/a", "/tmp/t/b"), ("/tmp/t/b", "/tmp/t/a")] {
            trees.put(Some(&s), Put { from, to, there: There::Unknown }, false, None);
        }
        for from in ["/tmp/t/a", "/tmp/t/b"] {
            assert_eq!(moved(&mut trees, &s, from, "/Users/e2/venv", false), Some(PUT_ELSEWHERE), "{from}");
        }
    }

    const CLONE: &str = "/Users/e2/work/new";

    /// Settings an agent's session may not write but in its own.
    const SETTINGS: [&str; 7] = [".github/workflows/ci.yml", ".git/hooks/pre-commit", ".claude/settings.json", ".vscode/tasks.json", ".npmrc", ".cargo/config.toml", "sub/.mcp.json"];

    fn told(trees: &mut Trees, t: &AgentTag, path: &str) -> Option<String> {
        let w = write(trees, Platform::MacOs, t, path);
        assert_eq!((w.decision.would, w.decision.rule), (Verdict::Log, Some(RULE)), "{path}");
        w.once
    }

    /// The agent's move, as the daemon judges it, with its own project.
    fn carried(trees: &mut Trees, t: &AgentTag, from: &str, to: &str, there: bool) -> Option<Decision> {
        let judge = |p: &str, folder: bool| decide_put_on(Platform::MacOs, p, folder, Some(t), &Code::UNKNOWN, Some(APP));
        let put = Put { from, to, there: found(there) };
        let d = trees.moves(Platform::MacOs, put, t, Some(APP), &judge);
        if d.is_none() {
            trees.put(Some(t), put, false, Some(APP));
        }
        d
    }

    #[test]
    fn an_agent_writes_no_settings_in_a_project_from_before() {
        let c = agent("7.1");
        let mut trees = seen(&[&c]);
        // Never made by it, made by someone else, or a folder it made in it.
        trees.made(Some(&c), "/Users/e2/work/other/sub", Some(APP));
        trees.made(Some(&agent("8.1")), "/Users/e2/work/theirs", Some(APP));
        trees.made(None, "/Users/e2/work/mine", None);
        trees.made(Some(&c), "/Users/e2/Documents/new", Some(APP));
        for top in ["/Users/e2/work/other", "/Users/e2/work/other/sub", "/Users/e2/work/theirs", "/Users/e2/work/mine", "/Users/e2/work", "/Users/e2/Documents/new", "/tmp/other"] {
            for f in SETTINGS {
                refused(&mut trees, &c, &format!("{top}/{f}"));
            }
        }
        // Moved or removed first, and a clone made at the name.
        for away in [true, false] {
            let mut trees = seen(&[&c]);
            if away {
                assert_eq!(carried(&mut trees, &c, "/Users/e2/work/other", "/Users/e2/work/old", false), None);
            } else {
                trees.gone(Some(&c), "/Users/e2/work/other", Some(APP));
            }
            trees.made(Some(&c), "/Users/e2/work/other", Some(APP));
            for at in ["other", "old"] {
                refused(&mut trees, &c, &format!("/Users/e2/work/{at}/.vscode/tasks.json"));
            }
        }
        // Moved into a folder of its own, and one made by its script.
        let mut trees = seen(&[&c]);
        trees.made(Some(&c), CLONE, Some(APP));
        assert_eq!(carried(&mut trees, &c, "/Users/e2/work/other", "/Users/e2/work/new/other", false), None);
        refused(&mut trees, &c, "/Users/e2/work/new/other/.vscode/tasks.json");
        // What runs from the home, whatever made its folder, and Python's
        // start-up code, which is told by the rule itself.
        trees.made(Some(&c), "/Users/e2/.claude", Some(APP));
        refused(&mut trees, &c, "/Users/e2/.claude/settings.json");
        // A session whose start was not seen.
        let mut trees = seen(&[]);
        trees.made(Some(&c), CLONE, Some(APP));
        refused(&mut trees, &c, "/Users/e2/work/new/.npmrc");
    }

    #[test]
    fn a_tree_an_agent_made_never_becomes_part_of_a_project_from_before() {
        let c = agent("7.1");
        let with = || {
            let mut trees = seen(&[&c]);
            trees.made(Some(&c), CLONE, Some(APP));
            told(&mut trees, &c, "/Users/e2/work/new/.vscode/tasks.json");
            trees
        };
        for (from, to, there) in [
            (CLONE, "/Users/e2/work/other", true),
            (CLONE, "/Users/e2/work/other/sub", false),
            ("/Users/e2/work/new/.vscode", "/Users/e2/work/other/.vscode", false),
            (CLONE, "/Users/e2/Documents/new", false),
        ] {
            assert_eq!(carried(&mut with(), &c, from, to, there), Some(PUT_ELSEWHERE), "{from} to {to}");
            assert_eq!(carried(&mut with(), &within(&c, script("8.1")), from, to, there), Some(PUT_ELSEWHERE), "by its script");
        }
        // Over a name it emptied, by a move and by a link.
        let mut trees = with();
        trees.gone(Some(&c), "/Users/e2/work/other", Some(APP));
        assert_eq!(carried(&mut trees, &c, CLONE, "/Users/e2/work/other", false), Some(PUT_ELSEWHERE));
        for at in ["/Users/e2/work/other", "/Users/e2/work/third/sub"] {
            for t in [&c, &within(&c, script("8.1"))] {
                assert_eq!(trees.link(Platform::MacOs, at, None, t, Some(APP)), Some(LINKED_ELSEWHERE), "{at}");
            }
        }
        // A link in a folder of its own, taken there with it.
        let mut trees = with();
        trees.made(Some(&c), "/tmp/links", Some(APP));
        assert_eq!(trees.link(Platform::MacOs, "/tmp/links/new", None, &c, Some(APP)), None);
        assert_eq!(carried(&mut trees, &c, "/tmp/links", "/Users/e2/work/other/links", false), Some(LINKED_ELSEWHERE));
        // The link first: nothing is let through after it, but a cache's.
        let mut trees = seen(&[&c]);
        assert_eq!(trees.link(Platform::MacOs, "/Users/e2/work/other/sub", None, &c, Some(APP)), None);
        trees.made(Some(&c), CLONE, Some(APP));
        refused(&mut trees, &c, "/Users/e2/work/new/.vscode/tasks.json");
        assert!(lets(&mut trees, &c, "/Users/e2/go/pkg/mod/x@v1/.vscode/tasks.json"));
    }

    #[test]
    fn an_agent_writes_the_settings_of_a_tree_it_made_and_is_told_once() {
        let c = agent("7.1");
        for top in [CLONE, "/tmp/new", "/private/tmp/new", "/private/tmp/claude-501/x/new", "/private/var/folders/ab/cd/T/new"] {
            let mut trees = seen(&[&c]);
            trees.made(Some(&c), top, Some(APP));
            for f in SETTINGS {
                assert_eq!(told(&mut trees, &c, &format!("{top}/{f}")), Some(format!("own folder {top}")));
            }
            // Moved to a new name beside the project, it is followed.
            let mut trees = seen(&[&c]);
            trees.made(Some(&c), top, Some(APP));
            told(&mut trees, &c, &format!("{top}/.npmrc"));
            assert_eq!(carried(&mut trees, &c, top, "/Users/e2/work/third", false), None);
            told(&mut trees, &c, "/Users/e2/work/third/.vscode/tasks.json");
            // Or into its own project.
            assert_eq!(carried(&mut trees, &c, "/Users/e2/work/third", "/Users/e2/work/app/vendor", false), None);
        }
        // Links in it, in its project, and where installs make them.
        let mut trees = seen(&[&c]);
        for at in ["/Users/e2/work/app/node_modules/x", "/Users/e2/.local/bin/x", "/Users/e2/Library/pnpm/x", "/tmp/x"] {
            assert_eq!(trees.link(Platform::MacOs, at, None, &c, Some(APP)), None);
        }
        trees.made(Some(&c), CLONE, Some(APP));
        told(&mut trees, &c, "/Users/e2/work/new/.vscode/tasks.json");
        assert_eq!(trees.link(Platform::MacOs, "/Users/e2/work/new/a", None, &c, Some(APP)), None);
        assert_eq!(trees.link(Platform::MacOs, "/Users/e2/.local/bin/x", None, &c, Some(APP)), None);
        // Someone else's folder renamed is no business of this.
        assert_eq!(carried(&mut trees, &c, "/Users/e2/work/a", "/Users/e2/work/b", false), None);
    }

    #[test]
    fn a_package_managers_cache_holds_no_ones_project() {
        let c = agent("7.1");
        let homes = [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/e2")];
        let ok = |trees: &mut Trees, platform, p: &str| {
            let w = write(trees, platform, &c, p);
            (w.decision.would, w.once) == (Verdict::Allow, None)
        };
        for (platform, home) in homes {
            let mut trees = seen(&[]);
            for p in ["go/pkg/mod/x@v1/.github/workflows/ci.yml", ".cargo/registry/src/i/x-1/.cargo/config.toml", ".cargo/git/checkouts/x/1/.vscode/settings.json", ".npm/_npx/1/node_modules/x/.npmrc", ".cache/uv/x/.claude/settings.json"] {
                assert!(ok(&mut trees, platform, &format!("{home}/{p}")), "{platform:?} {p}");
            }
            for p in ["go/pkg/mod/.npmrc", "go/pkg/mod/x@v1/.git/hooks/pre-commit", "go/src/x/.npmrc", ".cargo/registry/.npmrc", "work/go/pkg/mod/x/.npmrc", ".cache/other/x/.npmrc"] {
                assert_eq!(write(&mut trees, platform, &c, &format!("{home}/{p}")).decision.would, Verdict::Deny, "{platform:?} {p}");
            }
        }
        // A script's is as it was; and a project taken in, written and put
        // back is caught as it goes back, with the table full too.
        refused(&mut seen(&[&script("1.1")]), &script("1.1"), "/Users/e2/go/pkg/mod/x@v1/.npmrc");
        let (other, inside) = ("/Users/e2/work/other", "/Users/e2/go/pkg/mod/other");
        for full in [false, true] {
            let mut trees = seen(&[&c]);
            assert_eq!(carried(&mut trees, &c, other, inside, false), None);
            for n in 0..if full { PER_SESSION } else { 0 } {
                assert!(ok(&mut trees, Platform::MacOs, &format!("/Users/e2/go/pkg/mod/{n}/.npmrc")));
            }
            assert!(ok(&mut trees, Platform::MacOs, &format!("{inside}/.vscode/tasks.json")));
            assert_eq!(trees.let_through.at.len(), if full { PER_SESSION } else { 1 });
            assert_eq!(carried(&mut trees, &c, inside, "/Users/e2/go/pkg/mod/third", false), None, "in the cache");
            assert_eq!(carried(&mut trees, &c, "/Users/e2/go/pkg/mod/third", other, false), Some(PUT_ELSEWHERE), "full {full}");
        }
        // Reached by a link at the project's own name instead, put there
        // before the file is written or after; a link elsewhere is told.
        let cached = "/Users/e2/go/pkg/mod/other/.vscode/tasks.json";
        for first in [false, true] {
            let mut trees = seen(&[&c]);
            assert_eq!(carried(&mut trees, &c, other, inside, false), None);
            if first {
                assert_eq!(trees.link(Platform::MacOs, other, None, &c, Some(APP)), None);
                assert_eq!(write(&mut trees, Platform::MacOs, &c, cached).decision.would, Verdict::Deny);
            } else {
                assert!(ok(&mut trees, Platform::MacOs, cached));
                assert_eq!(trees.link(Platform::MacOs, "/Users/e2/work/third/sub", None, &c, Some(APP)), Some(LINKED_UNSEEN));
                assert_eq!(trees.link(Platform::MacOs, other, None, &c, Some(APP)), Some(LINKED_ELSEWHERE));
            }
        }
    }

    /// A package's folder a session makes in a cache is as one that was there:
    /// what it holds is told of only where it may come to lie in a project, by
    /// a link among the developer's others, whichever comes first.
    #[test]
    fn a_package_a_session_unpacks_is_told_of_only_where_a_link_may_lead_to_it() {
        let c = agent("7.1");
        for (platform, home) in [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/e2")] {
            let (app, package) = (format!("{home}/work/app"), format!("{home}/go/pkg/mod/example.invalid/x@v1"));
            let (sub, file) = (format!("{home}/work/other/sub"), format!("{package}/.vscode/tasks.json"));
            let put = |trees: &mut Trees, p: &str| {
                let w = trees.settle(platform, p, false, &c, Some(&app), decide_put_on(platform, p, false, Some(&c), &Code::UNKNOWN, Some(&app)));
                (w.decision.would, w.once.is_some())
            };
            for made in [true, false] {
                let unpacked = || {
                    let mut trees = seen(&[&c]);
                    if made {
                        trees.made(Some(&c), &package, Some(&app));
                    }
                    trees
                };
                let link = |trees: &mut Trees, to: Option<&str>| trees.link(platform, &sub, to, &c, Some(&app));
                let mut trees = unpacked();
                assert_eq!(put(&mut trees, &file), (Verdict::Allow, false), "{platform:?} {made}");
                // Where it leads is known: to it, or to another project.
                for to in [&package, &format!("{home}/go/pkg/mod"), &format!("{home}/go")] {
                    assert_eq!(link(&mut trees, Some(to)), Some(LINKED_TO_CACHE), "{to}");
                }
                assert_eq!(link(&mut trees, Some(&format!("{home}/work/third"))), None);
                assert_eq!(put(&mut trees, &file), (Verdict::Allow, false), "no link leads there");
                // It is not, as macOS does not say.
                assert_eq!(link(&mut trees, None), Some(LINKED_UNSEEN));
                assert_eq!(link(&mut trees, None), Some(LINKED_UNSEEN), "each time");
                // The link first: then what is written is told, once.
                let mut trees = unpacked();
                assert_eq!(link(&mut trees, None), None);
                assert_eq!(put(&mut trees, &file), (Verdict::Log, true));
                // Its hooks run where git keeps a repository: a tree of the
                // session's own, or no one's.
                let hook = format!("{package}/.git/hooks/pre-commit");
                let mut trees = unpacked();
                assert_eq!(put(&mut trees, &hook).0, if made { Verdict::Log } else { Verdict::Deny });
                if made {
                    assert_eq!(link(&mut trees, None), Some(LINKED_ELSEWHERE));
                }
                // Taken out of the cache, where it was told to no one.
                let mut trees = unpacked();
                put(&mut trees, &file);
                let out = Put { from: &package, to: &format!("{home}/work/new"), there: There::Nothing };
                let judge = |p: &str, folder: bool| decide_put_on(platform, p, folder, Some(&c), &Code::UNKNOWN, Some(&app));
                assert_eq!(trees.moves(platform, out, &c, Some(&app), &judge), Some(PUT_ELSEWHERE));
                let within = Put { to: &format!("{home}/go/pkg/mod/y"), ..out };
                assert_eq!(trees.moves(platform, within, &c, Some(&app), &judge), None);
            }
            // More written than is kept: a link to any cache may lead to it.
            let mut trees = seen(&[&c]);
            for n in 0..=PER_SESSION {
                put(&mut trees, &format!("{home}/go/pkg/mod/{n}/.npmrc"));
            }
            assert_eq!(trees.link(platform, &sub, Some(&format!("{home}/.cargo/registry/src/x")), &c, Some(&app)), Some(LINKED_TO_CACHE));
        }
    }

    /// The caches themselves, and the folders above them, are taken out as a
    /// package's own folder is: refused, whoever made them, by a rename or by
    /// an exchange with a folder that is there, whichever of the two is named
    /// first; and an exchange that takes nothing out is told in either order.
    #[test]
    fn what_was_written_in_a_cache_leaves_it_by_no_folder_above_it() {
        let c = agent("7.1");
        let (home, sub) = ("/Users/e2", "/Users/e2/work/other/sub");
        let file = format!("{home}/go/pkg/mod/x@v1/.vscode/tasks.json");
        let wrote = |made: &[&str]| {
            let mut trees = seen(&[&c]);
            for top in made {
                trees.made(Some(&c), top, Some(APP));
            }
            assert_eq!(write(&mut trees, Platform::MacOs, &c, &file).decision.would, Verdict::Allow);
            trees
        };
        let above = ["go/pkg/mod/x@v1", "go/pkg/mod", "go/pkg", "go"].map(|f| format!("{home}/{f}"));
        for from in &above {
            for made in [&[sub][..], &[sub, from]] {
                for (a, b) in [(from.as_str(), sub), (sub, from)] {
                    assert_eq!(carried(&mut wrote(made), &c, a, b, true), Some(PUT_ELSEWHERE), "{a} for {b}, {made:?}");
                }
                for to in ["/Users/e2/work/new", "/tmp/new", "/Users/e2/docs", sub] {
                    assert_eq!(carried(&mut wrote(made), &c, from, to, false), Some(PUT_ELSEWHERE), "{from} to {to}, {made:?}");
                }
                assert_eq!(carried(&mut wrote(made), &c, from, "/Users/e2/.npm/_npx/x", false), None, "{from} to another cache, {made:?}");
            }
        }
        // More written than is kept, and none of it in this one.
        let mut trees = wrote(&["/Users/e2/.cargo"]);
        for n in 0..=PER_SESSION {
            write(&mut trees, Platform::MacOs, &c, &format!("{home}/go/pkg/mod/{n}/.npmrc"));
        }
        assert_eq!(carried(&mut trees, &c, "/Users/e2/.cargo", "/tmp/new", false), Some(PUT_ELSEWHERE));
        // What holds nothing written in a cache goes where it may.
        for from in ["/Users/e2/.cargo", "/tmp/t"] {
            assert_eq!(carried(&mut wrote(&[from]), &c, from, "/Users/e2/work/new", false), None, "{from}");
        }
        for (a, b) in [("/tmp/t", sub), (sub, "/tmp/t")] {
            assert_eq!(carried(&mut wrote(&["/tmp/t", sub]), &c, a, b, true), Some(LINKED_UNSEEN), "{a} for {b}");
        }
    }

    /// `renamex_np(2)` with `RENAME_SWAP`, told as one rename onto a folder
    /// that is there: another project's content is then at the session's name.
    #[test]
    fn a_rename_onto_a_folder_that_is_there_may_be_a_swap_and_leaves_neither_name_its_own() {
        let c = agent("7.1");
        let theirs = "/Users/e2/work/other";
        for (top, name) in [(CLONE, CLONE), ("/tmp/t", "/tmp/t/x"), ("/tmp/t", "/tmp/t")] {
            for turned in [false, true] {
                let mut trees = seen(&[&c]);
                trees.made(Some(&c), top, Some(APP));
                let (from, to) = if turned { (theirs, name) } else { (name, theirs) };
                assert_eq!(carried(&mut trees, &c, from, to, true), None, "nothing written yet");
                for at in [name, theirs] {
                    for f in SETTINGS {
                        refused(&mut trees, &c, &format!("{at}/{f}"));
                    }
                }
                // Nor by the name it is given next.
                assert_eq!(carried(&mut trees, &c, name, "/Users/e2/work/next", false), None);
                refused(&mut trees, &c, "/Users/e2/work/next/.git/hooks/pre-commit");
            }
        }
        // A script's, of an environment that was there.
        let s = script("1.1");
        let mut trees = seen(&[&s]);
        trees.made(Some(&s), "/tmp/t", None);
        trees.put(Some(&s), Put { from: "/tmp/t/env", to: "/Users/e2/venv", there: There::Something }, false, None);
        refused(&mut trees, &s, "/tmp/t/env/lib/python3.13/site-packages/x.pth");
        silent(&mut trees, &s, "/tmp/t/own/lib/python3.13/site-packages/x.pth");
        // By no session.
        trees.put(None, Put { from: "/tmp/t/own", to: "/Users/e2/venv", there: There::Something }, false, None);
        refused(&mut trees, &s, "/tmp/t/own/lib/python3.13/site-packages/x.pth");
        // Both its own, both stay so, with what was written known in each.
        let mut trees = seen(&[&c]);
        for top in [CLONE, "/tmp/t"] {
            trees.made(Some(&c), top, Some(APP));
        }
        told(&mut trees, &c, "/tmp/t/.npmrc");
        assert_eq!(carried(&mut trees, &c, CLONE, "/tmp/t", true), None);
        for top in [CLONE, "/tmp/t"] {
            assert_eq!(carried(&mut trees, &c, top, "/Users/e2/work/other/sub", false), Some(PUT_ELSEWHERE));
            told(&mut trees, &c, &format!("{top}/.vscode/tasks.json"));
        }
    }

    #[test]
    fn what_may_be_a_swap_is_judged_by_what_goes_each_way() {
        let c = agent("7.1");
        let mut trees = seen(&[&c]);
        trees.made(Some(&c), "/tmp/t", Some(APP));
        told(&mut trees, &c, "/tmp/t/.vscode/tasks.json");
        let theirs = "/Users/e2/work/other/sub";
        for (from, to) in [("/tmp/t", theirs), (theirs, "/tmp/t")] {
            assert_eq!(carried(&mut trees, &c, from, to, true), Some(PUT_ELSEWHERE), "{from}");
        }
        // Another's folder over nothing is no business of this.
        assert_eq!(carried(&mut trees, &c, theirs, "/tmp/other", false), None);
        // Nor does the folder there being the session's own let it through,
        // though both names are its own still where it may write in both.
        for (at, refusal) in [(theirs, Some(PUT_ELSEWHERE)), ("/Users/e2/work/third", None)] {
            for turned in [false, true] {
                let mut trees = seen(&[&c]);
                trees.made(Some(&c), "/tmp/t", Some(APP));
                trees.made(Some(&c), at, Some(APP));
                told(&mut trees, &c, "/tmp/t/.vscode/tasks.json");
                let (from, to) = if turned { (at, "/tmp/t") } else { ("/tmp/t", at) };
                assert_eq!(carried(&mut trees, &c, from, to, true), refusal, "{from} to {to}");
            }
        }
    }

    #[test]
    fn a_tree_moved_where_it_is_not_known_if_something_was_is_followed() {
        let c = agent("7.1");
        let go = |trees: &mut Trees, from: &str, to: &str| {
            let judge = |p: &str, folder: bool| decide_put_on(Platform::Linux, p, folder, Some(&c), &Code::UNKNOWN, Some("/home/e2/work/app"));
            let put = Put { from, to, there: There::Unknown };
            let d = trees.moves(Platform::Linux, put, &c, Some("/home/e2/work/app"), &judge);
            if d.is_none() {
                trees.put(Some(&c), put, false, Some("/home/e2/work/app"));
            }
            d
        };
        let on_linux = |trees: &mut Trees, p: &str| {
            let d = decide_put_on(Platform::Linux, p, false, Some(&c), &Code::UNKNOWN, Some("/home/e2/work/app"));
            trees.settle(Platform::Linux, p, false, &c, Some("/home/e2/work/app"), d).decision.would
        };
        let with = || {
            let mut trees = seen_in(Trees::told_once_done(), &[&c]);
            trees.made(Some(&c), "/tmp/clone", None);
            assert_eq!(on_linux(&mut trees, "/tmp/clone/.vscode/tasks.json"), Verdict::Log);
            trees
        };
        let mut trees = with();
        for (from, to) in [("/tmp/clone", "/tmp/next"), ("/tmp/next", "/home/e2/work/new")] {
            assert_eq!(go(&mut trees, from, to), None, "{to}");
            assert_eq!(on_linux(&mut trees, &format!("{to}/.npmrc")), Verdict::Log, "{to}");
        }
        for to in ["/home/e2/work/other/sub", "/home/e2/docs"] {
            assert_eq!(go(&mut trees, "/home/e2/work/new", to), Some(PUT_ELSEWHERE), "{to}");
        }
        // Over one the session emptied, by itself or folder by folder.
        for gone in ["/home/e2/work/other", "/home/e2/work/other/src"] {
            let mut trees = with();
            trees.removed(Some(&c), gone, Some("/home/e2/work/app"));
            assert_eq!(go(&mut trees, "/tmp/clone", "/home/e2/work/other"), Some(PUT_ELSEWHERE), "{gone}");
        }
        // One it did not write in is no one's own there either.
        let mut trees = with();
        assert_eq!(go(&mut trees, "/home/e2/work/other", "/tmp/clone/other"), None);
        assert_eq!(on_linux(&mut trees, "/tmp/clone/other/.npmrc"), Verdict::Deny);
    }

    /// A removal is told of on macOS when it is asked for, and may fail.
    #[test]
    fn a_folder_asked_to_be_removed_is_taken_to_be_there_still() {
        let c = agent("7.1");
        let mut trees = seen(&[&c]);
        trees.made(Some(&c), CLONE, Some(APP));
        told(&mut trees, &c, "/Users/e2/work/new/.vscode/tasks.json");
        for by in [Some(&c), Some(&within(&c, script("8.1"))), None] {
            trees.removed(by, CLONE, Some(APP));
            assert_eq!(carried(&mut trees, &c, CLONE, "/Users/e2/work/other/sub", false), Some(PUT_ELSEWHERE), "what was written is known");
            told(&mut trees, &c, "/Users/e2/work/new/.npmrc");
        }
        // Someone else's then made there is theirs.
        trees.made(None, CLONE, None);
        refused(&mut trees, &c, "/Users/e2/work/new/.npmrc");
        // One not its own gives it nothing, and what another session made is
        // no longer that one's either.
        let mut trees = seen(&[&c, &agent("9.1")]);
        for top in ["/Users/e2/work/other", CLONE] {
            if top == CLONE {
                trees.made(Some(&agent("9.1")), CLONE, None);
            }
            trees.removed(Some(&c), top, Some(APP));
            trees.made(Some(&c), top, Some(APP));
            refused(&mut trees, &c, &format!("{top}/.npmrc"));
        }
        refused(&mut trees, &agent("9.1"), "/Users/e2/work/new/.npmrc");
        // Nor does one that cannot be removed end what is made in it.
        for shared in ["/tmp", "/private/tmp", "/private/var/folders/ab/cd/T", "/Users/e2", "/Users", "/home/e2", "/"] {
            let mut trees = seen(&[&c]);
            trees.removed(Some(&c), shared, Some(APP));
            trees.made(Some(&c), "/private/tmp/n", Some(APP));
            trees.made(Some(&c), "/private/var/folders/ab/cd/T/n", Some(APP));
            told(&mut trees, &c, "/private/tmp/n/.npmrc");
            told(&mut trees, &c, "/private/var/folders/ab/cd/T/n/.npmrc");
            trees.made(Some(&c), shared, Some(APP));
            refused(&mut trees, &c, "/private/tmp/theirs/.npmrc");
        }
        // The user's temporary folder given another name is another matter.
        let mut trees = seen(&[&c]);
        trees.gone(Some(&c), "/private/var/folders/ab/cd/T", Some(APP));
        trees.made(Some(&c), "/private/var/folders/ab/cd/T/n", Some(APP));
        refused(&mut trees, &c, "/private/var/folders/ab/cd/T/n/.npmrc");
        // A rename asked for may fail too.
        let mut trees = seen(&[&c]);
        trees.made(Some(&c), CLONE, Some(APP));
        told(&mut trees, &c, "/Users/e2/work/new/.vscode/tasks.json");
        assert_eq!(carried(&mut trees, &c, CLONE, "/Users/e2/work/third", false), None);
        assert_eq!(carried(&mut trees, &c, CLONE, "/Users/e2/work/other/sub", false), Some(PUT_ELSEWHERE));
    }

    /// A change asked for may be done after a later one is, so what was
    /// written is taken to be there still when its folder is made again: moved
    /// into another project that new one is refused, and nowhere else.
    #[test]
    fn what_was_written_is_known_still_in_a_folder_made_again() {
        let c = agent("7.1");
        let mut trees = seen(&[&c]);
        trees.made(Some(&c), CLONE, Some(APP));
        told(&mut trees, &c, "/Users/e2/work/new/.vscode/tasks.json");
        for p in ["/Users/e2/work/new/.vscode", CLONE] {
            trees.removed(Some(&c), p, Some(APP));
        }
        trees.made(Some(&c), CLONE, Some(APP));
        assert_eq!(carried(&mut trees, &c, CLONE, "/Users/e2/work/other/sub", false), Some(PUT_ELSEWHERE));
        for to in ["/Users/e2/work/third", "/tmp/new", "/Users/e2/work/app/sub"] {
            assert_eq!(carried(&mut trees, &c, CLONE, to, false), None, "{to}");
            trees.made(Some(&c), CLONE, Some(APP));
        }
        // Where a change is told of once it is done it is known to be gone, and
        // the answer is the same: a session that wrote settings puts no folder
        // of its own there, since it may hold links.
        let mut trees = seen_in(Trees::told_once_done(), &[&c]);
        trees.made(Some(&c), CLONE, Some(APP));
        told(&mut trees, &c, "/Users/e2/work/new/.vscode/tasks.json");
        trees.removed(Some(&c), CLONE, Some(APP));
        trees.made(Some(&c), CLONE, Some(APP));
        assert!(!trees.may_hold(Platform::MacOs, &c, CLONE));
        assert_eq!(carried(&mut trees, &c, CLONE, "/Users/e2/work/other/sub", false), Some(LINKED_ELSEWHERE));
    }

    struct Asked(Trees);

    impl acts::Told for Asked {
        const ASKED: bool = true;

        fn made(&mut self, by: Option<&AgentTag>, _: u8, path: &str) {
            self.0.made(by, path, by.map(|_| APP));
        }

        fn removed(&mut self, by: Option<&AgentTag>, _: u8, path: &str) {
            self.0.removed(by, path, by.map(|_| APP));
        }

        fn moved(&mut self, by: Option<&AgentTag>, from: (u8, &str), to: &str, there: Option<u8>, _: bool) -> Vec<u8> {
            match by {
                Some(t) => carried(&mut self.0, t, from.1, to, there.is_some()).map(|_| from.0).into_iter().collect(),
                None => {
                    self.0.put(None, Put { from: from.1, to, there: found(there.is_some()) }, false, None);
                    Vec::new()
                }
            }
        }

        fn lets(&mut self, by: &AgentTag, path: &str) -> bool {
            lets(&mut self.0, by, path)
        }
    }

    #[test]
    fn whatever_is_done_settings_are_written_and_stay_in_trees_the_writer_made() {
        acts::check("/Users/e2/work", 3_000, |who| Asked(seen(&who.iter().collect::<Vec<_>>())));
    }

    #[test]
    fn folders_that_may_be_gone_make_room_for_new_ones() {
        let s = script("1.1");
        let mut trees = seen(&[&s]);
        for n in 0..PER_SESSION + 10 {
            let top = format!("/tmp/{n}");
            trees.made(Some(&s), &top, None);
            assert!(lets(&mut trees, &s, &format!("{top}/lib/python3.13/site-packages/x.pth")) || n >= PER_SESSION, "{n}");
            trees.removed(Some(&s), &top, None);
        }
        assert_eq!((trees.made.at.len(), trees.tally("1.1").made), (PER_SESSION, PER_SESSION));
        assert!(trees.is_own(&s, &Spelt::of(&format!("/tmp/{}", PER_SESSION + 9)).unwrap(), 2));
        // Made again, it is not among them.
        let mut trees = seen(&[&s]);
        for n in 0..PER_SESSION {
            trees.made(Some(&s), &format!("/tmp/{n}"), None);
        }
        trees.removed(Some(&s), "/tmp/7", None);
        trees.made(Some(&s), "/tmp/7", None);
        trees.made(Some(&s), "/tmp/more", None);
        assert!(lets(&mut trees, &s, "/tmp/7/.npmrc") && !lets(&mut trees, &s, "/tmp/more/.npmrc"));
        assert!(trees.leaving.is_empty());
    }

    #[test]
    fn one_session_keeps_no_more_than_its_share_of_what_was_let_through() {
        let (c, other) = (agent("7.1"), agent("9.1"));
        let mut trees = seen(&[&c, &other]);
        trees.made(Some(&other), "/tmp/theirs", None);
        told(&mut trees, &other, "/tmp/theirs/.npmrc");
        trees.made(Some(&c), "/tmp/t", Some(APP));
        for n in 0..PER_SESSION - 1 {
            told(&mut trees, &c, &format!("/tmp/t/{n}/.npmrc"));
        }
        for n in 0..20 {
            trees.put(Some(&c), Put { from: "/tmp/t", to: &format!("/tmp/copy{n}"), there: There::Nothing }, true, Some(APP));
        }
        assert_eq!((trees.tally("7.1").let_through, trees.let_through.at.len()), (PER_SESSION, PER_SESSION + 1));
        // From then on nothing is its own, and it takes none of it away, known
        // or not, but moves it about where it is.
        refused(&mut trees, &c, "/tmp/t/1/.npmrc");
        for from in ["/tmp/copy9", "/tmp/copy9/7", "/tmp/t"] {
            assert_eq!(carried(&mut trees, &c, from, "/Users/e2/work/other/sub", false), Some(PUT_ELSEWHERE), "{from}");
            assert_eq!(carried(&mut trees, &within(&c, script("8.1")), from, "/Users/e2/work/other/sub", false), Some(PUT_ELSEWHERE), "{from}");
        }
        for (from, to) in [("/tmp/copy9/a", "/tmp/copy9/b"), ("/tmp/copy9", "/tmp/copy99"), ("/tmp/copy9/a", "/Users/e2/work/app/a"), ("/Users/e2/a", "/Users/e2/b")] {
            assert_eq!(carried(&mut trees, &c, from, to, false), None, "{from} to {to}");
        }
        told(&mut trees, &other, "/tmp/theirs/.vscode/tasks.json");
        assert_eq!(carried(&mut trees, &other, "/tmp/theirs", "/Users/e2/work/other/sub", false), Some(PUT_ELSEWHERE));
    }

    #[test]
    fn one_session_takes_no_others_place_in_what_is_known_of_each() {
        let (c, other) = (agent("7.1"), agent("9.1"));
        let first = within(&c, script("8.0"));
        let mut trees = seen(&[&other, &c, &first]);
        trees.made(Some(&other), "/tmp/theirs", None);
        trees.made(Some(&first), "/tmp/first", None);
        assert!(lets(&mut trees, &first, "/tmp/first/.npmrc"));
        for n in 1..=PER_SESSION {
            trees.started(&within(&c, script(&format!("8.{n}"))), None);
        }
        told(&mut trees, &other, "/tmp/theirs/.npmrc");
        // Its oldest script has nothing of its own, and what it had done is
        // taken as any of its scripts'.
        assert!(!lets(&mut trees, &first, "/tmp/first/.npmrc"));
        for t in [&first, &within(&c, script("8.9"))] {
            assert_eq!(trees.link(Platform::MacOs, "/opt/x", None, t, None), Some(LINKED_ELSEWHERE));
        }
        assert_eq!(trees.link(Platform::MacOs, "/opt/x", None, &within(&other, script("9.9")), None), None);
        // The agent's own start is not forgotten for them.
        trees.made(Some(&c), "/tmp/c", Some(APP));
        told(&mut trees, &c, "/tmp/c/.npmrc");
        // Many sessions in all: the least lately heard of goes whole, and one
        // not known may have done what it did.
        let mut s = Sessions::default();
        s.started("a", "a", None, false, 0);
        s.mark("a", "a", USED);
        for n in 0..EVICTED {
            s.started(&format!("o{n}"), &format!("o{n}"), None, false, 0);
        }
        assert!(s.kept <= EVICTED && s.owners.len() == s.order.len() && s.get("a", "a").is_none());
        assert_eq!(s.marks("a", "a"), USED);
    }

    #[test]
    fn repositories_begun_past_what_is_kept_cost_no_one_elses_theirs() {
        let c = agent("7.1");
        let mut trees = seen(&[&c]);
        for n in 0..=PER_SESSION {
            trees.made(Some(&c), &format!("/Users/e2/a/{n}/.git"), Some(APP));
        }
        for (top, is) in [("/Users/e2/a/7", true), ("/Users/e2/a/4095", true), ("/Users/e2/a/4096", false), ("/Users/e2/a/mine", false), ("/Users/e2/a", false)] {
            assert_eq!(trees.is_seeded(top), is, "{top}");
        }
        trees.made(None, "/Users/e2/a/1/.git", None);
        trees.made(Some(&c), "/Users/e2/b/last/.git", Some(APP));
        assert!(!trees.is_seeded("/Users/e2/a/1") && trees.is_seeded("/Users/e2/b/last"), "one was given back");
    }

    /// One begun past a session's share is not kept, and makes the session
    /// forget none it began before: not one in another's `.git`, as a
    /// submodule's is, which the tables of emptied names would fold away.
    #[test]
    fn a_repository_begun_past_a_sessions_share_costs_none_begun_before() {
        let (c, other) = (agent("7.1"), agent("8.1"));
        let mut trees = seen(&[&c, &other]);
        let inner = "/Users/e2/a/.git/modules/lib";
        // Moved there from a folder not its own, so what is in it is not.
        trees.put(Some(&c), Put { from: "/tmp/g", to: "/Users/e2/a/.git", there: There::Nothing }, false, Some(APP));
        trees.made(Some(&c), &format!("{inner}/.git"), Some(APP));
        assert!(trees.is_seeded("/Users/e2/a") && trees.is_seeded(inner));
        for n in 2..PER_SESSION {
            trees.made(Some(&c), &format!("/Users/e2/b/{n}/.git"), Some(APP));
        }
        assert!(trees.is_seeded(&format!("/Users/e2/b/{}", PER_SESSION - 1)), "the last of its share");
        for n in 0..3 {
            trees.made(Some(&c), &format!("/Users/e2/past/{n}/.git"), Some(APP));
            assert!(!trees.is_seeded(&format!("/Users/e2/past/{n}")) && trees.is_seeded(inner), "{n}");
        }
        assert_eq!((trees.seeded.count("7.1"), trees.seeded.all), (PER_SESSION, PER_SESSION));
        trees.made(Some(&other), "/Users/e2/past/0/.git", Some(APP));
        assert!(trees.is_seeded("/Users/e2/past/0"), "another session has its own share");
    }

    #[test]
    fn a_path_is_the_same_by_the_names_macos_puts_before_it() {
        let c = agent("7.1");
        let theirs = "/System/Volumes/Data/Users/e2/work/other";
        let mut trees = seen(&[&c]);
        trees.removed(Some(&c), theirs, Some(APP));
        trees.made(Some(&c), "/Users/e2/work/other", Some(APP));
        refused(&mut trees, &c, "/Users/e2/work/other/.npmrc");
        for before in ["/System/Volumes/Data", "/.nofollow", "/.resolve/1"] {
            let mut trees = seen(&[&c]);
            trees.made(Some(&c), &format!("{before}{CLONE}"), Some(APP));
            told(&mut trees, &c, "/Users/e2/work/new/.vscode/tasks.json");
            told(&mut trees, &c, &format!("{before}{CLONE}/.npmrc"));
            assert_eq!(carried(&mut trees, &c, &format!("{before}{CLONE}"), "/Users/e2/work/other/sub", false), Some(PUT_ELSEWHERE));
        }
        assert!(Spelt::of("/tmp/a/../b").is_none() && Spelt::of("a").is_none());
    }

    #[test]
    fn a_link_is_judged_by_the_folder_it_leads_to_where_that_is_known() {
        let c = agent("7.1");
        let (at, app) = ("/home/e2/work/other/sub", Some("/home/e2/work/app"));
        let link = |trees: &mut Trees, to: Option<&str>| trees.link(Platform::Linux, at, to, &c, app);
        let mut trees = seen(&[&c]);
        trees.made(Some(&c), "/home/e2/work/new", app);
        trees.made(Some(&c), "/home/e2/docs/mine", app);
        trees.removed(Some(&c), "/home/e2/work/gone", app);
        let p = "/home/e2/work/new/.npmrc";
        let settle = |trees: &mut Trees| trees.settle(Platform::Linux, p, false, &c, app, decide_put_on(Platform::Linux, p, false, Some(&c), &Code::UNKNOWN, app)).decision.would;
        // One that leads to another of the developer's folders is nothing to
        // what is let through before or after.
        for to in ["/home/e2/work/third", "/home/e2/lib/x"] {
            assert_eq!(link(&mut trees, Some(to)), None);
        }
        assert_eq!(settle(&mut trees), Verdict::Log);
        assert_eq!(link(&mut trees, Some("/home/e2/work/third")), None);
        for to in [
            "/home/e2/work/new",
            "/home/e2/work/new/sub",
            "/home/e2/work",
            "/home/e2",
            "/home",
            "/tmp/x",
            "/home/e2/docs",
            "/home/e2/work/app",
            "/home/e2/work/app/x",
            "/home/e2/go",
            "/home/e2/go/pkg/mod/x",
            "/home/e2/.cache",
            "/home/e2/work/gone",
            "/home/e2/work/gone/x",
            "/srv/x",
        ] {
            assert_eq!(link(&mut trees, Some(to)), Some(LINKED_ELSEWHERE), "{to}");
        }
        assert_eq!(link(&mut trees, None), Some(LINKED_ELSEWHERE));
        // With no project known, it may be anywhere.
        assert_eq!(trees.link(Platform::Linux, at, Some("/home/e2/work/third"), &c, None), Some(LINKED_ELSEWHERE));
    }

    #[test]
    fn a_repository_a_session_began_in_anothers_folder_is_remembered() {
        let c = agent("7.1");
        let mut trees = seen(&[&c]);
        trees.made(Some(&c), "/Users/e2/work/.git", Some(APP));
        assert!(trees.is_seeded("/Users/e2/work") && !trees.is_idle());
        trees.made(Some(&c), "/Users/e2/work/app/.git", Some(APP));
        trees.made(Some(&c), CLONE, Some(APP));
        trees.made(Some(&c), "/Users/e2/work/new/.git", Some(APP));
        trees.made(None, "/Users/e2/work/mine/.git", None);
        for top in [APP, CLONE, "/Users/e2/work/mine"] {
            assert!(!trees.is_seeded(top), "{top}");
        }
        // One moved there, and the developer's own in its place.
        trees.put(Some(&c), Put { from: "/tmp/g", to: "/Users/e2/docs/.git", there: There::Nothing }, false, Some(APP));
        assert!(trees.is_seeded("/Users/e2/docs"));
        trees.made(None, "/Users/e2/work/.git", None);
        assert!(!trees.is_seeded("/Users/e2/work"));
    }
}
